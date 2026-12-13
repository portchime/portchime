"""Read the stock T3 milestone feed as a read-only outside client."""

import base64
import hashlib
import http.client
import itertools
import json
import secrets
import time
import uuid
from urllib.parse import parse_qs, urlsplit

from isolated import (
    HOST,
    T3,
    CheckFailed,
    HttpFailure,
    check,
    exchange,
    main,
    post,
    private_home,
    request,
    websocket,
)

NEEDS = "thread.needs_input"
RESOLVED = "thread.input_resolved"
SETTLED = "thread.run_settled"
FEEDS = (NEEDS, RESOLVED, SETTLED)
READ = "orchestration:read"
REQUEST_IDS = itertools.count(1)


class Reader:
    def __init__(self, app):
        self.port = app.port
        self.environment = app.environment_id
        callback = "http://127.0.0.1:51234/callback"
        client = post(
            self.port,
            "/oauth/mcp/register",
            {
                "client_name": "Lab reader",
                "redirect_uris": [callback],
                "grant_types": ["authorization_code"],
                "token_endpoint_auth_method": "none",
            },
        )
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        state = secrets.token_hex(16)
        target = {
            "client_id": client["client_id"],
            "redirect_uri": callback,
            "resource": f"http://{HOST}:{self.port}/mcp",
        }
        decision = post(
            self.port,
            "/oauth/mcp/decision",
            {
                "authorization": dict(
                    target,
                    response_type="code",
                    state=state,
                    code_challenge_method="S256",
                    code_challenge=challenge.decode().rstrip("="),
                ),
                "decision": {
                    "_tag": "pairing-code",
                    "access": "read-only",
                    "code": app.credential(READ),
                },
            },
        )
        redirect = urlsplit(decision["redirectTo"])
        params = parse_qs(redirect.query)
        check(
            redirect._replace(query="").geturl() == callback and params["state"] == [state],
            "unexpected callback",
        )
        grant = post(
            self.port,
            "/oauth/mcp/token",
            dict(
                target,
                grant_type="authorization_code",
                code=params["code"][0],
                code_verifier=verifier,
            ),
            form=True,
        )
        check(grant["scope"] == READ, "unexpected observer scope")
        check(
            grant["expires_in"] == 2592000 and "refresh_token" not in grant,
            "re-evaluate MCP credential lifetime",
        )
        self.token = grant["access_token"]
        check_environment(self)
        projects = self.read("t3_project_list")["projects"]
        check(
            len(projects) == 1 and projects[0]["workspaceRoot"] == str(app.root / "project"),
            "unexpected project",
        )
        self.project = projects[0]["id"]

    def revoke(self):
        status, _ = request(self.port, "/oauth/mcp/revoke", {"token": self.token}, form=True)
        check(status == 200, "revocation failed")
        status, _ = request(self.port, "/mcp", {}, token=self.token)
        check(status == 401, "revoked MCP token still authorized")

    def rpc(self, method, **params):
        protocol = "2026-07-28"
        headers = {
            "Accept": "application/json, text/event-stream",
            "Mcp-Method": method,
            "Mcp-Protocol-Version": protocol,
        }
        if "name" in params:
            headers["Mcp-Name"] = params["name"]
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": protocol,
            "io.modelcontextprotocol/clientCapabilities": {
                "extensions": {"io.modelcontextprotocol/events": {}}
            },
            "io.modelcontextprotocol/clientInfo": {"name": "lab", "version": "1"},
        }
        reply = post(
            self.port,
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            headers=headers,
            token=self.token,
        )
        check("result" in reply, f"{method} failed")
        return reply["result"]

    def read(self, tool, **arguments):
        reply = self.rpc("tools/call", name=tool, arguments=arguments)
        check(not reply.get("isError"), f"{tool} unavailable")
        return reply["structuredContent"]

    def poll(self, name, cursor, *, project=None, **options):
        return self.rpc(
            "events/poll",
            name=name,
            cursor=cursor,
            maxEvents=1,
            arguments={"projectIds": [project or self.project], "includeSubagentChildren": False},
            **options,
        )


def fixture_socket(app):
    # Only the fixture driver gets an operator session. Its separate HTTP
    # credential and WebSocket ticket never enter the MCP client.
    scopes = (READ, "orchestration:operate")
    return websocket(app.port, exchange(app.port, app.credential(*scopes), *scopes))


def dispatch(ws, thread, kind, **fields):
    command = dict(type=kind, threadId=thread, commandId=str(uuid.uuid4()), **fields)
    request_id = str(next(REQUEST_IDS))
    ws.send(
        json.dumps(
            {
                "_tag": "Request",
                "id": request_id,
                "tag": "orchestration.dispatchCommand",
                "payload": command,
                "headers": [],
            }
        )
    )
    reply = json.loads(ws.recv(timeout=5))
    check(reply["requestId"] == request_id and reply["exit"]["_tag"] == "Success", f"{kind} failed")


def start(ws, project):
    thread = str(uuid.uuid4())
    creation = {"createdBy": "user", "creationSource": "web"}
    dispatch(
        ws,
        thread,
        "thread.create",
        projectId=project,
        title="Compatibility",
        modelSelection={"instanceId": "codex", "model": "gpt-5.4"},
        runtimeMode="approval-required",
        interactionMode="default",
        branch=None,
        worktreePath=None,
        **creation,
    )
    return thread


def send(ws, thread, text):
    dispatch(
        ws,
        thread,
        "message.dispatch",
        text=text,
        messageId=str(uuid.uuid4()),
        createdBy="user",
        creationSource="web",
        attachments=[],
        dispatchMode={"type": "start_immediately"},
    )


def check_environment(reader):
    check(
        reader.read("t3_environment_read")["environmentId"] == reader.environment,
        "environment changed",
    )


def bootstrap(reader):
    check_environment(reader)
    cursors = {}
    for name in FEEDS:
        page = reader.poll(name, None)
        check(
            not page["events"] and not page["truncated"] and not page["hasMore"],
            "null cursor replayed history",
        )
        cursors[name] = page["cursor"]
    return cursors


def drain(reader, thread, name, cursor, count, *, previous_boot=False):
    events = []
    for index in range(80):
        page = reader.poll(name, cursor)
        check(page["truncated"] == (previous_boot and index == 0), "unexpected cursor gap status")
        if previous_boot and index == 0 and count:
            check(page["events"] and page["hasMore"], "missing buffered events on truncated page")
        for event in page["events"]:
            data = event["data"]
            check(
                data["projectId"] == reader.project
                and data["threadId"] == thread
                and data["isSubagentChild"] is False
                and data["type"] == name,
                "wrong milestone scope",
            )
            events.append(event)
        cursor = page["cursor"]
        if not page["hasMore"]:
            if len(events) == count:
                return events, cursor
            check(len(events) < count, "unexpected extra event")
            time.sleep(0.1)
    raise CheckFailed(f"timeout draining {name}")


def snapshot(reader, thread):
    check_environment(reader)
    page = reader.read("t3_thread_read", threadId=thread, view="activity", runLimit=10)
    check(
        page["thread"]["projectId"] == reader.project and page["thread"]["threadId"] == thread,
        "wrong thread",
    )
    return page


def question_ids(reader, thread):
    return reader.read("t3_pending_request", action="list", threadId=thread)["requestIds"]


def failure_code(reply):
    check(reply.get("isError") is True, "expected a tool error")
    return json.loads(reply["content"][0]["text"])["code"]


def check_read_only(reader, thread, question):
    reply = reader.rpc(
        "tools/call",
        name="t3_pending_request",
        arguments={
            "action": "respond",
            "threadId": thread,
            "requestId": question,
            "answers": {"color": "Blue"},
        },
    )
    check(failure_code(reply) == "capability_denied", "read-only response was not denied")
    check(question_ids(reader, thread) == [question], "denied response changed the question")
    status, _ = request(reader.port, "/api/auth/websocket-ticket/rpc", b"", token=reader.token)
    check(status == 401, "reader obtained a WebSocket ticket")


def current(reader, thread, request_id):
    # Only a positive, exact read establishes a pending question. Neither
    # a count nor an activity item ID can resolve a missed request.
    try:
        check_environment(reader)
        reply = reader.rpc(
            "tools/call",
            name="t3_pending_request",
            arguments={"action": "read", "threadId": thread, "requestId": request_id},
        )
        if reply.get("isError"):
            return "Unknown", failure_code(reply)
        if reply["structuredContent"]["requestId"] == request_id:
            return "Pending", None
        return "Unknown", "wrong ID"
    except HttpFailure as exc:
        return "Unknown", exc.status
    except (
        CheckFailed,
        OSError,
        http.client.HTTPException,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
    ):
        return "Unknown", "inconclusive"


def resolve(ws, reader, thread, cursor, opened, **response):
    dispatch(ws, thread, "runtime-request.respond", requestId=opened["requestId"], **response)
    events, next_cursor = drain(reader, thread, RESOLVED, cursor, 1)
    closed = events[0]["data"]
    check(
        closed["requestId"] == opened["requestId"]
        and closed["kind"] == opened["kind"]
        and closed["resolution"] == "resolved",
        "resolution mismatch",
    )
    return next_cursor


def open_requests(ws, reader, thread, cursors):
    send(ws, thread, "fixture")
    opened, after = drain(reader, thread, NEEDS, cursors[NEEDS], 2)
    by_kind = {e["data"]["kind"]: e["data"] for e in opened}
    approval, question = by_kind["approval"], by_kind["user_input"]
    a, b = approval["requestId"], question["requestId"]
    check(a and b and a != b, "missing or repeated request ID")
    check(len({event["eventId"] for event in opened}) == 2, "duplicate event identity")
    excluded = reader.poll(NEEDS, cursors[NEEDS], project=str(uuid.uuid4()))
    check(
        not excluded["events"] and not excluded["hasMore"] and not excluded["truncated"],
        "project filter returned an unrelated request",
    )
    first = reader.poll(NEEDS, cursors[NEEDS])
    replay, _ = drain(reader, thread, NEEDS, first["cursor"], 1)
    check(first["hasMore"] and first["events"] + replay == opened, "unstable replay")
    check(not reader.poll(NEEDS, after)["events"], "cursor repeated an occurrence")
    page = snapshot(reader, thread)
    check(
        page["thread"]["pendingRequestCount"] == 2 and question_ids(reader, thread) == [b],
        "question list coverage changed",
    )
    check(
        any(
            item["type"] == "approval_request"
            and item["status"] == "waiting"
            and "requestId" not in item
            and item["itemId"] != a
            for item in page["items"]
        ),
        "re-evaluate approval identity",
    )
    check(
        current(reader, thread, a) == ("Unknown", "invalid_request")
        and current(reader, thread, b) == ("Pending", None),
        "unexpected snapshot identity",
    )
    print("PASS read-only MCP, two request IDs, one question, and stable one-event pages")
    return approval, question


def check_requests(app, ws, reader, thread, cursors):
    approval, question = open_requests(ws, reader, thread, cursors)
    a, b = approval["requestId"], question["requestId"]
    check_read_only(reader, thread, b)
    # Age filtering happens before filtering by milestone type. Move past
    # both needs_input events before isolating the one resolution.
    early = reader.poll(RESOLVED, cursors[RESOLVED], maxAgeMs=0)
    check(early["truncated"] and not early["events"], "expected feed-wide age filtering")
    baseline = reader.poll(RESOLVED, cursors[RESOLVED])
    check(not baseline["events"] and not baseline["truncated"], "unexpected prior resolution")
    before = baseline["cursor"]
    check(not reader.poll(RESOLVED, before, maxAgeMs=0)["truncated"], "dirty age control")
    mid = resolve(ws, reader, thread, before, approval, decision="decline")
    check(
        question_ids(reader, thread) == [b] and current(reader, thread, b) == ("Pending", None),
        "question disappeared with approval",
    )
    gap = reader.poll(RESOLVED, before, maxAgeMs=0)
    check(not reader.poll(RESOLVED, mid, maxAgeMs=0)["truncated"], "unexpected later gap")
    check(
        gap["truncated"]
        and not gap["events"]
        and current(reader, thread, a) == ("Unknown", "invalid_request"),
        "age gap must leave approval Unknown",
    )
    reader.revoke()
    check(current(reader, thread, b) == ("Unknown", 401), "lost access must stay Unknown")

    replacement = Reader(app)
    check(
        replacement.environment == reader.environment and replacement.project == reader.project,
        "source changed after reauthorization",
    )
    fresh = bootstrap(replacement)
    check(
        question_ids(replacement, thread) == [b]
        and current(replacement, thread, b) == ("Pending", None)
        and current(replacement, thread, a) == ("Unknown", "invalid_request"),
        "incomplete reconciliation",
    )
    resolve(ws, replacement, thread, fresh[RESOLVED], question, answers={"color": "Blue"})
    retained, _ = drain(replacement, thread, RESOLVED, mid, 1)
    check(
        retained[0]["data"]["requestId"] == b
        and not question_ids(replacement, thread)
        and current(replacement, thread, b) == ("Unknown", "invalid_request"),
        "question resolution missing after reauthorization",
    )
    print(
        "PASS exact resolutions, approval gap Unknown, and pending question recovered after HTTP 401"
    )
    return replacement, (a, b)


def check_runs(ws, reader, thread, cursors):
    completed, resume = drain(reader, thread, SETTLED, cursors[SETTLED], 1)
    send(ws, thread, "fail")
    failed, _ = drain(reader, thread, SETTLED, resume, 1)
    runs = {e["data"]["runId"]: e["data"]["outcome"] for e in completed + failed}
    check(
        all(runs) and list(runs.values()) == ["completed", "failed"],
        "wrong run identity or outcome",
    )
    check(
        any(
            item["type"] == "error"
            and "Fixture failure" in item["text"]
            and item["runId"] == failed[0]["data"]["runId"]
            for item in snapshot(reader, thread)["items"]
        ),
        "unexpected failure cause",
    )
    print("PASS distinct completed and failed runs")
    return runs


def check_restart(app, reader, thread, cursors, runs, previous_ids):
    check_environment(reader)
    default = reader.read("t3_thread_read", threadId=thread, view="activity")
    check(
        [run["runId"] for run in default["recentRuns"]] == [next(reversed(runs))],
        "default run limit changed",
    )
    page = snapshot(reader, thread)
    for run_id, status in runs.items():
        result = reader.read("t3_thread_wait", threadId=thread, runId=run_id, timeoutMs=1500)
        check(
            not result["timedOut"]
            and result["threadId"] == thread
            and result["runId"] == run_id
            and result["status"] == status,
            "run lookup mismatch",
        )
    check(
        {run["runId"]: run["status"] for run in page["recentRuns"]} == runs,
        "exact run snapshot did not survive restart",
    )
    check(
        not question_ids(reader, thread)
        and current(reader, thread, previous_ids[0]) == ("Unknown", "invalid_request"),
        "missing resolution must stay Unknown",
    )
    with fixture_socket(app) as ws:
        # Publish while the observer is offline. A truncated page can
        # still contain the only recoverable copy of an approval ID.
        send(ws, thread, "fixture")
        for _ in range(80):
            if snapshot(reader, thread)["thread"]["pendingRequestCount"] == 2:
                break
            time.sleep(0.1)
        else:
            raise CheckFailed("requests did not open during restart")
        opened, after = drain(reader, thread, NEEDS, cursors[NEEDS], 2, previous_boot=True)
        check(not reader.poll(NEEDS, after)["events"], "restart replay repeated an occurrence")
        check(not reader.poll(NEEDS, None)["events"], "null cursor replayed buffered requests")
        by_kind = {event["data"]["kind"]: event["data"] for event in opened}
        approval, question = by_kind["approval"], by_kind["user_input"]
        ids = {approval["requestId"], question["requestId"]}
        check(all(ids) and len(ids) == 2 and ids.isdisjoint(previous_ids), "request ID reused")
        _, closed = drain(reader, thread, RESOLVED, cursors[RESOLVED], 0, previous_boot=True)
        _, settled = drain(reader, thread, SETTLED, cursors[SETTLED], 0, previous_boot=True)
        mid = resolve(ws, reader, thread, closed, approval, decision="decline")
        check(question_ids(reader, thread) == [question["requestId"]], "question lost on recovery")
        resolve(ws, reader, thread, mid, question, answers={"color": "Blue"})
        recovered, _ = drain(reader, thread, SETTLED, settled, 1)
        event = recovered[0]["data"]
        check(
            event["outcome"] == "completed" and event["runId"] not in runs,
            "no fresh completion after restart",
        )
    reader.revoke()
    print("PASS restart pages preserved both new requests, exact run recovery, and completion")


def run():
    with private_home() as root:
        app = T3(root, provider=True)
        with app.running(), fixture_socket(app) as ws:
            reader = Reader(app)
            thread = start(ws, reader.project)
            cursors = bootstrap(reader)
            check(snapshot(reader, thread)["thread"]["pendingRequestCount"] == 0, "dirty fixture")
            reader, previous_ids = check_requests(app, ws, reader, thread, cursors)
            runs = check_runs(ws, reader, thread, cursors)

        with app.running():
            check_restart(app, reader, thread, cursors, runs, previous_ids)


if __name__ == "__main__":
    main(run)
