#!/usr/bin/python3
"""Scripted stdio peer for T3's Codex driver. No model or command is run."""

import json
import os
import sys
import time
import uuid


def emit(**frame):
    print(json.dumps(frame), flush=True)


def thread_result(native):
    now = int(time.time())
    native = native or str(uuid.uuid4())
    thread = {
        "id": native,
        "sessionId": native,
        "projectId": None,
        "forkedFromId": None,
        "preview": "",
        "ephemeral": False,
        "modelProvider": "openai",
        "createdAt": now,
        "updatedAt": now,
        "status": {"type": "idle"},
        "path": os.path.join(os.getcwd(), "fixture.jsonl"),
        "cwd": os.getcwd(),
        "cliVersion": "0.156.1",
        "source": "vscode",
        "threadSource": None,
        "agentNickname": None,
        "agentRole": None,
        "gitInfo": None,
        "name": None,
        "turns": [],
    }
    return {
        "thread": thread,
        "model": "gpt-5.4",
        "modelProvider": "openai",
        "serviceTier": None,
        "cwd": os.getcwd(),
        "instructionSources": [],
        "approvalPolicy": "on-request",
        "approvalsReviewer": "user",
        "sandbox": {"type": "workspaceWrite", "writableRoots": [], "networkAccess": False},
        "reasoningEffort": "medium",
    }


def finish(thread, turn, status):
    turn.update(status=status, completedAt=int(time.time()))
    if status == "failed":
        turn["error"] = {
            "message": "Fixture failure",
            "codexErrorInfo": None,
            "additionalDetails": None,
        }
    emit(method="turn/completed", params={"threadId": thread, "turn": turn})


def run():
    thread = turn = None
    pending = set()
    for line in sys.stdin:
        msg = json.loads(line)
        method = msg.get("method")
        if "id" not in msg:
            continue
        if method is None:
            if "error" in msg or msg["id"] not in pending:
                sys.exit(1)
            if msg["id"] == 101 and msg["result"]["decision"] != "decline":
                sys.exit(1)
            if msg["id"] == 102 and msg["result"]["answers"]["color"]["answers"] != ["Blue"]:
                sys.exit(1)
            pending.remove(msg["id"])
            if not pending:
                finish(thread, turn, "completed")
            continue
        result = {}
        if method == "initialize":
            result = {
                "userAgent": "codex/0.156.1",
                "codexHome": os.environ["CODEX_HOME"],
                "platformFamily": "unix",
                "platformOs": "macos",
            }
        elif method == "config/read":
            result = {"config": {}, "origins": {}}
        elif method == "account/read":
            result = {"account": None, "requiresOpenaiAuth": False}
        elif method.endswith("/list"):
            result = {"data": [], "nextCursor": None}
        elif method in ("thread/start", "thread/resume"):
            result = thread_result(msg["params"].get("threadId"))
        elif method == "turn/start":
            thread = msg["params"]["threadId"]
            turn = {
                "id": str(uuid.uuid4()),
                "items": [],
                "itemsView": "notLoaded",
                "status": "inProgress",
                "error": None,
                "startedAt": int(time.time()),
                "completedAt": None,
                "durationMs": None,
            }
            emit(id=msg["id"], result={"turn": turn})
            emit(method="turn/started", params={"threadId": thread, "turn": turn})
            if any(i.get("text") == "fail" for i in msg["params"]["input"]):
                finish(thread, turn, "failed")
                continue
            shared = {
                "threadId": thread,
                "turnId": turn["id"],
                "startedAtMs": int(time.time() * 1000),
            }
            pending = {101, 102}
            emit(
                id=101,
                method="item/commandExecution/requestApproval",
                params=dict(shared, itemId="check", command="true", cwd=os.getcwd()),
            )
            emit(
                id=102,
                method="item/tool/requestUserInput",
                params=dict(
                    shared,
                    itemId="choose",
                    isBlocking=True,
                    questions=[
                        {
                            "id": "color",
                            "header": "Color",
                            "question": "Which color?",
                            "isOther": True,
                            "isSecret": False,
                            "options": [{"label": "Blue", "description": "Blue"}],
                        }
                    ],
                ),
            )
            continue
        emit(id=msg["id"], result=result)


if __name__ == "__main__":
    if "--version" in sys.argv:
        print("codex-cli 0.156.1")
    elif "app-server" in sys.argv:
        run()
