"""Exercise two synthetic UnifiedPush registrations on a private ntfy server."""

import base64
import ipaddress
import json
import secrets
import ssl
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import bcrypt
import http_ece
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from isolated import (
    HOST,
    CheckFailed,
    check,
    command,
    main,
    private_home,
    request,
    service,
    unused_port,
)


def check_vector():
    # RFC 8291 section 5 supplies a public receiver and a known ciphertext,
    # independently of the sender in this fixture.
    body = base64.urlsafe_b64decode(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"
        "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT"
        "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    )
    private = base64.urlsafe_b64decode("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94=")
    key = ec.derive_private_key(int.from_bytes(private, "big"), ec.SECP256R1())
    secret = base64.urlsafe_b64decode("BTBZMqHH6r4Tts7J_aSIgg==")
    plain = http_ece.decrypt(body, private_key=key, auth_secret=secret, version="aes128gcm")
    check(plain == b"When I grow up, I want to be a watermelon", "Web Push vector mismatch")
    print("PASS RFC 8291 decryption")


def tls_context(root):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Lab")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    (root / "server.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (root / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(root / "server.pem"))
    return context


class Registration:
    def __init__(self):
        self.topic = "up" + secrets.token_hex(6)
        self.publisher = "tk_" + secrets.token_urlsafe(22)[:29]
        self.subscriber = "tk_" + secrets.token_urlsafe(22)[:29]
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.auth = secrets.token_bytes(16)

    def encrypt(self, hint):
        public = self.private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return http_ece.encrypt(
            hint,
            private_key=ec.generate_private_key(ec.SECP256R1()),
            dh=public,
            auth_secret=self.auth,
            version="aes128gcm",
        )

    def decrypt(self, payload):
        return http_ece.decrypt(
            payload, private_key=self.private, auth_secret=self.auth, version="aes128gcm"
        )


@contextmanager
def ntfy(root, port, tls, active):
    def user(name):
        hashed = bcrypt.hashpw(secrets.token_bytes(32), bcrypt.gensalt()).decode()
        return f"{name}:{hashed}:user"

    # Reuse the auth database on restart so old grants can actually fail
    # the rotation check. A new empty database would hide stale permissions.
    config = root / "server.yml"
    config.write_text(
        json.dumps(
            {
                "listen-http": "-",
                "listen-https": f"{HOST}:{port}",
                "base-url": f"https://{HOST}:{port}",
                "web-root": "disable",
                "key-file": str(root / "key.pem"),
                "cert-file": str(root / "server.pem"),
                "auth-file": str(root / "auth.db"),
                "auth-default-access": "deny-all",
                "auth-users": [user("publisher"), user("subscriber")],
                "auth-access": [f"publisher:{active.topic}:wo", f"subscriber:{active.topic}:ro"],
                "auth-tokens": [f"publisher:{active.publisher}", f"subscriber:{active.subscriber}"],
            }
        )
    )
    with service(
        [*command(root, "ntfy-server/ntfy"), "serve", "--config", str(config)], root
    ) as process:
        for _ in range(100):
            check(process.poll() is None, "ntfy exited during startup")
            try:
                check(request(port, "/v1/health", tls=tls)[0] == 200, "ntfy not healthy")
            except ConnectionRefusedError:
                time.sleep(0.05)
                continue
            yield
            return
        raise CheckFailed("ntfy startup timeout")


def exercise(root, port, tls, active, other, rotated):
    with ntfy(root, port, tls, active):
        hint = secrets.token_bytes(16)
        payload = active.encrypt(hint)
        check(len(payload) == 119 and hint not in payload, "unexpected encrypted body")

        def poll(token, topic=active.topic):
            return request(port, f"/{topic}/json?poll=1", token=token, tls=tls)

        def post(token, topic=active.topic):
            return request(
                port,
                f"/{topic}?up=1",
                payload,
                tls=tls,
                token=token,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Encoding": "aes128gcm",
                    "TTL": "300",
                },
            )[0]

        check(poll(active.subscriber) == (200, b""), "subscriber setup failed")
        check(poll(None)[0] == post(None) == 403, "anonymous access")
        check(
            post(active.publisher, other.topic) == poll(active.publisher)[0] == 403,
            "publisher scope violation",
        )
        check(
            post(active.subscriber) == poll(active.subscriber, other.topic)[0] == 403,
            "subscriber scope violation",
        )
        if rotated:
            retired = [
                post(other.publisher),
                post(other.publisher, other.topic),
                poll(other.subscriber)[0],
                poll(other.subscriber, other.topic)[0],
            ]
            check(retired == [401] * 4, "old token accepted")
            print("PASS retired credentials denied", *retired)
        check(post(active.publisher) == 200, "publish failed")
        status, data = poll(active.subscriber)
        check(status == 200 and len(data.splitlines()) == 1, "expected one delivery")
        message = json.loads(data)
        check(
            message["topic"] == active.topic
            and message["event"] == "message"
            and message["encoding"] == "base64",
            "unexpected envelope",
        )
        received = base64.b64decode(message["message"], validate=True)
        check(received == payload and active.decrypt(received) == hint, "hint mismatch")
        try:
            other.decrypt(received)
        except http_ece.ECEException:
            pass
        else:
            raise CheckFailed("wrong key decrypted hint")
        print(
            "PASS authenticated post and poll, 16-byte hint, wrong key rejected, "
            "anonymous and out-of-scope HTTP 403"
        )


def run():
    check_vector()
    with private_home() as root:
        port = unused_port()
        tls = tls_context(root)
        first, second = Registration(), Registration()
        exercise(root, port, tls, first, second, False)
        check((root / "auth.db").stat().st_size > 0, "missing auth state")
        exercise(root, port, tls, second, first, True)
        print("PASS topic, token, and Web Push key rotation on the same auth database")


if __name__ == "__main__":
    main(run)
