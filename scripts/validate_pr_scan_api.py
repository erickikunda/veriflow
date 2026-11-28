"""In-container PR-scan API acceptance: real serve, real Joern, a local fake GitHub Enterprise
Server over HTTPS and replay triage. Runs inside the container; it uses no network.
"""

import argparse
import datetime
import io
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "github.acceptance.test"
FAKE_PORT = 8443
API_PORT = 8080
HEAD = "a" * 40
REPLY = {
    "status": "completed",
    "decision": {
        "verdict": "needs_review",
        "rationale": "Replay fixture rationale citing E1",
        "evidence_ids": ["E1"],
        "counterevidence": "",
        "confidence": "medium",
    },
    "usage": {"input_tokens": 100, "output_tokens": 20},
}
# Only for this acceptance: the server process reaches the fake host on loopback. Nothing else
# in the server changes, and it gets no other route out of the container.
WRAPPER = f"""
import socket, sys
real = socket.create_connection
def connect(address, *args, **kwargs):
    if address == ({HOST!r}, 443):
        address = ("127.0.0.1", {FAKE_PORT})
    return real(address, *args, **kwargs)
socket.create_connection = connect
from veriflow.cli import app
sys.argv = ["veriflow"] + sys.argv[1:]
app()
"""


def certificates(root):
    """A throw-away CA and a server certificate for the fake host."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.UTC)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VeriFlow acceptance CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (root / "ca.pem").write_bytes(ca.public_bytes(pem))
    (root / "server.pem").write_bytes(server.public_bytes(pem))
    (root / "server.key").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


class FakeGitHub(BaseHTTPRequestHandler):
    """The GitHub Enterprise Server routes one pull request scan and its comment need."""

    state = {"comments": [], "tarballs": 0, "next_id": 100}
    archive = b""

    def log_message(self, *args):
        pass

    def reply(self, status, body=None, headers=None):
        raw = (
            json.dumps(body).encode()
            if body is not None and not isinstance(body, bytes)
            else (body or b"")
        )
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def authorized(self):
        return self.headers.get("Authorization") == f"Bearer {os.environ['FAKE_PAT']}"

    def do_GET(self):
        path = self.path
        if path.startswith("/_codeload/"):
            # The archive host never receives the token.
            if self.headers.get("Authorization"):
                return self.reply(400, {"message": "token sent to archive host"})
            return self.reply(200, FakeGitHub.archive)
        if not self.authorized():
            return self.reply(401, {"message": "Bad credentials"})
        base = "/api/v3/repos/octo/app"
        if path == "/api/v3/user":
            return self.reply(200, {"login": "veriflow-bot"})
        if path == f"{base}/pulls/7":
            return self.reply(
                200,
                {
                    "head": {"sha": HEAD, "repo": {"full_name": "octo/app"}},
                    "base": {"sha": "b" * 40, "ref": "main", "repo": {"full_name": "octo/app"}},
                    "state": "open",
                    "draft": False,
                    "changed_files": 1,
                },
            )
        if path == f"{base}/pulls/7/files?per_page=100&page=1":
            return self.reply(
                200,
                [
                    {
                        "filename": "LookupController.java",
                        "status": "modified",
                        "patch": "@@ -5,1 +5,1 @@\n-old\n+new",
                    }
                ],
            )
        if path == f"{base}/tarball/{HEAD}":
            FakeGitHub.state["tarballs"] += 1
            return self.reply(
                302, headers={"Location": f"https://{HOST}/_codeload/octo/app/legacy.tar.gz/x"}
            )
        if path.startswith(f"{base}/issues/7/comments?"):
            return self.reply(200, FakeGitHub.state["comments"])
        if path.startswith(f"{base}/issues/comments/"):
            number = int(path.rsplit("/", 1)[1])
            found = next((c for c in FakeGitHub.state["comments"] if c["id"] == number), None)
            return self.reply(200, found) if found else self.reply(404, {"message": "Not Found"})
        return self.reply(404, {"message": "Not Found"})

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))

    def do_POST(self):
        if not self.authorized() or self.path != "/api/v3/repos/octo/app/issues/7/comments":
            return self.reply(404, {"message": "Not Found"})
        FakeGitHub.state["next_id"] += 1
        comment = {
            "id": FakeGitHub.state["next_id"],
            "user": {"login": "veriflow-bot"},
            "body": self.body()["body"],
            "html_url": f"https://{HOST}/octo/app/pull/7#c{FakeGitHub.state['next_id']}",
        }
        FakeGitHub.state["comments"].append(comment)
        return self.reply(201, comment)

    def do_PATCH(self):
        number = int(self.path.rsplit("/", 1)[1])
        found = next((c for c in FakeGitHub.state["comments"] if c["id"] == number), None)
        if not self.authorized() or found is None:
            return self.reply(404, {"message": "Not Found"})
        found["body"] = self.body()["body"]
        return self.reply(200, found)


def archive(fixtures):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted((fixtures / "vulnerable").glob("*.java")):
            data = path.read_bytes()
            info = tarfile.TarInfo(f"octo-app-aaaaaaa/{path.name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def api(method, path, token, body=None, timeout=30):
    request = urllib.request.Request(
        f"http://127.0.0.1:{API_PORT}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def wait_final(run_id, token, seconds=600):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        _, view = api("GET", f"/v1/pr-scans/{run_id}", token)
        if view["state"] not in {"queued", "running"}:
            return view
        time.sleep(1)
    return view


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--joern-home", type=Path, default=Path("/opt/joern-cli"))
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    fixtures = Path(__file__).resolve().parents[1] / "tests/fixtures/joern-java"
    certificates(root)
    os.environ["FAKE_PAT"] = "ghp_AcceptanceTokenValue0123456789"
    (root / "pat").write_text(os.environ["FAKE_PAT"] + "\n")
    FakeGitHub.archive = archive(fixtures)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "server.pem", root / "server.key")
    fake = ThreadingHTTPServer(("127.0.0.1", FAKE_PORT), FakeGitHub)
    fake.socket = context.wrap_socket(fake.socket, server_side=True)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    (root / "reply.json").write_text(json.dumps(REPLY))
    (root / "model.json").write_text(
        json.dumps(
            {"provider": "replay", "model": "fixture", "allowed_classifications": ["internal"]}
        )
    )
    config = {
        "schema_version": "1",
        "default_cwes": ["CWE-89"],
        "hosts": [
            {
                "web_host": HOST,
                "token_file": str(root / "pat"),
                "ca_bundle": str(root / "ca.pem"),
                "classification": "internal",
                "comments_enabled": True,
            }
        ],
        "service": {
            "advisory_config": str(root / "model.json"),
            "advisory_replay": str(root / "reply.json"),
            "joern_home": str(args.joern_home),
            "budget_micro_usd": 1_000_000,
            "check_connectivity": False,
        },
    }
    (root / "pr-scan.json").write_text(json.dumps(config, indent=2))
    state = root / "state"
    veriflow = [sys.executable, "-c", WRAPPER, "--state-dir", str(state)]
    subprocess.run([*veriflow, "init"], check=True, capture_output=True)
    created = subprocess.run(
        [*veriflow, "api-token-create", "ci", "--repo", f"{HOST}/octo/*", "--may-comment"],
        check=True,
        capture_output=True,
        text=True,
    )
    token = json.loads(created.stdout)["token"]
    log = (root / "serve.log").open("wb")
    server = subprocess.Popen(
        [*veriflow, "serve", "--config", str(root / "pr-scan.json"), "--port", str(API_PORT)],
        stdout=log,
        stderr=log,
        start_new_session=True,
    )
    results = []

    def case(name, passed, **details):
        results.append({"name": name, "passed": bool(passed), **details})
        (root / "case-results.json").write_text(json.dumps(results, indent=2))

    try:
        ready, deadline = None, time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                status, ready = api("GET", "/v1/ready", token, timeout=5)
                if status == 200:
                    break
            except (urllib.error.URLError, ConnectionError, OSError):
                pass
            time.sleep(1)
        case("ready", ready and ready.get("ready"), checks=(ready or {}).get("checks"))

        url = f"https://{HOST}/octo/app/pull/7"
        started = time.monotonic()
        status, accepted = api("POST", "/v1/pr-scans", token, {"pr_url": url, "comment": True})
        view = wait_final(accepted["run_id"], token)
        _, result = api("GET", f"/v1/pr-scans/{accepted['run_id']}/result", token)
        candidates = result.get("candidates", []) if isinstance(result, dict) else []
        comments = FakeGitHub.state["comments"]
        case(
            "scan-with-comment",
            status == 202
            and view["state"] == "completed"
            and [c["relevance"] for c in candidates] == ["in_diff"]
            and candidates[0]["triage"].get("source") == "model"
            and view["comment_state"] == "posted"
            and len(comments) == 1
            and comments[0]["body"].startswith(f"<!-- veriflow:pr-scan:{HOST}/octo/app#7 -->"),
            seconds=round(time.monotonic() - started, 3),
            timing=result.get("timing") if isinstance(result, dict) else None,
            comment_state=view.get("comment_state"),
        )

        status, again = api("POST", f"/v1/pr-scans/{accepted['run_id']}/rescan", token)
        second = wait_final(again["run_id"], token)
        case(
            "same-head-reused",
            second["state"] == "completed"
            and second["reused_from"] == accepted["run_id"]
            and FakeGitHub.state["tarballs"] == 1
            and second["comment_state"] == "updated"
            and len(FakeGitHub.state["comments"]) == 1,
            tarballs=FakeGitHub.state["tarballs"],
        )

        status, refused = api(
            "POST", "/v1/pr-scans", token, {"pr_url": "https://github.com/octo/app/pull/7"}
        )
        case("unconfigured-host-refused", status == 400, code=(refused or {}).get("error"))

        status, usage = api("GET", "/v1/usage", token)
        totals = (usage or {}).get("totals", {})
        case(
            "usage",
            status == 200 and totals.get("runs") == 2 and totals.get("reused_runs") == 1,
            totals=totals,
        )

        # With --network=none the container has only the loopback interface; nothing is sent.
        interfaces = sorted(name for _, name in socket.if_nameindex())
        case("loopback-only-network", interfaces == ["lo"], interfaces=interfaces)
    finally:
        os.killpg(server.pid, signal.SIGTERM)
        try:
            server.wait(30)
        except subprocess.TimeoutExpired:
            os.killpg(server.pid, signal.SIGKILL)
        fake.shutdown()
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
