"""Runs the CronJob shell scripts against a mock IdP + API, so URL, auth and exit-code logic are exercised."""
import json
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.skipif(not (shutil.which("sh") and shutil.which("curl")), reason="needs sh and curl")
MANIFEST = Path(__file__).resolve().parents[3] / "deploy" / "audit-checkpoint-cronjob.yaml"


def _script(job_name):
    for doc in yaml.safe_load_all(MANIFEST.read_text()):
        if doc and doc.get("kind") == "CronJob" and doc["metadata"]["name"] == job_name:
            return doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["command"][2]
    raise AssertionError(job_name)


class _Server:
    def __init__(self, verify_status=200, verify_body=None, token_status=200):
        outer = self
        outer.calls = []
        outer.verify_status, outer.token_status = verify_status, token_status
        outer.verify_body = verify_body if verify_body is not None else {"valid": True, "message": "ok", "head_sequence": 7}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                form = self.rfile.read(length).decode()
                outer.calls.append((self.path, self.headers.get("Authorization"), form))
                if self.path == "/token":
                    return self._send(outer.token_status, {"access_token": "tok-123", "token_type": "Bearer"} if outer.token_status == 200 else {"error": "x"})
                if self.headers.get("Authorization") != "Bearer tok-123":
                    return self._send(401, {"detail": "no"})
                if self.path == "/api/enterprise/v1/audit/checkpoints":
                    return self._send(201, {"data": {}, "key_id": "k", "signature": "s"})
                if self.path == "/api/enterprise/v1/audit/checkpoints/verify":
                    return self._send(outer.verify_status, outer.verify_body)
                self._send(404, {"detail": "not found"})

        self.httpd = HTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


@pytest.fixture
def secrets_dir(tmp_path):
    for name, value in {"oidc-client-id": "cid", "oidc-client-secret": "csecret"}.items():
        (tmp_path / name).write_text(value)
    return tmp_path


def _run(job, server, secrets_dir):
    (secrets_dir / "oidc-token-url").write_text(f"{server.base}/token")
    return subprocess.run(["sh", "-c", _script(job)], capture_output=True, text=True, timeout=30,
                          env={"PATH": "/usr/bin:/bin", "API_BASE": server.base, "SECRET_DIR": str(secrets_dir)})


@pytest.fixture
def server():
    made = []
    def make(**kw):
        s = _Server(**kw); made.append(s); return s
    yield make
    for s in made:
        s.close()


def test_writer_gets_a_token_then_posts_a_checkpoint(server, secrets_dir):
    s = server()
    r = _run("audit-checkpoint-writer", s, secrets_dir)
    assert r.returncode == 0, r.stderr
    assert [c[0] for c in s.calls] == ["/token", "/api/enterprise/v1/audit/checkpoints"]
    assert "grant_type=client_credentials" in s.calls[0][2] and "client_id=cid" in s.calls[0][2]


def test_writer_fails_when_idp_rejects_the_client(server, secrets_dir):
    assert _run("audit-checkpoint-writer", server(token_status=401), secrets_dir).returncode != 0


def test_verifier_passes_on_valid_checkpoint(server, secrets_dir):
    s = server()
    r = _run("audit-checkpoint-verifier", s, secrets_dir)
    assert r.returncode == 0, r.stderr
    assert s.calls[-1][0] == "/api/enterprise/v1/audit/checkpoints/verify"


def test_verifier_fails_when_api_reports_valid_false_with_http_200(server, secrets_dir):
    s = server(verify_body={"valid": False, "message": "audit chain mismatch", "head_sequence": 7})
    r = _run("audit-checkpoint-verifier", s, secrets_dir)
    assert r.returncode != 0 and "FAILED" in r.stderr


def test_verifier_fails_when_no_checkpoint_exists(server, secrets_dir):
    assert _run("audit-checkpoint-verifier", server(verify_status=404, verify_body={"detail": "none"}), secrets_dir).returncode != 0


def test_manifest_defines_the_service_account_it_uses():
    docs = [d for d in yaml.safe_load_all(MANIFEST.read_text()) if d]
    sa = {d["metadata"]["name"] for d in docs if d["kind"] == "ServiceAccount"}
    used = {d["spec"]["jobTemplate"]["spec"]["template"]["spec"]["serviceAccountName"] for d in docs if d["kind"] == "CronJob"}
    assert used <= sa
