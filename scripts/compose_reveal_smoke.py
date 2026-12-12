"""Compose end-to-end smoke test runner and ephemeral HTTPS OIDC server for CI.

Subcommands:
    serve-oidc  Generate RSA JWKS + self-signed TLS cert and serve /.well-known/jwks.json
    run-smoke   Migrate DB, seed vault/run, exercise full OIDC dual-approval reveal + checkpoints
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import ssl
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _generate_oidc_material(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jwt_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tls_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(jwt_key.public_key()))
    jwk_dict["kid"] = "ci-rsa-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"

    (out_dir / "jwks.json").write_text(json.dumps({"keys": [jwk_dict]}), encoding="utf-8")
    (out_dir / "jwt_private.pem").write_bytes(
        jwt_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mock-oidc")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(tls_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("mock-oidc"),
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(tls_key, hashes.SHA256())
    )
    (out_dir / "oidc.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (out_dir / "tls.key").write_bytes(
        tls_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def serve_oidc(out_dir: Path, port: int = 8443) -> None:
    _generate_oidc_material(out_dir)
    jwks_bytes = (out_dir / "jwks.json").read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/.well-known/jwks.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(jwks_bytes)))
                self.end_headers()
                self.wfile.write(jwks_bytes)
            else:
                self.send_response(404)
                self.end_headers()

    httpd = HTTPServer(("0.0.0.0", port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(out_dir / "oidc.crt"), keyfile=str(out_dir / "tls.key"))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


def _mint_jwt(private_pem: bytes, *, sub: str, groups: list[str], issuer: str, audience: str, inst: str) -> str:
    now = int(time.time())
    payload = {
        "iss": issuer,
        "aud": audience,
        "sub": sub,
        "groups": groups,
        "inst": inst,
        "iat": now,
        "exp": now + 300,
    }
    return jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": "ci-rsa-1", "typ": "JWT"})


def run_smoke(
    *,
    api_base: str,
    vault_base: str,
    oidc_dir: Path,
    op_db_url: str,
    vault_token: str,
) -> None:
    from toroka_enterprise_api.persistence.audit import GENESIS_HASH, append_audit
    from toroka_enterprise_api.persistence.database import build_engine, build_session_factory
    from toroka_enterprise_api.persistence.models import AuditHead, RunRecord

    issuer = os.getenv("TOROKA_ENT_OIDC_ISSUER", "https://mock-oidc:8443")
    audience = os.getenv("TOROKA_ENT_OIDC_AUDIENCE", "toroka-enterprise-api")
    inst = os.getenv("TOROKA_ENT_INSTALLATION_ID", "toroka-default-installation")

    priv_pem = (oidc_dir / "jwt_private.pem").read_bytes()

    with httpx.Client(timeout=10.0) as client:
        # 1. Wait for both services to become ready
        for _ in range(30):
            try:
                r1 = client.get(f"{vault_base}/internal/v1/health/ready")
                r2 = client.get(f"{api_base}/health/ready")
                if r1.status_code == 200 and r2.status_code == 200:
                    break
            except Exception:
                pass
            time.sleep(2)
        else:
            raise RuntimeError("Services did not reach ready state within 60s")

        # 2. Check /docs disabled in production and /workbench serves built SPA
        assert client.get(f"{api_base}/docs").status_code == 404, "/docs must be disabled in production"
        wb = client.get(f"{api_base}/workbench/")
        assert wb.status_code == 200, f"/workbench/ failed: {wb.status_code}"

        # 3. Store plaintext identity in isolated Identity Vault
        pseudo = "STF-smoke000100020003000400050006"
        store_resp = client.post(
            f"{vault_base}/internal/v1/identities",
            json={
                "installation_id": inst,
                "pseudonym": pseudo,
                "plaintext_identity": "EMP-SMOKE-001",
            },
            headers={"X-Internal-Service-Token": vault_token},
        )
        assert store_resp.status_code == 201, store_resp.text

        # 4. Seed verified RunRecord + initial AuditHead directly in operational DB
        engine = build_engine(op_db_url, production=not op_db_url.startswith("sqlite"))
        sm = build_session_factory(engine)
        try:
            with sm() as db:
                if db.get(AuditHead, inst) is None:
                    db.add(AuditHead(installation_id=inst, last_sequence=0, last_hash=GENESIS_HASH))
                if db.query(RunRecord).filter_by(installation_id=inst, manifest_id="smoke-run-001").first() is None:
                    db.add(
                        RunRecord(
                            installation_id=inst,
                            manifest_id="smoke-run-001",
                            manifest={"manifest_id": "smoke-run-001", "leads": []},
                            status="completed",
                            created_by="system.smoke",
                        )
                    )
                    append_audit(
                        db,
                        installation_id=inst,
                        actor_subject="system.smoke",
                        actor_role="system_administrator",
                        action="run_seeded",
                        target_type="run",
                        target_id="smoke-run-001",
                        safe_metadata={"manifest_id": "smoke-run-001"},
                    )
                db.commit()
        finally:
            engine.dispose()

        # 5. Mint OIDC JWTs
        sys_jwt = _mint_jwt(priv_pem, sub="sys.smoke", groups=["BANK_ADMIN"], issuer=issuer, audience=audience, inst=inst)
        inv_jwt = _mint_jwt(priv_pem, sub="inv.smoke", groups=["BANK_INV"], issuer=issuer, audience=audience, inst=inst)
        auth_jwt = _mint_jwt(priv_pem, sub="auth.smoke", groups=["BANK_AUTH"], issuer=issuer, audience=audience, inst=inst)
        aud_jwt = _mint_jwt(priv_pem, sub="aud.smoke", groups=["BANK_AUDIT"], issuer=issuer, audience=audience, inst=inst)

        # 6. Intake a case assigned to inv.smoke
        intake = client.post(
            f"{api_base}/api/enterprise/v1/cases/intake",
            json={
                "manifest_id": "smoke-run-001",
                "assign_to_subject": "inv.smoke",
                "leads": [{"focus": pseudo, "label": "PRIORITY REVIEW", "staff_ref": pseudo}],
            },
            headers={"Authorization": f"Bearer {sys_jwt}"},
        )
        assert intake.status_code == 201, intake.text
        case_id = intake.json()["case_ids"][0]

        # 7. RBAC check: read-only auditor must be denied state-changing governance routes
        denied = client.post(
            f"{api_base}/api/enterprise/v1/governance/money-lock/accounts/ACC-1/lock",
            json={"amount": "10"},
            headers={"Authorization": f"Bearer {aud_jwt}"},
        )
        assert denied.status_code == 403, f"Expected auditor 403, got {denied.status_code}"

        # 8. Dual-approval single-use identity reveal end-to-end
        req_resp = client.post(
            f"{api_base}/api/enterprise/v1/cases/{case_id}/reveal-requests",
            json={
                "pseudonym": pseudo,
                "reason": "Smoke-test verification of dual-approval reveal flow",
                "ttl_hours": 24,
            },
            headers={"Authorization": f"Bearer {inv_jwt}"},
        )
        assert req_resp.status_code == 201, req_resp.text
        req_id = req_resp.json()["id"]

        # Self-approval must fail
        self_app = client.post(
            f"{api_base}/api/enterprise/v1/reveal-requests/{req_id}/approve",
            headers={"Authorization": f"Bearer {inv_jwt}"},
        )
        assert self_app.status_code == 403, f"Expected self-approve 403, got {self_app.status_code}"

        # Separate authoriser approves
        app_resp = client.post(
            f"{api_base}/api/enterprise/v1/reveal-requests/{req_id}/approve",
            headers={"Authorization": f"Bearer {auth_jwt}"},
        )
        assert app_resp.status_code == 200, app_resp.text

        # Original investigator consumes once -> plaintext retrieved from vault
        con_resp = client.post(
            f"{api_base}/api/enterprise/v1/reveal-requests/{req_id}/consume",
            headers={"Authorization": f"Bearer {inv_jwt}"},
        )
        assert con_resp.status_code == 200, con_resp.text
        assert con_resp.json()["plaintext_identity"] == "EMP-SMOKE-001"

        # Second consume attempt must be rejected
        replay_resp = client.post(
            f"{api_base}/api/enterprise/v1/reveal-requests/{req_id}/consume",
            headers={"Authorization": f"Bearer {inv_jwt}"},
        )
        assert replay_resp.status_code == 400, f"Expected 400 on second consume, got {replay_resp.status_code}"

        # 9. Audit checkpoint creation + verification
        ckpt_resp = client.post(
            f"{api_base}/api/enterprise/v1/audit/checkpoints",
            headers={"Authorization": f"Bearer {aud_jwt}"},
        )
        assert ckpt_resp.status_code == 201, ckpt_resp.text

        verify_resp = client.post(
            f"{api_base}/api/enterprise/v1/audit/checkpoints/verify",
            headers={"Authorization": f"Bearer {aud_jwt}"},
        )
        assert verify_resp.status_code == 200, verify_resp.text
        assert verify_resp.json()["valid"] is True, verify_resp.text

    print("COMPOSE END-TO-END REVEAL + AUDIT CHECKPOINT SMOKE TEST PASSED")


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_oidc = sub.add_parser("serve-oidc")
    p_oidc.add_argument("--out-dir", type=Path, required=True)
    p_oidc.add_argument("--port", type=int, default=8443)

    p_smoke = sub.add_parser("run-smoke")
    p_smoke.add_argument("--api-base", default="http://enterprise-api:8101")
    p_smoke.add_argument("--vault-base", default="http://identity-vault:8200")
    p_smoke.add_argument("--oidc-dir", type=Path, required=True)
    p_smoke.add_argument("--op-db-file", type=Path, default=Path("/run/secrets/enterprise_database_url"))
    p_smoke.add_argument("--vault-token-file", type=Path, default=Path("/run/secrets/vault_service_token"))

    args = parser.parse_args()
    if args.cmd == "serve-oidc":
        serve_oidc(args.out_dir, port=args.port)
        return 0
    op_db_url = args.op_db_file.read_text(encoding="utf-8").strip()
    vault_token = args.vault_token_file.read_text(encoding="utf-8").strip()
    run_smoke(
        api_base=args.api_base,
        vault_base=args.vault_base,
        oidc_dir=args.oidc_dir,
        op_db_url=op_db_url,
        vault_token=vault_token,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
