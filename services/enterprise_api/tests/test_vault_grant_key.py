"""Reveal grants must be signed with a configured approval key, not the public development constant."""
import pytest

from toroka_enterprise_api import grants as api_grants
from toroka_enterprise_api.config import EnterpriseSettings

PROD_PREREQS = dict(vault_service_url="https://vault.internal", expected_schema_revision="rev1",
                     database_url="postgresql+psycopg://u:p@db/x")
OIDC = dict(auth_mode="oidc", oidc_issuer="https://idp.bank.example", oidc_audience="toroka",
            oidc_jwks_url="https://idp.bank.example/jwks", audit_checkpoint_dir="/tmp/c", audit_checkpoint_hmac_key="k" * 32)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("TOROKA_VAULT_APPROVAL_KEY", "TOROKA_VAULT_APPROVAL_KEY_FILE", "TOROKA_ENT_VAULT_SERVICE_TOKEN"):
        monkeypatch.delenv(name, raising=False)


def test_approval_key_is_read_from_a_mounted_secret_file(tmp_path, monkeypatch):
    f = tmp_path / "vault_approval_key"
    f.write_text("file-based-approval-key-0123456789abcdef\n")
    monkeypatch.setenv("TOROKA_VAULT_APPROVAL_KEY_FILE", str(f))
    assert api_grants.get_grant_signing_key() == b"file-based-approval-key-0123456789abcdef"
    assert api_grants.get_grant_signing_key() != api_grants.DEFAULT_DEV_GRANT_KEY


def test_missing_secret_file_is_an_error_not_a_silent_fallback(monkeypatch):
    monkeypatch.setenv("TOROKA_VAULT_APPROVAL_KEY_FILE", "/nonexistent/key")
    with pytest.raises(RuntimeError):
        api_grants.get_grant_signing_key()


def test_service_token_is_no_longer_used_as_the_signing_key(monkeypatch):
    monkeypatch.setenv("TOROKA_ENT_VAULT_SERVICE_TOKEN", "t" * 40)
    assert api_grants.get_grant_signing_key() == api_grants.DEFAULT_DEV_GRANT_KEY   # dev only; prod validate() demands a key


def test_grant_signed_with_the_public_constant_is_rejected_once_a_key_is_configured(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    f = tmp_path / "k"; f.write_text("real-approval-key-0123456789abcdef0123")
    monkeypatch.setenv("TOROKA_VAULT_APPROVAL_KEY_FILE", str(f))
    forged = api_grants.create_signed_reveal_grant(
        grant_id="g", installation_id="i", case_id="c", requester_subject="alice", approver_subject="nobody",
        pseudonym="STF-1", expires_at=datetime.now(timezone.utc) + timedelta(hours=1), signing_key=api_grants.DEFAULT_DEV_GRANT_KEY)
    with pytest.raises(ValueError, match="signature"):
        api_grants.verify_signed_reveal_grant(forged, expected_installation_id="i", expected_requester_subject="alice",
                                              expected_pseudonym="STF-1", expected_grant_id="g")


@pytest.mark.parametrize("env", ["staging", "production"])
def test_settings_require_a_distinct_approval_key(env):
    with pytest.raises(RuntimeError, match="APPROVAL_KEY"):
        EnterpriseSettings(environment=env, vault_service_token="t" * 40, **PROD_PREREQS, **OIDC).validate()
    with pytest.raises(RuntimeError, match="must differ"):
        EnterpriseSettings(environment=env, vault_service_token="t" * 40, vault_approval_key="t" * 40, **PROD_PREREQS, **OIDC).validate()
    EnterpriseSettings(environment=env, vault_service_token="t" * 40, vault_approval_key="a" * 40, **PROD_PREREQS, **OIDC).validate()


def test_production_requires_a_vault_service_token():
    with pytest.raises(RuntimeError, match="VAULT_SERVICE_TOKEN"):
        EnterpriseSettings(environment="production", vault_approval_key="a" * 32, **PROD_PREREQS, **OIDC).validate()
