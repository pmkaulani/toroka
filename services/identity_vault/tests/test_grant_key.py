import pytest

from toroka_identity_vault import grants as vault_grants
from toroka_identity_vault.config import VaultSettings

PROD = dict(database_url="postgresql+psycopg://u:p@db/v", service_token="t" * 40, kms_key_id="alias/x", master_kek="m" * 32)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("TOROKA_VAULT_APPROVAL_KEY", "TOROKA_VAULT_APPROVAL_KEY_FILE", "TOROKA_VAULT_SERVICE_TOKEN"):
        monkeypatch.delenv(name, raising=False)


def test_file_mounted_approval_key_is_used(tmp_path, monkeypatch):
    f = tmp_path / "k"; f.write_text("vault-approval-key-0123456789abcdef012\n")
    monkeypatch.setenv("TOROKA_VAULT_APPROVAL_KEY_FILE", str(f))
    assert vault_grants.get_grant_signing_key() == b"vault-approval-key-0123456789abcdef012"


def test_service_token_env_is_not_a_signing_key(monkeypatch):
    monkeypatch.setenv("TOROKA_VAULT_SERVICE_TOKEN", "t" * 40)
    assert vault_grants.get_grant_signing_key() == vault_grants.DEFAULT_DEV_GRANT_KEY


@pytest.mark.parametrize("env", ["staging", "production"])
def test_staging_and_production_need_a_distinct_approval_key(env):
    with pytest.raises(RuntimeError, match="APPROVAL_KEY"):
        VaultSettings(environment=env, **PROD).validate()
    with pytest.raises(RuntimeError, match="differ"):
        VaultSettings(environment=env, approval_key="t" * 40, **PROD).validate()
    VaultSettings(environment=env, approval_key="a" * 40, **PROD).validate()


def test_staging_gets_the_production_guards():
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        VaultSettings(environment="staging", database_url="sqlite:///x.db", service_token="t" * 40, approval_key="a" * 40).validate()
    with pytest.raises(RuntimeError, match="service token"):
        VaultSettings(environment="staging", **{**PROD, "service_token": "toroka-dev-internal-vault-token"}, approval_key="a" * 40).validate()
