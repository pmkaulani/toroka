"""Tests for multi-key audit checkpoint verification and boot-time federation salt check."""
import pytest

from toroka_enterprise_api.config import EnterpriseSettings
from toroka_enterprise_api.main import create_app
from toroka_enterprise_api.persistence.audit import append_audit
from toroka_enterprise_api.persistence.checkpoints import (
    AuditCheckpointManager,
    HMACCheckpointSigner,
    HMACKeyringCheckpointVerifier,
    MemoryImmutableCheckpointStore,
)

BASE_OIDC = dict(
    auth_mode="oidc",
    oidc_issuer="https://idp.bank.example",
    oidc_audience="toroka",
    oidc_jwks_url="https://idp.bank.example/jwks",
    audit_checkpoint_dir="/tmp/c",
    audit_checkpoint_hmac_key="k" * 32,
    vault_approval_key="a" * 32,
)


def test_federation_enabled_without_salt_fails_validate_at_boot(monkeypatch):
    monkeypatch.setenv("TOROKA_ENABLE_FEDERATION", "true")
    monkeypatch.delenv("TOROKA_FEDERATED_MULE_SALT", raising=False)
    with pytest.raises(RuntimeError, match="TOROKA_FEDERATED_MULE_SALT"):
        EnterpriseSettings(environment="staging", **BASE_OIDC).validate()

    monkeypatch.setenv("TOROKA_FEDERATED_MULE_SALT", "custom-consortium-salt-at-least-32-chars!!")
    EnterpriseSettings(environment="staging", **BASE_OIDC).validate()


def test_previous_checkpoint_keys_validation():
    with pytest.raises(RuntimeError, match="at least 32 bytes"):
        EnterpriseSettings(
            environment="staging",
            audit_checkpoint_key_id="ent-hmac-v2",
            audit_checkpoint_previous_keys={"ent-hmac-v1": "short"},
            **BASE_OIDC,
        ).validate()

    with pytest.raises(RuntimeError, match="collides"):
        EnterpriseSettings(
            environment="staging",
            audit_checkpoint_key_id="ent-hmac-v1",
            audit_checkpoint_previous_keys={"ent-hmac-v1": "x" * 32},
            **BASE_OIDC,
        ).validate()


def test_keyring_verifies_both_rotated_and_current_checkpoints(tmp_path):
    old_key = "1" * 32
    new_key = "2" * 32
    settings = EnterpriseSettings(
        environment="development",
        auth_mode="development",
        database_url=f"sqlite:///{tmp_path / 'op.db'}",
        vault_database_url=f"sqlite:///{tmp_path / 'vault.db'}",
        audit_checkpoint_dir=str(tmp_path / "ckpts"),
        audit_checkpoint_hmac_key=new_key,
        audit_checkpoint_key_id="ent-hmac-v2",
        audit_checkpoint_previous_keys={"ent-hmac-v1": old_key},
    )
    app = create_app(settings)
    from toroka_enterprise_api.persistence.models import Base
    Base.metadata.create_all(app.state.engine)
    with app.state.session_factory() as db:
        append_audit(
            db,
            installation_id="toroka-default-installation",
            actor_subject="auditor",
            actor_role="auditor",
            action="case_created",
            target_type="case",
            target_id="c1",
            safe_metadata={"case_id": "c1"},
        )
        db.commit()

        old_signer = HMACCheckpointSigner(old_key.encode("utf-8"), key_id="ent-hmac-v1")
        mem_store = MemoryImmutableCheckpointStore()
        old_env = AuditCheckpointManager.create_checkpoint("toroka-default-installation", db, old_signer, mem_store)

        new_env = AuditCheckpointManager.create_checkpoint(
            "toroka-default-installation",
            db,
            app.state.checkpoint_signer,
            app.state.checkpoint_store,
        )
        assert new_env["key_id"] == "ent-hmac-v2"

        ok_old, msg_old = AuditCheckpointManager.verify_checkpoint(old_env, app.state.checkpoint_verifier, db)
        ok_new, msg_new = AuditCheckpointManager.verify_checkpoint(new_env, app.state.checkpoint_verifier, db)
        assert ok_old, msg_old
        assert ok_new, msg_new

        unknown_verifier = HMACKeyringCheckpointVerifier({"other": new_key.encode("utf-8")})
        ok_bad, _ = AuditCheckpointManager.verify_checkpoint(new_env, unknown_verifier, db)
        assert not ok_bad
