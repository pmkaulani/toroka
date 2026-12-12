"""Tests for cop/ingest edge-case hardening and scripts/migrate_pseudonyms.py."""
from datetime import datetime, timedelta, timezone
from cryptography.fernet import Fernet

from scripts.migrate_pseudonyms import plan_and_migrate_pseudonyms
from toroka_enterprise.ingest import _amount
from toroka_enterprise.integrations.cop import ConfirmationOfPayeeEngine, CopInquiryRequest
from toroka_enterprise.pseudonym import Pseudonymiser
from toroka_enterprise_api.persistence.audit import append_audit, verify_audit_chain
from toroka_enterprise_api.persistence.database import build_engine, build_session_factory
from toroka_enterprise_api.persistence.models import AuditRecord, Base, EnterpriseCase, RevealRequest
from toroka_enterprise_api.persistence.vault import FernetVaultCipher, VaultBase, VaultRecord


def test_cop_bounds_oversized_names_without_quadratic_hang():
    long_intended = "Patrick " + ("A" * 100_000)
    long_registered = "Patrick " + ("B" * 100_000)
    res = ConfirmationOfPayeeEngine.verify(
        CopInquiryRequest(intended_name=long_intended, registered_name=long_registered, account_number="0110")
    )
    assert len(res.intended_name_normalized) <= ConfirmationOfPayeeEngine.MAX_NAME_LENGTH
    assert res.status is not None


def test_ingest_amount_rejects_non_finite_values_cleanly():
    import pytest

    for bad in ("inf", "-inf", "NaN", "1e999999999", "not-a-number"):
        with pytest.raises(ValueError, match="invalid amount"):
            _amount(bad)
    assert _amount("1,250.50") == 125050
    assert _amount("100") == 100


def test_migrate_pseudonyms_dry_run_and_apply_preserves_audit_chain(tmp_path):
    op_url = f"sqlite:///{tmp_path / 'op.db'}"
    vault_url = f"sqlite:///{tmp_path / 'vault.db'}"
    secret = "s" * 40
    fernet_key = Fernet.generate_key().decode("utf-8")
    cipher = FernetVaultCipher({"v1": fernet_key}, current_version="v1")

    op_engine = build_engine(op_url, production=False)
    vault_engine = build_engine(vault_url, production=False)
    Base.metadata.create_all(op_engine)
    VaultBase.metadata.create_all(vault_engine)
    op_sm = build_session_factory(op_engine)
    vault_sm = build_session_factory(vault_engine)

    ps = Pseudonymiser(secret)
    old_pseudo = ps.legacy_ref("stf", "EMP-MIXED-01")
    new_pseudo = ps.ref("stf", "EMP-MIXED-01")
    assert old_pseudo != new_pseudo

    with vault_sm() as vdb:
        ct, kv = cipher.encrypt("EMP-MIXED-01", "v1")
        vdb.add(VaultRecord(pseudonym=old_pseudo, installation_id="inst-1", ciphertext=ct, key_version=kv))
        vdb.commit()

    with op_sm() as odb:
        case = EnterpriseCase(
            id="case-1",
            installation_id="inst-1",
            label="PRIORITY REVIEW",
            focus=old_pseudo,
            snapshot={"focus": old_pseudo},
            snapshot_sha256="a" * 64,
            created_by="system",
        )
        odb.add(case)
        odb.flush()
        odb.add(
            RevealRequest(
                id="rev-1",
                case_id="case-1",
                pseudonym=old_pseudo,
                requested_by="alice",
                reason="Check legacy mixed-case pseudonym migration",
                status="pending",
                expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
            )
        )
        append_audit(
            odb,
            installation_id="inst-1",
            actor_subject="alice",
            actor_role="investigator",
            action="case_created",
            target_type="case",
            target_id="case-1",
            safe_metadata={"case_id": "case-1"},
        )
        odb.commit()

    dry = plan_and_migrate_pseudonyms(
        op_database_url=op_url,
        vault_database_url=vault_url,
        pseudonym_secret=secret,
        decrypt_fn=lambda c, k: cipher.decrypt(c, k),
        encrypt_fn=lambda p, k: cipher.encrypt(p, k),
        apply=False,
    )
    assert dry["pseudonyms_needing_migration"] == 1
    assert dry["cases_matched"] == 1
    assert dry["reveals_matched"] == 1
    assert dry["audit_events_appended"] == 0

    applied = plan_and_migrate_pseudonyms(
        op_database_url=op_url,
        vault_database_url=vault_url,
        pseudonym_secret=secret,
        decrypt_fn=lambda c, k: cipher.decrypt(c, k),
        encrypt_fn=lambda p, k: cipher.encrypt(p, k),
        apply=True,
    )
    assert applied["audit_events_appended"] == 1

    with vault_sm() as vdb:
        assert vdb.get(VaultRecord, old_pseudo) is None
        migrated_rec = vdb.get(VaultRecord, new_pseudo)
        assert migrated_rec is not None
        assert cipher.decrypt(migrated_rec.ciphertext, migrated_rec.key_version) == "EMP-MIXED-01"

    with op_sm() as odb:
        assert odb.get(EnterpriseCase, "case-1").focus == new_pseudo
        assert odb.get(RevealRequest, "rev-1").pseudonym == new_pseudo
        ok, _, total = verify_audit_chain(odb, "inst-1")
        assert ok and total == 2
        events = [r.action for r in odb.query(AuditRecord).order_by(AuditRecord.sequence).all()]
        assert events == ["case_created", "pseudonym_migrated"]

    op_engine.dispose()
    vault_engine.dispose()


def test_event_connector_requires_numeric_timestamp_and_object_json():
    import hashlib
    import hmac
    import json
    import pytest
    from toroka_enterprise.integrations.connectors.events import BankEventConnector
    from toroka_enterprise.integrations.exceptions import SchemaValidationError

    secret = b"0123456789abcdef0123456789abcdef"
    conn = BankEventConnector(connector_id="evt-1", secret_key=secret)

    for bad_obj in (
        {"event_id": "e1", "payload": {}},  # missing timestamp
        {"event_id": "e1", "timestamp": "not-an-int", "payload": {}},
        ["not", "an", "object"],
    ):
        raw = json.dumps(bad_obj).encode("utf-8")
        sig = hmac.new(secret, raw, hashlib.sha256).hexdigest()
        with pytest.raises(SchemaValidationError):
            conn.verify_and_parse_event(raw, sig, "inst-1")


def test_database_connector_rejects_trailing_newline_in_cursor_column(tmp_path):
    import pytest
    from sqlalchemy import create_engine
    from toroka_enterprise.integrations.connectors.database import BankDatabaseConnector
    from toroka_enterprise.integrations.exceptions import SchemaValidationError

    engine = create_engine(f"sqlite:///{tmp_path / 'db.sqlite'}")
    try:
        with pytest.raises(SchemaValidationError):
            BankDatabaseConnector(connector_id="db-1", engine=engine, view_name="v_txns", cursor_column="id\n")
    finally:
        engine.dispose()


def test_events_endpoint_rejects_oversized_payload_before_hmac(tmp_path):
    from fastapi.testclient import TestClient
    from toroka_enterprise.integrations.connectors.events import BankEventConnector
    from toroka_enterprise.integrations.registry import DEFAULT_CONNECTOR_REGISTRY
    from toroka_enterprise_api.config import EnterpriseSettings
    from toroka_enterprise_api.main import create_app
    from toroka_enterprise_api.routers.integration_events import MAX_EVENT_BODY_BYTES

    app = create_app(
        EnterpriseSettings(
            environment="development",
            auth_mode="development",
            database_url=f"sqlite:///{tmp_path / 'op.db'}",
        )
    )
    conn = BankEventConnector(connector_id="evt-size-test", secret_key=b"0123456789abcdef0123456789abcdef")
    DEFAULT_CONNECTOR_REGISTRY.register("toroka-default-installation", conn)
    try:
        with TestClient(app, client=("127.0.0.1", 5000)) as client:
            big_body = b"{" + b" " * (MAX_EVENT_BODY_BYTES + 64) + b"}"
            r = client.post(
                "/api/enterprise/v1/integrations/events",
                content=big_body,
                headers={"X-Connector-ID": "evt-size-test", "X-Signature": "deadbeef"},
            )
            assert r.status_code == 413
    finally:
        DEFAULT_CONNECTOR_REGISTRY.unregister("toroka-default-installation", "evt-size-test")


def test_trust_registry_load_failure_is_logged(caplog):
    import logging
    from toroka_enterprise_api.services.production_governance import ProductionGovernanceService

    class BrokenSession:
        def execute(self, *args, **kwargs):
            raise RuntimeError("db read failure")

    with caplog.at_level(logging.ERROR):
        svc = ProductionGovernanceService(BrokenSession(), "inst-err")
    assert svc.trust_registry.get_signers("inst-err") == []
    assert any("Failed loading trust registry records" in rec.message for rec in caplog.records)


def test_enterprise_alembic_upgrade_head_on_clean_sqlite(tmp_path, monkeypatch):
    from pathlib import Path
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, inspect
    from toroka_enterprise.integrations.models import IntegrationBase
    from toroka_enterprise.intelligence.models import IntelligenceBase

    db_path = tmp_path / "clean_alembic.db"
    monkeypatch.setenv("TOROKA_ENT_DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.upgrade(cfg, "head")
    assert db_path.exists()

    e1 = create_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        insp1 = inspect(e1)
        alembic_tables = set(insp1.get_table_names()) - {"alembic_version"}
        for name, base in (("ApiBase", Base), ("IntelligenceBase", IntelligenceBase), ("IntegrationBase", IntegrationBase)):
            orm_path = tmp_path / f"{name}.db"
            e2 = create_engine(f"sqlite:///{orm_path.as_posix()}")
            try:
                base.metadata.create_all(e2)
                insp2 = inspect(e2)
                orm_tables = set(insp2.get_table_names())
                assert not (orm_tables - alembic_tables), f"{name} missing from Alembic: {orm_tables - alembic_tables}"
                for tbl in sorted(alembic_tables & orm_tables):
                    c1 = {c["name"] for c in insp1.get_columns(tbl)}
                    c2 = {c["name"] for c in insp2.get_columns(tbl)}
                    assert c1 == c2, f"Column mismatch on {tbl}: alembic={sorted(c1-c2)} orm={sorted(c2-c1)}"
                    pk1 = insp1.get_pk_constraint(tbl).get("constrained_columns") or []
                    pk2 = insp2.get_pk_constraint(tbl).get("constrained_columns") or []
                    assert pk1 == pk2, f"PK mismatch on {tbl}: alembic={pk1} orm={pk2}"
            finally:
                e2.dispose()
    finally:
        e1.dispose()
