from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from toroka_enterprise_api.governance_schemas import RegisterTrustedSignerRequest
from toroka_enterprise_api.services.production_governance import ProductionGovernanceService


def _pem():
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def test_revoking_a_signer_updates_the_in_memory_registry_of_the_same_request(db_session):
    svc = ProductionGovernanceService(db_session, "inst-a")
    svc.register_trusted_signer(RegisterTrustedSignerRequest(key_id="k1", public_key_pem=_pem()), actor_subject="auth.a")
    svc.revoke_trusted_signer("k1", "key compromised", actor_subject="auth.a")
    rec = svc.trust_registry.get_signer("inst-a", "k1")
    assert rec is not None and rec.is_revoked and rec.revocation_reason == "key compromised"


def test_revocation_survives_the_next_request(db_session):
    first = ProductionGovernanceService(db_session, "inst-a")
    first.register_trusted_signer(RegisterTrustedSignerRequest(key_id="k2", public_key_pem=_pem()), actor_subject="auth.a")
    first.revoke_trusted_signer("k2", "retired", actor_subject="auth.a")
    second = ProductionGovernanceService(db_session, "inst-a")      # a new request rebuilds the registry from the database
    assert second.trust_registry.get_signer("inst-a", "k2").is_revoked
