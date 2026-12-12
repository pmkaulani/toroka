"""Authorization regression tests (review 2026-12): every enterprise route needs an explicit role decision."""
import tempfile

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from toroka_enterprise_api.config import EnterpriseSettings
from toroka_enterprise_api.main import create_app

# Routes that deliberately carry only authentication here. Each enforces authorisation in its handler or service
# (cases, reveals, audit, runs), is public (health), is HMAC-signed rather than JWT (events), or is identity-only
# (me, overview, copilot status). A NEW route that is not in this set must declare require_roles(...). If you add
# a route and this test fails, decide who may call it and add the dependency; do not just extend this list.
AUTHENTICATION_ONLY = {
    "GET /api/enterprise/v1/audit/checkpoints",
    "GET /api/enterprise/v1/audit/records",
    "GET /api/enterprise/v1/audit/verify",
    "GET /api/enterprise/v1/cases",
    "GET /api/enterprise/v1/cases/{case_id}",
    "GET /api/enterprise/v1/cases/{case_id}/closure-proposals",
    "GET /api/enterprise/v1/cases/{case_id}/evidence",
    "GET /api/enterprise/v1/cases/{case_id}/notes",
    "GET /api/enterprise/v1/cases/{case_id}/timeline",
    "GET /api/enterprise/v1/closure-proposals",
    "GET /api/enterprise/v1/copilot/status",
    "GET /api/enterprise/v1/me",
    "GET /api/enterprise/v1/overview",
    "GET /api/enterprise/v1/reveal-requests",
    "GET /api/enterprise/v1/runs",
    "GET /api/enterprise/v1/runs/{manifest_id}",
    "GET /health/live",
    "GET /health/ready",
    "POST /api/enterprise/v1/audit/checkpoints",
    "POST /api/enterprise/v1/audit/checkpoints/verify",
    "POST /api/enterprise/v1/cases/intake",
    "POST /api/enterprise/v1/cases/{case_id}/assign",
    "POST /api/enterprise/v1/cases/{case_id}/close",
    "POST /api/enterprise/v1/cases/{case_id}/notes",
    "POST /api/enterprise/v1/cases/{case_id}/propose-closure",
    "POST /api/enterprise/v1/cases/{case_id}/referral-packs",
    "POST /api/enterprise/v1/cases/{case_id}/reveal-requests",
    "POST /api/enterprise/v1/closure-proposals/{proposal_id}/review",
    "POST /api/enterprise/v1/integrations/events",
    "POST /api/enterprise/v1/reveal-requests/{request_id}/approve",
    "POST /api/enterprise/v1/reveal-requests/{request_id}/consume",
    "POST /api/enterprise/v1/reveal-requests/{request_id}/reject",
}

BASE = "/api/enterprise/v1/governance"


@pytest.fixture(scope="module")
def app():
    return create_app(EnterpriseSettings(environment="development", auth_mode="development",
                                         database_url=f"sqlite:///{tempfile.mkdtemp()}/authz.db"))


@pytest.fixture(scope="module")
def client(app):
    with TestClient(app, client=("127.0.0.1", 5000), raise_server_exceptions=False) as c:
        yield c


def _calls(dep, acc):
    for sub in dep.dependencies:
        if sub.call is not None:
            acc.append(getattr(sub.call, "__qualname__", type(sub.call).__name__))
        _calls(sub, acc)
    return acc


def _routes(routes):
    for r in routes:
        if isinstance(r, APIRoute):
            yield r
        elif type(r).__name__ == "_IncludedRouter":
            yield from _routes(r.original_router.routes)


def test_every_enterprise_route_declares_roles_or_is_explicitly_allowlisted(app):
    ungated = set()
    for r in _routes(app.routes):
        if not any("permission_check" in c for c in _calls(r.dependant, [])):
            ungated |= {f"{m} {r.path}" for m in r.methods - {"HEAD", "OPTIONS"}}
    assert ungated - AUTHENTICATION_ONLY == set(), "routes without a role decision"
    assert AUTHENTICATION_ONLY - ungated == set(), "stale allowlist entries: remove them"


def _h(role):
    return {"X-Dev-User": f"{role}.user", "X-Dev-Roles": role}


# (method, path, body, roles that must be denied, role that must be allowed through the role check)
WRITE_CASES = [
    ("post", f"{BASE}/safe-accounts/accounts/ACC-1", {"payee_account": "0700000000", "label": "x"}, ["auditor", "data_steward", "investigator"], "authoriser"),
    ("post", f"{BASE}/scameter/waivers", {"account_id": "A", "customer_id": "C", "proxy_id": "P", "risk_level": "HIGH_RISK_POLICE_RECORD", "transfer_amount": "5"}, ["auditor", "data_steward", "investigator"], "authoriser"),
    ("post", f"{BASE}/customer-kill-switch/accounts/ACC-1/activate", {}, ["auditor", "data_steward"], "investigator"),
    ("post", f"{BASE}/money-lock/accounts/ACC-1/lock", {"amount": "10"}, ["auditor", "data_steward"], "investigator"),
    ("post", f"{BASE}/precautionary-holds/H-1/recall", {}, ["auditor", "data_steward"], "investigator"),
    ("post", f"{BASE}/transfer-limits/accounts/ACC-1/increase-request", {"requested_limit": "100000", "reason": "x"}, ["auditor", "data_steward"], "investigator"),
    ("post", "/api/enterprise/v1/cases/00000000-0000-0000-0000-000000000001/intelligence/findings/run", {}, ["auditor", "data_steward"], "investigator"),
]


@pytest.mark.parametrize("method,path,body,denied,allowed", WRITE_CASES)
def test_state_changing_governance_routes_enforce_roles(client, method, path, body, denied, allowed):
    for role in denied:
        r = getattr(client, method)(path, json=body, headers=_h(role))
        assert r.status_code == 403, f"{role} reached {path}: {r.status_code}"
    r = getattr(client, method)(path, json=body, headers=_h(allowed))
    assert r.status_code != 403, f"{allowed} was refused on {path}"


@pytest.mark.parametrize("path", [
    f"{BASE}/money-lock/accounts", f"{BASE}/precautionary-holds", f"{BASE}/safe-accounts/accounts/ACC-1",
    f"{BASE}/customer-kill-switch/accounts/ACC-1", f"{BASE}/sim-binding/accounts/ACC-1",
])
def test_read_routes_allow_auditor_but_not_data_steward_or_nobody(client, path):
    assert client.get(path, headers=_h("auditor")).status_code != 403
    assert client.get(path, headers=_h("data_steward")).status_code == 403


def test_money_lock_ignores_a_client_supplied_actor(client, monkeypatch):
    from toroka_enterprise_api.services.production_governance import ProductionGovernanceService
    seen = {}

    def fake(self, account_id, amount, actor):
        seen["actor"] = actor
        raise RuntimeError("stop")

    monkeypatch.setattr(ProductionGovernanceService, "lock_money_vault", fake)
    client.post(f"{BASE}/money-lock/accounts/ACC-1/lock", json={"amount": "10", "actor": "CEO"}, headers=_h("investigator"))
    assert seen["actor"] == "investigator.user"


def test_waiver_with_unknown_risk_level_is_a_validation_error_not_a_500(client):
    r = client.post(f"{BASE}/scameter/waivers", headers=_h("authoriser"),
                    json={"account_id": "A", "customer_id": "C", "proxy_id": "P", "risk_level": "HIGH", "transfer_amount": "5"})
    assert r.status_code == 422
