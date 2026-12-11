"""Loophole fixes: registered authority only, bounded intent lifetime, demo endpoints local-only, request limits,
security headers."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from mantis import sim
from mantis.api import create_app
from mantis.gateway import Gateway
from mantis.models import CTX_DELEGATION, Delegation

INR = 100


@pytest.fixture
def gw(tmp_path):
    return Gateway(str(tmp_path / "t.db"))


@pytest.fixture
def world(gw):
    return sim.World.create(gw)


def _blocked(gw, req, code):
    res = gw.authorize(req, "execute")
    assert res["decision"] == "BLOCK" and code in res["reason_codes"], res["reason_codes"]
    assert res["settlement"]["status"] == "NOT_EXECUTED"


def test_intent_cannot_be_presigned_far_into_the_future(gw, world):
    req = world.request(world.payments, 1_000 * INR, chain=[world.d_pay], expires_in=timedelta(days=30))
    _blocked(gw, req, "INTENT_EXPIRY_TOO_FAR")


def test_unregistered_delegation_is_rejected_even_if_validly_signed(gw, world):
    hidden = world.delegate(world.procurement, world.payments, budget=20_000 * INR, register=False)
    _blocked(gw, world.request(world.payments, 1_000 * INR, chain=[hidden]), "DELEGATION_NOT_REGISTERED")


def test_a_resigned_copy_of_a_registered_delegation_is_rejected(gw, world):
    fields = world.d_pay.model_dump(exclude={"signature", "signature_ed25519"}) | {"max_budget": 29_000 * INR}
    twin = world.procurement.signed(Delegation, CTX_DELEGATION, **fields)  # same id, different (narrower) body
    _blocked(gw, world.request(world.payments, 1_000 * INR, chain=[twin]), "DELEGATION_NOT_REGISTERED")


def test_unregistered_mandate_is_rejected(gw, world):
    world.mandate = world.new_mandate(register=False)
    _blocked(gw, world.request(world.procurement, 1_000 * INR), "MANDATE_NOT_REGISTERED")


@pytest.fixture
def make_client(tmp_path, monkeypatch):
    clients = []

    def make(env=None, remote=None):
        for k, v in (env or {}).items():
            monkeypatch.setenv(k, v)
        kw = {"client": (remote, 50000)} if remote else {}
        c = TestClient(create_app(str(tmp_path / f"a{len(clients)}.db")), **kw).__enter__()
        clients.append(c)
        return c
    yield make
    for c in clients:
        c.__exit__(None, None, None)


def test_demo_endpoints_are_local_only(make_client):
    remote = make_client(remote="203.0.113.7")
    r = remote.post("/demo/pay", json={"agent": "payments", "amount": 1000, "beneficiary": "Vendor-A", "purpose": "x"})
    assert (r.status_code, r.json()["error"]) == (403, "DEMO_LOCAL_ONLY")
    assert remote.get("/health").status_code == 200  # the real API stays open


def test_demo_endpoints_can_be_switched_off(make_client):
    c = make_client(env={"MANTIS_DEMO": "0"})
    assert c.post("/demo/world").json()["error"] == "DEMO_DISABLED"


def test_oversized_request_bodies_are_refused(make_client):
    c = make_client()
    r = c.post("/verify", content=b"x" * 600_000, headers={"content-type": "application/json"})
    assert (r.status_code, r.json()["error"]) == (413, "REQUEST_TOO_LARGE")


def test_requests_are_rate_limited_per_client(make_client):
    c = make_client(env={"MANTIS_RATE_LIMIT": "5"})
    codes = [c.get("/health").status_code for _ in range(12)]
    assert codes[:5] == [200] * 5 and 429 in codes


def test_security_headers_are_set(make_client):
    h = make_client().get("/health").headers
    assert h["x-content-type-options"] == "nosniff" and "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["referrer-policy"] == "no-referrer"
