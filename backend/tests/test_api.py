import pytest
from fastapi.testclient import TestClient

from mantis import crypto, sim
from mantis.api import create_app
from mantis.demo import SCENARIOS
from mantis.models import CTX_SESSION, SessionOpen

INR = 100


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(str(tmp_path / "api.db"))) as c:
        yield c


def _seed_over_http(client):
    """Same world as sim.World, but every object travels over the REST API."""
    human, proc, pay = (sim.Principal.new(*a) for a in [("http-human", "human"), ("http-procurement", "agent"), ("http-payments", "agent")])
    for p in (human, proc, pay):
        assert client.post("/agents/register", json=p.registration().model_dump()).status_code == 201
    w = sim.World(gw=None)
    w.human, w.procurement, w.payments = human, proc, pay
    w.mandate = w.new_mandate(register=False)
    assert client.post("/mandates", json=w.mandate.model_dump()).status_code == 201
    w.d_pay = w.delegate(proc, pay, budget=30_000 * INR, register=False)
    assert client.post("/delegations", json=w.d_pay.model_dump()).status_code == 201
    return w


def test_health_reports_real_pqc(client):
    body = client.get("/health").json()
    assert body["crypto"]["real_pqc"] and body["crypto"]["signature_algorithm"] == "ML-DSA-65"


def test_end_to_end_over_http(client):
    w = _seed_over_http(client)
    req = w.request(w.payments, 25_000 * INR, chain=[w.d_pay]).model_dump()
    preview = client.post("/verify", json=req).json()
    assert preview["decision"] == "ALLOW" and preview["settlement"]["status"] == "NOT_EXECUTED"
    done = client.post("/execute", json=req).json()
    assert done["decision"] == "ALLOW" and done["settlement"]["status"] == "SETTLED"
    tx = client.get(f"/transactions/{req['intent']['transaction_id']}").json()
    assert [a["mode"] for a in tx["attempts"]] == ["verify", "execute"]
    audit = client.get("/audit").json()
    assert audit["chain"]["valid"] and audit["events"][-1]["kind"] == "execute"
    revoked = client.post("/agents/http-procurement/revoke").json()
    assert revoked["contained_delegations"] == [w.d_pay.delegation_id]
    again = w.request(w.payments, 1_000 * INR, chain=[w.d_pay]).model_dump()
    assert client.post("/execute", json=again).json()["decision"] == "REVOKE"


def test_errors_have_clear_status_codes(client):
    w = _seed_over_http(client)
    assert client.post("/agents/register", json=w.human.registration().model_dump()).status_code == 409
    forged = w.payments.registration().model_dump() | {"principal_id": "imposter"}  # proof no longer matches
    assert client.post("/agents/register", json=forged).json()["error"] == "REGISTRATION_PROOF_INVALID"
    widened = w.delegate(w.procurement, w.payments, budget=90_000 * INR, register=False)
    r = client.post("/delegations", json=widened.model_dump())
    assert (r.status_code, r.json()["error"]) == (422, "DELEGATION_SCOPE_WIDENED")
    req = w.request(w.payments, 1_000 * INR, chain=[w.d_pay]).model_dump()
    req["intent"]["amount"] = 1000.5
    assert client.post("/execute", json=req).status_code == 422  # floats are never accepted for money
    assert client.get("/transactions/T-nope").status_code == 404
    assert client.post("/agents/ghost/revoke").status_code == 404


def test_ml_kem_session_over_http(client):
    w = _seed_over_http(client)
    info = client.get("/sessions/kem-public-key").json()
    assert info["algorithm"] == "ML-KEM-768"
    ct, shared = crypto.get_backend().kem_encaps(crypto.b64d(info["public_key"]))
    from mantis.gateway import now_utc, ts
    so = w.payments.signed(SessionOpen, CTX_SESSION, agent_id=w.payments.id, kem_ciphertext=crypto.b64e(ct),
                           gateway_key_id=info["key_id"], issued_at=ts(now_utc()))
    sid = client.post("/sessions", json=so.model_dump()).json()["session_id"]
    key = crypto.derive_session_key(shared, sid)
    req = w.request(w.payments, 5_000 * INR, chain=[w.d_pay])
    nonce, sealed = crypto.aead_encrypt(key, req.model_dump_json().encode(), f"{sid}|execute".encode())
    out = client.post(f"/sessions/{sid}/execute", json={"nonce": crypto.b64e(nonce), "ciphertext": crypto.b64e(sealed)}).json()
    import json
    res = json.loads(crypto.aead_decrypt(key, crypto.b64d(out["nonce"]), crypto.b64d(out["ciphertext"]), f"{sid}|execute|response".encode()))
    assert res["decision"] == "ALLOW"


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_demo_scenarios_produce_expected_decision_and_never_settle_attacks(client, name):
    out = client.post(f"/demo/scenarios/{name}").json()
    final = out["steps"][-1]["result"]
    assert final["decision"] == SCENARIOS[name]["expected"], out
    if final["decision"] != "ALLOW":
        assert final["settlement"]["status"] != "SETTLED"
    assert client.get("/audit").json()["chain"]["valid"]


def test_demo_challenge_can_be_approved_by_the_simulated_human(client):
    out = client.post("/demo/scenarios/purpose_drift_challenge").json()
    tid = out["steps"][-1]["result"]["transaction_id"]
    assert client.post(f"/demo/review/{tid}", json={"approve": True}).json()["settlement"]["status"] == "SETTLED"
