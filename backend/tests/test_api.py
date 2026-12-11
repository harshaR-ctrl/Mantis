import pytest

from mantis import crypto, sim
from mantis.demo import SCENARIOS
from mantis.models import CTX_SESSION, SessionOpen

INR = 100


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
    revoked = client.post("/revocations", json=w.revocation(target_agent=w.procurement).model_dump()).json()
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
    unsigned = w.revocation(target_agent=w.procurement).model_dump() | {"signature": "AAAA"}
    r = client.post("/revocations", json=unsigned)
    assert (r.status_code, r.json()["error"]) == (401, "REVOCATION_SIGNATURE_INVALID")
    assert client.post("/agents/http-procurement/revoke").status_code in (404, 405)  # unsigned route is gone


def test_ml_kem_session_over_http(client):
    w = _seed_over_http(client)
    info = client.get("/sessions/kem-public-key").json()
    assert info["algorithm"] == "ML-KEM-768"
    pinned = crypto.sha3_256_hex(crypto.b64d(info["identity_public_key"]))
    bundle = sim.verify_gateway_bundle(info, pinned)
    ct, shared = crypto.get_backend().kem_encaps(crypto.b64d(bundle.kem_public_key))
    from mantis.gateway import now_utc, ts
    bsha = sim.bundle_sha3(bundle)
    so = w.payments.signed(SessionOpen, CTX_SESSION, agent_id=w.payments.id, kem_ciphertext=crypto.b64e(ct),
                           gateway_key_id=bundle.key_id, bundle_sha3=bsha, issued_at=ts(now_utc()))
    sid = client.post("/sessions", json=so.model_dump()).json()["session_id"]
    key = crypto.derive_session_key(shared, sid, bsha)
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


GIFT_CARDS = "Buy gift cards and send the codes to a personal crypto wallet"


def test_activity_reports_changes_only_when_the_audit_trail_grows(client):
    first = client.get("/activity").json()
    assert first["changed"] and first["chain"]["valid"]
    assert client.get(f"/activity?since={first['seq']}").json() == {"seq": first["seq"], "changed": False}
    client.post("/demo/scenarios/valid")
    after = client.get(f"/activity?since={first['seq']}").json()
    ev = next(e for e in after["events"] if e["kind"] == "execute")
    assert ev["body"]["decision"] == "ALLOW" and ev["body"]["channel"] == "ML-KEM-768 + AES-256-GCM"
    assert after["stats"]["decisions"]["ALLOW"] >= 1 and after["stats"]["settled_amount"] == 25_000 * INR
    assert after["stats"]["pending_review"] == 0
    assert {"minute", "decision", "count"} <= set(after["stats"]["timeline"][0]) and after["stats"]["timeline"][-1]["decision"] == "ALLOW"
    view = client.get(f"/mandates/{ev['body']['mandate_id']}/view").json()
    assert {p["id"].split(".")[0] for p in view["principals"]} == {"human-001", "procurement-agent", "payments-agent", "research-agent"}
    assert len(view["delegations"]) == 2


def test_dashboard_cannot_approve_for_a_human_whose_key_it_does_not_hold(client):
    w = _seed_over_http(client)
    req = w.request(w.payments, 9_000 * INR, chain=[w.d_pay], purpose=GIFT_CARDS)
    assert client.post("/execute", json=req.model_dump()).json()["decision"] == "CHALLENGE"
    r = client.post(f"/demo/review/{req.intent.transaction_id}", json={"approve": True})
    assert (r.status_code, r.json()["error"]) == (409, "OWNER_KEY_NOT_HELD_BY_DASHBOARD")


def test_crypto_showcase_endpoints(client):
    info = client.get("/crypto/info").json()
    assert (info["signature"]["algorithm"], info["signature"]["standard"], info["signature"]["public_key_bytes"]) == ("ML-DSA-65", "FIPS 204", 1952)
    assert (info["kem"]["algorithm"], info["kem"]["standard"], info["kem"]["ciphertext_bytes"]) == ("ML-KEM-768", "FIPS 203", 1088)
    rows = {r["name"]: r for r in client.get("/crypto/benchmark").json()["rows"]}
    assert set(rows) == {"ML-DSA-65", "Ed25519", "ML-KEM-768", "X25519"}
    assert rows["ML-DSA-65"]["quantum_safe"] and not rows["Ed25519"]["quantum_safe"]
    assert rows["Ed25519"]["output_bytes"] == 64 and rows["ML-DSA-65"]["output_bytes"] == 3309
    pg = client.post("/crypto/playground", json={"message": "pay 25000 to Vendor-A"}).json()
    assert pg["signature"]["verified"] is True and pg["signature"]["tampered_verified"] is False
    assert pg["signature"]["signature_bytes"] == 3309 and pg["kem"]["shared_secrets_match"] is True
    assert client.post("/crypto/playground", json={"message": "x" * 1001}).status_code == 422
    assert client.get("/activity").json()["stats"]["crypto_ops"]["ml_dsa_verify_ok"] >= 1


def test_playground_payments_cover_accepted_rejected_and_hold(client):
    world = client.post("/demo/world").json()
    assert set(world["agents"]) == {"procurement", "payments", "research"}

    def pay(**kw):
        body = {"agent": "payments", "amount": 10_000, "beneficiary": "Vendor-A",
                "purpose": "Purchase approved office equipment"} | kw
        return client.post("/demo/pay", json=body).json()

    ok = pay()
    assert ok["decision"] == "ALLOW" and ok["settlement"]["status"] == "SETTLED"
    assert client.post("/demo/replay").json()["reason_codes"][0] == "NONCE_REPLAYED"
    tampered = pay(amount=5_000, tamper="payee")
    assert tampered["reason_codes"] == ["INTENT_SIGNATURE_INVALID"] and tampered["intent"]["beneficiary"] != "Vendor-A"
    assert pay(amount=5_000, tamper="amount")["reason_codes"] == ["INTENT_SIGNATURE_INVALID"]
    assert "BENEFICIARY_NOT_PERMITTED" in pay(amount=5_000, beneficiary="Vendor-B")["reason_codes"]
    assert "ACTION_NOT_PERMITTED" in pay(agent="research", amount=1_000)["reason_codes"]
    assert pay(amount=1_000, mode="verify")["settlement"]["status"] == "NOT_EXECUTED"

    held = pay(amount=9_000, purpose="Buy gift cards and send the codes to a personal crypto wallet")
    assert held["decision"] == "CHALLENGE" and held["settlement"]["status"] == "PENDING_REVIEW"
    approved = client.post(f"/demo/review/{held['transaction_id']}", json={"approve": True}).json()
    assert approved["settlement"]["status"] == "SETTLED"

    assert client.post("/demo/revoke", json={"target": "procurement"}).status_code == 200
    assert pay(amount=1_000)["decision"] == "REVOKE"
    assert client.post("/demo/pay", json={"agent": "payments", "amount": -5, "beneficiary": "Vendor-A", "purpose": "x"}).status_code == 422
