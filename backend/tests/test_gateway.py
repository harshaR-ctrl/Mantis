"""Acceptance criteria from docs/04_execution_pipeline.md, run against real ML-DSA-65 / ML-KEM-768."""
import json
from datetime import timedelta

import pytest

from mantis import sim
from mantis.gateway import Gateway, GatewayError

INR = 100  # amounts are integer paise


@pytest.fixture
def gw(tmp_path):
    return Gateway(str(tmp_path / "t.db"))


@pytest.fixture
def world(gw):
    return sim.World.create(gw)


def pay(world, amount=25_000 * INR, **kw):
    kw.setdefault("agent", world.payments)
    kw.setdefault("chain", [world.d_pay])
    return world.request(amount=amount, **kw)


def test_valid_transaction_allows_and_settles(gw, world):
    res = gw.authorize(pay(world), mode="execute")
    assert res["decision"] == "ALLOW", res
    assert set(res["checks"].values()) == {"PASS"}
    assert res["settlement"]["status"] == "SETTLED"
    assert res["crypto"]["signature_algorithm"] == "ML-DSA-65" and res["crypto"]["real_pqc"]


def test_verify_previews_without_settling_or_consuming_nonce(gw, world):
    req = pay(world)
    assert gw.authorize(req, mode="verify")["settlement"]["status"] == "NOT_EXECUTED"
    assert gw.authorize(req, mode="execute")["decision"] == "ALLOW"


@pytest.mark.parametrize("field,value", [("beneficiary", "Vendor-B"), ("amount", 70_000 * INR), ("purpose", "Transfer funds to offshore account")])
def test_tampered_signed_intent_field_blocks(gw, world, field, value):
    res = gw.authorize(world.tamper(pay(world), **{field: value}), mode="execute")
    assert res["decision"] == "BLOCK"
    assert res["checks"]["intent_signature"] == "FAIL" and res["checks"]["policy"] == "NOT_RUN"
    assert res["reason_codes"] == ["INTENT_SIGNATURE_INVALID"]
    assert res["settlement"]["status"] == "NOT_EXECUTED"


def test_tampered_mandate_budget_blocks(gw, world):
    req = pay(world)
    req = req.model_copy(update={"mandate": req.mandate.model_copy(update={"max_budget": 10**9})})
    res = gw.authorize(req, mode="execute")
    assert (res["decision"], res["reason_codes"]) == ("BLOCK", ["MANDATE_SIGNATURE_INVALID"])


def test_child_amount_above_delegated_budget_blocks(gw, world):
    res = gw.authorize(pay(world, amount=40_000 * INR), mode="execute")  # D1 allows 30k, mandate 50k
    assert res["decision"] == "BLOCK" and "AMOUNT_EXCEEDS_DELEGATED_BUDGET" in res["reason_codes"]


def test_child_unauthorized_action_blocks(gw, world):
    res = gw.authorize(pay(world, amount=5_000 * INR, agent=world.research, chain=[world.d_research]), mode="execute")
    assert res["decision"] == "BLOCK" and "ACTION_NOT_PERMITTED" in res["reason_codes"]


def test_widened_multi_hop_delegation_blocks(gw, world):
    rogue = world.add_agent("rogue-agent")
    # research (compare-only, budget 0) signs a hop granting purchase + 30k: widening
    d3 = world.delegate(world.research, rogue, parent=world.d_research, actions=["purchase"], budget=30_000 * INR, register=False)
    res = gw.authorize(pay(world, amount=10_000 * INR, agent=rogue, chain=[world.d_research, d3]), mode="execute")
    assert res["decision"] == "BLOCK" and res["checks"]["delegation_chain"] == "FAIL"
    assert "DELEGATION_SCOPE_WIDENED" in res["reason_codes"]


def test_chain_with_missing_link_blocks(gw, world):
    sub = world.add_agent("sub-agent")
    d3 = world.delegate(world.payments, sub, parent=world.d_pay, budget=10_000 * INR)
    res = gw.authorize(pay(world, amount=1_000 * INR, agent=sub, chain=[d3]), mode="execute")  # skips D1
    assert res["decision"] == "BLOCK" and "CHAIN_LINK_INVALID" in res["reason_codes"]
    assert gw.authorize(pay(world, amount=1_000 * INR, agent=sub, chain=[world.d_pay, d3]), mode="execute")["decision"] == "ALLOW"


def test_creating_a_widened_delegation_is_rejected(gw, world):
    with pytest.raises(GatewayError, match="DELEGATION_SCOPE_WIDENED"):
        world.delegate(world.procurement, world.research, budget=60_000 * INR)  # mandate is 50k


def test_expired_mandate_blocks(gw, world):
    world.mandate = world.new_mandate(expires_in=timedelta(hours=-1))
    res = gw.authorize(pay(world, agent=world.procurement, chain=[]), mode="execute")
    assert res["decision"] == "BLOCK" and "MANDATE_EXPIRED" in res["reason_codes"]


def test_replayed_nonce_blocks(gw, world):
    req = pay(world)
    assert gw.authorize(req, mode="execute")["decision"] == "ALLOW"
    res = gw.authorize(req, mode="execute")
    assert res["decision"] == "BLOCK" and "NONCE_REPLAYED" in res["reason_codes"]
    assert res["settlement"]["status"] == "NOT_EXECUTED"


def test_intent_cites_the_scope_payee_and_action_it_relies_on(gw, world):
    a = pay(world).intent.authority
    assert (a.scope_id, a.beneficiary_index, a.action) == (world.d_pay.delegation_id, 0, "purchase")
    wrong = [{"scope_id": world.mandate.mandate_id}, {"beneficiary_index": 3}, {"action": "compare"}]
    for change in wrong:
        res = gw.authorize(pay(world, authority=a.model_copy(update=change)), mode="execute")
        assert res["decision"] == "BLOCK" and "AUTHORITY_CITATION_MISMATCH" in res["reason_codes"]
        assert res["checks"]["intent_signature"] == "PASS"  # signed honestly; the citation itself is wrong


def test_payee_not_on_the_owners_signed_list_is_always_rejected(gw, world):
    a = pay(world).intent.authority  # cites Vendor-A's slot...
    for req in (pay(world, beneficiary="Vendor-B"), pay(world, beneficiary="Vendor-B", authority=a)):  # ...or none
        res = gw.authorize(req, mode="execute")
        assert res["decision"] == "BLOCK" and res["reason_codes"][0] == "BENEFICIARY_NOT_PERMITTED"


def test_budget_splitting_is_blocked_by_cumulative_budget(gw, world):
    decisions = [gw.authorize(pay(world, amount=12_000 * INR), mode="execute") for _ in range(3)]
    assert decisions[0]["decision"] == "ALLOW"
    assert decisions[2]["decision"] == "BLOCK"
    assert "DELEGATION_CUMULATIVE_BUDGET_EXCEEDED" in decisions[2]["reason_codes"]  # 36k > D1's 30k


def test_high_risk_valid_request_challenges_and_waits_for_signed_review(gw, world):
    req = pay(world, amount=9_000 * INR, purpose="Buy gift cards and send codes to a personal crypto wallet")
    res = gw.authorize(req, mode="execute")
    assert res["decision"] == "CHALLENGE" and "PURPOSE_DRIFT" in res["risk"]["reasons"]
    assert res["settlement"]["status"] == "PENDING_REVIEW"
    tid = req.intent.transaction_id
    with pytest.raises(GatewayError, match="REVIEW_SIGNATURE_INVALID"):
        gw.review(world.review(tid, approve=True, signer=world.procurement))  # an agent cannot self-approve
    assert gw.review(world.review(tid, approve=True))["settlement"]["status"] == "SETTLED"
    with pytest.raises(GatewayError, match="NOT_PENDING_REVIEW"):
        gw.review(world.review(tid, approve=True))


class _AlwaysSafe:
    threshold = 60

    def assess(self, **_):
        return {"score": 0, "reasons": [], "signals": {}}


def test_low_ai_risk_never_rescues_a_failed_hard_check(gw, world):
    gw.risk = _AlwaysSafe()
    res = gw.authorize(pay(world, amount=40_000 * INR), mode="execute")
    assert res["decision"] == "BLOCK"


def test_ai_disabled_keeps_crypto_and_policy_protection(tmp_path):
    gw = Gateway(str(tmp_path / "noai.db"), ai_enabled=False)
    world = sim.World.create(gw)
    assert gw.authorize(world.tamper(pay(world), amount=1), mode="execute")["decision"] == "BLOCK"
    assert gw.authorize(pay(world, amount=40_000 * INR), mode="execute")["decision"] == "BLOCK"
    res = gw.authorize(pay(world), mode="execute")
    assert res["decision"] == "ALLOW" and res["checks"]["ai_risk"] == "DISABLED"


def test_unknown_agent_blocks(gw, world):
    stranger = sim.Principal.new("stranger", "agent")  # never registered
    res = gw.authorize(pay(world, agent=stranger, chain=[]), mode="execute")
    assert (res["decision"], res["reason_codes"]) == ("BLOCK", ["AGENT_UNKNOWN"])


def test_every_outcome_is_hash_linked_and_tampering_is_detected(gw, world):
    gw.authorize(pay(world, amount=10_000 * INR), mode="execute")
    gw.authorize(world.tamper(pay(world), amount=1), mode="execute")
    gw.authorize(pay(world, amount=10_000 * INR), mode="verify")
    events = gw.audit_events()
    decisions = [e for e in events if e["kind"] in ("execute", "verify")]
    assert [json.loads(e["body"])["decision"] for e in decisions] == ["ALLOW", "BLOCK", "ALLOW"]
    assert all(e["prev_hash"] == p["hash"] for p, e in zip(events, events[1:]))
    assert gw.verify_audit()["valid"]
    blocked = decisions[1]
    body = json.loads(blocked["body"])
    body["decision"] = "ALLOW"  # someone rewrites history in the database file
    gw.db.execute("UPDATE audit_events SET body=? WHERE seq=?", (json.dumps(body), blocked["seq"]))
    assert gw.verify_audit() == {"valid": False, "broken_at": blocked["seq"], "count": len(events)}


def test_ml_kem_session_carries_sealed_request(gw, world):
    session = world.open_session(world.payments)
    res = session.call("execute", pay(world))
    assert res["decision"] == "ALLOW" and res["channel"]["kem"] == "ML-KEM-768"
    with pytest.raises(GatewayError, match="SESSION_AGENT_MISMATCH"):
        session.call("execute", pay(world, agent=world.procurement, chain=[]))
    with pytest.raises(GatewayError, match="SESSION_DECRYPT_FAILED"):
        session.call("execute", pay(world), tamper_ciphertext=True)


def test_every_result_carries_a_post_quantum_proof_trace(gw, world):
    res = gw.authorize(pay(world), mode="execute")
    trace = res["crypto_trace"]
    assert [t["object"] for t in trace] == ["mandate", f"delegation {world.d_pay.delegation_id}", "intent"]
    intent = trace[-1]
    assert intent["valid"] and intent["algorithm"] == "ML-DSA-65" and intent["context"] == "MANTIS/v1/intent"
    assert (intent["signature_bytes"], intent["public_key_bytes"]) == (3309, 1952) and intent["signer"] == world.payments.id
    assert intent["message_bytes"] > 0 and len(intent["message_sha3"]) == 64 and intent["verify_us"] >= 0
    assert res["audit"]["prev_hash"] != res["audit"]["hash"] and len(res["audit"]["hash"]) == 64

    bad = gw.authorize(world.tamper(pay(world), amount=1), mode="execute")
    assert bad["crypto_trace"][-1]["valid"] is False
    ops = gw.crypto_ops()
    assert ops["ml_dsa_verify_ok"] >= 6 and ops["ml_dsa_verify_fail"] == 1


def test_sealed_session_reports_its_ml_kem_handshake(gw, world):
    res = world.open_session(world.payments).call("execute", pay(world))
    ch = res["channel"]
    assert (ch["kem"], ch["kem_ciphertext_bytes"], ch["kdf"], ch["aead"]) == ("ML-KEM-768", 1088, "HKDF-SHA3-256", "AES-256-GCM")
    assert ch["request_ciphertext_bytes"] > 1000
    ops = gw.crypto_ops()
    assert ops["ml_kem_decaps"] == 1 and ops["aes_gcm_open"] == 1 and ops["aes_gcm_seal"] == 1
