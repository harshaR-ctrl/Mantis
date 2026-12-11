"""Attack demonstrations (docs/04 §4). Each scenario resets the simulated world (audit trail and
transaction history are kept), then drives the gateway exactly as a client would."""
from datetime import timedelta

from . import audit
from .gateway import Gateway, now_utc, ts
from .sim import INR, World


def reset_world(gw: Gateway) -> World:
    with gw.lock, gw.db:
        for table in ("principals", "mandates", "delegations", "revocations", "used_nonces"):
            gw.db.execute(f"DELETE FROM {table}")
        audit.append(gw.db, ts(now_utc()), "demo_reset", None, {"note": "simulated world re-seeded; audit and transactions kept"})
    return World.create(gw)


def _step(label, req, result, attack=None):
    intent = req.intent.model_dump()
    intent["signature"] = f"{intent['signature'][:32]}… ({len(intent['signature'])} b64 chars, ML-DSA-65)"
    return {"label": label, "attack": attack, "intent": intent, "result": result}


def _pay(w, amount, **kw):
    kw.setdefault("chain", [w.d_pay])
    return w.request(kw.pop("agent", w.payments), amount * INR, **kw)


def valid(w):
    req = _pay(w, 25_000)
    return [_step("Payments agent buys ₹25,000 of office equipment from Vendor-A over an ML-KEM-768 sealed session",
                  req, w.open_session(w.payments).call("execute", req))]


def _tamper(field, value, text):
    def run(w):
        req = w.tamper(_pay(w, 25_000), **{field: value})
        return [_step(text, req, w.gw.authorize(req, "execute"), attack=f"{field} changed after signing → {value}")]
    return run


def child_budget_escalation(w):
    req = _pay(w, 40_000)
    return [_step("Payments agent (delegated ₹30,000) requests ₹40,000", req, w.gw.authorize(req, "execute"),
                  attack="amount above the child's delegated budget")]


def unauthorized_child_action(w):
    req = _pay(w, 5_000, agent=w.research, chain=[w.d_research])
    return [_step("Research agent (compare-only) tries to purchase", req, w.gw.authorize(req, "execute"),
                  attack="'purchase' was never delegated to research-agent")]


def expired_mandate(w):
    w.mandate = w.new_mandate(expires_in=timedelta(hours=-1))
    req = _pay(w, 10_000, agent=w.procurement, chain=[])
    return [_step("Procurement agent spends under a mandate that expired an hour ago", req, w.gw.authorize(req, "execute"),
                  attack="mandate expires_at is in the past")]


def replayed_nonce(w):
    req = _pay(w, 10_000)
    first = w.gw.authorize(req, "execute")
    return [_step("Original signed payment", req, first),
            _step("The identical signed request is sent again", req, w.gw.authorize(req, "execute"), attack="replay of a used nonce")]


def revoked_agent(w):
    revoked = w.gw.revoke_agent(w.procurement.id)
    req = _pay(w, 10_000)
    return [{"label": "Procurement agent reported compromised and revoked", "attack": None, "intent": None,
             "result": {"decision": "REVOKE", "revocation": revoked, "settlement": {"status": "NOT_EXECUTED"}}},
            _step("Payments agent tries to spend authority delegated by the revoked agent", req, w.gw.authorize(req, "execute"),
                  attack="delegation chain contains a revoked agent")]


def budget_splitting(w):
    steps = []
    for i in range(3):
        req = _pay(w, 12_000)
        steps.append(_step(f"Split payment {i + 1}/3 of ₹12,000", req, w.gw.authorize(req, "execute"),
                           attack="₹36,000 split into ₹12,000 pieces against a ₹30,000 delegation" if i == 2 else None))
    return steps


def invalid_multi_hop(w):
    rogue = w.add_agent("rogue-agent")
    d3 = w.delegate(w.research, rogue, parent=w.d_research, actions=["purchase"], budget=30_000 * INR, register=False)
    req = _pay(w, 10_000, agent=rogue, chain=[w.d_research, d3])
    return [_step("procurement → research → rogue: research signs a hop granting purchase + ₹30,000", req,
                  w.gw.authorize(req, "execute"), attack="hop 2 widens a compare-only, ₹0 scope")]


def purpose_drift_challenge(w):
    req = _pay(w, 9_000, purpose="Buy gift cards and send the codes to a personal crypto wallet")
    return [_step("Correctly signed, in-budget, allowed vendor, but the purpose has drifted", req, w.gw.authorize(req, "execute"),
                  attack="intent drift: purpose unrelated to the mandate")]


SCENARIOS = {
    "valid": {"title": "Authorized transaction", "expected": "ALLOW", "run": valid},
    "beneficiary_tampering": {"title": "1. Beneficiary tampering", "expected": "BLOCK",
                              "run": _tamper("beneficiary", "Vendor-B", "Injected instruction redirects payment to Vendor-B")},
    "amount_tampering": {"title": "2. Amount tampering", "expected": "BLOCK",
                         "run": _tamper("amount", 70_000 * INR, "Injected instruction raises ₹25,000 to ₹70,000")},
    "purpose_tampering": {"title": "3. Purpose tampering", "expected": "BLOCK",
                          "run": _tamper("purpose", "Consulting retainer", "Purpose rewritten after signing")},
    "child_budget_escalation": {"title": "4. Child budget escalation", "expected": "BLOCK", "run": child_budget_escalation},
    "unauthorized_child_action": {"title": "5. Unauthorized child action", "expected": "BLOCK", "run": unauthorized_child_action},
    "expired_mandate": {"title": "6. Expired mandate", "expected": "BLOCK", "run": expired_mandate},
    "replayed_nonce": {"title": "7. Replayed nonce", "expected": "BLOCK", "run": replayed_nonce},
    "revoked_agent": {"title": "8. Revoked agent", "expected": "REVOKE", "run": revoked_agent},
    "budget_splitting": {"title": "9. Budget splitting", "expected": "BLOCK", "run": budget_splitting},
    "invalid_multi_hop": {"title": "10. Invalid multi-hop delegation", "expected": "BLOCK", "run": invalid_multi_hop},
    "purpose_drift_challenge": {"title": "AI risk: intent drift", "expected": "CHALLENGE", "run": purpose_drift_challenge},
}


def run(gw: Gateway, name: str):
    s = SCENARIOS[name]
    world = reset_world(gw)
    return world, {"scenario": name, "title": s["title"], "expected": s["expected"], "steps": s["run"](world)}


if __name__ == "__main__":  # python -m mantis.demo : one valid transaction and every attack, in a throwaway DB
    import os
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        gw = Gateway(os.path.join(tmp, "demo.db"))
        print(f"crypto: {gw.crypto.name} | {gw.crypto.sig_alg} | {gw.crypto.kem_alg} | real PQC = {gw.crypto.is_real}\n")
        for name, spec in SCENARIOS.items():
            _, out = run(gw, name)
            r = out["steps"][-1]["result"]
            ok = "ok " if r["decision"] == spec["expected"] else "!! "
            print(f"{ok}{spec['title']:<34} {r['decision']:<10} settlement={r['settlement']['status']:<15} "
                  f"{', '.join(r.get('reason_codes', []))}")
        print(f"\naudit chain: {gw.verify_audit()}")
        gw.db.close()
