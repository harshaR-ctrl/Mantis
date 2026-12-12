"""Property-based tests (Hypothesis): invariants that must hold for every input, not just the examples we picked."""
import functools
import json
import random
import tempfile
from datetime import timedelta

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mantis import crypto, merkle, sim
from mantis.gateway import Gateway, GatewayError, scope_violations
from mantis.models import CTX_INTENT

INR = 100
SLOW = settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.too_slow])
PAYEES = ["Vendor-A", "Vendor-B", "Vendor-C", "Vendor-D"]


@functools.lru_cache(maxsize=1)
def _gateway():
    """One gateway for all examples (each example still gets its own fresh world), AI off so only rules decide."""
    return Gateway(tempfile.mkdtemp() + "/props.db", ai_enabled=False)


# ---------- scope only narrows ----------
scopes = st.fixed_dictionaries({
    "budget": st.integers(0, 60_000),
    "payees": st.lists(st.sampled_from(PAYEES), min_size=1, max_size=4, unique=True),
    "actions": st.lists(st.sampled_from(["compare", "purchase"]), min_size=1, max_size=2, unique=True),
    "hours": st.integers(1, 48),
})


@SLOW
@given(child=scopes)
def test_a_delegation_is_accepted_exactly_when_it_does_not_widen_its_parent(child):
    gw = _gateway()
    w = sim.World.create(gw)  # mandate: Rs 50,000, Vendor-A, compare+purchase, 24 h
    d = w.delegate(w.procurement, w.payments, actions=child["actions"], beneficiaries=child["payees"],
                   budget=child["budget"] * INR, expires_in=timedelta(hours=child["hours"]), register=False)
    widened = scope_violations(w.mandate, d)
    try:
        gw.create_delegation(d)
        accepted, code = True, None
    except GatewayError as e:
        accepted, code = False, e.code
    assert accepted == (not widened)
    assert accepted or code == "DELEGATION_SCOPE_WIDENED"


@SLOW
@given(budget=st.integers(1, 30_000), extra=st.integers(1, 30_000))
def test_no_hop_can_grant_more_budget_than_its_parent_had(budget, extra):
    gw = _gateway()
    w = sim.World.create(gw)
    parent = w.delegate(w.procurement, w.payments, budget=budget * INR)
    rogue = w.delegate(w.payments, w.research, parent=parent, budget=(budget + extra) * INR, register=False)
    assert gw.authorize(w.request(w.research, 1 * INR, chain=[parent, rogue]), "execute")["decision"] == "BLOCK"


# ---------- canonical encoding and signatures ----------
json_values = st.recursive(
    st.none() | st.booleans() | st.integers(-10**12, 10**12) | st.text(max_size=20),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=8), children, max_size=4),
    max_leaves=12)


@settings(max_examples=200, deadline=None)
@given(obj=st.dictionaries(st.text(max_size=8), json_values, max_size=6), seed=st.integers())
def test_canonical_bytes_ignore_key_order_and_whitespace(obj, seed):
    items = list(obj.items())
    random.Random(seed).shuffle(items)
    reordered = json.loads(json.dumps(dict(items), indent=3))  # different order and whitespace, same meaning
    assert crypto.canonical_bytes(reordered) == crypto.canonical_bytes(obj)


@functools.lru_cache(maxsize=1)
def _signed_intent():
    w = sim.World.create(_gateway())
    it = w.request(w.payments, 5_000 * INR, chain=[w.d_pay]).intent
    return (w.payments.public_key, w.payments.ed_public_key, crypto.canonical_bytes(it.model_dump(mode="json")),
            crypto.b64d(it.signature), crypto.b64d(it.signature_ed25519))


@settings(max_examples=150, deadline=None)
@given(data=st.data())
def test_changing_any_single_byte_of_a_signed_intent_breaks_both_signatures(data):
    pk, ed_pk, msg, sig, ed_sig = _signed_intent()
    i = data.draw(st.integers(0, len(msg) - 1))
    tampered = msg[:i] + bytes([msg[i] ^ data.draw(st.integers(1, 255))]) + msg[i + 1:]
    assert crypto.get_backend().verify(pk, msg, sig, CTX_INTENT)
    assert not crypto.get_backend().verify(pk, tampered, sig, CTX_INTENT)
    assert not crypto.ed25519_verify(ed_pk, tampered, ed_sig, CTX_INTENT)


# ---------- cumulative budgets ----------
@SLOW
@given(amounts=st.lists(st.integers(1, 20_000), min_size=1, max_size=8))
def test_no_sequence_of_payments_can_exceed_the_delegated_budget(amounts):
    gw = _gateway()
    w = sim.World.create(gw)  # payments may spend Rs 30,000 of the mandate's Rs 50,000
    settled = sum(r for r in amounts
                  if gw.authorize(w.request(w.payments, r * INR, chain=[w.d_pay]), "execute")["settlement"]["status"] == "SETTLED")
    assert settled <= 30_000
    assert settled > 0  # the first payment (at most Rs 20,000) always fits


# ---------- Merkle proofs ----------
@settings(max_examples=150, deadline=None)
@given(n=st.integers(1, 200), data=st.data())
def test_merkle_proofs_hold_for_any_size_and_fail_for_any_changed_leaf(n, data):
    leaves = [merkle.leaf_hash(f"rec-{i}".encode()) for i in range(n)]
    root = merkle.root(leaves)
    i = data.draw(st.integers(0, n - 1))
    proof = merkle.inclusion_proof(i, leaves)
    assert merkle.verify_inclusion(leaves[i], i, n, proof, root)
    assert not merkle.verify_inclusion(merkle.leaf_hash(b"changed"), i, n, proof, root)
    m = data.draw(st.integers(1, n))
    assert merkle.verify_consistency(m, n, merkle.root(leaves[:m]), root, merkle.consistency_proof(m, leaves))
    if m < n:
        j = data.draw(st.integers(0, m - 1))
        rewritten = leaves[:j] + [merkle.leaf_hash(b"rewritten")] + leaves[j + 1:]
        assert not merkle.verify_consistency(m, n, merkle.root(leaves[:m]), merkle.root(rewritten),
                                             merkle.consistency_proof(m, rewritten))
