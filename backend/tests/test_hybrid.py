"""Phase 2: hybrid signatures. Every signed object carries ML-DSA-65 AND Ed25519 over the same canonical bytes and
context; in hybrid mode both must verify, and a signature that is present must always verify."""
import sqlite3

import pytest

from mantis import crypto, sim
from mantis.gateway import Gateway, GatewayError
from mantis.models import CTX_INTENT, CTX_MANDATE

INR = 100


@pytest.fixture
def hybrid(tmp_path):
    return Gateway(str(tmp_path / "h.db"), signature_mode="hybrid")


@pytest.fixture
def world(hybrid):
    return sim.World.create(hybrid)


def _pay(world, **kw):
    return world.request(world.payments, 1_000 * INR, chain=[world.d_pay], **kw)


def _with_intent(req, **fields):
    return req.model_copy(update={"intent": req.intent.model_copy(update=fields)})


def test_ed25519_signature_is_context_separated():
    pk, sk = crypto.ed25519_keygen()
    sig = crypto.ed25519_sign(sk, b"bytes", CTX_INTENT)
    assert crypto.ed25519_verify(pk, b"bytes", sig, CTX_INTENT)
    assert not crypto.ed25519_verify(pk, b"bytes", sig, CTX_MANDATE)
    assert not crypto.ed25519_verify(pk, b"bytez", sig, CTX_INTENT)


def test_both_valid_passes_and_both_are_traced(hybrid, world):
    res = hybrid.authorize(_pay(world), "execute")
    assert res["decision"] == "ALLOW" and res["crypto"]["signature_mode"] == "hybrid"
    assert all(t["valid"] and t["ml_dsa_valid"] and t["ed25519_valid"] for t in res["crypto_trace"])


def test_invalid_ed25519_fails_even_with_valid_ml_dsa(hybrid, world):
    other = _pay(world).intent.signature_ed25519  # a real Ed25519 signature, but over different bytes
    res = hybrid.authorize(_with_intent(_pay(world), signature_ed25519=other), "execute")
    assert res["decision"] == "BLOCK" and res["reason_codes"] == ["INTENT_SIGNATURE_INVALID"]
    t = res["crypto_trace"][-1]
    assert t["ml_dsa_valid"] and not t["ed25519_valid"]


def test_invalid_ml_dsa_fails_even_with_valid_ed25519(hybrid, world):
    other = _pay(world).intent.signature
    res = hybrid.authorize(_with_intent(_pay(world), signature=other), "execute")
    assert res["decision"] == "BLOCK" and res["reason_codes"] == ["INTENT_SIGNATURE_INVALID"]
    t = res["crypto_trace"][-1]
    assert not t["ml_dsa_valid"] and t["ed25519_valid"]


def test_missing_ed25519_fails_in_hybrid_mode_only(tmp_path, hybrid, world):
    res = hybrid.authorize(_with_intent(_pay(world), signature_ed25519=None), "execute")
    assert res["decision"] == "BLOCK" and res["reason_codes"] == ["INTENT_SIGNATURE_INVALID"]
    pq = Gateway(str(tmp_path / "pq.db"))  # post-quantum only: Ed25519 is optional there
    w = sim.World.create(pq)
    assert pq.authorize(_with_intent(_pay(w), signature_ed25519=None), "execute")["decision"] == "ALLOW"


def test_a_present_but_wrong_ed25519_signature_fails_in_pq_mode_too(tmp_path):
    pq = Gateway(str(tmp_path / "pq.db"))
    w = sim.World.create(pq)
    other = _pay(w).intent.signature_ed25519
    assert pq.authorize(_with_intent(_pay(w), signature_ed25519=other), "execute")["decision"] == "BLOCK"


def test_hybrid_gateway_refuses_a_registration_without_an_ed25519_key(hybrid):
    p = sim.Principal.new("pq-only-agent", "agent")
    p.ed_public_key = p.ed_secret_key = None
    with pytest.raises(GatewayError) as e:
        hybrid.register_principal(p.registration())
    assert e.value.code == "REGISTRATION_PROOF_INVALID"


def test_version_2_database_is_upgraded_in_place(tmp_path):
    path = str(tmp_path / "old.db")
    Gateway(path).db.close()
    raw = sqlite3.connect(path)
    raw.execute("ALTER TABLE principals DROP COLUMN public_key_ed25519")
    raw.execute("UPDATE meta SET value='2' WHERE key='schema_version'")
    raw.commit()
    raw.close()
    gw = Gateway(path, signature_mode="hybrid")
    w = sim.World.create(gw)
    assert gw.authorize(_pay(w), "execute")["decision"] == "ALLOW"
