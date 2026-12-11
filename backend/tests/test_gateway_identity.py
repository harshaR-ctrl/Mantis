"""Phase 1a: the gateway's ML-KEM-768 key is signed by its long-lived ML-DSA-65 identity key, and clients pin
that identity, so a man-in-the-middle cannot substitute its own key."""
from datetime import timedelta

import pytest

from mantis import crypto, sim
from mantis.gateway import Gateway, GatewayError, now_utc, ts
from mantis.models import CTX_SESSION, SessionOpen

INR = 100
REFUSE = "The gateway's identity didn't match. Refusing to connect."


@pytest.fixture
def gw(tmp_path):
    return Gateway(str(tmp_path / "t.db"))


@pytest.fixture
def world(gw):
    return sim.World.create(gw)


def _pay(world, amount=1_000):
    return world.request(world.payments, amount * INR, chain=[world.d_pay])


def test_pinned_bundle_opens_a_sealed_session(world):
    assert world.pinned == world.gw.identity_sha3
    assert world.open_session(world.payments).call("execute", _pay(world))["decision"] == "ALLOW"


def test_swapped_kem_key_is_refused(gw, world):
    offer = gw.kem_bundle()
    fake_pk, _ = crypto.get_backend().kem_keygen()
    offer["bundle"] |= {"kem_public_key": crypto.b64e(fake_pk), "key_id": crypto.sha3_256_hex(fake_pk)}
    with pytest.raises(sim.GatewayIdentityError, match=REFUSE):
        sim.verify_gateway_bundle(offer, world.pinned)


def test_bundle_from_another_identity_is_refused(tmp_path, world):
    impostor = Gateway(str(tmp_path / "impostor.db"), key_dir=tmp_path / "impostor-keys")
    assert impostor.identity_sha3 != world.pinned
    with pytest.raises(sim.GatewayIdentityError, match=REFUSE):
        sim.verify_gateway_bundle(impostor.kem_bundle(), world.pinned)


def test_expired_bundle_is_refused(gw, world):
    now = now_utc()
    old = gw.sign_kem_bundle(gw.kem_public_key, created=now - timedelta(days=2), expires=now - timedelta(days=1))
    offer = {"bundle": old.model_dump(), "identity_public_key": crypto.b64e(gw.identity_public_key)}
    with pytest.raises(sim.GatewayIdentityError, match="expired"):
        sim.verify_gateway_bundle(offer, world.pinned)


def test_tampered_bundle_is_refused(gw, world):
    offer = gw.kem_bundle()
    offer["bundle"]["expires_at"] = ts(now_utc() + timedelta(days=365))  # extend its life without re-signing
    with pytest.raises(sim.GatewayIdentityError, match=REFUSE):
        sim.verify_gateway_bundle(offer, world.pinned)


def test_session_must_name_the_current_signed_bundle(gw, world):
    ct, _ = crypto.get_backend().kem_encaps(gw.kem_public_key)
    so = world.payments.signed(SessionOpen, CTX_SESSION, agent_id=world.payments.id, kem_ciphertext=crypto.b64e(ct),
                               gateway_key_id=gw.kem_key_id, bundle_sha3="0" * 64, issued_at=ts(now_utc()))
    with pytest.raises(GatewayError) as e:
        gw.open_session(so)
    assert e.value.code == "SESSION_KEY_MISMATCH"


def test_identity_survives_restart_and_pinned_clients_reconnect(tmp_path, gw, world):
    restarted = Gateway(str(tmp_path / "t.db"))  # same key directory, new ML-KEM key
    assert restarted.identity_sha3 == gw.identity_sha3 and restarted.kem_key_id != gw.kem_key_id
    world.gw = restarted
    assert world.open_session(world.payments).call("execute", _pay(world))["decision"] == "ALLOW"


def test_session_key_depends_on_the_bundle():
    assert crypto.derive_session_key(b"s" * 32, "S-1", "a" * 64) != crypto.derive_session_key(b"s" * 32, "S-1", "b" * 64)
