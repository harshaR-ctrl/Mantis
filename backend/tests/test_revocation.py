"""Phase 1b: revocation is a signed object. Only the mandate's owner, or an agent over its own downstream
delegations, may revoke; the effect is limited to that mandate."""
from datetime import timedelta

import pytest

from mantis import sim
from mantis.gateway import Gateway, GatewayError

INR = 100


@pytest.fixture
def gw(tmp_path):
    return Gateway(str(tmp_path / "t.db"))


@pytest.fixture
def world(gw):
    return sim.World.create(gw)


def _pay(world, agent=None, chain=None):
    agent = agent or world.payments
    return world.request(agent, 1_000 * INR, chain=[world.d_pay] if chain is None else chain)


def _refused(gw, rev):
    with pytest.raises(GatewayError) as e:
        gw.revoke(rev)
    return e.value.code, e.value.status


def test_owner_revokes_agent_and_downstream_is_contained(gw, world):
    out = gw.revoke(world.revocation(target_agent=world.procurement))
    assert set(out["contained_delegations"]) == {world.d_pay.delegation_id, world.d_research.delegation_id}
    for req in (_pay(world), _pay(world, agent=world.procurement, chain=[])):
        res = gw.authorize(req, mode="execute")
        assert res["decision"] == "REVOKE" and res["settlement"]["status"] == "NOT_EXECUTED"
    event = gw.audit_events()[-3]  # revoke, then the two refused payments
    assert event["kind"] == "revoke" and world.human.id in event["body"]


def test_agent_may_revoke_its_own_downstream_delegation(gw, world):
    out = gw.revoke(world.revocation(target_delegation=world.d_pay, issuer=world.procurement))
    assert out["contained_delegations"] == [world.d_pay.delegation_id]
    res = gw.authorize(_pay(world), mode="execute")  # a revoked delegation (not agent) blocks, as before
    assert res["decision"] == "BLOCK" and res["reason_codes"] == ["DELEGATION_REVOKED"]


def test_unsigned_revocation_is_rejected(gw, world):
    rev = world.revocation(target_agent=world.procurement).model_copy(update={"signature": "AAAA"})
    assert _refused(gw, rev) == ("REVOCATION_SIGNATURE_INVALID", 401)


def test_strangers_cannot_revoke(gw, world):
    stranger = world.add_principal("stranger", "human")
    assert _refused(gw, world.revocation(target_agent=world.procurement, issuer=stranger)) == ("REVOCATION_NOT_AUTHORIZED", 403)
    forged = world.revocation(target_agent=world.procurement, signer=stranger)  # claims to be the owner
    assert _refused(gw, forged) == ("REVOCATION_SIGNATURE_INVALID", 401)


def test_child_agent_cannot_revoke_its_parent(gw, world):
    rev = world.revocation(target_agent=world.procurement, issuer=world.payments)
    assert _refused(gw, rev) == ("REVOCATION_NOT_AUTHORIZED", 403)
    assert gw.authorize(_pay(world), mode="execute")["decision"] == "ALLOW"


def test_replayed_revocation_is_rejected(gw, world):
    rev = world.revocation(target_agent=world.payments)
    gw.revoke(rev)
    assert _refused(gw, rev) == ("REVOCATION_REPLAYED", 409)


def test_expired_revocation_is_rejected(gw, world):
    rev = world.revocation(target_agent=world.payments, expires_in=timedelta(minutes=-1))
    assert _refused(gw, rev) == ("REVOCATION_EXPIRED", 401)


def test_revocation_only_applies_inside_the_owners_mandate(gw, world):
    first = world.mandate
    second = world.new_mandate()  # same owner and grantee, separate mandate
    world.mandate = first
    gw.revoke(world.revocation(target_agent=world.procurement))
    world.mandate = second
    assert gw.authorize(_pay(world, agent=world.procurement, chain=[]), mode="execute")["decision"] == "ALLOW"
