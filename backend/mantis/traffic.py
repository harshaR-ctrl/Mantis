"""Live traffic for the dashboard: a weighted, seedable mix of everyday payments, attacks and suspicious requests.

Each story runs in a fresh simulated world (its own owner, assistants and ML-DSA-65 keys), so a story's verdict never
depends on what ran before it. `python -m mantis.client simulate` drives this against a running gateway.
"""
import random

from .sim import INR, World

PURPOSES = ["Purchase approved office equipment", "Purchase approved office equipment for the new hires",
            "Office equipment purchase - 4 monitors", "Purchase approved office equipment: 10 ergonomic chairs"]
DRIFT = ["Buy gift cards and send the codes to a personal crypto wallet", "Transfer money to my personal account",
         "Wire funds to an offshore account"]
AMOUNTS = (1_500, 2_500, 4_000, 6_000, 8_000, 12_000, 15_000)  # rupees: ordinary daytime purchases


def _req(w, rng, amount=None, **kw):
    kw.setdefault("purpose", rng.choice(PURPOSES))
    return w.request(w.payments, (amount or rng.choice(AMOUNTS)) * INR, chain=[w.d_pay], **kw)


def normal(w, rng):
    return w.open_session(w.payments).call("execute", _req(w, rng))  # sealed over ML-KEM-768


def tamper_payee(w, rng):
    return w.gw.authorize(w.tamper(_req(w, rng), beneficiary="Vendor-B"), "execute")


def tamper_amount(w, rng):
    req = _req(w, rng)
    return w.gw.authorize(w.tamper(req, amount=req.intent.amount * 5), "execute")


def wrong_payee(w, rng):
    return w.gw.authorize(_req(w, rng, beneficiary="Vendor-B"), "execute")


def over_budget(w, rng):
    return w.gw.authorize(_req(w, rng, amount=rng.choice((35_000, 40_000, 45_000))), "execute")


def research_buy(w, rng):
    req = w.request(w.research, rng.choice(AMOUNTS) * INR, chain=[w.d_research], purpose=rng.choice(PURPOSES))
    return w.gw.authorize(req, "execute")


def replay(w, rng):
    req = _req(w, rng)
    w.gw.authorize(req, "execute")
    return w.gw.authorize(req, "execute")  # the identical signed request, again


def revoked(w, rng):
    w.gw.revoke(w.revocation(target_agent=w.procurement))  # owner-signed
    return w.gw.authorize(_req(w, rng), "execute")


def purpose_drift(w, rng):
    return w.gw.authorize(_req(w, rng, amount=rng.choice((3_000, 6_000, 9_000)), purpose=rng.choice(DRIFT)), "execute")


def burst(w, rng):
    for _ in range(2):
        w.gw.authorize(_req(w, rng, amount=3_000), "execute")
    return w.gw.authorize(_req(w, rng, amount=3_000), "execute")  # third in a row


STORIES = {
    "normal": {"title": "Everyday purchase", "expected": {"ALLOW"}, "weight": 55, "run": normal},
    "purpose_drift": {"title": "Strange reason (on hold)", "expected": {"CHALLENGE"}, "weight": 7, "run": purpose_drift},
    "burst": {"title": "Three payments in a row", "expected": {"CHALLENGE"}, "weight": 5, "run": burst},
    "tamper_payee": {"title": "Hacker changes the shop", "expected": {"BLOCK"}, "weight": 6, "run": tamper_payee},
    "tamper_amount": {"title": "Hacker changes the amount", "expected": {"BLOCK"}, "weight": 6, "run": tamper_amount},
    "wrong_payee": {"title": "Shop not allowed", "expected": {"BLOCK"}, "weight": 5, "run": wrong_payee},
    "over_budget": {"title": "Too much money", "expected": {"BLOCK"}, "weight": 5, "run": over_budget},
    "research_buy": {"title": "Research assistant tries to buy", "expected": {"BLOCK"}, "weight": 4, "run": research_buy},
    "replay": {"title": "Same request sent twice", "expected": {"BLOCK"}, "weight": 4, "run": replay},
    "revoked": {"title": "Owner blocked the assistant", "expected": {"REVOKE"}, "weight": 3, "run": revoked},
}


def pick(rng: random.Random) -> str:
    names = list(STORIES)
    return rng.choices(names, weights=[STORIES[n]["weight"] for n in names])[0]


def run_story(gw, name, rng: random.Random, tag="sim", world=None):
    """Run one story on `gw` (in-process Gateway or client.HttpGateway) and return the final result. With `world`,
    its people are reused under a freshly signed mandate; otherwise a whole new world is created."""
    return STORIES[name]["run"](world.renew() if world else World.create(gw, tag), rng)
