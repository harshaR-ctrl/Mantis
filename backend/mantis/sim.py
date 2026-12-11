"""Simulated client side: a human and agents, each holding its own ML-DSA-65 secret key.
Secret keys never enter the gateway; the gateway only sees public keys and signatures."""
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta

from . import crypto
from .gateway import Gateway, now_utc, ts
from .models import (CTX_DELEGATION, CTX_INTENT, CTX_MANDATE, CTX_REGISTER, CTX_REVIEW, CTX_SESSION,
                     AgentRegistration, AuthorizationRequest, Delegation, Mandate, Review, SealedMessage, SessionOpen,
                     TransactionIntent)

INR = 100
PURPOSE = "Purchase approved office equipment"


@dataclass
class Principal:
    id: str
    kind: str
    public_key: bytes
    secret_key: bytes

    @classmethod
    def new(cls, pid, kind):
        pk, sk = crypto.get_backend().sig_keygen()
        return cls(pid, kind, pk, sk)

    def sign(self, payload: dict, ctx: bytes) -> str:
        return crypto.b64e(crypto.get_backend().sign(self.secret_key, crypto.canonical_bytes(payload), ctx))

    def signed(self, model_cls, ctx, **fields):
        return model_cls(**fields, signature=self.sign(fields, ctx))

    def registration(self):
        body = {"principal_id": self.id, "kind": self.kind, "public_key": crypto.b64e(self.public_key)}
        return AgentRegistration(**body, proof=self.sign(body, CTX_REGISTER))


def sign_review(human, transaction_id, approve, signer=None):
    """The mandate owner's ML-DSA-signed decision on a CHALLENGE (`signer` lets tests forge one)."""
    return (signer or human).signed(Review, CTX_REVIEW, transaction_id=transaction_id, reviewer_id=human.id,
                                    approve=approve, reviewed_at=ts(now_utc()))


def _id(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


class ClientSession:
    """Agent side of an ML-KEM-768 session: encapsulate to the gateway key, sign the ciphertext,
    then send AES-256-GCM sealed requests."""

    def __init__(self, gw: Gateway, agent: Principal):
        self.gw = gw
        ct, shared = crypto.get_backend().kem_encaps(gw.kem_public_key)
        opened = gw.open_session(agent.signed(SessionOpen, CTX_SESSION, agent_id=agent.id, kem_ciphertext=crypto.b64e(ct),
                                              gateway_key_id=gw.kem_key_id, issued_at=ts(now_utc())))
        self.session_id = opened["session_id"]
        self.key = crypto.derive_session_key(shared, self.session_id)

    def call(self, mode, req: AuthorizationRequest, tamper_ciphertext=False):
        nonce, ct = crypto.aead_encrypt(self.key, req.model_dump_json().encode(), f"{self.session_id}|{mode}".encode())
        if tamper_ciphertext:
            ct = bytes([ct[0] ^ 1]) + ct[1:]
        sealed = self.gw.sealed_call(self.session_id, mode, SealedMessage(nonce=crypto.b64e(nonce), ciphertext=crypto.b64e(ct)))
        plain = crypto.aead_decrypt(self.key, crypto.b64d(sealed["nonce"]), crypto.b64d(sealed["ciphertext"]),
                                    f"{self.session_id}|{mode}|response".encode())
        return json.loads(plain)


class World:
    """Deterministic demo dataset: human-001 grants a ₹50,000 office-equipment mandate for Vendor-A to the
    procurement agent, which delegates purchase (₹30,000) to the payments agent and compare-only to research."""

    ROLES = ("human", "procurement", "payments", "research")

    def __init__(self, gw: Gateway, suffix=""):
        self.gw, self.suffix = gw, suffix

    @classmethod
    def create(cls, gw: Gateway, tag="sim"):
        """`tag` marks who drives this world (ui, cli, ...); ids get a unique suffix so worlds never collide."""
        w = cls(gw, f".{tag}-{secrets.token_hex(2)}")
        w.human = w.add_principal("human-001", "human")
        w.procurement = w.add_agent("procurement-agent")
        w.payments = w.add_agent("payments-agent")
        w.research = w.add_agent("research-agent")
        w.mandate = w.new_mandate()
        w.d_pay = w.delegate(w.procurement, w.payments, actions=["purchase"], budget=30_000 * INR)
        w.d_research = w.delegate(w.procurement, w.research, actions=["compare"], budget=0)
        return w

    def add_principal(self, pid, kind):
        p = Principal.new(pid + self.suffix, kind)
        self.gw.register_principal(p.registration())
        return p

    def add_agent(self, pid):
        return self.add_principal(pid, "agent")

    def new_mandate(self, expires_in=timedelta(days=1), register=True):
        m = self.human.signed(Mandate, CTX_MANDATE, mandate_id=_id("M"), owner_id=self.human.id,
                              grantee_agent_id=self.procurement.id, purpose=PURPOSE, max_budget=50_000 * INR,
                              allowed_beneficiaries=["Vendor-A"], allowed_actions=["compare", "purchase"],
                              expires_at=ts(now_utc() + expires_in))
        if register:
            self.gw.create_mandate(m)
        return m

    def delegate(self, parent_agent, child_agent, parent=None, actions=("purchase",), beneficiaries=("Vendor-A",),
                 budget=0, expires_in=timedelta(hours=12), register=True):
        d = parent_agent.signed(Delegation, CTX_DELEGATION, delegation_id=_id("D"), mandate_id=self.mandate.mandate_id,
                                parent_delegation_id=parent.delegation_id if parent else None,
                                parent_agent_id=parent_agent.id, child_agent_id=child_agent.id,
                                allowed_beneficiaries=list(beneficiaries), allowed_actions=list(actions),
                                max_budget=budget, expires_at=ts(now_utc() + expires_in))
        if register:
            self.gw.create_delegation(d)
        return d

    def request(self, agent, amount, chain=(), beneficiary="Vendor-A", purpose=PURPOSE, action="purchase",
                expires_in=timedelta(minutes=10)):
        intent = agent.signed(TransactionIntent, CTX_INTENT, transaction_id=_id("T"), mandate_id=self.mandate.mandate_id,
                              agent_id=agent.id, action=action, amount=amount, beneficiary=beneficiary, purpose=purpose,
                              nonce=secrets.token_urlsafe(18), expires_at=ts(now_utc() + expires_in),
                              delegation_chain=[d.delegation_id for d in chain])
        return AuthorizationRequest(intent=intent, mandate=self.mandate, delegations=list(chain))

    @staticmethod
    def tamper(req, **fields):
        """Change signed intent fields after signing, as an injected instruction would."""
        return req.model_copy(update={"intent": req.intent.model_copy(update=fields)})

    def review(self, transaction_id, approve, signer=None):
        return sign_review(self.human, transaction_id, approve, signer)

    def to_dict(self):
        """Wallet form for the terminal simulator. Contains SECRET KEYS: demo use only."""
        keys = {r: {"id": p.id, "kind": p.kind, "pk": crypto.b64e(p.public_key), "sk": crypto.b64e(p.secret_key)}
                for r in self.ROLES for p in [getattr(self, r)]}
        return {"principals": keys, "mandate": self.mandate.model_dump(), "d_pay": self.d_pay.model_dump(),
                "d_research": self.d_research.model_dump()}

    @classmethod
    def from_dict(cls, gw, data):
        w = cls(gw)
        for role, k in data["principals"].items():
            setattr(w, role, Principal(k["id"], k["kind"], crypto.b64d(k["pk"]), crypto.b64d(k["sk"])))
        w.mandate = Mandate(**data["mandate"])
        w.d_pay, w.d_research = Delegation(**data["d_pay"]), Delegation(**data["d_research"])
        return w

    def open_session(self, agent):
        return ClientSession(self.gw, agent)
