"""Simulated client side: a human and agents, each holding its own ML-DSA-65 secret key.
Secret keys never enter the gateway; the gateway only sees public keys and signatures."""
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta

from . import crypto
from .gateway import Gateway, bundle_sha3, now_utc, parse_ts, ts
from .models import (CTX_DELEGATION, CTX_GATEWAY_KEM, CTX_INTENT, CTX_MANDATE, CTX_REGISTER, CTX_REVIEW, CTX_REVOCATION,
                     CTX_SESSION, AgentRegistration, AuthorizationRequest, Authority, Delegation, GatewayKemBundle, Mandate,
                     Review, Revocation, SealedMessage, SessionOpen, TransactionIntent)

INR = 100
PURPOSE = "Purchase approved office equipment"


@dataclass
class Principal:
    """Holds an ML-DSA-65 key and an Ed25519 key, and always signs with both (hybrid); a gateway in `pq` mode
    simply doesn't require the Ed25519 half."""
    id: str
    kind: str
    public_key: bytes
    secret_key: bytes
    ed_public_key: bytes | None = None
    ed_secret_key: bytes | None = None

    @classmethod
    def new(cls, pid, kind):
        pk, sk = crypto.get_backend().sig_keygen()
        return cls(pid, kind, pk, sk, *crypto.ed25519_keygen())

    def sign(self, payload: dict, ctx: bytes) -> str:
        return crypto.b64e(crypto.get_backend().sign(self.secret_key, crypto.canonical_bytes(payload), ctx))

    def sign_ed(self, payload: dict, ctx: bytes):
        return crypto.b64e(crypto.ed25519_sign(self.ed_secret_key, crypto.canonical_bytes(payload), ctx)) if self.ed_secret_key else None

    def signed(self, model_cls, ctx, **fields):
        return model_cls(**fields, signature=self.sign(fields, ctx), signature_ed25519=self.sign_ed(fields, ctx))

    def registration(self):
        body = {"principal_id": self.id, "kind": self.kind, "public_key": crypto.b64e(self.public_key),
                "public_key_ed25519": crypto.b64e(self.ed_public_key) if self.ed_public_key else None}
        return AgentRegistration(**body, proof=self.sign(body, CTX_REGISTER), proof_ed25519=self.sign_ed(body, CTX_REGISTER))


def sign_review(human, transaction_id, approve, signer=None):
    """The mandate owner's ML-DSA-signed decision on a CHALLENGE (`signer` lets tests forge one)."""
    return (signer or human).signed(Review, CTX_REVIEW, transaction_id=transaction_id, reviewer_id=human.id,
                                    approve=approve, reviewed_at=ts(now_utc()))


def _id(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


REFUSE = "The gateway's identity didn't match. Refusing to connect."


class GatewayIdentityError(Exception):
    """The gateway's signed ML-KEM key bundle failed a check: never open a session to it."""


def verify_gateway_bundle(offer: dict, pinned_sha3: str) -> GatewayKemBundle:
    """Check the bundle a gateway offers against the identity fingerprint this client pinned. Raises on any doubt."""
    def refuse(why):
        raise GatewayIdentityError(f"{REFUSE} ({why})")
    try:
        bundle = GatewayKemBundle(**offer["bundle"])
        identity_pk = crypto.b64d(offer["identity_public_key"])
        kem_pk = crypto.b64d(bundle.kem_public_key)
    except Exception:
        refuse("malformed key bundle")
    if not pinned_sha3:
        refuse("no pinned gateway fingerprint; run setup again")
    if crypto.sha3_256_hex(identity_pk) != pinned_sha3 or bundle.identity_key_sha3 != pinned_sha3:
        refuse("identity key is not the one this client pinned")
    sig = crypto.b64d(bundle.signature)
    if not crypto.get_backend().verify(identity_pk, crypto.canonical_bytes(bundle.model_dump(mode="json")), sig, CTX_GATEWAY_KEM):
        refuse("key bundle signature does not match")
    if crypto.sha3_256_hex(kem_pk) != bundle.key_id:
        refuse("key id does not match the ML-KEM key")
    if parse_ts(bundle.expires_at) <= now_utc():
        refuse("key bundle expired")
    return bundle


class ClientSession:
    """Agent side of an ML-KEM-768 session: verify the gateway's signed key against the pinned identity,
    encapsulate to it, sign the ciphertext, then send AES-256-GCM sealed requests."""

    def __init__(self, gw: Gateway, agent: Principal, pinned_sha3: str):
        self.gw = gw
        bundle = verify_gateway_bundle(gw.kem_bundle(), pinned_sha3)
        bsha = bundle_sha3(bundle)
        ct, shared = crypto.get_backend().kem_encaps(crypto.b64d(bundle.kem_public_key))
        opened = gw.open_session(agent.signed(SessionOpen, CTX_SESSION, agent_id=agent.id, kem_ciphertext=crypto.b64e(ct),
                                              gateway_key_id=bundle.key_id, bundle_sha3=bsha, issued_at=ts(now_utc())))
        self.session_id = opened["session_id"]
        self.key = crypto.derive_session_key(shared, self.session_id, bsha)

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

    def __init__(self, gw: Gateway, suffix="", pinned=None):
        self.gw, self.suffix, self.pinned = gw, suffix, pinned

    @classmethod
    def create(cls, gw: Gateway, tag="sim"):
        """`tag` marks who drives this world (ui, cli, ...); ids get a unique suffix so worlds never collide."""
        # Trust on first use: pin the identity of the gateway this world is created on.
        w = cls(gw, f".{tag}-{secrets.token_hex(2)}", pinned=gw.kem_bundle()["identity_key_sha3"])
        w.human = w.add_principal("human-001", "human")
        w.procurement = w.add_agent("procurement-agent")
        w.payments = w.add_agent("payments-agent")
        w.research = w.add_agent("research-agent")
        return w.renew()

    def renew(self):
        """A fresh signed mandate and delegations for the same people. Budgets, repeat-payment checks and revocations
        are all per mandate, so a renewed world starts clean without new identities (3 signatures instead of 7)."""
        self.mandate = self.new_mandate()
        self.d_pay = self.delegate(self.procurement, self.payments, actions=["purchase"], budget=30_000 * INR)
        self.d_research = self.delegate(self.procurement, self.research, actions=["compare"], budget=0)
        return self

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
                expires_in=timedelta(minutes=10), authority=None):
        scope = chain[-1] if chain else self.mandate
        if authority is None:  # cite the clause this payment relies on
            payees = scope.allowed_beneficiaries
            authority = Authority(scope_id=scope.delegation_id if chain else scope.mandate_id, action=action,
                                  beneficiary_index=payees.index(beneficiary) if beneficiary in payees else None)
        intent = agent.signed(TransactionIntent, CTX_INTENT, transaction_id=_id("T"), mandate_id=self.mandate.mandate_id,
                              agent_id=agent.id, action=action, amount=amount, beneficiary=beneficiary, purpose=purpose,
                              nonce=secrets.token_urlsafe(18), expires_at=ts(now_utc() + expires_in),
                              delegation_chain=[d.delegation_id for d in chain], authority=authority.model_dump())
        return AuthorizationRequest(intent=intent, mandate=self.mandate, delegations=list(chain))

    @staticmethod
    def tamper(req, **fields):
        """Change signed intent fields after signing, as an injected instruction would."""
        return req.model_copy(update={"intent": req.intent.model_copy(update=fields)})

    def review(self, transaction_id, approve, signer=None):
        return sign_review(self.human, transaction_id, approve, signer)

    def revocation(self, target_agent=None, target_delegation=None, issuer=None, reason="Reported compromised",
                   expires_in=timedelta(minutes=10), signer=None):
        """A signed revocation under the current mandate (`signer` lets tests forge one)."""
        issuer, now = issuer or self.human, now_utc()
        return (signer or issuer).signed(
            Revocation, CTX_REVOCATION, revocation_id=_id("R"), mandate_id=self.mandate.mandate_id, issuer_id=issuer.id,
            target_agent_id=target_agent.id if target_agent else None,
            target_delegation_id=target_delegation.delegation_id if target_delegation else None,
            reason=reason, nonce=secrets.token_urlsafe(18), issued_at=ts(now), expires_at=ts(now + expires_in))

    def to_dict(self):
        """Wallet form for the terminal simulator. Contains SECRET KEYS: demo use only."""
        b64 = lambda v: crypto.b64e(v) if v else None  # noqa: E731
        keys = {r: {"id": p.id, "kind": p.kind, "pk": b64(p.public_key), "sk": b64(p.secret_key),
                    "ed_pk": b64(p.ed_public_key), "ed_sk": b64(p.ed_secret_key)}
                for r in self.ROLES for p in [getattr(self, r)]}
        return {"principals": keys, "mandate": self.mandate.model_dump(), "d_pay": self.d_pay.model_dump(),
                "d_research": self.d_research.model_dump(), "gateway_identity_sha3": self.pinned}

    @classmethod
    def from_dict(cls, gw, data):
        w = cls(gw, pinned=data.get("gateway_identity_sha3"))
        for role, k in data["principals"].items():
            ed = [crypto.b64d(k[f]) if k.get(f) else None for f in ("ed_pk", "ed_sk")]
            setattr(w, role, Principal(k["id"], k["kind"], crypto.b64d(k["pk"]), crypto.b64d(k["sk"]), *ed))
        w.mandate = Mandate(**data["mandate"])
        w.d_pay, w.d_research = Delegation(**data["d_pay"]), Delegation(**data["d_research"])
        return w

    def open_session(self, agent):
        return ClientSession(self.gw, agent, self.pinned)
