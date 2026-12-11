"""Pydantic schemas. Signed objects carry an ML-DSA-65 signature (base64) over
crypto.canonical_bytes(model.model_dump(mode="json")), which excludes `signature`."""
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

Id = Annotated[str, Field(pattern=r"^[A-Za-z0-9._:-]{1,64}$")]
# One timestamp form so signer and verifier produce identical bytes: UTC, second precision.
Timestamp = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")]
Paise = Annotated[StrictInt, Field(ge=0, le=10**13)]  # integer minor units, never floats
Action = Literal["compare", "purchase"]
Text = Annotated[str, Field(min_length=1, max_length=300)]
Sig = Annotated[str, Field(min_length=1, max_length=8000)]
EdSig = Annotated[str, Field(min_length=1, max_length=200)]  # Ed25519 key or signature, base64

# ML-DSA context strings: a signature for one object type is never valid for another.
CTX_MANDATE = b"MANTIS/v1/mandate"
CTX_DELEGATION = b"MANTIS/v1/delegation"
CTX_INTENT = b"MANTIS/v1/intent"
CTX_REVIEW = b"MANTIS/v1/review"
CTX_REGISTER = b"MANTIS/v1/register"
CTX_SESSION = b"MANTIS/v1/session"
CTX_GATEWAY_KEM = b"MANTIS/v1/gateway-kem"
CTX_REVOCATION = b"MANTIS/v1/revocation"
CTX_MODEL = b"MANTIS/v1/model"
CTX_TREE_HEAD = b"MANTIS/v1/tree-head"
CONTEXTS = (CTX_MANDATE, CTX_DELEGATION, CTX_INTENT, CTX_REVIEW, CTX_REGISTER, CTX_SESSION, CTX_GATEWAY_KEM,
            CTX_REVOCATION, CTX_MODEL, CTX_TREE_HEAD)
Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Nonce = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{16,128}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Mandate(Strict):
    mandate_id: Id
    owner_id: Id  # the human who signs
    grantee_agent_id: Id  # root agent the human grants authority to
    purpose: Text
    max_budget: Paise
    allowed_beneficiaries: Annotated[list[Id], Field(min_length=1, max_length=50)]
    allowed_actions: Annotated[list[Action], Field(min_length=1)]
    expires_at: Timestamp
    signature: Sig
    signature_ed25519: EdSig | None = None  # hybrid mode: Ed25519 over the same bytes and context


class Delegation(Strict):
    delegation_id: Id
    mandate_id: Id
    parent_delegation_id: Id | None
    parent_agent_id: Id  # signer
    child_agent_id: Id
    allowed_beneficiaries: Annotated[list[Id], Field(min_length=1, max_length=50)]
    allowed_actions: Annotated[list[Action], Field(min_length=1)]
    max_budget: Paise
    expires_at: Timestamp
    signature: Sig
    signature_ed25519: EdSig | None = None  # hybrid mode: Ed25519 over the same bytes and context


class Authority(Strict):
    """The clause an intent relies on: the scope it draws budget from (the mandate, or the last delegation in its
    chain), the payee's position in that scope's signed list, and the action. Signed as part of the intent."""
    scope_id: Id
    beneficiary_index: Annotated[StrictInt, Field(ge=0, le=49)] | None
    action: Action


class TransactionIntent(Strict):
    transaction_id: Id
    mandate_id: Id
    agent_id: Id  # signer
    action: Action
    amount: Annotated[StrictInt, Field(gt=0, le=10**13)]
    beneficiary: Id
    purpose: Text
    nonce: Nonce
    expires_at: Timestamp
    delegation_chain: Annotated[list[Id], Field(max_length=8)]
    authority: Authority
    signature: Sig
    signature_ed25519: EdSig | None = None  # hybrid mode: Ed25519 over the same bytes and context


class AuthorizationRequest(Strict):
    intent: TransactionIntent
    mandate: Mandate
    delegations: Annotated[list[Delegation], Field(max_length=8)] = []


class AgentRegistration(Strict):
    principal_id: Id
    kind: Literal["human", "agent"]
    public_key: Sig  # base64 ML-DSA-65 public key
    public_key_ed25519: EdSig | None = None  # hybrid mode: the classical key, signed into the proof too
    proof: Sig  # signature over the other fields: proves possession of the secret key
    proof_ed25519: EdSig | None = None


class Review(Strict):
    transaction_id: Id
    reviewer_id: Id
    approve: StrictBool
    reviewed_at: Timestamp
    signature: Sig
    signature_ed25519: EdSig | None = None  # hybrid mode: Ed25519 over the same bytes and context


class GatewayKemBundle(Strict):
    """The gateway's current ML-KEM-768 public key, signed by its long-lived ML-DSA-65 identity key."""
    key_id: Hex64  # SHA3-256 of kem_public_key
    kem_algorithm: Annotated[str, Field(max_length=32)]
    kem_public_key: Sig
    identity_key_sha3: Hex64  # fingerprint of the signing identity key, which clients pin
    created_at: Timestamp
    expires_at: Timestamp
    signature: Sig


class TreeHead(Strict):
    """The gateway's signed commitment to the first `tree_size` audit records (Merkle root, SHA3-256)."""
    tree_size: Annotated[StrictInt, Field(ge=0)]
    root_hash: Hex64
    timestamp: Timestamp
    identity_key_sha3: Hex64
    signature: Sig


class Revocation(Strict):
    """Signed by the mandate's owner, or by an agent over delegations downstream of its own. Exactly one target."""
    revocation_id: Id
    mandate_id: Id
    issuer_id: Id
    target_agent_id: Id | None
    target_delegation_id: Id | None
    reason: Text
    nonce: Nonce
    issued_at: Timestamp
    expires_at: Timestamp
    signature: Sig
    signature_ed25519: EdSig | None = None  # hybrid mode: Ed25519 over the same bytes and context


class SessionOpen(Strict):
    agent_id: Id
    kem_ciphertext: Sig  # ML-KEM-768 encapsulation to the gateway's public key
    gateway_key_id: Hex64
    bundle_sha3: Hex64  # the signed key bundle the agent verified; also bound into the session key
    issued_at: Timestamp
    signature: Sig  # agent's ML-DSA-65 signature: authenticates the key exchange
    signature_ed25519: EdSig | None = None


class SealedMessage(Strict):
    nonce: Annotated[str, Field(max_length=64)]
    ciphertext: Annotated[str, Field(max_length=200_000)]
