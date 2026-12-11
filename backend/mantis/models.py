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

# ML-DSA context strings: a signature for one object type is never valid for another.
CTX_MANDATE = b"MANTIS/v1/mandate"
CTX_DELEGATION = b"MANTIS/v1/delegation"
CTX_INTENT = b"MANTIS/v1/intent"
CTX_REVIEW = b"MANTIS/v1/review"
CTX_REGISTER = b"MANTIS/v1/register"
CTX_SESSION = b"MANTIS/v1/session"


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


class TransactionIntent(Strict):
    transaction_id: Id
    mandate_id: Id
    agent_id: Id  # signer
    action: Action
    amount: Annotated[StrictInt, Field(gt=0, le=10**13)]
    beneficiary: Id
    purpose: Text
    nonce: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{16,128}$")]
    expires_at: Timestamp
    delegation_chain: Annotated[list[Id], Field(max_length=8)]
    signature: Sig


class AuthorizationRequest(Strict):
    intent: TransactionIntent
    mandate: Mandate
    delegations: Annotated[list[Delegation], Field(max_length=8)] = []


class AgentRegistration(Strict):
    principal_id: Id
    kind: Literal["human", "agent"]
    public_key: Sig  # base64 ML-DSA-65 public key
    proof: Sig  # signature over the other fields: proves possession of the secret key


class Review(Strict):
    transaction_id: Id
    reviewer_id: Id
    approve: StrictBool
    reviewed_at: Timestamp
    signature: Sig


class SessionOpen(Strict):
    agent_id: Id
    kem_ciphertext: Sig  # ML-KEM-768 encapsulation to the gateway's public key
    gateway_key_id: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    issued_at: Timestamp
    signature: Sig  # agent's ML-DSA-65 signature: authenticates the key exchange


class SealedMessage(Strict):
    nonce: Annotated[str, Field(max_length=64)]
    ciphertext: Annotated[str, Field(max_length=200_000)]
