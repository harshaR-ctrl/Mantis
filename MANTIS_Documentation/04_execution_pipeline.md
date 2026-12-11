# MANTIS — Transaction Execution Pipeline

## 1. Pipeline overview

Every transaction follows the same ordered authorization path. The system must fail closed: if a required cryptographic or deterministic policy check fails, settlement is not permitted.

```mermaid
flowchart TD
    S[Receive transaction request] --> V[Validate request schema]
    V --> C[Canonicalize signed objects]
    C --> I[Verify agent identity and status]
    I --> M[Verify human mandate signature]
    M --> D[Verify every delegation signature and scope]
    D --> T[Verify transaction-intent ML-DSA signature]
    T --> P[Run deterministic policy checks]
    P --> R[Run AI risk analysis]
    R --> Q{Decision engine}
    Q -->|Hard check failed| B[BLOCK]
    Q -->|Agent compromised / revoked| X[REVOKE and contain]
    Q -->|Hard checks pass, risk elevated| H[CHALLENGE for human review]
    Q -->|All checks pass, risk acceptable| A[ALLOW]
    A --> SET[Simulated settlement]
    B --> AUD[Append audit event]
    X --> AUD
    H --> AUD
    SET --> AUD
```

## 2. Detailed stages

### Stage 1 — Receive and validate
- Receive the transaction intent and its supporting mandate, identity, and delegation references.
- Validate required fields and data types using Pydantic.
- Reject malformed or incomplete requests before expensive processing.

### Stage 2 — Canonicalize
- Serialize each signed object using one deterministic canonicalization format.
- Ensure the signer and verifier use exactly the same bytes.
- Define handling for Unicode, number formats, field ordering, and timestamps.
- Never verify a signature over an ad hoc JSON string whose serialization can vary.

### Stage 3 — Verify identity
- Resolve the agent in the identity registry.
- Confirm that the identity exists and is active.
- Check revocation and expiry status.
- Confirm that the presented public key belongs to the registered identity.

### Stage 4 — Verify mandate
- Verify the human mandate's ML-DSA-65 signature.
- Confirm the mandate is active and unexpired.
- Load its purpose, budget, beneficiary restrictions, and allowed actions.

### Stage 5 — Verify delegation chain
- Verify every delegation signature from the root authority to the requesting agent.
- Confirm each parent-child relationship is valid.
- Confirm each child scope is a subset of its parent's scope:
  - Budget cannot increase.
  - Allowed vendors cannot expand.
  - Allowed actions cannot expand.
  - Expiry cannot extend beyond the parent.
- Reject missing, reordered, invalid, or revoked links.

### Stage 6 — Verify transaction intent
- Verify the ML-DSA-65 signature over the complete transaction intent.
- Bind at least amount, beneficiary, purpose, nonce, expiry, agent identity, and chain reference.
- Any change to a signed field must cause verification to fail.

### Stage 7 — Apply deterministic policy
- Check mandate and delegation expiry.
- Check nonce uniqueness to prevent replay.
- Check agent and delegation revocation.
- Check beneficiary/vendor permission.
- Check allowed action and purpose.
- Check transaction amount and cumulative budget.
- Detect repeated small transactions that collectively exceed the permitted budget.
- Record each check as pass/fail with a reason.

### Stage 8 — Run AI risk analysis
- Extract transaction features for Isolation Forest.
- Compare transaction purpose with mandate purpose using TF-IDF or sentence-transformers.
- Evaluate signals such as unusual amount, unusual frequency, beneficiary deviation, and purpose mismatch.
- Return a risk score and reason codes.
- Do not use AI to waive a failed signature or hard policy rule.

### Stage 9 — Decide
Apply the following precedence:

1. Compromised or revoked agent requiring containment → **REVOKE**.
2. Invalid signature, invalid chain, replay, expiry, scope, vendor, action, or budget failure → **BLOCK**.
3. All hard checks pass but risk is above the review threshold → **CHALLENGE**.
4. All hard checks pass and risk is acceptable → **ALLOW**.

The exact numeric risk threshold should be configurable and documented; it is not specified in the idea document.

### Stage 10 — Settle and audit
- Only ALLOW may call the simulated settlement service.
- CHALLENGE waits for human review; it does not settle automatically.
- BLOCK and REVOKE never settle.
- Append an audit event for every outcome, including the reason codes and check results.
- Link each event to the previous event using SHA3-256.

## 3. Suggested verification response

```json
{
  "transaction_id": "T-001",
  "decision": "BLOCK",
  "checks": {
    "identity": "PASS",
    "mandate_signature": "PASS",
    "delegation_chain": "PASS",
    "intent_signature": "FAIL",
    "policy": "NOT_RUN",
    "ai_risk": "NOT_REQUIRED"
  },
  "reason_codes": ["INTENT_SIGNATURE_INVALID"],
  "settlement": {
    "status": "NOT_EXECUTED"
  },
  "audit_event_id": "AUD-001"
}
```

## 4. Attack scenarios for demonstration

1. Change beneficiary after signing.
2. Increase amount after signing.
3. Change purpose after signing.
4. Child agent requests a larger budget than its parent.
5. Child agent attempts an action not delegated to it.
6. Use an expired mandate.
7. Replay a previously accepted nonce.
8. Use a revoked agent identity.
9. Split a large payment into smaller transactions.
10. Create a multi-hop delegation chain with an invalid link.

For each scenario, show the attempted transaction, the failed check, the decision, the reason code, and proof that simulated settlement did not occur.

## 5. Minimum acceptance criteria

- Valid authorized transaction → ALLOW and simulated settlement.
- Modified signed amount or beneficiary → BLOCK.
- Invalid or widened delegation → BLOCK.
- Replayed nonce → BLOCK.
- Revoked agent → REVOKE and child-delegation containment.
- High-risk but otherwise valid request → CHALLENGE.
- Every outcome → hash-linked audit event.
- AI disabled → cryptographic and deterministic policy protections still work.
