# MANTIS — End-to-End Workflow

## 1. Purpose

MANTIS protects agent-driven financial activity from unauthorized changes in purpose, beneficiary, amount, delegation scope, or agent identity. It verifies the **whole authority chain**, not merely whether the calling agent has valid credentials.

## 2. Main actors

- **Human / mandate owner:** Defines the permitted purpose, budget, vendor, actions, and expiry.
- **Procurement agent:** Performs the delegated procurement task within its assigned authority.
- **Research agent:** May compare vendors but cannot initiate payment.
- **MANTIS execution gateway:** Verifies cryptographic proofs, applies policy rules, evaluates risk, and returns a decision.
- **Simulated settlement service:** Represents payment completion in the demo without using real banking rails.

## 3. Happy-path workflow

1. **Create human mandate.** The human defines the permitted purpose, maximum budget, beneficiary/vendor, allowed actions, and expiry.
2. **Canonicalize and sign.** The mandate is converted into a deterministic representation and signed with ML-DSA-65.
3. **Register agent identity.** The agent's post-quantum identity is recorded in the identity registry.
4. **Delegate limited authority.** A parent agent may delegate a subset of its authority to a child agent. The child scope must not exceed the parent's scope.
5. **Create transaction intent.** The requesting agent specifies amount, beneficiary, purpose, nonce, expiry, and delegation-chain reference.
6. **Sign the intent.** The exact transaction intent is signed with ML-DSA-65. Changing a signed field must invalidate verification.
7. **Submit to gateway.** The client submits the mandate, identity, delegation chain, transaction intent, and signatures to the MANTIS gateway.
8. **Verify cryptographic proofs.** The gateway verifies the mandate, agent identity, every delegation hop, and the transaction-intent signature.
9. **Apply deterministic policy checks.** The gateway checks expiry, nonce/replay status, revocation, vendor restrictions, action scope, and cumulative budget.
10. **Evaluate AI risk.** The risk engine looks for intent drift, anomalous activity, budget splitting, and suspicious patterns. It returns a score and reason codes.
11. **Make a decision.** MANTIS returns one of the outcomes below.
12. **Record the decision.** Every decision is written to a SHA3-256 hash-linked audit trail.
13. **Settle only if allowed.** An ALLOW result reaches the simulated settlement service.

## 4. Decision outcomes

| Outcome | Meaning | Prototype behavior |
|---|---|---|
| **ALLOW** | All required proofs and hard policy checks pass; risk is acceptable. | Record a successful simulated settlement. |
| **CHALLENGE** | Cryptographic and hard policy checks pass, but risk is elevated. | Pause and request human review; do not settle yet. |
| **BLOCK** | A signature, nonce, expiry, scope, vendor, or budget check fails. | Reject the transaction; do not settle. |
| **REVOKE** | An agent is compromised or its authority must be withdrawn. | Revoke the agent and invalidate its active child delegations. |

## 5. Example attack

A human authorizes **₹50,000 for Vendor A**. A procurement agent has valid credentials, but an injected instruction changes the payment to **₹70,000 for Vendor B**.

A basic API-key check may accept the caller. MANTIS instead checks the signed transaction intent against the original mandate and delegation chain. The changed beneficiary and amount cannot silently inherit the original authorization. The request is blocked or challenged according to the failed checks and configured risk policy.

## 6. Threats addressed

- **Intent drift:** The purpose or beneficiary changes after authorization.
- **Delegation laundering:** Authority is passed through multiple agents and widened.
- **Authority escalation:** A child agent attempts an action outside its parent's scope.
- **Budget splitting:** A large spend is divided into smaller transactions to evade limits.
- **Impersonation / revoked identity:** A stolen, expired, or revoked agent identity is used.
- **Quantum-vulnerable signatures:** Classical RSA/ECDSA signatures are not used as the trust foundation for the prototype's mandate and intent proofs.

## 7. Non-negotiable rule

AI risk scoring must never turn an invalid signature, revoked identity, expired mandate, replayed nonce, or policy violation into an ALLOW decision.
