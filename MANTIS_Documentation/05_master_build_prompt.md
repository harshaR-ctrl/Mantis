# MANTIS — Master Build Prompt

Copy the prompt below into your AI coding assistant to generate the project in a controlled, testable way.

---

## Prompt

Act as a senior backend security engineer and full-stack hackathon architect. Build **MANTIS**, a local-first prototype of **Quantum-Resistant Delegated Financial Authority (QR-DFA)**.

### Problem

AI agents can negotiate, delegate, and initiate payments with limited human oversight. A compromised agent may possess valid credentials yet change the beneficiary, amount, purpose, or delegated scope. Traditional caller authentication and transaction-by-transaction fraud scoring do not prove that the complete chain of authority permits the exact action.

### Objective

Build a working prototype that permits an agent-initiated financial action only when:
1. The human mandate is valid.
2. The agent identity is registered and active.
3. Every delegation in the chain is valid and does not exceed its parent's authority.
4. The exact transaction intent is signed and unchanged.
5. Deterministic policy checks pass.
6. AI risk analysis does not require human review.

### Mandatory technology choices

- Python 3.11
- FastAPI and Pydantic
- `liboqs-python` / Open Quantum Safe
- ML-DSA-65 for digital signatures
- ML-KEM-768 for agent-to-gateway session key establishment
- SHA3-256 for hash-linked audit events
- `cryptography` AES-256-GCM where authenticated encryption is needed
- Python agent classes; LangGraph is optional
- scikit-learn Isolation Forest
- TF-IDF or sentence-transformers for purpose/intent similarity
- SQLite
- React and React Flow
- pytest and Postman-compatible REST endpoints

Keep the crypto implementation behind a swappable adapter. Do not write cryptographic algorithms yourself. Do not silently replace PQC with RSA, ECDSA, or ordinary HMAC. If the native PQC dependency is unavailable, provide a clearly labelled development-only mock adapter and make the UI/API state that real PQC verification is unavailable.

### Required system behavior

1. A human creates a mandate containing purpose, budget, allowed beneficiaries/vendors, allowed actions, and expiry.
2. The mandate is canonicalized and signed with ML-DSA-65.
3. Agents are registered in an identity registry.
4. Agents can create signed delegations to child agents.
5. Every child delegation must be a strict subset of its parent's budget, vendors, actions, and expiry.
6. A transaction intent contains amount, beneficiary, purpose, nonce, expiry, agent ID, and delegation-chain reference.
7. The complete transaction intent is canonicalized and signed with ML-DSA-65.
8. The gateway verifies the mandate, identity, every delegation hop, and transaction-intent signature.
9. The policy engine checks expiry, nonce replay, revocation, vendor, action, purpose, per-transaction budget, and cumulative budget.
10. The AI risk engine detects intent drift, anomalous activity, and potential budget splitting. It returns a score and explainable reason codes.
11. The decision engine returns exactly one of: `ALLOW`, `CHALLENGE`, `BLOCK`, or `REVOKE`.
12. Only `ALLOW` reaches simulated settlement. No real banking APIs or real funds.
13. Every decision is stored in a SHA3-256 hash-linked audit trail.

### Critical security invariants

- A valid agent identity does not imply permission to perform every action.
- A child delegation can never widen its parent's authority.
- Amount, beneficiary, purpose, nonce, expiry, agent ID, and chain reference must be bound to the signed intent.
- Any modification to signed fields must invalidate signature verification.
- A nonce must not be accepted more than once.
- Revoking an agent must invalidate its active delegations and prevent execution.
- AI must never override a failed signature or deterministic policy check.
- Fail closed if required crypto or policy verification fails.
- `/verify` and `/execute` must share the same authorization service.
- Settlement must be impossible before an ALLOW decision.

### Required API

Implement at least:
- `POST /mandates`
- `POST /agents/register`
- `POST /delegations`
- `POST /verify`
- `POST /execute`
- `POST /agents/{agent_id}/revoke`
- `GET /audit`
- `GET /transactions/{transaction_id}`

Use Pydantic models, clear response schemas, useful HTTP status codes, and consistent error handling.

### Required frontend

Create a clean security dashboard that shows:
- Mandate details and limits.
- Agent graph and delegation links using React Flow.
- Transaction intent.
- Separate status for identity, mandate signature, delegation chain, intent signature, policy, and AI risk.
- Final decision and human-readable reason codes.
- Audit history.
- Controls to run attack simulations.

Use a professional dark security-console visual style. Prioritize readability and a clear live demo over decorative effects.

### Required attack demonstrations

Implement at least these ten scenarios:
1. Beneficiary tampering.
2. Amount tampering.
3. Purpose tampering.
4. Child budget escalation.
5. Unauthorized child action.
6. Expired mandate.
7. Replayed nonce.
8. Revoked agent.
9. Budget splitting.
10. Invalid multi-hop delegation.

For each attack, show the input, failed check, reason code, final decision, and settlement status.

### Testing requirements

Write pytest tests for:
- Valid mandate signature.
- Invalid/tampered signature.
- Delegation subset enforcement.
- Nonce replay rejection.
- Expiry rejection.
- Revocation propagation.
- Vendor/action/budget policy checks.
- AI challenge behavior.
- No settlement for BLOCK, CHALLENGE, or REVOKE.
- Audit hash-chain verification.

Include a deterministic demo dataset so the project works without external services or paid APIs.

### 24-hour implementation priorities

Build in this order:
1. Crypto adapter and signed mandates.
2. Identity registry and delegation containment.
3. Shared gateway verification pipeline and tamper demo.
4. Deterministic policy engine and nonce/budget controls.
5. AI risk engine and reason codes.
6. React dashboard and attack scenarios.
7. Tests, metrics, and demo polish.

Keep the application runnable on one CPU-only laptop. Prefer a small number of understandable modules over unnecessary microservices.

### Deliverables

Produce:
- A runnable backend and frontend.
- A clear folder structure.
- `.env.example` with no real secrets.
- Dependency files and setup instructions.
- SQLite initialization or migrations.
- Unit and integration tests.
- Seed/demo data.
- A README with exact run commands.
- A short demo script showing one valid transaction and multiple blocked attacks.

### Engineering process

Before coding, present the proposed folder structure and implementation sequence. Then implement one layer at a time. After each layer, run its tests and fix failures before proceeding. Do not claim a feature is implemented unless the code and a test or reproducible demo support it.

When a requirement is ambiguous, choose the simplest secure behavior, document the assumption, and keep the prototype scope realistic. Clearly distinguish real ML-DSA/ML-KEM operations from any mock development mode.

**Final principle:** MANTIS is not merely a fraud score. It is an authorization system in which post-quantum cryptographic proofs and deterministic policy rules establish authority, while AI adds a risk signal without ever overriding the security boundary.
