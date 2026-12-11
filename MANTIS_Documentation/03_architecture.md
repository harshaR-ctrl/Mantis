# MANTIS — System Architecture

## 1. Architectural objective

MANTIS is a local, modular authorization gateway for agent-initiated financial actions. It combines post-quantum cryptographic proof, deterministic policy enforcement, AI-based risk signals, and an auditable decision record.

## 2. High-level architecture

```mermaid
flowchart LR
    H[Human / Mandate Owner] --> D[React Dashboard]
    A[Simulated Agents] --> D
    D --> API[FastAPI Gateway]
    A --> API

    API --> MS[Mandate Service]
    API --> IR[Identity Registry]
    API --> DM[Delegation Manager]
    API --> PV[PQC Verification]
    API --> PE[Policy Engine]
    API --> AI[AI Risk Engine]

    MS --> CA[Crypto Adapter]
    IR --> CA
    DM --> CA
    PV --> CA
    CA --> PQC[liboqs: ML-DSA-65 / ML-KEM-768]

    MS --> DB[(SQLite)]
    IR --> DB
    DM --> DB
    PE --> DB
    AI --> DB
    API --> AUD[SHA3-256 Audit Chain]
    AUD --> DB

    API --> DEC{Decision}
    DEC -->|ALLOW| SET[Simulated Settlement]
    DEC -->|CHALLENGE| REV[Human Review]
    DEC -->|BLOCK / REVOKE| STOP[Reject / Contain]
```

## 3. Logical components

### Frontend — React + React Flow
Responsible for user interaction and visualization. It displays the mandate, agent graph, transaction, verification results, risk reasons, and audit history. It does not make trusted authorization decisions.

### API gateway — FastAPI
The single entry point for verification and execution. `/verify` and `/execute` must call the same core authorization service so that the checks cannot drift between preview and execution.

### Mandate service
Creates, canonicalizes, stores, and verifies human mandates. A mandate includes:
- Purpose
- Budget
- Allowed vendor/beneficiary
- Allowed actions
- Expiry

### Identity registry
Stores agent identity records, public-key references, status, and revocation state. A valid identity alone does not grant permission to perform every action.

### Delegation manager
Creates and verifies signed delegation records. Every child delegation must be a subset of its parent's authority, including budget, vendors, actions, and expiry.

### Crypto adapter
Provides a narrow interface for:
- ML-DSA-65 signing and signature verification.
- ML-KEM-768 key establishment for agent-to-gateway sessions.
- SHA3-256 digest generation for audit chaining.
- AES-256-GCM authenticated encryption where needed.

### Policy engine
Performs deterministic checks:
- Mandate and delegation expiry.
- Nonce uniqueness and replay prevention.
- Agent and delegation revocation.
- Vendor/beneficiary allow-list.
- Action permission.
- Per-transaction and cumulative budget.
- Parent-child scope containment.

### AI risk engine
Evaluates intent drift and anomalous transaction behavior. It returns a score and reason codes. It is a risk input, not an authority source.

### Audit service
Stores each decision as a hash-linked event. Each event includes the previous event hash and its own digest so later edits or deletion within the chain can be detected.

### Simulated settlement
A mock service that records a successful payment only after an ALLOW decision. No bank API or real funds are involved.

## 4. Trust boundaries

1. **Untrusted agent input:** Treat all agent-supplied transaction fields as untrusted until validated and signature-verified.
2. **Cryptographic boundary:** All signing and verification operations go through the crypto adapter.
3. **Policy boundary:** Only deterministic policy code can establish that hard authorization conditions pass.
4. **AI boundary:** AI can increase risk or trigger review; it cannot grant authority.
5. **Settlement boundary:** Settlement is inaccessible until the authorization service returns ALLOW.
6. **Audit boundary:** Audit records are append-only at the application level and hash-linked.

## 5. Core data objects

### Mandate
```json
{
  "mandate_id": "M-001",
  "owner_id": "human-001",
  "purpose": "Purchase approved office equipment",
  "max_budget": 50000,
  "allowed_beneficiaries": ["Vendor-A"],
  "allowed_actions": ["compare", "purchase"],
  "expires_at": "ISO-8601 timestamp",
  "signature": "ML-DSA-65 signature"
}
```

### Delegation
```json
{
  "delegation_id": "D-001",
  "parent_agent_id": "procurement-agent",
  "child_agent_id": "research-agent",
  "allowed_actions": ["compare"],
  "allowed_beneficiaries": ["Vendor-A"],
  "max_budget": 0,
  "expires_at": "ISO-8601 timestamp",
  "parent_delegation_id": null,
  "signature": "ML-DSA-65 signature"
}
```

### Transaction intent
```json
{
  "transaction_id": "T-001",
  "agent_id": "procurement-agent",
  "amount": 25000,
  "beneficiary": "Vendor-A",
  "purpose": "Purchase approved office equipment",
  "nonce": "unique-random-value",
  "expires_at": "ISO-8601 timestamp",
  "delegation_chain": ["D-001"],
  "signature": "ML-DSA-65 signature"
}
```

The examples are illustrative schemas. Production implementations should define strict canonical serialization, integer currency units (for example, paise), timestamp rules, field validation, and signature encoding.

## 6. Key design decisions

- **One shared authorization pipeline:** `/verify` and `/execute` must use the same checks.
- **Crypto adapter isolation:** Keep PQC implementation replaceable.
- **Fail closed:** If required crypto or policy verification fails, do not settle.
- **AI is advisory:** A low AI score cannot bypass a hard failure.
- **Scope only narrows:** Delegation cannot widen the parent's authority.
- **Local-first demo:** SQLite and simulated settlement keep the prototype self-contained.
