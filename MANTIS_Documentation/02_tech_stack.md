# MANTIS — Technology Stack

The proposed stack follows the hackathon idea document: open-source components, local execution on one CPU-only laptop, simulated agents, and simulated settlement.

## Stack at a glance

| Layer | Technology | Responsibility |
|---|---|---|
| Backend API | Python 3.11, FastAPI, Pydantic | HTTP endpoints, request validation, service orchestration |
| Post-quantum cryptography | `liboqs-python` / Open Quantum Safe | ML-DSA-65 signatures and ML-KEM-768 key establishment |
| Hashing | Python `hashlib`, SHA3-256 | Hash-linked audit records |
| Authenticated encryption | Python `cryptography`, AES-256-GCM | Encrypt application data where required |
| Agent simulation | Python agent classes; optionally LangGraph | Simulate procurement and research agents and their delegations |
| AI risk engine | scikit-learn Isolation Forest; TF-IDF or sentence-transformers | Anomaly detection and intent-drift signals |
| Persistence | SQLite | Mandates, identities, delegations, nonces, transactions, and audit events |
| Frontend | React | Security dashboard and interaction |
| Agent visualization | React Flow | Visualize agents and delegation relationships |
| Testing | pytest, Postman, scripted attack scenarios | Unit, integration, and end-to-end validation |

## Component responsibilities

### 1. FastAPI + Pydantic
- Expose `/verify` and `/execute` endpoints through a shared verification pipeline.
- Validate incoming JSON structures and field types.
- Keep route handlers thin; place business logic in services.

### 2. Post-quantum crypto adapter
- Wrap `liboqs-python` behind a small adapter interface.
- Use **ML-DSA-65** for signing and verifying mandates, delegations, and transaction intents.
- Use **ML-KEM-768** for agent-to-gateway session key establishment.
- Keep algorithm calls isolated so the crypto implementation can be swapped without rewriting business services.
- Never implement cryptographic algorithms from scratch.

### 3. Hashing and encryption
- Use SHA3-256 to link audit events.
- Use AES-256-GCM through the `cryptography` package when confidentiality and integrity of stored or transmitted application data are needed.
- Do not confuse hashing, signatures, key establishment, and encryption: they solve different problems.

### 4. Agent simulation
- Represent each agent with an identity, public-key reference, status, and permitted scope.
- Model delegation as a signed child scope constrained by the parent.
- Keep the research agent's permission read/compare-only; it cannot pay.

### 5. AI risk engine
- Use Isolation Forest for lightweight anomaly detection on transaction features.
- Use TF-IDF or sentence-transformers to compare the transaction purpose with the authorized purpose.
- Return a risk score and human-readable reason codes.
- AI is advisory: it cannot override cryptographic verification or deterministic policy checks.

### 6. SQLite
Suggested entities/tables:
- `mandates`
- `agents`
- `delegations`
- `transactions`
- `used_nonces`
- `revocations`
- `audit_events`

### 7. React dashboard
Show:
- Human mandate and permitted scope.
- Agent/delegation graph.
- Transaction intent and verification status.
- Individual crypto and policy checks.
- AI risk score with reason codes.
- ALLOW / CHALLENGE / BLOCK / REVOKE outcomes.
- Audit trail and attack-scenario controls.

## Suggested API surface

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/mandates` | Create and sign a human mandate |
| POST | `/agents/register` | Register an agent identity |
| POST | `/delegations` | Create and sign a constrained delegation |
| POST | `/verify` | Run verification without simulated settlement |
| POST | `/execute` | Run the same checks and settle only on ALLOW |
| POST | `/agents/{agent_id}/revoke` | Revoke an agent and contain its delegations |
| GET | `/audit` | Read audit events |
| GET | `/transactions/{transaction_id}` | Inspect a transaction and its decision |

These endpoint names are an implementation proposal to organize the components described in the idea document.

## Practical implementation notes

- Confirm that the installed `liboqs-python` package and its native liboqs dependency support the selected algorithms in the target environment.
- Keep a development fallback clearly labelled as a mock/test adapter only; never present mock signatures as real PQC.
- Pin dependency versions and record the crypto library version in the demo.
- Keep the first implementation CPU-friendly. Use synthetic data for the anomaly model.
