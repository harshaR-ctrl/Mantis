# MANTIS: Quantum-Resistant Delegated Financial Authority (prototype)

An AI agent may move (simulated) money only when the **whole chain of authority** is valid and the
**exact transaction intent** is authorized. Post-quantum signatures and deterministic policy make the
decision. AI adds a risk signal, but it can never turn a failed check into ALLOW.

Design docs: [`MANTIS_Documentation/`](MANTIS_Documentation/README.md).

## Post-quantum cryptography (real, not mocked)

| Purpose | Algorithm | Where |
|---|---|---|
| Mandate, delegation, intent, review, registration and session signatures | **ML-DSA-65** (FIPS 204), with a separate context string per object type | `backend/mantis/crypto.py`, `models.py` |
| Agent-to-gateway session key establishment | **ML-KEM-768** (FIPS 203), then HKDF-SHA3-256 | `gateway.open_session` |
| Session payload encryption | **AES-256-GCM**, with AAD bound to the session and mode | `gateway.sealed_call` |
| Audit chain | **SHA3-256** hash links | `backend/mantis/audit.py` |

The crypto adapter picks a backend from `MANTIS_CRYPTO_BACKEND`:

- `pqcrypto`: the default. It ships prebuilt Windows, macOS and Linux wheels and is tested.
- `liboqs`: the Open Quantum Safe library named in the docs. It needs native liboqs and a C toolchain. Its adapter is written but was **not run** on the dev machine, which has no compiler; run the tests with `MANTIS_CRYPTO_BACKEND=liboqs` before relying on it.
- `mock`: development only. It is refused unless `MANTIS_ALLOW_MOCK=1`, and the API and UI then show a red "NOT POST-QUANTUM" banner.

The test suite asserts that the real backend is in use, and checks FIPS key and signature sizes (1952 / 3309 / 1088 bytes).

## Quick start (Windows)

From the project folder, in PowerShell or cmd:

```powershell
.\mantis setup        # first time only: Python env, packages, dashboard build
.\mantis start        # gateway + dashboard; opens http://127.0.0.1:8000
```

In a second terminal:

```powershell
.\mantis sim          # interactive prompt; type setup, pay 25000, replay, run all, ...
.\mantis sim pay 25000 --tamper-to Vendor-B     # or one-shot commands
```

Other commands: `.\mantis demo` (text demo, no server), `.\mantis test`, `.\mantis reset` (wipe the local DB
and wallet), and `.\mantis help`. Use `$env:MANTIS_PORT=8001` for another port.

## Run it manually

Requires Python 3.11+ and Node 18+.

```bash
# backend
python -m venv .venv
.venv/Scripts/python -m pip install -r backend/requirements.txt      # macOS/Linux: .venv/bin/python
cd backend
../.venv/Scripts/python -m pytest -q                                  # 62 tests
../.venv/Scripts/python -m mantis.demo                                # CLI demo: 1 valid + 10 attacks + 1 challenge

# dashboard (build once; FastAPI serves it)
cd ../frontend && npm install && npm run build && cd ../backend
../.venv/Scripts/python -m uvicorn mantis.api:create_app --factory --port 8000
# open http://127.0.0.1:8000  (API docs: http://127.0.0.1:8000/docs)
```

## Live simulation from a second terminal

Keep the gateway running and the dashboard open. In another terminal:

```bash
cd backend
../.venv/Scripts/python -m mantis.client          # interactive prompt: mantis>
```

```
mantis> setup                                   # new human + 3 agents + mandate + delegations, keys in .mantis-wallet.json
mantis> pay 25000                               # ALLOW, sent over an ML-KEM-768 sealed session
mantis> pay 5000 --tamper-to Vendor-B           # BLOCK: field changed after signing
mantis> replay                                  # BLOCK: NONCE_REPLAYED
mantis> pay 9000 --purpose "gift cards for a crypto wallet"   # CHALLENGE
mantis> review T-xxxxxxxx --approve             # the human's ML-DSA-signed approval -> SETTLED
mantis> revoke procurement                      # REVOKE + containment of its delegations
mantis> run all --delay 2                       # every attack scenario, fresh agents each
```

Each command is also available one-shot: `python -m mantis.client pay 25000`. `--url` (or `MANTIS_URL`) targets
another gateway. The terminal is an ordinary HTTP client with its own keys. The dashboard polls `/activity`
every second and shows every request, whichever client sent it. Requests from the terminal are tagged
`terminal`. The dashboard's Approve button works only for worlds the dashboard created; a terminal world's
human key lives in that terminal's wallet, so approve it from the terminal.

The wallet file holds **demo secret keys** in plain JSON and is git-ignored.

For frontend development, run `npm run dev` in `frontend/` while uvicorn is running. Vite proxies `/api` to port 8000.

## Layout

```
backend/mantis/
  crypto.py    PQC adapter (pqcrypto | liboqs | labelled mock), canonical JSON, SHA3, AES-GCM
  models.py    Pydantic schemas; integer paise, one UTC timestamp format, ML-DSA context strings
  gateway.py   registry, delegations, ONE pipeline for /verify and /execute, policy, settlement,
               revocation + containment, signed human review, ML-KEM sessions
  risk.py      Isolation Forest + TF-IDF purpose drift -> score 0-100 + reason codes (advisory)
  audit.py     SHA3-256 hash-linked audit trail + verifier
  sim.py       simulated human/agents; each holds its own secret key (never sent to the gateway)
  demo.py      the attack scenarios (also `python -m mantis.demo`)
  client.py    terminal simulator: HTTP client with its own keys (`python -m mantis.client`)
  api.py       FastAPI routes (thin)
backend/tests/ crypto, gateway (acceptance criteria), HTTP + every scenario
frontend/      React + React Flow security console
```

## API

| Method | Path | Notes |
|---|---|---|
| POST | `/agents/register` | `{principal_id, kind: human\|agent, public_key, proof}`. The proof is an ML-DSA signature showing the caller holds the key. |
| POST | `/mandates` | Signed by the human owner |
| POST | `/delegations` | Signed by the parent agent. Rejected (422) if it widens the parent's scope. |
| POST | `/verify` | Full pipeline. No settlement and no nonce burn. |
| POST | `/execute` | Same pipeline. Settles only on ALLOW. |
| POST | `/agents/{id}/revoke` | Revokes the agent and every delegation downstream of it |
| POST | `/transactions/{id}/review` | Settles or rejects a CHALLENGE. Must be ML-DSA-signed by the mandate owner. |
| GET | `/audit` | Events plus a chain verification result |
| GET | `/transactions/{id}` | All verify and execute attempts |
| GET | `/sessions/kem-public-key` | The gateway's ML-KEM-768 public key |
| POST | `/sessions` | Opens a session from an ML-KEM ciphertext signed by the agent |
| POST | `/sessions/{sid}/{verify\|execute}` | Request and response sealed with AES-256-GCM |
| GET | `/activity?since=<seq>` | Dashboard live poll. Returns `{changed:false}` until the audit trail grows. |
| GET | `/mandates/{id}/view` | One mandate's authority graph |
| GET/POST | `/demo/*` | Dashboard controls that drive the simulated agents |

`/verify` and `/execute` take `{intent, mandate, delegations[]}`. Each is a signed object. The intent's
`delegation_chain` must list the delegation IDs in order, from the mandate's grantee to the requesting agent.

## Decision rules (docs/04 §Stage 9)

1. **REVOKE**: the requesting agent, or any agent or delegation in the chain, is revoked. Containment is re-applied.
2. **BLOCK**: any of these fails: identity, mandate or delegation signature, chain linkage, scope widening, intent signature, expiry, nonce replay, reused transaction ID, beneficiary, action, per-transaction budget, cumulative mandate or delegation budget.
3. **CHALLENGE**: every hard check passes but the risk score is ≥ `MANTIS_RISK_THRESHOLD` (default 60). The amount is reserved and waits for a signed human review.
4. **ALLOW**: otherwise. Only this path, or an approved review, reaches simulated settlement.

## Assumptions and limits

- Amounts are integer paise. Signed timestamps use `YYYY-MM-DDTHH:MM:SSZ`.
- The mandate carries a `grantee_agent_id` field, which the doc's example omits, so the authority chain has a defined root.
- **Cumulative budgets** count settled and pending-review amounts per mandate and per delegation.
- **Revocation endpoint** is unauthenticated, as in the spec. Revocation only removes authority, but require a signed admin or owner request before exposing it beyond localhost.
- **Gateway KEM key** is per process, so sessions do not survive a restart. Agents fetch the key from `/sessions/kem-public-key` without it being signed. A real deployment would sign or pin it.
- **Risk model** is trained on deterministic synthetic data by `mantis train` (also run by `mantis setup`), saved to `backend/models/`, and loaded by the gateway after a SHA3-256 fingerprint check. It is a demo signal, not a fraud model.
- **Prototype scope**: no real banking rails and no real funds. Demo secret keys for the simulated agents live in server memory.
