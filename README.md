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

In a second terminal, **one command fills the dashboard with live traffic**:

```powershell
.\mantis simulate                    # everyday payments + attacks + held payments until Ctrl+C
.\mantis simulate --count 50 --seed 1 # a fixed, repeatable run of 50
.\mantis simulate --rate 5            # faster: about 8/s is sustainable with 4 worker processes
```

Each line shows the verdict and reason; the dashboard receives every result over server-sent events (`/events`)
within about 0.15 s. Or drive it by hand:

```powershell
.\mantis sim          # interactive prompt; type setup, pay 25000, replay, run all, ...
.\mantis sim pay 25000 --tamper-to Vendor-B     # or one-shot commands
```

Other commands: `.\mantis bench` (measure what quantum safety costs here; shown on Home), `.\mantis demo` (text demo, no server), `.\mantis train` (retrain and sign the AI risk model),
`.\mantis test`, `.\mantis reset` (wipe the local DB and wallet), and `.\mantis help`. Use `$env:MANTIS_PORT=8001`
for another port.

`.\mantis start` prints the gateway's identity fingerprint. If it says the database is from an older MANTIS version,
run `.\mantis reset` (the signed formats changed; old databases and wallets are not migrated).

## Run it manually

Requires Python 3.11+ and Node 18+.

```bash
# backend
python -m venv .venv
.venv/Scripts/python -m pip install -r backend/requirements.txt      # macOS/Linux: .venv/bin/python
cd backend
../.venv/Scripts/python -m pytest -q                                  # 210 tests
../.venv/Scripts/python -m mantis.train                               # train + sign the risk model (~/.mantis key)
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
mantis> revoke procurement                      # owner-signed revocation + containment of its delegations
mantis> mitm                                    # attack: swapped gateway key is refused (pinned identity)
mantis> agent invoice 2_redirect_payee.txt      # an AI assistant is fooled by a hidden instruction; MANTIS rejects it
mantis> agent invoice 3_gift_cards.txt --provider anthropic   # same with Claude (pip install anthropic; ant auth login)
mantis> run all --delay 2                       # every attack scenario, fresh agents each
```

Each command is also available one-shot: `python -m mantis.client pay 25000`. `--url` (or `MANTIS_URL`) targets
another gateway. The terminal is an ordinary HTTP client with its own keys. The dashboard polls `/activity`
every second and shows every request, whichever client sent it. Requests from the terminal are tagged
`terminal`. The dashboard's Approve button works only for worlds the dashboard created; a terminal world's
human key lives in that terminal's wallet, so approve it from the terminal.

The wallet file holds **demo secret keys** in plain JSON and is git-ignored. `setup` also pins the gateway's
identity fingerprint in it; every later session checks the gateway's signed ML-KEM key against that pin and refuses
to connect on any mismatch.

For frontend development, run `npm run dev` in `frontend/` while uvicorn is running. Vite proxies `/api` to port 8000.

## MANTIS as an MCP server

`.\mantis mcp` (or `python -m mantis_mcp` in `backend/`) serves four tools over stdio: `mantis_verify` (dry run),
`mantis_pay` (signs with the wallet's payments assistant and sends over a pinned ML-KEM-768 session), `mantis_status`
and `mantis_budget`. It acts as one assistant from the simulator wallet (run `mantis sim setup` first) and erases the
owner's and other assistants' secret keys from memory as soon as the wallet is read. Example client configuration:

```json
{
  "mcpServers": {
    "mantis": {
      "command": "C:\\path\\to\\Mantis\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mantis_mcp"],
      "cwd": "C:\\path\\to\\Mantis\\backend",
      "env": {"MANTIS_URL": "http://127.0.0.1:8000", "MANTIS_WALLET": ".mantis-wallet.json"}
    }
  }
}
```

## Layout

```
backend/mantis/
  crypto.py    PQC adapter (pqcrypto | liboqs | labelled mock), canonical JSON, SHA3, AES-GCM
  keys.py      long-lived ML-DSA keys on disk (gateway identity, model signing)
  models.py    Pydantic schemas; integer paise, one UTC timestamp format, ML-DSA context strings
  gateway.py   registry, delegations, ONE pipeline for /verify and /execute, policy, settlement,
               signed revocation + containment, signed human review, signed ML-KEM key + sessions
  risk.py      Isolation Forest + TF-IDF purpose drift -> score 0-100 + reason codes (advisory)
  train.py     trains the Isolation Forest and signs its manifest (context MANTIS/v1/model)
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
| POST | `/revocations` | A signed `Revocation` (context `MANTIS/v1/revocation`): one target agent or delegation, reason, nonce, issued/expiry times. Signed by the mandate owner, or by an agent for delegations downstream of its own. Applies only inside that mandate; contains everything downstream. |
| POST | `/transactions/{id}/review` | Settles or rejects a CHALLENGE. Must be ML-DSA-signed by the mandate owner. |
| GET | `/audit` | Events plus a chain verification result |
| GET | `/transactions/{id}` | All verify and execute attempts |
| GET | `/sessions/kem-public-key` | `{bundle, identity_public_key, identity_key_sha3}`: the ML-KEM-768 key, its key ID, creation and expiry, signed by the gateway's ML-DSA-65 identity key (context `MANTIS/v1/gateway-kem`) |
| POST | `/sessions` | Opens a session from an ML-KEM ciphertext signed by the agent. It must name the current bundle's SHA3-256 (`bundle_sha3`), which is also bound into the HKDF session key. |
| GET | `/ap2/export/{transaction_id}` | The payment as AP2-shaped Intent / Cart / Payment mandates plus `mantis_extension` (signatures, hand-over chain, verdict); see `docs/AP2_MAPPING.md` |
| GET | `/bench/results` | The last `mantis bench` results |
| GET | `/log/tree-head` | A freshly signed Merkle tree head (`MANTIS/v1/tree-head`, ML-DSA-65 by the gateway identity) over every audit record; also published automatically every 64 records |
| GET | `/log/inclusion/{seq}?tree_size=` | Merkle inclusion proof for one audit record, plus the record so the verifier can recompute its SHA3-256 |
| GET | `/log/consistency?from=&to=` | Merkle consistency proof: the first tree is a prefix of the second |
| GET | `/risk/model` | The AI model in use, its test results, and whether its signed manifest verified |
| POST | `/sessions/{sid}/{verify\|execute}` | Request and response sealed with AES-256-GCM |
| GET | `/activity?since=<seq>` | Dashboard live poll. Returns `{changed:false}` until the audit trail grows. |
| GET | `/mandates/{id}/view` | One mandate's authority graph |
| GET/POST | `/demo/*` | Dashboard controls that drive the simulated agents |

`/verify` and `/execute` take `{intent, mandate, delegations[]}`. Each is a signed object. The intent's
`delegation_chain` must list the delegation IDs in order, from the mandate's grantee to the requesting agent. Its
signed `authority` cites the clause it relies on: `scope_id` (the last delegation, or the mandate when there is no
chain), `beneficiary_index` (the payee's position in that scope's signed list) and `action`. Any mismatch is
`AUTHORITY_CITATION_MISMATCH`; a payee missing from the owner's list is always `BENEFICIARY_NOT_PERMITTED`.

## Decision rules (docs/04 §Stage 9)

1. **REVOKE**: the requesting agent, or any agent or delegation in the chain, is revoked. Containment is re-applied.
2. **BLOCK**: any of these fails: identity, mandate or delegation signature, chain linkage, scope widening, intent signature, expiry, nonce replay, reused transaction ID, beneficiary, action, authority citation, per-transaction budget, cumulative mandate or delegation budget.
3. **CHALLENGE**: every hard check passes but the risk score is ≥ `MANTIS_RISK_THRESHOLD` (default 60). The amount is reserved and waits for a signed human review.
4. **ALLOW**: otherwise. Only this path, or an approved review, reaches simulated settlement.

## Assumptions and limits

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for each attacker, the layer that stops them, the test or demo that
proves it, and what remains out of scope.

- Amounts are integer paise. Signed timestamps use `YYYY-MM-DDTHH:MM:SSZ`.
- The mandate carries a `grantee_agent_id` field, which the doc's example omits, so the authority chain has a defined root.
- **Cumulative budgets** count settled and pending-review amounts per mandate and per delegation.
- **Revocation** must be signed by the mandate owner (or by an agent, for delegations below its own). An owner's revocation never affects another owner's mandates.
- **Transparency log**: the SHA3 hash chain detects edits only if you trust the database it reads. On top of it, the audit records form an RFC 6962-style Merkle tree (SHA3-256, `0x00` leaf / `0x01` node prefixes) whose signed tree heads can be checked from outside: `mantis verify-log save` keeps one, and `mantis verify-log check` later proves (consistency proof) that the log only grew and (inclusion proofs) that every saved record is still there, unchanged. This catches even a full rewrite that re-links the hash chain (`mantis sim tamper-history --seq 5 --rewrite`, on a throwaway database). The History tab proves any record in the browser (SHA3 via `@noble/hashes`).
- **Hardening**: a payment may only cite the mandate and delegations the gateway registered, byte for byte (`MANDATE_NOT_REGISTERED`, `DELEGATION_NOT_REGISTERED`); a signed intent may expire at most 1 hour ahead (`INTENT_EXPIRY_TOO_FAR`), so requests can't be stockpiled. The `/demo/*` endpoints (which sign with server-held demo keys) answer only local clients and are switched off with `MANTIS_DEMO=0`. Bodies over 512 KB get 413; each client address is rate-limited (`MANTIS_RATE_LIMIT`, default 300 requests/s) with 429; responses carry `nosniff`, `X-Frame-Options: DENY`, `no-referrer` and a content security policy. The gateway binds to 127.0.0.1.
- **Hybrid signatures**: `MANTIS_SIGNATURE_MODE=hybrid` (what `mantis start` sets) requires ML-DSA-65 **and** Ed25519 on every object signed by a person or assistant, over the same canonical bytes; Ed25519 signs `len(ctx) ‖ ctx ‖ bytes` because the library has no context parameter. `pq` (the code default) requires ML-DSA-65 only, but a present Ed25519 signature must still verify. Registrations carry both public keys, signed into the proof. Version-2 databases are upgraded in place.
- **Gateway identity** is an ML-DSA-65 key created on first start in `backend/keys/` (next to the database; `MANTIS_KEY_DIR` overrides). It signs a new ML-KEM-768 key bundle on every start, valid 24 hours. Clients pin its fingerprint at `setup` (trust on first use): a man-in-the-middle present at that very first contact would be pinned instead, so compare the fingerprint `mantis start` prints with the one `setup` shows.
- **Risk model** is trained on deterministic synthetic data by `mantis train` (also run by `mantis setup`). Its manifest is signed by a model-signing key kept outside the repository (`~/.mantis/model_signing.json`, `MANTIS_MODEL_KEY_PATH`); the first training run pins its public key in `backend/config/model_signing.pub` (`MANTIS_MODEL_PUBKEY_PATH`). The gateway refuses a model whose manifest doesn't verify under the pinned key, logs why, and trains a fresh model in memory instead. A second model learns normal amounts and times of day from the real ULB credit-card dataset (284,807 card payments, 492 frauds, ODbL), which `mantis train` downloads to `backend/data/ulb/` and checks by SHA3-256; on held-out real payments it catches 19.1% of frauds at 2.9% false alarms. `MANTIS_RISK_HOUR` pins the hour of day (the tests use 14). Every AI score carries SHAP values (`risk.explanation`): each input's share of the push toward unusual (+) or normal (−); the explainers are built at training time and stored in the signed model file. Both are demo signals, not a fraud model.
- **Keys at rest**: the gateway identity and model-signing secret keys are unencrypted JSON files, like the demo wallet.
- **Prototype scope**: no real banking rails and no real funds. Demo secret keys for the simulated agents live in server memory.
