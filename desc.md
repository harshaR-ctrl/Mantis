# MANTIS: Post-Quantum Authorization for AI-Agent Payments

**MANTIS** (Quantum-Resistant Delegated Financial Authority) lets AI agents act on a person's behalf with money. Every
grant of authority, every hand-off between agents, and every payment request is proven with **NIST-standardized
post-quantum cryptography**. A payment goes through only when the whole chain of signatures is valid and the exact
signed request is unchanged.

## The problem

AI agents now negotiate, delegate to other agents, and start payments. Two things break today's trust model:

1. **Valid credentials do not prove valid intent.** An agent with a working API key can be tricked, for example by a
   prompt injection, into changing the amount, the payee, or the purpose. The caller is authenticated, but the action
   was never authorized.
2. **Today's signatures will not last.** RSA, ECDSA and Ed25519 signatures and X25519 key exchange are broken by
   Shor's algorithm on a large quantum computer. Records signed today can be forged later, and traffic recorded today
   can be decrypted later ("harvest now, decrypt later").

## The solution

MANTIS binds authority to **signed bytes**, using algorithms built to survive quantum computers:

| What | Algorithm | Standard | Role in MANTIS |
|---|---|---|---|
| Digital signatures | **ML-DSA-65** (CRYSTALS-Dilithium) | FIPS 204, NIST level 3 | Signs the human's mandate, every agent-to-agent delegation, every transaction intent, human approvals, agent registration proofs and session handshakes |
| Key establishment | **ML-KEM-768** (CRYSTALS-Kyber) | FIPS 203, NIST level 3 | Agent-to-gateway session keys |
| Encryption | **AES-256-GCM** with HKDF-SHA3-256 | SP 800-38D | Seals requests and responses inside each ML-KEM session |
| Hashing | **SHA3-256** | FIPS 202 | Hash-linked audit trail; key and message fingerprints |

The post-quantum operations are real, not simulated. They come from the `pqcrypto` library (compiled FIPS 204/203
implementations), behind a swappable adapter that also supports Open Quantum Safe's `liboqs`. Sizes match the
standards: ML-DSA-65 public key 1,952 B, signature 3,309 B; ML-KEM-768 public key 1,184 B, ciphertext 1,088 B.
A development-only mock backend exists for machines without a PQC library. It is refused unless explicitly enabled,
and the dashboard then shows a red "not post-quantum" banner.

## How a payment is authorized

```
Human ──ML-DSA-65 mandate──▶ Procurement agent ──ML-DSA-65 delegation──▶ Payments agent
                                                                             │
                     ML-KEM-768 session + AES-256-GCM sealed request         │  ML-DSA-65 signed intent
                                                                             ▼
                                                                    MANTIS gateway
```

The gateway runs one pipeline for both `/verify` (dry run) and `/execute`. It fails closed: the first failed
cryptographic check stops it.

1. **Identity:** the agent is registered (with proof it holds its ML-DSA-65 key) and not revoked.
2. **Mandate signature:** ML-DSA-65 verify of the human's mandate (purpose, budget, payees, actions, expiry).
3. **Delegation chain:** ML-DSA-65 verify of every hop. A child's scope can only narrow, never widen.
4. **Intent signature:** ML-DSA-65 verify over the canonical bytes of the exact request (amount, payee, purpose,
   nonce, expiry, chain). Changing a single byte invalidates it.
5. **Deterministic policy:** expiry, nonce replay, revocation, payee, action, per-transaction and cumulative budgets.
6. **AI risk (advisory only):** Isolation Forest plus TF-IDF purpose drift. It can ask for human review but can
   never approve something that failed steps 1–5.
7. **Settle and record:** only an allowed request reaches the simulated settlement. Every outcome is appended to the
   SHA3-256 hash chain.

Each signature uses its own **context string** (`MANTIS/v1/mandate`, `MANTIS/v1/intent`, and so on), so a signature
for one kind of object can never be replayed as another.

## Seeing the cryptography

The web dashboard is designed like **security printing on a banknote**, because MANTIS is about authority that
cannot be forged:
- mint security-paper ground and note-green ink
- double-ruled panels framed in guilloché linework (drawn live as SVG curves)
- a microprint rule of the algorithm names
- verdicts that appear as stamped impressions
- every signature carries a serial number taken from its SHA3-256 fingerprint

It has four tabs:

- **Overview (the first screen):** quantum-safe vs classical, measured on the running machine.
  - ML-DSA-65 against Ed25519, and ML-KEM-768 against X25519.
  - Sizes are drawn as engraved bars with timings, and the classical algorithms are marked as broken by Shor's
    algorithm. For example: "ML-DSA-65 is 52× larger than Ed25519 and still takes only 575 µs to verify."
  - Next to it: the latest request, with its stamped verdict, serial-numbered ML-DSA-65 signatures and ML-KEM-768
    transport.
  - Below: a table of the four primitives in use (standard, what each protects, live sizes and live counters).
- **Live proof:** a feed of signed requests and, for the selected one, its full cryptographic proof:
  - the ML-KEM-768 handshake (ciphertext size, HKDF-SHA3-256 derivation, AES-256-GCM sealed size)
  - one row per ML-DSA-65 verification (signer, context string, byte sizes, serial, timing, result), with steps the
    pipeline never reached marked "not reached"
  - the exact canonical bytes and their SHA3-256 hash
  - the request's link in the audit hash chain
  - the delegation graph, where every arrow is an ML-DSA-65 signature
- **Playground:** type any message, sign it with a fresh ML-DSA-65 key, see a one-bit tamper rejected, and run an
  ML-KEM-768 round trip. The terminal simulator's commands are listed alongside.
- **Audit chain:** every event with its previous hash and its own SHA3-256 hash.

Everything refreshes within a second when requests arrive from the terminal simulator.

The interface was built with the Impeccable design skill. Its product brief is in `PRODUCT.md`, and the resulting
design system (palette, type scale, components and rules) is recorded in `DESIGN.md`.

## Terminal simulator

A separate command-line client acts as the human and the agents. It holds its own post-quantum keys in a local
wallet, signs requests, opens ML-KEM-768 sessions and talks to the gateway over HTTP, as a real client would.

```
mantis> setup                              create a human + 3 agents with ML-DSA-65 keys
mantis> pay 25000                          signed payment over an ML-KEM-768 session  → allowed
mantis> pay 5000 --tamper-to Vendor-B      bytes changed after signing                → intent signature invalid
mantis> replay                             resend a captured signed request           → nonce replayed
mantis> revoke procurement                 revoke an agent and its delegations
mantis> run all                            every demonstration scenario
```

## Demonstrated protections

| Attempt | What stops it |
|---|---|
| Change payee, amount or purpose after signing | ML-DSA-65 intent signature fails |
| Forge or alter a mandate | ML-DSA-65 mandate signature fails |
| Widen authority through a delegation hop | Delegation signature and scope-narrowing check |
| Child agent spends beyond its delegated budget or action | Deterministic policy |
| Reuse a signed request | Single-use nonce |
| Act with a revoked agent | Revocation with downstream containment |
| Split a large payment into small ones | Cumulative budget per mandate and per delegation |
| Rewrite history in the database | SHA3-256 hash chain verification |
| Tamper with a session message | AES-256-GCM authentication with session-bound AAD |

## Technology

- **Backend:** Python, FastAPI, Pydantic, SQLite, scikit-learn
- **Cryptography:** `pqcrypto` (ML-DSA-65, ML-KEM-768) and `cryptography` (AES-256-GCM, HKDF, plus Ed25519/X25519 for comparison only)
- **Frontend:** React, React Flow, Vite; self-hosted Libre Franklin and JetBrains Mono
- **Tests:** 65 pytest tests that run against the real post-quantum backend, covering every acceptance criterion and scenario

## Running it (Windows)

```powershell
.\mantis setup     # first time only
.\mantis start     # gateway + dashboard at http://127.0.0.1:8000
.\mantis sim       # in a second terminal: the simulator
.\mantis demo      # text-only demo of every scenario, no server needed
.\mantis test      # run the test suite
```

See `README.md` for manual commands, the API reference and configuration, `DEMO.md` for a step-by-step demo
script with talking points, and `WORKING.md` for how it works and exactly when a payment is accepted or rejected.

## Scope and limits

This is a local prototype. Settlement is simulated, and no real banking rails or funds are involved. Demo keys for
simulated agents are stored unencrypted on disk. The ML-KEM gateway key changes on every restart and is not yet signed
or pinned. The revocation endpoint has no authentication. The AI risk model is trained on synthetic data.
