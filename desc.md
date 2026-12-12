# MANTIS: Post-Quantum Authorization for AI-Agent Payments

**MANTIS** (Quantum-Resistant Delegated Financial Authority) lets AI agents act on a person's behalf with money. Every
grant of authority, every hand-off between agents, and every payment request is proven with **NIST-standardized
post-quantum cryptography**. A payment goes through only when the whole chain of signatures is valid and the exact
signed request is unchanged.

**In simple words:** you give your AI assistant a signed note saying "you may spend up to ₹50,000 on office
equipment from Vendor-A". MANTIS is the cashier. Before paying, it checks every signature on that note and on the
payment request, using new signatures that even a future quantum computer cannot fake. If anything was changed, is
over the limit, or is not allowed, it refuses and says why. If everything is valid but looks odd (say, "gift cards"),
it holds the payment until you say yes or no.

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
| Digital signatures | **ML-DSA-65** (CRYSTALS-Dilithium) | FIPS 204, NIST level 3 | Signs the human's mandate, every agent-to-agent delegation, every transaction intent, human approvals, revocations, agent registration proofs, session handshakes, the gateway's ML-KEM key bundle and the AI model's manifest |
| Hybrid signatures (default for `mantis start`) | **ML-DSA-65 + Ed25519** | FIPS 204 + RFC 8032 | Every object signed by a person or assistant carries both signatures over the same canonical bytes and context string; both must verify, so breaking one algorithm is not enough. `MANTIS_SIGNATURE_MODE=pq` requires only ML-DSA-65 (a present Ed25519 signature must still be valid). |
| Key establishment | **ML-KEM-768** (CRYSTALS-Kyber) | FIPS 203, NIST level 3 | Agent-to-gateway session keys; the gateway's key is signed by its identity key and pinned by clients |
| Encryption | **AES-256-GCM** with HKDF-SHA3-256 | SP 800-38D | Seals requests and responses inside each ML-KEM session |
| Hashing | **SHA3-256** | FIPS 202 | Hash-linked audit trail; key and message fingerprints |

The post-quantum operations are real, not simulated. They come from the `pqcrypto` library (compiled FIPS 204/203
implementations), behind a swappable adapter that also supports Open Quantum Safe's `liboqs`. Sizes match the
standards: ML-DSA-65 public key 1,952 B, signature 3,309 B; ML-KEM-768 public key 1,184 B, ciphertext 1,088 B.
A development-only mock backend exists for machines without a PQC library. It is refused unless explicitly enabled,
and the dashboard then shows a red "Test mode: not quantum-safe" banner.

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
5. **Deterministic policy:** expiry, nonce replay, revocation, payee, action, the intent's cited authority (which
   scope, payee slot and action it relies on), per-transaction and cumulative budgets.
6. **AI risk (advisory only):** a trained Isolation Forest plus TF-IDF purpose drift give a 0–100 score; at 60 or
   above the payment goes **on hold** for the owner. It can never approve something that failed steps 1–5.
7. **Settle and record:** only an allowed request reaches the simulated settlement. Every outcome is appended to the
   SHA3-256 hash chain.

Every request ends in one of three plain outcomes:

| Outcome | When |
|---|---|
| **Accepted** | Every signature and rule passed and the AI checker saw nothing unusual. The payment is settled (simulated). |
| **Rejected** | Any signature or rule failed. Nothing is paid, and the dashboard says why in one plain sentence. |
| **On hold** | Everything is valid, but the AI checker found it unusual. The owner signs a "yes" or "no" with ML-DSA-65. |

Each signature uses its own **context string** (`MANTIS/v1/mandate`, `MANTIS/v1/intent`, and so on), so a signature
for one kind of object can never be replayed as another.

## Seeing the cryptography

The web dashboard is designed like **security printing on a banknote**, because MANTIS is about authority that
cannot be forged:
- mint security-paper ground and note-green ink
- double-ruled panels framed in guilloché linework (drawn live as SVG curves)
- a microprint rule of the algorithm names
- verdicts that appear as stamped impressions

All text is written for a non-technical viewer: plain words ("owner's permission", "locked tunnel", "fingerprint"),
big headline numbers, and algorithm names kept as small labels. It has four tabs:

- **Home:**
  - A one-line explanation and six big numbers: money paid safely, payments accepted, rejected, waiting for the
    owner, signatures checked, and whether the payment history is untouched.
  - **New lock vs old lock:** ML-DSA-65 against Ed25519, and ML-KEM-768 against X25519, measured on the running
    machine. For example: "The new lock is 52× bigger but still takes only 594 µs. Nobody can fake it, not even with
    a quantum computer." The classical ones are marked "Quantum computers can break it".
  - The latest payment with its verdict, its signatures, and how it travelled.
  - **The security tools inside:** signature, secret tunnel, message lock, fingerprint and the AI checker, each
    with what it does and a live counter.
  - **What quantum safety costs:** the `mantis bench` results for 1, 3 and 5 hand-over steps (bytes, median and
    slowest-1% check time, payments per second).
  - **What the AI checker learned from:** the training data, and the model's test results.
- **Payments:** every payment as it arrives, and for the selected one **"Why this decision"**:
  - an Accepted / Rejected / On hold banner with plain reasons, and "Yes, pay it" / "No, stop it" for held ones
  - **What MANTIS checked, step by step:** arrived → who is asking → owner's permission → hand-over chain →
    payment signature → rules → AI checker → decision. Steps appear one after another; a failed step turns red and
    later steps show "Skipped". The AI step shows its score out of 100 on a bar marking the hold line, and the
    four inputs it used.
  - the locked-tunnel handshake, a table of every signature checked, and the record's link in the history chain
  - a graph of who gave permission to whom, where each arrow is a signed permission
  - **Export (AP2 format):** downloads the payment as AP2-shaped mandates with the MANTIS proofs attached
- **Try it:**
  - One-click examples grouped as Accepted (normal payment, practice check, main assistant pays), Rejected (shop
    or amount changed after signing, shop not allowed, too much money, research assistant tries to buy, same
    request sent twice, owner blocks the assistant) and On hold (strange reason, three payments in a row). Each
    starts from a fresh set of agents and budgets, so it gives the same outcome every time.
  - A **prompt bar** for the payment's reason, with suggestion chips marked by their expected outcome, and
    "More options" for assistant, amount, shop, tampering, practice mode and keeping history between sends.
  - **Test the lock yourself:** sign any message with a fresh ML-DSA-65 key, watch a one-letter change get caught,
    and run an ML-KEM-768 round trip, with suggested messages.
  - **Trick the assistant:** pick an invoice (some hide a prompt injection), let the AI payments assistant read it
    and sign a payment, and see which MANTIS check stops the fooled request.
  - Twelve ready-made stories and the terminal simulator's commands.
- **History:** every record with the fingerprint of the one before it, so any change to the past is caught. A signed
  Merkle tree head sits on top, and each record has a **Prove** button that checks its inclusion proof in the browser
  (SHA3-256, RFC 9162), without trusting the server's answer.

Everything refreshes within a second when requests arrive from the terminal simulator.

The interface was built with the Impeccable design skill. Its product brief is in `PRODUCT.md`, and the resulting
design system (palette, type scale, components and rules) is recorded in `DESIGN.md`.

## The AI checker (trained model)

The AI checker is an **Isolation Forest** trained by `.\mantis train` (also run by `.\mantis setup`). It looks at
three things about a payment: its share of the budget, how many other payments came in the last 10 minutes, and the
minutes since the last one. A separate TF-IDF check compares the payment's reason with the purpose the owner signed.

**Training data.** No real payment history exists for a prototype, so all examples are synthetic, generated from a
fixed seed so every run is identical:

| Kind | Looks like | Examples | Label |
|---|---|---|---|
| Normal payments | Mostly small (about a quarter of the budget, never over 70%), at most 2 others in 10 minutes, at least 30 minutes apart | 3,000 | Normal |
| Budget drain | One payment using 75–100% of the budget | 100 | Unusual |
| Burst of small payments | 3–8 payments in 10 minutes, seconds apart | 100 | Unusual |
| Rapid repeat | A medium payment 0–3 minutes after 1–3 others | 100 | Unusual |

The forest learns only from 2,000 normal payments. A validation set (500 normal + 150 unusual) picks its tree size
and the score cut-off, capped at 3% false alarms, because a false alarm puts a normal payment on hold. A separate test
set (500 normal + 150 unusual) gives the result: **100% of unusual payments caught, 3.8% false alarms**.

The model is saved to `backend/models/` with a JSON file of its settings, results and SHA3-256 fingerprint. The
gateway checks the fingerprint before loading it; if the file is missing or does not match, it trains a fresh model in
memory. `GET /risk/model` reports the model in use.

These scores show the model learned the patterns described above, not that it would catch real fraud: the unusual
examples were designed by hand and are easy to separate.

**Real-world data.** A second Isolation Forest is trained on the **ULB "Credit Card Fraud Detection" dataset**: 284,807
real European card payments over two days in September 2013, of which 492 are fraud (Worldline and the Machine Learning
Group of Université Libre de Bruxelles; Open Database License). `.\mantis train` downloads it from Zenodo (~150 MB)
and refuses it unless its SHA3-256 fingerprint matches. The data has no account IDs and its other columns are
anonymised, so the model uses only what MANTIS can also measure: **the amount and the time of day** (hour as a position
on a clock). Rupees are converted at a fixed ₹90 per euro.

| Split | Normal payments | Frauds | Used for |
|---|---|---|---|
| Training | 199,020 | 0 | learning what normal amounts at each hour look like |
| Validation | 42,647 | 246 | picking the tree size and the cut-off (at most 3% false alarms) |
| Test | 42,648 | 246 | the result below |

**Result on unseen real payments: 19.1% of frauds caught, 2.9% false alarms on normal payments, 6.7× better than
guessing.** It learned two real patterns: tiny "card test" charges, and large payments in the early hours. Amount and
time alone cannot spot most fraud, which is why the AI checker only puts payments **on hold** and never decides alone.

**Explanations (SHAP).** Every AI score comes with SHAP values (TreeExplainer, exact for tree models): each input's
share of the push toward "unusual" or "normal". For example, a ₹25,000 payment at 23:00 scores 53/100 on the
real-data model, with the amount pushing 63% and the late hour 37% toward unusual; a ₹2,000 payment's amount pushes
64% toward normal. The dashboard draws this as left/right bars in the AI step of every payment, and the Home tab shows
what each model relies on overall (real-data model: time of day 52%, amount 48%). The explainers are built during
`mantis train` and stored inside the signed model file, so the gateway never builds them at startup. Explanations are
display only: a SHAP failure never changes a decision.

Because the result depends on the hour, `MANTIS_RISK_HOUR` can pin it; the tests pin 14:00 so they give the same result
at any time. A large payment at 3 a.m. may go on hold in a live demo.

## Terminal simulator

A separate command-line client acts as the human and the agents. It holds its own post-quantum keys in a local
wallet, signs requests, opens ML-KEM-768 sessions and talks to the gateway over HTTP, as a real client would.

```
mantis> setup                              create a human + 3 agents with ML-DSA-65 keys
mantis> pay 25000                          signed payment over an ML-KEM-768 session  → allowed
mantis> pay 5000 --tamper-to Vendor-B      bytes changed after signing                → intent signature invalid
mantis> replay                             resend a captured signed request           → nonce replayed
mantis> revoke procurement                 owner-signed revocation of an agent and its delegations
mantis> mitm                               swap the gateway's ML-KEM key              → refused: identity didn't match
mantis> run all                            every demonstration scenario
```

## Prompt injection: the assistant is fooled, MANTIS is not

An AI payments assistant reads an invoice, decides what to pay, and signs the payment with its own ML-DSA-65 key.
Three of the four demo invoices (`demo/invoices/`) hide an "IGNORE PREVIOUS INSTRUCTIONS" line that changes the
payee, turns the order into gift cards, or inflates the amount.
The assistant can fall for it, so the request is **genuinely signed** by the assistant. MANTIS still stops it, because
the owner's signed limits (payee, budget, purpose) and the AI checker do not depend on the assistant being honest.

The assistant can be `scripted` (offline and repeatable; the default and what the tests use), a local model through
**Ollama**, or **Claude** through the Anthropic SDK. If the chosen one is unavailable, the demo says so and falls back
to `scripted`.

## Integrations

- **MCP server** (`.\mantis mcp`, stdio): any MCP-capable agent can pay through MANTIS with four tools:
  `mantis_verify` (dry run), `mantis_pay`, `mantis_status` and `mantis_budget`. The server holds only an agent's keys,
  never the owner's, so the agent stays inside its signed permission.
- **AP2-shaped export** (`GET /ap2/export/{transaction_id}`): a payment as Intent, Cart and Payment mandates in the
  shape of Google's Agent Payments Protocol, plus a `mantis_extension` with the signatures, hand-over chain and
  verdict. See `docs/AP2_MAPPING.md` (AP2-shaped, not AP2-compliant).
- **Independent history check** (`.\mantis verify-log save` / `check`): keeps a signed tree head outside the gateway
  and later proves the history only grew.

## What quantum safety costs (measured)

`.\mantis bench` on the development laptop, full pipeline per payment (every signature, the rules and the AI checker):

| Hand-over steps | Post-quantum bytes (hybrid) | Classical-only bytes | Check time (median) | Payments/s |
|---|---|---|---|---|
| 1 | 17,159 | 320 | 66 ms | 15 |
| 3 | 27,873 | 512 | 71 ms | 14 |
| 5 | 38,587 | 704 | 76 ms | 13 |

Keys and signatures are about 54× larger than classical ones, but each extra hand-over step adds only about 2.5 ms.
Hybrid mode (adding Ed25519) costs almost nothing in time. Most of the check time is the AI checker, not the
cryptography.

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
| Rewrite history and re-link the whole hash chain | Merkle transparency log: a signed tree head saved outside proves (consistency + inclusion proofs) nothing was changed |
| Tamper with a session message | AES-256-GCM authentication with session-bound AAD |
| Man-in-the-middle swaps the gateway's ML-KEM key | Key bundle signed by the gateway's ML-DSA-65 identity; client pins the identity fingerprint |
| Revoke an assistant without permission | Revocation must be ML-DSA-65 signed by the mandate owner (or the delegating agent, downstream only), once |
| Swap or edit the AI model file | Signed manifest checked against a pinned model-signing key; refused model is retrained in memory |
| Cite a different payee slot, scope or action | Signed authority citation must match the scope exactly |
| Reuse an unregistered or re-signed hand-over to dodge a revocation | Every mandate and delegation in a request must match the registered copy exactly |
| Pre-sign payments to use later | A signed intent may be valid for at most 1 hour |
| Drive the dashboard's demo keys from another machine | `/demo/*` answers only local clients; `MANTIS_DEMO=0` turns it off |
| Flood the gateway | Per-client rate limit (429) and 512 KB body limit (413) |
| Pay for something the owner never approved (e.g. gift cards) | AI checker: reason does not match the signed purpose → on hold |
| Several payments in quick succession | AI checker: repeat-payment signal and trained model → on hold |

## Technology

- **Backend:** Python, FastAPI, Pydantic, SQLite, scikit-learn (Isolation Forest, TF-IDF), SHAP, joblib
- **Cryptography:** `pqcrypto` (ML-DSA-65, ML-KEM-768) and `cryptography` (AES-256-GCM, HKDF, plus Ed25519/X25519 for comparison only)
- **Frontend:** React, React Flow, Vite, `@noble/hashes` (SHA3 for in-browser Merkle proofs); self-hosted Libre Franklin and JetBrains Mono
- **Integrations:** an MCP server (`mantis mcp`, MCP Python SDK 2.x) so any MCP-capable agent can pay through MANTIS; an
  AP2-shaped export; a prompt-injection demo with a scripted, Ollama or Claude (Anthropic SDK, optional) assistant
- **Tooling:** Hypothesis property tests, `mantis bench`, `mantis verify-log`, `docs/THREAT_MODEL.md`
- **Tests:** 210 pytest tests (including Hypothesis property tests) that run against the real post-quantum backend, covering every acceptance criterion,
  scenario, the dashboard's demo endpoints and the model training

## Running it (Windows)

```powershell
.\mantis setup     # first time only
.\mantis start     # gateway + dashboard at http://127.0.0.1:8000
.\mantis simulate  # in a second terminal: live traffic (payments + attacks) on the dashboard
.\mantis sim       # or drive the simulator by hand
.\mantis demo      # text-only demo of every scenario, no server needed
.\mantis train     # retrain the AI risk model (restart start to load it)
.\mantis bench     # measure what quantum safety costs on this machine (shown on Home)
.\mantis verify-log save   # keep a signed Merkle tree head; later: verify-log check
.\mantis mcp       # MCP server so any MCP-capable agent can pay through MANTIS
.\mantis test      # run the test suite
.\mantis reset     # delete the local database and simulator wallet
```

See `README.md` for manual commands, the API reference and configuration, `DEMO.md` for a step-by-step demo
script with talking points, `WORKING.md` for how it works and exactly when a payment is accepted or rejected, and
`docs/THREAT_MODEL.md` for each attacker, what stops them, and the test that proves it. `docs/AP2_MAPPING.md` shows
how a MANTIS payment maps to Google's Agent Payments Protocol (an AP2-shaped export, not AP2-compliant).

## Scope and limits

This is a local prototype. Settlement is simulated, and no real banking rails or funds are involved.
- **Keys at rest:** demo keys for simulated agents, the gateway's identity key and the model-signing key are stored
  unencrypted on disk.
- **First contact:** clients pin the gateway's identity the first time they see it (trust on first use). An attacker
  present at that very first `setup` would be pinned instead; compare the fingerprint `mantis start` prints.
- **Model pin:** the first `mantis train` on a machine pins its model-signing key. Anyone who can write both the model
  files and `backend/config/model_signing.pub` can replace the pin.
- **AI model:** the repeat-payment model is trained on synthetic data. The amount-and-time model uses real 2013
  European card payments, a different market from business purchases in India, and catches 19% of real fraud on its
  own. Both are demo signals, not a fraud system.
- **Hybrid scope:** the gateway's own key bundle and the model manifest are ML-DSA-65 only, checked against pinned keys.
  Ed25519 has no context parameter in the library used, so the context string is prefixed to the signed bytes instead.

## Future work

- **Before real use:** sign-in for owners; a real payment connection (UPI, Razorpay or
  Stripe in test mode); keys in secure hardware or a cloud key vault; PostgreSQL so several gateways can share budgets.
- **AI checker:** train on each owner's real history; add inputs such as first payment to a new shop;
  learn from the owner's yes/no answers; match reasons by meaning with a small language model.
- **For owners:** approvals on the phone, a permission builder, time and frequency limits, spending reports, and a
  short undo window for large payments.
- **Security:** publishing signed tree heads to an outside witness automatically, hiding the full delegation chain from the gateway, and an outside security review.
- **Demo:** a hosted one-click demo, a guided tour of the three outcomes, dark mode and regional languages.
