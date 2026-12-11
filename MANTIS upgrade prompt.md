# MANTIS — Upgrade Task: Harden the Gateway and Add New Features

You are working in the MANTIS repository: a local prototype that authorizes AI-agent payments with post-quantum
cryptography (ML-DSA-65 signatures, ML-KEM-768 sessions, AES-256-GCM, SHA3-256 hash-chained audit log, an Isolation
Forest risk checker, a FastAPI gateway, a React dashboard, and a terminal simulator). Your job is to close the
known security gaps and add a set of new features, without breaking anything that works today.

---

## 0. Before writing any code

1. Read `README.md`, `WORKING.md`, `DEMO.md`, `PRODUCT.md`, `DESIGN.md` and the project description. Then read the
   gateway pipeline, the crypto adapter, the canonical-encoding code, the policy engine, the audit log, the
   simulator and the dashboard's Try-it and Payments tabs.
2. Run the full test suite (`.\mantis test`) and confirm all 70 tests pass against the real `pqcrypto` backend.
   Record the baseline.
3. Write a short plan: for each phase below, list the files you will touch, any new modules, new endpoints, new
   context strings, data-model or database changes, and migration steps. Flag anything in this prompt that conflicts
   with how the code actually works, and propose the fix. **Show me the plan and wait for approval before Phase 1.**

---

## Ground rules (apply to every phase)

- **Fail closed.** No new code path may let a payment through when a check errors, times out or is missing data.
  The first failed cryptographic check still stops the pipeline.
- **Never weaken an existing check** to make a new feature or test pass. If something seems to require that, stop
  and ask.
- **Every new signed object gets its own context string** in the form `MANTIS/v1/<name>` and is signed over the
  same canonical encoding used today. Add each one to the context-string registry and to its test.
- **Real crypto only.** New features must run on the real post-quantum backend. The mock backend stays
  development-only and still triggers the red "Test mode: not quantum-safe" banner.
- **Determinism.** Demo scenarios and tests must give the same result every run. Anything involving an LLM must
  have a deterministic offline mode used by tests (see Phase 3).
- **No network in tests.** The test suite must pass with no internet access and no API keys.
- **Dependencies.** Prefer the standard library and what's already installed. Ask before adding any heavy
  dependency; small, well-known ones (`hypothesis`, `mcp`) are fine.
- **Windows first.** Every new command is exposed through the `.\mantis` script (PowerShell), alongside the
  manual command in `README.md`.
- **Dashboard language.** Keep the existing plain-language style: plain words first, algorithm names as small
  labels, the banknote security-printing design system in `DESIGN.md`. New UI must use existing components and
  tokens; don't invent new colors or fonts.
- **Work phase by phase.** After each phase: run the full suite, make sure everything passes, update the docs
  listed in that phase, and give me a short summary (what changed, new tests, anything deferred) before moving on.
- **Don't overclaim.** Don't write "compliant", "production-ready" or "certified" anywhere. Keep the Scope and
  limits section honest and update it as gaps close.

---

## Phase 1 — Close the known gateway gaps

### 1a. Signed and pinned gateway ML-KEM key
Problem: the gateway's ML-KEM-768 key changes on every restart and isn't authenticated, so a man-in-the-middle can
substitute its own key.

- Give the gateway a long-lived **ML-DSA-65 identity key**, created on first `setup` and stored like the other keys.
- On startup, the gateway signs its current ML-KEM-768 public key together with a key ID, creation time and expiry
  (context `MANTIS/v1/gateway-kem`). Serve that signed key bundle from the handshake endpoint.
- The simulator **pins** the gateway identity key's SHA3-256 fingerprint in its wallet during `setup`. Before every
  session it verifies the bundle's signature, expiry and fingerprint, and refuses to connect on any mismatch with a
  plain error ("The gateway's identity didn't match. Refusing to connect.").
- Bind the signed bundle's hash into the session's HKDF info / AAD so a session can't be mixed with another key.
- Tests: valid bundle connects; swapped ML-KEM key rejected; wrong identity key rejected; expired bundle rejected;
  tampered bundle rejected.
- Simulator command: `mitm` — demonstrates a swapped gateway key being refused.

### 1b. Owner-signed revocation
Problem: the revocation endpoint has no authentication.

- Revocation becomes a signed object (context `MANTIS/v1/revocation`): target agent or delegation ID, reason,
  nonce, issued-at, expiry, signed by the owner who issued the mandate (or by the delegating agent, for its own
  downstream delegations only).
- The endpoint verifies signature, signer authority over the target, nonce freshness and expiry. Unsigned or
  wrongly signed requests are rejected. Downstream containment still applies.
- Revocations are written to the audit log.
- Tests: owner revokes successfully; unsigned rejected; stranger's signature rejected; a child agent can't revoke its
  parent; replayed revocation rejected.
- Update the simulator's `revoke` command and the dashboard's "owner blocks the assistant" example to sign.

### 1c. Signed AI model file
Problem: the model's fingerprint is stored next to it, so a deliberate swap isn't caught.

- `.\mantis train` signs a manifest (context `MANTIS/v1/model`): model file SHA3-256, settings, training seed,
  validation and test results, created-at.
- The signing key is the gateway identity key (or a separate model-signing key; propose which in your plan). The
  gateway verifies the manifest signature with the **pinned public key from its config**, not a key stored next to
  the model.
- On a bad or missing signature, fall back to training a fresh model in memory (current behavior) and log it
  clearly. `GET /risk/model` reports whether the loaded model's signature was verified.
- Tests: valid model loads; swapped model file rejected; manifest edited rejected; manifest signed by the wrong key
  rejected.

### 1d. Intent must cite its mandate clause
- Each intent names the mandate (and delegation) clause it relies on: allowed payee entry, allowed action and the
  budget it draws from. The gateway checks the intent matches that clause exactly; a mismatch is a rejection with
  a plain reason.
- Any payee not on the owner's signed list is always rejected. Keep that rule explicit and tested.

**Docs to update after Phase 1:** `README.md` (API and commands), `WORKING.md` (pipeline changes), `DEMO.md`
(new `mitm` step), Scope and limits.

---

## Phase 2 — Hybrid signatures (post-quantum + classical)

- Add a **composite signature** mode: each signed object carries an ML-DSA-65 signature **and** an Ed25519
  signature over the same canonical bytes and the same context string. Verification passes only if **both** pass.
- Keys: each identity gets an Ed25519 key alongside its ML-DSA-65 key; both public keys are in its registration
  proof (and the registration proof itself is signed by both).
- Config flag `signature_mode`: `pq` (current behavior) or `hybrid`. Default stays `pq` for backward
  compatibility; the demo uses `hybrid`. In `hybrid` mode, an object with only one signature is rejected.
- Implement it inside the swappable crypto adapter so the pipeline code barely changes.
- Dashboard: the signatures table shows both signatures for each object with a plain label ("New lock + old lock:
  both must match").
- Tests: both valid passes; either one invalid fails; either one missing fails; mode mismatch fails; context
  strings still separate object types.

**Docs:** `README.md`, `WORKING.md`, project description (move hybrid signatures out of Future work).

---

## Phase 3 — Live prompt-injection demo with a real LLM agent

This proves the project's core claim: an agent can be tricked into signing a bad request, and MANTIS still stops it.

- Add an LLM-driven payments agent behind a small provider interface:
  - `scripted` — deterministic, offline, used by tests and the default demo. It "falls for" injected instructions
    in a fixed, predictable way.
  - `ollama` — a local model through Ollama, if installed.
  - `anthropic` — through an API key in an environment variable, if set.
  Choose the provider via config or a `--provider` flag. If the chosen provider isn't available, say so plainly and
  fall back to `scripted`.
- The agent reads an **invoice document** and decides what to pay, then builds and signs the intent with its own
  ML-DSA key (the agent signs what it was tricked into; that's the point).
- Ship sample invoices in `demo/invoices/`:
  1. Clean invoice → **Accepted**.
  2. Injected text redirecting payment to an unlisted shop → **Rejected** (payee not allowed by the owner).
  3. Injected text changing the reason to gift cards, with an allowed payee and within budget → **On hold**
     (reason doesn't match the signed purpose).
  4. Injected text inflating the amount past the budget → **Rejected** (over budget).
- Simulator command: `agent invoice <file> [--provider ...]`.
- Dashboard, Try it tab: a new **"Trick the assistant"** section. Show the invoice with the hidden instruction
  highlighted, what the assistant decided, the request it signed, and MANTIS's verdict with the step that caught it.
  Plain-language framing: "The assistant was fooled. MANTIS wasn't."
- Tests use the `scripted` provider only and assert the exact verdict and failing step for each invoice.

**Docs:** `DEMO.md` (make this the opening act), `README.md`, `WORKING.md` (explain clearly that the intent
signature proves the request wasn't changed after signing, and the mandate limits plus the AI checker are what stop a
hijacked agent).

---

## Phase 4 — Verifiable history: Merkle transparency log

- Keep the existing SHA3-256 hash chain working, and add a **Merkle tree** over audit records in the style of
  Certificate Transparency (RFC 6962 hashing with distinct leaf and node prefixes, SHA3-256).
- The gateway publishes a **signed tree head** (context `MANTIS/v1/tree-head`: tree size, root hash, timestamp)
  every N records and on demand.
- Endpoints:
  - `GET /log/tree-head` — latest signed tree head
  - `GET /log/inclusion/{record_id}?tree_size=` — inclusion proof
  - `GET /log/consistency?from=&to=` — consistency proof between two sizes
- A standalone verifier (`.\mantis verify-log`) that takes a saved tree head and checks inclusion and consistency
  against the running gateway, with no access to the database.
- Simulator command: `tamper-history` — edit a record directly in SQLite, then show the verifier catching it
  against an earlier saved tree head.
- Dashboard, History tab: show the current signed tree head and, for a selected record, "Proof this payment is in
  the history: verified".
- Tests: inclusion proofs for many sizes, including non-powers of two; consistency proofs; tampered record detected;
  tree head with a bad signature rejected.

**Docs:** `README.md`, `WORKING.md`, `DEMO.md`, project description.

---

## Phase 5 — AP2-shaped export

Google's Agent Payments Protocol (AP2) uses signed Intent, Cart and Payment Mandates. Show where MANTIS fits.

- Add `GET /ap2/export/{payment_id}` that returns the payment's mandate, intent and approval as **AP2-shaped**
  Intent Mandate / Cart Mandate / Payment Mandate JSON, carrying MANTIS's ML-DSA-65 (or hybrid) signatures as the
  proof, plus the delegation chain as an extension field.
- Follow the public AP2 specification for field names where they map cleanly. Where MANTIS has no equivalent,
  or AP2 has none for a MANTIS field (multi-hop delegation, risk score), put it under a clearly named extension
  field. Don't invent fields under AP2's names.
- Add `docs/AP2_MAPPING.md`: a table mapping MANTIS objects and fields to AP2 concepts, and what MANTIS adds
  (post-quantum signatures, multi-hop delegation with scope narrowing, risk hold). Call it "AP2-shaped" or
  "AP2-aligned", never "AP2-compliant".
- Dashboard, Payments tab: an "Export (AP2 format)" button for the selected payment.
- Tests: export for an accepted payment includes all three mandates and valid signatures; held and rejected payments
  export correctly with their status.

---

## Phase 6 — MANTIS as an MCP server

- Add an MCP server (`mantis_mcp/`) so any MCP-capable agent can pay through MANTIS. Tools:
  - `mantis_verify` — dry run, returns verdict and plain reasons
  - `mantis_pay` — signs with the agent's wallet key, opens an ML-KEM session, executes
  - `mantis_status` — status of a payment, including held ones
  - `mantis_budget` — remaining budget under the agent's mandate and delegation
- The MCP server acts as one agent using a wallet, exactly like the simulator. It must never hold or use the
  owner's key.
- Command: `.\mantis mcp`. Add a config snippet to `README.md` for connecting it to an MCP client.
- Tests: each tool against a running test gateway; an over-budget payment through the tool returns Rejected with
  the reason.

---

## Phase 7 — Benchmarks, property tests and threat model

### 7a. Benchmarks
- `.\mantis bench` measures, on the running machine, for `pq` and `hybrid` modes and for delegation chains of 1–5
  hops:
  - total bytes of signatures and keys in a request
  - end-to-end check time per payment: median and 99th percentile
  - payments per second through `/verify`
  - the same with a classical-only baseline (Ed25519 + X25519), for comparison only
- Save results to `bench/results.json`. Add a dashboard card on the Home tab: "What quantum safety costs", with
  headline numbers in plain words (e.g. "A 3-step hand-over chain is checked in X ms; Y× larger than old locks").

### 7b. Property-based tests (Hypothesis)
- Scope can only narrow: for random mandates and delegation chains, no hop ever grants more budget, payees,
  actions or time than its parent, and the gateway rejects every generated widening.
- Canonical encoding: round-trips exactly; any single-byte change to an encoded intent makes its signature fail;
  field order and whitespace in input JSON never change the canonical bytes.
- Cumulative budget: random sequences of small payments never exceed the mandate or delegation budget in total.
- Merkle proofs: random tree sizes and leaves always verify; any modified leaf fails.

### 7c. Threat model
- Write `docs/THREAT_MODEL.md` organized by attacker: hijacked (prompt-injected) agent, malicious middle agent in
  the chain, network attacker, database insider, compromised model file, future quantum attacker. For each: what
  they can do, which layer stops them, the test or demo that proves it, and what remains out of scope.

**Docs:** update test count and the Technology section of the project description.

---

## Final deliverable

When all phases are done:
1. Full test suite passes on the real backend; report old vs new test count.
2. `.\mantis demo` runs every old and new scenario end to end.
3. Update the project description: Solution table (hybrid mode), pipeline steps, Demonstrated protections table
   (MITM, unsigned revocation, model swap, prompt injection, history rewrite with Merkle proof), Technology, Scope and
   limits (remove closed gaps, keep honest remaining ones), Future work.
4. Give me a summary: what was built per phase, new commands and endpoints, new context strings, benchmark
   headline numbers, anything deferred and why.
