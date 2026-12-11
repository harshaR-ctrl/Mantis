# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Two audiences, served equally (confirmed):
- **Hackathon judges and demo viewers** who watch a short live pitch. The presenter drives requests from a terminal simulator, and viewers must grasp "this is real post-quantum cryptography protecting agent payments" within seconds.
- **Security and cryptography engineers** who inspect the details: which ML-DSA-65 signatures were verified, by whom, over which bytes, key and signature sizes, the ML-KEM-768 handshake, and the SHA3-256 audit chain.

Viewed mainly on a laptop screen (about 1440–1600px wide), up close (confirmed).

## Product Purpose

MANTIS (Quantum-Resistant Delegated Financial Authority) lets AI agents act with money on a person's behalf. A payment
executes only when the whole chain of authority (human mandate, then agent-to-agent delegations, then the exact
transaction intent) is proven with NIST post-quantum signatures and deterministic policy. Success means a viewer
clearly sees **how post-quantum cryptography is used**. It is not a threat-detection or fraud-scoring tool (confirmed
by the user).

## Positioning

Authority is bound to signed bytes with real FIPS 204 and FIPS 203 algorithms. The prototype does not simulate
cryptography: every verification, size and timing shown comes from the live library.

## Operating Context

- Local prototype on one CPU-only Windows laptop; gateway and dashboard at http://127.0.0.1:8000.
- A second terminal runs `mantis sim` (an HTTP client with its own post-quantum keys). The dashboard polls `/activity`
  every second and must reflect terminal actions live.
- Settlement is simulated; no real banking rails or funds.

## Capabilities and Constraints

- **Algorithms:** ML-DSA-65 (FIPS 204, level 3) signs mandates, delegations, intents, human reviews, registration
  proofs and session handshakes, each with its own context string. ML-KEM-768 (FIPS 203, level 3) establishes
  agent-to-gateway sessions, then HKDF-SHA3-256 derives the key for AES-256-GCM. SHA3-256 hash-links the audit trail.
- **API data available to the UI:**
  - `/crypto/info`: algorithms and live sizes
  - `/crypto/benchmark`: measured comparison with Ed25519 and X25519
  - `/crypto/playground`: sign, tamper and KEM round trip
  - `/activity`: audit events, crypto operation counters and chain status
  - `/transactions/{id}`: per-request `crypto_trace`, channel and audit link
  - `/mandates/{id}/view`: the delegation graph
  - `/demo/*`: scenario runner
- **Authorization outcomes** (ALLOW, CHALLENGE, BLOCK, REVOKE) exist but are secondary to the cryptography.
- **Stack:** React 19, React Flow (`@xyflow/react`), Vite; served by FastAPI from `frontend/dist`.
- **Pipeline:** fails closed. Stages after the first cryptographic failure are not run and should read as "not
  reached".

## Brand Commitments

- Name: MANTIS. Full name: Quantum-Resistant Delegated Financial Authority.
- Must never present mock cryptography as real. When the mock backend is active, a prominent "not post-quantum"
  warning is required.

## Evidence on Hand

- Measured on this machine: ML-DSA-65 public key 1,952 B, signature 3,309 B, verify about 0.4–0.7 ms, sign about
  25–32 ms (pqcrypto). Ed25519 signature 64 B. ML-KEM-768 ciphertext 1,088 B. X25519 public share 32 B.
- 65 passing tests that run against the real backend.
- Project description: `desc.md`. Design specs: `MANTIS_Documentation/`.
- Do not fabricate users, testimonials, deployments or benchmarks beyond the live measurements.

## Product Principles

1. Cryptography first: every screen answers "which post-quantum primitive proved what".
2. Show real bytes and real measurements, never decorative stand-ins.
3. Glanceable for a pitch, inspectable for an expert: summary on top, proof one step deeper.
4. Fail closed, visibly: invalid or not-reached steps are explicit.
5. AI risk is advisory and must never look like the source of authority.

## Accessibility & Inclusion

Status is never conveyed by color alone (icon plus text label). Keyboard focus visible. Respect reduced motion.
