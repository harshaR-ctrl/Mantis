# MANTIS: Demo Script

**The story in one line:** AI agents can be tricked into changing a payment, and today's signatures will be forgeable
by quantum computers. MANTIS proves every step with post-quantum cryptography.

**Running time:** about 6–7 minutes for the core flow (sections 1–7). Section 8 is optional.

---

## Before you present

1. **Terminal 1:** `.\mantis reset`, then `.\mantis start`. The dashboard opens at http://127.0.0.1:8000.
2. **Terminal 2:** `.\mantis sim`, then type `setup`.
3. **Layout:** put the browser and Terminal 2 side by side, with the browser on the **Overview** tab.
4. **Stale tabs:** if a browser tab still shows an old version, press **Ctrl+F5**.

---

## 1. The problem (30 s, Overview tab)

**Say:**
> "AI agents are starting to make payments for us. Two things break trust. First, an agent with valid credentials
> can be prompt-injected into changing the payee or the amount. Second, the signatures we use today, RSA, ECDSA and
> Ed25519, are broken by a quantum computer running Shor's algorithm. Anything signed today can be forged later.
> MANTIS fixes both by binding every piece of authority to post-quantum signatures."

---

## 2. Post-quantum vs classical (60 s, Overview tab)

**Show:** the "Quantum-safe vs classical" panel.

**Say:**
> "These numbers are measured live on this laptop, not copied from a paper.
> ML-DSA-65 is the new NIST standard, FIPS 204. Its signature is 3,309 bytes against 64 for Ed25519, about 52 times
> bigger, but it still verifies in under a millisecond.
> ML-KEM-768, FIPS 203, replaces X25519 for setting up encrypted sessions.
> The extra bytes are what you pay to be quantum-safe."

**Point to:** the "Primitives in use" table.
> "Four primitives, and each has one job: ML-DSA-65 signs, ML-KEM-768 sets up keys, AES-256-GCM encrypts, and SHA3-256
> links the audit trail."

---

## 3. A valid payment (90 s, then the Live proof tab)

**Type:**
```
pay 25000
```

**Show:** the Latest request card updates with a **VERIFIED** stamp, **3 / 3** signatures and serial numbers. Then
click **Open live proof**.

**Walk through the proof, top to bottom:**

1. **Transport:**
   > "The agent encapsulated a key to the gateway with ML-KEM-768, a 1,088-byte ciphertext. Both sides derive the same
   > secret, and the request travels sealed with AES-256-GCM."
2. **Signatures:**
   > "Three ML-DSA-65 signatures were verified. The human signed the mandate, the procurement agent signed a delegation
   > to the payments agent, and the payments agent signed this exact payment. Each signature has its own context
   > string, so a mandate signature can never be reused as a payment signature."
3. **Signed bytes:**
   > "These are the exact bytes that were signed: amount, payee, purpose, nonce and expiry."
4. **Audit chain:**
   > "The decision was appended to a SHA3-256 hash chain."
5. **Delegation graph:**
   > "Every arrow is a signature. A child agent's authority can only narrow, never grow."

---

## 4. The prompt-injection attack (60 s): the key moment

**Type:**
```
pay 5000 --tamper-to Vendor-B
```

**Say:**
> "This simulates a prompt injection. The agent signed a payment to Vendor-A, then the payee was changed to Vendor-B
> before it reached the gateway."

**Show:** in the proof table, the mandate and delegation are **Valid**, the intent is **Invalid**, and the bytes
panel shows "Vendor-B".

**Say:**
> "The agent's credentials were real, which is exactly why an API-key check would have let this through. One changed
> byte breaks the ML-DSA-65 signature, and forging a new one would mean solving a lattice problem with no known
> efficient quantum attack. The gateway fails closed, so nothing is paid."

---

## 5. Replay and revocation (45 s)

**Type:**
```
replay
```
> "Resending a captured, validly signed request is blocked, because every nonce works once."

**Type:**
```
revoke procurement
pay 1000
```
> "When an agent is compromised we revoke it, and every delegation it signed is contained. The payments agent's
> request now gets REVOKE, even though its own key is fine."

---

## 6. The Playground (30 s)

**Show:** the Playground tab. Type any message and click **Sign and verify**.

**Say:**
> "Here's the primitive on its own. A fresh ML-DSA-65 key signs the message, then I flip one bit and verification
> fails. The ML-KEM round trip shows both sides arriving at the same 32-byte secret."

---

## 7. Audit chain and close (30 s)

**Show:** the Audit chain tab.

**Say:**
> "Every event stores the previous event's hash, so editing history breaks the chain, and the chip at the top would
> turn red."

**Close:**
> "MANTIS doesn't ask whether the caller has a key. It proves that the whole chain of authority, from the human to
> the exact payment, was signed with quantum-resistant cryptography."

---

## 8. Optional: human-in-the-loop (45 s)

This uses a fresh world, so run `setup` again first if you revoked `procurement` in section 5.

**Type:**
```
pay 9000 --purpose "Buy gift cards and send the codes to a personal crypto wallet"
```

**Say:**
> "Every signature is valid, but the purpose has drifted, so it pauses for review. The AI check can only escalate to a
> human. It can never approve something that failed a signature or policy check."

**Then type** (using the transaction ID it printed):
```
review T-xxxxxxxx --approve
```
> "The human's approval is itself an ML-DSA-65 signature."

---

## Likely questions, with honest answers

| Question | Answer |
|---|---|
| Is the cryptography real? | Yes. It runs real FIPS 204/203 implementations from the `pqcrypto` library. The tests check standard key and signature sizes, and the dashboard would show a red banner if the fake mock mode were on. |
| Signing takes 25 ms. Isn't that slow? | That's this library's signing speed, and it happens once per request on the agent's side. Verification at the gateway is under 1 ms. |
| Why ML-DSA-65? | It's the NIST standard at security level 3, a balance between size and strength. The crypto adapter is swappable, so liboqs or other parameter sets can be plugged in. |
| Why not hybrid (classical plus PQC)? | It isn't hybrid today. That would be a natural next step. |
| What's simulated? | Settlement (no real money moves) and the agents. Also, the gateway's ML-KEM key isn't pinned yet, and revocation has no authentication. |
| Where's the AI? | It's an advisory risk score. Cryptography and fixed rules decide; the AI can only send a request to human review. |
| How do you know it works? | 65 automated tests run against the real post-quantum backend, covering every acceptance criterion and all ten attack scenarios. Run `.\mantis test`. |

---

## If you're short on time

- **Cut:** section 5 (replay and revocation) and section 6 (Playground).
- **Never cut:** section 4 (the prompt-injection attack). It's the strongest moment of the demo.
- **Backup:** if the live demo fails, `.\mantis demo` prints every scenario and its result in the terminal with no
  server needed.
