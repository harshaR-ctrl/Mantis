# How MANTIS Works

MANTIS puts a **post-quantum signature on every piece of authority**, so a payment goes through only if a chain of
signatures leads from the human all the way to the exact request.

---

## 1. Everyone gets a post-quantum key

- **Who:** the human and each AI agent (procurement, payments, research).
- **Key pair:** each one generates an **ML-DSA-65** key pair (FIPS 204, NIST level 3).
- **Registration:** the public key is registered with the gateway, along with a signature proving the registrant
  really holds the secret key.
- **Secret keys:** they never leave their owner. In this prototype, the terminal simulator's wallet file holds them.

## 2. Authority is granted by signing it

1. **The mandate:** the human signs it, for example "spend up to ₹50,000 on office equipment from Vendor-A, until
   tomorrow". This grants authority to the procurement agent.
2. **A delegation:** the procurement agent signs one that passes part of that authority to the payments agent,
   e.g. "purchase only, up to ₹30,000". A delegation can only *narrow* authority, never widen it.
3. **The payment intent:** when the payments agent wants to pay, it signs a request containing the exact amount,
   payee, purpose, a one-time nonce, an expiry, and which delegations it relies on.

**What exactly gets signed:**

- **Canonical form:** each object is converted to one fixed byte format (sorted keys, no spaces, integer amounts in
  paise), so the signer and the verifier always see identical bytes.
- **Context label:** each signature also carries a label such as `MANTIS/v1/mandate`, `MANTIS/v1/delegation` or
  `MANTIS/v1/intent`, so a signature for one kind of object can never be reused as another.

## 3. The request travels over a quantum-safe channel

0. **Is it the real gateway?** The gateway has a long-lived **ML-DSA-65 identity key**. On every start it signs its
   new ML-KEM-768 public key, with a key ID and an expiry (context `MANTIS/v1/gateway-kem`). The simulator pinned the
   identity key's SHA3-256 fingerprint at `setup`; before every session it checks the signature, the expiry and the
   fingerprint, and refuses to connect on any mismatch ("The gateway's identity didn't match. Refusing to connect.").
   `mitm` in the simulator shows both refusals.
1. **Key exchange:** the agent encapsulates a fresh secret to the gateway's **ML-KEM-768** public key (FIPS 203),
   producing a 1,088-byte ciphertext.
2. **Shared key:** both sides turn that secret into an encryption key using **HKDF-SHA3-256**. The fingerprint of
   the signed key bundle goes into the derivation, so a session can never be mixed with another gateway key.
3. **Encryption:** the request goes over encrypted with **AES-256-GCM**, and so does the reply. Tampering with the
   ciphertext makes decryption fail.

## 4. The gateway checks everything, in order

```
identity → mandate signature → every delegation signature → intent signature → rules → AI risk → verdict
```

- **Signatures:** each one is verified with ML-DSA-65 against the registered public key. If any byte changed after
  signing, verification fails and the gateway stops there. It **fails closed**: later checks are marked "not reached".
- **Rules:** deterministic checks for expiry, the one-time nonce, revocation, the allowed payee, the allowed action,
  the cited authority, and per-payment and cumulative budgets. The **cited authority** is part of the signed request:
  the scope it draws budget from (the last hand-over, or the owner's permission), the payee's position in that scope's
  signed list, and the action. If the citation doesn't match exactly, the payment is rejected. A payee that isn't on
  the owner's signed list is always rejected.
- **AI risk:** an advisory score. It can put a payment **on hold** for human review; it can never approve one.
- **Verdict:** one of **Accepted**, **Rejected** or **On hold** (see below).

`/verify` (dry run) and `/execute` use exactly the same pipeline; only `/execute` can settle.

## 5. Every decision is chained into the audit log, and the log is a Merkle tree

- **Linking:** each event stores the **SHA3-256** hash of the event before it, so editing or deleting history breaks
  the chain.
- **Verification:** the dashboard re-checks the chain on every update (new records each time, everything every 5 seconds).
- **Merkle tree:** the records are also the leaves of an RFC 6962-style Merkle tree (SHA3-256). The gateway signs its
  root (a "tree head") with its ML-DSA-65 identity key. Anyone who saved a tree head can later prove, from outside and
  without the database, that every record it covered is unchanged (`mantis verify-log check`), even if an insider
  rebuilt the whole hash chain. The History tab can prove any single record in your browser.

---

## When is a payment accepted or rejected?

### Accepted: everything below is true

1. **The agent is real.** The requesting agent is registered and hasn't been revoked.
2. **The human's mandate is genuine.** Its ML-DSA-65 signature matches the human's key, and the payment points at
   that mandate.
3. **The delegation chain is intact.** Every hop from the procurement agent to the requesting agent is:
   - signed (ML-DSA-65) by the parent
   - linked in the right order
   - no wider in scope than its parent
   - not revoked
4. **The payment itself is untouched.** The agent's ML-DSA-65 signature matches the exact bytes received: amount,
   payee, purpose, nonce and expiry.
5. **The rules allow it:**
   - nothing has expired (mandate, delegation or the request)
   - the nonce hasn't been used before
   - the payee is on the mandate's list, e.g. Vendor-A
   - the agent is allowed to purchase (the research agent can only compare)
   - the amount is within the agent's budget (₹30,000 for the payments agent)
   - total spending stays within the delegation budget (₹30,000) and the mandate budget (₹50,000)
6. **The AI risk score is below 60/100.**

If all of these hold, the result is **Accepted** and the payment is settled (simulated).

### Rejected: any one of these is enough

| What happened | Example in the demo |
|---|---|
| A signed field was changed after signing | `pay 5000 --tamper-to Vendor-B` |
| A mandate or delegation signature doesn't match | a forged or edited mandate |
| An agent handed on more authority than it had | the multi-hop scenario |
| The same signed request was sent twice | `replay` |
| Over budget, in one payment or in total | `pay 40000` (over the ₹30,000 delegation) |
| Payee not on the mandate | paying someone other than Vendor-A |
| The agent isn't allowed to purchase | the research agent trying to pay |
| Anything has expired | the expired-mandate scenario |
| An agent in the chain is revoked (an owner-signed block) | `revoke procurement`, then `pay 1000` |
| The request cites the wrong part of the permission | an intent whose `authority` names another scope, payee slot or action |
| The permission or a hand-over was never registered (or differs from the registered copy) | a re-signed hand-over reusing a revoked one's ID |
| The signed request is valid for more than an hour | a request pre-signed to be used next week |
| The agent isn't registered | an unknown agent |

When rejected, no money moves. The dashboard shows the reason in plain English, for example "The payment was changed
after the agent signed it."

### On hold: the in-between case

Everything above passes, but the **AI risk score is 60 or higher**. For example, the purpose has drifted from what the
human approved ("buy gift cards…"), or many payments arrive in quick succession. The money is reserved but not paid,
and the human decides:

- `review <tx> --approve` signs an approval with the human's ML-DSA-65 key, and the payment becomes **Accepted**.
- `review <tx> --reject` makes it **Rejected**.

### The key rule

**The AI can only put a payment on hold. It can never accept one.** A failed signature or broken rule is rejected no
matter what the AI score says. Even with the AI switched off (`MANTIS_AI_ENABLED=0`), every signature and rule still
applies.

---

## What the intent signature does and doesn't prove

The assistant's signature proves the request **wasn't changed after the assistant signed it**. It cannot prove the
assistant wasn't fooled *before* signing: a prompt-injected assistant signs exactly what it was tricked into. What stops
a hijacked assistant is everything around the signature: the owner's signed limits (payee list, budget, action, expiry),
the cited authority, and the AI checker that holds unusual payments for the owner. The Try it tab's "Trick the
assistant" (and `mantis sim agent invoice ...`) shows this with four sample invoices in `demo/invoices/`.

## Why this beats a normal API-key check

- **Prompt injection:** if an agent is injected into changing "Vendor-A" to "Vendor-B", its credentials are still
  valid, but the bytes no longer match its signature, so the payment is rejected.
- **Quantum attacks:** ML-DSA-65 and ML-KEM-768 are lattice-based NIST standards (FIPS 204/203). Unlike RSA, ECDSA
  or Ed25519, no known quantum algorithm breaks them. Signatures made today stay unforgeable.

---

## How the pieces fit on your machine

```
Terminal 2: .\mantis sim  ──(signs with its own keys, ML-KEM session)──▶  Gateway (FastAPI, port 8000)
                                                                             │  verifies, decides, records
Browser: dashboard  ◀──(polls /activity every second)───────────────────────┘
```

| Piece | Code | Job |
|---|---|---|
| Crypto adapter | `backend/mantis/crypto.py` | ML-DSA-65, ML-KEM-768, AES-256-GCM, SHA3-256, canonical bytes |
| Gateway | `backend/mantis/gateway.py` | Registry, delegations, the verification pipeline, policy, settlement, signed revocation, the signed ML-KEM key and sessions |
| Long-lived keys | `backend/mantis/keys.py` | The gateway's ML-DSA-65 identity key and the model-signing key |
| AI risk | `backend/mantis/risk.py`, `backend/mantis/train.py` | Trained Isolation Forest, loaded from `backend/models/` only if its signed manifest verifies under the pinned key, + TF-IDF purpose drift (advisory only) |
| Audit chain | `backend/mantis/audit.py` | SHA3-256 hash-linked events and verification |
| Simulator | `backend/mantis/client.py`, `sim.py` | The human and agents, holding their own keys |
| API | `backend/mantis/api.py` | FastAPI routes |
| Dashboard | `frontend/src/App.jsx` | Shows each request's cryptographic proof and verdict |

## See also

- `DEMO.md`: a step-by-step demo script with talking points.
- `desc.md`: the project description.
- `README.md`: setup, API reference and configuration.
