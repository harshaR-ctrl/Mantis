# MANTIS threat model

Organized by attacker. For each one: what they can do, which layer stops them, the test or demo that shows it, and
what remains out of scope. Test names refer to files in `backend/tests/`. This is a local prototype; nothing here
claims compliance or production readiness.

**Assets:** the owner's money (budgets, payees, purpose); the integrity of each payment request; the truth of the
payment history; the AI checker's verdicts.

**Trust anchors:** each person's and assistant's ML-DSA-65 (and, in hybrid mode, Ed25519) key; the gateway's ML-DSA-65
identity key, pinned by clients at setup; the model-signing key, pinned in `backend/config/`.

---

## 1. Hijacked (prompt-injected) assistant

**Can do:** anything its own key can sign. An injected instruction can make it change the payee, the amount or the
purpose *before* it signs, or try to spend more often or more than intended.

**Stopped by:**
- the owner's signed mandate and every signed hand-over limit payee, action, per-payment and cumulative budget;
  anything outside them is rejected (`test_gateway.py`, `test_properties.py::test_no_sequence_of_payments_can_exceed_the_delegated_budget`);
- the intent must cite the exact clause it relies on (`test_gateway.py::test_intent_cites_the_scope_payee_and_action_it_relies_on`);
- a payee missing from the owner's signed list is always rejected (`test_gateway.py::test_payee_not_on_the_owners_signed_list_is_always_rejected`);
- a reason that doesn't match the signed purpose, an unusual amount for the time of day, or a burst of payments puts
  the payment **on hold** for the owner (`test_api.py`, `test_simulate.py`, `traffic.py` stories `purpose_drift`, `burst`);
- signed requests expire within an hour and work once (`test_hardening.py::test_intent_cannot_be_presigned_far_into_the_future`,
  `test_gateway.py::test_replayed_nonce_blocks`).

**Demo:** `.\mantis simulate`; Try it tab, "Strange reason: gift cards".

**Out of scope:** a hijacked assistant can still spend *within* its delegated limits on an allowed payee with a
plausible reason. The intent signature proves the request wasn't changed after signing; it cannot prove the assistant
wasn't fooled before signing. The limits and the AI checker are what contain that.

## 2. Attacker who changes a request after the assistant signed it

**Can do:** rewrite payee, amount or purpose in transit or in a compromised component between assistant and gateway.

**Stopped by:** ML-DSA-65 (and Ed25519 in hybrid mode) over canonical bytes; any single changed byte breaks the
signature (`test_properties.py::test_changing_any_single_byte_of_a_signed_intent_breaks_both_signatures`).
Context strings stop a signature for one object type being reused as another
(`test_crypto.py::test_context_string_registry_is_unique_and_versioned`, `test_hybrid.py::test_ed25519_signature_is_context_separated`).

**Demo:** `pay 5000 --tamper-to Vendor-B`.

## 3. Malicious middle assistant in the hand-over chain

**Can do:** sign hand-overs to others, try to give away more than it was given, or keep using authority after it is
revoked.

**Stopped by:**
- scope can only narrow at every hop: budget, payees, actions, expiry
  (`test_properties.py::test_a_delegation_is_accepted_exactly_when_it_does_not_widen_its_parent`,
  `test_properties.py::test_no_hop_can_grant_more_budget_than_its_parent_had`);
- every hand-over in a request must be the exact registered one, so a re-signed copy can't dodge a revocation
  (`test_hardening.py::test_a_resigned_copy_of_a_registered_delegation_is_rejected`);
- the owner, or the assistant above it, can revoke it with a signed revocation; everything it handed on is contained
  (`test_revocation.py`). A child cannot revoke its parent, and revocations are scoped to the owner's mandate.

**Demo:** `revoke procurement`, then `pay 1000`.

## 4. Network attacker (man in the middle)

**Can do:** read, replay, drop or alter traffic; impersonate the gateway.

**Stopped by:**
- requests travel in an ML-KEM-768 session, sealed with AES-256-GCM; the session key is bound to the signed key bundle
  (`test_gateway_identity.py::test_session_key_depends_on_the_bundle`);
- the gateway's ML-KEM key is signed by its pinned ML-DSA-65 identity; a swapped, re-signed, tampered or expired bundle
  is refused (`test_gateway_identity.py`);
- replayed requests fail the one-time nonce (`test_gateway.py::test_replayed_nonce_blocks`).

**Demo:** `mitm`.

**Out of scope:** trust on first use. An attacker present at the very first `setup` would be pinned instead; compare the
fingerprint `mantis start` prints with the one `setup` shows. There is no TLS; the gateway binds to 127.0.0.1.

## 5. Database insider

**Can do:** edit, delete or reorder records in `mantis.db`, and even recompute the whole SHA3 hash chain so it still
looks intact from the inside.

**Stopped by:**
- the SHA3-256 hash chain catches edits that don't re-link it
  (`test_gateway.py::test_every_outcome_is_hash_linked_and_tampering_is_detected`,
  `test_simulate.py::test_chain_status_stays_correct_while_verifying_incrementally`);
- the Merkle transparency log: a signed tree head saved outside proves (consistency proof) that history only grew and
  (inclusion proofs) that each record is unchanged, even after a full re-link
  (`test_merkle.py::test_outside_verifier_catches_an_edited_or_fully_rewritten_history`,
  `test_properties.py::test_merkle_proofs_hold_for_any_size_and_fail_for_any_changed_leaf`).

**Demo:** `verify-log save`, `sim tamper-history --seq 5 --rewrite` (on a throwaway database), `verify-log check`.

**Out of scope:** an insider who edits before anyone saved a tree head covering that record; tree heads are not yet sent
to an outside witness automatically. An insider holding the gateway's identity key can sign false tree heads from now
on, but still can't make them consistent with tree heads already saved.

## 6. Compromised AI model file

**Can do:** replace `risk_model.joblib` to make fraud look normal, or plant a malicious pickle.

**Stopped by:** a manifest signed (ML-DSA-65, `MANTIS/v1/model`) by a key kept outside the repository and checked
against the pinned public key *before* anything is unpickled. A swapped model, an edited manifest, or a manifest signed
by another key is refused, logged, and replaced by a model trained in memory (`test_train.py`). And the AI can only hold
a payment, never approve one (`test_gateway.py::test_low_ai_risk_never_rescues_a_failed_hard_check`).

**Out of scope:** someone who can write both the model files and `backend/config/model_signing.pub` can replace the pin.

## 7. Future quantum attacker

**Can do:** run Shor's algorithm: forge RSA/ECDSA/Ed25519 signatures, break X25519 key exchange, and decrypt traffic
recorded today ("harvest now, decrypt later").

**Stopped by:** ML-DSA-65 (FIPS 204) for every signature and ML-KEM-768 (FIPS 203) for session keys; AES-256 and
SHA3-256 keep about 128-bit security against Grover's algorithm. In hybrid mode Ed25519 is an *extra* requirement,
never a replacement: breaking it alone gains nothing (`test_hybrid.py`).

**Out of scope:** an undiscovered break of ML-DSA or ML-KEM themselves; hybrid mode covers the signature side of that
risk.

## 8. Someone else on the network using the dashboard's demo keys

**Can do:** the `/demo/*` endpoints sign with keys the server holds (pay, approve, revoke for dashboard-made worlds).

**Stopped by:** those endpoints answer only local clients and can be switched off with `MANTIS_DEMO=0`
(`test_hardening.py::test_demo_endpoints_are_local_only`, `test_hardening.py::test_demo_endpoints_can_be_switched_off`).

## 9. Denial of service

**Can do:** flood the gateway or send huge bodies.

**Stopped by:** a per-client rate limit (429) and a 512 KB body limit (413) (`test_hardening.py`).

**Out of scope:** distributed floods; there is one gateway process and one SQLite file.

---

## Known gaps, summarised

- Keys at rest (wallet, gateway identity, model signing) are unencrypted JSON files.
- Trust on first use for the gateway identity; no TLS.
- No owner sign-in; registration is open (anyone can register a key, but it only carries their own authority).
- Tree heads are not automatically sent to an outside witness.
- The AI checker learns from synthetic repeat-payment data and 2013 European card data; it is a helper signal.
- Settlement is simulated.
