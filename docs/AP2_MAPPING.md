# MANTIS and AP2 (Agent Payments Protocol)

`GET /ap2/export/{transaction_id}` (and **Export (AP2 format)** on the Payments tab) returns a MANTIS payment as
**AP2-shaped** Intent, Cart and Payment mandates. Field names come from the AP2 Python SDK
(`google-agentic-commerce/AP2`, `code/sdk/python/ap2/models/mandate.py` and `payment_request.py`), under AP2's data keys
(`ap2.mandates.IntentMandate`, `ap2.mandates.CartMandate`, `ap2.mandates.PaymentMandate`).

This export is **AP2-shaped, not AP2-compliant**. MANTIS has no merchant-signed cart and no SD-JWT user credential, so
those AP2 fields stay empty. MANTIS's own proof travels in a clearly named `mantis_extension`, never under an AP2 name.

## Field mapping

| AP2 object · field | Filled from MANTIS | Notes |
|---|---|---|
| IntentMandate · `natural_language_description` | mandate `purpose` | signed by the owner (ML-DSA-65) |
| IntentMandate · `merchants` | mandate `allowed_beneficiaries` | |
| IntentMandate · `intent_expiry` | mandate `expires_at` | |
| IntentMandate · `user_cart_confirmation_required` | `false` | AP2 requires `true` only for unsigned intents; the MANTIS mandate is owner-signed |
| IntentMandate · `skus`, `requires_refundability` | `null`, `false` | MANTIS has no SKU or refund concept |
| CartMandate · `contents.id`, `payment_request.details.id` | intent `transaction_id` | |
| CartMandate · `contents.merchant_name` | intent `beneficiary` | |
| CartMandate · `payment_request.details.display_items`, `total` | intent `purpose`, `amount` | INR; integer paise become a decimal `value` |
| CartMandate · `contents.cart_expiry` | intent `expires_at` (at most 1 hour) | |
| CartMandate · `merchant_authorization` | `null` | no merchant signature exists in MANTIS |
| PaymentMandate · `payment_mandate_contents.payment_details_total` | intent `amount` | |
| PaymentMandate · `payment_response.details` | MANTIS settlement (simulated) | `method_name` is a MANTIS placeholder URL |
| PaymentMandate · `merchant_agent` | intent `beneficiary` | |
| PaymentMandate · `user_authorization` | `null` | AP2 expects an SD-JWT; MANTIS's proof is below |

## What `mantis_extension` adds

| Field | What it carries |
|---|---|
| `signed_mandate` | the owner's mandate with its ML-DSA-65 (and, in hybrid mode, Ed25519) signature |
| `delegation_chain` | every signed hand-over between assistants, in order: **multi-hop delegation with scope narrowing**, which AP2 has no field for |
| `signed_intent` | the assistant's signed payment request, including the cited authority |
| `signers` | each signer's ML-DSA-65 and Ed25519 public keys, so anyone can re-verify the signatures |
| `decision`, `status`, `reason_codes`, `review` | Accepted / Rejected / On hold, and why |
| `risk_score` | the AI checker's score (it can only hold a payment, never approve one) |
| `signature_mode` | `pq` or `hybrid` |
| `audit` | the record's SHA3-256 hash, provable against a signed Merkle tree head (`/log/inclusion/...`) |

## What MANTIS adds to the AP2 picture

- **Post-quantum signatures** on every mandate, hand-over and payment (ML-DSA-65, FIPS 204), optionally hybrid with Ed25519.
- **Multi-hop delegation** between assistants, where each hop can only narrow the scope.
- **A risk hold**: suspicious but validly signed payments wait for the owner's signed decision.
- **A transparency log**: signed Merkle tree heads prove the history wasn't rewritten.
