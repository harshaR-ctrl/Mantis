"""AP2-shaped export: a MANTIS payment as Agent Payments Protocol (AP2) Intent, Cart and Payment mandates.

Field names follow the AP2 Python SDK (google-agentic-commerce/AP2, code/sdk/python/ap2/models). This is AP2-shaped,
not AP2-compliant: MANTIS has no merchant-signed cart and no SD-JWT user credential, so `merchant_authorization` and
`user_authorization` stay empty, and MANTIS's own proof (ML-DSA-65 / Ed25519 signatures, the hand-over chain, the risk
verdict and the audit hash) travels in a clearly named `mantis_extension`. See docs/AP2_MAPPING.md.
"""
import json

from .gateway import GatewayError

METHOD = "https://mantis.local/simulated-settlement"  # MANTIS only simulates settlement


def _amount(paise):
    return {"currency": "INR", "value": paise / 100}


def export(gw, transaction_id):
    attempts = gw.transactions(transaction_id)
    if not attempts:
        raise GatewayError("TRANSACTION_NOT_FOUND", 404)
    tx = next((a for a in reversed(attempts) if a["mode"] == "execute"), attempts[-1])
    result, intent = tx["result"], tx["result"]["intent"]
    with gw.lock:
        mandate = json.loads(gw.db.execute("SELECT body FROM mandates WHERE id=?", (tx["mandate_id"],)).fetchone()[0])
        chain = [json.loads(r[0]) for did in intent["delegation_chain"]
                 for r in [gw.db.execute("SELECT body FROM delegations WHERE id=?", (did,)).fetchone()] if r]
        ids = {mandate["owner_id"], intent["agent_id"]} | {d["parent_agent_id"] for d in chain}
        signers = {r["id"]: {"kind": r["kind"], "ml_dsa_65_public_key": r["public_key"], "ed25519_public_key": r["public_key_ed25519"]}
                   for r in gw.db.execute(f"SELECT * FROM principals WHERE id IN ({','.join('?' * len(ids))})", tuple(ids))}
    total = {"label": "Total", "amount": _amount(intent["amount"])}
    return {
        "format": "AP2-shaped export (field names from the AP2 SDK; not AP2-compliant: see mantis_extension)",
        "ap2.mandates.IntentMandate": {
            "user_cart_confirmation_required": False,  # the owner signed the mandate (AP2: must be true if unsigned)
            "natural_language_description": mandate["purpose"],
            "merchants": mandate["allowed_beneficiaries"],
            "skus": None,
            "requires_refundability": False,
            "intent_expiry": mandate["expires_at"],
        },
        "ap2.mandates.CartMandate": {
            "contents": {
                "id": intent["transaction_id"],
                "user_cart_confirmation_required": False,
                "payment_request": {
                    "method_data": [{"supported_methods": METHOD, "data": None}],
                    "details": {"id": intent["transaction_id"], "display_items": [{"label": intent["purpose"], "amount": _amount(intent["amount"])}],
                                "total": total},
                },
                "cart_expiry": intent["expires_at"],
                "merchant_name": intent["beneficiary"],
            },
            "merchant_authorization": None,  # MANTIS has no merchant signature; see mantis_extension.cart_source
        },
        "ap2.mandates.PaymentMandate": {
            "payment_mandate_contents": {
                "payment_mandate_id": f"{intent['transaction_id']}#{tx['attempt_id']}",
                "payment_details_id": intent["transaction_id"],
                "payment_details_total": total,
                "payment_response": {"request_id": intent["transaction_id"], "method_name": METHOD,
                                     "details": {"settlement": result.get("settlement")}},
                "merchant_agent": intent["beneficiary"],
                "timestamp": tx["created_at"],
            },
            "user_authorization": None,  # AP2 expects an SD-JWT credential; MANTIS's proof is in mantis_extension
        },
        "mantis_extension": {
            "decision": result["decision"], "status": tx["state"], "review": tx["review"],
            "reason_codes": result.get("reason_codes", []), "risk_score": (result.get("risk") or {}).get("score"),
            "signature_mode": (result.get("crypto") or {}).get("signature_mode", "pq"),
            "cart_source": "assembled from the assistant's signed intent; MANTIS has no merchant-signed cart",
            "signed_mandate": mandate, "delegation_chain": chain, "signed_intent": intent, "signers": signers,
            "audit": result.get("audit"),
        },
    }
