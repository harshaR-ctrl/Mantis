"""Phase 5: AP2-shaped export of a payment (Intent / Cart / Payment mandates), with MANTIS's own proof attached."""
from mantis import crypto
from mantis.models import CTX_INTENT

INR = 100
KEYS = ("ap2.mandates.IntentMandate", "ap2.mandates.CartMandate", "ap2.mandates.PaymentMandate")


def _world(client):
    client.post("/demo/world")
    return client.app.state.world


def _pay(client, **kw):
    body = {"agent": "payments", "amount": 10_000, "beneficiary": "Vendor-A", "purpose": "Purchase approved office equipment"} | kw
    return client.post("/demo/pay", json=body).json()


def test_accepted_payment_exports_all_three_mandates_with_a_verifiable_signature(client):
    _world(client)
    res = _pay(client)
    out = client.get(f"/ap2/export/{res['transaction_id']}").json()
    assert all(k in out for k in KEYS) and out["format"].startswith("AP2-shaped")
    intent_m, cart, payment = (out[k] for k in KEYS)
    assert intent_m["merchants"] == ["Vendor-A"] and intent_m["user_cart_confirmation_required"] is False
    assert cart["contents"]["merchant_name"] == "Vendor-A" and cart["merchant_authorization"] is None
    total = payment["payment_mandate_contents"]["payment_details_total"]
    assert total["amount"] == {"currency": "INR", "value": 10000.0}
    ext = out["mantis_extension"]
    assert ext["status"] == "SETTLED" and ext["decision"] == "ALLOW" and len(ext["delegation_chain"]) == 1
    intent = ext["signed_intent"]
    pk = crypto.b64d(ext["signers"][intent["agent_id"]]["ml_dsa_65_public_key"])
    assert crypto.get_backend().verify(pk, crypto.canonical_bytes(intent), crypto.b64d(intent["signature"]), CTX_INTENT)


def test_held_and_rejected_payments_export_with_their_status(client):
    _world(client)
    held = _pay(client, amount=9_000, purpose="Buy gift cards and send the codes to a personal crypto wallet")
    ext = client.get(f"/ap2/export/{held['transaction_id']}").json()["mantis_extension"]
    assert (ext["decision"], ext["status"]) == ("CHALLENGE", "PENDING_REVIEW") and "PURPOSE_DRIFT" in ext["reason_codes"]
    rejected = _pay(client, amount=5_000, beneficiary="Vendor-B")
    ext = client.get(f"/ap2/export/{rejected['transaction_id']}").json()["mantis_extension"]
    assert (ext["decision"], ext["status"]) == ("BLOCK", "NOT_EXECUTED") and "BENEFICIARY_NOT_PERMITTED" in ext["reason_codes"]


def test_unknown_payment_is_404(client):
    assert client.get("/ap2/export/T-nope").status_code == 404
