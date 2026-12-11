"""MANTIS as an MCP server, so any MCP-capable agent can pay through MANTIS.

The server acts as ONE assistant (the wallet's payments agent), exactly like the terminal simulator: it signs each
payment with that assistant's ML-DSA-65 (and Ed25519) key and sends it over a pinned ML-KEM-768 session. It never holds
the owner's key: those secrets are erased from memory as soon as the wallet is read.

    python -m mantis_mcp                      # stdio transport; set MANTIS_URL and MANTIS_WALLET if needed
"""
import os
import sys
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from mantis.client import DEFAULT_URL, HttpGateway, _load
from mantis.gateway import GatewayError
from mantis.sim import INR, GatewayIdentityError

VERDICTS = {"ALLOW": "Accepted", "CHALLENGE": "On hold", "BLOCK": "Rejected", "REVOKE": "Rejected"}
REASONS = {
    "INTENT_SIGNATURE_INVALID": "The payment was changed after the assistant signed it.",
    "BENEFICIARY_NOT_PERMITTED": "The owner did not allow paying this payee.",
    "ACTION_NOT_PERMITTED": "This assistant is not allowed to make purchases.",
    "AMOUNT_EXCEEDS_DELEGATED_BUDGET": "The amount is more than this assistant may spend.",
    "AMOUNT_EXCEEDS_MANDATE_BUDGET": "The amount is more than the owner allowed.",
    "CUMULATIVE_BUDGET_EXCEEDED": "Total spending would go over the owner's limit.",
    "DELEGATION_CUMULATIVE_BUDGET_EXCEEDED": "Total spending would go over this assistant's limit.",
    "NONCE_REPLAYED": "This exact request was already used once.",
    "DELEGATION_REVOKED": "An assistant in the chain was blocked by the owner.",
    "AGENT_REVOKED": "This assistant was blocked by the owner.",
    "PURPOSE_DRIFT": "The reason for paying does not match what the owner approved; waiting for the owner.",
    "BUDGET_SPLITTING_SUSPECTED": "Several payments in a row; waiting for the owner.",
    "UNUSUAL_AMOUNT_FOR_TIME": "Unusual amount for this time of day; waiting for the owner.",
    "AUTHORITY_CITATION_MISMATCH": "The payment points at the wrong part of the owner's permission.",
}


def _plain(code):
    return REASONS.get(code, code.replace("_", " ").lower())


class MantisMCP:
    """Holds the gateway client, the agent-only world, the MCP server and its tool functions (callable directly)."""

    def __init__(self, gw, wallet):
        self.gw = gw
        self.world, _ = _load(gw, wallet)
        for p in (self.world.human, self.world.procurement, self.world.research):  # only the paying assistant may sign
            p.secret_key, p.ed_secret_key = b"", None
        self.mcp = MCPServer("mantis", instructions=(
            "Pay vendors through MANTIS, a post-quantum payment gateway. Every payment is checked against the owner's "
            "signed permission (allowed payees, budget, purpose); call mantis_budget first, use mantis_verify for a dry "
            "run, then mantis_pay. A result can be Accepted, Rejected (with reasons) or On hold (waiting for the owner)."))
        self.tools = {f.__name__: self.mcp.tool()(f) for f in (self.mantis_verify, self.mantis_pay, self.mantis_status, self.mantis_budget)}

    def _send(self, mode, amount_rupees, payee, purpose):
        w = self.world
        try:
            req = w.request(w.payments, int(amount_rupees) * INR, chain=[w.d_pay], beneficiary=payee, purpose=purpose)
            try:
                r = w.open_session(w.payments).call(mode, req)
                channel = "ML-KEM-768 + AES-256-GCM"
            except GatewayError:  # e.g. a blocked assistant can't open a session; still get the gateway's verdict
                r, channel = self.gw.authorize(req, mode), "direct"
        except GatewayIdentityError as e:
            return {"verdict": "Error", "error": str(e)}
        except (GatewayError, ValueError) as e:
            return {"verdict": "Error", "error": getattr(e, "code", str(e))}
        return {"verdict": VERDICTS.get(r["decision"], r["decision"]), "decision": r["decision"],
                "status": r["settlement"]["status"], "transaction_id": r["transaction_id"],
                "reasons": [_plain(c) for c in r.get("reason_codes", [])], "reason_codes": r.get("reason_codes", []),
                "ai_risk_score": (r.get("risk") or {}).get("score"), "channel": channel}

    def mantis_verify(self, amount_rupees: int, payee: str, purpose: str) -> dict:
        """Dry run: would MANTIS accept this payment? Nothing is paid. Returns the verdict and plain reasons."""
        return self._send("verify", amount_rupees, payee, purpose)

    def mantis_pay(self, amount_rupees: int, payee: str, purpose: str) -> dict:
        """Sign this payment with the assistant's post-quantum key and send it over an ML-KEM session. Returns
        Accepted (paid), Rejected (with reasons) or On hold (waiting for the owner's signed decision)."""
        return self._send("execute", amount_rupees, payee, purpose)

    def mantis_status(self, transaction_id: str) -> dict:
        """Current status of a payment, including one that is on hold."""
        try:
            attempt = self.gw.transaction(transaction_id)["attempts"][-1]
        except GatewayError as e:
            return {"verdict": "Error", "error": e.code}
        return {"transaction_id": transaction_id, "verdict": VERDICTS.get(attempt["decision"], attempt["decision"]),
                "status": attempt["state"], "review": attempt["review"], "amount_rupees": attempt["amount"] // INR,
                "payee": attempt["beneficiary"]}

    def mantis_budget(self) -> dict:
        """How much this assistant may still spend, under its hand-over and the owner's permission."""
        w = self.world
        b = self.gw.budget(w.mandate.mandate_id, w.d_pay.delegation_id)
        return {"assistant_remaining_rupees": b["delegation_remaining"] // INR, "assistant_budget_rupees": b["delegation_budget"] // INR,
                "mandate_remaining_rupees": b["mandate_remaining"] // INR, "mandate_budget_rupees": b["mandate_budget"] // INR,
                "allowed_payees": w.d_pay.allowed_beneficiaries, "purpose": w.mandate.purpose}


def build(gw, wallet):
    return MantisMCP(gw, wallet)


def main():
    wallet = Path(os.environ.get("MANTIS_WALLET", ".mantis-wallet.json"))
    if not wallet.exists():
        print(f"no wallet at {wallet}: run `mantis sim setup` first", file=sys.stderr)
        sys.exit(1)
    build(HttpGateway(os.environ.get("MANTIS_URL", DEFAULT_URL)), wallet).mcp.run("stdio")
