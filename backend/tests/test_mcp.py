"""Phase 6: MANTIS as an MCP server. Any MCP-capable agent pays through MANTIS as one assistant from the wallet,
never holding the owner's key. Each tool runs against an in-process test gateway."""
import asyncio

import pytest

from mantis import client as cli
from mantis_mcp import server

PURPOSE = "Purchase approved office equipment"


@pytest.fixture
def srv(client, tmp_path):
    wallet = tmp_path / "w.json"
    assert cli.main(["--wallet", str(wallet), "setup"], http=client) == 0
    return server.build(cli.HttpGateway(http=client), wallet)


def test_the_four_tools_are_registered(srv):
    names = {t.name for t in asyncio.run(srv.mcp.list_tools())}
    assert names == {"mantis_verify", "mantis_pay", "mantis_status", "mantis_budget"}


def test_verify_pay_status_and_budget(srv):
    dry = srv.tools["mantis_verify"](5_000, "Vendor-A", PURPOSE)
    assert dry["verdict"] == "Accepted" and dry["status"] == "NOT_EXECUTED"
    paid = srv.tools["mantis_pay"](5_000, "Vendor-A", PURPOSE)
    assert paid["verdict"] == "Accepted" and paid["status"] == "SETTLED" and paid["channel"] == "ML-KEM-768 + AES-256-GCM"
    assert srv.tools["mantis_status"](paid["transaction_id"])["status"] == "SETTLED"
    budget = srv.tools["mantis_budget"]()
    assert budget["assistant_remaining_rupees"] == 25_000 and budget["mandate_remaining_rupees"] == 45_000


def test_an_over_budget_payment_through_the_tool_is_rejected_with_the_reason(srv):
    out = srv.tools["mantis_pay"](40_000, "Vendor-A", PURPOSE)
    assert out["verdict"] == "Rejected" and out["status"] == "NOT_EXECUTED"
    assert any("more than this assistant may spend" in r for r in out["reasons"])


def test_the_server_never_holds_the_owners_key(srv):
    assert not srv.world.human.secret_key and not srv.world.human.ed_secret_key
    assert not srv.world.procurement.secret_key
    assert srv.world.payments.secret_key  # only the paying assistant can sign
