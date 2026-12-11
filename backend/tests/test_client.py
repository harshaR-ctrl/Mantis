"""The terminal simulator drives the gateway purely over HTTP; results must land in /activity."""
import json

import pytest

from mantis import client as cli
from mantis.demo import SCENARIOS


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_cli_scenarios_over_http_match_expected_decisions(client, name):
    out = cli.run_scenario(cli.HttpGateway(http=client), name)
    assert out["steps"][-1]["result"]["decision"] == SCENARIOS[name]["expected"]


def test_cli_wallet_session_shows_up_in_dashboard_activity(client, tmp_path, capsys):
    wallet = tmp_path / "wallet.json"

    def run(*args):
        assert cli.main(["--wallet", str(wallet), *args], http=client) == 0
        return capsys.readouterr().out

    assert "ML-DSA-65" in run("setup")
    assert "ALLOW" in run("pay", "15000")
    assert "NONCE_REPLAYED" in run("replay")
    assert "INTENT_SIGNATURE_INVALID" in run("pay", "1000", "--tamper-to", "Vendor-B")
    assert "CHALLENGE" in run("pay", "9000", "--purpose", "Buy gift cards and send the codes to a personal crypto wallet")
    tid = json.loads(wallet.read_text())["last_transaction_id"]
    assert "SETTLED" in run("review", tid, "--approve")
    assert "contained" in run("revoke", "procurement")
    mitm = run("mitm")
    assert mitm.count("Refusing to connect") == 2 and "genuine" in mitm
    assert "REVOKE" in run("pay", "1000")

    events = client.get("/activity").json()["events"]
    decisions = [e["body"]["decision"] for e in reversed(events) if e["kind"] == "execute"]
    assert decisions[-5:] == ["ALLOW", "BLOCK", "BLOCK", "CHALLENGE", "REVOKE"]


def test_cli_refuses_a_gateway_that_does_not_match_its_pin(client, tmp_path, capsys):
    wallet = tmp_path / "wallet.json"
    assert cli.main(["--wallet", str(wallet), "setup"], http=client) == 0
    data = json.loads(wallet.read_text())
    wallet.write_text(json.dumps(data | {"gateway_identity_sha3": "0" * 64}))
    capsys.readouterr()
    assert cli.main(["--wallet", str(wallet), "pay", "1000"], http=client) == 1
    assert "The gateway's identity didn't match. Refusing to connect." in capsys.readouterr().err


def test_cli_reports_unreachable_gateway(tmp_path, capsys):
    assert cli.main(["--url", "http://127.0.0.1:9", "--wallet", str(tmp_path / "w.json"), "setup"]) == 2
    assert "cannot reach" in capsys.readouterr().err
