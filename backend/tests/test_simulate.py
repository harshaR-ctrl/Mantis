"""One command simulates live traffic; the dashboard is pushed every result as it happens."""
import json
import sqlite3

import pytest

from mantis import client as cli
from mantis import traffic
from mantis.gateway import Gateway


@pytest.mark.parametrize("name", list(traffic.STORIES))
def test_every_traffic_story_gets_its_expected_verdict(client, name):
    story = traffic.STORIES[name]
    result = traffic.run_story(cli.HttpGateway(http=client), name, traffic.random.Random(1))
    assert result["decision"] in story["expected"], (name, result.get("reason_codes"))


def test_simulate_command_streams_a_seeded_mix_into_the_dashboard(client, capsys):
    before = client.get("/activity").json()["seq"]
    assert cli.main(["simulate", "--count", "12", "--seed", "4", "--rate", "0"], http=client) == 0
    out = capsys.readouterr().out
    rows = [line for line in out.splitlines() if " -> " in line]
    assert len(rows) == 12
    assert "ACCEPTED" in out and "REJECTED" in out and "12 transactions" in out
    after = client.get(f"/activity?since={before}").json()
    assert after["changed"] and sum(e["kind"] == "execute" for e in after["events"]) >= 12


def test_simulate_is_repeatable_with_a_seed():
    picks = [traffic.pick(traffic.random.Random(7)) for _ in range(3)]
    again = [traffic.pick(traffic.random.Random(7)) for _ in range(3)]
    assert picks == again and all(p in traffic.STORIES for p in picks)


def test_events_stream_pushes_the_activity_snapshot(client):
    with client.stream("GET", "/events?max_events=1") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        line = next(line for line in r.iter_lines() if line.startswith("data:"))
    snap = json.loads(line[len("data:"):])
    assert snap["changed"] and snap["seq"] > 0 and snap["events"] and snap["chain"]["valid"]


def test_chain_status_stays_correct_while_verifying_incrementally(tmp_path):
    gw = Gateway(str(tmp_path / "t.db"))
    gw.audit_full_check_seconds = 3600  # only new records are re-hashed between full checks
    from mantis import sim
    sim.World.create(gw)
    assert gw.activity()["chain"]["valid"]
    sim.World.create(gw)  # more records: checked incrementally
    assert gw.activity()["chain"] == gw.verify_audit()
    raw = sqlite3.connect(str(tmp_path / "t.db"))
    raw.execute("UPDATE audit_events SET body='{}' WHERE seq=(SELECT MAX(seq) FROM audit_events)")
    raw.commit()
    assert gw.activity(since=0)["chain"]["valid"] is False  # the newest record is always re-checked
    raw.execute("UPDATE audit_events SET body='{}' WHERE seq=1")
    raw.commit()
    gw.audit_full_check_seconds = 0  # a full check catches an edit deep in the past
    chain = gw.activity(since=0)["chain"]
    assert chain["valid"] is False and chain["broken_at"] == 1


def test_parallel_workers_run_the_same_seeded_stories(client, capsys):
    def titles(workers):
        assert cli.main(["simulate", "--count", "8", "--seed", "9", "--rate", "0", "--workers", str(workers)], http=client) == 0
        return sorted(line.split("Rs")[0][16:].strip() for line in capsys.readouterr().out.splitlines() if " -> " in line)
    assert titles(1) == titles(4)
