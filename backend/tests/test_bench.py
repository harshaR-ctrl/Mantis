"""Phase 7a: `mantis bench` measures what quantum safety costs on this machine."""
import json

from mantis import bench


def test_bench_measures_sizes_times_and_a_classical_baseline(tmp_path, monkeypatch):
    out = bench.run(hops=[1, 3], modes=["pq", "hybrid"], rounds=3, path=tmp_path / "results.json")
    rows = {(r["mode"], r["hops"]): r for r in out["rows"]}
    assert set(rows) == {("pq", 1), ("pq", 3), ("hybrid", 1), ("hybrid", 3)}
    for r in out["rows"]:
        assert r["median_ms"] > 0 and r["p99_ms"] >= r["median_ms"] and r["per_second"] > 0
        assert r["bytes_classical"] < r["bytes_pqc"]  # post-quantum keys and signatures are bigger
    assert rows[("pq", 3)]["bytes_pqc"] > rows[("pq", 1)]["bytes_pqc"]  # every hop adds a signature and a key
    assert rows[("hybrid", 1)]["bytes_pqc"] > rows[("pq", 1)]["bytes_pqc"]  # hybrid adds the Ed25519 half
    assert out["headline"]["size_ratio"] > 1 and json.loads((tmp_path / "results.json").read_text()) == out


def test_api_serves_saved_results_or_says_how_to_make_them(client, tmp_path, monkeypatch):
    monkeypatch.setattr(bench, "RESULTS_PATH", tmp_path / "missing.json")
    r = client.get("/bench/results")
    assert (r.status_code, r.json()["error"]) == (404, "NO_BENCH_RESULTS")
    path = tmp_path / "results.json"
    path.write_text(json.dumps({"rows": [], "headline": {"size_ratio": 2}}))
    monkeypatch.setattr(bench, "RESULTS_PATH", path)
    assert client.get("/bench/results").json()["headline"]["size_ratio"] == 2


def test_longer_chains_never_outlive_their_parent(tmp_path):
    from mantis.gateway import Gateway, parse_ts
    from mantis.sim import World
    world = World.create(Gateway(str(tmp_path / "c.db")))
    _, chain = bench._chain(world, 5)
    expiries = [parse_ts(world.mandate.expires_at)] + [parse_ts(d.expires_at) for d in chain]
    assert all(later < earlier for earlier, later in zip(expiries, expiries[1:]))
