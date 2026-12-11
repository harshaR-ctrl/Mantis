"""What quantum safety costs, measured on this machine.

    python -m mantis.bench            # writes bench/results.json; the Home tab shows it

For `pq` and `hybrid` signature modes and hand-over chains of 1-5 steps: the bytes of every signature and public key a
payment carries, the end-to-end check time per payment (median and 99th percentile, signing excluded), payments per
second through the full pipeline (/verify), and the same signature work with classical Ed25519 only, for comparison.
"""
import json
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import crypto
from .gateway import Gateway
from .models import CTX_INTENT
from .sim import INR, World

RESULTS_PATH = Path(__file__).resolve().parents[2] / "bench" / "results.json"
ED25519_KEY, ED25519_SIG, X25519_KEY = 32, 64, 32
ML_KEM_768 = {"public_key": 1184, "ciphertext": 1088}


def _chain(world, hops):
    """mandate -> procurement -> ... -> requester: `hops` delegations, each with the same (allowed) scope."""
    holder, chain = world.procurement, []
    for i in range(hops):
        child = world.payments if i == 0 else world.add_agent(f"hop{i}-agent")
        chain.append(world.delegate(holder, child, parent=chain[-1] if chain else None, budget=30_000 * INR,
                                    expires_in=timedelta(hours=12) - timedelta(minutes=i)))  # never outlives its parent
        holder = child
    return holder, chain


def _measure(gw, hops, rounds):
    world = World.create(gw)
    agent, chain = _chain(world, hops)
    requests = [world.request(agent, 1_000 * INR, chain=chain) for _ in range(rounds)]  # signing is the client's cost
    times = []
    for req in requests:
        start = time.perf_counter()
        result = gw.authorize(req, "verify")
        times.append((time.perf_counter() - start) * 1000)
        assert result["checks"]["intent_signature"] == "PASS", result["reason_codes"]
    signed = 2 + hops  # mandate + each delegation + intent
    hybrid = gw.signature_mode == "hybrid"
    pk = len(world.payments.public_key)
    sig = len(crypto.b64d(requests[0].intent.signature))
    bytes_pqc = signed * (sig + pk) + ML_KEM_768["ciphertext"] + (signed * (ED25519_SIG + ED25519_KEY) if hybrid else 0)
    bytes_classical = signed * (ED25519_SIG + ED25519_KEY) + X25519_KEY
    # the same number of signature checks, classical only
    ed_pk, ed_sk = crypto.ed25519_keygen()
    msg = crypto.canonical_bytes(requests[0].intent.model_dump(mode="json"))
    ed_sig = crypto.ed25519_sign(ed_sk, msg, CTX_INTENT)
    start = time.perf_counter()
    for _ in range(rounds):
        for _ in range(signed):
            crypto.ed25519_verify(ed_pk, msg, ed_sig, CTX_INTENT)
    classical_ms = (time.perf_counter() - start) * 1000 / rounds
    times.sort()
    return {"mode": gw.signature_mode, "hops": hops, "signed_objects": signed, "bytes_pqc": bytes_pqc,
            "bytes_classical": bytes_classical, "median_ms": round(statistics.median(times), 2),
            "p99_ms": round(times[min(len(times) - 1, int(len(times) * 0.99))], 2),
            "per_second": round(1000 / statistics.mean(times), 1), "classical_verify_ms": round(classical_ms, 3)}


def run(hops=(1, 2, 3, 4, 5), modes=("pq", "hybrid"), rounds=30, path=RESULTS_PATH):
    rows = []
    for mode in modes:
        gw = Gateway(tempfile.mkdtemp() + "/bench.db", signature_mode=mode)
        rows += [_measure(gw, h, rounds) for h in hops]
        gw.db.close()
    pick = next((r for r in rows if r["mode"] == "hybrid" and r["hops"] == 3), rows[len(rows) // 2])
    out = {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "rounds": rounds, "rows": rows,
           "headline": {"mode": pick["mode"], "hops": pick["hops"], "median_ms": pick["median_ms"],
                        "size_ratio": round(pick["bytes_pqc"] / pick["bytes_classical"], 1),
                        "bytes_pqc": pick["bytes_pqc"], "bytes_classical": pick["bytes_classical"]}}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(out, indent=1), encoding="utf-8")
    return out


if __name__ == "__main__":
    result = run()
    print(f"{'mode':<7} {'hops':>4} {'PQC bytes':>10} {'old bytes':>9} {'median':>9} {'p99':>9} {'per sec':>8}")
    for r in result["rows"]:
        print(f"{r['mode']:<7} {r['hops']:>4} {r['bytes_pqc']:>10,} {r['bytes_classical']:>9,} {r['median_ms']:>7.1f}ms "
              f"{r['p99_ms']:>7.1f}ms {r['per_second']:>8.1f}")
    h = result["headline"]
    print(f"\nA {h['hops']}-step hand-over chain ({h['mode']}) is checked in {h['median_ms']:.0f} ms; its keys and signatures are "
          f"{h['size_ratio']:g}x larger than old locks. Saved {RESULTS_PATH}")
    sys.exit(0)
