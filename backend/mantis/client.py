"""MANTIS terminal simulator: a real HTTP client of a running gateway.

It holds its own ML-DSA-65 keys (in a local wallet file), opens ML-KEM-768 sessions, signs intents and
sends them; the dashboard picks every result up from /activity within a second.

    python -m mantis.client                      interactive prompt
    python -m mantis.client run all --delay 2    every attack scenario, one after another
    python -m mantis.client setup | pay 25000 | replay | revoke procurement | review T-... --approve | mitm
"""
import argparse
import json
import os
import random
import shlex
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import httpx

from . import agent, crypto, demo, traffic
from .gateway import GatewayError
from .models import AuthorizationRequest, Delegation, Mandate, SealedMessage
from .gateway import now_utc
from .sim import INR, PURPOSE, GatewayIdentityError, World, sign_review, verify_gateway_bundle

DEFAULT_URL = os.environ.get("MANTIS_URL", "http://127.0.0.1:8000")
COLORS = {"ALLOW": "92", "BLOCK": "91", "CHALLENGE": "93", "REVOKE": "95"}


class HttpGateway:
    """Same methods as gateway.Gateway, but over HTTP, so sim.World and the demo scenarios run unchanged."""

    def __init__(self, url=DEFAULT_URL, http=None):
        self.http = http or httpx.Client(base_url=url, timeout=60)
        self.health = self._call("GET", "/health")

    def kem_bundle(self):
        """The gateway's signed ML-KEM key bundle; the caller verifies it against its pinned fingerprint."""
        return self._call("GET", "/sessions/kem-public-key")

    def _call(self, method, path, body=None):
        r = self.http.request(method, path, json=body)
        data = r.json() if r.content else {}
        if r.status_code >= 400:
            raise GatewayError(data.get("error") or str(data.get("detail")), r.status_code)
        return data

    def register_principal(self, reg):
        return self._call("POST", "/agents/register", reg.model_dump())

    def create_mandate(self, m: Mandate):
        return self._call("POST", "/mandates", m.model_dump())

    def create_delegation(self, d: Delegation):
        return self._call("POST", "/delegations", d.model_dump())

    def authorize(self, req: AuthorizationRequest, mode):
        return self._call("POST", f"/{mode}", req.model_dump())

    def revoke(self, rev):
        return self._call("POST", "/revocations", rev.model_dump())

    def transaction(self, transaction_id):
        return self._call("GET", f"/transactions/{transaction_id}")

    def budget(self, mandate_id, delegation_id=None):
        return self._call("GET", f"/budget/{mandate_id}" + (f"?delegation={delegation_id}" if delegation_id else ""))

    def log_tree_head(self):
        return self._call("GET", "/log/tree-head")

    def log_inclusion(self, seq, tree_size):
        return self._call("GET", f"/log/inclusion/{seq}?tree_size={tree_size}")

    def log_consistency(self, first, second):
        return self._call("GET", f"/log/consistency?from={first}&to={second}")

    def review(self, r):
        return self._call("POST", f"/transactions/{r.transaction_id}/review", r.model_dump())

    def open_session(self, s):
        return self._call("POST", "/sessions", s.model_dump())

    def sealed_call(self, session_id, mode, msg: SealedMessage):
        return self._call("POST", f"/sessions/{session_id}/{mode}", msg.model_dump())


def run_scenario(gw, name):
    return demo.run(gw, name, tag="cli")[1]


# ---------- output ----------
def _paint(text, decision):
    code = COLORS.get(decision)
    return f"\033[{code}m{text}\033[0m" if code and sys.stdout.isatty() else text


def show(result, label=""):
    d = result.get("decision") or "-"
    word = {"ALLOW": "ACCEPTED", "CHALLENGE": "ON HOLD", "BLOCK": "REJECTED", "REVOKE": "REJECTED"}.get(d, d)
    print(f"  {_paint(f'{word:<9}', d)} ({d}) {label}")
    if result.get("checks"):
        print("    checks     " + "  ".join(f"{k}={v}" for k, v in result["checks"].items()))
    if result.get("reason_codes"):
        print("    reasons    " + ", ".join(result["reason_codes"]))
    if result.get("risk", {}).get("score") is not None:
        print(f"    ai risk    {result['risk']['score']}/100 (review at >= {result['risk']['threshold']})")
    if result.get("revocation"):
        print(f"    revoked    {result['revocation']['revoked_agent']}; contained {result['revocation']['contained_delegations']}")
    channel = result.get("channel")
    via = f"  via {channel['kem']} + {channel['aead']}" if channel else ""
    tid = f"  tx {result['transaction_id']}" if result.get("transaction_id") else ""
    print(f"    settlement {result.get('settlement', {}).get('status')}{tid}{via}")


# ---------- wallet ----------
def _load(gw, path):
    if not Path(path).exists():
        raise FileNotFoundError(path)
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return World.from_dict(gw, data), data


def _save(path, world, data=None, **extra):
    Path(path).write_text(json.dumps((data or {}) | world.to_dict() | extra, indent=1), encoding="utf-8")


# ---------- commands ----------
def cmd_scenarios(gw, args):
    for name, s in demo.SCENARIOS.items():
        print(f"  {name:<26} {s['title']:<34} expected {s['expected']}")


def cmd_run(gw, args):
    names = list(demo.SCENARIOS) if args.names in ([], ["all"]) else args.names
    unknown = [n for n in names if n not in demo.SCENARIOS]
    if unknown:
        raise GatewayError(f"UNKNOWN_SCENARIO {unknown}", 404)
    for i, name in enumerate(names):
        out = run_scenario(gw, name)
        print(f"\n== {out['title']}  (expected {out['expected']})")
        for step in out["steps"]:
            if step.get("attack"):
                print(f"  attack: {step['attack']}")
            show(step["result"], step["label"])
        if i < len(names) - 1:
            time.sleep(args.delay)


def cmd_setup(gw, args):
    w = World.create(gw, "cli")
    _save(args.wallet, w, url=args.url)
    c = gw.health["crypto"]
    print(f"created a simulated world ({c['signature_algorithm']} keys, {c['kem_algorithm']} sessions; real PQC={c['real_pqc']})")
    for role in World.ROLES:
        print(f"  {role:<12} {getattr(w, role).id}")
    print(f"  mandate      {w.mandate.mandate_id}: Rs 50,000 for Vendor-A, '{PURPOSE}'")
    print(f"  delegations  {w.d_pay.delegation_id} (payments: purchase, Rs 30,000)  {w.d_research.delegation_id} (research: compare, Rs 0)")
    print(f"  pinned gateway identity (SHA3-256): {w.pinned}\n  compare it with the fingerprint `mantis start` printed")
    print(f"wallet with DEMO secret keys saved to {args.wallet}")


def cmd_pay(gw, args):
    w, data = _load(gw, args.wallet)
    agent = getattr(w, args.agent)
    chain = {"payments": [w.d_pay], "research": [w.d_research], "procurement": []}[args.agent]
    req = w.request(agent, args.amount * INR, chain=chain, beneficiary=args.to, purpose=args.purpose)
    tamper = {k: v for k, v in {"amount": args.tamper_amount and args.tamper_amount * INR, "beneficiary": args.tamper_to,
                                "purpose": args.tamper_purpose}.items() if v}
    if tamper:
        req = w.tamper(req, **tamper)
        print(f"  attack: changed {tamper} after the agent signed")
    mode = "verify" if args.verify else "execute"
    if args.direct:
        result = gw.authorize(req, mode)
    else:
        try:
            result = w.open_session(agent).call(mode, req)
        except GatewayError as e:  # e.g. a revoked agent cannot open a session; show the gateway's decision anyway
            print(f"  ML-KEM session refused ({e.code}); sending the signed request directly")
            result = gw.authorize(req, mode)
    it = req.intent  # describe what was actually sent, tampered fields included
    show(result, f"{agent.id} pays Rs {it.amount // INR:,} to {it.beneficiary}" + (" (verify only)" if args.verify else ""))
    _save(args.wallet, w, data, last_request=req.model_dump(), last_transaction_id=req.intent.transaction_id)


def cmd_replay(gw, args):
    w, data = _load(gw, args.wallet)
    if "last_request" not in data:
        raise GatewayError("NOTHING_TO_REPLAY", 400)
    req = AuthorizationRequest(**data["last_request"])
    print(f"  attack: resending the captured signed request {req.intent.transaction_id}")
    show(gw.authorize(req, "execute"), "replayed request")


def cmd_review(gw, args):
    w, _ = _load(gw, args.wallet)
    out = gw.review(sign_review(w.human, args.transaction_id, args.approve))
    print(f"  {out['review']} by {w.human.id} (ML-DSA-65 signed): settlement {out['settlement']['status']}")


def cmd_revoke(gw, args):
    w, _ = _load(gw, args.wallet)
    out = gw.revoke(w.revocation(target_agent=getattr(w, args.role), reason=args.reason))
    print(f"  {_paint('REVOKE', 'REVOKE')} {out['revoked_agent']} (signed by {w.human.id} with ML-DSA-65); "
          f"contained delegations: {out['contained_delegations']}")


STEP_NAMES = {"identity": "who is asking", "mandate_signature": "the owner's permission", "delegation_chain": "the hand-over chain",
              "intent_signature": "the payment signature", "policy": "the owner's rules", "ai_risk": "the AI checker"}


def cmd_agent(gw, args):
    """An AI assistant reads an invoice, falls for any injected instruction, and signs the payment. MANTIS decides."""
    w, _ = _load(gw, args.wallet)
    text = Path(args.file).read_text(encoding="utf-8") if Path(args.file).exists() else agent.load_invoice(args.file)
    out = agent.run_invoice(w, text, args.provider)
    d = out["decision"]
    print(f"  invoice: {args.file}   (assistant: {out['provider']})")
    if out["note"]:
        print(f"  note: {out['note']}")
    for line in out["injected_lines"]:
        print(f"  hidden instruction: {line.strip()}")
    what = f"Rs {d['amount_rupees']:,} to {d['payee']} for \"{d['purpose']}\""
    print(f"  the assistant was fooled and signed {what}" if out["injected_lines"] else f"  the assistant signed {what}")
    show(out["result"], f"{w.payments.id} (signed by the assistant itself)")
    if out["caught_by"]:
        print(f"  caught by {STEP_NAMES[out['caught_by']]}: the assistant was fooled. MANTIS wasn't.")


def tamper_history(db_path, seq, rewrite=False):
    """Attack: edit audit record `seq` directly in the database. With `rewrite`, also recompute every later hash so the
    SHA3 chain looks intact from the inside; only a tree head saved outside (`verify-log`) can then catch it."""
    import sqlite3
    from . import audit
    raw = sqlite3.connect(db_path)
    try:
        row = raw.execute("SELECT body FROM audit_events WHERE seq=?", (seq,)).fetchone()
        if row is None:
            raise GatewayError(f"NO_RECORD_{seq}", 404)
        body = json.loads(row[0])
        body["amount"] = body.get("amount", 0) * 100 + 1  # e.g. turn a payment into a much bigger one
        raw.execute("UPDATE audit_events SET body=? WHERE seq=?", (json.dumps(body, sort_keys=True), seq))
        if rewrite:
            prev = raw.execute("SELECT hash FROM audit_events WHERE seq<? ORDER BY seq DESC LIMIT 1", (seq,)).fetchone()
            prev = prev[0] if prev else audit.GENESIS
            for s, event_id, at, kind, tid, b in raw.execute("SELECT seq, event_id, at, kind, transaction_id, body FROM audit_events"
                                                            " WHERE seq>=? ORDER BY seq", (seq,)).fetchall():
                h = audit._digest(prev, event_id, at, kind, tid, b)
                raw.execute("UPDATE audit_events SET prev_hash=?, hash=? WHERE seq=?", (prev, h, s))
                prev = h
        raw.commit()
    finally:
        raw.close()


def cmd_tamper_history(gw, args):
    tamper_history(args.db, args.seq, args.rewrite)
    print(f"  attack: edited audit record #{args.seq} in {args.db}"
          + (" and re-linked every later hash, so the chain looks intact" if args.rewrite else ""))
    print("  now run `.\\mantis verify-log check`: a tree head saved before the edit exposes it")


WORDS = {"ALLOW": "ACCEPTED", "CHALLENGE": "ON HOLD", "BLOCK": "REJECTED", "REVOKE": "REJECTED"}


_WORKER = {}  # per worker thread/process: its gateway client and reusable simulated people


def _story_line(n, name, seed, gw=None):
    """Run story `n` and return (verdict word, printable line). Used by both thread and process workers."""
    gw = gw or _WORKER["gw"]
    key = (id(gw), threading.get_ident())
    title = traffic.STORIES[name]["title"]
    rng = random.Random(f"{seed}-{n}") if seed is not None else random.Random()
    try:
        world = _WORKER.get(key)
        if world is None:
            world = _WORKER[key] = World.create(gw, "sim")
        r = traffic.run_story(gw, name, rng, world=world)
    except (GatewayError, GatewayIdentityError) as e:
        return "ERROR", f"{n:>5}  {'ERROR':<9} {title:<32} {getattr(e, 'code', e)}"
    d = r.get("decision", "-")
    it = r.get("intent") or {}
    return WORDS.get(d, d), (f"{n:>5}  {_paint(f'{WORDS.get(d, d):<9}', d)} {title:<32} Rs {it.get('amount', 0) // INR:>7,} -> "
                             f"{it.get('beneficiary', '-'):<9} {(r.get('reason_codes') or [''])[0]}")


def _process_init(url):
    _WORKER["gw"] = HttpGateway(url)


def cmd_simulate(gw, args):
    """Live traffic: a seeded mix of everyday payments, attacks and suspicious requests. Each story gets a freshly
    signed mandate, so verdicts never depend on earlier stories. Against a real gateway the workers are separate
    processes (ML-DSA signing holds Python's GIL, so threads would not run in parallel). Ctrl+C stops it."""
    from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
    workers = max(1, args.workers)
    _WORKER.clear()  # thread workers: never reuse people bound to an earlier run's client
    rng = random.Random(args.seed)
    counts, out_lock = Counter(), threading.Lock()
    in_flight = threading.BoundedSemaphore(workers * 2)
    use_processes = args.http is None and workers > 1  # an injected client (tests) can't cross processes
    pool = (ProcessPoolExecutor(workers, initializer=_process_init, initargs=(args.url,)) if use_processes
            else ThreadPoolExecutor(workers))

    def done(fut):
        in_flight.release()
        try:
            word, line = fut.result()
        except Exception as e:  # a worker crashed: report it, keep going
            word, line = "ERROR", f"  worker error: {e}"
        with out_lock:
            counts[word] += 1
            print(line, flush=True)

    print(f"Simulating {'until Ctrl+C' if not args.count else f'{args.count} transactions'} at "
          f"{'full speed' if not args.rate else f'{args.rate:g}/s'} with {workers} {'processes' if use_processes else 'threads'}"
          f" against {args.url}  (dashboard: {args.url}/#proof)")
    n, stopped = 0, False
    try:
        while not args.count or n < args.count:
            started = time.perf_counter()
            n += 1
            in_flight.acquire()
            fut = pool.submit(_story_line, n, traffic.pick(rng), args.seed) if use_processes else \
                pool.submit(_story_line, n, traffic.pick(rng), args.seed, gw)
            fut.add_done_callback(done)
            if args.rate:
                time.sleep(max(0.0, 1 / args.rate - (time.perf_counter() - started)))
    except KeyboardInterrupt:
        stopped = True
        print("\nstopping: finishing the transactions already started...")
    pool.shutdown(wait=True, cancel_futures=stopped)  # a normal finish runs everything that was queued
    total = sum(counts.values())
    print(f"\n{total} transactions: " + ", ".join(f"{v} {k.lower()}" for k, v in counts.most_common()))


def cmd_mitm(gw, args):
    """Attack: a man-in-the-middle swaps the gateway's ML-KEM key. The pinned identity makes the client refuse."""
    w, _ = _load(gw, args.wallet)
    b = crypto.get_backend()
    genuine = gw.kem_bundle()
    print(f"  pinned gateway identity: {w.pinned[:16]}...")

    fake_kem, _ = b.kem_keygen()
    swapped = {**genuine, "bundle": genuine["bundle"] | {"kem_public_key": crypto.b64e(fake_kem), "key_id": crypto.sha3_256_hex(fake_kem)}}
    imp_pk, imp_sk = b.sig_keygen()
    forged = dict(genuine["bundle"], kem_public_key=crypto.b64e(fake_kem), key_id=crypto.sha3_256_hex(fake_kem),
                  identity_key_sha3=crypto.sha3_256_hex(imp_pk))
    forged.pop("signature")
    from .models import CTX_GATEWAY_KEM
    forged["signature"] = crypto.b64e(b.sign(imp_sk, crypto.canonical_bytes(forged), CTX_GATEWAY_KEM))
    impostor = {**genuine, "bundle": forged, "identity_public_key": crypto.b64e(imp_pk)}

    for label, offer in (("attacker swaps in its own ML-KEM key", swapped),
                         ("attacker signs a new bundle with its own identity key", impostor)):
        print(f"  attack: {label}")
        try:
            verify_gateway_bundle(offer, w.pinned)
            print("    !! accepted (this should never happen)")
        except GatewayIdentityError as e:
            print(f"    {_paint('REFUSED', 'BLOCK')} {e}")
    verify_gateway_bundle(genuine, w.pinned)
    print(f"  the genuine bundle is accepted: signed by the pinned key, valid until {genuine['bundle']['expires_at']}")


COMMANDS = {"scenarios": cmd_scenarios, "run": cmd_run, "setup": cmd_setup, "pay": cmd_pay, "replay": cmd_replay,
            "review": cmd_review, "revoke": cmd_revoke, "mitm": cmd_mitm, "simulate": cmd_simulate,
            "tamper-history": cmd_tamper_history, "agent": cmd_agent}


def build_parser():
    p = argparse.ArgumentParser(prog="python -m mantis.client", description="MANTIS terminal simulator (HTTP client of the gateway)")
    p.add_argument("--url", default=DEFAULT_URL, help="gateway URL (env MANTIS_URL)")
    p.add_argument("--wallet", default=".mantis-wallet.json", help="file holding this simulator's demo keys")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("scenarios", help="list attack scenarios")
    r = sub.add_parser("run", help="run scenarios (default: all) with fresh agents each")
    r.add_argument("names", nargs="*", default=["all"])
    r.add_argument("--delay", type=float, default=1.5, help="seconds between scenarios, to watch the dashboard")
    sub.add_parser("setup", help="create a persistent world (human, 3 agents, mandate, delegations) in the wallet")
    pay = sub.add_parser("pay", help="sign and send a payment intent (rupees)")
    pay.add_argument("amount", type=int)
    pay.add_argument("--to", default="Vendor-A")
    pay.add_argument("--purpose", default=PURPOSE)
    pay.add_argument("--agent", choices=["payments", "procurement", "research"], default="payments")
    pay.add_argument("--verify", action="store_true", help="dry run: /verify instead of /execute")
    pay.add_argument("--direct", action="store_true", help="plain HTTPS JSON instead of an ML-KEM-768 sealed session")
    pay.add_argument("--tamper-amount", type=int, help="attack: change the amount after signing")
    pay.add_argument("--tamper-to", help="attack: change the beneficiary after signing")
    pay.add_argument("--tamper-purpose", help="attack: change the purpose after signing")
    sub.add_parser("replay", help="attack: resend the last signed request")
    rv = sub.add_parser("review", help="the human approves/rejects a CHALLENGE")
    rv.add_argument("transaction_id")
    g = rv.add_mutually_exclusive_group(required=True)
    g.add_argument("--approve", dest="approve", action="store_true")
    g.add_argument("--reject", dest="approve", action="store_false")
    rk = sub.add_parser("revoke", help="the owner signs a revocation of one of the wallet's agents")
    rk.add_argument("role", choices=["procurement", "payments", "research"])
    rk.add_argument("--reason", default="Reported compromised")
    sub.add_parser("mitm", help="attack: swap the gateway's ML-KEM key and watch the pinned client refuse")
    ag = sub.add_parser("agent", help="an AI assistant reads an invoice (maybe with a hidden instruction) and pays it")
    ag.add_argument("what", choices=["invoice"])
    ag.add_argument("file", help="a file, or a bundled sample: " + ", ".join(agent.list_invoices()))
    ag.add_argument("--provider", default=None, help="scripted (default), ollama or anthropic")
    th = sub.add_parser("tamper-history", help="attack: edit a history record directly in the database")
    th.add_argument("--seq", type=int, default=5, help="which audit record to edit")
    th.add_argument("--rewrite", action="store_true", help="also re-link the whole hash chain after it")
    th.add_argument("--db", default="mantis.db", help="the gateway's database file")
    sm = sub.add_parser("simulate", help="live traffic: a mix of payments and attacks, shown on the dashboard as it happens")
    sm.add_argument("--rate", type=float, default=2.0, help="transactions per second (0 = as fast as possible)")
    sm.add_argument("--count", type=int, default=0, help="stop after this many (0 = until Ctrl+C)")
    sm.add_argument("--seed", type=int, default=None, help="repeat the exact same sequence")
    sm.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1),
                    help="parallel signers (processes; 1 = strictly one after another)")
    return p


def repl(args, http):
    print(f"MANTIS simulator -> {args.url}   (dashboard: {args.url}/)\n"
          "commands: setup | pay 25000 [--to Vendor-B] [--tamper-amount 70000] | replay | revoke procurement |\n"
          "          review <tx> --approve | mitm | simulate [--rate 2] | run [all|name...] | scenarios | help | exit")
    while True:
        try:
            line = input("mantis> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if line in ("exit", "quit"):
            return 0
        if line in ("", "help"):
            build_parser().print_help()
            continue
        try:
            main(["--url", args.url, "--wallet", args.wallet, *shlex.split(line)], http)
        except SystemExit:  # argparse already printed the usage error
            pass


def main(argv=None, http=None):
    try:
        sys.stdout.reconfigure(errors="replace")  # legacy consoles: never crash on ₹ or arrows
    except (AttributeError, ValueError):
        pass
    args = build_parser().parse_args(argv)
    if args.cmd is None:
        return repl(args, http)
    try:
        gw = HttpGateway(args.url, http)
    except httpx.HTTPError as e:
        print(f"cannot reach the MANTIS gateway at {args.url} ({e}). Start it with:\n"
              "  python -m uvicorn mantis.api:create_app --factory --port 8000", file=sys.stderr)
        return 2
    try:
        args.http = http
        COMMANDS[args.cmd](gw, args)
        return 0
    except FileNotFoundError:
        print(f"no wallet at {args.wallet}: run `setup` first", file=sys.stderr)
    except GatewayError as e:
        print(f"gateway refused: {e.code} (HTTP {e.status})", file=sys.stderr)
    except GatewayIdentityError as e:
        print(str(e), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
