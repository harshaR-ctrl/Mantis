"""Outside verifier for the MANTIS transparency log. Needs only HTTP access to the gateway, never its database.

    python -m mantis.verify_log save            # fetch, check and keep a signed tree head (.mantis-treehead.json)
    python -m mantis.verify_log check           # later: prove the log only grew, and every saved record is still there

`check` fails if any record covered by the saved head was edited, removed or reordered, even if whoever did it also
re-linked the whole SHA3 hash chain so that it looks intact from the inside.
"""
import argparse
import json
import os
import sys
from pathlib import Path

from . import audit, crypto, merkle
from .models import CTX_TREE_HEAD, TreeHead

DEFAULT_FILE = ".mantis-treehead.json"


class LogError(Exception):
    pass


def check_tree_head(offer, pinned=None) -> TreeHead:
    """Verify a tree head's ML-DSA-65 signature and that it comes from the expected gateway identity."""
    try:
        head = TreeHead(**offer["tree_head"])
        identity_pk = crypto.b64d(offer["identity_public_key"])
    except Exception as e:
        raise LogError(f"malformed tree head: {e}") from None
    fingerprint = crypto.sha3_256_hex(identity_pk)
    if pinned and fingerprint != pinned:
        raise LogError("tree head is not from the pinned gateway identity")
    if head.identity_key_sha3 != fingerprint:
        raise LogError("tree head names a different identity than the key that signed it")
    sig = crypto.b64d(head.signature)
    if not crypto.get_backend().verify(identity_pk, crypto.canonical_bytes(head.model_dump(mode="json")), sig, CTX_TREE_HEAD):
        raise LogError("tree head signature does not match")
    return head


def record_included(inclusion, root_hex) -> bool:
    """Recompute the record's SHA3-256 from its own fields, then check its Merkle inclusion proof against `root_hex`."""
    r = inclusion["record"]
    digest = audit._digest(r["prev_hash"], r["event_id"], r["at"], r["kind"], r["transaction_id"], r["body"])
    if digest != r["hash"]:
        return False
    return merkle.verify_inclusion(merkle.leaf_hash(bytes.fromhex(digest)), inclusion["leaf_index"], inclusion["tree_size"],
                                   [bytes.fromhex(p) for p in inclusion["proof"]], bytes.fromhex(root_hex))


def save(gw, path=DEFAULT_FILE, pinned=None):
    offer = gw.log_tree_head()
    check_tree_head(offer, pinned)
    saved = {"tree_head": offer["tree_head"], "identity_public_key": offer["identity_public_key"],
             "identity_key_sha3": offer["identity_key_sha3"]}
    Path(path).write_text(json.dumps(saved, indent=1), encoding="utf-8")
    return saved


def _sample(size, limit):
    """Every record when there are few, otherwise an even spread that always includes the first and last."""
    if size <= limit:
        return list(range(1, size + 1))
    step = (size - 1) / (limit - 1)
    return sorted({1 + round(i * step) for i in range(limit)})


def check(gw, saved, max_records=2000):
    """Compare the gateway's current log with a tree head saved earlier. Returns a report; `ok` only if everything holds."""
    problems = []
    old = TreeHead(**saved["tree_head"])
    try:
        new = check_tree_head(gw.log_tree_head(), pinned=saved["identity_key_sha3"])
    except LogError as e:
        return {"ok": False, "problems": [str(e)], "grew_from": old.tree_size, "grew_to": None, "records_checked": 0}
    if new.tree_size < old.tree_size:
        problems.append(f"the log shrank from {old.tree_size} to {new.tree_size} records")
    else:
        proof = [bytes.fromhex(p) for p in gw.log_consistency(old.tree_size, new.tree_size)["proof"]]
        if not merkle.verify_consistency(old.tree_size, new.tree_size, bytes.fromhex(old.root_hash), bytes.fromhex(new.root_hash), proof):
            problems.append(f"history covered by your saved tree head ({old.tree_size} records) was changed")
    checked = 0
    if not problems:
        for seq in _sample(old.tree_size, max_records):
            checked += 1
            if not record_included(gw.log_inclusion(seq, new.tree_size), new.root_hash):
                problems.append(f"record #{seq} does not match the signed log")
    return {"ok": not problems, "problems": problems, "grew_from": old.tree_size, "grew_to": new.tree_size,
            "records_checked": checked}


def main(argv=None, http=None):
    from .client import DEFAULT_URL, HttpGateway  # the verifier talks HTTP like any outside party
    p = argparse.ArgumentParser(prog="python -m mantis.verify_log", description="Verify the MANTIS transparency log from outside")
    p.add_argument("--url", default=DEFAULT_URL)
    p.add_argument("--file", default=DEFAULT_FILE, help="where the saved tree head lives")
    sub = p.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("save", help="fetch, verify and keep the current signed tree head")
    sv.add_argument("--pin", help="expected gateway identity fingerprint (default: the simulator wallet's pin, if any)")
    ck = sub.add_parser("check", help="prove the log only grew since the saved tree head")
    ck.add_argument("--records", type=int, default=2000, help="most records to prove individually")
    args = p.parse_args(argv)
    gw = HttpGateway(args.url, http)
    try:
        if args.cmd == "save":
            pin = args.pin
            wallet = Path(".mantis-wallet.json")
            if pin is None and wallet.exists():
                pin = json.loads(wallet.read_text(encoding="utf-8")).get("gateway_identity_sha3")
            saved = save(gw, args.file, pin)
            th = saved["tree_head"]
            print(f"saved signed tree head: {th['tree_size']} records, root {th['root_hash'][:16]}..., signed by gateway "
                  f"{th['identity_key_sha3'][:16]}... (ML-DSA-65)  ->  {os.path.abspath(args.file)}")
            return 0
        if not Path(args.file).exists():
            print(f"no saved tree head at {args.file}: run `save` first", file=sys.stderr)
            return 1
        report = check(gw, json.loads(Path(args.file).read_text(encoding="utf-8")), args.records)
    except LogError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    if report["ok"]:
        print(f"OK: the log grew from {report['grew_from']} to {report['grew_to']} records without changing any of the first "
              f"{report['grew_from']}; {report['records_checked']} records proven included by Merkle proof.")
        return 0
    print("TAMPERING DETECTED:")
    for problem in report["problems"]:
        print(f"  - {problem}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
