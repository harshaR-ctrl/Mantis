"""SHA3-256 hash-linked, append-only audit trail."""
import json
import uuid

from . import crypto

GENESIS = "0" * 64


def _digest(prev_hash, event_id, at, kind, transaction_id, body_json):
    record = {"prev_hash": prev_hash, "event_id": event_id, "at": at, "kind": kind,
              "transaction_id": transaction_id, "body": json.loads(body_json)}
    return crypto.sha3_256_hex(crypto.canonical_bytes(record))


def append(db, at, kind, transaction_id, body: dict) -> str:
    """Caller holds the gateway lock, so reading the tail and inserting cannot interleave."""
    row = db.execute("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row[0] if row else GENESIS
    event_id = "AUD-" + uuid.uuid4().hex[:12]
    body_json = json.dumps(body, sort_keys=True)
    db.execute(
        "INSERT INTO audit_events(event_id, at, kind, transaction_id, body, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
        (event_id, at, kind, transaction_id, body_json, prev, _digest(prev, event_id, at, kind, transaction_id, body_json)),
    )
    return event_id


def check(db, after_seq=0, prev=GENESIS):
    """Verify every record after `after_seq`, whose predecessor's hash is `prev`. Returns (result, anchor): anchor is
    the second-to-last verified record, so the next incremental check re-verifies the newest one too."""
    rows = db.execute("SELECT seq, event_id, at, kind, transaction_id, body, prev_hash, hash FROM audit_events"
                      " WHERE seq > ? ORDER BY seq", (after_seq,)).fetchall()
    anchor = last = (after_seq, prev)
    for seq, event_id, at, kind, tid, body, prev_hash, h in rows:
        if prev_hash != prev or h != _digest(prev_hash, event_id, at, kind, tid, body):
            return {"valid": False, "broken_at": seq}, None
        anchor, last, prev = last, (seq, h), h
    return {"valid": True, "broken_at": None}, anchor


def verify(db) -> dict:
    result, _ = check(db)
    return result | {"count": db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]}
