"""MANTIS execution gateway: one authorization pipeline shared by /verify and /execute.

Order (docs/04): identity -> mandate signature -> delegation chain -> intent signature ->
deterministic policy -> AI risk -> decision -> settlement (ALLOW only) -> audit.
Fails closed: the first failing cryptographic stage stops the pipeline.
"""
import json
import os
import time
from collections import Counter
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pydantic import ValidationError

from . import audit, crypto, keys, merkle
from .models import (CTX_DELEGATION, CTX_GATEWAY_KEM, CTX_INTENT, CTX_MANDATE, CTX_REGISTER, CTX_REVIEW, CTX_REVOCATION,
                     CTX_SESSION, CTX_TREE_HEAD, AgentRegistration, AuthorizationRequest, Delegation, GatewayKemBundle, Mandate, Review,
                     Revocation, SealedMessage, SessionOpen, TreeHead)
from .risk import RiskEngine

SCHEMA = """
CREATE TABLE IF NOT EXISTS principals(id TEXT PRIMARY KEY, kind TEXT NOT NULL, public_key TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', registered_at TEXT NOT NULL, revoked_at TEXT, public_key_ed25519 TEXT);
CREATE TABLE IF NOT EXISTS mandates(id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS delegations(id TEXT PRIMARY KEY, mandate_id TEXT NOT NULL, parent_delegation_id TEXT,
  parent_agent_id TEXT NOT NULL, child_agent_id TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS revocations(delegation_id TEXT PRIMARY KEY, cause TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS used_nonces(nonce TEXT PRIMARY KEY, agent_id TEXT NOT NULL, transaction_id TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS transactions(attempt_id INTEGER PRIMARY KEY AUTOINCREMENT, transaction_id TEXT NOT NULL,
  mode TEXT NOT NULL, mandate_id TEXT NOT NULL, owner_id TEXT NOT NULL, agent_id TEXT NOT NULL, amount INTEGER NOT NULL,
  beneficiary TEXT NOT NULL, delegation_chain TEXT NOT NULL, decision TEXT NOT NULL, state TEXT NOT NULL,
  review TEXT, result TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS tx_by_id ON transactions(transaction_id);
CREATE TABLE IF NOT EXISTS settlements(settlement_id TEXT PRIMARY KEY, attempt_id INTEGER NOT NULL UNIQUE,
  transaction_id TEXT NOT NULL, amount INTEGER NOT NULL, beneficiary TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
  at TEXT NOT NULL, kind TEXT NOT NULL, transaction_id TEXT, body TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_revocations(agent_id TEXT NOT NULL, mandate_id TEXT NOT NULL, revocation_id TEXT NOT NULL,
  at TEXT NOT NULL, PRIMARY KEY(agent_id, mandate_id));
CREATE TABLE IF NOT EXISTS revocation_requests(revocation_id TEXT PRIMARY KEY, nonce TEXT NOT NULL UNIQUE, issuer_id TEXT NOT NULL,
  at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tree_heads(tree_size INTEGER PRIMARY KEY, body TEXT NOT NULL);
"""
SCHEMA_VERSION = "3"
SIGNATURE_MODES = ("pq", "hybrid")
OUTDATED_DB = "This database was made by an older MANTIS version. Run `.\\mantis reset` and start again."

STAGES = ("identity", "mandate_signature", "delegation_chain", "intent_signature", "policy", "ai_risk")
COMMITTED = ("SETTLED", "PENDING_REVIEW")  # amounts that count against budgets
VELOCITY_WINDOW = timedelta(minutes=10)
SESSION_TTL = timedelta(minutes=30)
TIMELINE_WINDOW = timedelta(minutes=15)  # dashboard's per-minute decision chart
CLOCK_SKEW = timedelta(minutes=5)
KEM_BUNDLE_TTL = timedelta(hours=24)
MAX_INTENT_LIFETIME = timedelta(hours=1)
TREE_HEAD_EVERY = 64  # publish a signed Merkle tree head at least every this many audit records  # a signed payment can't be stockpiled for later use  # the signed ML-KEM key is replaced before this runs out


class GatewayError(Exception):
    def __init__(self, code, status=422):
        super().__init__(code)
        self.code, self.status = code, status


def now_utc():
    return datetime.now(timezone.utc)


def ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def bundle_sha3(bundle: GatewayKemBundle) -> str:
    """Fingerprint of a signed gateway key bundle; sessions name it and bind it into their key."""
    return crypto.sha3_256_hex(crypto.canonical_bytes(bundle.model_dump(mode="json")))


def scope_violations(parent, child):
    """Which dimensions of `child` exceed `parent` (a Mandate or Delegation). Scope only narrows."""
    out = []
    if child.max_budget > parent.max_budget:
        out.append("budget")
    if not set(child.allowed_beneficiaries) <= set(parent.allowed_beneficiaries):
        out.append("beneficiaries")
    if not set(child.allowed_actions) <= set(parent.allowed_actions):
        out.append("actions")
    if parse_ts(child.expires_at) > parse_ts(parent.expires_at):
        out.append("expiry")
    return out


class Gateway:
    def __init__(self, db_path, risk_threshold=60, ai_enabled=True, key_dir=None, signature_mode=None):
        self.crypto = crypto.get_backend()
        self.db_path = db_path
        # pq: ML-DSA-65 required. hybrid: ML-DSA-65 AND Ed25519 required. Either way a present signature must verify.
        self.signature_mode = signature_mode or os.environ.get("MANTIS_SIGNATURE_MODE", "pq")
        if self.signature_mode not in SIGNATURE_MODES:
            raise ValueError(f"signature_mode must be one of {SIGNATURE_MODES}")
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._check_schema()
        self.lock = threading.RLock()  # serializes check-then-write (nonces, budgets, audit tail)
        self.ai_enabled = ai_enabled
        self.risk = RiskEngine(risk_threshold)
        # Long-lived ML-DSA-65 identity: signs the ML-KEM key bundle; clients pin its fingerprint.
        key_dir = Path(key_dir) if key_dir else Path(db_path).resolve().parent / "keys"
        self.identity_public_key, self._identity_secret_key = keys.load_or_create(key_dir / "gateway_identity.json")
        self.identity_sha3 = crypto.sha3_256_hex(self.identity_public_key)
        self._rotate_kem()  # ML-KEM-768 keypair for agent-to-gateway sessions; new each start, always signed
        self._sessions = {}
        # Dashboard chain badge: re-hash only new records, plus a full re-check at least this often.
        self.audit_full_check_seconds = 5.0
        self._chain_anchor, self._last_full_check = None, 0.0
        self.ops = Counter()  # crypto operations performed by this gateway since start

    def _check_schema(self):
        had_tables = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='principals'").fetchone()
        self.db.executescript(SCHEMA)
        row = self.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if row is not None and row[0] == "2":  # v2 -> v3: add the Ed25519 key column in place
            with self.db:
                self.db.execute("ALTER TABLE principals ADD COLUMN public_key_ed25519 TEXT")
                self.db.execute("UPDATE meta SET value=? WHERE key='schema_version'", (SCHEMA_VERSION,))
            row = (SCHEMA_VERSION,)
        if row is None and had_tables or row is not None and row[0] != SCHEMA_VERSION:
            self.db.close()
            raise RuntimeError(OUTDATED_DB)
        if row is None:
            with self.db:
                self.db.execute("INSERT INTO meta VALUES ('schema_version', ?)", (SCHEMA_VERSION,))

    # ---------- the gateway's signed ML-KEM key ----------
    def sign_kem_bundle(self, kem_public_key, created, expires) -> GatewayKemBundle:
        fields = {"key_id": crypto.sha3_256_hex(kem_public_key), "kem_algorithm": self.crypto.kem_alg,
                  "kem_public_key": crypto.b64e(kem_public_key), "identity_key_sha3": self.identity_sha3,
                  "created_at": ts(created), "expires_at": ts(expires)}
        sig = self.crypto.sign(self._identity_secret_key, crypto.canonical_bytes(fields), CTX_GATEWAY_KEM)
        return GatewayKemBundle(**fields, signature=crypto.b64e(sig))

    def _rotate_kem(self):
        self.kem_public_key, self._kem_secret_key = self.crypto.kem_keygen()
        self.kem_key_id = crypto.sha3_256_hex(self.kem_public_key)
        now = now_utc()
        self.kem_bundle_signed = self.sign_kem_bundle(self.kem_public_key, now, now + KEM_BUNDLE_TTL)
        self.kem_bundle_sha3 = bundle_sha3(self.kem_bundle_signed)

    def kem_bundle(self):
        """What a client needs to open a session: the signed bundle and the identity key that signed it."""
        with self.lock:
            if parse_ts(self.kem_bundle_signed.expires_at) <= now_utc() + CLOCK_SKEW:
                self._rotate_kem()
            return {"bundle": self.kem_bundle_signed.model_dump(), "identity_public_key": crypto.b64e(self.identity_public_key),
                    "identity_key_sha3": self.identity_sha3, "algorithm": self.crypto.kem_alg}

    # ---------- helpers ----------
    def crypto_info(self):
        return {"backend": self.crypto.name, "real_pqc": self.crypto.is_real, "signature_mode": self.signature_mode,
                "signature_algorithm": self.crypto.sig_alg + (" + Ed25519" if self.signature_mode == "hybrid" else ""),
                "kem_algorithm": self.crypto.kem_alg,
                "hash": "SHA3-256", "aead": "AES-256-GCM"}

    def _principal(self, pid):
        with self.lock:
            row = self.db.execute("SELECT * FROM principals WHERE id=?", (pid,)).fetchone()
        return dict(row) if row else None

    def _registered(self, table, object_id, obj, model_cls):
        """The exact object (same fields and signatures) the gateway registered under this id."""
        row = self.db.execute(f"SELECT body FROM {table} WHERE id=?", (object_id,)).fetchone()
        return row is not None and model_cls.model_validate_json(row[0]).model_dump() == obj.model_dump()

    def _revoked(self, principal, mandate_id):
        """Revoked for this mandate (an owner's revocation never reaches other owners' mandates)."""
        return principal["status"] != "active" or self.db.execute(
            "SELECT 1 FROM agent_revocations WHERE agent_id=? AND mandate_id=?", (principal["id"], mandate_id)).fetchone() is not None

    def _ed25519_check(self, msg, sig_b64, pk_b64, ctx):
        """True/False when the Ed25519 half was checked; None when it is absent and this gateway doesn't require it.
        A signature that is present must verify, in either mode."""
        if not sig_b64:
            return False if self.signature_mode == "hybrid" else None
        try:
            ok = bool(pk_b64) and crypto.ed25519_verify(crypto.b64d(pk_b64), msg, crypto.b64d(sig_b64), ctx)
        except crypto.CryptoError:
            ok = False
        with self.lock:
            self.ops["ed25519_verify_ok" if ok else "ed25519_verify_fail"] += 1
        return ok

    def _verify(self, payload: dict, signature_b64, public_key_b64, ctx, trace=None, label=None, signer_id=None,
                ed_signature_b64=None, ed_public_key_b64=None) -> bool:
        """ML-DSA-65 (and, in hybrid mode, Ed25519) over the same canonical bytes. With `trace`, records what was
        proven, for the dashboard."""
        try:
            pk, msg, sig = crypto.b64d(public_key_b64), crypto.canonical_bytes(payload), crypto.b64d(signature_b64)
        except crypto.CryptoError:
            pk, msg, sig = b"", b"", b""
        start = time.perf_counter_ns()
        ml_ok = bool(pk and msg and sig) and self.crypto.verify(pk, msg, sig, ctx)
        ed_ok = self._ed25519_check(msg, ed_signature_b64, ed_public_key_b64, ctx) if msg else False
        elapsed = (time.perf_counter_ns() - start) / 1000
        ok = ml_ok and ed_ok is not False
        with self.lock:
            self.ops["ml_dsa_verify_ok" if ml_ok else "ml_dsa_verify_fail"] += 1
        if trace is not None:
            trace.append({"object": label, "signer": signer_id, "context": ctx.decode(),
                          "algorithm": self.crypto.sig_alg, "classical_algorithm": "Ed25519" if ed_ok is not None else None,
                          "message_bytes": len(msg), "message_sha3": crypto.sha3_256_hex(msg), "signature_bytes": len(sig),
                          "public_key_bytes": len(pk), "public_key_sha3": crypto.sha3_256_hex(pk), "valid": ok,
                          "ml_dsa_valid": ml_ok, "ed25519_valid": ed_ok, "verify_us": round(elapsed, 1)})
        return ok

    def _verify_model(self, model, ctx, signer, trace=None, label=None):
        return signer is not None and self._verify(model.model_dump(mode="json"), model.signature, signer["public_key"], ctx,
                                                   trace, label, signer["id"], getattr(model, "signature_ed25519", None),
                                                   signer.get("public_key_ed25519"))

    def crypto_ops(self):
        with self.lock:
            return {k: self.ops[k] for k in ("ml_dsa_verify_ok", "ml_dsa_verify_fail", "ed25519_verify_ok", "ed25519_verify_fail",
                                             "ml_kem_decaps", "aes_gcm_open", "aes_gcm_seal")}

    # ---------- registry / mandates / delegations ----------
    def register_principal(self, reg: AgentRegistration):
        body = reg.model_dump(mode="json")
        proof, proof_ed = body.pop("proof"), body.pop("proof_ed25519")
        if not self._verify(body, proof, reg.public_key, CTX_REGISTER, ed_signature_b64=proof_ed,
                            ed_public_key_b64=reg.public_key_ed25519):
            raise GatewayError("REGISTRATION_PROOF_INVALID")
        with self.lock, self.db:
            try:
                self.db.execute("INSERT INTO principals(id, kind, public_key, registered_at, public_key_ed25519) VALUES (?,?,?,?,?)",
                                (reg.principal_id, reg.kind, reg.public_key, ts(now_utc()), reg.public_key_ed25519))
            except sqlite3.IntegrityError:
                raise GatewayError("PRINCIPAL_EXISTS", 409) from None
            audit.append(self.db, ts(now_utc()), "register", None, {"principal_id": reg.principal_id, "kind": reg.kind,
                                                                     "key_sha3": crypto.sha3_256_hex(reg.public_key.encode())})
        return {"principal_id": reg.principal_id, "kind": reg.kind, "status": "active", "signature_algorithm": self.crypto.sig_alg}

    def create_mandate(self, m: Mandate):
        owner, grantee = self._principal(m.owner_id), self._principal(m.grantee_agent_id)
        if not owner or owner["kind"] != "human" or owner["status"] != "active":
            raise GatewayError("MANDATE_OWNER_UNKNOWN")
        if not grantee or grantee["kind"] != "agent":
            raise GatewayError("GRANTEE_UNKNOWN")
        if not self._verify_model(m, CTX_MANDATE, owner):
            raise GatewayError("MANDATE_SIGNATURE_INVALID")
        with self.lock, self.db:
            try:
                self.db.execute("INSERT INTO mandates VALUES (?,?,?,?)", (m.mandate_id, m.owner_id, m.model_dump_json(), ts(now_utc())))
            except sqlite3.IntegrityError:
                raise GatewayError("MANDATE_EXISTS", 409) from None
            audit.append(self.db, ts(now_utc()), "mandate", None, {"mandate_id": m.mandate_id, "owner_id": m.owner_id})
        return {"mandate_id": m.mandate_id, "status": "registered"}

    def create_delegation(self, d: Delegation):
        with self.lock:  # one shared sqlite connection: every access is serialized
            return self._create_delegation(d)

    def _create_delegation(self, d: Delegation):
        row = self.db.execute("SELECT body FROM mandates WHERE id=?", (d.mandate_id,)).fetchone()
        if not row:
            raise GatewayError("MANDATE_NOT_FOUND", 404)
        chain, parent_id = [d], d.parent_delegation_id
        while parent_id:  # walk stored ancestors back to the mandate
            prow = self.db.execute("SELECT body FROM delegations WHERE id=?", (parent_id,)).fetchone()
            if not prow or len(chain) > 8:
                raise GatewayError("PARENT_DELEGATION_NOT_FOUND", 404)
            parent = Delegation.model_validate_json(prow["body"])
            chain.insert(0, parent)
            parent_id = parent.parent_delegation_id
        codes, _, _, _ = self._check_chain(Mandate.model_validate_json(row["body"]), chain)
        if codes:
            raise GatewayError(codes[0])
        with self.lock, self.db:
            try:
                self.db.execute("INSERT INTO delegations VALUES (?,?,?,?,?,?,?)",
                                (d.delegation_id, d.mandate_id, d.parent_delegation_id, d.parent_agent_id,
                                 d.child_agent_id, d.model_dump_json(), ts(now_utc())))
            except sqlite3.IntegrityError:
                raise GatewayError("DELEGATION_EXISTS", 409) from None
            audit.append(self.db, ts(now_utc()), "delegation", None,
                         {"delegation_id": d.delegation_id, "mandate_id": d.mandate_id, "parent": d.parent_agent_id, "child": d.child_agent_id})
        return {"delegation_id": d.delegation_id, "status": "registered"}

    def _check_chain(self, mandate, delegations, trace=None):
        """Verify every hop from the mandate's grantee to the last child.
        Returns (reason_codes, revoked?, effective_scope, final_holder)."""
        codes, revoked_agents = [], []
        holder, scope, prev_id = mandate.grantee_agent_id, mandate, None
        revoked_ids = {r[0] for r in self.db.execute("SELECT delegation_id FROM revocations")}
        for d in delegations:
            parent, child = self._principal(d.parent_agent_id), self._principal(d.child_agent_id)
            if d.mandate_id != mandate.mandate_id or d.parent_delegation_id != prev_id or d.parent_agent_id != holder:
                codes.append("CHAIN_LINK_INVALID")
            elif not child or child["kind"] != "agent":
                codes.append("DELEGATE_UNKNOWN")
            elif not self._verify_model(d, CTX_DELEGATION, parent, trace, f"delegation {d.delegation_id}"):
                codes.append("DELEGATION_SIGNATURE_INVALID")
            else:
                for p in (parent, child):
                    if self._revoked(p, mandate.mandate_id):
                        revoked_agents.append(p["id"])
                if d.delegation_id in revoked_ids or revoked_agents:
                    codes.append("DELEGATION_REVOKED")
                if scope_violations(scope, d):
                    codes.append("DELEGATION_SCOPE_WIDENED")
            if codes:
                break
            holder, scope, prev_id = d.child_agent_id, d, d.delegation_id
        return codes, revoked_agents, scope, holder

    # ---------- the shared authorization pipeline ----------
    def authorize(self, req: AuthorizationRequest, mode: str, channel=None):
        """`channel` describes how the request arrived (an ML-KEM session) for the response and audit trail."""
        if mode not in ("verify", "execute"):
            raise GatewayError("INVALID_MODE", 400)
        with self.lock, self.db:
            return self._authorize(req, mode, channel)

    def _authorize(self, req, mode, channel):
        it, m, dels = req.intent, req.mandate, req.delegations
        now = now_utc()
        checks = dict.fromkeys(STAGES, "NOT_RUN")
        reasons, policy_details, risk, decision, revoke_targets = [], [], None, None, []
        trace = []  # every ML-DSA-65 verification this request needed, in pipeline order

        def fail(stage, codes, verdict="BLOCK"):
            checks[stage] = "FAIL"
            reasons.extend(codes)
            return verdict

        agent = self._principal(it.agent_id)
        if not agent or agent["kind"] != "agent":
            decision = fail("identity", ["AGENT_UNKNOWN"])
        elif self._revoked(agent, it.mandate_id):
            decision, revoke_targets = fail("identity", ["AGENT_REVOKED"], "REVOKE"), [it.agent_id]
        else:
            checks["identity"] = "PASS"

        if not decision:
            owner = self._principal(m.owner_id)
            if not owner or owner["kind"] != "human" or owner["status"] != "active":
                decision = fail("mandate_signature", ["MANDATE_OWNER_INVALID"])
            elif not self._verify_model(m, CTX_MANDATE, owner, trace, "mandate"):
                decision = fail("mandate_signature", ["MANDATE_SIGNATURE_INVALID"])
            elif not self._registered("mandates", m.mandate_id, m, Mandate):
                decision = fail("mandate_signature", ["MANDATE_NOT_REGISTERED"])
            elif it.mandate_id != m.mandate_id:
                decision = fail("mandate_signature", ["INTENT_MANDATE_MISMATCH"])
            else:
                checks["mandate_signature"] = "PASS"

        scope = m
        if not decision:
            codes, revoke_targets, scope, holder = self._check_chain(m, dels, trace)
            if not codes and [d.delegation_id for d in dels] != it.delegation_chain:
                codes = ["CHAIN_REFERENCE_MISMATCH"]
            if not codes and any(not self._registered("delegations", d.delegation_id, d, Delegation) for d in dels):
                codes = ["DELEGATION_NOT_REGISTERED"]  # revocation and budgets attach to registered objects only
            if not codes and holder != it.agent_id:
                codes = ["CHAIN_DOES_NOT_REACH_AGENT"]
            if codes:
                decision = fail("delegation_chain", codes, "REVOKE" if revoke_targets else "BLOCK")
            else:
                checks["delegation_chain"] = "PASS"

        if not decision:
            if self._verify_model(it, CTX_INTENT, agent, trace, "intent"):
                checks["intent_signature"] = "PASS"
            else:
                decision = fail("intent_signature", ["INTENT_SIGNATURE_INVALID"])

        if not decision:
            policy_details = self._policy(it, m, dels, scope, now)
            failed = [c["reason"] for c in policy_details if c["status"] == "FAIL"]
            decision = fail("policy", failed) if failed else None
            checks["policy"] = "FAIL" if failed else "PASS"

        if decision:
            checks["ai_risk"] = "NOT_REQUIRED"
        elif not self.ai_enabled:
            checks["ai_risk"], decision = "DISABLED", "ALLOW"
        else:
            risk = self._assess_risk(it, m, now)
            elevated = risk["score"] >= self.risk.threshold
            checks["ai_risk"] = "ELEVATED" if elevated else "PASS"
            decision = "CHALLENGE" if elevated else "ALLOW"

        state = {"ALLOW": "SETTLED", "CHALLENGE": "PENDING_REVIEW"}.get(decision, "NOT_EXECUTED") if mode == "execute" else "NOT_EXECUTED"
        result = {
            "transaction_id": it.transaction_id, "mode": mode, "decision": decision, "checks": checks,
            "reason_codes": reasons + (risk["reasons"] if risk and decision == "CHALLENGE" else []),
            "policy_checks": policy_details,
            "risk": risk or {"score": None, "reasons": [], "threshold": self.risk.threshold, "enabled": self.ai_enabled},
            "settlement": {"status": state, "settlement_id": None},
            "crypto": self.crypto_info(),
            "intent": it.model_dump(mode="json"),
            "crypto_trace": trace,
        }
        if channel:
            result["channel"] = channel
        if risk:
            result["risk"] |= {"threshold": self.risk.threshold, "enabled": True}

        if mode == "execute":
            if checks["intent_signature"] == "PASS":  # only an authentic intent can burn its nonce
                self.db.execute("INSERT OR IGNORE INTO used_nonces VALUES (?,?,?,?)", (it.nonce, it.agent_id, it.transaction_id, ts(now)))
            for agent_id in revoke_targets:
                self._contain(agent_id, m.mandate_id, now)
        cur = self.db.execute(
            "INSERT INTO transactions(transaction_id, mode, mandate_id, owner_id, agent_id, amount, beneficiary,"
            " delegation_chain, decision, state, result, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (it.transaction_id, mode, m.mandate_id, m.owner_id, it.agent_id, it.amount, it.beneficiary,
             json.dumps(it.delegation_chain), decision, "NOT_EXECUTED" if decision == "ALLOW" else state, "{}", ts(now)))
        if mode == "execute" and decision == "ALLOW":
            result["settlement"] = self._settle(cur.lastrowid, now)

        result["audit_event_id"] = audit.append(self.db, ts(now), mode, it.transaction_id, {
            "decision": decision, "checks": checks, "reason_codes": result["reason_codes"],
            "risk_score": result["risk"]["score"], "settlement": result["settlement"]["status"],
            "agent_id": it.agent_id, "amount": it.amount, "beneficiary": it.beneficiary, "mandate_id": m.mandate_id,
            "intent_sha3": crypto.sha3_256_hex(crypto.canonical_bytes(it.model_dump(mode="json"))),
            "attempt_id": cur.lastrowid, "channel": f"{channel['kem']} + {channel['aead']}" if channel else "direct",
            "signatures_verified": sum(t["valid"] for t in trace), "signatures_failed": sum(not t["valid"] for t in trace)})
        link = self.db.execute("SELECT hash, prev_hash FROM audit_events WHERE event_id=?", (result["audit_event_id"],)).fetchone()
        result["audit"] = {"event_id": result["audit_event_id"], "hash": link["hash"], "prev_hash": link["prev_hash"], "hash_algorithm": "SHA3-256"}
        self.db.execute("UPDATE transactions SET result=? WHERE attempt_id=?", (json.dumps(result), cur.lastrowid))
        self._maybe_publish_tree_head()
        return result

    def _committed(self, where, args):
        q = f"SELECT COALESCE(SUM(amount),0) FROM transactions WHERE mode='execute' AND state IN {COMMITTED} AND {where}"
        return self.db.execute(q, args).fetchone()[0]

    def _policy(self, it, m, dels, scope, now):
        out = []

        def check(name, ok, code):
            out.append({"check": name, "status": "PASS" if ok else "FAIL", "reason": None if ok else code})

        check("mandate_expiry", parse_ts(m.expires_at) > now, "MANDATE_EXPIRED")
        check("delegation_expiry", all(parse_ts(d.expires_at) > now for d in dels), "DELEGATION_EXPIRED")
        check("intent_expiry", parse_ts(it.expires_at) > now, "INTENT_EXPIRED")
        check("intent_lifetime", parse_ts(it.expires_at) <= now + MAX_INTENT_LIFETIME, "INTENT_EXPIRY_TOO_FAR")
        used = self.db.execute("SELECT 1 FROM used_nonces WHERE nonce=?", (it.nonce,)).fetchone()
        check("nonce_unique", not used, "NONCE_REPLAYED")
        reused = self.db.execute(f"SELECT 1 FROM transactions WHERE transaction_id=? AND mode='execute' AND state IN {COMMITTED}",
                                 (it.transaction_id,)).fetchone()
        check("transaction_id_unique", not reused, "TRANSACTION_ID_REUSED")
        check("beneficiary", it.beneficiary in scope.allowed_beneficiaries, "BENEFICIARY_NOT_PERMITTED")
        check("action", it.action in scope.allowed_actions, "ACTION_NOT_PERMITTED")
        a, cited = it.authority, dels[-1].delegation_id if dels else m.mandate_id
        check("authority_citation", a.scope_id == cited and a.action == it.action and a.beneficiary_index is not None
              and a.beneficiary_index < len(scope.allowed_beneficiaries)
              and scope.allowed_beneficiaries[a.beneficiary_index] == it.beneficiary, "AUTHORITY_CITATION_MISMATCH")
        check("amount", it.amount <= scope.max_budget,
              "AMOUNT_EXCEEDS_DELEGATED_BUDGET" if dels else "AMOUNT_EXCEEDS_MANDATE_BUDGET")
        check("mandate_cumulative_budget", self._committed("mandate_id=?", (m.mandate_id,)) + it.amount <= m.max_budget,
              "CUMULATIVE_BUDGET_EXCEEDED")
        check("delegation_cumulative_budget", all(
            self._committed("EXISTS (SELECT 1 FROM json_each(delegation_chain) WHERE value=?)", (d.delegation_id,)) + it.amount <= d.max_budget
            for d in dels), "DELEGATION_CUMULATIVE_BUDGET_EXCEEDED")
        return out

    def _assess_risk(self, it, m, now):
        rows = self.db.execute(
            f"SELECT created_at FROM transactions WHERE mode='execute' AND state IN {COMMITTED} AND agent_id=? AND mandate_id=? ORDER BY attempt_id DESC",
            (it.agent_id, m.mandate_id)).fetchall()
        recent = sum(1 for r in rows if parse_ts(r[0]) >= now - VELOCITY_WINDOW)
        last = (now - parse_ts(rows[0][0])).total_seconds() / 60 if rows else None
        return self.risk.assess(amount=it.amount, budget=m.max_budget, authorized_purpose=m.purpose, purpose=it.purpose,
                                recent_count=recent, minutes_since_last=last)

    # ---------- settlement: the only place a (simulated) payment is recorded ----------
    def _settle(self, attempt_id, now):
        row = self.db.execute("SELECT * FROM transactions WHERE attempt_id=?", (attempt_id,)).fetchone()
        authorized = row["decision"] == "ALLOW" or (row["decision"] == "CHALLENGE" and row["review"] == "APPROVED")
        if not authorized or row["mode"] != "execute":
            raise GatewayError("SETTLEMENT_NOT_AUTHORIZED", 403)  # fail closed even if a caller is buggy
        sid = "SET-" + uuid.uuid4().hex[:12]
        self.db.execute("INSERT INTO settlements VALUES (?,?,?,?,?,?)",
                        (sid, attempt_id, row["transaction_id"], row["amount"], row["beneficiary"], ts(now)))
        self.db.execute("UPDATE transactions SET state='SETTLED' WHERE attempt_id=?", (attempt_id,))
        return {"status": "SETTLED", "settlement_id": sid, "simulated": True}

    # ---------- human review of CHALLENGE ----------
    def review(self, r: Review):
        with self.lock, self.db:
            row = self.db.execute("SELECT * FROM transactions WHERE transaction_id=? AND mode='execute' AND state='PENDING_REVIEW'",
                                  (r.transaction_id,)).fetchone()
            if not row:
                raise GatewayError("NOT_PENDING_REVIEW", 409)
            owner = self._principal(row["owner_id"])
            if r.reviewer_id != row["owner_id"] or not self._verify_model(r, CTX_REVIEW, owner):
                raise GatewayError("REVIEW_SIGNATURE_INVALID", 401)
            now = now_utc()
            agent = self._principal(row["agent_id"])
            approve = r.approve and not self._revoked(agent, row["mandate_id"])
            self.db.execute("UPDATE transactions SET review=?, state=? WHERE attempt_id=?",
                            ("APPROVED" if approve else "REJECTED", "PENDING_REVIEW" if approve else "REJECTED", row["attempt_id"]))
            settlement = self._settle(row["attempt_id"], now) if approve else {"status": "REJECTED", "settlement_id": None}
            event = audit.append(self.db, ts(now), "review", r.transaction_id,
                                 {"reviewer_id": r.reviewer_id, "approved": approve, "settlement": settlement["status"],
                                  "mandate_id": row["mandate_id"], "agent_id": row["agent_id"], "amount": row["amount"],
                                  "decision": "ALLOW" if approve else "BLOCK"})
            return {"transaction_id": r.transaction_id, "review": "APPROVED" if approve else "REJECTED",
                    "settlement": settlement, "audit_event_id": event}

    # ---------- signed revocation and containment ----------
    def revoke(self, rev: Revocation):
        with self.lock, self.db:
            return self._revoke(rev)

    def _revoke(self, rev):
        now = now_utc()
        if (rev.target_agent_id is None) == (rev.target_delegation_id is None):
            raise GatewayError("REVOCATION_TARGET_INVALID")
        row = self.db.execute("SELECT body FROM mandates WHERE id=?", (rev.mandate_id,)).fetchone()
        if not row:
            raise GatewayError("MANDATE_NOT_FOUND", 404)
        m = Mandate.model_validate_json(row["body"])
        if not self._verify_model(rev, CTX_REVOCATION, self._principal(rev.issuer_id)):
            raise GatewayError("REVOCATION_SIGNATURE_INVALID", 401)
        if parse_ts(rev.expires_at) <= now or parse_ts(rev.issued_at) > now + CLOCK_SKEW:
            raise GatewayError("REVOCATION_EXPIRED", 401)
        if self.db.execute("SELECT 1 FROM revocation_requests WHERE revocation_id=? OR nonce=?",
                           (rev.revocation_id, rev.nonce)).fetchone():
            raise GatewayError("REVOCATION_REPLAYED", 409)

        dels = [Delegation.model_validate_json(b) for (b,) in self.db.execute("SELECT body FROM delegations WHERE mandate_id=?", (m.mandate_id,))]
        agents = {m.grantee_agent_id} | {d.child_agent_id for d in dels} | {d.parent_agent_id for d in dels}
        if rev.issuer_id == m.owner_id:  # the owner may revoke anything under its own mandate
            allowed, allowed_agents = {d.delegation_id for d in dels}, agents
        else:  # an agent: only delegations downstream of ones it issued, and the agents they were given to
            allowed = self._downstream(dels, {d.delegation_id for d in dels if d.parent_agent_id == rev.issuer_id})
            allowed_agents = {d.child_agent_id for d in dels if d.delegation_id in allowed}
        if rev.target_agent_id:
            if rev.target_agent_id not in agents:
                raise GatewayError("REVOCATION_TARGET_NOT_FOUND", 404)
            if rev.target_agent_id not in allowed_agents:
                raise GatewayError("REVOCATION_NOT_AUTHORIZED", 403)
            self.db.execute("INSERT OR IGNORE INTO agent_revocations VALUES (?,?,?,?)",
                            (rev.target_agent_id, m.mandate_id, rev.revocation_id, ts(now)))
            contained = self._contain(rev.target_agent_id, m.mandate_id, now)
        else:
            if rev.target_delegation_id not in {d.delegation_id for d in dels}:
                raise GatewayError("REVOCATION_TARGET_NOT_FOUND", 404)
            if rev.target_delegation_id not in allowed:
                raise GatewayError("REVOCATION_NOT_AUTHORIZED", 403)
            contained = sorted(self._downstream(dels, {rev.target_delegation_id}))
            for did in contained:
                self.db.execute("INSERT OR IGNORE INTO revocations VALUES (?,?,?)", (did, f"revocation {rev.revocation_id}", ts(now)))
        self.db.execute("INSERT INTO revocation_requests VALUES (?,?,?,?)", (rev.revocation_id, rev.nonce, rev.issuer_id, ts(now)))
        event = audit.append(self.db, ts(now), "revoke", None, {
            "revocation_id": rev.revocation_id, "issuer_id": rev.issuer_id, "agent_id": rev.target_agent_id,
            "delegation_id": rev.target_delegation_id, "reason": rev.reason, "contained_delegations": contained,
            "mandate_ids": [m.mandate_id], "decision": "REVOKE"})
        return {"revocation_id": rev.revocation_id, "revoked_agent": rev.target_agent_id, "revoked_delegation": rev.target_delegation_id,
                "contained_delegations": contained, "audit_event_id": event}

    @staticmethod
    def _downstream(dels, roots):
        """The given delegation ids and every delegation that hangs below them."""
        found, frontier = set(), list(roots)
        while frontier:
            did = frontier.pop()
            if did not in found:
                found.add(did)
                frontier += [d.delegation_id for d in dels if d.parent_delegation_id == did]
        return found

    def _contain(self, agent_id, mandate_id, now):
        """Revoke every delegation the agent issued under this mandate, and everything downstream of those."""
        dels = [Delegation.model_validate_json(b) for (b,) in self.db.execute("SELECT body FROM delegations WHERE mandate_id=?", (mandate_id,))]
        contained = sorted(self._downstream(dels, {d.delegation_id for d in dels if d.parent_agent_id == agent_id}))
        for did in contained:
            self.db.execute("INSERT OR IGNORE INTO revocations VALUES (?,?,?)", (did, f"agent {agent_id} revoked", ts(now)))
        return contained

    # ---------- ML-KEM-768 agent-to-gateway sessions ----------
    def open_session(self, s: SessionOpen):
        with self.lock:
            agent = self._principal(s.agent_id)
            if not agent or agent["kind"] != "agent" or agent["status"] != "active":
                raise GatewayError("SESSION_AGENT_INVALID", 403)
            if s.gateway_key_id != self.kem_key_id or s.bundle_sha3 != self.kem_bundle_sha3:
                raise GatewayError("SESSION_KEY_MISMATCH", 409)
            if abs(now_utc() - parse_ts(s.issued_at)) > CLOCK_SKEW:
                raise GatewayError("SESSION_STALE", 401)
            if not self._verify_model(s, CTX_SESSION, agent):  # authenticates the KEM ciphertext to the agent
                raise GatewayError("SESSION_SIGNATURE_INVALID", 401)
            try:
                shared = self.crypto.kem_decaps(self._kem_secret_key, crypto.b64d(s.kem_ciphertext))
            except Exception:
                raise GatewayError("SESSION_KEM_FAILED", 400) from None
            sid = "S-" + uuid.uuid4().hex
            expires = now_utc() + SESSION_TTL
            self._sessions = {k: v for k, v in self._sessions.items() if v["expires"] > now_utc()}  # prune expired
            self._sessions[sid] = {"agent_id": s.agent_id, "key": crypto.derive_session_key(shared, sid, s.bundle_sha3), "expires": expires,
                                   "kem_ciphertext_bytes": len(crypto.b64d(s.kem_ciphertext))}
            self.ops["ml_kem_decaps"] += 1
            return {"session_id": sid, "expires_at": ts(expires), "kem": self.crypto.kem_alg, "aead": "AES-256-GCM"}

    def sealed_call(self, session_id, mode, msg: SealedMessage):
        sess = self._sessions.get(session_id)
        if not sess or sess["expires"] < now_utc():
            raise GatewayError("SESSION_UNKNOWN", 401)
        try:
            plain = crypto.aead_decrypt(sess["key"], crypto.b64d(msg.nonce), crypto.b64d(msg.ciphertext), f"{session_id}|{mode}".encode())
        except crypto.CryptoError:
            raise GatewayError("SESSION_DECRYPT_FAILED", 400) from None
        try:
            req = AuthorizationRequest.model_validate_json(plain)
        except ValidationError:
            raise GatewayError("INVALID_REQUEST", 422) from None
        if req.intent.agent_id != sess["agent_id"]:
            raise GatewayError("SESSION_AGENT_MISMATCH", 403)
        with self.lock:
            self.ops["aes_gcm_open"] += 1
        result = self.authorize(req, mode, channel={"kem": self.crypto.kem_alg, "aead": "AES-256-GCM", "kdf": "HKDF-SHA3-256",
                                                    "session_id": session_id, "kem_ciphertext_bytes": sess["kem_ciphertext_bytes"],
                                                    "request_ciphertext_bytes": len(crypto.b64d(msg.ciphertext))})
        with self.lock:
            self.ops["aes_gcm_seal"] += 1
        nonce, ct = crypto.aead_encrypt(sess["key"], json.dumps(result).encode(), f"{session_id}|{mode}|response".encode())
        return {"nonce": crypto.b64e(nonce), "ciphertext": crypto.b64e(ct)}

    # ---------- reads ----------
    def audit_events(self, limit=500):
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM audit_events ORDER BY seq LIMIT ?", (limit,))]

    def verify_audit(self):
        with self.lock:
            return audit.verify(self.db)

    # ---------- Merkle transparency log (RFC 6962 style, SHA3-256) over the audit records ----------
    def _leaves(self, size):
        rows = self.db.execute("SELECT hash FROM audit_events ORDER BY seq LIMIT ?", (size,)).fetchall()
        return [merkle.leaf_hash(bytes.fromhex(h)) for (h,) in rows]

    def _log_size(self):
        return self.db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]

    def tree_head(self):
        """Sign (ML-DSA-65, MANTIS/v1/tree-head) and publish the Merkle root of every audit record so far."""
        with self.lock, self.db:
            size = self._log_size()
            fields = {"tree_size": size, "root_hash": merkle.root(self._leaves(size)).hex(), "timestamp": ts(now_utc()),
                      "identity_key_sha3": self.identity_sha3}
            sig = self.crypto.sign(self._identity_secret_key, crypto.canonical_bytes(fields), CTX_TREE_HEAD)
            head = TreeHead(**fields, signature=crypto.b64e(sig))
            self.db.execute("INSERT OR REPLACE INTO tree_heads VALUES (?,?)", (size, head.model_dump_json()))
            return {"tree_head": head.model_dump(), "identity_public_key": crypto.b64e(self.identity_public_key),
                    "identity_key_sha3": self.identity_sha3}

    def _maybe_publish_tree_head(self):
        last = self.db.execute("SELECT COALESCE(MAX(tree_size), 0) FROM tree_heads").fetchone()[0]
        if self._log_size() - last >= TREE_HEAD_EVERY:
            self.tree_head()

    def inclusion(self, seq, tree_size=None):
        """Proof that audit record `seq` is leaf seq-1 of the tree of `tree_size` records, with the record itself so
        the verifier can recompute its hash."""
        with self.lock:
            count = self._log_size()
            size = tree_size or count
            if not 1 <= seq <= size <= count:
                raise GatewayError("NOT_IN_LOG", 404)
            row = self.db.execute("SELECT seq, event_id, at, kind, transaction_id, body, prev_hash, hash FROM audit_events"
                                  " WHERE seq=?", (seq,)).fetchone()
            if row is None:
                raise GatewayError("NOT_IN_LOG", 404)
            proof = merkle.inclusion_proof(seq - 1, self._leaves(size))
            return {"leaf_index": seq - 1, "tree_size": size, "proof": [p.hex() for p in proof], "record": dict(row)}

    def consistency(self, first, second):
        """Proof that the tree of `first` records is a prefix of the tree of `second` records."""
        with self.lock:
            if not 1 <= first <= second <= self._log_size():
                raise GatewayError("NOT_IN_LOG", 404)
            leaves = self._leaves(second)
            return {"first": first, "second": second, "proof": [p.hex() for p in merkle.consistency_proof(first, leaves)]}

    def budget(self, mandate_id, delegation_id=None):
        """Committed (settled + held) and remaining amounts, in paise, for a mandate and optionally one delegation."""
        with self.lock:
            row = self.db.execute("SELECT body FROM mandates WHERE id=?", (mandate_id,)).fetchone()
            if not row:
                raise GatewayError("MANDATE_NOT_FOUND", 404)
            m = Mandate.model_validate_json(row[0])
            spent = self._committed("mandate_id=?", (mandate_id,))
            out = {"mandate_id": mandate_id, "mandate_budget": m.max_budget, "mandate_committed": spent,
                   "mandate_remaining": max(0, m.max_budget - spent)}
            if delegation_id:
                drow = self.db.execute("SELECT body FROM delegations WHERE id=? AND mandate_id=?", (delegation_id, mandate_id)).fetchone()
                if not drow:
                    raise GatewayError("DELEGATION_NOT_FOUND", 404)
                d = Delegation.model_validate_json(drow[0])
                dspent = self._committed("EXISTS (SELECT 1 FROM json_each(delegation_chain) WHERE value=?)", (delegation_id,))
                out |= {"delegation_id": delegation_id, "delegation_budget": d.max_budget, "delegation_committed": dspent,
                        "delegation_remaining": max(0, min(d.max_budget - dspent, out["mandate_remaining"]))}
            return out

    def chain_status(self):
        with self.lock:
            full = self._chain_anchor is None or time.monotonic() - self._last_full_check >= self.audit_full_check_seconds
            result, anchor = audit.check(self.db, *((0, audit.GENESIS) if full else self._chain_anchor))
            if full:
                self._last_full_check = time.monotonic()
            self._chain_anchor = anchor if result["valid"] else None  # after any doubt, check everything again
            return result | {"count": self.db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]}

    def transactions(self, transaction_id):
        with self.lock:
            rows = self.db.execute("SELECT * FROM transactions WHERE transaction_id=? ORDER BY attempt_id", (transaction_id,)).fetchall()
        return [{**dict(r), "result": json.loads(r["result"]), "delegation_chain": json.loads(r["delegation_chain"])} for r in rows]

    def activity(self, since=0, limit=500):
        """Dashboard update: cheap when nothing changed. Otherwise every record after `since` (newest first, at most
        `limit`; a first snapshot gets the newest 200) plus totals, so fast traffic never skips a payment."""
        with self.lock:
            seq = self.db.execute("SELECT COALESCE(MAX(seq), 0) FROM audit_events").fetchone()[0]
            if seq == since:
                return {"seq": seq, "changed": False}
            events = [dict(r) | {"body": json.loads(r["body"])} for r in self.db.execute(
                "SELECT * FROM audit_events WHERE seq > ? ORDER BY seq DESC LIMIT ?", (since, limit if since else 200))]
            decisions = dict(self.db.execute("SELECT decision, COUNT(*) FROM transactions WHERE mode='execute' GROUP BY decision").fetchall())
            amount, count = self.db.execute("SELECT COALESCE(SUM(amount), 0), COUNT(*) FROM settlements").fetchone()
            pending = self.db.execute("SELECT COUNT(*) FROM transactions WHERE state='PENDING_REVIEW'").fetchone()[0]
            timeline = [{"minute": m, "decision": d, "count": n} for m, d, n in self.db.execute(
                "SELECT substr(created_at, 1, 16), decision, COUNT(*) FROM transactions WHERE mode='execute' AND created_at >= ?"
                " GROUP BY 1, 2 ORDER BY 1", (ts(now_utc() - TIMELINE_WINDOW),))]
            return {"seq": seq, "changed": True, "chain": self.chain_status(), "events": events,
                    "stats": {"crypto_ops": self.crypto_ops(), "decisions": decisions, "settled_amount": amount, "settlements": count,
                              "pending_review": pending, "timeline": timeline}}

    def mandate_view(self, mandate_id, extra_agents=()):
        """One mandate's authority graph: its delegations (with revocation state) and the principals involved."""
        with self.lock:
            row = self.db.execute("SELECT body FROM mandates WHERE id=?", (mandate_id,)).fetchone()
            if not row:
                raise GatewayError("MANDATE_NOT_FOUND", 404)
            m = json.loads(row[0])
            revoked = {r[0] for r in self.db.execute("SELECT delegation_id FROM revocations")}
            dels = [json.loads(b) | {"revoked": i in revoked}
                    for b, i in self.db.execute("SELECT body, id FROM delegations WHERE mandate_id=? ORDER BY created_at", (mandate_id,))]
            ids = {m["owner_id"], m["grantee_agent_id"], *extra_agents} | {d[k] for d in dels for k in ("parent_agent_id", "child_agent_id")}
            marks = ",".join("?" * len(ids))
            principals = [{k: r[k] for k in ("id", "kind", "registered_at", "revoked_at")}
                          | {"status": "revoked" if self._revoked(dict(r), mandate_id) else "active"}
                          for r in self.db.execute(f"SELECT * FROM principals WHERE id IN ({marks}) ORDER BY registered_at, id", tuple(ids))]
            return {"mandate": m, "delegations": dels, "principals": principals}
