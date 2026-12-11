"""Crypto adapter: the only module that touches cryptographic primitives.

ML-DSA-65 (FIPS 204) signatures, ML-KEM-768 (FIPS 203) key establishment,
SHA3-256 hashing, AES-256-GCM. No algorithm is implemented here; backends wrap
vetted libraries so they can be swapped without touching business services.
"""
import base64
import functools
import hashlib
import json
import os
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class CryptoError(Exception):
    pass


class PqcryptoBackend:
    """Real ML-DSA-65 / ML-KEM-768 via the `pqcrypto` package (compiled Rust, ships Windows wheels)."""

    name, is_real, sig_alg, kem_alg = "pqcrypto (FIPS 204/203)", True, "ML-DSA-65", "ML-KEM-768"

    def __init__(self):
        from pqcrypto.kem import ml_kem_768
        from pqcrypto.sign import ml_dsa_65

        self._dsa, self._kem = ml_dsa_65, ml_kem_768

    def sig_keygen(self):
        return self._dsa.keygen()

    def sign(self, sk, msg, ctx):
        return self._dsa.sign(sk, msg, context=ctx)

    def verify(self, pk, msg, sig, ctx):
        try:
            self._dsa.verify(pk, msg, sig, context=ctx)
            return True
        except Exception:  # invalid signature, wrong length, malformed key: all fail closed
            return False

    def kem_keygen(self):
        return self._kem.keygen()

    def kem_encaps(self, pk):
        return self._kem.encaps(pk)  # (ciphertext, shared_secret)

    def kem_decaps(self, sk, ct):
        return self._kem.decaps(sk, ct)


class LiboqsBackend:
    """Real ML-DSA-65 / ML-KEM-768 via liboqs-python. Needs the native liboqs library;
    shortcut: not exercised on the dev machine (no C toolchain), run the test suite with
    MANTIS_CRYPTO_BACKEND=liboqs before relying on it."""

    name, is_real, sig_alg, kem_alg = "liboqs (Open Quantum Safe)", True, "ML-DSA-65", "ML-KEM-768"

    def __init__(self):
        import oqs

        self._oqs = oqs

    def sig_keygen(self):
        with self._oqs.Signature(self.sig_alg) as s:
            pk = s.generate_keypair()
            return pk, s.export_secret_key()

    def sign(self, sk, msg, ctx):
        with self._oqs.Signature(self.sig_alg, secret_key=sk) as s:
            return s.sign_with_ctx_str(msg, ctx)

    def verify(self, pk, msg, sig, ctx):
        try:
            with self._oqs.Signature(self.sig_alg) as s:
                return bool(s.verify_with_ctx_str(msg, sig, ctx, pk))
        except Exception:
            return False

    def kem_keygen(self):
        with self._oqs.KeyEncapsulation(self.kem_alg) as k:
            pk = k.generate_keypair()
            return pk, k.export_secret_key()

    def kem_encaps(self, pk):
        with self._oqs.KeyEncapsulation(self.kem_alg) as k:
            return k.encap_secret(pk)

    def kem_decaps(self, sk, ct):
        with self._oqs.KeyEncapsulation(self.kem_alg, secret_key=sk) as k:
            return k.decap_secret(ct)


class MockBackend:
    """DEVELOPMENT ONLY. NOT A SIGNATURE SCHEME: the 'public key' equals the secret key.
    Exists only so the UI can run where no PQC library installs; it is labelled everywhere."""

    name, is_real, sig_alg, kem_alg = "MOCK - NOT POST-QUANTUM, NOT SECURE", False, "MOCK-ML-DSA-65", "MOCK-ML-KEM-768"

    def sig_keygen(self):
        k = os.urandom(32)
        return k, k

    def sign(self, sk, msg, ctx):
        return hashlib.sha3_256(sk + ctx + msg).digest()

    def verify(self, pk, msg, sig, ctx):
        return hashlib.sha3_256(pk + ctx + msg).digest() == sig

    def kem_keygen(self):
        k = os.urandom(32)
        return k, k

    def kem_encaps(self, pk):
        ct = os.urandom(32)
        return ct, hashlib.sha3_256(pk + ct).digest()

    def kem_decaps(self, sk, ct):
        return hashlib.sha3_256(sk + ct).digest()


_BACKENDS = {"pqcrypto": PqcryptoBackend, "liboqs": LiboqsBackend}


def load_backend():
    """Select a backend from MANTIS_CRYPTO_BACKEND (auto|pqcrypto|liboqs|mock). Fails closed:
    the mock is used only when explicitly requested *and* MANTIS_ALLOW_MOCK=1."""
    choice = os.environ.get("MANTIS_CRYPTO_BACKEND", "auto").lower()
    if choice == "mock":
        if os.environ.get("MANTIS_ALLOW_MOCK") != "1":
            raise CryptoError("mock crypto requested but MANTIS_ALLOW_MOCK=1 is not set")
        return MockBackend()
    if choice in _BACKENDS:
        return _BACKENDS[choice]()
    if choice != "auto":
        raise CryptoError(f"unknown MANTIS_CRYPTO_BACKEND={choice!r}")
    errors = []
    for cls in (PqcryptoBackend, LiboqsBackend):
        try:
            return cls()
        except ImportError as e:
            errors.append(f"{cls.__name__}: {e}")
    raise CryptoError("no post-quantum backend available: " + "; ".join(errors))


@functools.cache
def get_backend():
    return load_backend()


def _normalize(value):
    if isinstance(value, float):
        raise CryptoError("floats are not allowed in signed objects; use integer minor units")
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, dict):
        return {_normalize(k): _normalize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize(v) for v in value]
    return value


SIGNATURE_FIELDS = ("signature", "signature_ed25519")


def canonical_bytes(obj: dict) -> bytes:
    """Deterministic bytes for signing: NFC strings, sorted keys, no whitespace, UTF-8,
    integers only, and the signature fields excluded (both signatures cover the same bytes)."""
    body = {k: v for k, v in obj.items() if k not in SIGNATURE_FIELDS}
    return json.dumps(_normalize(body), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------- Ed25519, the classical half of hybrid signatures ----------
def _ed_message(msg: bytes, ctx: bytes) -> bytes:
    """Ed25519 here has no context parameter, so the context is prefixed (length, then bytes) for domain separation."""
    return bytes([len(ctx)]) + ctx + msg


def ed25519_keygen():
    sk = Ed25519PrivateKey.generate()
    return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()


def ed25519_sign(sk: bytes, msg: bytes, ctx: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(sk).sign(_ed_message(msg, ctx))


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, _ed_message(msg, ctx))
        return True
    except Exception:  # bad signature, wrong length, malformed key: all fail closed
        return False


def sha3_256_hex(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except Exception as e:
        raise CryptoError("invalid base64") from e


def derive_session_key(shared_secret: bytes, session_id: str, bundle_sha3: str) -> bytes:
    """AES-256 key from an ML-KEM-768 shared secret, bound to the session id and to the signed gateway key bundle,
    so a session can never be mixed with another gateway key."""
    return HKDF(algorithm=hashes.SHA3_256(), length=32, salt=session_id.encode(),
                info=b"MANTIS/v1/session|" + bundle_sha3.encode()).derive(shared_secret)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes):
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError) as e:
        raise CryptoError("AES-256-GCM authentication failed") from e


# ---------- showcase: what is in use, how it compares to classical crypto, and a live playground ----------
SHOWCASE_CTX = b"MANTIS/v1/playground"


def describe():
    """Algorithms in use, with sizes read from the live backend (not hard-coded)."""
    b = get_backend()
    pk, sk = b.sig_keygen()
    sig = b.sign(sk, b"size probe", SHOWCASE_CTX)
    kpk, ksk = b.kem_keygen()
    ct, ss = b.kem_encaps(kpk)
    return {
        "backend": b.name, "real_pqc": b.is_real,
        "signature": {"algorithm": b.sig_alg, "standard": "FIPS 204", "nist_level": 3, "family": "Module-lattice (CRYSTALS-Dilithium)",
                      "public_key_bytes": len(pk), "secret_key_bytes": len(sk), "signature_bytes": len(sig),
                      "used_for": ["human mandates", "agent delegations", "transaction intents", "human reviews",
                                   "agent registration proofs", "session handshakes"]},
        "kem": {"algorithm": b.kem_alg, "standard": "FIPS 203", "nist_level": 3, "family": "Module-lattice (CRYSTALS-Kyber)",
                "public_key_bytes": len(kpk), "ciphertext_bytes": len(ct), "shared_secret_bytes": len(ss),
                "used_for": ["agent-to-gateway session keys"]},
        "aead": {"algorithm": "AES-256-GCM", "standard": "NIST SP 800-38D", "kdf": "HKDF-SHA3-256",
                 "note": "256-bit keys keep ~128-bit security against Grover's algorithm",
                 "used_for": ["sealing requests and responses inside ML-KEM sessions"]},
        "hash": {"algorithm": "SHA3-256", "standard": "FIPS 202", "used_for": ["audit hash chain", "key and message fingerprints"]},
    }


def _median_us(fn, rounds):
    import statistics
    import time
    samples = []
    for _ in range(rounds):
        t = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - t)
    return round(statistics.median(samples) / 1000, 1)


def benchmark(rounds=30):
    """Measured on this machine: post-quantum algorithms next to the classical ones a quantum computer breaks."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    b = get_backend()
    msg = os.urandom(512)
    pk, sk = b.sig_keygen()
    sig = b.sign(sk, msg, SHOWCASE_CTX)
    ed = ed25519.Ed25519PrivateKey.generate()
    ed_pub, ed_sig = ed.public_key(), ed.sign(msg)
    kpk, ksk = b.kem_keygen()
    ct, _ = b.kem_encaps(kpk)
    xa, xb = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate().public_key()
    raw = lambda k: len(k.public_bytes_raw())  # noqa: E731
    rows = [
        {"name": b.sig_alg, "kind": "signature", "quantum_safe": b.is_real, "standard": "FIPS 204",
         "public_key_bytes": len(pk), "output_bytes": len(sig), "output": "signature",
         "keygen_us": _median_us(b.sig_keygen, rounds), "ops": {"sign": _median_us(lambda: b.sign(sk, msg, SHOWCASE_CTX), rounds),
                                                                "verify": _median_us(lambda: b.verify(pk, msg, sig, SHOWCASE_CTX), rounds)}},
        {"name": "Ed25519", "kind": "signature", "quantum_safe": False, "standard": "RFC 8032 (broken by Shor's algorithm)",
         "public_key_bytes": raw(ed_pub), "output_bytes": len(ed_sig), "output": "signature",
         "keygen_us": _median_us(ed25519.Ed25519PrivateKey.generate, rounds), "ops": {"sign": _median_us(lambda: ed.sign(msg), rounds),
                                                                                       "verify": _median_us(lambda: ed_pub.verify(ed_sig, msg), rounds)}},
        {"name": b.kem_alg, "kind": "key exchange", "quantum_safe": b.is_real, "standard": "FIPS 203",
         "public_key_bytes": len(kpk), "output_bytes": len(ct), "output": "ciphertext",
         "keygen_us": _median_us(b.kem_keygen, rounds), "ops": {"encapsulate": _median_us(lambda: b.kem_encaps(kpk), rounds),
                                                                "decapsulate": _median_us(lambda: b.kem_decaps(ksk, ct), rounds)}},
        {"name": "X25519", "kind": "key exchange", "quantum_safe": False, "standard": "RFC 7748 (broken by Shor's algorithm)",
         "public_key_bytes": raw(xb), "output_bytes": raw(xa.public_key()), "output": "public share",
         "keygen_us": _median_us(x25519.X25519PrivateKey.generate, rounds), "ops": {"exchange": _median_us(lambda: xa.exchange(xb), rounds)}},
    ]
    return {"rounds": rounds, "message_bytes": len(msg), "backend": b.name, "rows": rows}


def playground(message: str):
    """Fresh ephemeral keys: sign + verify the message, verify a one-character tamper, and run a KEM round trip."""
    import time
    b = get_backend()
    msg = message.encode("utf-8")
    tampered = msg[:-1] + bytes([msg[-1] ^ 1]) if msg else b"\x01"
    t = time.perf_counter_ns
    t0 = t(); pk, sk = b.sig_keygen(); t1 = t(); sig = b.sign(sk, msg, SHOWCASE_CTX); t2 = t()
    ok = b.verify(pk, msg, sig, SHOWCASE_CTX); t3 = t()
    bad = b.verify(pk, tampered, sig, SHOWCASE_CTX)
    k0 = t(); kpk, ksk = b.kem_keygen(); k1 = t(); ct, ss = b.kem_encaps(kpk); k2 = t(); ss2 = b.kem_decaps(ksk, ct); k3 = t()
    us = lambda a, z: round((z - a) / 1000, 1)  # noqa: E731
    return {
        "signature": {"algorithm": b.sig_alg, "context": SHOWCASE_CTX.decode(), "message_bytes": len(msg),
                      "public_key_bytes": len(pk), "signature_bytes": len(sig),
                      "public_key_hex": pk[:32].hex(), "signature_hex": sig[:32].hex(), "message_sha3": sha3_256_hex(msg),
                      "verified": ok, "tampered_message": tampered.decode("utf-8", "replace"), "tampered_verified": bad,
                      "keygen_us": us(t0, t1), "sign_us": us(t1, t2), "verify_us": us(t2, t3)},
        "kem": {"algorithm": b.kem_alg, "public_key_bytes": len(kpk), "ciphertext_bytes": len(ct), "shared_secret_bytes": len(ss),
                "ciphertext_hex": ct[:32].hex(), "shared_secret_sha3": sha3_256_hex(ss),
                "shared_secrets_match": ss == ss2, "keygen_us": us(k0, k1), "encaps_us": us(k1, k2), "decaps_us": us(k2, k3)},
        "real_pqc": b.is_real,
    }
