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


def canonical_bytes(obj: dict) -> bytes:
    """Deterministic bytes for signing: NFC strings, sorted keys, no whitespace, UTF-8,
    integers only, and the `signature` field excluded."""
    body = {k: v for k, v in obj.items() if k != "signature"}
    return json.dumps(_normalize(body), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha3_256_hex(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except Exception as e:
        raise CryptoError("invalid base64") from e


def derive_session_key(shared_secret: bytes, session_id: str) -> bytes:
    """AES-256 key from an ML-KEM-768 shared secret, bound to the session id."""
    return HKDF(algorithm=hashes.SHA3_256(), length=32, salt=session_id.encode(), info=b"MANTIS/v1/session").derive(shared_secret)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes):
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError) as e:
        raise CryptoError("AES-256-GCM authentication failed") from e
