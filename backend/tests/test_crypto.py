import pytest

from mantis import crypto


def test_backend_is_real_post_quantum():
    b = crypto.get_backend()
    assert b.is_real, "tests must run against real ML-DSA/ML-KEM, not the mock"
    assert b.sig_alg == "ML-DSA-65" and b.kem_alg == "ML-KEM-768"


def test_ml_dsa_65_sizes_match_fips_204():
    b = crypto.get_backend()
    pk, sk = b.sig_keygen()
    sig = b.sign(sk, b"msg", b"ctx")
    assert (len(pk), len(sig)) == (1952, 3309)


def test_signature_verifies_and_rejects_tampering():
    b = crypto.get_backend()
    pk, sk = b.sig_keygen()
    sig = b.sign(sk, b"pay 25000 to Vendor-A", b"MANTIS/v1/intent")
    assert b.verify(pk, b"pay 25000 to Vendor-A", sig, b"MANTIS/v1/intent")
    assert not b.verify(pk, b"pay 70000 to Vendor-B", sig, b"MANTIS/v1/intent")
    # domain separation: an intent signature is not valid as a mandate signature
    assert not b.verify(pk, b"pay 25000 to Vendor-A", sig, b"MANTIS/v1/mandate")
    other_pk, _ = b.sig_keygen()
    assert not b.verify(other_pk, b"pay 25000 to Vendor-A", sig, b"MANTIS/v1/intent")
    assert not b.verify(pk, b"pay 25000 to Vendor-A", b"garbage", b"MANTIS/v1/intent")


def test_ml_kem_768_shared_secret_and_session_aead():
    b = crypto.get_backend()
    pk, sk = b.kem_keygen()
    ct, ss = b.kem_encaps(pk)
    assert len(ct) == 1088 and b.kem_decaps(sk, ct) == ss
    key = crypto.derive_session_key(ss, "S-1", "0" * 64)
    nonce, sealed = crypto.aead_encrypt(key, b"secret intent", b"S-1|execute")
    assert crypto.aead_decrypt(key, nonce, sealed, b"S-1|execute") == b"secret intent"
    with pytest.raises(crypto.CryptoError):
        crypto.aead_decrypt(key, nonce, sealed, b"S-1|verify")  # AAD bound


def test_canonical_bytes_are_order_independent_and_exclude_signature():
    a = crypto.canonical_bytes({"b": 1, "a": "x", "signature": "zzz"})
    b = crypto.canonical_bytes({"a": "x", "b": 1})
    assert a == b == b'{"a":"x","b":1}'


def test_canonical_bytes_normalize_unicode_and_reject_floats():
    composed, decomposed = "café", "café"
    assert crypto.canonical_bytes({"p": composed}) == crypto.canonical_bytes({"p": decomposed})
    with pytest.raises(crypto.CryptoError):
        crypto.canonical_bytes({"amount": 250.5})


def test_sha3_256():
    assert crypto.sha3_256_hex(b"") == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"


def test_mock_backend_is_labelled_and_refused_by_default(monkeypatch):
    monkeypatch.setenv("MANTIS_CRYPTO_BACKEND", "mock")
    monkeypatch.delenv("MANTIS_ALLOW_MOCK", raising=False)
    with pytest.raises(crypto.CryptoError):
        crypto.load_backend()
    monkeypatch.setenv("MANTIS_ALLOW_MOCK", "1")
    mock = crypto.load_backend()
    assert not mock.is_real and "MOCK" in mock.name


def test_context_string_registry_is_unique_and_versioned():
    from mantis import models
    assert len(set(models.CONTEXTS)) == len(models.CONTEXTS)
    assert all(c.startswith(b"MANTIS/v1/") for c in models.CONTEXTS)
    assert {b"MANTIS/v1/gateway-kem", b"MANTIS/v1/revocation", b"MANTIS/v1/model"} <= set(models.CONTEXTS)
    b = crypto.get_backend()
    pk, sk = b.sig_keygen()
    sig = b.sign(sk, b"same bytes", models.CTX_REVOCATION)
    assert not any(b.verify(pk, b"same bytes", sig, c) for c in models.CONTEXTS if c != models.CTX_REVOCATION)
