import pytest
from src.cryptography import symmetric as s
from src.key_management import key_generator as kg


def test_roundtrip_all_key_sizes():
    for size in (16, 24, 32):
        k = kg.generate_aes_key(size)
        for msg in (b"", b"a", b"x" * 1000):
            assert s.decrypt_from_bytes(k, s.encrypt_to_bytes(k, msg)) == msg


def test_text_roundtrip_unicode():
    k = kg.generate_aes_key()
    assert s.decrypt_text(k, s.encrypt_text(k, "مرحبا 🔐")) == "مرحبا 🔐"


def test_nonce_unique():
    k = kg.generate_aes_key()
    assert len({s.encrypt(k, b"m")[0] for _ in range(200)}) == 200 # 200 unique ciphertext ? true


def test_tamper_detection():
    k = kg.generate_aes_key()
    blob = bytearray(s.encrypt_to_bytes(k, b"secret"))
    for i in (0, 20, len(blob) - 1):  # change a bit in the nonce, tag, ciphertext
        bad = bytearray(blob)
        bad[i] ^= 1 # flip the bit
        with pytest.raises(s.DecryptionError):
            s.decrypt_from_bytes(k, bytes(bad))


def test_wrong_key_and_aad():
    k1, k2 = kg.generate_aes_key(), kg.generate_aes_key()
    blob = s.encrypt_to_bytes(k1, b"hi", b"hdr")
    with pytest.raises(s.DecryptionError):
        s.decrypt_from_bytes(k2, blob, b"hdr")
    with pytest.raises(s.DecryptionError):
        s.decrypt_from_bytes(k1, blob, b"other")
    assert s.decrypt_from_bytes(k1, blob, b"hdr") == b"hi"


def test_invalid_inputs():
    with pytest.raises(s.InvalidKeyError):
        s.encrypt(b"short", b"x")
    with pytest.raises(s.InvalidInputError):
        s.encrypt(kg.generate_aes_key(), "not bytes")
    with pytest.raises(s.InvalidInputError):
        s.decrypt_from_bytes(kg.generate_aes_key(), b"tiny")


def test_key_generation():
    assert kg.generate_aes_key() != kg.generate_aes_key()
    with pytest.raises(kg.KeyGenerationError):
        kg.generate_aes_key(20)
    r = kg.generate_session_key()
    assert r.is_usable() and len(r.key) == 32 and "key=" not in repr(r)
    assert not kg.generate_key_record(lifetime_seconds=1).is_expired()
    assert kg.generate_key_record(lifetime_seconds=1).is_expired(now=9e12)
    assert "key" not in r.to_metadata()