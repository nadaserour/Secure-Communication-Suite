"""Tests for AES-EAX symmetric encryption (Member 1)."""
import pytest

from Crypto.Random import get_random_bytes

from src.cryptography import symmetric

KEY = bytes(range(32))


def test_roundtrip():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"hello world")
    assert symmetric.decrypt(KEY, nonce, ciphertext, tag) == b"hello world"


def test_returns_nonce_ciphertext_tag():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"hello")
    assert isinstance(nonce, bytes) and isinstance(ciphertext, bytes) and isinstance(tag, bytes)
    assert len(nonce) == 16
    assert len(tag) == 16
    assert len(ciphertext) == len(b"hello")


def test_nonce_is_fresh_for_every_message():
    """A repeated nonce under the same key would destroy IND-CPA security."""
    nonces = {symmetric.encrypt(KEY, b"same")[0] for _ in range(50)}
    assert len(nonces) == 50


def test_ciphertext_differs_for_identical_plaintext():
    first = symmetric.encrypt(KEY, b"same message")
    second = symmetric.encrypt(KEY, b"same message")
    assert first[1] != second[1]
    assert first[0] != second[0]


def test_a_fresh_cipher_object_per_call():
    """An EAX object may encrypt only once, so each call must build its own."""
    for _ in range(10):
        nonce, ciphertext, tag = symmetric.encrypt(KEY, b"payload")
        assert symmetric.decrypt(KEY, nonce, ciphertext, tag) == b"payload"


def test_empty_plaintext_roundtrip():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"")
    assert ciphertext == b""
    assert symmetric.decrypt(KEY, nonce, ciphertext, tag) == b""


def test_wrong_key_is_rejected():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"secret")
    with pytest.raises(ValueError):
        symmetric.decrypt(bytes(32), nonce, ciphertext, tag)


def test_tampered_ciphertext_is_rejected():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"secret")
    broken = bytearray(ciphertext)
    broken[0] ^= 0x01
    with pytest.raises(ValueError):
        symmetric.decrypt(KEY, nonce, bytes(broken), tag)


def test_tampered_tag_is_rejected():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"secret")
    broken = bytearray(tag)
    broken[0] ^= 0x01
    with pytest.raises(ValueError):
        symmetric.decrypt(KEY, nonce, ciphertext, bytes(broken))


def test_tampered_nonce_is_rejected():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"secret")
    broken = bytearray(nonce)
    broken[0] ^= 0x01
    with pytest.raises(ValueError):
        symmetric.decrypt(KEY, bytes(broken), ciphertext, tag)


def test_aad_is_authenticated_but_not_encrypted():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"secret", b"header-v1")
    assert symmetric.decrypt(KEY, nonce, ciphertext, tag, b"header-v1") == b"secret"
    with pytest.raises(ValueError):
        symmetric.decrypt(KEY, nonce, ciphertext, tag, b"header-v2")
    with pytest.raises(ValueError):
        symmetric.decrypt(KEY, nonce, ciphertext, tag)
    # the AAD is not part of the ciphertext
    assert b"header-v1" not in ciphertext


@pytest.mark.parametrize("size", [16, 24, 32])
def test_all_valid_key_sizes(size):
    key = get_random_bytes(size)
    nonce, ciphertext, tag = symmetric.encrypt(key, b"payload")
    assert symmetric.decrypt(key, nonce, ciphertext, tag) == b"payload"


@pytest.mark.parametrize("bad_size", [0, 8, 15, 17, 33, 64])
def test_invalid_key_size_rejected(bad_size):
    with pytest.raises(ValueError):
        symmetric.encrypt(bytes(bad_size), b"payload")


def test_non_bytes_rejected():
    with pytest.raises(TypeError):
        symmetric.encrypt(KEY, "not bytes")
    with pytest.raises(TypeError):
        symmetric.encrypt("not bytes", b"payload")
    with pytest.raises(TypeError):
        symmetric.decrypt(KEY, "not bytes", b"c", b"t")


def test_none_aad_is_treated_as_empty():
    nonce, ciphertext, tag = symmetric.encrypt(KEY, b"payload", None)
    assert symmetric.decrypt(KEY, nonce, ciphertext, tag, None) == b"payload"
