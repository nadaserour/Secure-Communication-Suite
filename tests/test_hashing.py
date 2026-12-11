"""Tests for SHA-256 hashing (Member 3)."""
import pytest

from src.cryptography import hashing

# NIST/RFC 6234 known-answer vector.
KNOWN_DIGEST = bytes.fromhex(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


def test_digest_is_32_bytes():
    assert len(hashing.sha256_digest(b"anything")) == 32


def test_known_answer_vector():
    assert hashing.sha256_digest(b"abc") == KNOWN_DIGEST


def test_empty_input():
    assert hashing.sha256_digest(b"") == bytes.fromhex(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


def test_verify_digest_accepts_the_right_digest():
    digest = hashing.sha256_digest(b"payload")
    assert hashing.verify_digest(b"payload", digest) is True


def test_verify_digest_rejects_the_wrong_data():
    digest = hashing.sha256_digest(b"payload")
    assert hashing.verify_digest(b"payloae", digest) is False


def test_verify_digest_rejects_a_truncated_digest():
    digest = hashing.sha256_digest(b"payload")
    assert hashing.verify_digest(b"payload", digest[:-1]) is False


def test_verify_digest_never_raises_on_malformed_input():
    for bad in (None, "", 123, b"", "not bytes"):
        assert hashing.verify_digest(b"payload", bad) is False
    assert hashing.verify_digest(None, b"x" * 32) is False


def test_sha256_hex_matches_the_digest():
    digest = hashing.sha256_digest(b"payload")
    assert hashing.sha256_hex(b"payload") == digest.hex()


def test_different_inputs_give_different_digests():
    assert hashing.sha256_digest(b"a") != hashing.sha256_digest(b"b")


def test_sha256_digest_rejects_non_bytes():
    with pytest.raises(TypeError):
        hashing.sha256_digest("not bytes")
