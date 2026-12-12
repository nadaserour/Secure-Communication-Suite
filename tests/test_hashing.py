"""Tests for SHA-256 integrity checks and password hashing (Member 3)."""
import base64

import pytest

from src.authentication import password_manager
from src.authentication.password_manager import hash_password, verify_password
from src.cryptography.hashing import sha256_digest, verify_digest

PASSWORD = "Passw0rd123"


@pytest.fixture(scope="module")
def record():
    return hash_password(PASSWORD)


# ---------------- SHA-256 ----------------
@pytest.mark.parametrize("data,expected", [  # published FIPS 180 test vectors
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
])
def test_known_vectors(data, expected):
    assert sha256_digest(data).hex() == expected


def test_accepts_any_bytes_like_input():
    assert sha256_digest(bytearray(b"abc")) == sha256_digest(memoryview(b"abc")) == sha256_digest(b"abc")


def test_verify_digest_accepts_unchanged_data():
    assert verify_digest(b"message", sha256_digest(b"message")) is True


@pytest.mark.parametrize("tampered", [b"messagf", b"Message", b"message ", b"messag", b""])
def test_tampered_data_detected(tampered):
    assert verify_digest(tampered, sha256_digest(b"message")) is False


def test_tampered_or_truncated_digest_detected():
    digest = sha256_digest(b"message")
    flipped = bytes([digest[0] ^ 1]) + digest[1:]
    for bad in (flipped, digest[:-1], digest + b"\0", b""):
        assert verify_digest(b"message", bad) is False


@pytest.mark.parametrize("bad", ["text", None, 5])
def test_non_bytes_rejected(bad):
    with pytest.raises(TypeError):
        sha256_digest(bad)
    with pytest.raises(TypeError):
        verify_digest(b"message", bad)


# ---------------- password hashing ----------------
def test_correct_password_verifies(record):
    assert verify_password(PASSWORD, record) is True


@pytest.mark.parametrize("wrong", ["passw0rd123", "Passw0rd123 ", "Passw0rd12", "", None, 12345, "\ud800"])
def test_wrong_password_rejected(record, wrong):
    assert verify_password(wrong, record) is False


def test_record_format(record):
    algorithm, iterations, salt, key = record.split("$")
    assert algorithm == "pbkdf2_sha256"
    assert int(iterations) == password_manager.ITERATIONS >= 600_000
    assert len(base64.b64decode(salt)) == 16 and len(base64.b64decode(key)) == 32
    assert PASSWORD not in record


def test_same_password_gets_a_different_salt(record):
    other = hash_password(PASSWORD)
    assert other != record
    assert other.split("$")[2] != record.split("$")[2]
    assert verify_password(PASSWORD, other)


def test_iteration_count_is_read_from_the_record(record, monkeypatch):
    """Raising the default later must not lock out existing accounts."""
    monkeypatch.setattr(password_manager, "ITERATIONS", 700_000)
    assert verify_password(PASSWORD, record)


def test_unicode_forms_of_a_password_match():
    composed, decomposed = "café-Passw0rd", "café-Passw0rd"
    assert verify_password(decomposed, hash_password(composed))


@pytest.mark.parametrize("password,error", [("", ValueError), (None, TypeError), (b"Passw0rd123", TypeError)])
def test_hash_rejects_bad_input(password, error):
    with pytest.raises(error):
        hash_password(password)


_SALT = base64.b64encode(b"s" * 16).decode()
_KEY = base64.b64encode(b"k" * 32).decode()


@pytest.mark.parametrize("stored", [
    None, b"bytes", "", "plaintext", "a$b$c$d", "$$$",
    f"md5$1000${_SALT}${_KEY}",
    f"pbkdf2_sha256$abc${_SALT}${_KEY}",
    f"pbkdf2_sha256$0${_SALT}${_KEY}",
    f"pbkdf2_sha256$-5${_SALT}${_KEY}",
    f"pbkdf2_sha256$999999999999${_SALT}${_KEY}",   # would take hours if computed
    f"pbkdf2_sha256$1000$!!!!${_KEY}",
    f"pbkdf2_sha256$1000${_SALT}$é",
    f"pbkdf2_sha256$1000$${_KEY}",                  # empty salt
    f"pbkdf2_sha256$1000${_SALT}$",                 # empty key
    f"pbkdf2_sha256$1000${_SALT}${_KEY}$extra",
])
def test_malformed_record_returns_false(stored):
    assert verify_password(PASSWORD, stored) is False
