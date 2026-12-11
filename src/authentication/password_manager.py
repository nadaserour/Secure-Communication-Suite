"""Password hashing for stored credentials (Member 3).

A password is never stored. What is stored is a salted, deliberately slow hash in
a self-describing string, so the algorithm and its parameters travel with the
record and can be upgraded later without a format migration.

The stored format is::

    pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>

PBKDF2-HMAC-SHA256 with 600 000 iterations follows the OWASP recommendation. It
is slow on purpose: the cost of guessing a password is the whole point.
"""
import base64
import hashlib
import hmac
import os

ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600_000
SALT_LEN = 16
HASH_LEN = 32
MIN_ITERATIONS = 1000


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def hash_password(password: str, *, iterations: int = DEFAULT_ITERATIONS) -> str:
    """Hash `password` and return the self-describing stored form.

    A fresh random salt is generated for every password, so two users with the
    same password get completely different stored values.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if int(iterations) < MIN_ITERATIONS:
        raise ValueError(f"iterations must be at least {MIN_ITERATIONS}")
    salt = os.urandom(SALT_LEN)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, int(iterations))
    return f"{ALGORITHM}${int(iterations)}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    """Check `password` against a stored hash.

    Never raises. A malformed or missing record returns False, so a corrupt
    credential file can never crash the login path - and, importantly, a caller
    cannot tell "no such user" from "wrong password" by catching an exception.
    """
    try:
        if not isinstance(password, str) or not isinstance(stored, str):
            return False
        parts = stored.split("$")
        if len(parts) != 4:
            return False
        algorithm, iterations_text, salt_b64, hash_b64 = parts
        if algorithm != ALGORITHM:
            return False
        iterations = int(iterations_text)
        if iterations < MIN_ITERATIONS:
            return False
        salt = _unb64(salt_b64)
        expected = _unb64(hash_b64)
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(candidate, expected)
    except (ValueError, TypeError, AttributeError):
        return False
