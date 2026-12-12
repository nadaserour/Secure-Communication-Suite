"""Password hashing and verification (Member 3).

Passwords are never stored. What is stored is a self-describing record:

    pbkdf2_sha256$<iterations>$<salt, base64>$<derived key, base64>

  * PBKDF2-HMAC-SHA256 is deliberately slow, so each guess against a stolen
    user database is expensive.
  * Every password gets its own random salt, so equal passwords produce
    different records and precomputed tables are useless.
  * The iteration count is part of the record, so it can be raised later
    without invalidating existing accounts.
"""
import base64
import hashlib
import hmac
import secrets
import unicodedata

ALGORITHM = "pbkdf2_sha256"
ITERATIONS = 600_000          # OWASP recommendation for PBKDF2-HMAC-SHA256
SALT_SIZE = 16                # bytes
KEY_SIZE = 32                 # bytes

# A corrupted or tampered record must not be able to stall a login for hours.
_MAX_ITERATIONS = 10_000_000


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    # NFC: the same text typed on different systems must give the same bytes.
    secret = unicodedata.normalize("NFC", password).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", secret, salt, iterations, dklen=KEY_SIZE)


def hash_password(password: str) -> str:
    """Return a salted PBKDF2 record for `password`, safe to write to disk.

    Password strength rules are enforced by src.utils.validators, not here.
    """
    if not isinstance(password, str):
        raise TypeError("password must be str")
    if not password:
        raise ValueError("password must not be empty")
    salt = secrets.token_bytes(SALT_SIZE)
    key = _derive(password, salt, ITERATIONS)
    return "$".join((ALGORITHM, str(ITERATIONS),
                     base64.b64encode(salt).decode("ascii"),
                     base64.b64encode(key).decode("ascii")))


def verify_password(password: str, stored: str) -> bool:
    """Return True if `password` matches the record from hash_password.

    Returns False, never raises, for a wrong password or a malformed record.
    """
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    try:
        algorithm, iterations_text, salt_text, key_text = stored.split("$")
        iterations = int(iterations_text)
        if algorithm != ALGORITHM or not 1 <= iterations <= _MAX_ITERATIONS:
            return False
        salt = base64.b64decode(salt_text, validate=True)
        expected = base64.b64decode(key_text, validate=True)
        if len(salt) < SALT_SIZE or len(expected) != KEY_SIZE:
            return False
        actual = _derive(password, salt, iterations)
    except ValueError:  # also covers bad base64 and unencodable text
        return False
    return hmac.compare_digest(actual, expected)
