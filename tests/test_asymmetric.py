"""Tests for RSA key pairs and PSS signatures (Member 2).

Key wrapping (`key_exchange.py`) is tested in `test_key_management.py`.
"""
import pytest

from Crypto.PublicKey import RSA

from src.cryptography import asymmetric

DATA = b"the bytes that get signed"


@pytest.fixture(scope="module")
def keypair():
    return asymmetric.generate_rsa_keypair(2048)


def test_generate_keypair_returns_pem(keypair):
    private_pem, public_pem = keypair
    assert private_pem.startswith(b"-----BEGIN")
    assert public_pem.startswith(b"-----BEGIN")
    assert b"PRIVATE" in private_pem
    assert b"PUBLIC" in public_pem


def test_generated_key_is_usable(keypair):
    private_pem, public_pem = keypair
    key = RSA.import_key(private_pem)
    assert key.size_in_bits() == 2048


def test_sign_and_verify_roundtrip(keypair):
    private_pem, public_pem = keypair
    signature = asymmetric.rsa_sign(private_pem, DATA)
    assert asymmetric.rsa_verify(public_pem, DATA, signature) is True


def test_verify_rejects_modified_data(keypair):
    private_pem, public_pem = keypair
    signature = asymmetric.rsa_sign(private_pem, DATA)
    assert asymmetric.rsa_verify(public_pem, DATA + b"!", signature) is False


def test_verify_rejects_the_wrong_public_key(keypair):
    private_pem, _public_pem = keypair
    _other_private, other_public = asymmetric.generate_rsa_keypair(2048)
    signature = asymmetric.rsa_sign(private_pem, DATA)
    assert asymmetric.rsa_verify(other_public, DATA, signature) is False


def test_verify_never_raises_on_garbage(keypair):
    _private_pem, public_pem = keypair
    assert asymmetric.rsa_verify(public_pem, DATA, b"not a signature") is False
    assert asymmetric.rsa_verify(public_pem, DATA, b"") is False
    assert asymmetric.rsa_verify(public_pem, DATA, None) is False
    assert asymmetric.rsa_verify(b"not a key", DATA, b"x") is False


def test_pss_signatures_are_randomised_but_both_verify(keypair):
    private_pem, public_pem = keypair
    first = asymmetric.rsa_sign(private_pem, DATA)
    second = asymmetric.rsa_sign(private_pem, DATA)
    assert first != second, "PSS must be randomised"
    assert asymmetric.rsa_verify(public_pem, DATA, first) is True
    assert asymmetric.rsa_verify(public_pem, DATA, second) is True


def test_generate_keypair_rejects_a_weak_size():
    with pytest.raises(ValueError):
        asymmetric.generate_rsa_keypair(256)
