from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from src.key_management import key_exchange


def generate_rsa_keypair(bits=2048):
    """
    Generate an RSA key pair.

    :param bits: The number of bits for the key. Default is 2048.
    :return: A tuple containing the private key and public key in PEM format.
    """
    key = RSA.generate(bits)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key


def wrap_key(aes_key: bytes, rsa_public_key: bytes) -> bytes:
    return key_exchange.wrap_key(aes_key, rsa_public_key)


def rsa_sign(private_pem: bytes, data: bytes) -> bytes:
    """Sign data with RSA-PSS and SHA-256."""
    key = RSA.import_key(private_pem)
    return pss.new(key).sign(SHA256.new(data))


def rsa_verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Check the sender's RSA-PSS signature."""
    try:
        key = RSA.import_key(public_pem)
        pss.new(key).verify(SHA256.new(data), signature)
    except (ValueError, TypeError, IndexError):
        return False
    return True
