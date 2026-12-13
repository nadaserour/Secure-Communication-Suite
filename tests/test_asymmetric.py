import unittest
from secrets import token_bytes

from src.cryptography.asymmetric import generate_rsa_keypair, rsa_sign, rsa_verify
from src.key_management.key_exchange import unwrap_key, wrap_key


class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private, cls.public = generate_rsa_keypair()
        cls.other_private, cls.other_public = generate_rsa_keypair()

    def test_wrap_and_unwrap(self):
        for size in (16, 24, 32):
            aes_key = token_bytes(size)
            wrapped = wrap_key(aes_key, self.public)
            self.assertEqual(unwrap_key(wrapped, self.private), aes_key)

    def test_invalid_keys(self):
        with self.assertRaises(ValueError):
            wrap_key(token_bytes(15), self.public)
        wrapped = wrap_key(token_bytes(32), self.public)
        with self.assertRaises(ValueError):
            unwrap_key(wrapped, self.other_private)
        with self.assertRaises(ValueError):
            unwrap_key(wrapped[:-1], self.private)

    def test_signature(self):
        signature = rsa_sign(self.private, b"hello")
        self.assertTrue(rsa_verify(self.public, b"hello", signature))
        self.assertFalse(rsa_verify(self.public, b"changed", signature))
        self.assertFalse(rsa_verify(self.other_public, b"hello", signature))
        self.assertFalse(rsa_verify(self.public, b"hello", signature[:-1]))
