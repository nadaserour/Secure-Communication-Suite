"""Tests for the encrypted key store and the key-management modules (Member 5).

Covers the Phase 3 gate: keys persist across restarts, cannot be read without the
passphrase, and rotation / revocation / expiry are correctly enforced.

Also covers key generation (Member 1) and RSA key exchange (Member 2), which have
no test file of their own in the project layout.
"""
import base64
import csv
import json
import os
import re
import subprocess
import threading
from io import StringIO

import pytest

from src.cryptography import asymmetric
from src.key_management import key_exchange, key_generator, key_storage
from src.key_management.key_storage import (
    DuplicateKeyError,
    InvalidPassphraseError,
    IntegrityError,
    KeyExpiredError,
    KeyNotFoundError,
    KeyRevokedError,
    KeyStorage,
    KeyStoreError,
    MasterKeyProtector,
    PassphraseProtector,
    load_private_key,
    load_public_key,
    save_private_key,
    save_public_key,
)

PASSPHRASE = "correct horse battery staple"
AES_KEY = bytes(range(32))
RSA_PRIVATE = b"-----BEGIN RSA PRIVATE KEY-----\nMIIBfake\n-----END RSA PRIVATE KEY-----\n"
RSA_PUBLIC = b"-----BEGIN PUBLIC KEY-----\nMIIBfake\n-----END PUBLIC KEY-----\n"


@pytest.fixture
def store_dir(tmp_path):
    return str(tmp_path / "keys")


@pytest.fixture
def store(store_dir):
    return KeyStorage(store_dir, passphrase=PASSPHRASE)


# ---------------------------------------------------------------- basics
def test_save_load_roundtrip(store):
    record = store.save_key("alice.session", AES_KEY, "AES", owner="alice")
    assert record.version == 1
    assert record.status == "ACTIVE"
    assert record.owner == "alice"
    assert store.load_key("alice.session") == AES_KEY


def test_wrong_passphrase_rejected(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    other = KeyStorage(store_dir, passphrase="not the passphrase")
    with pytest.raises(InvalidPassphraseError):
        other.load_key("alice.session")


def test_no_plaintext_key_on_disk(store, store_dir):
    """The secret never appears on disk, and the blob does not even leak the key id."""
    store.save_key("alice.session", AES_KEY, "AES")
    for root, _dirs, files in os.walk(store_dir):
        for name in files:
            with open(os.path.join(root, name), "rb") as handle:
                blob = handle.read()
            assert AES_KEY not in blob, f"{name} leaked the key material"
            if name.endswith(".blob"):
                # the key id is bound as associated data, not stored in the container
                assert b"alice.session" not in blob


def _windows_acl_sddl(path):
    """Read a path's SDDL ACL using Windows PowerShell's Get-Acl."""
    # Pass a Base64-encoded UTF-16LE script so paths with spaces, quotes, or
    # PowerShell metacharacters remain data rather than becoming script text.
    safe_path = os.path.abspath(path).replace("'", "''")
    script = f"(Get-Acl -LiteralPath '{safe_path}').Sddl"
    encoded_script = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    result = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded_script],
        check=True, capture_output=True, text=True,
    )
    return result.stdout.strip()


def _windows_current_user_sid():
    result = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        check=True, capture_output=True, text=True,
    )
    return next(csv.reader(StringIO(result.stdout)))[-1]


def _assert_private_windows_acl(path, current_user_sid):
    sddl = _windows_acl_sddl(path)
    owner_match = re.search(r"O:(S-\d+(?:-\d+)+)", sddl)
    assert owner_match, f"could not read ACL owner for {path}"
    assert owner_match.group(1) == current_user_sid, f"unexpected ACL owner for {path}"

    # Windows SDDL uses aliases such as SY and BA for SYSTEM and
    # BUILTIN\Administrators, while some environments emit their full SIDs.
    allowed_principals = {
        current_user_sid, "SY", "BA", "OW", "CO",
        "S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-3-4",
    }
    allow_types = {"A", "OA", "XA", "ZA"}
    allowed_aces = set()
    for ace in re.findall(r"\(([^()]*)\)", sddl):
        fields = ace.split(";")
        if fields[0] in allow_types:
            allowed_aces.add(fields[-1])
    assert allowed_aces <= allowed_principals, (
        f"{path} grants access to unexpected Windows principals: "
        f"{sorted(allowed_aces - allowed_principals)}"
    )


def test_blob_file_permissions(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    blobs = [n for n in os.listdir(store_dir) if n.endswith(".blob")]
    assert blobs, "expected an encrypted blob on disk"
    if os.name == "nt":
        user_sid = _windows_current_user_sid()
        _assert_private_windows_acl(store_dir, user_sid)
        for name in blobs:
            _assert_private_windows_acl(os.path.join(store_dir, name), user_sid)
        return
    for name in blobs:
        assert os.stat(os.path.join(store_dir, name)).st_mode & 0o777 == 0o600
    assert os.stat(store_dir).st_mode & 0o777 == 0o700


def test_persists_across_restart(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES", owner="alice")
    reopened = KeyStorage(store_dir, passphrase=PASSPHRASE)
    assert reopened.load_key("alice.session") == AES_KEY
    assert reopened.get_record("alice.session").owner == "alice"


def test_missing_key_raises(store):
    with pytest.raises(KeyNotFoundError):
        store.load_key("nobody.here")


def test_duplicate_active_key_rejected(store):
    store.save_key("alice.session", AES_KEY, "AES")
    with pytest.raises(DuplicateKeyError):
        store.save_key("alice.session", b"\x01" * 32, "AES")


def test_empty_key_material_rejected(store):
    with pytest.raises(KeyStoreError):
        store.save_key("alice.session", b"", "AES")
    with pytest.raises(KeyStoreError):
        store.save_key("alice.session", "not bytes", "AES")


def test_bad_key_type_rejected(store):
    with pytest.raises(KeyStoreError):
        store.save_key("alice.session", AES_KEY, "DES")


# ---------------------------------------------------------------- rotation
def test_rotate_marks_old_and_activates_new(store):
    store.save_key("alice.session", AES_KEY, "AES")
    new_key = b"\x02" * 32
    record = store.rotate_key("alice.session", new_key)
    assert record.version == 2
    assert record.status == "ACTIVE"
    assert record.previous_version == 1
    assert store.load_key("alice.session") == new_key
    old = store.get_record("alice.session", version=1)
    assert old.status == "ROTATED"
    assert old.rotated_at is not None


def test_old_version_loadable_for_history(store):
    store.save_key("alice.session", AES_KEY, "AES")
    store.rotate_key("alice.session", b"\x02" * 32)
    assert store.load_key("alice.session", version=1, allow_rotated=True) == AES_KEY


def test_rotate_without_old_version_flag_fails(store):
    store.save_key("alice.session", AES_KEY, "AES")
    store.rotate_key("alice.session", b"\x02" * 32)
    with pytest.raises(KeyStoreError):
        store.load_key("alice.session", version=1)


def test_rotate_retains_old_blob_on_disk(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    store.rotate_key("alice.session", b"\x02" * 32)
    blobs = [n for n in os.listdir(store_dir) if n.endswith(".blob")]
    assert len(blobs) == 2, "the rotated-away version must stay decryptable"


def test_rotate_resets_expiry(store):
    store.save_key("alice.session", AES_KEY, "AES", expires_at=store._clock() + 10)
    record = store.rotate_key("alice.session", b"\x02" * 32, expires_at=None)
    assert record.expires_at is None


def test_rotate_without_active_version_fails(store):
    store.save_key("alice.session", AES_KEY, "AES")
    store.revoke_key("alice.session", "compromised")
    with pytest.raises(KeyStoreError):
        store.rotate_key("alice.session", b"\x02" * 32)


# ---------------------------------------------------------------- revocation
def test_revoke_blocks_use(store):
    store.save_key("alice.session", AES_KEY, "AES")
    store.revoke_key("alice.session", "suspected compromise")
    with pytest.raises(KeyRevokedError):
        store.load_key("alice.session")


def test_revoke_purges_material_by_default(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    record = store.revoke_key("alice.session", "suspected compromise")
    assert record.status == "REVOKED"
    assert record.revoke_reason == "suspected compromise"
    assert record.revoked_at is not None
    blobs = [n for n in os.listdir(store_dir) if n.endswith(".blob")]
    assert blobs == [], "revocation must delete the key material"
    assert store.get_record("alice.session").status == "REVOKED"


def test_revoke_keeps_material_when_requested(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    store.revoke_key("alice.session", "audit only", purge_material=False)
    blobs = [n for n in os.listdir(store_dir) if n.endswith(".blob")]
    assert len(blobs) == 1
    with pytest.raises(KeyRevokedError):
        store.load_key("alice.session")
    assert store.load_key("alice.session", allow_revoked=True) == AES_KEY


def test_revoke_is_idempotent(store):
    store.save_key("alice.session", AES_KEY, "AES")
    first = store.revoke_key("alice.session", "first reason")
    second = store.revoke_key("alice.session", "second reason")
    assert first.revoked_at == second.revoked_at
    assert second.revoke_reason == "first reason"


def test_revoked_key_cannot_be_reactivated(store):
    store.save_key("alice.session", AES_KEY, "AES")
    store.revoke_key("alice.session", "compromised")
    with pytest.raises(KeyStoreError):
        store.rotate_key("alice.session", b"\x02" * 32)
    with pytest.raises(DuplicateKeyError):
        store.save_key("alice.session", b"\x02" * 32, "AES")


def test_revoke_requires_reason(store):
    store.save_key("alice.session", AES_KEY, "AES")
    with pytest.raises(KeyStoreError):
        store.revoke_key("alice.session", "")


# ---------------------------------------------------------------- expiry
def test_expired_key_rejected_and_hidden(store):
    store.save_key("alice.session", AES_KEY, "AES", expires_at=store._clock() - 1)
    with pytest.raises(KeyExpiredError):
        store.load_key("alice.session")
    assert store.list_keys(active_only=True) == []
    assert len(store.list_keys(active_only=False)) == 1


def test_unexpire_restores_usable_key(store):
    store.save_key("alice.session", AES_KEY, "AES", expires_at=store._clock() - 1)
    store.unexpire_key("alice.session", None)
    assert store.load_key("alice.session") == AES_KEY


# ---------------------------------------------------------------- listing
def test_list_keys_filters(store):
    store.save_key("alice.session", AES_KEY, "AES", owner="alice")
    store.save_key("bob.session", b"\x02" * 32, "AES", owner="bob")
    store.save_key("alice.rsa", RSA_PRIVATE, "RSA_PRIVATE", owner="alice")
    assert len(store.list_keys()) == 3
    assert len(store.list_keys(owner="alice")) == 2
    assert len(store.list_keys(key_type="AES")) == 2
    assert len(store.list_keys(key_type="RSA_PRIVATE", owner="alice")) == 1


def test_list_keys_hides_rotated_and_revoked(store):
    store.save_key("alice.session", AES_KEY, "AES")
    store.save_key("bob.session", b"\x02" * 32, "AES")
    store.rotate_key("alice.session", b"\x03" * 32)
    store.revoke_key("bob.session", "gone")
    assert [r.key_id for r in store.list_keys()] == ["alice.session"]
    assert len(store.list_keys(active_only=False)) == 3


# ---------------------------------------------------------------- deletion
def test_delete_key_removes_blob_and_record(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    assert store.delete_key("alice.session") is True
    assert store.list_keys(active_only=False) == []
    blobs = [n for n in os.listdir(store_dir) if n.endswith(".blob")]
    assert blobs == []
    with pytest.raises(KeyNotFoundError):
        store.load_key("alice.session")


def test_delete_single_version(store):
    store.save_key("alice.session", AES_KEY, "AES")
    store.rotate_key("alice.session", b"\x02" * 32)
    store.delete_key("alice.session", version=1)
    with pytest.raises(KeyNotFoundError):
        store.get_record("alice.session", version=1)
    assert store.load_key("alice.session") == b"\x02" * 32


def test_delete_missing_key_returns_false(store):
    assert store.delete_key("nobody.here") is False


# ---------------------------------------------------------------- integrity
def test_metadata_tamper_detected(store, store_dir):
    """Editing the index breaks decryption, because the fields are EAX associated data.

    The index is held in memory, so the tamper is picked up when the store is reopened -
    which is exactly the "attacker edits the file while the service is down" case.
    """
    store.save_key("alice.session", AES_KEY, "AES", owner="alice")
    path = os.path.join(store_dir, "keystore.json")
    with open(path, "r", encoding="utf-8") as handle:
        index = json.load(handle)
    index["keys"]["alice.session"][0]["owner"] = "mallory"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(index, handle, indent=2)
    reopened = KeyStorage(store_dir, passphrase=PASSPHRASE)
    with pytest.raises(InvalidPassphraseError):
        reopened.load_key("alice.session")


def test_blob_tamper_detected(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    name = [n for n in os.listdir(store_dir) if n.endswith(".blob")][0]
    path = os.path.join(store_dir, name)
    with open(path, "rb") as handle:
        blob = bytearray(handle.read())
    blob[-1] ^= 0x01
    with open(path, "wb") as handle:
        handle.write(bytes(blob))
    with pytest.raises(InvalidPassphraseError):
        store.load_key("alice.session")


def test_missing_blob_is_reported(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    name = [n for n in os.listdir(store_dir) if n.endswith(".blob")][0]
    os.unlink(os.path.join(store_dir, name))
    with pytest.raises(IntegrityError):
        store.load_key("alice.session")


def test_unknown_index_version_rejected(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    path = os.path.join(store_dir, "keystore.json")
    with open(path, "r", encoding="utf-8") as handle:
        index = json.load(handle)
    index["version"] = 99
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(index, handle, indent=2)
    with pytest.raises(KeyStoreError):
        KeyStorage(store_dir, passphrase=PASSPHRASE)


def test_no_tmp_files_left_after_write(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    store.rotate_key("alice.session", b"\x02" * 32)
    assert [n for n in os.listdir(store_dir) if n.endswith(".tmp")] == []


# ---------------------------------------------------------------- safety
def test_path_traversal_rejected(store, store_dir):
    for bad in ("../evil", "a/b", "a\\b", ".."):
        with pytest.raises(KeyStoreError):
            store.save_key(bad, AES_KEY, "AES")
    assert not os.path.exists(os.path.join(os.path.dirname(store_dir), "evil"))


def test_prune_orphans(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    stray = os.path.join(store_dir, "stray.v9.blob")
    with open(stray, "wb") as handle:
        handle.write(b"junk")
    assert store.prune_orphans() == 1
    assert not os.path.exists(stray)
    assert store.load_key("alice.session") == AES_KEY


def test_public_key_readable_without_passphrase(store, store_dir):
    store.save_key("bob.rsa", RSA_PUBLIC, "RSA_PUBLIC", owner="bob")
    plain = KeyStorage(store_dir)
    assert plain.load_key("bob.rsa") == RSA_PUBLIC
    assert plain.has_protector is False


def test_secret_without_protector_is_rejected(store, store_dir):
    store.save_key("alice.session", AES_KEY, "AES")
    plain = KeyStorage(store_dir)
    with pytest.raises(KeyStoreError):
        plain.load_key("alice.session")


# ---------------------------------------------------------------- concurrency
def test_concurrent_readers(store):
    store.save_key("alice.session", AES_KEY, "AES")
    errors = []

    def reader():
        try:
            for _ in range(100):
                assert store.load_key("alice.session") == AES_KEY
        except Exception as exc:       # pragma: no cover - only on a race
            errors.append(exc)

    threads = [threading.Thread(target=reader) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert errors == []


def test_concurrent_rotate_and_load(store):
    store.save_key("alice.session", AES_KEY, "AES")
    errors = []
    stop = threading.Event()

    def rotator():
        try:
            while not stop.is_set():
                store.rotate_key("alice.session", os.urandom(32))
        except Exception as exc:       # pragma: no cover - only on a race
            errors.append(exc)

    def reader():
        try:
            while not stop.is_set():
                store.load_key("alice.session")
        except KeyStoreError:
            pass                          # a rotation may briefly retire the active version
        except Exception as exc:       # pragma: no cover - only on a race
            errors.append(exc)

    threads = [threading.Thread(target=rotator)] + \
              [threading.Thread(target=reader) for _ in range(4)]
    for thread in threads:
        thread.start()
    stop.wait(0.5)
    stop.set()
    for thread in threads:
        thread.join(30)
    assert errors == []


def test_cache_invalidated_on_rotate(store):
    store.save_key("alice.session", AES_KEY, "AES")
    assert store.load_key("alice.session") == AES_KEY
    new_key = b"\x09" * 32
    store.rotate_key("alice.session", new_key)
    assert store.load_key("alice.session") == new_key


def test_cache_can_be_disabled(store_dir):
    store = KeyStorage(store_dir, passphrase=PASSPHRASE, cache_size=0)
    store.save_key("alice.session", AES_KEY, "AES")
    assert store.load_key("alice.session") == AES_KEY
    assert store.load_key("alice.session") == AES_KEY


# ---------------------------------------------------------------- audit
def test_audit_log_entries(store):
    store.save_key("alice.session", AES_KEY, "AES", owner="alice")
    store.rotate_key("alice.session", b"\x02" * 32)
    store.revoke_key("alice.session", "done")
    store.delete_key("alice.session")
    events = [entry["event"] for entry in store.audit_log()]
    assert events == ["save", "rotate", "revoke", "delete"]


# ---------------------------------------------------------------- wrappers
def test_module_level_wrappers(store_dir):
    save_private_key("server.rsa", RSA_PRIVATE, PASSPHRASE, store_dir=store_dir)
    assert load_private_key("server.rsa", PASSPHRASE, store_dir=store_dir) == RSA_PRIVATE
    with pytest.raises(InvalidPassphraseError):
        load_private_key("server.rsa", "wrong", store_dir=store_dir)


def test_public_key_wrappers(store_dir):
    save_public_key("server.rsa", RSA_PUBLIC, store_dir=store_dir)
    assert load_public_key("server.rsa", store_dir=store_dir) == RSA_PUBLIC


# ---------------------------------------------------------------- master key mode
def test_master_key_protector(store_dir):
    master = os.urandom(32)
    store = KeyStorage(store_dir, protector=MasterKeyProtector(master))
    store.save_key("alice.session", AES_KEY, "AES")
    assert store.load_key("alice.session") == AES_KEY
    other = KeyStorage(store_dir, protector=MasterKeyProtector(os.urandom(32)))
    with pytest.raises(InvalidPassphraseError):
        other.load_key("alice.session")


def test_passphrase_and_protector_are_mutually_exclusive(store_dir):
    with pytest.raises(KeyStoreError):
        KeyStorage(store_dir, passphrase=PASSPHRASE,
                   protector=PassphraseProtector(PASSPHRASE))


def test_protector_requires_a_real_passphrase():
    with pytest.raises(KeyStoreError):
        PassphraseProtector("")
    with pytest.raises(KeyStoreError):
        MasterKeyProtector(b"too short")


# ---------------------------------------------------------------- interop
def test_store_crypto_matches_symmetric():
    """The store's sealing must agree with Member 1's symmetric module."""
    symmetric = pytest.importorskip(
        "src.cryptography.symmetric",
        reason="Member 1's symmetric module is still a stub")
    if not hasattr(symmetric, "encrypt"):
        pytest.skip("symmetric.encrypt is not implemented yet")
    key = os.urandom(32)
    plaintext = b"a secret key"
    aad = b"bound"
    nonce, ciphertext, tag = symmetric.encrypt(key, plaintext, aad)
    blob = key_storage.AES.new(key, key_storage.AES.MODE_EAX, nonce=nonce)
    blob.update(aad)
    assert blob.decrypt_and_verify(ciphertext, tag) == plaintext


# ---------------------------------------------------------------- key generation
@pytest.mark.parametrize("size", [16, 24, 32])
def test_generate_aes_key_size(size):
    key = key_generator.generate_aes_key(size)
    assert len(key) == size
    assert isinstance(key, bytes)


def test_generate_aes_key_defaults_to_aes256():
    assert len(key_generator.generate_aes_key()) == 32


def test_generate_aes_key_is_random():
    keys = {key_generator.generate_aes_key() for _ in range(50)}
    assert len(keys) == 50


@pytest.mark.parametrize("bad_size", [0, 8, 15, 17, 33, 64])
def test_generate_aes_key_rejects_a_bad_size(bad_size):
    with pytest.raises(ValueError):
        key_generator.generate_aes_key(bad_size)


def test_generate_aes_key_rejects_a_non_integer():
    # INTERFACES.md does not pin the exception type here, so accept either.
    # Member 1 raises KeyGenerationError, which derives from ValueError.
    with pytest.raises((TypeError, ValueError)):
        key_generator.generate_aes_key("32")


def test_generate_aes_key_contract_keyword():
    # INTERFACES.md specifies generate_aes_key(size=...). Regression test: the
    # parameter was named key_size, so the contracted keyword raised TypeError
    # even though every caller happened to pass the argument positionally.
    assert len(key_generator.generate_aes_key(size=16)) == 16
    assert len(key_generator.generate_aes_key(size=32)) == 32


# ---------------------------------------------------------------- key exchange
@pytest.fixture(scope="module")
def rsa_pair():
    return asymmetric.generate_rsa_keypair(2048)


def test_wrap_unwrap_roundtrip(rsa_pair):
    private_pem, public_pem = rsa_pair
    aes_key = key_generator.generate_aes_key()
    blob = key_exchange.wrap_key(aes_key, public_pem)
    assert blob != aes_key
    assert key_exchange.unwrap_key(blob, private_pem) == aes_key


def test_wrap_uses_a_fresh_randomised_blob(rsa_pair):
    _private_pem, public_pem = rsa_pair
    aes_key = key_generator.generate_aes_key()
    assert key_exchange.wrap_key(aes_key, public_pem) != key_exchange.wrap_key(aes_key, public_pem)


def test_unwrap_with_the_wrong_private_key_fails(rsa_pair):
    _private_pem, public_pem = rsa_pair
    other_private, _other_public = asymmetric.generate_rsa_keypair(2048)
    blob = key_exchange.wrap_key(key_generator.generate_aes_key(), public_pem)
    with pytest.raises(ValueError):
        key_exchange.unwrap_key(blob, other_private)


def test_unwrap_tampered_blob_fails(rsa_pair):
    private_pem, public_pem = rsa_pair
    blob = bytearray(key_exchange.wrap_key(key_generator.generate_aes_key(), public_pem))
    blob[10] ^= 0x01
    with pytest.raises(ValueError):
        key_exchange.unwrap_key(bytes(blob), private_pem)


def test_unwrap_garbage_fails(rsa_pair):
    with pytest.raises(ValueError):
        key_exchange.unwrap_key(b"garbage", rsa_pair[0])


def test_wrap_rejects_an_empty_key(rsa_pair):
    with pytest.raises(ValueError):
        key_exchange.wrap_key(b"", rsa_pair[1])


# ------------------------------------------------- persistent server identity
def test_load_or_create_rsa_keypair_is_stable(tmp_path):
    """The same pair comes back on every call - that is the whole point.

    A server that keeps one RSA identity across restarts keeps the fingerprint
    its clients pinned, so the 'key changed' warning never fires falsely.
    """
    store_dir = str(tmp_path / "keys")
    private1, public1, created1 = key_storage.load_or_create_rsa_keypair(
        "server.rsa", "server-passphrase-1", store_dir=store_dir, owner="server")
    private2, public2, created2 = key_storage.load_or_create_rsa_keypair(
        "server.rsa", "server-passphrase-1", store_dir=store_dir, owner="server")

    assert created1 and not created2
    assert (private1, public1) == (private2, public2)

    # the public key really is the private key's public half
    signature = asymmetric.rsa_sign(private1, b"identity check")
    assert asymmetric.rsa_verify(public1, b"identity check", signature)

    # and the private key never touches disk in the clear
    for root, _dirs, files in os.walk(store_dir):
        for name in files:
            with open(os.path.join(root, name), "rb") as handle:
                assert private1 not in handle.read()


def test_load_or_create_rsa_keypair_wrong_passphrase_refuses(tmp_path):
    """A wrong passphrase must fail loudly, never silently mint a new identity."""
    store_dir = str(tmp_path / "keys")
    private, public, _created = key_storage.load_or_create_rsa_keypair(
        "server.rsa", "server-passphrase-1", store_dir=store_dir)

    with pytest.raises(InvalidPassphraseError):
        key_storage.load_or_create_rsa_keypair(
            "server.rsa", "not-the-passphrase", store_dir=store_dir)

    # the original identity is untouched and still loads with the right passphrase
    again_private, again_public, created = key_storage.load_or_create_rsa_keypair(
        "server.rsa", "server-passphrase-1", store_dir=store_dir)
    assert not created
    assert (again_private, again_public) == (private, public)
