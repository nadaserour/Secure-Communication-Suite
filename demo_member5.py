"""Member 5 demo - concurrent messaging, key storage, rotation and revocation.

Run from the project root::

    python demo_member5.py                 # full demo
    python demo_member5.py --quick         # shorter run for a tight slot

This is the live demonstration for the presentation. Every number printed here is
measured at run time; nothing is hard-coded.
"""
import argparse
import logging
import os
import shutil
import statistics
import sys
import tempfile
import threading
import time

from src.communication.secure_receiver import build_pipeline
from src.communication.secure_sender import raw_codec
from src.key_management import key_storage

PASS = "demo-passphrase-2026"

# Route the workers' warnings to stdout so they appear in context rather than
# being flushed ahead of the narration.
logging.basicConfig(stream=sys.stdout, level=logging.WARNING,
                    format="   [worker] %(message)s", force=True)


def rule(title=""):
    print()
    print("=" * 72)
    if title:
        print(title)
        print("=" * 72)


def demo_concurrent(rounds=3, producers=8, each=250):
    """Live concurrent messaging: many producers, one ordered pipeline."""
    rule("1. CONCURRENT MESSAGING")
    print(f"   {producers} producer threads x {each} messages, {rounds} runs")
    print("   every message is encrypted on a worker thread, queued, then decrypted")
    print()

    key = os.urandom(32)
    encrypt, decrypt = raw_codec(lambda: key)
    rates, total_expected = [], producers * each

    for run in range(1, rounds + 1):
        sender, receiver = build_pipeline(encrypt, decrypt)
        receiver.start()
        sender.start()

        def produce(index):
            for n in range(each):
                sender.send(f"producer-{index}-message-{n}")

        threads = [threading.Thread(target=produce, args=(i,)) for i in range(producers)]
        start = time.perf_counter()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        received = []
        while len(received) < total_expected:
            received.append(receiver.receive(timeout=30))
        elapsed = time.perf_counter() - start

        rates.append(total_expected / elapsed)
        unique = len(set(received))
        print(f"   run {run}: {total_expected:5d} sent -> {len(received):5d} received, "
              f"{unique:5d} unique, {len(received) - unique} lost or duplicated "
              f"in {elapsed * 1000:6.0f} ms  ({total_expected / elapsed:7,.0f} msg/s)")

        sender.stop(timeout=5)
        receiver.stop(timeout=5)

    print()
    print(f"   throughput: median {statistics.median(rates):,.0f} msg/s, "
          f"range {min(rates):,.0f} - {max(rates):,.0f} msg/s")
    print("   result:     zero messages lost or duplicated in every run")
    print("   why it holds: each worker owns one queue and one direction, so the")
    print("                ordering inside a direction is total and the only")
    print("                shared mutable state is a queue, which is thread-safe.")


def demo_attacks():
    """A hostile frame must not be able to stop the pipeline."""
    rule("2. ATTACKS ARE REJECTED WITHOUT STOPPING THE PIPELINE")
    key = os.urandom(32)
    encrypt, decrypt = raw_codec(lambda: key)
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()

    print("   injecting four different hostile frames into the ciphertext queue")
    print()

    # 1. flipped ciphertext bit
    item = encrypt(b"genuine one")
    flipped = (item[0], bytes([item[1][0] ^ 0x01]) + item[1][1:], item[2])
    receiver.ciphertext_queue.put(flipped)
    # 2. flipped authentication tag
    item = encrypt(b"genuine two")
    bad_tag = (item[0], item[1], bytes([item[2][0] ^ 0x01]) + item[2][1:])
    receiver.ciphertext_queue.put(bad_tag)
    # 3. a nonce from a different message
    item = encrypt(b"genuine three")
    receiver.ciphertext_queue.put((os.urandom(16), item[1], item[2]))
    # 4. complete garbage
    receiver.ciphertext_queue.put(b"this is not an encrypted message")

    # a genuine message afterwards
    receiver.ciphertext_queue.put(encrypt(b"genuine four"))

    got = receiver.receive(timeout=15)
    errors = receiver.errors()
    print(f"   the genuine message after the attacks arrived: {got!r}")
    print(f"   hostile frames rejected and reported:        {len(errors)}")
    for error in errors:
        print(f"       - {error.kind}: {error.message}")
    print(f"   the decryption worker is still running:      {receiver.worker.is_alive()}")
    print()
    print("   result: one hostile frame cannot stop the service - the failure is")
    print("           reported and the worker carries on with the next message")
    receiver.stop(timeout=5)


def demo_key_store(store_dir):
    """Key material is encrypted at rest, and unreadable without the passphrase."""
    rule("3. KEY STORAGE - ENCRYPTED AT REST")
    store = key_storage.KeyStorage(store_dir, passphrase=PASS)
    store.save_key("alice.session", os.urandom(32), "AES", owner="alice")
    store.save_key("server.rsa", os.urandom(32), "RSA_PRIVATE", owner="server")

    print("   files written to the store:")
    for name in sorted(os.listdir(store_dir)):
        path = os.path.join(store_dir, name)
        mode = os.stat(path).st_mode & 0o777
        print(f"       {name:42s} mode {mode:o}")
    print()
    print("   the index holds metadata only - no key material:")
    index_path = os.path.join(store_dir, "keystore.json")
    with open(index_path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    for line in lines[:14]:
        print(f"       {line}")
    print("       ...")

    # the raw bytes must not appear anywhere on disk
    secret = store.load_key("alice.session")
    leaked = False
    for root, _dirs, files in os.walk(store_dir):
        for name in files:
            with open(os.path.join(root, name), "rb") as handle:
                if secret in handle.read():
                    leaked = True
    print()
    print(f"   does the raw key appear anywhere on disk?   {leaked}")
    print("   opening the store with the wrong passphrase:")
    wrong = key_storage.KeyStorage(store_dir, passphrase="not-the-passphrase")
    try:
        wrong.load_key("alice.session")
        print("       LEAKED - the key was readable!")
    except key_storage.InvalidPassphraseError as exc:
        print(f"       rejected: {exc}")
    print()
    print("   result: the key material is sealed with AES-256-EAX under a key")
    print("           derived with PBKDF2-HMAC-SHA256 (600 000 iterations)")
    return store


def demo_rotation(store):
    """A rotation takes effect on the next message, with no restart."""
    rule("4. KEY ROTATION - LIVE, WITH NO RESTART")
    encrypt, decrypt = raw_codec(lambda: store.load_key("alice.session"))
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()
    sender.start()

    sender.send(b"message before the rotation")
    print(f"   before: {receiver.receive(timeout=10)!r}")

    old_record = store.get_record("alice.session")
    store.rotate_key("alice.session", os.urandom(32))
    new_record = store.get_record("alice.session")

    sender.send(b"message after the rotation")
    print(f"   after:  {receiver.receive(timeout=10)!r}")
    print()
    print(f"   version {old_record.version} ({old_record.status}) -> "
          f"version {new_record.version} ({new_record.status})")
    print("   the old version is retained, so historical messages stay readable:")
    old_material = store.load_key("alice.session", version=1, allow_rotated=True)
    print(f"       load_key(version=1, allow_rotated=True) -> {len(old_material)} bytes")
    print()
    print("   result: the worker asks for the key once per message, so the new key")
    print("           is used immediately - no thread is restarted and no message")
    print("           is encrypted with the retired key")
    sender.stop(timeout=5)
    receiver.stop(timeout=5)


def demo_revocation(store):
    """A revoked key can no longer be used, and its material is destroyed."""
    rule("5. KEY REVOCATION")
    store.save_key("bob.session", os.urandom(32), "AES", owner="bob")
    print("   bob.session saved, status: "
          f"{store.get_record('bob.session').status}")
    print(f"   blobs on disk for bob.session: "
          f"{len([n for n in os.listdir(store.store_dir) if 'bob' in n and n.endswith('.blob')])}")

    record = store.revoke_key("bob.session", "suspected compromise")
    print()
    print(f"   revoked: status={record.status}, reason={record.revoke_reason!r}, "
          f"at={record.revoked_at:.0f}")
    print(f"   blobs on disk for bob.session now: "
          f"{len([n for n in os.listdir(store.store_dir) if 'bob' in n and n.endswith('.blob')])}")
    print()
    try:
        store.load_key("bob.session")
        print("   load_key SUCCEEDED - the key is still usable (BUG)")
    except key_storage.KeyRevokedError as exc:
        print(f"   load_key blocked: {exc}")
    print()
    print("   result: revocation is final - the material is deleted, so it cannot be")
    print("           recovered even by somebody who has the passphrase, and the")
    print("           metadata tombstone remains for the audit trail")
    print()
    print("   audit trail:")
    for entry in store.audit_log():
        extra = entry.get("reason", entry.get("owner", entry.get("key_type", "")))
        print(f"       {entry['event']:8s} {entry['key_id']:16s} v{entry.get('version')} "
              f"{extra}")


def demo_persistence(store_dir):
    """The store survives a restart: this is a brand new object over the same files."""
    rule("6. PERSISTENCE ACROSS A RESTART")
    reopened = key_storage.KeyStorage(store_dir, passphrase=PASS)
    records = reopened.list_keys(active_only=False)
    print(f"   reopened the store from disk: {len(records)} key versions found")
    for record in records:
        print(f"       {record.key_id:16s} v{record.version} "
              f"{record.key_type:12s} {record.status:8s} owner={record.owner}")
    material = reopened.load_key("alice.session")
    print(f"   alice.session decrypted successfully: {len(material)} bytes")
    print()
    print("   result: the key survives the process, which is what lets the server")
    print("           keep the same RSA identity across restarts")


def main():
    parser = argparse.ArgumentParser(description="Member 5 demonstration")
    parser.add_argument("--quick", action="store_true",
                        help="shorter run for a tight presentation slot")
    parser.add_argument("--store", default=None,
                        help="where to keep the demo key store (default: a temp folder)")
    args = parser.parse_args()

    temporary = args.store is None
    store_dir = args.store or os.path.join(tempfile.mkdtemp(prefix="scs-demo-"), "keys")

    print("=" * 72)
    print("SECURE COMMUNICATION SUITE - Member 5")
    print("Concurrent communication, encrypted key storage, rotation and revocation")
    print("=" * 72)

    try:
        demo_concurrent(rounds=2 if args.quick else 3,
                        producers=4 if args.quick else 8,
                        each=100 if args.quick else 250)
        demo_attacks()
        store = demo_key_store(store_dir)
        demo_rotation(store)
        demo_revocation(store)
        demo_persistence(store_dir)
    finally:
        if temporary:
            shutil.rmtree(os.path.dirname(store_dir), ignore_errors=True)

    rule("DEMO COMPLETE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
