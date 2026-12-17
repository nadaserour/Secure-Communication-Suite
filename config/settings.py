"""Shared constants. Change values here, not inside the modules."""
import re

# --- crypto sizes ---
AES_KEY_BYTES = 32          # AES-256
RSA_BITS = 2048

# --- credentials ---
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LEN = 8
MAX_PASSWORD_LEN = 128
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 60

# --- sessions (seconds) ---
SESSION_IDLE_TIMEOUT_S = 900
SESSION_MAX_LIFETIME_S = 3600

# --- messages / network ---
MAX_FRAME_BYTES = 1_048_576     # largest frame accepted from the network
MAX_MESSAGE_CHARS = 4096        # largest user text accepted by the service
MAX_CLOCK_SKEW_S = 300          # reject messages older/newer than this
CONNECTION_TIMEOUT_S = 300
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050

# --- files ---
DATA_DIR = "data"
USER_DB_FILE = "data/users.json"
SERVER_PIN_FILE = "data/known_server.pem"
KEY_STORE_DIR = "data/keys"        # encrypted key store (key_storage reads this)
USER_KEY_STORE_DIR = "data/client_identities"  # per-user keys protected by the account password
LEGACY_USER_KEY_STORE_DIR = "data/user_keys"  # account-password protected identities from v1
IDENTITY_DB_FILE = "data/user_identities.json"  # public keys only
MAILBOX_FILE = "data/mailboxes.json"  # durable queues containing encrypted envelopes only
