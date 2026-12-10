import json

import pytest

from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import AccountLocked, AuthError, RegistrationError, UserAuth
from src.utils.validators import (ValidationError, validate_password, validate_text,
                                  validate_username)


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def sessions(clock):
    return SessionManager(idle_timeout=100, max_lifetime=500, clock=clock)


@pytest.fixture
def auth(sessions, clock):
    a = UserAuth(sessions, clock=clock, max_failures=3, lockout_seconds=60)
    a.register("alice", "Passw0rd123")
    return a


# ---------------- validators ----------------
@pytest.mark.parametrize("name", ["ab", "a" * 33, "bad name", "x/y", "", None, 5])
def test_bad_usernames(name):
    with pytest.raises(ValidationError):
        validate_username(name)


@pytest.mark.parametrize("pw", ["short1", "allletters", "12345678", "a" * 200, None])
def test_bad_passwords(pw):
    with pytest.raises(ValidationError):
        validate_password(pw)


def test_password_equal_to_username_rejected():
    with pytest.raises(ValidationError):
        validate_password("Alice1234", "alice1234")


def test_validate_text_limits():
    assert validate_text("hi") == "hi"
    for bad in ["", None, "x" * 5000]:
        with pytest.raises(ValidationError):
            validate_text(bad)


# ---------------- registration / login ----------------
def test_login_returns_working_token(auth, sessions):
    token = auth.login("alice", "Passw0rd123")
    assert sessions.validate(token) == "alice"


def test_username_case_insensitive(auth, sessions):
    assert sessions.validate(auth.login("ALICE", "Passw0rd123")) == "alice"


def test_duplicate_registration(auth):
    with pytest.raises(RegistrationError):
        auth.register("Alice", "Another1234")


def test_weak_password_rejected_at_registration(auth):
    with pytest.raises(ValidationError):
        auth.register("bob", "weak")


def test_wrong_password_and_unknown_user_look_identical(auth):
    with pytest.raises(AuthError) as e1:
        auth.login("alice", "WrongPass123")
    with pytest.raises(AuthError) as e2:
        auth.login("nobody", "WrongPass123")
    assert str(e1.value) == str(e2.value)


def test_non_string_credentials_do_not_crash(auth):
    with pytest.raises(AuthError):
        auth.login(None, None)
    with pytest.raises(AuthError):
        auth.login("alice", 12345)


def test_lockout_after_repeated_failures(auth, clock):
    for _ in range(3):
        with pytest.raises(AuthError):
            auth.login("alice", "WrongPass123")
    with pytest.raises(AccountLocked):
        auth.login("alice", "Passw0rd123")       # even the right password is blocked
    clock.advance(61)
    assert auth.login("alice", "Passw0rd123")     # lockout expired


def test_success_resets_failure_counter(auth):
    for _ in range(2):
        with pytest.raises(AuthError):
            auth.login("alice", "WrongPass123")
    auth.login("alice", "Passw0rd123")
    for _ in range(2):
        with pytest.raises(AuthError):
            auth.login("alice", "WrongPass123")
    assert auth.login("alice", "Passw0rd123")     # would be locked if counter had not reset


def test_store_has_hash_not_password(tmp_path, sessions):
    path = tmp_path / "users.json"
    a = UserAuth(sessions, store_path=str(path))
    a.register("carol", "Secret1234")
    raw = path.read_text()
    assert "Secret1234" not in raw
    assert "carol" in json.loads(raw)["users"]


def test_users_persist_across_restart(tmp_path, sessions):
    path = str(tmp_path / "users.json")
    UserAuth(sessions, store_path=path).register("carol", "Secret1234")
    assert UserAuth(sessions, store_path=path).login("carol", "Secret1234")


# ---------------- sessions ----------------
def test_idle_timeout(auth, sessions, clock):
    token = auth.login("alice", "Passw0rd123")
    clock.advance(101)
    assert sessions.validate(token) is None


def test_activity_extends_idle_timeout_but_not_max_lifetime(auth, sessions, clock):
    token = auth.login("alice", "Passw0rd123")
    for _ in range(4):
        clock.advance(90)
        assert sessions.validate(token) == "alice"
    clock.advance(90)                              # 450s total, still < 500
    assert sessions.validate(token) == "alice"
    clock.advance(90)                              # 540s total > max lifetime
    assert sessions.validate(token) is None


def test_logout_invalidates(auth, sessions):
    token = auth.login("alice", "Passw0rd123")
    assert auth.logout(token) is True
    assert sessions.validate(token) is None
    assert auth.logout(token) is False


def test_tokens_unique_and_stored_hashed(sessions):
    t1, t2 = sessions.create("a"), sessions.create("a")
    assert t1 != t2 and len(t1) >= 40
    assert t1 not in sessions._sessions and t2 not in sessions._sessions


@pytest.mark.parametrize("bad", [None, "", 123, "not-a-token"])
def test_garbage_tokens(sessions, bad):
    assert sessions.validate(bad) is None


def test_invalidate_user_and_purge(sessions, clock):
    sessions.create("a"); sessions.create("a"); sessions.create("b")
    assert sessions.invalidate_user("a") == 2
    clock.advance(1000)
    assert sessions.purge_expired() == 1
    assert sessions.active_count() == 0
