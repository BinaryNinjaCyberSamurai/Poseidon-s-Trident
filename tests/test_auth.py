"""Passwords, two-factor codes and the way back in."""

import base64
import time

import pytest

import auth
from auth import AuthError, Throttle, totp_code, totp_step
from conftest import PASSWORD
from database import Base
from security_policy import password_problems


def test_codes_match_the_standard():
    """The test values of RFC 6238, appendix B."""
    secret = base64.b32encode(b"12345678901234567890").decode()
    for moment, code in (
        (59, "287082"),
        (1111111109, "081804"),
        (1234567890, "005924"),
        (20000000000, "353130"),
    ):
        assert totp_code(secret, moment // 30) == code
        assert totp_step(secret, code, moment + 29) is not None
        assert totp_step(secret, code, moment + 90) is None


def test_temporary_passwords_pass_the_rules():
    made = {auth.Accounts.temporary_password() for _ in range(500)}
    assert len(made) == 500
    assert not [item for item in made if password_problems(item, "captain")]


def test_throttle(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(auth.time, "monotonic", lambda: now[0])
    throttle = Throttle(limit=3, seconds=60)
    for _ in range(3):
        assert throttle.wait("a") == 0
        throttle.failed("a")
    assert throttle.wait("a") > 0 and throttle.wait("b") == 0
    now[0] = 61
    assert throttle.wait("a") == 0


def test_an_attacker_cannot_lock_out_the_owner(engine):
    engine.accounts.create("captain", PASSWORD, role="admin")
    for _ in range(8):
        with pytest.raises(AuthError):
            engine.accounts.sign_in("captain", "guess", ip="203.0.113.5")
    with pytest.raises(AuthError) as refused:
        engine.accounts.sign_in("captain", PASSWORD, ip="203.0.113.5")
    assert refused.value.code == "throttled"
    assert engine.accounts.sign_in("captain", PASSWORD, ip="198.18.0.10")


def test_unknown_names_take_as_long_as_known_ones(engine):
    engine.accounts.create("captain", PASSWORD, role="admin")

    def seconds(name, ip):
        start = time.perf_counter()
        with pytest.raises(AuthError, match="user name or password is wrong"):
            engine.accounts.sign_in(name, "guess", ip=ip)
        return time.perf_counter() - start

    known = min(seconds("captain", f"203.0.113.{n}") for n in range(3))
    unknown = min(seconds("nobody", f"203.0.113.{n}") for n in range(3))
    assert 0.4 < known / unknown < 2.5


def everything_stored(engine) -> str:
    """Return the contents of every table."""
    with engine.db.engine.connect() as connection:
        rows = [
            str(row)
            for table in Base.metadata.sorted_tables
            for row in connection.execute(table.select())
        ]
    assert any("captain" in row for row in rows)
    return "\n".join(rows)


def test_passwords_are_never_stored(engine):
    user = engine.accounts.create("captain", PASSWORD, role="admin")
    assert user.password_hash.startswith("$argon2id$") and PASSWORD not in (
        user.password_hash
    )
    assert PASSWORD not in everything_stored(engine)


def test_two_factor_secret_is_sealed(engine):
    user = engine.accounts.create("captain", PASSWORD, role="admin")
    secret, _ = engine.accounts.start_two_factor(user.id)
    assert secret not in everything_stored(engine)


def test_there_is_always_an_admin(engine):
    accounts = engine.accounts
    first = accounts.create("captain", PASSWORD, role="admin")
    for change in ({"role": "user"}, {"disabled": True}):
        with pytest.raises(AuthError, match="at least one"):
            accounts.update(first.id, "x", **change)
    with pytest.raises(AuthError, match="at least one"):
        accounts.remove(first.id, "x")
    accounts.create("mate", PASSWORD, role="admin")
    assert accounts.update(first.id, "x", role="user").role == "user"


def test_way_back_in(engine, monkeypatch, capsys):
    user = engine.accounts.create("captain", PASSWORD, role="admin")
    token, _ = engine.accounts.open_session(user.id, None, "x")
    engine.block("203.0.113.5", "", 5, "x")
    monkeypatch.setattr(auth.Settings, "from_env", lambda: engine.settings)
    assert auth.main(["reset-password", "Captain"]) == 0
    temporary = capsys.readouterr().out.split("captain: ")[1].split("\n")[0]
    assert engine.accounts.find_session(token) is None
    assert engine.accounts.sign_in("captain", temporary).must_change_password
    assert auth.main(["unblock", "203.0.113.5"]) == 0
    assert auth.main(["unblock", "203.0.113.5"]) == 1
    # Trident, which is still running, checks for such changes every 2 seconds.
    assert engine.firewall.is_blocked("203.0.113.5")
    engine.notice_changes()
    assert not engine.firewall.is_blocked("203.0.113.5")
    assert auth.main(["reset-password", "nobody"]) == 1
    assert auth.main([]) == 2
