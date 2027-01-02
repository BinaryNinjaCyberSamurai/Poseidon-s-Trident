"""Accounts: passwords, two-factor codes, sign-in sessions and roles.

Command line, for when nobody can sign in any more::

    python auth.py reset-password admin
    python auth.py unblock 192.168.1.20
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta
from typing import Callable

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, func, select

from audit import AuditLog
from config_manager import Settings
from database import (
    ApiToken,
    BlockedAddress,
    Database,
    LoginSession,
    RecoveryCode,
    User,
    utcnow,
)
from security_policy import password_problems

ROLES = ("admin", "user")
MAX_SESSION = timedelta(hours=12)
READABLE = "abcdefghjkmnpqrstuvwxyz23456789"
_USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{1,62}")
_EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s.]{2,}")


class AuthError(ValueError):
    """Sign-in or an account change was refused. Safe to show to people."""

    def __init__(self, message: str, code: str = "invalid", retry_after: int = 0):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# --- Two-factor codes (RFC 6238) ---------------------------------------------


def totp_code(secret: str, step: int) -> str:
    """Return the six-digit code for one 30-second step."""
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def totp_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Return the step a code belongs to, allowing clocks to be 30 s apart."""
    current = int((time.time() if now is None else now) // 30)
    for step in (current, current - 1, current + 1):
        if hmac.compare_digest(totp_code(secret, step), code):
            return step
    return None


# --- Slowing down password guessing ------------------------------------------


class Throttle:
    """Allows a number of failures per key within a period."""

    def __init__(self, limit: int, seconds: int):
        self.limit, self.seconds = limit, seconds
        self._lock = threading.Lock()
        self._failures: dict[str, deque] = defaultdict(deque)

    def wait(self, key: str) -> int:
        """Return how many seconds to wait, or 0 when another try is fine."""
        now = time.monotonic()
        with self._lock:
            failures = self._failures.get(key)
            while failures and now - failures[0] > self.seconds:
                failures.popleft()
            if not failures:
                self._failures.pop(key, None)
                return 0
            if len(failures) < self.limit:
                return 0
            return int(self.seconds - (now - failures[0])) + 1

    def failed(self, key: str) -> None:
        """Count a failure."""
        with self._lock:
            if len(self._failures) > 20_000:
                self._failures.pop(next(iter(self._failures)))
            self._failures[key].append(time.monotonic())

    def clear(self, key: str) -> None:
        """Forget the failures after a success."""
        with self._lock:
            self._failures.pop(key, None)


# --- Accounts ----------------------------------------------------------------


class Accounts:
    """Creates, checks and changes accounts."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        audit: AuditLog,
        on_attempt: Callable[[str, bool, str | None], None] | None = None,
    ):
        self.db, self.settings, self.audit = db, settings, audit
        self.on_attempt = on_attempt or (lambda username, success, ip: None)
        self._hasher = PasswordHasher()
        # Checked when a user name doesn't exist, so timing gives nothing away.
        self._decoy = self._hasher.hash(secrets.token_hex(16))
        key = hashlib.sha256(b"trident totp:" + settings.secret_key.encode()).digest()
        self._vault = Fernet(base64.urlsafe_b64encode(key))
        self._per_account = Throttle(limit=5, seconds=900)
        self._per_address = Throttle(limit=30, seconds=900)
        self.setup_code = "" if self.has_users() else secrets.token_urlsafe(18)

    def has_users(self) -> bool:
        """Return False on a brand-new installation."""
        with self.db.session() as session:
            return bool(session.scalar(select(func.count(User.id))))

    def create(
        self,
        username: str,
        password: str,
        role: str = "user",
        email: str | None = None,
        must_change_password: bool = False,
        actor: str = "",
        ip: str | None = None,
    ) -> User:
        """Create an account."""
        username = username.strip().lower()
        if not _USERNAME.fullmatch(username):
            raise AuthError(
                "User names have 2 to 63 letters, numbers, dots, dashes or "
                "underscores."
            )
        if role not in ROLES:
            raise AuthError("Choose the role admin or user.")
        email = (email or "").strip() or None
        if email and not _EMAIL.fullmatch(email):
            raise AuthError("That email address doesn't look right.")
        self._check_password_rules(password, username)
        with self.db.session() as session:
            if session.scalar(select(User.id).where(User.username == username)):
                raise AuthError("That user name is taken.")
            user = User(
                username=username,
                password_hash=self._hasher.hash(password),
                role=role,
                email=email,
                must_change_password=must_change_password,
            )
            session.add(user)
        self.setup_code = ""
        self.audit.record(
            actor or username, f"Created the account {username}", role, ip
        )
        return user

    def set_up(self, code: str, username: str, password: str, ip: str | None) -> User:
        """Create the first admin. Needs the code that was printed at startup."""
        if not self.setup_code:
            raise AuthError("Trident is already set up. Sign in instead.", "done")
        if not hmac.compare_digest(self.setup_code.encode(), code.encode()):
            raise AuthError(
                "That setup link isn't valid. Use the newest one that Trident "
                "printed when it started."
            )
        return self.create(username, password, role="admin", ip=ip)

    def _check_password_rules(self, password: str, username: str) -> None:
        problems = password_problems(
            password, username, self.settings.password_min_length
        )
        if problems:
            raise AuthError(" ".join(problems), "weak_password")

    def _verify(self, password_hash: str, password: str) -> bool:
        try:
            return self._hasher.verify(password_hash, password)
        except (Argon2Error, InvalidHashError):
            return False

    def sign_in(
        self, username: str, password: str, code: str = "", ip: str | None = None
    ) -> User:
        """Check a user name, a password and, when it is on, a second factor."""
        username = username.strip().lower()[:64]
        keys = (self._per_account, f"{ip}|{username}"), (self._per_address, str(ip))
        wait = max(throttle.wait(key) for throttle, key in keys)
        if wait:
            minutes = max(1, round(wait / 60))
            raise AuthError(
                f"Too many attempts. Try again in {minutes} "
                f"{'minute' if minutes == 1 else 'minutes'}.",
                "throttled",
                wait,
            )

        def refuse(message: str, reason: str) -> AuthError:
            for throttle, key in keys:
                throttle.failed(key)
            self.on_attempt(username, False, ip)
            return AuthError(message, reason)

        with self.db.session() as session:
            user = session.scalar(select(User).where(User.username == username))
            stored = user.password_hash if user else self._decoy
            if not self._verify(stored, password) or user is None or user.disabled:
                raise refuse("The user name or password is wrong.", "invalid")
            if user.totp_enabled:
                if not code:
                    raise AuthError("Enter the code from your app.", "code_needed")
                if not self._second_factor(session, user, code):
                    raise refuse("That code is wrong or was already used.", "bad_code")
            if self._hasher.check_needs_rehash(user.password_hash):
                user.password_hash = self._hasher.hash(password)
            user.last_login_at = utcnow()
        self._per_account.clear(keys[0][1])
        self.on_attempt(username, True, ip)
        self.audit.record(username, "Signed in", ip=ip)
        return user

    def _second_factor(self, session, user: User, code: str) -> bool:
        code = re.sub(r"[\s-]", "", code)
        if re.fullmatch(r"\d{6}", code):
            step = totp_step(self._open(user.totp_secret), code)
            # Each code works once, so one that was overheard is useless.
            if step is None or step <= user.totp_last_step:
                return False
            user.totp_last_step = step
            return True
        used = session.scalar(
            select(RecoveryCode).where(
                RecoveryCode.user_id == user.id,
                RecoveryCode.code_hash == _hash(code.upper()),
            )
        )
        if used is None:
            return False
        session.delete(used)
        self.audit.record(user.username, "Used a recovery code")
        return True

    def _open(self, sealed: str | None) -> str:
        try:
            return self._vault.decrypt((sealed or "").encode()).decode()
        except InvalidToken:
            raise AuthError(
                "Two-factor sign-in can't be checked because SECRET_KEY changed. Ask "
                "an admin to reset it for you."
            ) from None

    # Sessions

    def open_session(
        self, user_id: int, ip: str | None, user_agent: str
    ) -> tuple[str, str]:
        """Return a new session token and its CSRF token."""
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.db.session() as session:
            session.add(
                LoginSession(
                    token_hash=_hash(token),
                    user_id=user_id,
                    csrf_token=csrf,
                    ip=ip,
                    user_agent=user_agent[:255],
                )
            )
        return token, csrf

    def find_session(
        self, token: str, active: bool = True
    ) -> tuple[User, LoginSession] | None:
        """Return who is signed in. ``active=False`` doesn't extend the session."""
        now = utcnow()
        with self.db.session() as session:
            row = session.scalar(
                select(LoginSession).where(LoginSession.token_hash == _hash(token))
            )
            if row is None:
                return None
            user = row.user
            idle = now - row.last_seen_at
            if (
                idle > timedelta(seconds=self.settings.session_timeout)
                or now - row.created_at > MAX_SESSION
                or user.disabled
            ):
                session.delete(row)
                return None
            if active and idle > timedelta(seconds=5):
                row.last_seen_at = now
            return user, row

    def close_session(self, token: str) -> None:
        """Sign out one browser."""
        with self.db.session() as session:
            session.execute(
                delete(LoginSession).where(LoginSession.token_hash == _hash(token))
            )

    def close_all_sessions(self, user_id: int, keep: str | None = None) -> None:
        """Sign an account out everywhere, except for the session ``keep``."""
        with self.db.session() as session:
            query = delete(LoginSession).where(LoginSession.user_id == user_id)
            if keep:
                query = query.where(LoginSession.token_hash != _hash(keep))
            session.execute(query)

    def forget_old_sessions(self) -> None:
        """Delete sessions that have expired."""
        cutoff = utcnow() - timedelta(seconds=self.settings.session_timeout)
        with self.db.session() as session:
            session.execute(
                delete(LoginSession).where(LoginSession.last_seen_at < cutoff)
            )

    # Changing your own account

    def check_password(self, user_id: int, password: str) -> None:
        """Ask for the password again before something sensitive."""
        with self.db.session() as session:
            stored = session.get(User, user_id).password_hash
        key = f"confirm|{user_id}"
        if wait := self._per_account.wait(key):
            raise AuthError("Too many attempts. Wait a few minutes.", "throttled", wait)
        if not self._verify(stored, password):
            self._per_account.failed(key)
            raise AuthError("Your current password is wrong.", "wrong_password")
        self._per_account.clear(key)

    def change_password(
        self,
        user_id: int,
        current: str,
        new: str,
        keep_session: str | None = None,
        ip: str | None = None,
    ) -> None:
        """Change a password and sign out every other browser."""
        self.check_password(user_id, current)
        with self.db.session() as session:
            user = session.get(User, user_id)
            self._check_password_rules(new, user.username)
            if self._verify(user.password_hash, new):
                raise AuthError("Choose a password you aren't using now.")
            user.password_hash = self._hasher.hash(new)
            user.must_change_password = False
            session.execute(delete(ApiToken).where(ApiToken.user_id == user_id))
            username = user.username
        self.close_all_sessions(user_id, keep=keep_session)
        self.audit.record(username, "Changed their password", ip=ip)

    def start_two_factor(self, user_id: int) -> tuple[str, str]:
        """Create a secret. Returns it with the link that goes in the QR code."""
        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        with self.db.session() as session:
            user = session.get(User, user_id)
            if user.totp_enabled:
                raise AuthError("Two-factor sign-in is already on.")
            user.totp_secret = self._vault.encrypt(secret.encode()).decode()
            link = (
                f"otpauth://totp/Poseidons%20Trident:{user.username}?secret={secret}"
                "&issuer=Poseidons%20Trident"
            )
        return secret, link

    def finish_two_factor(
        self, user_id: int, code: str, ip: str | None = None
    ) -> list[str]:
        """Turn two-factor sign-in on. Returns recovery codes, shown only once."""
        codes = [base64.b32encode(secrets.token_bytes(10)).decode() for _ in range(8)]
        with self.db.session() as session:
            user = session.get(User, user_id)
            if user.totp_enabled or not user.totp_secret:
                raise AuthError("Start setting up two-factor sign-in again.")
            secret = self._open(user.totp_secret)
            step = totp_step(secret, re.sub(r"\s", "", code))
            if step is None:
                raise AuthError(
                    "That code doesn't match. Check that your phone's clock is right "
                    "and try the newest code.",
                    "bad_code",
                )
            user.totp_enabled, user.totp_last_step = True, step
            user.recovery_codes = [RecoveryCode(code_hash=_hash(c)) for c in codes]
            username = user.username
        self.audit.record(username, "Turned on two-factor sign-in", ip=ip)
        return ["-".join(c[i : i + 4] for i in range(0, 16, 4)) for c in codes]

    def turn_off_two_factor(
        self, user_id: int, actor: str, ip: str | None = None
    ) -> None:
        """Turn two-factor sign-in off."""
        with self.db.session() as session:
            user = session.get(User, user_id)
            user.totp_enabled, user.totp_secret = False, None
            user.recovery_codes = []
            username = user.username
        self.audit.record(actor, f"Turned off two-factor sign-in for {username}", ip=ip)

    # Managing other people's accounts

    def list_users(self) -> list[User]:
        """Return every account by name."""
        with self.db.session() as session:
            return list(session.scalars(select(User).order_by(User.username)))

    def update(
        self,
        user_id: int,
        actor: str,
        role: str | None = None,
        disabled: bool | None = None,
        ip: str | None = None,
    ) -> User:
        """Change a role, or switch an account off or on."""
        if role is not None and role not in ROLES:
            raise AuthError("Choose the role admin or user.")
        with self.db.session() as session:
            user = session.get(User, user_id)
            if user is None:
                raise AuthError("That account doesn't exist any more.")
            loses_admin = user.role == "admin" and (role == "user" or disabled)
            if loses_admin and self._admin_count(session) < 2:
                raise AuthError("Trident needs at least one working admin account.")
            changes = []
            if role is not None and role != user.role:
                user.role = role
                changes.append(f"role is now {role}")
            if disabled is not None and disabled != user.disabled:
                user.disabled = disabled
                changes.append("switched off" if disabled else "switched on")
            username = user.username
        if changes:
            if disabled or role is not None:
                self.close_all_sessions(user_id)
            self.audit.record(
                actor, f"Changed the account {username}", ", ".join(changes), ip
            )
        return user

    @staticmethod
    def temporary_password() -> str:
        """Return a random password without characters that look alike."""
        while True:
            password = "-".join(
                "".join(secrets.choice(READABLE) for _ in range(4)) for _ in range(4)
            )
            if not password_problems(password, ""):
                return password

    def reset_password(self, user_id: int, actor: str, ip: str | None = None) -> str:
        """Give an account a temporary password that must be changed."""
        temporary = self.temporary_password()
        with self.db.session() as session:
            user = session.get(User, user_id)
            if user is None:
                raise AuthError("That account doesn't exist any more.")
            user.password_hash = self._hasher.hash(temporary)
            user.must_change_password = True
            session.execute(delete(ApiToken).where(ApiToken.user_id == user_id))
            username = user.username
        self.close_all_sessions(user_id)
        self.audit.record(actor, f"Reset the password of {username}", ip=ip)
        return temporary

    def remove(self, user_id: int, actor: str, ip: str | None = None) -> None:
        """Delete an account."""
        with self.db.session() as session:
            user = session.get(User, user_id)
            if user is None:
                raise AuthError("That account doesn't exist any more.")
            if (
                user.role == "admin"
                and not user.disabled
                and self._admin_count(session) < 2
            ):
                raise AuthError("Trident needs at least one working admin account.")
            username = user.username
            session.delete(user)
        self.audit.record(actor, f"Deleted the account {username}", ip=ip)

    @staticmethod
    def _admin_count(session) -> int:
        return session.scalar(
            select(func.count(User.id)).where(
                User.role == "admin", User.disabled.is_(False)
            )
        )


def main(argv=None) -> int:
    """Help people who locked themselves out. Needs access to the server."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 2 or arguments[0] not in {"reset-password", "unblock"}:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    action, name = arguments
    settings = Settings.from_env()
    db = Database(settings.database_url)
    audit = AuditLog(db, settings.secret_key)
    if action == "unblock":
        with db.session() as session:
            result = session.execute(
                delete(BlockedAddress).where(BlockedAddress.address == name)
            )
        if not result.rowcount:
            print(f"{name} isn't blocked.", file=sys.stderr)
            return 1
        audit.record("command line", f"Unblocked {name}")
        print(f"Unblocked {name}.")
        return 0
    accounts = Accounts(db, settings, audit)
    with db.session() as session:
        user = session.scalar(select(User).where(User.username == name.lower()))
    if user is None:
        print(f"There is no account named {name}.", file=sys.stderr)
        return 1
    temporary = accounts.reset_password(user.id, "command line")
    accounts.turn_off_two_factor(user.id, "command line")
    print(f"Temporary password for {user.username}: {temporary}")
    print("It must be changed at the next sign-in. Two-factor sign-in is off.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
