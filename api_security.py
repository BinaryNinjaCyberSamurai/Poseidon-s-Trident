"""API access for scripts: signed JWT bearer tokens that can be revoked."""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

import jwt
from sqlalchemy import select

from database import ApiToken, Database, User, utcnow

ISSUER = "poseidons-trident"
AUDIENCE = "trident-api"
SCOPES = {
    "full": "Everything your account can do",
    "events": "Only send events and logs",
}


class TokenError(ValueError):
    """A token is missing, wrong, expired or revoked. Safe to show to people."""


class APISecurity:
    """Issues and checks API tokens."""

    def __init__(self, db: Database, secret_key: str):
        self.db = db
        # A separate key, so a token can never be mistaken for anything else.
        self._key = hashlib.sha256(b"trident api:" + secret_key.encode()).digest()

    def issue(
        self, user_id: int, name: str, scope: str = "full", days: float = 30
    ) -> str:
        """Create a token. It is shown once; only its id is stored."""
        name = name.strip()[:80]
        if not name:
            raise TokenError("Give the token a name, so you know what uses it.")
        if scope not in SCOPES:
            raise TokenError("Choose what the token may do: full or events.")
        if not 0 < days <= 365:
            raise TokenError("Tokens can last up to 365 days.")
        now = utcnow()
        expires, token_id = now + timedelta(days=days), secrets.token_hex(16)
        with self.db.session() as session:
            session.add(
                ApiToken(
                    jti=token_id,
                    user_id=user_id,
                    name=name,
                    scope=scope,
                    expires_at=expires,
                )
            )
        return jwt.encode(
            {
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": str(user_id),
                "jti": token_id,
                "scope": scope,
                "iat": now,
                "exp": expires,
            },
            self._key,
            algorithm="HS256",
        )

    def verify(self, token: str) -> tuple[User, str]:
        """Return the account and the scope a token stands for."""
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=["HS256"],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "sub", "jti", "aud", "iss"]},
            )
        except jwt.ExpiredSignatureError:
            raise TokenError("This API token has expired.") from None
        except jwt.InvalidTokenError:
            raise TokenError("This API token isn't valid.") from None
        with self.db.session() as session:
            row = session.scalar(
                select(ApiToken).where(ApiToken.jti == str(claims["jti"]))
            )
            if row is None or str(row.user_id) != claims["sub"] or row.user.disabled:
                raise TokenError("This API token was revoked.")
            now = utcnow()
            if not row.last_used_at or now - row.last_used_at > timedelta(minutes=1):
                row.last_used_at = now
            return row.user, row.scope

    def list_tokens(self, user_id: int) -> list[ApiToken]:
        """Return the tokens of one account, newest first."""
        with self.db.session() as session:
            return list(
                session.scalars(
                    select(ApiToken)
                    .where(ApiToken.user_id == user_id)
                    .order_by(ApiToken.id.desc())
                )
            )

    def revoke(self, user_id: int, token_id: int) -> str:
        """Make a token stop working. Returns its name."""
        with self.db.session() as session:
            row = session.get(ApiToken, token_id)
            if row is None or row.user_id != user_id:
                raise TokenError("That token doesn't exist any more.")
            session.delete(row)
            return row.name
