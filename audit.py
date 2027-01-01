"""The activity log: who did what, in a form that shows tampering.

Each entry is signed together with the signature of the entry before it, using
a key that isn't in the database. Changing, adding or removing an entry breaks
every signature after it. Cutting entries off the end is the one change that
can't be seen from the log alone, so export it regularly.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import threading
import time

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from database import AuditEntry, Database, utcnow

_FIRST = "0" * 64
_ATTEMPTS = 50


class AuditLog:
    """Writes and verifies the activity log."""

    def __init__(self, db: Database, secret_key: str):
        self.db = db
        self._key = hashlib.sha256(b"trident audit log:" + secret_key.encode()).digest()
        self._lock = threading.Lock()

    def _sign(self, entry: AuditEntry) -> str:
        content = json.dumps(
            [
                entry.previous_hash,
                entry.at.replace(microsecond=0).isoformat(),
                entry.actor,
                entry.action,
                entry.detail,
                entry.ip,
            ],
            ensure_ascii=False,
        )
        return hmac.new(self._key, content.encode(), hashlib.sha256).hexdigest()

    def record(
        self, actor: str, action: str, detail: str = "", ip: str | None = None
    ) -> None:
        """Add an entry."""
        for attempt in range(1, _ATTEMPTS + 1):
            try:
                return self._add(actor, action, detail, ip)
            except IntegrityError:
                # Another program was faster. Follow its entry instead.
                if attempt == _ATTEMPTS:
                    raise
                time.sleep(random.uniform(0, 0.01))

    def _add(self, actor: str, action: str, detail: str, ip: str | None) -> None:
        with self._lock, self.db.session() as session:
            last = session.scalar(
                select(AuditEntry.entry_hash).order_by(AuditEntry.id.desc()).limit(1)
            )
            entry = AuditEntry(
                at=utcnow().replace(microsecond=0),
                actor=actor[:64],
                action=action[:160],
                detail=detail[:2000],
                ip=ip,
                previous_hash=last or _FIRST,
            )
            entry.entry_hash = self._sign(entry)
            session.add(entry)

    def verify(self) -> dict:
        """Check every signature. Names the first entry that doesn't add up."""
        previous, count = _FIRST, 0
        with self.db.session() as session:
            rows = session.scalars(
                select(AuditEntry)
                .order_by(AuditEntry.id)
                .execution_options(yield_per=500)
            )
            for entry in rows:
                count += 1
                if entry.previous_hash != previous or not hmac.compare_digest(
                    entry.entry_hash, self._sign(entry)
                ):
                    return {"intact": False, "checked": count, "broken_at": entry.id}
                previous = entry.entry_hash
        return {"intact": True, "checked": count, "broken_at": None}
