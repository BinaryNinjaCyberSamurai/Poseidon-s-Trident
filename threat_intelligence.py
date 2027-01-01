"""Threat intelligence: known-bad addresses, domains, links and files.

Indicators come from public feeds or are added by hand. Lookups happen in
memory, so every connection and request can be checked as it arrives.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import threading
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Iterable
from urllib.parse import urljoin, urlsplit

import requests
from sqlalchemy import delete, func, select

from database import Database, Feed, Indicator, utcnow

logger = logging.getLogger(__name__)

MAX_FEED_BYTES = 20 * 1024 * 1024
MAX_FEED_ITEMS = 250_000
REFRESH_EVERY = timedelta(hours=24)

# Feeds that are free to use without an account.
BUILT_IN_FEEDS = (
    {
        "key": "ipsum",
        "name": "IPsum",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        "credit": "Addresses on three or more public blocklists, updated daily. "
        "Public domain, by Miroslav Stampar.",
    },
    {
        "key": "spamhaus-drop",
        "name": "Spamhaus DROP",
        "url": "https://www.spamhaus.org/drop/drop_v4.json",
        "credit": "Networks run by spammers and criminals. "
        "Free to use, by The Spamhaus Project.",
    },
)

_HASH = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")
_DOMAIN = re.compile(
    r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}"
)


class IntelError(ValueError):
    """A lookup or a feed was refused. Safe to show to people."""


def classify(value: str) -> tuple[str, str]:
    """Work out what an indicator is. Returns its kind and its standard form."""
    text = value.strip().strip("[]").replace("[.]", ".").replace("hxxp", "http")
    if not text or len(text) > 512:
        raise IntelError("Enter an address, network, domain, link or file hash.")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        pass
    else:
        if network.prefixlen == network.max_prefixlen:
            return "ip", str(network.network_address)
        return "network", str(network)
    lowered = text.lower()
    if _HASH.fullmatch(lowered):
        return "hash", lowered
    if re.match(r"https?://", lowered):
        parts = urlsplit(text)
        if parts.hostname:
            path = parts.path or "/"
            query = f"?{parts.query}" if parts.query else ""
            return (
                "url",
                f"{parts.scheme.lower()}://{parts.netloc.lower()}{path}{query}",
            )
    lowered = lowered.rstrip(".")
    if _DOMAIN.fullmatch(lowered):
        return "domain", lowered
    raise IntelError(
        f"{text[:80]!r} isn't an address, network, domain, link or file hash."
    )


def parse_feed(text: str) -> list[tuple[str, str]]:
    """Read a feed: one indicator per line, hosts-file lines or JSON lines."""
    found: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("{"):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            line = str(record.get("cidr") or record.get("ip") or "")
        else:
            line = re.split(r"[#;]", line, maxsplit=1)[0].strip()
            words = line.split()
            if len(words) > 1 and words[0] in {"0.0.0.0", "127.0.0.1"}:
                line = words[1]  # "0.0.0.0 bad.example" in a hosts file
            elif words:
                line = words[0].split(",")[0]
        if not line:
            continue
        try:
            kind, value = classify(line)
        except IntelError:
            continue
        found[value] = kind
        if len(found) >= MAX_FEED_ITEMS:
            break
    return [(value, kind) for value, kind in found.items()]


def check_public_url(url: str) -> None:
    """Refuse links that could be used to reach into a private network."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise IntelError("Feeds must use a link that starts with https://")
    try:
        answers = socket.getaddrinfo(parts.hostname, parts.port or 443)
    except OSError:
        raise IntelError(f"Couldn't find the server {parts.hostname}.") from None
    for answer in answers:
        if not ipaddress.ip_address(answer[4][0].split("%")[0]).is_global:
            raise IntelError(f"{parts.hostname} is on a private network.")


def download(url: str, check=check_public_url) -> str:
    """Fetch a feed, checking every redirect and stopping at the size limit."""
    for _ in range(4):
        check(url)
        response = requests.get(
            url,
            timeout=(10, 30),
            stream=True,
            allow_redirects=False,
            headers={"User-Agent": "PoseidonsTrident/2 (threat feed reader)"},
        )
        with response:
            if response.is_redirect:
                url = urljoin(url, response.headers["Location"])
                continue
            if response.status_code != 200:
                raise IntelError(f"The feed answered with HTTP {response.status_code}.")
            body = bytearray()
            for chunk in response.iter_content(65536):
                body += chunk
                if len(body) > MAX_FEED_BYTES:
                    raise IntelError("The feed is too large.")
            return body.decode("utf-8", errors="replace")
    raise IntelError("The feed redirects too many times.")


@dataclass
class _Index:
    """Indicators arranged so that a lookup takes microseconds."""

    exact: dict[str, set[str]] = field(default_factory=dict)
    networks: dict[tuple[int, int], dict[int, set[str]]] = field(default_factory=dict)

    def add(self, value: str, kind: str, source: str) -> None:
        if kind != "network":
            self.exact.setdefault(value, set()).add(source)
            return
        network = ipaddress.ip_network(value)
        bucket = self.networks.setdefault((network.version, network.prefixlen), {})
        bucket.setdefault(int(network.network_address), set()).add(source)

    def find(self, value: str, kind: str) -> dict[str, set[str]]:
        hits = {}
        if value in self.exact:
            hits[value] = self.exact[value]
        if kind == "ip":
            address = ipaddress.ip_address(value)
            size = address.max_prefixlen
            for (version, prefix), bucket in self.networks.items():
                if version != address.version:
                    continue
                start = int(address) >> (size - prefix) << (size - prefix)
                if start in bucket:
                    hits[str(ipaddress.ip_network((start, prefix)))] = bucket[start]
        if kind == "domain":
            labels = value.split(".")
            for position in range(1, len(labels) - 1):
                parent = ".".join(labels[position:])
                if parent in self.exact:
                    hits[parent] = self.exact[parent]
        return hits


class ThreatIntelligence:
    """Stores indicators and answers "is this known to be bad?"."""

    def __init__(self, db: Database | None = None):
        self.db = db
        self._lock = threading.RLock()
        self._index = _Index()
        self._manual: set[str] = set()
        if db:
            self._add_built_in_feeds()
            self.reload()

    def _add_built_in_feeds(self) -> None:
        with self.db.session() as session:
            for feed in BUILT_IN_FEEDS:
                row = session.get(Feed, feed["key"])
                if row is None:
                    session.add(Feed(**feed))
                else:
                    row.name, row.url, row.credit = (
                        feed["name"],
                        feed["url"],
                        feed["credit"],
                    )

    def reload(self) -> None:
        """Rebuild the in-memory index from the database."""
        index = _Index()
        with self.db.session() as session:
            rows = session.execute(
                select(Indicator.value, Indicator.kind, Indicator.source)
            )
            for value, kind, source in rows:
                index.add(value, kind, source)
        with self._lock:
            self._index = index

    def update(self, feed: Iterable[str]) -> int:
        """Add indicators by hand. Returns how many were understood."""
        added = 0
        for item in feed:
            try:
                self.add(item)
            except IntelError as error:
                logger.warning("Skipped an indicator: %s", error)
            else:
                added += 1
        return added

    def add(self, value: str, note: str = "") -> tuple[str, str]:
        """Add one indicator by hand. Returns its kind and standard form."""
        kind, value = classify(value)
        if self.db:
            with self.db.session() as session:
                row = session.scalar(
                    select(Indicator).where(
                        Indicator.value == value, Indicator.source == "manual"
                    )
                )
                if row is None:
                    row = Indicator(value=value, kind=kind, source="manual")
                    session.add(row)
                row.note = note
        with self._lock:
            self._manual.add(value)
            self._index.add(value, kind, "manual")
        return kind, value

    def remove(self, indicator_id: int) -> str:
        """Remove an indicator that was added by hand."""
        with self.db.session() as session:
            row = session.get(Indicator, indicator_id)
            if row is None or row.source != "manual":
                raise IntelError("That indicator doesn't exist any more.")
            value = row.value
            session.delete(row)
        self.reload()
        return value

    def get_threat_indicators(self) -> set[str]:
        """Return the indicators that were added by hand in this process."""
        return set(self._manual)

    def match(self, value: str) -> list[dict]:
        """Return every indicator that covers ``value``."""
        kind, value = classify(value)
        with self._lock:
            hits = dict(self._index.find(value, kind))
            if kind == "url":
                host = urlsplit(value).hostname or ""
                try:
                    host_kind, host = classify(host)
                except IntelError:
                    host_kind = ""
                if host_kind in {"ip", "domain"}:
                    hits.update(self._index.find(host, host_kind))
        names = self._feed_names()
        return [
            {
                "indicator": indicator,
                "sources": sorted(names.get(source, source) for source in sources),
            }
            for indicator, sources in hits.items()
        ]

    def is_known_bad(self, address: str) -> bool:
        """Fast check for one IP address."""
        try:
            kind, value = classify(address)
        except IntelError:
            return False
        with self._lock:
            return bool(self._index.find(value, kind))

    def _feed_names(self) -> dict[str, str]:
        names = {"manual": "Added by hand"}
        if self.db:
            with self.db.session() as session:
                names |= dict(session.execute(select(Feed.key, Feed.name)).all())
        return names

    def refresh_feed(self, key: str, fetch=download) -> int:
        """Download one feed and replace what it provided before."""
        with self.db.session() as session:
            feed = session.get(Feed, key)
            if feed is None:
                raise IntelError("That feed doesn't exist.")
            url = feed.url
        try:
            items = parse_feed(fetch(url))
            if not items:
                raise IntelError("The feed was empty, so the old entries were kept.")
        except (IntelError, requests.RequestException, OSError) as error:
            message = (
                str(error)
                if isinstance(error, IntelError)
                else "Couldn't reach the feed. Check this machine's internet access."
            )
            logger.warning("Feed %s failed: %s", key, error)
            with self.db.session() as session:
                session.get(Feed, key).last_error = message[:255]
            raise IntelError(message) from None
        now = utcnow()
        with self.db.session() as session:
            session.execute(delete(Indicator).where(Indicator.source == key))
            rows = [
                {"value": value, "kind": kind, "source": key, "created_at": now}
                for value, kind in items
            ]
            session.bulk_insert_mappings(Indicator, rows)
            feed = session.get(Feed, key)
            feed.indicator_count, feed.refreshed_at = len(items), now
            feed.last_error, feed.enabled = None, True
        self.reload()
        return len(items)

    def turn_off_feed(self, key: str) -> None:
        """Stop using a feed and forget what it provided."""
        with self.db.session() as session:
            feed = session.get(Feed, key)
            if feed is None:
                raise IntelError("That feed doesn't exist.")
            session.execute(delete(Indicator).where(Indicator.source == key))
            feed.enabled, feed.indicator_count, feed.last_error = False, 0, None
        self.reload()

    def refresh_due(self) -> None:
        """Refresh every feed that is switched on and older than a day."""
        cutoff = utcnow() - REFRESH_EVERY
        with self.db.session() as session:
            due = session.scalars(
                select(Feed.key).where(
                    Feed.enabled,
                    (Feed.refreshed_at.is_(None)) | (Feed.refreshed_at < cutoff),
                )
            ).all()
        for key in due:
            try:
                self.refresh_feed(key)
            except IntelError:
                continue

    def count(self) -> int:
        """Return how many indicators are loaded."""
        with self.db.session() as session:
            return session.scalar(select(func.count(Indicator.id))) or 0


if __name__ == "__main__":
    intel = ThreatIntelligence()
    intel.update(["203.0.113.0/24", "malicious-domain.example"])
    for sample in ("203.0.113.50", "cdn.malicious-domain.example", "192.0.2.1"):
        print(f"{sample}: {'known bad' if intel.match(sample) else 'not listed'}")
