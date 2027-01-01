"""Rule-based intrusion detection.

The engine turns web requests, sign-ins, connections and log lines into
events and checks each one against the rules in ``ids_config.yaml``.

Command line::

    python ids.py --config ids_config.yaml                 # follow the watched logs
    python ids.py --check access.log                       # check one file, then stop
    sudo python ids.py --interface eth0                    # watch live traffic
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import re
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import unquote_plus

import yaml

logger = logging.getLogger(__name__)

SEVERITIES = ("low", "medium", "high", "critical")
SOURCES = ("http", "auth", "network", "host", "log")
MAX_TEXT = 4096
MAX_TRACKED = 20_000


class RuleError(ValueError):
    """A rule file has a mistake. The message names the rule."""


@dataclass
class Event:
    """Something that happened and may be an attack."""

    source: str
    text: str = ""
    src_ip: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)
    at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class Alert:
    """A rule that fired."""

    rule_id: str
    title: str
    severity: str
    source: str
    at: datetime
    src_ip: str | None
    detail: str
    technique: str | None = None
    advice: str = ""


def _readable_seconds(seconds: int) -> str:
    if seconds >= 120 and seconds % 60 == 0:
        return f"{seconds // 60} minutes"
    return "a minute" if seconds == 60 else f"{seconds} seconds"


def _seconds(rule_id: str, settings: dict) -> timedelta:
    seconds = settings.get("seconds")
    if not isinstance(seconds, int) or not 1 <= seconds <= 86400:
        raise RuleError(f"{rule_id}: seconds must be between 1 and 86400.")
    return timedelta(seconds=seconds)


class Rule:
    """One detection rule from the configuration file."""

    def __init__(self, settings: dict):
        self.id = str(settings.get("id", "")).strip()
        if not self.id:
            raise RuleError("A rule has no id.")
        self.name = str(settings.get("name", self.id))
        self.severity = settings.get("severity", "medium")
        if self.severity not in SEVERITIES:
            raise RuleError(f"{self.id}: severity must be one of {SEVERITIES}.")
        self.sources = tuple(settings.get("sources") or SOURCES)
        if unknown := set(self.sources) - set(SOURCES):
            raise RuleError(f"{self.id}: unknown source {sorted(unknown)[0]!r}.")
        self.technique = settings.get("technique")
        self.advice = " ".join(str(settings.get("advice", "")).split())
        self.match = settings.get("match") or {}
        self.threshold = settings.get("threshold")
        self.after = settings.get("after")
        self.enabled = bool(settings.get("enabled", True))

        # A folded YAML block joins lines with spaces; "|" starts a new choice.
        pattern = settings.get("pattern")
        try:
            self.pattern = (
                re.compile(re.sub(r"\s+\|(?=\S)", "|", pattern.strip()))
                if pattern
                else None
            )
        except re.error as error:
            raise RuleError(f"{self.id}: the pattern is broken: {error}.") from None
        if not (self.pattern or self.match):
            raise RuleError(f"{self.id}: needs a pattern or a match.")
        if self.threshold:
            self.window = _seconds(self.id, self.threshold)
            if not isinstance(self.threshold.get("count"), int):
                raise RuleError(f"{self.id}: threshold needs a count.")
        if self.after:
            self.after_window = _seconds(self.id, self.after)

    def matches(self, traffic: str | Event) -> bool:
        """Return True when one event fits, before counting repeats."""
        event = traffic if isinstance(traffic, Event) else Event("log", str(traffic))
        if event.source not in self.sources:
            return False
        if any(event.fields.get(key) != value for key, value in self.match.items()):
            return False
        return self.pattern is None or bool(self._search(event.text))

    def _search(self, text: str) -> re.Match | None:
        text = text[:MAX_TEXT]
        # Attackers hide payloads behind URL encoding, sometimes twice.
        decoded = unquote_plus(text)
        for version in (text, decoded, unquote_plus(decoded)):
            if found := self.pattern.search(version):
                return found
        return None

    def evidence(self, event: Event) -> str:
        """Quote the part of the event that set the rule off."""
        text = " ".join(event.text.split())
        return text if len(text) <= 300 else f"{text[:297]}..."

    def condition(self) -> str:
        """Say in plain words how often something has to happen."""
        if self.threshold:
            what = {
                "failure": "failed sign-ins",
                "connection_attempt": "connection attempts",
            }.get(self.match.get("outcome") or self.match.get("kind"), "times")
            if distinct := self.threshold.get("distinct"):
                subject = {"dst_port": "ports", "user": "accounts"}.get(
                    distinct, distinct
                )
                what = f"{what} on different {subject}"
            return (
                f"{self.threshold['count']} {what} from one address within "
                f"{_readable_seconds(self.threshold['seconds'])}"
            )
        if self.after:
            return (
                f"Within {_readable_seconds(self.after['seconds'])} after "
                f"{self.after['rule']}"
            )
        return ""

    def as_dict(self) -> dict:
        """Describe the rule for the dashboard."""
        return {
            "id": self.id,
            "name": self.name,
            "severity": self.severity,
            "sources": list(self.sources),
            "technique": self.technique,
            "advice": self.advice,
            "condition": self.condition(),
            "enabled": self.enabled,
        }


class IDS:
    """Checks events against rules and remembers enough to count repeats."""

    def __init__(self, rules: Iterable[Any] = ()):
        self.rules: list[Any] = list(rules)
        self._history: dict[tuple, deque] = defaultdict(deque)
        self._fired: dict[tuple, datetime] = {}

    @classmethod
    def from_config(cls, path: str | Path) -> "IDS":
        """Load rules from a YAML file."""
        return cls(load_rules(path))

    def add_rule(self, rule) -> None:
        """Add a rule: any object with a ``matches(traffic)`` method."""
        self.rules.append(rule)

    def detect(self, traffic: str) -> bool:
        """Return True when any rule matches a piece of text."""
        return any(
            rule.matches(traffic)
            for rule in self.rules
            if getattr(rule, "enabled", True)
        )

    def inspect(self, event: Event) -> list[Alert]:
        """Return an alert for every rule that this event sets off."""
        alerts = []
        for rule in self.rules:
            if not rule.enabled or not rule.matches(event):
                continue
            detail = rule.evidence(event)
            key = (rule.id, event.src_ip)
            if rule.threshold:
                count = self._count(rule, event)
                if count < rule.threshold["count"]:
                    continue
                # Start again, so one burst gives one alert, not hundreds.
                self._history.pop(key, None)
                detail = f"{rule.condition()}. The last one: {detail}"
            if rule.after:
                earlier = self._fired.get((rule.after["rule"], event.src_ip))
                if not earlier or event.at - earlier > rule.after_window:
                    continue
            self._fired[key] = event.at
            alerts.append(
                Alert(
                    rule.id,
                    rule.name,
                    rule.severity,
                    event.source,
                    event.at,
                    event.src_ip,
                    detail,
                    rule.technique,
                    rule.advice,
                )
            )
        self._forget_old()
        return alerts

    def _count(self, rule: Rule, event: Event) -> int:
        history = self._history[(rule.id, event.src_ip)]
        history.append((event.at, event.fields.get(rule.threshold.get("distinct"))))
        while history and event.at - history[0][0] > rule.window:
            history.popleft()
        if rule.threshold.get("distinct"):
            return len({value for _, value in history if value is not None})
        return len(history)

    def _forget_old(self) -> None:
        """Keep memory bounded when attackers use many addresses."""
        for store in (self._history, self._fired):
            while len(store) > MAX_TRACKED:
                del store[next(iter(store))]


def load_rules(path: str | Path) -> list[Rule]:
    """Read and check the rules in a YAML file."""
    try:
        config = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        raise RuleError(f"Can't find the rules file {path}.") from None
    except yaml.YAMLError as error:
        raise RuleError(f"{path} isn't valid YAML: {error}") from None
    rules = [Rule(settings) for settings in config.get("rules") or []]
    ids = [rule.id for rule in rules]
    if duplicates := {rule_id for rule_id in ids if ids.count(rule_id) > 1}:
        raise RuleError(f"Two rules share the id {sorted(duplicates)[0]}.")
    return rules


def load_watch_list(path: str | Path) -> list[Path]:
    """Read which log files to follow."""
    config = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return [Path(item) for item in config.get("watch") or []]


# --- Reading log files -------------------------------------------------------

_ACCESS_LOG = re.compile(
    r'^(?P<ip>[0-9A-Fa-f:.]{3,45}) \S+ \S+ \[(?P<at>[^\]]{20,30})\] "(?P<request>.*?)" '
    r'(?P<status>\d{3}) \S+(?: ".*?" "(?P<agent>.*?)")?'
)
_SYSLOG_TIME = re.compile(
    r"^(?:(?P<iso>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
    r"|(?P<bsd>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d))"
)
_SSH_RESULT = re.compile(
    r"(?P<result>Failed|Accepted) (?:password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S{0,64}) from (?P<ip>[0-9A-Fa-f:.]{3,45}) port"
)
_ANY_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _parse_time(line: str, now: datetime) -> datetime:
    """Read the time at the start of a syslog line. Lines without one use now."""
    found = _SYSLOG_TIME.match(line)
    if not found:
        return now
    if found["iso"]:
        text = found["iso"].replace(",", ".").replace("Z", "+00:00")
        at = datetime.fromisoformat(text)
        return at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    # Classic syslog leaves out the year, so choose the latest one that isn't
    # in the future. Naming the year also keeps 29 February parseable.
    for year in range(now.year, now.year - 5, -1):
        try:
            at = datetime.strptime(f"{year} {found['bsd']}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        at = at.astimezone(timezone.utc)  # Syslog uses the machine's local time.
        if at <= now + timedelta(days=1):
            return at
    return now


def _valid_ip(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


def parse_log_line(line: str, now: datetime | None = None) -> Event | None:
    """Turn one line of a web server, SSH or plain log into an event."""
    line = line.strip()[:MAX_TEXT]
    if not line:
        return None
    now = now or datetime.now(timezone.utc)
    if found := _ACCESS_LOG.match(line):
        try:
            at = datetime.strptime(found["at"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            at = now
        text = f"{found['request']} {found['agent'] or ''}".strip()
        fields = {"status": int(found["status"])}
        return Event("http", text, _valid_ip(found["ip"]), fields, at)
    at = _parse_time(line, now)
    if found := _SSH_RESULT.search(line):
        outcome = "failure" if found["result"] == "Failed" else "success"
        fields = {"outcome": outcome, "user": found["user"], "service": "ssh"}
        return Event("auth", line, _valid_ip(found["ip"]), fields, at)
    address = _ANY_IP.search(line)
    return Event("log", line, _valid_ip(address.group()) if address else None, {}, at)


def check_log(lines: Iterable[str], rules: list[Rule]) -> dict:
    """Run a whole log through the rules, using the times in the log itself."""
    engine, alerts, total, recognised = IDS(rules), [], 0, 0
    now = datetime.now(timezone.utc)
    for line in lines:
        event = parse_log_line(line, now)
        if event is None:
            continue
        total += 1
        recognised += event.source != "log"
        alerts += engine.inspect(event)
    return {"lines": total, "recognised": recognised, "alerts": alerts}


class LogFollower:
    """Reads lines as they are added to a file, also after it is rotated."""

    def __init__(self, path: str | Path, from_start: bool = False):
        self.path = Path(path)
        self._inode: int | None = None
        self._position = 0
        self._partial = ""
        self.error: str | None = None
        if not from_start:
            try:
                stat = self.path.stat()
                self._inode, self._position = stat.st_ino, stat.st_size
            except OSError:
                pass

    def new_lines(self, limit: int = 5000) -> list[str]:
        """Return the complete lines added since the last call."""
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as file:
                stat = self.path.stat()
                if stat.st_ino != self._inode or stat.st_size < self._position:
                    self._inode, self._position, self._partial = stat.st_ino, 0, ""
                file.seek(self._position)
                chunk = file.read(limit * 400)
                self._position = file.tell()
        except OSError as error:
            self.error = f"Can't read {self.path}: {error.strerror}"
            return []
        self.error = None
        lines = (self._partial + chunk).split("\n")
        self._partial = lines.pop()[:MAX_TEXT]
        return lines


# --- Live traffic ------------------------------------------------------------


def packet_event(packet) -> Event | None:
    """Turn a captured packet into an event when it opens a TCP connection."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.inet6 import IPv6

    layer = IP if IP in packet else IPv6 if IPv6 in packet else None
    if layer is None or TCP not in packet:
        return None
    if int(packet[TCP].flags) & 0x12 != 0x02:  # SYN without ACK
        return None
    source, target, port = packet[layer].src, packet[layer].dst, packet[TCP].dport
    return Event(
        "network",
        f"{source} opened a connection to {target} port {port}",
        source,
        {"kind": "connection_attempt", "dst_ip": target, "dst_port": int(port)},
    )


def watch_interface(
    interface: str | None, handle: Callable[[Event], None], stop: Callable[[], bool]
) -> None:
    """Capture traffic until ``stop`` returns True. Needs administrator rights."""
    from scapy.sendrecv import sniff

    def on_packet(packet) -> None:
        if event := packet_event(packet):
            handle(event)

    while not stop():
        sniff(
            iface=interface,
            filter="tcp",
            store=False,
            prn=on_packet,
            timeout=2,
        )


def _follow(paths: list[Path]) -> Iterator[Event]:
    followers = [LogFollower(path) for path in paths]
    while True:
        for follower in followers:
            for line in follower.new_lines():
                if event := parse_log_line(line):
                    yield event
        time.sleep(1)


def _print_alert(alert: Alert, as_json: bool) -> None:
    if as_json:
        record = alert.__dict__ | {"at": alert.at.isoformat()}
        print(json.dumps(record), flush=True)
    else:
        print(
            f"{alert.at:%Y-%m-%d %H:%M:%S} {alert.severity.upper():8} "
            f"{alert.rule_id} {alert.title} from {alert.src_ip or 'this machine'}: "
            f"{alert.detail}",
            flush=True,
        )


def main(argv=None) -> int:
    """Run the command line tool."""
    parser = argparse.ArgumentParser(description="Rule-based intrusion detection.")
    parser.add_argument("--config", default="ids_config.yaml", help="rules file")
    parser.add_argument("--check", type=Path, help="check one log file, then stop")
    parser.add_argument("--interface", help="watch live traffic on this interface")
    parser.add_argument("--json", action="store_true", help="print one JSON per line")
    args = parser.parse_args(argv)
    try:
        rules = load_rules(args.config)
        if args.check:
            with open(args.check, encoding="utf-8", errors="replace") as file:
                report = check_log(file, rules)
            for alert in report["alerts"]:
                _print_alert(alert, args.json)
            print(
                f"Checked {report['lines']} lines, {len(report['alerts'])} alerts.",
                file=sys.stderr,
            )
            return 1 if report["alerts"] else 0

        engine = IDS(rules)

        def handle(event: Event) -> None:
            for alert in engine.inspect(event):
                _print_alert(alert, args.json)

        if args.interface:
            print(f"Watching {args.interface}. Press Ctrl+C to stop.", file=sys.stderr)
            watch_interface(args.interface, handle, lambda: False)
        paths = load_watch_list(args.config)
        if not paths:
            print(
                f"Nothing to watch. Add log files under 'watch:' in {args.config}, "
                "or use --check or --interface.",
                file=sys.stderr,
            )
            return 2
        names = ", ".join(str(path) for path in paths)
        print(f"Watching {names}. Press Ctrl+C to stop.", file=sys.stderr)
        for event in _follow(paths):
            handle(event)
    except (RuleError, OSError) as error:
        print(error, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
