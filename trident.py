"""The engine behind the web dashboard, the API and the desktop app.

It owns one instance of every part and passes events along the three prongs:
detect (rules, machine learning, threat intelligence), protect (firewall,
blocked addresses) and respond (incidents, email).
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

from sqlalchemy import delete, func, select, update

from api_security import APISecurity
from audit import AuditLog
from auth import Accounts
from config_manager import Settings
from database import (
    BlockedAddress,
    Database,
    Feed,
    Finding,
    FirewallRule,
    Incident,
    LoginSession,
    Scan,
    SecurityEvent,
    User,
    utcnow,
)
from firewall import (
    Enforcer,
    Firewall,
    FirewallError,
    format_rule,
    nftables_ruleset,
    normalise_network,
    parse_rule,
)
from ids import IDS, Alert, Event, LogFollower, load_watch_list, parse_log_line
from incident_response import IncidentResponse
from monitor import HostMonitor, default_gateway, own_addresses
from notifications import CloudWatchShipper, Notifier
from threat_detection import (
    ADVICE,
    TECHNIQUE,
    DetectionError,
    ThreatDetector,
    Verdict,
    build_windows,
    capture_live,
    read_capture,
)
from threat_intelligence import ThreatIntelligence
from vulnerability_assessment import (
    DependencyChecker,
    PortScanner,
    ScanError,
    read_packages,
    resolve_target,
)

logger = logging.getLogger(__name__)

KEEP_EVENTS = timedelta(days=90)
SEVERITY_COUNT_START = {"low": 0, "medium": 0, "high": 0, "critical": 0}


class Trident:
    """One running installation."""

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings.from_env()
        self.db = Database(self.settings.database_url)
        self.audit = AuditLog(self.db, self.settings.secret_key)
        self.accounts = Accounts(
            self.db, self.settings, self.audit, self._on_sign_in_attempt
        )
        self.api = APISecurity(self.db, self.settings.secret_key)
        self.notifier = Notifier(self.settings)
        self.intel = ThreatIntelligence(self.db)
        self.ids = IDS.from_config(self.settings.ids_config)
        self.detector = ThreatDetector(self.settings.training_data)
        self.firewall = Firewall()
        self.enforcer = Enforcer(self.settings.firewall_backend)
        self.incidents = IncidentResponse(
            self.db, self.notifier, self.block, self.why_protected
        )
        self.monitor = HostMonitor(
            self.report, self.intel.is_known_bad, own_port=self.settings.port
        )
        self.cloudwatch = (
            CloudWatchShipper(
                self.settings.cloudwatch_log_group, self.settings.aws_region
            )
            if self.settings.cloudwatch_log_group
            else None
        )
        self._scans = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scan")
        self._stop = threading.Event()
        self._ids_lock = threading.Lock()
        self._own = own_addresses() | {default_gateway() or "127.0.0.1"}
        self.followers = [
            LogFollower(path) for path in load_watch_list(self.settings.ids_config)
        ]
        self._apply_disabled_rules()
        self.reload_firewall()
        with self.db.session() as session:
            session.execute(
                update(Scan)
                .where(Scan.status == "running")
                .values(status="failed", error="Trident stopped during this scan.")
            )

    # --- Detect --------------------------------------------------------------

    def report(self, event: Event) -> list[Alert]:
        """Check one event and act on whatever it sets off."""
        if event.src_ip and "known_bad" not in event.fields:
            event.fields["known_bad"] = self.intel.is_known_bad(event.src_ip)
        with self._ids_lock:
            alerts = self.ids.inspect(event)
        for alert in alerts:
            self.raise_alert(alert)
        return alerts

    def raise_alert(self, alert: Alert) -> int | None:
        """Store an alert, respond to it and copy it to CloudWatch."""
        incident_id = self.incidents.handle(alert)
        if self.cloudwatch:
            self.cloudwatch.send(alert.__dict__ | {"incident": incident_id})
        return incident_id

    def _on_sign_in_attempt(self, username: str, success: bool, ip: str | None) -> None:
        outcome = "success" if success else "failure"
        self.report(
            Event(
                "auth",
                f"{'Successful' if success else 'Failed'} sign-in to Trident as "
                f"{username}",
                ip,
                {"outcome": outcome, "user": username, "service": "trident"},
            )
        )

    def _apply_disabled_rules(self) -> None:
        disabled = set(self.db.get_setting("detection").get("disabled_rules", []))
        for rule in self.ids.rules:
            rule.enabled = rule.id not in disabled

    def set_rule_enabled(self, rule_id: str, enabled: bool, actor: str, ip=None) -> str:
        """Switch a detection rule on or off. Returns its name."""
        rule = next((item for item in self.ids.rules if item.id == rule_id), None)
        if rule is None:
            raise ValueError("That rule doesn't exist.")
        disabled = set(self.db.get_setting("detection").get("disabled_rules", []))
        disabled = disabled - {rule_id} if enabled else disabled | {rule_id}
        self.db.put_setting("detection", {"disabled_rules": sorted(disabled)})
        self._apply_disabled_rules()
        state = "on" if enabled else "off"
        self.audit.record(actor, f"Switched {state} the rule {rule.name}", rule_id, ip)
        return rule.name

    def check_capture(self, path: Path) -> list[Verdict]:
        """Judge the traffic in a capture file."""
        return self.detector.predict(build_windows(read_capture(path)))

    def record_traffic(
        self, seconds: int, interface: str | None = None
    ) -> list[Verdict]:
        """Record this machine's own traffic, judge it and act on threats."""
        verdicts = self.detector.predict(capture_live(interface, seconds))
        for verdict in verdicts:
            if verdict.threat:
                self.raise_alert(
                    Alert(
                        f"ML-{verdict.label.replace(' ', '-')}",
                        f"{verdict.label.capitalize()} in network traffic",
                        verdict.severity,
                        "network",
                        verdict.start,
                        verdict.source,
                        " ".join(verdict.reasons),
                        TECHNIQUE[verdict.label],
                        ADVICE[verdict.label],
                    )
                )
        return verdicts

    # --- Vulnerability scans -------------------------------------------------

    def start_port_scan(self, target: str, actor: str, ip=None) -> int:
        """Scan one machine in the background. Returns the scan's number."""
        address = resolve_target(target, self.settings.scan_allowed_targets)
        scanner = PortScanner()
        return self._start_scan(
            "ports", target.strip(), scanner.engine, actor, ip,
            lambda: (scanner.run(address), ""),
        )  # fmt: skip

    def start_package_scan(self, files: list[tuple[str, str]], actor: str, ip=None):
        """Check dependency files in the background. Returns the scan's number."""
        packages, skipped = [], 0
        for name, text in files:
            found, unread = read_packages(name, text)
            packages += found
            skipped += unread
        checker = DependencyChecker()
        note = f"{len(packages)} packages checked"
        if skipped:
            note += f", {skipped} skipped because they have no exact version"
        return self._start_scan(
            "packages", ", ".join(name for name, _ in files)[:255], checker.engine,
            actor, ip, lambda: (checker.check(packages), note),
        )  # fmt: skip

    def _start_scan(self, kind, target, engine, actor, ip, work) -> int:
        with self.db.session() as session:
            scan = Scan(kind=kind, target=target, engine=engine, started_by=actor)
            session.add(scan)
            session.flush()
            scan_id = scan.id
        self.audit.record(actor, f"Started a scan of {target}", engine, ip)
        self._scans.submit(self._run_scan, scan_id, work)
        return scan_id

    def _run_scan(self, scan_id: int, work) -> None:
        findings, note, error = [], "", None
        try:
            findings, note = work()
        except ScanError as problem:
            error = str(problem)
        except Exception:
            logger.exception("Scan %d failed", scan_id)
            error = "The scan stopped with an error. The server log has details."
        with self.db.session() as session:
            scan = session.get(Scan, scan_id)
            scan.status = "failed" if error else "done"
            scan.error, scan.summary, scan.finished_at = error, note, utcnow()
            scan.findings = [Finding(**item.__dict__) for item in findings]

    # --- Protect -------------------------------------------------------------

    def reload_firewall(self) -> None:
        """Read rules and blocked addresses, and enforce them when that is on."""
        now = utcnow()
        firewall = Firewall()
        with self.db.session() as session:
            session.execute(
                delete(BlockedAddress).where(BlockedAddress.expires_at < now)
            )
            for row in session.scalars(select(FirewallRule)):
                firewall.add_rule(
                    format_rule(
                        {
                            "action": row.action,
                            "protocol": row.protocol,
                            "port": row.port,
                            "source": row.source,
                        }
                    )
                )
            firewall.blocked = list(session.scalars(select(BlockedAddress.address)))
            self._firewall_seen = self._firewall_version(session)
        self.firewall = firewall
        try:
            self.enforcer.update(self.ruleset())
        except FirewallError as error:
            logger.error("The firewall wasn't updated: %s", error)

    @staticmethod
    def _firewall_version(session) -> list:
        """Return something else after a rule or block was added or removed."""
        return [
            tuple(session.execute(select(func.count(row.id), func.max(row.id))).one())
            for row in (FirewallRule, BlockedAddress)
        ]

    def notice_changes(self) -> None:
        """Pick up what ``python auth.py unblock`` or the desktop app changed."""
        with self.db.session() as session:
            changed = self._firewall_version(session) != self._firewall_seen
        if changed:
            self.reload_firewall()

    def ruleset(self) -> str:
        """Return the rules in nftables form."""
        return nftables_ruleset(self.firewall, keep_open=[self.settings.port])

    def add_firewall_rule(self, rule: str, note: str, actor: str, ip=None) -> str:
        """Save a rule. It replaces a rule for the same traffic."""
        parts = parse_rule(rule)
        with self.db.session() as session:
            row = session.scalar(
                select(FirewallRule).where(
                    FirewallRule.protocol == parts["protocol"],
                    FirewallRule.port == parts["port"],
                    FirewallRule.source == parts["source"],
                )
            ) or FirewallRule(**parts)
            row.action, row.note, row.created_by = (
                parts["action"],
                note.strip()[:200],
                actor,
            )
            session.add(row)
        self.reload_firewall()
        text = format_rule(parts)
        self.audit.record(actor, f"Added the firewall rule {text}", note, ip)
        return text

    def remove_firewall_rule(self, rule_id: int, actor: str, ip=None) -> None:
        """Delete a rule."""
        with self.db.session() as session:
            row = session.get(FirewallRule, rule_id)
            if row is None:
                raise FirewallError("That rule doesn't exist any more.")
            text = format_rule(row.__dict__)
            session.delete(row)
        self.reload_firewall()
        self.audit.record(actor, f"Removed the firewall rule {text}", ip=ip)

    def why_protected(self, address: str) -> str | None:
        """Explain why an address must never be blocked, or return None."""
        network = ipaddress.ip_network(address, strict=False)
        if network.is_loopback or any(
            ipaddress.ip_address(own) in network
            for own in self._own
            if ipaddress.ip_address(own).version == network.version
        ):
            return "It belongs to this machine or its router."
        cutoff = utcnow() - timedelta(seconds=self.settings.session_timeout)
        with self.db.session() as session:
            admins = session.scalars(
                select(LoginSession.ip)
                .join(User)
                .where(User.role == "admin", LoginSession.last_seen_at > cutoff)
            ).all()
        for used in filter(None, admins):
            in_use = ipaddress.ip_address(used)
            if in_use.version == network.version and in_use in network:
                return "An admin is signed in from it."
        return None

    def block(
        self,
        address: str,
        reason: str,
        minutes: int | None,
        actor: str,
        incident_id: int | None = None,
        ip: str | None = None,
    ) -> str:
        """Refuse all traffic from an address or network."""
        address = normalise_network(address)
        if not address:
            raise FirewallError("That would block the whole internet.")
        if protected := self.why_protected(address):
            raise FirewallError(f"{address} can't be blocked. {protected}")
        expires = utcnow() + timedelta(minutes=minutes) if minutes else None
        with self.db.session() as session:
            row = session.scalar(
                select(BlockedAddress).where(BlockedAddress.address == address)
            ) or BlockedAddress(address=address)
            row.reason, row.expires_at = reason.strip()[:255], expires
            row.created_by, row.incident_id = actor, incident_id
            row.created_at = utcnow()
            session.add(row)
        self.reload_firewall()
        self.audit.record(actor, f"Blocked {address}", reason, ip)
        return address

    def unblock(self, blocked_id: int, actor: str, ip=None) -> str:
        """Allow an address again."""
        with self.db.session() as session:
            row = session.get(BlockedAddress, blocked_id)
            if row is None:
                raise FirewallError("That address isn't blocked any more.")
            address = row.address
            session.delete(row)
        self.reload_firewall()
        self.audit.record(actor, f"Unblocked {address}", ip=ip)
        return address

    # --- Background work -----------------------------------------------------

    def start(self) -> None:
        """Start watching this machine, log files and feeds."""
        threading.Thread(target=self._watch, name="watch", daemon=True).start()
        threading.Thread(target=self._keep_tidy, name="tidy", daemon=True).start()

    def stop(self) -> None:
        """Stop the background work."""
        self._stop.set()

    def follow_logs(self) -> int:
        """Check lines that were added to the watched log files."""
        count = 0
        for follower in self.followers:
            for line in follower.new_lines():
                if event := parse_log_line(line):
                    self.report(event)
                    count += 1
        return count

    def _watch(self) -> None:
        next_sample = 0.0
        while not self._stop.wait(2):
            try:
                self.notice_changes()
                self.follow_logs()
                if time.monotonic() >= next_sample:
                    next_sample = time.monotonic() + self.settings.monitor_interval
                    self.monitor.tick()
            except Exception:
                logger.exception("Watching this machine hit a problem")

    def _keep_tidy(self) -> None:
        try:
            self.detector.ensure_trained()  # So that the first check is quick.
        except DetectionError as error:
            logger.error("The traffic model can't be trained: %s", error)
        while True:
            try:
                self.tidy()
            except Exception:
                logger.exception("Housekeeping hit a problem")
            if self._stop.wait(60):
                return

    def tidy(self) -> None:
        """End blocks that ran out, forget old data and refresh feeds."""
        now = utcnow()
        with self.db.session() as session:
            expired = session.scalar(
                select(func.count(BlockedAddress.id)).where(
                    BlockedAddress.expires_at < now
                )
            )
            session.execute(
                delete(SecurityEvent).where(SecurityEvent.at < now - KEEP_EVENTS)
            )
        if expired:
            self.reload_firewall()
        self.accounts.forget_old_sessions()
        self.intel.refresh_due()

    # --- Overview ------------------------------------------------------------

    def overview(self) -> dict:
        """Collect everything the first screen shows."""
        now = utcnow()
        day_ago = now - timedelta(hours=24)
        with self.db.session() as session:
            events = session.scalars(
                select(SecurityEvent)
                .where(SecurityEvent.at > day_ago)
                .order_by(SecurityEvent.at.desc())
                .limit(600)
            ).all()
            counts = SEVERITY_COUNT_START | dict(
                session.execute(
                    select(SecurityEvent.severity, func.count(SecurityEvent.id))
                    .where(SecurityEvent.at > day_ago)
                    .group_by(SecurityEvent.severity)
                ).all()
            )
            active = session.scalars(
                select(Incident)
                .where(Incident.status != "resolved")
                .order_by(Incident.updated_at.desc())
            ).all()
            resolved = session.execute(
                select(Incident.opened_at, Incident.closed_at).where(
                    Incident.closed_at > now - timedelta(days=30)
                )
            ).all()
            feeds = session.scalars(select(Feed).where(Feed.enabled)).all()
            last_scan = session.scalar(
                select(Scan).where(Scan.status == "done").order_by(Scan.id.desc())
            )
            serious = 0
            if last_scan:
                serious = sum(
                    item.severity in {"high", "critical"} for item in last_scan.findings
                )
            admins = session.scalars(
                select(User).where(User.role == "admin", User.disabled.is_(False))
            ).all()
            blocked = session.scalar(select(func.count(BlockedAddress.id)))
            indicators = sum(feed.indicator_count for feed in feeds)
        rank = list(SEVERITY_COUNT_START)
        active.sort(key=lambda item: (-rank.index(item.severity), item.opened_at))
        times = [(end - start).total_seconds() for start, end in resolved if end]
        policy = self.incidents.policy
        return {
            "now": now.isoformat(),
            "events": [
                {
                    "id": item.id,
                    "at": item.at.isoformat(),
                    "severity": item.severity,
                    "title": item.title,
                    "src_ip": item.src_ip,
                    "incident_id": item.incident_id,
                }
                for item in reversed(events)
            ],
            "counts": counts,
            "active": [
                {
                    "id": item.id,
                    "title": item.title,
                    "severity": item.severity,
                    "status": item.status,
                    "src_ip": item.src_ip,
                    "event_count": item.event_count,
                    "assignee": item.assignee,
                    "opened_at": item.opened_at.isoformat(),
                    "updated_at": item.updated_at.isoformat(),
                }
                for item in active
            ],
            "detect": {
                "rules_on": sum(rule.enabled for rule in self.ids.rules),
                "rules_total": len(self.ids.rules),
                "indicators": indicators,
                "feeds": [
                    {"name": feed.name, "error": feed.last_error} for feed in feeds
                ],
                "log_files": len(self.followers),
                "last_scan": last_scan
                and {
                    "id": last_scan.id,
                    "target": last_scan.target,
                    "finished_at": last_scan.finished_at.isoformat(),
                    "findings": len(last_scan.findings),
                    "serious": serious,
                },
            },
            "protect": {
                "rules": len(self.firewall.rules),
                "enforcing": self.enforcer.state == "on",
                "blocked": blocked,
                "admins": len(admins),
                "admins_with_2fa": sum(user.totp_enabled for user in admins),
            },
            "respond": {
                "auto_block": policy.auto_block,
                "email_ready": not self.notifier.missing(),
                "resolved_30_days": len(times),
                "typical_seconds": sorted(times)[len(times) // 2] if times else None,
            },
            "machine": self.monitor.describe()
            | {"history": list(self.monitor.history)[-60:]},
        }
