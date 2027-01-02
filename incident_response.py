"""Incident response: open, answer and follow up on incidents.

What happens by itself depends on how serious an incident is:

* low       is only written to the event list
* medium    opens an incident
* high      also blocks the address for a while and sends an email
* critical  blocks it for longer

Every step is written to the incident's timeline, also when it was skipped or
failed, so the timeline never claims something that didn't happen.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable

from sqlalchemy import select

from database import (
    SEVERITIES,
    Database,
    Incident,
    IncidentAction,
    SecurityEvent,
    utcnow,
)
from ids import Alert
from notifications import Notifier, NotifyError
from security_policy import ResponsePolicy

logger = logging.getLogger(__name__)

STATUSES = {
    "open": "Open",
    "investigating": "Investigating",
    "contained": "Contained",
    "resolved": "Resolved",
}
MAX_STORED_EVENTS = 200


class IncidentError(ValueError):
    """A change to an incident was refused. Safe to show to people."""


@dataclass
class ServerIncident:
    """An incident reported by a person or another program."""

    severity: str
    details: str
    location: str = ""


def is_address(value: str) -> bool:
    """Return True for an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def readable_minutes(minutes: int) -> str:
    """Format 1440 as 24 hours."""
    if minutes % 60 == 0 and minutes >= 60:
        hours = minutes // 60
        return "1 hour" if hours == 1 else f"{hours} hours"
    return "1 minute" if minutes == 1 else f"{minutes} minutes"


class IncidentResponse:
    """Turns alerts into incidents and reacts to them."""

    def __init__(
        self,
        db: Database,
        notifier: Notifier,
        block: Callable[..., None],
        why_protected: Callable[[str], str | None],
    ):
        self.db, self.notifier = db, notifier
        self._block, self._why_protected = block, why_protected
        self._lock = threading.Lock()
        self._mail = ThreadPoolExecutor(max_workers=1, thread_name_prefix="mail")

    @property
    def policy(self) -> ResponsePolicy:
        """Return the response settings that admins chose."""
        return ResponsePolicy(
            **(ResponsePolicy().as_dict() | self.db.get_setting("response_policy"))
        )

    def save_policy(self, policy: ResponsePolicy) -> None:
        """Change what happens by itself."""
        if policy.email_from not in SEVERITIES:
            raise IncidentError("Choose from which severity emails are sent.")
        for minutes in (policy.high_block_minutes, policy.critical_block_minutes):
            if not 1 <= minutes <= 60 * 24 * 30:
                raise IncidentError("Blocks last between 1 minute and 30 days.")
        self.db.put_setting("response_policy", policy.as_dict())

    def handle(self, alert: Alert) -> int | None:
        """Store an alert. Opens or updates an incident unless it is minor."""
        now = utcnow()
        with self._lock, self.db.session() as session:
            incident, is_new = None, False
            if alert.severity != "low":
                incident = session.scalar(
                    select(Incident).where(
                        Incident.rule_id == alert.rule_id,
                        Incident.src_ip == alert.src_ip,
                        Incident.status != "resolved",
                    )
                )
                if incident:
                    incident.event_count += 1
                    incident.updated_at = now
                else:
                    is_new = True
                    incident = Incident(
                        title=alert.title,
                        severity=alert.severity,
                        source=alert.source,
                        rule_id=alert.rule_id,
                        src_ip=alert.src_ip,
                        technique=alert.technique,
                        summary=alert.detail,
                        advice=alert.advice,
                        opened_at=now,
                        updated_at=now,
                        actions=[
                            IncidentAction(
                                kind="opened", text=f"Opened by rule {alert.rule_id}."
                            )
                        ],
                    )
                    session.add(incident)
                    session.flush()
            if not incident or incident.event_count <= MAX_STORED_EVENTS:
                session.add(
                    SecurityEvent(
                        at=alert.at,
                        source=alert.source,
                        rule_id=alert.rule_id,
                        title=alert.title,
                        severity=alert.severity,
                        src_ip=alert.src_ip,
                        detail=alert.detail[:2000],
                        technique=alert.technique,
                        incident_id=incident.id if incident else None,
                    )
                )
            incident_id = incident.id if incident else None
        if is_new:
            self.respond(incident_id)
        return incident_id

    def open(
        self,
        title: str,
        severity: str,
        summary: str,
        actor: str,
        src_ip: str | None = None,
        technique: str | None = None,
        advice: str = "",
    ) -> int:
        """Open an incident by hand. Nothing is blocked automatically."""
        title = " ".join(title.split())[:160]
        if not title:
            raise IncidentError("Describe the incident in a few words.")
        if severity not in SEVERITIES:
            raise IncidentError("Choose low, medium, high or critical.")
        with self.db.session() as session:
            incident = Incident(
                title=title,
                severity=severity,
                source="manual",
                src_ip=src_ip,
                technique=technique,
                summary=summary[:4000],
                advice=advice[:1000],
                actions=[
                    IncidentAction(actor=actor, kind="opened", text="Opened by hand.")
                ],
            )
            session.add(incident)
            session.flush()
            session.add(
                SecurityEvent(
                    source="manual",
                    rule_id="manual",
                    title=title,
                    severity=severity,
                    src_ip=src_ip,
                    detail=summary[:2000],
                    technique=technique,
                    incident_id=incident.id,
                )
            )
            return incident.id

    def respond(self, incident: int | ServerIncident) -> int:
        """Run the automatic steps for an incident. Returns its number."""
        if isinstance(incident, ServerIncident):
            title = " ".join(incident.details.split())[:120] or "Reported incident"
            address = incident.location if is_address(incident.location) else None
            incident = self.open(
                title, incident.severity, incident.details, "API", address
            )
        with self.db.session() as session:
            row = session.get(Incident, incident)
            severity, address, title = row.severity, row.src_ip, row.title
            summary, advice = row.summary, row.advice
        policy, minutes = self.policy, 0
        if address:
            minutes = policy.block_minutes(severity)
        if minutes:
            if reason := self._why_protected(address):
                self.log(incident, "response", f"Didn't block {address}. {reason}",
                         outcome="skipped")  # fmt: skip
            else:
                self._block(
                    address,
                    reason=f"Incident {incident}: {title}",
                    minutes=minutes,
                    actor="Trident",
                    incident_id=incident,
                )
                self.log(
                    incident,
                    "response",
                    f"Blocked {address} for {readable_minutes(minutes)}.",
                )
        if SEVERITIES.index(severity) >= SEVERITIES.index(policy.email_from):
            if self.notifier.missing():
                self.log(
                    incident,
                    "response",
                    "No email was sent, because email isn't set up.",
                    outcome="skipped",
                )
            else:
                body = (
                    f"{title}\n\nSeverity: {severity}\n"
                    f"Address: {address or 'this machine'}\n\n{summary}\n\n"
                    f"What to do: {advice or 'Open the incident to decide.'}\n\n"
                    f"Incident {incident} in Poseidon's Trident"
                )
                subject = f"[{severity}] {title}"
                self._mail.submit(self._email, incident, subject, body)
        return incident

    def _email(self, incident_id: int, subject: str, body: str) -> None:
        try:
            address = self.notifier.send(subject, body)
        except NotifyError as error:
            self.log(incident_id, "response", str(error), outcome="failed")
        else:
            self.log(incident_id, "response", f"Emailed {address}.")

    def log(
        self,
        incident_id: int,
        kind: str,
        text: str,
        actor: str = "Trident",
        outcome: str = "done",
    ) -> None:
        """Add a line to an incident's timeline."""
        with self.db.session() as session:
            incident = session.get(Incident, incident_id)
            if incident is None:
                raise IncidentError("That incident doesn't exist.")
            incident.updated_at = utcnow()
            session.add(
                IncidentAction(
                    incident_id=incident_id,
                    actor=actor,
                    kind=kind,
                    text=text[:4000],
                    outcome=outcome,
                )
            )

    def add_note(self, incident_id: int, text: str, actor: str) -> None:
        """Add a person's note."""
        text = text.strip()
        if not text:
            raise IncidentError("Write something first.")
        self.log(incident_id, "note", text, actor)

    def update(
        self,
        incident_id: int,
        actor: str,
        status: str | None = None,
        assignee: str | None = None,
    ) -> None:
        """Change the status or who is handling it."""
        changes = []
        with self.db.session() as session:
            incident = session.get(Incident, incident_id)
            if incident is None:
                raise IncidentError("That incident doesn't exist.")
            if status is not None and status != incident.status:
                if status not in STATUSES:
                    raise IncidentError("Choose one of the listed statuses.")
                changes.append(
                    f"Changed the status from {STATUSES[incident.status].lower()} to "
                    f"{STATUSES[status].lower()}."
                )
                incident.status = status
                incident.closed_at = utcnow() if status == "resolved" else None
            if assignee is not None and assignee != (incident.assignee or ""):
                incident.assignee = assignee or None
                changes.append(
                    f"Assigned it to {assignee}." if assignee else "Unassigned it."
                )
        for text in changes:
            self.log(incident_id, "change", text, actor)
