"""The REST API. The web dashboard uses it, and so can your own scripts.

Browsers sign in and get a session cookie. Scripts send an API token::

    curl -H "Authorization: Bearer $TOKEN" http://localhost:5000/api/incidents
"""

from __future__ import annotations

import csv
import functools
import hmac
import io
import ipaddress
import logging
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import segno
from flask import Blueprint, Response, current_app, g, jsonify, request, send_file
from sqlalchemy import func, select
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from api_security import SCOPES, TokenError
from auth import AuthError, Throttle
from database import (
    AuditEntry,
    BlockedAddress,
    Feed,
    FirewallRule,
    Incident,
    Indicator,
    Scan,
    SecurityEvent,
)
from dlp import DLP
from encryption import (
    EncryptionError,
    decrypt_bytes,
    decrypt_text,
    encrypt_bytes,
    encrypt_text,
)
from firewall import FirewallError
from ids import Event, check_log, parse_log_line
from incident_response import IncidentError
from notifications import NotifyError
from security_policy import ResponsePolicy
from threat_detection import DetectionError
from threat_intelligence import IntelError, classify
from trident import Trident
from vulnerability_assessment import ScanError

logger = logging.getLogger(__name__)
api = Blueprint("api", __name__, url_prefix="/api")

COOKIE = "trident_session"
SAMPLES = Path(__file__).parent / "samples"
TRAFFIC_SAMPLES = {
    "port-scan": "port-scan.pcap",
    "password-guessing": "password-guessing.pcap",
    "everyday-browsing": "everyday-browsing.pcap",
}
LOG_SAMPLES = {"web-server": "web-server.log"}
MAX_TEXT = 1_000_000
_registrations = Throttle(limit=5, seconds=3600)


class ApiError(Exception):
    """A request that can't be answered. The message is for people."""

    def __init__(self, message: str, status: int = 400, code: str = "invalid"):
        super().__init__(message)
        self.status, self.code = status, code


def trident() -> Trident:
    """Return the engine this app serves."""
    return current_app.extensions["trident"]


# --- Errors ------------------------------------------------------------------


def _error(message: str, status: int, code: str) -> tuple[Response, int]:
    return jsonify(error=message, code=code), status


@api.errorhandler(ApiError)
def _on_api_error(error: ApiError):
    return _error(str(error), error.status, error.code)


@api.errorhandler(AuthError)
def _on_auth_error(error: AuthError):
    status = {"throttled": 429, "invalid": 401, "bad_code": 401, "code_needed": 401}
    signing_in = request.endpoint == "api.login"
    code = (
        status.get(error.code, 400) if signing_in or error.code == "throttled" else 400
    )
    response, _ = _error(str(error), code, error.code)
    if error.retry_after:
        response.headers["Retry-After"] = str(error.retry_after)
    return response, code


@api.errorhandler(DetectionError)
@api.errorhandler(EncryptionError)
@api.errorhandler(FirewallError)
@api.errorhandler(IncidentError)
@api.errorhandler(IntelError)
@api.errorhandler(ScanError)
@api.errorhandler(TokenError)
def _on_refusal(error: ValueError):
    # These messages are written for people. Anything else could reveal internals,
    # so it ends up in _on_bug.
    return _error(str(error), 400, "invalid")


@api.errorhandler(NotifyError)
def _on_notify_error(error: NotifyError):
    return _error(str(error), 502, "email")


@api.errorhandler(HTTPException)
def _on_http_error(error: HTTPException):
    messages = {
        404: "There is nothing at this address.",
        405: "This address doesn't support that method.",
        413: f"Files can be up to {trident().settings.max_upload_mb} MB.",
        415: "Send JSON.",
    }
    status = error.code or 500
    return _error(messages.get(status, error.description or ""), status, "http")


@api.errorhandler(Exception)
def _on_bug(error: Exception):
    logger.exception("Unexpected problem in %s", request.path)
    return _error("Something went wrong. The server log has details.", 500, "bug")


# --- Reading requests --------------------------------------------------------


def body() -> dict:
    """Return the JSON object that was sent."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("Send a JSON object.")
    return data


def text_field(data: dict, name: str, limit: int = 255, needed: bool = True) -> str:
    """Return a text value from a request."""
    value = data.get(name)
    if value is None or value == "":
        if needed:
            raise ApiError(f"{name} is missing.")
        return ""
    if not isinstance(value, str):
        raise ApiError(f"{name} must be text.")
    if len(value) > limit:
        raise ApiError(f"{name} can have up to {limit:,} characters.")
    return value


def whole_number(data: dict, name: str, low: int, high: int) -> int:
    """Return a whole number from a request."""
    value = data.get(name)
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not low <= value <= high
    ):
        raise ApiError(f"{name} must be a whole number between {low} and {high}.")
    return value


def yes_or_no(data: dict, name: str) -> bool:
    """Return a boolean from a request."""
    if not isinstance(data.get(name), bool):
        raise ApiError(f"{name} must be true or false.")
    return data[name]


def uploaded_text(name: str = "file") -> tuple[str, str]:
    """Return the name and the text of an uploaded file."""
    upload = request.files.get(name)
    if upload is None or not upload.filename:
        raise ApiError("Choose a file first.")
    data = upload.read()
    if b"\0" in data[:4096] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ApiError(f"{upload.filename} isn't a text file.")
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    return upload.filename[:200], data.decode(encoding, errors="replace")


def page_of(query, model, limit: int = 100) -> tuple[list, int | None]:
    """Return newest-first rows before ?before=ID, and where the next page starts."""
    before = request.args.get("before", type=int)
    if before:
        query = query.where(model.id < before)
    with trident().db.session() as session:
        rows = session.scalars(query.order_by(model.id.desc()).limit(limit + 1)).all()
    return rows[:limit], rows[limit - 1].id if len(rows) > limit else None


def when(value: datetime | None) -> str | None:
    """Format a time for JSON."""
    return value.isoformat() if value else None


# --- Who is asking -----------------------------------------------------------


@api.before_request
def identify() -> None:
    """Work out who sent the request, from an API token or the session cookie."""
    g.user = g.session = None
    g.scope = "full"
    header = request.headers.get("Authorization", "")
    if header:
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ApiError("Send the token as: Authorization: Bearer TOKEN", 401)
        try:
            g.user, g.scope = trident().api.verify(token.strip())
        except TokenError as error:
            raise ApiError(str(error), 401, "token") from None
        return
    if cookie := request.cookies.get(COOKIE):
        # The dashboard refreshes itself. That mustn't keep a session alive.
        active = request.headers.get("X-Trident-Background") != "1"
        if found := trident().accounts.find_session(cookie, active):
            g.user, g.session = found


def needs(role: str = "user", scope: str = "full"):
    """Let only signed-in people with this role use an endpoint."""

    def decorate(view):
        @functools.wraps(view)
        def guarded(*args, **kwargs):
            if g.user is None:
                raise ApiError("Sign in first.", 401, "signed_out")
            if g.session and request.method not in {"GET", "HEAD"}:
                sent = request.headers.get("X-CSRF-Token", "").encode()
                if not hmac.compare_digest(sent, g.session.csrf_token.encode()):
                    raise ApiError("Reload the page and try again.", 403, "csrf")
            if g.scope != "full" and g.scope != scope:
                raise ApiError("This API token may only send events.", 403, "scope")
            if g.user.must_change_password and view.__name__ not in {
                "change_password",
                "logout",
            }:
                raise ApiError("Choose a new password first.", 403, "password_change")
            if role == "admin" and g.user.role != "admin":
                raise ApiError("Only admins can do this.", 403, "role")
            return view(*args, **kwargs)

        return guarded

    return decorate


def actor() -> dict:
    """Return who to name in the activity log."""
    return {"actor": g.user.username, "ip": request.remote_addr}


# --- Signing in and out ------------------------------------------------------


def describe_session() -> dict:
    """Describe who is signed in, for the dashboard."""
    accounts, settings = trident().accounts, trident().settings
    answer = {
        "set_up": accounts.has_users(),
        "registration": settings.allow_registration,
        "password_min_length": settings.password_min_length,
        "session_timeout": settings.session_timeout,
        "user": None,
    }
    if g.user and g.session:
        answer["user"] = {
            "username": g.user.username,
            "role": g.user.role,
            "email": g.user.email,
            "two_factor": g.user.totp_enabled,
            "must_change_password": g.user.must_change_password,
        }
        answer["csrf_token"] = g.session.csrf_token
    return answer


def _start_session(user) -> Response:
    token, _ = trident().accounts.open_session(
        user.id, request.remote_addr, request.user_agent.string
    )
    g.user, g.session = trident().accounts.find_session(token)
    response = jsonify(describe_session())
    response.set_cookie(
        COOKIE,
        token,
        httponly=True,
        samesite="Strict",
        secure=request.is_secure,
        path="/",
    )
    return response


@api.get("/session")
def session_status():
    """Say whether Trident is set up and who is signed in."""
    return jsonify(describe_session())


@api.post("/setup")
def set_up():
    """Create the first admin account."""
    data = body()
    user = trident().accounts.set_up(
        text_field(data, "code"),
        text_field(data, "username", 64),
        text_field(data, "password", 256),
        request.remote_addr,
    )
    return _start_session(user)


@api.post("/login")
def login():
    """Sign in with a user name, a password and, when needed, a code."""
    data = body()
    user = trident().accounts.sign_in(
        text_field(data, "username", 64),
        text_field(data, "password", 256),
        text_field(data, "code", 32, needed=False),
        request.remote_addr,
    )
    return _start_session(user)


@api.post("/register")
def register():
    """Create your own account, when the admins allow that."""
    if not trident().settings.allow_registration:
        raise ApiError("Ask an admin to create an account for you.", 403, "closed")
    if wait := _registrations.wait(str(request.remote_addr)):
        raise AuthError("Too many new accounts. Try again later.", "throttled", wait)
    data = body()
    _registrations.failed(str(request.remote_addr))
    user = trident().accounts.create(
        text_field(data, "username", 64),
        text_field(data, "password", 256),
        email=text_field(data, "email", 254, needed=False),
        ip=request.remote_addr,
    )
    return jsonify(username=user.username, role=user.role), 201


@api.post("/logout")
@needs()
def logout():
    """Sign out this browser."""
    if g.session:
        trident().accounts.close_session(request.cookies[COOKIE])
        trident().audit.record(action="Signed out", **actor())
    response = jsonify(ok=True)
    response.delete_cookie(COOKIE, path="/", samesite="Strict")
    return response


# --- Overview ----------------------------------------------------------------


@api.get("/overview")
@needs()
def overview():
    """Everything on the first screen."""
    return jsonify(trident().overview())


# --- Incidents ---------------------------------------------------------------


def incident_row(item: Incident) -> dict:
    """Describe an incident in a list."""
    return {
        "id": item.id,
        "title": item.title,
        "severity": item.severity,
        "status": item.status,
        "source": item.source,
        "rule_id": item.rule_id,
        "src_ip": item.src_ip,
        "technique": item.technique,
        "event_count": item.event_count,
        "assignee": item.assignee,
        "opened_at": when(item.opened_at),
        "updated_at": when(item.updated_at),
        "closed_at": when(item.closed_at),
    }


@api.get("/incidents")
@needs()
def list_incidents():
    """List incidents, newest first. Use ?status=active or ?status=resolved."""
    query = select(Incident)
    if request.args.get("status") == "active":
        query = query.where(Incident.status != "resolved")
    elif request.args.get("status") == "resolved":
        query = query.where(Incident.status == "resolved")
    rows, following = page_of(query, Incident)
    with trident().db.session() as session:
        active = session.scalar(
            select(func.count(Incident.id)).where(Incident.status != "resolved")
        )
        resolved = session.scalar(
            select(func.count(Incident.id)).where(Incident.status == "resolved")
        )
    return jsonify(
        incidents=[incident_row(item) for item in rows],
        next=following,
        counts={"active": active, "resolved": resolved},
    )


@api.post("/incidents")
@needs()
def open_incident():
    """Open an incident by hand."""
    data = body()
    number = trident().incidents.open(
        text_field(data, "title", 160),
        text_field(data, "severity", 16),
        text_field(data, "summary", 4000, needed=False),
        g.user.username,
        text_field(data, "src_ip", 64, needed=False) or None,
        text_field(data, "technique", 16, needed=False) or None,
        text_field(data, "advice", 1000, needed=False),
    )
    return jsonify(id=number), 201


@api.get("/incidents/<int:number>")
@needs()
def show_incident(number: int):
    """Show one incident with its timeline and latest events."""
    with trident().db.session() as session:
        item = session.get(Incident, number)
        if item is None:
            raise ApiError("That incident doesn't exist.", 404, "missing")
        events = session.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.incident_id == number)
            .order_by(SecurityEvent.id.desc())
            .limit(50)
        ).all()
        blocked = item.src_ip and session.scalar(
            select(BlockedAddress).where(BlockedAddress.address == item.src_ip)
        )
        return jsonify(
            incident_row(item)
            | {
                "summary": item.summary,
                "advice": item.advice,
                "timeline": [
                    {
                        "id": line.id,
                        "at": when(line.at),
                        "actor": line.actor,
                        "kind": line.kind,
                        "text": line.text,
                        "outcome": line.outcome,
                    }
                    for line in item.actions
                ],
                "events": [event_row(event) for event in events],
                "blocked": bool(blocked),
                "blocked_until": when(blocked.expires_at) if blocked else None,
            }
        )


@api.patch("/incidents/<int:number>")
@needs()
def update_incident(number: int):
    """Change the status or who is handling an incident."""
    data = body()
    trident().incidents.update(
        number,
        g.user.username,
        status=text_field(data, "status", 16, needed=False) or None,
        assignee=(
            text_field(data, "assignee", 64, needed=False)
            if "assignee" in data
            else None
        ),
    )
    return show_incident(number)


@api.post("/incidents/<int:number>/notes")
@needs()
def add_note(number: int):
    """Add a note to an incident's timeline."""
    trident().incidents.add_note(
        number, text_field(body(), "text", 4000), g.user.username
    )
    return show_incident(number)


@api.post("/incidents/<int:number>/block")
@needs("admin")
def block_from_incident(number: int):
    """Block the address that caused an incident."""
    minutes = whole_number(body(), "minutes", 1, 60 * 24 * 365)
    with trident().db.session() as session:
        item = session.get(Incident, number)
        if item is None or not item.src_ip:
            raise IncidentError("This incident has no address to block.")
        address = item.src_ip
    trident().block(
        address, f"Incident {number}", minutes, incident_id=number, **actor()
    )
    trident().incidents.log(
        number, "response", f"Blocked {address}.", actor=g.user.username
    )
    return show_incident(number)


# --- Detection ---------------------------------------------------------------


def event_row(item: SecurityEvent) -> dict:
    """Describe an event."""
    return {
        "id": item.id,
        "at": when(item.at),
        "source": item.source,
        "rule_id": item.rule_id,
        "title": item.title,
        "severity": item.severity,
        "src_ip": item.src_ip,
        "detail": item.detail,
        "technique": item.technique,
        "incident_id": item.incident_id,
    }


@api.get("/events")
@needs()
def list_events():
    """List what the detectors noticed, newest first."""
    rows, following = page_of(select(SecurityEvent), SecurityEvent)
    return jsonify(events=[event_row(item) for item in rows], next=following)


@api.post("/events")
@needs(scope="events")
def receive_events():
    """Receive log lines from another machine.

    Send ``{"lines": ["..."]}``. Supported are web server logs in the common
    format and SSH logs; other lines are checked as plain text.
    """
    lines = body().get("lines")
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        raise ApiError("lines must be a list of text lines.")
    if len(lines) > 1000:
        raise ApiError("Send up to 1,000 lines at a time.")
    alerts = []
    for line in lines:
        if event := parse_log_line(line):
            alerts += trident().report(event)
    return jsonify(received=len(lines), alerts=len(alerts)), 202


@api.get("/rules")
@needs()
def list_rules():
    """List the detection rules."""
    return jsonify(
        rules=[rule.as_dict() for rule in trident().ids.rules],
        log_files=[
            {"path": str(item.path), "error": item.error}
            for item in trident().followers
        ],
    )


@api.patch("/rules/<rule_id>")
@needs("admin")
def switch_rule(rule_id: str):
    """Switch a detection rule on or off."""
    enabled = yes_or_no(body(), "enabled")
    try:
        trident().set_rule_enabled(rule_id, enabled, **actor())
    except ValueError as error:
        raise ApiError(str(error), 404, "missing") from None
    return list_rules()


def alert_row(alert) -> dict:
    """Describe an alert that wasn't stored."""
    return alert.__dict__ | {"at": when(alert.at)}


@api.post("/check-log")
@needs()
def check_log_file():
    """Run a log file through the rules. Nothing is stored or blocked."""
    if request.is_json:
        sample = LOG_SAMPLES.get(text_field(body(), "sample", 32))
        if not sample:
            raise ApiError("That sample doesn't exist.")
        name = sample
        text = (SAMPLES / sample).read_text(encoding="utf-8")
    else:
        name, text = uploaded_text()
    report = check_log(text.splitlines(), trident().ids.rules)
    alerts = report["alerts"]
    return jsonify(
        name=name,
        lines=report["lines"],
        recognised=report["recognised"],
        total=len(alerts),
        alerts=[alert_row(alert) for alert in alerts[:500]],
    )


@api.get("/traffic/model")
@needs()
def traffic_model():
    """Describe the traffic model and how well it did on data it hadn't seen."""
    trident().detector.ensure_trained()
    return jsonify(trident().detector.info)


@api.post("/traffic/check")
@needs()
def check_traffic():
    """Judge the traffic in a capture file. Nothing is stored or blocked."""
    if request.is_json:
        sample = TRAFFIC_SAMPLES.get(text_field(body(), "sample", 32))
        if not sample:
            raise ApiError("That sample doesn't exist.")
        name, verdicts = sample, trident().check_capture(SAMPLES / sample)
    else:
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            raise ApiError("Choose a capture file first.")
        name = upload.filename[:200]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture"
            upload.save(path)
            verdicts = trident().check_capture(path)
    return jsonify(traffic_report(name, verdicts))


@api.post("/traffic/record")
@needs("admin")
def record_traffic():
    """Record this machine's traffic for up to a minute and act on threats."""
    seconds = whole_number(body(), "seconds", 5, 60)
    trident().audit.record(action=f"Recorded traffic for {seconds} seconds", **actor())
    verdicts = trident().record_traffic(seconds)
    return jsonify(traffic_report(f"{seconds} seconds of live traffic", verdicts))


def traffic_report(name: str, verdicts: list) -> dict:
    """Describe what the model found, threats first."""
    ranked = sorted(verdicts, key=lambda item: (not item.threat, -item.confidence))
    return {
        "name": name,
        "windows": len(verdicts),
        "threats": sum(item.threat for item in verdicts),
        "verdicts": [item.as_dict() for item in ranked[:200]],
    }


# --- Threat intelligence -----------------------------------------------------


@api.post("/intel/lookup")
@needs()
def look_up():
    """Say whether an address, domain, link or file hash is known to be bad."""
    value = text_field(body(), "value", 512)
    kind, normal = classify(value)
    return jsonify(
        value=normal,
        kind=kind,
        matches=trident().intel.match(value),
        indicators=trident().intel.count(),
    )


def is_local(address: str) -> bool:
    """Return True when programs on this machine talk to each other."""
    return ipaddress.ip_address(address.split("%")[0]).is_loopback


@api.get("/intel")
@needs()
def list_intel():
    """List the feeds, hand-added indicators and current connections."""
    with trident().db.session() as session:
        feeds = session.scalars(select(Feed).order_by(Feed.name)).all()
        manual = session.scalars(
            select(Indicator)
            .where(Indicator.source == "manual")
            .order_by(Indicator.id.desc())
            .limit(500)
        ).all()
    seen, connections = set(), []
    for item in trident().monitor.connections():
        remote = (item["remote_address"] or "").removeprefix("::ffff:")
        key = (item["program"], remote, item["remote_port"])
        if item["listening"] or not remote or key in seen or is_local(remote):
            continue
        seen.add(key)
        connections.append(
            {
                "program": item["program"],
                "address": remote,
                "port": item["remote_port"],
                "known_bad": trident().intel.is_known_bad(remote),
            }
        )
    connections.sort(key=lambda item: (not item["known_bad"], item["program"]))
    return jsonify(
        feeds=[
            {
                "key": feed.key,
                "name": feed.name,
                "credit": feed.credit,
                "url": feed.url,
                "enabled": feed.enabled,
                "indicators": feed.indicator_count,
                "refreshed_at": when(feed.refreshed_at),
                "error": feed.last_error,
            }
            for feed in feeds
        ],
        indicators=[
            {
                "id": item.id,
                "value": item.value,
                "kind": item.kind,
                "note": item.note,
                "created_at": when(item.created_at),
            }
            for item in manual
        ],
        connections=connections[:200],
        limited=trident().monitor.limited,
    )


@api.post("/intel/indicators")
@needs("admin")
def add_indicator():
    """Add an indicator by hand."""
    data = body()
    kind, value = trident().intel.add(
        text_field(data, "value", 512), text_field(data, "note", 255, needed=False)
    )
    trident().audit.record(action=f"Added the indicator {value}"[:160], **actor())
    return jsonify(kind=kind, value=value), 201


@api.delete("/intel/indicators/<int:number>")
@needs("admin")
def remove_indicator(number: int):
    """Remove an indicator that was added by hand."""
    value = trident().intel.remove(number)
    trident().audit.record(action=f"Removed the indicator {value}"[:160], **actor())
    return jsonify(ok=True)


@api.put("/intel/feeds/<key>")
@needs("admin")
def switch_feed(key: str):
    """Switch a feed on, which downloads it, or off."""
    if yes_or_no(body(), "enabled"):
        count = trident().intel.refresh_feed(key)
        trident().audit.record(
            action=f"Downloaded the feed {key}", detail=f"{count} indicators", **actor()
        )
    else:
        trident().intel.turn_off_feed(key)
        trident().audit.record(action=f"Switched off the feed {key}", **actor())
    return list_intel()


# --- Vulnerability scans -----------------------------------------------------


def scan_row(item: Scan) -> dict:
    """Describe a scan with its findings."""
    return {
        "id": item.id,
        "kind": item.kind,
        "target": item.target,
        "engine": item.engine,
        "status": item.status,
        "error": item.error,
        "summary": item.summary,
        "started_by": item.started_by,
        "started_at": when(item.started_at),
        "finished_at": when(item.finished_at),
        "findings": [
            {
                "id": finding.id,
                "title": finding.title,
                "severity": finding.severity,
                "detail": finding.detail,
                "fix": finding.fix,
                "reference": finding.reference,
            }
            for finding in item.findings
        ],
    }


@api.get("/scans")
@needs()
def list_scans():
    """List the latest scans with their findings."""
    with trident().db.session() as session:
        rows = session.scalars(select(Scan).order_by(Scan.id.desc()).limit(20)).all()
        return jsonify(
            scans=[scan_row(item) for item in rows],
            allowed=["this machine", *trident().settings.scan_allowed_targets],
        )


@api.post("/scans")
@needs("admin")
def start_scan():
    """Scan a machine for open ports, or dependency files for known problems."""
    if request.is_json:
        number = trident().start_port_scan(text_field(body(), "target", 253), **actor())
    else:
        uploads = request.files.getlist("files")
        if not uploads or not uploads[0].filename:
            raise ApiError("Choose a requirements.txt or package-lock.json file.")
        if len(uploads) > 10:
            raise ApiError("Choose up to 10 files at a time.")
        files = [
            (
                Path(item.filename or "").name[:100],
                item.read().decode("utf-8", "replace"),
            )
            for item in uploads
        ]
        number = trident().start_package_scan(files, **actor())
    return jsonify(id=number), 202


# --- Firewall ----------------------------------------------------------------


@api.get("/firewall")
@needs()
def show_firewall():
    """Show the rules, the blocked addresses and whether they are enforced."""
    engine = trident()
    with engine.db.session() as session:
        rules = session.scalars(select(FirewallRule)).all()
        blocked = session.scalars(
            select(BlockedAddress).order_by(BlockedAddress.id.desc())
        ).all()
    order = {text: place for place, text in enumerate(engine.firewall.get_rules())}

    def as_text(row: FirewallRule) -> str:
        text = f"{row.action} {row.protocol} {row.port}"
        return f"{text} from {row.source}" if row.source else text

    return jsonify(
        rules=[
            {
                "id": row.id,
                "text": as_text(row),
                "action": row.action,
                "protocol": row.protocol,
                "port": row.port,
                "source": row.source,
                "note": row.note,
                "created_by": row.created_by,
            }
            for row in sorted(rules, key=lambda row: order.get(as_text(row), 0))
        ],
        blocked=[
            {
                "id": row.id,
                "address": row.address,
                "reason": row.reason,
                "created_by": row.created_by,
                "created_at": when(row.created_at),
                "expires_at": when(row.expires_at),
                "incident_id": row.incident_id,
            }
            for row in blocked
        ],
        state=engine.enforcer.state,
        unavailable=engine.enforcer.unavailable_reason(),
        ruleset=engine.ruleset(),
    )


@api.post("/firewall/rules")
@needs("admin")
def add_rule():
    """Add a rule such as ``ALLOW tcp 443``."""
    data = body()
    trident().add_firewall_rule(
        text_field(data, "rule", 120),
        text_field(data, "note", 200, needed=False),
        **actor(),
    )
    return show_firewall()


@api.delete("/firewall/rules/<int:number>")
@needs("admin")
def remove_rule(number: int):
    """Remove a rule."""
    trident().remove_firewall_rule(number, **actor())
    return show_firewall()


@api.post("/firewall/test")
@needs()
def test_firewall():
    """Say what the rules would do with a connection."""
    data = body()
    allowed, reason = trident().firewall.decide(
        text_field(data, "protocol", 8),
        whole_number(data, "port", 1, 65535),
        text_field(data, "source", 64, needed=False) or None,
    )
    return jsonify(allowed=allowed, reason=reason)


@api.post("/firewall/<action>")
@needs("admin")
def enforce_firewall(action: str):
    """Apply the rules to this machine, keep them, or stop enforcing them."""
    engine = trident()
    if action == "apply":
        engine.enforcer.apply(engine.ruleset())
        text = "Applied the firewall rules to this machine"
    elif action == "keep":
        engine.enforcer.confirm()
        text = "Kept the applied firewall rules"
    elif action == "stop":
        engine.enforcer.remove()
        text = "Stopped enforcing the firewall rules"
    else:
        raise ApiError("There is nothing at this address.", 404, "missing")
    engine.audit.record(action=text, **actor())
    return show_firewall()


@api.post("/blocked")
@needs("admin")
def block_address():
    """Block an address or network."""
    data = body()
    minutes = data.get("minutes")
    if minutes is not None:
        minutes = whole_number(data, "minutes", 1, 60 * 24 * 365)
    trident().block(
        text_field(data, "address", 64),
        text_field(data, "reason", 255, needed=False) or "Blocked by hand",
        minutes,
        **actor(),
    )
    return show_firewall()


@api.delete("/blocked/<int:number>")
@needs("admin")
def unblock_address(number: int):
    """Allow an address again."""
    trident().unblock(number, **actor())
    return show_firewall()


# --- Data loss prevention and encryption -------------------------------------


@api.post("/dlp")
@needs()
def find_sensitive_data():
    """Find and mask sensitive data. The text isn't stored."""
    if request.is_json:
        name, text = "", text_field(body(), "text", MAX_TEXT)
    else:
        name, text = uploaded_text()
    return jsonify(DLP().scan(text).as_dict() | {"name": name})


@api.post("/encryption/text")
@needs()
def encrypt_or_decrypt_text():
    """Encrypt or decrypt text. Neither it nor the passphrase is stored."""
    data = body()
    work = {"encrypt": encrypt_text, "decrypt": decrypt_text}.get(
        text_field(data, "action", 8)
    )
    if work is None:
        raise ApiError("action must be encrypt or decrypt.")
    return jsonify(
        text=work(
            text_field(data, "text", MAX_TEXT * 2), text_field(data, "passphrase", 1024)
        )
    )


@api.post("/encryption/file")
@needs()
def encrypt_or_decrypt_file():
    """Encrypt or decrypt a file. Neither it nor the passphrase is stored."""
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        raise ApiError("Choose a file first.")
    passphrase = request.form.get("passphrase", "")
    name = secure_filename(upload.filename) or "file"
    if request.form.get("action") == "encrypt":
        result, name = encrypt_bytes(upload.read(), passphrase), f"{name}.trident"
    elif request.form.get("action") == "decrypt":
        result = decrypt_bytes(upload.read(), passphrase)
        name = name.removesuffix(".trident") or "file"
    else:
        raise ApiError("action must be encrypt or decrypt.")
    return send_file(
        io.BytesIO(result),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=name,
    )


# --- Activity log ------------------------------------------------------------


@api.get("/activity")
@needs("admin")
def list_activity():
    """List who did what, newest first."""
    rows, following = page_of(select(AuditEntry), AuditEntry)
    return jsonify(
        entries=[
            {
                "id": item.id,
                "at": when(item.at),
                "actor": item.actor,
                "action": item.action,
                "detail": item.detail,
                "ip": item.ip,
            }
            for item in rows
        ],
        next=following,
    )


@api.get("/activity/verify")
@needs("admin")
def verify_activity():
    """Check that nobody changed the activity log."""
    return jsonify(trident().audit.verify())


@api.get("/activity/export")
@needs("admin")
def export_activity():
    """Download the activity log as a spreadsheet file."""

    def safe(value) -> str:
        # Spreadsheets run cells that start with these characters as formulas.
        text = str(value or "")
        return f"'{text}" if text[:1] in "=+-@\t\r" and text else text

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Number", "Time (UTC)", "Who", "Action", "Detail", "Address"])
    with trident().db.session() as session:
        for item in session.scalars(select(AuditEntry).order_by(AuditEntry.id)):
            writer.writerow(
                [
                    item.id,
                    f"{item.at:%Y-%m-%d %H:%M:%S}",
                    safe(item.actor),
                    safe(item.action),
                    safe(item.detail),
                    safe(item.ip),
                ]
            )
    trident().audit.record(action="Exported the activity log", **actor())
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return Response(
        "\ufeff" + output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="trident-activity-{stamp}.csv"'
        },
    )


# --- Accounts ----------------------------------------------------------------


def user_row(user) -> dict:
    """Describe an account for admins."""
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "email": user.email,
        "disabled": user.disabled,
        "two_factor": user.totp_enabled,
        "must_change_password": user.must_change_password,
        "created_at": when(user.created_at),
        "last_login_at": when(user.last_login_at),
    }


@api.get("/people")
@needs()
def list_people():
    """List the names that incidents can be assigned to."""
    users = trident().accounts.list_users()
    return jsonify(people=[user.username for user in users if not user.disabled])


@api.get("/users")
@needs("admin")
def list_users():
    """List every account."""
    return jsonify(users=[user_row(user) for user in trident().accounts.list_users()])


@api.post("/users")
@needs("admin")
def create_user():
    """Create an account with a temporary password."""
    data, accounts = body(), trident().accounts
    temporary = accounts.temporary_password()
    user = accounts.create(
        text_field(data, "username", 64),
        temporary,
        role=text_field(data, "role", 16),
        email=text_field(data, "email", 254, needed=False),
        must_change_password=True,
        **actor(),
    )
    return jsonify(user=user_row(user), temporary_password=temporary), 201


def _not_yourself(number: int, what: str) -> None:
    if number == g.user.id:
        raise ApiError(f"You can't {what} your own account.")


@api.patch("/users/<int:number>")
@needs("admin")
def update_user(number: int):
    """Change a role, or switch an account off or on."""
    _not_yourself(number, "change")
    data = body()
    user = trident().accounts.update(
        number,
        role=text_field(data, "role", 16, needed=False) or None,
        disabled=yes_or_no(data, "disabled") if "disabled" in data else None,
        **actor(),
    )
    return jsonify(user=user_row(user))


@api.post("/users/<int:number>/reset-password")
@needs("admin")
def reset_user_password(number: int):
    """Give someone a temporary password."""
    _not_yourself(number, "reset")
    return jsonify(
        temporary_password=trident().accounts.reset_password(number, **actor())
    )


@api.post("/users/<int:number>/reset-two-factor")
@needs("admin")
def reset_user_two_factor(number: int):
    """Turn off two-factor sign-in for someone who lost their phone."""
    _not_yourself(number, "reset")
    trident().accounts.turn_off_two_factor(number, **actor())
    return jsonify(ok=True)


@api.delete("/users/<int:number>")
@needs("admin")
def delete_user(number: int):
    """Delete an account."""
    _not_yourself(number, "delete")
    trident().accounts.remove(number, **actor())
    return jsonify(ok=True)


@api.post("/account/password")
@needs()
def change_password():
    """Change your own password."""
    data = body()
    trident().accounts.change_password(
        g.user.id,
        text_field(data, "current", 256),
        text_field(data, "new", 256),
        keep_session=request.cookies.get(COOKIE) if g.session else None,
        ip=request.remote_addr,
    )
    return jsonify(ok=True)


@api.post("/account/two-factor/start")
@needs()
def start_two_factor():
    """Get the QR code for an authenticator app."""
    trident().accounts.check_password(g.user.id, text_field(body(), "password", 256))
    secret, link = trident().accounts.start_two_factor(g.user.id)
    picture = segno.make(link, error="m").svg_data_uri(
        scale=5, border=2, dark="#04202f", light="#ffffff"
    )
    return jsonify(
        secret=" ".join(secret[i : i + 4] for i in range(0, 32, 4)), picture=picture
    )


@api.post("/account/two-factor/finish")
@needs()
def finish_two_factor():
    """Turn two-factor sign-in on. Returns recovery codes, shown only once."""
    codes = trident().accounts.finish_two_factor(
        g.user.id, text_field(body(), "code", 16), request.remote_addr
    )
    return jsonify(recovery_codes=codes)


@api.post("/account/two-factor/stop")
@needs()
def stop_two_factor():
    """Turn two-factor sign-in off for yourself."""
    trident().accounts.check_password(g.user.id, text_field(body(), "password", 256))
    trident().accounts.turn_off_two_factor(g.user.id, **actor())
    return jsonify(ok=True)


@api.get("/account/tokens")
@needs()
def list_tokens():
    """List your API tokens."""
    return jsonify(
        scopes=SCOPES,
        tokens=[
            {
                "id": item.id,
                "name": item.name,
                "scope": item.scope,
                "created_at": when(item.created_at),
                "expires_at": when(item.expires_at),
                "last_used_at": when(item.last_used_at),
            }
            for item in trident().api.list_tokens(g.user.id)
        ],
    )


@api.post("/account/tokens")
@needs()
def create_token():
    """Create an API token. It is shown only once."""
    if g.session is None:
        raise ApiError("Create tokens from the dashboard.", 403, "scope")
    data = body()
    name = text_field(data, "name", 80)
    token = trident().api.issue(
        g.user.id,
        name,
        text_field(data, "scope", 16),
        whole_number(data, "days", 1, 365),
    )
    trident().audit.record(action=f"Created the API token {name}", **actor())
    return jsonify(token=token), 201


@api.delete("/account/tokens/<int:number>")
@needs()
def revoke_token(number: int):
    """Make an API token stop working."""
    name = trident().api.revoke(g.user.id, number)
    trident().audit.record(action=f"Revoked the API token {name}", **actor())
    return list_tokens()


# --- Response settings -------------------------------------------------------


@api.get("/settings")
@needs()
def show_settings():
    """Show what happens by itself when an incident opens."""
    settings = trident().settings
    return jsonify(
        policy=trident().incidents.policy.as_dict(),
        email={
            "missing": trident().notifier.missing(),
            "server": settings.smtp_host,
            "to": settings.alert_email,
        },
        cloudwatch={
            "group": settings.cloudwatch_log_group,
            "error": trident().cloudwatch and trident().cloudwatch.last_error,
        },
    )


@api.put("/settings/response")
@needs("admin")
def save_settings():
    """Change what happens by itself."""
    data = body()
    policy = ResponsePolicy(
        auto_block=yes_or_no(data, "auto_block"),
        high_block_minutes=whole_number(data, "high_block_minutes", 1, 43200),
        critical_block_minutes=whole_number(data, "critical_block_minutes", 1, 43200),
        email_from=text_field(data, "email_from", 16),
    )
    trident().incidents.save_policy(policy)
    trident().audit.record(
        action="Changed the automatic response", detail=str(policy.as_dict()), **actor()
    )
    return show_settings()


@api.post("/settings/test-email")
@needs("admin")
def send_test_email():
    """Send an email to check that it works."""
    address = trident().notifier.send(
        "Test from Poseidon's Trident",
        "Email alerts work. Trident will write to this address when a serious "
        "incident opens.",
    )
    trident().audit.record(action=f"Sent a test email to {address}", **actor())
    return jsonify(sent_to=address)


def watch_request() -> None:
    """Check a request to Trident itself, like any other web request."""
    target = request.full_path.rstrip("?")
    trident().report(
        Event(
            "http",
            f"{request.method} {target} {request.user_agent.string}"[:4000],
            request.remote_addr,
        )
    )
