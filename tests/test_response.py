"""Responding to incidents, sending email, and the engine's own housekeeping."""

import json
import socketserver
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import select

from audit import AuditLog
from config_manager import ConfigError, Settings, load_env_file
from conftest import PASSWORD
from database import (
    AuditEntry,
    BlockedAddress,
    Database,
    Incident,
    SecurityEvent,
    utcnow,
)
from firewall import FirewallError
from ids import Event
from incident_response import ServerIncident, readable_minutes
from monitor import HostMonitor
from notifications import CloudWatchShipper, Notifier, NotifyError

ATTACK = "GET /?id=1' OR '1'='1"


@pytest.fixture
def mailbox():
    """A small mail server that really speaks SMTP."""
    received = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 test\r\n")
            lines, reading = [], False
            while line := self.rfile.readline():
                if reading:
                    if line == b".\r\n":
                        received.append(b"".join(lines).decode())
                        reading = False
                        self.wfile.write(b"250 ok\r\n")
                    else:
                        lines.append(line)
                elif line.upper().startswith(b"DATA"):
                    reading = True
                    self.wfile.write(b"354 go\r\n")
                elif line.upper().startswith(b"QUIT"):
                    self.wfile.write(b"221 bye\r\n")
                    return
                else:
                    self.wfile.write(b"250 ok\r\n")

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[1], received
        server.shutdown()


def use_mail(settings, port):
    settings.smtp_host, settings.smtp_port = "127.0.0.1", port
    settings.smtp_security = "none"
    settings.smtp_from, settings.alert_email = "trident@b.example", "team@b.example"


def timeline(engine, number):
    with engine.db.session() as session:
        actions = session.get(Incident, number).actions
        return [(line.text, line.outcome) for line in actions]


def wait_for(condition):
    for _ in range(100):
        if condition():
            return
        time.sleep(0.05)
    raise AssertionError("It didn't happen in time.")


def test_a_serious_incident_sends_an_email(engine, mailbox):
    port, received = mailbox
    use_mail(engine.settings, port)
    engine.report(Event("http", ATTACK, "203.0.113.5"))
    wait_for(lambda: ("Emailed team@b.example.", "done") in timeline(engine, 1))
    assert "Subject: [high] SQL injection attempt" in received[0]
    assert "203.0.113.5" in received[0] and "To: team@b.example" in received[0]
    engine.report(Event("http", "GET /?q=<script>1</script>", "203.0.113.6"))
    time.sleep(0.2)
    assert len(received) == 1  # medium incidents don't send email by default


def test_failed_email_is_recorded_as_failed(engine):
    use_mail(engine.settings, 1)
    engine.report(Event("http", ATTACK, "203.0.113.5"))
    wait_for(lambda: timeline(engine, 1)[-1][1] == "failed")


def test_email_headers_cannot_be_injected(settings, mailbox):
    port, received = mailbox
    use_mail(settings, port)
    Notifier(settings).send("Hello\r\nBcc: everyone@b.example", "x")
    head = received[0].split("\r\n\r\n")[0]
    assert "\r\nBcc:" not in head


def test_email_needs_no_name_lookup(settings, mailbox, monkeypatch):
    # On some Macs, looking up the machine's full name takes more than 30 seconds.
    lookups = []
    monkeypatch.setattr("socket.getfqdn", lambda name="": lookups.append(name) or "x")
    port, received = mailbox
    use_mail(settings, port)
    Notifier(settings).send("Hello", "x")
    assert len(received) == 1 and not lookups


def test_email_without_settings(settings):
    with pytest.raises(NotifyError, match="SMTP_HOST, SMTP_FROM, ALERT_EMAIL"):
        Notifier(settings).send("x", "y")


def test_many_attacks_are_one_incident(engine):
    for number in range(260):
        engine.raise_alert(
            engine.ids.inspect(Event("http", f"{ATTACK} {number}", "127.0.0.1"))[0]
        )
    with engine.db.session() as session:
        (incident,) = session.scalars(select(Incident)).all()
        stored = len(session.scalars(select(SecurityEvent)).all())
    assert incident.event_count == 260 and stored == 200


def test_reported_incidents(engine):
    number = engine.incidents.respond(
        ServerIncident("critical", "Ransom note on the file server", "203.0.113.77")
    )
    assert timeline(engine, number)[1] == ("Blocked 203.0.113.77 for 24 hours.", "done")
    place = engine.incidents.respond(ServerIncident("low", "Lost badge", "Room 4"))
    assert len(timeline(engine, place)) == 1


def test_blocks_end_and_old_events_go(engine):
    engine.block("203.0.113.5", "test", 5, "x")
    engine.block("203.0.113.6", "test", None, "x")
    engine.report(Event("http", "GET /.env", "203.0.113.9"))
    with engine.db.session() as session:
        row = session.scalar(
            select(BlockedAddress).where(BlockedAddress.address == "203.0.113.5")
        )
        row.expires_at = utcnow() - timedelta(seconds=1)
        session.scalar(select(SecurityEvent)).at = utcnow() - timedelta(days=91)
    engine.tidy()
    assert engine.firewall.blocked == ["203.0.113.6"]
    with engine.db.session() as session:
        assert session.scalars(select(SecurityEvent)).all() == []


def test_admins_cannot_lock_themselves_out(engine):
    user = engine.accounts.create("captain", PASSWORD, role="admin")
    engine.accounts.open_session(user.id, "198.18.0.10", "x")
    for address in ("198.18.0.10", "198.18.0.0/16", "127.0.0.0/8"):
        with pytest.raises(FirewallError, match="can't be blocked"):
            engine.block(address, "", 5, "x")


def test_activity_log_shows_tampering(engine):
    for number in range(5):
        engine.audit.record("x", f"Did {number}")
    assert engine.audit.verify() == {"intact": True, "checked": 5, "broken_at": None}
    with engine.db.session() as session:
        session.delete(session.get(AuditEntry, 3))
    assert engine.audit.verify()["broken_at"] == 4


def test_activity_log_survives_several_programs_at_once(engine, settings):
    def write(name):
        # Each one has its own connection and lock, like the command line has.
        log = AuditLog(Database(settings.database_url), settings.secret_key)
        for number in range(15):
            log.record(name, f"Entry {number}")
        log.db.engine.dispose()

    names = ["web", "desktop", "command line", "script"]
    with ThreadPoolExecutor() as programs:
        list(programs.map(write, names))
    assert engine.audit.verify()["intact"]
    assert engine.audit.verify()["checked"] == 60


def test_monitor_reports_new_services_and_bad_contacts(monkeypatch):
    seen = []
    monitor = HostMonitor(seen.append, lambda address: address == "203.0.113.1", 5000)
    listening = dict(
        listening=True, local_address="0.0.0.0", remote_address=None, program="nc"
    )
    now = [listening | {"local_port": 22}]
    monkeypatch.setattr(monitor, "connections", lambda: now)
    monitor.tick()
    assert seen == []
    now += [listening | {"local_port": 4444}, listening | {"local_port": 5000}]
    now += [listening | {"local_port": 9, "local_address": "127.0.0.1"}]
    remote = dict(listening=False, program="curl", remote_port=443)
    now += [remote | {"remote_address": "::ffff:203.0.113.1"}] * 2
    now += [remote | {"remote_address": "203.0.113.2"}]
    monitor.tick()
    monitor.tick()
    assert [(e.text.split(" ")[0], e.fields.get("exposed")) for e in seen] == [
        ("nc", True),
        ("nc", False),
        ("curl", None),
    ]
    assert seen[-1].src_ip == "203.0.113.1" and seen[-1].fields["known_bad"]


def test_watched_log_files_open_incidents(settings, tmp_path):
    from conftest import ROOT
    from trident import Trident

    log = tmp_path / "access.log"
    log.write_text("")
    rules = (ROOT / "ids_config.yaml").read_text()
    config = tmp_path / "rules.yaml"
    config.write_text(rules.replace("watch:\n", f"watch:\n  - {log.as_posix()}\n", 1))
    settings.ids_config = config
    engine = Trident(settings)
    log.write_text(
        '203.0.113.4 - - [01/Jan/2027:10:00:00 +0000] "GET /../../etc/passwd HTTP/1.1" '
        '404 1 "-" "x"\n'
    )
    assert engine.follow_logs() == 1
    assert engine.firewall.is_blocked("203.0.113.4")
    engine.db.engine.dispose()


def test_events_are_copied_to_cloudwatch():
    class Logs:
        class exceptions:
            class ResourceAlreadyExistsException(Exception):
                pass

        def __init__(self):
            self.sent, self.created = [], []

        def create_log_group(self, **options):
            raise self.exceptions.ResourceAlreadyExistsException

        def create_log_stream(self, **options):
            self.created.append(options["logStreamName"])

        def put_log_events(self, **options):
            self.sent += options["logEvents"]

    logs = Logs()
    shipper = CloudWatchShipper("trident", client=logs)
    shipper.send({"title": "SQL injection attempt", "at": utcnow()})
    wait_for(lambda: logs.sent)
    assert json.loads(logs.sent[0]["message"])["title"] == "SQL injection attempt"
    assert len(logs.created) == 1


def test_settings(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text("# x\nexport TRIDENT_A='one two'\nTRIDENT_B=3\nnonsense\n")
    monkeypatch.setenv("TRIDENT_B", "kept")
    load_env_file(path)
    import os

    assert (
        os.environ.pop("TRIDENT_A") == "one two" and os.environ["TRIDENT_B"] == "kept"
    )
    base = {"DATA_DIR": str(tmp_path / "data")}
    first = Settings.from_env(base)
    assert len(first.secret_key) == 64
    assert Settings.from_env(base).secret_key == first.secret_key
    for bad in (
        {"SECRET_KEY": "mysecretkey"},
        {"SECRET_KEY": "short"},
        {"PORT": "http"},
        {"PORT": "99999"},
        {"ALLOW_REGISTRATION": "maybe"},
        {"SMTP_SECURITY": "rot13"},
        {"TLS_CERT": "x.pem"},
        {"FIREWALL_BACKEND": "pf"},
    ):
        with pytest.raises(ConfigError):
            Settings.from_env(base | bad)


def test_readable_minutes():
    assert [readable_minutes(n) for n in (1, 15, 60, 90, 1440)] == [
        "1 minute",
        "15 minutes",
        "1 hour",
        "90 minutes",
        "24 hours",
    ]
