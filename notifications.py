"""Sends alerts by email, and copies events to AWS CloudWatch when asked to."""

from __future__ import annotations

import json
import logging
import queue
import smtplib
import socket
import ssl
import threading
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from config_manager import Settings

logger = logging.getLogger(__name__)


class NotifyError(RuntimeError):
    """A message couldn't be sent. Safe to show to people."""


def own_name() -> str:
    """Return the name this machine gives to the mail server.

    By itself, Python asks the network for the full name first. That can take more
    than 30 seconds on a Mac, for every email.
    """
    name = socket.gethostname()
    return name if "." in name else "[127.0.0.1]"


class Notifier:
    """Sends email through the SMTP server in the settings."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def missing(self) -> list[str]:
        """Return the settings that still need a value before email works."""
        needed = {
            "SMTP_HOST": self.settings.smtp_host,
            "SMTP_FROM": self.settings.smtp_from,
            "ALERT_EMAIL": self.settings.alert_email,
        }
        return [name for name, value in needed.items() if not value]

    def send(self, subject: str, body: str) -> str:
        """Send one email. Returns the address it went to."""
        if missing := self.missing():
            raise NotifyError(f"Email isn't set up. Missing: {', '.join(missing)}.")
        settings = self.settings
        message = EmailMessage()
        message["Subject"] = " ".join(subject.split())[:200]
        message["From"] = settings.smtp_from
        message["To"] = settings.alert_email
        message["Date"] = formatdate(localtime=True)
        message["Message-ID"] = make_msgid(domain="poseidons-trident.local")
        message.set_content(body)
        context = ssl.create_default_context()
        place = (settings.smtp_host, settings.smtp_port, own_name())
        try:
            if settings.smtp_security == "ssl":
                server = smtplib.SMTP_SSL(*place, timeout=15, context=context)
            else:
                server = smtplib.SMTP(*place, timeout=15)
            with server:
                if settings.smtp_security == "starttls":
                    server.starttls(context=context)
                if settings.smtp_user:
                    server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(message)
        except smtplib.SMTPAuthenticationError:
            raise NotifyError(
                "The mail server refused the user name or password."
            ) from None
        except (smtplib.SMTPException, OSError) as error:
            logger.warning("Email failed: %s", error)
            raise NotifyError(
                f"Couldn't send email through {settings.smtp_host}. The server log "
                "has details."
            ) from None
        return settings.alert_email


class CloudWatchShipper:
    """Copies security events to a CloudWatch log group in the background."""

    BATCH = 100

    def __init__(self, log_group: str, region: str = "", client=None):
        if client is None:
            import boto3

            client = boto3.client("logs", region_name=region or None)
        self.client, self.log_group = client, log_group
        self.stream = f"{socket.gethostname()}-{int(time.time())}"
        self._queue: queue.Queue = queue.Queue(maxsize=5000)
        self._ready = False
        self.last_error: str | None = None
        threading.Thread(target=self._work, name="cloudwatch", daemon=True).start()

    def send(self, record: dict) -> None:
        """Queue one record. Drops it when CloudWatch has been down for long."""
        entry = {
            "timestamp": int(time.time() * 1000),
            "message": json.dumps(record, default=str),
        }
        try:
            self._queue.put_nowait(entry)
        except queue.Full:
            logger.warning("The CloudWatch queue is full. Dropped an event.")

    def _prepare(self) -> None:
        for create in (
            lambda: self.client.create_log_group(logGroupName=self.log_group),
            lambda: self.client.create_log_stream(
                logGroupName=self.log_group, logStreamName=self.stream
            ),
        ):
            try:
                create()
            except self.client.exceptions.ResourceAlreadyExistsException:
                pass
        self._ready = True

    def ship(self, batch: list[dict]) -> None:
        """Send a batch right now."""
        if not self._ready:
            self._prepare()
        self.client.put_log_events(
            logGroupName=self.log_group,
            logStreamName=self.stream,
            logEvents=sorted(batch, key=lambda entry: entry["timestamp"]),
        )

    def _work(self) -> None:
        while True:
            batch = [self._queue.get()]
            while len(batch) < self.BATCH:
                try:
                    batch.append(self._queue.get(timeout=1))
                except queue.Empty:
                    break
            try:
                self.ship(batch)
                self.last_error = None
            except Exception as error:  # Never let AWS trouble stop Trident.
                self.last_error = str(error)[:300]
                logger.warning("CloudWatch refused %d events: %s", len(batch), error)
                time.sleep(30)
