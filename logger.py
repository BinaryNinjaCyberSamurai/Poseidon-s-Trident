"""Logging that never writes secrets to disk."""

from __future__ import annotations

import logging
import logging.config
import re
from pathlib import Path

import yaml

SENSITIVE_KEYS = ["password", "passwd", "token", "secret", "api_key", "authorization"]

# key=value, key: value and "key": "value". The value ends at a quote, comma,
# ampersand or space, so the rest of the message stays readable.
_PAIR = re.compile(
    rf"""(?P<key>{"|".join(SENSITIVE_KEYS)})(?P<gap>["']?\s*[=:]\s*["']?)"""
    r"""(?:(?:Bearer|Basic)\s+)?[^\s,"'&]+""",
    re.IGNORECASE,
)


def redact_sensitive_data(message: str) -> str:
    """Replace the value of passwords, tokens and secrets with [REDACTED]."""
    return _PAIR.sub(
        lambda found: f"{found['key']}{found['gap']}[REDACTED]", str(message)
    )


class RedactingFilter(logging.Filter):
    """Redact every record just before a handler writes it."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_sensitive_data(record.getMessage())
        record.args = None
        return True


def setup_logging(config_path="logging_config.yaml", level: str | None = None) -> None:
    """Set up console and rotating-file logging from the YAML file."""
    path = Path(config_path)
    config = None
    if path.exists():
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        config.setdefault("disable_existing_loggers", False)
        for name, handler in list(config.get("handlers", {}).items()):
            if "filename" not in handler:
                continue
            try:
                Path(handler["filename"]).parent.mkdir(parents=True, exist_ok=True)
                with open(handler["filename"], "a", encoding="utf-8"):
                    pass
            except OSError:
                # A read-only container has nowhere to write; the console is enough.
                del config["handlers"][name]
                config["root"]["handlers"].remove(name)
        logging.config.dictConfig(config)
    else:
        logging.basicConfig(level=logging.INFO)
    root = logging.getLogger()
    if level:
        root.setLevel(level)
    for handler in root.handlers:
        handler.addFilter(RedactingFilter())


logger = logging.getLogger("poseidon")


class Logger:
    """A small in-memory log that redacts what it stores."""

    def __init__(self):
        self.log_messages = []

    def log(self, message, level):
        """Store ``message`` with a level such as INFO, WARNING or ERROR."""
        self.log_messages.append(f"[{level}] {redact_sensitive_data(message)}")

    def get_logs(self):
        """Return every stored message, oldest first."""
        return self.log_messages


if __name__ == "__main__":
    demo = Logger()
    demo.log("User login failed with password=123456 and token=abcdef", "WARNING")
    print("\n".join(demo.get_logs()))
