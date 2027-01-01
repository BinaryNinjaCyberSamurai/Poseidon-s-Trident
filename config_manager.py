"""Configuration for Poseidon's Trident.

Two things live here:

* ``Settings``: everything that changes between installations, read from
  environment variables or a ``.env`` file.
* ``ConfigManager``: the JSON file with the security configuration itself.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

# Example values that appear in old docs. Signing sessions with one of these
# would let anyone who has read the README forge a login.
KNOWN_SECRET_KEYS = {
    "mysecretkey",
    "secret",
    "changeme",
    "your-secret-key-here",
    "your-secret-key-change-this-in-production",
}


class ConfigError(Exception):
    """A setting is missing or unsafe. The message says how to fix it."""


def load_env_file(path: str | Path = ".env") -> None:
    """Load ``KEY=value`` lines. Variables that are already set win."""
    path = Path(path)
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        os.environ.setdefault(key, value)


def _as_bool(name: str, value: str) -> bool:
    if value.strip().lower() in {"1", "true", "yes", "on"}:
        return True
    if value.strip().lower() in {"0", "false", "no", "off", ""}:
        return False
    raise ConfigError(f"{name} must be true or false, not {value!r}.")


def _as_int(name: str, value: str, low: int, high: int) -> int:
    try:
        number = int(value)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, not {value!r}.") from None
    if not low <= number <= high:
        raise ConfigError(f"{name} must be between {low} and {high}, not {number}.")
    return number


def _load_or_create_secret(path: Path) -> str:
    """Return the key stored at ``path``, creating it on the first run."""
    try:
        return path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_urlsafe(48)
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # Another process created it a moment ago.
        return path.read_text(encoding="ascii").strip()
    with os.fdopen(handle, "w", encoding="ascii") as file:
        file.write(secret)
    return secret


@dataclass
class Settings:
    """Installation settings. Use :meth:`from_env` outside of tests."""

    data_dir: Path
    database_url: str
    secret_key: str
    host: str = "127.0.0.1"
    port: int = 5000
    public_url: str = ""
    tls_cert: str = ""
    tls_key: str = ""
    log_level: str = "INFO"
    session_timeout: int = 900
    password_min_length: int = 12
    allow_registration: bool = False
    trusted_proxies: int = 0
    max_upload_mb: int = 25
    ids_config: Path = Path("ids_config.yaml")
    training_data: Path | None = None
    scan_allowed_targets: tuple[str, ...] = ()
    firewall_backend: str = "none"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    alert_email: str = ""
    cloudwatch_log_group: str = ""
    aws_region: str = ""
    monitor_interval: int = 15

    @classmethod
    def from_env(cls, env: dict | None = None) -> "Settings":
        """Build settings from environment variables."""
        if env is None:
            load_env_file()
            env = dict(os.environ)

        def get(name: str, default: str = "") -> str:
            return env.get(name, "").strip() or default

        data_dir = Path(get("DATA_DIR", "data")).resolve()
        data_dir.mkdir(parents=True, exist_ok=True)

        secret_key = get("SECRET_KEY")
        if secret_key:
            if secret_key.lower() in KNOWN_SECRET_KEYS or len(secret_key) < 32:
                raise ConfigError(
                    "SECRET_KEY is too easy to guess. Use at least 32 random "
                    "characters, or remove it and Trident will create one. To make "
                    'one: python -c "import secrets; print(secrets.token_urlsafe(48))"'
                )
        else:
            secret_key = _load_or_create_secret(data_dir / "secret.key")

        smtp_security = get("SMTP_SECURITY", "starttls").lower()
        if smtp_security not in {"starttls", "ssl", "none"}:
            raise ConfigError("SMTP_SECURITY must be starttls, ssl or none.")
        firewall_backend = get("FIREWALL_BACKEND", "none").lower()
        if firewall_backend not in {"none", "nftables"}:
            raise ConfigError("FIREWALL_BACKEND must be none or nftables.")

        if bool(get("TLS_CERT")) != bool(get("TLS_KEY")):
            raise ConfigError("HTTPS needs both TLS_CERT and TLS_KEY.")

        return cls(
            data_dir=data_dir,
            database_url=get(
                "DATABASE_URL", f"sqlite:///{(data_dir / 'poseidon.db').as_posix()}"
            ),
            secret_key=secret_key,
            host=get("HOST", "127.0.0.1"),
            port=_as_int("PORT", get("PORT", "5000"), 1, 65535),
            public_url=get("PUBLIC_URL").rstrip("/"),
            tls_cert=get("TLS_CERT"),
            tls_key=get("TLS_KEY"),
            log_level=get("LOG_LEVEL", "INFO").upper(),
            session_timeout=_as_int(
                "SESSION_TIMEOUT", get("SESSION_TIMEOUT", "900"), 60, 86400
            ),
            password_min_length=_as_int(
                "PASSWORD_MIN_LENGTH", get("PASSWORD_MIN_LENGTH", "12"), 8, 128
            ),
            allow_registration=_as_bool(
                "ALLOW_REGISTRATION", get("ALLOW_REGISTRATION", "false")
            ),
            trusted_proxies=_as_int(
                "TRUSTED_PROXIES", get("TRUSTED_PROXIES", "0"), 0, 5
            ),
            max_upload_mb=_as_int("MAX_UPLOAD_MB", get("MAX_UPLOAD_MB", "25"), 1, 500),
            ids_config=Path(get("IDS_CONFIG", "ids_config.yaml")),
            training_data=Path(get("TRAINING_DATA")) if get("TRAINING_DATA") else None,
            scan_allowed_targets=tuple(
                part.strip()
                for part in get("SCAN_ALLOWED_TARGETS").split(",")
                if part.strip()
            ),
            firewall_backend=firewall_backend,
            smtp_host=get("SMTP_HOST"),
            smtp_port=_as_int("SMTP_PORT", get("SMTP_PORT", "587"), 1, 65535),
            smtp_security=smtp_security,
            smtp_user=get("SMTP_USER"),
            smtp_password=get("SMTP_PASSWORD"),
            smtp_from=get("SMTP_FROM", get("SMTP_USER")),
            alert_email=get("ALERT_EMAIL"),
            cloudwatch_log_group=get("CLOUDWATCH_LOG_GROUP"),
            aws_region=get("AWS_REGION", get("AWS_DEFAULT_REGION")),
            monitor_interval=_as_int(
                "MONITOR_INTERVAL", get("MONITOR_INTERVAL", "15"), 5, 3600
            ),
        )


class ConfigManager:
    """Load, check and save the JSON security configuration."""

    REQUIRED_KEYS = ("security_level", "firewall_enabled")

    def __init__(self, config_path="config.json"):
        self.config_path = config_path
        self.logger = logger
        self.config = {}

    def load_config(self):
        """Load configuration from the JSON file."""
        if not os.path.exists(self.config_path):
            raise FileNotFoundError(f"Config file not found: {self.config_path}")
        try:
            with open(self.config_path, "r", encoding="utf-8") as file:
                self.config = json.load(file)
        except json.JSONDecodeError as error:
            self.logger.error("Invalid JSON in %s: %s", self.config_path, error)
            raise
        self.logger.info("Configuration loaded from %s", self.config_path)
        return self.config

    def save_config(self, config=None):
        """Save ``config``, or the current configuration, to the JSON file."""
        data = config if config is not None else self.config
        try:
            with open(self.config_path, "w", encoding="utf-8") as file:
                json.dump(data, file, indent=2)
        except OSError as error:
            self.logger.error("Failed to save configuration: %s", error)
            raise
        self.logger.info("Configuration saved to %s", self.config_path)

    def update_config(self, config):
        """Check new settings against all three prongs, then apply them."""
        try:
            self.detect_threats(config)
            self.protect_system(config)
            self.respond_to_incidents(config)
        except Exception as error:
            self.logger.error("Error updating configuration: %s", error)
            raise
        self.config.update(config)
        self.logger.info("Configuration updated successfully.")

    def detect_threats(self, config):
        """Refuse a configuration that is missing a required key."""
        for key in self.REQUIRED_KEYS:
            if key not in config:
                raise ValueError(f"Missing required config key: {key}")

    def protect_system(self, config):
        """Warn when the configuration turns protection off."""
        if config.get("firewall_enabled"):
            self.logger.info("Firewall is enabled.")
        else:
            self.logger.warning("Firewall is disabled!")

    def respond_to_incidents(self, config):
        """Log how incidents will be handled at this security level."""
        if config.get("security_level") == "high":
            self.logger.info("High security mode: automated alerts enabled.")
        else:
            self.logger.info("Standard incident response active.")
