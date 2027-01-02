"""The rules Trident holds people, and itself, to."""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass

from dlp import DLP

logger = logging.getLogger(__name__)

# Words that most guessable passwords are built from, longest first, so that
# "administrator" is taken out before "admin".
_COMMON = sorted(
    (
        "administrator admin root user guest password passwort passwd pass word "
        "secret security secure login letmein welcome changeme default master "
        "qwertyuiop qwerty azerty asdfghjkl asdfgh zxcvbnm abc iloveyou monkey "
        "dragon football baseball superman batman sunshine princess computer "
        "internet samsung poseidon trident samurai cyber hello test temp "
        "spring summer autumn winter january february march april may june july "
        "august september october november december monday tuesday wednesday "
        "thursday friday saturday sunday"
    ).split(),
    key=len,
    reverse=True,
)


def _only_common_words(password: str) -> bool:
    """Say whether next to nothing is left without the words everybody tries."""
    letters = "".join(
        character for character in password.lower() if character.isalpha()
    )
    left = letters
    for word in _COMMON:
        left = left.replace(word, "")
    return left != letters and len(left) < 4


def password_problems(password: str, username: str, min_length: int = 12) -> list[str]:
    """List what is wrong with a password. An empty list means it is fine."""
    problems = []
    if len(password) < min_length:
        problems.append(f"Use at least {min_length} characters.")
    if len(password) > 256:
        problems.append("Use at most 256 characters.")
    lowered = password.lower()
    if lowered.isdigit():
        problems.append("Don't use only numbers.")
    elif _only_common_words(password) or len(set(lowered)) < 5:
        problems.append(
            "This password is too easy to guess. Use a few unrelated words."
        )
    if len(username) >= 3 and username.lower() in lowered:
        problems.append("Don't put your user name in the password.")
    return problems


@dataclass
class ResponsePolicy:
    """What Trident does by itself when an incident opens."""

    auto_block: bool = True
    high_block_minutes: int = 15
    critical_block_minutes: int = 1440
    email_from: str = "high"

    def block_minutes(self, severity: str) -> int:
        """Return how long to block the source, or 0 for not at all."""
        if not self.auto_block:
            return 0
        return {
            "high": self.high_block_minutes,
            "critical": self.critical_block_minutes,
        }.get(severity, 0)

    def as_dict(self) -> dict:
        """Return plain data for storage and the API."""
        return asdict(self)


class SecurityPolicy:
    """Checks data before it leaves the system."""

    def __init__(self):
        self.logger = logger
        self.dlp = DLP()

    def enforce(self, data):
        """Return ``data`` with sensitive parts masked, or None when it is empty."""
        if not data:
            self.logger.error("There is no data to check.")
            return None
        report = self.dlp.scan(data)
        if report.matches:
            self.logger.info("Masked %d sensitive values.", len(report.matches))
        return report.redacted


if __name__ == "__main__":
    print(SecurityPolicy().enforce("Sensitive data: password=secret123"))
