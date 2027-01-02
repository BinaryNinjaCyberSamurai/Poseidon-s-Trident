"""Data loss prevention: find sensitive data in text and mask it.

Every detector checks more than the shape of a number. Payment cards and
Canadian SINs must pass their checksum and US SSNs must be in an issued range,
so order numbers and phone numbers don't raise alarms.

Command line::

    python dlp.py customers.csv
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _passes_luhn(value: str) -> bool:
    digits = [int(character) for character in _digits(value)]
    if len(set(digits)) == 1:
        return False
    total = 0
    for position, digit in enumerate(reversed(digits)):
        if position % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def _is_card(value: str) -> bool:
    digits = _digits(value)
    # Visa, Mastercard, Amex/Diners/JCB, Discover and UnionPay all start with 2-6.
    return 13 <= len(digits) <= 19 and digits[0] in "23456" and _passes_luhn(digits)


def _is_ssn(value: str) -> bool:
    area, group, serial = value.split("-")
    return (
        area not in {"000", "666"}
        and area < "900"
        and group != "00"
        and serial != "0000"
    )


def _is_sin(value: str) -> bool:
    digits = _digits(value)
    return digits[0] not in "08" and _passes_luhn(digits)


def _is_iban(value: str) -> bool:
    compact = value.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(char, 36)) for char in rearranged)) % 97 == 1


def _keep_last(count: int) -> Callable[[str], str]:
    def mask(value: str) -> str:
        """Star every letter and digit except the last few."""
        remaining = sum(character.isalnum() for character in value)
        masked = []
        for character in value:
            if character.isalnum():
                masked.append(character if remaining <= count else "*")
                remaining -= 1
            else:
                masked.append(character)
        return "".join(masked)

    return mask


def _mask_email(value: str) -> str:
    name, _, domain = value.partition("@")
    return f"{name[0]}***@{domain}"


def _mask_password(value: str) -> str:
    """Keep the ``=`` or ``:`` so the line still makes sense."""
    return re.sub(r"[^\s=:][\s\S]*$", "[password removed]", value)


def _replace(label: str) -> Callable[[str], str]:
    return lambda _value: f"[{label} removed]"


@dataclass(frozen=True)
class Detector:
    """One kind of sensitive data and how to recognise it."""

    kind: str
    label: str
    severity: str
    pattern: re.Pattern
    mask: Callable[[str], str]
    check: Callable[[str], bool] = lambda value: True


# The first detector to claim a piece of text wins, so specific ones come first.
DETECTORS = (
    Detector(
        "private_key",
        "Private key",
        "critical",
        re.compile(
            r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"
            r"(?:[\s\S]{0,8000}?-----END (?:[A-Z]+ )?PRIVATE KEY-----)?"
        ),
        _replace("private key"),
    ),
    Detector(
        "aws_key",
        "AWS access key",
        "critical",
        re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        _keep_last(4),
    ),
    Detector(
        "access_token",
        "Access token",
        "critical",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}"
            r"|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}"
            r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
        ),
        _keep_last(4),
    ),
    Detector(
        "password",
        "Password in plain text",
        "high",
        re.compile(
            r"(?i)(?<=password)\s{0,3}[=:]\s{0,3}[^\s,;\"']{4,128}"
            r"|(?<=passwd)\s{0,3}[=:]\s{0,3}[^\s,;\"']{4,128}"
        ),
        _mask_password,
        # Already-masked values and template placeholders are not passwords.
        lambda value: not re.search(r"\*{3}|\[|\$\{|<", value),
    ),
    Detector(
        "payment_card",
        "Payment card number",
        "high",
        re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"),
        _keep_last(4),
        _is_card,
    ),
    Detector(
        "iban",
        "Bank account (IBAN)",
        "high",
        re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"),
        _keep_last(4),
        _is_iban,
    ),
    Detector(
        "us_ssn",
        "US Social Security number",
        "high",
        re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])"),
        _keep_last(4),
        _is_ssn,
    ),
    Detector(
        "ca_sin",
        "Canadian SIN",
        "high",
        re.compile(r"(?<![\d-])\d{3}([ -])\d{3}\1\d{3}(?![\d-])"),
        _keep_last(3),
        _is_sin,
    ),
    Detector(
        "email",
        "Email address",
        "low",
        re.compile(
            r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b"
        ),
        _mask_email,
    ),
    Detector(
        "phone",
        "Phone number",
        "low",
        re.compile(
            r"(?<![\d-])(?:\+?1[ .-]?)?(?:\([2-9]\d{2}\) ?|[2-9]\d{2}[ .-])"
            r"[2-9]\d{2}[ .-]\d{4}(?![\d-])"
        ),
        _keep_last(4),
    ),
)


@dataclass
class Match:
    """A piece of sensitive data. ``preview`` is masked, never the real value."""

    kind: str
    label: str
    severity: str
    line: int
    column: int
    preview: str


@dataclass
class Report:
    """What a scan found, plus a copy of the text with everything masked."""

    matches: list[Match]
    redacted: str

    def as_dict(self) -> dict:
        """Return plain data for the API."""
        return {
            "matches": [asdict(match) for match in self.matches],
            "redacted": self.redacted,
        }


class DLP:
    """Scans text for sensitive data."""

    def __init__(self, detectors=DETECTORS):
        self.detectors = detectors

    def scan(self, data: str) -> Report:
        """Find and mask sensitive data."""
        claimed: list[tuple[int, int, Detector, str]] = []
        for detector in self.detectors:
            for found in detector.pattern.finditer(data):
                start, end = found.span()
                if any(start < other[1] and other[0] < end for other in claimed):
                    continue
                if detector.check(found.group()):
                    claimed.append((start, end, detector, detector.mask(found.group())))
        claimed.sort(key=lambda item: item[0])

        matches, pieces, position, line, line_start = [], [], 0, 1, 0
        for start, end, detector, masked in claimed:
            between = data[position:start]
            pieces += [between, masked]
            line += between.count("\n")
            if "\n" in between:
                line_start = position + between.rindex("\n") + 1
            matches.append(
                Match(
                    detector.kind,
                    detector.label,
                    detector.severity,
                    line,
                    start - line_start + 1,
                    masked.strip(" =:"),
                )
            )
            inside = data[start:end]
            line += inside.count("\n")
            if "\n" in inside:
                line_start = start + inside.rindex("\n") + 1
            position = end
        pieces.append(data[position:])
        return Report(matches, "".join(pieces))

    def prevent(self, data: str) -> str:
        """Return ``data`` with everything sensitive masked."""
        return self.scan(data).redacted


def main(argv=None) -> int:
    """Scan files. The exit code is 1 when something sensitive was found."""
    parser = argparse.ArgumentParser(description="Find sensitive data in text files.")
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args(argv)
    found = 0
    for path in args.files:
        report = DLP().scan(path.read_text(encoding="utf-8", errors="replace"))
        for match in report.matches:
            print(
                f"{path}:{match.line}:{match.column}: {match.severity}: "
                f"{match.label} {match.preview}"
            )
        found += len(report.matches)
    print(f"{found} found" if found else "Nothing sensitive found.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
