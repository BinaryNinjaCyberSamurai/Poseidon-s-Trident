"""Firewall rules: decide, preview and, on Linux, enforce.

Rules look like this::

    ALLOW tcp 443
    DENY udp 53
    ALLOW tcp 22 from 192.168.1.0/24

Anything without a matching rule is denied, and the most specific rule wins.
Blocked addresses are refused before any rule is checked.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import shutil
import subprocess
import threading
from typing import Callable, Iterable


class FirewallError(ValueError):
    """A rule or an action was refused. Safe to show to people."""


def parse_rule(rule_str: str) -> dict:
    """Turn ``ALLOW tcp 22 from 10.0.0.0/8`` into its parts."""
    parts = rule_str.strip().split()
    if len(parts) == 5 and parts[3].lower() == "from":
        source_text = parts[4]
    elif len(parts) == 3:
        source_text = ""
    else:
        raise FirewallError(
            f"Invalid rule format: {rule_str}. Write it like: ALLOW tcp 443"
        )
    action, protocol, port_text = parts[0].upper(), parts[1].lower(), parts[2]
    if action not in {"ALLOW", "DENY"}:
        raise FirewallError(f"Invalid action: {action}. Use ALLOW or DENY.")
    if protocol not in {"tcp", "udp"}:
        raise FirewallError(f"Invalid protocol: {protocol}. Use tcp or udp.")
    try:
        port = int(port_text)
    except ValueError:
        raise FirewallError(f"Port must be integer in rule: {rule_str}") from None
    if not 1 <= port <= 65535:
        raise FirewallError(f"Port must be between 1 and 65535, not {port}.")
    return {
        "action": action,
        "protocol": protocol,
        "port": port,
        "source": normalise_network(source_text) if source_text else "",
    }


def normalise_network(value: str) -> str:
    """Return an address or network in its standard form."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise FirewallError(
            f"{value!r} isn't an address or network. Try 192.168.1.0/24."
        ) from None
    if network.prefixlen == 0:
        return ""
    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address)
    return str(network)


def format_rule(rule: dict) -> str:
    """Turn a rule back into text."""
    text = f"{rule['action']} {rule['protocol']} {rule['port']}"
    return f"{text} from {rule['source']}" if rule.get("source") else text


def _specificity(rule: dict) -> tuple:
    source = rule.get("source") or ""
    prefix = ipaddress.ip_network(source).prefixlen if source else -1
    return (-prefix, rule["protocol"], rule["port"])


class Firewall:
    """An ordered set of rules plus a list of blocked addresses."""

    def __init__(self, rules: Iterable[str] | None = None):
        self.rules: list[dict] = []
        self.blocked: list[str] = []
        for rule in rules or ():
            self.add_rule(rule)

    def add_rule(self, rule_str: str) -> dict:
        """Add a rule. It replaces a rule for the same traffic."""
        rule = parse_rule(rule_str)
        key = (rule["protocol"], rule["port"], rule["source"])
        self.rules = [
            other
            for other in self.rules
            if (other["protocol"], other["port"], other.get("source", "")) != key
        ]
        self.rules.append(rule)
        self.rules.sort(key=_specificity)
        return rule

    def remove_rule(self, rule_str: str) -> bool:
        """Remove a rule. Returns False when there was no such rule."""
        rule = parse_rule(rule_str)
        kept = [other for other in self.rules if other != rule]
        removed = len(kept) < len(self.rules)
        self.rules = kept
        return removed

    def get_rules(self) -> list[str]:
        """Return every rule as text, in the order they are checked."""
        return [format_rule(rule) for rule in self.rules]

    def is_blocked(self, source: str) -> bool:
        """Return True when ``source`` is on the blocked list."""
        try:
            address = ipaddress.ip_address(source)
        except ValueError:
            return False
        return any(address in ipaddress.ip_network(item) for item in self.blocked)

    def decide(
        self, protocol: str, port: int, source: str | None = None
    ) -> tuple[bool, str]:
        """Return whether traffic is allowed, and the reason in plain words."""
        protocol = protocol.lower()
        if source and self.is_blocked(source):
            return False, f"{source} is on the blocked list."
        address = None
        if source:
            try:
                address = ipaddress.ip_address(source)
            except ValueError:
                raise FirewallError(f"{source!r} isn't an IP address.") from None
        for rule in self.rules:
            if rule["protocol"] != protocol or rule["port"] != port:
                continue
            if rule.get("source"):
                if address is None or address not in ipaddress.ip_network(
                    rule["source"]
                ):
                    continue
            return rule["action"] == "ALLOW", f"Matched the rule {format_rule(rule)}."
        return False, "No rule allows it, so it is denied by default."

    def is_allowed(self, protocol: str, port: int, source: str | None = None) -> bool:
        """Return True when a rule allows this traffic."""
        return self.decide(protocol, port, source)[0]


def nftables_ruleset(firewall: Firewall, keep_open: Iterable[int] = ()) -> str:
    """Write the rules as an nftables table that only Trident owns.

    The first two lines make loading it atomic: the old table is replaced in the
    same transaction, and nobody else's rules are touched.
    """
    blocked = {4: [], 6: []}
    for item in firewall.blocked:
        blocked[ipaddress.ip_network(item).version].append(item)
    lines = ["add table inet trident", "delete table inet trident"]
    lines += ["table inet trident {"]
    for version, kind in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        lines.append(f"    set blocked{version} {{")
        lines.append(f"        type {kind}; flags interval; auto-merge;")
        if blocked[version]:
            lines.append(f"        elements = {{ {', '.join(blocked[version])} }}")
        lines.append("    }")
    lines += [
        "    chain input {",
        "        type filter hook input priority -10; policy drop;",
        '        iif "lo" accept',
        "        ip saddr @blocked4 drop",
        "        ip6 saddr @blocked6 drop",
        "        ct state established,related accept",
        "        meta l4proto { icmp, ipv6-icmp } accept",
    ]
    for port in keep_open:
        lines.append(f'        tcp dport {port} accept comment "Trident dashboard"')
    for rule in firewall.rules:
        source = rule.get("source") or ""
        match = ""
        if source:
            family = "ip6" if ipaddress.ip_network(source).version == 6 else "ip"
            match = f"{family} saddr {source} "
        verdict = "accept" if rule["action"] == "ALLOW" else "drop"
        lines.append(
            f"        {match}{rule['protocol']} dport {rule['port']} {verdict}"
        )
    lines += ["    }", "}"]
    return "\n".join(lines) + "\n"


class Enforcer:
    """Loads rules into the Linux kernel, with a safety net.

    New rules are removed again after a minute unless someone confirms them, so
    a mistake can't lock you out of a remote machine.
    """

    CONFIRM_SECONDS = 60

    def __init__(self, backend: str = "none", run: Callable = subprocess.run):
        self.backend = backend
        self._run = run
        self._lock = threading.Lock()
        self._timer: threading.Timer | None = None
        self.state = "off"

    def unavailable_reason(self) -> str | None:
        """Explain why rules can't be enforced here, or return None."""
        if platform.system() != "Linux":
            return "Enforcing rules needs Linux. Elsewhere this page is a planner."
        if self.backend != "nftables":
            return "Enforcing is switched off. Set FIREWALL_BACKEND=nftables to use it."
        if not shutil.which("nft"):
            return "The nft command isn't installed. Install the nftables package."
        if os.geteuid() != 0:
            return "Trident needs to run as root to change this machine's firewall."
        return None

    def _nft(self, script: str) -> None:
        result = self._run(
            ["nft", "-f", "-"],
            input=script,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode != 0:
            raise FirewallError(
                f"nftables refused the rules: {result.stderr.strip()[:300]}"
            )

    def apply(self, ruleset: str) -> None:
        """Load the rules and start the countdown to undo them."""
        reason = self.unavailable_reason()
        if reason:
            raise FirewallError(reason)
        with self._lock:
            self._nft(ruleset)
            self._cancel_timer()
            self._timer = threading.Timer(self.CONFIRM_SECONDS, self._expire)
            self._timer.daemon = True
            self._timer.start()
            self.state = "waiting"

    def update(self, ruleset: str) -> None:
        """Reload rules that were already confirmed, for example after a block."""
        with self._lock:
            if self.state == "on" and not self.unavailable_reason():
                self._nft(ruleset)

    def confirm(self) -> None:
        """Keep the rules that were just applied."""
        with self._lock:
            if self.state != "waiting":
                raise FirewallError("There are no new rules waiting to be kept.")
            self._cancel_timer()
            self.state = "on"

    def remove(self) -> None:
        """Stop enforcing and delete Trident's table."""
        with self._lock:
            self._cancel_timer()
            if self.state != "off":
                self._nft("add table inet trident\ndelete table inet trident\n")
            self.state = "off"

    def _expire(self) -> None:
        with self._lock:
            if self.state == "waiting":
                self._nft("add table inet trident\ndelete table inet trident\n")
                self.state = "off"

    def _cancel_timer(self) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None
