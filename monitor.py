"""Watches the machine that Trident runs on.

It measures load, notices services that start listening, and checks every
connection against the threat intelligence list.
"""

from __future__ import annotations

import ipaddress
import logging
import platform
import socket
import time
from collections import deque
from typing import Callable

import psutil

from ids import Event

logger = logging.getLogger(__name__)

REPORT_AGAIN_AFTER = 3600


def own_addresses() -> set[str]:
    """Return every address of this machine."""
    found = set()
    for addresses in psutil.net_if_addrs().values():
        for item in addresses:
            if item.family in (socket.AF_INET, socket.AF_INET6):
                found.add(item.address.split("%")[0])
    return found


def default_gateway() -> str | None:
    """Return the router's address on Linux.

    Inside Docker all visitors can appear to come from this address, so blocking
    it would lock everyone out.
    """
    try:
        with open("/proc/net/route", encoding="ascii") as file:
            for line in file.readlines()[1:]:
                parts = line.split()
                if parts[1] == "00000000":
                    raw = bytes.fromhex(parts[2])[::-1]
                    return str(ipaddress.IPv4Address(raw))
    except (OSError, IndexError, ValueError):
        pass
    return None


class HostMonitor:
    """Takes a sample of this machine every few seconds."""

    def __init__(
        self,
        on_event: Callable[[Event], None] = lambda event: None,
        is_known_bad: Callable[[str], bool] = lambda address: False,
        own_port: int = 0,
        keep: int = 240,
    ):
        self.on_event, self.is_known_bad = on_event, is_known_bad
        self.own_port = own_port
        self.history: deque = deque(maxlen=keep)
        self.limited: str | None = None
        self._listeners: set[tuple[str, int]] | None = None
        self._last_network: tuple[float, int, int] | None = None
        self._reported: dict[str, float] = {}

    def sample(self) -> dict:
        """Measure load and network speed."""
        now, network = time.time(), psutil.net_io_counters()
        sent = received = 0.0
        if network and self._last_network:
            before, old_sent, old_received = self._last_network
            elapsed = max(now - before, 0.001)
            sent = max(0, network.bytes_sent - old_sent) / elapsed
            received = max(0, network.bytes_recv - old_received) / elapsed
        if network:
            self._last_network = (now, network.bytes_sent, network.bytes_recv)
        reading = {
            "at": now,
            "cpu": psutil.cpu_percent(),
            "memory": psutil.virtual_memory().percent,
            "disk": psutil.disk_usage("/").percent,
            "sent_per_second": round(sent),
            "received_per_second": round(received),
        }
        self.history.append(reading)
        return reading

    def describe(self) -> dict:
        """Name this machine and how long it has been up."""
        return {
            "name": socket.gethostname(),
            "system": f"{platform.system()} {platform.release()}",
            "up_since": psutil.boot_time(),
            "limited": self.limited,
        }

    def connections(self) -> list[dict]:
        """List connections to other machines and services that listen."""
        try:
            raw = psutil.net_connections(kind="inet")
            self.limited = None
        except (psutil.AccessDenied, PermissionError):
            self.limited = (
                "Trident can't list connections without administrator rights on this "
                "system."
            )
            return []
        names: dict[int, str] = {}
        found = []
        for item in raw:
            if not item.laddr:
                continue
            listening = item.status == psutil.CONN_LISTEN
            if not listening and not item.raddr:
                continue
            if item.pid and item.pid not in names:
                try:
                    names[item.pid] = psutil.Process(item.pid).name()
                except psutil.Error:
                    names[item.pid] = ""
            found.append(
                {
                    "listening": listening,
                    "local_address": item.laddr.ip,
                    "local_port": item.laddr.port,
                    "remote_address": item.raddr.ip if item.raddr else None,
                    "remote_port": item.raddr.port if item.raddr else None,
                    "program": names.get(item.pid or 0, "") or "unknown program",
                }
            )
        return found

    def tick(self) -> None:
        """Take one sample and report what changed."""
        self.sample()
        current = self.connections()
        self._check_listeners([item for item in current if item["listening"]])
        self._check_remotes([item for item in current if item["remote_address"]])

    def _check_listeners(self, listeners: list[dict]) -> None:
        seen = {(item["local_address"], item["local_port"]) for item in listeners}
        before, self._listeners = self._listeners, seen
        if before is None:
            return  # The first look is the baseline.
        for item in listeners:
            key = (item["local_address"], item["local_port"])
            if key in before or item["local_port"] == self.own_port:
                continue
            exposed = not ipaddress.ip_address(
                item["local_address"].split("%")[0]
            ).is_loopback
            self.on_event(
                Event(
                    "host",
                    f"{item['program']} started listening on port {item['local_port']}"
                    f" ({item['local_address']})",
                    None,
                    {"kind": "new_listener", "exposed": exposed},
                )
            )

    def _check_remotes(self, remotes: list[dict]) -> None:
        now = time.monotonic()
        for item in remotes:
            address = item["remote_address"].removeprefix("::ffff:").split("%")[0]
            if now - self._reported.get(address, -REPORT_AGAIN_AFTER) < (
                REPORT_AGAIN_AFTER
            ):
                continue
            if not self.is_known_bad(address):
                continue
            self._reported[address] = now
            self.on_event(
                Event(
                    "host",
                    f"{item['program']} is connected to {address} port "
                    f"{item['remote_port']}",
                    address,
                    {"kind": "connection", "known_bad": True},
                )
            )
