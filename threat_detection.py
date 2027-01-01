"""Machine-learning threat detection on network traffic.

Traffic is grouped by who started it, one minute at a time. A Random Forest
then decides whether each minute looks normal or like one of four attacks, and
every verdict comes with the numbers behind it.

Out of the box the model learns from generated traffic, because no dataset can
be shipped that fits your network. Point ``TRAINING_DATA`` at a CSV file of your
own traffic, with the columns in ``FEATURES`` plus ``label``, to replace it.
"""

from __future__ import annotations

import csv
import ipaddress
import logging
import math
import struct
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

import numpy as np

logger = logging.getLogger(__name__)

FEATURES = (
    "connections",
    "hosts",
    "ports",
    "packets_per_second",
    "bytes_sent",
    "bytes_received",
    "average_packet",
    "unanswered_share",
    "login_share",
    "sent_share",
)
NORMAL = "normal"
CLASSES = (NORMAL, "port scan", "password guessing", "flood", "data exfiltration")
SEVERITY = {
    "port scan": "medium",
    "password guessing": "high",
    "flood": "high",
    "data exfiltration": "critical",
}
TECHNIQUE = {
    "port scan": "T1046",
    "password guessing": "T1110",
    "flood": "T1498",
    "data exfiltration": "T1048",
}
ADVICE = {
    "port scan": "Close ports you don't need, and block the address if you don't "
    "know it.",
    "password guessing": "Turn on two-factor authentication or key-only sign-in for "
    "the service, and block the address.",
    "flood": "Limit the rate of new connections at your firewall or hosting provider.",
    "data exfiltration": "Find out which program sent this data and where it went. "
    "Disconnect the machine if you can't explain it.",
}
LOGIN_PORTS = {21, 22, 23, 513, 3389, 5900, 5985, 5986}
WINDOW_SECONDS = 60
CONFIDENCE_NEEDED = 0.6
MAX_PACKETS = 1_000_000


class DetectionError(ValueError):
    """Traffic or training data couldn't be used. Safe to show to people."""


# --- Generated training traffic ----------------------------------------------


def _between(rng, low: float, high: float, size: int) -> np.ndarray:
    """Draw values spread evenly across orders of magnitude."""
    return np.exp(rng.uniform(np.log(low), np.log(high), size))


def _profile(rng, size: int, **ranges) -> np.ndarray:
    """Build rows from a (low, high) range per quantity."""
    connections = np.maximum(1, _between(rng, *ranges["connections"], size).round())
    hosts = np.minimum(connections, _between(rng, *ranges["hosts"], size).round())
    ports = np.minimum(connections, _between(rng, *ranges["ports"], size).round())
    sent = _between(rng, *ranges["sent"], size) * (
        connections if ranges.get("per_connection") else 1
    )
    received = _between(rng, *ranges["received"], size) * (
        connections if ranges.get("per_connection") else 1
    )
    packet = rng.uniform(*ranges["packet"], size)
    packets = np.maximum(connections, sent / packet)
    sent = packets * packet
    # Traffic comes in bursts, so the rate covers only the active seconds.
    active_seconds = _between(rng, 1, WINDOW_SECONDS, size)
    return np.column_stack(
        [
            connections,
            np.maximum(1, hosts),
            np.maximum(1, ports),
            packets / active_seconds,
            sent,
            received,
            packet,
            rng.uniform(*ranges["unanswered"], size),
            rng.uniform(*ranges["login"], size),
            sent / (sent + received),
        ]
    )


_KB, _MB, _GB = 1e3, 1e6, 1e9

# Several kinds of everyday traffic, so "normal" isn't only web browsing.
_NORMAL_PROFILES = (
    dict(
        connections=(1, 6),
        hosts=(1, 3),
        ports=(1, 3),
        sent=(60, 20 * _KB),
        received=(60, 60 * _KB),
        packet=(50, 400),
        unanswered=(0, 0.3),
        login=(0, 0),
    ),
    dict(
        connections=(5, 120),
        hosts=(3, 50),
        ports=(1, 5),
        sent=(5 * _KB, 2 * _MB),
        received=(50 * _KB, 80 * _MB),
        packet=(60, 500),
        unanswered=(0, 0.12),
        login=(0, 0),
    ),
    dict(
        connections=(1, 8),
        hosts=(1, 4),
        ports=(1, 2),
        sent=(50 * _KB, 4 * _MB),
        received=(5 * _MB, 400 * _MB),
        packet=(52, 120),
        unanswered=(0, 0.05),
        login=(0, 0),
    ),
    dict(
        connections=(1, 4),
        hosts=(1, 3),
        ports=(1, 2),
        sent=(2 * _KB, 3 * _MB),
        received=(2 * _KB, 20 * _MB),
        packet=(60, 400),
        unanswered=(0, 0.25),
        login=(0.5, 1),
    ),
    dict(
        connections=(40, 600),
        hosts=(1, 8),
        ports=(1, 2),
        sent=(3 * _KB, 80 * _KB),
        received=(5 * _KB, 300 * _KB),
        packet=(60, 110),
        unanswered=(0, 0.08),
        login=(0, 0),
    ),
    dict(
        connections=(20, 250),
        hosts=(15, 200),
        ports=(1, 3),
        sent=(5 * _KB, _MB),
        received=(5 * _KB, 3 * _MB),
        packet=(60, 250),
        unanswered=(0, 0.15),
        login=(0, 0.1),
    ),
    dict(
        connections=(1, 10),
        hosts=(1, 4),
        ports=(1, 3),
        sent=(500 * _KB, 90 * _MB),
        received=(20 * _KB, 90 * _MB),
        packet=(500, 1400),
        unanswered=(0, 0.05),
        login=(0, 0.2),
    ),
)
_ATTACK_PROFILES = {
    "port scan": (
        dict(connections=(60, 20000), hosts=(1, 2), ports=(50, 20000), sent=(40, 80),
             received=(0.5, 70), packet=(40, 66), unanswered=(0.75, 1), login=(0, 0.12),
             per_connection=True),
        dict(connections=(60, 8000), hosts=(60, 8000), ports=(1, 6), sent=(40, 80),
             received=(0.5, 60), packet=(40, 66), unanswered=(0.55, 1), login=(0, 1),
             per_connection=True),
        dict(connections=(18, 80), hosts=(1, 2), ports=(16, 70), sent=(40, 400),
             received=(1, 400), packet=(40, 90), unanswered=(0.6, 1), login=(0, 0.3),
             per_connection=True),
    ),
    "password guessing": (
        dict(connections=(12, 1500), hosts=(1, 4), ports=(1, 2), sent=(900, 5 * _KB),
             received=(900, 6 * _KB), packet=(60, 400), unanswered=(0, 0.2),
             login=(0.9, 1), per_connection=True),
    ),
    "flood": (
        dict(connections=(2500, 200000), hosts=(1, 2), ports=(1, 2), sent=(40, 80),
             received=(0.5, 60), packet=(40, 74), unanswered=(0.5, 1), login=(0, 0.05),
             per_connection=True),
        dict(connections=(1500, 60000), hosts=(1, 2), ports=(1, 2), sent=(300, 2 * _KB),
             received=(50, 4 * _KB), packet=(70, 700), unanswered=(0, 0.9),
             login=(0, 0), per_connection=True),
        dict(connections=(1, 50), hosts=(1, 2), ports=(1, 50),
             sent=(150 * _MB, 8 * _GB), received=(40, 50 * _KB), packet=(60, 600),
             unanswered=(0.6, 1), login=(0, 0)),
    ),
    "data exfiltration": (
        dict(connections=(1, 25), hosts=(1, 2), ports=(1, 2),
             sent=(70 * _MB, 6 * _GB), received=(50 * _KB, 15 * _MB),
             packet=(900, 1460), unanswered=(0, 0.1), login=(0, 1)),
    ),
}  # fmt: skip


def generated_dataset(rows: int = 9000, seed: int = 7) -> tuple[np.ndarray, np.ndarray]:
    """Generate labelled traffic: half normal, half attacks."""
    rng = np.random.default_rng(seed)
    parts, labels = [], []
    plan = [(NORMAL, _NORMAL_PROFILES, rows // 2)]
    share = rows // 2 // len(_ATTACK_PROFILES)
    plan += [(name, profiles, share) for name, profiles in _ATTACK_PROFILES.items()]
    for name, profiles, total in plan:
        for profile in profiles:
            size = total // len(profiles)
            parts.append(_profile(rng, size, **profile))
            labels += [name] * size
    return np.vstack(parts), np.array(labels)


def load_training_csv(path: str | Path) -> tuple[np.ndarray, np.ndarray]:
    """Read your own labelled traffic."""
    rows, labels = [], []
    try:
        with open(path, newline="", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)
            missing = [
                name
                for name in (*FEATURES, "label")
                if name not in (reader.fieldnames or [])
            ]
            if missing:
                raise DetectionError(
                    f"The training data has no column named {missing[0]!r}."
                )
            for number, row in enumerate(reader, start=2):
                try:
                    values = [float(row[name]) for name in FEATURES]
                except (TypeError, ValueError):
                    raise DetectionError(
                        f"Line {number} of the training data has a value that isn't "
                        "a number."
                    ) from None
                label = (row["label"] or "").strip().lower()
                if label not in CLASSES:
                    raise DetectionError(
                        f"Line {number} has the label {label!r}. Use one of: "
                        f"{', '.join(CLASSES)}."
                    )
                rows.append(values)
                labels.append(label)
    except (OSError, UnicodeDecodeError) as error:
        raise DetectionError(f"Can't read the training data: {error}") from None
    if len(rows) < 50 or len(set(labels)) < 2:
        raise DetectionError(
            "Training needs at least 50 rows and at least two different labels."
        )
    return np.array(rows), np.array(labels)


# --- Reading traffic ---------------------------------------------------------


@dataclass
class Window:
    """One minute of traffic that one address started."""

    source: str
    start: datetime
    values: dict[str, float]
    top_target: str = ""


@dataclass
class _Flow:
    initiator: str
    target: str
    port: int
    protocol: int
    sent: int = 0
    received: int = 0
    packets_sent: int = 0
    saw_syn: bool = False
    accepted: bool = False


def _ip_payload(link_type: int, frame: bytes) -> bytes | None:
    """Strip the link-layer header that this kind of capture uses."""
    if link_type == 1:  # Ethernet, perhaps with VLAN tags
        offset = 12
        while frame[offset : offset + 2] in (b"\x81\x00", b"\x88\xa8"):
            offset += 4
        if frame[offset : offset + 2] in (b"\x08\x00", b"\x86\xdd"):
            return frame[offset + 2 :]
        return None
    if link_type == 113:  # Linux "any" interface
        return frame[16:]
    if link_type == 276:  # Linux "any" interface, version 2
        return frame[20:]
    if link_type in (0, 108):  # BSD and macOS loopback
        return frame[4:]
    if link_type in (12, 14, 101, 228, 229):  # raw IP
        return frame
    return None


def parse_packet(link_type: int, frame: bytes) -> tuple | None:
    """Return (source, source port, target, target port, protocol, flags, size)."""
    data = _ip_payload(link_type, frame)
    if not data or len(data) < 20:
        return None
    version = data[0] >> 4
    if version == 4:
        header = (data[0] & 15) * 4
        size, protocol = struct.unpack("!H", data[2:4])[0], data[9]
        source, target = ipaddress.IPv4Address(data[12:16]), ipaddress.IPv4Address(
            data[16:20]
        )
        if struct.unpack("!H", data[6:8])[0] & 0x1FFF:
            return None  # A later fragment has no port numbers.
    elif version == 6 and len(data) >= 40:
        header, size, protocol = 40, struct.unpack("!H", data[4:6])[0] + 40, data[6]
        source, target = ipaddress.IPv6Address(data[8:24]), ipaddress.IPv6Address(
            data[24:40]
        )
    else:
        return None
    ports, flags, rest = (0, 0), 0, data[header:]
    if protocol in (6, 17) and len(rest) >= 4:
        ports = struct.unpack("!HH", rest[:4])
        if protocol == 6 and len(rest) >= 14:
            flags = rest[13]
    # Cards that offload work report 0 for very large packets.
    return (
        str(source),
        ports[0],
        str(target),
        ports[1],
        protocol,
        flags,
        size or len(data),
    )


def read_capture(path: str | Path) -> Iterator[tuple[float, tuple]]:
    """Yield (time, packet) from a .pcap or .pcapng file."""
    from scapy.error import Scapy_Exception
    from scapy.utils import RawPcapReader

    try:
        with open(path, "rb") as file, RawPcapReader(file) as reader:
            for count, (frame, meta) in enumerate(reader):
                if count >= MAX_PACKETS:
                    logger.warning("Stopped after %d packets.", MAX_PACKETS)
                    return
                if hasattr(meta, "sec"):
                    unit = 1e9 if getattr(reader, "nano", False) else 1e6
                    at = meta.sec + meta.usec / unit
                    link_type = reader.linktype
                else:
                    at = ((meta.tshigh or 0) << 32 | (meta.tslow or 0)) / meta.tsresol
                    link_type = meta.linktype
                if parsed := parse_packet(link_type, frame):
                    yield at, parsed
    except (Scapy_Exception, EOFError, struct.error, ValueError) as error:
        logger.info("Capture rejected: %s", error)
        raise DetectionError(
            "This isn't a capture file. Use .pcap or .pcapng, for example from "
            "Wireshark or tcpdump."
        ) from None


def build_windows(packets: Iterable[tuple[float, tuple]]) -> list[Window]:
    """Group packets by minute and by the address that started the connection."""
    flows: dict[tuple, _Flow] = {}
    per_window: dict[tuple, dict[tuple, _Flow]] = defaultdict(dict)
    first_last: dict[tuple, list[float]] = {}
    for at, (
        source,
        source_port,
        target,
        target_port,
        protocol,
        flags,
        size,
    ) in packets:
        minute = int(at // WINDOW_SECONDS)
        forward = (source, source_port, target, target_port, protocol)
        backward = (target, target_port, source, source_port, protocol)
        opens = protocol == 6 and flags & 0x12 == 0x02
        if forward in flows and not (opens and not flows[forward].saw_syn):
            initiator, key = flows[forward].initiator, forward
        elif backward in flows:
            initiator, key = flows[backward].initiator, backward
        else:
            # Without a SYN, assume the side with the high port is the client.
            started = opens or protocol != 6 or source_port >= target_port
            initiator = source if started else target
            key = forward if started else backward
            if flags & 0x12 == 0x12:  # a SYN-ACK always comes from the server
                initiator, key = target, backward
            flows[key] = _Flow(initiator, key[2], key[3], protocol)
        window = (initiator, minute)
        flow = per_window[window].get(key)
        if flow is None:
            flow = per_window[window][key] = _Flow(initiator, key[2], key[3], protocol)
            flow.accepted = flows[key].accepted
        # Network cards can hand over many packets glued together as one.
        pieces = 1 if size <= 1500 else math.ceil(size / 1460)
        if source == initiator:
            flow.sent += size
            flow.packets_sent += pieces
            if opens:
                flow.saw_syn = flows[key].saw_syn = True
        else:
            flow.received += size
            if not flags & 0x04:  # anything but a reset counts as an answer
                flow.accepted = flows[key].accepted = True
        span = first_last.setdefault(window, [at, at])
        span[1] = at

    windows = []
    for (initiator, minute), started in per_window.items():
        group = list(started.values())
        packets_sent = sum(flow.packets_sent for flow in group)
        if not packets_sent:
            continue
        sent = sum(flow.sent for flow in group)
        received = sum(flow.received for flow in group)
        first, last = first_last[(initiator, minute)]
        targets: dict[str, int] = defaultdict(int)
        for flow in group:
            targets[flow.target] += flow.packets_sent
        windows.append(
            Window(
                initiator,
                datetime.fromtimestamp(first, timezone.utc),
                {
                    "connections": len(group),
                    "hosts": len(targets),
                    "ports": len({flow.port for flow in group}),
                    "packets_per_second": packets_sent / max(1.0, last - first),
                    "bytes_sent": sent,
                    "bytes_received": received,
                    "average_packet": sent / packets_sent,
                    "unanswered_share": sum(not flow.accepted for flow in group)
                    / len(group),
                    "login_share": sum(flow.port in LOGIN_PORTS for flow in group)
                    / len(group),
                    "sent_share": sent / max(1, sent + received),
                },
                max(targets, key=targets.get),
            )
        )
    windows.sort(key=lambda window: window.start)
    return windows


def capture_live(interface: str | None, seconds: int) -> list[Window]:
    """Record this machine's traffic for a while. Needs administrator rights."""
    from scapy.sendrecv import sniff

    packets: list[tuple[float, tuple]] = []

    def keep(packet) -> None:
        if parsed := parse_packet(1, bytes(packet)):
            packets.append((float(packet.time), parsed))

    try:
        sniff(
            iface=interface, prn=keep, store=False, timeout=seconds, count=MAX_PACKETS
        )
    except (OSError, PermissionError, ValueError, RuntimeError) as error:
        logger.info("Live capture failed: %s", error)
        raise DetectionError(
            "Recording live traffic needs administrator rights on this machine. "
            "You can check a capture file instead."
        ) from None
    return build_windows(packets)


# --- The model ---------------------------------------------------------------


@dataclass
class Verdict:
    """What the model thinks of one window."""

    source: str
    start: datetime
    target: str
    label: str
    confidence: float
    threat: bool
    reasons: list[str] = field(default_factory=list)
    values: dict[str, float] = field(default_factory=dict)

    @property
    def severity(self) -> str | None:
        """Return how serious this is, or None for normal traffic."""
        return SEVERITY[self.label] if self.threat else None

    def as_dict(self) -> dict:
        """Return plain data for the API."""
        return {
            "source": self.source,
            "start": self.start.isoformat(),
            "target": self.target,
            "label": self.label,
            "confidence": round(self.confidence, 3),
            "threat": self.threat,
            "severity": self.severity,
            "technique": TECHNIQUE.get(self.label) if self.threat else None,
            "advice": ADVICE.get(self.label, "") if self.threat else "",
            "reasons": self.reasons,
            "values": {name: round(value, 3) for name, value in self.values.items()},
        }


def readable_bytes(count: float) -> str:
    """Format 1500000 as 1.5 MB."""
    for unit in ("bytes", "KB", "MB", "GB"):
        if count < 1000 or unit == "GB":
            return f"{count:.0f} {unit}" if unit == "bytes" else f"{count:.1f} {unit}"
        count /= 1000
    return ""


class ThreatDetector:
    """A Random Forest that explains its verdicts."""

    def __init__(self, training_data: Path | None = None):
        self.training_data = training_data
        self._lock = threading.Lock()
        self._training = threading.Lock()
        self.model = None
        self.info: dict = {}

    def train(self) -> dict:
        """Train, and measure the result on rows the model hasn't seen."""
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import classification_report
        from sklearn.model_selection import train_test_split

        if self.training_data:
            rows, labels = load_training_csv(self.training_data)
            origin = "your data"
        else:
            rows, labels = generated_dataset()
            origin = "generated traffic"
        counts = {name: int((labels == name).sum()) for name in set(labels)}
        stratify = labels if min(counts.values()) >= 2 else None
        train_x, test_x, train_y, test_y = train_test_split(
            rows, labels, test_size=0.25, random_state=7, stratify=stratify
        )
        model = RandomForestClassifier(
            n_estimators=150,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=7,
            n_jobs=1,
        )
        model.fit(train_x, train_y)
        report = classification_report(
            test_y, model.predict(test_x), output_dict=True, zero_division=0
        )
        normal = train_x[train_y == NORMAL]
        reference = normal if len(normal) else train_x
        info = {
            "origin": origin,
            "rows": len(rows),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "accuracy": round(report["accuracy"], 4),
            "classes": [
                {
                    "label": name,
                    "rows": counts[name],
                    "precision": round(report[name]["precision"], 4),
                    "recall": round(report[name]["recall"], 4),
                }
                for name in CLASSES
                if name in counts and name in report
            ],
            "importance": dict(
                zip(
                    FEATURES, (round(v, 4) for v in model.feature_importances_.tolist())
                )
            ),
        }
        with self._lock:
            self.model = model
            self._high = dict(zip(FEATURES, np.percentile(reference, 99, axis=0)))
            self.info = info
        return info

    def ensure_trained(self) -> None:
        """Train once, no matter how many requests ask for it together."""
        with self._training:
            if self.model is None:
                self.train()

    def predict(self, windows: list[Window]) -> list[Verdict]:
        """Judge each window."""
        if not windows:
            return []
        self.ensure_trained()
        rows = np.array([[w.values[name] for name in FEATURES] for w in windows])
        with self._lock:
            chances, names = self.model.predict_proba(rows), list(self.model.classes_)
        verdicts = []
        for window, chance in zip(windows, chances):
            best = int(chance.argmax())
            label, confidence = names[best], float(chance[best])
            threat = label != NORMAL and confidence >= CONFIDENCE_NEEDED
            verdicts.append(
                Verdict(
                    window.source,
                    window.start,
                    window.top_target,
                    label,
                    confidence,
                    threat,
                    self._reasons(window.values) if label != NORMAL else [],
                    window.values,
                )
            )
        return verdicts

    def _reasons(self, values: dict[str, float]) -> list[str]:
        """Say which numbers stand out from normal traffic, strongest first."""
        high, reasons = self._high, []
        sentences = {
            "ports": ("Tried {v:,.0f} different ports in a minute", "{n:,.0f}"),
            "hosts": ("Contacted {v:,.0f} machines in a minute", "{n:,.0f}"),
            "connections": ("Opened {v:,.0f} connections in a minute", "{n:,.0f}"),
            "packets_per_second": ("Sent {v:,.0f} packets a second", "{n:,.0f}"),
        }
        for name in FEATURES:
            value, normal = float(values[name]), float(high[name])
            if name in sentences and value > normal:
                sentence, limit = sentences[name]
                text = sentence.format(v=value) + (
                    f". Normal traffic stays under {limit.format(n=max(1, normal))}."
                )
                reasons.append((value / max(normal, 1), text))
            elif name == "bytes_sent" and value > normal:
                text = (
                    f"Sent {readable_bytes(value)} in a minute. Normal traffic stays "
                    f"under {readable_bytes(normal)}."
                )
                reasons.append((value / max(normal, 1), text))
            elif name == "unanswered_share" and value > max(normal, 0.4):
                text = f"{value:.0%} of its connections were refused or ignored."
                reasons.append((1.5 + value, text))
            elif name == "login_share" and value > 0.6 and values["connections"] >= 10:
                text = f"{value:.0%} of its connections went to remote sign-in ports."
                reasons.append((1.5 + value, text))
            elif name == "sent_share" and value > 0.9 and values["bytes_sent"] > 5e7:
                text = f"{value:.0%} of the traffic was going out."
                reasons.append((1.2, text))
        reasons.sort(reverse=True)
        return [text for _, text in reasons[:3]]


_shared_detector = ThreatDetector()


def detect_threats(data: Iterable[dict]) -> list[dict]:
    """Judge rows of traffic features. Each row needs the keys in ``FEATURES``."""
    now = datetime.now(timezone.utc)
    windows = [
        Window(
            str(row.get("source", "unknown")), now, {n: float(row[n]) for n in FEATURES}
        )
        for row in data
    ]
    return [verdict.as_dict() for verdict in _shared_detector.predict(windows)]
