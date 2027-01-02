"""The traffic model, on generated traffic and on real recordings."""

import csv

import pytest

from conftest import ROOT
from PoseidonsTrident_Cybersecurity import main
from threat_detection import (
    FEATURES,
    DetectionError,
    ThreatDetector,
    build_windows,
    detect_threats,
    generated_dataset,
    parse_packet,
    read_capture,
)

SAMPLES = ROOT / "samples"


@pytest.fixture(scope="module")
def detector():
    detector = ThreatDetector()
    detector.train()
    return detector


def test_nothing_in_nothing_out():
    assert detect_threats([]) == []


@pytest.mark.parametrize(
    "recording, label",
    [
        ("port-scan.pcap", "port scan"),
        ("password-guessing.pcap", "password guessing"),
        ("everyday-browsing.pcap", None),
    ],
)
def test_real_recordings(detector, recording, label):
    """These were recorded from real tools, which the model never learned from."""
    verdicts = detector.predict(build_windows(read_capture(SAMPLES / recording)))
    threats = {verdict.label for verdict in verdicts if verdict.threat}
    assert threats == ({label} if label else set())
    assert all(verdict.reasons for verdict in verdicts if verdict.threat)


def test_unseen_generated_traffic(detector):
    rows, labels = generated_dataset(rows=1500, seed=99)
    predicted = detector.model.predict(rows)
    assert (predicted == labels).mean() > 0.97


def tcp(source, target, sport, dport, flags, size=60):
    return (source, sport, target, dport, 6, flags, size)


def test_answers_are_credited_to_whoever_started():
    packets = [
        (0.0, tcp("10.0.0.1", "10.0.0.2", 50000, 443, 0x02)),
        (0.1, tcp("10.0.0.2", "10.0.0.1", 443, 50000, 0x12)),
        (0.2, tcp("10.0.0.1", "10.0.0.2", 50000, 443, 0x18, 500)),
        (0.3, tcp("10.0.0.2", "10.0.0.1", 443, 50000, 0x18, 1400)),
        (0.4, tcp("10.0.0.1", "10.0.0.2", 50001, 23, 0x02)),
        (0.5, tcp("10.0.0.2", "10.0.0.1", 23, 50001, 0x14)),
    ]
    (window,) = build_windows(packets)
    assert window.source == "10.0.0.1" and window.top_target == "10.0.0.2"
    assert window.values["connections"] == 2 and window.values["ports"] == 2
    assert window.values["unanswered_share"] == 0.5
    assert window.values["login_share"] == 0.5
    assert window.values["bytes_sent"] == 620


def test_glued_packets_are_counted_as_several():
    packets = [(0.0, tcp("10.0.0.1", "10.0.0.2", 50000, 443, 0x18, 14600))]
    (window,) = build_windows(packets)
    assert window.values["average_packet"] == 1460


def test_broken_packets_are_skipped():
    assert parse_packet(1, b"") is None
    assert parse_packet(1, b"\0" * 12 + b"\x08\x06" + b"\0" * 40) is None  # ARP
    assert parse_packet(999, b"\x45" * 60) is None
    assert parse_packet(101, b"\x45" + b"\0" * 10) is None


def test_files_that_are_no_recordings(tmp_path):
    path = tmp_path / "x.pcap"
    path.write_bytes(b"hello")
    with pytest.raises(DetectionError, match="capture file"):
        list(read_capture(path))


def write_flows(path, rows=400, **change):
    data, labels = generated_dataset(rows, 5)
    with open(path, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([*FEATURES, change.get("name", "label")])
        for row, label in zip(data, labels):
            writer.writerow([*map(float, row), change.get("label", label)])


def test_learning_from_your_own_traffic(tmp_path):
    path = tmp_path / "flows.csv"
    write_flows(path)
    detector = ThreatDetector(path)
    assert detector.train()["origin"] == "your data"
    for change, problem in (
        ({"name": "kind"}, "no column"),
        ({"label": "sharks"}, "label 'sharks'"),
        ({"label": "normal"}, "different labels"),
        ({"rows": 20}, "at least 50"),
    ):
        write_flows(path, **change)
        with pytest.raises(DetectionError, match=problem):
            ThreatDetector(path).train()


def test_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    assert main(["--pcap", str(SAMPLES / "port-scan.pcap")]) == 1
    assert "port scan" in capsys.readouterr().out
    assert main(["--pcap", str(SAMPLES / "everyday-browsing.pcap")]) == 0
    nobody = ["--pcap", str(SAMPLES / "port-scan.pcap"), "--target", "192.0.2.1"]
    assert main(nobody) == 0
    assert main(["--pcap", str(tmp_path / "missing.pcap")]) == 2
    write_flows(tmp_path / "flows.csv")
    train = ["--mode", "train", "--dataset", str(tmp_path / "flows.csv")]
    assert main(train) == 0
    assert "Accuracy" in capsys.readouterr().out
    assert main([*train, "--label", "nope"]) == 2
