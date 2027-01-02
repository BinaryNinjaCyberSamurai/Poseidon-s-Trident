"""Poseidon's Trident on the command line: judge traffic, scan, train.

python PoseidonsTrident_Cybersecurity.py --pcap recording.pcap
python PoseidonsTrident_Cybersecurity.py --pcap recording.pcap --target 192.168.1.1
sudo python PoseidonsTrident_Cybersecurity.py --record 30
python PoseidonsTrident_Cybersecurity.py --mode vulnerability_assessment --target 127.0.0.1
python PoseidonsTrident_Cybersecurity.py --mode train --dataset flows.csv --label label
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from config_manager import ConfigError, Settings
from threat_detection import (
    DetectionError,
    ThreatDetector,
    build_windows,
    capture_live,
    read_capture,
)
from vulnerability_assessment import PortScanner, ScanError, resolve_target

SAMPLE = Path(__file__).parent / "samples" / "port-scan.pcap"


def load_and_preprocess_data(file_path) -> pd.DataFrame:
    """Read a CSV file and make it usable: no gaps, and only numbers as features."""
    data = pd.read_csv(file_path, skipinitialspace=True)
    data.columns = data.columns.str.strip()
    data = data.replace([float("inf"), float("-inf")], float("nan"))
    return data.dropna().drop_duplicates()


def train_threat_detection_model(data: pd.DataFrame, label_column: str = "label"):
    """Train on your own labelled data. Returns the model and the unseen test rows."""
    if label_column not in data.columns:
        raise DetectionError(f"The dataset has no column named {label_column!r}.")
    features = pd.get_dummies(data.drop(columns=label_column))
    labels = data[label_column].astype(str)
    if labels.nunique() < 2 or len(data) < 20:
        raise DetectionError("Training needs 20 rows and two different labels or more.")
    common = labels.value_counts().min() >= 2
    train_x, test_x, train_y, test_y = train_test_split(
        features,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels if common else None,
    )
    model = make_pipeline(
        StandardScaler(),
        RandomForestClassifier(
            n_estimators=100, random_state=42, class_weight="balanced"
        ),
    )
    model.fit(train_x, train_y)
    return model, test_x, test_y


def evaluate_model(model, test_x, test_y) -> float:
    """Print how well the model does on rows it hasn't seen."""
    predictions = model.predict(test_x)
    accuracy = accuracy_score(test_y, predictions)
    print(f"Accuracy on {len(test_y):,} rows it hasn't seen: {accuracy:.1%}\n")
    print(classification_report(test_y, predictions, zero_division=0))
    return accuracy


def judge_traffic(args) -> int:
    """Judge a recording or live traffic."""
    if args.record:
        print(f"Recording for {args.record} seconds.", file=sys.stderr)
        windows = capture_live(args.interface, args.record)
    else:
        path = args.pcap or SAMPLE
        if not args.pcap:
            print(
                "No recording given, so this is the sample port scan. Use --pcap FILE "
                "or --record SECONDS.",
                file=sys.stderr,
            )
        if not Path(path).is_file():
            raise DetectionError(f"Can't find {path}.")
        windows = build_windows(read_capture(path))
    if args.target:
        windows = [
            window
            for window in windows
            if args.target in (window.source, window.top_target)
        ]
    training = Path(args.dataset) if args.dataset else Settings.from_env().training_data
    verdicts = ThreatDetector(training).predict(windows)
    if args.json:
        print(json.dumps([verdict.as_dict() for verdict in verdicts], indent=2))
    else:
        for verdict in verdicts:
            kind = verdict.label if verdict.threat else "no threat"
            print(
                f"{verdict.start:%Y-%m-%d %H:%M} {verdict.source} to {verdict.target}: "
                f"{kind}, {verdict.confidence:.0%} sure"
            )
            if verdict.threat:
                for reason in verdict.reasons:
                    print(f"    {reason}")
        if not verdicts:
            print("There was no traffic to judge.")
    return 1 if any(verdict.threat for verdict in verdicts) else 0


def main(argv=None) -> int:
    """Run the command line tool. Exit code 1 means a threat was found."""
    parser = argparse.ArgumentParser(
        description="Judge network traffic, scan a machine or train a model."
    )
    parser.add_argument(
        "--mode",
        choices=["threat_detection", "vulnerability_assessment", "train"],
        default="threat_detection",
    )
    parser.add_argument("--target", help="only this address, or the machine to scan")
    parser.add_argument("--pcap", help="recording to judge")
    parser.add_argument(
        "--record", type=int, metavar="SECONDS", help="judge live traffic"
    )
    parser.add_argument("--interface", help="network interface for --record")
    parser.add_argument("--dataset", help="labelled CSV file to train on")
    parser.add_argument("--label", default="label", help="name of its label column")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    try:
        if args.mode == "train":
            if not args.dataset:
                parser.error("--mode train needs --dataset FILE")
            data = load_and_preprocess_data(args.dataset)
            evaluate_model(*train_threat_detection_model(data, args.label))
            return 0
        if args.mode == "vulnerability_assessment":
            allowed = Settings.from_env().scan_allowed_targets
            address = resolve_target(args.target or "127.0.0.1", allowed)
            findings = PortScanner().run(address)
            for item in findings:
                print(f"{item.severity.upper():8} {item.title}: {item.detail}")
            print(f"{len(findings)} findings" if findings else "Nothing found.")
            return 1 if any(i.severity in {"high", "critical"} for i in findings) else 0
        return judge_traffic(args)
    except (ConfigError, DetectionError, ScanError, OSError) as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
