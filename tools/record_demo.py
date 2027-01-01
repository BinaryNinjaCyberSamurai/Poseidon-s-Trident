"""Record the answers that the online demo of the dashboard gives.

The demo has no server. It replays what the real API said about the sample day
from ``demo_data.py``. Run this after changing the API or the sample data::

    python tools/record_demo.py
    npm --prefix frontend run build:demo
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402
from config_manager import Settings  # noqa: E402
from tools.demo_data import PASSWORD, fill  # noqa: E402
from trident import Trident  # noqa: E402

OUTPUT = ROOT / "frontend" / "src" / "demo-data.json"
# What the demo company's shop depends on. Real packages with real advisories.
SHOP = b"flask==2.2.2\njinja2==3.1.2\nrequests==2.31.0\ngunicorn==20.1.0\n"


def sample_text() -> str:
    """Return the sample that the data loss page offers."""
    page = (ROOT / "frontend" / "src" / "pages" / "DataLoss.tsx").read_text("utf-8")
    return re.search(r"const SAMPLE = `(.*?)`;", page, re.S)[1]


def main() -> int:
    """Record everything and write it next to the demo's code."""
    with tempfile.TemporaryDirectory() as folder:
        engine = Trident(Settings.from_env({"DATA_DIR": folder}))
        fill(engine)
        engine.intel.refresh_feed("ipsum")
        engine.monitor.describe = lambda: {
            "name": "harbour-web-1",
            "system": "Linux 6.12",
            "up_since": time.time() - 23 * 86400,
            "limited": None,
        }
        engine.monitor.connections = lambda: [
            {
                "listening": False,
                "local_address": "192.168.20.5",
                "local_port": 50000 + number,
                "remote_address": address,
                "remote_port": port,
                "program": program,
            }
            for number, (program, address, port) in enumerate(
                [
                    ("nginx", "203.0.113.18", 51522),
                    ("nginx", "203.0.113.57", 40110),
                    ("postgres", "192.168.20.6", 5432),
                    ("sshd", "192.168.20.14", 52044),
                ]
            )
        ]
        client = create_app(engine).test_client()
        answers: dict[str, object] = {}

        def record(method: str, path: str, **options) -> dict:
            response = client.open(f"/api{path}", method=method, **options)
            if response.status_code >= 300:
                raise SystemExit(f"{method} {path}: {response.get_data(as_text=True)}")
            return response.get_json()

        session = record(
            "POST", "/login", json={"username": "marina", "password": PASSWORD}
        )
        token = {"X-CSRF-Token": session.pop("csrf_token")}
        answers["GET /session"] = session
        number = record(
            "POST",
            "/scans",
            headers=token,
            data={"files": (BytesIO(SHOP), "requirements.txt")},
        )["id"]
        while (
            next(
                scan
                for scan in record("GET", "/scans")["scans"]
                if scan["id"] == number
            )["status"]
            == "running"
        ):
            time.sleep(0.3)
        for path in (
            "/overview",
            "/incidents?status=active",
            "/incidents?status=resolved",
            "/events",
            "/rules",
            "/traffic/model",
            "/intel",
            "/scans",
            "/firewall",
            "/activity",
            "/activity/verify",
            "/users",
            "/people",
            "/settings",
            "/account/tokens",
        ):
            answers[f"GET {path}"] = record("GET", path)
        for kind in ("active", "resolved"):
            for row in answers[f"GET /incidents?status={kind}"]["incidents"]:
                path = f"/incidents/{row['id']}"
                answers[f"GET {path}"] = record("GET", path)
        for sample in ("port-scan", "password-guessing", "everyday-browsing"):
            answers[f"POST /traffic/check {sample}"] = record(
                "POST", "/traffic/check", headers=token, json={"sample": sample}
            )
        answers["POST /check-log"] = record(
            "POST", "/check-log", headers=token, json={"sample": "web-server"}
        )
        answers["POST /dlp"] = record(
            "POST", "/dlp", headers=token, json={"text": sample_text()}
        )
        engine.stop()
        engine.db.engine.dispose()
    recording = {
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "answers": answers,
    }
    OUTPUT.write_text(
        json.dumps(recording, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    print(f"Recorded {len(answers)} answers, {OUTPUT.stat().st_size // 1024} KB.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
