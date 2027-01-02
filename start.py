"""Start Poseidon's Trident with one command on Windows, macOS or Linux.

The first time, this prepares a private Python environment and builds the
dashboard, which takes a few minutes. After that it starts right away.

    python start.py            web dashboard
    python start.py --desktop  desktop app
    python start.py --demo     either one, with a sample day to look around in
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENVIRONMENT = ROOT / ".venv"
PYTHON = ENVIRONMENT / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
DASHBOARD = ROOT / "frontend" / "build" / "index.html"


def fingerprint() -> str:
    """Change when the requirements or the Python version change."""
    content = (ROOT / "requirements.txt").read_bytes() + sys.version.encode()
    return hashlib.sha256(content).hexdigest()


def environment_works() -> bool:
    """Say whether the environment exists and has the Python that runs this."""
    command = [str(PYTHON), "-c", "import pip, sys; print(sys.version)"]
    try:
        answer = subprocess.run(command, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return False
    return answer.stdout.strip() == sys.version


def prepare_python() -> None:
    """Create the environment and install what Trident needs."""
    marker = ENVIRONMENT / "trident-ready"
    if marker.exists() and marker.read_text() == fingerprint():
        return
    print("Installing what Trident needs. This happens once.", flush=True)
    if not environment_works():
        venv.create(ENVIRONMENT, with_pip=True, clear=ENVIRONMENT.exists())
    subprocess.run(
        [
            str(PYTHON),
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "-r",
            str(ROOT / "requirements.txt"),
        ],
        check=True,
    )
    marker.write_text(fingerprint())


def newest_source() -> float:
    """Return when the dashboard's code last changed."""
    files = [ROOT / "frontend" / "package-lock.json", ROOT / "frontend" / "index.html"]
    files += (ROOT / "frontend" / "src").rglob("*")
    return max(path.stat().st_mtime for path in files if path.is_file())


def prepare_dashboard() -> None:
    """Build the dashboard when it is missing or out of date."""
    if DASHBOARD.exists() and DASHBOARD.stat().st_mtime >= newest_source():
        return
    npm = shutil.which("npm")
    if not npm:
        if DASHBOARD.exists():
            return
        sys.exit(
            "The dashboard still has to be built, which needs Node.js 22.12 or newer.\n"
            "Get it from https://nodejs.org and run this again. Or use Docker, which "
            "brings everything: docker compose up"
        )
    print("Building the dashboard.", flush=True)
    frontend = str(ROOT / "frontend")
    subprocess.run([npm, "ci", "--no-fund", "--no-audit"], cwd=frontend, check=True)
    subprocess.run([npm, "run", "build"], cwd=frontend, check=True)


def has_screen() -> bool:
    """Say whether a browser can open here, which it can't on most servers."""
    if sys.platform in {"win32", "darwin"}:
        return sys.stdout.isatty()
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def main() -> int:
    """Prepare everything, then hand over to Trident."""
    parser = argparse.ArgumentParser(description="Prepare and start Trident.")
    parser.add_argument(
        "--desktop", action="store_true", help="start the desktop app instead"
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="use a fresh sample day, kept apart from your own data",
    )
    options = parser.parse_args()
    if sys.version_info < (3, 12):
        sys.exit(
            "Trident needs Python 3.12 or newer. You have " + sys.version.split()[0]
        )
    try:
        prepare_python()
        if not options.desktop:
            prepare_dashboard()
    except subprocess.CalledProcessError as error:
        sys.exit(f"That didn't work. This command failed: {' '.join(error.cmd)}")
    try:
        if options.demo:
            sample = ROOT / "data" / "demo"
            shutil.rmtree(sample, ignore_errors=True)
            os.environ["DATA_DIR"] = str(sample)
            subprocess.run([str(PYTHON), "tools/demo_data.py"], cwd=ROOT, check=True)
        program = ["UI.py"] if options.desktop else ["app.py"]
        if not options.desktop and has_screen():
            program.append("--open")
        return subprocess.run([str(PYTHON), *program], cwd=ROOT).returncode
    except subprocess.CalledProcessError as error:
        return error.returncode
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
