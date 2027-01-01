"""Send the logs of another machine to Poseidon's Trident.

Run it on a web server or SSH host. It follows log files and sends new lines to
Trident, which checks them like its own. Create a token for it in the dashboard,
under "Your account", that may only send events.

    export TRIDENT_TOKEN=...
    python client.py --server https://trident.example:5443 /var/log/auth.log

Add ``--ca trident-cert.pem`` when Trident uses the certificate it made itself.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections import deque
from urllib.parse import urlsplit

import requests

from ids import LogFollower

BATCH = 500
KEEP = 50_000


class RefusedError(Exception):
    """Trident refused the lines for good, so sending them again is useless."""


def send(server: str, token: str, lines: list[str], ca: str | None = None) -> dict:
    """Send lines once. Connection problems raise, so that they are sent later."""
    response = requests.post(
        f"{server.rstrip('/')}/api/events",
        json={"lines": lines},
        headers={"Authorization": f"Bearer {token}"},
        timeout=20,
        verify=ca or True,
        allow_redirects=False,
    )
    if response.status_code in {400, 401, 403}:
        raise RefusedError(response.json().get("error", "Trident refused the lines."))
    response.raise_for_status()
    return response.json()


def check_server(server: str) -> str | None:
    """Return why this address is unsafe, or None."""
    parts = urlsplit(server)
    if parts.scheme == "https":
        return None
    if parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1", "::1"}:
        return None
    return "Use https://, or the token and your logs can be read on the way."


def main(argv=None) -> int:
    """Follow log files until someone stops it."""
    parser = argparse.ArgumentParser(description="Send log files to Trident.")
    parser.add_argument("files", nargs="+", help="log files to follow")
    parser.add_argument("--server", required=True, help="for example https://host:5443")
    parser.add_argument("--ca", help="certificate file to trust")
    parser.add_argument("--from-start", action="store_true", help="send old lines too")
    parser.add_argument(
        "--once", action="store_true", help="send what is there, then stop"
    )
    args = parser.parse_args(argv)
    token = os.environ.get("TRIDENT_TOKEN", "")
    if not token:
        print("Put the API token in the variable TRIDENT_TOKEN.", file=sys.stderr)
        return 2
    if problem := check_server(args.server):
        print(problem, file=sys.stderr)
        return 2
    followers = [
        LogFollower(path, from_start=args.from_start or args.once)
        for path in args.files
    ]
    waiting: deque[str] = deque(maxlen=KEEP)
    pause = 2
    try:
        while True:
            for follower in followers:
                waiting.extend(line for line in follower.new_lines() if line.strip())
                if follower.error:
                    print(follower.error, file=sys.stderr)
            try:
                while waiting:
                    batch = [waiting[i] for i in range(min(BATCH, len(waiting)))]
                    answer = send(args.server, token, batch, args.ca)
                    for _ in batch:
                        waiting.popleft()
                    print(f"Sent {answer['received']} lines, {answer['alerts']} alerts")
                pause = 2
            except RefusedError as error:
                print(error, file=sys.stderr)
                return 1
            except requests.RequestException as error:
                if args.once:
                    print(f"Can't reach Trident: {error}", file=sys.stderr)
                    return 1
                pause = min(pause * 2, 60)
                print(
                    f"Can't reach Trident. Trying again in {pause} seconds.",
                    file=sys.stderr,
                )
            if args.once:
                return 1 if any(follower.error for follower in followers) else 0
            time.sleep(pause)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
