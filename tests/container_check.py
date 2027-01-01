"""Use a running container the way a new user would. CI runs this after

    docker compose up --build --detach --wait

It needs nothing but Python and Docker.
"""

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar

ADDRESS = f"http://localhost:{os.environ.get('TRIDENT_PORT', '80')}"
PASSWORD = "Tide-pool-lantern-7"


class Visitor:
    """A browser without a screen."""

    def __init__(self):
        cookies = urllib.request.HTTPCookieProcessor(CookieJar())
        self.opener = urllib.request.build_opener(cookies)
        self.token = ""

    def call(self, path, data=None):
        request = urllib.request.Request(
            ADDRESS + path,
            data=None if data is None else json.dumps(data).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": self.token},
        )
        with self.opener.open(request, timeout=20) as response:
            answer = json.load(response)
        self.token = answer.get("csrf_token", self.token)
        return answer


def compose(*command):
    """Run Docker Compose and return what it printed."""
    return subprocess.run(
        ["docker", "compose", *command], check=True, capture_output=True, text=True
    ).stdout


def inside(*command):
    """Run a command in the container and return what it printed."""
    return compose("exec", "-T", "webserver", *command).strip()


def main():
    admin = Visitor()
    assert admin.call("/health") == {"status": "healthy"}

    status = inside("cat", "/proc/1/status")
    assert re.search(r"^Uid:\s+10001\b", status, re.MULTILINE), "runs as root"
    assert re.search(r"^CapEff:\s+0+$", status, re.MULTILINE), "has privileges"
    mounts = inside("cat", "/proc/mounts")
    assert re.search(r"^\S+ / \S+ ro[, ]", mounts, re.MULTILINE), "can be changed"
    print("It runs without root, without privileges and read-only.")

    code = re.findall(r"#setup=([\w-]+)", compose("logs", "webserver"))[-1]
    account = {"username": "captain", "password": PASSWORD}
    admin.call("/api/setup", {"code": code, **account})
    try:
        Visitor().call("/api/setup", {"code": code, **account})
        raise AssertionError("the setup link worked twice")
    except urllib.error.HTTPError:
        print("The link in the log created the first admin, and only once.")

    admin.call("/api/scans", {"target": "localhost"})
    for _ in range(60):
        scan = admin.call("/api/scans")["scans"][0]
        if scan["status"] != "running":
            break
        time.sleep(1)
    assert (scan["status"], scan["engine"]) == ("done", "Nmap"), scan
    print("Nmap scanned the container.")

    attack = f"{ADDRESS}/shop?id=1%27%20OR%20%271%27=%271"
    try:
        urllib.request.urlopen(attack, timeout=20).close()
    except urllib.error.HTTPError as error:
        error.close()
    titles = [item["title"] for item in admin.call("/api/incidents")["incidents"]]
    assert "SQL injection attempt" in titles, titles
    print("An attack opened an incident.")

    compose("restart")
    compose("up", "--detach", "--wait")
    assert Visitor().call("/api/login", account)["user"]["username"] == "captain"
    print("The account is still there after a restart.")


if __name__ == "__main__":
    main()
