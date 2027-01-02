"""The HTTPS server and the log shipper, talking to each other for real."""

import os
import re
import socket
import subprocess
import sys
import time

import pytest
import requests

from client import check_server, main
from conftest import PASSWORD, ROOT
from server import create_certificate


@pytest.fixture
def server(tmp_path):
    """Start ``python server.py`` and return its address and setup code."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    environment = os.environ | {"DATA_DIR": str(tmp_path), "PORT": str(port)}
    process = subprocess.Popen(
        [sys.executable, str(ROOT / "server.py")],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    for line in process.stdout:
        if found := re.search(r"(https://\S+)/#setup=(\S+)", line):
            break
    yield found[1], found[2], str(tmp_path / "trident-cert.pem")
    process.terminate()
    assert process.wait(timeout=15) is not None


def test_logs_arrive_encrypted(server, monkeypatch, capsys):
    address, code, certificate = server
    browser = requests.Session()
    browser.trust_env, browser.verify = False, certificate
    for _ in range(50):
        try:
            browser.get(f"{address}/health", timeout=5)
            break
        except requests.ConnectionError:
            time.sleep(0.1)
    session = browser.post(
        f"{address}/api/setup",
        json={"code": code, "username": "captain", "password": PASSWORD},
        timeout=10,
    )
    assert "Secure" in session.headers["Set-Cookie"]
    assert session.headers["Strict-Transport-Security"]
    assert session.headers["Server"] == "Trident"
    token = browser.post(
        f"{address}/api/account/tokens",
        json={"name": "web-1", "scope": "events", "days": 1},
        headers={"X-CSRF-Token": session.json()["csrf_token"]},
        timeout=10,
    ).json()["token"]

    sample = str(ROOT / "samples" / "web-server.log")
    arguments = ["--server", address, "--once", sample]
    monkeypatch.setenv("TRIDENT_TOKEN", token)
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)
    assert main(arguments) == 1  # nobody vouches for this certificate
    assert main([*arguments, "--ca", certificate]) == 0
    assert "Sent 70 lines, 9 alerts" in capsys.readouterr().out
    monkeypatch.setenv("TRIDENT_TOKEN", "nonsense")
    assert main([*arguments, "--ca", certificate]) == 1
    assert "isn't valid" in capsys.readouterr().err


def test_tokens_are_never_sent_in_the_clear():
    assert check_server("https://trident.example") is None
    assert check_server("http://localhost:5000") is None
    assert check_server("http://trident.example")
    assert check_server("trident.example")


def test_certificate_is_kept_and_its_key_is_private(tmp_path):
    cert, key = create_certificate(tmp_path)
    first = cert.read_bytes()
    assert create_certificate(tmp_path)[0].read_bytes() == first
    if os.name == "posix":
        assert key.stat().st_mode & 0o077 == 0
