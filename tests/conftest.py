"""Shared helpers: a fresh Trident for every test, and a signed-in browser.

The tests use SQLite. To run them on another database, give them one that holds
nothing important, because every test empties it::

    TEST_DATABASE_URL=postgresql+psycopg://trident:secret@localhost/test python -m pytest
"""

import os
import re
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402
from config_manager import Settings  # noqa: E402
from database import Base  # noqa: E402
from trident import Trident  # noqa: E402

PASSWORD = "Tide-pool-lantern-7"


@pytest.fixture
def settings(tmp_path):
    url = os.environ.get("TEST_DATABASE_URL", "")
    if url:
        connection = create_engine(url)
        Base.metadata.drop_all(connection)
        connection.dispose()
    return Settings(
        data_dir=tmp_path,
        database_url=url or f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        secret_key="test-key-" + "x" * 40,
        ids_config=ROOT / "ids_config.yaml",
        scan_allowed_targets=("192.0.2.0/24",),
    )


@pytest.fixture
def engine(settings):
    engine = Trident(settings)
    yield engine
    engine.stop()
    engine.db.engine.dispose()


@pytest.fixture
def app(engine):
    return create_app(engine)


class Browser:
    """A test client that keeps cookies and sends the CSRF token."""

    def __init__(self, app, ip="198.18.0.10"):
        self.client, self.ip, self.csrf = app.test_client(), ip, ""

    def call(self, method, path, expect=None, headers=None, **options):
        response = self.client.open(
            path,
            method=method,
            environ_base={"REMOTE_ADDR": self.ip, "HTTP_USER_AGENT": "pytest"},
            headers={"X-CSRF-Token": self.csrf} | (headers or {}),
            **options,
        )
        if expect:
            assert response.status_code == expect, response.get_data(as_text=True)
        return response

    def get(self, path, expect=200, **options):
        return self.call("GET", path, expect, **options).get_json()

    def post(self, path, data=None, expect=200, **options):
        return self.call("POST", path, expect, json=data or {}, **options).get_json()

    def sign_in(self, username, password=PASSWORD, code="", expect=200):
        answer = self.post(
            "/api/login",
            {"username": username, "password": password, "code": code},
            expect,
        )
        self.csrf = answer.get("csrf_token", "")
        return answer


@pytest.fixture
def new_browser(app):
    return lambda ip="198.18.0.10": Browser(app, ip)


@pytest.fixture
def admin(engine, new_browser):
    engine.accounts.create("captain", PASSWORD, role="admin")
    browser = new_browser()
    browser.sign_in("captain")
    return browser


@pytest.fixture
def user(engine, admin, new_browser):
    engine.accounts.create("sailor", PASSWORD, role="user")
    browser = new_browser("198.18.0.11")
    browser.sign_in("sailor")
    return browser


@pytest.fixture
def every_route(app):
    """Return (method, path) for the whole API, with numbers filled in."""
    found = []
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith("/api/"):
            path = re.sub(r"<int:\w+>", "1", rule.rule)
            path = path.replace("<rule_id>", "TRD-1001").replace("<key>", "ipsum")
            path = path.replace("<action>", "apply")
            found += [(m, path) for m in rule.methods - {"HEAD", "OPTIONS"}]
    return sorted(found)
