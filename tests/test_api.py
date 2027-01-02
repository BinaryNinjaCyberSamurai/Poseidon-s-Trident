"""The web server and API, used the way a browser and a script use them."""

import io
import queue
import time
from datetime import timedelta

import pytest

from app import run
from conftest import PASSWORD, ROOT
from database import LoginSession, utcnow
from ids import Event

OPEN_ROUTES = {
    ("GET", "/api/session"),
    ("POST", "/api/login"),
    ("POST", "/api/setup"),
    ("POST", "/api/register"),
}


def test_health_matches_the_readme(app):
    response = app.test_client().get("/health")
    assert response.status_code == 200 and response.get_json() == {"status": "healthy"}


def test_first_admin_needs_the_printed_code(engine, new_browser):
    browser = new_browser()
    assert browser.get("/api/session")["set_up"] is False
    account = {"username": "captain", "password": PASSWORD}
    browser.post("/api/setup", account | {"code": "guess"}, 400)
    answer = browser.post("/api/setup", account | {"code": engine.accounts.setup_code})
    assert answer["user"]["role"] == "admin"
    # The link works once.
    new_browser().post("/api/setup", account | {"code": ""}, 400)
    assert engine.accounts.setup_code == ""


def test_every_route_needs_a_session(every_route, admin, new_browser):
    stranger = new_browser("198.18.0.99")
    for method, path in every_route:
        if (method, path) not in OPEN_ROUTES:
            stranger.call(method, path, 401, json={})


def test_every_change_needs_the_csrf_token(every_route, admin):
    for method, path in every_route:
        if method != "GET" and (method, path) not in OPEN_ROUTES:
            answer = admin.call(
                method, path, 403, json={}, headers={"X-CSRF-Token": "wrong"}
            )
            assert answer.get_json()["code"] == "csrf", path


def test_users_cannot_use_admin_routes(user):
    for method, path, data in (
        ("POST", "/api/firewall/rules", {"rule": "ALLOW tcp 22"}),
        ("DELETE", "/api/firewall/rules/1", None),
        ("POST", "/api/firewall/apply", {}),
        ("POST", "/api/blocked", {"address": "203.0.113.9"}),
        ("POST", "/api/incidents/1/block", {"minutes": 5}),
        ("PATCH", "/api/rules/TRD-1001", {"enabled": False}),
        ("POST", "/api/scans", {"target": "127.0.0.1"}),
        ("PUT", "/api/intel/feeds/ipsum", {"enabled": True}),
        ("POST", "/api/intel/indicators", {"value": "203.0.113.9"}),
        ("POST", "/api/traffic/record", {"seconds": 5}),
        ("PUT", "/api/settings/response", {}),
        ("POST", "/api/settings/test-email", {}),
        ("GET", "/api/users", None),
        ("POST", "/api/users", {"username": "x", "role": "admin"}),
        ("PATCH", "/api/users/1", {"role": "user"}),
        ("POST", "/api/users/1/reset-password", {}),
        ("DELETE", "/api/users/1", None),
        ("GET", "/api/activity", None),
        ("GET", "/api/activity/export", None),
    ):
        assert (
            user.call(method, path, 403, json=data).get_json()["code"] == "role"
        ), path


def test_cookie_is_protected(admin, new_browser):
    browser = new_browser()
    response = browser.call(
        "POST", "/api/login", 200, json={"username": "captain", "password": PASSWORD}
    )
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_security_headers_are_on_every_answer(app, admin):
    for path in ("/", "/api/session", "/nothing-here"):
        headers = admin.call("GET", path).headers
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert "unsafe" not in headers["Content-Security-Policy"]
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["Referrer-Policy"] == "no-referrer"


def test_session_ends_when_idle_and_refreshing_does_not_extend_it(engine, admin):
    def go_idle(seconds):
        with engine.db.session() as session:
            row = session.query(LoginSession).one()
            row.last_seen_at = utcnow() - timedelta(seconds=seconds)

    limit = engine.settings.session_timeout
    go_idle(limit - 30)
    admin.get("/api/overview", headers={"X-Trident-Background": "1"})
    with engine.db.session() as session:
        idle = utcnow() - session.query(LoginSession).one().last_seen_at
    assert idle.total_seconds() > limit - 60
    admin.get("/api/overview")
    with engine.db.session() as session:
        idle = utcnow() - session.query(LoginSession).one().last_seen_at
    assert idle.total_seconds() < 5
    go_idle(limit + 5)
    admin.get("/api/overview", 401)


def test_password_guessing_gets_blocked(engine, admin, new_browser):
    attacker = new_browser("203.0.113.66")
    for _ in range(5):
        attacker.sign_in("captain", "wrong", expect=401)
    assert engine.firewall.is_blocked("203.0.113.66")
    answer = attacker.call("GET", "/api/session", 403).get_json()
    assert answer["code"] == "blocked"
    incident = admin.get("/api/incidents")["incidents"][0]
    assert incident["title"] == "Password guessing" and incident["severity"] == "high"
    timeline = admin.get(f"/api/incidents/{incident['id']}")["timeline"]
    assert [line["outcome"] for line in timeline] == ["done", "done", "skipped"]
    # Everybody else can still work, and an admin can undo the block.
    admin.sign_in("captain")
    blocked = admin.get("/api/firewall")["blocked"][0]
    admin.call("DELETE", f"/api/blocked/{blocked['id']}", 200)
    attacker.get("/api/session")


def test_attacks_on_trident_itself_are_noticed(engine, admin, new_browser):
    attacker = new_browser("203.0.113.67")
    attacker.call("GET", "/products?id=1%27%20OR%20%271%27=%271", 403)
    event = admin.get("/api/events")["events"][0]
    assert event["rule_id"] == "TRD-1001" and event["src_ip"] == "203.0.113.67"


def test_own_machine_is_never_blocked(engine, admin, new_browser):
    new_browser("127.0.0.1").call("GET", "/?q=${jndi:ldap://x.example/a}", 200)
    incident = admin.get("/api/incidents")["incidents"][0]
    assert incident["severity"] == "critical"
    timeline = admin.get(f"/api/incidents/{incident['id']}")["timeline"]
    assert timeline[1]["text"].startswith("Didn't block 127.0.0.1")
    assert timeline[1]["outcome"] == "skipped"


def test_incident_from_start_to_finish(engine, admin, user):
    engine.report(Event("http", "GET /?q=<script>alert(1)</script>", "203.0.113.5"))
    number = admin.get("/api/incidents?status=active")["incidents"][0]["id"]
    engine.report(Event("http", "GET /?q=<script>alert(2)</script>", "203.0.113.5"))
    assert admin.get(f"/api/incidents/{number}")["event_count"] == 2

    path = f"/api/incidents/{number}"
    user.call(
        "PATCH", path, 200, json={"status": "investigating", "assignee": "sailor"}
    )
    user.post(f"{path}/notes", {"text": "Looks like a scanner."})
    user.post(f"{path}/notes", {"text": "  "}, 400)
    admin.post(f"{path}/block", {"minutes": 30})
    final = admin.call("PATCH", path, 200, json={"status": "resolved"}).get_json()
    assert final["blocked"] and final["closed_at"] and final["assignee"] == "sailor"
    actors = {line["actor"] for line in final["timeline"]}
    assert actors == {"Trident", "sailor", "captain"}
    counts = admin.get("/api/incidents?status=resolved")["counts"]
    assert counts == {"active": 0, "resolved": 1}
    # The same attack after that opens a new incident.
    engine.report(Event("http", "GET /?q=<script>alert(3)</script>", "203.0.113.5"))
    assert admin.get("/api/incidents")["counts"]["active"] == 1
    admin.call("PATCH", path, 400, json={"status": "gone"})
    admin.get("/api/incidents/999", 404)


def test_overview_counts_events(engine, admin):
    engine.report(Event("http", "GET /.env", "203.0.113.8"))
    engine.report(Event("http", "GET /?q=<script>x</script>", "203.0.113.9"))
    overview = admin.get("/api/overview")
    assert overview["counts"] == {"low": 1, "medium": 1, "high": 0, "critical": 0}
    assert [item["severity"] for item in overview["events"]] == ["low", "medium"]
    assert overview["active"][0]["title"] == "Cross-site scripting attempt"
    assert overview["protect"]["admins"] == 1


def test_rules_can_be_switched_off(engine, admin):
    assert len(admin.get("/api/rules")["rules"]) == len(engine.ids.rules)
    admin.call("PATCH", "/api/rules/TRD-1007", 200, json={"enabled": False})
    assert engine.report(Event("http", "GET /.env", "203.0.113.8")) == []
    admin.call("PATCH", "/api/rules/TRD-1007", 200, json={"enabled": True})
    assert engine.report(Event("http", "GET /.env", "203.0.113.8"))
    admin.call("PATCH", "/api/rules/NOPE", 404, json={"enabled": True})
    admin.call("PATCH", "/api/rules/TRD-1007", 400, json={"enabled": "yes"})


def test_checking_a_log_file_stores_nothing(engine, admin):
    sample = admin.post("/api/check-log", {"sample": "web-server"})
    assert sample["lines"] == 70 and sample["recognised"] == 70
    found = {alert["rule_id"] for alert in sample["alerts"]}
    assert found >= {"TRD-1001", "TRD-1002", "TRD-1003", "TRD-1004", "TRD-1006"}
    upload = {"file": (io.BytesIO(b'GET /?q="><script>1</script>\n'), "my.log")}
    answer = admin.call("POST", "/api/check-log", 200, data=upload).get_json()
    assert answer["total"] == 1
    binary = {"file": (io.BytesIO(b"\x7fELF\0\0"), "a.out")}
    admin.call("POST", "/api/check-log", 400, data=binary)
    admin.post("/api/check-log", {"sample": "../app.py"}, 400)
    assert admin.get("/api/events")["events"] == []


def test_checking_real_captures(admin):
    scan = admin.post("/api/traffic/check", {"sample": "port-scan"})
    assert scan["threats"] == 1 and scan["verdicts"][0]["label"] == "port scan"
    assert "different ports" in scan["verdicts"][0]["reasons"][0]
    guesses = admin.post("/api/traffic/check", {"sample": "password-guessing"})
    assert guesses["verdicts"][0]["label"] == "password guessing"
    quiet = admin.post("/api/traffic/check", {"sample": "everyday-browsing"})
    assert quiet["threats"] == 0 and quiet["windows"] >= 1
    capture = (ROOT / "samples" / "port-scan.pcap").read_bytes()
    upload = {"file": (io.BytesIO(capture), "mine.pcap")}
    answer = admin.call("POST", "/api/traffic/check", 200, data=upload).get_json()
    assert answer["name"] == "mine.pcap" and answer["threats"] == 1
    junk = {"file": (io.BytesIO(b"not a capture"), "x.pcap")}
    admin.call("POST", "/api/traffic/check", 400, data=junk)
    model = admin.get("/api/traffic/model")
    assert model["origin"] == "generated traffic" and model["accuracy"] > 0.95


def test_threat_intelligence(admin):
    admin.post("/api/intel/indicators", {"value": "evil[.]example", "note": "x"}, 201)
    hit = admin.post("/api/intel/lookup", {"value": "https://cdn.evil.example/a"})
    assert hit["matches"] == [
        {"indicator": "evil.example", "sources": ["Added by hand"]}
    ]
    assert admin.post("/api/intel/lookup", {"value": "8.8.8.8"})["matches"] == []
    admin.post("/api/intel/lookup", {"value": "not an address"}, 400)
    listed = admin.get("/api/intel")
    assert {feed["key"] for feed in listed["feeds"]} == {"ipsum", "spamhaus-drop"}
    number = listed["indicators"][0]["id"]
    admin.call("DELETE", f"/api/intel/indicators/{number}", 200)
    hit = admin.post("/api/intel/lookup", {"value": "evil.example"})
    assert hit["matches"] == []


def wait_for_scan(browser, number):
    for _ in range(100):
        scans = {scan["id"]: scan for scan in browser.get("/api/scans")["scans"]}
        if scans[number]["status"] != "running":
            return scans[number]
        time.sleep(0.1)
    raise AssertionError("The scan didn't finish.")


def test_scans(admin, monkeypatch):
    from vulnerability_assessment import DependencyChecker, Finding, PortScanner

    monkeypatch.setattr(
        PortScanner, "run", lambda self, system: [Finding("SSH", "info", system)]
    )
    monkeypatch.setattr(DependencyChecker, "check", lambda self, packages: [])
    started = admin.post("/api/scans", {"target": "localhost"}, 202)
    scan = wait_for_scan(admin, started["id"])
    assert scan["status"] == "done" and scan["findings"][0]["title"] == "SSH"
    refused = admin.post("/api/scans", {"target": "198.51.100.1"}, 400)
    assert "SCAN_ALLOWED_TARGETS" in refused["error"]
    files = {"files": (io.BytesIO(b"flask==3.1.3\nrequests\n"), "requirements.txt")}
    started = admin.call("POST", "/api/scans", 202, data=files).get_json()
    scan = wait_for_scan(admin, started["id"])
    assert scan["summary"].startswith("1 packages checked, 1 skipped")
    nothing = {"files": (io.BytesIO(b"flask\n"), "requirements.txt")}
    admin.call("POST", "/api/scans", 400, data=nothing)


def test_firewall(engine, admin, user):
    admin.post("/api/firewall/rules", {"rule": "allow TCP 443", "note": "Website"})
    admin.post("/api/firewall/rules", {"rule": "ALLOW tcp 22 from 10.0.0.5/8"})
    shown = user.get("/api/firewall")
    assert [rule["text"] for rule in shown["rules"]] == [
        "ALLOW tcp 22 from 10.0.0.0/8",
        "ALLOW tcp 443",
    ]
    test = {"protocol": "tcp", "port": 22, "source": "10.9.9.9"}
    assert user.post("/api/firewall/test", test)["allowed"] is True
    assert (
        user.post("/api/firewall/test", test | {"source": "8.8.8.8"})["allowed"]
        is False
    )
    admin.post("/api/firewall/rules", {"rule": "ALLOW tcp 99999"}, 400)
    admin.post("/api/blocked", {"address": "203.0.113.0/24", "minutes": 10})
    admin.post("/api/blocked", {"address": "198.18.0.10"}, 400)
    admin.post("/api/blocked", {"address": "0.0.0.0/0"}, 400)
    assert engine.firewall.is_blocked("203.0.113.200")
    refused = admin.post("/api/firewall/apply", expect=400)
    assert "FIREWALL_BACKEND" in refused["error"] or "Linux" in refused["error"]
    number = shown["rules"][0]["id"]
    left = admin.call("DELETE", f"/api/firewall/rules/{number}", 200).get_json()
    assert len(left["rules"]) == 1


def test_dlp_and_encryption(admin):
    found = admin.post("/api/dlp", {"text": "card 4111 1111 1111 1111"})
    assert found["redacted"] == "card **** **** **** 1111"
    assert "4111 1111" not in str(found["matches"])
    secret = {"passphrase": "anchor chain locker"}
    locked = admin.post(
        "/api/encryption/text", secret | {"action": "encrypt", "text": "Héllo"}
    )["text"]
    opened = admin.post(
        "/api/encryption/text", secret | {"action": "decrypt", "text": locked}
    )
    assert opened["text"] == "Héllo"
    admin.post(
        "/api/encryption/text",
        {"action": "decrypt", "text": locked, "passphrase": "wrong passphrase"},
        400,
    )

    def send(action, name, content):
        data = {"action": action, "file": (io.BytesIO(content), name)} | secret
        return admin.call("POST", "/api/encryption/file", 200, data=data)

    sealed = send("encrypt", "plan.bin", b"\0\1\2")
    assert "plan.bin.trident" in sealed.headers["Content-Disposition"]
    assert send("decrypt", "plan.bin.trident", sealed.data).data == b"\0\1\2"


def test_activity_log(engine, admin):
    admin.post("/api/firewall/rules", {"rule": "ALLOW tcp 80", "note": "=1+1"})
    entries = admin.get("/api/activity")["entries"]
    assert entries[0]["action"] == "Added the firewall rule ALLOW tcp 80"
    assert entries[0]["actor"] == "captain" and entries[0]["ip"] == "198.18.0.10"
    assert admin.get("/api/activity/verify")["intact"] is True
    export = admin.call("GET", "/api/activity/export", 200).get_data(as_text=True)
    assert "'=1+1" in export  # spreadsheets must not run it as a formula


def test_managing_accounts(engine, admin, new_browser):
    made = admin.post("/api/users", {"username": "Navigator", "role": "user"}, 201)
    browser = new_browser("198.18.0.12")
    session = browser.sign_in("navigator", made["temporary_password"])
    assert session["user"]["must_change_password"] is True
    assert browser.get("/api/overview", 403)["code"] == "password_change"
    browser.post(
        "/api/account/password",
        {"current": made["temporary_password"], "new": "Kelp-forest-window-3"},
    )
    browser.get("/api/overview")

    number = made["user"]["id"]
    admin.call("PATCH", f"/api/users/{number}", 200, json={"disabled": True})
    browser.get("/api/overview", 401)
    browser.sign_in("navigator", "Kelp-forest-window-3", expect=401)
    admin.call("PATCH", f"/api/users/{number}", 200, json={"disabled": False})
    admin.post(f"/api/users/{number}/reset-password")
    admin.post(f"/api/users/{number}/reset-two-factor")
    admin.call("DELETE", f"/api/users/{number}", 200)
    own = next(u for u in admin.get("/api/users")["users"] if u["role"] == "admin")
    admin.call("DELETE", f"/api/users/{own['id']}", 400)
    admin.post("/api/users", {"username": "x y", "role": "user"}, 400)


def test_registration_is_closed_unless_switched_on(engine, admin, new_browser):
    account = {"username": "stowaway", "password": PASSWORD}
    new_browser().post("/api/register", account, 403)
    engine.settings.allow_registration = True
    made = new_browser().post("/api/register", account | {"role": "admin"}, 201)
    assert made["role"] == "user"


def test_two_factor(engine, admin, new_browser):
    from auth import totp_code

    started = admin.post("/api/account/two-factor/start", {"password": PASSWORD})
    assert started["picture"].startswith("data:image/svg+xml")
    secret = started["secret"].replace(" ", "")
    now = int(time.time() // 30)
    admin.post("/api/account/two-factor/finish", {"code": "000000"}, 400)
    codes = admin.post(
        "/api/account/two-factor/finish", {"code": totp_code(secret, now)}
    )["recovery_codes"]
    assert len(set(codes)) == 8

    phone = new_browser("198.18.0.20")
    assert phone.sign_in("captain", expect=401)["code"] == "code_needed"
    used = phone.sign_in("captain", code=totp_code(secret, now), expect=401)
    assert used["code"] == "bad_code"  # a code works only once
    phone.sign_in("captain", code=totp_code(secret, now + 1))
    phone.sign_in("captain", code=codes[0])
    phone.sign_in("captain", code=codes[0], expect=401)
    admin.post("/api/account/two-factor/stop", {"password": "wrong"}, 400)
    admin.post("/api/account/two-factor/stop", {"password": PASSWORD})
    new_browser("198.18.0.21").sign_in("captain")


def test_api_tokens(engine, admin, new_browser):
    request = {"name": "log shipper", "scope": "events", "days": 30}
    token = admin.post("/api/account/tokens", request, 201)["token"]
    script = new_browser("198.18.0.30")
    bearer = {"Authorization": f"Bearer {token}"}
    line = '203.0.113.4 - - [01/Jan/2027:10:00:00 +0000] "GET /../../etc/passwd HTTP/1.1" 404 1 "-" "x"'
    answer = script.post("/api/events", {"lines": [line]}, 202, headers=bearer)
    assert answer == {"received": 1, "alerts": 1}
    assert script.get("/api/overview", 403, headers=bearer)["code"] == "scope"
    script.post("/api/events", {"lines": "x"}, 400, headers=bearer)
    number = admin.get("/api/account/tokens")["tokens"][0]["id"]
    admin.call("DELETE", f"/api/account/tokens/{number}", 200)
    script.post("/api/events", {"lines": []}, 401, headers=bearer)
    full = admin.post("/api/account/tokens", request | {"scope": "full"}, 201)["token"]
    script.get("/api/overview", headers={"Authorization": f"Bearer {full}"})
    # A token can't be used to make more tokens.
    script.post(
        "/api/account/tokens", request, 403, headers={"Authorization": f"Bearer {full}"}
    )
    admin.post(
        "/api/account/password", {"current": PASSWORD, "new": "Kelp-forest-window-3"}
    )
    script.get("/api/overview", 401, headers={"Authorization": f"Bearer {full}"})


def test_response_settings(engine, admin):
    policy = admin.get("/api/settings")["policy"]
    admin.call(
        "PUT", "/api/settings/response", 200, json=policy | {"auto_block": False}
    )
    engine.report(Event("http", "GET /?a=1' or '1'='1", "203.0.113.5"))
    assert not engine.firewall.is_blocked("203.0.113.5")
    admin.call(
        "PUT", "/api/settings/response", 400, json=policy | {"email_from": "never"}
    )
    missing = admin.post("/api/settings/test-email", expect=502)["error"]
    assert "SMTP_HOST" in missing


def test_bad_input_gets_a_clear_answer(admin):
    admin.call("POST", "/api/firewall/rules", 400, data="{", content_type="text/plain")
    admin.call("POST", "/api/firewall/rules", 400, json=[1, 2])
    admin.post("/api/firewall/rules", {"rule": 5}, 400)
    admin.post("/api/firewall/rules", {"rule": "x" * 500}, 400)
    admin.get("/api/nothing", 404)
    assert admin.call("DELETE", "/api/overview").status_code == 405


@pytest.mark.parametrize("path", ["/../app.py", "/%2e%2e/app.py", "/..%2fapp.py"])
def test_files_outside_the_dashboard_are_not_served(admin, path):
    assert admin.call("GET", path).status_code in {400, 403, 404}


def test_internal_errors_reveal_nothing(engine, admin, monkeypatch):
    def broken():
        raise ValueError("secret detail from inside")

    monkeypatch.setattr(engine, "overview", broken)
    answer = admin.get("/api/overview", 500)
    assert "secret detail" not in answer["error"]


def test_start_can_open_the_link_in_the_browser(settings, monkeypatch, tmp_path):
    opened = queue.Queue()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("webbrowser.open", opened.put)
    monkeypatch.setattr("cheroot.wsgi.Server.serve", lambda server: None)
    settings.port = 0
    assert run(settings, open_browser=True) == 0
    assert "/#setup=" in opened.get(timeout=5)
