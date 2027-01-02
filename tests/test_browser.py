"""The dashboard in a real browser, served by the real server.

Needs ``npm --prefix frontend run build`` and Google Chrome.
"""

import threading
import time

import pytest

from conftest import PASSWORD, ROOT
from ids import Event

playwright = pytest.importorskip("playwright.sync_api")
BUILD = ROOT / "frontend" / "build" / "index.html"
AXE = ROOT / "frontend" / "node_modules" / "axe-core" / "axe.min.js"
RULES = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]
PAGES = (
    "overview incidents intrusions traffic intelligence vulnerabilities firewall "
    "data-loss encryption response activity people account"
).split()

pytestmark = pytest.mark.skipif(not BUILD.exists(), reason="the dashboard isn't built")


@pytest.fixture(scope="module")
def chrome():
    with playwright.sync_playwright() as driver:
        try:
            browser = driver.chromium.launch(channel="chrome")
        except playwright.Error as error:
            pytest.skip(f"Chrome can't start: {error}")
        yield browser
        browser.close()


@pytest.fixture
def address(app):
    from cheroot import wsgi

    server = wsgi.Server(("127.0.0.1", 0), app, numthreads=8)
    server.prepare()
    threading.Thread(target=server.serve, daemon=True).start()
    yield f"http://127.0.0.1:{server.bind_addr[1]}"
    server.stop()


@pytest.fixture
def page(chrome):
    context = chrome.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    problems = []
    page.on("pageerror", lambda error: problems.append(str(error)))
    page.on(
        "console",
        lambda message: (
            problems.append(message.text)
            if message.type == "error" and "Failed to load resource" not in message.text
            else None
        ),
    )
    yield page
    context.close()
    assert problems == []


def sign_in(page, address, username="captain", password=PASSWORD):
    page.goto(address)
    page.get_by_label("User name").fill(username)
    page.get_by_label("Password", exact=True).fill(password)
    page.get_by_role("button", name="Sign in").click()


def heading(page, text):
    page.get_by_role("heading", level=1, name=text).wait_for(timeout=8000)


def test_from_setup_link_to_two_factor_sign_in(page, address, engine):
    from auth import totp_code

    page.goto(f"{address}/#setup={engine.accounts.setup_code}")
    heading(page, "Create your admin account")
    page.get_by_label("User name").fill("captain")
    page.get_by_label("Password", exact=True).fill("trident-trident")
    page.get_by_role("button", name="Create account").click()
    page.get_by_text("too easy to guess").wait_for()
    page.get_by_label("Password", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="Create account").click()
    heading(page, "All clear")
    assert "setup" not in page.url

    page.goto(f"{address}/#account")
    page.get_by_role("button", name="Turn on").click()
    page.get_by_label("Your password", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="Continue").click()
    secret = page.locator("dialog code").inner_text().replace(" ", "")
    assert page.locator("img.qr").evaluate("image => image.naturalWidth") > 100
    step = int(time.time() // 30)
    page.get_by_label("The six digits").fill(totp_code(secret, step))
    page.get_by_role("dialog").get_by_role("button", name="Turn on").click()
    page.get_by_role("heading", name="Save your recovery codes").wait_for()
    assert page.locator(".codes li").count() == 8
    page.get_by_role("button", name="I saved them").click()
    page.get_by_text("Signing in takes your password and a code").wait_for()

    page.get_by_role("button", name="Sign out").click()
    heading(page, "Sign in")
    sign_in(page, address)
    heading(page, "Enter your code")
    page.get_by_label("Code").fill("000000")
    page.get_by_role("button", name="Sign in").click()
    page.get_by_text("wrong or was already used").wait_for()
    page.get_by_label("Code").fill(totp_code(secret, step + 1))
    page.get_by_role("button", name="Sign in").click()
    heading(page, "All clear")


def test_an_attack_from_first_sign_to_resolved(page, address, engine):
    engine.accounts.create("captain", PASSWORD, role="admin")
    sign_in(page, address)
    heading(page, "All clear")
    page.get_by_text("Nothing in the last 24 hours").wait_for()
    engine.report(Event("http", "GET /?id=1' OR '1'='1", "203.0.113.5"))
    # The page notices by itself.
    page.get_by_role("heading", level=1, name="One incident").wait_for(timeout=15000)
    page.get_by_role("group", name="Events by time").get_by_role("button").focus()
    assert "1 event" in page.locator(".tip").inner_text()
    page.get_by_role("link", name="Open the most serious one").click()
    heading(page, "SQL injection attempt")
    page.get_by_text("Blocked 203.0.113.5 for 15 minutes.").wait_for()
    page.get_by_label("Handled by").select_option("captain")
    page.get_by_text("Assigned it to captain.").wait_for()
    page.get_by_label("Add a note").fill("<b>Checked</b> the query.")
    page.get_by_role("button", name="Save note").click()
    page.locator(".log").get_by_text("<b>Checked</b> the query.").wait_for()
    page.get_by_role("button", name="Mark as resolved").click()
    page.get_by_role("button", name="Open it again").wait_for()
    page.goto(f"{address}/#overview")
    heading(page, "All clear")


def test_tools(page, address, engine, tmp_path):
    engine.accounts.create("captain", PASSWORD, role="admin")
    sign_in(page, address)
    heading(page, "All clear")
    page.goto(f"{address}/#traffic")
    page.get_by_role("button", name="A port scan").click()
    page.get_by_text("Tried 100 different ports").wait_for(timeout=20000)

    page.goto(f"{address}/#firewall")
    add = page.locator("form").filter(has_text="Add a rule")
    add.get_by_label("Port").fill("443")
    add.get_by_role("button", name="Add rule").click()
    page.get_by_role("rowheader", name="TCP port 443").wait_for()

    page.goto(f"{address}/#encryption")
    page.get_by_label("Passphrase", exact=True).fill("anchor chain locker")
    plan = tmp_path / "plan.txt"
    plan.write_text("Sail at dawn")
    page.set_input_files("input[type=file]", str(plan))
    with page.expect_download() as download:
        page.get_by_role("button", name="Encrypt file").click()
    assert download.value.suggested_filename == "plan.txt.trident"

    with page.expect_download() as download:
        page.goto(f"{address}/#activity")
        page.get_by_role("button", name="Export as CSV").click()
    assert (
        "Added the firewall rule ALLOW tcp 443"
        in open(download.value.path(), encoding="utf-8-sig").read()
    )


def test_wide_tables_scroll_with_the_keyboard(page, address, engine):
    engine.accounts.create("captain", PASSWORD, role="admin")
    engine.report(Event("http", "GET /?id=1' OR '1'='1", "203.0.113.5"))
    sign_in(page, address)
    heading(page, "One incident")
    page.goto(f"{address}/#incidents")
    page.get_by_role("link", name="SQL injection attempt").wait_for()
    table = page.get_by_role("region", name="Scrolls sideways")
    assert table.count() == 0
    page.evaluate("document.querySelector('.scroll').style.width = '300px'")
    table.focus()
    page.keyboard.press("ArrowRight")
    page.wait_for_timeout(500)
    assert page.evaluate("document.activeElement.scrollLeft") > 0


@pytest.mark.skipif(not AXE.exists(), reason="axe-core isn't installed")
@pytest.mark.parametrize("theme", ["dark", "light"])
def test_everyone_can_use_it(chrome, address, engine, theme, monkeypatch):
    """Check every page with axe, on a desktop and on the narrowest phone."""
    connection = {
        "listening": False,
        "remote_address": "2001:db8:1234:5678:9abc:def0:1234:5678",
        "remote_port": 50443,
        "program": "a-background-service-with-a-rather-long-name",
    }
    monkeypatch.setattr(engine.monitor, "connections", lambda: [connection])
    engine.accounts.create("captain", PASSWORD, role="admin")
    engine.report(Event("http", "GET /?id=1' OR '1'='1", "203.0.113.5"))
    found = []
    for size in ({"width": 1440, "height": 900}, {"width": 320, "height": 720}):
        context = chrome.new_context(viewport=size, color_scheme=theme, bypass_csp=True)
        page = context.new_page()

        def check(name):
            page.evaluate(AXE.read_text("utf-8"))
            result = page.evaluate(
                "tags => axe.run(document, {runOnly: tags}).then(r => "
                "r.violations.map(v => [v.id, v.nodes[0].target.join(' ')]))",
                RULES,
            )
            found.extend((name, size["width"], *item) for item in result)
            width = page.evaluate("document.documentElement.scrollWidth - innerWidth")
            if width > 0:
                found.append((name, size["width"], "scrolls sideways", width))

        page.goto(address)
        heading(page, "Sign in")
        check("sign in")
        sign_in(page, address)
        heading(page, "One incident")
        for name in (*PAGES, "incident-1"):
            page.goto(f"{address}/#{name}")
            page.wait_for_function("!document.body.innerText.includes('Loading…')")
            check(name)
        context.close()
    assert found == []
