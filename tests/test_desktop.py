"""The desktop app. Needs a display; CI provides a virtual one."""

import gc
import time
import weakref

import pytest

tkinter = pytest.importorskip("tkinter")

from conftest import PASSWORD  # noqa: E402
from ids import Event  # noqa: E402


@pytest.fixture
def app(engine):
    from UI import App

    try:
        window = App(engine)
    except tkinter.TclError as error:
        pytest.skip(f"no display: {error}")
    # The test only borrows the window, so that it is really gone afterwards. Tk has to
    # be cleaned up in this thread. In any other one it waits, and can even crash.
    yield weakref.proxy(window)
    window.destroy()
    del window
    gc.collect()


def wait(app, condition):
    deadline = time.monotonic() + 15
    while not condition():
        assert time.monotonic() < deadline, "It didn't happen in time."
        app.update()
        time.sleep(0.01)


def submit(app, **values):
    form = app.body
    for name, value in values.items():
        entry = form.fields[name.replace("_", " ")]
        entry.delete(0, "end")
        entry.insert(0, value)
    form.submit()


def test_from_first_start_to_every_page(app, engine, monkeypatch):
    from UI import PAGES, NewPassword, SetUp, SignIn, Workspace

    refusals = []
    monkeypatch.setattr(
        "UI.messagebox.showerror", lambda *a, **k: refusals.append(a[1])
    )
    monkeypatch.setattr("UI.messagebox.showinfo", lambda *a, **k: None)
    assert isinstance(app.body, SetUp)
    submit(app, User_name="captain", Password="short", Repeat_the_password="short")
    wait(app, lambda: "12 characters" in app.body.problem.cget("text"))
    submit(app, Password=PASSWORD, Repeat_the_password=PASSWORD)
    wait(app, lambda: isinstance(app.body, Workspace))

    engine.report(Event("http", "GET /?id=1' OR '1'='1", "203.0.113.5"))
    for name in PAGES:
        app.body.open(name)
        app.update()
    app.body.open("Overview")
    assert app.body.page.head.cget("text") == "One incident needs attention"

    app.body.open("Firewall")
    page = app.body.page
    page.rule.insert(0, "ALLOW tcp 443")
    page._add()
    page.rule.insert(0, "ALLOW tcp dragons")
    page._add()
    assert engine.firewall.get_rules() == ["ALLOW tcp 443"]
    assert refusals and "Port must be integer" in refusals[0]

    app.body.open("People")
    page = app.body.page
    page.name.insert(0, "mate")
    page._create()
    assert [user.username for user in engine.accounts.list_users()] == [
        "captain",
        "mate",
    ]

    app.switch_colours()
    assert app.body.current == "People"
    temporary = engine.accounts.reset_password(2, "captain")
    app.sign_out()
    assert isinstance(app.body, SignIn)
    submit(app, User_name="mate", Password=temporary)
    wait(app, lambda: isinstance(app.body, NewPassword))
    submit(app, Temporary_password=temporary, New_password="Kelp-forest-window-3")
    wait(app, lambda: isinstance(app.body, Workspace))
    assert "People" not in app.body.buttons  # only admins see it


def test_two_factor_codes(app, engine):
    from auth import totp_code
    from UI import Workspace

    user = engine.accounts.create("captain", PASSWORD, role="admin")
    secret, _ = engine.accounts.start_two_factor(user.id)
    step = int(time.time() // 30)
    engine.accounts.finish_two_factor(user.id, totp_code(secret, step))
    app.sign_out()
    submit(app, User_name="captain", Password=PASSWORD)
    wait(app, lambda: "Code from your app" in app.body.fields)
    submit(app, Code_from_your_app=totp_code(secret, step + 1))
    wait(app, lambda: isinstance(app.body, Workspace))


def test_being_away_signs_you_out(app, engine, monkeypatch):
    from UI import SignIn, Workspace

    monkeypatch.setattr("UI.messagebox.showinfo", lambda *a, **k: None)
    app.enter(engine.accounts.create("captain", PASSWORD, role="admin"))
    assert isinstance(app.body, Workspace)
    app.last_active -= engine.settings.session_timeout + 1
    app._watch_time()
    assert isinstance(app.body, SignIn)
