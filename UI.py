"""Poseidon's Trident as a desktop app.

It uses the same engine, accounts and database as the web dashboard, so you can
switch between them. Run ``python UI.py``.
"""

from __future__ import annotations

import argparse
import logging
import queue
import sys
import threading
import time
import tkinter as tk
import urllib.request
from datetime import datetime
from pathlib import Path
from tkinter import font as tkfont
from tkinter import messagebox, ttk

from sqlalchemy import select

from auth import ROLES, AuthError
from config_manager import ConfigError, Settings
from database import (
    AuditEntry,
    BlockedAddress,
    FirewallRule,
    Incident,
    SecurityEvent,
    User,
)
from firewall import FirewallError, format_rule
from ids import RuleError
from incident_response import STATUSES, IncidentError
from logger import setup_logging
from trident import Trident

logger = logging.getLogger("poseidon.desktop")
# The same pictures of the logo that the browser shows. It is painted on black, so
# whatever stands around it is black too.
PICTURES = Path(__file__).parent / "frontend" / "public"
PLATE = {"background": "#000000", "foreground": "#e8f2f3", "borderwidth": 0}

NIGHT = {
    "ground": "#06222f",
    "rail": "#041a24",
    "panel": "#0b3040",
    "line": "#1c4f63",
    "edge": "#5b8b9c",
    "text": "#e8f2f3",
    "muted": "#a3c0ca",
    "primary": "#e8f2f3",
    "on_primary": "#06222f",
    "low": "#7dbfe0",
    "medium": "#f5c15c",
    "high": "#ff7b52",
    "critical": "#f052a8",
}
DAY = {
    "ground": "#ffffff",
    "rail": "#f3e3b4",
    "panel": "#eef6fa",
    "line": "#c3d9e4",
    "edge": "#6e8792",
    "text": "#0b2733",
    "muted": "#47616d",
    "primary": "#0b2733",
    "on_primary": "#ffffff",
    "low": "#1f78a8",
    "medium": "#8a6600",
    "high": "#c2381c",
    "critical": "#8e1464",
}
# Everything the dashboard refuses on purpose. Each message is for people.
REFUSALS = (AuthError, FirewallError, IncidentError)
REFRESH_MS = 5000


def local(moment) -> str:
    """Format a time for a table."""
    return moment.astimezone().strftime("%d %b %H:%M") if moment else ""


class App(tk.Tk):
    """The window. It shows either the sign-in form or the workspace."""

    def __init__(self, engine: Trident):
        super().__init__()
        self.engine = engine
        self.user: User | None = None
        self.colours = NIGHT
        self.last_active = time.monotonic()
        self.title("Poseidon's Trident")
        self.geometry("1060x700")
        self.minsize(820, 560)
        self._results: queue.Queue = queue.Queue()

        size = tkfont.nametofont("TkDefaultFont").actual("size")
        self.normal = tkfont.nametofont("TkDefaultFont").copy()
        self.normal.configure(size=max(size, 10))
        self.bold = self.normal.copy()
        self.bold.configure(weight="bold")
        self.heading = self.normal.copy()
        self.heading.configure(size=self.normal.actual("size") + 11)

        self.pictures = {
            name: tk.PhotoImage(file=str(PICTURES / f"{name}.png"))
            for name in ("favicon", "logo-96", "logo-192", "logo-512")
        }
        self.iconphoto(True, self.pictures["favicon"], self.pictures["logo-192"])

        self.style = ttk.Style(self)
        self.style.theme_use("clam")
        self._paint()
        self.body: ttk.Frame | None = None
        self.sign_out()

        for event in ("<Key>", "<Button>", "<Motion>"):
            self.bind_all(event, self._active, add=True)
        self.after(1000, self._watch_time)
        self.after(100, self._collect_results)

    # Looks

    def _paint(self) -> None:
        c, style = self.colours, self.style
        self.configure(bg=c["ground"])
        self.option_add("*TCombobox*Listbox.background", c["panel"])
        self.option_add("*TCombobox*Listbox.foreground", c["text"])
        style.configure(
            ".",
            background=c["ground"],
            foreground=c["text"],
            fieldbackground=c["ground"],
            bordercolor=c["edge"],
            lightcolor=c["ground"],
            darkcolor=c["ground"],
            troughcolor=c["panel"],
            insertcolor=c["text"],
            font=self.normal,
        )
        style.configure("Muted.TLabel", foreground=c["muted"])
        style.configure("Bold.TLabel", font=self.bold)
        style.configure("Heading.TLabel", font=self.heading)
        style.configure("Problem.TLabel", foreground=c["high"])
        style.configure("Rail.TFrame", background=c["rail"])
        style.configure("Rail.TLabel", background=c["rail"], font=self.bold)
        style.configure("Panel.TFrame", background=c["panel"])
        style.configure("Panel.TLabel", background=c["panel"])
        style.configure(
            "TButton", padding=(14, 7), font=self.bold, relief="solid", borderwidth=1
        )
        style.map("TButton", background=[("active", c["panel"])])
        style.configure(
            "Primary.TButton", background=c["primary"], foreground=c["on_primary"]
        )
        style.map("Primary.TButton", background=[("active", c["muted"])])
        for name, ground in (("Rail", c["rail"]), ("Here", c["ground"])):
            style.configure(
                f"{name}.TButton",
                background=ground,
                bordercolor=ground,
                lightcolor=ground,
                darkcolor=ground,
                anchor="w",
                padding=(18, 8),
                font=self.bold if name == "Here" else self.normal,
            )
            style.map(f"{name}.TButton", background=[("active", c["ground"])])
        style.configure(
            "TScrollbar",
            background=c["line"],
            bordercolor=c["ground"],
            arrowcolor=c["muted"],
            gripcount=0,
        )
        style.map("TScrollbar", background=[("disabled", c["panel"])])
        style.configure("TEntry", padding=7)
        style.configure("TCombobox", padding=6, arrowcolor=c["text"])
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", c["ground"])],
            foreground=[("readonly", c["text"])],
        )
        style.configure(
            "Treeview",
            background=c["ground"],
            fieldbackground=c["ground"],
            bordercolor=c["line"],
            rowheight=self.normal.metrics("linespace") + 12,
        )
        style.map(
            "Treeview",
            background=[("selected", c["line"])],
            foreground=[("selected", c["text"])],
        )
        style.configure(
            "Treeview.Heading",
            background=c["panel"],
            foreground=c["muted"],
            relief="flat",
            padding=(8, 7),
        )
        style.map("Treeview.Heading", background=[("active", c["panel"])])

    def switch_colours(self) -> None:
        """Change between the night and day colours."""
        self.colours = DAY if self.colours is NIGHT else NIGHT
        self._paint()
        if isinstance(self.body, Workspace):
            self.show(Workspace, self.body.current)
        else:
            self.show(type(self.body))

    # Moving around

    def show(self, screen, *arguments) -> None:
        """Replace what is in the window."""
        if self.body:
            self.body.destroy()
        self.body = screen(self, *arguments)
        self.body.pack(fill="both", expand=True)

    def sign_out(self) -> None:
        """Go back to the sign-in form, or to creating the first account."""
        if self.user:
            self.engine.audit.record(self.user.username, "Signed out", "Desktop app")
        self.user = None
        self.show(SignIn if self.engine.accounts.has_users() else SetUp)

    def enter(self, user: User) -> None:
        """Open the workspace for someone who just signed in."""
        self.user = user
        self.last_active = time.monotonic()
        self.show(NewPassword if user.must_change_password else Workspace)

    @property
    def actor(self) -> str:
        """Return the name for the activity log."""
        return self.user.username if self.user else "desktop"

    def _active(self, _event=None) -> None:
        self.last_active = time.monotonic()

    def _watch_time(self) -> None:
        idle = time.monotonic() - self.last_active
        if self.user and idle > self.engine.settings.session_timeout:
            self.sign_out()
            messagebox.showinfo(
                "Signed out", "You were signed out because you were away for a while."
            )
        self.after(1000, self._watch_time)

    # Slow work happens in a thread, so the window never freezes.

    def work(self, job, done) -> None:
        """Run ``job`` in the background, then ``done(result, error)`` here."""

        def run() -> None:
            try:
                self._results.put((done, job(), None))
            except Exception as error:
                if not isinstance(error, REFUSALS):
                    logger.exception("Something went wrong in the background")
                self._results.put((done, None, error))

        threading.Thread(target=run, daemon=True).start()

    def _collect_results(self) -> None:
        while True:
            try:
                done, result, error = self._results.get_nowait()
            except queue.Empty:
                break
            try:
                done(result, error)
            except tk.TclError:
                pass  # That part of the window was closed in the meantime.
        self.after(100, self._collect_results)


def explain(error: Exception | None) -> str:
    """Return a message for people."""
    if error is None:
        return ""
    if isinstance(error, REFUSALS):
        return str(error)
    return "Something went wrong. Start with --debug to see the details."


class Form(ttk.Frame):
    """A form with the logo beside it."""

    title = ""
    intro = ""
    action = ""

    def __init__(self, app: App):
        super().__init__(app)
        self.app = app
        # The picture is wider than its side, which only cuts off black margins.
        side = tk.Frame(self, width=420, background=PLATE["background"])
        side.pack(side="left", fill="y")
        art = tk.Label(
            side,
            image=app.pictures["logo-512"],
            text="Secure your digital waters",
            compound="top",
            font=app.heading,
            **PLATE,
        )
        art.place(relx=0.5, rely=0.48, anchor="center")
        right = ttk.Frame(self)
        right.pack(side="left", fill="both", expand=True)
        box = ttk.Frame(right)
        box.place(relx=0.5, rely=0.48, anchor="center", width=390)
        ttk.Label(box, text=self.title, style="Heading.TLabel").pack()
        ttk.Label(
            box, text=self.intro, style="Muted.TLabel", wraplength=380, justify="center"
        ).pack(pady=(4, 18))
        self.fields: dict[str, ttk.Entry] = {}
        self.box = box
        self.build()
        self.problem = ttk.Label(box, style="Problem.TLabel", wraplength=380)
        self.problem.pack(fill="x", pady=(8, 0))
        self.button = ttk.Button(
            box, text=self.action, style="Primary.TButton", command=self.submit
        )
        self.button.pack(fill="x", pady=(10, 0))
        ttk.Button(box, text="Switch colours", command=app.switch_colours).pack(
            fill="x", pady=(10, 0)
        )
        next(iter(self.fields.values())).focus()

    def add_field(self, name: str, secret: bool = False) -> None:
        """Add a labelled text field."""
        ttk.Label(self.box, text=name, style="Bold.TLabel").pack(anchor="w")
        entry = ttk.Entry(self.box, show="•" if secret else "", font=self.app.normal)
        entry.pack(fill="x", pady=(3, 11))
        entry.bind("<Return>", lambda _event: self.submit())
        self.fields[name] = entry

    def value(self, name: str) -> str:
        """Return what was typed."""
        return self.fields[name].get()

    def build(self) -> None:
        """Add the fields."""

    def job(self):
        """Do the work. Runs in the background."""

    def submit(self) -> None:
        """Start the work."""
        values = {name: entry.get() for name, entry in self.fields.items()}
        self.button.configure(text="One moment…", state="disabled")
        self.app.work(lambda: self.job(values), self.finished)

    def finished(self, result, error) -> None:
        """Show the next screen or the problem."""
        self.button.configure(text=self.action, state="normal")
        self.problem.configure(text=explain(error))
        if error is None:
            self.app.enter(result)


class SetUp(Form):
    """The very first start: nobody has an account yet."""

    title = "Create your admin account"
    intro = "This account can change everything, so choose a password you don't use anywhere else."
    action = "Create account"

    def build(self) -> None:
        self.add_field("User name")
        self.add_field("Password", secret=True)
        self.add_field("Repeat the password", secret=True)

    def job(self, values):
        if values["Password"] != values["Repeat the password"]:
            raise AuthError("The passwords don't match.")
        return self.app.engine.accounts.create(
            values["User name"], values["Password"], role="admin"
        )


class SignIn(Form):
    """Sign in, with a second step for people who use two-factor codes."""

    title = "Poseidon's Trident"
    intro = "Detect attacks, block them and keep the record."
    action = "Sign in"

    def build(self) -> None:
        self.add_field("User name")
        self.add_field("Password", secret=True)
        self.code = ttk.Frame(self.box)

    def job(self, values):
        return self.app.engine.accounts.sign_in(
            values["User name"],
            values["Password"],
            values.get("Code from your app", ""),
            ip="127.0.0.1",
        )

    def finished(self, result, error) -> None:
        if isinstance(error, AuthError) and error.code == "code_needed":
            if "Code from your app" not in self.fields:
                self.problem.pack_forget()
                self.button.pack_forget()
                self.add_field("Code from your app")
                self.problem.pack(fill="x", pady=(8, 0))
                self.button.pack(fill="x", pady=(10, 0))
            self.fields["Code from your app"].focus()
        super().finished(result, error)


class NewPassword(Form):
    """Replace a temporary password."""

    title = "Choose a new password"
    intro = "You signed in with a temporary password. Replace it with your own."
    action = "Save password"

    def build(self) -> None:
        self.add_field("Temporary password", secret=True)
        self.add_field("New password", secret=True)

    def job(self, values):
        accounts, user = self.app.engine.accounts, self.app.user
        accounts.change_password(
            user.id, values["Temporary password"], values["New password"]
        )
        user.must_change_password = False
        return user


class Workspace(ttk.Frame):
    """The menu on the left and one page next to it."""

    def __init__(self, app: App, current: str = "Overview"):
        super().__init__(app)
        self.app, self.current = app, current
        self.buttons: dict[str, ttk.Button] = {}
        rail = ttk.Frame(self, style="Rail.TFrame", width=210)
        rail.pack(side="left", fill="y")
        rail.pack_propagate(False)
        tk.Label(
            rail,
            image=app.pictures["logo-96"],
            text="Poseidon's\nTrident",
            compound="left",
            justify="left",
            anchor="w",
            font=app.bold,
            **PLATE,
        ).pack(fill="x", pady=(0, 10), ipady=6)
        for name, page in PAGES.items():
            if page.admin and app.user.role != "admin":
                continue
            button = ttk.Button(rail, text=name, command=lambda n=name: self.open(n))
            button.pack(fill="x")
            self.buttons[name] = button
        for text, command in (
            ("Sign out", app.sign_out),
            ("Switch colours", app.switch_colours),
        ):
            ttk.Button(rail, text=text, style="Rail.TButton", command=command).pack(
                side="bottom", fill="x"
            )
        ttk.Label(
            rail, text=f"Signed in as {app.user.username}", style="Rail.TLabel"
        ).pack(side="bottom", anchor="w", padx=18, pady=8)
        self.area = ttk.Frame(self)
        self.area.pack(side="left", fill="both", expand=True)
        self.page: Page | None = None
        self.open(current if current in self.buttons else "Overview")
        self._refresh()

    def open(self, name: str) -> None:
        """Show one page."""
        self.current = name
        for other, button in self.buttons.items():
            here = other == name
            button.configure(style="Here.TButton" if here else "Rail.TButton")
        if self.page:
            self.page.destroy()
        self.page = PAGES[name](self.area, self.app)
        self.page.pack(fill="both", expand=True, padx=30, pady=26)
        self.page.refresh()

    def _refresh(self) -> None:
        if self.page:
            self.page.refresh()
        self._timer = self.after(REFRESH_MS, self._refresh)

    def destroy(self) -> None:
        self.after_cancel(self._timer)
        super().destroy()


class Page(ttk.Frame):
    """One page of the workspace."""

    title = ""
    intro = ""
    admin = False

    def __init__(self, parent, app: App):
        super().__init__(parent)
        self.app, self.engine = app, app.engine
        self.head = ttk.Label(self, text=self.title, style="Heading.TLabel")
        self.head.pack(anchor="w")
        self.lead = ttk.Label(
            self, text=self.intro, style="Muted.TLabel", wraplength=760, justify="left"
        )
        self.lead.pack(anchor="w", pady=(2, 16))
        self.build()

    def build(self) -> None:
        """Create what is on the page."""

    def refresh(self) -> None:
        """Load current data."""

    @property
    def is_admin(self) -> bool:
        """Return True when the person may change things."""
        return self.app.user.role == "admin"

    def table(
        self, columns: dict[str, int], height: int = 8, parent=None
    ) -> ttk.Treeview:
        """Create a table with a scroll bar."""
        frame = ttk.Frame(parent or self)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(
            frame, columns=list(columns), show="headings", height=height
        )
        for name, width in columns.items():
            tree.heading(name, text=name, anchor="w")
            tree.column(name, width=width, minwidth=50, anchor="w")
        for severity in ("low", "medium", "high", "critical"):
            tree.tag_configure(severity, foreground=self.app.colours[severity])
        bar = ttk.Scrollbar(frame, command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        return tree

    @staticmethod
    def fill(tree: ttk.Treeview, rows: list[tuple[str, tuple, tuple]]) -> None:
        """Update a table without losing the selection or the place in it."""
        keep = [key for key, _, _ in rows]
        for key in tree.get_children():
            if key not in keep:
                tree.delete(key)
        for place, (key, values, tags) in enumerate(rows):
            if tree.exists(key):
                tree.item(key, values=values, tags=tags)
                tree.move(key, "", place)
            else:
                tree.insert("", place, iid=key, values=values, tags=tags)

    def attempt(self, work, success: str = "") -> bool:
        """Do something that can be refused, and say so when it is."""
        try:
            work()
        except REFUSALS as error:
            messagebox.showerror(self.title, str(error), parent=self)
            return False
        if success:
            messagebox.showinfo(self.title, success, parent=self)
        self.refresh()
        return True

    def row(self, pady=(12, 0)) -> ttk.Frame:
        """Add a row for buttons and fields."""
        frame = ttk.Frame(self)
        frame.pack(fill="x", pady=pady)
        return frame


class OverviewPage(Page):
    title = "Overview"

    def build(self) -> None:
        self.facts: dict[str, ttk.Label] = {}
        grid = ttk.Frame(self)
        grid.pack(fill="x", pady=(0, 20))
        for column, (heading, names) in enumerate(
            {
                "Detect": ("Rules on", "Known-bad addresses"),
                "Protect": ("Firewall rules", "Blocked addresses"),
                "Respond": ("Automatic blocking", "Email alerts"),
            }.items()
        ):
            grid.columnconfigure(column, weight=1, uniform="tine")
            box = ttk.Frame(grid, style="Panel.TFrame", padding=16)
            box.grid(
                row=0, column=column, sticky="nsew", padx=(0 if not column else 12, 0)
            )
            ttk.Label(box, text=heading, style="Panel.TLabel", font=self.app.bold).pack(
                anchor="w", pady=(0, 6)
            )
            for name in names:
                line = ttk.Frame(box, style="Panel.TFrame")
                line.pack(fill="x", pady=2)
                ttk.Label(line, text=name, style="Panel.TLabel").pack(side="left")
                self.facts[name] = ttk.Label(line, style="Panel.TLabel")
                self.facts[name].pack(side="right")
        ttk.Label(self, text="Active incidents", style="Bold.TLabel").pack(anchor="w")
        self.incidents = self.table(
            {
                "Severity": 90,
                "Incident": 300,
                "Address": 150,
                "Events": 70,
                "Last seen": 120,
            }
        )
        self.machine = ttk.Label(self, style="Muted.TLabel")
        self.machine.pack(anchor="w", pady=(14, 0))

    def refresh(self) -> None:
        data = self.engine.overview()
        active = data["active"]
        self.head.configure(
            text=(
                "All clear"
                if not active
                else (
                    "One incident needs attention"
                    if len(active) == 1
                    else f"{len(active)} incidents need attention"
                )
            )
        )
        total = sum(data["counts"].values())
        self.lead.configure(text=f"{total} events in the last 24 hours.")
        detect, protect, respond = data["detect"], data["protect"], data["respond"]
        for name, value in {
            "Rules on": f"{detect['rules_on']} of {detect['rules_total']}",
            "Known-bad addresses": f"{detect['indicators']:,}",
            "Firewall rules": protect["rules"],
            "Blocked addresses": protect["blocked"],
            "Automatic blocking": "On" if respond["auto_block"] else "Off",
            "Email alerts": "On" if respond["email_ready"] else "Not set up",
        }.items():
            self.facts[name].configure(text=value)
        self.fill(
            self.incidents,
            [
                (
                    str(item["id"]),
                    (
                        item["severity"].capitalize(),
                        item["title"],
                        item["src_ip"] or "This machine",
                        item["event_count"],
                        local(datetime.fromisoformat(item["updated_at"])),
                    ),
                    (item["severity"],),
                )
                for item in active
            ],
        )
        history = data["machine"]["history"]
        if history:
            latest = history[-1]
            self.machine.configure(
                text=f"{data['machine']['name']}: processor {latest['cpu']:.0f}%, memory "
                f"{latest['memory']:.0f}%, disk {latest['disk']:.0f}% in use"
            )


class IncidentsPage(Page):
    title = "Incidents"
    intro = "Choose an incident to see what happened and what Trident did about it."

    def build(self) -> None:
        self.list = self.table(
            {
                "Severity": 90,
                "Incident": 280,
                "Address": 140,
                "Status": 110,
                "Handled by": 110,
            }
        )
        self.list.bind("<<TreeviewSelect>>", lambda _event: self._describe())
        self.detail = tk.Text(
            self, height=9, wrap="word", relief="flat", padx=14, pady=10
        )
        self.detail.pack(fill="x", pady=(14, 0))
        row = self.row()
        ttk.Label(row, text="Status").pack(side="left")
        self.status = ttk.Combobox(
            row, values=list(STATUSES.values()), state="readonly", width=14
        )
        self.status.pack(side="left", padx=8)
        ttk.Button(row, text="Save", command=self._save).pack(side="left")
        self.note = ttk.Entry(row, font=self.app.normal)
        self.note.pack(side="left", fill="x", expand=True, padx=(24, 8))
        self.note.bind("<Return>", lambda _event: self._add_note())
        ttk.Button(row, text="Add note", command=self._add_note).pack(side="left")

    def refresh(self) -> None:
        with self.engine.db.session() as session:
            rows = session.scalars(
                select(Incident).order_by(Incident.id.desc()).limit(200)
            ).all()
        self.fill(
            self.list,
            [
                (
                    str(item.id),
                    (
                        item.severity.capitalize(),
                        item.title,
                        item.src_ip or "",
                        STATUSES[item.status],
                        item.assignee or "",
                    ),
                    (item.severity,) if item.status != "resolved" else (),
                )
                for item in rows
            ],
        )
        if not self.list.selection() and rows:
            self.list.selection_set(str(rows[0].id))
        self._describe()

    def _chosen(self) -> int | None:
        chosen = self.list.selection()
        return int(chosen[0]) if chosen else None

    def _describe(self) -> None:
        number, text = self._chosen(), "No incidents yet."
        if number:
            with self.engine.db.session() as session:
                item = session.get(Incident, number)
                if self.focus_get() is not self.status:
                    self.status.set(STATUSES[item.status])
                lines = [item.summary, ""]
                if item.advice:
                    lines += [f"What to do: {item.advice}", ""]
                lines += [
                    f"{local(line.at)}  {line.actor}: {line.text}"
                    for line in item.actions
                ]
                text = "\n".join(lines)
        colours = self.app.colours
        self.detail.configure(
            state="normal",
            bg=colours["panel"],
            fg=colours["text"],
            font=self.app.normal,
            highlightthickness=0,
        )
        if self.detail.get("1.0", "end-1c") != text:
            self.detail.delete("1.0", "end")
            self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _save(self) -> None:
        if number := self._chosen():
            chosen = {name: key for key, name in STATUSES.items()}[self.status.get()]
            self.attempt(
                lambda: self.engine.incidents.update(number, self.app.actor, chosen)
            )

    def _add_note(self) -> None:
        if (number := self._chosen()) and self.attempt(
            lambda: self.engine.incidents.add_note(
                number, self.note.get(), self.app.actor
            )
        ):
            self.note.delete(0, "end")


class EventsPage(Page):
    title = "Intrusion detection"
    intro = "What the detection rules noticed, as it happens."

    def build(self) -> None:
        self.list = self.table(
            {
                "Time": 110,
                "Severity": 85,
                "Event": 230,
                "Address": 130,
                "Evidence": 380,
            },
            height=18,
        )

    def refresh(self) -> None:
        with self.engine.db.session() as session:
            rows = session.scalars(
                select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(300)
            ).all()
        self.fill(
            self.list,
            [
                (
                    str(item.id),
                    (
                        local(item.at),
                        item.severity.capitalize(),
                        item.title,
                        item.src_ip or "This machine",
                        item.detail,
                    ),
                    (item.severity,),
                )
                for item in rows
            ],
        )


class FirewallPage(Page):
    title = "Firewall"
    intro = (
        "Write rules like ALLOW tcp 443 or ALLOW tcp 22 from 192.168.1.0/24. "
        "Everything without a rule is refused."
    )

    def build(self) -> None:
        self.rules = self.table({"Rule": 300, "Note": 260, "Added by": 120}, height=7)
        if self.is_admin:
            row = self.row((10, 18))
            self.rule = ttk.Entry(row, font=self.app.normal, width=34)
            self.rule.pack(side="left")
            self.rule.bind("<Return>", lambda _event: self._add())
            ttk.Button(row, text="Add rule", command=self._add).pack(
                side="left", padx=8
            )
            ttk.Button(row, text="Remove selected", command=self._remove).pack(
                side="left"
            )
        ttk.Label(self, text="Blocked addresses", style="Bold.TLabel").pack(anchor="w")
        self.blocked = self.table(
            {"Address": 180, "Reason": 330, "Ends": 130}, height=5
        )
        if self.is_admin:
            row = self.row()
            self.address = ttk.Entry(row, font=self.app.normal, width=34)
            self.address.pack(side="left")
            self.address.bind("<Return>", lambda _event: self._block())
            ttk.Button(row, text="Block for a day", command=self._block).pack(
                side="left", padx=8
            )
            ttk.Button(row, text="Unblock selected", command=self._unblock).pack(
                side="left"
            )

    def refresh(self) -> None:
        with self.engine.db.session() as session:
            rules = session.scalars(select(FirewallRule)).all()
            blocked = session.scalars(
                select(BlockedAddress).order_by(BlockedAddress.id.desc())
            ).all()
        order = {
            text: place for place, text in enumerate(self.engine.firewall.get_rules())
        }
        rules.sort(key=lambda row: order.get(format_rule(row.__dict__), 0))
        self.fill(
            self.rules,
            [
                (str(row.id), (format_rule(row.__dict__), row.note, row.created_by), ())
                for row in rules
            ],
        )
        self.fill(
            self.blocked,
            [
                (
                    str(row.id),
                    (row.address, row.reason, local(row.expires_at) or "Never"),
                    (),
                )
                for row in blocked
            ],
        )

    def _add(self) -> None:
        if self.attempt(
            lambda: self.engine.add_firewall_rule(self.rule.get(), "", self.app.actor)
        ):
            self.rule.delete(0, "end")

    def _remove(self) -> None:
        for key in self.rules.selection():
            self.attempt(
                lambda key=key: self.engine.remove_firewall_rule(
                    int(key), self.app.actor
                )
            )

    def _block(self) -> None:
        if self.attempt(
            lambda: self.engine.block(
                self.address.get(), "Blocked by hand", 1440, self.app.actor
            )
        ):
            self.address.delete(0, "end")

    def _unblock(self) -> None:
        for key in self.blocked.selection():
            self.attempt(lambda key=key: self.engine.unblock(int(key), self.app.actor))


class ActivityPage(Page):
    title = "Activity log"
    intro = "Who did what."
    admin = True

    def build(self) -> None:
        row = self.row((0, 12))
        ttk.Button(row, text="Check for tampering", command=self._verify).pack(
            side="left"
        )
        self.list = self.table(
            {"Time": 110, "Who": 120, "What": 320, "Detail": 260}, height=17
        )

    def refresh(self) -> None:
        with self.engine.db.session() as session:
            rows = session.scalars(
                select(AuditEntry).order_by(AuditEntry.id.desc()).limit(300)
            ).all()
        self.fill(
            self.list,
            [
                (
                    str(item.id),
                    (local(item.at), item.actor, item.action, item.detail),
                    (),
                )
                for item in rows
            ],
        )

    def _verify(self) -> None:
        result = self.engine.audit.verify()
        if result["intact"]:
            messagebox.showinfo(
                self.title,
                f"Nobody changed the log. All {result['checked']} signatures are right.",
                parent=self,
            )
        else:
            messagebox.showerror(
                self.title,
                f"The log was changed. Entry {result['broken_at']} doesn't match its "
                "signature.",
                parent=self,
            )


class PeoplePage(Page):
    title = "People"
    intro = (
        "Users can look at everything and work on incidents. Admins can change things."
    )
    admin = True

    def build(self) -> None:
        self.list = self.table(
            {
                "Name": 180,
                "Role": 90,
                "Two-factor": 100,
                "Account": 110,
                "Last signed in": 140,
            },
            height=10,
        )
        row = self.row()
        for text, command in (
            ("Make admin", lambda: self._update(role="admin")),
            ("Make user", lambda: self._update(role="user")),
            ("Switch off", lambda: self._update(disabled=True)),
            ("Switch on", lambda: self._update(disabled=False)),
            ("Reset password", self._reset),
        ):
            ttk.Button(row, text=text, command=command).pack(side="left", padx=(0, 8))
        row = self.row((22, 0))
        ttk.Label(row, text="Add someone", style="Bold.TLabel").pack(side="left")
        self.name = ttk.Entry(row, font=self.app.normal, width=22)
        self.name.pack(side="left", padx=10)
        self.role = ttk.Combobox(row, values=ROLES, state="readonly", width=8)
        self.role.set("user")
        self.role.pack(side="left")
        ttk.Button(row, text="Create account", command=self._create).pack(
            side="left", padx=10
        )

    def refresh(self) -> None:
        self.fill(
            self.list,
            [
                (
                    str(user.id),
                    (
                        user.username,
                        user.role.capitalize(),
                        "On" if user.totp_enabled else "Off",
                        "Switched off" if user.disabled else "Active",
                        local(user.last_login_at) or "Never",
                    ),
                    (),
                )
                for user in self.engine.accounts.list_users()
            ],
        )

    def _chosen(self) -> int | None:
        chosen = self.list.selection()
        if not chosen:
            messagebox.showinfo(
                self.title, "Choose someone in the list first.", parent=self
            )
            return None
        if int(chosen[0]) == self.app.user.id:
            messagebox.showinfo(
                self.title, "You can't change your own account here.", parent=self
            )
            return None
        return int(chosen[0])

    def _update(self, **change) -> None:
        if number := self._chosen():
            self.attempt(
                lambda: self.engine.accounts.update(number, self.app.actor, **change)
            )

    def _show_password(self, name: str, password: str) -> None:
        window = tk.Toplevel(self, bg=self.app.colours["ground"], padx=24, pady=20)
        window.title("Temporary password")
        window.transient(self.app)
        ttk.Label(
            window,
            text=f"Give {name} this temporary password. They choose their own when they "
            "sign in. You won't see it again.",
            wraplength=360,
        ).pack(pady=(0, 12))
        field = ttk.Entry(window, font=self.app.normal, justify="center", width=30)
        field.insert(0, password)
        field.configure(state="readonly")
        field.pack()
        ttk.Button(
            window, text="Done", style="Primary.TButton", command=window.destroy
        ).pack(pady=(14, 0))

    def _reset(self) -> None:
        if number := self._chosen():
            name = self.list.item(str(number), "values")[0]
            password = self.engine.accounts.reset_password(number, self.app.actor)
            self._show_password(name, password)
            self.refresh()

    def _create(self) -> None:
        accounts, name = self.engine.accounts, self.name.get()
        password = accounts.temporary_password()
        if self.attempt(
            lambda: accounts.create(
                name,
                password,
                self.role.get(),
                must_change_password=True,
                actor=self.app.actor,
            )
        ):
            self.name.delete(0, "end")
            self._show_password(name, password)


class HealthPage(Page):
    title = "System health"
    intro = "Whether every part of Trident works, checked just now."

    def build(self) -> None:
        self.list = self.table({"Part": 220, "State": 480}, height=12)

    def refresh(self) -> None:
        engine, settings = self.engine, self.engine.settings
        data = engine.overview()
        history = data["machine"]["history"]
        feeds = data["detect"]["feeds"]
        broken = [feed["name"] for feed in feeds if feed["error"]]
        rows = {
            "Database": "Works" if engine.db.is_healthy() else "Doesn't answer",
            "Detection rules": f"{data['detect']['rules_on']} on",
            "Watching this machine": data["machine"]["limited"]
            or ("Works" if history else "Starting"),
            "Blocklists": (
                f"{', '.join(broken)} can't be downloaded"
                if broken
                else f"{len(feeds)} on" if feeds else "None is switched on"
            ),
            "Traffic model": (
                "Ready" if engine.detector.model else "Trains on first use"
            ),
            "Firewall": engine.enforcer.unavailable_reason()
            or ("Enforced" if engine.enforcer.state == "on" else "Not applied"),
            "Email alerts": (
                f"Not set up, {', '.join(engine.notifier.missing())} missing"
                if engine.notifier.missing()
                else f"Sent to {settings.alert_email}"
            ),
            "Activity log": (
                "Intact" if engine.audit.verify()["intact"] else "Was changed"
            ),
            "Disk": (
                f"{history[-1]['disk']:.0f}% in use" if history else "Not measured yet"
            ),
        }
        self.fill(
            self.list, [(name, (name, state), ()) for name, state in rows.items()]
        )


class AccountPage(Page):
    title = "Your account"
    intro = "Changing your password signs you out everywhere else."

    def build(self) -> None:
        self.entries = {}
        for name in ("Current password", "New password", "Repeat the new password"):
            ttk.Label(self, text=name, style="Bold.TLabel").pack(anchor="w")
            entry = ttk.Entry(self, show="•", width=38, font=self.app.normal)
            entry.pack(anchor="w", pady=(3, 11))
            self.entries[name] = entry
        ttk.Button(
            self, text="Change password", style="Primary.TButton", command=self._change
        ).pack(anchor="w")
        ttk.Label(
            self,
            text="Set up two-factor sign-in in the web dashboard, where you can scan the "
            "code with your phone. It then protects this app as well.",
            style="Muted.TLabel",
            wraplength=520,
        ).pack(anchor="w", pady=(26, 0))

    def _change(self) -> None:
        current, new, repeated = (entry.get() for entry in self.entries.values())

        def work() -> None:
            if new != repeated:
                raise AuthError("The new passwords don't match.")
            self.engine.accounts.change_password(self.app.user.id, current, new)

        if self.attempt(work, "Your password is changed."):
            for entry in self.entries.values():
                entry.delete(0, "end")


PAGES: dict[str, type[Page]] = {
    "Overview": OverviewPage,
    "Incidents": IncidentsPage,
    "Intrusion detection": EventsPage,
    "Firewall": FirewallPage,
    "Activity log": ActivityPage,
    "People": PeoplePage,
    "System health": HealthPage,
    "Your account": AccountPage,
}


def server_is_running(port: int) -> bool:
    """Return True when the web server already watches this machine."""
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/health", timeout=1
        ) as answer:
            return answer.status == 200
    except OSError:
        return False


def main(argv=None) -> int:
    """Open the desktop app."""
    parser = argparse.ArgumentParser(description="Poseidon's Trident desktop app.")
    parser.add_argument(
        "--debug", action="store_true", help="print details to the console"
    )
    args = parser.parse_args(argv)
    try:
        settings = Settings.from_env()
        setup_logging(level="DEBUG" if args.debug else settings.log_level)
        engine = Trident(settings)
    except (ConfigError, RuleError) as error:
        print(f"Trident can't start: {error}", file=sys.stderr)
        return 2
    try:
        app = App(engine)
    except tk.TclError as error:
        print(f"The window can't be opened: {error}", file=sys.stderr)
        return 1
    if not server_is_running(settings.port):
        engine.start()
    app.mainloop()
    engine.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
