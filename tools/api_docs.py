"""Write docs/api.md from the routes in api.py.

    python tools/api_docs.py

A test fails when the page and the code no longer match.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "api.md"
METHODS = {"get", "post", "put", "patch", "delete"}
INTRO = """# REST API

The web dashboard uses this API, and your own scripts can too. Every address starts
with `/api`, requests and answers are JSON, and errors look like
`{"error": "What went wrong", "code": "invalid"}`.

Scripts sign in with a token. Create one in the dashboard under **Your account**, and
give a script that only sends log lines a token that can't do anything else:

```bash
curl -H "Authorization: Bearer $TRIDENT_TOKEN" http://localhost:5000/api/incidents
```

```bash
curl -H "Authorization: Bearer $TRIDENT_TOKEN" -H "Content-Type: application/json" \\
  -d '{"lines": ["Jan  5 10:00:01 web sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2"]}' \\
  http://localhost:5000/api/events
```

`GET /health` needs no sign-in. It answers `{"status": "healthy"}`, or status 503
when the database can't be reached.

<!-- The table comes from api.py. Run "python tools/api_docs.py" to update it. -->

| Method | Address | Who | What it does |
|---|---|---|---|
"""


def routes(source: str) -> list[tuple[str, str, str, str]]:
    """Return the method, address, audience and description of every route."""
    found = []
    for node in ast.parse(source).body:
        if not isinstance(node, ast.FunctionDef):
            continue
        calls = [item for item in node.decorator_list if isinstance(item, ast.Call)]
        text = {ast.unparse(item.func): ast.unparse(item) for item in calls}
        if "'events'" in text.get("needs", ""):
            who = "Signed in, or an events token"
        elif "'admin'" in text.get("needs", ""):
            who = "Admins"
        else:
            who = "Signed in" if "needs" in text else "Everyone"
        for call in calls:
            name = ast.unparse(call.func).removeprefix("api.")
            if name in METHODS and call.args:
                address = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", call.args[0].value)
                summary = (ast.get_docstring(node) or "").split("\n")[0]
                found.append((name.upper(), f"/api{address}", who, summary))
    return found


def page() -> str:
    """Return the whole page."""
    rows = routes((ROOT / "api.py").read_text(encoding="utf-8"))
    return INTRO + "".join(
        f"| {method} | `{address}` | {who} | {summary.replace('``', '`')} |\n"
        for method, address, who, summary in rows
    )


if __name__ == "__main__":
    PAGE.write_text(page(), encoding="utf-8")
    print(f"Wrote {PAGE.relative_to(ROOT)}")
