"""The documentation has to match the code."""

import re
from pathlib import Path

import pytest

from conftest import ROOT
from tools.api_docs import PAGE, page

PAGES = [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]


def test_api_page_is_current():
    assert PAGE.read_text(encoding="utf-8") == page(), "run python tools/api_docs.py"


def test_every_setting_is_explained():
    code = (ROOT / "config_manager.py").read_text(encoding="utf-8")
    used = set(re.findall(r'get\(\s*"([A-Z0-9_]+)"', code)) - {"AWS_DEFAULT_REGION"}
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    explained = set(re.findall(r"^# ([A-Z0-9_]+)=", example, re.MULTILINE))
    assert used == explained


@pytest.mark.parametrize("path", PAGES, ids=lambda path: path.name)
def test_pages_point_to_things_that_exist(path: Path):
    text = path.read_text(encoding="utf-8")
    files = set(re.findall(r"python3? ([\w/]+\.py)", text))
    files |= {link for link in re.findall(r"\]\((?!https?:|#|mailto:)([^)#]+)", text)}
    files |= set(re.findall(r'(?:src|srcset)="(?!https?:)([^"]+)"', text))
    missing = [
        name
        for name in files
        if not (ROOT / name).exists() and not (path.parent / name).exists()
    ]
    assert not missing
    headings = {
        re.sub(r"[^\w\- ]", "", heading.lower()).strip().replace(" ", "-")
        for heading in re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    }
    assert set(re.findall(r"\]\(#([^)]+)\)", text)) <= headings


def test_make_commands_in_the_pages_exist():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    targets = set(re.findall(r"^([\w-]+):", makefile, re.MULTILINE))
    for path in PAGES:
        text = path.read_text(encoding="utf-8")
        code = "\n".join(re.findall(r"```bash\n(.*?)```", text, re.DOTALL))
        used = set(re.findall(r"^make ([\w-]+)", code, re.MULTILINE))
        assert used <= targets, path.name
