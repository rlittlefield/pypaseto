"""Run the Python examples in README.md and docs/, so they can't go stale."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
EXAMPLE = re.compile(r"^```python\n(.*?)^```$", re.S | re.M)


def examples(page):
    text = page.read_text(encoding="utf-8")
    # pad with newlines so a traceback shows the line number in the page
    return [
        "\n" * text.count("\n", 0, match.start(1)) + match.group(1)
        for match in EXAMPLE.finditer(text)
    ]


@pytest.mark.parametrize(
    "page", [p for p in PAGES if examples(p)], ids=lambda p: p.name
)
def test_examples(page):
    namespace = {"__name__": "example"}  # shared: later examples build on earlier ones
    for source in examples(page):
        exec(compile(source, str(page), "exec"), namespace)  # noqa: S102


def test_readme_links_are_absolute():
    # PyPI shows the README too, and relative links are broken there
    links = re.findall(r"\]\(([^)]+)\)", (ROOT / "README.md").read_text("utf-8"))
    assert links
    assert [link for link in links if not link.startswith("https://")] == []
