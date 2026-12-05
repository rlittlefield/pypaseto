"""Print the CHANGELOG.md section for a version, for use as GitHub release notes.

Usage: python scripts/release_notes.py 3.0.0 > release-notes.md
"""

import re
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    version = sys.argv[1].removeprefix("v")
    changelog = (Path(__file__).parent.parent / "CHANGELOG.md").read_text()
    match = re.search(
        rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|^\[[^\]]+\]: |\Z)",
        changelog,
        re.S | re.M,
    )
    if not match or not match.group(1).strip():
        print(f"No CHANGELOG.md section for {version}", file=sys.stderr)
        return 1
    print(match.group(1).strip())
    print(
        f"\n**Full changelog:** https://github.com/rlittlefield/pypaseto/blob/"
        f"v{version}/CHANGELOG.md"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
