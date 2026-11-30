# SPDX-License-Identifier: GPL-3.0-or-later
"""Every Python, shell and workflow file in the shipped and tooling trees names its license."""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TREES = ("plugins", "scripts", ".github/workflows")
SUFFIXES = (".py", ".sh", ".yml", ".yaml")
LINE = "SPDX-License-Identifier: GPL-3.0-or-later"


def test_every_source_file_starts_with_an_spdx_line():
    paths = [path for tree in TREES for path in (REPO / tree).rglob("*")
             if path.is_file() and path.suffix in SUFFIXES and "__pycache__" not in path.parts]
    assert paths
    missing = [str(path.relative_to(REPO)) for path in paths
               if LINE not in "".join(path.read_text().splitlines(True)[:5])]
    assert missing == [], "add '# SPDX-License-Identifier: GPL-3.0-or-later' near the top of each file"
