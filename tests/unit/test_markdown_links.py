# SPDX-License-Identifier: GPL-3.0-or-later
"""Every relative link in the repository's Markdown files points at a file that exists.

Moving or renaming a document breaks the links to it without any other test failing.
This check reads each Markdown file the repository holds and resolves its relative
inline and reference links. Web links and links inside code blocks are not checked.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from urllib.parse import unquote

REPO = Path(__file__).resolve().parents[2]
# Folders that hold local tools, builds or run output, never project documents.
SKIP = {".git", ".collections", ".build", ".work", ".converg", ".pytest_cache", "node_modules"}
INLINE = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE = re.compile(r"^\s*\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+\"[^\"]*\")?\s*$", re.MULTILINE)
FENCE = re.compile(r"^(```|~~~).*?^\1", re.MULTILINE | re.DOTALL)
CODE = re.compile(r"`[^`\n]*`")


def _markdown_files():
    try:
        listed = subprocess.run(["git", "ls-files", "-z", "*.md"], cwd=REPO, check=True,
                                capture_output=True, text=True, timeout=30).stdout
        return [REPO / name for name in listed.split("\0") if name]
    except (OSError, subprocess.SubprocessError):
        return [path for path in REPO.rglob("*.md")
                if not SKIP & set(path.relative_to(REPO).parts)
                and not any(part.startswith(".venv") for part in path.relative_to(REPO).parts)]


def _targets(text):
    text = CODE.sub("", FENCE.sub("", text))
    yield from INLINE.findall(text)
    yield from REFERENCE.findall(text)


def test_every_relative_markdown_link_resolves():
    files = _markdown_files()
    assert files
    broken = []
    for path in files:
        for target in _targets(path.read_text()):
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith("#"):
                continue
            relative = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not relative:
                continue
            base = REPO if relative.startswith("/") else path.parent
            if not (base / relative.lstrip("/")).exists():
                broken.append(f"{path.relative_to(REPO)}: {target}")
    assert broken == [], "fix or remove these links"
