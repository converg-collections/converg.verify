# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the rule that a change to shipped files carries a changelog fragment."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_changelog.py"
_SPEC = importlib.util.spec_from_file_location("check_changelog", SCRIPT)
check_changelog = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = check_changelog
_SPEC.loader.exec_module(check_changelog)

FRAGMENT = ("A", "changelogs/fragments/123-acl.yml")


@pytest.mark.parametrize(("changes", "labels", "passes"), [
    ([("M", "plugins/plugin_utils/engine.py")], [], False),
    ([("M", "roles/run/tasks/main.yml")], [], False),
    ([("M", "meta/runtime.yml")], [], False),
    ([("M", "plugins/plugin_utils/engine.py"), FRAGMENT], [], True),
    ([("M", "plugins/plugin_utils/engine.py"), ("M", "changelogs/fragments/0.1.0-vrf.yml")], [], False),
    ([("M", "plugins/plugin_utils/engine.py"), ("A", "changelogs/fragments/123-acl.yaml")], [], True),
    ([("M", "plugins/plugin_utils/engine.py"), ("A", "changelogs/fragments/notes.txt")], [], False),
    ([("M", "plugins/plugin_utils/engine.py"), ("D", "changelogs/fragments/old.yml")], [], False),
    ([("M", "plugins/plugin_utils/engine.py")], ["skip-changelog"], True),
    ([("M", "docs/glossary.md"), ("A", "tests/unit/test_x.py")], [], True),
    ([], [], True),
])
def test_shipped_changes_need_a_fragment(changes, labels, passes):
    assert (check_changelog.problem(changes, labels) is None) is passes


def test_the_message_names_the_files_and_the_label():
    reason = check_changelog.problem([("M", f"plugins/p{n}.py") for n in range(7)], [])
    assert "plugins/p0.py" in reason and "and 2 more" in reason and "'skip-changelog'" in reason


def _git(repo, *args):
    environment = {**os.environ, "GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@example.org",
                   "GIT_COMMITTER_NAME": "A", "GIT_COMMITTER_EMAIL": "a@example.org",
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", *args], cwd=repo, env=environment, check=True,
                          capture_output=True, text=True, timeout=30).stdout.strip()


def test_the_script_reads_the_pull_request_diff(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins/a.py").write_text("a = 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "start")
    base = _git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / "plugins/a.py").write_text("a = 2\n")
    _git(tmp_path, "commit", "-q", "-am", "change")

    def run(*labels):
        return subprocess.run([sys.executable, str(SCRIPT), base, "HEAD", *labels], cwd=tmp_path,
                              check=False, capture_output=True, text=True, timeout=30)

    failed = run()
    assert failed.returncode == 1 and failed.stdout.startswith("::error::")
    assert run("skip-changelog").returncode == 0
    (tmp_path / "changelogs/fragments").mkdir(parents=True)
    (tmp_path / "changelogs/fragments/1-a.yml").write_text("---\nminor_changes:\n  - a\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "fragment")
    assert run().returncode == 0
