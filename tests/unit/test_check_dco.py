# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the DCO sign-off rule that CI applies to every pull request."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_dco.py"
_SPEC = importlib.util.spec_from_file_location("check_dco", SCRIPT)
check_dco = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = check_dco  # dataclasses look up the defining module
_SPEC.loader.exec_module(check_dco)

NAME, EMAIL = "Ada Example", "ada@example.org"


def _commit(message, name=NAME, email=EMAIL):
    return check_dco.Commit("0" * 40, name, email, message.splitlines()[0], message)


def test_a_matching_sign_off_passes():
    assert check_dco.problem(_commit(f"fix: x\n\nBody.\n\nSigned-off-by: {NAME} <{EMAIL}>\n")) is None


def test_the_email_comparison_ignores_case():
    assert check_dco.problem(_commit(f"fix: x\n\nSigned-off-by: {NAME} <ADA@Example.org>\n")) is None


def test_one_matching_line_among_several_passes():
    message = f"fix: x\n\nSigned-off-by: Bo Other <bo@example.org>\nSigned-off-by: {NAME} <{EMAIL}>\n"
    assert check_dco.problem(_commit(message)) is None


def test_a_missing_sign_off_names_the_expected_line():
    reason = check_dco.problem(_commit("fix: x\n\nBody.\n"))
    assert reason == f"no Signed-off-by line; expected 'Signed-off-by: {NAME} <{EMAIL}>'"


@pytest.mark.parametrize("line", [
    "Signed-off-by: Bo Other <ada@example.org>",
    f"Signed-off-by: {NAME} <bo@example.org>",
    f"Signed-off-by: {NAME.lower()} <{EMAIL}>",
])
def test_a_sign_off_by_someone_else_fails(line):
    reason = check_dco.problem(_commit(f"fix: x\n\n{line}\n"))
    assert reason.startswith("sign-off '") and "does not match the author" in reason


def test_a_sign_off_inside_a_line_does_not_count():
    assert check_dco.problem(_commit(f"fix: x\n\nSee Signed-off-by: {NAME} <{EMAIL}>\n")) is not None


def test_dependabot_is_exempt():
    name, email = next(iter(check_dco.EXEMPT_AUTHORS))
    assert check_dco.problem(_commit("build: bump x", name, email)) is None


def _git(repo, *args, name=NAME, email=EMAIL):
    environment = {**os.environ, "GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email,
                   "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email,
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", *args], cwd=repo, env=environment, check=True,
                          capture_output=True, text=True, timeout=30).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "chore: start")
    return tmp_path


def _run(repo, *refs):
    return subprocess.run([sys.executable, str(SCRIPT), *refs], cwd=repo, check=False,
                          capture_output=True, text=True, timeout=30)


def test_the_script_names_each_commit_that_fails(repo):
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "commit", "-q", "--allow-empty", "-s", "-m", "feat: signed")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "fix: unsigned")
    unsigned = _git(repo, "rev-parse", "HEAD")
    _git(repo, "commit", "-q", "--allow-empty", "-m",
         "docs: wrong person\n\nSigned-off-by: Bo Other <bo@example.org>")
    wrong = _git(repo, "rev-parse", "HEAD")
    result = _run(repo, base, "HEAD")
    assert result.returncode == 1
    errors = [line for line in result.stdout.splitlines() if line.startswith("::error::")]
    assert errors == [
        (f"::error::{unsigned[:12]} \"fix: unsigned\": no Signed-off-by line; "
         f"expected 'Signed-off-by: {NAME} <{EMAIL}>'"),
        (f"::error::{wrong[:12]} \"docs: wrong person\": sign-off 'Bo Other <bo@example.org>' "
         f"does not match the author; expected 'Signed-off-by: {NAME} <{EMAIL}>'"),
    ]
    assert "2 of 3 commits are not signed off" in result.stdout


def test_the_script_passes_signed_commits_and_skips_merges(repo):
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "-b", "topic")
    _git(repo, "commit", "-q", "--allow-empty", "-s", "-m", "feat: topic")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "commit", "-q", "--allow-empty", "-s", "-m", "fix: main")
    _git(repo, "merge", "-q", "--no-ff", "--no-edit", "topic")
    result = _run(repo, base, "HEAD")
    assert result.returncode == 0, result.stdout
    assert result.stdout.strip() == "All 2 commits are signed off by their author."


def test_the_script_rejects_a_wrong_argument_count(repo):
    assert _run(repo, "HEAD", "HEAD").returncode == 0
    assert _run(repo, "HEAD").returncode == 2


def test_a_committer_sign_off_does_not_certify_another_author(repo):
    base = _git(repo, "rev-parse", "HEAD")
    environment = {**os.environ, "GIT_AUTHOR_NAME": "Bo Other", "GIT_AUTHOR_EMAIL": "bo@example.org",
                   "GIT_COMMITTER_NAME": NAME, "GIT_COMMITTER_EMAIL": EMAIL,
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-s", "-m", "fix: applied by Ada"],
                   cwd=repo, env=environment, check=True, timeout=30)
    result = _run(repo, base, "HEAD")
    assert result.returncode == 1
    assert "expected 'Signed-off-by: Bo Other <bo@example.org>'" in result.stdout


def test_the_merge_commit_parents_leave_out_commits_from_main(repo):
    # CI passes HEAD^1 and HEAD^2 of the pull request merge commit. A branch that merged
    # main still checks only its own commits, not an unsigned commit that main carries.
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "-b", "topic")
    _git(repo, "commit", "-q", "--allow-empty", "-s", "-m", "feat: topic")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "chore: unsigned on main")
    _git(repo, "checkout", "-q", "topic")
    _git(repo, "merge", "-q", "--no-ff", "--no-edit", "main")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "merge", "-q", "--no-ff", "--no-edit", "topic")
    assert _run(repo, base, "HEAD^2").returncode == 1
    result = _run(repo, "HEAD^1", "HEAD^2")
    assert result.returncode == 0, result.stdout
    assert result.stdout.strip() == "All 1 commits are signed off by their author."
