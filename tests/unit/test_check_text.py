# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the text policy scanner and the workflow that runs it on every pull request."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_text.py"
WORKFLOW = REPO / ".github" / "workflows" / "text-policy.yml"

WORD = "forbiddenword"
# The pattern differs from the word it matches, so a test can tell if either is printed.
PATTERN = "forbidden[w]ord"
CATEGORY = "made-up word"


def _policy(*, ignore_case=False, allow=(), terms=None, version=1):
    if terms is None:
        terms = [{"id": "t01", "category": CATEGORY, "pattern": PATTERN,
                  "ignore_case": ignore_case}]
    return json.dumps({"version": version, "terms": terms, "allow": list(allow)})


def _git(repo, *args):
    environment = {**os.environ, "GIT_AUTHOR_NAME": "Ada Example",
                   "GIT_AUTHOR_EMAIL": "ada@example.org", "GIT_COMMITTER_NAME": "Ada Example",
                   "GIT_COMMITTER_EMAIL": "ada@example.org", "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", *args], cwd=repo, env=environment, check=True,
                          capture_output=True, text=True, timeout=30).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _git(root, "commit", "-q", "--allow-empty", "-m", "chore: start")
    return root


def _commit(repo, files, message="feat: add files"):
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _run(repo, *args, policy=None, policy_file=None):
    environment = {key: value for key, value in os.environ.items() if key != "TEXT_POLICY"}
    environment.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
    if policy is not None:
        environment["TEXT_POLICY"] = policy
    command = [sys.executable, str(SCRIPT), *args]
    if policy_file is not None:
        command += ["--policy", str(policy_file)]
    return subprocess.run(command, cwd=repo, env=environment, check=False,
                          capture_output=True, text=True, timeout=60)


def _assert_quiet(result):
    output = result.stdout + result.stderr
    assert WORD not in output.lower()
    assert PATTERN not in output


def test_a_clean_tree_and_message_range_pass(repo):
    _commit(repo, {"README.md": "Nothing to see.\n"})
    result = _run(repo, "--tree", "HEAD", "--messages", "HEAD~1..HEAD", policy=_policy())
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == (
        "0 hits, 0 stale allow entries (1 file read, 0 skipped; 1 commit message read).")


def test_a_tree_hit_names_the_path_line_category_and_id(repo):
    _commit(repo, {"docs/guide.md": "first line\nsecond has forbiddenword here\n",
                   "a.txt": "forbiddenword\n"})
    result = _run(repo, "--tree", "HEAD", policy=_policy())
    assert result.returncode == 1
    lines = result.stdout.splitlines()
    assert lines[:2] == [f"a.txt:1: {CATEGORY} (t01)", f"docs/guide.md:2: {CATEGORY} (t01)"]
    assert lines[2].startswith("2 hits, 0 stale allow entries")
    _assert_quiet(result)


def test_a_message_hit_names_the_commit_and_line(repo):
    base = _git(repo, "rev-parse", "HEAD")
    sha = _commit(repo, {"a.txt": "clean\n"}, "fix: clean subject\n\nBody with forbiddenword.")
    result = _run(repo, "--messages", f"{base}..HEAD", policy=_policy())
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == f"commit {sha[:12]} line 3: {CATEGORY} (t01)"
    assert "1 hit, 0 stale allow entries (1 commit message read)." in result.stdout
    _assert_quiet(result)


def test_the_message_range_covers_only_the_named_commits(repo):
    _commit(repo, {"a.txt": "one\n"}, "fix: forbiddenword in an old commit")
    base = _git(repo, "rev-parse", "HEAD")
    _commit(repo, {"a.txt": "two\n"}, "fix: a clean commit")
    assert _run(repo, "--messages", f"{base}..HEAD", policy=_policy()).returncode == 0
    assert _run(repo, "--messages", "HEAD^!", policy=_policy()).returncode == 0
    assert _run(repo, "--messages", "HEAD~1^!", policy=_policy()).returncode == 1


def test_an_allow_entry_for_the_exact_path_clears_that_file_only(repo):
    _commit(repo, {"docs/terms.md": "forbiddenword\n", "docs/other.md": "forbiddenword\n"})
    allow = [{"path": "docs/terms.md", "term": "t01", "reason": "the glossary defines it"}]
    result = _run(repo, "--tree", "HEAD", policy=_policy(allow=allow))
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == f"docs/other.md:1: {CATEGORY} (t01)"
    assert "docs/terms.md:" not in result.stdout


def test_an_allow_entry_ending_in_a_slash_clears_the_whole_folder(repo):
    _commit(repo, {"docs/a.md": "forbiddenword\n", "docs/deep/b.md": "forbiddenword\n",
                   "docsextra/c.md": "forbiddenword\n"})
    allow = [{"path": "docs/", "term": "t01", "reason": "documentation names it"}]
    result = _run(repo, "--tree", "HEAD", policy=_policy(allow=allow))
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == f"docsextra/c.md:1: {CATEGORY} (t01)"
    assert "1 hit, 0 stale allow entries" in result.stdout


def test_an_allow_entry_covers_only_its_own_term(repo):
    terms = [{"id": "t01", "category": CATEGORY, "pattern": PATTERN},
             {"id": "t02", "category": "other word", "pattern": "other[w]ord"}]
    _commit(repo, {"a.md": "forbiddenword otherword\n"})
    allow = [{"path": "a.md", "term": "t01", "reason": "allowed here"}]
    result = _run(repo, "--tree", "HEAD", policy=_policy(terms=terms, allow=allow))
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == "a.md:1: other word (t02)"


def test_an_allow_entry_that_matches_no_line_is_stale(repo):
    _commit(repo, {"a.md": "clean\n", "b.md": "forbiddenword\n"})
    allow = [{"path": "a.md", "term": "t01", "reason": "no longer used"},
             {"path": "b.md", "term": "t01", "reason": "still used"}]
    result = _run(repo, "--tree", "HEAD", policy=_policy(allow=allow))
    assert result.returncode == 1
    assert result.stdout.splitlines() == [
        "stale allow entry 1 (t01) matches nothing",
        "0 hits, 1 stale allow entry (2 files read, 0 skipped).",
        "Rewrite each flagged line. A maintainer can explain what a flag means.",
    ]


def test_a_term_in_a_file_name_is_a_path_hit(repo):
    _commit(repo, {"notes/forbiddenword.md": "clean\n", "clean.md": "clean\n"})
    result = _run(repo, "--tree", "HEAD", policy=_policy())
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == f"[private path 1]: {CATEGORY} (t01) in the file name"
    assert "1 hit, 0 stale allow entries" in result.stdout
    assert PATTERN not in result.stdout + result.stderr


def test_a_path_hit_and_a_content_hit_in_one_file_are_both_reported(repo):
    _commit(repo, {"forbiddenword.md": "first\nforbiddenword\n"})
    result = _run(repo, "--tree", "HEAD", policy=_policy())
    assert result.returncode == 1
    assert result.stdout.splitlines()[:2] == [
        f"[private path 1]: {CATEGORY} (t01) in the file name",
        f"[private path 1]:2: {CATEGORY} (t01)",
    ]


def test_a_folder_whose_name_holds_a_term_flags_each_file_under_it(repo):
    _commit(repo, {"forbiddenword/a.md": "clean\n", "forbiddenword/deep/b.md": "clean\n"})
    result = _run(repo, "--tree", "HEAD", policy=_policy())
    assert result.returncode == 1
    assert result.stdout.splitlines()[:2] == [
        f"[private path 1]: {CATEGORY} (t01) in the file name",
        f"[private path 2]: {CATEGORY} (t01) in the file name",
    ]


def test_symlink_and_submodule_paths_are_checked(repo):
    (repo / "forbiddenword-link").symlink_to("clean.md")
    _commit(repo, {"clean.md": "clean\n"})
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},vendor/forbiddenword")
    _git(repo, "commit", "-q", "-m", "chore: add a submodule entry")
    result = _run(repo, "--tree", "HEAD", policy=_policy())
    assert result.returncode == 1
    assert result.stdout.splitlines()[:2] == [
        f"[private path 1]: {CATEGORY} (t01) in the file name",
        f"[private path 2]: {CATEGORY} (t01) in the file name",
    ]


def test_an_allow_entry_covers_a_path_hit_and_counts_as_used(repo):
    _commit(repo, {"docs/forbiddenword.md": "clean\n", "tools/forbiddenword.txt": "clean\n"})
    allow = [{"path": "docs/forbiddenword.md", "term": "t01", "reason": "the page is named so"},
             {"path": "tools/", "term": "t01", "reason": "the folder holds it"}]
    result = _run(repo, "--tree", "HEAD", policy=_policy(allow=allow))
    assert result.returncode == 0, result.stdout
    assert result.stdout.startswith("0 hits, 0 stale allow entries")


def test_an_allowed_filename_match_is_hidden_for_other_content_hits(repo):
    terms = [{"id": "t01", "category": CATEGORY, "pattern": PATTERN, "ignore_case": True},
             {"id": "t02", "category": "other word", "pattern": "other[w]ord"}]
    _commit(repo, {"ForbiddenWord.md": "otherword\n"})
    allow = [{"path": "ForbiddenWord.md", "term": "t01", "reason": "allowed filename"}]
    result = _run(repo, "--tree", "HEAD", policy=_policy(terms=terms, allow=allow))
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == "[private path 1]:1: other word (t02)"
    assert WORD not in (result.stdout + result.stderr).lower()


def test_allow_entries_do_not_apply_to_messages_or_go_stale_there(repo):
    base = _git(repo, "rev-parse", "HEAD")
    _commit(repo, {"a.md": "clean\n"}, "fix: forbiddenword")
    allow = [{"path": "a.md", "term": "t01", "reason": "unused"}]
    result = _run(repo, "--messages", f"{base}..HEAD", policy=_policy(allow=allow))
    assert result.returncode == 1
    assert "stale" not in result.stdout.splitlines()[0]
    assert "1 hit, 0 stale allow entries" in result.stdout


@pytest.mark.parametrize(("ignore_case", "expected"), [(False, 0), (True, 1)])
def test_ignore_case_controls_case_matching(repo, ignore_case, expected):
    _commit(repo, {"a.md": "ForbiddenWord\n"})
    result = _run(repo, "--tree", "HEAD", policy=_policy(ignore_case=ignore_case))
    assert result.returncode == expected
    _assert_quiet(result)


def test_a_case_sensitive_term_still_matches_its_exact_case(repo):
    _commit(repo, {"a.md": "forbiddenword\n"})
    assert _run(repo, "--tree", "HEAD", policy=_policy(ignore_case=False)).returncode == 1


@pytest.mark.parametrize(("pattern", "line"), [
    ("^forbidden[w]ord", 2),
    ("forbidden[w]ord$", 2),
    (r"\Aforbidden[w]ord", 2),
    ("(?<=x)forbidden[w]ord", 3),
    (r"\bforbidden[w]ord\b", 2),
])
def test_patterns_are_matched_one_line_at_a_time(repo, pattern, line):
    _commit(repo, {"a.md": "first\r\nforbiddenword\r\nxforbiddenword tail\n"})
    terms = [{"id": "t01", "category": CATEGORY, "pattern": pattern}]
    result = _run(repo, "--tree", "HEAD", policy=_policy(terms=terms))
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == f"a.md:{line}: {CATEGORY} (t01)"


def test_binary_non_utf8_and_symlink_entries_are_skipped(repo):
    (repo / "link").symlink_to("forbiddenword.md")
    _commit(repo, {"image.bin": b"forbiddenword\0\x01", "latin.txt": b"forbiddenword \xe9\n",
                   "clean.md": "clean\n"})
    result = _run(repo, "--tree", "HEAD", policy=_policy())
    assert result.returncode == 0, result.stdout
    assert "(1 file read, 2 skipped)" in result.stdout


def test_the_tree_scan_reads_the_commit_not_the_working_tree(repo):
    sha = _commit(repo, {"a.md": "forbiddenword\n"})
    (repo / "a.md").write_text("clean\n")
    result = _run(repo, "--tree", sha, policy=_policy())
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == f"a.md:1: {CATEGORY} (t01)"


def test_the_policy_can_come_from_a_file(repo, tmp_path):
    _commit(repo, {"a.md": "forbiddenword\n"})
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(_policy())
    result = _run(repo, "--tree", "HEAD", policy_file=policy_file)
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == f"a.md:1: {CATEGORY} (t01)"


def test_the_policy_file_wins_over_the_environment(repo, tmp_path):
    _commit(repo, {"a.md": "forbiddenword\n"})
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(_policy())
    assert _run(repo, "--tree", "HEAD", policy="not json",
                policy_file=policy_file).returncode == 1


@pytest.mark.parametrize("policy", [
    None,
    "",
    "not json",
    "[]",
    _policy(version=2),
    _policy(version=True),
    _policy(terms=[]),
    _policy(terms=[{"id": "t01", "category": CATEGORY}]),
    _policy(terms=[{"id": "t01", "category": CATEGORY, "pattern": "forbidden[word"}]),
    _policy(terms=[{"id": "t01", "category": CATEGORY, "pattern": PATTERN, "ignore_case": "yes"}]),
    _policy(terms=[{"id": "t01", "category": CATEGORY, "pattern": PATTERN}] * 2),
    _policy(allow=[{"path": "a.md", "term": "t09", "reason": "unknown term"}]),
    _policy(allow=[{"path": "/a.md", "term": "t01", "reason": "absolute path"}]),
    _policy(allow=[{"path": "a.md", "term": "t01"}]),
])
def test_a_bad_policy_exits_2_without_printing_the_pattern(repo, policy):
    result = _run(repo, "--tree", "HEAD", policy=policy)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "policy" in result.stderr
    assert "forbidden[w" not in result.stderr
    assert "forbidden[word" not in result.stderr


def test_a_missing_policy_file_exits_2(repo, tmp_path):
    result = _run(repo, "--tree", "HEAD", policy_file=tmp_path / "missing.json")
    assert result.returncode == 2


@pytest.mark.parametrize("args", [
    (),
    ("--tree", "no-such-revision"),
    ("--messages", "no-such-revision..HEAD"),
    ("--tree", "--all"),
    ("--messages", "--all"),
])
def test_usage_and_git_errors_exit_2(repo, args):
    assert _run(repo, *args, policy=_policy()).returncode == 2


def test_a_directory_outside_git_exits_2(tmp_path):
    assert _run(tmp_path, "--tree", "HEAD", policy=_policy()).returncode == 2


# The workflow that runs the scanner on every pull request and every push to main.

def _workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def _job():
    return _workflow()["jobs"]["text-policy"]


def test_the_workflow_runs_on_pull_requests_to_main_and_pushes_to_main():
    triggers = _workflow()["on"]
    assert set(triggers) == {"pull_request_target", "push"}
    assert triggers["pull_request_target"] == {
        "types": ["opened", "synchronize", "reopened"], "branches": ["main"]}
    assert triggers["push"] == {"branches": ["main"]}


def test_the_workflow_reads_contents_only_and_has_a_stable_job_name():
    workflow = _workflow()
    assert workflow["permissions"] == {"contents": "read"}
    assert list(workflow["jobs"]) == ["text-policy"]
    job = _job()
    assert job["name"] == "text policy"
    assert job["timeout-minutes"] == 5
    assert "permissions" not in job


def test_every_action_is_pinned_by_full_sha():
    uses = [step["uses"] for step in _job()["steps"] if "uses" in step]
    assert uses
    for action in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action), action


def test_the_checkout_is_the_base_branch_without_credentials():
    checkout = _job()["steps"][0]
    assert checkout["uses"].startswith("actions/checkout@")
    # No ref: pull_request_target checks out the base branch, so its scanner runs.
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 0}


def test_event_values_and_secrets_reach_the_shell_only_through_the_environment():
    steps = _job()["steps"]
    for step in steps:
        assert "${{" not in step.get("run", "")
    with_secret = [step for step in steps if "secrets." in json.dumps(step)]
    assert len(with_secret) == 1
    assert with_secret[0]["env"]["TEXT_POLICY"] == "${{ secrets.TEXT_POLICY }}"
    assert "scripts/check_text.py" in with_secret[0]["run"]
    with_token = [step for step in steps if "github.token" in json.dumps(step)]
    assert len(with_token) == 1
    assert "TEXT_POLICY" not in json.dumps(with_token[0])


def test_the_scan_never_runs_code_from_the_pull_request():
    runs = "\n".join(step.get("run", "") for step in _job()["steps"])
    assert "git checkout" not in runs and "git switch" not in runs
    assert "pip" not in runs and "install" not in runs
    assert "python3 -I scripts/check_text.py" in runs


def test_the_text_policy_job_is_not_part_of_the_ci_checks_job():
    ci = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    assert "text-policy" not in ci["jobs"]["checks"]["needs"]
