#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check files and commit messages against the project's text policy.

The policy is a private list of terms that must not appear in tracked files or in
commit messages. CI reads it from the TEXT_POLICY Actions secret, so the list never
appears in the repository or in the job log. The policy is JSON:

    {"version": 1,
     "terms": [{"id": "t01", "category": "tool name", "pattern": "<python regex>",
                "ignore_case": true}],
     "allow": [{"path": "a/file.txt or a/folder/", "term": "t01", "reason": "why"}]}

Each pattern is a Python regular expression matched against one line at a time, and
against the full path of each tracked file. An allow entry lets one term appear in
one file, or in every file under a folder when its path ends in "/", in the content
and in the path alike. Allow entries apply to files only, never to commit messages.
A full tree scan also fails on an allow entry that matches nothing, so the list of
exceptions cannot outlive its use.

Usage: check_text.py [--policy FILE] [--tree COMMIT] [--messages RANGE]

--tree checks the path of every entry in COMMIT's tree, symbolic links and submodules
included, and reads every regular file through `git cat-file --batch`; it never checks
files out. The content of symbolic links, submodules, files with a NUL byte and files
that are not valid UTF-8 is not read. --messages reads every commit message in RANGE,
which is passed to `git log`. Each hit prints its place and the term's category and
id, never the matched text, the line or the pattern.

Exit status: 0 when clean, 1 on hits or stale allow entries, 2 on a usage, policy or
git error. The script needs only the Python standard library and git.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

POLICY_VERSION = 1
ENVIRONMENT_VARIABLE = "TEXT_POLICY"

# Unit and record separators keep commit messages apart without escaping.
_FIELD, _RECORD = "\x1f", "\x1e"

# git ls-tree modes of the entries that hold file text. 120000 is a symbolic link and
# 160000 a submodule; neither is read.
_FILE_MODES = frozenset({"100644", "100755"})


# Patterns with string anchors, lookarounds, inline flags or conditionals can match a
# single line without matching the whole text, so they are searched line by line only.
_LINE_ONLY = re.compile(r"\\[AZz]|\(\?(?![:P])")


class PolicyError(Exception):
    """The policy is missing, unparsable or malformed."""


class GitError(Exception):
    """A git command failed."""


@dataclass(frozen=True)
class Term:
    id: str
    category: str
    regex: re.Pattern[str]
    # The same pattern in multiline mode, searched over a whole file first. It is None
    # when the pattern could match on a single line but not inside the whole text.
    quick: re.Pattern[str] | None = None


@dataclass(frozen=True)
class Allow:
    path: str
    term: str

    def covers(self, path: str) -> bool:
        if self.path.endswith("/"):
            return path.startswith(self.path)
        return path == self.path


@dataclass(frozen=True)
class Policy:
    terms: tuple[Term, ...]
    allow: tuple[Allow, ...]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise PolicyError(message)


def parse_policy(text: str) -> Policy:
    """Build a Policy from its JSON text. Error messages never quote a pattern."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(
            f"the policy is not valid JSON (line {exc.lineno}, column {exc.colno})"
        ) from None
    _require(isinstance(data, dict), "the policy must be a JSON object")
    version = data.get("version")
    _require(type(version) is int and version == POLICY_VERSION,
             f"the policy version must be {POLICY_VERSION}")
    raw_terms = data.get("terms")
    _require(isinstance(raw_terms, list) and raw_terms, "the policy needs a non-empty 'terms' list")
    terms: list[Term] = []
    for index, raw in enumerate(raw_terms):
        where = f"terms[{index}]"
        _require(isinstance(raw, dict), f"{where} must be an object")
        term_id = raw.get("id")
        _require(isinstance(term_id, str) and term_id != "", f"{where} needs a non-empty 'id'")
        where = f"term {term_id}"
        _require(all(term.id != term_id for term in terms), f"{where} appears more than once")
        category = raw.get("category")
        _require(isinstance(category, str) and category != "",
                 f"{where} needs a non-empty 'category'")
        pattern = raw.get("pattern")
        _require(isinstance(pattern, str) and pattern != "", f"{where} needs a non-empty 'pattern'")
        ignore_case = raw.get("ignore_case", False)
        _require(isinstance(ignore_case, bool), f"{where}: 'ignore_case' must be true or false")
        flags = re.IGNORECASE if ignore_case else 0
        try:
            regex = re.compile(pattern, flags)
        except re.error as exc:
            raise PolicyError(f"{where}: the pattern does not compile (position {exc.pos})") from None
        quick = None if _LINE_ONLY.search(pattern) else re.compile(pattern, flags | re.MULTILINE)
        terms.append(Term(term_id, category, regex, quick))
    raw_allow = data.get("allow", [])
    _require(isinstance(raw_allow, list), "'allow' must be a list")
    known = {term.id for term in terms}
    allow: list[Allow] = []
    for index, raw in enumerate(raw_allow):
        where = f"allow[{index}]"
        _require(isinstance(raw, dict), f"{where} must be an object")
        path = raw.get("path")
        _require(isinstance(path, str) and path not in ("", "/") and not path.startswith("/"),
                 f"{where} needs a 'path' relative to the repository root")
        _require(raw.get("term") in known, f"{where} names a term that is not in 'terms'")
        reason = raw.get("reason")
        _require(isinstance(reason, str) and reason.strip() != "", f"{where} needs a 'reason'")
        allow.append(Allow(path, raw["term"]))
    return Policy(tuple(terms), tuple(allow))


def load_policy(policy_file: str | None) -> Policy:
    """Read the policy from --policy FILE, or else from the TEXT_POLICY variable."""
    if policy_file is not None:
        try:
            text = Path(policy_file).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise PolicyError(f"cannot read the policy file {policy_file}: {exc}") from None
    else:
        text = os.environ.get(ENVIRONMENT_VARIABLE, "")
    if text.strip() == "":
        raise PolicyError(f"no policy: set {ENVIRONMENT_VARIABLE} or pass --policy FILE")
    return parse_policy(text)


def line_hits(text: str, terms: Iterable[Term]) -> list[tuple[int, Term]]:
    """Return (line number, term) for each term found on each line, in line order."""
    text = text.replace("\r\n", "\n")
    lines = text.split("\n")
    hits = []
    for term in terms:
        # In multiline mode a pattern that matches some line also matches the whole
        # text, so one search skips most terms for most files.
        if term.quick is not None and term.quick.search(text) is None:
            continue
        for number, line in enumerate(lines, start=1):
            if term.regex.search(line):
                hits.append((number, term))
    hits.sort(key=lambda hit: hit[0])
    return hits


def _git(*args: str) -> bytes:
    result = subprocess.run(["git", *args], capture_output=True, check=False)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise GitError(f"git {args[0]} failed: {detail}")
    return result.stdout


def _check_revision(value: str, what: str) -> None:
    if value == "" or value.startswith("-"):
        raise GitError(f"{what} must be a git revision, not {value!r}")


def tree_entries(commit: str) -> list[tuple[str, str, str]]:
    """List (mode, object id, path) for every file, symlink and submodule in a tree."""
    _check_revision(commit, "--tree")
    output = _git("ls-tree", "-r", "-z", "--full-tree", "--end-of-options", commit)
    files = []
    for entry in output.split(b"\0"):
        if not entry:
            continue
        info, _, path = entry.partition(b"\t")
        mode, _kind, blob = info.decode("ascii").split(" ")
        files.append((mode, blob, path.decode("utf-8", "replace")))
    return files


def read_blobs(blobs: Iterable[str]) -> Iterable[tuple[str, bytes]]:
    """Yield (blob id, content) for each blob, one `git cat-file --batch` request at a time."""
    process = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert process.stdin is not None and process.stdout is not None
    try:
        for blob in blobs:
            process.stdin.write(blob.encode("ascii") + b"\n")
            process.stdin.flush()
            header = process.stdout.readline().decode("ascii", "replace").split()
            if len(header) != 3 or header[1] != "blob":
                raise GitError(f"git cat-file could not read blob {blob}")
            size = int(header[2])
            content = process.stdout.read(size)
            process.stdout.read(1)  # the newline after each object
            if len(content) != size:
                raise GitError(f"git cat-file returned a short blob {blob}")
            yield blob, content
    finally:
        process.stdin.close()
        process.stdout.close()
        process.wait()


def scan_tree(commit: str, policy: Policy) -> tuple[list[str], list[int], int, int]:
    """Return (hit lines, stale allow entries, files read, files skipped) for a tree."""
    entries = tree_entries(commit)
    used: set[Allow] = set()
    hits: list[tuple[str, int, Term]] = []

    def record(path: str, number: int, term: Term) -> None:
        covering = [entry for entry in policy.allow
                    if entry.term == term.id and entry.covers(path)]
        if covering:
            used.update(covering)
        else:
            hits.append((path, number, term))

    # Line 0 stands for the path itself, so a path hit sorts before the file's lines.
    private_paths: dict[str, str] = {}
    for _mode, _blob, path in entries:
        for term in policy.terms:
            if term.regex.search(path):
                if path not in private_paths:
                    private_paths[path] = f"[private path {len(private_paths) + 1}]"
                record(path, 0, term)
    paths_by_blob: dict[str, list[str]] = {}
    for mode, blob, path in entries:
        if mode in _FILE_MODES:
            paths_by_blob.setdefault(blob, []).append(path)
    read = skipped = 0
    for blob, content in read_blobs(paths_by_blob):
        paths = paths_by_blob[blob]
        if b"\0" in content:
            skipped += len(paths)
            continue
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            skipped += len(paths)
            continue
        read += len(paths)
        found = line_hits(text, policy.terms)
        for path in paths:
            for number, term in found:
                record(path, number, term)
    hits.sort(key=lambda hit: (hit[0], hit[1], hit[2].id))
    lines = []
    for path, number, term in hits:
        label = private_paths.get(path, path)
        if number == 0:
            lines.append(f"{label}: {term.category} ({term.id}) in the file name")
        else:
            lines.append(f"{label}:{number}: {term.category} ({term.id})")
    stale = [index for index, entry in enumerate(policy.allow, start=1) if entry not in used]
    return lines, stale, read, skipped


def scan_messages(revisions: str, policy: Policy) -> tuple[list[str], int]:
    """Return (hit lines, commits read) for every commit message in a git log range."""
    _check_revision(revisions, "--messages")
    output = _git("log", f"--format=%H{_FIELD}%B{_RECORD}", "--end-of-options", revisions, "--")
    hits = []
    count = 0
    for record in output.decode("utf-8", "replace").split(_RECORD):
        record = record.lstrip("\n")
        if not record:
            continue
        sha, message = record.split(_FIELD, 1)
        count += 1
        for number, term in line_hits(message, policy.terms):
            hits.append(f"commit {sha[:12]} line {number}: {term.category} ({term.id})")
    return hits, count


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check files and commit messages against the text policy.")
    parser.add_argument("--policy", metavar="FILE",
                        help=f"read the policy from FILE instead of ${ENVIRONMENT_VARIABLE}")
    parser.add_argument("--tree", metavar="COMMIT", help="scan every file in COMMIT's tree")
    parser.add_argument("--messages", metavar="RANGE",
                        help="scan every commit message in RANGE (a git log revision range)")
    args = parser.parse_args(argv)
    if args.tree is None and args.messages is None:
        parser.print_usage(sys.stderr)
        print("check_text.py: error: give --tree, --messages or both", file=sys.stderr)
        return 2
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(f"check_text.py: policy error: {exc}", file=sys.stderr)
        return 2
    hits: list[str] = []
    stale: list[int] = []
    summary: list[str] = []
    try:
        if args.tree is not None:
            tree_hits, stale, read, skipped = scan_tree(args.tree, policy)
            hits += tree_hits
            summary.append(f"{_plural(read, 'file', 'files')} read, {skipped} skipped")
        if args.messages is not None:
            message_hits, count = scan_messages(args.messages, policy)
            hits += message_hits
            summary.append(f"{_plural(count, 'commit message', 'commit messages')} read")
    except GitError as exc:
        print(f"check_text.py: {exc}", file=sys.stderr)
        return 2
    for line in hits:
        print(line)
    for index in stale:
        print(f"stale allow entry {index} ({policy.allow[index - 1].term}) matches nothing")
    print(f"{_plural(len(hits), 'hit', 'hits')}, "
          f"{_plural(len(stale), 'stale allow entry', 'stale allow entries')} "
          f"({'; '.join(summary)}).")
    if hits or stale:
        print("Rewrite each flagged line. A maintainer can explain what a flag means.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
