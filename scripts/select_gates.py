#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Select local pytest files and guard proofs from committed and working changes.

Use --base REF for the merge-base diff to HEAD, plus staged, unstaged and
untracked files. Renames include both names. Ignored files do not count.
--full, shared core modules, pytest/package configuration, the guard runner,
unparseable Python, unresolved dynamic imports of changed plugins, and plugin
data without a source reference require FULL. All reasons are reported.

Otherwise, follow static imports backwards through plugins/ and tests/.
Collection-qualified, relative, local test-helper and package imports count,
including package initializers and pytest's implicit conftest dependencies.
Deleted modules still have names in the graph, so their importers are selected.
The bindings/, packs/ and categories/ registries explicitly import their
members in __init__.py and build _MODULES tuples. Those are static edges, not
dynamic discovery. adapting.py loads external vendor argument specifications;
it does not discover local registry members. Literal local module names in
import_module, __import__ and similar loader calls require FULL unless static
imports already connect that module to the caller. Aliases and literal
assignments count.
This is a static selector, not an interpreter for arbitrary generated Python.

Data references match a repo-relative path, a non-generic basename with an
extension, or an ancestor at least two directories below the top-level folder
(tests/unit/fixtures counts; tests/unit does not). References in test helpers
also propagate. Unreferenced data outside plugins/ selects nothing and is
reported. Guards match changed target files or changed test files. Their test
nodes are always included; their five-field entries are copied unchanged.
--round keeps this test selection but runs only guards anchored in changed
source files, including when the test plan is FULL.

--json prints the plan as one object. --run prints first, then runs pytest and
the guard sweep sequentially, attempting both even if one fails. Empty targeted
steps are skipped. With --json, subprocess output goes to stderr. No CI settings
are read or changed. Run from anywhere inside the repository.
--workers controls pytest workers when its Python can import pytest-xdist;
otherwise pytest runs serially with a notice. The same count controls isolated
guard workers.
Each heavy step holds /tmp/converg-gate.lock. A wrapper that already owns that
lock must set CONVERG_GATE_LOCK_HELD=1; child steps inherit the same marker.
--kit runs only the full snapshot differential as a separate tier, with at most
four recording workers and no outer pytest workers. Its reference pins its base.
"""
from __future__ import annotations

import argparse
import ast
import fcntl
import fnmatch
import json
import os
import shlex
import subprocess
import sys
import tempfile
import tokenize
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

COLLECTION = "ansible_collections.converg.verify."
CORE = {f"plugins/plugin_utils/{name}.py" for name in (
    "engine", "contract", "planning", "artifact", "intent", "classify", "preservation",
)}
CONFIG = {"conftest.py", "pyproject.toml", "setup.cfg", "pytest.ini", "tox.ini", "galaxy.yml"}
GENERIC = {"README.md", "__init__.py", "main.yml", "molecule.yml", "converge.yml",
           "verify.yml", "requirements.yml"}
LOADERS = {"import_module", "__import__", "load_module", "find_spec", "find_loader",
           "get_loader", "spec_from_file_location", "SourceFileLoader", "run_module", "run_path"}
PYTEST = ["setsid", "-w", ".venv-dev/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
SWEEP = ["setsid", "-w", ".venv-dev/bin/python", "tests/guard_proofs/run.py"]
DEFAULT_WORKERS = 6
GATE_LOCK = Path("/tmp/converg-gate.lock")
GATE_LOCK_ENV = "CONVERG_GATE_LOCK_HELD"


@contextmanager
def _gate_lock():
    """Hold the machine gate for one step and mark its child environment."""
    environment = os.environ.copy()
    if environment.get(GATE_LOCK_ENV) == "1":
        yield environment
        return
    with GATE_LOCK.open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            environment[GATE_LOCK_ENV] = "1"
            yield environment
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _workers(value: str) -> int:
    count = int(value)
    if count < 1:
        raise argparse.ArgumentTypeError("workers must be at least 1")
    return count


def _xdist_available(root: Path) -> bool:
    """Probe the interpreter that runs pytest, which may differ from this script's."""
    try:
        return subprocess.run([PYTEST[2], "-c", "import xdist"], cwd=root, check=False,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True,
                          encoding="utf-8", errors="surrogateescape").stdout


def changed_files(root: Path, base: str) -> list[str]:
    """Use NUL delimiters so spaces, quotes and newlines survive git output."""
    commit = _git(root, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
    diff = _git(root, "diff", "--name-only", "--no-renames", "-z", f"{commit}...HEAD", "--")
    changed = set(filter(None, diff.split("\0")))
    status = iter(_git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all",
                       "--ignored=no").split("\0"))
    for record in status:
        if record:
            changed.add(record[3:])
            if "R" in record[:2] or "C" in record[:2]:
                changed.add(next(status))
    return sorted(changed)


def _module(path: str) -> str:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _in_graph(path: str) -> bool:
    return path.startswith(("plugins/", "tests/")) and path.endswith(".py")


def _test_file(path: str) -> bool:
    return path.startswith("tests/") and PurePosixPath(path).name.startswith("test_") and path.endswith(".py")


def _sources(root: Path) -> tuple[dict, dict, list[str]]:
    """Read the graph and other non-ignored Python files for loader calls."""
    paths = {p for p in _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
             if p.endswith(".py") and (root / p).is_file()}
    sources, trees, reasons = {}, {}, []
    for path in sorted(paths):
        try:
            with tokenize.open(root / path) as handle:
                sources[path] = handle.read()
            trees[path] = ast.parse(sources[path], filename=path)
        except (SyntaxError, UnicodeError, OSError, LookupError) as error:
            # An unreadable importer also prevents a complete reverse graph.
            reasons.append(f"cannot parse Python {path}: {error}")
    return sources, trees, reasons


def import_graph(paths: set[str], trees: dict) -> dict[str, set[str]]:
    """Return module -> importers, including static registry and package edges."""
    modules = defaultdict(set)
    for path in paths:
        name = _module(path)
        modules[name].add(path)
        if path.startswith("tests/"):
            # Pytest puts test directories on sys.path. Keep all ambiguous matches.
            parts = name.split(".")
            for start in range(1, len(parts)):
                modules[".".join(parts[start:])].add(path)

    def resolve(name):
        name = name.removeprefix(COLLECTION)
        found = set(modules.get(name, ()))
        parts = name.split(".")
        for end in range(1, len(parts) + 1):
            found.update(p for p in modules.get(".".join(parts[:end]), ()) if p.endswith("/__init__.py"))
        return found

    reverse = defaultdict(set)
    for path in sorted(paths):
        if path not in trees:
            continue
        parent = ".".join(PurePosixPath(path).parent.parts)
        dependencies = resolve(parent)
        for node in ast.walk(trees[path]):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    dependencies.update(resolve(alias.name))
            elif isinstance(node, ast.ImportFrom):
                name = node.module or ""
                if node.level:
                    prefix = parent.split(".")
                    prefix = prefix[:len(prefix) - node.level + 1]
                    name = ".".join([*prefix, *([name] if name else [])])
                dependencies.update(resolve(name))
                for alias in node.names:
                    if alias.name != "*":
                        dependencies.update(resolve(f"{name}.{alias.name}"))
        if path.startswith("tests/"):
            for parent_path in PurePosixPath(path).parents:
                conftest = (parent_path / "conftest.py").as_posix()
                if conftest in trees:
                    dependencies.add(conftest)
        for dependency in dependencies - {path}:
            reverse[dependency].add(path)
    return reverse


def _strings(node: ast.AST, assignments: dict, seen: frozenset = frozenset()) -> set[str]:
    """Read literals and their simple aliases without executing source."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.Attribute):
        # An object's other fields do not describe this attribute's value.
        return set()
    if isinstance(node, ast.Name):
        if node.id in seen:
            return set()
        return set().union(*(_strings(value, assignments, seen | {node.id})
                             for value in assignments.get(node.id, ())
                             if isinstance(value, (ast.Constant, ast.Name, ast.BinOp, ast.JoinedStr))))
    values = set().union(*(_strings(child, assignments, seen) for child in ast.iter_child_nodes(node)))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        values.update(left + right for left in _strings(node.left, assignments, seen)
                      for right in _strings(node.right, assignments, seen))
    return values


def _qualified(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_qualified(node.value)}.{node.attr}"
    return ""


def dynamic_reasons(changed: list[str], trees: dict, reverse: dict) -> list[str]:
    names = defaultdict(set)
    for path in changed:
        if path.startswith("plugins/") and path.endswith(".py"):
            name = _module(path)
            for variant in (name, COLLECTION + name, PurePosixPath(path).stem,
                            name.rsplit(".", 1)[-1], path):
                names[variant].add(path)
    if not names:
        return []
    static_importers = {path: _affected({path}, reverse) for paths in names.values() for path in paths}
    reasons = set()
    for importer, tree in sorted(trees.items()):
        aliases, assignments = {}, defaultdict(list)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name) and node.value is not None:
                        assignments[target.id].append(node.value)
                        if isinstance(node.value, (ast.Name, ast.Attribute)):
                            aliases[target.id] = _qualified(node.value)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _qualified(node.func)
            seen = set()
            while name.split(".")[0] in aliases and name.split(".")[0] not in seen:
                head, dot, tail = name.partition(".")
                seen.add(head)
                name = aliases[head] + dot + tail
            leaf = name.rsplit(".", 1)[-1]
            if leaf not in LOADERS or (leaf in {"run_module", "run_path"} and name != f"runpy.{leaf}"):
                continue
            arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
            literals = set().union(*(_strings(arg, assignments) for arg in arguments))
            for literal in literals:
                for path in names.get(literal.lstrip("."), ()):
                    if importer not in static_importers[path]:
                        reasons.add(f"dynamic import of {path} in {importer}:{node.lineno} cannot be resolved statically")
    return sorted(reasons)


def _affected(seeds: set[str], reverse: dict) -> set[str]:
    affected, pending = set(seeds), list(seeds)
    while pending:
        for importer in reverse.get(pending.pop(), ()):
            if importer not in affected:
                affected.add(importer)
                pending.append(importer)
    return affected


def _references(path: str, sources: dict) -> set[str]:
    file = PurePosixPath(path)
    needles = {path}
    if file.suffix and file.name not in GENERIC:
        needles.add(file.name)
    needles.update(p.as_posix() for p in file.parents if len(p.parts) >= 3)
    return {source for source, text in sources.items() if _in_graph(source)
            and any(needle in text for needle in needles)}


def _guards(root: Path) -> tuple[list[str], list[list]]:
    specs, guards = [], []
    for spec in sorted((root / "tests/guard_proofs").glob("*.json")):
        entries = json.loads(spec.read_text(encoding="utf-8"))
        if not isinstance(entries, list):
            raise TypeError(f"{spec}: expected a list of guard entries")
        for entry in entries:
            if not isinstance(entry, list) or len(entry) != 5:
                raise ValueError(f"{spec}: expected five fields per guard")
            name, files, old, new, test = entry
            edits = (files, old, new)
            valid_edits = all(isinstance(value, str) for value in edits)
            if isinstance(files, list):
                valid_edits = bool(files) and all(isinstance(value, list) and len(value) == len(files)
                                                  and all(isinstance(item, str) for item in value) for value in edits)
            if not valid_edits or not isinstance(name, str) or not isinstance(test, str):
                raise ValueError(f"{spec}: invalid guard fields")
        specs.append(spec.relative_to(root).as_posix())
        guards.extend(entries)
    return specs, guards


def select(root: Path, base: str, *, full: bool = False, round_mode: bool = False,
           guards_out: Path | None = None) -> dict:
    """Build a reviewable plan and write the runner's unchanged guard format."""
    changed = changed_files(root, base)
    sources, trees, reasons = _sources(root)
    if full:
        reasons.append("--full was given")
    for path in changed:
        name = PurePosixPath(path).name
        if path in CORE:
            reasons.append(f"shared core module changed: {path}")
        if name in CONFIG or fnmatch.fnmatchcase(name, "requirements*.txt") or path == "meta/runtime.yml":
            reasons.append(f"pytest or package configuration changed: {path}")
        if path == "tests/guard_proofs/run.py":
            reasons.append(f"guard runner changed: {path}")
    paths = {path for path in sources if _in_graph(path) or PurePosixPath(path).name == "conftest.py"}
    paths.update(path for path in changed if _in_graph(path))
    reverse = import_graph(paths, trees)
    reasons.extend(dynamic_reasons(changed, trees, reverse))
    all_tests = {path for path in sources if _test_file(path)}
    selections, unread, tests = {}, [], set()
    for path in changed:
        # A script outside plugins/ and tests/ has no importers; its tests name its file.
        seeds = {path} if _in_graph(path) else _references(path, sources)
        selected = _affected(seeds, reverse) & all_tests
        if not _in_graph(path) and not seeds:
            if path.startswith("plugins/"):
                reasons.append(f"plugin data has no static source reference: {path}")
            else:
                unread.append(path)
        selections[path] = {"tests": sorted(selected), "guards": []}
        tests.update(selected)

    specs, guards = _guards(root)
    selected_guards = []
    for guard in guards:
        name, targets, _old, _new, test = guard
        anchors = set(targets if isinstance(targets, list) else [targets])
        test_hits = (anchors | {test.split("::", 1)[0]}).intersection(changed)
        hits = anchors.intersection(changed) if round_mode else test_hits
        if reasons or test_hits:
            tests.add(test)
        if hits or (reasons and not round_mode):
            selected_guards.append(guard)
        for path in hits:
            selections[path]["guards"].append(name)
        for path in test_hits:
            selections[path]["tests"] = sorted(set(selections[path]["tests"]) | {test})
    if reasons:
        tests.update(all_tests)
    if guards_out is None:
        descriptor, filename = tempfile.mkstemp(prefix="converg-selected-guards-", suffix=".json")
        os.close(descriptor)
        guards_out = Path(filename)
    elif not guards_out.is_absolute():
        guards_out = root / guards_out
    if guards_out.resolve() in {(root / spec).resolve() for spec in specs}:
        raise ValueError("--guards-out must not overwrite a guard specification")
    guards_out.write_text(json.dumps(selected_guards, indent=2) + "\n", encoding="utf-8")

    # The JSON retains every guard node. Do not rerun nodes covered by a whole file.
    arguments = sorted(test for test in tests if "::" not in test or test.split("::", 1)[0] not in tests)
    test_command = PYTEST + ([] if reasons else arguments) if reasons or tests else None
    guard_command = SWEEP + (specs if reasons and not round_mode else [str(guards_out)]) if selected_guards else None
    return {"mode": "FULL" if reasons else "TARGETED", "reasons": sorted(set(reasons)), "round": round_mode,
            "changed": selections, "tests": sorted(tests), "guards_file": str(guards_out),
            "guard_count": len(selected_guards), "guard_total": len(guards), "unread": unread,
            "test_count": len({test.split("::", 1)[0] for test in tests}), "test_total": len(all_tests),
            "commands": {"tests": test_command, "guards": guard_command}}


def report(plan: dict) -> str:
    lines = [plan["mode"]]
    if plan["reasons"]:
        lines.extend(f"  {reason}" for reason in plan["reasons"])
    if not plan["reasons"] or plan["round"]:
        for path, selected in plan["changed"].items():
            lines.append(f"  {path}")
            lines.extend(f"    test: {test}" for test in selected["tests"])
            lines.extend(f"    guard: {name}" for name in selected["guards"])
            if not selected["tests"] and not selected["guards"]:
                lines.append("    selects nothing")
        if not plan["changed"]:
            lines.append("  no changed files")
        if plan["unread"]:
            lines.append("no test reads this file:")
            lines.extend(f"  {path}" for path in plan["unread"])
    lines.extend([f"Test files: {plan['test_count']} of {plan['test_total']}",
                  f"Guards: {plan['guard_count']} of {plan['guard_total']}"])
    for step, command in plan["commands"].items():
        lines.append(shlex.join(command) if command else f"No {step} selected; skip {'sweep' if step == 'guards' else 'pytest'}.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="compare this ref's merge base to HEAD")
    parser.add_argument("--full", action="store_true", help="force the full local gates")
    parser.add_argument("--round", action="store_true", help="run only guards anchored in changed files")
    parser.add_argument("--kit", action="store_true", help="run the separate snapshot tier (default: 4 workers)")
    parser.add_argument("--guards-out", type=Path, help="write selected guard entries here (default: new temp file)")
    parser.add_argument("--json", action="store_true", help="print one JSON plan")
    parser.add_argument("--run", action="store_true", help="run both steps sequentially after printing")
    parser.add_argument("--workers", type=_workers,
                        help=f"pytest and isolated guard workers (default: {DEFAULT_WORKERS})")
    args = parser.parse_args(argv)
    args.workers = args.workers or (4 if args.kit else DEFAULT_WORKERS)
    if args.kit and (args.full or args.round or args.guards_out or args.workers > 4):
        parser.error("--kit is a separate tier; use 1 to 4 workers and no --full, --round, or --guards-out")
    try:
        root = Path(_git(Path.cwd(), "rev-parse", "--show-toplevel").strip())
        if args.kit:
            if not (root / "scripts/kit_snapshot.py").is_file():
                raise ValueError("this checkout has no snapshot tier")
            command = [*PYTEST[:3], "scripts/kit_snapshot.py", "--workers", str(args.workers)]
            print(json.dumps({"mode": "KIT", "commands": {"kit": command}}) if args.json
                  else "KIT\n" + shlex.join(command), flush=True)
            if not args.run:
                return 0
            with _gate_lock() as environment:
                return subprocess.run(command, cwd=root, check=False, env=environment,
                                      stdout=sys.stderr if args.json else None).returncode
        output = args.guards_out.absolute() if args.guards_out else None
        plan = select(root, args.base, full=args.full, round_mode=args.round, guards_out=output)
    except (OSError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        detail = error.stderr if isinstance(error, subprocess.CalledProcessError) else str(error)
        parser.exit(2, f"Cannot select gates: {detail}\n")
    serial_notice = False
    if args.run and plan["commands"]["guards"]:
        plan["commands"]["guards"][len(SWEEP):len(SWEEP)] = ["--workers", str(args.workers)]
    if args.run and plan["commands"]["tests"]:
        if _xdist_available(root):
            plan["commands"]["tests"][len(PYTEST):len(PYTEST)] = ["-n", str(args.workers), "--dist", "loadfile"]
        else:
            serial_notice = True
    print(json.dumps(plan, indent=2) if args.json else report(plan), flush=True)
    if serial_notice:
        print(f"pytest-xdist is unavailable in {PYTEST[2]}; running pytest serially.",
              file=sys.stderr if args.json else sys.stdout, flush=True)
    failed = False
    if args.run:
        for command in plan["commands"].values():
            if command:
                try:
                    with _gate_lock() as environment:
                        result = subprocess.run(command, cwd=root, check=False, env=environment,
                                                stdout=sys.stderr if args.json else None)
                    failed |= result.returncode != 0
                except OSError as error:
                    print(f"Cannot run {shlex.join(command)}: {error}", file=sys.stderr)
                    failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
