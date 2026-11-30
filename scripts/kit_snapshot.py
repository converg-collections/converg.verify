#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record the existing test corpus, or compare it with the reviewed reference.

Lists retain execution order. Object keys and mathematical sets alone are sorted.
The recording tier runs the ordinary tests in fresh workers with a passive plugin.
No product function is replaced and no device is contacted by this script.
"""

from __future__ import annotations

import argparse
import ast
import copy
import difflib
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from itertools import islice
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
REFERENCE = ROOT / "tests/kit/reference"
SOURCES = ("tests/unit/fixtures", "tests/integration", "extensions/molecule")
BASE = "6354d972c0a9b939cbc98d85901a4e2c220cf188"
FORMAT = "converg-kit-sha256-128-hex-v1"


def encoded(value):
    return (
        json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fingerprint(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def field_fingerprint(value):
    """Detect field changes with the first 128 bits of the canonical JSON hash."""
    return fingerprint(value)[:32]


def stored(value):
    """Canonical compact JSON; separate case files keep changes small to review."""
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        + "\n"
    ).encode()


def field_values(name, value):
    """Group test metadata, while retaining every product field and its list order."""
    if not isinstance(value, dict):
        return {"/": value}
    result = {"/" + k.replace("~", "~0").replace("/", "~1"): v for k, v in value.items()}
    if name.startswith("cases/"):
        metadata = {
            k: result.pop("/" + k)
            for k in ("fixtures", "provenance", "test_outcome", "nodeid", "xfail")
            if "/" + k in result
        }
        result["/context"] = metadata
    # Catalogue categories and vendor files are separate fields for readable diffs.
    for group in (
        ("catalogue",)
        if name == "registry.json"
        else ("files", "collections")
        if name == "vendor.json"
        else ()
    ):
        children = result.pop("/" + group)
        result.update(
            {
                "/" + group + "/" + key.replace("~", "~0").replace("/", "~1"): child
                for key, child in children.items()
            }
        )
    return result


def reject_recording_errors(value, label):
    if isinstance(value, dict):
        if "recording_error" in value:
            raise ValueError(f"recording_error in {label}: {value}")
        for child in value.values():
            reject_recording_errors(child, label)
    elif isinstance(value, list):
        for child in value:
            reject_recording_errors(child, label)


def compact_case(name, value):
    reject_recording_errors(value, value.get("nodeid", name) if isinstance(value, dict) else name)
    if name.startswith("cases/"):
        for published in value.get("published", []):
            if (
                published["replay"]["status"] != published["decision"]["status"]
                or published["replay"]["failure_codes"] != published["decision"]["codes"]
            ):
                raise ValueError(f"publication replay differs in {value['nodeid']}")
        recordings = value.get("recordings", [])
        if any("artifact" in item for item in recordings) and not (
            value.get("replay") or any("replay" in item for item in recordings)
        ):
            raise ValueError(f"publication replay missing in {value['nodeid']}")
        # The recorder replays each sealed integration run inside the test's recording window,
        # so a replay it built must also appear as a recorded replay call.
        if any("replay" in item for item in recordings) and not value.get("replay"):
            raise ValueError(f"publication replay not recorded in {value['nodeid']}")
    fields = field_values(name, value)
    result = {"sha256": {key: field_fingerprint(child) for key, child in fields.items()}}
    # Small values aid review. Large fields are recovered at BASE by --explain.
    limit = (
        4096
        if name in ("probes.json", "known-defects.json")
        else 64
        if name.startswith("cases/")
        else 80
    )
    values = {
        key: child
        for key, child in fields.items()
        if name != "corpus.json" and len(encoded(child)) <= limit
    }
    if values:
        result["values"] = values
    if name.startswith("cases/"):
        result["nodeid"] = value["nodeid"]
    return result


def write_compact(source, destination):
    # Validate every case before replacing a reviewed reference with new output.
    for name, value in iter_tree(source):
        compact_case(name, value)
    for path in destination.rglob("*.json"):
        path.unlink()
    for name, value in iter_tree(source):
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(stored(compact_case(name, value)))
    (destination / "format.json").write_bytes(stored({"format": FORMAT, "base_commit": BASE}))


def at_pointer(value, pointer):
    if pointer == "/":
        return value
    for key in pointer.removeprefix("/").split("/"):
        key = key.replace("~1", "/").replace("~0", "~")
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def reverse_corrections(name, value, ledger):
    """Prove a correction by restoring only approved leaves before hashing again.

    Matching the original whole-field digest also proves all unlisted siblings
    stayed unchanged. No wildcard, unknown value, or fixed_in alone permits a change.
    """
    result = copy.deepcopy(value)
    seen = set()
    for entry in ledger:
        if not entry.get("fixed_in"):
            continue
        for change in entry["changes"]:
            if change["case"] != name or "corrected" not in change:
                continue
            field = change["field"]
            if field in seen:
                raise ValueError("two corrections name the same case and field")
            seen.add(field)
            try:
                if encoded(at_pointer(result, field)) != encoded(change["corrected"]):
                    continue
                if field == "/":
                    result = copy.deepcopy(change["current"])
                else:
                    parent, _, key = field.rpartition("/")
                    container = at_pointer(result, parent or "/")
                    key = key.replace("~1", "/").replace("~0", "~")
                    container[int(key) if isinstance(container, list) else key] = copy.deepcopy(
                        change["current"]
                    )
            except (KeyError, IndexError, TypeError, ValueError):
                continue
    return result


def compare_compact(name, reference, actual, ledger=()):
    candidate = compact_case(name, actual)
    active = any(
        entry.get("fixed_in") and any(change["case"] == name for change in entry["changes"])
        for entry in ledger
    )
    restored = (
        compact_case(name, reverse_corrections(name, actual, ledger)) if active else candidate
    )
    expected = reference["sha256"]
    if reference.get("nodeid") != candidate.get("nodeid"):
        yield f"{name} /nodeid: reference case identity differs"
    for field in sorted(expected.keys() | candidate["sha256"].keys()):
        old, new = expected.get(field), candidate["sha256"].get(field)
        if old == new or old is not None and restored["sha256"].get(field) == old:
            continue
        command = shlex.join(
            [".venv-dev/bin/python", "scripts/kit_snapshot.py", "--explain", name, field]
        )
        label = candidate.get("nodeid", name)
        yield f"{label} [{name}] {field}: sha256 {old} -> {new}; run {command}"
    for field, value in reference.get("values", {}).items():
        if expected.get(field) != field_fingerprint(value):
            yield f"{name} {field}: stored value does not match its digest"


def comparison_ledger(root=ROOT):
    """Load exact product corrections and separately bounded test identity changes."""
    runtime_path = root / "tests/kit/corrections.json"
    ledger = json.loads(runtime_path.read_text()) if runtime_path.exists() else []
    metadata_path = root / "tests/kit/metadata-corrections.json"
    metadata = json.loads(metadata_path.read_text()) if metadata_path.exists() else []
    for entry in metadata:
        for change in entry["changes"]:
            field = change["field"]
            if (
                change["case"] != "collection.json"
                or not isinstance(field, str)
                or not field.startswith("/")
                or not field[1:].isascii()
                or not field[1:].isdigit()
                or any(not isinstance(change[key], str) or not change[key].startswith("tests/")
                       for key in ("current", "corrected"))
            ):
                raise ValueError("metadata corrections require exact collected test identities")
    return ledger + metadata


def compare_reference(reference, actual, ledger=()):
    metadata = json.loads((reference / "format.json").read_text())
    if metadata != {"format": FORMAT, "base_commit": BASE}:
        raise ValueError("unknown snapshot format or base commit")
    names = {str(p.relative_to(reference)) for p in reference.rglob("*.json")} - {"format.json"}
    names.update(str(p.relative_to(actual)) for p in actual.rglob("*.json"))
    for name in sorted(names):
        before, after = reference / name, actual / name
        if not before.exists() or not after.exists():
            present = json.loads((after if after.exists() else before).read_text())
            label = present.get("nodeid", name) if isinstance(present, dict) else name
            yield f"{name} /: case {'added' if after.exists() else 'missing'}; run --explain {shlex.quote(label)} /"
            continue
        yield from compare_compact(
            name, json.loads(before.read_text()), json.loads(after.read_text()), ledger
        )


def corpus(root=ROOT):
    """Discover all inputs, including captures without task records, without a list."""
    return {
        str(path.relative_to(root)): digest(path)
        for source in SOURCES
        for path in sorted((root / source).rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }


def source_fingerprint(root=ROOT):
    """Reject reuse after product code, fixture inputs, or recording controls change."""
    paths = {
        path
        for folder in ("plugins", *SOURCES, "tests/unit")
        for path in (root / folder).rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }
    paths.update(
        path for path in (root / "scripts").glob("*.py") if not path.name.startswith("kit_")
    )
    paths.update(
        root / name for name in ("pyproject.toml", "galaxy.yml") if (root / name).is_file()
    )
    inputs = {str(path.relative_to(root)): digest(path) for path in paths}
    for path in (ROOT / "tests/kit").glob("*.py"):
        if not path.name.startswith("test_"):
            inputs["recorder/" + path.name] = digest(path)
    # Projection and display edits do not change a full recording. These functions
    # and source-root declarations do; hash their AST without line positions.
    tree = ast.parse((ROOT / "scripts/kit_snapshot.py").read_text())
    names = {"encoded", "corpus", "known_defects", "record", "source_fingerprint"}
    inputs["recording_driver"] = fingerprint(
        [
            ast.dump(node, include_attributes=False)
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name in names
            or isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id in {"ROOT", "SOURCES"}
                for target in node.targets
            )
        ]
    )
    return fingerprint(inputs)


def iter_tree(path):
    """Read one case at a time so the gate does not retain the entire corpus in RAM."""
    for item in sorted(path.rglob("*.json")):
        yield str(item.relative_to(path)), json.loads(item.read_text())


def known_defects(root):
    path = root / "tests/unit/test_vrf_review.py"
    tree = ast.parse(path.read_text())
    result = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for mark in node.decorator_list:
            if isinstance(mark, ast.Call) and ast.unparse(mark.func) == "pytest.mark.xfail":
                options = {
                    kw.arg: (
                        ast.literal_eval(kw.value)
                        if isinstance(kw.value, ast.Constant)
                        else ast.unparse(kw.value)
                    )
                    for kw in mark.keywords
                }
                result.append({"nodeid": f"tests/unit/test_vrf_review.py::{node.name}", **options})
    assert len(result) == 3 and all(row["strict"] is True for row in result)
    return result


def record(output, root=ROOT, workers=4, selection=()):
    output.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ)
    environment["PYTHONHASHSEED"] = "0"
    environment["KIT_SOURCE_ROOT"] = str(root.resolve())
    environment["PYTHONPATH"] = os.pathsep.join(
        [str(ROOT), str(root / ".collections"), environment.get("PYTHONPATH", "")]
    )
    command = [
        str(root / ".venv-dev/bin/python"),
        "-m",
        "pytest",
        "--rootdir",
        str(root),
        "-q",
        "-p",
        "no:cacheprovider",
        "-p",
        "tests.kit.recording",
        "-n",
        str(workers),
        "--dist",
        "loadfile",
        "--kit-output",
        str(output),
        *(selection or ("tests/unit", "tests/integration")),
    ]
    # The caller holds the machine gate for this one subprocess, including its workers.
    log = output.parent / (output.name + ".log")
    with log.open("w") as stream:
        run = subprocess.run(
            command, cwd=root, env=environment, stdout=stream, stderr=subprocess.STDOUT, check=False
        )
    print(f"recording exit={run.returncode}; log={log}", flush=True)
    return run.returncode


@contextmanager
def machine_gate():
    import fcntl

    with open("/tmp/converg-gate.lock", "a") as lock:
        if os.environ.get("CONVERG_GATE_LOCK_HELD") != "1":
            print("Waiting for /tmp/converg-gate.lock", flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def historical_commit(commit):
    """Locate the same source tree after commit metadata has been rewritten."""
    history = json.loads((ROOT / "tests/kit/history.json").read_text())
    if history.get("format") != 1:
        raise ValueError("unknown historical source map")
    entry = history["commits"].get(commit)
    if entry is None:
        return commit
    resolved, expected_tree = entry["commit"], entry["tree"]
    if any(len(value) != 40 or any(char not in "0123456789abcdef" for char in value)
           for value in (resolved, expected_tree)):
        raise ValueError("invalid historical source identity")
    tree = subprocess.check_output(
        ["git", "rev-parse", "--verify", resolved + "^{tree}"], cwd=ROOT, text=True
    ).strip()
    if tree != expected_tree:
        raise ValueError("historical source tree changed")
    return resolved


@contextmanager
def base_checkout(commit):
    """Use an owned detached checkout, with its own collection link, then remove it."""
    commit = historical_commit(commit)
    directory = Path(tempfile.mkdtemp(prefix="converg-kit-explain-")) / "base"
    subprocess.run(
        ["git", "worktree", "add", "--detach", str(directory), commit], cwd=ROOT, check=True
    )
    try:
        (directory / ".venv-dev").symlink_to(
            (ROOT / ".venv-dev").resolve(), target_is_directory=True
        )
        collection = directory / ".collections/ansible_collections/converg"
        collection.mkdir(parents=True)
        (collection / "verify").symlink_to(directory, target_is_directory=True)
        for vendor in (ROOT / ".collections/ansible_collections").iterdir():
            if vendor.name != "converg" and vendor.is_dir():
                (collection.parent / vendor.name).symlink_to(
                    vendor.resolve(), target_is_directory=True
                )
        yield directory
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(directory)], cwd=ROOT, check=True
        )


def explain(case, field, reference=REFERENCE, workers=4):
    metadata = json.loads((reference / "format.json").read_text())
    path = reference / case
    if not path.is_file():
        match = next(
            ((name, v) for name, v in iter_tree(reference) if v.get("nodeid") == case), None
        )
        if match:
            case, _ = match
            path = reference / case
    if path.is_file():
        expected = json.loads(path.read_text())
    elif "::" in case:
        expected = {"nodeid": case, "sha256": {}}
        filename = case.split("::")[0].replace("/", "_").removesuffix(".py")
        case = f"cases/{filename}/{hashlib.sha256(case.encode()).hexdigest()[:16]}.json"
    else:
        raise ValueError("unknown reference case: " + case)
    # An entire test file preserves module fixtures and collection-time capture reads.
    selection = (
        (expected["nodeid"].split("::")[0],)
        if "nodeid" in expected
        else ("--collect-only", "tests/unit", "tests/integration")
    )
    evidence = Path(tempfile.mkdtemp(prefix="converg-kit-explanation-"))
    print(f"Explanation evidence: {evidence}", flush=True)
    with base_checkout(metadata["base_commit"]) as base:
        for label, root in (("base", base), ("current", ROOT)):
            if "nodeid" in expected and not (root / selection[0]).exists():
                continue
            with machine_gate():
                code = record(evidence / label, root=root, workers=workers, selection=selection)
            if code:
                raise ValueError(f"{label} recording failed; see {evidence / (label + '.log')}")
    before_path = evidence / "base" / case
    before = json.loads(before_path.read_text()) if before_path.exists() else {"$missing": True}
    after_path = evidence / "current" / case
    after = json.loads(after_path.read_text()) if after_path.exists() else {"$missing": True}
    # Refuse a misleading diff if the pinned source cannot recreate this field.
    base_fields = field_values(case, before)
    for pointer, sha256 in expected["sha256"].items():
        if (field == "/" or field == pointer or field.startswith(pointer + "/")) and (
            pointer not in base_fields or field_fingerprint(base_fields[pointer]) != sha256
        ):
            raise ValueError(
                "base recomputation does not match the recorded digest; retained evidence is not a valid explanation"
            )

    def select(value):
        if field == "/":
            return value
        fields = field_values(case, value)
        for pointer in sorted(fields, key=len, reverse=True):
            if field == pointer or field.startswith(pointer + "/"):
                return at_pointer(fields[pointer], field.removeprefix(pointer) or "/")
        return {"$missing": True}

    old, new = select(before), select(after)
    lines = list(
        difflib.unified_diff(
            encoded(old).decode().splitlines(),
            encoded(new).decode().splitlines(),
            fromfile=metadata["base_commit"] + ":" + field,
            tofile="current:" + field,
            lineterm="",
        )
    )
    print("\n".join(lines[:100]) if lines else f"{case} {field}: identical")
    if len(lines) > 100:
        print(f"Further diff lines omitted; full fields are in {evidence}.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--recorded", type=Path, help="compare already recorded output")
    parser.add_argument("--workers", type=int, choices=range(1, 5), default=4)
    parser.add_argument("--explain", nargs=2, metavar=("CASE", "FIELD"))
    args = parser.parse_args()
    target = args.output or REFERENCE
    if args.explain:
        return explain(*args.explain, reference=target, workers=args.workers)
    temporary = tempfile.mkdtemp(prefix="converg-kit-")
    actual_path = args.recorded or Path(temporary) / "actual"
    if not args.recorded:
        with machine_gate():
            code = record(actual_path, workers=args.workers)
        if code:
            print((actual_path.parent / (actual_path.name + ".log")).read_text()[-12000:])
            return code
    metrics_path = actual_path.with_name(actual_path.name + "-metrics.json")
    if not metrics_path.is_file():
        raise ValueError("recording has no completion receipt")
    metrics = json.loads(metrics_path.read_text())
    if metrics["exit_status"] or metrics.get("selection") != ["tests/unit", "tests/integration"]:
        raise ValueError("reference requires a successful complete unit and integration recording")
    if metrics.get("python_hash_seed") != "0" or metrics.get("fixture_tokens") != "deterministic":
        raise ValueError("reference requires deterministic process and fixture inputs")
    if not metrics.get("fixture_clock_sha256") or metrics.get("fixture_host_forks") != 1:
        raise ValueError("reference requires the shared fixture clock and host schedule")
    if metrics.get("source_root") != str(ROOT):
        raise ValueError("reference requires a recording from this source checkout")
    if metrics.get("fixture_driver_sha256") != digest(ROOT / "tests/kit/runtime.py"):
        raise ValueError("recording uses a different fixture clock driver")
    if metrics.get("source_sha256") != source_fingerprint(ROOT):
        raise ValueError("source or recording controls changed; generate a fresh recording")
    if json.loads((actual_path / "corpus.json").read_text()) != corpus(ROOT):
        raise ValueError("corpus changed since recording; generate a fresh recording")
    actual_files = {str(p.relative_to(actual_path)) for p in actual_path.rglob("*.json")}
    required = {
        "corpus.json",
        "collection.json",
        "registry.json",
        "vendor.json",
        "probes.json",
        "known-defects.json",
        "task-streams.json",
    }
    if not required <= actual_files:
        raise ValueError("recording is missing a required snapshot area")
    if args.write:
        write_compact(actual_path, target)
        print(f"wrote {len(actual_files)} reference files")
        return 0
    ledger = comparison_ledger()
    failures = list(islice(compare_reference(target, actual_path, ledger), 81))
    print("\n".join(failures[:80]) if failures else f"{len(actual_files)} reference files match")
    if len(failures) > 80:
        print("Further differences omitted.")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
