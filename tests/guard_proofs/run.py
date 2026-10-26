"""Check unmutated tests, then run source mutations and restore each worker's files.

Run from the repository root with .venv-dev/bin/python. Arguments are JSON
mutation definition paths. A compound mutation uses equal-length lists for its
filename, old-text and new-text fields. Logs and results are written under /tmp. Exit one
means a mutation was not caught, an anchor was missing, or a test did not run.
Before any mutation, run every distinct selected test node without the mutation.
Group selected nodes by test file, using one pytest process per file. Use the
source tree with one worker, or spread file groups over the worker copies.
A baseline-only plugin records exact node ids and setup, call and teardown
outcomes. All three phases must pass and the group must exit zero or one.
Rerun each unreported node alone and use only that rerun to decide it. Log every
rerun and its cause. Group timeouts scale by node count, capped at 3600 seconds. A failing baseline prevents every guard naming that node
from mutating files and reports BASELINE FAILED NOT CAUGHT. Write baseline.log
and baseline.json beside results.json, including failing nodes, group and rerun counts, and baseline wall time.
With --workers N above one, run guards in separate temporary copies of the
current tracked and non-ignored untracked files. The source tree is not written.
Each copy has its own collection import link and shares only the environment
and the installed kubernetes collection. Results stay in specification order.

The runner also has two properties:

Crash safety. A mutation is written to the source file, so an interrupted run
could leave the tree broken and every later test would measure that instead of
the real code. Before mutating, the original bytes are written to a sidecar;
the sidecar is removed only after a successful restore. On startup any sidecar
left by a previous run is restored first.

No early abort. A missing anchor is a reported failure and the sweep continues,
so every spec runs and a partial result never reads as a complete one. A serial
test has TIMEOUT seconds; parallel tests have TIMEOUT * N seconds to allow for
workers sharing the machine. A test past its limit is stopped with its whole process
group, reported as TIMEOUT and NOT CAUGHT, and the sweep continues. A timeout is
never counted as caught, so it also makes the sweep exit one. Baselines use the
same cancellation handling. A solitary rerun fails on any nonzero exit or timeout.
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SIDECAR = ".guard-proof-restore"
TIMEOUT = 300
BASELINE_MAX_TIMEOUT = 3600


def _recover() -> None:
    """Restore any source left mutated by an interrupted run."""
    for sidecar in Path().rglob(f"*{SIDECAR}"):
        target = sidecar.with_name(sidecar.name[: -len(SIDECAR)])
        target.write_text(sidecar.read_text())
        sidecar.unlink()
        print(f"recovered {target} from an interrupted run", flush=True)


def _stop_test(process) -> tuple[str, str]:
    """Stop only the process group started for this test, including its children."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        return process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        process.wait()
        return "", ""


def _run_test(command: list[str], *, cwd=None, cancelled=None, timeout=None) -> tuple[int | None, str, str]:
    """Return the test's exit code (None past its limit), stdout and stderr."""
    limit = TIMEOUT if timeout is None else timeout
    process = subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        if cancelled is None:
            stdout, stderr = process.communicate(timeout=limit)
        else:
            deadline = time.monotonic() + limit
            while True:
                if cancelled.is_set():
                    raise InterruptedError("guard sweep interrupted")
                try:
                    stdout, stderr = process.communicate(timeout=min(0.25, max(0, deadline - time.monotonic())))
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic() >= deadline:
                        raise
    except subprocess.TimeoutExpired:
        stdout, stderr = _stop_test(process)
        return None, stdout, stderr + f"\nTIMEOUT after {limit} s\n"
    except BaseException:
        _stop_test(process)
        raise
    return process.returncode, stdout, stderr


def _entries(paths):
    for spec in paths:
        entries = json.loads(Path(spec).read_text())
        if not isinstance(entries, list) or not all(
            isinstance(item, list) and len(item) == 5 for item in entries
        ):
            yield f"{spec}: not a mutation specification, skipped"
            continue
        yield from entries


def _target(filename, root):
    path = Path(filename) if root is None else root / filename
    if root is not None and not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"mutation target is outside the worker copy: {filename}")
    return path


def _test_command(test, cache):
    return ["setsid", "-w", ".venv-dev/bin/python", "-B", "-X", f"pycache_prefix={cache}",
            "-m", "pytest", "-o", "addopts=", "-q", test]


def _baseline_groups(nodes):
    groups = {}
    for node in nodes:
        groups.setdefault(node.split("::", 1)[0], []).append(node)
    return list(groups.values())


def _baseline_group(job, output, *, root=None, cancelled=None, timeout=None):
    index, nodes = job
    report = output / f"baseline-group-{index}.jsonl"
    report.unlink(missing_ok=True)
    command = _test_command(nodes[0], output / "baseline")[:-1]
    command += ["-p", "tests.guard_proofs.baseline_plugin", "--guard-baseline-report", str(report), *nodes]
    limit = TIMEOUT if timeout is None else timeout
    code, stdout, stderr = _run_test(command, cwd=root, cancelled=cancelled,
                                     timeout=min(limit * len(nodes), BASELINE_MAX_TIMEOUT))
    records = {}
    if report.exists():
        for line in report.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
                records[record["nodeid"]] = record["outcomes"]
            except (ValueError, KeyError, TypeError):
                continue  # A truncated record is missing evidence, never a pass.
    log = [f"GROUP {index} {nodes!r} (exit {code})\n{stdout}{stderr}\n"]
    failed = []
    reruns = 0
    for test in nodes:
        if test not in records:
            cause = "timeout" if code is None else f"missing record (group exit {code})"
            log.append(f"RERUN {test}: {cause}\n")
            reruns += 1
            result, stdout, stderr = _run_test(_test_command(test, output / "baseline"),
                                               cwd=root, cancelled=cancelled, timeout=limit)
            log.append(f"{test} (rerun exit {result})\n{stdout}{stderr}\n")
            passed = result == 0
        else:
            passed = code in (0, 1) and all(records[test].get(phase) == "passed" for phase in ("setup", "call", "teardown"))
            log.append(f"{test}: {records[test]!r}\n")
        if not passed:
            failed.append(test)
    return failed, reruns, "".join(log)


def _baseline(entries, output, run):
    """Finish all distinct unmutated tests before allowing any guard to mutate."""
    nodes = list(dict.fromkeys(entry[4] for entry in entries if not isinstance(entry, str)))
    groups = _baseline_groups(nodes)
    started = time.monotonic()
    failing = set()
    reruns = 0
    with (output / "baseline.log").open("w") as log:
        for failed, count, detail in run(enumerate(groups)):
            failing.update(failed)
            reruns += count
            log.write(detail)
            log.flush()
    (output / "baseline.json").write_text(json.dumps({
        "failing_nodes": [node for node in nodes if node in failing],
        "seconds": round(time.monotonic() - started, 1), "groups": len(groups), "reruns": reruns,
    }, indent=2) + "\n")
    return failing


def _checked_guard(entry, output, failed, **kwargs):
    if entry[4] in failed:
        name = entry[0]
        return ({"guard": name, "caught": False, "exit": None, "note": "test fails without the mutation"},
                f"{name} BASELINE FAILED NOT CAUGHT")
    return _guard(entry, output, **kwargs)


def _guard(entry, output, *, root=None, cancelled=None, timeout=None):
    name, filename, old, new, test = entry
    edits = list(zip(filename, old, new, strict=True)) if isinstance(filename, list) else [(filename, old, new)]
    edits = [(_target(filename, root), old, new) for filename, old, new in edits]
    originals = {path: path.read_text() for path, _, _ in edits}
    if len(originals) != len(edits) or any(originals[path].count(old) != 1 for path, old, _ in edits):
        return ({"guard": name, "caught": False, "exit": None, "note": "anchor missing or ambiguous"},
                f"{name} ANCHOR MISSING")
    sidecars = {path: path.with_name(path.name + SIDECAR) for path in originals}
    for path, sidecar in sidecars.items():
        sidecar.write_text(originals[path])
    try:
        for path, old, new in edits:
            path.write_text(originals[path].replace(old, new))
        started = time.monotonic()
        command = _test_command(test, output / name)
        if root is None:
            code, stdout, stderr = _run_test(command)
        else:
            code, stdout, stderr = _run_test(command, cwd=root, cancelled=cancelled, timeout=timeout)
        seconds = round(time.monotonic() - started, 1)
        (output / f"{name}.log").write_text(stdout + stderr)
        if code is None:
            result = {"guard": name, "caught": False, "exit": None, "seconds": seconds,
                      "note": f"TIMEOUT after {TIMEOUT if timeout is None else timeout} s"}
            return result, f"{name} TIMEOUT NOT CAUGHT"
        caught = code == 1 and "FAILED" in stdout
        return ({"guard": name, "caught": caught, "exit": code, "seconds": seconds},
                f"{name} {'CAUGHT' if caught else 'NOT CAUGHT'}")
    finally:
        for path, original in originals.items():
            path.write_text(original)
            sidecars[path].unlink(missing_ok=True)


def _copy_tree(source: Path, destination: Path) -> None:
    """Copy working bytes, not HEAD, without sharing mutable files with the source."""
    files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                           cwd=source, check=True, capture_output=True).stdout
    for name in sorted(set(files.split(b"\0")) - {b""}):
        path = Path(os.fsdecode(name))
        if path.parts[0] in {".venv-dev", ".collections"}:
            continue  # Recreate the environment and collection links below.
        original = source / path
        if not original.exists() and not original.is_symlink():
            continue  # Preserve a tracked file's working deletion.
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, target, follow_symlinks=False)
    (destination / ".venv-dev").symlink_to((source / ".venv-dev").resolve(strict=True), target_is_directory=True)
    collections = destination / ".collections" / "ansible_collections"
    (collections / "converg").mkdir(parents=True, exist_ok=True)
    (collections / "converg" / "verify").symlink_to(destination, target_is_directory=True)
    kubernetes = source / ".collections" / "ansible_collections" / "kubernetes"
    if kubernetes.exists():
        (collections / "kubernetes").symlink_to(kubernetes.resolve(), target_is_directory=True)


def _publish(entries, outcomes):
    results = []
    for entry in entries:
        if isinstance(entry, str):
            print(entry, flush=True)
        else:
            result, line = next(outcomes)
            results.append(result)
            print(line, flush=True)
    return results


def _parallel(entries, output, workers):
    source = Path.cwd().resolve()
    with tempfile.TemporaryDirectory(prefix="converg-guard-workers-") as temporary:
        copies = queue.Queue()
        for index in range(workers):
            root = Path(temporary) / str(index)
            root.mkdir()
            _copy_tree(source, root)
            copies.put(root)
        local = threading.local()
        cancelled = threading.Event()

        def initialize():
            local.root = copies.get_nowait()

        def baseline(job):
            if cancelled.is_set():
                raise InterruptedError("guard sweep interrupted")
            return _baseline_group(job, output, root=local.root,
                                   cancelled=cancelled, timeout=TIMEOUT * workers)

        def run(entry):
            if cancelled.is_set():
                raise InterruptedError("guard sweep interrupted")
            # Allow more wall time when workers share the machine.
            return _checked_guard(entry, output, failed, root=local.root, cancelled=cancelled, timeout=TIMEOUT * workers)

        pool = ThreadPoolExecutor(max_workers=workers, initializer=initialize)
        try:
            failed = _baseline(entries, output, lambda nodes: pool.map(baseline, nodes))
            # The executor's shared queue balances work; map yields in spec order.
            outcomes = pool.map(run, (entry for entry in entries if not isinstance(entry, str)))
            return _publish(entries, outcomes)
        finally:
            cancelled.set()
            pool.shutdown(wait=True, cancel_futures=True)


def _workers(value):
    count = int(value)
    if count < 1:
        raise argparse.ArgumentTypeError("workers must be at least 1")
    return count


def main(paths: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=_workers, default=1, help="isolated workers (default: 1, mutate and restore this tree)")
    parser.add_argument("specs", nargs="*", help="JSON mutation definition paths")
    args = parser.parse_args(paths)
    if args.workers == 1:
        _recover()
    output = Path(tempfile.mkdtemp(prefix="converg-guard-proof-"))
    entries = list(_entries(args.specs))
    if args.workers == 1:
        failed = _baseline(entries, output, lambda nodes: (
            _baseline_group(job, output) for job in nodes))
        results = []
        for entry in entries:
            if isinstance(entry, str):
                print(entry, flush=True)
            else:
                result, line = _checked_guard(entry, output, failed)
                results.append(result)
                print(line, flush=True)
    else:
        results = _parallel(entries, output, args.workers)
    (output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    caught = sum(r["caught"] for r in results)
    print(f"{caught}/{len(results)} caught. Evidence: {output}")
    return int(not results or caught != len(results))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
