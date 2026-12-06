"""Check unmutated tests, then run source mutations and restore each worker's files.

Run from the repository root with .venv-dev/bin/python. Arguments are JSON
mutation definition paths. A compound mutation uses equal-length lists for its
filename, old-text and new-text fields. Logs and results are written under /tmp. Exit one
means a mutation was not caught, an anchor was missing, or a test did not run.
Before any mutation, run every distinct selected test node without the mutation.
Group selected nodes by test file, using one pytest process per file. Use the
source tree with one worker, or spread file groups over the worker copies.
A baseline-only plugin records the collected node ids, and exact node ids with
setup, call and teardown outcomes. All three phases must pass and the group must
exit zero or one. A node that names a parametrized test without its parameters has
no record of its own; it passes when the group exited zero or one, collected one or
more of its children, and every child reported all three phases passed. Rerun every
other unreported node alone and use only that rerun to decide it. Log every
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

Warm start. By default each tree (the source tree, or each worker copy) gets one
warm parent: a separate, single-threaded process started in that tree that imports
pytest and Ansible once and then forks one child per pytest run. The child takes
the cold command's place: its own session and process group, the same cwd,
environment, arguments and empty bytecode prefix, with output written to files
the runner reads. Timeouts and interruptions stop the child's whole group, as for
a cold run. The parent never imports Converg or a test module; before each fork it
checks, and if it finds one, or a second thread, it refuses and the run is
reported NOT CAUGHT, or a failing baseline, with the reason. --cold starts every
run as a fresh process instead.
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import select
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
# Modules a warm parent imports before it forks. Never Converg or a test module. Pytest's own
# plugins are imported too; plugins found through entry points are not, so pytest can still
# rewrite their assertions in each run.
WARM_IMPORTS = (
    "asyncio",
    "csv",
    "pytest",
    "ssl",
    "tomllib",
    "ansible.errors",
    "ansible.module_utils.basic",
    "ansible.module_utils.common.arg_spec",
    "ansible.module_utils.common.parameters",
    "ansible.module_utils.common.text.converters",
    "ansible.module_utils.connection",
    "ansible.parsing.yaml.loader",
    "ansible.plugins.action",
    "ansible.plugins.callback",
    "ansible.plugins.connection",
    "ansible.plugins.loader",
    "ansible.release",
    "ansible.template",
    "ansible.utils.display",
    "jinja2",
    "yaml",
)
# A module with one of these names, or loaded from the tree under test, is never imported
# by a warm parent: every run must load the tree's own, possibly mutated, bytes.
PROJECT_MODULES = ("ansible_collections", "tests", "conftest")
WARM_STOP_GRACE = 10
_WARM = {"enabled": False, "parents": {}, "lock": threading.Lock()}


class WarmParentError(Exception):
    """A warm parent refused a run or stopped, so the run proves nothing."""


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
    parent = _warm_parent(cwd)
    if parent is not None:
        return parent.run(command, cancelled=cancelled, limit=limit)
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


def _warm_parent(cwd):
    """The warm parent for this tree, started on first use; None for cold runs."""
    if not _WARM["enabled"]:
        return None
    root = Path.cwd().resolve() if cwd is None else Path(cwd).resolve()
    with _WARM["lock"]:
        parent = _WARM["parents"].get(root)
        if parent is None:
            parent = _WARM["parents"][root] = _WarmParent(root)
    return parent


def _stop_warm_parents(roots=None):
    """Stop the warm parents of these trees (all when None) and wait for them."""
    with _WARM["lock"]:
        chosen = [root for root in _WARM["parents"] if roots is None or root in roots]
        parents = [_WARM["parents"].pop(root) for root in chosen]
    for parent in parents:
        parent.close()


def _pytest_arguments(command):
    """Split a cold test command into its bytecode prefix and pytest arguments."""
    start = ["setsid", "-w", ".venv-dev/bin/python", "-B", "-X"]
    if (command[:5] != start or not command[5].startswith("pycache_prefix=")
            or command[6:8] != ["-m", "pytest"]):
        raise ValueError(f"not a guard test command: {command!r}")
    return command[5].removeprefix("pycache_prefix="), command[8:]


class _WarmParent:
    """Runner side of one tree's warm parent: one request at a time over two pipes."""

    def __init__(self, root: Path):
        self.root = root
        self.scratch = Path(tempfile.mkdtemp(prefix="converg-guard-warm-"))
        self.buffer = b""
        self.broken = None
        request_read, self.requests = os.pipe()
        self.replies, reply_write = os.pipe()
        log = (self.scratch / "parent.log").open("w")
        try:
            # The parent inherits this process's stdin and environment, as a cold run does.
            self.process = subprocess.Popen(
                [".venv-dev/bin/python", "-B", str(Path(__file__).resolve()), "--warm-parent",
                 str(request_read), str(reply_write), json.dumps(WARM_IMPORTS)],
                cwd=root, stdout=log, stderr=subprocess.STDOUT, pass_fds=(request_read, reply_write))
        finally:
            log.close()
            os.close(request_read)
            os.close(reply_write)

    def _send(self, message):
        try:
            os.write(self.requests, (json.dumps(message) + "\n").encode())
        except OSError as error:
            raise WarmParentError(f"warm parent stopped: {error}") from error

    def _receive(self, deadline=None, cancelled=None):
        """Return the next reply, or None at the deadline; raise if cancelled or stopped."""
        while b"\n" not in self.buffer:
            if cancelled is not None and cancelled.is_set():
                raise InterruptedError("guard sweep interrupted")
            wait = 0.25 if deadline is None else min(0.25, max(0.0, deadline - time.monotonic()))
            if select.select([self.replies], [], [], wait)[0]:
                chunk = os.read(self.replies, 65536)
                if not chunk:
                    raise WarmParentError(f"warm parent stopped; see {self.scratch / 'parent.log'}")
                self.buffer += chunk
            elif deadline is not None and time.monotonic() >= deadline:
                return None
        line, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(line)

    def _output(self, stdout, stderr):
        texts = []
        for path in (stdout, stderr):
            texts.append(path.read_text(errors="replace") if path.exists() else "")
            path.unlink(missing_ok=True)
        return texts

    def _stop_child(self, pid):
        """Stop the child's whole process group and collect its exit, as for a cold run."""
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            stopped = self._receive(deadline=time.monotonic() + WARM_STOP_GRACE)
        except WarmParentError as error:
            stopped, self.broken = None, str(error)
        if stopped is None and self.broken is None:
            # A late exit report would be read as the next run's reply.
            self.broken = "warm parent did not report a stopped child"

    def run(self, command, *, cancelled=None, limit=TIMEOUT):
        if self.broken:
            raise WarmParentError(self.broken)
        return self._run(command, cancelled=cancelled, limit=limit)

    def _run(self, command, *, cancelled, limit):
        cache, arguments = _pytest_arguments(command)
        output = Path(tempfile.mkdtemp(dir=self.scratch))
        stdout, stderr = output / "stdout", output / "stderr"
        self._send({"cwd": str(self.root), "cache": cache, "arguments": arguments,
                    "stdout": str(stdout), "stderr": str(stderr)})
        started = self._receive(cancelled=cancelled)
        if "refused" in started:
            raise WarmParentError(started["refused"])
        pid = started["pid"]
        deadline = time.monotonic() + limit
        try:
            finished = self._receive(deadline=deadline, cancelled=cancelled)
        except BaseException:
            self._stop_child(pid)
            raise
        try:
            if finished is None:
                self._stop_child(pid)
                out, err = self._output(stdout, stderr)
                return None, out, err + f"\nTIMEOUT after {limit} s\n"
            out, err = self._output(stdout, stderr)
            return finished["exit"], out, err
        finally:
            shutil.rmtree(output, ignore_errors=True)

    def close(self):
        """Ask the parent to stop, then make sure it has."""
        try:
            os.close(self.requests)
        except OSError:
            pass
        try:
            self.process.wait(timeout=WARM_STOP_GRACE)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        os.close(self.replies)
        shutil.rmtree(self.scratch, ignore_errors=True)


def _foreign_module(root: Path) -> str | None:
    """Name a loaded module that a warm parent must never hold, if there is one."""
    main = sys.modules.get("__main__")
    for name, module in list(sys.modules.items()):
        if module is main:
            continue  # This runner, which imports only the standard library.
        if name.split(".", 1)[0] in PROJECT_MODULES or name.startswith("test_"):
            return name
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(root) and not path.is_relative_to(Path(sys.prefix).resolve()):
                return name
    return None


def _thread_count() -> int:
    try:
        return len(os.listdir("/proc/self/task"))
    except OSError:
        return threading.active_count()


def _serve(request_fd: int, reply_fd: int, imports: list[str]) -> None:
    """Warm parent: import pytest and Ansible once, then fork one child per request."""
    import importlib

    environment = dict(os.environ)
    root = Path.cwd().resolve()
    # The runner stops children on interruption and then closes the request pipe.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    # A run started as `python -m pytest` puts its directory first on the path.
    sys.path[0] = str(root)
    sys.argv = [sys.argv[0]]
    for name in imports:
        importlib.import_module(name)
    import _pytest.config

    for name in _pytest.config.default_plugins:
        importlib.import_module(f"_pytest.{name}")
    requests = os.fdopen(request_fd, "r", encoding="utf-8")
    for line in requests:
        job = json.loads(line)
        foreign = _foreign_module(root)
        threads = _thread_count()
        if foreign or threads != 1:
            reason = (f"warm parent imported {foreign}" if foreign
                      else f"warm parent has {threads} threads")
            os.write(reply_fd, (json.dumps({"refused": reason}) + "\n").encode())
            continue
        sys.stdout.flush()
        sys.stderr.flush()
        pid = os.fork()
        if pid == 0:
            _child(job, environment, (request_fd, reply_fd))
        os.write(reply_fd, (json.dumps({"pid": pid}) + "\n").encode())
        _, status = os.waitpid(pid, 0)
        os.write(reply_fd, (json.dumps({"exit": os.waitstatus_to_exitcode(status)}) + "\n").encode())


def _child(job, environment, protocol) -> None:
    """Become `python -B -X pycache_prefix=<cache> -m pytest <arguments>`; never return."""
    import atexit
    import runpy
    import traceback

    code = 1
    try:
        os.setsid()
        for descriptor in protocol:
            os.close(descriptor)
        os.chdir(job["cwd"])
        for path, target in ((job["stdout"], 1), (job["stderr"], 2)):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.dup2(descriptor, target)
            os.close(descriptor)
        os.environ.clear()
        os.environ.update(environment)
        signal.signal(signal.SIGINT, signal.default_int_handler)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        # Exit handlers registered by the parent's imports act on the parent's resources.
        atexit._clear()
        # Every module the parent did not import compiles from the tree's bytes.
        sys.pycache_prefix = job["cache"]
        sys._xoptions["pycache_prefix"] = job["cache"]
        sys.path[0] = os.getcwd()
        sys.argv = ["pytest", *job["arguments"]]
        sys.orig_argv = [".venv-dev/bin/python", "-B", "-X", f"pycache_prefix={job['cache']}",
                         "-m", "pytest", *job["arguments"]]
        try:
            runpy.run_module("pytest", run_name="__main__", alter_sys=True)
            code = 0
        except SystemExit as exit:
            if exit.code is None or isinstance(exit.code, int):
                code = exit.code or 0
            else:
                print(exit.code, file=sys.stderr)
                code = 1
    except BaseException:  # noqa: BLE001  (a child must never return into the parent's loop)
        traceback.print_exc()
        code = 1
    finally:
        try:
            atexit._run_exitfuncs()
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            os._exit(code)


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


def _children_passed(test, collected, records):
    """Decide a node that names a parametrized test from its collected children.

    No children, a child with no record, or a child without a passing setup, call
    and teardown returns False, so the node is rerun alone.
    """
    children = [nodeid for nodeid in collected if nodeid.startswith(test + "[") and nodeid.endswith("]")]
    return bool(children) and all(
        child in records
        and all(records[child].get(phase) == "passed" for phase in ("setup", "call", "teardown"))
        for child in children)


def _baseline_group(job, output, *, root=None, cancelled=None, timeout=None):
    index, nodes = job
    report = output / f"baseline-group-{index}.jsonl"
    report.unlink(missing_ok=True)
    command = _test_command(nodes[0], output / "baseline")[:-1]
    command += ["-p", "tests.guard_proofs.baseline_plugin", "--guard-baseline-report", str(report), *nodes]
    limit = TIMEOUT if timeout is None else timeout
    try:
        code, stdout, stderr = _run_test(command, cwd=root, cancelled=cancelled,
                                         timeout=min(limit * len(nodes), BASELINE_MAX_TIMEOUT))
    except WarmParentError as error:
        return list(nodes), 0, f"GROUP {index} {nodes!r} NOT RUN: {error}\n"
    records = {}
    collected = []
    if report.exists():
        for line in report.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
                if "collected" in record:
                    collected = [str(nodeid) for nodeid in record["collected"]]
                else:
                    records[record["nodeid"]] = record["outcomes"]
            except (ValueError, KeyError, TypeError):
                continue  # A truncated record is missing evidence, never a pass.
    log = [f"GROUP {index} {nodes!r} (exit {code})\n{stdout}{stderr}\n"]
    failed = []
    reruns = 0
    for test in nodes:
        if test not in records and code in (0, 1) and _children_passed(test, collected, records):
            passed = True
            log.append(f"{test}: every collected child passed\n")
        elif test not in records:
            cause = "timeout" if code is None else f"missing record (group exit {code})"
            log.append(f"RERUN {test}: {cause}\n")
            reruns += 1
            try:
                result, stdout, stderr = _run_test(_test_command(test, output / "baseline"),
                                                   cwd=root, cancelled=cancelled, timeout=limit)
            except WarmParentError as error:
                result, stdout, stderr = None, "", f"NOT RUN: {error}"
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
        try:
            if root is None:
                code, stdout, stderr = _run_test(command)
            else:
                code, stdout, stderr = _run_test(command, cwd=root, cancelled=cancelled, timeout=timeout)
        except WarmParentError as error:
            return ({"guard": name, "caught": False, "exit": None, "note": str(error)},
                    f"{name} NOT CAUGHT ({error})")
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
            _stop_warm_parents({Path(temporary).resolve() / str(index) for index in range(workers)})


def _workers(value):
    count = int(value)
    if count < 1:
        raise argparse.ArgumentTypeError("workers must be at least 1")
    return count


def main(paths: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=_workers, default=1, help="isolated workers (default: 1, mutate and restore this tree)")
    parser.add_argument("--cold", action="store_true", help="start every pytest run as a fresh process")
    parser.add_argument("specs", nargs="*", help="JSON mutation definition paths")
    args = parser.parse_args(paths)
    if args.workers == 1:
        _recover()
    output = Path(tempfile.mkdtemp(prefix="converg-guard-proof-"))
    entries = list(_entries(args.specs))
    _WARM["enabled"] = not args.cold
    try:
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
    finally:
        _stop_warm_parents()
    (output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    caught = sum(r["caught"] for r in results)
    print(f"{caught}/{len(results)} caught. Evidence: {output}")
    return int(not results or caught != len(results))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--warm-parent"]:
        _serve(int(sys.argv[2]), int(sys.argv[3]), json.loads(sys.argv[4]))
        raise SystemExit(0)
    raise SystemExit(main(sys.argv[1:]))
