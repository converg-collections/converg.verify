"""Passive recording of real calls made by the existing tests.

Classification, coverage, assertions, composition, rows and reads retain call and
list order. Consecutive identical calls are folded; call counts are not product behavior.
The plugin observes Python returns, including calls through imported aliases. It
never substitutes adapters, registries, evaluators or the clock used by a test.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import os
import re
import secrets
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import fields, is_dataclass
from enum import Enum
from pathlib import Path

import pytest

from scripts.kit_snapshot import corpus, encoded, known_defects, source_fingerprint
from tests.kit.fixture_order import copied_runs, fixture_paths

# Runtime metadata is excluded by name, never by value. Missing and present metadata
# keep their distinction. Policy intervals, deadlines and row semantics stay intact.
VOLATILE = frozenset(
    {
        "run_id",
        "task_uuid",
        "timestamp",
        "started_at",
        "ended_at",
        "started_monotonic",
        "ended_monotonic",
        "observation_started_at",
        "read_started_at",
        "read_ended_at",
        "read_started_monotonic",
        "read_ended_monotonic",
        "digest",
        "plan_digest",
        "sha256",
        "tasks_sha256",  # Hashes the captured task stream, which holds run IDs and times.
        "opened_at",
        "sealed_at",
        "duration",
        "elapsed",
        "controller",
        "python",
        "ansible_core",
        "collection_version",
        "window_bounds_seconds",
        "anchor_uncertainty_seconds",  # Measured read latency in integration recordings.
    }
)
TARGETS = {
    ("classify.py", "classify"): "classification",  # Task evaluation order.
    ("classify.py", "coverage_for"): "coverage",  # Task order, then leaf traversal order.
    ("intent.py", "compile_intent"): "composed",  # Composition order and source order.
    ("obligations.py", "derive"): "obligations",  # Derivation order, including joint rows.
    ("planning.py", "_build_plan"): "plans",  # Plan order; nested reads and rows retain order.
    ("deciding.py", "reconcile"): "verdicts",  # Reconciliation order and failure code order.
    ("artifact.py", "recomputed_result"): "replay",  # Replay order and failure code order.
    ("artifact.py", "write"): "published",  # Publication order; body lists stay ordered.
    ("engine.py", "evaluate_row"): "row_outcomes",  # Evaluation and row order.
    ("engine.py", "compose"): "composition_steps",  # Task merge order.
    ("engine.py", "assert_named"): "named_assertions",  # Assertion order inside each task.
    ("engine.py", "evaluate_set_row"): "set_row_outcomes",  # Population row evaluation order.
}
ACTIVE = None
ROOT = None
READS = {}
RUNTIME_IDS = set()
ORIGINAL_READ = Path.read_text
ORIGINAL_READ_BYTES = Path.read_bytes
ORIGINAL_TOKEN_HEX = secrets.token_hex
NONCES = {}
ORIGINAL_RUN = subprocess.run
CLOCK_DIRECTORY = None
CLOCK_SOURCE_SHA256 = None


def fixture_subprocess(*args, **kwargs):
    from tests.kit.runtime import environment

    if ACTIVE is not None and CLOCK_DIRECTORY is not None:
        command = args[0] if args else kwargs.get("args")
        kwargs["env"] = environment(
            kwargs.get("env"),
            command=command,
            cwd=kwargs.get("cwd"),
            nodeid=ACTIVE["nodeid"],
            directory=CLOCK_DIRECTORY,
        )
    return ORIGINAL_RUN(*args, **kwargs)


def fixture_token_hex(nbytes=None):
    """Seed synthetic test inputs, while leaving library and product entropy intact."""
    caller = sys._getframe(1)
    filename = caller.f_code.co_filename
    prefix = str(ROOT / "tests") + "/" if ROOT else None
    if prefix is None or not filename.startswith(prefix):
        return ORIGINAL_TOKEN_HEX(nbytes)
    case = ACTIVE["nodeid"] if ACTIVE is not None else "collection"
    key = (case, filename.removeprefix(str(ROOT) + "/"), caller.f_lineno)
    count = NONCES.get(key, 0)
    NONCES[key] = count + 1
    seed = encoded([*key, count])
    return hashlib.shake_256(seed).hexdigest(32 if nbytes is None else nbytes)


def remember_id(value):
    if isinstance(value, str) and re.fullmatch(
        r"[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value
    ):
        RUNTIME_IDS.add(value)


def canonical(value, key="", depth=0):
    if key in VOLATILE:
        if key in {"run_id", "task_uuid"}:
            remember_id(value)
        return None if value is None else "<runtime>"
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, float) and not math.isfinite(value):
        return {"$float": str(value)}
    if isinstance(value, int) and value.bit_length() > 4096:
        return {"$integer_hex": format(value, "x")}
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if "/" in value or "\\" in value:
            value = value.replace(str(ROOT), "<repo>") if ROOT else value
            value = value.replace(str(Path.home()), "<home>")
            value = re.sub(r"/tmp/[^\s\'\";,\)]+", "<temporary>", value)
        if len(value) >= 32:
            for token in RUNTIME_IDS:
                value = value.replace(token, "<run>")
        if " at 0x" in value:
            value = re.sub(r"(?<= at )0x[0-9a-f]+", "<address>", value)
        return value
    if isinstance(value, Path):
        return canonical(str(value))
    if is_dataclass(value) and not isinstance(value, type):
        return {
            "$type": type(value).__name__,
            **{
                field.name: canonical(getattr(value, field.name), field.name, depth + 1)
                for field in fields(value)
            },
        }
    if isinstance(value, Mapping):
        if all(isinstance(k, str) for k in value):
            return {k: canonical(v, k, depth + 1) for k, v in value.items()}
        # Non-string keys are ordered registry/lookup entries, never sorted.
        return {"$entries": [[canonical(k), canonical(v)] for k, v in value.items()]}
    if isinstance(value, Sequence) and not isinstance(value, bytes):
        return [canonical(v, depth=depth + 1) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((canonical(v, depth=depth + 1) for v in value), key=encoded)
    if isinstance(value, bytes):
        return {"bytes_sha256": hashlib.sha256(value).hexdigest()}
    if callable(value):
        return {"callable": getattr(value, "__qualname__", type(value).__name__)}
    return {"$type": type(value).__name__}


def append(area, value):
    rows = ACTIVE.setdefault(area, [])
    result = canonical(value)
    # Python equates True with 1; canonical bytes preserve that output distinction.
    if not rows or encoded(rows[-1]) != encoded(result):
        rows.append(result)


WATCHED = {name for _, name in TARGETS} | {"to_assertions"}
PLUGIN_UTILS = "ansible_collections.converg.verify.plugins.plugin_utils"
# Import each target's module before collecting code, so no target is missed for import order.
TARGET_MODULES = tuple(sorted({f"{PLUGIN_UTILS}.{file.removesuffix('.py')}" for file, _ in TARGETS}))


def unwrapped(value):
    """Yield the value and each function it wraps, following `__wrapped__` chains.

    A decorator made with functools.wraps leaves its wrapper on the module. The real function,
    whose frame holds the locals the recorder reads, is only reachable through `__wrapped__`.
    """
    seen = set()
    while value is not None and id(value) not in seen and len(seen) < 64:
        seen.add(id(value))
        yield value
        value = getattr(value, "__wrapped__", None)


def watched_codes():
    """Return the code objects of every watched function in the loaded plugin modules."""
    codes = set()
    for name, module in list(sys.modules.items()):
        if ".plugins.plugin_utils" not in name or module is None:
            continue
        for value in list(vars(module).values()):
            candidates = list(vars(value).values()) if isinstance(value, type) else [value]
            for candidate in candidates:
                for function in unwrapped(candidate):
                    code = getattr(function, "__code__", None)
                    if code is not None and code.co_name in WATCHED:
                        codes.add(code)
    return codes


def missing_targets(codes):
    """Name each target that no code object implements in its own plugin file."""
    found = {
        (code.co_filename.rsplit("/", 1)[-1], code.co_name)
        for code in codes
        if "/plugins/plugin_utils/" in code.co_filename
    }
    missing = [f"{file}:{name}" for file, name in TARGETS if (file, name) not in found]
    if not any(name == "to_assertions" for _, name in found):
        missing.append("to_assertions")
    return missing


def check_targets(codes):
    """Refuse to record when a target cannot be seen, so a lost area never passes silently."""
    missing = missing_targets(codes)
    if missing:
        raise RuntimeError(f"kit recorder cannot see {', '.join(missing)}")


def start_profile():
    """Use local return events when available; avoid profiling unrelated Python."""
    import importlib

    for module in TARGET_MODULES:
        importlib.import_module(module)
    codes = watched_codes()
    # Both paths record by code name and file, so both need every target to exist.
    check_targets(codes)
    if not hasattr(sys, "monitoring"):
        old = sys.getprofile()
        sys.setprofile(profile)
        return lambda: sys.setprofile(old)
    monitor = sys.monitoring
    tool = next(i for i in range(6) if monitor.get_tool(i) is None)
    monitor.use_tool_id(tool, "kit-recorder")

    def returned(code, offset, value):
        profile(sys._getframe(1), "return", value)

    monitor.register_callback(tool, monitor.events.PY_RETURN, returned)
    for code in codes:
        monitor.set_local_events(tool, code, monitor.events.PY_RETURN)

    def stop():
        for code in codes:
            monitor.set_local_events(tool, code, 0)
        monitor.register_callback(tool, monitor.events.PY_RETURN, None)
        monitor.free_tool_id(tool)

    return stop


def profile(frame, event, result):
    if event != "return" or ACTIVE is None or result is None:
        return
    filename = frame.f_code.co_filename
    if "/plugins/plugin_utils/" not in filename:
        return
    name = frame.f_code.co_name
    area = TARGETS.get((filename.rsplit("/", 1)[-1], name))
    local = frame.f_locals
    remember_id(local.get("run_id"))
    plan = local.get("plan")
    if isinstance(plan, Mapping):
        remember_id(plan.get("run_id"))
    if name == "to_assertions":
        from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask

        # Keep identical inputs from different tasks distinct. Standalone adapter
        # tests have no enclosing captured task and explicitly record null here.
        caller, task = frame.f_back, None
        while caller is not None:
            candidate = caller.f_locals.get("task")
            if isinstance(candidate, CapturedTask):
                task = candidate
                break
            caller = caller.f_back
        bound = local.get("binding")
        append(
            "assertion_sets",
            {
                "task": None if task is None else task.sequence,
                "action": None if task is None else task.action,
                "binding": None if bound is None else [bound.category, bound.platform],
                "host": local.get("host", local.get("device")),
                "fields": local.get("fields"),
                "assertions": result,  # Assertions, resets and blocks retain task order.
            },
        )
    elif area == "classification":
        from ansible_collections.converg.verify.plugins.plugin_utils import adapters

        task = local["task"]
        adapter = adapters.for_action(task.action)
        append(
            area,
            {
                "task": task,
                "hosts": local["network_hosts"],
                "result": result,
                "adapter": None if adapter is None else [adapter.category.name, adapter.platform],
                "binding": None
                if local.get("binding") is None
                else [local["binding"].category, local["binding"].platform],
            },
        )
    elif area == "coverage":
        append(area, {"task": local["task"].sequence, "leaves": result})
    elif area == "published":
        from ansible_collections.converg.verify.plugins.plugin_utils import artifact

        replay = artifact.recomputed_result(local["decision"], local["body"])
        append(area, {"body": local["body"], "decision": local["decision"], "replay": replay})
    elif area in ("row_outcomes", "set_row_outcomes"):
        append(area, {"row": local.get("row"), "result": result})
    elif area:
        append(area, result)


def record_fixture_read(path):
    # Pytest reads test source when its compiled cache is missing. Exclude that
    # loader read so cache state cannot change the recorded fixture dependencies.
    if sys._getframe(2).f_globals.get("__name__") == "_pytest.assertion.rewrite":
        return
    try:
        relative = str(path.resolve().relative_to(ROOT))
    except (ValueError, TypeError):
        return
    if relative.startswith(("tests/unit/fixtures/", "tests/integration/", "extensions/molecule/")):
        caller = inspect.currentframe().f_back
        while caller:
            owner = caller.f_code.co_filename
            if "/tests/" in owner and (ACTIVE is None or caller.f_code.co_name == "<module>"):
                READS.setdefault(owner, set()).add(relative)
            caller = caller.f_back
        if ACTIVE is not None:
            ACTIVE.setdefault("fixtures", set()).add(relative)


def tracked_read(path, *args, **kwargs):
    result = ORIGINAL_READ(path, *args, **kwargs)
    record_fixture_read(path)
    return result


def tracked_read_bytes(path, *args, **kwargs):
    result = ORIGINAL_READ_BYTES(path, *args, **kwargs)
    record_fixture_read(path)
    return result


def pytest_addoption(parser):
    parser.addoption("--kit-output")
    parser.addoption("--kit-oracle", action="store_true")


def pytest_configure(config):
    global ROOT, CLOCK_DIRECTORY, CLOCK_SOURCE_SHA256
    ROOT = Path(os.environ.get("KIT_SOURCE_ROOT", str(config.rootpath))).resolve()
    if Path(config.rootpath).resolve() != ROOT:
        raise pytest.UsageError("recording root differs from the requested source checkout")
    if os.environ.get("PYTHONHASHSEED") != "0" or sys.flags.hash_randomization:
        raise pytest.UsageError("kit recording requires a fresh process with PYTHONHASHSEED=0")
    for path in (
        ROOT / "tests/unit",
        ROOT / "tests/integration",
        Path.home() / ".ansible/collections",
    ):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    Path.read_text = tracked_read
    Path.read_bytes = tracked_read_bytes
    secrets.token_hex = fixture_token_hex
    from tests.kit.runtime import prepare

    output = Path(config.getoption("--kit-output"))
    CLOCK_DIRECTORY = output.with_name(output.name + "-runtime")
    CLOCK_SOURCE_SHA256 = prepare(ROOT, CLOCK_DIRECTORY)
    subprocess.run = fixture_subprocess


def registry_snapshot():
    from ansible_collections.converg.verify.plugins.plugin_utils import (
        bindings,
        catalogue,
        categories,
        packs,
        preservation,
    )

    # Registry order, read order, adapter order and kind order are semantic.
    return {
        "categories": list(categories.REGISTRY),  # Category registration order.
        "bindings": [
            [b.category, b.platform] for b in bindings.declared()
        ],  # Binding registration order.
        "platforms": list(packs.REGISTRY),  # Platform registration order.
        # Shared reads and action dispatch retain declaration order.
        "shared_reads": [
            {"platform": name, "reads": canonical(p.shared_reads)}
            for name, p in packs.REGISTRY.items()
        ],
        "adapters": [
            {"binding": [b.category, b.platform], "actions": list(b.adapters)}
            for b in bindings.declared()
        ],
        # Category declarations preserve attribute, fact and kind order.
        "declarations": [
            {"name": name, "category": canonical(c)} for name, c in categories.REGISTRY.items()
        ],
        "reads": [
            {"binding": [b.category, b.platform], "reads": canonical(b.reads)}
            for b in bindings.declared()
        ],
        # Derived family ownership retains the core traversal order.
        "preservation_ownership": [
            {"category": category.name, "cell": canonical(cell)}
            for category, cell in preservation._declared_domains()
        ],
        "preservation": [
            {"category": name, "ownership": canonical(c.preservation)}
            for name, c in categories.REGISTRY.items()
        ],
        "catalogue": {name: catalogue.render(name) for name in categories.names()},
    }


def pytest_sessionstart(session):
    session.config._kit_started = time.perf_counter()
    if hasattr(session.config, "workerinput"):
        return
    target = Path(session.config.getoption("--kit-output"))
    target.mkdir(parents=True, exist_ok=True)
    (target / "corpus.json").write_bytes(encoded(corpus(ROOT)))
    (target / "known-defects.json").write_bytes(encoded(known_defects(ROOT)))
    # conftest establishes the collection import tree after sessionstart.


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    global ACTIVE
    RUNTIME_IDS.clear()
    NONCES.clear()
    nodeid = case_nodeid(item)
    ACTIVE = {"nodeid": nodeid, "fixtures": set(), "provenance": "SYNTHETIC test scenario"}
    integration = nodeid.startswith("tests/integration/")
    if integration:
        base = item.config._tmp_path_factory.getbasetemp().resolve()
        before = integration_outputs(base)
    if item.config.getoption("--kit-oracle"):
        ACTIVE["parameters"] = canonical(getattr(getattr(item, "callspec", None), "params", {}))
        ACTIVE["test_file_sha256"] = hashlib.sha256(item.path.read_bytes()).hexdigest()
        ACTIVE["removal_test"] = bool(
            re.search(
                r"\b(deleted|overridden|purged|replaced|removal_scope)\b",
                inspect.getsource(item.function),
            )
        )
    stop = start_profile()
    yield
    stop()
    if integration:
        # Include setup and teardown writes. Fixture caches may be cleared at teardown,
        # so keep the roots found while the test's fixture values are still available.
        roots = getattr(item, "_kit_roots", ())
        for path, state in integration_outputs(base).items():
            if before.get(path) != state and not any(path.is_relative_to(root) for root in roots):
                ACTIVE.setdefault("recordings", []).append(
                    {"recording_error": "unreached_output", "path": str(path.relative_to(base))}
                )
        ACTIVE["recordings"] = sorted(ACTIVE.get("recordings", []), key=encoded)
    for module in list(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename and filename in READS and filename == str(item.path):
            ACTIVE["fixtures"].update(READS[filename])
    record = canonical(ACTIVE)
    ACTIVE = None
    meaningful = set(TARGETS.values()) | {"assertion_sets", "recordings"}
    if not item.config.getoption("--kit-oracle") and not (
        meaningful & record.keys() or record["fixtures"] or record.get("xfail")
    ):
        return
    target = Path(item.config.getoption("--kit-output"))
    if not (target / "registry.json").exists():
        (target / "registry.json").write_bytes(encoded(registry_snapshot()))
    filename = nodeid.split("::")[0].replace("/", "_").removesuffix(".py")
    case_id = hashlib.sha256(nodeid.encode()).hexdigest()[:16]
    path = target / "cases" / filename / (case_id + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encoded(record))


def pytest_runtest_logreport(report):
    if ACTIVE is not None:
        ACTIVE.setdefault("test_outcome", {})[report.when] = report.outcome
        if getattr(report, "wasxfail", None):
            ACTIVE["xfail"] = report.wasxfail


def case_nodeid(item):
    """Use the source path so worker import layout cannot rename corpus cases."""
    path = str(item.path.resolve().relative_to(ROOT))
    return path + "::" + item.nodeid.split("::", 1)[1]


def pytest_collection_finish(session):
    from ansible_collections.converg.verify.plugins.plugin_utils import classify

    from tests.kit.fixtures import compute_tasks, task_streams
    from tests.kit.probes import snapshot as probe_snapshot
    from tests.kit.vendor import vendor_snapshot

    if Path(classify.__file__).resolve() != ROOT / "plugins/plugin_utils/classify.py":
        raise pytest.UsageError("product imports resolve outside the requested source checkout")

    target = Path(session.config.getoption("--kit-output"))
    # Test corpus membership is unordered; product return values remain ordered.
    if session.items:
        (target / "collection.json").write_bytes(
            encoded(sorted(case_nodeid(item) for item in session.items))
        )
    (target / "registry.json").write_bytes(encoded(registry_snapshot()))
    (target / "vendor.json").write_bytes(encoded(vendor_snapshot()))
    (target / "probes.json").write_bytes(encoded(canonical(probe_snapshot())))
    if session.config.getoption("--kit-oracle"):
        from tests.kit.held import snapshot as held_snapshot

        (target / "held-probes.json").write_bytes(encoded(canonical(held_snapshot())))
    (target / "task-streams.json").write_bytes(
        encoded({path: canonical(compute_tasks(records)) for path, records in task_streams(ROOT)})
    )


def fixture_roots(item):
    """Find only temporary directories owned by this test and its fixtures."""
    roots = set()
    seen = set()
    base = item.config._tmp_path_factory.getbasetemp().resolve()

    def visit(value, depth=0):
        if id(value) in seen or depth > 5:
            return
        seen.add(id(value))
        # These pytest services expose the whole session, not a fixture-owned run.
        if isinstance(
            value, (pytest.FixtureRequest, pytest.TempPathFactory, type)
        ) or inspect.ismodule(value):
            return
        if isinstance(value, Path):
            if value.is_dir() and base in value.resolve().parents:
                roots.add(value.resolve())
        elif isinstance(value, Mapping):
            for key, child in value.items():
                visit(key, depth + 1)
                visit(child, depth + 1)
        elif isinstance(value, (tuple, list, set, frozenset)):
            for child in value:
                visit(child, depth + 1)
        elif is_dataclass(value):
            for field in fields(value):
                visit(getattr(value, field.name), depth + 1)
        else:
            for child in getattr(value, "__dict__", {}).values():
                visit(child, depth + 1)
            for owner in type(value).__mro__:
                slots = owner.__dict__.get("__slots__", ())
                for name in (slots,) if isinstance(slots, str) else slots:
                    if name.startswith("__") and not name.endswith("__"):
                        name = "_" + owner.__name__.lstrip("_") + name
                    visit(getattr(value, name, None), depth + 1)

    for value in item.funcargs.values():
        visit(value)
    # The request retains definitions for dynamically requested and reused fixtures.
    for definition in getattr(getattr(item, "_request", None), "_fixture_defs", {}).values():
        if definition.cached_result is not None:
            visit(definition.cached_result[0])
    return [path for path in sorted(roots) if not any(other in path.parents for other in roots)]


def integration_outputs(base):
    """Fingerprint output file metadata without reading or recording other tests' data."""
    outputs = {}
    for directory, _, names in os.walk(base):
        for name in names:
            if name not in {"plan.json", "tasks.jsonl"} and not (
                name.startswith("converg-") and name.endswith(".json")
            ):
                continue
            path = Path(directory) / name
            try:
                # Refusal tests leave dangling links; inventory the link itself.
                stat = path.lstat()
            except FileNotFoundError:
                continue  # A file removed during the scan is no longer an output.
            outputs[path] = (stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
    return outputs


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    yield
    if not case_nodeid(item).startswith("tests/integration/"):
        return
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding

    from tests.kit.fixtures import compute_tasks

    recordings = []
    item._kit_roots = fixture_roots(item)
    copies = copied_runs(item)
    for root in item._kit_roots:
        # Fixture discovery order must not depend on the host filesystem.
        # Calls and task lists within each recording retain their execution order.
        for path in fixture_paths(root, "plan.json", item.path, copies=copies):
            try:
                plan = json.loads(path.read_text())
                tasks = path.with_name("tasks.jsonl")
                records = (
                    [json.loads(line) for line in tasks.read_text().splitlines()]
                    if tasks.exists()
                    else []
                )
                fragments = [
                    json.loads(p.read_text())
                    for p in sorted(path.parent.glob("observations_*.json"))
                ]
                documents = [
                    json.loads(p.read_text()) for p in sorted(path.parent.glob("baseline_*.json"))
                ]
                decision = deciding.reconcile(plan, fragments, baseline=documents)
                body, _ = deciding.build_body_and_counts(plan, [*fragments, *documents])
                public = artifact.recomputed_result(decision, body)
                hosts = {
                    host: {"converg_platform": platform}
                    for host, platform in plan.get("packs", {}).items()
                }
                recordings.append(
                    canonical(
                        {
                            "tasks": compute_tasks(records, hosts) if records else None,
                            "sealed": plan,
                            "replay": public,
                        }
                    )
                )
            except (ValueError, KeyError, TypeError, artifact.ArtifactError) as error:
                recordings.append(
                    {"recording_error": type(error).__name__, "detail": canonical(str(error))}
                )
        # Callback-only integration tests publish tasks without sealing a plan.
        # Their capture streams still need classification, coverage and intent.
        for path in fixture_paths(root, "tasks.jsonl", item.path, copies=copies):
            if path.with_name("plan.json").exists():
                continue
            try:
                records = [
                    json.loads(line) for line in path.read_text().splitlines() if line.strip()
                ]
                recordings.append(canonical({"tasks": compute_tasks(records)}))
            except (ValueError, KeyError, TypeError) as error:
                recordings.append(
                    {"recording_error": type(error).__name__, "detail": canonical(str(error))}
                )
        for path in fixture_paths(root, "converg-*.json", item.path, copies=copies):
            try:
                payload = json.loads(path.read_text())
                if payload.get("schema_version") == "converg.v1":
                    recordings.append(canonical({"artifact": payload}))
            except (ValueError, AttributeError):
                continue
    # Independent artifacts form a set. Their rows, reads and assertions retain order.
    ACTIVE["recordings"] = sorted(recordings, key=encoded)


def pytest_assertion_pass(item, lineno, orig, expl):
    if ACTIVE is not None and item.config.getoption("--kit-oracle"):
        # Expressions and parameter values identify the asserted expectation. The
        # observed verdicts and row outcomes are recorded separately by the profiler.
        ACTIVE.setdefault("assertions", []).append({"line": lineno, "expression": orig})


def pytest_sessionfinish(session, exitstatus):
    if hasattr(session.config, "workerinput"):
        return
    target = Path(session.config.getoption("--kit-output"))
    metrics = {
        "exit_status": int(exitstatus),
        "python_hash_seed": os.environ.get("PYTHONHASHSEED"),
        "fixture_tokens": "deterministic",
        "fixture_clock_sha256": CLOCK_SOURCE_SHA256,
        "fixture_driver_sha256": hashlib.sha256(
            ORIGINAL_READ_BYTES(Path(__file__).with_name("runtime.py"))
        ).hexdigest(),
        "fixture_host_forks": 1,
        "source_root": str(ROOT),
        "source_sha256": source_fingerprint(ROOT),
        "seconds": time.perf_counter() - session.config._kit_started,
        "tests_collected": session.testscollected,
        "selection": session.config.args,
        "snapshot_bytes": sum(path.stat().st_size for path in target.rglob("*.json")),
        "snapshot_files": sum(1 for _ in target.rglob("*.json")),
    }
    target.with_name(target.name + "-metrics.json").write_bytes(encoded(metrics))


def pytest_unconfigure(config):
    Path.read_text = ORIGINAL_READ
    Path.read_bytes = ORIGINAL_READ_BYTES
    secrets.token_hex = ORIGINAL_TOKEN_HEX
    subprocess.run = ORIGINAL_RUN
