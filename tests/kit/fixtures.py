"""Discover persisted task streams and run their normal planning path."""

import json
import sys
from pathlib import Path

from scripts.kit_snapshot import SOURCES


def task_streams(root):
    for source in SOURCES:
        for path in sorted((root / source).rglob("*")):
            if not path.is_file() or path.suffix not in (".json", ".jsonl"):
                continue
            try:
                data = (
                    [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
                    if path.suffix == ".jsonl"
                    else json.loads(path.read_text())
                )
            except ValueError:
                continue  # Some committed device responses are intentionally invalid JSON.
            if isinstance(data, dict):
                records = (
                    [data]
                    if {"sequence", "action", "host"} <= data.keys()
                    or {"hook", "action", "args", "payload"} <= data.keys()
                    else data.get("tasks", [])
                )
            else:
                records = data
            if (
                isinstance(records, list)
                and records
                and all(
                    isinstance(row, dict)
                    and (
                        {"sequence", "action", "host"} <= row.keys()
                        or {"hook", "action", "args", "payload"} <= row.keys()
                    )
                    for row in records
                )
            ):
                yield str(path.relative_to(root)), records


def compute_tasks(records, hostvars=None):
    from ansible_collections.converg.verify.plugins.plugin_utils import (
        adapters,
        bindings,
        classify,
        planning,
    )
    from test_observing import Clock

    clock = Clock()
    if records and "hook" in records[0]:
        records = callback_tasks(records)
    hostvars = dict(hostvars or {})
    for row in records:
        adapter = adapters.for_action(row["action"])
        if adapter and row["host"] not in hostvars:
            hostvars[row["host"]] = {"converg_platform": adapter.platform}
    normalized = [
        {
            **row,
            "timestamp": "",
            "task_uuid": "",
            "source": Path(row.get("source", "")).name,
            "started_at": None,
            "ended_at": None,
            "started_monotonic": clock.now(),
            "ended_monotonic": clock.now(),
        }
        for row in records
    ]
    tasks = [planning.captured_task(row) for row in normalized]
    hosts = planning.network_hosts(hostvars)
    classified = [classify_task(task, hosts) for task in tasks]
    classes = [result for result, _ in classified]
    assertions = []
    for task, result in zip(tasks, classes):
        adapter = adapters.for_action(task.action)
        assertions.append(
            adapter.to_assertions(
                task.host,
                task.to_dict()["fields"],
                bindings.get(adapter.category.name, adapter.platform),
            )
            if result.klass == classify.SUPPORTED_CONFIG
            else []
        )
    return {
        "classification": [
            {"result": result, "binding": binding} for result, binding in classified
        ],
        "assertion_sets": assertions,
        "coverage": [classify.coverage_for(task, result) for task, result in zip(tasks, classes)],
        "plan": planning.build_plan(normalized, hostvars),
    }


def callback_tasks(records):
    """Use the same callback fixture as the recorded Kubernetes intake tests."""
    import tempfile

    import pytest
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    from test_capture import callback
    from test_cluster_intake import send

    with (
        tempfile.TemporaryDirectory(prefix="kit-callback-") as directory,
        pytest.MonkeyPatch.context() as monkeypatch,
    ):
        capture = callback.__wrapped__(Path(directory), monkeypatch)
        instance = next(capture)
        try:
            for record in records:
                send(instance, record)
            return spool.read_tasks(spool.current_run())
        finally:
            capture.close()


def classify_task(task, hosts):
    """Observe the binding actually reached by classify, including early refusals."""
    from ansible_collections.converg.verify.plugins.plugin_utils import classify

    chosen = None
    previous = sys.getprofile()

    def returned(frame, event, value):
        nonlocal chosen
        if event == "return" and frame.f_code is classify.classify.__code__:
            binding = frame.f_locals.get("binding")
            chosen = None if binding is None else [binding.category, binding.platform]
        if previous is not None:
            previous(frame, event, value)

    sys.setprofile(returned)
    try:
        result = classify.classify(task, hosts)
    finally:
        sys.setprofile(previous)
    return result, chosen
