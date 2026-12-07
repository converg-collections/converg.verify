"""Anchor hand-built fixtures as if the controller had received their receipts."""
import hashlib
import json
import os
from copy import deepcopy
from functools import wraps
from pathlib import Path

from ansible_collections.converg.verify.plugins.plugin_utils import spool


def retain_inputs(build, captures):
    """Keep the exact task stream used to build a plan for a subsequent test spool."""
    @wraps(build)
    def captured(task_records, *args, **kwargs):
        plan = build(task_records, *args, **kwargs)
        if plan.proof:
            digest = plan.proof["source"]["capture"]["tasks_sha256"]
            captures[digest] = deepcopy(task_records)
        return plan

    return captured


def anchor_run(run, *, evidence_path=None):
    """Replace the test snapshot after fixture writes, including intentional defects.

    Production never re-anchors. Recomputing tests use this helper after a rewrite
    to prove their independent semantic checks still refuse an authentic defect.
    """
    previous = spool.ledger()
    hardening = (previous.hardening if previous is not None and previous.run_id == run.token
                 else spool.UNRECORDED_HARDENING)
    spool._LEDGER = spool.Ledger(run.token, os.getpid(), hardening=hardening)
    current = spool.require_ledger(run)
    for line in (run.path / spool.TASKS_FILE).read_bytes().splitlines(keepends=True):
        current.stream.update(line)
        current.stream_digests.append(current.stream.hexdigest())
    try:
        count = json.loads((run.path / 'seal.json').read_bytes())['record_count']
        current.sealed_tasks = (count, current.stream_digests[count])
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        pass
    for path in sorted(run.path.glob('*.json')):
        if evidence_path is not None and path == Path(evidence_path):
            continue
        spool.anchor_document(run, path.stem,
                              reported_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    if evidence_path is None and (run.path / 'verdict.json').exists():
        try:
            metadata = json.loads((run.path / 'verdict.json').read_bytes()).get('artifact', {})
            evidence_path = run.path / 'artifacts' / metadata['filename']
        except (ValueError, TypeError, AttributeError, KeyError):
            pass
    if evidence_path is not None and Path(evidence_path).is_file():
        spool.anchor_file(run, evidence_path,
                          reported_sha256=hashlib.sha256(Path(evidence_path).read_bytes()).hexdigest())

def legacy_writer(monkeypatch, record):
    """Use a distinct test action to exercise the reader for writers without leaf proof."""
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    action = 'test.probe.' + record['action'].rsplit('.', 1)[-1]
    monkeypatch.setitem(adapters._ADAPTERS, action, adapters.for_action(record['action']))
    return {**record, 'action': action}
