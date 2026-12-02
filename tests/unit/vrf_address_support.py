# SPDX-License-Identifier: GPL-3.0-or-later
"""Address claims through capture, seal, observe, publish, replay and enforce."""
from time import monotonic
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    deciding,
    observing,
    planning,
    proof,
    spool,
)
from support.ledger import anchor_run
from test_deciding import action, enforce_action
from test_seal_logic import HOSTVARS
from test_vrf_categories import task

ADDRESS = 'vrf_interface.address'
ADDRESS_NAMES = {'ipv4', 'ipv4_secondary', 'ipv6_addresses', 'ipv6_link_local', 'ipv6_eui_prefixes'}


def l3_args(name='Loopback101', state='merged', **values):
    return {'config': [{'name': name, **values}], 'state': state}


def l3_task(vendor, **kwargs):
    return task(vendor, 'l3_interfaces', l3_args(**kwargs))


def run_addresses(monkeypatch, tmp_path, records, raw, *, deadline=120.0, required=3, preservation=False):
    """Seal the transcript, reload its JSON, observe, publish, replay and enforce."""
    ordered = [{**record, 'sequence': index} for index, record in enumerate(records, 1)]
    policy = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=deadline, required_samples=required)
    plan = planning.build_plan(ordered, HOSTVARS, sampling_policy=policy, preservation_enabled=preservation)
    assert not plan.problems, plan.problems
    tmp_path.mkdir(parents=True, exist_ok=True)
    spool.close_run()
    spool.clear_capture_failure()
    run = spool.open_run(base_dir=tmp_path / 'spool')
    if any(proof.is_migrated(record['action']) for record in ordered):
        # Decide checks the proof against the sealed task stream, so the spool holds the
        # tasks the plan was built from, as a real capture does.
        for record in ordered:
            spool.append_task(run, record)
    spool.seal_run(run)
    clock = SimpleNamespace(value=monotonic())
    plan.run_id, plan.observation_started_at = run.token, clock.value
    spool.write_document(run, 'plan', {**plan.to_dict(), 'digest': plan.digest()})
    anchor_run(run)
    sealed = spool.read_anchored(run, 'plan')
    calls = []
    observe_device = observing.observe_device

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            clock.value += 0.01
            calls.append(command)
            answer = raw[command]
            return answer[min(calls.count(command), len(answer)) - 1] if isinstance(answer, list) else answer

    def observe(*args, **kwargs):
        return observe_device(*args, **kwargs, now=lambda: clock.value,
                              sleep=lambda seconds: setattr(clock, 'value', clock.value + seconds))

    with monkeypatch.context() as context:
        context.setattr(observing, 'observe_device', observe)
        context.setattr(observe_action, 'Connection', FixtureConnection)
        observer = action(observe_action, context)
        observer._task.delegate_to = ordered[0]['host']
        observer._connection = SimpleNamespace(socket_path='fixture-socket')
        observer.run()
        anchor_run(run)
        fragment = spool.read_anchored(run, observing.observation_document_name(ordered[0]['host']))
        result = deciding.reconcile(sealed, [fragment])
        body, _ = deciding.build_body_and_counts(sealed, [fragment])
        written = artifact.write(tmp_path / 'written', sealed['run_id'], result, body, {})
        assert written.path.is_file()
        assert artifact.recomputed_result(result, body)['status'] == result.status
        action(decide_action, context).run()
        anchor_run(run)
        if result.status == 'PASS':
            assert action(enforce_action, context).run()['converg_status'] == 'PASS'
        else:
            with pytest.raises(AnsibleError):
                action(enforce_action, context).run()
    spool.close_run()
    rounds = max(len(item['rounds']) for item in fragment['observations'])
    return SimpleNamespace(plan=plan, fragment=fragment, result=result, rounds=rounds, calls=calls)


def address_item(plan):
    return next(item for item in plan.obligations if item.kind == ADDRESS)


def address_fields(plan):
    item = address_item(plan)
    return SimpleNamespace(expected=item.to_dict()['expected'], rows={row.field: row for row in item.rows})
