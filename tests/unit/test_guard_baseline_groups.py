"""File baselines decide exact nodes and rerun only missing evidence."""
import json
import shutil
from pathlib import Path

import pytest
from test_guard_runner import RUNNER, _load_runner


def test_grouping_keeps_file_and_node_order():
    assert _load_runner()._baseline_groups(['a.py::test[x y]', 'b.py::test', 'a.py::test[z]']) == [
        ['a.py::test[x y]', 'a.py::test[z]'], ['b.py::test']]


@pytest.mark.parametrize('code', [0, 1, None, 2])
@pytest.mark.parametrize('rerun_code', [0, 1])
def test_unreported_node_is_rerun_alone(tmp_path, monkeypatch, code, rerun_code):
    runner = _load_runner()
    nodes = ['a.py::test_ok', 'a.py::test_missing']
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        if len(calls) == 1:
            index = command.index('--guard-baseline-report')
            Path(command[index + 1]).write_text(json.dumps({
                'nodeid': nodes[0], 'outcomes': dict.fromkeys(('setup', 'call', 'teardown'), 'passed')}) + '\n')
            return code, '', ''
        assert command[-1] == nodes[1]
        assert nodes[0] not in command
        assert '-p' not in command
        return rerun_code, 'rerun output', ''

    monkeypatch.setattr(runner, '_run_test', run)
    failed, reruns, log = runner._baseline_group((0, nodes), tmp_path, timeout=2500)
    assert failed == ([nodes[0]] if code not in (0, 1) else []) + ([nodes[1]] if rerun_code else [])
    assert reruns == 1 and len(calls) == 2
    assert calls[0][1]['timeout'] == 3600
    assert calls[1][1]['timeout'] == 2500
    assert 'RERUN a.py::test_missing:' in log
    assert ('timeout' if code is None else f'missing record (group exit {code})') in log


@pytest.mark.parametrize('phase', ['setup', 'call', 'teardown'])
@pytest.mark.parametrize('code', [0, 1])
def test_reported_failure_is_not_decided_from_exit_code(tmp_path, monkeypatch, phase, code):
    runner = _load_runner()
    nodes = ['a.py::test_good', 'a.py::test_bad']

    def run(command, **kwargs):
        report = Path(command[command.index('--guard-baseline-report') + 1])
        records = []
        for node in nodes:
            outcomes = dict.fromkeys(('setup', 'call', 'teardown'), 'passed')
            if node == nodes[1]:
                outcomes[phase] = 'failed'
            records.append(json.dumps({'nodeid': node, 'outcomes': outcomes}))
        report.write_text('\n'.join(records))
        return code, '', ''

    monkeypatch.setattr(runner, '_run_test', run)
    failed, reruns, _ = runner._baseline_group((0, nodes), tmp_path)
    assert failed == [nodes[1]]
    assert reruns == 0


def test_plugin_round_trips_exact_parametrized_ids(tmp_path, monkeypatch):
    runner = _load_runner()
    root = tmp_path / 'source'
    root.mkdir()
    plugin = root / 'tests/guard_proofs/baseline_plugin.py'
    plugin.parent.mkdir(parents=True)
    shutil.copyfile(RUNNER.with_name('baseline_plugin.py'), plugin)
    (root / '.venv-dev').symlink_to((RUNNER.parents[2] / '.venv-dev').resolve())
    (root / 'pytest.ini').write_text('[pytest]\ndisable_test_id_escaping_and_forfeit_all_rights_to_community_support = True\n')
    (root / 'test_exact.py').write_text('''import pytest


@pytest.mark.parametrize('value', [True, False], ids=['[brackets] space λ', 'failure'])
def test_exact(value):
    assert value
''')
    monkeypatch.chdir(root)
    nodes = ['test_exact.py::test_exact[[brackets] space λ]', 'test_exact.py::test_exact[failure]']
    failed, reruns, log = runner._baseline_group((0, nodes), tmp_path)
    assert failed == nodes[1:]
    assert reruns == 0, log
    lines = [json.loads(line) for line in (tmp_path / 'baseline-group-0.jsonl').read_text().splitlines()]
    assert lines[0] == {'collected': nodes}
    records = lines[1:]
    assert [record['nodeid'] for record in records] == nodes
    assert records[0]['outcomes'] == dict.fromkeys(('setup', 'call', 'teardown'), 'passed')


PASSED = dict.fromkeys(('setup', 'call', 'teardown'), 'passed')
FAILED_CALL = {'setup': 'passed', 'call': 'failed', 'teardown': 'passed'}
PARTIAL = {'setup': 'passed', 'teardown': 'passed'}
CHILDREN = ['a.py::test_p[x]', 'a.py::test_p[y::z]']


def _group_with_children(tmp_path, monkeypatch, *, code, collected, records, rerun_code=0):
    """Run one baseline group for the bare node a.py::test_p with a fixed report."""
    runner = _load_runner()
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if len(calls) == 1:
            report = Path(command[command.index('--guard-baseline-report') + 1])
            lines = [] if collected is None else [json.dumps({'collected': collected})]
            lines += [json.dumps({'nodeid': nodeid, 'outcomes': outcomes}) for nodeid, outcomes in records]
            report.write_text('\n'.join(lines) + '\n')
            return code, '', ''
        assert command[-1] == 'a.py::test_p'
        return rerun_code, '', ''

    monkeypatch.setattr(runner, '_run_test', run)
    failed, reruns, log = runner._baseline_group((0, ['a.py::test_p']), tmp_path)
    return failed, reruns, log, len(calls)


@pytest.mark.parametrize('code', [0, 1])
def test_parametrized_node_passes_when_every_collected_child_passed(tmp_path, monkeypatch, code):
    failed, reruns, log, calls = _group_with_children(
        tmp_path, monkeypatch, code=code, collected=['a.py::test_other', *CHILDREN],
        records=[('a.py::test_other', FAILED_CALL), *[(child, PASSED) for child in CHILDREN]])
    assert (failed, reruns, calls) == ([], 0, 1)
    assert 'a.py::test_p: every collected child passed' in log


@pytest.mark.parametrize('case', ['no children', 'no collected ids', 'failed child', 'missing child',
                                  'partial child', 'group exit 2', 'group timeout', 'prefix only'])
@pytest.mark.parametrize('rerun_code', [0, 1])
def test_parametrized_node_without_full_child_evidence_is_rerun_alone(tmp_path, monkeypatch, case, rerun_code):
    code, collected = 0, list(CHILDREN)
    records = [(child, PASSED) for child in CHILDREN]
    if case == 'no children':
        collected, records = ['a.py::test_other'], [('a.py::test_other', PASSED)]
    elif case == 'no collected ids':
        collected = None
    elif case == 'failed child':
        records[1] = (CHILDREN[1], FAILED_CALL)
    elif case == 'missing child':
        records = records[:1]
    elif case == 'partial child':
        records[0] = (CHILDREN[0], PARTIAL)
    elif case == 'group exit 2':
        code = 2
    elif case == 'group timeout':
        code = None
    elif case == 'prefix only':
        # Another test whose name starts with the same text is not a child.
        collected = ['a.py::test_p_other[x]']
        records = [('a.py::test_p_other[x]', PASSED)]
    failed, reruns, log, calls = _group_with_children(
        tmp_path, monkeypatch, code=code, collected=collected, records=records, rerun_code=rerun_code)
    assert (reruns, calls) == (1, 2)
    assert failed == (['a.py::test_p'] if rerun_code else [])
    assert 'RERUN a.py::test_p:' in log


def test_plugin_reports_children_of_a_parametrized_node(tmp_path, monkeypatch):
    runner = _load_runner()
    root = tmp_path / 'source'
    root.mkdir()
    plugin = root / 'tests/guard_proofs/baseline_plugin.py'
    plugin.parent.mkdir(parents=True)
    shutil.copyfile(RUNNER.with_name('baseline_plugin.py'), plugin)
    (root / '.venv-dev').symlink_to((RUNNER.parents[2] / '.venv-dev').resolve())
    (root / 'pytest.ini').write_text('[pytest]\n')
    (root / 'test_children.py').write_text('''import pytest


@pytest.mark.parametrize('value', [1, 2])
def test_all_pass(value):
    assert value


@pytest.mark.parametrize('value', [1, 0])
def test_one_fails(value):
    assert value
''')
    monkeypatch.chdir(root)
    calls = []
    run_test = runner._run_test

    def run(command, **kwargs):
        calls.append(command[-1])
        return run_test(command, **kwargs)

    monkeypatch.setattr(runner, '_run_test', run)
    nodes = ['test_children.py::test_all_pass', 'test_children.py::test_one_fails']
    failed, reruns, log = runner._baseline_group((0, nodes), tmp_path)
    assert failed == nodes[1:]
    assert reruns == 1, log
    assert calls == [nodes[1], nodes[1]]
    assert 'test_children.py::test_all_pass: every collected child passed' in log
