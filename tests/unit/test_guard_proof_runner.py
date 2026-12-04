"""Compound security regressions restore every source, including on test failure."""
import json
import runpy
import subprocess
from pathlib import Path

import pytest
from test_guard_runner import _baseline_report

RUNNER = Path(__file__).parents[1] / 'guard_proofs' / 'run.py'


@pytest.mark.parametrize('outcome', ['caught', 'survived', 'timeout', 'missing_anchor'])
def test_compound_mutation_restores_every_file(monkeypatch, tmp_path, outcome):
    runner = runpy.run_path(str(RUNNER))
    monkeypatch.chdir(tmp_path)
    for name in ('contract.py', 'domain.py'):
        Path(name).write_text('original\n')
    spec = [['compound', ['contract.py', 'domain.py'],
             ['original', 'missing' if outcome == 'missing_anchor' else 'original'],
             ['mutated', 'mutated'], 'tests/unit/test_probe.py']]
    Path('spec.json').write_text(json.dumps(spec))
    output = tmp_path / 'evidence'
    output.mkdir()
    monkeypatch.setattr(runner['tempfile'], 'mkdtemp', lambda **kwargs: str(output))
    calls = []
    killed = []

    class Process:
        pid = 424242

        def __init__(self, command, **kwargs):
            calls.append(command)
            _baseline_report(command)
            assert command[:3] == ['setsid', '-w', '.venv-dev/bin/python']
            self.baseline = len(calls) == 1
            expected = 'original\n' if self.baseline else 'mutated\n'
            assert all(Path(name).read_text() == expected for name in ('contract.py', 'domain.py'))
            assert len(list(tmp_path.glob('*.guard-proof-restore'))) == (0 if self.baseline else 2)
            self.command = command
            self.returncode = None

        def communicate(self, timeout=None):
            if self.baseline:
                self.returncode = 0
                return 'passed', ''
            if outcome == 'timeout' and not killed:
                raise subprocess.TimeoutExpired(self.command, timeout)
            if outcome == 'timeout':
                self.returncode = -9
                return '', ''
            self.returncode = 1 if outcome == 'caught' else 0
            return ('FAILED probe' if outcome == 'caught' else 'passed'), ''

    monkeypatch.setattr(runner['subprocess'], 'Popen', Process)
    monkeypatch.setattr(runner['os'], 'killpg', lambda pid, sig: killed.append((pid, sig)))
    assert runner['main'](['--cold', 'spec.json']) == (0 if outcome == 'caught' else 1)
    results = json.loads((output / 'results.json').read_text())
    assert results[0]['caught'] == (outcome == 'caught')
    if outcome == 'timeout':
        assert results[0]['exit'] is None and 'TIMEOUT' in results[0]['note']
        assert killed == [(Process.pid, runner['signal'].SIGKILL)]
    else:
        assert killed == []
    assert len(calls) == (1 if outcome == 'missing_anchor' else 2)
    assert all(Path(name).read_text() == 'original\n' for name in ('contract.py', 'domain.py'))
    assert not list(tmp_path.glob('*.guard-proof-restore'))
