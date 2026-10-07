"""Compound security regressions restore every source, including on test failure."""
import json
import runpy
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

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

    def run(command, **kwargs):
        calls.append(command)
        assert command[:3] == ['setsid', '-w', '.venv-dev/bin/python']
        assert all(Path(name).read_text() == 'mutated\n' for name in ('contract.py', 'domain.py'))
        assert len(list(tmp_path.glob('*.guard-proof-restore'))) == 2
        if outcome == 'timeout':
            raise subprocess.TimeoutExpired(command, 60)
        return SimpleNamespace(returncode=1 if outcome == 'caught' else 0,
                               stdout='FAILED probe' if outcome == 'caught' else 'passed', stderr='')

    monkeypatch.setattr(runner['subprocess'], 'run', run)
    if outcome == 'timeout':
        with pytest.raises(subprocess.TimeoutExpired):
            runner['main'](['spec.json'])
    else:
        assert runner['main'](['spec.json']) == (0 if outcome == 'caught' else 1)
        results = json.loads((output / 'results.json').read_text())
        assert results[0]['caught'] == (outcome == 'caught')
    assert len(calls) == (0 if outcome == 'missing_anchor' else 1)
    assert all(Path(name).read_text() == 'original\n' for name in ('contract.py', 'domain.py'))
    assert not list(tmp_path.glob('*.guard-proof-restore'))
