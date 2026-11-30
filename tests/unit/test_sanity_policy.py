"""Require a written reason for every exception to the distribution gate."""

import fcntl
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest


def test_every_sanity_ignore_has_a_reason():
    path = Path(__file__).resolve().parents[1] / "sanity" / "ignore-2.20.txt"
    lines = path.read_text().splitlines()
    assert lines, "the deliberate exact-type checks need documented ignores"
    for number, line in enumerate(lines, start=1):
        rule, separator, reason = line.partition("#")
        assert rule.strip() and separator and reason.strip(), (
            f"{path.name}:{number}: each ignore needs a rule and a # reason"
        )


@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("exit_code", [0, 7])
def test_sanity_holds_or_reuses_the_gate_lock(tmp_path, held, exit_code):
    script = tmp_path / "scripts/sanity.sh"
    script.parent.mkdir()
    shutil.copy2(Path(__file__).resolve().parents[2] / "scripts/sanity.sh", script)
    binaries = tmp_path / ".venv-dev/bin"
    binaries.mkdir(parents=True)
    lock = tmp_path / "gate.lock"
    calls = tmp_path / "flock-args"
    fake_tool = f"#!{sys.executable}\n" + textwrap.dedent(f"""\
        import fcntl
        import os
        import sys
        from pathlib import Path

        assert os.environ['CONVERG_GATE_LOCK_HELD'] == '1'
        with open({str(lock)!r}, 'a') as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise AssertionError('sanity ran without holding the gate')
        name = Path(sys.argv[0]).name
        if name == 'python':
            print('3.11')
        elif name == 'ansible-galaxy' and 'install' in sys.argv:
            (Path(os.environ['ANSIBLE_COLLECTIONS_PATH']) / 'ansible_collections/converg/verify').mkdir(parents=True)
        elif name == 'ansible-test':
            sys.exit({exit_code})
        """)
    for name in ("python", "ansible-galaxy", "ansible-test"):
        tool = binaries / name
        tool.write_text(fake_tool)
        tool.chmod(0o755)
    wrapper = binaries / "flock"
    wrapper.write_text(f"#!{sys.executable}\n" + textwrap.dedent(f"""\
        import os
        import sys
        from pathlib import Path

        Path({str(calls)!r}).write_text(' '.join(sys.argv[1:]))
        os.execv({shutil.which('flock')!r}, ['flock', {str(lock)!r}, *sys.argv[2:]])
        """))
    wrapper.chmod(0o755)
    environment = {key: value for key, value in os.environ.items() if key != "CONVERG_GATE_LOCK_HELD"}
    environment["PATH"] = str(binaries) + os.pathsep + os.environ["PATH"]
    with lock.open("a") as handle:
        if held:
            fcntl.flock(handle, fcntl.LOCK_EX)
            environment["CONVERG_GATE_LOCK_HELD"] = "1"
        result = subprocess.run([str(script)], env=environment, capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == exit_code, (result.stdout, result.stderr)
    assert calls.exists() is not held
    if not held:
        assert calls.read_text() == f"/tmp/converg-gate.lock env CONVERG_GATE_LOCK_HELD=1 {script}"
    with lock.open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_sanity_runs_unlocked_where_flock_is_missing(tmp_path):
    """macOS has no flock command; the gate then runs without the lock and says so."""
    script = tmp_path / "scripts/sanity.sh"
    script.parent.mkdir()
    shutil.copy2(Path(__file__).resolve().parents[2] / "scripts/sanity.sh", script)
    binaries = tmp_path / ".venv-dev/bin"
    binaries.mkdir(parents=True)
    fake_tool = f"#!{sys.executable}\n" + textwrap.dedent("""\
        import os
        import sys
        from pathlib import Path

        assert 'CONVERG_GATE_LOCK_HELD' not in os.environ
        name = Path(sys.argv[0]).name
        if name == 'python':
            print('3.11')
        elif name == 'ansible-galaxy' and 'install' in sys.argv:
            (Path(os.environ['ANSIBLE_COLLECTIONS_PATH']) / 'ansible_collections/converg/verify').mkdir(parents=True)
        """)
    for name in ("python", "ansible-galaxy", "ansible-test"):
        tool = binaries / name
        tool.write_text(fake_tool)
        tool.chmod(0o755)
    # A PATH with only the commands the script needs, and no flock.
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("bash", "dirname", "mktemp", "rm"):
        (tools / name).symlink_to(shutil.which(name))
    environment = {key: value for key, value in os.environ.items() if key != "CONVERG_GATE_LOCK_HELD"}
    environment["PATH"] = str(tools)
    result = subprocess.run([str(script)], env=environment, capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "flock not found; running without the /tmp/converg-gate.lock lock" in result.stderr
