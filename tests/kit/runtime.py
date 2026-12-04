"""Deterministic fixture clocks for recorded Ansible subprocesses.

The clock class is copied verbatim from the existing observation test fixture.
Only Converg and the committed replay transport see it. Ansible, sockets and
subprocess timeouts continue to use the real clock.

Reads do not advance the fixture clock, so the fixture time left before a
deadline says nothing about how long a real socket may wait. A socket wait that
Converg sets from that time gets at least the default read limit of real time.
Otherwise a read that starts a float rounding step before the deadline gets a
1 ms real wait, and the result depends on machine load.
"""

import ast
import hashlib
import os
from pathlib import Path

CLOCK_DRIVER = """
import fcntl
import os
import socket
import sys
import time

_real_now, _real_sleep = time.monotonic, time.sleep
_real_socket_timeout = socket.setdefaulttimeout
# The sampling policy's default read limit, in real seconds.
READ_WAIT = 30.0

def _fixture_call():
    filename = sys._getframe(2).f_code.co_filename
    return (filename.startswith(PRODUCT_ROOT + "/plugins/")
            or "/ansible_collections/converg/verify/plugins/" in filename
            or filename.endswith("/tests/integration/support/capture_replay.py"))

def _advance(seconds=0):
    with open(os.environ["KIT_FIXTURE_CLOCK"], "a+") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        stream.seek(0)
        clock = Clock()
        clock.seconds = float(stream.read() or "0")
        clock.sleep(seconds)
        stream.seek(0)
        stream.truncate()
        stream.write(repr(clock.now()))
        stream.flush()
        return clock.now()

def now():
    if not _fixture_call():
        return _real_now()
    # Paired callback boundaries must have positive elapsed time even when the
    # captured task performs no sampling sleep. Observation reads do not tick.
    capture = sys._getframe(1).f_code.co_filename.endswith("/plugins/callback/capture.py")
    return _advance(0.000001 if capture else 0)

def sleep(seconds):
    if _fixture_call():
        _advance(seconds)
    else:
        _real_sleep(seconds)

def setdefaulttimeout(seconds):
    if seconds is not None and _fixture_call():
        seconds = max(seconds, READ_WAIT)
    _real_socket_timeout(seconds)

time.monotonic, time.sleep = now, sleep
socket.setdefaulttimeout = setdefaulttimeout
"""

SITE_CUSTOMIZE = """import os
import runpy
import kit_fixture_clock

# Keep the existing cluster HTTP fixture installed in its subprocesses.
previous = os.environ.get("KIT_PREVIOUS_SITE_CUSTOMIZE")
if previous:
    runpy.run_path(previous)
"""


def prepare(root, directory):
    source = (root / "tests/unit/test_observing.py").read_text()
    clock = next(
        node
        for node in ast.parse(source).body
        if isinstance(node, ast.ClassDef) and node.name == "Clock"
    )
    clock_source = ast.get_source_segment(source, clock)
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "kit_fixture_clock.py": f"PRODUCT_ROOT = {str(root)!r}\n\n{clock_source}\n" + CLOCK_DRIVER,
        "sitecustomize.py": SITE_CUSTOMIZE,
    }
    for name, contents in files.items():
        temporary = directory / f"{name}.{os.getpid()}"
        temporary.write_text(contents)
        temporary.replace(directory / name)
    return hashlib.sha256(clock_source.encode()).hexdigest()


def environment(original, *, command, cwd, nodeid, directory):
    if not isinstance(command, (list, tuple)) or not command:
        return original
    if Path(command[0]).name != "ansible-playbook":
        return original
    result = dict(os.environ if original is None else original)
    paths = result.get("PYTHONPATH", "").split(os.pathsep)
    previous = next(
        (
            str(Path(path) / "sitecustomize.py")
            for path in paths
            if path and (Path(path) / "sitecustomize.py").is_file()
        ),
        None,
    )
    if previous:
        result["KIT_PREVIOUS_SITE_CUSTOMIZE"] = previous
    scope = result.get("CONVERG_CAPTURE_DIR", str(cwd or Path.cwd()))
    # Separate independent subprocess scenarios; commands sharing a spool also
    # share their fixture clock across baseline, change and verification plays.
    key = hashlib.sha256((nodeid + "\0" + scope).encode()).hexdigest()
    result["KIT_FIXTURE_CLOCK"] = str(directory / key)
    result["PYTHONPATH"] = os.pathsep.join([str(directory), *paths])
    # Configuration completion across hosts has no ordering contract. A fixed
    # input schedule makes captured sequences stable; product row order is kept.
    result["ANSIBLE_FORKS"] = "1"
    return result
