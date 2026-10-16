"""Run one deliberate source mutation at a time and always restore the file.

Run from the repository root with .venv-dev/bin/python. Arguments are JSON
mutation definition paths. A compound mutation uses equal-length lists for its
filename, old-text and new-text fields. Logs and results are written under /tmp. Exit one
means a mutation was not caught, an anchor was missing, or a test did not run.

The runner has two properties:

Crash safety. A mutation is written to the source file, so an interrupted run
could leave the tree broken and every later test would measure that instead of
the real code. Before mutating, the original bytes are written to a sidecar;
the sidecar is removed only after a successful restore. On startup any sidecar
left by a previous run is restored first.

No early abort. A missing anchor is a reported failure and the sweep continues,
so every spec runs and a partial result never reads as a complete one. A test
run that takes longer than TIMEOUT seconds is stopped with its whole process
group, reported as TIMEOUT and NOT CAUGHT, and the sweep continues. A timeout is
never counted as caught, so it also makes the sweep exit one.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SIDECAR = ".guard-proof-restore"
TIMEOUT = 300


def _recover() -> None:
    """Restore any source left mutated by an interrupted run."""
    for sidecar in Path().rglob(f"*{SIDECAR}"):
        target = sidecar.with_name(sidecar.name[: -len(SIDECAR)])
        target.write_text(sidecar.read_text())
        sidecar.unlink()
        print(f"recovered {target} from an interrupted run", flush=True)


def _run_test(command: list[str]) -> tuple[int | None, str, str]:
    """Run one guard's test; return its exit code (None past TIMEOUT), stdout and stderr."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        stdout, stderr = process.communicate(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        # setsid made the test its own process group; stop all of it so no part
        # keeps running against the next guard's mutation.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.wait()
            stdout, stderr = "", ""
        return None, stdout, stderr + f"\nTIMEOUT after {TIMEOUT} s\n"
    return process.returncode, stdout, stderr


def main(paths: list[str]) -> int:
    _recover()
    output = Path(tempfile.mkdtemp(prefix="converg-guard-proof-"))
    results = []
    for spec in paths:
        entries = json.loads(Path(spec).read_text())
        if not isinstance(entries, list) or not all(
            isinstance(item, list) and len(item) == 5 for item in entries
        ):
            print(f"{spec}: not a mutation specification, skipped", flush=True)
            continue
        for name, filename, old, new, test in entries:
            edits = list(zip(filename, old, new, strict=True)) if isinstance(filename, list) else [(filename, old, new)]
            originals = {Path(filename): Path(filename).read_text() for filename, _, _ in edits}
            if len(originals) != len(edits) or any(originals[Path(filename)].count(old) != 1 for filename, old, _ in edits):
                results.append({"guard": name, "caught": False, "exit": None,
                                "note": "anchor missing or ambiguous"})
                print(f"{name} ANCHOR MISSING", flush=True)
                continue
            sidecars = {path: path.with_name(path.name + SIDECAR) for path in originals}
            for path, sidecar in sidecars.items():
                sidecar.write_text(originals[path])
            try:
                for filename, old, new in edits:
                    path = Path(filename)
                    path.write_text(originals[path].replace(old, new))
                started = time.monotonic()
                code, stdout, stderr = _run_test(
                    ["setsid", "-w", ".venv-dev/bin/python", "-B", "-X", f"pycache_prefix={output / name}",
                     "-m", "pytest", "-o", "addopts=", "-q", test],
                )
                seconds = round(time.monotonic() - started, 1)
                (output / f"{name}.log").write_text(stdout + stderr)
                if code is None:
                    results.append({"guard": name, "caught": False, "exit": None, "seconds": seconds,
                                    "note": f"TIMEOUT after {TIMEOUT} s"})
                    print(f"{name} TIMEOUT NOT CAUGHT", flush=True)
                    continue
                caught = code == 1 and "FAILED" in stdout
                results.append({"guard": name, "caught": caught, "exit": code, "seconds": seconds})
                print(name, "CAUGHT" if caught else "NOT CAUGHT", flush=True)
            finally:
                for path, original in originals.items():
                    path.write_text(original)
                    sidecars[path].unlink(missing_ok=True)
    (output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    caught = sum(r["caught"] for r in results)
    print(f"{caught}/{len(results)} caught. Evidence: {output}")
    return int(not results or caught != len(results))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
