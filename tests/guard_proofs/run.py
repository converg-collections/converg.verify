"""Run one deliberate source mutation at a time and always restore the file.

Run from the repository root with .venv-dev/bin/python. Arguments are JSON
mutation definition paths. Logs and results are written under /tmp. Exit one
means a mutation was not caught, an anchor was missing, or a test did not run.

Two properties this runner must have, both learned the hard way:

Crash safety. A mutation is written to the source file, so an interrupted run
used to leave the tree deliberately broken and every later test measured that
instead of the real code. Before mutating, the original bytes are written to a
sidecar; the sidecar is removed only after a successful restore. On startup any
sidecar left by a previous run is restored first.

No early abort. A missing anchor used to raise and end the sweep, so every spec
after it silently never ran and a partial result read as a complete one. A
missing anchor is now a reported failure and the sweep continues.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SIDECAR = ".guard-proof-restore"


def _recover() -> None:
    """Restore any source left mutated by an interrupted run."""
    for sidecar in Path().rglob(f"*{SIDECAR}"):
        target = sidecar.with_name(sidecar.name[: -len(SIDECAR)])
        target.write_text(sidecar.read_text())
        sidecar.unlink()
        print(f"recovered {target} from an interrupted run", flush=True)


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
            path = Path(filename)
            original = path.read_text()
            if original.count(old) != 1:
                results.append({"guard": name, "caught": False, "exit": None,
                                "note": "anchor missing or ambiguous"})
                print(f"{name} ANCHOR MISSING", flush=True)
                continue
            sidecar = path.with_name(path.name + SIDECAR)
            sidecar.write_text(original)
            try:
                path.write_text(original.replace(old, new))
                result = subprocess.run(
                    [".venv-dev/bin/python", "-B", "-X", f"pycache_prefix={output / name}",
                     "-m", "pytest", "-o", "addopts=", "-q", test],
                    capture_output=True, text=True, timeout=60, check=False,
                )
                caught = result.returncode == 1 and "FAILED" in result.stdout
                results.append({"guard": name, "caught": caught, "exit": result.returncode})
                (output / f"{name}.log").write_text(result.stdout + result.stderr)
                print(name, "CAUGHT" if caught else "NOT CAUGHT", flush=True)
            finally:
                path.write_text(original)
                sidecar.unlink(missing_ok=True)
    (output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    caught = sum(r["caught"] for r in results)
    print(f"{caught}/{len(results)} caught. Evidence: {output}")
    return int(not results or caught != len(results))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
