"""Run one deliberate source mutation at a time and always restore the file.

Run from the repository root with .venv-dev/bin/python. Arguments are JSON
mutation definition paths. Logs and results are written under /tmp. Exit one
means a mutation survived or its test did not run successfully.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main(paths: list[str]) -> int:
    output = Path(tempfile.mkdtemp(prefix="converg-guard-proof-"))
    results = []
    for spec in paths:
        for name, filename, old, new, test in json.loads(Path(spec).read_text()):
            path = Path(filename)
            original = path.read_text()
            if original.count(old) != 1:
                raise ValueError(f"{name}: mutation target is missing or ambiguous")
            try:
                path.write_text(original.replace(old, new))
                result = subprocess.run(
                    [".venv-dev/bin/python", "-B", "-X", f"pycache_prefix={output / name}",
                     "-m", "pytest", "-o", "addopts=", "-q", test],
                    capture_output=True, text=True, timeout=60, check=False,
                )
                killed = result.returncode == 1 and "FAILED" in result.stdout
                results.append({"guard": name, "killed": killed, "exit": result.returncode})
                (output / f"{name}.log").write_text(result.stdout + result.stderr)
                print(name, "KILLED" if killed else "SURVIVED", flush=True)
            finally:
                path.write_text(original)
    (output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"{sum(r['killed'] for r in results)}/{len(results)} killed. Evidence: {output}")
    return int(not results or not all(r["killed"] for r in results))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
