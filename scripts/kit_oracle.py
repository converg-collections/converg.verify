#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Export held test outcomes from an exact detached checkout.

The caller creates and removes the scratch worktree. This command runs the held source's
own tests and never edits its source or moves a branch.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.kit_snapshot import ROOT, field_fingerprint, iter_tree, machine_gate, stored

REMOVAL = {"deleted", "overridden", "purged", "replaced", "absent", "removal_scope"}


def removal(value):
    if isinstance(value, dict):
        return any(key == "removal_scope" or removal(child) for key, child in value.items())
    if isinstance(value, list):
        return any(removal(child) for child in value)
    return isinstance(value, str) and value in REMOVAL


def distinct(values):
    """Dictionary entries retain first-observed order; references retain repeats."""
    return list({stored(value): value for value in values}.values())


def row_sequence(rows):
    unique = distinct(rows)
    positions = {stored(row): i for i, row in enumerate(unique)}
    order = []
    for row in rows:
        index = positions[stored(row)]
        previous = order[-1] if order else None
        if previous == index:
            order[-1] = [index, 2]
        elif isinstance(previous, list) and previous[0] == index:
            previous[1] += 1
        else:
            order.append(index)
    return unique, order


def expanded_rows(case):
    """Reconstruct every outcome, including repetitions, in its recorded order."""
    for entry in case["row_order"]:
        index, count = entry if isinstance(entry, list) else (entry, 1)
        for _ in range(count):
            yield case["rows"][index]


def defect_outcomes(probes):
    """Keep ledger outputs; full probe inputs remain in the pinned probe source."""
    result = {
        "C2": {"retained_rd": probes["C2"]["retained_rd"]},
        "C5": {"outcome": {"status": probes["C5"]["outcome"]["status"]}},
    }
    if "C1" in probes:
        result["C1"] = {"removal_obligations": probes["C1"]["removal_obligations"]}
    return result


def outcome_case(value, fixture_hashes):
    rows = []
    for area in ("row_outcomes", "set_row_outcomes"):
        for observation in value.get(area, []):
            row, result = observation["row"], observation["result"]
            # Rows have no native id. Identify the logical field and subject/scope,
            # independent of its comparator and expected value in the held source.
            identity = {
                key: row[key] for key in ("field", "subject", "scope", "polarity") if key in row
            }
            reason = result.get("reason")
            if reason is None and result["status"] != "PROVEN":
                reason = row.get(
                    "missing_code" if result["status"] == "UNKNOWN" else "failure_code"
                )
            rows.append([field_fingerprint(identity), result["status"], reason])
    verdicts = []
    for verdict in value.get("verdicts", []):
        verdicts.append({"verdict": verdict["status"], "codes": verdict["codes"]})
        for finding in verdict.get("findings", []):
            if finding.get("obligation_id"):
                rows.append([finding["obligation_id"], finding["status"], finding.get("code")])
    for replay in value.get("replay", []):
        verdicts.append({"verdict": replay["status"], "codes": replay["failure_codes"]})
    unique, order = row_sequence(rows)
    return {
        "nodeid": value["nodeid"],
        "fixtures": {name: fixture_hashes[name] for name in value.get("fixtures", [])},
        "assertions_sha256": field_fingerprint(value.get("assertions", [])),
        "verdicts": verdicts,  # Verdict and code order is meaningful.
        "rows": unique,
        "row_order": order,  # Lossless row order; repeated indexes are run-length encoded.
    }


def export(root, commit, output, recorded):
    receipt = recorded.with_name(recorded.name + "-metrics.json")
    if not receipt.is_file():
        raise ValueError("oracle recording has no completion receipt")
    metrics = json.loads(receipt.read_text())
    if metrics["exit_status"] or metrics.get("selection") != ["tests/unit", "tests/integration"]:
        raise ValueError("oracle requires a successful complete unit and integration recording")
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    expected = subprocess.check_output(["git", "rev-parse", commit], cwd=root, text=True).strip()
    if source != expected:
        raise ValueError("scratch checkout differs from requested source commit")
    groups, hashes, fixture_hashes = {}, {}, {}
    assertions_recorded = False
    for name, value in iter_tree(recorded):
        if not name.startswith("cases/"):
            continue
        if not (
            value.get("removal_test")
            or removal(value)
            or any(word in value["nodeid"] for word in ("removal", "deletion", "retirement"))
        ):
            continue
        if value.get("test_outcome", {}).get("call") not in ("passed", "skipped"):
            raise ValueError("oracle contains missing or failing test outcomes")
        test_file = value["nodeid"].split("::")[0]
        if test_file not in hashes:
            hashes[test_file] = hashlib.sha256((root / test_file).read_bytes()).hexdigest()
        if value["test_file_sha256"] != hashes[test_file]:
            raise ValueError("recorded test source differs from the pinned checkout")
        assertions_recorded |= bool(value.get("assertions"))
        for fixture in value.get("fixtures", []):
            if fixture not in fixture_hashes:
                fixture_hashes[fixture] = hashlib.sha256((root / fixture).read_bytes()).hexdigest()
        groups.setdefault(test_file, []).append(outcome_case(value, fixture_hashes))
    if not groups or not assertions_recorded:
        raise ValueError("oracle did not record successful removal test assertions")
    directory = output.parent / output.stem
    directory.mkdir(parents=True, exist_ok=True)
    shards = {}
    for test_file, cases in sorted(groups.items()):
        files = {test_file: hashes[test_file]}
        shard = {
            "source_commit": source,
            "test_files": files,
            "test_files_sha256": field_fingerprint(files),
            "row_columns": ["row_id", "outcome", "reason_or_code"],
            # Corpus membership is unordered. Outcome and code order is retained.
            "cases": sorted(cases, key=lambda case: case["nodeid"]),
        }
        path = directory / (test_file.replace("/", "_").removesuffix(".py") + ".json")
        payload = stored(shard)
        path.write_bytes(payload)
        shards[str(path.relative_to(output.parent))] = hashlib.sha256(payload).hexdigest()
    value = {
        "source_commit": source,
        "test_files": hashes,
        "test_files_sha256": field_fingerprint(hashes),
        "known_defect_probes": defect_outcomes(
            json.loads((recorded / "held-probes.json").read_text())
        ),
        "probe_provenance": "SYNTHETIC supplemental probes, separate from the held tests",
        "probe_source_sha256": hashlib.sha256(
            (ROOT / "tests/kit/held.py").read_bytes()
        ).hexdigest(),
        "case_count": sum(map(len, groups.values())),
        "files": shards,
    }
    for path in directory.rglob("*.json"):
        if str(path.relative_to(output.parent)) not in shards:
            path.unlink()
    output.write_bytes(stored(value))
    print(f"{value['case_count']} oracle cases from {len(hashes)} test files: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("commit")
    parser.add_argument("output", type=Path)
    parser.add_argument("--recorded", type=Path)
    args = parser.parse_args()
    recorded = args.recorded or Path(tempfile.mkdtemp(prefix="converg-oracle-")) / "recorded"
    if not args.recorded:
        recorded.mkdir()
        environment = dict(os.environ)
        environment["PYTHONHASHSEED"] = "0"
        environment["KIT_SOURCE_ROOT"] = str(args.root.resolve())
        environment["PYTHONPATH"] = os.pathsep.join([str(ROOT), str(args.root / ".collections")])
        # xdist starts new interpreters, so the cache prefix must reach workers too.
        environment["PYTHONPYCACHEPREFIX"] = str(recorded.parent / "cache")
        command = [
            str(args.root / ".venv-dev/bin/python"),
            "-X",
            f"pycache_prefix={recorded.parent / 'cache'}",
            "-m",
            "pytest",
            "--rootdir",
            str(args.root),
            "-o",
            "addopts=",
            "-q",
            "-ra",
            "-p",
            "no:cacheprovider",
            "-p",
            "tests.kit.recording",
            "-o",
            "enable_assertion_pass_hook=true",
            "--kit-output",
            str(recorded),
            "--kit-oracle",
            "-n",
            "4",
            "--dist",
            "loadfile",
            "tests/unit",
            "tests/integration",
        ]
        with machine_gate(), (recorded.parent / "pytest.log").open("w") as log:
            result = subprocess.run(
                command,
                cwd=args.root,
                env=environment,
                stdout=log,
                stderr=subprocess.STDOUT,
                check=False,
            )
        print(f"oracle test exit={result.returncode}; evidence={recorded.parent}")
        if result.returncode:
            return result.returncode
    export(args.root, args.commit, args.output, recorded)
    return 0


if __name__ == "__main__":
    sys.exit(main())
