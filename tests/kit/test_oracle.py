"""Compact oracle outcomes remain attributable to each exact held source."""

import hashlib
import json
import re
import tarfile

import pytest

from scripts import kit_snapshot as snapshot
from scripts.kit_oracle import expanded_rows, row_sequence


@pytest.mark.parametrize(
    "source,commit",
    [
        ("vrf4", "ef2d485e1b7d6209231d9d763a13774e633cd715"),
        ("acl4", "524a40dd3c759db552e3c80d5cbdf2bdba053f20"),
    ],
)
def test_oracle_matches_held_source(source, commit):
    root = snapshot.ROOT / "tests/kit/oracle"
    value = json.loads((root / f"{source}.json").read_text())
    assert value["source_commit"] == commit
    assert value["test_files_sha256"] == snapshot.field_fingerprint(value["test_files"])
    assert value["probe_provenance"].startswith("SYNTHETIC")
    assert value["probe_source_sha256"] == snapshot.digest(snapshot.ROOT / "tests/kit/held.py")
    manifest = json.loads((root / "sources.json").read_text())
    assert manifest["format"] == "converg-oracle-sources-shared-v1"
    shared = manifest["shared_files"]
    source = manifest[source]
    assert not shared.keys() & source["files"].keys()
    source = {**source, "files": {**shared, **source["files"]}}
    assert source["source_commit"] == commit
    archive_path = root / source["archive"]
    assert snapshot.digest(archive_path) == source["sha256"]
    with tarfile.open(archive_path) as archive:
        members = archive.getmembers()
        assert all(member.isfile() for member in members)
        assert len(members) == len({member.name for member in members})
        assert {member.name for member in members} == set(source["files"])
        contents = {member.name: archive.extractfile(member).read() for member in members}
    # Check every member, including shared entries, not only those queried below.
    assert {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()} == source["files"]
    checked = {}

    def source_digest(name):
        if name not in checked:
            data = contents[name]
            checked[name] = hashlib.sha256(data).hexdigest()
            assert checked[name] == source["files"][name]
        return checked[name]

    for name, expected in value["test_files"].items():
        assert source_digest(name) == expected, name
    nodeids, verdicts, rows = [], [], []
    for name, expected in value["files"].items():
        path = root / name
        assert snapshot.digest(path) == expected
        shard = json.loads(path.read_text())
        assert path.read_bytes() == snapshot.stored(shard)
        assert shard["source_commit"] == commit
        assert shard["test_files_sha256"] == snapshot.field_fingerprint(shard["test_files"])
        assert shard["row_columns"] == ["row_id", "outcome", "reason_or_code"]
        assert shard["cases"] == sorted(shard["cases"], key=lambda case: case["nodeid"])
        for case in shard["cases"]:
            nodeids.append(case["nodeid"])
            test = case["nodeid"].split("::")[0]
            assert shard["test_files"] == {test: value["test_files"][test]}
            assert set(case) == {
                "nodeid",
                "fixtures",
                "assertions_sha256",
                "verdicts",
                "rows",
                "row_order",
            }
            assert re.fullmatch(r"[0-9a-f]{32}", case["assertions_sha256"])
            for fixture, expected in case["fixtures"].items():
                assert source_digest(fixture) == expected, fixture
            verdicts.extend(case["verdicts"])
            restored = list(expanded_rows(case))
            assert row_sequence(restored) == (case["rows"], case["row_order"])
            rows.extend(restored)
    assert len(nodeids) == len(set(nodeids)) == value["case_count"]
    assert verdicts and rows
    assert all(len(row) == 3 for row in rows)


def test_row_sequence_keeps_repeated_outcomes_and_order():
    first, second = ["first", "PROVEN", None], ["second", "UNKNOWN", "missing"]
    observed = [first, first, second, first, second, second]
    rows, order = row_sequence(observed)
    assert order == [[0, 2], 1, 0, [1, 2]]
    assert list(expanded_rows({"rows": rows, "row_order": order})) == observed
