"""Every ledger location resolves to its unfixed or corrected reference value."""

import copy
import json

import pytest

from scripts import kit_snapshot as snapshot


def test_ledger_targets_exist():
    entries = json.loads((snapshot.ROOT / "tests/kit/corrections.json").read_text())
    values = {}
    for entry in entries:
        for change in entry["changes"]:
            name = change["case"]
            if name not in values:
                root = (
                    snapshot.ROOT / "tests/kit"
                    if name.startswith("oracle/")
                    else snapshot.REFERENCE
                )
                values[name] = json.loads((root / name).read_text())
    assert len({entry["id"] for entry in entries}) == len(entries)
    locations = set()
    for entry in entries:
        assert entry["fixed_in"] is None or isinstance(entry["fixed_in"], str)
        for change in entry["changes"]:
            location = (change["case"], change["field"])
            assert location not in locations
            locations.add(location)
            value = values[change["case"]]
            if not change["case"].startswith("oracle/"):
                value = {key.removeprefix("/"): item for key, item in value["values"].items()}
            for key in change["field"].strip("/").split("/"):
                key = key.replace("~1", "/").replace("~0", "~")
                value = value[int(key)] if isinstance(value, list) else value[key]
            expected = change["corrected"] if entry["fixed_in"] else change["current"]
            assert snapshot.encoded(value) == snapshot.encoded(expected), entry["id"]


@pytest.mark.parametrize(
    "mutation",
    [None, "unfixed", "case", "field", "current", "corrected", "sibling", "type"],
)
def test_eos_acl_correction_accepts_only_the_recorded_transition(mutation):
    from tests.kit.probes import snapshot as probes
    from tests.kit.recording import canonical

    entries = json.loads((snapshot.ROOT / "tests/kit/corrections.json").read_text())
    entry = next(item for item in entries if item["id"] == "C3")
    assert entry["fixed_in"] == "6354d97"
    assert entry["changes"] == [{
        "case": "probes.json",
        "field": "/eos_acl_live_intake/arguments_available",
        "current": False,
        "corrected": True,
    }]
    actual = canonical(probes())
    assert actual["eos_acl_live_intake"] == {"arguments_available": True}
    before = copy.deepcopy(actual)
    before["eos_acl_live_intake"]["arguments_available"] = False
    reference = snapshot.compact_case("probes.json", before)
    change = entry["changes"][0]
    if mutation == "unfixed":
        entry["fixed_in"] = None
    elif mutation in {"case", "field"}:
        change[mutation] = "unlisted"
    elif mutation == "current":
        change["current"] = True
    elif mutation == "corrected":
        change["corrected"] = False
    elif mutation == "sibling":
        actual["eos_acl_live_intake"]["unlisted"] = True
    elif mutation == "type":
        actual["eos_acl_live_intake"]["arguments_available"] = 1
    failures = list(snapshot.compare_compact("probes.json", reference, actual, [entry]))
    assert bool(failures) is (mutation is not None)
