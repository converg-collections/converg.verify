# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the vendor fingerprints against the installed collections and the stored table.

The fingerprint tool reads vendor source with `ast` and never imports it. These
tests run it on the installed collections, on copies of them edited on purpose,
and on small synthetic files.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "vendor_fingerprint.py"
_SPEC = importlib.util.spec_from_file_location("vendor_fingerprint", SCRIPT)
vf = importlib.util.module_from_spec(_SPEC)
sys.modules["vendor_fingerprint"] = vf    # dataclasses look the module up by name
_SPEC.loader.exec_module(vf)

TABLE = vf.load(vf.TABLE)
FILES = vf.unpack_files(vf.load(vf.FILES))
IOS = sorted(action for action in adapters.supported_actions() if action.startswith("cisco.ios."))
# A second collections root holding another cisco.ios release, for the real pair test.
PAIR = os.environ.get("VENDOR_PAIR_ROOTS", "")


def installed_roots() -> list[Path]:
    return vf.search_paths(None)


@pytest.fixture(scope="module")
def installed():
    collections = vf.Collections(installed_roots())
    prints = vf.measure(collections, sorted(adapters.supported_actions()))
    if all(item.version is None for item in prints.values()):
        pytest.skip("no adapted vendor collection is installed")
    return prints


def problems(prints) -> str:
    verdicts = vf.compare(TABLE, FILES, prints)
    if all(item.status in ("measured", "absent") for item in verdicts):
        return ""
    return vf.summary(verdicts, TABLE, prints)


# The installed collections and the table


def test_installed_collections_match_their_records(installed):
    report = problems(installed)
    assert not report, "installed collections differ from the fingerprint table:\n" + report


def test_every_adapted_action_has_a_record():
    assert vf.missing_records(TABLE, sorted(adapters.supported_actions())) == []
    assert all(reason.strip() for reason in TABLE.get("unmeasured", {}).values())


def test_a_new_adapter_without_a_record_is_named():
    actions = sorted(adapters.supported_actions()) + ["cisco.ios.ios_static_routes"]
    assert vf.missing_records(TABLE, actions) == ["cisco.ios.ios_static_routes"]


def test_records_carry_an_evidence_level_and_the_current_normalizer():
    assert TABLE["normalizer"] == vf.NORMALIZER
    levels = {(name, version): data["evidence"]
              for name, versions in TABLE["collections"].items()
              for version, data in versions.items()}
    assert set(levels.values()) <= set(vf.EVIDENCE)
    assert levels[("cisco.ios", "11.4.2")] == levels[("arista.eos", "12.2.0")] == "lab_captures"
    assert levels[("cisco.ios", "11.7.0")] == levels[("arista.eos", "12.3.0")] == "option_list_only"
    assert levels[("cisco.ios", "12.0.0")] == "option_list_only"
    # No capture note records the kubernetes.core version the cluster captures used.
    assert levels[("kubernetes.core", "6.6.0")] == levels[("community.okd", "6.0.0")] == (
        "fingerprint_only")


def test_compare_prints_a_short_report_and_exits_zero_when_nothing_changed(installed):
    if problems(installed):
        pytest.skip("the installed collections differ; the match test names how")
    result = subprocess.run([sys.executable, str(SCRIPT), "compare", "--against-table"],
                            capture_output=True, text=True, timeout=300, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    lines = result.stdout.splitlines()
    assert len(lines) < 12
    assert lines[-1].endswith("not installed") and " 0 changed" in lines[-1]


# Copies of the installed cisco.ios, edited on purpose


def next_free_version(table: dict, collection: str, version: str) -> str:
    """The smallest patch release above `version` that the table holds no record for."""
    held = table.get("collections", {}).get(collection) or {}
    major, minor, patch = version.split(".")[:3]
    patch = int(patch) + 1
    while f"{major}.{minor}.{patch}" in held:
        patch += 1
    return f"{major}.{minor}.{patch}"


def test_the_copy_version_skips_versions_the_table_holds():
    table = {"collections": {"cisco.ios": {"11.7.0": {}, "11.7.1": {}, "11.7.2": {}}}}
    assert next_free_version(table, "cisco.ios", "11.7.0") == "11.7.3"
    assert next_free_version(table, "cisco.ios", "11.7.2") == "11.7.3"
    assert next_free_version(table, "arista.eos", "11.7.0") == "11.7.1"
    assert next_free_version({}, "cisco.ios", "11.7.0") == "11.7.1"


@pytest.fixture
def ios_copy(tmp_path, installed):
    """A copy of the installed cisco.ios with a version the table does not hold.

    It returns the copy, the table version the tool compares the copy against, and
    the copy's version. That table version is the nearest one held, which carries the
    same records as the installed version.
    """
    collections = vf.Collections(installed_roots())
    source = collections.path("cisco.ios")
    if source is None:
        pytest.skip("cisco.ios is not installed")
    version = collections.version("cisco.ios")
    target = tmp_path / "ansible_collections" / "cisco" / "ios"
    target.mkdir(parents=True)
    for name in ("plugins", "meta"):
        shutil.copytree(source / name, target / name, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
    manifest = json.loads((source / "MANIFEST.json").read_text())
    held = TABLE["collections"].get("cisco.ios", {})
    unmeasured = next_free_version(TABLE, "cisco.ios", version)
    assert unmeasured not in held, unmeasured
    against = vf.nearest(list(held), unmeasured)[0]
    assert held[against]["actions"] == held[version]["actions"], (against, version)
    manifest["collection_info"]["version"] = unmeasured
    (target / "MANIFEST.json").write_text(json.dumps(manifest))
    return target, against, unmeasured


def copy_report(target: Path) -> tuple[list, str]:
    root = target.parents[2]
    prints = vf.measure(vf.Collections([root, *installed_roots()]), IOS)
    verdicts = vf.compare(TABLE, FILES, prints)
    return verdicts, vf.summary(verdicts, TABLE, prints)


def edit(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert old in text, (path, old)
    path.write_text(text.replace(old, new, 1))


def test_an_unmeasured_version_with_the_same_code_is_equivalent(ios_copy):
    target, version, unmeasured = ios_copy
    module = target / "plugins/modules/ios_acls.py"
    edit(module, "DOCUMENTATION = ", "# A new comment.\nDOCUMENTATION = ")
    edit(module, "short_description:", "short_description: Changed words.\n  old_description:")
    template = target / "plugins/module_utils/network/ios/rm_templates/acls.py"
    template.write_text("# Leading note.\n" + template.read_text() + "\n# Trailing note.\n")
    runtime = target / "meta/runtime.yml"
    edit(runtime, "  modules:\n", "  modules:\n    some_new_module:\n      redirect: cisco.ios.ios_facts\n")
    verdicts, report = copy_report(target)
    assert {item.status for item in verdicts} == {"equivalent"}, report
    assert f"cisco.ios {unmeasured}: not in the table" in report
    assert f"all adapted cisco.ios modules are equivalent to {version}" in report


@pytest.mark.parametrize(("path", "old", "new", "changed", "level"), [
    ("plugins/module_utils/network/ios/rm_templates/acls.py", '"setval": "', '"setval": "x ',
     ["cisco.ios.ios_acls"], "resource"),
    ("plugins/module_utils/network/ios/rm_templates/acls.py", r"\s", r"\s+",
     ["cisco.ios.ios_acls"], "resource"),
    ("plugins/module_utils/network/ios/ios.py", "def ", "def _added():\n    return 1\n\n\ndef ",
     IOS, "shared"),
    ("meta/runtime.yml", "  modules:\n",
     "  modules:\n    ios_acls:\n      deprecation:\n        removal_version: 99.0.0\n",
     ["cisco.ios.ios_acls"], "resource"),
], ids=["template string", "regular expression", "shared code", "own routing"])
def test_an_unmeasured_version_with_changed_code_names_module_level_and_file(
        ios_copy, path, old, new, changed, level):
    target, version, _unmeasured = ios_copy
    edit(target / path, old, new)
    verdicts, report = copy_report(target)
    named = {item.action: item for item in verdicts if item.status == "changed"}
    assert sorted(named) == sorted(changed), report
    for item in named.values():
        assert item.against == version and item.levels == [level], report
        listed = "cisco.ios " + (path if path.endswith(".py") else
                                 "meta/runtime.yml:plugin_routing.modules.ios_acls")
        assert listed in item.files, report
        assert f"  changed    {item.action} vs {version}: {level}" in report
    assert all(item.status == "equivalent" for item in verdicts if item.action not in named)


# The normalizer

BASE = '''#!/usr/bin/python
# A comment.
"""Module docstring."""
from __future__ import annotations

import re

DOCUMENTATION = """
module: sample
short_description: Sample.
"""

EXAMPLES = r"""
- sample:
"""

RETURN = """
changed: yes
"""

PARSERS = [
    {
        "name": "vrf",
        "getval": re.compile(r"^vrf\\s(?P<name>\\S+)$"),
        "setval": "vrf {{ name }}",
    },
]


class Sample:
    """Class docstring."""

    def run(self, state="merged"):
        """Method docstring."""
        return state  # Trailing comment.
'''

SAME = {
    "comment": ("# A comment.", "# Another comment, longer."),
    "docstring": ('"""Method docstring."""', '"""A different method docstring."""'),
    "module docstring": ('"""Module docstring."""', '"""Changed."""'),
    "documentation": ("short_description: Sample.", "short_description: Sample module."),
    "examples": ("- sample:", "- sample:\n    state: merged"),
    "return": ("changed: yes", "changed: no"),
    "formatting": ('        "name": "vrf",\n', '        "name":   "vrf" ,\n'),
}

DIFFERENT = {
    "template string": ('"vrf {{ name }}"', '"vrf definition {{ name }}"'),
    "regular expression": (r"^vrf\s(?P<name>", r"^vrf\s+(?P<name>"),
    "default": ('state="merged"', 'state="replaced"'),
    "import": ("import re\n", "import re\nimport os\n"),
    "code": ("return state", "return state.lower()"),
    "bare string after the docstring": ('"""Class docstring."""\n',
                                        '"""Class docstring."""\n    "kept"\n'),
}


@pytest.mark.parametrize("case", SAME, ids=list(SAME))
def test_documentation_and_layout_changes_keep_the_hash(case):
    old, new = SAME[case]
    assert old in BASE
    assert vf.normalized_hash(BASE.replace(old, new).encode()) == vf.normalized_hash(BASE.encode())


@pytest.mark.parametrize("case", DIFFERENT, ids=list(DIFFERENT))
def test_code_and_data_changes_change_the_hash(case):
    old, new = DIFFERENT[case]
    assert old in BASE
    assert vf.normalized_hash(BASE.replace(old, new).encode()) != vf.normalized_hash(BASE.encode())


def test_routing_is_hashed_by_parsed_content():
    assert vf.data_hash({"redirect": "a.b.c"}) == vf.data_hash({"redirect": "a.b.c"})
    assert vf.data_hash({"redirect": "a.b.c"}) != vf.data_hash({"redirect": "a.b.d"})
    assert vf.data_hash(None) != vf.data_hash({})


@pytest.mark.skipif(not PAIR, reason="VENDOR_PAIR_ROOTS names no second cisco.ios release")
def test_a_real_release_pair_keeps_documentation_only_files_and_flags_code():
    """cisco.ios 11.7.0 changed only the documentation of the ios_l3_interfaces module
    file, and added two parsers to its rm_templates file."""
    roots = [Path(value) for value in PAIR.split(os.pathsep)]
    paths = [vf.Collections([root]).path("cisco.ios") for root in roots]
    versions = sorted(vf.Collections([root]).version("cisco.ios") for root in roots)
    if versions != ["11.6.0", "11.7.0"]:
        pytest.skip(f"the pair is {versions}, not 11.6.0 and 11.7.0")
    module = "plugins/modules/ios_l3_interfaces.py"
    template = "plugins/module_utils/network/ios/rm_templates/l3_interfaces.py"
    old, new = ((path / module).read_bytes() for path in paths)
    assert old != new
    assert vf.normalized_hash(old) == vf.normalized_hash(new)
    old, new = ((path / template).read_bytes() for path in paths)
    assert vf.normalized_hash(old) != vf.normalized_hash(new)


# The reviewed-changes ledger and the judgement against the lab versions

SHIPPED_LEDGER = vf.load(vf.LEDGER)
IOS_PY = "plugins/module_utils/network/ios/ios.py"
LAB_IOS = vf.lab_versions(TABLE, "cisco.ios", "cisco.ios.ios_lacp")


def change(path: str, before: str, after: str, status: str = "final") -> dict:
    return {"collection": "cisco.ios", "path": path, "before": before, "after": after,
            "effect": "none", "reason": "A test change.", "reviewed": "2026-11-14",
            "status": status}


def ledger_with(*extra: dict) -> vf.Ledger:
    """The shipped records as final records, plus the test's own records."""
    final = [dict(item, status="final") for item in SHIPPED_LEDGER["changes"]]
    return vf.Ledger({"changes": final + list(extra)})


def lab_report(target: Path, ledger) -> tuple[dict, str]:
    root = target.parents[2]
    prints = vf.measure(vf.Collections([root, *installed_roots()]), IOS)
    verdicts = vf.compare(TABLE, FILES, prints, ledger)
    return {item.action: item for item in verdicts}, vf.summary(verdicts, TABLE, prints)


def hash_of(path: Path) -> str:
    return vf.normalized_hash(path.read_bytes())


FIRST = "def _added():\n    return 1\n\n\ndef "
SECOND = "\n\ndef _added_later():\n    return 2\n"


def test_the_shipped_ledger_holds_no_record_inside_a_resource_directory():
    vf.Ledger(SHIPPED_LEDGER)    # every record is well formed
    for item in SHIPPED_LEDGER["changes"]:
        assert item["status"] in ("draft", "final")
        parts = item["path"].split("/")
        assert not (parts[:3] == ["plugins", "module_utils", "network"]
                    and parts[4] in vf.RESOURCE_KINDS and parts[5] not in ("facts.py", "__init__.py")), item


def test_the_ledger_refuses_an_effect_other_than_none_and_a_repeated_record():
    with pytest.raises(SystemExit, match="effect"):
        vf.Ledger({"changes": [dict(change("x.py", "a", "b"), effect="small")]})
    with pytest.raises(SystemExit, match="twice"):
        vf.Ledger({"changes": [change("x.py", "a", "b"), change("x.py", "a", "b")]})
    with pytest.raises(SystemExit, match="status"):
        vf.Ledger({"changes": [change("x.py", "a", "b", status="reviewed")]})


def test_a_chain_needs_every_link_and_works_both_ways():
    ledger = vf.Ledger({"changes": [change("x.py", "a", "b"), change("x.py", "c", "d")]})
    assert ledger.covers("cisco.ios", "x.py", "b", "a")
    assert not ledger.covers("cisco.ios", "x.py", "a", "d")
    assert not ledger.covers("cisco.ios", "y.py", "a", "b")
    ledger = vf.Ledger({"changes": [change("x.py", "a", "b"), change("x.py", "b", "c"),
                                    change("x.py", "c", "d")]})
    assert ledger.covers("cisco.ios", "x.py", "a", "d")


def assert_ios_review(verdicts, report, version, *, complete):
    """The test record covers only ios.py. Real changes in other files stay visible."""
    edited = f"cisco.ios {IOS_PY}"
    for action in ("cisco.ios.ios_lacp", "cisco.ios.ios_vrf"):
        item = verdicts[action]
        pending = [] if complete else [edited]
        if version == "12.0.0" and action == "cisco.ios.ios_lacp":
            # IOS 12 adds facts and removes a legacy BGP monitoring option.
            # The legacy VRF module does not import either shared file.
            pending.extend([
                "cisco.ios plugins/module_utils/network/ios/facts/facts.py",
                "cisco.ios plugins/module_utils/network/ios/utils/utils.py",
            ])
        status = "changed" if pending else "reviewed"
        assert item.against == LAB_IOS[0]
        assert item.status == status, report
        assert sorted(item.files) == sorted(pending), report
        assert item.levels == (["shared"] if pending else []), report
        assert (edited in item.reviewed) == complete, report
        assert f"  {status:<10} {action} vs {LAB_IOS[0]}" in report


def test_a_recorded_change_makes_the_action_reviewed(ios_copy):
    target, version, _unmeasured = ios_copy
    before = hash_of(target / IOS_PY)
    edit(target / IOS_PY, "def ", FIRST)
    verdicts, report = lab_report(target, ledger_with(change(IOS_PY, before, hash_of(target / IOS_PY))))
    assert_ios_review(verdicts, report, version, complete=True)
    assert all(f"cisco.ios {IOS_PY}" not in item.files for item in verdicts.values())


def test_a_different_change_to_the_same_file_is_not_covered(ios_copy):
    target, _version, _unmeasured = ios_copy
    before = hash_of(target / IOS_PY)
    original = (target / IOS_PY).read_text()
    edit(target / IOS_PY, "def ", FIRST)
    recorded = hash_of(target / IOS_PY)
    (target / IOS_PY).write_text(original + SECOND)
    verdicts, report = lab_report(target, ledger_with(change(IOS_PY, before, recorded)))
    for item in verdicts.values():
        assert item.status == "changed", report
        assert f"cisco.ios {IOS_PY}" in item.files, report


def test_a_draft_record_does_not_count(ios_copy):
    target, _version, _unmeasured = ios_copy
    before = hash_of(target / IOS_PY)
    edit(target / IOS_PY, "def ", FIRST)
    draft = change(IOS_PY, before, hash_of(target / IOS_PY), status="draft")
    verdicts, report = lab_report(target, ledger_with(draft))
    assert verdicts["cisco.ios.ios_lacp"].status == "changed", report
    assert f"cisco.ios {IOS_PY}" in verdicts["cisco.ios.ios_lacp"].files


def test_a_missing_link_in_a_chain_keeps_the_action_changed(ios_copy):
    target, version, _unmeasured = ios_copy
    first = hash_of(target / IOS_PY)
    edit(target / IOS_PY, "def ", FIRST)
    second = hash_of(target / IOS_PY)
    (target / IOS_PY).write_text((target / IOS_PY).read_text() + SECOND)
    third = hash_of(target / IOS_PY)
    whole, report = lab_report(target, ledger_with(change(IOS_PY, first, second),
                                                   change(IOS_PY, second, third)))
    assert_ios_review(whole, report, version, complete=True)
    broken, report = lab_report(target, ledger_with(change(IOS_PY, second, third)))
    assert_ios_review(broken, report, version, complete=False)


def test_lab_judgement_of_the_installed_collections(installed):
    verdicts = vf.compare(TABLE, FILES, installed, vf.Ledger(SHIPPED_LEDGER))
    for item in verdicts:
        labs = vf.lab_versions(TABLE, item.collection, item.action)
        if item.status == "measured" and labs:
            assert item.version in labs, item
        if item.status == "changed":
            assert item.files or item.notes, item
        if item.status in ("equivalent", "reviewed"):
            assert item.against in labs, item


def test_the_diff_command_prints_each_distinct_file_once(ios_copy, capsys):
    target, _version, _unmeasured = ios_copy
    edit(target / IOS_PY, "def ", FIRST.replace("    return 1", '    """A docstring."""\n    return 1'))
    module = target / "plugins/modules/ios_lacp.py"
    edit(module, "    module.exit_json(", "    module.warn('extra')\n    module.exit_json(")
    home = installed_roots()[0]
    assert vf.main(["diff", "--old", str(home), "--path", str(target.parents[2]),
                    "--path", str(home)]) == 0
    output = capsys.readouterr().out
    assert output.count(f"== cisco.ios {IOS_PY}\n") == 1
    assert output.count("== cisco.ios plugins/modules/ios_lacp.py\n") == 1
    assert output.count("\n== ") + output.startswith("== ") == 2
    assert "+def _added():" in output and "A docstring" not in output
    assert "+    module.warn('extra')" in output
    assert "reached by 14: cisco.ios.ios_acl_interfaces" in output
    assert "reached by 1: cisco.ios.ios_lacp" in output
    assert output.rstrip().endswith("2 distinct changed files at the resource, shared and "
                                    "external levels; files of other resources are not listed")


# Re-recording under a lab version

LAB_TEMPLATE = "plugins/module_utils/network/ios/rm_templates/acls.py"


@pytest.fixture
def lab_store(tmp_path, installed):
    """A fresh table where the installed cisco.ios and its external collections hold lab evidence,
    the installed prints, and prints of a copy with the same version and one changed template."""
    import copy

    collections = vf.Collections(installed_roots())
    source = collections.path("cisco.ios")
    if source is None:
        pytest.skip("cisco.ios is not installed")
    version = collections.version("cisco.ios")
    target = tmp_path / "ansible_collections" / "cisco" / "ios"
    target.mkdir(parents=True)
    for name in ("plugins", "meta"):
        shutil.copytree(source / name, target / name, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(source / "MANIFEST.json", target / "MANIFEST.json")
    edit(target / LAB_TEMPLATE, '"setval": "', '"setval": "x ')
    prints = {action: item for action, item in installed.items() if action in IOS}
    changed = vf.measure(vf.Collections([tmp_path, *installed_roots()]), IOS)
    assert changed["cisco.ios.ios_acls"].version == version
    externals = {name for item in prints.values() for name in item.external_collections()}
    table, files = {}, {}
    vf.record(table, files, prints, {name: "lab_captures" for name in {"cisco.ios", *externals}})
    assert table["collections"]["cisco.ios"][version]["evidence"] == "lab_captures"
    return table, files, prints, changed, version, copy.deepcopy


def test_re_recording_identical_bytes_under_a_lab_version_changes_nothing(lab_store):
    table, files, prints, _changed, _version, deepcopy = lab_store
    before = deepcopy((table, files))
    vf.record(table, files, prints, {})
    assert (table, files) == before


def test_re_recording_changed_bytes_under_a_lab_version_is_refused(lab_store):
    table, files, _prints, changed, version, deepcopy = lab_store
    before = deepcopy((table, files))
    with pytest.raises(SystemExit) as refused:
        vf.record(table, files, changed, {})
    message = str(refused.value)
    assert f"cisco.ios {version} holds lab_captures evidence" in message
    assert "cisco.ios.ios_acls at the resource level" in message
    assert f"--replace cisco.ios={version}" in message
    assert (table, files) == before


def test_adding_an_external_digest_to_a_lab_version_is_refused(lab_store):
    table, files, prints, _changed, _version, deepcopy = lab_store
    action, fp = next((action, item) for action, item in sorted(prints.items()) if item.external_collections())
    name = fp.external_collections()[0]
    external = table["collections"][name][fp.versions[name]]
    external["reached_by"][action] = ["0" * 64]
    before = deepcopy((table, files))
    with pytest.raises(SystemExit) as refused:
        vf.record(table, files, prints, {})
    assert f"{name} {fp.versions[name]} holds lab_captures evidence" in str(refused.value)
    assert f"{action} at the external level" in str(refused.value)
    assert (table, files) == before


def test_a_new_evidence_level_for_a_recorded_version_is_refused(lab_store):
    table, files, prints, _changed, version, deepcopy = lab_store
    before = deepcopy((table, files))
    with pytest.raises(SystemExit) as refused:
        vf.record(table, files, prints, {"cisco.ios": "fingerprint_only"})
    assert f"cisco.ios {version} is recorded with lab_captures evidence" in str(refused.value)
    assert (table, files) == before


def test_a_replacement_records_the_new_basis_and_keeps_the_old_record(lab_store):
    table, files, _prints, changed, version, deepcopy = lab_store
    old_entry, old_files = deepcopy(table["collections"]["cisco.ios"][version]), deepcopy(
        files["cisco.ios"][version])
    with pytest.raises(SystemExit) as refused:
        vf.record(table, files, changed, {}, replace={("cisco.ios", version)})
    assert "needs --evidence cisco.ios=LEVEL" in str(refused.value)
    vf.record(table, files, changed, {"cisco.ios": "fingerprint_only"}, replace={("cisco.ios", version)})
    entry = table["collections"]["cisco.ios"][version]
    assert entry["evidence"] == "fingerprint_only"
    (kept,) = entry["replaced"]
    assert kept == {**old_entry, "files": f"{version} replaced 1"}
    assert files["cisco.ios"][f"{version} replaced 1"] == old_files
    assert entry["actions"]["cisco.ios.ios_acls"]["resource"] != old_entry["actions"]["cisco.ios.ios_acls"]["resource"]
    # The stores survive packing. The changed copy now matches a record that holds no lab
    # evidence, and the comparison says so; the old lab record no longer judges it.
    assert vf.unpack_files(vf.pack_files(files)) == files
    (verdict,) = [item for item in vf.compare(table, files, changed, vf.Ledger({}))
                  if item.action == "cisco.ios.ios_acls"]
    assert verdict.against == version
    assert "no lab_captures version; fingerprint_only" in verdict.notes
    assert f"cisco.ios {version}: in the table (fingerprint_only)" in vf.summary([verdict], table, changed)


# The reviewer's diff shows every changed line


def synthetic(root: Path, path: str, text: str) -> vf.Collections:
    """One collection acme.net whose only file is `path`, under `root`."""
    target = root / "ansible_collections" / "acme" / "net"
    (target / path).parent.mkdir(parents=True, exist_ok=True)
    (target / path).write_text(text)
    (target / "MANIFEST.json").write_text(json.dumps({"collection_info": {"version": root.name}}))
    return vf.Collections([root])


def report_for(tmp_path, path, before, after, limit=40):
    old, new = synthetic(tmp_path / "1.0.0", path, before), synthetic(tmp_path / "2.0.0", path, after)
    changes = {("acme.net", path, "a" * 64, "b" * 64): ["acme.net.thing"]}
    return vf.diff_report(changes, old, new, "1.0.0", limit)


def test_a_change_after_column_160_shows_its_whole_line(tmp_path):
    head = "COMMAND = '" + "x" * 170
    output = report_for(tmp_path, "plugins/a.py", head + " shutdown'\n", head + " shutdown graceful'\n")
    assert f"   -{head} shutdown'" in output
    assert f"   +{head} shutdown graceful'" in output


def test_a_hash_line_inside_a_string_is_shown_and_a_comment_is_not(tmp_path):
    before = 'TEMPLATE = """\n# neighbor {{ address }} shutdown\n"""\n# an old comment\nVALUE = 1\n'
    after = 'TEMPLATE = """\n# neighbor {{ address }} shutdown graceful\n"""\n# a new comment\nVALUE = 1\n'
    output = report_for(tmp_path, "plugins/a.py", before, after)
    assert "   -# neighbor {{ address }} shutdown" in output
    assert "   +# neighbor {{ address }} shutdown graceful" in output
    assert "comment" not in output


def test_a_blank_line_inside_a_string_is_shown(tmp_path):
    output = report_for(tmp_path, "plugins/a.py", 'TEXT = """a\nb\n"""\n', 'TEXT = """a\n\nb\n"""\n')
    assert "\n   +\n" in output


def test_a_file_that_does_not_parse_shows_every_line(tmp_path):
    output = report_for(tmp_path, "plugins/a.py", "def (:\n# one\n", "def (:\n# two\n")
    assert "   -# one" in output and "   +# two" in output


def test_a_long_diff_is_cut_after_diffing_with_a_notice(tmp_path):
    before = "".join(f"A{number} = {number}\n" for number in range(30))
    after = "".join(f"A{number} = {number + 1}\n" for number in range(30))
    output = report_for(tmp_path, "plugins/a.py", before, after, limit=10)
    shown = [line for line in output.splitlines() if line.startswith(("   -A", "   +A"))]
    assert len(shown) <= 10
    assert "   and 51 more diff lines; raise --lines to see them" in output


def bytes_report_for(tmp_path, path, before: bytes, after: bytes):
    old, new = synthetic(tmp_path / "1.0.0", path, ""), synthetic(tmp_path / "2.0.0", path, "")
    for root, data in ((tmp_path / "1.0.0", before), (tmp_path / "2.0.0", after)):
        (root / "ansible_collections" / "acme" / "net" / path).write_bytes(data)
    changes = {("acme.net", path, "a" * 64, "b" * 64): ["acme.net.thing"]}
    return vf.diff_report(changes, old, new, "1.0.0", 40)


@pytest.mark.parametrize(("before", "after"), [
    ('def f(): "doc"; return 1\n', 'def f(): "doc"; return 2\n'),
    ("DOCUMENTATION = 'doc'; VALUE = 1\n", "DOCUMENTATION = 'doc'; VALUE = 2\n"),
    ("VALUE = 1; DOCUMENTATION = 'doc'\n", "VALUE = 2; DOCUMENTATION = 'doc'\n"),
    # The tree counts columns in UTF-8 bytes and tokens in characters: here 16 more bytes than
    # characters, more than the rest of the line.
    ("DOCUMENTATION = '" + "\u00e9" * 16 + "'; VALUE = 1\n", "DOCUMENTATION = '" + "\u00e9" * 16 + "'; VALUE = 2\n"),
], ids=["docstring", "documentation-first", "documentation-last", "documentation-not-ascii"])
def test_code_on_a_line_with_a_documentation_string_is_shown(tmp_path, before, after):
    assert vf.normalized_hash(before.encode()) != vf.normalized_hash(after.encode())
    output = report_for(tmp_path, "plugins/a.py", before, after)
    assert f"   -{before.rstrip()}" in output and f"   +{after.rstrip()}" in output


def test_a_documentation_string_alone_on_its_lines_is_still_hidden(tmp_path):
    before = 'def f():\n    """old words"""\n    return 1\nDOCUMENTATION = """\nold text\n"""\n'
    after = 'def f():\n    """new words"""\n    return 2\nDOCUMENTATION = """\nnew text\n"""\n'
    output = report_for(tmp_path, "plugins/a.py", before, after)
    assert "   -    return 1" in output and "   +    return 2" in output
    assert "words" not in output and "text" not in output


def test_a_source_in_another_declared_encoding_shows_its_own_characters(tmp_path):
    before = b"# -*- coding: latin-1 -*-\nVALUE = '\xe9'\n"
    after = b"# -*- coding: latin-1 -*-\nVALUE = '\xea'\n"
    assert vf.normalized_hash(before) != vf.normalized_hash(after)
    output = bytes_report_for(tmp_path, "plugins/a.py", before, after)
    assert "   -VALUE = 'é'" in output and "   +VALUE = 'ê'" in output


def test_a_file_that_does_not_parse_keeps_each_byte_apart(tmp_path):
    output = bytes_report_for(tmp_path, "plugins/a.py", b"def (:\nX = '\xe9'\n", b"def (:\nX = '\xea'\n")
    assert "   -X = '\\xe9'" in output and "   +X = '\\xea'" in output


# Different bytes of a file that does not parse never show the same: a backslash shows doubled, so
# the escape of a byte that is not UTF-8 differs from the same four characters written out; a
# carriage return shows as its escape; and a missing final newline shows as a last line.
BYTE_PAIRS = {
    "escape-or-text": (b"def (:\nX = '\xe9'\n", b"def (:\nX = '\\xe9'\n", ["   -X = '\\xe9'", "   +X = '\\\\xe9'"]),
    "final-newline": (b"def (:\nX = 1\n", b"def (:\nX = 1", ["   +\\ no newline at end of file"]),
    "line-ending": (b"def (:\r\nX = 1\r\n", b"def (:\nX = 1\n", ["   -def (:\\r", "   +def (:"]),
}


@pytest.mark.parametrize("case", sorted(BYTE_PAIRS))
def test_different_bytes_of_a_file_that_does_not_parse_show_differently(tmp_path, case):
    before, after, shown = BYTE_PAIRS[case]
    assert vf.normalized_hash(before) != vf.normalized_hash(after)
    output = bytes_report_for(tmp_path, "plugins/a.py", before, after)
    assert "the lines this report shows do not differ" not in output
    for line in shown:
        assert line in output.splitlines(), (line, output)
