# SPDX-License-Identifier: GPL-3.0-or-later
"""Check local gate selection against small repositories and the real guard reader."""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import select
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_guard_runner import _baseline_report

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "select_gates.py"
_SPEC = importlib.util.spec_from_file_location("select_gates", SCRIPT)
select_gates = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(select_gates)

PREFIX = "ansible_collections.converg.verify.plugins.plugin_utils"
CORE = "plugins/plugin_utils/engine.py"
BINDING = "plugins/plugin_utils/bindings/ios.py"
CATEGORY = "plugins/plugin_utils/categories/bgp.py"
FIXTURE = "tests/unit/fixtures/bgp_config/capture.txt"
SINGLE = ["single", BINDING, "VALUE = 1", "VALUE = 2", "tests/unit/test_guard.py::test_single"]
MULTI = ["multi", [BINDING, CATEGORY], ["VALUE = 1", "ACTIVE = True"],
         ["VALUE = 2", "ACTIVE = False"], "tests/unit/test_guard.py::test_multi"]
UNRELATED = ["other", "plugins/plugin_utils/unrelated.py", "OTHER = 1", "OTHER = 2",
             "tests/unit/test_other.py::test_other"]


def _git(root, *args):
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout.strip()


def _write(root, path, text):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    return target


def _commit(root):
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "fixture")
    return _git(root, "rev-parse", "HEAD")


@pytest.fixture(autouse=True)
def isolated_gate_lock(tmp_path, monkeypatch):
    monkeypatch.setattr(select_gates, "GATE_LOCK", tmp_path / "gate.lock")
    monkeypatch.delenv(select_gates.GATE_LOCK_ENV, raising=False)


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "commit.gpgsign", "false")
    files = {
        ".gitignore": "ignored/\n__pycache__/\n.venv-dev/\n",
        CORE: "VALUE = 1\n",
        BINDING: f"from {PREFIX}.engine import VALUE as CORE_VALUE\nVALUE = 1\n",
        "plugins/plugin_utils/bindings/__init__.py": "from . import ios\nREGISTRY = (ios,)\n",
        CATEGORY: "ACTIVE = True\n",
        "plugins/plugin_utils/categories/__init__.py": "from . import bgp\n",
        "plugins/plugin_utils/unrelated.py": "OTHER = 1\n",
        "tests/unit/helper.py": f"from {PREFIX}.bindings import ios\n",
        "tests/unit/test_binding.py": "import helper\n\ndef test_binding():\n    pass\n",
        "tests/unit/test_relative.py": "from .helper import ios\n",
        "tests/unit/test_package.py": f"import {PREFIX}.bindings\n",
        "tests/unit/test_core.py": f"from {PREFIX}.engine import VALUE\n",
        "tests/unit/test_category.py": f"from {PREFIX}.categories import bgp\n",
        "tests/unit/test_other.py": f"from {PREFIX}.unrelated import OTHER\n",
        "tests/unit/test_fixture.py": f"CAPTURE = {FIXTURE!r}\n",
        "tests/unit/test_guard.py": "def test_single():\n    pass\n\ndef test_multi():\n    pass\n",
        FIXTURE: "router bgp 65000\n",
        "docs/notes.md": "No source names this document.\n",
        "tests/guard_proofs/a.json": json.dumps([SINGLE, MULTI]),
        "tests/guard_proofs/b.json": json.dumps([UNRELATED]),
    }
    for path, text in files.items():
        _write(root, path, text)
    _commit(root)
    return root


def _select(root, **kwargs):
    return select_gates.select(root, "HEAD", guards_out=root.parent / "selected.json", **kwargs)


def _touch(root, path):
    with (root / path).open("a") as handle:
        handle.write("\n# changed\n")


def test_core_change_is_full_and_lists_every_reason(repository):
    _touch(repository, CORE)
    _write(repository, "tests/conftest.py", "# fixture configuration\n")
    plan = _select(repository, full=True)
    assert plan["mode"] == "FULL"
    assert plan["reasons"] == ["--full was given", "pytest or package configuration changed: tests/conftest.py",
                               f"shared core module changed: {CORE}"]
    assert plan["test_count"] == plan["test_total"]
    assert plan["guard_count"] == plan["guard_total"] == 3
    assert plan["commands"]["tests"] == select_gates.PYTEST
    assert plan["commands"]["guards"] == select_gates.SWEEP + ["tests/guard_proofs/a.json", "tests/guard_proofs/b.json"]


@pytest.mark.parametrize("round_mode", [False, True])
def test_preservation_is_shared_core(repository, round_mode):
    path = "plugins/plugin_utils/preservation.py"
    _write(repository, path, "VALUE = 1\n")
    plan = _select(repository, round_mode=round_mode)
    assert plan["mode"] == "FULL"
    assert plan["reasons"] == [f"shared core module changed: {path}"]
    assert plan["test_count"] == plan["test_total"]
    assert plan["commands"]["tests"] == select_gates.PYTEST
    assert plan["guard_count"] == (0 if round_mode else 3)
    if round_mode:
        assert plan["commands"]["guards"] is None


@pytest.mark.parametrize("cause", [None, "--full", CORE, "pyproject.toml", "tests/guard_proofs/run.py"])
def test_round_keeps_test_selection_and_only_changed_source_guards(repository, cause):
    _touch(repository, BINDING)
    _touch(repository, "tests/unit/test_other.py")
    if cause not in (None, "--full"):
        _write(repository, cause, "# changed\n")
    ordinary = _select(repository, full=cause == "--full")
    plan = _select(repository, full=cause == "--full", round_mode=True)
    assert plan["mode"] == ordinary["mode"] == ("TARGETED" if cause is None else "FULL")
    assert plan["reasons"] == ordinary["reasons"]
    assert plan["tests"] == ordinary["tests"]
    assert plan["commands"]["tests"] == ordinary["commands"]["tests"]
    assert plan["guard_count"] == 2
    assert json.loads(Path(plan["guards_file"]).read_text()) == [SINGLE, MULTI]
    assert plan["commands"]["guards"] == select_gates.SWEEP + [plan["guards_file"]]
    assert plan["changed"][BINDING]["guards"] == ["single", "multi"]
    assert plan["changed"]["tests/unit/test_other.py"]["guards"] == []
    report = select_gates.report(plan)
    assert f"  {BINDING}\n" in report
    assert "    guard: single\n    guard: multi" in report
    assert "guard: other" not in report


def test_round_selects_a_guard_from_its_second_source_anchor(repository):
    _touch(repository, CATEGORY)
    plan = _select(repository, full=True, round_mode=True)
    assert json.loads(Path(plan["guards_file"]).read_text()) == [MULTI]
    assert plan["changed"][CATEGORY]["guards"] == ["multi"]


@pytest.mark.parametrize("full", [False, True])
def test_round_without_changed_anchors_skips_guards_but_keeps_tests(repository, full):
    _touch(repository, "tests/unit/test_guard.py")
    ordinary = _select(repository, full=full)
    plan = _select(repository, full=full, round_mode=True)
    assert plan["commands"]["tests"] == ordinary["commands"]["tests"]
    assert plan["tests"] == ordinary["tests"]
    assert plan["guard_count"] == 0
    assert plan["commands"]["guards"] is None
    assert json.loads(Path(plan["guards_file"]).read_text()) == []


@pytest.mark.parametrize("path", [
    "conftest.py", "tests/unit/conftest.py", "pyproject.toml", "setup.cfg", "pytest.ini", "tox.ini",
    "requirements.txt", "tests/requirements-dev.txt", "galaxy.yml", "meta/runtime.yml",
])
def test_configuration_changes_require_full(repository, path):
    _write(repository, path, "# configuration\n")
    plan = _select(repository)
    assert plan["mode"] == "FULL"
    assert f"pytest or package configuration changed: {path}" in plan["reasons"]


def test_binding_selects_transitive_relative_and_package_importers(repository):
    _touch(repository, BINDING)
    plan = _select(repository)
    assert plan["mode"] == "TARGETED"
    assert plan["reasons"] == []
    assert set(plan["tests"]) == {
        "tests/unit/test_binding.py", "tests/unit/test_relative.py", "tests/unit/test_package.py",
        SINGLE[4], MULTI[4],
    }
    assert plan["test_count"] == 4
    assert plan["guard_count"] == 2
    assert json.loads(Path(plan["guards_file"]).read_text()) == [SINGLE, MULTI]


def test_script_change_selects_the_tests_that_load_it(repository):
    _write(repository, "scripts/tool.py", "VALUE = 1\n")
    _write(repository, "tests/unit/test_tool.py", "SCRIPT = REPO / 'scripts' / 'tool.py'\n")
    _write(repository, "scripts/unused.py", "VALUE = 1\n")
    _commit(repository)
    _touch(repository, "scripts/tool.py")
    _touch(repository, "scripts/unused.py")
    plan = _select(repository)
    assert plan["mode"] == "TARGETED"
    assert plan["changed"]["scripts/tool.py"]["tests"] == ["tests/unit/test_tool.py"]
    assert plan["unread"] == ["scripts/unused.py"]


def test_fixture_reference_and_unread_document(repository):
    _touch(repository, FIXTURE)
    _touch(repository, "docs/notes.md")
    plan = _select(repository)
    assert plan["mode"] == "TARGETED"
    assert plan["tests"] == ["tests/unit/test_fixture.py"]
    assert plan["guard_count"] == 0
    assert plan["commands"]["guards"] is None
    assert plan["unread"] == ["docs/notes.md"]
    assert plan["changed"][FIXTURE]["tests"] == ["tests/unit/test_fixture.py"]
    report = select_gates.report(plan)
    assert report.startswith("TARGETED\n")
    assert "no test reads this file:\n  docs/notes.md" in report
    assert "No guards selected; skip sweep." in report


@pytest.mark.parametrize(("reference", "selected"), [
    ("capture.txt", True), ("tests/unit/fixtures/bgp_config", True),
    ("tests/unit/fixtures", True), ("tests/unit", False),
])
def test_data_reference_rules(repository, reference, selected):
    _write(repository, "tests/unit/test_fixture.py", f"CAPTURE = {reference!r}\n")
    _commit(repository)
    _touch(repository, FIXTURE)
    plan = _select(repository)
    assert ("tests/unit/test_fixture.py" in plan["tests"]) is selected


@pytest.mark.parametrize("name", sorted(select_gates.GENERIC - {"__init__.py"}))
def test_generic_basename_alone_does_not_select_a_test(repository, name):
    _write(repository, "tests/unit/test_fixture.py", f"NAME = {name!r}\n")
    _commit(repository)
    path = f"docs/guide/{name}"
    _write(repository, path, "content\n")
    plan = _select(repository)
    assert plan["mode"] == "TARGETED"
    assert plan["tests"] == []
    assert plan["unread"] == [path]


def test_plugin_data_reference_propagates_to_importers(repository):
    data = "plugins/plugin_utils/data/shape.json"
    _write(repository, data, "{}\n")
    _write(repository, "plugins/plugin_utils/unrelated.py", f"DATA = {data!r}\nOTHER = 1\n")
    _commit(repository)
    _touch(repository, data)
    plan = _select(repository)
    assert plan["mode"] == "TARGETED"
    assert plan["tests"] == ["tests/unit/test_other.py"]
    assert plan["guard_count"] == 0


def test_unplaced_plugin_data_requires_full(repository):
    _write(repository, "plugins/unread.json", "{}\n")
    plan = _select(repository)
    assert plan["mode"] == "FULL"
    assert plan["reasons"] == ["plugin data has no static source reference: plugins/unread.json"]


@pytest.mark.parametrize("path", ["plugins/broken.py", "tests/unit/test_broken.py"])
def test_unparseable_changed_python_requires_full(repository, path):
    _write(repository, path, "def broken(\n")
    plan = _select(repository)
    assert plan["mode"] == "FULL"
    assert any(f"cannot parse Python {path}:" in reason for reason in plan["reasons"])


def test_guard_runner_change_requires_full(repository):
    _write(repository, "tests/guard_proofs/run.py", "# runner\n")
    plan = _select(repository)
    assert plan["mode"] == "FULL"
    assert "guard runner changed: tests/guard_proofs/run.py" in plan["reasons"]


@pytest.mark.parametrize("path", [BINDING, "tests/unit/test_guard.py"])
def test_guards_match_target_or_test_and_preserve_multi_edit_entries(repository, path):
    _touch(repository, path)
    plan = _select(repository)
    assert plan["guard_count"] == 2
    assert json.loads(Path(plan["guards_file"]).read_text()) == [SINGLE, MULTI]
    assert SINGLE[4] in plan["tests"] and MULTI[4] in plan["tests"]
    assert plan["changed"][path]["guards"] == ["single", "multi"]
    if path == "tests/unit/test_guard.py":
        assert plan["commands"]["tests"] == select_gates.PYTEST + [path]


def test_guard_matches_any_multi_edit_target(repository):
    _touch(repository, CATEGORY)
    plan = _select(repository)
    assert json.loads(Path(plan["guards_file"]).read_text()) == [MULTI]


def test_real_guard_runner_accepts_written_format_and_restores_all_edits(repository, monkeypatch, capsys):
    _touch(repository, BINDING)
    plan = _select(repository)
    spec = importlib.util.spec_from_file_location("selected_guard_runner", REPO / "tests/guard_proofs/run.py")
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    monkeypatch.chdir(repository)
    originals = {path: (repository / path).read_text() for path in (BINDING, CATEGORY)}
    calls = []
    baseline_calls = []

    def caught(command, **kwargs):
        if "--guard-baseline-report" in command:
            assert all((repository / path).read_text() == original for path, original in originals.items())
            assert not list(repository.rglob("*.guard-proof-restore"))
            baseline_calls.extend(command[command.index("--guard-baseline-report") + 2:])
            _baseline_report(command)
            return 0, "passed\n", ""
        assert "VALUE = 2" in Path(BINDING).read_text()
        if command[-1] == MULTI[4]:
            assert "ACTIVE = False" in Path(CATEGORY).read_text()
        calls.append(command[-1])
        return 1, "FAILED mutation assertion\n", ""

    monkeypatch.setattr(runner, "_run_test", caught)
    assert runner.main([plan["guards_file"]]) == 0
    assert baseline_calls == [SINGLE[4], MULTI[4]]
    assert calls == [SINGLE[4], MULTI[4]]
    assert "2/2 caught." in capsys.readouterr().out
    assert all((repository / path).read_text() == original for path, original in originals.items())
    assert not list(repository.rglob("*.guard-proof-restore"))


def test_staged_unstaged_untracked_and_ignored_files(repository):
    _touch(repository, BINDING)
    _touch(repository, CATEGORY)
    _git(repository, "add", CATEGORY)
    _write(repository, "tests/unit/test_new.py", "def test_new():\n    pass\n")
    _write(repository, "ignored/test_ignored.py", "invalid python\n")
    _write(repository, "tests/ignored/test_ignored.py", "invalid python\n")
    _write(repository, "plugins/ignored/broken.py", "invalid python\n")
    plan = _select(repository)
    assert set(plan["changed"]) == {BINDING, CATEGORY, "tests/unit/test_new.py"}
    assert "tests/unit/test_new.py" in plan["tests"]
    assert plan["mode"] == "TARGETED"


@pytest.mark.parametrize("committed", [False, True])
def test_rename_includes_both_paths_with_spaces_and_newlines(repository, committed):
    old = "tests/unit/old name\nfile.txt"
    new = "tests/unit/new name\nfile.txt"
    _write(repository, old, "content\n")
    base = _commit(repository)
    _git(repository, "mv", old, new)
    if committed:
        _commit(repository)
    plan = select_gates.select(repository, base)
    assert set(plan["changed"]) == {old, new}


def test_committed_diff_uses_merge_base_and_keeps_working_changes(repository):
    base = _git(repository, "rev-parse", "HEAD")
    _touch(repository, BINDING)
    _commit(repository)
    # A side commit exists only in the object database, without another checkout.
    tree = _git(repository, "rev-parse", f"{base}^{{tree}}")
    side = _git(repository, "commit-tree", tree, "-p", base, "-m", "side commit")
    _touch(repository, CATEGORY)
    plan = select_gates.select(repository, side)
    assert set(plan["changed"]) == {BINDING, CATEGORY}


def test_deleted_module_still_selects_importers(repository):
    (repository / BINDING).unlink()
    plan = _select(repository)
    assert "tests/unit/test_binding.py" in plan["tests"]
    assert "tests/unit/test_package.py" in plan["tests"]


@pytest.mark.parametrize("source", [
    f"import importlib\nimportlib.import_module('{PREFIX}.bindings.ios')\n",
    "__import__('ios')\n",
    "from importlib import import_module as load\nload('ios')\n",
    "import importlib as loader\nloader.import_module(name='ios')\n",
    "import importlib\nNAME = 'ios'\nimportlib.import_module(NAME)\n",
    "import importlib\nload = importlib.import_module\nload('ios')\n",
    "from importlib.machinery import SourceFileLoader\nSourceFileLoader('ios', 'elsewhere.py')\n",
    "from runpy import run_module as load\nload('ios')\n",
    f"import importlib\nprefix = '{PREFIX}.'\nimportlib.import_module(prefix + 'bindings.ios')\n",
])
def test_dynamic_import_of_changed_plugin_requires_full(repository, source):
    _write(repository, "tests/unit/test_dynamic.py", source)
    _commit(repository)
    _touch(repository, BINDING)
    plan = _select(repository)
    assert plan["mode"] == "FULL"
    assert any(f"dynamic import of {BINDING} in tests/unit/test_dynamic.py:" in reason for reason in plan["reasons"])


def test_dynamic_loading_outside_graph_is_checked(repository):
    _write(repository, "scripts/probe.py", "__import__('ios')\n")
    _commit(repository)
    _touch(repository, BINDING)
    plan = _select(repository)
    assert plan["mode"] == "FULL"
    assert any("scripts/probe.py" in reason for reason in plan["reasons"])


def test_static_imports_already_cover_a_dynamic_caller(repository):
    _write(repository, "tests/unit/test_dynamic.py", f"from {PREFIX}.bindings import ios\n__import__('ios')\n")
    _commit(repository)
    _touch(repository, BINDING)
    plan = _select(repository)
    assert plan["mode"] == "TARGETED"
    assert "tests/unit/test_dynamic.py" in plan["tests"]


def test_external_dynamic_import_does_not_force_full(repository):
    _write(repository, "tests/unit/test_dynamic.py", "__import__('external.vendor')\n")
    _commit(repository)
    _touch(repository, BINDING)
    assert _select(repository)["mode"] == "TARGETED"


def test_vendor_runner_and_object_fields_do_not_name_local_dynamic_imports(repository):
    _write(repository, "tests/unit/test_vendor.py", (
        "from direct_execution import run_module\n"
        "import importlib\n"
        "from types import SimpleNamespace\n"
        "args = {'category': 'ios'}\n"
        "run_module('external.vendor', args)\n"
        "adapter = SimpleNamespace(argspec_module='external.vendor', category='ios')\n"
        "importlib.import_module(adapter.argspec_module)\n"
        "path = path.parent\n"
        "path.exists()\n"
    ))
    _commit(repository)
    _touch(repository, BINDING)
    assert _select(repository)["mode"] == "TARGETED"


@pytest.mark.parametrize("location", ["conftest.py", "tests/unit/conftest.py"])
def test_fixture_module_imports_in_conftest_reach_its_tests(repository, location):
    _write(repository, location, f"from {PREFIX}.unrelated import OTHER\n")
    _commit(repository)
    _touch(repository, "plugins/plugin_utils/unrelated.py")
    plan = _select(repository)
    assert plan["mode"] == "TARGETED"
    assert plan["test_count"] == plan["test_total"]


def test_empty_selection_has_no_commands_and_unique_default_guard_files(repository):
    one = select_gates.select(repository, "HEAD")
    two = select_gates.select(repository, "HEAD")
    assert one["mode"] == "TARGETED"
    assert one["tests"] == []
    assert one["guard_count"] == 0
    assert one["commands"] == {"tests": None, "guards": None}
    assert one["guards_file"] != two["guards_file"]
    assert json.loads(Path(one["guards_file"]).read_text()) == []


def test_guard_output_cannot_overwrite_the_original_specification(repository):
    with pytest.raises(ValueError, match="must not overwrite"):
        select_gates.select(repository, "HEAD", guards_out=repository / "tests/guard_proofs/a.json")
    assert json.loads((repository / "tests/guard_proofs/a.json").read_text()) == [SINGLE, MULTI]


def test_invalid_guard_spec_fails_instead_of_silently_skipping_it(repository):
    _write(repository, "tests/guard_proofs/invalid.json", "[[1, 2]]\n")
    with pytest.raises(ValueError, match="five fields"):
        _select(repository)


@pytest.mark.parametrize("options", [[], ["--round", "--full"]])
def test_cli_json_from_subdirectory(repository, tmp_path, options):
    _touch(repository, BINDING)
    output = tmp_path / "cli-guards.json"
    result = subprocess.run([sys.executable, str(SCRIPT), "--base", "HEAD", "--json", "--guards-out", str(output), *options],
                            cwd=repository / "tests", check=True, capture_output=True, text=True, timeout=30)
    plan = json.loads(result.stdout)
    assert plan["mode"] == ("FULL" if options else "TARGETED")
    assert plan["round"] is bool(options)
    assert plan["guards_file"] == str(output)
    assert plan["guard_count"] == 2
    assert set(plan) >= {"mode", "reasons", "changed", "tests", "guards_file", "guard_count", "unread"}
    assert result.stderr == ""


@pytest.mark.parametrize(("test_code", "guard_code"), [(0, 0), (1, 0), (0, 1), (2, 3)])
def test_run_prints_first_and_attempts_both_steps_sequentially(repository, monkeypatch, capsys, test_code, guard_code):
    _touch(repository, BINDING)
    monkeypatch.chdir(repository)
    real_run = subprocess.run
    calls = []
    monkeypatch.setattr(select_gates, "_xdist_available", lambda root: False)

    def run(command, **kwargs):
        if command[0] == "git":
            return real_run(command, **kwargs)
        if not calls:
            plan = json.loads(capsys.readouterr().out)
            assert plan["mode"] == "TARGETED"
        calls.append(command)
        assert kwargs["stdout"] is sys.stderr
        assert kwargs["env"][select_gates.GATE_LOCK_ENV] == "1"
        assert select_gates.GATE_LOCK_ENV not in os.environ
        with select_gates.GATE_LOCK.open("a") as contender, pytest.raises(BlockingIOError):
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return SimpleNamespace(returncode=test_code if len(calls) == 1 else guard_code)

    monkeypatch.setattr(select_gates.subprocess, "run", run)
    assert select_gates.main(["--base", "HEAD", "--run", "--json"]) == int(bool(test_code or guard_code))
    assert len(calls) == 2
    assert calls[0][:len(select_gates.PYTEST)] == select_gates.PYTEST
    assert calls[1][:len(select_gates.SWEEP)] == select_gates.SWEEP
    with select_gates.GATE_LOCK.open("a") as contender:
        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_run_reuses_a_wrapper_lock(repository, monkeypatch):
    _touch(repository, BINDING)
    monkeypatch.chdir(repository)
    monkeypatch.setenv(select_gates.GATE_LOCK_ENV, "1")
    monkeypatch.setattr(select_gates, "_xdist_available", lambda root: False)
    real_run = subprocess.run
    calls = []

    def run(command, **kwargs):
        if command[0] == "git":
            return real_run(command, **kwargs)
        assert kwargs["env"][select_gates.GATE_LOCK_ENV] == "1"
        calls.append(command)
        return SimpleNamespace(returncode=0)

    with select_gates.GATE_LOCK.open("a") as wrapper:
        fcntl.flock(wrapper, fcntl.LOCK_EX)
        monkeypatch.setattr(select_gates.subprocess, "run", run)
        monkeypatch.setattr(select_gates.fcntl, "flock", lambda *args: pytest.fail("wrapper lock taken again"))
        assert select_gates.main(["--base", "HEAD", "--run"]) == 0
    assert len(calls) == 2


def test_concurrent_runs_serialize_each_heavy_step(repository, tmp_path):
    _touch(repository, BINDING)
    events = tmp_path / "events"
    active = tmp_path / "active"
    python = _write(repository, ".venv-dev/bin/python", f"#!{sys.executable}\n" + textwrap.dedent(f"""\
        import os
        import sys
        import time
        from pathlib import Path

        if sys.argv[1] == '-c':
            sys.exit(1)
        assert os.environ['CONVERG_GATE_LOCK_HELD'] == '1'
        step = 'pytest' if sys.argv[1] == '-m' else 'guards'
        label = os.environ['CONVERG_TEST_RUN'] + ' ' + step
        active = Path({str(active)!r})
        active.mkdir()
        with open({str(events)!r}, 'a') as log:
            log.write(label + ' start\\n')
        time.sleep(0.1)
        with open({str(events)!r}, 'a') as log:
            log.write(label + ' end\\n')
        active.rmdir()
        """))
    python.chmod(0o755)
    # Use an isolated lock while exercising the real CLI in two processes.
    launcher = textwrap.dedent("""\
        import importlib.util
        import os
        import sys
        from pathlib import Path

        spec = importlib.util.spec_from_file_location('selector', sys.argv[1])
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.GATE_LOCK = Path(sys.argv[2])
        flock = module.fcntl.flock
        def acquire(handle, operation):
            if operation == module.fcntl.LOCK_EX:
                os.write(int(sys.argv[3]), b'x')
            return flock(handle, operation)
        module.fcntl.flock = acquire
        sys.exit(module.main(sys.argv[4:]))
        """)
    ready_read, ready_write = os.pipe()
    processes = []
    try:
        with select_gates.GATE_LOCK.open("a") as wrapper:
            fcntl.flock(wrapper, fcntl.LOCK_EX)
            for index in range(2):
                command = [sys.executable, "-c", launcher, str(SCRIPT), str(select_gates.GATE_LOCK), str(ready_write),
                           "--base", "HEAD", "--run", "--json", "--workers", "1"]
                processes.append(subprocess.Popen(command, cwd=repository, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                  text=True, pass_fds=(ready_write,),
                                                  env={**os.environ, "CONVERG_TEST_RUN": str(index)}))
            # Both invocations must reach the held lock before either heavy step runs.
            ready = b""
            while len(ready) < 2:
                assert select.select([ready_read], [], [], 30)[0], "selectors did not reach the gate lock"
                ready += os.read(ready_read, 2 - len(ready))
            assert not events.exists()
        for process in processes:
            stdout, stderr = process.communicate(timeout=60)
            assert process.returncode == 0, (stdout, stderr)
            assert json.loads(stdout)["guard_count"] == 2
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()
        os.close(ready_read)
        os.close(ready_write)
    lines = events.read_text().splitlines()
    assert len(lines) == 8
    for start, end in zip(lines[::2], lines[1::2]):
        assert start.endswith(" start")
        assert end == start.removesuffix(" start") + " end"
    for index in range(2):
        assert [line for line in lines if line.startswith(f"{index} ")] == [
            f"{index} pytest start", f"{index} pytest end", f"{index} guards start", f"{index} guards end",
        ]


@pytest.mark.parametrize("workers", [None, 2, 6])
def test_run_passes_workers_to_pytest_and_prints_the_command(repository, monkeypatch, capsys, workers):
    _touch(repository, BINDING)
    monkeypatch.chdir(repository)
    real_run = subprocess.run
    calls = []

    def run(command, **kwargs):
        if command[0] == "git":
            return real_run(command, **kwargs)
        calls.append(command)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(select_gates.subprocess, "run", run)
    args = ["--base", "HEAD", "--run", "--json"]
    if workers is not None:
        args += ["--workers", str(workers)]
    assert select_gates.main(args) == 0
    plan = json.loads(capsys.readouterr().out)
    assert calls[0] == [select_gates.PYTEST[2], "-c", "import xdist"]
    expected = select_gates.PYTEST + ["-n", str(workers or select_gates.DEFAULT_WORKERS), "--dist", "loadfile"]
    assert calls[1][:len(expected)] == expected
    assert plan["commands"]["tests"] == calls[1]
    assert calls[2][:len(select_gates.SWEEP)] == select_gates.SWEEP
    assert calls[2][len(select_gates.SWEEP):len(select_gates.SWEEP) + 2] == ["--workers", str(workers or select_gates.DEFAULT_WORKERS)]
    assert plan["commands"]["guards"] == calls[2]


@pytest.mark.parametrize("json_output", [False, True])
def test_run_prints_one_serial_notice_if_the_pytest_python_has_no_xdist(repository, monkeypatch, capsys, json_output):
    _touch(repository, BINDING)
    monkeypatch.chdir(repository)
    real_run = subprocess.run
    calls = []

    def run(command, **kwargs):
        if command[0] == "git":
            return real_run(command, **kwargs)
        calls.append(command)
        return SimpleNamespace(returncode=1 if command[1:3] == ["-c", "import xdist"] else 0)

    monkeypatch.setattr(select_gates.subprocess, "run", run)
    assert select_gates.main(["--base", "HEAD", "--run", "--workers", "6"] + (["--json"] if json_output else [])) == 0
    output = capsys.readouterr()
    notice = f"pytest-xdist is unavailable in {select_gates.PYTEST[2]}; running pytest serially.\n"
    assert (output.err if json_output else output.out).count(notice) == 1
    if json_output:
        assert json.loads(output.out)["commands"]["tests"] == calls[1]
        assert output.err == notice
    assert calls[1][:len(select_gates.PYTEST)] == select_gates.PYTEST
    assert "-n" not in calls[1]
    assert calls[2][len(select_gates.SWEEP):len(select_gates.SWEEP) + 2] == ["--workers", "6"]


@pytest.mark.parametrize("available", [False, True])
def test_xdist_is_probed_in_the_pytest_interpreter(repository, available):
    python = _write(repository, ".venv-dev/bin/python", f'#!/bin/sh\n[ "$1" = -c ] && [ "$2" = "import xdist" ] || exit 2\nexit {int(not available)}\n')
    python.chmod(0o755)
    assert select_gates._xdist_available(repository) is available


def test_missing_pytest_python_falls_back_to_serial(repository):
    assert select_gates._xdist_available(repository) is False


@pytest.mark.parametrize("workers", ["0", "-1", "many"])
def test_workers_must_be_a_positive_integer(workers):
    with pytest.raises(SystemExit) as error:
        select_gates.main(["--base", "HEAD", "--workers", workers])
    assert error.value.code == 2


def test_run_empty_selection_does_not_start_pytest(repository, monkeypatch):
    monkeypatch.chdir(repository)
    real_run = subprocess.run

    def run(command, **kwargs):
        assert command[0] == "git"
        return real_run(command, **kwargs)

    monkeypatch.setattr(select_gates.subprocess, "run", run)
    assert select_gates.main(["--base", "HEAD", "--run"]) == 0


def test_bad_ref_exits_without_a_targeted_plan(repository):
    result = subprocess.run([sys.executable, str(SCRIPT), "--base", "does-not-exist", "--json"],
                            cwd=repository, check=False, capture_output=True, text=True, timeout=30)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "Cannot select gates:" in result.stderr


def test_script_uses_only_standard_library_imports():
    import ast

    tree = ast.parse(SCRIPT.read_text())
    names = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    names.update(node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom))
    assert names <= sys.stdlib_module_names
    assert os.access(SCRIPT, os.R_OK)
