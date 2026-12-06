"""Templated task arguments verify through real ansible-playbook on this core.

ansible-core renders a task's arguments in the worker and sends the rendered values
back to the controller, so the capture callback records the values the module
received, whatever variable source they came from. These runs prove it on both
execution routes (module as a subprocess, module in the worker), prove that a
wrong templated value fails, and prove that inline vault values never leave the
controller. The harness is the replay harness of the persistent replay tests.

A wrong value fails only when the sampling deadline expires. Those runs are in
test_templated_wrong_peer_integration.py and test_templated_loop_items_integration.py,
which use the helpers here, so --dist loadfile runs them beside this file. They run on
the kit's fixture clock, so the 120 second deadline passes in fixture time while
Ansible, the replay sockets and every process stay real. The late device test in
test_persistent_replay_integration.py keeps the deadline on the real clock.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml
from test_persistent_replay_integration import (  # noqa: F401  (replay fixtures)
    PLATFORMS,
    REPO,
    assert_rpc_replay,
    read_result,
    replay,
    replay_direct,
    run_playbook,
)

ANSIBLE_VAULT = REPO / ".venv-dev/bin/ansible-vault"
WRONG_PEER = "10.100.0.3"
VAULT_OPTION = "Vault-Option-Text-5531"
VAULT_DESCRIPTION = "Vault-Desc-Secret-7731"
VAULT_AS = "4200065001"
WITHHELD = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


@pytest.fixture(params=["subprocess", "worker"])
def route(request):
    """The replay harness for one execution route of the vendor module."""
    return request.getfixturevalue("replay" if request.param == "subprocess" else "replay_direct")


def change(vendor, module_args, **task_keys):
    """Replace the change play's task with one whose arguments the test chose."""
    settings = PLATFORMS[vendor]
    before = task_keys.pop("before", [])

    def transform(playbook, root):
        playbook[0]["tasks"] = [
            *before,
            {"name": "Configure captured BGP neighbor", settings["module"]: module_args,
             **task_keys},
        ]
    return transform


def with_vars(transform, *, group=None, host=None, host_text="", play=None, vendor="ios"):
    """Write group and host variables next to the inventory, and play variables."""
    def wrapped(playbook, root):
        transform(playbook, root)
        if group is not None:
            (root / "group_vars").mkdir()
            (root / "group_vars/all.yml").write_text(yaml.safe_dump(group), encoding="utf-8")
        if host is not None or host_text:
            (root / "host_vars").mkdir()
            text = yaml.safe_dump(host) if host is not None else ""
            (root / f"host_vars/{vendor}-01.yml").write_text(text + host_text, encoding="utf-8")
        if play is not None:
            playbook[0]["vars"] = play
    return wrapped


def config_record(run):
    return next(task for task in run.tasks if task["action"] == run.settings["module"]
                and not task["skipped"])


def verdict(run):
    """The published verdict and evidence of a run that may FAIL."""
    published = json.loads((run.root / "published.json").read_text())
    assert published == json.loads((run.run / "verdict.json").read_text())
    evidence = json.loads(next((run.root / "evidence").glob("*.json")).read_bytes())
    return published, evidence


@pytest.fixture
def fixture_clock(request, tmp_path, monkeypatch):
    """Run this test's ansible-playbook calls on the kit's fixture clock.

    Converg's sleeps and deadlines in the playbook and its connection daemon use
    one fixture clock file, and its reads do not advance that clock. Yields the
    clock directory. The kit recorder already runs every playbook on this clock,
    so under the recorder this yields None and changes nothing.
    """
    if request.config.pluginmanager.hasplugin("tests.kit.recording"):
        yield None
        return
    from tests.kit.runtime import environment, prepare

    directory = tmp_path / "fixture-clock"
    prepare(REPO, directory)
    original = subprocess.run

    def run(*args, **kwargs):
        kwargs["env"] = environment(
            kwargs.get("env"), command=args[0] if args else kwargs.get("args"),
            cwd=kwargs.get("cwd"), nodeid=request.node.nodeid, directory=directory)
        return original(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    yield directory


def failed_by_deadline(run, clock, finding_codes):
    """Assert the wrong value failed through the deadline path, as on the real clock.

    Every read ran until its deadline expired, and the verdict and each finding carry
    the codes a real-clock run gives. On the fixture clock, fixture time must have
    passed the deadline while the playbook ran.
    """
    result, evidence = verdict(run)
    assert result["status"] == "FAIL"
    assert result["failure_codes"] == ["STATE_MISMATCH", "CONVERGENCE_TIMEOUT"]
    assert [item["code"] for item in evidence["findings"]] == finding_codes
    assert {item["error"] for item in evidence["observations"]} == {"observation deadline expired"}
    if clock is not None:
        plan = json.loads((run.run / "plan.json").read_text())
        # Only the clock files the kit names by a SHA-256 key; Python may also write
        # __pycache__ here for the clock driver.
        times = [float(path.read_text()) for path in clock.iterdir()
                 if re.fullmatch(r"[0-9a-f]{64}", path.name) and path.is_file()]
        assert len(times) == 1, times
        assert times[0] - plan["observation_started_at"] >= plan["sampling_policy"]["deadline"]
    return result, evidence


def templated_args(vendor="ios"):
    settings = PLATFORMS[vendor]
    return {
        "config": {
            "as_number": "{{ bgp_as }}",
            settings["neighbors"]: [{
                "neighbor_address": "{{ bgp_peer }}",
                "remote_as": "{{ bgp_remote_as }}",
            }],
        },
        "state": "{{ bgp_state }}",
    }


def run_templated(harness, *, peer, scenario):
    settings = PLATFORMS["ios"]
    transform = with_vars(change("ios", templated_args()),
                          group={"bgp_as": settings["local_as"]}, host={"bgp_peer": peer},
                          play={"bgp_state": "merged"})
    return run_playbook(harness, scenario=scenario, transform=transform, timeout=400,
                        extra_vars={"bgp_remote_as": settings["remote_as"]})


def test_templated_change_passes_on_this_core(route):
    literal = run_playbook(route)
    assert literal.process.returncode == 0, literal.output
    run = run_templated(route, peer=PLATFORMS["ios"]["peer"], scenario="templated")
    assert run.process.returncode == 0, run.output
    result, evidence = read_result(run)
    assert result["status"] == "PASS"
    assert result["failure_codes"] == []
    assert all(finding["status"] == "met" for finding in evidence["findings"])
    record = config_record(run)
    assert record["args_available"] is True
    assert "checks_skip_reason" not in record["fields"]
    assert record["fields"] == config_record(literal)["fields"]
    assert_rpc_replay(run)


def test_set_fact_and_omit_values_pass(route):
    settings = PLATFORMS["ios"]
    args = {"config": {"as_number": settings["local_as"], "neighbors": [{
        "neighbor_address": "{{ fact_peer }}", "remote_as": settings["remote_as"],
        "description": "{{ missing | default(omit) }}"}]}, "state": "merged"}
    before = [{"name": "Choose the peer", "ansible.builtin.set_fact": {"fact_peer": settings["peer"]}}]
    run = run_playbook(route, scenario="set_fact", transform=change("ios", args, before=before))
    assert run.process.returncode == 0, run.output
    result, _evidence = read_result(run)
    assert result["status"] == "PASS"
    record = config_record(run)
    assert record["fields"]["neighbors"] == [{
        "neighbor_address": settings["peer"], "remote_as": str(settings["remote_as"])}]
    assert "config.neighbors[0].description" not in record["fields"]["leaf_paths"]
    assert_rpc_replay(run)


def test_whole_config_from_one_variable_passes(route):
    settings = PLATFORMS["ios"]
    config = {"as_number": settings["local_as"], "neighbors": [{
        "neighbor_address": settings["peer"], "remote_as": settings["remote_as"]}]}
    transform = with_vars(change("ios", {"config": "{{ bgp_config }}", "state": "merged"}),
                          play={"bgp_config": config})
    run = run_playbook(route, scenario="whole_config", transform=transform)
    assert run.process.returncode == 0, run.output
    result, _evidence = read_result(run)
    assert result["status"] == "PASS"
    assert "checks_skip_reason" not in config_record(run)["fields"]
    assert_rpc_replay(run)


def _vaulted(harness, name, value):
    """Encrypt one value inline with the core's own ansible-vault."""
    password = harness.root / "vault-password"
    if not password.exists():
        password.write_text("converg-test-vault-password\n", encoding="utf-8")
        harness.environment["ANSIBLE_VAULT_PASSWORD_FILE"] = str(password)
    # The password file comes from the environment, as it does for the playbook run.
    process = subprocess.run(
        [str(ANSIBLE_VAULT), "encrypt_string", "--name", name, value],
        env=harness.environment, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        check=False, timeout=60)
    assert process.returncode == 0, process.stderr
    assert value not in process.stdout
    return process.stdout.strip() + "\n"


def _files(root: Path):
    return [path for path in root.rglob("*") if path.is_file() and path.name != "vault-password"]


def _parsed_values(path: Path):
    def walk(value):
        if isinstance(value, dict):
            for child in value.values():
                yield from walk(child)
        elif isinstance(value, list):
            for child in value:
                yield from walk(child)
        else:
            yield value
    text = path.read_text(encoding="utf-8")
    documents = [json.loads(line) for line in text.splitlines()] if path.suffix == ".jsonl" else [
        json.loads(text)]
    for document in documents:
        yield from walk(document)


def _run_vaulted(harness, scenario, as_number):
    """One change whose pass_key and description, and maybe as_number, are inline vault values."""
    settings = PLATFORMS["ios"]
    host_text = (_vaulted(harness, "bgp_pass_key", VAULT_OPTION)
                 + _vaulted(harness, "bgp_description", VAULT_DESCRIPTION))
    if as_number is not None:
        host_text += _vaulted(harness, "bgp_as", as_number)
    args = {"config": {"as_number": "{{ bgp_as }}", "neighbors": [{
        "neighbor_address": settings["peer"], "remote_as": settings["remote_as"],
        "description": "{{ bgp_description }}",
        "password_options": {"pass_key": "{{ bgp_pass_key }}"}}]}, "state": "merged"}
    group = None if as_number is not None else {"bgp_as": settings["local_as"]}
    transform = with_vars(change("ios", args), group=group, host_text=host_text)
    return run_playbook(harness, scenario=scenario, transform=transform)


def test_vault_values_never_leave_the_controller(route):
    # A vaulted claimed value with no device match: grep every file the run wrote.
    run = _run_vaulted(route, "vault_unmatched", VAULT_AS)
    assert run.process.returncode == 2, run.output
    result, evidence = verdict(run)
    assert result["status"] == "FAIL"
    assert result["failure_codes"] == ["NO_VERIFIABLE_INTENT"]
    assert {"path": "config.as_number", "reason": "vaulted_value"} in [
        {"path": item["path"], "reason": item["reason"]} for item in result["scope"]["unclaimed"]]
    record = config_record(run)
    assert record["fields"]["as_number"] == WITHHELD
    assert record["fields"]["vaulted_paths"] == ["config.as_number",
                                                 "config.neighbors[0].description"]
    for path in _files(run.root):
        text = path.read_text(encoding="utf-8", errors="replace")
        for secret in (VAULT_AS, VAULT_OPTION, VAULT_DESCRIPTION):
            assert secret not in text, (secret, path)
    for secret in (VAULT_AS, VAULT_OPTION, VAULT_DESCRIPTION):
        assert secret not in run.output

    # The same vaulted AS number equal to the device's local AS still cannot pass.
    run = _run_vaulted(route, "vault_matched", str(PLATFORMS["ios"]["local_as"]))
    assert run.process.returncode == 2, run.output
    result, evidence = verdict(run)
    assert result["status"] == "FAIL"
    assert result["failure_codes"] == ["NO_VERIFIABLE_INTENT"]
    assert evidence["obligations"] == []
    local_as = PLATFORMS["ios"]["local_as"]
    stored = [*(run.run / name for name in ("tasks.jsonl", "plan.json", "verdict.json")),
              *(run.root / "evidence").glob("*.json")]
    for path in stored:
        assert all(value not in (local_as, str(local_as)) for value in _parsed_values(path)), path

    # A plain AS number verifies; the two vaulted values still never leave the controller.
    run = _run_vaulted(route, "vault_plain_as", None)
    assert run.process.returncode == 0, run.output
    result, _evidence = read_result(run)
    assert result["status"] == "PASS"
    for path in _files(run.root):
        text = path.read_text(encoding="utf-8", errors="replace")
        for secret in (VAULT_OPTION, VAULT_DESCRIPTION):
            assert secret not in text, (secret, path)
    for secret in (VAULT_OPTION, VAULT_DESCRIPTION):
        assert secret not in run.output


def test_rendered_braces_verify_with_checks_on(route):
    settings = PLATFORMS["ios"]
    args = {"config": {"as_number": settings["local_as"], "neighbors": [{
        "neighbor_address": settings["peer"], "remote_as": settings["remote_as"],
        "description": "{{ '{{ not a template }}' }}"}]}, "state": "merged"}
    run = run_playbook(route, scenario="rendered_braces", transform=change("ios", args))
    assert run.process.returncode == 0, run.output
    result, _evidence = read_result(run)
    assert result["status"] == "PASS"
    record = config_record(run)
    assert "checks_skip_reason" not in record["fields"]
    assert record["fields"]["alias_conflicts"] == []
    assert "config.neighbors[0].description" in record["fields"]["leaf_paths"]
    assert_rpc_replay(run)
