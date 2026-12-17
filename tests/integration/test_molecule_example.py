"""Run the shipped Molecule example through the replay transport, step by step.

Molecule is not installed here. Each Molecule step is the same ansible-playbook
invocation Molecule makes: from the scenario directory, with the environment the
scenario's molecule.yml sets, and with the example's inventory mapped to the
replay transport. The vendor configuration modules are test stubs that validate
with the vendor's own argument spec. The values in the shipped inventory are the
values the committed captures were taken with.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from test_persistent_replay_integration import ANSIBLE_PLAYBOOK, REPO, VENDOR_COLLECTIONS, _replay
from test_vrf_role import NEW, OLD, vrf_replay

EXAMPLE = REPO / "extensions/molecule"
LINE = re.compile(r"converg evidence: run ([0-9a-f]{32}) ")
REPORT = re.compile(r"converg (PASS|FAIL): ([^\n]*)")
SCOPE_NOTICE = ("converg: {} ran outside the capture scope (CONVERG_CAPTURE_PLAYBOOKS=converge.yml); "
                "its tasks were not verified.")
HIDDEN_TASK = "Ask EOS for a second BGP AS and ignore the failure"
# EOS runs one BGP instance. The stub refuses another AS, as the real module does
# after it reads the device, before it sends configuration.
SECOND_AS_REFUSAL = '''    running = os.environ.get("CONVERG_TEST_EOS_RUNNING_AS")
    if running and str(module.params["config"]["as_number"]) != running:
        module.fail_json(msg="the device already runs BGP AS " + running)
    module.exit_json(changed=True)
'''


def molecule_environment(path: Path) -> dict[str, str]:
    """The environment a scenario's molecule.yml gives its ansible-playbook runs."""
    config = yaml.safe_load(path.read_text())
    return {key: str(value) for key, value in config["ansible"]["env"].items()}


def replay_inventory(tree: Path, group: str, settings: dict[str, dict], *, source: str = "inventory.yml") -> Path:
    """The shipped inventory with the chosen group's hosts on the replay transport."""
    inventory = yaml.safe_load((tree / source).read_text())
    children = inventory["all"]["children"]
    hosts = children[group]["hosts"]
    for name in list(hosts):
        if name not in settings:
            del hosts[name]
            continue
        variables = hosts[name]
        for key in ("ansible_become", "ansible_become_method", "ansible_password"):
            variables.pop(key, None)
        variables.update(settings[name])
        variables.update({"ansible_connection": "capture_replay", "ansible_python_interpreter": sys.executable})
    children[group]["vars"] = {}
    for other in [name for name in children if name not in (group, "controller")]:
        del children[other]
    children["controller"]["hosts"]["localhost"]["ansible_python_interpreter"] = sys.executable
    path = tree / f"inventory-replay-{group}.yml"
    path.write_text(yaml.safe_dump(inventory, sort_keys=False))
    return path


class Scenario:
    def __init__(self, replay, tree: Path, name: str, inventory: Path):
        self.replay, self.tree, self.name, self.inventory = replay, tree, name, inventory
        self.directory = tree / name
        self.environment = molecule_environment(self.directory / "molecule.yml")
        self.environment.update(EXAMPLE_DEVICES=str(self.directory), EXAMPLE_SIMULATE_WRITE="1",
                                CONVERG_EXAMPLE_RUN="b" * 32)
        self.plays = yaml.safe_load((self.directory / "molecule.yml").read_text())["ansible"]["playbooks"]
        self.baseline = {}
        for host, bgp in [("ios-01", "router bgp 65001"), ("eos-01", "router bgp 65002"), ("router-01", "")]:
            self.baseline[host] = f"version 17.6\nhostname {host}\n{bgp}\nend\n"
            (self.directory / host).write_text(self.baseline[host])
        for group, vendor in (("cisco", "ios"), ("arista", "eos")):
            plugins = tree.parent / "collections/ansible_collections" / group / vendor / "plugins"
            (plugins / "action").mkdir(exist_ok=True)
            for kind in ("config", "facts"):
                file = f"{vendor}_{kind}.py"
                shutil.copyfile(Path(__file__).with_name("support") / "example_device.py", plugins / "action" / file)
                (plugins / "modules" / file).touch()

    def prepare(self):
        step = self.run(self.plays["prepare"])
        assert step.process.returncode == 0, step.output

    def cleanup(self):
        step = self.run(self.plays["cleanup"])
        assert step.process.returncode == 0, step.output
        for host, original in self.baseline.items():
            assert (self.directory / host).read_text() == original

    def run(self, playbook: str, *, verifier: bool = False, verbose: bool = False):
        environment = dict(self.replay.environment)
        environment.update(self.environment)
        environment.update({
            "MOLECULE_SCENARIO_DIRECTORY": str(self.directory),
            "CONVERG_TEST_RPC_LOG": str(self.directory / "rpc.jsonl"),
            "CONVERG_TEST_EOS_RUNNING_AS": "65002",
        })
        if verifier:
            environment["ANSIBLE_CALLBACKS_ENABLED"] = "ansible.builtin.default"
        command = [str(ANSIBLE_PLAYBOOK), f"--inventory={os.path.relpath(self.inventory, self.directory)}",
                   playbook, *(["-v"] if verbose else [])]
        process = subprocess.run(command, cwd=self.directory, env=environment, capture_output=True,
                                 text=True, timeout=300, check=False)
        return SimpleNamespace(process=process, output=process.stdout + process.stderr)

    def runs(self) -> list[Path]:
        spool = self.directory / ".converg"
        return sorted(spool.iterdir()) if spool.exists() else []

    def log(self) -> str:
        return (self.directory / "ansible-job.log").read_text()


def task_result(output: str, task: str) -> dict:
    """The JSON a verbose default callback prints for one task on localhost."""
    section = output[output.index(f"TASK [{task}]"):]
    match = re.search(r"^(?:ok|fatal): \[localhost\]: ?(?:FAILED! )?=> (\{.*\})$|^ok: \[localhost\] => (\{.*\})$",
                      section, re.MULTILINE)
    assert match is not None, output
    return json.loads(match.group(1) or match.group(2))


@pytest.fixture(scope="module")
def bgp_tree(tmp_path_factory):
    root = tmp_path_factory.mktemp("molecule-bgp")
    fixture = _replay(root, direct_execution=False)
    replay = next(fixture)
    try:
        module = root / "collections/ansible_collections/arista/eos/plugins/modules/eos_bgp_global.py"
        text = module.read_text()
        module.write_text(text.replace("    module.exit_json(changed=True)\n", SECOND_AS_REFUSAL, 1))
        tree = root / "molecule"
        shutil.copytree(EXAMPLE, tree)
        inventory = replay_inventory(tree, "bgp_pair", {"ios-01": {}, "eos-01": {}})
        yield SimpleNamespace(replay=replay, tree=tree, inventory=inventory)
    finally:
        fixture.close()


@pytest.fixture(scope="module")
def bgp_neighbor(bgp_tree):
    """converge, then idempotence: two invocations of the same converge playbook."""
    scenario = Scenario(bgp_tree.replay, bgp_tree.tree, "bgp-neighbor", bgp_tree.inventory)
    scenario.prepare()
    first = scenario.run("converge.yml")
    scenario.before_repeat = scenario.run("../shared/verify.yml", verifier=True)
    scenario.first_change = (scenario.tree / ".converg-ownership/active.json").read_bytes()
    scenario.converge = [first, scenario.run("converge.yml")]
    yield scenario
    scenario.cleanup()


def test_bgp_neighbor_converge_and_idempotence_pass(bgp_neighbor):
    first, second = bgp_neighbor.converge
    for step in (first, second):
        assert step.process.returncode == 0, step.output
        assert [status for status, _ in REPORT.findall(step.output)] == ["PASS"], step.output
        assert "converg PASS: 6 obligations met on 2 devices" in step.output
        # Each vendor task is skipped by `when` on the other platform's router. A skipped
        # task configured nothing, so it is not unclaimed work.
        assert "0 unclaimed tasks, 0 unclaimed leaves on 0 devices" in step.output, step.output
        assert "written_leaf_and_alias_checks_skipped" not in step.output
    runs = bgp_neighbor.runs()
    assert len(runs) == 2
    assert [line for line in LINE.findall(bgp_neighbor.log())] == [run.name for run in sorted(
        runs, key=lambda path: json.loads((path / "run.json").read_text())["opened_at"])]
    for run in runs:
        assert json.loads((run / "verdict.json").read_text())["status"] == "PASS"
        assert json.loads((run / "run.json").read_text())["capture_scope"] == {
            "playbooks": ["converge.yml"], "opened_by": "converge.yml", "skipped_before_open": []}


def test_bgp_neighbor_captures_the_inventory_values(bgp_neighbor):
    inventory = yaml.safe_load((EXAMPLE / "inventory.yml").read_text())["all"]["children"]["bgp_pair"]["hosts"]
    run = bgp_neighbor.runs()[0]
    tasks = [json.loads(line) for line in (run / "tasks.jsonl").read_text().splitlines()]
    configured = {task["host"]: task for task in tasks if task["action"].endswith("_bgp_global")
                  and not task["skipped"]}
    assert set(configured) == {"ios-01", "eos-01"}
    for host, task in configured.items():
        values = inventory[host]
        assert task["fields"]["as_number"] == values["bgp_local_as"]
        assert task["fields"]["neighbors"] == [{"neighbor_address": values["bgp_peer_address"],
                                                "remote_as": values["bgp_peer_as"]}]
    evidence = json.loads((bgp_neighbor.directory / "converg-artifacts" / f"converg-{run.name}.json").read_text())
    assert {item["subject"]["device"] for item in evidence["intent"]} == {"ios-01", "eos-01"}


def test_prepare_and_cleanup_run_outside_the_capture(bgp_tree):
    tree = bgp_tree.tree.with_name("scope")
    shutil.copytree(EXAMPLE, tree)
    scenario = Scenario(bgp_tree.replay, tree, "bgp-neighbor", bgp_tree.inventory)
    for phase in ("prepare", "cleanup"):
        step = scenario.run(scenario.plays[phase])
        assert step.process.returncode == 0, step.output
        assert step.process.stdout.count(SCOPE_NOTICE.format(phase + ".yml")) == 1, step.output
        assert "never reached a verdict" not in step.output
        assert scenario.runs() == []


def test_verify_checks_the_last_witnessed_run(bgp_neighbor):
    step = bgp_neighbor.run("../shared/verify.yml", verifier=True, verbose=True)
    assert step.process.returncode == 0, step.output
    result = task_result(step.output, "Check the newest completed converg run against the job log")
    newest = LINE.findall(bgp_neighbor.log())[-1]
    assert (result["converg_check"], result["matched"], result["run_id"]) == ("MATCH", "final", newest)
    assert result["converg_status"] == "PASS"
    assert {entry["state"] for entry in result["runs"]} == {"completed"}
    assert len(bgp_neighbor.runs()) == 2


def test_verify_cannot_reuse_evidence_from_another_execution(bgp_neighbor, monkeypatch):
    monkeypatch.setitem(bgp_neighbor.environment, "CONVERG_EXAMPLE_RUN", "c" * 32)
    step = bgp_neighbor.run("../shared/verify.yml", verifier=True)
    assert step.process.returncode == 2, step.output
    assert "Refusing" in step.output and "MATCH: converg PASS" not in step.output


def test_skipped_repeat_cannot_verify_the_first_run(bgp_neighbor):
    step = bgp_neighbor.before_repeat
    assert step.process.returncode == 2, step.output
    assert "no matching final run" in step.output and "MATCH: converg PASS" not in step.output


def test_wrong_final_run_id_cannot_pass(bgp_neighbor):
    record = bgp_neighbor.tree / ".converg-ownership/active.json"
    original = record.read_bytes()
    try:
        record.write_bytes(bgp_neighbor.first_change)
        step = bgp_neighbor.run("../shared/verify.yml", verifier=True)
        assert step.process.returncode == 2, step.output
        assert "Refusing" in step.output and "MATCH: converg PASS" not in step.output
    finally:
        record.write_bytes(original)


def test_bgp_hidden_failure_fails_at_converge_and_at_verify(bgp_tree):
    tree = bgp_tree.tree.with_name("hidden")
    shutil.copytree(EXAMPLE, tree)
    scenario = Scenario(bgp_tree.replay, tree, "bgp-hidden-failure", bgp_tree.inventory)
    scenario.prepare()
    converge = scenario.run("converge.yml")
    assert converge.process.returncode == 2, converge.output
    reports = REPORT.findall(converge.output)
    assert [status for status, _ in reports] == ["FAIL"], converge.output
    assert reports[0][1].startswith("AUTOMATION_FAILED: task ")
    assert f"'{HIDDEN_TASK}' (arista.eos.eos_bgp_global) failed on eos-01" in reports[0][1]
    assert "0 unclaimed tasks, 0 unclaimed leaves on 0 devices" in reports[0][1]
    verify = scenario.run("../shared/verify.yml", verifier=True, verbose=True)
    assert verify.process.returncode != 0, verify.output
    result = task_result(verify.output, "Check the newest completed converg run against the job log")
    assert result["msg"].startswith("converg FAIL: "), verify.output
    assert (result["converg_check"], result["converg_status"]) == ("MATCH", "FAIL")
    scenario.cleanup()


def vendor_collections_present() -> bool:
    return all((VENDOR_COLLECTIONS / name).is_dir() for name in ("cisco/ios", "arista/eos", "ansible/netcommon"))


@pytest.mark.parametrize("scenario,step", [
    (scenario, step)
    for scenario in ("bgp-neighbor", "bgp-hidden-failure", "vrf-ios-xe", "vrf-eos")
    for step in ("create", "prepare", "converge", "verify", "cleanup", "destroy")
])
def test_shipped_playbooks_pass_syntax_check(tmp_path, scenario, step):
    if not vendor_collections_present():
        pytest.skip(f"the vendor collections are not installed in {VENDOR_COLLECTIONS}")
    collections = tmp_path / "ansible_collections"
    (collections / "converg").mkdir(parents=True)
    (collections / "converg/verify").symlink_to(REPO, target_is_directory=True)
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("ANSIBLE_", "CONVERG_"))}
    environment.update({"ANSIBLE_COLLECTIONS_PATH": f"{tmp_path}{os.pathsep}{VENDOR_COLLECTIONS.parent}",
                        "ANSIBLE_COLLECTIONS_SCAN_SYS_PATH": "False", "ANSIBLE_NOCOLOR": "1"})
    directory = EXAMPLE / scenario
    config = yaml.safe_load((directory / "molecule.yml").read_text())["ansible"]
    process = subprocess.run(
        [str(ANSIBLE_PLAYBOOK), "--syntax-check", *config["executor"]["args"]["ansible_playbook"],
         config["playbooks"][step]],
        cwd=directory, env=environment, capture_output=True, text=True, timeout=120, check=False)
    assert process.returncode == 0, process.stdout + process.stderr
    assert "WARNING" not in process.stdout + process.stderr, process.stdout + process.stderr


VRF_READS = {
    "show vrf detail": OLD + "LI1__ios__018__LI1-02-show-vrf-detail.txt",
    "show vrf | json": OLD + "LE3__eos__003__LE3-01-show-vrf-json.txt",
    "show ip interface": OLD + "LI4__ios__018__LI4-a-16-show-ip-interface.txt",
    "show ip interface | json": OLD + "LE1__eos__072__LE1-14-show-ip-interface-json.txt",
    "show ipv6 interface": OLD + "LI4__ios__019__LI4-a-17-show-ipv6-interface.txt",
    "show running-config | section ^interface": NEW + "interfaces-ios.txt",
    "show running-config | include ^interface|ipv6 address": NEW + "ipv6-config-ios.txt",
    "show running-config section ^interface": NEW + "interfaces-eos.txt",
    "show ip route vrf CV_A connected": OLD + "LI1__ios__024__LI1-08-show-ip-route-vrf-cv-a-connected.txt",
    "show ipv6 route vrf CV_A connected": OLD + "ios-pre__ios__014__LI0-11-show-ipv6-route-vrf-cv-a-connected.txt",
    "show ip route vrf CV_A connected | json": OLD + "LE1__eos__064__LE1-06-show-ip-route-vrf-cv-a-connected-json.txt",
    "show ipv6 route vrf CV_A connected | json": OLD + "LE1__eos__073__LE1-15-show-ipv6-route-vrf-cv-a-connected-json.txt",
}
# IOS-XE values are the ones the IOS captures were taken with (LI1 and LI4); EOS uses the
# shipped values (LE1).
VRF_PLATFORMS = {
    "ios": {"ansible_network_os": "cisco.ios.ios", "vrf_rd": "65001:101", "vrf_loopback_address": "10.201.1.1/24",
            "vrf_rt_export": "65001:101", "vrf_rt_import": "65001:102"},
    "eos": {"ansible_network_os": "arista.eos.eos", "vrf_rd": "65002:101"},
}
VRF_SCENARIOS = {"ios": "vrf-ios-xe", "eos": "vrf-eos"}


def address_module_stubs(collections: Path) -> None:
    """Stand in for device configuration, using each vendor's real address argspec."""
    for namespace, vendor in (("cisco", "ios"), ("arista", "eos")):
        relative = f"plugins/module_utils/network/{vendor}/argspec/l3_interfaces/l3_interfaces.py"
        destination = collections / namespace / vendor / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(VENDOR_COLLECTIONS / namespace / vendor / relative, destination)
        argspec = f"ansible_collections.{namespace}.{vendor}.{relative[:-3].replace('/', '.')}"
        (collections / namespace / vendor / f"plugins/modules/{vendor}_l3_interfaces.py").write_text(
            "from ansible.module_utils.basic import AnsibleModule\n"
            f"from {argspec} import L3_interfacesArgs\n"
            "def main():\n"
            "    module = AnsibleModule(argument_spec=L3_interfacesArgs.argument_spec, supports_check_mode=True)\n"
            "    module.exit_json(changed=True)\n"
            "if __name__ == '__main__':\n    main()\n")


def run_vrf(tmp_path, vendor, reads, *, repeat=False, swapped=False):
    replay = vrf_replay.__wrapped__(tmp_path)
    environment = next(replay)
    try:
        environment.environment["CONVERG_VRF_CAPTURES"] = json.dumps(reads)
        address_module_stubs(tmp_path / "collections/ansible_collections")
        tree = tmp_path / "molecule"
        shutil.copytree(EXAMPLE, tree)
        if swapped:
            task_path = tree / 'vrf-one-device/tasks' / f'{vendor}.yml'
            tasks = yaml.safe_load(task_path.read_text())
            tasks[-2:] = reversed(tasks[-2:])
            task_path.write_text(yaml.safe_dump(tasks, sort_keys=False))
        name = VRF_SCENARIOS[vendor]
        inventory = replay_inventory(tree, "vrf_device", {"router-01": VRF_PLATFORMS[vendor]},
                                     source=f"{name}/inventory.yml")
        scenario = Scenario(environment, tree, name, inventory)
        config = yaml.safe_load((scenario.directory / "molecule.yml").read_text())
        playbooks = config["ansible"]["playbooks"]
        scenario.prepare()
        step = scenario.run(playbooks["converge"])
        runs = scenario.runs()
        assert len(runs) == 1, step.output
        run = runs[0]
        evidence = json.loads((scenario.directory / "converg-artifacts" / f"converg-{run.name}.json").read_text())
        tasks = [json.loads(line) for line in (run / "tasks.jsonl").read_text().splitlines()]
        calls = [json.loads(line) for line in (scenario.directory / "rpc.jsonl").read_text().splitlines()]
        steps, verification = [step], None
        if repeat:
            sequence = [name for name in config["scenario"]["test_sequence"] if name in ("converge", "idempotence")]
            assert len(sequence) == 2
            assert step.process.returncode == 0, step.output
            steps.append(scenario.run(playbooks["converge"]))
            verification = scenario.run(playbooks["verify"], verifier=True, verbose=True)
            scenario.cleanup()
        return SimpleNamespace(step=step, run=run, evidence=evidence, tasks=tasks, calls=calls,
                               steps=steps, verification=verification, runs=scenario.runs(), log=scenario.log(),
                               verdict=json.loads((run / "verdict.json").read_text()))
    finally:
        replay.close()


# The lines the README quotes, measured here through the role on the committed captures.
VRF_PASS = {
    "ios": "converg PASS: 6 obligations met on 1 device; scope: ",
    "eos": "converg PASS: 4 obligations met on 1 device; scope: ",
}
VRF_UNCLAIMED = {
    "ios": "0 unclaimed tasks, 0 unclaimed leaves on 0 devices",
    "eos": "0 unclaimed tasks, 0 unclaimed leaves on 0 devices",
}
VRF_FAIL = "converg FAIL: EVIDENCE_UNAVAILABLE: Loopback101 / connected_or_unaddressed: condition_unmet (vrf: default)"
VRF_SWAPPED = {
    'ios': 'converg FAIL: STATE_MISMATCH: Loopback101 ipv4 differs from the expressed value; observed ipv4: null',
    'eos': 'converg FAIL: EVIDENCE_UNAVAILABLE: Loopback101 / connected_or_unaddressed:',
}


def test_the_vrf_readme_quotes_the_measured_lines():
    readme = " ".join((EXAMPLE / "README.md").read_text().split())
    section = readme[readme.index("## One IOS-XE device: vrf-ios-xe"):readme.index("## Two devices: bgp-neighbor")]
    for vendor in ("ios", "eos"):
        platform_section = section[section.index(f": {VRF_SCENARIOS[vendor]}"):].split("## ", 1)[0]
        assert f"`{VRF_PASS[vendor]}...`" in platform_section, vendor
    assert "`0 unclaimed tasks, 0 unclaimed leaves on 0 devices`" in section
    assert f"`{VRF_FAIL}`" in section
    for prefix in VRF_SWAPPED.values():
        assert prefix in section
    for path in (EXAMPLE / "README.md", REPO / "README.md", REPO / "docs/docsite/rst/guide_verify.rst"):
        text = " ".join(path.read_text().split())
        assert VRF_PASS["ios"] + "..." in text, path
        assert VRF_UNCLAIMED["ios"] in text, path


VRF_ACTIONS = {
    "ios": ["cisco.ios.ios_vrf_global", "cisco.ios.ios_vrf_address_family", "cisco.ios.ios_vrf_interfaces",
            "cisco.ios.ios_l3_interfaces"],
    "eos": ["arista.eos.eos_vrf_global", "arista.eos.eos_vrf", "arista.eos.eos_l3_interfaces"],
}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_vrf_one_device_passes_on_each_platform(tmp_path, vendor):
    result = run_vrf(tmp_path, vendor, VRF_READS, repeat=True)
    run_ids = []
    for step in result.steps:
        assert step.process.returncode == 0, step.output
        assert [status for status, _ in REPORT.findall(step.output)] == ["PASS"], step.output
        assert VRF_PASS[vendor] in step.output and VRF_UNCLAIMED[vendor] in step.output, step.output
        lines = LINE.findall(step.output)
        assert len(lines) == 1, step.output
        run_ids.extend(lines)
    assert len(set(run_ids)) == 2
    assert {run.name for run in result.runs} == set(run_ids)
    assert LINE.findall(result.log) == run_ids
    for run in result.runs:
        assert json.loads((run / "verdict.json").read_text())["status"] == "PASS"
        assert json.loads((run / "run.json").read_text())["capture_scope"] == {
            "playbooks": ["converge.yml"], "opened_by": "converge.yml", "skipped_before_open": []}
    assert result.verification.process.returncode == 0, result.verification.output
    checked = task_result(result.verification.output, "Check the newest completed converg run against the job log")
    assert (checked["converg_check"], checked["converg_status"], checked["run_id"]) == ("MATCH", "PASS", run_ids[1])
    assert '"msg": "MATCH: converg PASS"' in result.verification.output
    assert result.verdict["status"] == "PASS", result.verdict
    reads = [task for task in result.tasks if task["action"] == "converg.verify.molecule_snapshot"]
    assert len(reads) == 2 and all(task["host"] == "router-01" for task in reads)
    # The include is a structural record. Only this platform's vendor tasks ran.
    device_tasks = [task for task in result.tasks
                    if task["host"] == "router-01" and not task["action"].startswith("converg.verify.")
                    and task["action"] != "ansible.builtin.assert"]
    assert [task["action"] for task in device_tasks] == ["ansible.builtin.include_tasks", *VRF_ACTIONS[vendor]]
    assert all(not task["failed"] and not task["skipped"] for task in device_tasks)
    other = "eos" if vendor == "ios" else "ios"
    assert not any(f".{other}." in task["action"] and not task["skipped"] for task in result.tasks)
    kinds = sorted(item["kind"] for item in result.evidence["obligations"])
    assert kinds == sorted(["vrf.present", "vrf_interface.member", "vrf_interface.routed", "vrf_interface.address",
                            *(["vrf_af.active", "vrf_af.route_targets"] if vendor == "ios" else [])]), kinds
    assert VRF_PASS[vendor] in result.step.output and VRF_UNCLAIMED[vendor] in result.step.output, result.step.output
    # The address task is captured and its expressed primary address is verified.
    address = [task for task in device_tasks if task["action"].endswith("_l3_interfaces")]
    assert len(address) == 1
    assert result.evidence["result"]["scope"]["unclaimed"] == []
    claim = next(item for item in result.evidence['obligations'] if item['kind'] == 'vrf_interface.address')
    assert claim['expected'] == {'ipv4': '10.201.1.1/24' if vendor == 'ios' else '10.202.1.1/24', 'comparison': 'contains'}
    assert all(finding["status"] == "met" for finding in result.evidence["findings"])
    print('converg PASS: ' + result.verdict['summary'])


# The loopback outside the VRF fails membership, and its connected-route claim ends on the first
# read because its configured VRF is not the claimed one.
def test_vrf_one_device_fails_when_the_loopback_is_not_in_the_vrf(tmp_path):
    # The VRF exists with the asked route distinguisher and no interfaces, and the
    # loopback's configuration has no VRF line: the device left it in the default VRF.
    reads = {**VRF_READS, "show vrf detail": NEW + "vr1-a_0.txt",
             "show running-config | section ^interface": "ios_interfaces_section_ni6.txt"}
    result = run_vrf(tmp_path, "ios", reads)
    assert result.step.process.returncode == 2, result.step.output
    assert result.verdict["status"] == "FAIL"
    assert sorted(result.verdict["failure_codes"]) == ["EVIDENCE_UNAVAILABLE", "STATE_MISMATCH"], result.verdict
    assert max(len(item["rounds"]) for item in result.evidence["observations"]) == 1
    details = [item["detail"] for item in result.evidence["findings"] if item["status"] != "met"]
    assert any("condition_unmet (vrf: default)" in detail for detail in details), details
    kinds = {item["obligation_id"]: item["kind"] for item in result.evidence["obligations"]}
    failed = {kinds[item["obligation_id"]]: item["code"] for item in result.evidence["findings"]
              if item["status"] != "met"}
    # vr1-a, the capture of the VRF with no members, also prints no route targets.
    assert failed == {"vrf_interface.member": "STATE_MISMATCH", "vrf_interface.routed": "EVIDENCE_UNAVAILABLE",
                      "vrf_af.route_targets": "STATE_MISMATCH"}, failed
    assert VRF_FAIL in result.step.output
    assert ('Loopback101 vrf differs from the expressed value; the parent VRF must not be being deleted; '
            'observed vrf: "default"') in details
    print('converg FAIL: ' + result.verdict['summary'])


def swapped_vrf_reads(tmp_path, vendor):
    """SYNTHETIC: captured bare Loopback102 projected onto the example's Loopback101.

    IOS keeps CV_A's active family and targets from the example captures. S1 must
    replace these combined reads with the whole live swapped state.
    """
    fixtures = REPO / 'tests/unit/fixtures'
    paths = dict(VRF_READS)
    if vendor == 'ios':
        source = (fixtures / NEW / 'interfaces-ios-lo102-unaddressed.txt').read_text()
        block = re.search(r'^interface Loopback102\n.*?(?=^interface |\Z)', source, re.MULTILINE | re.DOTALL).group()
        block = block.replace('Loopback102', 'Loopback101').replace('CV_B', 'CV_A')
        config = re.sub(r'^interface Loopback101\n.*?(?=^interface |\Z)', lambda _: block, source, flags=re.MULTILINE | re.DOTALL)
        config_path = tmp_path / 'swapped-ios-config.txt'
        config_path.write_text(config)
        address_path = tmp_path / 'swapped-ios-addresses.txt'
        addresses = (fixtures / OLD / 'LI4__ios__018__LI4-a-16-show-ip-interface.txt').read_text()
        block = re.search(r'^Loopback102 is .*?(?=^\S|\Z)', addresses, re.MULTILINE | re.DOTALL).group()
        block = block.replace('Loopback102', 'Loopback101')
        addresses = re.sub(r'^Loopback101 is .*?(?=^\S|\Z)', lambda _: block, addresses, flags=re.MULTILINE | re.DOTALL)
        address_path.write_text(addresses)
        paths['show running-config | section ^interface'] = str(config_path)
        paths['show ip interface'] = str(address_path)
        paths['show ip route vrf CV_A connected'] = OLD + 'LI3__ios__024__LI3-down-08-show-ip-route-vrf-cv-a-connected.txt'
    else:
        source = json.loads((fixtures / OLD / 'LE5__eos__016__LE5-14-show-ip-interface-json.txt').read_text())
        block = json.loads(json.dumps(source['interfaces']['Loopback102']).replace('Loopback102', 'Loopback101').replace('CV_B', 'CV_A'))
        source['interfaces']['Loopback101'] = block
        address_path = tmp_path / 'swapped-eos-addresses.json'
        address_path.write_text(json.dumps(source, indent=2) + '\n')
        paths['show ip interface | json'] = str(address_path)
        paths['show ip route vrf CV_A connected | json'] = OLD + 'LE4__eos__022__LE4-down-06-show-ip-route-vrf-cv-a-connected-json.txt'
    return paths


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_vrf_swapped_order_names_the_lost_address(tmp_path, vendor):
    result = run_vrf(tmp_path, vendor, swapped_vrf_reads(tmp_path, vendor), swapped=True)
    assert result.step.process.returncode == 2, result.step.output
    assert result.verdict['status'] == 'FAIL'
    expected = ['STATE_MISMATCH'] if vendor == 'ios' else ['EVIDENCE_UNAVAILABLE', 'STATE_MISMATCH']
    assert sorted(result.verdict['failure_codes']) == expected, result.verdict
    actions = [item['action'] for item in result.tasks if item['action'] in VRF_ACTIONS[vendor]]
    assert actions == VRF_ACTIONS[vendor][:-2] + list(reversed(VRF_ACTIONS[vendor][-2:]))
    obligations = {item['kind']: item for item in result.evidence['obligations']}
    address = obligations['vrf_interface.address']
    assert address['expected'] == {'ipv4': '10.201.1.1/24' if vendor == 'ios' else '10.202.1.1/24', 'comparison': 'contains'}
    finding = next(item for item in result.evidence['findings'] if item['obligation_id'] == address['obligation_id'])
    assert finding['code'] == 'STATE_MISMATCH'
    assert 'Loopback101 ipv4 differs from the expressed value; observed ipv4: null' in finding['detail']
    routed = obligations['vrf_interface.routed']
    assert routed['expected'] == {'vrf': 'CV_A', 'unaddressed': 'holds'}
    routed_finding = next(item for item in result.evidence['findings'] if item['obligation_id'] == routed['obligation_id'])
    assert routed_finding['status'] == ('met' if vendor == 'ios' else 'failed')
    assert max(len(item['rounds']) for item in result.evidence['observations']) == (3 if vendor == 'ios' else 1)
    assert result.evidence['result']['scope']['unclaimed'] == []
    if vendor == 'eos':
        assert 'converg does not read IPv6 addresses on this platform yet' in routed_finding['detail']
    measured = 'converg FAIL: ' + result.verdict['summary']
    print(measured)
    assert VRF_SWAPPED[vendor] in result.step.output, result.step.output
    readme = (EXAMPLE / 'README.md').read_text()
    if vendor == 'ios':
        # The README quotes the November live run, whose survivor counts differ
        # from these synthetic inputs. Its complete summary has its own replay test.
        assert VRF_SWAPPED[vendor] in readme
        assert '8 healthy at the final read' in measured
        assert '2 not proven (no certified age witness)' in measured
    else:
        assert measured in readme, measured


def test_verify_reports_match_and_pass_at_default_verbosity(bgp_neighbor):
    step = bgp_neighbor.run('../shared/verify.yml', verifier=True)
    assert step.process.returncode == 0, step.output
    assert '"msg": "MATCH: converg PASS"' in step.process.stdout, step.output
    assert '`MATCH: converg PASS`' in (EXAMPLE / 'README.md').read_text()


REPLAY_EVIDENCE = '(evidence: certified interval, read, sampled reads)'
LIVE_EVIDENCE = '(evidence: certified interval, read)'


def test_bgp_readme_quotes_the_live_pass(bgp_neighbor):
    # The README quotes the live run on real devices. The replayed device output carries one
    # session row without a certified age, so the replay adds "sampled reads" to the evidence
    # label. Every other word of the line must match the replay.
    first = LINE.findall(bgp_neighbor.log())[0]
    result = json.loads((bgp_neighbor.directory / '.converg' / first / 'verdict.json').read_text())
    line = 'converg PASS: ' + result['summary']
    assert REPLAY_EVIDENCE in line, line
    live = line.replace(REPLAY_EVIDENCE, LIVE_EVIDENCE)
    assert live in (EXAMPLE / 'README.md').read_text(), live
