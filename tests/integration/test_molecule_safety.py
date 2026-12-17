# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise example safety checks with real plays and local vendor substitutes."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "extensions/molecule"
PLAYBOOK = ROOT / ".venv-dev/bin/ansible-playbook"
SCENARIOS = ("bgp-neighbor", "bgp-hidden-failure", "vrf-ios-xe", "vrf-eos")
SECRET = "synthetic-private-setting-129"


class Lab:
    def __init__(self, folder, name):
        self.folder = folder
        self.token = "a" * 32
        self.capture = True
        self.name = name
        self.directory = folder / "molecule" / name
        shutil.copytree(EXAMPLES, self.directory.parent)
        config = yaml.safe_load((self.directory / "molecule.yml").read_text())
        self.plays = config["ansible"]["playbooks"]
        self.bgp = name.startswith("bgp-")
        source = self.directory.parent if self.bgp else self.directory
        inventory = yaml.safe_load((source / "inventory.yml").read_text())
        children = inventory["all"]["children"]
        group = children["bgp_pair" if self.bgp else "vrf_device"]
        group["vars"] = {}
        self.hosts = group["hosts"]
        for host, attrs in self.hosts.items():
            for key in ("ansible_become", "ansible_become_method", "ansible_password"):
                attrs.pop(key, None)
            attrs.update(ansible_connection="local", ansible_python_interpreter=sys.executable)
            self.set_config(host)
        self.inventory = folder / "inventory.yml"
        self.inventory.write_text(yaml.safe_dump(inventory))
        self.requests = folder / "requests.jsonl"
        self.requests.touch()
        stub = Path(__file__).with_name("support") / "example_device.py"
        local = folder / "collections/ansible_collections/converg"
        local.mkdir(parents=True)
        (local / "verify").symlink_to(ROOT)
        for namespace, vendor in (("cisco", "ios"), ("arista", "eos")):
            plugins = folder / "collections/ansible_collections" / namespace / vendor / "plugins"
            (plugins / "action").mkdir(parents=True)
            (plugins / "modules").mkdir()
            for kind in ("command", "facts", "config", "bgp_global", "vrf_global",
                         "vrf_address_family", "vrf_interfaces", "vrf", "l3_interfaces"):
                filename = f"{vendor}_{kind}.py"
                shutil.copyfile(stub, plugins / "action" / filename)
                (plugins / "modules" / filename).write_text("raise RuntimeError('Expected local action')\n")

    def set_config(self, host, extra="", *, process=True):
        local = self.hosts[host].get("bgp_local_as")
        router = f"router bgp {local}\n" if process and local else ""
        (self.folder / host).write_text(
            f"version 17.6\nhostname {host}\nusername test secret {SECRET}\n"
            f"interface Ethernet1\n!\n{router}{extra}\n!\nend\n"
        )

    def run(self, phase, *args, settings=None):
        start = self.requests.stat().st_size
        env = {
            "HOME": str(self.folder), "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
            "ANSIBLE_COLLECTIONS_PATH": str(self.folder / "collections"),
            "ANSIBLE_COLLECTIONS_SCAN_SYS_PATH": "False", "ANSIBLE_NOCOLOR": "True",
            "EXAMPLE_DEVICES": str(self.folder), "MOLECULE_SCENARIO_DIRECTORY": str(self.directory),
            "MOLECULE_SCENARIO_NAME": self.name, "CONVERG_EXAMPLE_RUN": self.token,
            "ANSIBLE_LOG_PATH": str(self.directory / "ansible-job.log"),
        }
        if self.capture:
            env.update(ANSIBLE_CALLBACKS_ENABLED="converg.verify.capture",
                       CONVERG_CAPTURE_PLAYBOOKS="converge.yml")
        env.update(settings or {})
        result = subprocess.run(
            [PLAYBOOK, "-i", self.inventory, self.plays[phase], *args], cwd=self.directory,
            env=env, capture_output=True, text=True, timeout=60, check=False,
        )
        self.output = result.stdout + result.stderr
        self.calls = [json.loads(line) for line in self.requests.read_bytes()[start:].splitlines()]
        self.writes = [call for call in self.calls if call["write"]]
        assert SECRET not in self.output
        assert SECRET not in (self.directory / "ansible-job.log").read_text()
        return result.returncode


@pytest.mark.parametrize("name", SCENARIOS)
@pytest.mark.parametrize("phase", ("prepare", "cleanup"))
def test_existing_resources_survive(tmp_path, name, phase):
    lab = Lab(tmp_path, name)
    if lab.bgp:
        host = "ios-01" if name == "bgp-neighbor" else "eos-01"
        attrs = lab.hosts[host]
        lab.set_config(host, f" neighbor {attrs['bgp_peer_address']} remote-as {attrs['bgp_peer_as']}")
    else:
        vrf = "vrf definition" if name == "vrf-ios-xe" else "vrf instance"
        lab.set_config("router-01", f"{vrf} CV_A\n!\ninterface Loopback101")
    code = lab.run(phase)
    assert not lab.writes, lab.writes
    assert code == 2 and "Refusing" in lab.output, lab.output
    if phase == "prepare":
        assert {call["host"] for call in lab.calls} == set(lab.hosts)


@pytest.mark.parametrize("name", SCENARIOS)
def test_clean_prepare(tmp_path, name):
    lab = Lab(tmp_path, name)
    assert lab.run("prepare") == 0, lab.output
    assert {call["host"] for call in lab.calls} == set(lab.hosts)
    assert [call["args"]["lines"] for call in lab.writes] == (
        [] if lab.bgp else [["description converg example loopback"]]
    )


@pytest.mark.parametrize("name", SCENARIOS)
def test_require_trusted_ssh_keys(name):
    scenario = EXAMPLES / name
    inventory = EXAMPLES if name.startswith("bgp-") else scenario
    groups = yaml.safe_load((inventory / "inventory.yml").read_text())["all"]["children"]
    target = groups["bgp_pair" if name.startswith("bgp-") else "vrf_device"]["vars"]
    assert target["ansible_network_cli_ssh_type"] == "libssh"
    settings = yaml.safe_load((scenario / "molecule.yml").read_text())["ansible"]["cfg"]
    assert settings["defaults"]["host_key_checking"] is True
    assert settings["libssh_connection"]["host_key_auto_add"] is False


@pytest.mark.parametrize("override", [
    {"ssh_type": "paramiko"}, {"ssh_type": "auto"}, {"host_key_checking": False},
    {"host_key_auto_add": True}, {"remote_addr": "192.0.2.22"}, {"port": 2222},
    {"transport": "ansible.netcommon.httpapi"}, {"proxy_command": "proxy"},
    {"ssh_args": "proxy"}, {"ssh_common_args": "proxy"}, {"ssh_extra_args": "proxy"},
    {"config_file": "other-config"},
])
def test_unsafe_ssh_handoff_stops_before_read(override):
    from ansible_collections.converg.verify.plugins.action.molecule_snapshot import ActionModule

    options = {"ssh_type": "libssh", "host_key_checking": True, "host_key_auto_add": False,
               "remote_addr": "192.0.2.11", "port": 22}
    options.update(override)
    action = object.__new__(ActionModule)
    action._task = SimpleNamespace(args={"family": "bgp", "phase": "prepare"})
    action._play_context = SimpleNamespace(port=options["port"])
    action._connection = SimpleNamespace(
        transport=options.get("transport", "ansible.netcommon.network_cli"), ssh_type=options["ssh_type"],
        has_option=lambda name: name in options, get_option=options.get, get_options=options.copy,
    )
    action._read = lambda variables: pytest.fail("contacted a device with unsafe SSH settings")
    result = action.run(task_vars={"inventory_hostname": "ios-01", "ansible_host": "192.0.2.11"})
    assert "SSH" in result["refusal"] and "ios-01" in result["refusal"]


@pytest.mark.parametrize("args,settings", [
    (("-vvvvv",), {}),
    ((), {"ANSIBLE_LOG_VERBOSITY": "5"}),
    ((), {"ANSIBLE_PERSISTENT_LOG_MESSAGES": "true"}),
    (("-e", "ansible_persistent_log_messages=true"), {}),
])
def test_unsafe_logging_stops_before_read(tmp_path, args, settings):
    lab = Lab(tmp_path, "vrf-ios-xe")
    assert lab.run("prepare", *args, settings=settings) == 2, lab.output
    assert not lab.calls and "logging" in lab.output


@pytest.mark.parametrize("vendor,activation,owned", [
    ("ios", "  neighbor 10.100.0.2 activate", True),
    ("ios", "  neighbor 10.100.0.3 activate", False),
    ("ios", "  neighbor 10.100.0.2 activate\n  neighbor 10.100.0.2 route-map OTHER in", False),
    ("eos", "  neighbor 10.100.0.2 activate", False),
])
def test_only_ios_default_activation_belongs_to_the_example(vendor, activation, owned):
    from ansible_collections.converg.verify.plugins.plugin_utils.packs.molecule import (
        digest,
        without_change,
    )

    original = ["router bgp 65001", "end"]
    config = [original[0], " neighbor 10.100.0.2 remote-as 65002", " address-family ipv4",
              *activation.splitlines(), " exit-address-family", "end"]
    settings = {"bgp_peer_address": "10.100.0.2", "bgp_peer_as": "65002"}
    actual = without_change({"vendor": vendor, "config": config}, settings, "neighbor")
    assert (actual == digest(original)) is owned


@pytest.mark.parametrize("extra,owned", [
    (["no ip routing vrf CV_A"], True),
    (["ip routing vrf CV_A"], False),
    (["no ip routing vrf OTHER"], False),
    (["no ip routing vrf CV_A", "no ip routing vrf CV_A"], False),
    (["no ip routing vrf CV_A", "ip route vrf CV_A 192.0.2.0/24 Null0"], False),
])
def test_eos_default_routing_is_limited_to_the_new_vrf(extra, owned):
    from ansible_collections.converg.verify.plugins.plugin_utils.packs.molecule import (
        digest,
        without_change,
    )

    settings = {"vrf_name": "CV_A", "vrf_rd": "65002:101", "vrf_loopback": "Loopback101",
                "vrf_loopback_address": "10.202.1.1/24"}
    config = ["vrf instance CV_A", "   rd 65002:101", "interface Loopback101",
              "   description converg example loopback", "   vrf CV_A", "   ip address 10.202.1.1/24",
              *extra, "end"]
    actual = without_change({"vendor": "eos", "config": config}, settings, "vrf")
    assert (actual == digest(["end"])) is owned


@pytest.mark.parametrize("collision", ["endpoint", "serial"])
def test_bgp_pair_requires_two_distinct_devices(tmp_path, collision):
    lab = Lab(tmp_path, "bgp-neighbor")
    if collision == "endpoint":
        inventory = yaml.safe_load(lab.inventory.read_text())
        hosts = inventory["all"]["children"]["bgp_pair"]["hosts"]
        hosts["eos-01"]["ansible_host"] = hosts["ios-01"]["ansible_host"]
        lab.inventory.write_text(yaml.safe_dump(inventory))
    else:
        # Both simulated devices return the same serial number.
        (tmp_path / "different-device").touch()
    code = lab.run("prepare")
    assert not lab.writes
    assert code == 2 and "distinct devices" in lab.output, lab.output
    assert "fake-other" not in lab.output
    assert not (lab.directory.parent / ".converg-ownership/active.json").exists()


@pytest.mark.parametrize("problem", ["missing", "mismatch", "group", "truncated", "limit"])
def test_bgp_refuses_incomplete_or_conflicting_input(tmp_path, problem):
    lab = Lab(tmp_path, "bgp-neighbor")
    args = ()
    if problem == "missing":
        lab.set_config("eos-01", process=False)
    if problem == "mismatch":
        lab.set_config("eos-01", "router bgp 111", process=False)
    if problem == "group":
        lab.set_config("eos-01", " neighbor 10.100.0.1 peer group existing")
    if problem == "truncated":
        (tmp_path / "eos-01").write_text("version 4.32\nrouter bgp 65002\n")
    if problem == "limit":
        args = ("--limit", "ios-01,localhost")
    code = lab.run("prepare", *args)
    assert not lab.writes
    assert code == 2 and "Refusing" in lab.output, lab.output


@pytest.mark.parametrize("name", SCENARIOS)
def test_abandoned_setup_is_not_implicitly_resumed(tmp_path, name):
    lab = Lab(tmp_path, name)
    assert lab.run("prepare") == 0, lab.output
    assert lab.run("prepare") == 2, lab.output
    assert "Refusing" in lab.output and not lab.writes
    assert all(SECRET.encode() not in f.read_bytes() for f in lab.directory.parent.rglob("*") if f.is_file())


@pytest.mark.parametrize("name", SCENARIOS)
def test_cleanup_after_prepare_only_restores_the_baseline(tmp_path, name):
    lab = Lab(tmp_path, name)
    before = {host: (tmp_path / host).read_text() for host in lab.hosts}
    assert lab.run("prepare") == 0, lab.output
    assert lab.run("cleanup") == 0, lab.output
    assert [call["args"]["lines"] for call in lab.writes] == (
        [] if lab.bgp else [["no interface Loopback101"]]
    )
    assert before == {host: (tmp_path / host).read_text() for host in lab.hosts}
    assert lab.run("cleanup") == 0 and not lab.writes, lab.output


def test_cleanup_preserves_loopback_modified_by_someone_else(tmp_path):
    lab = Lab(tmp_path, "vrf-eos")
    assert lab.run("prepare") == 0, lab.output
    lab.set_config("router-01", "interface Loopback101\n ip address 192.0.2.1/24")
    assert lab.run("cleanup") == 2, lab.output
    assert "Loopback101" in lab.output and not lab.writes


@pytest.mark.parametrize("name", SCENARIOS)
def test_converge_refuses_changes_since_prepare(tmp_path, name):
    lab = Lab(tmp_path, name)
    assert lab.run("prepare") == 0, lab.output
    if lab.bgp:
        lab.set_config("eos-01", " neighbor 10.100.0.1 peer group foreign")
    else:
        lab.set_config("router-01", "interface Loopback101\n ip address 192.0.2.1/24")
    code = lab.run("converge")
    assert not lab.writes
    assert code == 2 and "device state changed since the last check" in lab.output, lab.output
    assert {call["host"] for call in lab.calls} == set(lab.hosts)
    assert lab.run("cleanup") == 2 and not lab.writes


@pytest.mark.parametrize("name", SCENARIOS)
def test_no_change_without_setup(tmp_path, name):
    lab = Lab(tmp_path, name)
    code = lab.run("converge")
    assert not lab.writes
    assert code == 2 and "Refusing" in lab.output, lab.output
    assert {call["host"] for call in lab.calls} == set(lab.hosts)


@pytest.mark.parametrize("name,vendor", [("vrf-ios-xe", "IOS-XE"), ("vrf-eos", "EOS")])
def test_start_at_loopback_task_cannot_bypass_setup(tmp_path, name, vendor):
    lab = Lab(tmp_path, name)
    lab.set_config("router-01", "interface Loopback101")
    assert lab.run("prepare", "--start-at-task", f"Create the loopback on {vendor}, outside any VRF") != 0
    assert not lab.writes
    assert "example_permit" in lab.output, lab.output


def test_new_execution_cannot_claim_abandoned_setup(tmp_path):
    lab = Lab(tmp_path, "vrf-ios-xe")
    assert lab.run("prepare") == 0, lab.output
    record = lab.directory.parent / ".converg-ownership/active.json"
    device = tmp_path / "router-01"
    original = record.read_bytes(), device.read_bytes()
    lab.token = "b" * 32
    assert lab.run("prepare") == 2 and not lab.writes
    assert lab.run("cleanup") == 2 and not lab.writes
    assert original == (record.read_bytes(), device.read_bytes())
    lab.token = "a" * 32
    assert lab.run("cleanup") == 0, lab.output
    assert "Loopback101" not in device.read_text()


def test_check_mode_cannot_claim_resources(tmp_path):
    lab = Lab(tmp_path, "vrf-eos")
    assert lab.run("prepare", "--check") == 2 and not lab.writes
    assert not (lab.directory.parent / ".converg-ownership").exists()


def test_incomplete_write_confirmation_cannot_claim_foreign_address(tmp_path):
    lab = Lab(tmp_path, "vrf-eos")
    (tmp_path / "concurrent").touch()
    assert lab.run("prepare") == 2, lab.output
    assert "Refusing" in lab.output
    assert lab.run("cleanup") == 2 and not lab.writes


@pytest.mark.parametrize("extra,expected", [("no ip address", 0), ("ip access-group keep in", 2)])
def test_ios_unaddressed_loopback(tmp_path, extra, expected):
    lab = Lab(tmp_path, "vrf-ios-xe")
    (tmp_path / "loopback-extra").write_text(extra)
    assert lab.run("prepare") == expected, lab.output
    if expected:
        assert "unexpected configuration" in lab.output
        assert lab.run("cleanup") == 2 and not lab.writes
    else:
        assert lab.run("cleanup") == 0, lab.output


def test_no_fresh_capture_is_a_distinct_refusal(tmp_path):
    lab = Lab(tmp_path, "bgp-neighbor")
    assert lab.run("prepare") == 0, lab.output
    lab.capture = False
    assert lab.run("converge") == 2 and not lab.writes
    assert "no fresh capture" in lab.output, lab.output


@pytest.mark.parametrize("problem", ["missing", "linked", "hardlink", "damaged", "public", "different-device",
                                      "failed-read", "unreachable", "exception-read"])
def test_cleanup_refuses_untrusted_state(tmp_path, problem):
    lab = Lab(tmp_path, "vrf-eos")
    assert lab.run("prepare") == 0, lab.output
    record = lab.directory.parent / ".converg-ownership/active.json"
    assert record.stat().st_mode & 0o777 == 0o600
    assert record.parent.stat().st_mode & 0o777 == 0o700
    if problem in ("missing", "linked"):
        original = record.rename(tmp_path / "original")
        if problem == "linked":
            record.symlink_to(original)
    elif problem == "hardlink":
        (tmp_path / "hardlink").hardlink_to(record)
    elif problem == "damaged":
        record.write_text("damaged")
    elif problem == "public":
        record.chmod(0o644)
    else:
        (tmp_path / problem).touch()
    assert lab.run("cleanup") != 0, lab.output
    assert not lab.writes
    assert "router-01" in lab.output and "Loopback101" in lab.output
    assert "Inspect" in lab.output
