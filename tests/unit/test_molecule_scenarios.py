"""Check each shipped VRF scenario's inventory and test sequence."""
from pathlib import Path

import pytest
import yaml

EXAMPLE = Path(__file__).resolve().parents[2] / "extensions/molecule"


@pytest.mark.parametrize("scenario,network_os,second_step", [
    ("vrf-ios-xe", "cisco.ios.ios", "idempotence"),
    ("vrf-eos", "arista.eos.eos", "converge"),
])
def test_vrf_scenario_uses_its_platform_and_sequence(scenario, network_os, second_step):
    directory = EXAMPLE / scenario
    config = yaml.safe_load((directory / "molecule.yml").read_text())
    assert config["scenario"] == {
        "name": scenario,
        "test_sequence": ["create", "prepare", "converge", second_step, "verify", "cleanup", "destroy"],
    }
    assert config["ansible"]["executor"]["args"]["ansible_playbook"] == ["--inventory=inventory.yml"]
    inventory = yaml.safe_load((directory / "inventory.yml").read_text())
    children = inventory["all"]["children"]
    assert set(children) == {"vrf_device", "controller"}
    assert children["vrf_device"]["vars"]["ansible_connection"] == "ansible.netcommon.network_cli"
    hosts = children["vrf_device"]["hosts"]
    assert set(hosts) == {"router-01"}
    assert hosts["router-01"]["ansible_network_os"] == network_os
    assert config["platforms"] == [{"name": "router-01"}]
    assert set(children["controller"]["hosts"]) == {"localhost"}
    assert children["controller"]["hosts"]["localhost"]["ansible_connection"] == "local"
    if network_os == "arista.eos.eos":
        assert hosts["router-01"]["ansible_become"] is True
        assert hosts["router-01"]["ansible_become_method"] == "ansible.netcommon.enable"
    else:
        assert "ansible_become" not in hosts["router-01"]
    for playbook in config["ansible"]["playbooks"].values():
        assert (directory / playbook).is_file(), playbook
    assert config["ansible"]["env"]["CONVERG_CAPTURE_PLAYBOOKS"] == "converge.yml"
    assert Path(config["ansible"]["playbooks"]["converge"]).name == "converge.yml"
    assert config["ansible"]["playbooks"]["verify"] == "../shared/verify.yml"


def test_shipped_scenarios_are_the_two_vrf_and_two_bgp_examples():
    assert {path.parent.name for path in EXAMPLE.glob("*/molecule.yml")} == {
        "vrf-ios-xe", "vrf-eos", "bgp-neighbor", "bgp-hidden-failure",
    }
