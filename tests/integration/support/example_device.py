# SPDX-License-Identifier: GPL-3.0-or-later
"""Record configuration requests from the shipped playbooks without a network."""
import json
import os
from pathlib import Path

from ansible.plugins.action import ActionBase
from ansible.utils.display import Display


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        host = task_vars["inventory_hostname"]
        directory = Path(os.environ["EXAMPLE_DEVICES"])
        args = self._task.args
        read = self._task.action.endswith(("_command", "_facts"))
        row = {"host": host, "action": self._task.action, "args": args, "write": not read}
        with (directory / "requests.jsonl").open("a") as stream:
            stream.write(json.dumps(row) + "\n")
        path = directory / host
        config = path.read_text()
        if not read:
            if args.get("parents") == ["interface Loopback101"]:
                config = config.replace("end\n", "interface Loopback101\n description converg example loopback\nend\n")
                if (directory / "concurrent").exists():
                    config = config.replace("end\n", " ip address 192.0.2.55/24\nend\n")
                if (directory / "loopback-extra").exists():
                    config = config.replace("end\n", " " + (directory / "loopback-extra").read_text() + "\nend\n")
            for line in args.get("lines", []):
                if line == "no interface Loopback101":
                    config = config.replace(" no ip address\n", "")
                    config = config.replace("interface Loopback101\n description converg example loopback\n", "")
                if line.startswith("no neighbor "):
                    peer = task_vars["bgp_peer_address"]
                    config = config.replace(f" neighbor {peer} remote-as {task_vars['bgp_peer_as']}\n", "")
                    config = config.replace(
                        f" address-family ipv4\n  neighbor {peer} activate\n exit-address-family\n", ""
                    )
                if line.startswith("no vrf "):
                    config = config.replace(f"{line[3:]}\n rd {task_vars['vrf_rd']}\n", "")
                    if line.startswith("no vrf instance "):
                        config = config.replace(f"no ip routing vrf {task_vars['vrf_name']}\n", "")
            path.write_text(config)
            return {"changed": True}
        # The vendor module stubs validate arguments without applying changes.
        # A successful registered task supplies the next simulated device snapshot.
        vendor = "ios" if task_vars["ansible_network_os"] == "cisco.ios.ios" else "eos"
        if os.environ.get("EXAMPLE_SIMULATE_WRITE") and task_vars.get(f"example_{vendor}_change", {}).get("changed"):
            if "bgp_peer_address" in task_vars:
                peer = task_vars["bgp_peer_address"]
                addition = f" neighbor {peer} remote-as {task_vars['bgp_peer_as']}\n"
                if vendor == "ios":
                    addition += f" address-family ipv4\n  neighbor {peer} activate\n exit-address-family\n"
            else:
                kind = "definition" if vendor == "ios" else "instance"
                addition = f"vrf {kind} CV_A\n rd {task_vars['vrf_rd']}\n"
                if vendor == "eos":
                    addition += "no ip routing vrf CV_A\n"
            if addition not in config:
                config = config.replace("end\n", addition + "end\n")
                path.write_text(config)
        if self._task.action.endswith("_facts"):
            # The network action can print the response before it returns.
            Display().vvvvv(config)
            if (directory / "exception-read").exists():
                raise RuntimeError(config)
            if (directory / "failed-read").exists():
                return {"failed": True, "msg": config}
            if (directory / "unreachable").exists():
                return {"unreachable": True, "msg": config}
            if (directory / "different-device").exists():
                host = "other"
            return {"changed": False, "ansible_facts": {"ansible_net_config": config,
                                                        "ansible_net_serialnum": "fake-" + host}}
        answers = {
            "show running-config": config,
            "show running-config section router bgp": config,
            "show running-config | section ^router bgp": config,
            "show vrf": "Name Default_RD Interfaces\n" + (
                "CV_A 65002:101 Loopback101" if "CV_A" in config else ""
            ),
            "show running-config | include ^interface": "\n".join(
                line for line in config.splitlines() if line.startswith("interface ")
            ),
        }
        return {"changed": False, "stdout": [answers[cmd] for cmd in args["commands"]]}
