# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the disposable lab before authorizing an example operation.

One private record covers a scenario from preparation through cleanup. The
controller and its files must be trusted. A hash can detect accidental damage.
It cannot authenticate a file replaced by another process of the same user.
"""
import fcntl
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from ansible.plugins.action import ActionBase

IOS = "cisco.ios.ios"
EOS = "arista.eos.eos"
TARGETS = {
    "bgp-neighbor": {"ios-01": IOS, "eos-01": EOS},
    "bgp-hidden-failure": {"ios-01": IOS, "eos-01": EOS},
    "vrf-ios-xe": {"router-01": IOS},
    "vrf-eos": {"router-01": EOS},
}


class Refusal(Exception):
    """A diagnostic containing no device response."""


def require(ok, message):
    if not ok:
        raise Refusal(message)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def read_state(host, variables, platform):
    require(variables["ansible_network_os"] == platform, f"{host} has the wrong platform")
    read = variables.get("example_read", {})
    require("snapshot" in read, read.get("refusal", f"no device read for {host}"))
    return read["snapshot"]


def private(info, mode):
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode,
            "the ownership record is not private")


def read_record(directory):
    fd = os.open("active.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd) as stream:
        info = os.fstat(fd)
        private(info, 0o600)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unsafe ownership record")
        record = json.load(stream)
        require(record["checksum"] == digest(record["state"]), "damaged ownership record")
        return record["state"]


def write_record(directory, state):
    # Keep the previous receipt on interruption. A leftover temporary file
    # prevents a new write until the operator has inspected the lab.
    fd = os.open("pending", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    with os.fdopen(fd, "w") as stream:
        json.dump({"state": state, "checksum": digest(state)}, stream)
        stream.flush()
        os.fsync(fd)
    os.replace("pending", "active.json", src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)


def transition(state, phase, rows, hosts, family):
    current = {h: row["current"] for h, row in rows.items()}
    if phase == "prepare":
        for row in rows.values():
            require(not row["exists"], row["name"] + " already exists or is referenced")
        state.update(before=current, expected=current, owned="none", runs=[],
                     stage="preparing" if family == "vrf" else "ready")
    elif phase in ("prepared", "changed"):
        preparing = phase == "prepared"
        require(state["stage"] == ("preparing" if preparing else "changing"), "wrong execution step")
        owned = "loopback" if preparing else ("neighbor" if family == "bgp" else "vrf")
        for host, row in rows.items():
            if state["owned"] != owned:
                task = "created" if preparing else "change"
                receipt = hosts[host][f"example_{row['vendor']}_{task}"]
                require(receipt.get("changed") is True and not receipt.get("failed"),
                        "creation was not confirmed")
            require(row["without_change"] == state["before"][host],
                    "configuration changed outside the example")
        state.update(stage="ready", expected=current, owned=owned)
    elif phase == "restored":
        require(state["stage"] == "cleaning" and state["before"] == current,
                "restoration was not confirmed")
        state.update(stage="closed", expected=current, owned="none")
    elif phase == "cleanup":
        require(state["stage"] in ("ready", "closed") and state["expected"] == current,
                "ownership or current state is uncertain")
        state.update(stage="cleaning")
    elif phase == "change":
        require(state["stage"] == "ready" and state["expected"] == current,
                "device state changed since the last check")
        from ansible_collections.converg.verify.plugins.plugin_utils import spool
        run = spool.current_run()
        require(run is not None and run.token not in state["runs"], "no fresh capture")
        state["runs"].append(run.token)
        state.update(stage="changing")
    else:
        raise Refusal("unknown operation")


def execution(folder):
    token = os.environ.get("CONVERG_EXAMPLE_RUN", "")
    require(re.fullmatch("[a-f0-9]{32}", token), "supply a fresh CONVERG_EXAMPLE_RUN")
    return digest([str(folder), token])


def verify_run(folder, result):
    directory = os.open(folder.parent / ".converg-ownership", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        private(os.fstat(directory), 0o700)
        state = read_record(directory)
    finally:
        os.close(directory)
    count = 1 if folder.name == "bgp-hidden-failure" else 2
    require(state["execution"] == execution(folder) and state["stage"] == "ready"
            and len(state["runs"]) == count and result.get("matched") == "final"
            and result.get("run_id") == state["runs"][-1], "no matching final run for this execution")
    return {"changed": False}


def check_execution(folder, family, phase, hosts):
    scenario = folder.name
    targets = TARGETS[scenario]
    require(scenario.startswith(family + "-") and folder.is_absolute(), "wrong scenario")
    token = execution(folder)
    rows = {h: read_state(h, hosts[h], platform) for h, platform in targets.items()}
    if family == "bgp":
        require(all(len({row[key] for row in rows.values()}) == len(targets)
                    for key in ("endpoint", "device")),
                "BGP neighbors on ios-01 and eos-01 require distinct devices and management endpoints")
    scope = digest([str(folder), token, {h: row["identity"] for h, row in rows.items()}])
    path = folder.parent / ".converg-ownership"
    path.mkdir(mode=0o700, exist_ok=True)
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        private(os.fstat(directory), 0o700)
        fcntl.flock(directory, fcntl.LOCK_EX)
        try:
            state = read_record(directory)
        except FileNotFoundError:
            state = None
        if phase == "prepare":
            require(state is None or state["stage"] == "closed", "an earlier execution needs recovery")
            require(state is None or state["execution"] != token, "use a new execution ID")
            state = {"scope": scope, "execution": token}
        else:
            require(state is not None and state["scope"] == scope, "no matching ownership record")
        transition(state, phase, rows, hosts, family)
        write_record(directory, state)
    except (OSError, ValueError, KeyError, TypeError, Refusal) as error:
        message = str(error) if isinstance(error, Refusal) else "unusable ownership record"
        raise Refusal(message + " for " + ", ".join(r["name"] for r in rows.values())) from None
    finally:
        os.close(directory)
    return {"phase": phase, "targets": list(targets), "owned": state["owned"]}


class ActionModule(ActionBase):
    """Check ownership without returning raw device data."""

    def run(self, tmp=None, task_vars=None):
        try:
            require(not self._task.check_mode, "check mode cannot establish ownership")
            folder = Path(os.environ["MOLECULE_SCENARIO_DIRECTORY"])
            phase = self._task.args["phase"]
            if phase == "verify":
                return verify_run(folder, task_vars["converg_checked"])
            result = check_execution(folder, self._task.args["family"], phase, task_vars["hostvars"])
        except Refusal as exc:
            reason = str(exc)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            reason = "missing or invalid device data or ownership record"
        else:
            return {"changed": False, **result}
        return {"failed": True, "msg": f"Refusing the example operation. {reason}. "
                "Inspect the device and the original execution record before recovery."}
