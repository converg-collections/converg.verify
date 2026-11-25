# SPDX-License-Identifier: GPL-3.0-or-later
"""Read one device through its delegated persistent connection."""

from __future__ import annotations

import socket

from ansible.errors import AnsibleError
from ansible.module_utils.common.text.converters import to_text
from ansible.module_utils.connection import Connection
from ansible.module_utils.connection import ConnectionError as ModuleConnectionError
from ansible.plugins.action import ActionBase


def _failure_text(error: Exception) -> str:
    """The read failure, with the class and number of the OS error behind it.

    Ansible raises its connection error from the OS error, so the number is only in the cause.
    The cause's own text is left out.
    """
    text = to_text(error)
    cause = error.__cause__
    if isinstance(cause, OSError):
        number = f", errno {cause.errno}" if isinstance(cause.errno, int) else ""
        text += f" ({type(cause).__name__}{number})"
    return text


def _read(socket_path: str, command: str, timeout: float) -> str:
    """Run one cliconf read with a bounded controller-side socket wait."""
    previous_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        try:
            output = Connection(socket_path).get(command=command)
        except (ModuleConnectionError, AnsibleError) as error:
            raise RuntimeError(_failure_text(error)) from error
    finally:
        socket.setdefaulttimeout(previous_timeout)
    return to_text(output, errors="surrogate_or_strict") if output is not None else ""


def _resolve_derived(run, plan, device):
    """Resolve this device's derived templates from the anchored fragments of their source devices.

    The source devices come earlier in the sealed device order, so their fragments are
    anchored before this device is observed. An absent fragment fails the template.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import observing, spool
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Obligation,
        Observation,
        ReadInstance,
    )

    if not any(item.get("device") == device and item.get("derivation") is not None for item in plan["reads"]):
        return {}
    reads = [ReadInstance.from_dict(item) for item in plan["reads"]]
    templates = [read for read in reads if read.device == device and read.derivation is not None]

    def sources(source):
        try:
            document = spool.read_anchored(run, observing.observation_document_name(source))
        except spool.SpoolError:
            return None
        if (not isinstance(document, dict) or document.get("device") != source
                or document.get("plan_digest") != plan.get("digest")):
            return None
        concrete = [ReadInstance.from_dict(item) for item in document.get("reads", [])]
        return concrete, [Observation(**item) for item in document.get("observations", [])]

    obligations = [Obligation(**dict(item)) for item in plan.get("obligations", [])]
    return observing.resolve_derived(reads, obligations, templates, sources)


def _accepted_baseline(run, plan, device):
    """This device's read before the change, only when it passes the decision's own acceptance.

    The document must be anchored, match the digest, declaration and order the plan sealed
    for this device, and name the planned platform. Anything else is not used, and the
    observer proceeds as if no baseline was taken, so the result names the missing baseline.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import baseline, spool
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Observation,
        ReadInstance,
    )

    # A rejected entry yields no usable document, by the decision's own rule.
    entry = (plan.get("baseline") or {}).get(device)
    if not isinstance(entry, dict):
        return None
    try:
        document = spool.read_anchored(run, baseline.document_name(device))
        accepted = baseline.accepted({**plan, "baseline": {device: entry}}, [document])
        return [([ReadInstance.from_dict(item) for item in usable["reads"]],
                 [Observation(**item) for item in usable["observations"]]) for usable in accepted] or None
    except (spool.SpoolError, TypeError, ValueError, KeyError, AttributeError):
        return None


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _supports_check_mode = True
    _supports_async = False

    def run(self, tmp=None, task_vars=None):
        from ansible_collections.converg.verify.plugins.plugin_utils import (
            observing,
            packs,
            planning,
            spool,
        )

        del tmp
        result = super().run(task_vars=task_vars)
        result.pop("invocation", None)
        result["changed"] = False

        if self._task.args:
            return {
                **result,
                "failed": True,
                "msg": (
                    "converg.verify.observe takes no policy arguments; its sampling policy "
                    "comes from the sealed plan"
                ),
            }

        device = str(self._task.delegate_to or "").strip()
        if not device:
            return {
                **result,
                "failed": True,
                "msg": "converg.verify.observe must be delegated to a device",
            }

        try:
            run = spool.require_run()
            spool.verify_stream(run, prefix=True)
            plan = spool.read_anchored(run, "plan")
            planning.verify_plan(plan, run_id=run.token)
            policy = observing.policy_from_plan(plan)
            started_at = observing.start_from_plan(plan)
        except (spool.SpoolError, observing.ObservationPlanError, planning.PlanIntegrityError) as error:
            raise AnsibleError(str(error)) from error

        devices = plan.get("devices")
        if not isinstance(devices, list) or device not in devices:
            raise AnsibleError(
                f"{device} is not one of the devices covered by the sealed observation plan"
            )

        platform = (plan.get("packs") or {}).get(device)
        pack = packs.for_platform(platform)
        if pack is None:
            raise AnsibleError(f"converg has no pack for platform (type {type(platform).__name__})")

        obligations = plan.get("obligations")
        if not isinstance(obligations, list):
            raise AnsibleError("the sealed observation plan has no obligations list")
        mine = [item for item in obligations if item.get("device") == device]
        reads = [item for item in plan["reads"] if item["device"] == device]
        try:
            derived = _resolve_derived(run, plan, device)
        except (TypeError, ValueError, KeyError) as error:
            raise AnsibleError(f"converg could not resolve derived reads for {device}: {error}") from error

        if pack.declaration.transport == "cliconf":
            socket_path = getattr(self._connection, "socket_path", None)
            if not socket_path:
                return {**result, "failed": True, "msg": f"no persistent connection socket for {device}"}

            def reader(command: str, timeout: float) -> str:
                return _read(socket_path, command, timeout)
        elif pack.declaration.transport == "kubernetes":
            from ansible_collections.converg.verify.plugins.plugin_utils.bindings.api_reader import (
                Reader,
            )

            variables = ((task_vars or {}).get("hostvars") or {}).get(device, {})
            reader = Reader(variables)
            result["converg_credentials"] = reader.credential
        else:
            return {**result, "failed": True, "msg": "unsupported platform transport"}

        observations, rounds = observing.observe_device(
            device,
            pack,
            mine,
            reader,
            reads=reads,
            policy=policy,
            started_at=started_at,
            derived=derived,
            baseline=_accepted_baseline(run, plan, device),
        )
        concrete = [item.to_dict() for item in observing.concrete_reads(derived)]

        try:
            written = spool.write_document(
                run,
                observing.observation_document_name(device),
                {
                    "device": device,
                    "plan_digest": plan.get("digest"),
                    "observations": [item.to_dict() for item in observations],
                    # Each concrete derived read, with the sealed templates it serves.
                    **({"reads": concrete} if concrete else {}),
                },
            )
        except spool.SpoolError as error:
            raise AnsibleError(str(error)) from error

        result["converg_anchors"] = {written.path.stem: written.sha256}
        result["converg_observed"] = device
        result["converg_rounds"] = rounds
        return result
