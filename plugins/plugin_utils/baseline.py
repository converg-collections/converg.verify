# SPDX-License-Identifier: GPL-3.0-or-later
"""Collect and seal the optional pre-change device reads."""
from __future__ import annotations

import hashlib
import json
import time
from datetime import UTC, datetime

from ansible_collections.converg.verify.plugins.plugin_utils import bindings, packs
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Observation,
    ReadInstance,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import valid_read_timing


def document_name(device):
    return "baseline_" + hashlib.sha256(device.encode("utf-8")).hexdigest()[:32]


def digest(document):
    """Match the bytes written by spool.write_document, including its whitespace."""
    return hashlib.sha256(json.dumps(document, allow_nan=False, sort_keys=True, indent=2).encode()).hexdigest()


def read_set(device, platform):
    declarations = [read for binding in bindings.declared() if binding.platform == platform
                    for read in binding.reads if not read.parameters]
    declarations.extend(read for read in packs.get(platform).shared_reads if not read.parameters)
    found, sent = {}, set()
    for read in declarations:
        # A read that differs from an earlier one only in its cell parses the same answer the
        # same way, so the device is asked once; a different parser of the same text stays.
        same = (read.command, read.read_id, getattr(read.parse, "_partial_parser", read.parse),
                read.key_domain, read.schema)
        if same in sent:
            continue
        sent.add(same)
        instance = ReadInstance.create(device, platform, read.read_id, read.cell, {}, read.command)
        found[instance.read] = instance
    return list(found.values())


def collect(device, platform, reader, *, now=time.monotonic, utcnow=None):
    from ansible_collections.converg.verify.plugins.plugin_utils import observing

    pack = packs.for_platform(platform)
    utcnow = utcnow or (lambda: datetime.now(UTC).isoformat().replace("+00:00", "Z"))
    reads = read_set(device, platform)
    observations = []
    for read in reads:
        acquired, error = observing._read_once(pack, [read], reader, 30.0, float("inf"), now, utcnow, 0)
        observations.append(Observation(read.read, device, pack.name, pack.version,
                                        tuple(acquired.values()), error).to_dict())
    return {"device": device, "platform": platform, "reads": [read.to_dict() for read in reads],
            "observations": observations}


def inspect(document):
    """Validate exact requests and typed acquisitions before admitting any device baseline."""
    from ansible_collections.converg.verify.plugins.plugin_utils.artifact import (
        _validate_observation,
    )

    if set(document) != {"device", "platform", "reads", "observations"}:
        raise ValueError("baseline_read_mismatch: document fields")
    device, platform = document["device"], document["platform"]
    expected = {read.read: read for read in read_set(device, platform)}
    supplied = document["reads"]
    if not isinstance(supplied, list):
        raise TypeError("baseline_read_mismatch: reads")
    seen = set()
    for item in supplied:
        read = ReadInstance.from_dict(item)
        if read.read not in expected or read != expected[read.read] or read.read in seen:
            raise ValueError(f"baseline_read_mismatch: {read.read_id}")
        seen.add(read.read)
    if seen != set(expected):
        raise ValueError("baseline_read_mismatch: incomplete read set")
    declarations = {(device, ref): bindings.read_for(platform, read.read_id, read.cell)
                    for ref, read in expected.items()}
    seen, ends = set(), []
    pack = packs.for_platform(platform)
    for number, item in enumerate(document["observations"]):
        try:
            _validate_observation(item, number, declarations)
        except Exception as error:
            raise ValueError("baseline_read_mismatch: invalid observation") from error
        obs = Observation(**item)
        if obs.device != device or obs.read in seen or (obs.pack, obs.pack_version) != (pack.name, pack.version):
            raise ValueError("baseline_read_mismatch: observation identity")
        seen.add(obs.read)
        if obs.error is None and len(obs.rounds) != 1:
            raise ValueError("baseline_read_mismatch: missing successful round")
        if len(obs.rounds) > 1 or any(acq.round != 0 or not valid_read_timing(acq.timing) for acq in obs.rounds):
            raise ValueError("baseline_read_mismatch: round")
        ends.extend(acq.timing["read_ended_monotonic"] for acq in obs.rounds)
    if seen != set(expected):
        raise ValueError("baseline_read_mismatch: missing observations")
    return list(expected.values()), max(ends, default=None)


def seal(documents, devices, started):
    """Reject one device without losing baselines on the others."""
    result = {}
    for document in documents:
        device = document.get("device")
        if not isinstance(device, str) or not device:
            raise ValueError("baseline_read_mismatch: device")
        if device in result:
            result[device] = {"rejected": "baseline_read_mismatch: duplicate device"}
            continue
        try:
            reads, ended = inspect(document)
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            reason = str(error)
            result[device] = {"rejected": reason if reason.startswith("baseline_read_mismatch")
                              else "baseline_read_mismatch: invalid declaration or observation"}
            continue
        if started is None or ended is None:
            result[device] = {"rejected": "baseline_order_unproven"}
        elif ended > started:
            result[device] = {"rejected": "baseline_after_first_mutation"}
        else:
            result[device] = {"document": document_name(device), "sha256": digest(document),
                              "read_ended_monotonic": ended, "reads": [read.to_dict() for read in reads]}
    for device in devices:
        result.setdefault(device, {"rejected": "baseline_missing"})
    return result


def accepted(plan, documents):
    """Verify sealed document heads again before decoding facts or building an artifact."""
    entries = plan.get("baseline", {})
    seen, usable = set(), []
    for document in documents:
        device = document["device"]
        if device in seen:
            raise ValueError("INTEGRITY_FAILED: repeated baseline device")
        seen.add(device)
        entry = entries.get(device)
        if entry is None:
            raise ValueError("INTEGRITY_FAILED: baseline device was not sealed")
        if "rejected" in entry:
            continue
        if digest(document) != entry["sha256"]:
            raise ValueError("INTEGRITY_FAILED: baseline document head differs from sealed digest")
        checked = seal([document], [], plan["preservation"]["started_monotonic"])[device]
        if {key: value for key, value in checked.items() if key != "sha256"} != {
                key: value for key, value in entry.items() if key != "sha256"}:
            raise ValueError("INTEGRITY_FAILED: baseline declaration or order differs from sealed plan")
        if device in plan["devices"]:
            if document["platform"] != plan["packs"][device]:
                raise ValueError("INTEGRITY_FAILED: baseline platform differs from sealed plan")
            usable.append(document)
    if any(device not in seen and "rejected" not in entry for device, entry in entries.items()):
        raise ValueError("INTEGRITY_FAILED: sealed baseline document is missing")
    return usable
