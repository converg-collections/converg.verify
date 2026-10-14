# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode each device, category, cell and round once from its own sealed reads."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import bindings, categories
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Cell,
    FactRecord,
    FamilyFacts,
    Read,
    SubjectKey,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Obligation,
    Observation,
    ReadInstance,
)


class ReadValues(Mapping):
    """Values by unique read name, with every full sealed instance retained for joins."""

    def __init__(self, instances, reads):
        self.instances = instances
        self.reads = reads
        grouped = {}
        for reference, value in instances.items():
            grouped.setdefault(reads[reference].read_id, []).append(value)
        self.by_name = {name: values[0] for name, values in grouped.items() if len(values) == 1}
        self.names = tuple(grouped)
        self.ambiguous = {name for name, values in grouped.items() if len(values) > 1}

    def __getitem__(self, name):
        if name in self.ambiguous:
            raise ValueError("read name has multiple instances; decode by sealed instance")
        return self.by_name[name]

    def __iter__(self):
        return iter(self.names)

    def __len__(self):
        return len(self.names)


def _detail(part):
    return f"; {part.detail}" if getattr(part, "detail", "") else ""


@dataclass(frozen=True)
class CellFacts:
    family: FamilyFacts | None
    error: Exception | None = None


class FactIndex:
    def __init__(self, reads: list[ReadInstance], observations: list[Observation],
                 obligations: list[Obligation], baseline=None):
        self.reads = {item.read: item for item in reads}
        self.observations: dict[str, Observation] = {}
        self._cells: dict[tuple, tuple[CellFacts, ...]] = {}
        self._groups: dict[tuple, set[str]] = {}
        # One decode per device, category, cell and set of sealed reads: a kind that also
        # reads another category's read decodes when all of its reads have the round, and a
        # missing read never holds back obligations that do not reference it.
        for obligation in obligations:
            self._groups.setdefault(self._key(obligation), set()).update(obligation.reads)
        self.update(observations)
        self.baseline_devices = set()
        self._baseline_index = None
        if baseline:
            before_reads = [item for reads, _observations in baseline for item in reads]
            self.baseline_devices = {item.device for item in before_reads}
            before_observations = [item for _reads, observations in baseline for item in observations]
            self._baseline_index = FactIndex(before_reads, before_observations, obligations)

    def update(self, observations: list[Observation]) -> None:
        """Decode only newly completed rounds while observing a device."""
        self.observations = {item.read: item for item in observations}
        for key, references in self._groups.items():
            device, name, cell, _reads = key
            records = [self.observations[read] for read in sorted(references)
                       if read in self.observations and read in self.reads
                       and self.observations[read].device == device]
            history = list(self._cells.get(key, ()))
            # A round completes only when every sealed read of the group has it.
            complete = len(records) == len([read for read in references if read in self.reads])
            count = min((len(record.rounds) for record in records), default=0) if complete else 0
            for number in range(len(history), count):
                try:
                    values = ReadValues({record.read: record.rounds[number].value for record in records},
                                        {record.read: self.reads[record.read] for record in records})
                    unreadable = ReadValues({reference: getattr(value, "unreadable", ())
                                             for reference, value in values.instances.items()}, values.reads)
                    values = ReadValues({reference: getattr(value, "value", value)
                                         for reference, value in values.instances.items()}, values.reads)
                    category = categories.get(name)
                    owned = self._owned(category, [self.reads[record.read] for record in records])
                    parts_by_read = {}
                    for reference, parts in unreadable.instances.items():
                        parts_by_read.setdefault(unreadable.reads[reference].read_id, []).extend(parts)
                    consumed = any(parts and read_id not in owned
                                   for read_id, parts in parts_by_read.items())
                    accepts_parts = bindings.accepts_parts(category.decode)
                    if consumed and not accepts_parts:
                        raise TypeError("consumed partial read needs an unreadable-aware decoder")
                    family = (category.decode(device, values, cell, unreadable=unreadable)
                              if accepts_parts else category.decode(device, values, cell))
                    family = self._attach(family, category, device, cell, parts_by_read, owned)
                    family = self._anchor(family, values, records, number)
                    history.append(CellFacts(family))
                except Exception as error:  # noqa: BLE001
                    history.append(CellFacts(None, error))
            self._cells[key] = tuple(history)

    @staticmethod
    def _key(obligation):
        return (obligation.device, obligation.category, obligation.cell, frozenset(obligation.reads))

    @staticmethod
    def _owned(category, sealed):
        """The read ids whose parts the engine attaches to this category's records.

        A category owns a read its claim kinds name when its own binding declares it
        with the category's key domain. A named read keyed otherwise, and a read
        another category's binding declares, is consumed: its parts go to the decoder,
        which marks them on the records that join the part's key.
        """
        named = {read_id for kind in category.kinds for read_id in kind.reads}
        owned = set()
        for read in sealed:
            binding = bindings.get(category.name, read.platform)
            platform_named = named | {rid for extra in binding.kind_reads.values() for rid in extra} if binding else named
            if read.read_id in platform_named and binding is not None:
                for declared in binding.reads:
                    if (declared.read_id == read.read_id and declared.matches(read.cell)
                            and declared.key_domain is category.key_domain):
                        owned.add(read.read_id)
        return frozenset(owned)

    @staticmethod
    def _attach(family, category, device, cell, unreadable, owned):
        """Attach the parts of the reads named in ``owned``; every other read's parts are skipped."""
        records = {fact.subject: fact for fact in family.records}
        for read_id, parts in unreadable.items():
            if read_id not in owned:
                continue
            for part in parts:
                if part.key == "" and part.fields is None:
                    context = family.context or FactRecord(SubjectKey(device, cell, ""), category.fields,
                                                           {}, frozenset({"*"}))
                    family = replace(family, context=replace(
                        context, unreadable=context.unreadable | {"*"},
                        unreadable_reasons={"*": part.reason, **context.unreadable_reasons}), enumerated=False)
                    continue
                subject = SubjectKey(device, cell, part.key)
                fact = records.get(subject)
                if fact is None:
                    fact = FactRecord(subject, category.fields,
                                      {field.name: (part.key if field.name == "key" else True)
                                       for field in category.fields if field.name in {"key", "present"}},
                                      frozenset({"*"}))
                marked = part.fields if part.fields is not None else frozenset({"*"})
                reasons = {field: part.reason for field in marked}
                records[subject] = replace(fact, unreadable=fact.unreadable | marked,
                                           unreadable_reasons={**reasons, **fact.unreadable_reasons})
        return replace(family, records=tuple(records.values()))

    def _anchor(self, family, values, records, number):
        """Turn each device epoch into an age with the device clock read in the same round."""
        from ansible_collections.converg.verify.plugins.plugin_utils import engine

        brackets = {self.reads[record.read].read_id: record.rounds[number].timing for record in records}
        for record in records:
            sealed = self.reads[record.read]
            declared = bindings.read_for(sealed.platform, sealed.read_id, sealed.cell)
            for name in declared.witnesses:
                source = bindings.witness_source(sealed.platform, sealed.read_id, sealed.cell, name)
                if source is None or source.anchor_read is None or source.anchor_read not in values:
                    continue
                family = engine.anchor_epochs(family, source, values[source.anchor_read],
                                              brackets[source.anchor_read], brackets[sealed.read_id])
        return family

    def unreadable_parts(self):
        for reference, record in self.observations.items():
            if reference not in self.reads:
                continue
            read = self.reads[reference]
            for acquisition in record.rounds:
                for part in getattr(acquisition.value, "unreadable", ()):
                    yield read, part

    def unreadable_summary(self):
        return "; ".join(dict.fromkeys(
            f"{read.read_id} on {read.device}: {part.key} unreadable "
            f"({part.reason}; {part.text}{_detail(part)}; closes {part.closes})"
            for read, part in self.unreadable_parts()))

    def unreadable_detail(self, subject):
        return "; ".join(dict.fromkeys(
            f"{part.reason}: {part.text}{_detail(part)}; closes {part.closes}"
            for read, part in self.unreadable_parts()
            if read.device == subject.device and read.cell == subject.cell))

    def records_for(self, obligation: Obligation) -> tuple[Observation, ...]:
        if not obligation.reads or any(read not in self.observations for read in obligation.reads):
            return ()
        return tuple(self.observations[read] for read in obligation.reads)

    def baseline(self, obligation: Obligation) -> CellFacts | None:
        before = self._baseline_index
        if before is None:
            return None
        if any(ref not in before.reads or ref not in before.observations for ref in obligation.reads):
            return None
        if any(before.observations[ref].error for ref in obligation.reads):
            return CellFacts(None, ValueError("baseline_read_failed"))
        history = before.history(obligation)
        return history[0] if history else None

    def baseline_bracket(self, obligation, name):
        if self._baseline_index is None:
            return {}
        return self._baseline_index.witness_bracket(obligation, name, 0)

    def history(self, obligation: Obligation) -> tuple[CellFacts, ...]:
        return self._cells.get(self._key(obligation), ())

    def bracket(self, device: str, read: str, round: int = -1) -> Mapping[str, Any]:
        record = self.observations.get(read)
        if record is None or record.device != device or not record.rounds:
            return {}
        return record.rounds[round].timing

    def read_for(self, obligation: Obligation, reference: str) -> Read:
        """Resolve the declaration from the sealed read, without consulting a record's pack.

        The read must be one the obligation's claim kind names; a consumed read is
        found on the binding that declares it.
        """
        sealed = self.reads.get(reference)
        if (sealed is not None and sealed.device == obligation.device
                and (sealed.cell == obligation.cell or sealed.cell == Cell())):
            try:
                kind = categories.get(obligation.category).kind(obligation.kind)
                binding = bindings.get(obligation.category, sealed.platform)
                required = kind.reads + (binding.kind_reads.get(kind.name, ()) if binding else ())
                if sealed.read_id in required or (reference in obligation.reads and sealed.read_id.startswith("platform.")):
                    return bindings.read_for(sealed.platform, sealed.read_id, sealed.cell)
            except ValueError:
                pass
        raise ValueError("No declared read covers the obligation cell")

    def witness_source(self, obligation, name):
        for reference in obligation.reads:
            try:
                read = self.read_for(obligation, reference)
            except ValueError:
                return None
            sealed = self.reads[reference]
            source = bindings.witness_source(sealed.platform, read.read_id, read.cell, name)
            if source is not None:
                return source
        return None

    def witness_bracket(self, obligation, name, number):
        for reference in obligation.reads:
            read = self.read_for(obligation, reference)
            if name in read.witnesses:
                return self.bracket(obligation.device, reference, number)
        return {}
