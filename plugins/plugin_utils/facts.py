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
            self._groups.setdefault(self._key(obligation), set()).update(self._with_concretes(obligation.reads))
        self.update(observations)
        self.baseline_devices = set()
        self._baseline_index = None
        if baseline:
            before_reads = [item for reads, _observations in baseline for item in reads]
            self.baseline_devices = {item.device for item in before_reads}
            before_observations = [item for _reads, observations in baseline for item in observations]
            baseline_refs = {read.read for read in before_reads}
            populations = [self.population_obligation(item, baseline_refs) for item in obligations]
            self._baseline_index = FactIndex(before_reads, before_observations, populations)

    def population_obligation(self, obligation, baseline_refs):
        """Keep every population read. A baseline can omit lookups of individual subjects."""
        missing = [ref for ref in obligation.reads if ref not in baseline_refs]
        if not missing:
            return obligation
        for ref in missing:
            read = self.reads.get(ref)
            if (read is None or not read.parameters
                    or bindings.read_for(read.platform, read.read_id, read.cell).enumerates):
                return obligation
        return replace(obligation, reads=tuple(ref for ref in obligation.reads if ref in baseline_refs))

    def baseline_obligation(self, obligation):
        if self._baseline_index is None:
            return obligation
        return self.population_obligation(obligation, self._baseline_index.reads)

    def update(self, observations: list[Observation]) -> None:
        """Decode only newly completed rounds while observing a device."""
        self.observations = {item.read: item for item in observations}
        for key, references in self._groups.items():
            device, name, cell, _reads = key
            # A group's reads may come from several devices; each record names its own.
            # A resolved derived template is read through its concrete instances.
            needed = [read for read in sorted(references) if read in self.reads and not self._resolved(read)]
            records = [self.observations[read] for read in needed if read in self.observations]
            history = list(self._cells.get(key, ()))
            # A round completes only when every sealed read of the group has it.
            complete = len(records) == len(needed)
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
                    # Parts attach to the records of the device their read came from.
                    parts_by_device = {}
                    for reference, parts in unreadable.instances.items():
                        read = unreadable.reads[reference]
                        parts_by_device.setdefault(read.device, {}).setdefault(read.read_id, []).extend(parts)
                    parts_by_read = {}
                    for parts in parts_by_device.values():
                        for read_id, found in parts.items():
                            parts_by_read.setdefault(read_id, []).extend(found)
                    consumed = any(parts and read_id not in owned
                                   for read_id, parts in parts_by_read.items())
                    accepts_parts = bindings.accepts_parts(category.decode)
                    if consumed and not accepts_parts:
                        raise TypeError("consumed partial read needs an unreadable-aware decoder")
                    family = (category.decode(device, values, cell, unreadable=unreadable)
                              if accepts_parts else category.decode(device, values, cell))
                    for owner in sorted(parts_by_device, key=lambda name: name != device):
                        family = self._attach(family, category, owner, cell, parts_by_device[owner], owned)
                    family = self._anchor(family, values, records, number)
                    self._check_devices(family, records)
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

    def _check_devices(self, family, records):
        """A decoded record may name only a device one of the group's sealed reads came from.

        A read sealed for another device can join a group, but it can never stand in for a
        read of the device a record claims.
        """
        devices = {self.reads[record.read].device for record in records}
        named = {fact.subject.device for fact in (*family.records, family.context) if fact is not None}
        if not named <= devices:
            raise ValueError("a decoded record names a device none of its reads came from")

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

    def decoded_unreadable(self):
        """Each unreadable field a decoder explained by joining reads, once per round."""
        for (device, category, _cell, _reads), history in self._cells.items():
            for entry in history:
                for fact in () if entry.family is None else (*entry.family.records, entry.family.context):
                    for name, text in ({} if fact is None else fact.unreadable_text).items():
                        yield device, category, fact, name, text

    def unreadable_summary(self):
        parsed = (f"{read.read_id} on {read.device}: {part.key} unreadable "
                  f"({part.reason}{_detail(part)}; closes {part.closes})"
                  for read, part in self.unreadable_parts())
        decoded = (f"{category} on {device}: {fact.subject.key} {'' if name == '*' else name + ' '}"
                   f"unreadable ({fact.reason_for(name)}; {text})"
                   for device, category, fact, name, text in self.decoded_unreadable())
        return "; ".join(dict.fromkeys((*parsed, *decoded)))

    def unreadable_detail(self, subject):
        return "; ".join(dict.fromkeys(
            f"{part.reason}{_detail(part)}; closes {part.closes}"
            for read, part in self.unreadable_parts()
            if read.device == subject.device and read.cell == subject.cell))

    def _template(self, reference: str) -> bool:
        read = self.reads.get(reference)
        return read is not None and read.derivation is not None

    def _resolved(self, reference: str) -> bool:
        """A template whose observe resolved its parameters: its concrete instances carry the reads."""
        return (self._template(reference) and reference in self.observations
                and self.observations[reference].error is None)

    def _concretes(self, reference: str) -> list[str]:
        return [ref for ref, item in self.reads.items() if reference in item.templates]

    def _with_concretes(self, references) -> list[str]:
        result = list(references)
        for reference in references:
            if self._template(reference):
                result.extend(self._concretes(reference))
        return result

    def expanded(self, obligation: Obligation) -> tuple[str, ...]:
        """The obligation's sealed reads, each resolved template replaced by its concrete instances."""
        result = []
        for reference in obligation.reads:
            result.extend(self._concretes(reference) if self._resolved(reference) else (reference,))
        return tuple(result)

    def covers(self, obligation: Obligation, reference: str) -> bool:
        """Whether a read reference is one of the obligation's reads, directly or through its template."""
        read = self.reads.get(reference)
        return reference in obligation.reads or (read is not None and any(
            template in obligation.reads for template in read.templates))

    def records_for(self, obligation: Obligation) -> tuple[Observation, ...]:
        references = self.expanded(obligation)
        if not obligation.reads or any(read not in self.observations for read in references):
            return ()
        return tuple(self.observations[read] for read in references)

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

    def _owner(self, device: str, category: str, cell: Cell):
        """The one obligation group that decodes a device's family in a category and cell.

        A group owns every device its sealed reads come from. Groups with nested read sets
        resolve to the one that reads them all; any other overlap is ambiguous.
        """
        owners = []
        for key, references in self._groups.items():
            if key[1] != category or key[2] != cell:
                continue
            devices = {self.reads[ref].device for ref in references if ref in self.reads} or {key[0]}
            if device in devices:
                owners.append(key)
        if not owners:
            return None
        widest = [key for key in owners if all(other[3] <= key[3] for other in owners)]
        if len(widest) != 1:
            raise ValueError(f"two obligation groups decode {category} on {device} from different reads; "
                             "the reference is ambiguous")
        return widest[0]

    def family(self, device: str, category: str, cell: Cell) -> FamilyFacts | None:
        """The latest complete decoded family for a device, category and cell, or None."""
        key = self._owner(device, category, cell)
        history = self._cells.get(key, ()) if key is not None else ()
        if not history or history[-1].error is not None:
            return None
        return history[-1].family

    def family_reads(self, device: str, category: str, cell: Cell) -> tuple[Read, ...]:
        """The declarations of the sealed reads the referenced family is decoded from."""
        key = self._owner(device, category, cell)
        if key is None:
            return ()
        return tuple(bindings.read_for(self.reads[ref].platform, self.reads[ref].read_id, self.reads[ref].cell)
                     for ref in sorted(self._groups[key]) if ref in self.reads)

    def baseline_family(self, device: str, category: str, cell: Cell) -> FamilyFacts | None:
        """The same reference resolved on the pre-change baseline, when one was taken."""
        if self._baseline_index is None:
            return None
        return self._baseline_index.family(device, category, cell)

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
