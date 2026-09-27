# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode each device, category, cell and round once from its own sealed reads."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import bindings, categories
from ansible_collections.converg.verify.plugins.plugin_utils.contract import FamilyFacts, FamilyRead
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Obligation,
    Observation,
    ReadInstance,
)


@dataclass(frozen=True)
class CellFacts:
    family: FamilyFacts | None
    error: Exception | None = None


class FactIndex:
    def __init__(self, reads: list[ReadInstance], observations: list[Observation],
                 obligations: list[Obligation]):
        self.reads = {item.read: item for item in reads}
        self.observations: dict[str, Observation] = {}
        self._cells: dict[tuple, tuple[CellFacts, ...]] = {}
        self._groups: dict[tuple, set[str]] = {}
        for obligation in obligations:
            key = (obligation.device, obligation.category, obligation.cell)
            self._groups.setdefault(key, set()).update(obligation.reads)
        self.update(observations)

    def update(self, observations: list[Observation]) -> None:
        """Decode only newly completed rounds while observing a device."""
        self.observations = {item.read: item for item in observations}
        for (device, name, cell), references in self._groups.items():
            records = [self.observations[read] for read in sorted(references)
                       if read in self.observations and read in self.reads
                       and self.observations[read].device == device]
            history = list(self._cells.get((device, name, cell), ()))
            count = min((len(record.rounds) for record in records), default=0)
            for number in range(len(history), count):
                try:
                    values = {self.reads[record.read].read_id: record.rounds[number].value
                              for record in records}
                    family = categories.get(name).decode(device, values, cell)
                    history.append(CellFacts(family))
                except Exception as error:  # noqa: BLE001
                    history.append(CellFacts(None, error))
            self._cells[(device, name, cell)] = tuple(history)

    def records_for(self, obligation: Obligation) -> tuple[Observation, ...]:
        if not obligation.reads or any(read not in self.observations for read in obligation.reads):
            return ()
        return tuple(self.observations[read] for read in obligation.reads)

    def history(self, obligation: Obligation) -> tuple[CellFacts, ...]:
        return self._cells.get((obligation.device, obligation.category, obligation.cell), ())

    def bracket(self, device: str, read: str, round: int = -1) -> Mapping[str, Any]:
        record = self.observations.get(read)
        if record is None or record.device != device or not record.rounds:
            return {}
        return record.rounds[round].timing

    def read_for(self, obligation: Obligation, reference: str) -> FamilyRead:
        """Resolve the declaration from the sealed read, without consulting a record's pack."""
        sealed = self.reads.get(reference)
        if (sealed is not None and sealed.device == obligation.device
                and sealed.cell == obligation.cell):
            binding = bindings.get(obligation.category, sealed.platform)
            for read in binding.reads if binding is not None else ():
                if read.read_id == sealed.read_id and read.cell == sealed.cell:
                    return read
        raise ValueError("No declared read covers the obligation cell")

    def witness_carrying(self, obligation: Obligation) -> bool:
        for reference in obligation.reads:
            sealed = self.reads.get(reference)
            binding = bindings.get(obligation.category, sealed.platform) if sealed else None
            if binding is None or not any(
                read.read_id == sealed.read_id and read.cell == sealed.cell
                and read.witness_carrying for read in binding.reads
            ):
                return False
        return bool(obligation.reads)
