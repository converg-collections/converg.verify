# SPDX-License-Identifier: GPL-3.0-or-later
"""Derive summary-answerable network obligations from neighbor intent."""

from __future__ import annotations

import hashlib

from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    NeighborIntent,
    Obligation,
)

PROCESS_PRESENT = "bgp.process.present"
NEIGHBOR_CONFIGURED = "bgp.neighbor.configured"
NEIGHBOR_ABSENT = "bgp.neighbor.absent"
IPV4_UNICAST_ACTIVE = "bgp.neighbor.ipv4_unicast_active"
SESSION_ESTABLISHED = "bgp.session.established"
SESSION_ADMIN_DOWN = "bgp.session.admin_down"
SESSION_NOT_ESTABLISHED = "bgp.session.not_established"

INITIAL_WAIT_SECONDS = 5
SAMPLE_INTERVAL_SECONDS = 5
DEVICE_DEADLINE_SECONDS = 120
READ_TIMEOUT_SECONDS = 30
REQUIRED_CONSECUTIVE_SAMPLES = 3

# For a merged neighbor, silence about shutdown means the neighbor must come up.
# Derivation is the boundary where preserved tri-state intent becomes a concrete claim.
_SESSION_KIND_BY_ENABLED = {
    None: SESSION_ESTABLISHED,
    True: SESSION_ESTABLISHED,
    False: SESSION_ADMIN_DOWN,
}


class ObligationIdCollision(Exception):
    """Different obligations produced the same stable identifier."""


class ObligationDerivationError(Exception):
    """Intent is incomplete or contradictory and cannot become obligations."""


def _identifier(device: str, kind: str, peer: str) -> str:
    encoded = b"".join(
        len(part.encode()).to_bytes(8, "big") + part.encode()
        for part in (device, kind, peer)
    )
    digest = hashlib.sha256(encoded).hexdigest()
    return digest[:16]


def _make(
    device: str,
    kind: str,
    peer: str,
    expected: dict,
    *,
    required_samples: int | None = None,
) -> Obligation:
    missing = [field for field, value in expected.items() if value is None]
    if missing:
        raise ObligationDerivationError(
            f"cannot derive {kind} for {device} neighbor {peer}: "
            f"expected field(s) {', '.join(missing)} are absent"
        )
    return Obligation(
        obligation_id=_identifier(device, kind, peer),
        device=device,
        kind=kind,
        peer=peer,
        expected=expected,
        required_samples=required_samples,
    )


def derive(intents: list[NeighborIntent]) -> list[Obligation]:
    """Derive every summary-answerable obligation implied by the intent."""
    derived: list[Obligation] = []
    by_id: dict[str, Obligation] = {}
    local_as_by_device: dict[str, int] = {}

    for intent in intents:
        if intent.present is None:
            raise ObligationDerivationError(
                f"intent for {intent.device} neighbor {intent.peer} does not say whether "
                "the neighbor must be present"
            )
        if intent.present is False:
            continue
        if intent.local_as is None:
            raise ObligationDerivationError(
                f"intent for {intent.device} neighbor {intent.peer} has no local_as"
            )
        if intent.remote_as is None:
            raise ObligationDerivationError(
                f"intent for {intent.device} neighbor {intent.peer} has no remote_as"
            )
        existing_local_as = local_as_by_device.get(intent.device)
        if existing_local_as is not None and existing_local_as != intent.local_as:
            raise ObligationDerivationError(
                f"conflicting local_as for {intent.device}: "
                f"{existing_local_as} and {intent.local_as}"
            )
        local_as_by_device[intent.device] = intent.local_as

    def add(item: Obligation) -> None:
        existing = by_id.get(item.obligation_id)
        if existing is None:
            by_id[item.obligation_id] = item
            derived.append(item)
            return
        if existing != item:
            raise ObligationIdCollision(
                f"obligation id {item.obligation_id} identifies both "
                f"{existing.kind} for {existing.device} neighbor {existing.peer} and "
                f"{item.kind} for {item.device} neighbor {item.peer}"
            )

    process_devices: set[str] = set()
    for intent in intents:
        if intent.present is False:
            # Merged-only adapters always set present=True, so removal cannot reach here.
            # The current address-family summary cannot distinguish an absent neighbor
            # from a configured neighbor that is not activated in that address family.
            # This branch must gain a stronger read before deleted intent is supported.
            add(_make(intent.device, NEIGHBOR_ABSENT, intent.peer, {}))
            add(
                _make(
                    intent.device,
                    SESSION_NOT_ESTABLISHED,
                    intent.peer,
                    {},
                    required_samples=REQUIRED_CONSECUTIVE_SAMPLES,
                )
            )
            continue

        if intent.device not in process_devices:
            add(
                _make(
                    intent.device,
                    PROCESS_PRESENT,
                    "",
                    {"local_as": local_as_by_device[intent.device]},
                )
            )
            process_devices.add(intent.device)
        add(
            _make(
                intent.device,
                NEIGHBOR_CONFIGURED,
                intent.peer,
                {"remote_as": intent.remote_as},
            )
        )
        if intent.ipv4_unicast:
            add(_make(intent.device, IPV4_UNICAST_ACTIVE, intent.peer, {}))

        session_kind = _SESSION_KIND_BY_ENABLED[intent.enabled]
        expected = (
            {"remote_as": intent.remote_as}
            if session_kind in {SESSION_ESTABLISHED, SESSION_ADMIN_DOWN}
            else {}
        )
        add(
            _make(
                intent.device,
                session_kind,
                intent.peer,
                expected,
                required_samples=REQUIRED_CONSECUTIVE_SAMPLES,
            )
        )

    return derived


def for_device(items: list[Obligation], device: str) -> list[Obligation]:
    """Select obligations for one device without changing their order."""
    return [item for item in items if item.device == device]
