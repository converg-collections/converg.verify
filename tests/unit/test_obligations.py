from __future__ import annotations

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import obligations
from ansible_collections.converg.verify.plugins.plugin_utils.records import NeighborIntent


def present_intent(
    device: str = "ios-01",
    peer: str = "10.100.0.2",
    local_as: int = 65001,
    remote_as: int = 65002,
    enabled: bool | None = None,
) -> NeighborIntent:
    return NeighborIntent(
        device=device,
        peer=peer,
        local_as=local_as,
        remote_as=remote_as,
        present=True,
        enabled=enabled,
    )


def test_a_present_neighbor_requires_only_summary_answerable_obligations():
    derived = obligations.derive([present_intent()])

    assert {item.kind for item in derived} == {
        obligations.PROCESS_PRESENT,
        obligations.NEIGHBOR_CONFIGURED,
        obligations.IPV4_UNICAST_ACTIVE,
        obligations.SESSION_ESTABLISHED,
    }


@pytest.mark.parametrize(
    ("enabled", "session_kind"),
    [
        (None, obligations.SESSION_ESTABLISHED),
        (True, obligations.SESSION_ESTABLISHED),
        (False, obligations.SESSION_NOT_ESTABLISHED),
    ],
)
def test_enabled_tri_state_collapses_only_during_derivation(enabled, session_kind):
    derived = obligations.derive([present_intent(enabled=enabled)])
    session = [item for item in derived if item.kind.startswith("bgp.session.")]

    assert [item.kind for item in session] == [session_kind]


def test_obligation_ids_are_stable_and_unique():
    first = obligations.derive(
        [
            present_intent(),
            present_intent(peer="10.100.0.3", remote_as=65003),
        ]
    )
    second = obligations.derive(
        [
            present_intent(),
            present_intent(peer="10.100.0.3", remote_as=65003),
        ]
    )

    assert [item.obligation_id for item in first] == [
        item.obligation_id for item in second
    ]
    assert len({item.obligation_id for item in first}) == len(first)


def test_identical_intents_derive_identical_ids_without_duplicate_obligations():
    single = obligations.derive([present_intent()])
    duplicate = obligations.derive([present_intent(), present_intent()])

    assert [item.obligation_id for item in duplicate] == [
        item.obligation_id for item in single
    ]


def test_obligation_identifier_parts_cannot_collide_through_delimiters():
    assert obligations._identifier("a|b", "c", "d") != obligations._identifier(
        "a", "b", "c|d"
    )


def test_different_obligations_with_the_same_identifier_raise(monkeypatch):
    monkeypatch.setattr(obligations, "_identifier", lambda *args: "collision")

    with pytest.raises(obligations.ObligationIdCollision, match="identifies both"):
        obligations.derive([present_intent()])


def test_an_absent_neighbor_requires_absence_and_no_established_session():
    intent = NeighborIntent(
        device="ios-01",
        peer="10.100.0.2",
        local_as=65001,
        remote_as=65002,
        present=False,
    )

    kinds = {item.kind for item in obligations.derive([intent])}

    assert kinds == {
        obligations.NEIGHBOR_ABSENT,
        obligations.SESSION_NOT_ESTABLISHED,
    }


def test_unspecified_presence_cannot_be_derived_as_absence():
    unspecified = NeighborIntent(
        device="ios-01",
        peer="10.100.0.2",
        local_as=65001,
        remote_as=65002,
        present=None,
    )

    with pytest.raises(obligations.ObligationDerivationError, match="does not say"):
        obligations.derive([unspecified])


@pytest.mark.parametrize(
    ("local_as", "remote_as", "missing"),
    [(None, 65002, "local_as"), (65001, None, "remote_as")],
)
def test_none_as_expectations_are_refused(local_as, remote_as, missing):
    incomplete = NeighborIntent(
        device="ios-01",
        peer="10.100.0.2",
        local_as=local_as,
        remote_as=remote_as,
        present=True,
    )

    with pytest.raises(obligations.ObligationDerivationError, match=missing):
        obligations.derive([incomplete])


def test_the_expected_as_numbers_are_carried_on_summary_obligations():
    derived = obligations.derive([present_intent()])
    process = next(item for item in derived if item.kind == obligations.PROCESS_PRESENT)
    neighbor = next(
        item for item in derived if item.kind == obligations.NEIGHBOR_CONFIGURED
    )
    session = next(
        item for item in derived if item.kind == obligations.SESSION_ESTABLISHED
    )

    assert process.expected == {"local_as": 65001}
    assert neighbor.expected == {"remote_as": 65002}
    assert session.expected == {"remote_as": 65002}


def test_every_obligation_uses_only_address_family_summary_fields():
    derived = obligations.derive(
        [present_intent(), present_intent(peer="10.100.0.3", enabled=False)]
    )

    assert all(set(item.expected).issubset({"local_as", "remote_as"}) for item in derived)


@pytest.mark.parametrize("enabled", [None, True, False])
def test_every_session_obligation_requires_consecutive_healthy_samples(enabled):
    derived = obligations.derive([present_intent(enabled=enabled)])
    session = next(item for item in derived if item.kind.startswith("bgp.session."))

    assert session.required_samples == obligations.REQUIRED_CONSECUTIVE_SAMPLES
    assert session.required_samples > 1


def test_point_in_time_obligations_do_not_require_multiple_samples():
    derived = obligations.derive([present_intent()])
    point_in_time = [item for item in derived if not item.kind.startswith("bgp.session.")]

    assert point_in_time
    assert all(item.required_samples is None for item in point_in_time)


def test_sampling_policy_defaults_match_the_design():
    assert obligations.INITIAL_WAIT_SECONDS == 5
    assert obligations.SAMPLE_INTERVAL_SECONDS == 5
    assert obligations.DEVICE_DEADLINE_SECONDS == 120
    assert obligations.READ_TIMEOUT_SECONDS == 30
    assert obligations.REQUIRED_CONSECUTIVE_SAMPLES == 3


def test_two_devices_produce_obligations_for_both():
    derived = obligations.derive(
        [
            present_intent(),
            present_intent(
                device="eos-01",
                peer="10.100.0.1",
                local_as=65002,
                remote_as=65001,
            ),
        ]
    )

    assert {item.device for item in derived} == {"ios-01", "eos-01"}


def test_one_process_obligation_is_emitted_per_device():
    derived = obligations.derive(
        [
            present_intent(),
            present_intent(peer="10.100.0.3", remote_as=65003),
        ]
    )

    process = [item for item in derived if item.kind == obligations.PROCESS_PRESENT]
    assert len(process) == 1
    assert process[0].peer == ""
    assert process[0].expected == {"local_as": 65001}


def test_conflicting_local_as_values_on_one_device_are_refused():
    intents = [
        present_intent(),
        present_intent(
            peer="10.100.0.3",
            local_as=65099,
            remote_as=65003,
        ),
    ]

    with pytest.raises(obligations.ObligationDerivationError, match="conflicting local_as"):
        obligations.derive(intents)


def test_obligations_for_a_device_can_be_selected():
    derived = obligations.derive(
        [present_intent(), present_intent(device="eos-01", peer="10.100.0.1")]
    )

    selected = obligations.for_device(derived, "ios-01")

    assert selected
    assert all(item.device == "ios-01" for item in selected)
