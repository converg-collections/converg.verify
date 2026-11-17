from __future__ import annotations

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import obligations
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from assertion_fixtures import bgp_intent


def present_intent(
    device: str = "ios-01",
    peer: str = "10.100.0.2",
    local_as: int = 65001,
    remote_as: int = 65002,
    enabled: bool | None = None,
):
    return bgp_intent(
        device=device,
        peer=peer,
        local_as=local_as,
        remote_as=remote_as,
        present=True,
        enabled=enabled,
        cell=bgp.CELL,
    )


def test_a_present_neighbor_requires_only_summary_answerable_obligations():
    derived = bgp.omega([present_intent()])

    assert {item.kind for item in derived} == {
        bgp.PROCESS_PRESENT,
        bgp.NEIGHBOR_CONFIGURED,
        bgp.SESSION_ESTABLISHED,
    }


@pytest.mark.parametrize(
    ("enabled", "session_kind"),
    [
        (None, bgp.SESSION_ESTABLISHED),
        (True, bgp.SESSION_ESTABLISHED),
        (False, bgp.SESSION_ADMIN_DOWN),
    ],
)
def test_enabled_tri_state_collapses_only_during_derivation(enabled, session_kind):
    derived = bgp.omega([present_intent(enabled=enabled)])
    session = [item for item in derived if item.kind.startswith("bgp.session.")]

    assert [item.kind for item in session] == [session_kind]


def test_obligation_ids_are_stable_and_unique():
    first = bgp.omega(
        [
            present_intent(),
            present_intent(peer="10.100.0.3", remote_as=65003),
        ]
    )
    second = bgp.omega(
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
    single = bgp.omega([present_intent()])
    duplicate = bgp.omega([present_intent(), present_intent()])

    assert [item.obligation_id for item in duplicate] == [
        item.obligation_id for item in single
    ]


def test_obligation_identifier_parts_cannot_collide_through_delimiters():
    assert bgp._identifier("a|b", "c", "d") != bgp._identifier(
        "a", "b", "c|d"
    )


def test_different_obligations_with_the_same_identifier_raise(monkeypatch):
    monkeypatch.setattr(bgp, "_identifier", lambda *args: "collision")

    with pytest.raises(obligations.ObligationIdCollision, match="identifies both"):
        bgp.omega([present_intent()])


def test_an_absent_neighbor_requires_absence_and_no_established_session():
    intent = bgp_intent(
        device="ios-01",
        peer="10.100.0.2",
        local_as=65001,
        remote_as=65002,
        present=False,
        cell=bgp.CELL,
    )

    kinds = {item.kind for item in bgp.omega([intent])}

    assert kinds == {
        bgp.NEIGHBOR_ABSENT,
        bgp.SESSION_NOT_ESTABLISHED,
    }


def test_unspecified_presence_cannot_be_derived_as_absence():
    unspecified = bgp_intent(
        device="ios-01",
        peer="10.100.0.2",
        local_as=65001,
        remote_as=65002,
        present=None,
        cell=bgp.CELL,
    )

    with pytest.raises(obligations.ObligationDerivationError, match="does not say"):
        bgp.omega([unspecified])


@pytest.mark.parametrize(
    ("local_as", "remote_as", "missing"),
    [(None, 65002, "local_as")],
)
def test_none_as_expectations_are_refused(local_as, remote_as, missing):
    incomplete = bgp_intent(
        device="ios-01",
        peer="10.100.0.2",
        local_as=local_as,
        remote_as=remote_as,
        present=True,
        cell=bgp.CELL,
    )

    with pytest.raises(obligations.ObligationDerivationError, match=missing):
        bgp.omega([incomplete])


def test_a_neighbor_with_no_remote_as_yields_no_obligation_and_raises_nothing():
    # No task of the run names its remote AS: converg names it unclaimed instead of
    # failing every other claim of the run.
    incomplete = bgp_intent(device="ios-01", peer="10.100.0.2", local_as=65001, remote_as=None,
                            present=True, cell=bgp.CELL)
    assert bgp.unclaimed_reason(incomplete) == "remote_as_not_named"
    assert bgp.omega([incomplete]) == []


def test_the_expected_as_numbers_are_carried_on_summary_obligations():
    derived = bgp.omega([present_intent()])
    process = next(item for item in derived if item.kind == bgp.PROCESS_PRESENT)
    neighbor = next(
        item for item in derived if item.kind == bgp.NEIGHBOR_CONFIGURED
    )
    session = next(
        item for item in derived if item.kind == bgp.SESSION_ESTABLISHED
    )

    assert process.expected == {"local_as": 65001}
    assert neighbor.expected == {"remote_as": 65002}
    # An IOS session claim also needs the neighbor detail to show no graceful shutdown timer.
    assert session.expected == {"remote_as": 65002, "graceful_timer": "none"}


def test_every_obligation_uses_only_address_family_summary_fields():
    derived = bgp.omega(
        [present_intent(), present_intent(peer="10.100.0.3", enabled=False)]
    )

    # The one other expectation is the IOS neighbor detail guard of an Established session claim.
    assert all(set(item.expected).issubset({"local_as", "remote_as"}) for item in derived
               if item.kind != bgp.SESSION_ESTABLISHED)
    for item in derived:
        if item.kind == bgp.SESSION_ESTABLISHED:
            assert set(item.expected) == {"remote_as", "graceful_timer"} and item.expected["graceful_timer"] == "none"


@pytest.mark.parametrize("enabled", [None, True, False])
def test_category_declares_temporal_kinds_without_choosing_a_count(enabled):
    derived = bgp.omega([present_intent(enabled=enabled)])
    session = next(item for item in derived if item.kind.startswith("bgp.session."))

    assert session.kind in bgp.CATEGORY.temporal_kinds
    assert session.required_samples is None


def test_point_in_time_obligations_do_not_require_multiple_samples():
    derived = bgp.omega([present_intent()])
    point_in_time = [item for item in derived if not item.kind.startswith("bgp.session.")]

    assert point_in_time
    assert all(item.required_samples is None for item in point_in_time)


def test_sampling_policy_defaults_match_the_design():
    assert bgp.INITIAL_WAIT_SECONDS == 5
    assert bgp.SAMPLE_INTERVAL_SECONDS == 5
    assert bgp.DEVICE_DEADLINE_SECONDS == 120
    assert bgp.READ_TIMEOUT_SECONDS == 30
    from ansible_collections.converg.verify.plugins.plugin_utils.planning import SamplingPolicy
    assert SamplingPolicy().required_samples == 3


def test_two_devices_produce_obligations_for_both():
    derived = bgp.omega(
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
    derived = bgp.omega(
        [
            present_intent(),
            present_intent(peer="10.100.0.3", remote_as=65003),
        ]
    )

    process = [item for item in derived if item.kind == bgp.PROCESS_PRESENT]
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
        bgp.omega(intents)


def test_obligations_for_a_device_can_be_selected():
    derived = bgp.omega(
        [present_intent(), present_intent(device="eos-01", peer="10.100.0.1")]
    )

    selected = bgp.for_device(derived, "ios-01")

    assert selected
    assert all(item.device == "ios-01" for item in selected)
