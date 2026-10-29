"""IOS-XE EtherChannel and LACP parsers against published Genie samples.

This file holds the published Cisco Genie samples (CAPTURE-NOTES.md), second
fixtures of each grammar, and the c8000v read-only baseline capture. The c8000v lab
captures of 2026-09-28 are in test_parse_ios_lag_captures.py. The Genie files
carry the prompt and command echo, which the connection layer removes on a
real read; `published()` removes exactly that. Inputs named SYNTHETIC are built
in the test by the one edit the test names. They are never device output.
"""
import re
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_lag
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def published(name: str, command: str) -> str:
    """Drop the lines up to and including the command echo, and nothing else."""
    lines = read(name).splitlines(keepends=True)
    echo = next(i for i, line in enumerate(lines) if line.strip().endswith(command))
    return "".join(lines[echo + 1:])


def bits(*names):
    return {name: name in names for name in f.STATE_BITS}


IN_SYNC = bits("activity", "aggregation", "synchronization", "collecting", "distributing")

SUMMARY_CSR = "ios_etherchannel_summary_published_genie_csr1000v.txt"
SUMMARY_EMPTY = "ios_etherchannel_summary_published_genie_csr1000v_empty_group.txt"
SUMMARY_CATALYST = "ios_etherchannel_summary_published_genie_catalyst.txt"
INTERNAL = "ios_lacp_internal_published_genie_csr1000v.txt"
NEIGHBOR = "ios_lacp_neighbor_detail_published_genie.txt"
SYS_ID = "ios_lacp_sys_id_published_genie_csr1000v.txt"

SUMMARY_ZERO = "ios_etherchannel_summary_zero_groups.txt"

# The csr1000v summary sample ends with four lines after the table
# (`RU - L3 port-channel UP State` ...). c8000v 17.06.05 prints the same four
# lines (read-only baseline capture), and the grammar reads them. Some tests remove them to
# show the rows parse the same either way.
CSR_TRAILER = ("RU - L3 port-channel UP State\nSU - L2 port-channel UP state\n"
               "P/bndl -  Bundled\nS/susp  - Suspended\n    ")


def summary_csr_without_trailer() -> str:
    raw = published(SUMMARY_CSR, "show etherchannel summary")
    assert raw.endswith(CSR_TRAILER)
    return raw[:-len(CSR_TRAILER)]


def neighbor_without_timestamps() -> str:
    # The sample was taken with `terminal exec prompt timestamp` on, which adds
    # two lines that are not command output. The edit removes exactly those two.
    lines = published(NEIGHBOR, "show lacp neighbor detail").splitlines(keepends=True)
    kept = [line for line in lines if not line.startswith(("Load for ", "Time source is "))]
    assert len(kept) == len(lines) - 2
    return "".join(kept)


def member(raw, bundle, group, state, token):
    return {"raw_name": raw, "bundle": bundle, "group": group, "member_state": state,
            "raw_member_state": token}


def bundle(raw, group, flags, layer, up, protocol, raw_protocol, members):
    return {"raw_name": raw, "group": group, "layer": layer, "oper_up": up, "raw_flags": flags,
            "protocol": protocol, "raw_protocol": raw_protocol, "members": members}


PO1, PO2 = "Port-channel1", "Port-channel2"
GI = "GigabitEthernet"


# ---- lag.summary -------------------------------------------------------------------------

def test_router_form_summary_is_tab_separated_in_the_published_sample():
    assert "1\tPo1(RU)\t\tLACP\t Gi2(bndl) Gi3(bndl)" in read(SUMMARY_CSR)


def test_router_form_summary_parses_to_bundles_and_members_keyed_canonically():
    assert ios_lag.parse_summary(summary_csr_without_trailer()) == {
        "groups_in_use": 2,
        "aggregators": 2,
        "bundles": {
            PO1: bundle("Po1", 1, "RU", "l3", True, "lacp", "LACP", (f"{GI}2", f"{GI}3")),
            PO2: bundle("Po2", 2, "RU", "l3", True, "lacp", "LACP",
                        (f"{GI}4", f"{GI}5", f"{GI}6")),
        },
        "members": {
            f"{GI}2": member("Gi2", PO1, 1, "bundled", "bndl"),
            f"{GI}3": member("Gi3", PO1, 1, "bundled", "bndl"),
            f"{GI}4": member("Gi4", PO2, 2, "bundled", "bndl"),
            f"{GI}5": member("Gi5", PO2, 2, "hot_standby", "hot-sby"),
            f"{GI}6": member("Gi6", PO2, 2, "bundled", "bndl"),
        },
    }


def test_the_published_trailer_is_read_and_changes_nothing():
    full = ios_lag.parse_summary(published(SUMMARY_CSR, "show etherchannel summary"))
    assert full == ios_lag.parse_summary(summary_csr_without_trailer())


# ---- lag.summary on the c8000v baseline capture ------------------------------------------

ZERO_TEXT = read(SUMMARY_ZERO)


def test_the_c8000v_capture_with_no_channel_group_is_an_empty_enumeration():
    assert ios_lag.parse_summary(ZERO_TEXT) == {
        "groups_in_use": 0, "aggregators": 0, "bundles": {}, "members": {},
    }


def test_the_c8000v_capture_prints_the_same_trailer_as_the_published_sample():
    assert ZERO_TEXT.endswith(CSR_TRAILER.rstrip(" ") + "\n")
    assert ZERO_TEXT.startswith("Flags:  D - down        P/bndl - bundled in port-channel\n")


def test_the_c8000v_legend_is_the_token_list_lag_fields_records():
    legend = ZERO_TEXT[:ZERO_TEXT.index("Number of channel-groups")]
    # Each legend entry is `TOKEN - words` or `LETTER/WORD - words`, two to a line at most.
    entries = re.findall(r"(?:^|\s)([A-Za-z]+(?:/[A-Za-z]+)?) - ", legend, flags=re.MULTILINE)
    printed = {token for entry in entries for token in entry.split("/")}
    assert printed == f.IOS_C8000V_LEGEND_TOKENS


def test_synthetic_hidden_group_in_the_c8000v_capture_is_refused_by_the_count():
    raw = ZERO_TEXT.replace("in use: 0", "in use: 1")
    with pytest.raises(PackError, match="states 1 channel-groups in use but the table lists 0"):
        ios_lag.parse_summary(raw)


def test_synthetic_row_the_count_does_not_state_is_refused():
    raw = ZERO_TEXT.replace("-----\n\nRU - L3", "-----\n1\tPo1(RU)\t\tLACP\t Gi3(bndl)\n\nRU - L3")
    with pytest.raises(PackError, match="states 0 channel-groups in use but the table lists 1"):
        ios_lag.parse_summary(raw)


def test_synthetic_blank_count_in_the_c8000v_capture_claims_nothing():
    raw = ZERO_TEXT.replace("in use: 0", "in use:")
    assert ios_lag.parse_summary(raw)["groups_in_use"] is None


TRAILER_LINES = ["RU - L3 port-channel UP State", "SU - L2 port-channel UP state",
                 "P/bndl -  Bundled", "S/susp  - Suspended"]


@pytest.mark.parametrize("kept", [1, 2, 3])
def test_synthetic_truncated_trailer_is_refused(kept):
    head = ZERO_TEXT[:ZERO_TEXT.index("RU - L3")]
    raw = head + "\n".join(TRAILER_LINES[:kept]) + "\n"
    with pytest.raises(PackError, match="trailer after the table is truncated"):
        ios_lag.parse_summary(raw)


@pytest.mark.parametrize(("old", "new"), [
    ("P/bndl -  Bundled", "P/bndl - Bundled"),                      # respaced
    ("SU - L2 port-channel UP state", "SU - L2 port-channel UP State"),
    ("SU - L2 port-channel UP state\nP/bndl -  Bundled",           # reordered
     "P/bndl -  Bundled\nSU - L2 port-channel UP state"),
    ("SU - L2 port-channel UP state", "2\tPo2(RU)\t\tLACP\t Gi4(bndl)"),
])
def test_synthetic_altered_trailer_is_refused(old, new):
    with pytest.raises(PackError, match="expected the trailer line"):
        ios_lag.parse_summary(ZERO_TEXT.replace(old, new))


@pytest.mark.parametrize("extra", [
    "1\tPo1(RU)\t\tLACP\t Gi3(bndl)", "RU - L3 port-channel UP State", "S/susp  - Suspended",
])
def test_synthetic_line_after_the_trailer_is_refused(extra):
    with pytest.raises(PackError, match="unrecognized line after the trailer"):
        ios_lag.parse_summary(ZERO_TEXT + extra + "\n")


def test_synthetic_trailer_line_indented_is_not_the_trailer():
    raw = ZERO_TEXT.replace("RU - L3 port-channel UP State", " RU - L3 port-channel UP State")
    with pytest.raises(PackError, match="continuation line before any group"):
        ios_lag.parse_summary(raw)


def test_synthetic_rows_after_the_trailer_start_are_never_members():
    raw = ZERO_TEXT.replace("S/susp  - Suspended", "S/susp  - Suspended\n\t Gi3(bndl)")
    with pytest.raises(PackError, match="after the trailer"):
        ios_lag.parse_summary(raw)


def test_a_group_with_no_members_is_kept_with_an_empty_member_tuple():
    assert ios_lag.parse_summary(published(SUMMARY_EMPTY, "show etherchannel summary")) == {
        "groups_in_use": 1, "aggregators": 1,
        "bundles": {PO2: bundle("Po2", 2, "RU", "l3", True, None, "-", ())},
        "members": {},
    }


def test_catalyst_form_letters_and_continuation_lines_are_read():
    parsed = ios_lag.parse_summary(published(SUMMARY_CATALYST, "show etherchannel summary"))
    # This sample prints the in-use line with no number, so no count is claimed.
    assert parsed["groups_in_use"] is None
    assert parsed["aggregators"] == 5
    assert parsed["bundles"][PO1] == bundle("Po1", 1, "SD", "l2", False, None, "-", ())
    te = "TenGigabitEthernet"
    assert parsed["bundles"]["Port-channel3"]["members"] == (
        f"{te}2/0/1", f"{te}2/0/2", f"{te}2/0/3", f"{te}3/0/1", f"{te}3/0/2", f"{te}3/0/3")
    po3 = "Port-channel3"
    assert parsed["members"][f"{te}2/0/3"] == member("Te2/0/3", po3, 3, "suspended", "s")
    assert parsed["members"][f"{te}3/0/2"] == member("Te3/0/2", po3, 3, "down", "D")
    assert parsed["members"][f"{te}3/0/3"] == member("Te3/0/3", po3, 3, "bundled", "P")
    assert parsed["bundles"]["Port-channel4"] == bundle(
        "Po4", 4, "RD", "l3", False, "lacp", "LACP",
        ("FiveGigabitEthernet1/0/5", f"{GI}4/0/5"))
    assert len(parsed["members"]) == 10


@pytest.mark.parametrize("name", [SUMMARY_EMPTY, SUMMARY_CATALYST])
def test_the_command_echo_is_not_accepted_as_output(name):
    with pytest.raises(PackError, match="unrecognized line"):
        ios_lag.parse_summary(read(name))


def test_synthetic_duplicate_member_in_one_group_is_refused():
    raw = summary_csr_without_trailer().replace("Gi3(bndl)", "Gi2(bndl)")
    with pytest.raises(PackError, match=f"{PO1}: duplicate member {GI}2"):
        ios_lag.parse_summary(raw)


def test_synthetic_member_listed_under_two_groups_is_refused():
    raw = summary_csr_without_trailer().replace("Gi5(hot-sby)", "Gi2(hot-sby)")
    with pytest.raises(PackError, match=f"member {GI}2 is also listed under {PO1}"):
        ios_lag.parse_summary(raw)


def test_synthetic_duplicate_port_channel_is_refused():
    raw = summary_csr_without_trailer().replace("2\tPo2(RU)", "3\tPo1(RU)")
    with pytest.raises(PackError, match=f"duplicate port-channel {PO1}"):
        ios_lag.parse_summary(raw)


def test_synthetic_duplicate_group_number_is_refused():
    raw = summary_csr_without_trailer().replace("2\tPo2(RU)", "1\tPo2(RU)")
    with pytest.raises(PackError, match="duplicate channel group 1"):
        ios_lag.parse_summary(raw)


def test_synthetic_group_count_disagreement_is_refused():
    raw = summary_csr_without_trailer().replace("in use: 2", "in use: 3")
    with pytest.raises(PackError, match="states 3 channel-groups in use but the table lists 2"):
        ios_lag.parse_summary(raw)


def test_synthetic_cut_after_the_first_row_is_refused_by_the_count():
    raw = summary_csr_without_trailer()
    cut = raw[:raw.index("2\tPo2(RU)")]
    with pytest.raises(PackError, match="states 2 channel-groups in use but the table lists 1"):
        ios_lag.parse_summary(cut)


def test_synthetic_cut_before_the_table_rule_is_refused():
    raw = summary_csr_without_trailer()
    with pytest.raises(PackError, match="no channel-group table"):
        ios_lag.parse_summary(raw[:raw.index("------+")])


def test_synthetic_unknown_member_word_is_an_unreadable_part_on_that_member():
    raw = summary_csr_without_trailer().replace("Gi5(hot-sby)", "Gi5(hot-stby)")
    parsed = ios_lag.parse_summary(raw)
    [part] = parsed.unreadable
    assert part.key == f"{GI}5"
    assert part.fields == frozenset({"member_state"})
    assert part.text == "2\tPo2(RU)\t\tLACP\t Gi4(bndl) Gi5(hot-stby) Gi6(bndl)"
    assert parsed["members"][f"{GI}5"] == {"raw_name": "Gi5", "bundle": PO2, "group": 2,
                                           "raw_member_state": "hot-stby"}
    assert parsed["members"][f"{GI}6"]["member_state"] == "bundled"


@pytest.mark.parametrize("token", ["f", "d", "Pd"])
def test_synthetic_legend_letters_with_no_member_state_are_unreadable_parts(token):
    raw = summary_csr_without_trailer().replace("Gi3(bndl)", f"Gi3({token})")
    [part] = ios_lag.parse_summary(raw).unreadable
    assert (part.key, part.reason) == (f"{GI}3", "unknown_word")


def test_synthetic_unknown_port_channel_flags_are_an_unreadable_part_on_that_bundle():
    raw = summary_csr_without_trailer().replace("Po1(RU)", "Po1(RUf)")
    parsed = ios_lag.parse_summary(raw)
    [part] = parsed.unreadable
    assert part.key == PO1
    assert part.fields == frozenset({"layer", "oper_up"})
    assert "layer" not in parsed["bundles"][PO1] and "oper_up" not in parsed["bundles"][PO1]
    assert parsed["bundles"][PO1]["raw_flags"] == "RUf"


def test_synthetic_unplaceable_member_entry_is_refused():
    raw = summary_csr_without_trailer().replace("Gi3(bndl)", "Gi3")
    with pytest.raises(PackError, match='unrecognized member entry \\(type str\\)'):
        ios_lag.parse_summary(raw)


def test_synthetic_unknown_protocol_is_refused():
    raw = summary_csr_without_trailer().replace("\tLACP\t Gi2", "\tLAGP\t Gi2")
    with pytest.raises(PackError, match="unrecognized line"):
        ios_lag.parse_summary(raw)


def test_synthetic_continuation_before_any_row_is_refused():
    raw = summary_csr_without_trailer().replace("1\tPo1(RU)", "\t Gi9(bndl)\n1\tPo1(RU)")
    with pytest.raises(PackError, match="continuation line before any group"):
        ios_lag.parse_summary(raw)


def test_synthetic_repeated_count_line_is_refused():
    raw = summary_csr_without_trailer().replace(
        "Number of aggregators:", "Number of channel-groups in use: 2\nNumber of aggregators:")
    with pytest.raises(PackError, match="repeats the channel-groups in use line"):
        ios_lag.parse_summary(raw)


@pytest.mark.parametrize("raw", ["", "\n", "   \n"])
def test_empty_output_is_refused_until_a_capture_shows_what_it_means(raw):
    with pytest.raises(PackError, match="no capture shows what empty means"):
        ios_lag.parse_summary(raw)


def test_synthetic_header_with_zero_groups_is_an_empty_enumeration():
    # The same shape as the c8000v baseline capture, built from the router sample.
    raw = summary_csr_without_trailer()
    raw = raw[:raw.index("1\tPo1(RU)")].replace("in use: 2", "in use: 0")
    assert ios_lag.parse_summary(raw)["bundles"] == {}


def test_non_text_output_is_refused():
    with pytest.raises(PackError, match="not text"):
        ios_lag.parse_summary(None)


# ---- lag.lacp_internal -------------------------------------------------------------------

def actor(raw, group, oper_key):
    return {"raw_name": raw, "group": group, "mode": "active", "rate": "slow", "raw_flags": "SA",
            "raw_state": "bndl", "port_priority": 32768, "admin_key": oper_key,
            "oper_key": oper_key, "port_number": 1, "state": IN_SYNC, "raw_port_state": "0x3D"}


INTERNAL_TEXT = published(INTERNAL, "show lacp internal")


def test_lacp_internal_parses_every_member_keyed_canonically():
    assert ios_lag.parse_lacp_internal(INTERNAL_TEXT) == {
        f"{GI}2": actor("Gi2", 1, 1), f"{GI}3": actor("Gi3", 1, 1),
        f"{GI}4": actor("Gi4", 2, 2), f"{GI}5": actor("Gi5", 2, 2), f"{GI}6": actor("Gi6", 2, 2),
    }


def test_lacp_internal_echo_is_refused():
    with pytest.raises(PackError, match="unrecognized line"):
        ios_lag.parse_lacp_internal(read(INTERNAL))


def test_synthetic_flags_that_disagree_with_the_state_byte_are_refused():
    raw = INTERNAL_TEXT.replace("Gi2       SA", "Gi2       FA", 1)
    with pytest.raises(PackError, match=f"member {GI}2: flags FA disagree with the state byte"):
        ios_lag.parse_lacp_internal(raw)


def test_synthetic_passive_flag_with_active_byte_is_refused():
    raw = INTERNAL_TEXT.replace("Gi3       SA", "Gi3       SP", 1)
    with pytest.raises(PackError, match="flags SP disagree"):
        ios_lag.parse_lacp_internal(raw)


def edit_line(text: str, start: str, old: str, new: str) -> str:
    """Replace `old` with `new` on the one line that starts with `start`."""
    lines = text.splitlines(keepends=True)
    [index] = [i for i, line in enumerate(lines) if line.startswith(start)]
    assert old in lines[index]
    lines[index] = lines[index].replace(old, new)
    return "".join(lines)


def test_synthetic_passive_member_reads_as_passive():
    raw = edit_line(edit_line(INTERNAL_TEXT, "Gi3 ", "SA", "SP"), "Gi3 ", "0x3D", "0x3C")
    assert ios_lag.parse_lacp_internal(raw)[f"{GI}3"]["mode"] == "passive"
    assert ios_lag.parse_lacp_internal(raw)[f"{GI}3"]["state"]["activity"] is False


def test_synthetic_duplicate_member_is_refused():
    raw = INTERNAL_TEXT.replace("Gi6       SA", "Gi5       SA")
    with pytest.raises(PackError, match=f"duplicate member {GI}5"):
        ios_lag.parse_lacp_internal(raw)


def test_synthetic_duplicate_group_is_refused():
    raw = INTERNAL_TEXT.replace("Channel group 2", "Channel group 1")
    with pytest.raises(PackError, match="duplicate channel group 1"):
        ios_lag.parse_lacp_internal(raw)


@pytest.mark.parametrize("kept", [1, 2])
def test_synthetic_group_cut_before_its_rows_is_refused(kept):
    # Keep the group line alone, or with only its first header line.
    lines = INTERNAL_TEXT.splitlines(keepends=True)
    start = lines.index("Channel group 2\n")
    with pytest.raises(PackError, match="channel group 2 is truncated"):
        ios_lag.parse_lacp_internal("".join(lines[:start + kept]))


def test_synthetic_row_before_its_headers_is_refused():
    raw = INTERNAL_TEXT.replace(
        "Channel group 1\n", "Channel group 1\nGi9       SA      bndl      32768         0x1"
        "       0x1     0x1         0x3D\n")
    with pytest.raises(PackError, match='unrecognized line \\(type str\\)'):
        ios_lag.parse_lacp_internal(raw)


def test_synthetic_legend_line_after_a_group_is_refused():
    raw = INTERNAL_TEXT + "A - Device is in Active mode\n"
    with pytest.raises(PackError, match="unrecognized line"):
        ios_lag.parse_lacp_internal(raw)


def test_synthetic_oversized_state_byte_is_refused():
    raw = edit_line(INTERNAL_TEXT, "Gi2 ", "0x3D", "0x13D")
    with pytest.raises(PackError, match='invalid LACP port state \\(type str\\)'):
        ios_lag.parse_lacp_internal(raw)


# ---- lag.lacp_neighbor -------------------------------------------------------------------

NEIGHBOR_TEXT = neighbor_without_timestamps()
FULL_SYNC_FAST = bits("activity", "timeout", "aggregation", "synchronization", "collecting",
                      "distributing")


def partner(raw, port, age, priority, state, raw_state):
    return {"raw_name": raw, "group": 1, "partner_system": (127, "64:87:88:ff:68:ef"),
            "partner_cleared": False,
            "raw_partner_system": "00127,6487.88ff.68ef", "partner_port": port,
            "partner_age": age, "raw_partner_age": f"{age}s", "partner_flags": "FA",
            "partner_port_priority": priority, "partner_oper_key": 1,
            "partner_state": state, "raw_partner_port_state": raw_state}


def test_neighbor_detail_parses_partner_system_age_and_decoded_bits():
    assert ios_lag.parse_lacp_neighbor_detail(NEIGHBOR_TEXT) == {
        f"{GI}0/0/1": partner("Gi0/0/1", 2, 18, 100, FULL_SYNC_FAST, "0x3F"),
        f"{GI}0/0/7": partner("Gi0/0/7", 1, 0, 200, bits("activity", "timeout", "aggregation",
                                                         "synchronization"), "0xF"),
    }


def test_the_published_timestamp_lines_are_refused_not_skipped():
    with pytest.raises(PackError, match='unrecognized line \\(type str\\)'):
        ios_lag.parse_lacp_neighbor_detail(published(NEIGHBOR, "show lacp neighbor detail"))


def test_the_printed_decode_words_are_placed_not_valued_and_the_byte_is_the_value():
    # c8000v prints five values under four headings, so the
    # words are never compared with the byte. SYNTHETIC: 0x3F becomes 0xBF (the
    # Expired bit) while the printed words still say Expired No; Flags FA still
    # agree with the Activity and Timeout bits.
    raw = NEIGHBOR_TEXT.replace("0x1             0x3F", "0x1             0xBF")
    record = ios_lag.parse_lacp_neighbor_detail(raw)[f"{GI}0/0/1"]
    assert record["partner_state"] == dict(FULL_SYNC_FAST, expired=True)
    assert f.partner_fresh(FULL_SYNC_FAST, record["partner_state"], 0, 0) is False


def test_synthetic_flags_that_disagree_with_the_partner_byte_are_refused():
    raw = NEIGHBOR_TEXT.replace("18s        FA", "18s        SA")
    with pytest.raises(PackError, match=f"member {GI}0/0/1: flags SA disagree"):
        ios_lag.parse_lacp_neighbor_detail(raw)


def test_every_cut_inside_a_block_is_refused_and_no_cut_invents_a_record():
    full = ios_lag.parse_lacp_neighbor_detail(NEIGHBOR_TEXT)
    lines = NEIGHBOR_TEXT.splitlines(keepends=True)
    accepted = 0
    for cut in range(len(lines)):
        text = "".join(lines[:cut])
        try:
            parsed = ios_lag.parse_lacp_neighbor_detail(text)
        except PackError:
            continue
        accepted += 1
        assert parsed == {key: full[key] for key in parsed}
    # Only cuts on block boundaries (and blank or legend-only prefixes) parse.
    assert accepted < len(lines) // 3


def partner_block(port: str, system: str, byte: str, words: tuple[str, str, str, str],
                  flags: str = "FA") -> str:
    collecting, distributing, defaulted, expired = words
    return (
        "          Partner               Partner                     Partner\n"
        "Port           System ID             Port Number     Age         Flags\n"
        f"{port}         {system}  0x2              2s        {flags}\n"
        "\n"
        "          LACP Partner         Partner         Partner\n"
        "          Port Priority        Oper Key        Port State\n"
        f"          100                  0x1             {byte}\n"
        "\n"
        "          Port State Flags Decode:\n"
        "          Activity:   Timeout:   Aggregation:   Synchronization:\n"
        "          Active      Short      Yes            Yes\n"
        "\n"
        "          Collecting:   Distributing:   Defaulted:   Expired:\n"
        f"          {collecting}           {distributing}             {defaulted}"
        f"           {expired}\n"
    )


def synthetic_neighbor(*blocks: str) -> str:
    return "Channel group 5 neighbors\n\nPartner's information:\n\n" + "".join(blocks)


SYSTEM_A = "00127,6487.88ff.68ef"
SYSTEM_B = "32768,001e.49ff.a3e6"


@pytest.mark.parametrize(("byte", "words", "bit"), [
    ("0x7F", ("Yes", "Yes", "Yes", "No"), "defaulted"),
    ("0xBF", ("Yes", "Yes", "No", "Yes"), "expired"),
])
def test_synthetic_bundled_member_with_a_defaulted_or_expired_partner_is_kept_and_not_fresh(
        byte, words, bit):
    # SYNTHETIC: the summary says bundled while the partner byte says defaulted
    # or expired. The parser keeps both facts as printed; it is the claim, not
    # the parser, that must fail. partner_fresh is False at any age.
    summary = ios_lag.parse_summary(summary_csr_without_trailer().replace("Gi2(bndl)",
                                                                          "Gi5/0/1(bndl)"))
    parsed = ios_lag.parse_lacp_neighbor_detail(
        synthetic_neighbor(partner_block("Gi5/0/1", SYSTEM_A, byte, words)))
    record = parsed[f"{GI}5/0/1"]
    assert summary["members"][f"{GI}5/0/1"]["member_state"] == "bundled"
    assert record["partner_state"][bit] is True
    assert record["partner_state"]["synchronization"] is True
    assert f.partner_fresh(FULL_SYNC_FAST, record["partner_state"], record["partner_age"],
                           0) is False


def test_synthetic_two_members_with_different_partners_are_both_kept():
    # SYNTHETIC: members cabled to two systems. The parser reports both partners;
    # the consistency claim is what refutes it.
    parsed = ios_lag.parse_lacp_neighbor_detail(synthetic_neighbor(
        partner_block("Gi5/0/1", SYSTEM_A, "0x3F", ("Yes", "Yes", "No", "No")),
        partner_block("Gi5/0/2", SYSTEM_B, "0x3F", ("Yes", "Yes", "No", "No")),
    ))
    assert parsed[f"{GI}5/0/1"]["partner_system"] == (127, "64:87:88:ff:68:ef")
    assert parsed[f"{GI}5/0/2"]["partner_system"] == (32768, "00:1e:49:ff:a3:e6")
    assert all(f.partner_fresh(FULL_SYNC_FAST, record["partner_state"], record["partner_age"], 0)
               for record in parsed.values())


def test_synthetic_duplicate_member_block_is_refused():
    block = partner_block("Gi5/0/1", SYSTEM_A, "0x3F", ("Yes", "Yes", "No", "No"))
    with pytest.raises(PackError, match=f"duplicate member {GI}5/0/1"):
        ios_lag.parse_lacp_neighbor_detail(synthetic_neighbor(block, block))


def test_synthetic_duplicate_neighbor_group_is_refused():
    raw = NEIGHBOR_TEXT + "\nChannel group 1 neighbors\n\nPartner's information:\n"
    with pytest.raises(PackError, match="duplicate channel group 1"):
        ios_lag.parse_lacp_neighbor_detail(raw)


def test_synthetic_group_with_no_information_line_is_refused():
    with pytest.raises(PackError, match="channel group 5 is truncated"):
        ios_lag.parse_lacp_neighbor_detail("Channel group 5 neighbors\n")


@pytest.mark.parametrize("age", ["1m", "-", "18", "1.5s"])
def test_synthetic_unknown_age_rendering_is_a_part_on_that_member(age):
    raw = edit_line(NEIGHBOR_TEXT, "Gi0/0/1 ", " 18s ", f" {age} ")
    parsed = ios_lag.parse_lacp_neighbor_detail(raw)
    [part] = parsed.unreadable
    assert (part.key, part.fields, part.reason) == (
        f"{GI}0/0/1", frozenset({"partner_age", "partner_fresh"}), "unknown_word")
    assert age in part.text
    assert "partner_age" not in parsed[f"{GI}0/0/1"]
    assert parsed[f"{GI}0/0/1"]["raw_partner_age"] == age


def test_synthetic_plain_dev_id_without_priority_is_refused():
    raw = NEIGHBOR_TEXT.replace("00127,6487.88ff.68ef  0x2", "6487.88ff.68ef  0x2")
    with pytest.raises(PackError, match="invalid LACP system id"):
        ios_lag.parse_lacp_neighbor_detail(raw)


def test_synthetic_extra_line_inside_a_block_is_refused():
    raw = NEIGHBOR_TEXT.replace("          Port State Flags Decode:\n",
                                "          Port State Flags Decode:\n          extra\n", 1)
    with pytest.raises(PackError, match="expected the decode header line"):
        ios_lag.parse_lacp_neighbor_detail(raw)


# ---- lag.sys_id --------------------------------------------------------------------------

def test_sys_id_parses_priority_and_mac():
    assert ios_lag.parse_sys_id(published(SYS_ID, "show lacp sys-id")) == {
        "system_priority": 32768, "system_mac": "00:1e:49:ff:3c:af",
        "raw": "32768, 001e.49ff.3caf",
    }


def test_sys_id_echo_is_refused():
    with pytest.raises(PackError, match="expected one line, found 2"):
        ios_lag.parse_sys_id(read(SYS_ID))


@pytest.mark.parametrize("raw", ["32768 001e.49ff.3caf\n", "32768, 001e:49ff:3caf\n",
                                 "99999, 001e.49ff.3caf\n"])
def test_sys_id_refuses_other_renderings(raw):
    with pytest.raises(PackError, match="invalid|unrecognized|out of range"):
        ios_lag.parse_sys_id(raw)


def test_every_declared_ios_read_has_a_parser_and_the_actor_read_is_the_detail_form():
    assert set(ios_lag.PARSERS) == set(f.IOS_COMMANDS)
    assert ios_lag.PARSERS[f.LACP_INTERNAL_READ] is ios_lag.parse_lacp_internal_detail


@pytest.mark.parametrize(("old", "new"), [
    ("Gi3(bndl)", "Gi2(bndl)"),                       # duplicate member
    ("2\tPo2(RU)", "1\tPo2(RU)"),                     # duplicate group
    ("in use: 2", "in use: 3"),                       # count disagrees
    ("Gi3(bndl)", "Gi3"),                             # unplaceable member entry
])
def test_structural_breaks_are_never_reported_as_unknown_words(old, new):
    # The partial-read type turns an unknown word into one unreadable part; a structural break
    # must stay a whole-read refusal, so it must never be an UnknownWord.
    with pytest.raises(PackError) as caught:
        ios_lag.parse_summary(summary_csr_without_trailer().replace(old, new))
    assert not isinstance(caught.value, f.UnknownWord)
