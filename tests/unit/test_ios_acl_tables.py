"""The IOS ACL name tables are the device's own.

Every input here is an ios-01 (c8000v, IOS XE 17.06.05) capture or a table derived from
one (see CAPTURE-NOTES.md). Each derived TSV is regenerated from the `?` help streams,
the configuration transcripts and the list reads, and must match the committed file byte
for byte. The literals in `ios_acl_tables` must equal the TSVs. So a table can change
only with the device output it came from.
"""
import re
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_acl
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    ios_acl_tables as tables,
)

FIXTURES = Path(__file__).parent / "fixtures"
# The capture file each help fixture is a byte-for-byte copy of; the derived TSVs name it.
HELP_SOURCES = {
    "ios_acl_help_tcp_eq.txt": "P1__ios__004__help-permit-tcp-any-any-eq.stripped.txt",
    "ios_acl_help_udp_eq.txt": "P1__ios__005__help-permit-udp-any-any-eq.stripped.txt",
    "ios_acl_help_icmp.txt": "P1__ios__006__help-permit-icmp-any-any.stripped.txt",
}
# Help words that are rule options, not message types.
NOT_TYPES = {"dscp", "fragments", "log", "log-input", "option", "precedence", "time-range",
             "tos", "ttl"}
HEAD = "# DERIVED from {src} (device help text, not a device print). Columns: {cols}\n"
_PROMPT = "ios-01(config-ext-nacl)#"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def help_rows(name: str):
    for line in read(name).splitlines():
        match = re.match(r"  (\S+)\s+(.*)$", line)
        if match and not match[1].startswith("<"):
            yield match[1], match[2]


def port_tsv(help_file: str) -> str:
    out = [HEAD.format(src=HELP_SOURCES[help_file], cols="name, number, help text")]
    for word, text in help_rows(help_file):
        number = re.search(r"(\d+)\)$", text)
        out.append(f"{word}\t{number[1] if number else 'NONE'}\t{text}\n")
    return "".join(out)


def icmp_tsv() -> str:
    help_file = "ios_acl_help_icmp.txt"
    out = [HEAD.format(src=HELP_SOURCES[help_file],
                       cols="name, number (help gives none), help text")]
    out += [f"{word}\tnot in help\t{text}\n" for word, text in help_rows(help_file)
            if word not in NOT_TYPES]
    return "".join(out)


def entered(log: str, acl: str, pattern: str) -> dict[int, tuple[str, str | None]]:
    """The lines the transcript sent into one list, by sequence: (word, device reply)."""
    lines = read(log).splitlines()
    sent = {}
    current = None
    for index, line in enumerate(lines):
        opened = re.fullmatch(r"ios-01\(config\S*\)#ip access-list extended (\S+)", line)
        if opened is not None:
            current = opened[1]
            continue
        match = re.fullmatch(re.escape(_PROMPT) + pattern, line)
        if match is None or current != acl:
            continue
        reply = None
        for after in lines[index + 1:]:
            if after.startswith(("ios-01(", "```")):
                break
            if after.startswith("%"):
                reply = after
        sent[int(match["seq"])] = (match["word"], reply)
    return sent


def printed(name: str) -> dict[int, str]:
    """`show ip access-lists` of one list, the last word of each rule, by sequence."""
    rows = {}
    for line in read(name).splitlines()[1:]:
        seq, *_, last = line.split()
        rows[int(seq)] = last
    return rows


_IGMP_ENTRY = r"(?P<seq>[0-9]+) permit igmp any any (?P<word>\S+)"


def igmp_tsv() -> str:
    helps = {word: text for word, text in help_rows("ios_acl_help_igmp.txt")
             if word not in NOT_TYPES}
    words = {word: seq for seq, (word, reply) in
             entered("ios_acl_igmp_config_log.txt", "CV_IGMP", _IGMP_ENTRY).items()
             if reply is None and not word.isdigit()}
    numbers = printed("ios_acl_ipv4_igmp_words.txt")
    out = [("# DERIVED from ios_acl_help_igmp.txt, ios_acl_igmp_config_log.txt and "
            "ios_acl_ipv4_igmp_words.txt (help words, each entered and printed back). "
            "Columns: name, number, help text\n")]
    out += [f"{word}\t{numbers[words[word]]}\t{text}\n" for word, text in helps.items()]
    return "".join(out)


REGENERATED = {
    "ios_acl_names_tcp.tsv": lambda: port_tsv("ios_acl_help_tcp_eq.txt"),
    "ios_acl_names_udp.tsv": lambda: port_tsv("ios_acl_help_udp_eq.txt"),
    "ios_acl_names_icmp.tsv": icmp_tsv,
    "ios_acl_names_igmp.tsv": igmp_tsv,
}


@pytest.mark.parametrize("name", sorted(REGENERATED))
def test_each_tsv_regenerates_from_the_captures_byte_for_byte(name):
    assert REGENERATED[name]() == read(name)


@pytest.mark.parametrize("name", ["tcp_eq", "udp_eq", "icmp", "igmp"])
def test_each_help_fixture_is_its_raw_stream_without_the_echo_and_prompt(name):
    # The raw stream starts with the `?` echo and ends with the reprinted prompt line. The
    # IGMP capture's stripped copy ends with one more line end than the port captures'.
    raw = read(f"ios_acl_help_{name}_raw.txt").split("\n")
    assert raw[0].endswith("?") and raw[-1].startswith(_PROMPT)
    body = "\n".join(raw[1:-1])
    assert read(f"ios_acl_help_{name}.txt") == (body + "\n" if name == "igmp" else body)


def tsv(name: str) -> list[list[str]]:
    return [line.split("\t") for line in read(name).splitlines() if not line.startswith("#")]


def test_the_literals_equal_the_tsvs():
    assert tables.TCP_PORTS == {row[0]: int(row[1]) for row in tsv("ios_acl_names_tcp.tsv")}
    assert tables.UDP_PORTS == {row[0]: int(row[1]) for row in tsv("ios_acl_names_udp.tsv")}
    assert tables.ICMP4_NAMES == {row[0] for row in tsv("ios_acl_names_icmp.tsv")}
    assert tables.IGMP == {row[0]: int(row[1]) for row in tsv("ios_acl_names_igmp.tsv")}
    assert (len(tables.TCP_PORTS), len(tables.UDP_PORTS), len(tables.ICMP4_NAMES)) == (
        36, 28, 44)


def test_the_parser_uses_the_device_tables():
    assert f.IOS_TCP_PORTS.entries == tables.TCP_PORTS
    assert f.IOS_UDP_PORTS.entries == tables.UDP_PORTS
    assert set(f.IOS_ICMP4.entries) == tables.ICMP4_NAMES
    assert f.IOS_IGMP.entries == tables.IGMP
    assert set(f.IOS_IGMP_REFUSED) == set(tables.IGMP_REFUSED)


def test_tcp_514_has_two_names_and_the_printed_name_is_certified():
    for table in (tables.TCP_PORTS, tables.UDP_PORTS):
        numbers = list(table.values())
        repeated = {number for number in numbers if numbers.count(number) > 1}
        assert repeated == ({514} if table is tables.TCP_PORTS else set())
    assert {name for name, value in tables.TCP_PORTS.items() if value == 514} == {"cmd", "syslog"}
    assert f.IOS_TCP_PORTS.certification("cmd")
    assert set(f.IOS_TCP_PORTS.open_entries) == {"syslog"}
    assert f.parse_rule("permit tcp any any eq cmd", f.IOS, "ipv4", standard=False)["dst_ports"] == (
        f.parse_rule("permit tcp any any eq syslog", f.IOS, "ipv4", standard=False)["dst_ports"])


def test_the_onep_names_print_as_entered_and_their_numbers_are_duplicates():
    sent = entered("ios_acl_ports_config_log.txt", "CV_PORTS",
                   r"(?P<seq>[0-9]+) permit tcp any any eq (?P<word>\S+)")
    assert sent == {
        10: ("onep-plain", None), 20: ("onep-tls", None), 30: ("5001", None),
        40: ("5002", None), 50: ("15001", "% Duplicate entry exists at sequence 10"),
        60: ("15002", "% Duplicate entry exists at sequence 20")}
    assert printed("ios_acl_ipv4_ports_onep.txt") == {
        10: "onep-plain", 20: "onep-tls", 30: "5001", 40: "5002"}
    (record,) = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_ports_onep.txt")).values()
    assert [entry["dst_ports"] for entry in record["entries"]] == [
        ["eq", [15001]], ["eq", [15002]], ["eq", [5001]], ["eq", [5002]]]
    config = ios_acl.parse_config(read("ios_acl_config_ports_onep.txt"))
    assert config["ipv4"]["CV_PORTS"]["sequences"] == [10, 20, 30, 40]


def test_the_igmp_words_and_numbers_are_what_the_device_printed():
    invalid = "% Invalid input detected at '^' marker."
    for acl, expected in (("CV_IGMP", list(tables.IGMP_REFUSED)), ("CV_IGMPN", ["34"])):
        sent = entered("ios_acl_igmp_config_log.txt", acl, _IGMP_ENTRY)
        assert [word for _, (word, reply) in sorted(sent.items()) if reply == invalid] == (
            expected)
        assert {reply for _, reply in sent.values()} == {None, invalid}
    # Every number in the help range printed unchanged, in both reads.
    low, high = tables.IGMP_NUMBERS
    numbers = printed("ios_acl_ipv4_igmp_numbers.txt")
    assert sorted(numbers.values(), key=int) == [str(n) for n in range(low, high + 1)]
    assert "  <0-15>       IGMP message type" in read("ios_acl_help_igmp.txt").splitlines()
    for name in ("ios_acl_config_igmp_words.txt", "ios_acl_config_igmp_numbers.txt"):
        lines = read(name).splitlines()[1:]
        shown = read(name.replace("config", "ipv4")).splitlines()[1:]
        assert [line.strip() for line in lines] == [line.strip() for line in shown]
    (words,) = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_igmp_words.txt")).values()
    assert [entry["igmp"] for entry in words["entries"]] == [3, 1, 2, 4, 5]
    (by_number,) = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_igmp_numbers.txt")).values()
    assert [entry["igmp"] for entry in by_number["entries"]] == list(range(16))


def test_a_refused_igmp_word_in_device_text_is_an_uncertified_name():
    # SYNTHETIC: 17.06.05 refuses the word; a version that printed it would land here.
    with pytest.raises(f.UncertifiedName) as raised:
        f.parse_rule("permit igmp any any v3host-report", f.IOS, "ipv4", standard=False)
    assert "17.06.05 refuses IGMP type 'v3host-report'" in raised.value.closes
    with pytest.raises(f.EntryError):
        f.parse_rule("permit igmp any any 34", f.IOS, "ipv4", standard=False)


@pytest.mark.parametrize("flag", [word.replace("-", "_") for word in tables.IGMP_REFUSED])
def test_a_task_with_a_refused_igmp_word_names_the_word_version_and_closing_capture(flag):
    ace = {"grant": "permit", "protocol_options": {"igmp": {flag: True}},
           "source": {"any": True}, "destination": {"any": True}}
    with pytest.raises(f.UnavailableWord) as raised:
        f.ios_entry(ace, "ipv4", "extended")
    word = flag.replace("_", "-")
    assert raised.value.field.endswith(f"protocol_options.igmp.{flag}")
    message = str(raised.value)
    assert f"IOS XE 17.06.05 refuses IGMP type {word!r}" in message
    assert "closed by an IGMP help capture" in message


@pytest.mark.parametrize(("flag", "number"), sorted(tables.IGMP.items()))
def test_a_task_with_a_device_igmp_word_is_its_printed_number(flag, number):
    ace = {"grant": "permit", "protocol_options": {"igmp": {flag.replace("-", "_"): True}},
           "source": {"any": True}, "destination": {"any": True}}
    assert f.ios_entry(ace, "ipv4", "extended")["igmp"] == number
    assert f.parse_rule(f"permit igmp any any {number}", f.IOS, "ipv4", standard=False)["igmp"] == number
