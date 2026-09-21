"""Require a written reason for every exception to the distribution gate."""

from pathlib import Path


def test_every_sanity_ignore_has_a_reason():
    path = Path(__file__).resolve().parents[1] / "sanity" / "ignore-2.20.txt"
    lines = path.read_text().splitlines()
    assert lines, "the deliberate exact-type checks need documented ignores"
    for number, line in enumerate(lines, start=1):
        rule, separator, reason = line.partition("#")
        assert rule.strip() and separator and reason.strip(), (
            f"{path.name}:{number}: each ignore needs a rule and a # reason"
        )
