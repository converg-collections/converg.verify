"""Fixture expectations across the ACL JSON and partial-read boundary."""
import re
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils.contract import ParseResult


def json_shape(value):
    """Express existing canonical fixture values as JSON values, preserving order."""
    if isinstance(value, Mapping):
        return {str(key): json_shape(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return [json_shape(item) for item in sorted(value)]
    if isinstance(value, (list, tuple)):
        return [json_shape(item) for item in value]
    return value


def parts_message(result, match=None):
    """Check gaps remove their values while retaining the previous diagnostic meaning."""
    assert isinstance(result, ParseResult)
    assert result.unreadable
    for part in result.unreadable:
        if part.fields is None:
            assert part.key not in result
        elif part.key in result:
            assert not part.fields.intersection(result[part.key])
    message = f"{len(result.unreadable)} unreadable part: " + "; ".join(
        f"{part.key}: {part.detail} ({part.reason}, closed by {part.closes}; device text {part.text!r})"
        for part in result.unreadable)
    if match is not None:
        assert re.search(match, message), message
    return message
