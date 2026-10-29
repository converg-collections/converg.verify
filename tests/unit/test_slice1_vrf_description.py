"""IOS table descriptions cross the read boundary only as digests."""
import json
import re

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.vrf_fields import (
    description_digest,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from test_vrf_categories import captures, clean_spool, global_args, run_actions, task  # noqa: F401

MARKER = 'reviewplaintextcanary'


@pytest.mark.parametrize('legacy', [False, True])
def test_table_description_never_reaches_evidence(monkeypatch, tmp_path, caplog, capsys, legacy):
    raw = captures('ios')
    raw['show vrf detail'] = re.sub(r'Description:.*', 'Description: ' + MARKER, raw['show vrf detail'])
    record = (task('ios', 'vrf', {'name': 'CV_A', 'description': MARKER, 'state': 'present'}) if legacy else
              task('ios', 'vrf_global', global_args('ios', 'CV_A')))
    parsed = ios_vrf.parse_detail(raw['show vrf detail'])
    assert len(parsed['vrfs']) > 1
    assert MARKER not in json.dumps(parsed)
    _, fragment, result, published = run_actions(monkeypatch, tmp_path, record, raw)
    assert result.status == 'PASS', result.summary
    assert MARKER not in json.dumps(fragment)
    assert MARKER not in json.dumps(published)
    assert MARKER not in result.summary
    files = list(tmp_path.rglob('converg-*.json'))
    assert files
    assert all(MARKER not in path.read_text() for path in files)
    assert MARKER not in caplog.text + str(capsys.readouterr())


def test_table_description_matches_config_digest():
    raw = captures('ios')['show vrf detail']
    parsed = ios_vrf.parse_detail(re.sub(r'Description:.*', 'Description: ' + MARKER, raw))
    descriptions = [entry['description'] for entry in parsed['vrfs'].values() if entry['description'] is not None]
    assert descriptions and set(descriptions) == {description_digest(MARKER)}



def test_misplaced_description_is_not_published(monkeypatch, tmp_path, caplog, capsys):
    raw = captures('ios')
    raw['show vrf detail'] = 'Description: ' + MARKER + '\n' + raw['show vrf detail']
    # The public decoder boundary keeps a fixed refusal even when inner errors are safe.
    with pytest.raises(PackError, match=r'^IOS VRF table could not be decoded$'):
        ios_vrf.parse_table_evidence(raw['show vrf detail'])
    _, fragment, result, published = run_actions(
        monkeypatch, tmp_path, task('ios', 'vrf_global', global_args('ios')), raw)
    assert result.status == 'FAIL' and 'OBSERVATION_FAILED' in result.codes
    assert MARKER not in json.dumps(fragment) + json.dumps(published) + result.summary
    assert all(MARKER not in path.read_text() for path in tmp_path.rglob('converg-*.json'))
    assert MARKER not in caplog.text + str(capsys.readouterr())
