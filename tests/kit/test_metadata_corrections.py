# SPDX-License-Identifier: GPL-3.0-or-later
"""Test identity corrections cannot permit unrelated collection changes."""
import copy
import json

import pytest

from scripts import kit_snapshot as snapshot


def metadata_entry():
    entries = snapshot.comparison_ledger()
    return copy.deepcopy(next(entry for entry in entries if entry['id'] == 'CI1'))


@pytest.mark.parametrize('mutation', [None, 'sibling', 'addition', 'removal', 'value', 'index', 'unfixed'])
def test_test_identity_transition_is_exact(mutation):
    entry = metadata_entry()
    change = entry['changes'][0]
    index = int(change['field'][1:])
    before = [f'tests/unchanged.py::case_{i}' for i in range(index + 2)]
    before[index] = change['current']
    after = before.copy()
    after[index] = change['corrected']
    if mutation == 'sibling':
        after[0] = 'tests/unreviewed.py::changed'
    elif mutation == 'addition':
        after.append('tests/unreviewed.py::added')
    elif mutation == 'removal':
        after.pop()
    elif mutation == 'value':
        after[index] = 'tests/unreviewed.py::renamed'
    elif mutation == 'index':
        change['field'] = '/0'
    elif mutation == 'unfixed':
        entry['fixed_in'] = None
    reference = snapshot.compact_case('collection.json', before)
    assert bool(list(snapshot.compare_compact('collection.json', reference, after, [entry]))) is (mutation is not None)


@pytest.mark.parametrize(('key', 'value'), [
    ('case', 'probes.json'), ('field', '/'), ('field', '/*'),
    ('field', '/rows/0'), ('current', True), ('corrected', 'arbitrary'),
])
def test_metadata_cannot_change_product_fields(tmp_path, key, value):
    entry = metadata_entry()
    entry['changes'][0][key] = value
    directory = tmp_path / 'tests/kit'
    directory.mkdir(parents=True)
    (directory / 'metadata-corrections.json').write_text(json.dumps([entry]))
    with pytest.raises(ValueError, match='exact collected test identities'):
        snapshot.comparison_ledger(tmp_path)
