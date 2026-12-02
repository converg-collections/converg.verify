"""The redacted live recording has one reproducible projection migration."""
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import planning
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.vrf_fields import (
    description_digest,
)
from migrate_ios_live_replay import CANARY, migrate
from test_molecule_live_replay import FIXTURES


@pytest.mark.xfail(strict=True, reason=(
    'the stored IOS live recording predates the proof contract; it must be recorded again on a device'))
def test_redacted_live_migration_changes_only_description_values():
    contents = (FIXTURES / 'swapped_replay_ios_pre_migration.json').read_bytes()
    original = json.loads(contents)
    migrated = migrate(contents)
    committed = json.loads((FIXTURES / 'swapped_replay_ios.json').read_text())
    assert migrated == committed
    changed = []

    def compare(before, after, path=()):
        if isinstance(before, dict):
            assert before.keys() == after.keys()
            for key in before:
                compare(before[key], after[key], (*path, key))
        elif isinstance(before, list):
            assert len(before) == len(after)
            for index, (left, right) in enumerate(zip(before, after)):
                compare(left, right, (*path, index))
        elif before != after:
            assert path[0] == 'fragments' and path[-1] == 'description'
            assert before == CANARY and after == description_digest(CANARY)
            changed.append(path)

    compare(original, migrated)
    assert len(changed) == 2
    assert CANARY not in json.dumps(committed)
    # There are no observation witnesses in this format. Both existing hash
    # fields still refer to the unchanged plan, whose digest is recomputed here.
    planning.verify_plan(committed['plan'])
    assert all(item['plan_digest'] == committed['plan']['digest'] for item in committed['fragments'])
