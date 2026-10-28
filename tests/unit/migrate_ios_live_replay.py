"""Migrate the redacted October 21 IOS projection without inventing device reads."""
import json

from ansible_collections.converg.verify.plugins.plugin_utils import planning
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.vrf_fields import (
    description_digest,
)

CANARY = 'migrationdescriptioncanary'


def migrate(contents):
    """Hash recorded descriptions; keep every other leaf and verify the plan seal.

    This replay stores only the plan digest and each fragment's reference to it.
    It has no observation hashes or external witness documents. Description values
    live in fragments, outside the plan, so its recomputed digest stays unchanged.
    """
    stored = json.loads(contents)
    plan = stored['plan']
    planning.verify_plan(plan)
    table_reads = {item['read'] for item in plan['reads'] if item['read_id'] == 'vrf.table'}
    for fragment in stored['fragments']:
        if fragment['plan_digest'] != plan['digest']:
            raise ValueError('fragment does not reference the sealed plan')
        for observation in fragment['observations']:
            if observation['read'] in table_reads:
                for acquisition in observation['rounds']:
                    for record in acquisition['value']['vrfs'].values():
                        if record['description'] is not None:
                            record['description'] = description_digest(record['description'])
    planning.verify_plan(plan)
    return stored
