"""One external edit of stored evidence for the real-playbook rejection tests."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / '.collections'))
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ios_bgp import _age as ios_age


def edit(root, case):
    run = next((root / 'spool').iterdir())

    def load(path):
        raw = path.read_bytes()
        path.with_suffix('.before').write_bytes(raw)
        return json.loads(raw)

    def save(path, value):
        path.write_text(json.dumps(value))

    paths = sorted(run.glob('observations_*.json'))
    if case in {'flags', 'delete', 'stream'}:
        path = run / 'tasks.jsonl'
        raw = path.read_bytes()
        path.with_suffix('.before').write_bytes(raw)
        records = [json.loads(line) for line in raw.splitlines()]
        if case == 'delete':
            records = [record for record in records if not record['failed']]
            for number, record in enumerate(records, 1):
                record['sequence'] = number
        elif case == 'flags':
            assert any(record['failed'] for record in records)
            for record in records:
                record['failed'] = record['ignored'] = False
        else:
            records[0]['changed'] = not records[0]['changed']
        path.write_text(''.join(json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n'
                                for record in records))
    elif case in {'plan', 'early_plan'}:
        import hashlib
        path = run / 'plan.json'
        plan = load(path)
        plan['obligations'] = plan['obligations'][1:]
        plan['digest'] = hashlib.sha256(json.dumps(
            {key: value for key, value in plan.items() if key != 'digest'},
            sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        save(path, plan)
        for path in paths:
            frag = load(path)
            frag['plan_digest'] = plan['digest']
            save(path, frag)
    elif case == 'extra':
        # The observation was never returned to the controller for this device.
        (run / 'observations_unanchored.json').write_text('{}')
    elif case == 'unobserved':
        # A plausible fragment for the plan device converg never read: the read
        # device's own rounds, renamed to the other device and its read.
        import hashlib
        plan = json.loads((run / 'plan.json').read_bytes())
        read = next(item for item in plan['reads'] if item['device'] == 'ios-02')
        fragment = json.loads(paths[0].read_bytes())
        assert fragment['device'] == 'ios-01'
        fragment['device'] = 'ios-02'
        for observation in fragment['observations']:
            observation['device'] = 'ios-02'
            observation['read'] = read['read']
        name = 'observations_' + hashlib.sha256(b'ios-02').hexdigest()[:32]
        save(run / f'{name}.json', fragment)
    elif case in {'verdict', 'verdict_fail', 'evidence'}:
        path = (next((root / 'evidence').glob('*.json')) if case == 'evidence'
                else run / 'verdict.json')
        doc = load(path)
        # The FAIL edit rewrites the stated reason and keeps the scope text a
        # stored summary must end with.
        doc['summary'] = ('edited summary' + doc['summary'][doc['summary'].index('; scope: '):]
                          if case == 'verdict_fail' else 'edited summary')
        save(path, doc)
    else:
        for path in paths:
            frag = load(path)
            for observation in frag['observations']:
                rounds = observation['rounds']
                if case == 'value':
                    # Every Idle sample becomes a session that has been up since
                    # before the first read, with an age that grows with time.
                    observation['error'] = None
                    first = rounds[0]['timing']['read_started_monotonic']
                    for record in rounds:
                        seconds = 117 + round(record['timing']['read_started_monotonic'] - first)
                        text = f'{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}'
                        for neighbor in record['value']['neighbors'].values():
                            neighbor.update(state='Established', prefixes=0,
                                            age=ios_age(text, 'Established'))
                elif case == 'rounds':
                    assert len(rounds) >= 3
                    rounds[0], rounds[2] = rounds[2], rounds[0]
                    for number, record in enumerate(rounds):
                        record['round'] = number
                elif case == 'timing':
                    rounds[-1]['timing']['read_ended_monotonic'] += 0.001
                else:
                    raise ValueError('unknown test edit')
            save(path, frag)


if __name__ == '__main__':
    edit(Path(sys.argv[1]), sys.argv[2])
