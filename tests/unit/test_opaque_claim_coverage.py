"""Container coverage uses the vendor spec and the binding's admission result."""
import importlib
from copy import deepcopy

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import classify
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields
from eos_acl_live import CONTAINERS, adapter, arguments, capture, publish_record
from test_capture_arguments import callback as callback  # noqa: PLC0414

LEAF = 'config[0].acls[0].aces[0].destination.port_protocol.eq'
CAPTURES = {acl_fields.LIST: 'eos_acl_ipv4_veos_pe1.json'}


@pytest.fixture(autouse=True)
def container_claims(monkeypatch):
    # These claims isolate the coverage change from the separate ACL intake fix.
    claims = tuple(path for path in adapter().claimed_fields
                   if not any(path.startswith(container + '.') for container in CONTAINERS))
    monkeypatch.setitem(acl_fields.CLAIMED_FIELDS, 'eos', tuple(dict.fromkeys(claims + CONTAINERS)))


def port_arguments(value='ssh'):
    raw = arguments()
    raw['config'][0]['acls'][0]['aces'][0]['destination']['port_protocol'] = {'eq': value}
    return raw


def test_opaque_container_covers_admitted_leaf(callback, monkeypatch, tmp_path):
    record, classified, _ = capture(callback, monkeypatch, port_arguments())
    assert classified.klass == classify.SUPPORTED_CONFIG
    published = publish_record(tmp_path, monkeypatch, record, CAPTURES)
    assert all(item['disposition'] == 'verified' for item in published['coverage'])
    assert LEAF in {item['path'] for item in published['coverage']}


@pytest.mark.parametrize('boundary', ['options', 'empty-options', 'no_log', 'ancestor-no_log',
                                      'scalar', 'unresolved', 'unavailable'])
def test_container_boundary_does_not_cover_leaf(callback, monkeypatch, tmp_path, boundary):
    record, classified, _ = capture(callback, monkeypatch, port_arguments())
    assert classified.klass == classify.SUPPORTED_CONFIG
    current = adapter()
    cls = getattr(importlib.import_module(current.argspec_module), current.argspec_class)
    spec = deepcopy(cls.argument_spec)
    aces = spec['config']['options']['acls']['options']['aces']['options']
    parent = aces['destination']
    container = parent['options']['port_protocol']
    if boundary == 'options':
        container['options'] = {'eq': {'type': 'str'}}
    elif boundary == 'empty-options':
        container['options'] = {}
    elif boundary == 'no_log':
        container['no_log'] = True
    elif boundary == 'ancestor-no_log':
        parent['no_log'] = True
    elif boundary == 'scalar':
        container['type'] = 'str'
    elif boundary == 'unresolved':
        del parent['options']['port_protocol']
    else:
        monkeypatch.setattr(current, 'argspec_class', 'MissingArgs')
    # The task was captured and admitted before this spec change. Coverage must
    # still inspect the current vendor definition and refuse descendant coverage.
    monkeypatch.setattr(cls, 'argument_spec', spec)
    published = publish_record(tmp_path, monkeypatch, record, CAPTURES)
    leaf = next(item for item in published['coverage'] if item['path'] == LEAF)
    assert leaf['disposition'] == 'unclaimed'
    assert leaf['reason'] == 'no_admission_for_leaf'


def test_refused_opaque_leaf_is_unclaimed(callback, monkeypatch, tmp_path):
    record, classified, _ = capture(callback, monkeypatch, port_arguments('UNADMITTED_PORT_VALUE'))
    assert classified.klass == classify.UNSUPPORTED
    published = publish_record(tmp_path, monkeypatch, record, {}, 'FAIL')
    assert published['coverage']
    assert all(item['disposition'] == 'unclaimed' for item in published['coverage'])
    assert all(item['reason'] == classified.availability_reason for item in published['coverage'])
    assert 'UNADMITTED_PORT_VALUE' not in str(published)
