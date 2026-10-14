"""A declared read parameter that the command does not send is still bound to the cell.

This module imports only the contract, so a change to the read declaration rule fails
here as a test, before any binding module is imported.
"""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c


def _vrf(value):
    return isinstance(value, str) and c.READ_PARAMETER_TOKEN.fullmatch(value) is not None and value != 'all'


def test_unsent_cell_parameter_is_declared_and_checked():
    read = c.Read('probe.read', c.Cell.from_dict({'vrf': '{vrf}', 'process': '{process}'}),
                  'show ip ospf {process}', lambda raw: {}, True,
                  parameters=('vrf', 'process'),
                  domains={'vrf': _vrf, 'process': lambda value: value in {'1', '2'}}, enumerates=True)
    selected = c.Cell.from_dict({'vrf': 'CV_O', 'process': '2'})
    assert read.arguments(c.SubjectKey('router', selected, 'process')) == {'vrf': 'CV_O', 'process': '2'}
    assert read.command_for({'vrf': 'CV_O', 'process': '2'}, selected) == 'show ip ospf 2'
    with pytest.raises(ValueError, match='differs from sealed cell'):
        read.command_for({'vrf': 'OTHER', 'process': '2'}, selected)
    with pytest.raises(ValueError, match='outside its declared domain'):
        read.command_for({'vrf': 'all', 'process': '2'}, selected)


def test_command_field_outside_the_declaration_is_still_refused():
    with pytest.raises(ValueError, match='undeclared or formatted parameter'):
        c.Read('probe.read', c.Cell.from_dict({'vrf': '{vrf}'}), 'show ip ospf {process} vrf {vrf}',
               lambda raw: {}, True, parameters=('vrf',), domains={'vrf': _vrf}, enumerates=True)
