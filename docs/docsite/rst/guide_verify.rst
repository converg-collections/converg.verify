..
  SPDX-License-Identifier: GPL-3.0-or-later

.. _ansible_collections.converg.verify.docsite.guide_verify:

Verify a network change
=======================

converg reads the tasks a playbook actually ran and derives the intended state
from them. It then reads the affected devices after the change and publishes a
scoped PASS or FAIL with an evidence file. You do not write a separate
verification specification, and converg does not apply configuration.

This guide shows one complete run. A playbook adds a BGP neighbor on a Cisco
IOS-XE router and on an Arista EOS router, and a final play verifies the change.

.. contents::
  :local:
  :depth: 1

Requirements
------------

- ansible-core 2.19, 2.20 or 2.21 on the controller.
- ``ansible.netcommon`` 8.6.0 or later.
- The vendor collection for each platform you change: ``cisco.ios`` for
  IOS-XE and ``arista.eos`` for EOS.

The README lists the ansible-core, Python and vendor collection versions that
converg is tested with.

Enable the capture callback
---------------------------

The ``converg.verify.capture`` callback records every task the playbook runs.
Enable it before the playbook starts. Without it there is no trusted capture,
and the verification fails.

.. code-block:: ini

  [defaults]
  callbacks_enabled = converg.verify.capture

The callback keeps its run spool in ``.converg`` in the current directory. Set
``CONVERG_CAPTURE_DIR``, or ``base_dir`` in the ``[callback_converg_capture]``
section, to use another directory.

Write the inventory
-------------------

The verification runs on the controller, so the inventory must include
``localhost``. Keep it in every inventory limit you use.

.. code-block:: yaml

  all:
    children:
      routers:
        vars:
          ansible_connection: ansible.netcommon.network_cli
        hosts:
          ios-01:
            ansible_host: 192.0.2.11
            ansible_network_os: cisco.ios.ios
          eos-01:
            ansible_host: 192.0.2.12
            ansible_network_os: arista.eos.eos
            ansible_become: true
            ansible_become_method: ansible.netcommon.enable
      controller:
        hosts:
          localhost:
            ansible_connection: local
            ansible_python_interpreter: "{{ ansible_playbook_python }}"

Supply the device credentials the way your site keeps secrets.

Write the playbook
------------------

The first play makes the change with the vendor modules. The second play runs
the ``converg.verify.run`` role on ``localhost``. Put the role in the last play,
after every change.

.. code-block:: yaml

  - name: Peer the two routers
    hosts: ios-01,eos-01
    gather_facts: false
    tasks:
      - name: Add the neighbor on IOS
        cisco.ios.ios_bgp_global:
          config:
            as_number: "65001"
            neighbors:
              - neighbor_address: 10.100.0.2
                remote_as: "65002"
          state: merged
        when: inventory_hostname == 'ios-01'

      - name: Add the neighbor on EOS
        arista.eos.eos_bgp_global:
          config:
            as_number: "65002"
            neighbor:
              - neighbor_address: 10.100.0.1
                remote_as: "65001"
          state: merged
        when: inventory_hostname == 'eos-01'

  - name: Verify the change reached the network
    hosts: localhost
    gather_facts: false
    roles:
      - role: converg.verify.run

Run it with ``ansible-playbook -i inventory.yml change-bgp.yml``.

The capture callback records the values a task's arguments rendered to, from any
variable source, on every supported ansible-core. Credentials marked ``no_log``
are never stored. A routing value taken from an inline vault variable is not
verified: converg does not store the playbook's copy, and the task is unclaimed
with reason ``vaulted_value``. converg still reads the device, so the device's
own reading of that value (for example the local AS in the BGP summary) can
appear in the evidence file like any other device reading. Values from a
vault-encrypted vars file reach converg as plain values. Keep routing values out
of vault; vault is for credentials. The vault rule applies when the argument is
the vault variable itself, such as ``"{{ bgp_as }}"``. ansible-core drops the
vault mark from a value computed from a vault variable, for example
``"{{ bgp_as | int }}"`` or text joined around it, so converg stores and
verifies that value as a plain value.

The role seals the capture, then reads each affected device over that device's
own connection. It waits for the network to settle, decides, and writes the
evidence file. It prints ``converg <status>: <summary>``, then prints the
evidence line.

Choose what a failed verdict does
---------------------------------

The role has three options.

- ``converg_mode``: ``enforce``, the default, fails the play unless the verdict
  is a scoped PASS. ``audit`` reports the verdict of a completed verification
  without failing the play. A verification that cannot complete fails in both
  modes.
- ``converg_preservation``: ``true`` by default. converg also checks the
  sessions outside the change that appear in the same read. Each one gets a
  status: PRESERVED, REESTABLISHED, HEALTHY_AT_READ, UNKNOWN or REFUTED.
  HEALTHY_AT_READ proves health at the final read only, not across the change
  window. A REFUTED session blocks enforcement. The other statuses are shown
  and do not block.
- ``converg_artifact_dir``: where the evidence file is written. The default is
  ``./converg-artifacts``.

Read the result
---------------

The role sets ``converg_result``. Read ``converg_result.status`` for the verdict
and ``converg_result.scope`` for what was proven. A PASS proves only its stated
scope, and the scope also appears in the summary line.

Do not treat exit status zero as a verification. Skipping the ``always`` tag,
skipping the last play, or ending the playbook before the role runs can all exit
with status zero and no converg verdict.

Tasks and fields that converg cannot verify stay visible as unclaimed coverage.
They do not block a PASS when every sealed obligation is proven. A verification
scope with nothing in it cannot pass.

Check the evidence after the run
--------------------------------

The enforce step prints one line with a fixed format, on PASS and on FAIL:

.. code-block:: text

  converg evidence: run <run id> head <64 hex> evidence <file name> sha256 <64 hex> hardening=<state>

Keep that line in a record that the controller user cannot change, such as the
job events of your automation platform or a shipped log. Later, check the files
against it with ``converg.verify.check_evidence``:

.. code-block:: console

  $ ansible localhost -m converg.verify.check_evidence -a "run_dir=.converg/<run id> evidence=converg-artifacts/converg-<run id>.json line='<the evidence line>'"

The module reports MATCH, or reports MISMATCH and fails. The check is only as
strong as the place the line came from.
