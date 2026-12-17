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

The repository compatibility guide lists the ansible-core, Python and vendor
collection versions that converg is tested with. The README links to that guide.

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

By default the callback captures every playbook. To capture only some, name
them in ``CONVERG_CAPTURE_PLAYBOOKS``, or in ``playbooks`` in the same section,
comma separated. A playbook that is not named opens no capture, and converg
prints one line that says its tasks were not verified. "Test with Molecule"
below uses this setting.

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
The summary line names up to five of them, with the reason for each.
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

The module reports MATCH, or reports MISMATCH and fails. By default it also
fails unless the run's verdict is PASS, and a FAIL verdict fails it with
``converg FAIL: <summary>``. Add ``require=MATCH`` to check the files only and
report the verdict, for an audit. The line may be a whole job log: the module
uses the line whose run id is the name of ``run_dir``. The check is only as
strong as the place the line came from.

The module can also choose the run from the log. Give ``capture_dir`` (the
callback's ``.converg`` directory), ``artifact_dir`` (the role's
``converg_artifact_dir``) and ``line`` instead. It checks the run named by the
last evidence line, and refuses when a newer run never reached a verdict or
reached one without a line in the log.

Read an OpenShift result
------------------------

A PASS covers the cluster only. The job summary and the saved result say
what remains unchecked, even when the summary is shortened.

.. code-block:: text

  OpenShift route checks cover the cluster only. Converg did not check this route on the external router.

A router can reject the route or install another route. Adding the router
to inventory does not extend the cluster check. Verify receipt from the
expected speaker, installation and withdrawal separately on that router.

Use ``converg_result.scope.intent.domains`` to identify each claim in a
mixed job. The ``kind`` field distinguishes the OpenShift checks.

- ``advertisement.realized`` covers the RouteAdvertisements object, generated
  configuration and node state on the cluster.
- ``advertisement.configured`` covers FRRConfiguration settings only.
- ``advertisement.withdrawn`` checks object absence and any selections unique
  to it. A prefix can remain advertised if another object selects it.

If the API rejects the request, the failed task has no verified change.
The result can list its unchecked claim in ``scope.intent.unchecked``.
Audit mode retains the FAIL result even when the playbook continues.
Checking older evidence cannot add observations to it.

Test with Molecule
------------------

Use dedicated disposable devices with verified SSH host keys. Examples from
0.1.0 can remove existing configuration. Upgrading the collection leaves old
copies intact. Start from a fresh copy of the installed extensions directory.
Follow its README for prerequisites and recovery. The example refuses a
conflict on either device and requires a fresh execution ID for each test.
Keep that ID for cleanup. Do not share the lab during a scenario.

Molecule runs a scenario as a sequence of steps. Each step is a separate
``ansible-playbook`` run. converg uses these steps:

- converge runs the change and the ``converg.verify.run`` role, in one playbook
  or in a playbook that converge imports. converg verifies the change there. A
  converg FAIL fails the converge step with exit 2, so ``molecule test`` stops at
  converge and verify does not run.
- verify runs ``converg.verify.check_evidence``. It checks the last witnessed
  run: the run named by the last evidence line in the job log. It fails unless
  that run's files are the bytes converg recorded and its verdict is PASS.
- idempotence runs converge again. That is a second verified run, with its own
  run id, spool and evidence file. After idempotence, verify checks that second
  run.

The shipped ``vrf-ios-xe`` scenario targets one IOS-XE device and keeps
idempotence in its test sequence. The shipped ``vrf-eos`` scenario targets one
EOS device and runs converge twice, with no idempotence step. arista.eos 12.2.0
and 12.3.0 resend ``interface loopback101`` and ``vrf CV_A`` on every run because
the module's parser misses the VRF membership in this device's ``show vrf``
output. Running converge twice lets converg verify the second run under a new
run id without Molecule failing on the vendor module's reported change.
Verify checks that second run. Either converge run still stops the scenario
if converg reports FAIL.

The current IOS-XE replay prints
``converg PASS: 6 obligations met on 1 device; scope: ...``.
Its scope says ``0 unclaimed tasks, 0 unclaimed leaves on 0 devices``.
The address claim checks the loopback's expressed address. The explicit ``stitching: false``
settings select ordinary route targets and are covered by the existing
route-target claim. Live runs on 2026-11-17 confirmed these lines on IOS-XE 17.6.5
with cisco.ios 11.4.2 and 11.7.0. Live runs on 2026-12-09 confirmed them again with
cisco.ios 11.4.2, 11.7.0 and 11.7.1.

Edit the inventory inside the chosen VRF scenario's directory, then run one of:

.. code-block:: console

  $ export CONVERG_EXAMPLE_RUN="$(python -c 'import secrets; print(secrets.token_hex(16))')"
  $ molecule test -s vrf-ios-xe
  $ export CONVERG_EXAMPLE_RUN="$(python -c 'import secrets; print(secrets.token_hex(16))')"
  $ molecule test -s vrf-eos

An earlier FAIL run followed by a later PASS run is caught at converge, not in
verify. Molecule skips verify after a failed converge, then runs cleanup and
destroy.

This is the ``molecule.yml`` of the shipped example's ``bgp-neighbor`` scenario:

.. code-block:: yaml

  ---
  prerun: false
  dependency:
    name: galaxy
    enabled: false
  driver:
    name: default
  platforms:
    - name: ios-01
    - name: eos-01
  ansible:
    cfg:
      defaults:
        host_key_checking: true
        fact_caching: memory
      paramiko_connection:
        host_key_auto_add: false
      libssh_connection:
        host_key_auto_add: false
    env:
      ANSIBLE_CALLBACKS_ENABLED: converg.verify.capture
      CONVERG_CAPTURE_PLAYBOOKS: converge.yml
      ANSIBLE_LOG_PATH: ./ansible-job.log
      ANSIBLE_NOCOLOR: "1"
    executor:
      backend: ansible-playbook
      args:
        ansible_playbook:
          - --inventory=../inventory.yml
    playbooks:
      create: ../shared/create.yml
      prepare: ../shared/prepare.yml
      converge: converge.yml
      verify: ../shared/verify.yml
      cleanup: ../shared/cleanup.yml
      destroy: ../shared/destroy.yml
  verifier:
    name: ansible
    env:
      ANSIBLE_CALLBACKS_ENABLED: ansible.builtin.default
  scenario:
    name: bgp-neighbor
    test_sequence:
      - create
      - prepare
      - converge
      - idempotence
      - verify
      - cleanup
      - destroy

Three lines are for converg:

- ``ANSIBLE_CALLBACKS_ENABLED: converg.verify.capture`` turns on the capture
  callback for every step.
- ``CONVERG_CAPTURE_PLAYBOOKS: converge.yml`` is the capture scope. The callback
  captures only a playbook named ``converge.yml``. Create, prepare, cleanup and
  destroy open no capture, and converg prints one line for each of them:
  ``converg: prepare.yml ran outside the capture scope
  (CONVERG_CAPTURE_PLAYBOOKS=converge.yml); its tasks were not verified.`` The
  same setting is ``playbooks`` in the ``[callback_converg_capture]`` section.
- ``ANSIBLE_LOG_PATH: ./ansible-job.log`` keeps the job output, with the evidence
  line, in a file. Molecule does not keep a step's output, and verify needs the
  line.

The change and the verification role must be in the captured playbook, or in a
playbook it imports. A change in prepare is not captured, and the role then
finds no change to verify: ``NO_VERIFIABLE_INTENT``. A playbook that runs before
the captured one in the same ``ansible-playbook`` command fails the run with
``CAPTURE_MISSING``. If the scope names a playbook that never runs, the role
fails closed, and its message names the playbook that was skipped and the
setting.

The ``verifier`` sets ``ANSIBLE_CALLBACKS_ENABLED`` to
``ansible.builtin.default``, which enables no extra callback, so verify never
opens a capture of its own. Do not use an empty value instead: ansible-core
2.20.8 then stops with "A non-empty plugin name is required" (exit 250). The
scope already leaves verify out. This line keeps it out even if the scope is
cleared. If verify does open a capture, the check leaves that run out and lists
it as ``own_invocation``.

The inventory reaches every step through ``ansible.executor.args``. Molecule
runs every playbook from the scenario directory, so converg writes there: the
run spools in ``<scenario>/.converg/<run id>/``, the evidence files in
``<scenario>/converg-artifacts/``, and the job log in
``<scenario>/ansible-job.log``.

When you run Molecule from a checkout of converg instead of an installed
collection, add two lines. Under ``ansible.env``, set ``ANSIBLE_COLLECTIONS_PATH``
with the path where you installed the converg tarball you built first, then the
path of your other collections. Under ``ansible.cfg.defaults``, set
``collections_scan_sys_path: false``, so that tarball is the converg Ansible
loads. Molecule writes its own
``ansible.cfg`` in a temporary directory, so use absolute paths there.

Use the installed ``extensions/molecule/shared/verify.yml`` with its adjacent
action plugin. It requires a final evidence match for the last change step
of this execution. An earlier PASS cannot replace a missing second run.

``require`` is ``PASS`` by default: the task fails unless the files match and the
run's verdict is PASS, and a FAIL verdict fails it with
``converg FAIL: <summary>``. ``require: MATCH`` checks the files only and reports
the verdict, for an audit. The check refuses when a newer run never reached a
verdict, or reached one without a line in the log.

The in-verify check reads ``ansible-job.log``, which the same user can write. It
catches an edit to the evidence or the spool alone (single-file or accidental
edits), not an edit that also rewrites the log line with converg's own code. The
strong check is the same ``check_evidence`` command run against the evidence
line in the CI job output, a record the controller user cannot change.

Add the evidence and ownership paths to ``.gitignore``:

.. code-block:: text

  .converg/
  .converg-ownership/
  converg-artifacts/
  ansible-job.log

Keep the run directories, evidence and log together. Preserve the private
ownership directory until cleanup and restoration have been confirmed.

Public CI cannot run these scenarios against IOS-XE and EOS. The EOS container
image and the IOS-XE virtual machine image are licensed downloads from each
vendor behind a login, with no public registry, and the IOS-XE image needs KVM,
which hosted runners do not provide. Run Molecule scenarios for these platforms
against existing devices, or on a self-hosted runner that already has the
images. converg's own CI does not run them.

The collection ships a Molecule example in ``extensions/molecule/``: a VRF
change on one device, a clean BGP change on two devices, and a BGP change with a
hidden vendor failure. After install it is in
``<collections path>/ansible_collections/converg/verify/extensions/molecule/``.
Its README walks through each scenario.
