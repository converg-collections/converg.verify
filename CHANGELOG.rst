============================
converg.verify Release Notes
============================

.. contents:: Topics

v0.1.1
======

Bugfixes
--------

- Molecule verification now requires evidence from the final change in the current test.
- OpenShift summaries and saved results distinguish route checks on the cluster from FRRConfiguration settings and deletion checks. A PASS can occur even when the external router rejects the route or installs a different one.
- The Molecule examples refuse existing neighbors, VRFs and loopbacks. Cleanup checks that the same execution created the resources and that the device configuration still matches.
- The OpenShift limit stays visible in shortened summaries. Enforcement checks the reported proof counts against the original plan.

Known Issues
------------

- Check receipt, installation and withdrawal separately on the external router. Adding the router to inventory does not extend the OpenShift check.
- Old copies can delete existing configuration. Copy the updated Molecule examples into a fresh directory. Use trusted SSH host keys and set a fresh CONVERG_EXAMPLE_RUN for each test. Keep that value for recovery.

New Modules
-----------

- converg.verify.molecule_snapshot - Check device state for the shipped Molecule examples.

v0.1.0
======

Release Summary
---------------

First release of converg.verify. converg checks that network automation reached the state it asked for. It reads the tasks a playbook actually ran, derives the intended state from them, and reads the affected devices after the change. The result is a scoped PASS or FAIL with an evidence file. converg does not apply configuration, and users do not write a separate verification specification.

Minor Changes
-------------

- A PASS always states what was proven and over which domain. A refuted claim fails. An empty verification scope cannot pass.
- A coverage leaf marked ``verified`` has a linked check. The finding records whether the observation proved or refuted it, or left it unknown.
- A task skipped by ``when`` configured nothing. It is not unclaimed coverage, whatever its arguments look like.
- An address field in a ``cisco.ios.ios_l3_interfaces`` task is verified only by the device check of the address slot that field wrote.
- BGP global modules support the ``replaced`` state. converg reads the configuration to check that neighbors the task did not name are gone, and on EOS also VRF blocks the task did not name. An attribute that a replaced task resets and converg does not claim stays unclaimed with the reason ``no_platform_default``.
- By default the evidence check fails unless the checked run's verdict is PASS, and it returns the verdict as ``converg_result`` on a final match. With ``require=MATCH`` it checks the files only.
- Each device's time budget for observation starts at its first read. A device read late in a large run, behind other devices, is not failed for the time it spent waiting. An overall horizon, set from the number of affected devices, caps the whole observation. A device cut off by that horizon fails with ``OBSERVATION_FAILED``, because converg ran out of time to read it. converg does not report it as a network that failed to converge.
- IOS VRF interface address claims do not count an address the device builds from an ``eui-64`` prefix as an explicit IPv6 address. converg checks the prefix as an EUI-64 prefix.
- IOS VRF interface address claims read the configured IPv6 link-local address from ``show running-config | include ^interface|ipv6 address``. ``show ipv6 interface`` prints the automatic link-local address that IOS gives every IPv6 interface, even when none is configured. An ``ipv6 address`` line that converg does not model leaves the link-local address of that interface unread.
- IOS and EOS BGP global modules and the EOS BGP address family module link verified input fields to the final process, neighbor and session checks.
- IOS and EOS BGP verification links each supported global setting to checks on the matching router, VRF and neighbor. EOS address family settings use checks for the named family.
- IOS and EOS VRF verification links each supported input field to its device checks. This includes IOS address families and interface membership, and EOS global VRFs and interface addresses.
- In a plan that holds ``INTEGRITY_FAILED``, ``INTENT_CONFLICT`` or ``NO_VERIFIABLE_INTENT``, a coverage leaf that would read ``verified`` reads ``blocking`` instead.
- In run mode, ``converg.verify.check_evidence`` picks the evidence line whose run id is the name of ``run_dir``, so a log that holds several runs can be passed whole.
- Kubernetes and OpenShift verification links each supported input field to checks on the named object.
- Plans carry a ``proof`` section. It lists every coverage leaf and how converg resolved it.
- Preservation is on by default. converg checks that sessions outside the change's intent, present in the same read, are still healthy. REFUTED blocks enforcement. UNKNOWN is shown and does not block. Set ``converg_preservation`` to ``false`` to turn it off.
- Tasks and fields that converg cannot verify stay visible as unclaimed coverage. They do not block a PASS when every sealed obligation is proven.
- The Molecule VRF example states ``stitching: false`` for IOS-XE route targets, so the vendor module does not resend targets that already match and the scenario keeps Molecule's idempotence check.
- The Molecule verify playbook prints the evidence check and the verdict at default verbosity. The example README quotes the results and the capture scope.
- The VRF Molecule example has two scenarios, ``vrf-ios-xe`` and ``vrf-eos``, with separate inventories. IOS-XE keeps idempotence. EOS runs converge twice because the vendor module repeats the VRF join commands, and verify checks the second run.
- The capture callback makes the controller process non-dumpable while it runs, so a process of the same user cannot read the digests from its memory. Where that is not possible, converg still runs and says so on the evidence line.
- The capture callback records every task the playbook runs into a private run spool. Argument values are stored only for fields that a converg adapter claims.
- The capture callback takes a ``playbooks`` setting (``CONVERG_CAPTURE_PLAYBOOKS``) that names the top-level playbooks it captures. A playbook it does not name opens no capture and is named in one notice. A playbook that ran before the capture opened in the same invocation fails the run with ``CAPTURE_MISSING``.
- The collection depends on ``ansible.netcommon`` 8.6.0 or later. ``arista.eos`` 12.2.0 needs 8.6.0 although it declares 8.5.2, so an older netcommon breaks ``arista.eos.eos_command`` and ``arista.eos.eos_facts``.
- The collection includes a guide, "Verify a network change", in its documentation site. It shows a complete run, from enabling the capture callback to checking the evidence after the run.
- The collection ships a Molecule example in ``extensions/molecule`` with one-device VRF scenarios for IOS-XE and EOS, and two two-device BGP scenarios.
- The collection supports ansible-core 2.19, 2.20 and 2.21 on the Python versions each of those releases supports on the controller.
- The controller keeps a digest of every document converg stores, the task stream, and the evidence file, from the moment each is written. ``observe``, ``decide`` and ``enforce`` refuse any stored evidence that changed afterwards with ``INTEGRITY_FAILED``.
- The enforce step prints one evidence line with a fixed format, on PASS and on FAIL. The ``converg.verify.check_evidence`` module compares a finished run's files with that line, or with a published evidence head, in one command.
- The evidence check takes ``capture_dir``, ``artifact_dir`` and ``line`` to check the run the last evidence line names. It refuses when a newer run did not reach a verdict or reached one without a line.
- The public summary line puts a failure's cause and fix text ahead of the scope listing. An overlong cause is cut only between words and points to the full evidence file.
- The run document records when the run opened and the capture scope that opened it. Both are inside the evidence head.
- The run role option ``converg_mode`` selects ``enforce``, which fails the play on a failed verdict, or ``audit``, which reports the verdict of a completed verification without failing. A verification that cannot complete fails in both modes.
- The run role seals the capture, reads each affected device over its own connection, and publishes a scoped PASS or FAIL with an evidence file on the controller.
- VRF definitions and address families are verified from the configuration and the operational table. converg compares replaced route targets exactly.
- VRF interface claims also verify the addresses that ``ios_l3_interfaces`` and ``eos_l3_interfaces`` set. An address that the VRF join removed is a ``STATE_MISMATCH``.
- ansible-core 2.21 is supported. From 2.21, ansible-core no longer adds the ``invocation`` key to task results by default, and network modules that run in the worker never return it. When a result has no ``invocation``, the capture callback rebuilds the arguments of a task that a converg adapter claims from the task itself, through the module's own argument spec and ``no_log`` masking. ``invocation`` is still used whenever it is present. If the rebuild fails, the arguments are withheld and the task gives no verifiable intent. Templated values are captured as rendered on every supported ansible-core, and values taken directly from inline vault variables are never stored.
- converg links each supported IOS and EOS link aggregation, access list and OSPF setting to the device checks that verify it.
- converg verifies BGP neighbors configured with ``arista.eos.eos_bgp_global`` on Arista EOS, read back with ``arista.eos.eos_command``.
- converg verifies BGP neighbors configured with ``cisco.ios.ios_bgp_global`` on Cisco IOS-XE, read back with ``cisco.ios.ios_command``.

Bugfixes
--------

- IOS BGP verification compares the full local autonomous system number in decimal or dotted notation.
- Deletion coverage requires comparable baseline and final reads of the same population. A successful clock read alone leaves deletion coverage unchecked.

Known Issues
------------

- A task on a network host that converg cannot show to be read-only, such as ``set_fact`` or a role argument check, makes converg ignore that device's baseline when it runs before the baseline play. Deletions on that device are then not covered.
- On IOS, a line with ``ipv6 address`` in another configuration section that IOS prints after the last interface is read as part of that interface. This can give a wrong FAIL, or an ``EVIDENCE_UNAVAILABLE`` result, for the link-local address of that interface.
- The known limits page in the repository, ``docs/user/known-limits.md``, lists every known limit, what you see and what to do.
- converg does not read IPv6 addresses on EOS. IPv6 items in ``eos_l3_interfaces`` tasks stay unclaimed. A VRF member on EOS with no IPv4 address and no connected route fails with ``EVIDENCE_UNAVAILABLE``.

New Plugins
-----------

Callback
~~~~~~~~

- converg.verify.capture - Record executed tasks for converg verification.

New Modules
-----------

- converg.verify.baseline - Read one device before the first change.
- converg.verify.check_evidence - Check a finished run's files against its published evidence witness.
- converg.verify.decide - Reconcile observations and publish the converg result.
- converg.verify.enforce - Enforce the verdict stored by converg.
- converg.verify.observe - Read one device for the sealed converg observation plan.
- converg.verify.seal - Seal the converg capture and plan the observation.
