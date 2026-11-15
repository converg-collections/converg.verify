# Scoped PASS and sealed coverage

PASS means every obligation in the sealed verification scope was proven.
The obligation set must be nonempty. A false state, missing observation, or
failed read keeps its obligation in scope and fails verification. Preservation
refutations continue to block the verdict under the existing preservation policy.

Availability is decided before observation. An unsupported action, leaf, state,
or platform is visible as unclaimed coverage. It does not fail an otherwise
proven scope. This does not say that the unclaimed configuration is valid or that
its operational effects were verified. converg checks expressed configuration;
it does not judge the author's business intent.

Each captured task has a coverage entry with `path: null`. Each non-null leaf
captured by an adapter has another entry. Array indices distinguish different
neighbors and nested entries. Coverage stores only a task sequence number, effective device, action
name, leaf path, disposition, and availability reason. It never stores leaf
values or task names. The task sequence identifies the corresponding captured
execution, including loop items and delegated executions.

| Disposition | Meaning |
| --- | --- |
| `verified` | Admitted into intent derivation and the sealed verification scope. This is a coverage label, not an observation result. |
| `irrelevant` | Read-only, structural, internal, skipped, or outside the declared network-host scope. |
| `unclaimed` | No claim was derived for this task or leaf. The reason names unavailable support. |
| `blocking` | The task failed, was unreachable, previewed configuration in check mode, or used an action whose platform conflicts with the host map. |

The closed availability reasons are `no_adapter_for_action`,
`no_admission_for_leaf`, `unsupported_state`, `no_pack_for_platform`,
`no_reader_for_platform`, `no_reader_for_cell`, `no_certified_enumeration`,
`no_reader_for_leaf`, `no_reader_for_mode`, `mode_required`, `wrong_interface_type`,
`no_reader_for_protocol`, `uncertified_read`, `unparsed_line_argument`,
`host_unresolved`, `host_not_declared`, `arguments_withheld`,
`no_subject_in_scope`, `no_platform_default`, `vaulted_value`,
`remote_as_from_peer_group`, `peer_group_entry`, `remote_as_not_named`,
`remote_as_reset_by_replace`, `not_activated_in_family`, `activation_not_named`,
`superseded_by_later_task`, `graceful_shutdown`,
`written_leaf_and_alias_checks_skipped_non_mapping`, and
`written_leaf_and_alias_checks_skipped_template`. Classification supplies task reasons; coverage copies them. Observation errors and state mismatches are not
availability reasons.

`no_certified_enumeration` names a task whose state asks converg to prove that
something is absent, in a cell where the platform's read does not list every
subject. A read that does not list everything cannot show that a subject is gone.

`written_leaf_and_alias_checks_skipped_non_mapping` names a task whose arguments
in the playbook were not a mapping, for example one `{{ variable }}` that holds
all of them. converg cannot tell which leaves the task wrote, or whether an alias
and its canonical name were given different values.

`written_leaf_and_alias_checks_skipped_template` names a task whose arguments
still held template text that was never rendered, for example a task that failed
before its arguments were rendered. converg cannot run the same two checks. For
these two reasons, an unclaimed task's own entry takes the reason; a verified or
blocking task gets a second task entry with it. A task skipped by `when` also never
renders its arguments, but it configured nothing: it stays `irrelevant` and has no
unclaimed entry, whatever its arguments look like.

`vaulted_value` names a value that came from an inline vault variable. converg
does not store vault values, so a claimed value from one makes the task
unclaimed; put routing values in plain variables to verify them. A file
encrypted whole with `ansible-vault encrypt` is not marked per value by
ansible-core, so its values verify as plain values. ansible-core also drops the
mark from a value computed from a vault variable (for example `{{ bgp_as | int }}`
or text joined around it), so such a value is stored and verified as a plain value.

`no_platform_default` names an attribute that a replaced task reset without
naming it, when the platform declares no default value for it. converg cannot
say what the device holds for that attribute, so the entry names the task, the
device and the attribute. It never names the subject or a value.

`remote_as_from_peer_group` names a BGP neighbor that one task of the run writes
with `peer_group` and no `remote_as`. The neighbor takes its remote AS from the
peer group, and converg does not verify peer group members yet. converg makes no
claim about that neighbor, so every leaf of every entry that names it, in every
task of the run, carries this reason. The neighbor is the same address on the
same device in the same VRF and family; the same address in another VRF keeps its
claims. It still counts as a neighbor the run names, so a `replaced` task never
claims it is absent.

`remote_as_not_named` names a BGP neighbor whose remote AS no task of the run
names, whose shutdown setting no task names, and that no address family task
activates. A task that names only the neighbor's address, or only leaves converg
does not admit such as `description`, is an example. converg makes no claim
about that neighbor. Every leaf of every entry that names it carries this
reason, and it still counts as a neighbor the run names. When another task of
the run names its remote AS, converg makes its usual claims.

A `merged` task that names a neighbor with `shutdown` and no remote AS is
verified from the session state alone. With `shutdown` true, the neighbor must
show the administrative shutdown state in the summary; with `shutdown` false,
its session must reach Established. The claim has no remote AS row and states no
remote AS. The entry's `neighbor_address` and shutdown leaves are `verified`.
When the summary has no row for the neighbor, the result says so and does not
pass.

`remote_as_reset_by_replace` names a BGP neighbor that a `replaced` task names
with `shutdown` and no remote AS. The module then sends `no neighbor X remote-as`
with the remote AS the device held, and strips the neighbor's other leaves. What
the device keeps depends on what it held before, so converg makes no session
claim about that neighbor. Every leaf of every entry that names it carries this
reason, unless an address family activation still claims the neighbor; then
only the shutdown leaf carries it. It still counts as a neighbor the run names,
so the `replaced` task never claims it is absent.

`not_activated_in_family` names the shutdown leaf of a BGP neighbor that an
address family task deactivates in the same family, with or without a remote AS.
The family summary does not list such a neighbor, so converg cannot read its
session state there and makes no session claim. converg still claims the
neighbor is not activated, and checks a named remote AS on the activation read,
so its other leaves stay `verified`.

`activation_not_named` names each leaf of a BGP address family entry that does
not set `activate`, when no other claim of the run names that neighbor in the same
VRF and family. converg's claim for an address family entry is its activation, so
such an entry claims nothing. When another task names the neighbor with a claim in
that cell, for example a remote AS in a `bgp_global` task or an activation in
another address family task, the entry's `peer` leaf stays `verified`. When the
neighbor is a peer group member, the entry takes `remote_as_from_peer_group` instead.

`superseded_by_later_task` names a BGP leaf whose value a later task of the run
replaced. A later `replaced` task that does not name the neighbor retires it, so
every leaf of each earlier entry for that neighbor carries this reason. converg
claims the final state from the later task: the neighbor must be absent from the
configuration. That absence claim is never taken as proof of the earlier entry. The same reason
names a `shutdown` or `activate` leaf when a later task writes the other value
for the same neighbor in the same cell, or a later `replaced` task resets it.
converg claims only the final value, so only the leaf that wrote it stays
`verified`. Two tasks that write the same value both stay `verified`. Two tasks
that write different remote AS values for one neighbor are an intent conflict,
so that case never reaches coverage. The reason does not make the run fail.

`graceful_shutdown` names the leaves of an IOS BGP neighbor entry whose
`shutdown` names `graceful`, unless `shutdown.set` is false. The module then sends
`neighbor X shutdown graceful N`, also when `set` is left out, and the session can
stay up for N seconds, past converg's observation deadline. converg does not
verify a graceful shutdown yet, so it makes no claim about the entry: no session
state and no remote AS. The `graceful` leaf itself stays `no_admission_for_leaf`.
The neighbor still counts as one the run names, so a `replaced` task never claims
it is absent. When another task names the same neighbor with a remote AS, that
task's claims stand as usual.

When a task loses claims for these reasons, its task entry stays `verified`
only while one of its leaves does. When it keeps no claim at all, its other
leaves and its task entry are `no_subject_in_scope`.

A BGP task's `as_number` and `state` leaves stay `verified` only while one of its
entries keeps a claim, or while the run claims the process in a cell the task
writes. The `vrf` leaf of an EOS VRF entry stays `verified` only while the run
makes a claim in that VRF. A VRF entry that names no neighbor, or only neighbors
converg claims nothing about, does not get one by itself, so its `vrf` leaf is
`no_subject_in_scope`.

The same holds for each family of an address family task. When no entry of a
family keeps a claim, for example when its only entry names a peer group, that
family's `afi`, `safi` and `vrf` leaves are `no_subject_in_scope`. The other
families of the task keep their labels.

`peer_group_entry` names each leaf of a BGP entry that names a peer group instead
of a neighbor address: `neighbor_address`, or `peer` in an address family task,
is a peer group name. converg does not verify peer groups yet, so the entry makes
no claim and is not a neighbor the run names. A peer group name starts with an
ASCII letter and holds only ASCII letters, digits, `_`, `.` and `-`. Any other
value that is not an IP address is still an invalid field. converg never stores
the name; the task record holds the no_log marker in its place.

These BGP reasons leave the rest of the task and the run as they would be
without the entry: the process claim, the other neighbors, other tasks and other
devices.

For example, an IOS BGP neighbor with `remote_as` and `description` retains the
existing BGP obligations. Its `config.neighbors[0].remote_as` leaf is admitted;
its `config.neighbors[0].description` leaf is unclaimed with reason
`no_admission_for_leaf`. The same rule applies to extra `router_id`, `timers`,
and `update_source` leaves. A separate `ios_config` or `set_fact` task is unclaimed
with `no_adapter_for_action`. Known read-only actions such as `debug` remain
irrelevant even on a platform with no pack.

The full coverage list is in the plan before any reads and participates in its
SHA-256 digest. The sealer validates coverage before writing the plan. Keys
that cannot be spelled as paths retain a task-level record without the key.
An unspellable action is recorded as `action: null`; its sequence and effective
device still identify the task. Execution failures remain blocking.
Both observation and decision readers recompute the digest.
Missing or malformed stored coverage fails integrity validation. Old sealed plans
without device-bearing coverage must be regenerated. No coverage is recomputed from outcomes.
The decision boundary checks that every sealed obligation still has a finding
and that coverage is unchanged. An evaluator that drops a refuted obligation or
moves it into unclaimed coverage produces an integrity failure with the original
obligation membership retained.

The evidence file contains the complete coverage list. The public verdict's
`scope.unclaimed` contains the unclaimed entries; the summary reports their task
and leaf counts and the number of devices carrying unclaimed work. It then names
the first five entries in coverage order, for example
`unclaimed: task 6 ansible.builtin.shell on eos-01 (no_adapter_for_action)` or
`leaf config.neighbors[0].description of task 3 cisco.ios.ios_bgp_global on ios-01
(no_admission_for_leaf)`, and ends with `and N more; the full list is in the evidence
scope` when there are more. A task with an unspellable action is named by sequence
and device only. The names come only from sealed coverage, so a recomputed decision
names the same entries, and they never carry task names or leaf values. A part that
is not safe evidence text, such as a leaf path that names a password, is left out of
its entry. When the line is too long, the names give way after the preservation
clauses and before the intent domains, and the counts stay. Both
`scope.intent.devices` and `affected_devices` include devices that have only
unclaimed work. This does not add obligations or reads for those devices.
Consumers can inspect the device, action, path, and reason rather than inferring
scope from PASS alone.

Current limits remain explicit. Claim derivation is still the existing IOS/EOS
BGP subset in IPv4 unicast and the default VRF. Partial admission does not extend
that core. This is the current build, not the 0.1.0 scope. The other 0.1.0 services
are not derived yet, and their tasks stay unclaimed until each one lands. Conflicting or incomplete admitted intent still fails the existing
derivation checks. An invalid admitted value or ambiguous task can make the entire task
unclaimed before observation. Missing argument data, including `no_log`, has no
leaf inventory and is represented at task level. Unknown actions have task-level
coverage only. Canonical vendor aliases share their canonical leaf paths.
Legacy captures with only `shape` retain wildcard paths; new captures use indices.
Unknown platform tasks are recorded individually, not collapsed by host.

A supported task is unclaimed with `no_reader_for_cell` when its binding has
no read for any one of its subject cells. The whole task is unclaimed, including
its readable leaves; other tasks still contribute obligations and can pass
within scope. Classification names the task, host, platform and unread cell.
The result retains the reason in `scope.unclaimed`, and the summary says
"no reader for cell". An action with no binding has no adapter and remains
`no_adapter_for_action`. Missing reads discovered after classification remain
integrity failures.


## Optional adapter diagnostics

An adapter may implement `unclaimed_reasons(fields) -> UnclaimedReasons`, using
`plugins/plugin_utils/adapting.py`. This frozen record contains `task_reason`
(a closed availability reason or `None`) and `leaf_reasons` (an immutable copy
of a mapping from exact written paths to closed reasons). Paths must be spellable
and present in `fields["leaf_paths"]`, including their indices. No argument values
belong in this output. The hook must be pure and deterministic.

Classification uses the task reason only for invalid fields, unsupported argument
shapes, or assertion conversion failures. Other classification reasons retain
precedence. A mapped leaf is unclaimed even if its pattern is in `claimed_fields`.
Unmapped leaves retain their existing behavior. Without the hook, behavior is
unchanged. Invalid or raising hooks refuse the task with `no_admission_for_leaf`
and discard the complete diagnostic map.

The adapter must omit assertions that depend on withheld leaves. The current
assertion records carry subjects, attributes, values and polarity, but no source
leaf paths. `claimed_fields` describes task-wide patterns, not assertion provenance.
Classification therefore cannot soundly check this consistency promise. An adapter
that implements the hook needs tests showing its withheld leaves produce no claims.
A general runtime check would require a further protocol change exposing the exact
written paths consumed by each assertion, including shared and implicit inputs.
