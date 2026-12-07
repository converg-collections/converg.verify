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
| `blocking` | The task failed, was unreachable, previewed configuration in check mode, or used an action whose platform conflicts with the host map. Every row that would say `verified` says `blocking` instead when the plan has an `INTEGRITY_FAILED`, `INTENT_CONFLICT` or `NO_VERIFIABLE_INTENT` problem. |

The closed availability reasons are `no_adapter_for_action`,
`no_admission_for_leaf`, `unsupported_state`, `no_pack_for_platform`,
`no_reader_for_platform`, `no_reader_for_cell`, `no_certified_enumeration`,
`no_reader_for_leaf`, `no_reader_for_mode`, `mode_required`, `wrong_interface_type`,
`no_reader_for_protocol`, `uncertified_read`, `unparsed_line_argument`,
`host_unresolved`, `host_not_declared`, `arguments_withheld`,
`no_subject_in_scope`, `no_platform_default`, `vaulted_value`,
`remote_as_from_peer_group`, `peer_group_entry`, `remote_as_not_named`,
`remote_as_reset_by_replace`, `not_activated_in_family`, `activation_not_named`,
`superseded_by_later_task`, `superseded_in_same_task`, `superseded_by_later_entry`,
`graceful_shutdown`,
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
task of the run, carries this reason. An entry from before a `replaced` task
that retired the neighbor is the exception: its leaves carry
`superseded_by_later_task`. The neighbor is the same address on the
same device in the same VRF and family; the same address in another VRF keeps its
claims. It still counts as a neighbor the run names, so a `replaced` task never
claims it is absent.

`remote_as_not_named` names a BGP neighbor whose remote AS no task of the run
names, whose shutdown setting no task names, and that no address family task
activates. A task that names only the neighbor's address, or only leaves converg
does not admit such as `description`, is an example. converg makes no claim
about that neighbor. Every leaf of every entry that names it carries this
reason, and it still counts as a neighbor the run names. An entry from before a
`replaced` task that retired the neighbor carries `superseded_by_later_task`
instead, and so does an entry that named the remote AS a later `replaced` task
reset. A `replaced` entry that names only the address after an earlier task or
an earlier entry of its own task named the neighbor's remote AS carries
`remote_as_reset_by_replace` instead. When another task of
the run names its remote AS, converg makes its usual claims.

A `merged` task that names a neighbor with `shutdown` and no remote AS is
verified from the session state alone. With `shutdown` true, the neighbor must
show the administrative shutdown state in the summary; with `shutdown` false,
its session must reach Established. The claim has no remote AS row and states no
remote AS. The entry's `neighbor_address` and shutdown leaves are `verified`.
When the summary has no row for the neighbor, the result says so and does not
pass.

On IOS, a `shutdown.set` leaf that is false needs more than the session state.
A device can hold a shutdown from before the run, and the module does not read
it back, so `set: false` sends nothing for it. This is what ios-01 (IOS-XE
17.6.5) showed in the lab on 2026-11-17:

1. While a graceful shutdown timer runs, the session stays Established and the
   running configuration prints no shutdown line for the neighbor, not even
   `show running-config all`. This holds for a direct
   `neighbor P shutdown graceful 60 community 100`, for a peer group's graceful
   line that a member inherits, and for the same line inside
   `address-family ipv4`. Only `show ip bgp neighbors P` shows the timer, as
   `Graceful Shutdown Timer running, schedule to reset the peer in 00:00:57 seconds`
   followed by the community it sets. The configuration cannot show a running
   graceful timer.
2. When the timer ends, the session is Idle (Admin) and the configuration prints
   a plain `neighbor P shutdown` (or `neighbor PG shutdown` for a group). The
   configuration then cannot tell a graceful shutdown from a plain one.
3. A member's `no neighbor P shutdown` does not override its group's shutdown.
   During the group's timer it restarts the member's timer. A later direct
   `no neighbor P shutdown` cancels a direct timer.
4. IOS-XE 17.6.5 refuses `neighbor P shutdown graceful 60` alone
   (`% Incomplete command.`). It also refuses `neighbor P shutdown community N`
   and `neighbor P shutdown local-preference` without graceful
   (`% Invalid input`). cisco.ios 11.4.2 and 11.7.0 send exactly these lines for
   a `graceful` value alone, a `community` value alone, and
   `local_preference: true` alone, so such a task fails on this device. It is a
   partial apply: when the same task also wrote the neighbor's remote AS, that
   line stayed. The modules' `graceful` with `community` sends
   `neighbor P shutdown graceful 60 community 100`, which this device accepts,
   and the timer starts. The modules' `graceful` with `local_preference` was
   not measured.

So when the last shutdown setting of the run for a neighbor is an IOS
`set: false`, converg claims two more things. From the router bgp
configuration, it claims that the neighbor has no shutdown line of any form. From
`show ip bgp neighbors P`, it claims that no graceful shutdown timer runs. The
session claim of an IOS neighbor also reads `show ip bgp neighbors P` and needs no
running timer, since a session that resets when the timer ends is not the asked
state. A running timer fails both claims, and the detail says that the neighbor
has a graceful shutdown timer running and that the session will reset when the
timer ends. converg reads the timer only in the captured form. When the detail
names another neighbor or cell, prints a shutdown line converg does not know, or
lacks the ordered sections of the captured record, the timer is unreadable and the
claim cannot pass (it fails with
`EVIDENCE_UNAVAILABLE`). The reads of one round are taken one after another, and
a timer can end between them. So the session state in the detail must also agree
with the claim (Established for the session claim, not Idle (Admin) for the
no-shutdown-line claim), and the remote AS in the detail must agree with the
other read. These checks hold at each read. They claim nothing about the time
between reads. In particular, an Established summary cannot reveal a timer started
after the detail read. An age witness for the session's Established state does not
provide interval evidence of timer absence. The checks are not an atomic device
snapshot. Tests of expiry follow the actual read order and do not substitute a
later detail capture before an earlier summary.
The parser also rejects duplicate header/state fields regardless of casing and
inconsistent state/transport forms. An Established record needs the measured
capability and message-statistics blocks with ordered counters, one active session,
and one complete TCP state. TCP endpoints must be unique and valid, with the foreign
address matching the BGP peer. These checks validate structure and context, not
authenticity of raw text. Stored proof contracts independently require the
platform's mandatory fields and subject-bound detail read. Intent, planned-pack,
and read platform declarations must agree for each device; redeclaring reads as
EOS cannot override retained IOS intent. Artifact observations must carry that
platform's pack name and version. Reconcile and the artifact rebuild the
obligations from the retained intents with the rule seal used, and compare every
field except the reads as canonical JSON text. A missing, extra or changed
obligation fails the run with INTEGRITY_FAILED. The platform proof contract and
the decoders check the reads. The sample count comes from the plan's sealed
sampling policy. The artifact body carries it, and the artifact rebuilds with it.
So while an intent is retained, removing its claims or reads cannot remove a
proof requirement. The rebuild trusts the sealed intents and the sealed sampling
policy. A plan that edits either one, changes its claims to match and is resealed
is a rewritten plan: these checks accept it, and on a live run the controller's
document digests refuse it (see the evidence witness in design.md). An obligation
without any platform declaration is rejected. Recomputing a digest cannot make these
contradictions valid, but consistency alone does not authenticate a wholly
rewritten document.
The detail read is declared in the default cell (IPv4 unicast in
the default VRF), the one cell where converg reads IOS BGP. A cancelled timer
was not captured in full, so converg has no test of what the detail prints after
a cancel. The leaf is `verified` only with both claims, and a remaining shutdown
line of the neighbor's own fails the run.
A peer group member can take lines from its group. When the configuration
gives the neighbor's peer group a shutdown line of any form, and the neighbor
prints no shutdown line of its own, converg cannot read the neighbor's shutdown
line. It does not yet know whether IOS applies the group's line to the member,
or whether the member's own clear overrides it. The claim then cannot be
decided, and the run cannot PASS (it fails with `EVIDENCE_UNAVAILABLE`). The
published detail says that the neighbor's peer group holds a shutdown line the
neighbor may inherit, and that converg does not yet know whether it does. A
group line is never taken as evidence of the member's state, either way. A
group without a shutdown line changes nothing, and a member's own shutdown line
fails the claim as before.
A neighbor can also print its own shutdown line inside an address family: the
cisco.ios `bgp_address_family` template writes `neighbor X shutdown graceful N`
there. converg does not yet know how IOS applies such a line to the session.
When the neighbor prints no shutdown line outside its address families, the
claim then cannot be decided in the same way, and the published detail says that
the neighbor holds a shutdown line inside an address family. A line inside an
IOS VRF address family belongs to another cell, which this claim does not cover.
converg does not read IOS peer templates, which can give a neighbor a shutdown
line too. A `template peer-session` or `template peer-policy` block, its footer,
or any `neighbor X inherit` line makes the whole router bgp configuration read
unreadable, so no claim that reads it can PASS. The published detail says that
the configuration uses a peer template and that converg does not read what a
template gives a neighbor. Template inheritance is outside the supported scope.
EOS has no such gap: its module writes only `neighbor X shutdown`, reads that
line back, and that line takes the session to Idle (Admin) at once, which the
session read shows. A task that names only a remote AS and no shutdown setting
keeps its session claim alone. That claim is a bounded observation that the
session was Established while converg read it. It is not a claim that the
neighbor has no shutdown line.

`remote_as_reset_by_replace` names a BGP neighbor that a `replaced` task names
with `shutdown` and no remote AS. The module then sends `no neighbor X remote-as`
with the remote AS the device held, and strips the neighbor's other leaves. What
the device keeps depends on what it held before, so converg makes no session
claim about that neighbor. Every leaf of every entry that names it carries this
reason, unless an address family activation still claims the neighbor; then
only the shutdown leaf carries it. It still counts as a neighbor the run names,
so the `replaced` task never claims it is absent.
The same reason names the leaves of a `replaced` entry that names the neighbor
with neither a remote AS nor a shutdown setting, when an earlier task of the run
wrote that neighbor with no retire between them, and converg claims nothing
about the neighbor. The module sends
`no neighbor X remote-as` for such an entry too. converg cannot tell from the
composed run whether the earlier task named a remote AS, so it does not say
`remote_as_not_named` there. The same holds when an earlier entry of the same
task named the neighbor's remote AS: the task then did name it, and the later
entry reset it. That earlier entry carries `superseded_by_later_entry`.

`not_activated_in_family` names the shutdown leaf of a BGP neighbor that an
address family task deactivates in the same family, with or without a remote AS.
The family summary does not list such a neighbor, so converg cannot read its
session state there and makes no session claim. converg still claims the
neighbor is not activated, and checks a named remote AS on the activation read,
so its other leaves stay `verified`.

`activation_not_named` marks the peer of a BGP address family entry that omits
`activate`. The entry wrote no activation. Another task can verify that peer
through its own configuration. An unsupported option such as `weight` keeps
`no_admission_for_leaf`. When every entry in the task omits `activate`, the
whole task has `no_subject_in_scope`. A peer group member keeps
`remote_as_from_peer_group`.

`superseded_by_later_task` names a BGP leaf whose value a later task of the run
replaced. A later `replaced` task that does not name the neighbor retires it.
Each earlier entry for that neighbor then keeps no claim, and each of its
`verified` leaves carries this reason. A leaf that was already `unclaimed`, such
as a `description` with `no_admission_for_leaf`, keeps its own reason. When no
later task writes the neighbor again, converg claims the final state from the
rewrite: the neighbor must be absent from the configuration. That absence claim
is never taken as proof of the earlier entry. When a later task writes the
neighbor again, converg claims the final state from that task alone. The earlier
entry's leaves still carry this reason, also when the later task writes the same
values, because the rewrite removed what the earlier task wrote. The same holds
when converg claims nothing about the neighbor that the later task writes, for
example when it names only the address or writes a peer group member.

The same reason names a `shutdown` or `activate` leaf when a later task writes
the other value for the same neighbor in the same cell. It names a `shutdown`,
`activate` or `remote_as` leaf when a later `replaced` task resets it. converg
claims only the final value, so only the leaf that wrote it stays `verified`.
Two tasks that write the same value, with no retire between them, both stay
`verified`. A task that writes a remote AS for a neighbor while an earlier
remote AS assertion for it still stands, with a different value, is an intent
conflict. The plan is then blocked and the run cannot PASS. Two things remove the
earlier assertion, and then a different later value is not a conflict: a retire
(a `replaced` task that does not name the neighbor removes it), and a named
reset (a `replaced` task that names the neighbor without a remote AS resets it).
The reason itself does not make the run fail.

`superseded_by_later_entry` names a BGP leaf whose value a later entry of the
same task replaced. Two entries of one task name the same neighbor, or the same
peer in one VRF and family, and the later entry writes another value for the
same leaf. Two family entries of one address family task that spell the default
VRF two ways (no `vrf`, and `vrf: default`) are one VRF here, as they are when
converg composes the task. Under `replaced`, a later entry that leaves the leaf out resets it.
converg claims only the final value, so the earlier entry's leaf is not
`verified`. converg does not reject such a task. What each vendor module sends
for duplicate entries is not measured.

For `cisco.ios.ios_vrf_global` and `cisco.ios.ios_l3_interfaces`, `superseded_by_later_task`
names a leaf whose value a later task of the run wrote over with another value, reset, or
retired. The later task can be any action that writes the same VRF or interface on the
same device, for example a legacy `cisco.ios.ios_vrf` task. The plan's proof section names
that task, and also its entry when it is a task of one of these two actions.

`superseded_in_same_task` names a leaf of one of these two actions whose value a later
entry of the same task wrote over with another value or reset. Two entries for one VRF in one task
are an example: the later entry holds the final value. The reason does not make the run
fail.

`graceful_shutdown` names the leaves of an IOS BGP neighbor entry whose
`shutdown` names `graceful`, unless `shutdown.set` is false. The module then sends
`neighbor X shutdown graceful N`, also when `set` is left out, and the session can
stay up for N seconds, past converg's observation deadline. An entry with
`shutdown: {set: false, graceful: N}` is treated as an ordinary false setting:
the module sends no graceful shutdown for it. Like any false setting, it is still
subject to the graceful mark an earlier task left and to the other claim
conditions. When nothing withholds it, converg claims the session is established
and that the configuration holds no shutdown line for the neighbor. converg does not
verify a graceful shutdown yet, so it makes no session claim from the entry, and
the entry's own leaves are `graceful_shutdown`. A remote AS the entry writes
still counts like any other: converg claims the neighbor is configured with it,
an equal earlier remote AS stands, and a different one is an intent conflict.
The `graceful` leaf itself stays `no_admission_for_leaf`.
The neighbor still counts as one the run names, so a `replaced` task never claims
it is absent. A graceful entry under `replaced` resets the remote AS it leaves
out, as the module does, and keeps one it writes. When the graceful entry is the last shutdown setting of
the run for the neighbor, converg makes no session claim for it from any task.
Another task's remote AS for that neighbor is still claimed, and that task's
`shutdown` leaf, if it has one, is `superseded_by_later_task`. When no task names
a remote AS for the neighbor, such an earlier entry keeps no claim: all its
leaves are `superseded_by_later_task`, and the leaves of an entry with neither a
remote AS nor a shutdown setting are `graceful_shutdown`. When the earlier entry
and the graceful entry are in the same task, the reason is
`superseded_by_later_entry` instead. A retire comes first for the graceful
entry itself: when a later `replaced` task retires the neighbor, the graceful
entry's leaves are `superseded_by_later_task`, as any earlier entry's are, also
when a later task writes the neighbor again. Its `graceful` leaf keeps
`no_admission_for_leaf`.

The module does not read a graceful line back from the device, so most later
tasks leave it in place. converg's own configuration read does read it, as a
graceful line and never as an administrative shutdown, so a read of a device
that holds one keeps every neighbor and can still prove which neighbors are
configured. A later `shutdown: {set: false}`, a later entry with no shutdown
setting, and a later `replaced` task that names the neighbor all send nothing
for the line. converg then makes no session claim for the neighbor, and that
later `shutdown` leaf is `graceful_shutdown`. converg treats three later tasks
as removing the graceful line: a later `shutdown: {set: true}` under the rule
below (the module sends a plain `neighbor X shutdown`), a later graceful entry
(the neighbor stays graceful), and a `replaced` task that does not name the
neighbor (it removes the neighbor).

converg clears its record of a graceful shutdown for a later
`shutdown: {set: true}` only when every other neighbor entry of that task also
writes `shutdown.set: true`. This counts every entry of the task: peer group
entries, group members, and graceful entries too. A graceful entry counts only
when it writes `set: true` itself. The rule is a cautious choice, not a statement
about what the device holds. On `cisco.ios` 11.4.2 the module can leave out the
plain `neighbor X shutdown` when another neighbor of the same task goes from shut
down to up, and converg cannot tell from the task whether that happened. When
the rule does not hold, converg cannot rule out that the graceful line survived:
it makes no session claim for the neighbor, and that `shutdown.set` leaf is
`graceful_shutdown`, unless a later task writes the leaf again. When the rule
does hold, the graceful entry's own leaves no longer carry `graceful_shutdown`:
they are judged like those of any other entry, and its `shutdown.set` leaf is
`superseded_by_later_entry` when the plain shutdown is in the same task, or
`superseded_by_later_task` when it is in a later one. converg uses the
rule on every collection version and under `merged` and `replaced`, so it
withholds some true claims on purpose. On 11.7.0 the module sends the plain
shutdown in such a task, and on 11.4.2 it also sends it when the other neighbor
was not shut down before, yet converg still makes no admin-down claim in both
cases. A `set: false` entry in another task does not count, because each task is
a separate module call.

Each of these BGP reasons replaces only a `verified` label. A leaf that was
already `unclaimed` keeps its own reason. When a task loses claims for these
reasons, its task entry stays `verified` only while one of its leaves does. When it keeps no claim at all, its other
leaves and its task entry are `no_subject_in_scope`.

The BGP `as_number` leaf needs a process check for the recorded number in
each cell it writes. The `state` leaf needs support for every surviving
effect of the task, including its process and neighbor settings. A peer group
member has no device check for its settings, so the state of a task that
configures one can be unclaimed while its plain neighbors remain verified.

Each EOS VRF name needs a process check in that VRF. An empty entry with no
check in its cell has `no_subject_in_scope`. If the configuration read permits
additional VRFs named by other tasks, it cannot prove the exact VRF set of the
original replacement. That task's `state` leaf has `no_reader_for_leaf`.
Capture retains each written VRF name with its list position. Replaying a
capture with an incomplete proof requires a fresh capture.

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


## The verified-leaf rule

For `cisco.ios.ios_vrf_global`, a `verified` leaf needs a proof link. Classification gives a
candidate label first. After composition, defaults, derivation, retirement checks and read
resolution, converg checks each candidate. The leaf stays `verified` only when every value
it wrote is still in the final intent and an actual obligation row proves that value for the
same device, cell, VRF, field and comparison, inside the same guard the row uses. A value a
later write replaced makes the leaf `superseded_by_later_task` or `superseded_in_same_task`.
Two tasks that write the same value both stay `verified`. A leaf with no declared origin, no
recipe, or no row that proves it is an `INTEGRITY_FAILED` problem. Other actions keep the
labels described above.

The IOS and EOS BGP global modules and the EOS BGP address family module also
publish this proof. Each neighbor check names the device, address family, VRF
and peer that the task configured. An IOS `shutdown.set: false` needs both the
established session and the absence of a shutdown line. Both checks include
the neighbor detail state and graceful timer. Superseding the only activation
of an address family entry also removes that entry's proof of peer identity.

The `state` leaf of a `cisco.ios.ios_vrf_global` task stays `verified` only when every value
the task wrote under its state, written or implied by the state, is still in the final
intent and proved by a row, and there is at least one. Implied values are the `vrf
definition` form, and under `replaced` the cleared `rd` and description and the exact set
of route targets. When a later write replaced any of them, for example a later `merged`
task that adds a route target to a `replaced` set, the `state` leaf takes the same reason as
that value. A platform default is the implied value of the `replaced` write whose reset
reaches the attribute. It is recorded at that reset, even when a later write sets the
attribute again, and a later write, reset, retirement or recreation ends it with that
cause. Attributes that `replaced` resets with no platform default keep their own
`no_platform_default` entries. A verified `state` leaf covers only these admitted effects.
It does not prove every device behavior under `replaced`, and it says nothing about written
fields whose read is not certified: those leaves stay unclaimed with `uncertified_read`.

The task entry stays `verified` while one of its leaves does; otherwise it is
`no_subject_in_scope`.

`cisco.ios.ios_l3_interfaces` follows the same rule. Each address leaf, and each
selector written beside it (`secondary`, `eui`, `link_local`), stands for the one slot the
selectors chose: the primary IPv4 address, a secondary IPv4 address, an IPv6 address, the
link-local address or an EUI prefix. converg binds each written path to its own value
before it sorts and merges the addresses, so reordered or repeated entries never move a
value to another leaf. Equal addresses at different paths share one value, and each path
stays accounted for. A leaf is `verified` only when the address row of the same interface
proves its slot: equality for a primary or link-local address, a row that holds the member
for a secondary, IPv6 or EUI address, and an exact row for the whole set a `replaced` task
writes. A membership or routed row of the same interface never proves an address.

The `name` leaf of an L3 entry stands for every value its entry wrote or implied. Under
`replaced` that includes the empty slots the entry clears, which are proved by rows that
expect no address there. It stays `verified` only when each of those values is still in
the final intent and proved; otherwise it takes the reason of the first one that a later
write replaced.

A `merged` entry with no address converg composes claims nothing. That is a name-only
entry, or an entry whose items are all forms converg does not read or admit: on IOS a
DHCP, CGA or segment routing address, on EOS a DHCP, virtual or IPv6 address, or an item
with a selector and no address. No obligation stands behind such an entry, so its `name`
leaf is `no_subject_in_scope`, whatever another entry or interface claims. When no entry
of a `merged` task has an address converg composes, the task's `state` leaf is
`no_subject_in_scope` too. The rule applies to both `cisco.ios.ios_l3_interfaces` and
`arista.eos.eos_l3_interfaces`. A `replaced` entry is not covered by it, because it still
clears the address slots. A task converg refuses for an invalid value keeps its refusal
reason, `no_admission_for_leaf`, on every leaf, a valid entry beside the invalid one
included.

A selector without an address, and `link_local` written beside `eui: true` (the EUI
prefix takes priority, so `link_local` selects nothing), are `no_admission_for_leaf`. An
address form converg does not read keeps its reason. `address: dhcp`, and an address
written beside DHCP options, are `no_admission_for_leaf`. The DHCP option leaves
themselves (`dhcp.enable` and `dhcp_client` for IPv4, `dhcp.enable` for IPv6) are
`no_reader_for_leaf`, with or without an address. CGA and segment routing addresses are
`no_reader_for_leaf`. The capture keeps the form code for the address forms, and no
address. A later VRF membership write does
not clear the address requirement in the composed intent, even where the device removes
the address when the interface joins the VRF; the address row then fails on the device.

The plan holds a `proof` section with version `converg.proof.v2` when such a task reached
composition. A section of another version is refused. The capture metadata of the task
keeps its own version, `converg.proof.v1`. It keeps the normalized expressions of each category the task wrote, each
value's fate and cause, each leaf's requirement or declared no-claim rule, and each leaf's
resolution with the rows it uses, bound by a hash of the row. It holds no raw argument. The
section is part of the plan digest. Reading a plan replays the composition from that
ledger with the same engine, recomputes every resolution, and refuses the plan when a fate,
a resolution or a published row differs. The check derives what it can from the ledger and
the obligations instead of reading it from the section:

- Each leaf's role comes from the adapter's declaration for its path. Only the `state` path
  takes the state rule.
- Each candidate label comes from the leaf's requirement or declared no-claim rule. Every
  leaf is checked against every no-claim rule, whatever its stored label. A vault value is
  the one exclusion recorded as a fact on a no-claim leaf.
- The task, each leaf, each expression and each coverage row must name the same sequence,
  action and effective device. Every coverage row of such a task must publish exactly one
  resolution or default gap, so a changed, missing or repeated row is refused.
- The default gaps come from the replayed composition. Each one needs its
  `no_platform_default` row.
- A row that reads its value from another record never proves a value.
- The final intents of each category the ledger holds come from the replayed composition.
  The stored intents of that category must be exactly the same: every subject and cell,
  whichever action wrote it, with each value and the order of each sequence. An extra,
  missing or changed intent is refused.
- The obligations of those categories are derived again from the replayed intents, and
  resolution uses the derived ones. A stored obligation must match its derived record in
  full: identity, kind, subject, expected values and every row with its guards, polarity,
  temporal mode, ceiling and evidence. An extra, missing or changed obligation is refused.
- The planner adds a sample count and the sealed reads to each obligation after
  derivation. For these categories the same sealing step runs again on the derived
  obligations, and the stored sample counts, reads and read platforms must match it. The
  stored reads are a list, and every entry, of any category, is a read record whose
  identity matches its request; a malformed entry is refused, never left out. No two
  stored reads share an identity. The device list names each device once, and it holds
  every device of these reads.
- Each stored result is compared with its derivation as canonical JSON, so `true`, `1`
  and `1.0` are different values.

- A value with written origins names no implicit rule, and its origins are listed once
  each, in order.
- Each expression of this action has an entry path that follows the grammar its adapter
  declares (`config.vrfs[N]`, or `config[N]` for `cisco.ios.ios_l3_interfaces`), no two expressions of one task share an entry, and its
  platform is the one its adapter declares. These checks refuse impossible records. They
  cannot tell which original entry an expression came from.

Categories with no expression of this action in the plan keep the earlier contract: their
intents and obligations are not derived again when the plan is read.

The section keeps a source part. It names the sealed capture (its record count and stream
digest) and, for each task that wrote one of these categories, the sha256 of the task's
line in the capture and the part of the record that compilation reads: the action, the
effective and inventory hosts, the result flags and the extracted fields. Extracted fields
hold normalized values, never raw arguments or vault values. Reading the plan compiles
these records again with the same code and refuses a plan whose expressions, values,
origins or leaf requirements do not follow from them. Without the run spool, that is all
the plan can show: the ledger is consistent with the records it keeps. It cannot show
that the kept records are the sealed ones.

With the spool, decide and enforce read the sealed task stream itself. Each kept record
must be the sealed record at its sequence, and the source must name the sealed capture.
Which tasks the source must keep comes from the sealed records alone, never from the
plan: every task of `cisco.ios.ios_vrf_global` or `cisco.ios.ios_l3_interfaces` that
classification admits, and every
admitted task that writes a category such a task writes. The capture records the action
but not the inventory, so a task is classified as if its host declared the action's own
platform. A task the planner left out only because of the inventory, for example a host
missing from the network host map, therefore fails the run. A missing, extra or changed
source record is an `INTEGRITY_FAILED` problem, and so is a plan without a proof section
whose capture holds such a task.

The evidence file carries the proof section, and the planned envelope it resolves: the
planned coverage and problems, the device order, the packs, the sampling policy and the
planned reads. Decide adds both only when the sealed plan passes its own check. Reading
the evidence back runs the plan check on that view: composition is replayed, the kept
source is compiled again, the intents and obligations are derived and compared, every
leaf is resolved and the planned reads are sealed again. The device order must be the
dependency order of the sealed reads, the packs must be the platforms of the devices that
have reads, and the sampling policy must be one observation accepts. The evidence reads
must start with the planned reads. The rest must be exactly the concrete reads that the
planned templates and the kept observations give, so a plan without a template has none.
A repeated read identity is refused before any lookup. A passing decision publishes the
planned coverage. Evidence whose decision says `verified` for this action, but that has
no proof section, is refused and asks to capture the run again.

Every path that shows labels from a stored plan or evidence file goes through one
reader, which checks the whole document first and then gives a reading: the proof
contract (`legacy` for a document without a proof section), whether the reading is
`anchored` to the sealed capture, the coverage the reader may show, and a plain notice.
The stored bytes never change; the reading is apart from them. The reader shows only
coverage it has checked. The coverage a decision publishes must follow the evidence
publication rule: a passing decision publishes the planned coverage, and a decision that
did not pass publishes the planned coverage or none. Rows are compared whole and in
order, so a row moved to another device or path, a changed label and a repeated row are
all refused.

Decide and enforce read with a capture receipt. Only `deciding.load_sealed` issues one,
and only when the source check above found no problem and the plan passed its own check
for this run. The receipt keeps the checked run, the seal, the plan's digest and a copy of
the checked plan. A reader accepts a receipt only if converg issued it, so a receipt made
or copied by hand vouches for nothing. A receipt vouches for one document. A stored plan
must have the run and digest the receipt names. Evidence must be the view of that plan,
written for its run. For a plan with a proof section, the view is the proof and its
source, the intents, the obligations and the planned envelope, coverage included. For a
plan without one, the view is the intents and obligations, and the planned coverage comes
from the checked plan. The decision publishes the planned coverage, or no coverage if it
did not pass. Any other document is refused, even with the same intents and obligations.
The reading is then anchored and shows every label as stored, for every action, including
legacy documents. Enforce's replayed result is then exactly the stored verdict.

Without the sealed capture, a document cannot show where it came from, so its action
names cannot be trusted. This holds for every category, not only the migrated ones. The
offline reading is never anchored:

- A document without a proof section shows no `verified` row: each one reads as
  `blocking`. The notice says that the document has no proof section and was read
  without its capture, so converg cannot vouch for any verified label in it.
- A document with a proof section is checked in full first. A section with missing
  parts, an unknown version, or any part that does not follow from its ledger is refused,
  never read. The rows the section resolves keep their labels. Any other `verified` row,
  for example of a BGP task beside a migrated VRF task, reads as `blocking`. The notice
  says that the section was checked only against the task records it keeps.

The replayed result (`artifact.recomputed_result`) of an offline reading carries this
reading as `reading`. Writing evidence keeps the decision's bytes as given and returns
the reading beside them.

A plan with an `INTEGRITY_FAILED`, `INTENT_CONFLICT` or `NO_VERIFIABLE_INTENT` problem that
still says `verified` for any task, of any action, is refused, whatever its age. A captured
record of this action without proof metadata of the same version is refused: the plan gets
an `INTEGRITY_FAILED` problem that asks to recapture the run.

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
