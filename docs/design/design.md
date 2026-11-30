# converg 0.1.0 design

Scope of this document: what converg is, what it must never do, how it works, and what
0.1.0 covers. It is deliberately short. Anything not written here is an implementation
decision, not a product decision.

## 1. What converg is

converg is an Ansible collection that checks whether network automation actually
worked on the real network.

Ansible reports that a task succeeded. That is not the same as the network reaching
the state the automation asked for. A playbook can be green while the session it
configured never comes up. converg closes that gap. It derives what the automation
intended from the tasks that actually ran, reads the affected devices independently,
and returns PASS only when the network really reached that state.

The result is PASS or FAIL. There is no partial pass and no warning-only mode.

## 2. What converg never does

- It does not apply, change, retry, or roll back configuration.
- It does not wrap the user's automation. The user's playbook stays normal Ansible.
- It does not ask the user to restate intent in a converg file.
- It does not judge whether the author chose the right business intent. It checks that
  what the automation expressed actually happened.
- It does not decide a verdict inside a vendor pack. Vendor code reads and normalizes.
  The vendor-neutral core decides.

## 3. One callback, one opening play (optional), one final play

The user enables one callback, can add one optional opening play, and adds one final play.

The opening play runs `converg.verify.baseline` on the network hosts before the first change.
It records the pre-change state and anchors each device document in the capture ledger.
The final play seals those documents and refuses baselines taken after the first mutation.

    [defaults]
    callbacks_enabled = converg.verify.capture

    - name: Verify the change reached the network
      hosts: localhost
      connection: local
      gather_facts: false
      roles:
        - role: converg.verify.run

Everything before that final play is the user's own automation, unchanged.

The role publishes a small result object named `converg_result` and writes one evidence
file. In enforce mode it fails the play when the status is not PASS. In audit mode it
reports and does not fail. Enforce is the default.

If Ansible never reaches the final play, no converg result exists. The Ansible job
failure is then the safety signal. converg never implies PASS by silence.

## 4. Where intent comes from

Intent comes from the tasks that actually executed, captured by the callback with their
resolved arguments.

Two alternatives were considered and rejected for 0.1.0. Re-rendering the automation
separately answers what was meant rather than what ran, and it can diverge from reality.
A hybrid of both adds surface without answering a question the capture path cannot.

This choice matches converg's purpose. It also uses a stable public Ansible extension
point and touches no Ansible internals.

## 5. Release scope for 0.1.0

**Five services on two vendors.** 0.1.0 verifies BGP, VRF, ACLs, OSPF, and EtherChannel
with LACP on Cisco IOS-XE and Arista EOS. The automation expresses each service through
Ansible network resource modules:

| Service | IOS-XE modules | EOS modules |
| --- | --- | --- |
| BGP | `ios_bgp_global`, `ios_bgp_address_family` | `eos_bgp_global`, `eos_bgp_address_family` |
| VRF | `ios_vrf`, `ios_vrf_global`, `ios_vrf_address_family`, `ios_vrf_interfaces`, `ios_l3_interfaces` | `eos_vrf`, `eos_vrf_global`, `eos_l3_interfaces` |
| ACLs | `ios_acls`, `ios_acl_interfaces` | `eos_acls`, `eos_acl_interfaces` |
| OSPF | `ios_ospfv2`, `ios_ospfv3`, `ios_ospf_interfaces` | `eos_ospfv2`, `eos_ospfv3`, `eos_ospf_interfaces` |
| EtherChannel and LACP | `ios_lag_interfaces`, `ios_lacp`, `ios_lacp_interfaces` | `eos_lag_interfaces`, `eos_lacp`, `eos_lacp_interfaces` |

The L3 interface modules contribute address leaves as a second intake of the VRF
interface claims. IOS-XE admits IPv4 and IPv6 address slots; EOS admits
IPv4 address slots while its IPv6 read is pending.

The module list was checked against `cisco.ios` 11.4.2 and `arista.eos` 12.2.0. Within
a service, the target is what these modules express. The bar for each service is a live
proof on both vendors. Multi-vendor is the definition of the product, not a later
feature.

This is the release target, not a statement of what is built. The README states what
the current build verifies.

**OpenShift 4.22.** 0.1.0 also verifies BGP route advertisement on OpenShift 4.22. This
is BGP reached through a different source of intent and a different transport. The
intent is a RouteAdvertisements custom resource, which is a Kubernetes object that asks
the cluster to advertise its networks over BGP. converg reads the cluster through the
Kubernetes API: the status of that resource, the BGP configuration the cluster generated
from it, and the per-node BGP state. The claim passes only when the advertised prefix is
observed at the provider router, which converg reads as a network device. One claim
carries evidence from the cluster and from the router. No published mapping exists
between an OpenShift version and its shipped network behaviour, so the cluster readers
are written against the shipped cluster and pinned by its payload commit, never against
upstream source.

**Preservation across all of them.** For every service above, converg also checks that
the change did not break something it never mentioned.

**What one run can hold.** Several subjects in one task, one subject across ordered
tasks, and several devices and vendors in one run.

A task or field that converg cannot verify yet is listed in the result as unclaimed
coverage, with the reason, and the summary line names it. It is never counted as proven. It does not block a PASS on
the obligations converg did prove, and every PASS states exactly what it proved.

**Not in 0.1.0.** These are planned for 0.2.0:

- Line intake: CLI configuration lines, such as `ios_config`, and rendered templates,
  compiled into the same intent a resource module produces.
- QoS, spanning tree, VRRP, and object tracking, which need line intake.
- Juniper Junos and Nokia SR Linux, each to the same live bar.
- AAP portability: a verdict that survives a job boundary.
- Deletion and replacement states beyond what the five services express in 0.1.0.

Also not in 0.1.0: general reachability testing, drift comparison, continuous monitoring,
and automatic repair.

## 6. Architecture

Four pieces, with one hard rule: vendor knowledge is isolated in packs, and the core that
decides never imports a pack. The observation step selects a pack per device from that
device's platform and hands the core only normalized values. Adding a vendor therefore
touches a pack and its tests, and nothing else.

**Capture.** A callback plugin records every task Ansible ran against a network host:
sequence, play, task identity and source location, action name, inventory host, delegated
host, check mode, loop item, outcome flags, and timestamps.

It never stores a task's argument dictionary verbatim. It stores the argument key names,
which is what classification needs, and argument values only for the specific fields the
intent adapter for that action claims. Nothing else is written. This makes secret leakage
a design property rather than a filter that has to catch every case, and it holds even for
a task marked `no_log`. No field an adapter claims today is itself a secret. Any field
admitted later is held to rule 6 in section 9: a secret never reaches the spool, the
result, the evidence file, or a log.

Records are appended one per line to a private run spool. Appending only means a crash
cannot corrupt earlier records, and the order on disk is the execution order.

The callback loads in the controller at playbook start and creates the run token there.
Ansible forks its workers from that process, so the action plugins inherit the token and
find the same spool. If an action plugin finds no token, it fails closed and says the
callback was not enabled. No variable can point converg at a different spool.

**Core.** Vendor-neutral. It classifies every captured task, compiles intent, derives the
obligations a change implies, evaluates normalized observations, and decides. It contains
no vendor commands and never opens a connection.

**Packs.** One per platform. A pack declares which platform it admits, and for each
obligation the read-only commands to run and how to normalize the output. It records its
own version. It never receives a verdict, never decides one, and never opens its own
connection.

**Run role.** Runs on localhost in six steps. Seal capture. Classify and compile intent
into obligations. Store an immutable observation plan. Delegate a read-only observation
to each affected device over that device's own Ansible connection. Reconcile the returned
observations against the plan. Decide, write the evidence file, and publish the result.

## 7. Intent and obligations

This section uses a BGP neighbor, the first service built, as the worked example. Each
other service declares its own subjects, fields, and obligations through the same
vendor-neutral contract.

Intent for one neighbor is vendor-neutral: device, local AS, peer address, remote AS,
presence, administrative state, IPv4 unicast activation, and the tasks it came from.

Ordered tasks compose in execution order. A later task may refine an earlier one where
Ansible semantics allow it. Contradictory final intent is a failure, not a guess.

Obligations are what that intent requires to be true on the network:

- The BGP process exists with the expected local AS.
- The neighbor is configured with the expected remote AS.
- IPv4 unicast is active for that neighbor.
- The session reached Established, and the observed remote AS matches.

A session is a relationship, not a device fact. When both ends of a peering are in the
same run, converg checks both ends. This is where multi-vendor earns its place: a change
that looks correct on one vendor and dead on the other is exactly the failure converg
exists to catch.

For a neighbor that should be absent or disabled, the obligation is the reverse: the
configuration is gone, and no Established session to that peer exists.

## 8. Observation and timing

Reads are independent of the change. They happen after the automation, over a separate
read-only path, using the device's own connection by delegation. A module result, a
generated command list, or a fact cached during the change is not an observation.

Network state takes time to settle after a change. converg samples rather than checking
once. Defaults: wait five seconds, then read every five seconds until a deadline of one
hundred twenty seconds per device, requiring three consecutive healthy samples. Each read
has its own thirty second timeout.
The deadline is counted from seal for a device read at once. A device read later, behind
other devices, gets one hundred fifteen seconds of reading counted from its first read.
The whole observation has an overall horizon of one hundred fifty seconds per device,
counted from seal.

A definite mismatch and a timeout are different failures and must be reported differently.
A mismatch means the network settled on the wrong answer. A timeout means it never
settled. Running out of the overall horizon is neither: converg failed to obtain the
evidence, and says so.

## 9. Fail closed

These rules are the product. They are not optional and they are tested directly.

1. Every task run against a network host is classified. A task or field converg cannot
   verify is listed as unclaimed coverage with a named reason. It never counts toward a
   PASS, and the PASS states the scope it proved.
2. A failed automation task fails the run, including when `ignore_errors` hid it from
   Ansible's own summary.
3. A run whose configuration tasks only previewed in check mode cannot pass.
4. PASS requires that every obligation was observed and met. No obligation may be
   skipped, optional, or uncovered. A run with no obligations cannot pass.
5. Missing, duplicate, altered, or stale observations fail the run.
6. A secret never reaches the spool, the result, the evidence file, or a log.
7. converg's own internal failure is a failure, never a pass.

Failure codes, in the order the summary names them when several apply:
`INTEGRITY_FAILED`, `CAPTURE_MISSING`, `AUTOMATION_FAILED`, `CHECK_MODE_ONLY`,
`NO_VERIFIABLE_INTENT`, `INTENT_CONFLICT`, `PLATFORM_UNSUPPORTED`, `OBSERVATION_FAILED`,
`EVIDENCE_UNAVAILABLE`, `STATE_MISMATCH`, `CONVERGENCE_TIMEOUT`, `PRESERVATION_REFUTED`.

Runs before scoped PASS failed an unsupported task with `TASK_UNSUPPORTED`. That code is
retired: an unsupported task is now unclaimed coverage (rule 1), and a run that still
reports it fails as `INTEGRITY_FAILED`.

Integrity comes first because if converg cannot trust its own records, nothing it says
about the network means anything. Convergence timeout comes last among the intent codes
because it is the most specific answer, and it is only worth reporting once everything
above it is sound. `PRESERVATION_REFUTED` follows the intent codes because it concerns
sessions the change did not name. The evidence file keeps every code, not just the
leading one.

## 10. Result and evidence

`converg_result` is small and stable: schema version, run identity, status, a one line
summary, failure codes, counts of tasks and obligations and observations, affected
devices, vendors, and the evidence file name with its digest.

The evidence file holds the full record: captured tasks, compiled intent, obligations,
the observation plan, normalized observations, pack versions, the reconciliation, every
failure, and the runtime identity of ansible-core and the collections in play. It stores
normalized values and digests, not raw device output.

The writer creates the file exclusively, never overwrites, never follows a symlink, and
validates what it wrote. The digest detects alteration. It is not a signature and does
not prove who produced the file.

Publication uses two tasks. The deciding task returns success and publishes the result.
A second task fails the play when enforce mode and the status is not PASS. This ordering
exists because a failing task's published data is not reliably delivered.

### The evidence witness and the check after the run

While the run is in progress the controller holds a digest of every document converg
stored (section 14). Those digests disappear when the run ends. So converg publishes a
witness that a later check can compare with the files:

- `decide` returns `converg_evidence_head`, the head at decide. It covers the run, seal,
  plan and observation documents and the task stream as of seal. The role's report line
  prints it.
- `enforce` returns the final head in `converg_evidence_head`, with `converg_anchors`,
  `converg_task_checkpoint` and `converg_hardening`. Before it judges, it prints one line,
  on PASS, on FAIL, and when it refuses edited evidence. The format is fixed:

      converg evidence: run <run id> head <64 hex> evidence <file name> sha256 <64 hex> hardening=<state>

  `<state>` is `nondumpable` when the controller process was made non-dumpable, or
  `unavailable:<reason>` when it could not be, for example `unavailable:not-linux`.

The head is the SHA-256 of canonical JSON (sorted keys, no spaces) of the run id, the
digest of each document, and the task stream checkpoint: the record count in the seal and
the digest of those first records. Records after the seal are converg's own role tasks,
so the checkpoint stops at the seal. This is the recipe, in plain Python:

```python
import hashlib
import json
from pathlib import Path


def evidence_heads(run_dir, evidence_file):
    """Return the head at decide and the final head of one finished run."""
    def sha(data):
        return hashlib.sha256(data).hexdigest()

    run_dir = Path(run_dir)
    names = [name for name in ("run", "seal", "plan", "verdict")
             if (run_dir / f"{name}.json").exists()]
    names += sorted(path.stem for path in run_dir.glob("observations_*.json"))
    documents = {name: sha((run_dir / f"{name}.json").read_bytes()) for name in names}
    count = json.loads((run_dir / "seal.json").read_bytes())["record_count"]
    lines = (run_dir / "tasks.jsonl").read_bytes().splitlines(keepends=True)
    tasks = {"record_count": count, "sha256": sha(b"".join(lines[:count]))}

    def head(digests):
        payload = {"schema_version": "converg.v1", "run_id": run_dir.name,
                   "documents": digests, "tasks": tasks}
        return sha(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())

    at_decide = head({name: value for name, value in documents.items() if name != "verdict"})
    final = head({**documents, "evidence": sha(Path(evidence_file).read_bytes())})
    return at_decide, final
```

`converg.verify.check_evidence` runs the same recipe with converg's own code in one
command, and fails on a mismatch:

    ansible localhost -m converg.verify.check_evidence -a "run_dir=.converg/<run id> evidence=converg-artifacts/converg-<run id>.json line='<the evidence line>'"

The check is only as strong as the place the witness came from. A line or a head read
from a file the controller user can write proves nothing. Take it from a record another
system keeps: AAP job events, or stdout shipped to a log the user cannot edit. converg
publishes the witness; it does not keep that record and does not perform that comparison
on its own.

## 11. Runtime and layout

converg supports ansible-core 2.19, 2.20 and 2.21. The range is `requires_ansible` in
`meta/runtime.yml`, and CI tests every version in it. The recorded-behavior comparison
runs on ansible-core 2.20, which matches the AAP 2.7 stream. The supported range widens
only to versions actually tested.

The collection depends on the Python standard library and Ansible. No third party runtime
dependency is added without a measured need. The network platforms need no separately installed Python package.
The OpenShift API reader needs the optional packages in `requirements-openshift.txt`.
It imports the client only when observing a cluster host.

The repository root is the collection root:

    galaxy.yml, meta/runtime.yml, README.md, LICENSE
    plugins/callback/       capture
    plugins/action/         baseline, seal, observe, decide, enforce, check_evidence
    plugins/modules/        documentation shims for the actions
    plugins/plugin_utils/   spool, classify, intent, obligations, verdict, artifact,
                            categories, bindings, packs
    roles/run/              the final verification play
    roles/baseline/         the optional opening play
    extensions/molecule/    Molecule examples
    tests/unit/, tests/integration/, tests/kit/, tests/guard_proofs/
    lab/
    docs/

## 12. Design principles

- Config equality is not truth. Running state is truth. A device can match intent exactly
  while the session is down.
- Never let converg say PASS on something it did not observe. Being wrong on a pass
  destroys the product.
- Automation intent is a subset of real intent. converg speaks only about what the
  automation expressed. It never labels configuration it did not see as unintended.

## 13. Open items

- CLI and rendered template input forms, called line intake, are 0.2.0 work
  (section 5).
- Whether both ends of a peering must be in the same run, or whether one end plus declared
  far side is acceptable, is decided by what the live proof shows.

## 14. Threat model

converg is a verification tool, so what it defends against has to be stated plainly. A tool
that implies more protection than it has is worse than one that claims little, because the
whole product is a claim about trust.

**The operator is not an adversary.** converg assumes the person running the automation
wants a correct answer. Its defences exist to stop a wrong answer arriving by accident, by
misconfiguration, or by automation that quietly does something other than what it says.

**What converg does defend against:**

- A playbook that tries to declare its own success. The verdict is read from the private run
  spool, never from an Ansible variable, a registered result, `set_fact`, or `-e`. The
  enforce action accepts no argument that could carry a status.
- A stored verdict edited to claim outcomes the evidence does not support. A passing
  verdict is recomputed at the gate from the sealed plan and the stored device observations.
  The stored verdict must match that result before it can pass.
- A playbook that tries to weaken the rules it is judged by. The sampling policy lives on the
  sealed plan and is covered by the plan digest. The observe action accepts no arguments and
  reads the policy from the plan.
- A variable pointing converg at a different spool. The run token is created in the
  controller at playbook start, inherited by forked workers, and validated before use. An
  action plugin that finds no token fails closed.
- A task that edits a stored document without recomputing its digest. Readers recompute the
  digest over the stored bytes and refuse a mismatch.
- The plan selects which declared reads to run, and observe refuses any command the code does
  not declare, so a rewritten plan can send only converg's own read commands.
- A change that only previewed. A run whose configuration tasks ran in check mode cannot
  pass.
- A failure hidden from Ansible's own summary by `ignore_errors`.
- Secrets reaching the spool, the result, the evidence file, or a log. Argument values are
  recorded only for the specific leaf fields a vendor adapter claims, so leakage is a
  property of the design rather than a filter that has to catch every case. A category may
  declare a configuration read. Its declared schema admits only subject keys, names and flags,
  so configuration text never leaves the normaliser, is never stored, and never enters a digest.
  `observe` sends only the declared command, and the evidence validator refuses a read whose
  command differs from its declaration.
- A task, a script, or a person changing converg's stored evidence during the run. Every
  document converg writes (the sealed plan, each device's observations, the verdict, the task
  stream, and the evidence file) is anchored by the controller process at the moment it is
  written, and kept only in that process's memory. `observe`, `decide` and `enforce` compare
  what they read against those anchors and refuse a difference as `INTEGRITY_FAILED`. This
  includes edits to device values, to read timing, to the order of rounds, to the plan with a
  recomputed digest, and to the task stream before seal. The controller process is made
  non-dumpable, so a process running as the same user cannot attach to it or read its memory.
  converg checks that the flag took effect and prints the result on the evidence line
  (`hardening=nondumpable`).

**What converg does not defend against, and cannot:**

- Code that runs inside Ansible's own processes: a custom action, connection, strategy or
  callback plugin, or modified converg or ansible-core code. Such code can forge a task result
  or play the part of the device. This is the same boundary as editing converg's code, and it
  is inherent, not a gap that better checks would close.
- A forged transport or a device that lies. converg reads the device over the operator's
  transport and cannot authenticate a CLI answer.
- Root, or any process with `CAP_SYS_PTRACE`, on the controller.
- A same-user process reading the controller's memory where the controller could not be made
  non-dumpable. On a controller that is not Linux, or where `prctl` fails, converg still runs
  and the evidence line says `hardening=unavailable:<reason>`. There, a process of the same
  user may be able to read or change the anchors, subject to the host's own ptrace policy.
- Changes made after the run ends. The anchors exist only while the controller runs. converg
  publishes the evidence head and the evidence-file digest into the job output and result
  fields (section 10), so a record kept elsewhere (AAP job events, a shipped log) can be
  compared with the spool later, in one command with `converg.verify.check_evidence`. converg
  does not keep that record, and the check is only as strong as the record it is given.
- A run where converg never executed. If a tag filter, a host limit, or a playbook that ends
  early prevents the verification play from running, the job exits zero and converg is simply
  absent. converg reports the condition when it can see it and writes a marker, but it cannot
  change an exit code that Ansible has already decided. A pipeline that needs this guarantee
  must require a verdict to exist as a separate step.
- Anything about the network that the automation did not express. converg speaks only about
  intent it captured. It never labels configuration it did not see as unintended.

**The honest summary.** converg raises the cost of an accidental wrong answer to near zero,
refuses evidence that was changed after it recorded it, and does nothing to stop a determined
operator who controls the host or the transport. It should never be described as more.
