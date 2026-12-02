# Glossary

converg uses a few words in a precise sense. This page defines them in plain terms.

**Adapter.** The code that understands one Ansible module, such as
`cisco.ios.ios_bgp_global`. It reads the task's arguments and turns them into
assertions about subjects, for example "neighbor 10.100.0.2 has remote AS 65002".
It also lists which argument paths converg may store and which resource states it
supports.

**Assertion.** One value a task expressed for one attribute of one subject. Assertions
from all tasks in a run are combined into intent.

**Binding.** The declaration that joins one category to one platform. It names the
device commands converg runs, how their output is parsed, which captures certify
each parser, and which attributes may be claimed on that platform.

**Capture.** Real output of one command on one device and software version, kept as a
test fixture under `tests/unit/fixtures/`. A parser is trusted only when captures back
it. See [extending converg](contributors/extending.md).

**Catalogue.** The list of what converg supports, printed from the categories,
bindings and adapters: each claimed field with its evidence ceiling, each claim kind
with the reads it needs, and each module with its supported states. The
[supported modules page](user/supported-modules.md) is generated from it.

**Category.** The vendor-neutral model of one kind of subject, such as a BGP neighbor
or an ACL attachment. It defines what intent may state about the subject, what a
device read returns, which obligations a change implies, and how each one is
checked.

**Claim kind.** One kind of obligation a category derives, such as
`ospf.adjacency.full`, with the device reads it needs.

**Evidence ceiling.** The strongest kind of evidence a claim can reach on a platform:
`point` (one read), `points` (several sampled reads), or `interval` (a certified
device timer shows the state held for a stated time).

**Evidence file.** The JSON record converg writes for each run: captured tasks,
intent, obligations, the observation plan, normalized observations, findings and the
verdict. It holds normalized values and digests, not raw device output.

**Evidence head.** A SHA-256 digest that covers the run's stored documents (run, seal,
plan, observations, verdict and evidence file) and the captured task stream. converg prints it on
the evidence line, so a later check with `converg.verify.check_evidence` can show that
the files were not changed after the run.

**Intent.** What the automation asked for, derived from the tasks that actually ran
and their arguments. You do not write it separately.

**Obligation.** One thing converg must prove on one device for the run to pass, such
as "the session to 10.100.0.2 is Established". Each obligation has one or more rows
that compare an expected value with what the device reports.

**Pack.** The declaration for one platform, such as IOS-XE or EOS: the network OS name
and aliases, the module that runs read-only commands, and reads every category shares.
A pack reads and normalizes; it never decides a verdict.

**Platform.** A network operating system as Ansible names it, such as
`cisco.ios.ios` or `arista.eos.eos`.

**Preservation.** The check that a change did not break something it did not name.
After the change, converg reads the other sessions or subjects in the same scope and
reports each one with one outcome:

- preserved: healthy across the whole change window, shown by a certified witness;
- re-established: not healthy at some point inside the window, and healthy at the
  final read;
- healthy at the final read: healthy when read, without a witness for the whole
  window, so health across the window is not claimed;
- healthy at both ends: healthy at the baseline and at the final read, with
  continuity between them not claimed (needs the baseline role);
- kept: configuration equal at the baseline and at the final read (needs the
  baseline role);
- unknown: the evidence could not decide;
- refuted: the evidence shows the subject is not healthy, or is gone. A refuted
  finding fails the run.

**Scope.** The part of the network a verdict speaks about. A PASS proves only its
stated scope, and the summary line prints the scope next to the verdict.

**Seal.** The step that closes the capture. The `seal` action reads the captured
tasks, derives intent and obligations, and stores one observation plan that cannot
change afterwards. A baseline taken after the first change is refused at seal.

**Spool.** The private, append-only file in which the capture callback records each
task while the playbook runs. The seal step reads it.

**Unclaimed leaf.** A field in a task's arguments that converg did not turn into a
claim, for example a field it has no certified read for. It is listed in the scope
with a reason, such as `no_admission_for_leaf`, and a PASS never covers it. An
**unclaimed task** is a whole task converg made no claim from, for example a task
whose module has no adapter.

**Witness.** A device value that proves for how long a state has held, such as the
time a BGP session has been Established. A witness can license an interval claim
only when captures certify how the platform renders and resets it.
