# Intent contract

The category registry is keyed by subject category. Module spellings only extract
assertions. Composition groups them by category and `(device, cell, key)`.
BGP uses `(vrf, afi, safi)` as its cell and the peer address as its key.

The engine owns scalar, set, map and sequence composition, default fill, role
ceilings, typed row evaluation, population subtraction and preservation decisions. BGP declares
its fields, domains, read cells, subject key domain, claim kinds, preservation health state and
witness, and obligation rows.

Each claim kind names every read it needs, on any platform. The plan seals, for each
obligation, every named read that the platform declares for the obligation's cell, in the
kind's order, and a round is decoded only when every sealed read has it. When no named read
exists for the cell, sealing records an integrity problem. A read another category declares
is consumed: its unreadable parts go to the decoder, which marks them on its own records. A
read the category's own binding declares is owned: the engine attaches its parts by key.
A kind name starts with its category name, and every read a kind names is declared by some
binding or is a shared `platform.` read; both are checked when the registries load.

A fact field may declare its values; the field's domain is then derived from them, so the
vocabulary has one source. A field that no declared read carries yet may name the read that
will supply it, and a missing value then says so.
The existing AS conflict guard is an admission restriction. It refuses a
transcript that changes an AS identity parameter instead of guessing its result.

The shared state table admits merged and replaced for every attribute kind.
overridden and deleted are recorded with their polarities but not admitted; they
need unnamed-subject and absence execution first. Each adapter declares the states
it supports and a reason for each state it does not support yet. Classification
reads the task's own adapter, so one category's support never widens another's.

A deleting expression may carry the context its category declares: values that say what
was deleted, such as a deleted object's uid and selectors. Context is never a claim that a
value is configured, and any other value on a deletion is refused. Composition keeps the
deletion's own context and nothing an earlier task configured for the subject. What earlier
tasks in the run gave the subject is kept beside the deletion as a history, so a claim about
what the deleted subject selected covers every selector it held during the run. A Kubernetes
task with `state: absent` is a deletion: absence still needs a read that enumerates the cell.

Under replaced, a set, map or sequence takes the expressed value instead of
composing onto an earlier one, and a scalar keeps the last expressed value. An
attribute the replaced expression does not name is reset: an earlier expression
no longer holds for it. A platform default fills it as a default row. An attribute
with no default for that platform is unclaimed coverage with reason
`no_platform_default`. A merged expression after a replaced one composes onto the
replaced value.

BGP supports merged only. Under replaced the whole router bgp block is replaced,
so unnamed neighbors are removed. Proving their absence needs the configuration
read, and the classification text says so. An absence
claim cannot pass from a missing summary row. A missing row cannot distinguish
an absent neighbor from a configured neighbor outside the active read cell.

BGP IPv4 activation is an obligation only when an admitted expression asserts
it. Platform defaults do not supply activation claims. `S-ios-ipv4-default` and
`S-eos-ipv4-scope` remain admissibility preconditions for the summary read.
Neither is a fresh device read. A missing row still refutes neighbor and session
obligations. It cannot remove an obligation from the sealed scope.

## Evidence roles

| BGP fact | Role | What it can license |
|---|---|---|
| subject key | key | Identity only |
| local AS | config-echo | Configuration at the read |
| remote AS | config-echo | Configuration at the read, not far-end AS identity |
| neighbor occurrence | config-echo | Presence in the read cell at the read |
| state | state | State at sampled reads |
| age | witness | A state interval with certified semantics and clock bounds |
| prefixes | counter | No admitted intent claim |

A config echo does not gain an interval from a nearby timer. Each session group
contains a point remote-AS row and a temporal state row. The group's legacy
`interval` label refers to the state row. Administrative shutdown remains
sampled evidence. An Established timer cannot prove administrative shutdown.
A Conditional expectation
selects the first alternative whose condition holds on a sibling field of the
same record. It does not license a claim about another device.

## Typed expectations and row outcomes

Rows seal Equals, OneOf, OrderedEquals, OrderedSubsequence or Conditional with a
kind tag. Equals and OneOf distinguish bool from int. Ordered predicates preserve
order and repeated items. Under merged, map composition keeps unexpressed keys and
replaces expressed keys; sequence composition appends expressed items in order.

OrderedSubsequence compares mapping items key by key with the same type rule.
With `partial`, an item matches a device entry that carries every key of the item
with an equal value and may carry more. A `seq` key is compared whenever an item
carries it. A proven subsequence names, for each expressed entry, the device
entries the transcript did not express that come before it, and with `partial`
the extra keys of each matched entry. A refutation where only `seq` differs says
the entries were resequenced.

A row returns PROVEN, REFUTED or UNKNOWN. Refutation names `value_differs` or
`subject_missing`. UNKNOWN names `condition_unmet`, `field_missing` or `field_unreadable`; it becomes
`EVIDENCE_UNAVAILABLE` inside the sealed scope. These reasons are distinct from
classification and preservation availability reasons. Preservation retains its own
UNKNOWN handling.

A missing subject uses the row's `missing_code`, defaulting to `STATE_MISMATCH`.
That default requires an enumerating read. A non-enumerating read cannot refute
presence from absence and produces `INTEGRITY_FAILED` at this backstop. Missing
optional fields on a present subject remain UNKNOWN. Both BGP summary reads enumerate.

A proven Conditional names its zero-based alternative index, condition and
expectation in the finding detail. Public `proof_details` carries these details
when present. The enforcement replay recomputes the same projection.

Counters can license point claims. A positive counter delta can refute stability
only when its FactField declares `refutes_stability=True` and witness bounds show
one incarnation across the samples. The default is False, so ordinary BGP prefix
learning does not refute session stability. An unchanged counter never grants a licence.

## Named assumptions for admission

These names are local catalogue assumptions. They do not amend the paper.

* `S-reader-local-as`: The summary local-AS field echoes the local configured AS
  for the read cell. A different returned AS refutes the configured expectation.
* `S-reader-remote-as`: A summary row's AS field echoes the locally configured
  remote AS. It does not attest to the remote device's configuration.
* `S-cell-membership`: A neighbor row in this summary establishes configured
  neighbor membership and activation in this read cell. A missing row refutes
  positive membership. It cannot prove configuration absence.
* `S-reader-state`: A numeric IOS State/PfxRcd field or EOS Established peerState
  establishes the normalized healthy state. The Idle fixtures refute it.
* `S-ios-ipv4-default`: The IOS summary read assumes `bgp default ipv4-unicast`
  is enabled in this scope. This precondition does not assert activation intent.
* `S-eos-ipv4-scope`: The EOS summary witnesses neighbors in the IPv4 unicast
  scope. This precondition does not assert activation intent.

Intervals also retain S-reader, S-timer, S-reset, S-grain, S-clock, S-one-session,
S-cell, S-snapshot, and S-transcript from the existing witness documentation.
The committed fixtures do not establish reset behavior for every version.
The negative AS fixtures are real summary captures evaluated against a
contradictory AS expectation. They are not captures of a newly misconfigured lab.

IOS carries certified Established durations. EOS BGP carries a device epoch
anchored to the shared device clock read. Certified anchored ages can license
interval intent and preservation claims within the declared nine-day range.
See [age witness evidence](age-witness.md) for the clock and drift assumptions.

## Print the catalogue

Run offline from the repository root:

```sh
PYTHONPATH=.collections .venv-dev/bin/python -m ansible_collections.converg.verify.plugins.plugin_utils.catalogue
```

The printed ceiling is derived from field roles and the platform declaration.
Admission also requires a named entailment assumption, a refuting reader fixture,
and a human command and field. Tests exercise those fixtures through each pack.
A second table lists each claim kind per platform: the reads it needs, the evidence
ceiling it can reach there, and what the verdict names as missing when it was never
observed. A point kind is read once. A temporal kind reaches an interval only when it
declares a witness, that witness is the category's preservation witness, and every read
the kind names on that platform is certified and carries it; otherwise it is sampled
points. Derivation refuses rows that disagree with the declared witness. An admission is
never printed above the lowest temporal kind on its platform: IOS `enabled` reads "points
to interval by claim kind", because administrative shutdown is sampled points and only an
Established session has a certified age. A third table lists each action's supported
states and, for every other state, why it is refused.
