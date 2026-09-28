# Intent contract

The category registry is keyed by subject category. Module spellings only extract
assertions. Composition groups them by category and `(device, cell, key)`.
BGP uses `(vrf, afi, safi)` as its cell and the peer address as its key.

The engine owns scalar, set, map and sequence composition, default fill, role
ceilings, typed row evaluation, population subtraction and preservation decisions. BGP declares
its fields, domains, read cells, health state, witness, and obligation rows.
The existing AS conflict guard is an admission restriction. It refuses a
transcript that changes an AS identity parameter instead of guessing its result.

Only merged expressions execute. The shared table records the polarities for
replaced, overridden, and deleted. None of those states is admitted. An absence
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
The unused relational field role has been removed. A Conditional expectation
selects the first alternative whose condition holds on a sibling field of the
same record. It does not license a claim about another device.

## Typed expectations and row outcomes

Rows seal Equals, OneOf, OrderedEquals, OrderedSubsequence or Conditional with a
kind tag. Equals and OneOf distinguish bool from int. Ordered predicates preserve
order and repeated items. Map composition keeps unexpressed keys and replaces
expressed keys; sequence composition appends expressed items in order.

A row returns PROVEN, REFUTED or UNKNOWN. Refutation names `value_differs` or
`subject_missing`. UNKNOWN names `condition_unmet` or `field_missing`; it becomes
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

IOS is witness-carrying for the certified Established duration format. EOS is
point-only because the available read has no certified clock basis. Without a
baseline, EOS preservation stays open with `uncertified_clock_basis`.

## Print the catalogue

Run offline from the repository root:

```sh
PYTHONPATH=.collections .venv-dev/bin/python -m ansible_collections.converg.verify.plugins.plugin_utils.catalogue
```

The printed ceiling is derived from field roles and the platform declaration.
Admission also requires a named entailment assumption, a refuting reader fixture,
and a human command and field. Tests exercise those fixtures through each pack.
