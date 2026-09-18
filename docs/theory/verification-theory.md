# A theory of after-the-fact verification for network automation

Working paper. Status: consolidation of three design rounds. Every normative claim is
labelled VERIFIED (text fetched and quoted), CITED (asserted by a reviewer, not personally
checked), or ASSUMED (a property we intend to establish by fixture or experiment).

## 1. The problem

An automation run mutates a network and reports success. Whether the network reached the
state the automation asked for is unknown. Whether the run broke something it was not trying
to touch is also unknown, and that second question is the one that pages people at night.

Existing approaches each cover one half. Configuration compliance compares intended
configuration against actual configuration and learns nothing about whether it works.
Telemetry knows the network's state and nothing about what was intended. Pre-change
simulation never checks afterwards. Hand-written post-change tests are authored by the same
person who wrote the change, encoding the same misunderstanding, and do not scale.
Intent-based controllers close the loop only inside a fabric you have adopted whole.

The gap: trustworthy after-the-fact proof that whatever intent the automation happened to
express became reality, with nobody writing a test, and without adopting a controller.

## 2. Frame

Let `F` be a finite set of scoped facts. A scope carries every discriminator the device uses
to disambiguate the fact (for BGP: device, vrf, afi, safi, peer, attribute).

A **world** is a trajectory `w : F × Time -> V`. Worlds are trajectories rather than points
because every claim about "after the change" is a claim about an interval.

**Evidence** `E` is a set of observations. Each observation constrains one fact over one
interval.

    [E]_Sigma  =  { w in W_Sigma : w is consistent with every observation in E }

`Sigma` is the **assumption set**: the reader is certified for this platform and version, the
device timer carries the semantics we believe, clock skew is bounded by `beta`. `W_Sigma` is
the set of worlds in which `Sigma` holds.

A **claim** `c` is a subset of `W`.

### Axiom (soundness under partial observation)

    PROVEN(c,E)   iff  [E]_Sigma != {}  and  [E]_Sigma subset-of c
    REFUTED(c,E)  iff  [E]_Sigma != {}  and  [E]_Sigma intersect c = {}
    INCONSISTENT  iff  [E]_Sigma = {}
    UNKNOWN       otherwise

The `[E] != {}` conjunct is not decoration. Without it the judgment is ex falso quodlibet: an
inconsistent evidence set is a subset of every claim and would license PASS for everything
simultaneously. Inconsistency is a distinct outcome and maps to `INTEGRITY_FAILED`.

converg must be **sound** and need not be **complete**. It may answer UNKNOWN when a claim is
in fact true. It may never answer PROVEN when a claim is in fact false. This asymmetry is the
formal content of "a false PASS destroys the product, a false FAIL is survivable", and almost
everything below is a consequence of it.

### Consequences (not design choices)

1. **Three-valued judgment is forced** by partiality of observation.
2. **Policy acts only on the UNKNOWN set.** A policy that could move a claim between buckets
   would violate soundness. Policy may decide whether UNKNOWN blocks a gate. It may never
   decide that UNKNOWN is PROVEN, and it may never tolerate by count or percentage, only by
   named reason.
3. **Reader totality is required.** A reader that cannot return "unknown" asserts `[E]`
   smaller than it is, and is unsound by construction. An unparsed row must never silently
   become an absent row.
4. **Certification requires negative fixtures.** A reader certified only against healthy
   output may map every state to healthy and certify clean. Certification requires a healthy
   fixture, an unhealthy fixture, and a foreign fixture from another platform that the reader
   must refuse.
5. **The word PASS is reserved** for all claims proven. A gate opened by policy over unknown
   claims reports a different status, carrying the policy identity and the unknown list.

## 3. What is ours

Three moves distinguish this from prior work.

**(i) Claims are derived, not declared.** `C = Phi(T)` where `T` is the execution transcript.
Every assurance product in existence requires a separately maintained desired-state model.
This is the second source of truth that such projects die of. We take the specification from
what actually ran.

**(ii) The protocol standard is the map from observed syntax to epistemic content.** Everyone
else treats device output as strings to match. A field's meaning as evidence is given by the
protocol specification, and that is a principled, repeatable derivation rather than
per-vendor guesswork.

**(iii) Preservation is a first-class claim.** Not "did the change work" but "did the change
leave alone what it was not trying to touch".

The honest summary of the boundary is this: finite entailment belongs to SAT and SMT,
sound precision loss to abstract interpretation, interval claims to runtime verification, and
concurrent composition to happens-before. Those mechanisms exist. converg's distinctive
obligation is to justify the translation from an incomplete execution transcript and real
device observations into their premises.

## 4. Grounding

VERIFIED, fetched and quoted from the source documents:

- RFC 4271 is Draft Standard, updated by 4724, 6286, 6608, 6793, 7606, 7607, 7705, 8212,
  8654, 9072, 9687, 9774.
- RFC 4271 section 6.5: "If a system does not receive successive KEEPALIVE, UPDATE, and/or
  NOTIFICATION messages within the period specified in the Hold Time field of the OPEN
  message, then the NOTIFICATION message with the Hold Timer Expired Error Code is sent and
  the BGP connection is closed."
- RFC 4271 section 6.2: "If the Autonomous System field of the OPEN message is unacceptable,
  then the Error Subcode MUST be set to Bad Peer AS."
- RFC 4271 section 8.1.1: "IdleHoldTime specifies the length of time the BGP peer is held in
  the Idle state prior to allowing the next automatic restart." No lower bound on
  IdleHoldTime is specified.
- RFC 4273 (BGP4-MIB): `bgpPeerState` enumerates idle(1), connect(2), active(3), opensent(4),
  openconfirm(5), established(6). `bgpPeerFsmEstablishedTime` "indicates how long (in seconds)
  this peer has been in the established state or how long since this peer was last in the
  established state. It is set to zero when a new peer is configured or when the router is
  booted." `bgpPeerFsmEstablishedTransitions` is "the total number of times the BGP FSM
  transitioned into the established state for this peer."
- RFC 8212: "Routes contained in an Adj-RIB-In associated with an EBGP peer SHALL NOT be
  considered eligible in the Decision Process if no explicit Import Policy has been applied."
  and the symmetric requirement for Adj-RIB-Out and Export Policy.
- RFC 4724: a restarting speaker "MUST retain, if possible, the forwarding state for the BGP
  routes in the Loc-RIB and MUST mark them as stale" and "MUST NOT differentiate between
  stale and other information during forwarding."

CITED, not personally verified: RFC 4271 section 4.2 (OPEN message fields), RFC 6286 (AS-wide
unique BGP Identifier), RFC 4760 (AFI/SAFI capability exchange), RFC 2385 (TCP MD5),
RFC 5925 (TCP-AO).

## 5. The witness lemma

A rendered device field is not evidence by itself. It becomes evidence only under a
condition, and the condition is the protocol state.

**Lemma (conditioning).** For the two fields we rely on, the observation is ambiguous
unconditioned and becomes a witness when conditioned on `state = Established`.

*Established-time.* RFC 4273 gives the timer an explicit disjunction: time in Established, or
time since last in Established. Unconditioned, the map from the value to an interval is not a
function. Our own lab capture contains the trap. A session blocked out of band read
`00:04:33 Active`, which is time since last Established, not uptime.

*Remote AS.* We believed the AS in the near-end summary was the far end's testimony, carried
in its OPEN message. Our own idle fixture falsifies that:

    10.100.0.2      4        65002       0       0        1    0    0 never    Idle

`never` means the session has never been Established, so `65002` cannot have arrived in an
OPEN. It is the locally configured `remote-as` echoed back. Conditioned on `Established`, RFC
4271 section 6.2 forces the received AS to match the configured one or the session is refused
with Bad Peer AS, so under that condition the field does witness the far end.

Both free-evidence ideas were unsound unconditioned and sound under the same condition. We
take this as the general rule: **the FSM state is what converts a rendered field into
epistemic content.**

## 6. Theorems

### Theorem 1 (no non-trivial blast radius within a device)

Under RFC 4271, the smallest sound blast radius derivable from a transcript contains every
BGP session fact on every touched device.

*Proof.* Section 6.5 (VERIFIED) makes hold-timer expiry close the connection. Section 8 places
no constraint on how an implementation schedules hold-timer processing relative to
configuration work. So for any touched device `d` and any session `f` on `d` not named by the
transcript, there exists a world consistent with the transcript in which processing the change
delays keepalive handling past the negotiated hold time and `f` closes. That world lies in
`[E]` for any evidence collected before the read, so `f` must lie in the blast radius. `f` was
arbitrary. []

*Consequence, and it is good news.* The sound answer is also the free one. The address-family
summary we already issue returns every neighbor on the device, so device-level preservation
costs zero additional acquisitions.

### Theorem 2 (no bounded blast radius across devices)

The smallest sound cross-device blast radius is the routing domain.

*Proof sketch.* A session drop withdraws routes. Withdrawals propagate hop by hop with no
bound given in the standard. A withdrawal at a remote speaker can change its best path, its
advertisements, and through policy whether a downstream session remains up. No cut at finite
distance is sound. []

*Consequence.* A declared blast radius can only shrink the derived one, and shrinking is
unsound by Theorem 1. **Blast radius is therefore never a customer-declared knob.** What a
customer may declare is which fact families converg reads. The ledger records the families
left unread and states that cross-device effects are open.

### Theorem 3 (age witness)

Let `f` have state `s(t)` and a device-maintained timer `A(t) = t - t_k`, where `t_k` is the
most recent instant at which `kappa(s)` changed, for a partition `kappa` of the state space.
Observing `(s, A)` at device-local time `T` licenses exactly

    for all t in [T - A, T] :  kappa(s(t)) = kappa(s)

and licenses nothing before `T - A` and nothing after `T`.

*Proof.* By the timer semantics `kappa(s)` has not changed on the interval; any world in which
it changed there would show a smaller `A`. Worlds differing outside the interval are
consistent with the observation. []

For RFC 4273's established-time, `kappa` has two classes: `{established}` and its complement.

**Failure modes, with direction.**

1. *Reset on reconfiguration or boot.* The timer restarts, so `A` under-reports the true
   duration and the licensed interval is a sub-interval of the truth. **Sound.** Useful
   corollary: `A >= Delta` excludes in-window reconfiguration of that peer, including
   reconfiguration converg never captured.
2. *Clock basis.* IOS renders a duration, so `A` is direct. EOS returns `upDownTime` as an
   epoch, so `A` requires the device's own current time. Computing it from the controller
   clock imports skew. Sound treatment: read the device clock in the same session, or require
   `A >= Delta + beta`.
3. *Granularity.* IOS renders `hh:mm:ss` under a day and coarser forms above. Truncation is
   conservative; rounding up is not. Per-platform certified property with a fixture at each
   format boundary.
4. *Wrap.* Gauge32 seconds is not reachable; CLI renderings coarsen rather than wrap.
5. *Vendor divergence.* **The MIB is normative for the SNMP object only. A CLI column has no
   normative semantics.** Whether a platform's rendering follows the disjunction is a
   per-platform, per-version fact established by fixtures. It belongs in `Sigma`, not in the
   standard.
6. *Sentinel.* "never" leaves `A` undefined; the observation licenses only `s` at `T`.

### Theorem 4 (sampling cannot prove an interval)

No finite set of point observations proves an interval property of a system whose transitions
are not bounded below by the standard.

*Proof.* RFC 4271 section 8.1.1 (VERIFIED) defines IdleHoldTime as the time a peer is held in
Idle before the next automatic restart, and specifies no lower bound for it. Therefore the
interval between leaving Established and returning is not bounded below by the standard, and a
complete Established -> Idle -> Established cycle can complete strictly inside any fixed
sampling gap. Any finite sample set is consistent with both a world containing such a cycle
and a world without one. []

**This is the result that changes what we build.** Three samples at five seconds license three
points. The device's own timer licenses the interval. Our current sampling policy is formally
unable to prove the property it was designed to prove, and the better evidence is already
present in the reads we issue and currently discard.

### Theorem 5 (single-read preservation)

Let `t_0` be the start of the first captured mutating task, `T` the read, `Delta = T - t_0`.
For a fact `f` present at `T` with an age witness:

    Established,      A >= Delta   =>  PRESERVED, and additionally no flap in the window
    Established,      A <  Delta   =>  UNKNOWN (entered Established mid-window; may have bounced)
    not Established,  A >= Delta   =>  PRESERVED vacuously (already down before the change)
    not Established,  A <  Delta   =>  REFUTED (was Established after t_0, is down now)

No baseline read is required for facts present at `T`.

**The hole.** The universal quantifier ranges over facts present at the read. A session
deleted out of band during the run is invisible to any after-read and to any age witness.
The minimal closing evidence is a baseline of the **neighbor key set only**, no values, which
is secret-free and cheap. Two independent readings reached this, one from theory and one
from `planning.py`.

**Degradation is safe.** A device rebooting mid-run zeroes its counters, pushing every fact to
`A < Delta` and therefore to UNKNOWN. It cannot produce a false PRESERVED.

### Theorem 6 (identity impossibility)

No evidence derived from BGP messages distinguishes two speakers that send identical OPEN
messages from the same address.

*Proof.* The protocol carries no authenticated identity. Two such speakers produce identical
observations at every vantage. []

*Consequence.* This is a permanent ledger line: "an impostor with identical address, AS, and
identifier is not excluded." Reading a configured TCP-AO (RFC 5925) or MD5 (RFC 2385) session
key upgrades the exclusion set, because an impostor without the key cannot complete the
handshake. That is the one honest use of configuration evidence in the positive case.

## 7. Composition

For a relational claim, neither end's local view need suffice while the pair does.

`[E_A] intersect [E_B] subset-of c` requires linking premises `L` in `Sigma` that identify the
fact across the two vantages. Without `L`, two locally consistent views of two *different*
sessions compose into a false PROVEN.

For BGP the premises are:

- **Reciprocity.** Section 6.2 (VERIFIED) forces an Established session's configured remote AS
  at each end to equal the AS carried in the peer's OPEN.
- **Identity.** The BGP Identifier witnessed at each end, under the premise that no other
  speaker in scope sends the same (AS, Identifier) from the same address. Irreducible by
  Theorem 6.
- **Time.** The claim interval must lie inside both licensed intervals after skew widening.

**A free field test.** One session has exactly one establishment instant, so
`|(T_A - A_A) - (T_B - A_B)|` must fall within granularity plus `2*beta`. A larger gap either
refutes "same session" or exposes a reset one side saw. It tests the age-witness certification
of both readers, in the field, on every run.

## 8. The ledger

A failure-mode taxonomy for `c` is a finite family covering `W \ c`. The excluded set is those
members disjoint from `[E]_Sigma`.

`[E]_Sigma subset-of c` holds iff every member is excluded. The ledger has **three** parts:
modes excluded, modes open, and `Sigma`. The excluded list is sound. The open list is complete
only relative to the taxonomy; modes nobody named are not in it, and no theorem inside the
frame enumerates them. Failures of `Sigma` itself are model error, not modes.

The ledger is monotone in evidence and antitone in assumptions, so it forms a lattice and
upgrades (a baseline read, a session-key config fact) are lattice moves with predictable
effect.

## 9. Representation

Represent `[E]_Sigma` as a map from facts to finite lists of (interval, value-set)
constraints, with unmentioned facts and uncovered sub-intervals unconstrained. Value sets are
finite enumerations (FSM states) or integer intervals (AS numbers).

Claims are finite conjunctions of (fact, interval, predicate).

- `subset-of c` iff for every conjunct the evidence covers the interval with value sets
  contained in the predicate. Interval cover plus finite set containment: linear after
  sorting.
- REFUTED iff some conjunct has an overlapping evidence constraint whose value set is disjoint
  from the predicate.
- INCONSISTENT iff some fact has an empty value set on some sub-interval.
- The ledger is the residual: the list of (fact, uncovered sub-interval, predicate) pieces.

Sound abstraction is permitted: if `[E] subset-of E_hat subset-of c` then `[E] subset-of c`.
Lost correlations produce UNKNOWN and can never produce a false PROVEN. A solver cannot repair
an unsound reader.

## 10. Limits we state rather than hide

**Causality is not claimed.** "Did not cause harm" is strictly stronger than "no harm
observed". Causal non-interference compares the history with the change against the history
without it, and one observed history cannot identify the counterfactual. An unrelated failure
can land during a harmless change; a harmful change can be masked by a simultaneous repair.
converg claims bounded observed preservation and never causal attribution.

**Quantifier order.** `for all d, exists t : Healthy(d,t)` does not imply
`exists t, for all d : Healthy(d,t)`. A per-device loop proves the first. A network-wide
conjunction needs overlapping validity intervals.

**No future stability.** Two histories can agree through the final read and differ one second
later. Every verdict carries an observation horizon. A timeout proves failure to obtain
evidence within budget, not that convergence never occurred.

**Planning is adaptive, not a static optimum.** `min cost(E) subject to [E] subset-of c`
describes a certificate after the evidence exists. Before reading, outcomes are unknown, and
if `c` is false no sound planner can guarantee a certificate. The real problem is an adaptive
policy: choose the next read from the remaining counterexamples and stop under a budget. Even
the finite static version contains weighted set cover and is NP-hard, though trivial at these
sizes.

## 11. Defects this theory found in shipped code

All of the following are in code that passed a five scenario live proof against real hardware.

1. **Ex falso in the verdict.** Contradictory evidence currently licenses every claim.
   Requires the `[E] != {}` conjunct and an inconsistency outcome.
2. **Composition assumes callback order is device order.** Sequence numbers increment when a
   result is received. Two hosts delegating overlapping writes to one router can produce
   callback order opposite to device order, and the installed free strategy permits hosts to
   advance independently. "Later task wins" is unsound under concurrent delegation.
3. **Seal does not establish completion.** Records are accepted after the seal, and handlers
   run at end of play. A claim about the captured prefix survives; a claim about the completed
   automation needs a completion barrier.
4. **Observations carry no timestamps**, so no interval claim is expressible at all.
5. **`remote_as` is used unconditioned**, though it is a witness only under Established.
6. **The sampling policy proves points, not stability** (Theorem 4), while the superior
   evidence is already fetched and discarded.
7. **The protected population would be selected from survivors** unless frozen before the
   change.
8. **`failed_when` provenance is lost.** Ansible overwrites the failed flag with the
   conditional result. We can say "Ansible classified this as successful" and cannot say "the
   operation did not fail."
9. **Retries and some loop error paths are not captured**, so a failed attempt followed by
   success may never appear in the transcript.
10. **Delegation overwrites the inventory host**, mis-scoping a controller task that reaches a
    device by another path.

## 12. Open, and what settles each

- Whether IOS and EOS CLI renderings follow the MIB disjunction, per version. **Fixtures.**
- Whether the EOS clock basis can be fixed by one extra in-session read. **One lab run.**
- Whether a code-free reader format can express block-structured output. **A spike on
  `show bgp neighbors`.**
- Whether the self-healed bounce can be separated from a legitimate bring-up without a
  baseline. **Open. Currently believed to require the transitions counter plus a baseline.**
- Whether preservation should default on or opt-in. **Design partners.**
