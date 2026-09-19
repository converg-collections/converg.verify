# A theory of after-the-fact verification for network automation

Working paper, revision 3.

Revision 1 contained three defective theorems, one unsupported premise presented as verified
standard text, one sentence that violated our own secret rule, and novelty claims that a
literature survey refuted.

Revision 3 changes two things on evidence rather than on argument. Rule 6 (what PASS means)
was implemented as written, produced a status that could never vary, and was replaced on
product grounds; the old rule and the reason it failed are both recorded. And Theorem 5's
table is restructured, because implementing it exposed that it was conflating two distinct
claims.

All corrections are noted where they matter rather than quietly applied.

Every normative claim is labelled VERIFIED (text fetched and quoted), CITED (asserted by a
reviewer or source, not personally checked), or ASSUMED (a property we intend to establish by
fixture or experiment).

## 1. The problem, and what is already solved

An automation run mutates a network and reports success. Whether the network reached the
state the automation asked for is unknown. Whether the run broke something it was not trying
to touch is also unknown, and that second question is the one that pages people at night.

**What is already solved, and by whom.** This matters more than the gap, because revision 1
overstated the gap.

- Post-change verification against live operational state is **not open ground**. EvidenceNet
  (arXiv 2609.10181, September 2026) collects post-change evidence from live routing networks
  with refusal on missing or stale evidence. Microsoft's RCDC (SIGCOMM 2019) has derived
  intent and checked it against live device state in Azure since 2013. Anteater (SIGCOMM 2011)
  read live forwarding tables.
- **Intent derived from something other than a human declaration is not new.** RCDC derives it
  from datacenter architecture. SAIN (RFC 9417) derives a monitoring scope from the
  configuration pushed to devices. The claim "every assurance product needs a separately
  maintained desired-state model" is false and must not be made.
- **Three-valued verdicts with an explicit unknown are old and common.** XCCDF has carried
  `unknown` and `notchecked` since 2005. Argo CD ships `SyncStatusCodeUnknown` and ranks it
  worst. Terraform's JSON check format defines pass, fail, error and unknown.
- **Preservation over a change scope is formalized and named.** Rela (SIGCOMM 2024) calls it
  relational network verification. A VMware patent uses "blast radius check" as a claim term.

**What is not solved.** Across roughly 35 products, 60 papers, two patent families and every
live IETF work item, no tool compiles verification claims from the execution transcript of a
general-purpose automation tool. That single property is the contribution. It means the
specification costs the operator nothing and its size scales with the size of the change
rather than the size of the network.

**The stronger argument is not novelty.** It is that the incumbent tools return success they
did not earn:

- `napalm validate` counts a getter the driver does not implement as compliant, by design and
  by documentation.
- Ansible's own `network.bgp` health-check filter initialises status to `successful`, so a
  parse failure that yields zero neighbours reads as a healthy device.
- Suzieq prints "Assert passed" on an empty dataframe, which is what an unpolled device
  produces (CITED, code reading, worth reproducing before public use).
- Nautobot Golden Config compares two files on disk and checks only that the backup exists,
  so a failed backup leaves yesterday's file grading as compliant.
- Ansible's documentation concedes that a check-mode module which "report[s] nothing and
  do[es] nothing" renders as a green, unchanged task.

Each is a green light nobody earned. That class of defect, not the verdict lattice, is what
this work fixes.

**One framing worth holding.** NETCONF confirmed commit (RFC 6241 section 8.4) and gNMI
Commit Confirmed both define a window, ten minutes by default, after which an unconfirmed
change reverts. Neither says anything about how to decide. converg is what runs before the
confirming commit.

## 2. Frame

Let `F` be a finite set of scoped facts. A scope carries every discriminator the device uses
to disambiguate the fact (for BGP: device, vrf, afi, safi, peer, attribute).

A **world** is a trajectory `w : F x Time -> V`. Worlds are trajectories rather than points
because every claim about "after the change" is a claim about an interval.

**Evidence** `E` is a set of observations, each constraining one fact over one interval.

    [E]_Sigma  =  { w in W_Sigma : w is consistent with every observation in E }

`Sigma` is the assumption set (section 3). `W_Sigma` is the set of worlds in which it holds.

A **claim** `c` is a subset of `W`.

### Axiom (soundness under partial observation)

Four outcomes, not three:

    PROVEN(c,E)   iff  [E]_Sigma is non-empty  and  [E]_Sigma is a subset of c
    REFUTED(c,E)  iff  [E]_Sigma is non-empty  and  [E]_Sigma intersect c is empty
    INCONSISTENT  iff  [E]_Sigma is empty
    UNKNOWN       otherwise

The non-emptiness conjunct is load bearing. Without it the judgment is ex falso quodlibet: an
inconsistent evidence set is a subset of every claim and would license PASS for everything at
once. Inconsistency is a distinct outcome and maps to `INTEGRITY_FAILED`.

converg must be **sound** and need not be **complete**. Aceto, Achilleos, Francalanza,
Ingolfsdottir and Lehtinen (SEFM 2019) prove that a monitor both sound and complete for a
property implies that property is trivial. Partial completeness is a theorem, not an apology.

### Consequences of the axiom

1. **Three of the four outcomes are forced** by partiality of observation. An observation
   function that is not total cannot yield a two-valued judgment soundly.
2. **Policy cannot move a claim between outcomes.** A policy that converted UNKNOWN to PROVEN
   would violate soundness directly.

### Design rules, which are NOT consequences of the axiom

Revision 1 presented these as consequences. They are not; soundness does not forbid them.
They are rules with a rationale, and labelling them correctly matters because a reader who
catches policy smuggled in as theorem will discard the rest.

3. **Reader totality.** A reader that cannot return unknown asserts `[E]` smaller than it is.
   Rationale: this is a known failure class, evidenced by `napalm validate` and Ansible's BGP
   health filter above.
4. **Certification requires negative fixtures.** A reader certified only against healthy
   output may map every state to healthy and certify clean. Rationale: the failure is silent.
5. **No tolerance by count or percentage.** Policy may decide whether UNKNOWN blocks a gate,
   and must name the tolerated set by reason. Rationale: a count-based budget is a Goodhart
   path toward an unearned pass.
6. **PASS is scoped.** PASS means every claim in the STATED SCOPE is proven, and the scope
   is printed beside it. Revision 2 of this paper said instead that PASS is reserved for all
   claims proven, and that a gate opened over unknown claims must use a different status
   word. That rule was implemented and then rejected on product grounds, and the reason is
   worth recording because the logic was sound and the consequence was not.

   Preservation always carries open coverage (deletions, unread cells, untouched devices are
   permanently open by Theorems 1 and 2). So under the old rule PASS became unreachable and
   every healthy run reported the same alternative status forever. A status that never varies
   carries no information, and a reader stops reading it. The honesty budget was spent
   without buying anything.

   Under the scoped rule the scope line is what carries the information, and it grows as
   coverage grows. The word PASS stays meaningful because the sentence beside it changes.

7. **Scope exclusions are justified by evidence availability, never by outcome.** This is the
   invariant that makes rule 6 safe. A fact may leave the proven scope only for a reason
   about what could be observed: no certified age witness, an uncertified clock basis, a cell
   that was not read, a device that was not touched, a fact not present at the read. A fact
   may never leave the scope because of how it turned out. Exclusion reasons are drawn from a
   closed enumeration and validated; a refuted finding can never be excluded.

   Without this, scope degenerates into "the things that passed" and PASS means nothing. It
   is enforced in code rather than by convention, with a test that breaks the guard.

### An open recommendation: a fourth evidence value

Cimatti et al. (arXiv 2409.05456) use a four-valued domain including **out-of-model**: the
observation violates the assumptions rather than merely failing. In a multi-vendor network
both will occur, and they have different fixes. Out-of-model means the device model is wrong.
Unknown means the read failed. Folding them together discards the more actionable signal.
Not yet adopted; recorded as the recommended next refinement.

Note also that our UNKNOWN is not LTL3's third value. LTL3's "?" means the observed prefix is
insufficient in **length**, with the prefix assumed faithful and complete. Ours means the
observation channel could not see the fact. Bollig (arXiv 2604.26753, 2026) parameterises
monitorability by an agent's observable propositions and lists "there is only one observer and
observation is complete" as the first assumption classical runtime verification makes. This
work violates that assumption deliberately.

## 3. Sigma, the assumption set

Every PROVEN is relative to this list. Anything a proof uses that is neither quoted standard
text nor an observation is a hole.

1. **S-reader.** The reader for (platform, version, transport) is total and certified with
   healthy, unhealthy, and foreign fixtures.
2. **S-timer.** The platform's rendered established-time follows the RFC 4273 disjunction,
   conditioned on state. Certified per version by two fixtures.
3. **S-reset.** The platform's timer resets on peer recreation, session reset and boot, and on
   nothing else material to the claim. Certified per version.
4. **S-grain.** The rendering truncates rather than rounds up, with granularity `g` known per
   format boundary.
5. **S-clock.** Device clock skew against the controller is bounded by `beta`. For
   epoch-based renderings the device clock is read in the same session.
6. **S-accept.** A numeric configured remote AS is an exact-match acceptance rule on this
   platform. **This is not in the standard** (section 4) and is per-platform.
7. **S-echo.** In non-Established states the AS column echoes the configured value; in
   Established it equals the received value under S-accept.
8. **S-ident.** Within the address scope, no other speaker sends the same (AS, BGP Identifier)
   from the same address. RFC 6286 provides no check for external peers.
9. **S-one-session.** One BGP session per peer pair per scope, and the device reports that one.
10. **S-rtt.** The two ends' establishment instants differ by at most `epsilon`.
11. **S-transport** (Theorem 2 only). A session's transport may depend on BGP-learned
    reachability. ASSUMED; deployment practice, not standard text.
12. **S-cell.** The read covers the (vrf, afi, safi) cell the claim is scoped to. Cells not
    read are open ledger lines.
13. **S-snapshot.** Rows within one read are contemporaneous within the read duration, or each
    row carries its own age witness.
14. **S-transcript.** The transcript contains every mutation of the touched devices.

## 4. Grounding

VERIFIED, fetched and quoted:

- RFC 4271 is Draft Standard, updated by 4724, 6286, 6608, 6793, 7606, 7607, 7705, 8212,
  8654, 9072, 9687, 9774.
- RFC 4271 section 6.2, **both sentences**: "If the Autonomous System field of the OPEN
  message is unacceptable, then the Error Subcode MUST be set to Bad Peer AS." followed by
  "The determination of acceptable Autonomous System numbers is outside the scope of this
  protocol." **Revision 1 quoted only the first and treated reciprocity as standard. It is
  not. Reciprocity lives in Sigma as S-accept.**
- RFC 4271 section 6.5: hold timer expiry sends NOTIFICATION with Hold Timer Expired and the
  connection is closed.
- RFC 4271 section 4.2: "The Hold Time MUST be either zero or at least three seconds."
  Section 4.4: a zero hold time means KEEPALIVEs MUST NOT be sent. (CITED, from reviewer.)
- RFC 4271 section 8.1.5 Event 18, TcpConnectionFails. (CITED, from reviewer.)
- RFC 4271 section 8.1.1: "IdleHoldTime specifies the length of time the BGP peer is held in
  the Idle state prior to allowing the next automatic restart." No lower bound is specified.
- RFC 4271 section 8.2.2: with DampPeerOscillations false, AutomaticStart in Idle initiates
  the TCP connection and moves to Connect with no Idle hold; "The method of preventing
  persistent peer oscillation is outside the scope of this document." (CITED, from reviewer.)
- RFC 4271 section 6.8: "In the event of connection collision, one of the connections MUST be
  closed." (CITED, from reviewer.)
- RFC 4273 (BGP4-MIB): `bgpPeerState` enumerates idle(1), connect(2), active(3), opensent(4),
  openconfirm(5), established(6). `bgpPeerFsmEstablishedTime` "indicates how long (in seconds)
  this peer has been in the established state or how long since this peer was last in the
  established state. It is set to zero when a new peer is configured or when the router is
  booted." `bgpPeerFsmEstablishedTransitions` is a **Counter32**.
- **RFC 2578 (SMIv2): "a single value of a Counter has (in general) no information content."**
  RFC 4273 defines no discontinuity object for these counters.
- RFC 2863 defines `ifCounterDiscontinuityTime` precisely so a manager can discard a counter
  delta spanning a discontinuity. This is the standardized ancestor of the interval argument.
- RFC 8212: a compliant eBGP session with no explicit policy accepts and advertises nothing.
- RFC 4724: both speakers "MUST retain the forwarding state ... and MUST NOT differentiate
  between stale and other information during forwarding."
- RFC 6286 section 2.1: the BGP Identifier "should be unique within an AS" (lowercase should);
  section 2.2 checks a duplicate identifier only for internal peers. (CITED, from reviewer.)

## 5. The witness lemma

A rendered device field is not evidence by itself. It becomes evidence only under a
condition, and the condition is the protocol state.

**Lemma (conditioning).** For both fields we rely on, the observation is ambiguous
unconditioned and becomes a witness when conditioned on `state = Established`.

*Established-time.* RFC 4273 gives the timer an explicit disjunction. Our own lab capture
contains the trap: a session blocked out of band read `00:04:33 Active`, which is time since
last Established, not uptime.

*Remote AS.* Revision 1 claimed this field is the far end's testimony from its OPEN message.
Our own idle fixture falsifies that unconditioned reading:

    10.100.0.2      4        65002       0       0        1    0    0 never    Idle

`never` means the session has never been Established, so `65002` cannot have arrived in an
OPEN. It is the configured `remote-as` echoed back. Under S-accept and `Established`, the
field witnesses the far end. Without S-accept it witnesses only the local configuration, and
S-accept is a per-platform fact because section 6.2 puts AS acceptability outside the
protocol.

**The general rule: the FSM state is what converts a rendered field into epistemic content.**

## 6. Theorems

### Theorem 1 (no non-trivial blast radius within a device)

Under RFC 4271, the smallest sound blast radius derivable from a transcript contains every
BGP session fact on every touched device.

*Proof.* Revision 1 proved this from hold-timer expiry, which fails for sessions with a
negotiated hold time of zero (section 4.2 permits zero; 4.4 then forbids KEEPALIVEs). Use
Event 18 instead. `TcpConnectionFails` may be delivered at any time and the standard
constrains nothing about its cause. So for any touched device `d` and any session `f` on `d`
not named by the transcript, there is a world consistent with the transcript in which work
done for the change coincides with a transport failure on `f`. That world lies in `[E]` for
any evidence collected before the read, so `f` lies in the blast radius. `f` was arbitrary.

*Consequence, corrected.* Revision 1 claimed device-level preservation is free because the
summary returns every neighbour. **It does not.** `show bgp ipv4 unicast summary` and
`show ip bgp summary vrf default | json` each return one (vrf, afi, safi) cell. Preservation
is free **within the read cell**. Every other cell on the device (IPv6, VPNv4, EVPN, other
VRFs) is an open ledger line under S-cell.

### Theorem 2 (no bounded blast radius across devices)

The smallest sound cross-device blast radius is the routing domain.

*Proof sketch.* A session drop withdraws routes (section 9.1.3), and withdrawals propagate
with no bound in the standard. Under **S-transport** a remote session's transport may depend
on a BGP-learned route, so a withdrawal can drop a remote session. No cut at finite distance
is sound. Without S-transport the theorem holds for route facts and the consequence follows
for those.

*Consequence.* A declared blast radius can only shrink the derived one, and shrinking is
unsound by Theorem 1. Blast radius is never a customer-declared knob. What a customer may
declare is which fact families and cells are read.

### Theorem 3 (age witness)

Let `f` have state `s(t)` and a device-maintained timer `A(t) = t - t_k`, where `t_k` is the
most recent instant at which **either** `kappa(s)` changed **or** the timer was reset (peer
recreation, boot), for a partition `kappa` of the state space. Observing `(s, A)` at
device-local time `T` licenses exactly

    for all t in [T - A + g + 2*beta, T] :  kappa(s(t)) = kappa(s)

and licenses nothing before `T - A` and nothing after `T`.

The reset clause is part of the definition in revision 2; in revision 1 it lived only in the
failure modes and contradicted the statement.

**Failure modes, with direction.** Reset under-reports, so the licensed interval is a
sub-interval of the truth: sound. Clock basis: IOS renders a duration; EOS returns an epoch
needing the device's own now, so read the device clock in session or require `A >= Delta +
beta`. Granularity: truncation is conservative, rounding up is not. Vendor divergence: **the
MIB is normative for the SNMP object only; a CLI column has no normative semantics**, so
whether a rendering follows the disjunction is S-timer, established by fixture.

*Corollary, narrowed.* `A >= Delta` excludes in-window changes **that reset the timer**, which
is peer recreation and session reset. It does not exclude a description change or a timer
tweak that leaves the session up.

**On counters.** Revision 1 leaned on `bgpPeerFsmEstablishedTransitions`. RFC 2578 says a
single counter value has no information content, and RFC 4273 defines no discontinuity object.
The interval claim is licensed by the **timer, plus current session state, plus a reboot
check**. The transitions counter requires two reads and a discontinuity argument the MIB does
not supply.

### Theorem 4 (sampling cannot establish continuous state)

No finite set of point observations **of the state variable alone** proves that a state held
throughout an interval, when the standard does not bound below the time to leave and re-enter
that state.

The restriction to the state variable is essential. Revision 1 omitted it, which made this
theorem contradict Theorem 3, since an age witness is also a point observation.

*Proof.* By section 8.2.2, with DampPeerOscillations false there is no Idle hold, and no phase
of the cycle (drop, TCP handshake, OPEN exchange, KEEPALIVE) has a lower bound in the
standard. The ConnectRetryTimer SHOULD be large enough for TCP initialization, but it governs
retries after a failed connect and does not delay the first attempt. So a complete
Established to Idle to Established cycle can complete strictly inside any fixed sampling gap,
and any finite sample set of the state variable is consistent with worlds containing and not
containing such a cycle.

*General form.* A sample set with maximum gap `g` establishes continuity only if a minimal
cycle time `L` implied by the standard plus Sigma exceeds `g`. RFC 4271 gives `L = 0`. A
platform-specific lower bound would live in Sigma.

**Consequence.** Three samples at five seconds license three points. The age witness licenses
the interval, from evidence already present in the reads we issue.

### Theorem 5 (single-read preservation)

Revision 3 separates two claims the earlier table conflated. For a fact `f`:

    P (preservation)  :  healthy(t_0) implies healthy(T)
    C (continuity)    :  healthy throughout [t_0, T]

`P` is the claim that the change did no harm to a fact that was already healthy. `C` is the
claim an operator usually has in mind, and it is strictly stronger. Separating them is what
lets a single read say something useful in every row.

Let `t_0` be the start of the first captured mutating task, `T` the read,
`Delta = T - t_0`, and write `A* = A - g - 2*beta`. For a fact `f` **present at** `T` with a
certified age witness:

    row 1  Established,      A* >= Delta  =>  P proven,    C proven
    row 2  Established,      A* <  Delta  =>  P proven,    C REFUTED
    row 3  not Established,  A* >= Delta  =>  P proven,    C refuted (vacuous: never healthy)
    row 4  not Established,  A* <  Delta  =>  P UNKNOWN,   C REFUTED

Row 2 deserves attention because revision 2 called it UNKNOWN and that was wrong in a way
that mattered. An Established session whose certified age is shorter than the window is not
absence of evidence. It is positive evidence that the session ENTERED Established inside the
window, hence was not Established at some instant within it. So `C` is definitely refuted.
`P` holds because the consequent is true. Reporting it as merely unknown hides the worst
case: a change that bounces every session on a device leaves all of them Established with a
short age, and a run would otherwise report success with quiet fine print. It gets its own
status and its own count, and a non-zero count is surfaced in the summary line.

Row 4 is the harm case and its wording is deliberate. The timer does not license "was
Established at `t_0`": a peer configured out of band during the run, or a device that
rebooted, reaches row 4 without ever having been Established in the window. `P` is unknown
and `C` is refuted.

Reporting derives from both claims. `P` refuted is harm and blocks the gate. `P` proven with
`C` proven is preserved. `P` proven with `C` refuted is either a re-establishment inside the
window (row 2) or a fact that was already down before the change (row 3), and those are
different messages. `P` unknown is unknown.

**Degradation.** A device rebooting mid-run zeroes its counters. Rows 1 and 3 become
unavailable and the facts land in rows 2 or 4, so the outcome is UNKNOWN or an honest REFUTED
naming in-window rebirth. It cannot produce a false PRESERVED.

**Two holes.** The quantifier ranges over facts present at `T`, so a session deleted out of
band during the run is invisible; the minimal closing evidence is a baseline of the neighbour
**key set only**, no values. And by S-cell the universal covers one (vrf, afi, safi) cell.

**A critical implementation constraint.** `t_0` must be the start of the first mutation. The
timestamp currently captured is **callback receipt**, which is when the task returned. A task
running from second 0 to second 20, with a flap and recovery at second 15, read at second 30,
yields age 15 against a callback-derived `Delta` of 10 and proves preservation for a session
that flapped inside the window. Correct interval arithmetic does not save this. The premise
must be fixed first.

### Theorem 6 (near-end identity impossibility)

No evidence derived from the **near end's** BGP messages distinguishes two speakers that send
identical OPEN messages from the same address.

Revision 1 said "at every vantage", which is false: the managed far end is a vantage.

*Consequence, split.* When the far end is not in the run, this is a permanent ledger line.
When the far end is in the run, section 6.8 gives one connection per pair, so the far end's own
read excludes an impostor holding the session. Composition (section 7) does this work.

Reading **that a TCP-AO (RFC 5925) or MD5 (RFC 2385) key is configured**, presence and never
value, upgrades the exclusion set for the unmanaged case; an impostor without the key cannot
complete the handshake. Revision 1 said "reading a configured key", which would read a secret
and contradicts design section 15. (Both RFCs CITED, load bearing for this sentence only.)

## 7. Composition

For a relational claim, neither end's local view need suffice while the pair does.
Containment requires linking premises in Sigma that identify the fact across vantages; without
them, two locally consistent views of two different sessions compose into a false PROVEN.

- **Reciprocity** is S-accept, not standard text (section 4).
- **Identity** is S-ident. RFC 6286 gives a lowercase "should" and checks only internal peers.
- **Time.** The claim interval must lie inside both licensed intervals after skew widening.

**A free field test.** One session has one establishment instant, so the two ends' derived
instants must agree within granularity, `2*beta`, and `epsilon` for round-trip time (each end
enters Established on receipt of the other's KEEPALIVE). A larger gap refutes "same session"
or exposes a reset one side saw, and it tests S-timer for both readers on every run.

## 8. The ledger

A failure-mode taxonomy for `c` is a finite family covering the complement of `c`. The excluded
set is those members disjoint from `[E]_Sigma`, and containment holds iff every member is
excluded.

The ledger has **three** parts: modes excluded, modes open, and Sigma. The excluded list is
sound. The open list is complete only relative to the taxonomy. Failures of Sigma are model
error, not modes. The ledger is monotone in evidence and antitone in assumptions, so it forms
a lattice and upgrades are lattice moves.

This is eliminative argumentation (Goodenough, Weinstock and Klein, ICSE 2013) applied to
network change. Cite rather than claim.

## 9. Representation

Represent `[E]_Sigma` as a map from facts to finite lists of (interval, value-set)
constraints, with unmentioned facts and uncovered sub-intervals unconstrained.

**Normalization is required before any test.** On every overlapping interval, intersect all
applicable value sets. `{Idle, Active}` and `{Active, Established}` jointly prove `Active`,
which neither proves alone. Revision 1 omitted this, which made its REFUTED test wrong as an
"iff".

- PROVEN iff every conjunct's interval is covered by value sets contained in the predicate.
- REFUTED iff a normalized value set on an overlapping sub-interval is disjoint from it.
- INCONSISTENT iff normalization empties a value set.
- The residual is the ledger, and it must record **value** uncertainty as well as uncovered
  time: an interval fully covered by `{Idle, Established}` still proves nothing.

Sound abstraction is permitted: a superset enclosure contained in the claim still proves it.
Lost correlations produce UNKNOWN, never a false PROVEN. No solver repairs an unsound reader.

Complexity is `n log n` after sorting for the current shapes (a fixed FSM vocabulary as
bitsets, AS numbers as singletons). It is not justified for arbitrary overlapping integer
intervals and arbitrary predicates.

## 10. Limits stated rather than hidden

**Causality is not claimed.** "Did not cause harm" is strictly stronger than "no harm
observed". One observed history cannot identify the counterfactual: an unrelated failure can
land during a harmless change, and a harmful change can be masked by a simultaneous repair.
converg claims bounded observed preservation.

**Quantifier order.** For-all-devices-exists-a-time does not imply
exists-a-time-for-all-devices. A per-device loop proves the first.

**No future stability.** Every verdict carries an observation horizon. A timeout proves
failure to obtain evidence within budget, not that convergence never occurred.

**Planning is adaptive.** Minimising acquisition cost subject to containment describes a
certificate after the evidence exists. If the claim is false no sound planner can guarantee
one. The real problem is choosing the next read from the remaining counterexamples under a
budget, and the static version contains weighted set cover.

**Soundness is relative to Sigma**, which is a device model, not the device.

## 11. Defect status

Revision 1 listed ten defects. Review demoted five of them: callback ordering, `remote_as`
conditioning, the sampling policy, `failed_when` provenance and retry capture produce false
FAILs or lost precision, not false PASSes. Ex falso is a frame requirement rather than a live
defect, because today each obligation carries exactly one observation. Survivor selection is a
constraint on unshipped preservation work.

Confirmed false-PASS paths, reproduced with probes. **All seven are now fixed and each
fix was verified by an independent probe**; they are retained here as the record of what the
theory found in code that had already passed a live hardware proof:

1. The healthy streak evaluates session state alone, not the full obligation, and the verdict
   trusts a count it cannot recompute.
2. The sampling deadline is checked after success, so a late sample counts.
3. EOS duplicate JSON keys resolve silently, dissolving a contradiction.
4. An administrative shutdown claim is satisfied by a session merely failing to connect.
5. Delegation overwrites the inventory host, so a task that reaches a device by another path
   is classified out of scope and vanishes from the transcript. This breaks S-transcript.
6. Reconciliation does not check a fragment's pack against the planned platform.
7. The plan digest excludes run identity, permitting fragment replay.

## 12. Open, and what settles each

- Whether IOS and EOS accept an OPEN whose AS differs from a numeric `remote-as` (S-accept).
  **One lab run with a deliberately wrong far-end AS**, which becomes the certification
  fixture.
- Whether the CLI renderings follow the MIB disjunction per version (S-timer). **Fixtures.**
- Whether the EOS clock basis can be fixed by one in-session read (S-clock). **One lab run.**
- Whether a code-free reader format can express block-structured output. **A spike.**
- Whether the self-healed bounce can be separated from a legitimate bring-up without a
  baseline. **Open.**
- Whether preservation defaults on or opt-in. **Design partners.**
