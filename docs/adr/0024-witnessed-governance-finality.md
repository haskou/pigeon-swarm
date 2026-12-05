<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0024 — Governance finality witnessed by member nodes

- Status: **Proposed**. Custom construction: it stays Proposed until the model check W-S passes and an
  independent security review approves it.
- Decided: Q-W1, Q-W2 and Q-W3 (section 4), on 2026-10-25, under the project rule "security first, no later rework".
- Spec: not built yet. The rules and every value of this construction are in the governance design, which is not
  published yet, and neither they nor the governance log they extend are built; the work is planned for milestone M3.
  Section 2 sums up every rule label this ADR argues from. Built text it leans on: ADR 0009 section 2.7 (64 KiB
  control-plane messages), ADR 0021 section 2.0 (request rate), threat model section 2 (what each actor learns) and
  section 2.15 (attacks that must fail).
- Related: ADR 0011 §2.7 (finding G1, Exploits A and B, the requirements on witnessed finality, tests); ADR 0022 (seals; not built yet); ADR 0023 (reclaim, replacement, addition proofs; not built yet); the networks design, not published yet (per-network key, membership gate; node key signs the
  rendezvous envelope, `verify_strict`); ADR 0001 section 2.3.1 and [A19] (`NODE_KEY_SIGNING_DOMAINS`); ADR 0013 row 18;
  threat model `docs/security/threat-model.md` §2.6 and §2.8.
- Custom construction: **yes**. New: the witness vote and the head message (signed objects of the node key), the
  justification and finality rules, the counted witness set, witness status (a checkpoint item kind and a spine
  operation), the provisional head above the last final entry, the witnesses' refusal rule for seals, and the gate and
  key-rotation rules on a reorganisation. Section 6 holds the checklist.
- Non-goals: any code; the bytes of the kind values (the node work fixes them); the `pnet` key transition at a rotation
  (not built yet); the delivery path of seals (not built yet); a per-network `PeerId` rotation (not in v1, not built yet).
- Pending decisions on ADR 0023 Q3 (ADR 0023 section 8), marked "pending" in the governance design: Q3(a) (the user's copy of `A` signs a
  replacement in every network where `A` administers; tests 18 and 19 of ADR 0011), Q3(b) (the S4 exemption, not built yet), Q3(c) (the closing state counts only its own local votes against fork-choice rule R4).

## 1. Context

The governance design makes every quorum-signed spine entry stand against every side entry (admissions and seals) as a matter of validity (S5) only (not built yet): an entry is final only under the witnessed finality of this ADR, and a seal of an administrator that reaches the witnesses before an entry is justified beats that entry when it needs that administrator's approval and omits its seal (H4 c; not built yet). Between spine entries, one case stays open, finding G1 of ADR 0011 §2.7: two conflicting spine entries that both meet their threshold. They exist only if some approver approved both: an administrator that equivocates, an honest administrator that moved its vote (R3), or one key held by two parties, a seed holder and the user. Against a stolen key that was decisive at some height (every network's creator at its first heights, and every sole administrator), no rule computed from administrator signatures alone can tell the honest entry from the thief's: the two logs carry the same signatures in the same structure, and there is no trusted time (ADR 0011 §2.7, "Why the log cannot decide"). Option B was chosen on 2026-10-25: member nodes witness the governance heads with keys that no seed derives. This ADR designs it.

Witnesses add the one thing that the log lacks: a record, signed by parties outside the administrator set, of which entry they saw first. Two findings made while designing it change the wording of option B in ADR 0011 §2.7 (finding G1):

- **D1. "More than half of the member nodes" is not safe against one thief-hosted witness.** When the number of witnesses `n` is odd, two sets of more than half of them share at least one witness. Exploit A's own setting has a thief-hosted member node `N`. With witnesses `{H1, H2, N}`, the honest entry `X` and the thief's sibling `Y` (signed with the stolen key) race: `H1` sees `X` first, `H2` sees `Y` first, and `N` attests both. `{H1, N}` and `{H2, N}` are both more than half, so both siblings would be final. In general a quorum of `q` out of `n` witnesses is safe against `b` dishonest witnesses only while `b < 2q − n`: two quorums share at least `2q − n` witnesses, and one honest witness among them never supports both. The quorum is therefore a value with a security meaning, which the governance design did not give: question Q-W1, decided as more than two thirds (section 4).
- **D2. "Never attest two siblings at one height", read literally, freezes finality after any split.** If the honest witnesses split between `X` and `Y`, neither reaches the quorum, and no witness may ever support the other sibling, then neither becomes final, and nothing above that height can become final either. The open question is what happens then. The witnesses must be able to vote again, under rules that keep safety. This ADR uses the rules of Casper FFG over (entry, epoch) pairs, as Ethereum's Gasper does, adapted to a log with no clock: a witness never signs two votes for one epoch, never signs a vote that surrounds another of its votes, and votes from the highest justified point. The literal rule survives where it matters: **once a witness knows that one sibling is justified, it never votes for another one**; before that, it changes sides only in a later epoch and only by counting head messages, never by O4 or O5 (the order of section 2; not built yet). A witness that has not yet learned of a justification may still move; that costs liveness at worst, never safety (P1).

**Result in one paragraph.** Member nodes with witness status vote, with their per-network key, for the governance head they saw first. An entry is final after two consecutive rounds of votes from a quorum of the witnesses that the last final entry fixes; the rounds advance on messages only. A final entry never leaves the spine, whatever key signed a sibling of it, so a stolen key that was ever decisive cannot rewrite anything that was final before the theft (G1-a), and a sole administrator's handover that becomes final first stands against the seed holder (ADR 0023 R1). A witness that holds a seal does not vote for entries that need the sealed key, so the seal binds the seed holder of a sealed sole administrator once it reaches the witnesses (G1-b). Above the last final entry, the provisional head follows the witnesses' latest head messages, which need no epoch; O1 to O5 decide only where no witness has spoken yet. Removals act at the membership gate as soon as the expelling entry is the provisional head, without the quorum (P8: at once while the online honest witnesses outnumber the dishonest and offline ones); additions, join deliveries and key switches wait for finality. Nodes that a branch admits vote only after an entry that lists them is final, and in networks with two administrators or more a stolen key alone cannot give a node witness status. What it does not do: it does not stop a holder of the sole administrator key who acts first (R1, unchanged), it holds only while the dishonest witnesses stay within the margin of the quorum of more than two thirds (Q-W1, decided), and a thief-hosted witness that withholds stops finality for good wherever fewer than `q(n)` honest witnesses remain, its own expulsion included (Q-W2, decided: accepted; the exit is a new network).

## 2. Decision

Not built yet. The rules, with every value, are in the governance design, which is not published yet; the work is
planned for milestone M3. This section says why each group of rules has its form. A label such as H4 c, J2 or WS5
names a rule of that design; the labels are stable, and the table below sums up, in plain words and with no value or
rule added, every term and label this ADR argues from. "R3" and "R4" there are fork-choice rules of the governance log
and are unrelated to the residuals of ADR 0023.

| Term or label | Meaning, in short |
|---|---|
| Witness, point, epoch | A witness is a member node of the network with witness status; it acts with its per-network key. A witness epoch is a counter that the witnesses advance together, on messages only, never by a clock. A point is a pair (spine entry, epoch) |
| `F`, `W(B)`, `n`, `q(n)`, `m(n)` | `F` is the last final entry: the final entry of greatest height a node knows. `W(B)` is the counted set: the witnesses in the state after a final entry `B`; `n` is its size, `q(n) = floor(2n / 3) + 1` its quorum and `m(n) = 2q(n) − n − 1` its margin |
| Assumption A-W | For every counted set `W(B)`, at most `m(n)` of its witnesses are dishonest (their key is used by someone who breaks rules H1 to H10). Safety needs only A-W. Liveness also needs at least `q(n)` honest witnesses online, not in a restore wait, exchanging messages and each linked to `q(n) − 1` other witnesses when it signs |
| P1 to P8 | The properties claimed under A-W. P1: no two conflicting entries are final, and if two are, at least `2q − n` witnesses of one counted set are proven to have broken H1 or H2. P2: a final entry stays on the spine whatever arrives later. P3: finality needs votes from at least `q(n)` witnesses. P4: a node a branch admits or grants witness status above `F` never votes before that grant is final, and a node it expels still counts until the expulsion is final. P5: an honest witness votes at a fork for the first acceptable entry it received, never by O4 or O5, and moves only while it knows of no justified sibling. P6: nothing reads a clock. P7: justification and finality only grow as a node receives more votes and certificates. P8: the provisional head advances on head messages, without epochs and without the quorum |
| Provisional head, stay, head message | The provisional head is the head chosen above `F`. A head message is a light signed object of a witness, with a counter, naming the entry it heads for; it needs no epoch and never counts for justification or finality. "Stay" is the candidate of keeping the current entry instead of moving to a child |
| L1 to L4 | How the provisional head is computed: start at the highest justified point, or at `F` if `F` is above it (L1); take each witness's latest head, a witness with two different heads at its greatest counter counting for none (L2); at each entry take the candidate (stay or a child) with the most witnesses whose latest head lies in it, ties by seniority, and the order O1 to O5 only where no witness's head lies (L3); a sibling of a final entry is never a candidate (L4) |
| H1, H2 | An honest witness never signs two different votes with the same target epoch (H1), and never signs a vote that surrounds another of its votes (H2) |
| H3 to H9 | It votes from the highest justified point it knows (H3); its head and target follow H4 (below); it votes once per new epoch, only when there is work, and epochs open only when `q(n)` witnesses voted (H5); it stores each vote before it sends it and, after a start, votes only above every epoch of its own it finds (H6); a vote or head of its own that its store does not hold is a key-exposure alert (H7); it keeps and relays evidence of broken rules (H8); it signs a new head message whenever its head changes, and again at every start (H9) |
| H4 c | "Acceptable": valid, not a sibling of a final entry, and, above the witness's source, not needing the approval of an administrator whose seal the witness keeps while the entry's checkpoint omits that seal. A witness's head and votes go only to acceptable entries |
| H10 a to e | Acknowledged intent: before a vote, the witness signs an intent (source epoch, target epoch, vote digest) and votes only once `q(n) − 1` other witnesses acknowledged it (a); every node keeps each witness's highest signed intent as its floor, raised only from a verified head (b); a witness learns it was restored only from verified objects of its own beyond its store (c); what that closes (d) and what the wait costs (e) are in section 2.2 |
| J2, J3 | A link counts only once the last entry below its target that changes the witness set is final and lies at or below its source; it counts over the set in force at the target's parent (J2). So nothing reaches back past a set change, and a branch's own set changes never count (J3) |
| J8 | A node that holds two conflicting final points, or two conflicting justified points of one epoch, stops voting, keeps the members both branches share minus every node either expels, shows the evidence, and the exit is a new network |
| WS2 to WS5 | An admission gives witness status only with the threshold of the "change administrators" operation (WS2); the spine operation "grant witness status" has the same threshold (WS3); every state holds at least one witness and at most `MAX_WITNESSES` (WS4); the counted set changes only through a final entry (WS5) |
| G1, G1′, G2, G3 | The gate admits the members after `F` minus the nodes expelled on the path to the provisional head: removals at once, additions at finality (G1); an expelled witness keeps a governance-only connection until its expulsion is final (G1′); every change of `F` or of the provisional head re-checks every connection (G2); a join bundle is delivered only once the admission is final (G3) |
| K1 to K4 | A new `pnet` key goes only to nodes of the gate set (K1); a node switches to it only when its rotation is final (K2); a key whose rotation can no longer become final is wiped (K3); K4 is quoted in section 2.7 |
| S4, S5 | An administrator's client refuses to approve a checkpoint that omits a seal it holds of an administrator of that checkpoint's epoch state (S4). Until a checkpoint lists the seal, the sealed administrator's approval still counts in validity (S5) |
| O1 to O5 | The order between two valid sibling spine entries where no witness has spoken: the taller subtree (O1), more approvers whose latest vote is this entry (O2), the larger checkpoint of two versions of one operation (O3), the smaller sorted list of approver ids (O4), the smaller signed message as bytes (O5) |
| R3, R4 | Fork-choice rules of administrators' clients: an administrator moves its vote at a height only while it knows no entry there that met its threshold (R3); before voting, the client checks the approvals by its own account and never adopts one that none of its devices recorded (R4) |
| Seal keeping | A node keeps a verified seal while its account is an administrator after `F` or after some entry on the path from `F` to the provisional head (for a witness, also to its own head), and drops it after that |
| W-9, W-12 | A peer that relays a vote, head, certificate or advance proof whose signature fails is disconnected (W-9); every witness keeps a member connection to every other witness of `W(F)` (W-12) |

### 2.1 Quorum and assumption

The witness quorum is `q(n) = floor(2n / 3) + 1` (Q-W1, decided; the options are in section 4). A quorum of `q` out of
`n` witnesses is safe against `b` dishonest witnesses only while `b < 2q − n` (D1), so the quorum has a security meaning:
`m(n) = 2q(n) − n − 1`. More than two thirds is the only option that survives one thief-hosted witness at every `n` from 2
up. Safety needs only assumption A-W; liveness also needs `q(n)` honest witnesses online, not in a restore wait and
connected to `q(n) − 1` others when they sign (H10 a, W-12). The claimed properties P1 to P8 are what the tests of
section 5 assert.

### 2.2 The restore race and the acknowledged intent (H10)

The witness key is the node's per-network key, which the log pins at admission: no second key, no key registration, no
binding statement, and nothing new that can be revoked apart from membership. No seed derives it, so stealing a seed
gives no witness; no administration action of the node touches it, so the owner, honest or a seed holder before a
reclaim, cannot make the node vote.

A node restored from an older copy of its data directory may have voted after the copy was taken. H6 makes it vote only
above every epoch it can find. The **restore race** is what remains: a vote that reached no honest node, witness or
other member (only a dishonest node, which keeps it), followed by a restore of an older backup. H10 closes it: the vote's
whole intent was held by `q(n) − 1` other witnesses as their intent floor before the vote was signed, an honest one among
them refuses the restored witness's different intent and returns the floor, and the restored witness then votes only
above it. What stays open is R-W12.

**H10 d. What it closes.** The lost intent was acknowledged by `q(n) − 1` others, of which at least `q(n) − 1 − b` are honest (`b` dishonest witnesses in the set), and each stored its floor head before acknowledging. Detection: a stale intent of the restored witness collects acknowledgements only from witnesses that do not hold the lost floor head, at most `n − q(n) + b` of them (honest ones that missed it, and the dishonest), fewer than `q(n) − 1` exactly when `b < m(n)`; so while `b ≤ m(n) − 1` every restore race is detected by refusal. Closing: for `q(n) ≤ n − 1`, the answerers include an honest holder whenever one exists, because `min(q(n), n − 1) = q(n) > n − q(n) + b` (the witnesses that can answer without being honest holders) exactly when `b ≤ m(n)`; for `q(n) = n` all `n − 1` others answer and `n − 1 > b`. So a declared or detected restore is closed for every `b ≤ m(n)`, except where no honest witness need hold the floor head (`b ≥ q(n) − 1`: `n = 1`; `n = 2` with one dishonest witness; `n = 3` with two). Dishonest answers, stale, replayed or missing, do not change this, and none can raise a floor.

**H10 e. Cost and bound of the wait.** A dishonest witness that stays silent keeps a restored witness waiting where fewer than `min(q(n), n − 1)` others answer: for `n` up to 6 that is while any other witness is silent. It is accepted with Q-W3 (section 4.4): restores are rare (the guide forbids them), only that witness's availability is at stake, and the exit exists (expel and admit again with a new key, not built yet). Against the liveness part of A-W: a waiting witness counts as offline, and only a witness whose own store was rolled back can be made to wait (detection needs a verified object signed with its own key beyond its own store, which nobody else can produce), so a thief can stall exactly the witnesses whose operators restored backups, never an ordinary restart and never by forged or replayed refusals. If those stalls leave fewer than `q(n)` honest witnesses active, finality waits as in R-W11 until the operators re-key them or the silent witness answers (measured in §2.4: 4 of 2 000 runs).

The options for the restore race (accept and guide the operators; skip an epoch after every start; acknowledged intent
with a strict restart; acknowledged intent with the strict restart only after a declared or detected restore) are in
section 4; the choice is Q-W3, option (D), with the strong wait.

### 2.3 Why justification and finality count as they do

The rules are those of Casper FFG over (entry, epoch) pairs, as Ethereum's Gasper does, adapted to a log with no clock:
epochs advance on messages only, so no timer value is needed and none is invented (D2).

**Accountable safety (P1), sketch.** By J2 every counted link is counted over the set in force at its target's parent, a set-changing entry must be final before any link targets above it, and no counted link spans it. Take two conflicting final entries, their fork entry `φ`, and on each branch the lowest finalized point above `φ`, `a` and `b`. Every link that targets an entry above `φ` and up to `a` or `b`, in particular each link that finalizes `a` or `b` and each link that justifies a point conflicting with them, is counted over `W(φ)`: a set change between `φ` and `a` (or `b`) would have to be final first, below `a` (or `b`). Gasper's argument over (entry, epoch) pairs then gives two quorums of `W(φ)` whose common witnesses, at least `2q − n`, each signed two votes with the same target epoch (breaks H1) or a vote that surrounds another (breaks H2). The counted-set rule is this ADR's own adaptation for a witness set that changes at final entries; the model check W-S (not run yet) checks it exhaustively on bounded models before the node work builds it.

**Executable check (input to the model check W-S).** A throwaway checker of the counting rules (random spine trees with witness-set changes, honest witnesses that obey H1 and H2 and may hold a stale view, dishonest witnesses within the margin of every set that vote every candidate link) found no conflicting final entries and no loss of finality in 40 000 random cases under J2 as written, and on directed cases showed why J2 has this form: (1) votes that name the voter's own finalized base, counted over that base's set, are unsafe: two honest laggards that still name the old base and one dishonest witness finalize a sibling of an entry finalized under the new set, with A-W intact in both sets; (2) adding Casper's rear-set quorum (votes from both the named set and the previous one) does not repair it when the base is stale by two set changes; (3) the first version of this section (the base taken from what the node knows, with a no-spanning rule) loses finality when a late vote arrives. J2 refuses all three: a laggard's vote is counted over the set in force at its target, whatever it believed. Random search finds set-change attacks poorly, which is why the model check replaces it with an exhaustive bounded model.

**Liveness.** From any state, honest witnesses that reach the quorum can justify and finalize a new point without breaking H1 or H2, by voting from the highest justified point to a target at a new epoch (FFG's plausible liveness; §2.5). No message-only protocol can guarantee termination against a scheduler that controls delivery (Fischer, Lynch and Paterson); in practice the witnesses converge as soon as they see the same votes (not built yet).

### 2.4 Why the provisional head follows head messages

**The head message.** Votes are paced by epochs, which open only when `q(n)` witnesses vote (H5), and a witness casts one vote per epoch (H1); with fewer than `q(n)` witnesses voting, latest votes would carry the provisional head one entry and then stop, so a later removal would never reach the gate. The provisional head therefore counts a second, lighter signed object that needs no epoch and never enters justification or finality (not built yet: the head message, and rules L2 and L3 of section 2).

**Results of the delivery model.** The exploratory model v3.1 (a throwaway script run before the model check W-S, which has not run yet; its inputs are not in the public tree) runs the rules of this text with honest witnesses that follow H3 to H10 and dishonest witnesses that vote anything, equivocate, replay, forge and flood. In 2 000 runs (seed 552) of the rule as written: no conflicting final entries (P1); no loss of finality while a node's data only grows (P7); no divergence of provisional head or gate set between honest nodes connected by honest paths (22 runs had a non-witness member whose every peer was dishonest, R-W6, and were excluded); no P8 failure in 1 542 checked runs; a restore detected in 1 690 runs, every detection at a restored witness; a restored witness still waiting at the end in 8 runs, 4 of which left fewer than `q(n)` honest witnesses active (H10 e). Broken rules each fail a check: floors as bare values (runs with finality 582 against 809), refusals accepted without verification (463, with 30 restored or falsely detected witnesses still waiting), detection from objects the store does not hold (508, 45 waiting), the floor read from the latest head (2 margin breaches), no head coalescing under a flood (725 backlog, 90 divergent runs, 229 runs whose honest quorum was lost to blocked traffic; with coalescing the backlog stayed at 17 and nothing diverged). The model also showed why H10 a keeps one intent per target epoch: a witness re-forming an unfinished intent for the same epoch with another target detected itself as restored. The directed restore check A.3 shows the intent floor is needed. The churn figures are in R-W2, the margin-breach figures in R-W12.

### 2.5 Why H3 to H6 never break H1 or H2, and what a split costs

**Why H3 to H6 never break H1 or H2** (FFG's plausible-liveness lemma). Every earlier source of the witness was a justified point no higher than its current highest justified point, and every earlier target epoch is below the new one; a vote from the highest justified point to the next epoch therefore neither surrounds nor is surrounded by an earlier vote, and uses a new target epoch. For a restored node (H6) the same holds: the votes it forgot had justified sources no higher than the highest justified point it now knows, and target epochs below the epoch it now uses.

**In a split,** the dishonest witnesses can: head and vote like anyone else (their heads count in the weights, as those of legitimate voters); sign two heads with one counter (counted for none in the weights while that counter is their greatest, and evidence) or vote for both (evidence; it does not touch the weights); or withhold (which delays epochs only when fewer than `q(n)` honest witnesses are online). Under A-W they cannot make both siblings final (P1). With fewer than `q(n)` honest witnesses online, a split height stays without finality; the provisional head still follows the honest plurality (not built yet), and finality resumes when enough witnesses are back.

Examples, under the decided quorum (Q-W1, option (c)):

- `n = 4`, all honest, split 2 to 2, the genesis node supports `X`: at the next epoch all four vote `X`; one epoch later `X` is justified, one more and it is final.
- `n = 3`, `{H1, H2, N}`: `H1` heads and votes for `X`, `H2` for `Y`, `N` signs two heads with one counter, one for each, and votes for both. In the weights `X` and `Y` have one each (`N` counts for none); seniority chooses, and the minority moves. With `q = 3` nothing becomes final while `N` withholds; the provisional head follows the two honest witnesses. With a quorum of more than half (`q = 2`), `X` and `Y` would both be final (D1).
- `n = 2`, split 1 to 1: seniority chooses; the junior witness moves.

### 2.6 Why seals act through the witnesses

S5 stays a validity rule, because validity that depended on which seals a node holds would undo quorum-signed operations
(Exploits A and B of ADR 0011 §2.7). The witnesses' refusal rule gives the same effect through the fork choice, and
validity stays a function of ancestors and checkpoints. What follows from it:

- **G1-b closed.** In a network whose sole administrator is sealed without handover, the seed holder's entries that omit the seal get no honest vote: the zero-administrator freeze binds the seed holder too, from the moment the seal has reached the witnesses. Before that it is a race: an entry that the witnesses justify before they hold the seal stands (P2).
- **Two administrators, and the last final entry needed `A`** (every entry of a two-administrator network needs both). `A`'s seal arrives; the last final entry stays acceptable because it is final, so `B` alone folds the seal in with a checkpoint (S4: more than half of one after the checkpoint), and the witnesses vote it final. A seal never freezes witnessed finality where an honest administrator can still act (test W23), also when that administrator already approved, at that height, an entry that needs `A` and is not justified: its vote moves by the relief from R3 (section 2.8; test W27).
- **The S4 exemption for the closing state's own replacement (not built yet; pending Q3(b)).** A witness cannot tell the user's replacement of `A` from the seed holder's replacement of `A`: both need `A`'s approval and omit `A`'s seal. The witness rule therefore has no exemption. The S4 exemption (what an administrator's client approves) helps only while the replacement is justified before the seal reaches the witnesses. This is the caveat that ADR 0011 S4 and ADR 0023 CF2 (not built yet) state, given its exact meaning, and one more reason to hand over first (ADR 0023 section 3).

- **Why `F`, and not the provisional head or the highest justified point.** The provisional head moves on head messages alone (P8), so an entry that removes `A` reaches it before it is justified; dropping by the provisional head would let that entry shed the very seal that must beat it. A justified point that is not final can still lose to a conflicting justified point of a later epoch (J8 stops only on two of one epoch), and a dropped seal is not offered again by itself (path 6 step 2 of the account seal design, not published yet, offers it again only when the log adds that account), so dropping at justification could lose the seal for the branch that wins. Keeping a seal past a justified removal changes no vote: H3 and H4 c never apply a seal to the source or below it, so an entry justified first still beats a later seal. A final removal never leaves the spine (P2); the seal is then of no further use and is dropped.

### 2.7 Removals at once, additions at finality

A removal acts at the gate as soon as the expelling entry is the provisional head, and an addition, a join bundle and a
key switch wait for finality, so that no key reaches a node that is a member only of a branch that can still lose (G3, K1
to K3). An honest expelled witness keeps a governance-only connection and still votes, also for its own expulsion,
because witnesses do not judge content (G1′). The cost, in the window before an expulsion is final:

**K4. Consequence.** Between an expulsion on the provisional head and its finality, the expelled node is refused by the gate but still knows the current `pnet` key (the outer layer only; the rendezvous records sealed under that key stay readable to it). The window is two epochs of votes while `q(n)` witnesses of the counted set vote, the expelled one included when it is honest (G1′). If the expelled witness withholds and fewer than `q(n)` of the others remain (any thief-hosted witness while `n` is at most 3), the expulsion never becomes final and the window never closes (Q-W2, decided: accepted; R-W8, R-W11).

In the freeze of R-W11, if the expulsion never becomes final, the expelled thief keeps its governance-only channel and its weight
in L2 and L3 for good and receives every later entry, vote, head message and seal of the network (governance data only: no
key, no data plane, no other protocol). Its weight is one witness among the counted set, so it does not move the provisional
head against the honest majority.

### 2.8 Why the relief from R3 exists

Without it, a seal that reaches the witnesses before a complete entry `E` is justified freezes governance whenever an honest administrator approved `E`: the witnesses leave `E` out (H4 c, not built yet), and the entry that folds the seal in at `E`'s height needs that administrator's vote, which R3 forbids because `E` met its threshold. Example: of `{A, B, C}`, the seed holder of `A` proposes `X` and `C`'s user approves it; `A`'s owner seals `A` before `X` is justified; `X` dies, and the checkpoint at `X`'s parent needs `B` and `C` (more than half of two after the checkpoint). The same with `{A, B}` and a handover approved by `A` and `B`. So, at the client of an administrator, a complete entry `E` at its head height does not count for R3 and R4 or as an open proposal for S4, while conditions a to c of the relief hold (not built yet): (a) `E`, or an ancestor of it above the highest justified point the client knows, needs the approval of an administrator whose seal the client holds, verified under the pinned keys, while that entry's checkpoint omits the seal (this is H4 c, computed by the client); (b) the provisional head is neither `E` nor a descendant of `E`; (c) the client holds no certificate that justifies `E` or a descendant of `E`; the relief ends when such a certificate arrives. The freed vote moves without user action only to S4's checkpoint that lists the seal.

**Safety argument.**

- Safety of finality does not rest on R3. P1 and P2 hold under A-W whatever the administrators sign (an equivocating administrator can complete any number of siblings); R3 is a liveness rule that keeps honest administrators from completing a sibling against an entry the witnesses can still finalize. A relieved move is a move: the fork-choice rules of the governance design already list moves among the causes of two complete siblings, and the witnesses decide.
- Condition a is H4 c, so the relief frees votes only from entries that no honest witness holding the seal votes for. If the seal reached the witnesses only after `E` was justified (the client did not know it, c), `E` stays acceptable (H3) and becomes final, and the moved approval completes at most a sibling of a final entry, refused (L4): a dead sibling, not a conflict. An honest witness that knows `E` is justified never votes for that sibling (H3, H4), and two conflicting points justified in one epoch still need more than `m(n)` dishonest witnesses (P1, J8).
- Nobody manufactures condition a cheaply. It needs a seal that verifies under the pinned keys of the administrator that `E` needs, which only a holder of that key can sign, and the seal retires that administrator for good once a checkpoint lists it (not built yet). It frees nothing in an entry that does not need the sealed administrator (test W6 f's `R`). A thief that seals the key it stole gains only the S4 checkpoint, which removes that key; every other use of the freed vote needs the user's consent again.
- Condition b alone would not do: a witness with a stale or no head counts for stay (L2), so a fresh complete entry loses to stay until the witnesses head for it, and a network attacker can hold head messages back from a client (R-W6); every complete entry could then free votes, which ends R3. Condition b keeps the client from moving while the witnesses still head for `E`. Condition a does not depend on what the client is shown of the heads, and a seal that the client holds before the witnesses reaches them by the seal relay of the governance design (not built yet).

**Cost of the seal query.** The provisional head changes only on a head message (P8). The governance design bounds head delivery (one
verification per new counter, per-link coalescing, the per-connection request rate of ADR 0021 section 2.0), but it does not fix how
fast a witness may sign new counters. A dishonest witness that flips the client's provisional head therefore cannot raise
the number of requests in flight; it can only make the client ask a node again once that node has answered, at the rate that
node's bucket allows. Both counts are read from the log the client holds, and the governance design gives neither a number.

## 3. Consequences

### 3.1 Few member nodes, and the cost of the quorum

| Witnesses `n` | Quorum `q` (Q-W1, decided: `floor(2n / 3) + 1`) | Margin `m` (dishonest witnesses tolerated for safety) | Witnesses that may be offline or withholding while finality still progresses | With one thief-hosted witness |
|---|---|---|---|---|
| 1 | 1 | 0 | 0 | If it is the only witness, the network has no honest witness: outside A-W (see below) |
| 2 | 2 | 1 | 0 | Safe. If it withholds, nothing becomes final again, its own expulsion included (Q-W2, accepted); its expulsion reaches the gate only if the honest witness is the senior one (tie by seniority, P8); otherwise it stays a member at the gate too |
| 3 | 3 | 2 | 0 | Safe. If it withholds, nothing becomes final again, its own expulsion included (Q-W2, accepted); its expulsion reaches the gate at once from the two honest witnesses' heads (P8), unless one of them is offline (then 1 against 2: it waits for that witness); it keeps a governance-only channel (G1′) |
| 4 | 3 | 1 | 1 | Safe and live; its expulsion becomes final without its vote |
| 5 | 4 | 2 | 1 | Safe and live |
| 7 | 5 | 2 | 2 | Safe and live |

**The cost of Q-W1 (c), in two cases.** An honest witness that is offline: for `n` up to 3 finality waits until it returns, so joins (G3), the `pnet` key switch (K2) and pruning wait (accepted with Q-W1). A thief-hosted witness that withholds while fewer than `q(n)` honest witnesses remain stops finality for good, its own expulsion included (R-W11; accepted by Q-W2, section 4.3). In both cases removals act at the gate as soon as the expelling entry is the provisional head (P8): at once while the online honest witnesses outnumber the dishonest and offline ones, by seniority at a tie, and otherwise when the offline witnesses return (not built yet, G1). An honest witness offline at `n` up to 3 no longer limits the provisional head to one entry per offline period: head messages need no epoch. The administration screen warns while the network has fewer than four witnesses. The rejected option (a), more than half, would read `q = 2`, margin 0, in the row `n = 3`: one thief-hosted witness could make two siblings final in a race (D1). Section 4 records every option.

- **Expelling a witness.** The expulsion is finalized by the counted set before it, the expelled witness included (WS5, J2). With G1′ an honest expelled witness votes; a withholding one blocks only while the others are fewer than `q(n)`. Administrators who plan to remove a witness can grant witness status to another node first, while the witness to be removed still votes, so that the others stay at least `q(n)`; this does not help once that witness withholds.

- **The thief's own nodes alone never make a head final** while they are at most `m(n)`, which is below `q(n)` (P3). A thief comes to hold a quorum of witnesses only by acting first as the sole administrator (granting its nodes witness status and finalizing those grants, or expelling honest witnesses; the honest witnesses vote for such entries, because they do not judge content). That is the residual R1 of ADR 0023 (R-W3).
- **One witness** (the creator's node alone, the state of every new network): it decides by first sight. While it is offline nothing becomes final, and the provisional head follows O1 to O5 (no witness information, R-W4).
- **Choosing witnesses.** Administrators decide which nodes are witnesses (WS2, WS3): always-on nodes as witnesses, laptops as members without witness status, so that finality does not wait for a node that sleeps. The administration screen shows the witness set, the quorum, and how many witnesses may be offline (not built yet).

### 3.2 One administrator, and the same key behind two operations

One administrator, the user's replacement "replace `A` by `A′`" (`R_u`) and the seed holder's "replace `A` by `T`"
(`R_t`), both approved by `A` alone:

| Situation | Outcome at every node, in both arrival orders |
|---|---|
| `R_u` reaches the witnesses first and becomes final | `R_u` stands for good. `R_t` is a sibling of a final entry and is refused before signature work, however long the seed holder makes its branch |
| `R_t` wins the witness weights or the quorum first | `R_t` stands: the seed holder acted first (ADR 0023 R1, unchanged) |
| The witnesses split | Not built yet: the side with more latest heads (then by seniority) is chosen and finalized |
| No witness online when both are published | The provisional head follows O1 to O5 (no witness information): the seed holder wins provisionally, as without witnesses. The first witness to come back receives both in one batch and heads and votes by H4 (batch rule). The handover counts as done only when the client shows it final |
| `A`'s seal reached the witnesses before `R_u` was justified | `R_u` gets no honest vote (not built yet); governance freezes. Pending Q3(b) changes what clients approve, not what witnesses vote |
| No witness ever online | The order decides; the seed holder wins once it extends its branch (ADR 0011 §2.7, test 19) |

**The same key behind two operations** (requirement 7, any number of administrators): the same table, with "the first
one the witnesses saw" in place of `R_u` and `R_t`. A final entry wins against a conflicting operation signed by the same
key, in both arrival orders.

**A key that was once decisive** (the creator's key at the first heights, or any key that alone met a threshold): a
sibling that its holder signs at a height whose entry is final is refused before signature work, at every node and
however tall its branch. G1-a is closed for every height that was final before the theft, under A-W.

### 3.3 Per-actor threat table (abuse cases)

"Before" is the governance log of the governance design, without witnesses. "After" is with this ADR, under A-W unless the row says otherwise.

| Actor | Before | After | Still cannot (after) |
|---|---|---|---|
| Seed holder of a key that was decisive at an old height (the creator) | Rewrites history from that height: a sibling and a taller branch (G1-a) | Nothing below the last final entry; acts as that administrator wherever it still is one (R1) | Make a sibling of a final entry canonical or final; reach it with any branch length |
| Seed holder of the sole current administrator | Wins every conflict: out-extends (O1), grinds O5 | Wins only an operation that reaches the witnesses first (R1); wins provisionally while no witness is online (R-W4) | Undo a handover that is final; win by extending its branch later |
| Seed holder of a sealed sole administrator (G1-b) | Signs entries that omit the seal (S5), adds an administrator, admits `N` again, rewrites history | Before the seal reaches the witnesses: a race. Afterwards: nothing | Make an entry that needs the sealed key the provisional head or final once the witnesses hold the seal; break the freeze |
| Seed holder of one of several administrators | Chooses which of two honest-approved operations stands (R11), for any `n` once someone moves | Chooses only where no witness has voted yet, or where it controls the witness plurality | Change a final entry; give its admissions witness status alone (WS2) |
| Malicious administrator that equivocates | Two complete siblings; the order picks | The witnesses pick the first they saw; finality | Make both final |
| Honest administrator that moved its vote (R3) | Its earlier approval can complete a conflicting pair that a seed holder steers | The witnesses decide; a later sibling completed by its stale approval loses. A vote that moved past an entry left out for a seal (not built yet) un-freezes governance; the earlier approval completes nothing that an honest witness holding the seal votes for | — |
| Thief-hosted witness, at most `m(n)` of them | No role in governance (relay only) | One vote and one head each; double votes are proven (evidence, no effect on finality); two heads with one counter count for none in the provisional head while that counter is its greatest; breaks exact ties only if senior; can withhold, which stops finality for good, its own expulsion included, while fewer than `q(n)` honest witnesses remain (any such witness while `n` is at most 3; Q-W2) | Finalize alone (P3); make two siblings final (P1); stay connected beyond the governance-only channel once its expulsion is the provisional head (G1, G1′, P8; at `n = 2` only if the honest witness is senior) |
| Honest witness being expelled | — | Keeps a governance-only connection and votes until its expulsion is final (G1′) | Receive a new key or data (K1) |
| Dishonest witnesses beyond the margin | — | Can make two conflicting entries final in a race; every node detects it (J8); the violators are proven (P1); governance freezes; new network (R-W1) | Hide it |
| Node admitted with a stolen key (threshold 1) | A member | A member without witness status where the network has two administrators or more; in a one-administrator network, a witness only after an entry listing it is final, never voting below it (not built yet) | Vote for the entry that admitted it; vote at final heights |
| Host that reads a node's disk (node key stolen) | Controls that node (threat model §2.8) | A dishonest witness, counted in A-W | Derive any other witness key; get a witness from a seed |
| Remote owner of an honest witness node (a seed holder before the reclaim) | Administers the node (ADR 0023) | The same administration, which has no vote action; can starve its connections (R-W10) | Make the node vote, choose, delay a vote, or export the key |
| Network attacker controlling delivery | Changes the order in which entries arrive | Makes some honest witnesses see its sibling first; delays epochs (R-W6) | Make two entries final under A-W; make a node accept a vote outside the counted set |
| Non-member, relay, bridge, client | — | Nothing: votes are network-bound and need a counted witness | Vote, or replay a vote into another network |
| New or restored member | Validates the log from genesis | Validates it and the certificates; receives keys only at finality (G3); a restored witness votes above every epoch it finds (H6) and above any intent an honest witness returns to it (H10); with the dishonest witnesses exactly at the margin an undeclared restore race can stay open (R-W12) | Be handed a key by an admission that can still lose |
| User of a sole administrator, handing over | Loses every conflict to the seed holder | Wins if the handover is final first; the client shows "waiting for witnesses" until then | Win by acting second (R1) |

### 3.4 Residual risks

| # | Residual | Mitigation |
|---|---|---|
| R-W1 | Dishonest witnesses beyond the margin `m(n)` of one counted set can make two conflicting entries final in a race | Detected by every node that sees both certificates (J8); the violators are proven by their votes; governance freezes at the last common final entry; the exit is a new network. The margin follows from the decided quorum (Q-W1): 1 for `n` = 2 and 4, 2 for `n` = 3, 5 and 7 |
| R-W2 | Liveness: finality needs `q(n)` honest witnesses online; with the decided quorum every witness is needed for `n` up to 3 (cost accepted, Q-W1): a three-witness network with one witness away gets no finality while it is away (no joins, no key switch, no pruning; removals still act at the gate). With H10 each vote also needs `q(n) − 1` other witnesses reachable at the moment it is signed, which turns "`q(n)` votes over time" into "`q(n)` witnesses reachable at once": no cost with always-on witnesses, about none added for `n` up to 3 (Q-W1 already needs all of them), and a lasting cost under churn for `n` from 4 up. Measured (exploratory model v3.1, before the model check W-S; runs three times longer than usual so latency is not counted; the metric is the share of runs that reach any finality beyond genesis): about 12 % fewer when each node is offline about a tenth of the time, about 25 % fewer at a third (model v3 before the one-intent-per-epoch fix: 14 % and 40 %) | Option (1) of Q-W3: always-on guidance for witnesses and a warning on churning witnesses (not built yet); the model check W-S evaluates store-and-forward signed acknowledgements (option (2)); the provisional head keeps working on head messages (removals act as soon as the online honest witnesses outnumber the dishonest and offline ones, P8); the screen shows who is missing |
| R-W3 | Acting first (ADR 0023 R1 unchanged): the holder of the sole administrator key whose operation reaches the witnesses first wins, including granting its own nodes witness status or expelling honest witnesses | Hand over first (not built yet); at least two administrators on separate accounts; the key-exposure signal on unrecorded approvals (not built yet) |
| R-W4 | No witness online when conflicting entries appear: O1 to O5 decide provisionally until a witness votes, and that witness then receives both in one batch | The client treats an operation as done only when it is final; administrators keep a witness online |
| R-W5 | An exact tie is broken by seniority: the senior witness's host decides; within one granting entry the `PeerId` order can be ground by whoever generated the key | The genesis node is unique and first; a tie needs an exact split |
| R-W6 | A scheduler that controls delivery can delay convergence indefinitely (no message-only protocol avoids this) | Gossip over every member connection; the model check measures convergence under adversarial delivery |
| R-W7 | Votes and head messages show members which witnesses are online and when | Members already see each other's connections; threat model section 2 row (section 7) |
| R-W8 | Between an expulsion on the provisional head and its finality, the expelled node still knows the current `pnet` key (outer layer, rendezvous records) | The gate refuses it at once (G1′ keeps only governance); the window is two epochs of votes while the quorum votes, and does not close in the case of R-W11 |
| R-W9 | A seal that reaches the witnesses after an entry that needed the sealed key was justified does not undo it | By design (P2); hand over first, seal second (not built yet) |
| R-W10 | A node's remote owner can starve its witness of connections through connection limits; with H10 that also stops its votes (acknowledgements need links to `q(n) − 1` witnesses) | Liveness only; W-12 (not built yet) makes the node keep its witness links and refuse limits that leave no room for them; the reclaim of ADR 0023 ends it |
| R-W11 | A thief-hosted witness that withholds while fewer than `q(n)` honest witnesses remain stops finality for good, its own expulsion included (any such witness while `n` is at most 3): no join, key switch, witness grant or pruning in that network again, and the expelled thief keeps the current `pnet` key | Accepted (Q-W2, option (A), §4). The administration screen warns while the network has fewer than four witnesses that one dishonest witness can stop finality for good. The gate refuses it as soon as its expulsion is the provisional head (with two honest witnesses online at `n = 3`; at `n = 2` only if the honest one is senior), but it keeps the governance-only channel and its head weight for good and sees all later governance data (G1′); administrators keep at least four witnesses (§3.1); the exit is a new network |
| R-W12 | **Restore race, what stays open** (Q-W3, option D, H10). A restore race is a vote that reached no honest node, followed by a restore of an older backup. (i) **An undeclared restore with the dishonest witnesses exactly at the margin (`b = m(n)`) can stay undetected**: the dishonest witnesses and the honest ones that missed the lost intent supply the acknowledgements; for example `n = 4` with one thief, `n = 5` with two. (ii) **For any restore, declared or detected, nothing closes it where no honest witness need hold the lost intent (`b ≥ q(n) − 1`)**: a one-witness set (`n = 1`), `n = 2` with one thief, `n = 3` with two dishonest witnesses. In both cases the restored witness can sign a conflicting vote, A-W breaks, and two conflicting entries can be final; every node detects it (J8) and the exit is a new network | Operator rule (not built yet): never restore a witness's data directory from a backup; after a loss of state, expel the node and admit it again with a new key; a restored backup must be declared with the host command (then H10 c closes case (i)). Measured (exploratory model v3.1, before the model check W-S; 2 000 runs with frequent restores and floor attacks): 25 margin breaches without H10, none with it, no conflict (model v3 had one, `n = 3` with two dishonest witnesses, case (ii)); in the long churn runs, 3 breaches with H10 against 13 without, all case (ii) (two in a one-witness set, one at `n = 2` with a thief). H9 re-signs a reused head counter at once. **Closer: PS-1087 (milestone M3), the work that detects an undeclared witness restore and re-runs the finality model at Gate M3; accepted on 2026-11-08.** Case (i) is fixable for a restore of the data directory alone: a monotonic witness counter kept outside the data directory (the OS keystore through `pigeon-platform`) is checked at start, and a data directory behind the counter is treated as a declared restore, so H10 c applies the strong wait. A restore of the whole host (a snapshot that rolls back the keystore and the data directory together) leaves the counter and the data directory in step, so it is not detected and stays under the operator rule above (not built yet). Case (ii) is quorum arithmetic (`b ≥ q(n) − 1`) and no fix can exist: that work re-runs the W-S model on the final code at Gate M3, records the numbers in its report, and the warning of R-W11 stays |

## 4. Alternatives rejected, and the decided questions

### 4.1 Rejected designs

- **A quorum of more than half with no margin** (the wording of option B in ADR 0011 §2.7): D1. One thief-hosted
  witness can make two siblings final when `n` is odd. Option (a) of Q-W1, rejected.
- **"Never attest two siblings at one height" with no later round:** D2. Any split freezes finality for good.
- **Local finality (option C of ADR 0011 §2.7):** the choice would depend on arrival order, and the network would split
  into groups with different member sets.
- **Seal acknowledgements counted in validity** (a seal "witnessed" by a quorum voids the sealed key's approvals in
  validity): validity would depend on votes and change after the fact. The witnesses' refusal (not built yet) gives the same
  effect through the fork choice, and validity stays a function of ancestors and checkpoints.
- **Counting witnesses per owner account:** an admission records the owner account at admission and a reclaim never
  updates it (not built yet; ADR 0023 R7), and a thief creates accounts.
- **A separate witness key registered at admission:** adds a binding statement and a key to revoke separately; the
  per-network key already authenticates the node and is pinned by its admission.
- **Rounds with timeouts (Tendermint, PBFT view change):** need a timer value, which the governance design does not give and the log
  avoids; FFG with epochs paced by messages needs none.
- **Witnesses that judge content** (refusing entries that expel or grant many nodes): needs a value; a thief that acts
  first stays under any cap over time.
- **Only administrators' nodes as witnesses:** ties the witnesses to the administrator set that G1 must escape, and
  shrinks the counted set.
- **Discounting an equivocating witness in justification:** finality would be lost when evidence arrives later (H8).
- **The first version's counted set** (the base taken from the finalized points the node knows, with a no-spanning
  rule): not monotone; a late vote can finalize a newer base, raise the quorum of an already counted link and take
  finality back after the node acted on it (reproduced by the checker of §2.3).
- **Votes that name a finalized base, counted over the base's set, with or without Casper's rear-set quorum:** unsafe
  against honest witnesses with a stale view (directed cases of §2.3). With J2's crossing rule added, a named base would
  add nothing (every valid base gives the set in force at the target), so votes name none.
- **Not counting a witness for its own expulsion** (or any rule that discounts the nodes an entry removes): with two
  witnesses `{H, N}`, `X` (expels `N`) is final by `H` alone and `Y` (expels `H`) by `N` alone, with no rule broken;
  with three, the margin of an expelling entry drops to zero. Kept out of Q-W2's options for that reason.
- **Unanimity of the witnesses** (option (d) of Q-W1): one offline or withholding witness stops finality for good.

### 4.2 Q-W1: the witness quorum (decided by the project lead, option (c))

The governance design gave no value for `q(n)`. It decides how many dishonest witnesses finality survives (margin `m = 2q − n − 1`) and
how many witnesses may be offline while finality still progresses (`n − q`). Values for `n` = 1 to 7:

| Option | `q(n)` | Margin | Offline tolerated | Verdict |
|---|---|---|---|---|
| (a) more than half | `floor(n / 2) + 1` | 0 for odd `n`, 1 for even | 0, 0, 1, 1, 2, 2, 3 | Rejected: one thief-hosted witness can make two siblings final when `n` is odd (D1) |
| (b) Byzantine-standard size for `f = floor((n − 1) / 3)` | `ceil((n + f + 1) / 2)` | 0, 1, 0, 1, 2, 1, 2 | 0, 0, 1, 1, 1, 2, 2 | Rejected: margin 0 for `n` = 3, the setting of Exploit A |
| (c) more than two thirds | `floor(2n / 3) + 1` | 0, 1, 2, 1, 2, 3, 2 | 0, 0, 0, 1, 1, 1, 2 | **Chosen** |
| (d) all witnesses | `n` | `n − 1` | none | Rejected: one offline or withholding witness stops finality for good |

Reason for (c): security before liveness, and it is the only one of (a) to (c) that survives one thief-hosted witness at
every size. Its liveness cost falls on joins, key switches and pruning, not on removals, which act at once (P8). The cost
(every witness online for finality while `n` is at most 3) is accepted; administrators choose always-on witnesses.

### 4.3 Q-W2: a withholding thief-hosted witness (decided by the project lead, option (A))

A thief-hosted witness that withholds, while fewer than `q(n)` honest witnesses remain (any such witness while `n` is at
most 3), stops finality for good, including its own expulsion (R-W11). The cost accepted with Q-W1 covered an offline
witness that comes back, not this. No rule that keeps the margin of Q-W1 avoids it: finalizing an expulsion at `n = 3`
without the expelled witness is a quorum of 2 of 3, margin 0 (D1), and discounting removed witnesses is unsound (section
4.1).

- (A) **Accept** (chosen): keep `floor(2n / 3) + 1` everywhere; honest expelled witnesses vote over G1′; the gate refuses
  an expelled thief at once and the provisional head follows the honest witnesses; the screen warns while the network has
  fewer than four witnesses; the exit is a new network. No safety property changes; the loss is liveness and the outer
  `pnet` layer in that network. Reason: security first, and the trap needs a dishonest witness in a network of three
  witnesses or fewer, against which administrators have a direct mitigation (a fourth witness).
- (B) Accept, plus a settled state for keys and joins only (the key switch K2 and join delivery G3 act on an entry on the
  provisional head that carries the latest votes of more than half of `W(F)`): the expelled thief would lose the `pnet`
  key and the network could still admit members, but those effects would rely on fewer than half of the witnesses being
  dishonest, a weaker assumption than A-W, and the design would gain a second state to build and test. Rejected.
- (C) More than half while `n` is at most 3 (`q(3) = 2`): finality survives one withholding witness at `n = 3` (not at
  `n = 2`), but one thief-hosted witness can then make two siblings final in a race at `n = 3` (D1). Rejected.

### 4.4 Q-W3: the restore race (decided by the project lead, option (D))

A witness signs a vote that reaches only a dishonest witness, then its data directory is restored from an older backup and
it signs a conflicting vote (R-W12). One race uses up one unit of the margin; with a thief-hosted witness at the margin
(`n` = 2 or 4), two races, or a one-witness counted set, A-W breaks and two conflicting entries can be final (J8 detects;
the exit is a new network). No rule closes it in a one-witness counted set, because nobody else holds the forgotten vote;
with `n = 2` and a thief none closes it either.

- (A) Accept and give operators the guide (never restore a data directory from a backup; after a loss of state, expel the
  node and admit it again with a new key). Measured (an earlier model run than v3.1, 2 000 runs with frequent restores): 19 margin
  breaches, no conflict. Rejected as the only measure.
- (B) Skip one epoch after every start (first vote at `e* + 2`): 9 breaches, does not close it; with `n` up to 3 an epoch
  cannot open without that witness, so a restarted witness never votes again. Rejected.
- (C) Acknowledged intent with a strict restart after every start: before signing a vote the witness puts its intended
  source and target epochs in a head message and waits until `q(n) − 1` other witnesses hold it (one more round trip per
  vote, no new value); after every start it votes only once `min(q(n), n − 1)` other witnesses have answered with what
  they hold of its latest head. By quorum intersection this closes the race while the dishonest witnesses stay within the
  margin for `n` from 4 up. Measured: 1 breach and 1 conflict in 2 000 runs, both in a one-witness counted set. Cost: for
  `n` up to 6 every restart waits for all other witnesses, so one offline or silent witness blocks a restarted one.
  Rejected.
- (D) Acknowledged intent always, the strict wait only after a declared or detected restore (**chosen**, written as H10):
  the same safety as (C) for declared or detected restores and no wait on ordinary restarts. The stored intent floor per
  witness means a restored witness learns it is behind from refusals at any time, so a restore is detected and not only
  declared. The wait is the strong one, `min(q(n), n − 1)` answers, accepting that a silent dishonest witness can hold a
  restored witness back (H10 e). Reason for (D): it closes the race wherever a rule can, and turns the rest into an operator
  rule. Measured, in the same earlier run: 1 breach, in a one-witness counted set.

**Cost of H10, decided (option (1)):** every vote needs `q(n) − 1` other witnesses reachable at once, a lasting finality
cost under churn (R-W2). It is accepted for now, with always-on guidance for witnesses and a warning on churning
witnesses (not built yet). The model check W-S evaluates option (2), store-and-forward signed acknowledgements (an
acknowledgement as a node-key object of its own domain, relayed and stored by members, counted the same way, with no need
for the witnesses to be reachable at once), and reports its figures beside option (1). The ADR stays Proposed until W-S
passes.

## 5. Required tests and mutation controls

Each scenario runs on several simulated nodes and witnesses, with entries, votes and seals delivered in both orders (in
every drawn permutation for the property tests). It asserts the same final entries, the same provisional head and the
same gate set on every node. The quorum function is a parameter of the test harness; every test runs with the decided
quorum `floor(2n / 3) + 1` (Q-W1), and W7 also with option (a) as its negative control.

- **W1. Exploit A with witnesses (ADR 0011 test 1 f, concrete).** One administrator `A`; witnesses: `A`'s node
  (genesis), `H2`, `H3` and the thief-hosted `N` (`n = 4`, `q = 3`). `X` expels `N`; `N` withholds; `X` becomes final
  with the three honest witnesses. The seed holder signs a sibling of `X` with `A`'s key and extends it by 1 000 entries:
  refused before signature work (counting verifier: zero verifications) at every node; the provisional head, the final
  entries and the gate set do not change; `N` stays outside the gate. Variant `n = 3` (`A`'s node, `H2`, `N`): `N`
  withholds from before a routine entry `Y` until after `X` (expels `N`, child of `Y`), `X` never becomes final (R-W11
  asserted, Q-W2 (A)), `X` is the provisional head from the two honest head messages, the gate excludes `N`,
  and the seed holder's sibling gets no honest vote and never becomes the provisional head.
- **W2. Exploit B with witnesses.** `A`, `B`, `C`; `A` and `C` expel `N` at `X`, final; `A` sealed later; `B`'s sibling
  of `X`, with any checkpoint: refused (sibling of a final entry) and, before finality, never the provisional head.
- **W3. One administrator, replacement against replacement** (not built yet; ADR 0023 R1): `R_u` reaches at least `q(n)`
  witnesses first: `R_u` final and `R_t` refused, both arrival orders at every non-witness node; `R_t` first: `R_t`
  final (the residual asserted); no witness online when both appear: O1 to O5 decide provisionally (asserted), then the
  first witness back heads and votes by H4 (batch rule).
- **W4. A key that was once decisive.** A history in which `A` alone met the threshold at heights 1 to 10, all final,
  and later three administrators; the seed holder of `A` signs a sibling at height 3 and a branch longer than the spine:
  refused before signature work everywhere.
- **W5. G1-b.** Sole administrator sealed without handover; the seal held by the honest witnesses; the seed holder's
  entries that omit the seal: no honest vote, never the provisional head (stay wins), never final; the freeze holds.
  The same entry final before the seal arrived: it stays. A witness whose intent for such an entry was acknowledged
  before the seal reached it, but not yet signed, lets the intent lapse (H10 a).
- **W6. Seal against replacement, and against an honest entry that needs the sealed key.** One administrator `A`;
  witnesses `A`'s node, `H2`, `H3`, `H4` (`n = 4`, `q = 3`); cases a to c also with `H4` replaced by a thief-hosted
  witness that keeps heading and voting for the seed holder's entry.
  - a. Seal witnessed first: the replacement that needs `A` gets no honest vote.
  - b. Replacement justified first: the seal changes no vote (H3, H4 c), the replacement becomes final, and every node
    drops the seal once the replacement is final (not built yet; rule "Seal keeping", section 2: `A` leaves the keeping set).
  - c. **The provisional head already follows the replacement**. The seed holder's replacement `R_t`
    (replace `A` by `T`, approved with `A`'s key, checkpoint without the seal) holds the latest heads of three of the
    four witnesses, so it is the provisional head at every node, and it is not justified, when `A`'s seal reaches one
    member node. Expected: **the seal wins and the witnesses keep filtering.** Every node keeps the seal although `A`
    is not an administrator after the provisional head, verifies it once (counting verifier: one verification per node,
    no drop before verification) and relays it; each honest witness that receives it leaves `R_t` out of its head (H4
    c), lets an unsigned intent for `R_t` lapse (H10 a) and re-signs its head at stay at `R_t`'s parent (H9); `R_t`
    loses the provisional head to stay at every node and never becomes final. The filtering holds after restarts,
    after a sync from a peer that still heads for `R_t`, against `R_t` sent again and against entries the seed holder
    signs above `R_t`: no honest witness votes for `R_t` or anything above it, and the seal stays kept at every node.
    Both orders of the seal against the last head message for `R_t`. **Read-back** (path 6 of ADR 0022 section 2.7):
    while `R_t` holds the provisional head, `A`'s seal is held for the witnesses only at every node, and the read-back
    answer (by `A`'s `account_id`) of any member node carries it. The honest witnesses' re-signed heads are held back
    from every member node the client may read back from until the client has its first read-back answer, so that node
    still heads for `R_t` when it answers, and the assertions that follow are on that first read-back: `A`'s client counts the
    answer as read back, with no hand-over after it, and shows the network "delivered", not "frozen" (the administrator
    set after `R_t` holds `T`); it shows "frozen" once `R_t` loses the provisional head. The same run with `R_t`
    justified before the seal arrives ends as b, and the client shows "lost" once `R_t` is final.
  - d. The closing state's replacement under the S4 exemption (pending Q3(b)): final if it is justified before the
    witnesses hold the seal, and otherwise not.
  - e. **An honest entry that needs the sealed key** (ADR 0011 §2.7 tests 1 a and 2 a with witnesses; not built yet,
    R19). Exploit A's `X` (expels `N`, approved by `A` alone) and Exploit B's `X` (administrators `A`, `B`, `C`; `X`
    approved by `A` and `C`): with `A`'s seal reaching the witnesses before `X` is justified, timed by the owner and by
    the seed holder, `X` gets no honest vote, loses the provisional head and `N` is back in the gate set; with the seal
    after `X` is justified, `X` becomes final and `N` stays outside the gate. No exemption is added to make ADR 0011
    tests 1 a and 2 a pass with witnesses.
  - f. **S4 on the replaced-administrator branch** (not built yet). Administrators `A`, `B`, `C`;
    witnesses `H1` to `H4` (`n = 4`, `q = 3`). `B` and `C` replace `A` by `A′` at height `h` (`R`, approved by `B` and
    `C`, checkpoint without `A`'s seal; `R` does not need `A`'s approval, so H4 c never applies to it). `R` holds the
    provisional head and is not justified when `A`'s seal reaches the member nodes and `B`'s client (as a contact of
    `A`, not built yet). Expected: every node keeps the seal, held for the witnesses (`A` is an administrator after
    `F`), and lists it nowhere; `B`'s client proposes no checkpoint for it and approves at `R` `C`'s operation, whose
    checkpoint omits it (no checkpoint above `R` can list it, V5); the operation completes with `B` and `C` and becomes
    final after `R`; every node drops the seal once `R` is final (`A` leaves the keeping set). Both orders of the seal
    against the last head message for `R`: with the seal first it is pending until `R` holds the provisional head (`B`'s
    client proposes no checkpoint at `h`: `R` is complete there, R3), and held for the witnesses after. The same with
    two administrators `A` and `B` and the handover `R` (replace `A` by `A′`, approved by `A` and `B`) justified before
    the seal reaches the witnesses: `B`'s client approves above `R` before `R` is final. **The S4 check of `B`'s client,
    by epoch state** (a unit test of the check, apart from R1): a checkpoint whose parent is `R`'s parent (`A` an
    administrator after it) and that omits `A`'s seal is refused; one whose parent is `R` or above it is not refused for
    `A`'s seal.
- **W7. A thief-hosted witness in a race.** `n = 3`, one thief-hosted witness that votes for both siblings: with the
  chosen quorum, no two conflicting entries are final in any delivery permutation (property test). Negative control:
  with option (a), the same permutations produce two final siblings (the test fails as expected).
- **W8. Accountable safety (property test).** Random dishonest behaviour by at most `m(n)` witnesses, random delivery,
  witness-set changes at final entries: never two conflicting final entries. With `m(n) + 1` dishonest witnesses, every
  counterexample found carries at least `2q − n` proven violators of H1 or H2 in one counted set, and every node applies
  J8. Finality is monotone: for every vote set and every subset of it, the points finalized from the subset are
  finalized from the full set (P7). The directed cases of §2.3 (stale view by one and by two set changes, the
  late-vote case) run as fixed tests.
- **W9. Splits.** `n = 4` honest, split 2 to 2: the epochs advance, the witnesses converge by weights and seniority, and
  the chosen sibling becomes final; no honest witness breaks H1 or H2 (checked against its own store). `n = 2`, split 1
  to 1: seniority, then finality. The test asserts no H1 or H2 break and the final result, not the literal "never two
  siblings" form (a witness that has not learned of a justification may move, P5). **Catch-up:** `n = 4`, `a` and `b`
  honest, `c` dishonest and voting off target every epoch (epochs advance, nothing is justified), `d` honest and back
  three epochs behind: `d` catches up from an advance proof, and the next epochs justify and finalize with `a`, `b`
  and `d`.
- **W10. Witness-set inflation.** Two administrators: a stolen key admits 50 nodes with threshold 1: listed only as
  `0x01`; the counted set does not change; a `0x03` listing without the majority is invalid. One administrator: the seed
  holder's `0x03` nodes count only on links whose target is above the final entry that lists them. **Cap:** with
  `MAX_WITNESSES − 1` = 63 witnesses, an entry that lists one `0x03` admission is valid, and so is one with a grant of
  one, and the state after it holds `MAX_WITNESSES` (boundary case); with `MAX_WITNESSES − 1` witnesses, a grant of
  two, as a spine operation on its own, is refused at its first approval with zero verifications (counting verifier;
  grant-alone case); with `MAX_WITNESSES` witnesses, an entry that lists one `0x03` admission is invalid, and with
  `MAX_WITNESSES − 1` an entry that lists one `0x03` admission and a grant of one is invalid, both refused with zero
  verifications; a finality certificate at the cap, `2 q(MAX_WITNESSES)` votes of 515 bytes with a 255-byte
  `network_id`, fits one control-plane message with its framing; at `n = MAX_WITNESSES`, a node that holds valid votes
  from all 64 witnesses on both links ships `q(n)` = 43 per link, and the receiver accepts the certificate (full-vote
  case); a link with `q(n) − 1` or `q(n) + 1` distinct voters, or one voter twice, is refused with zero verifications;
  a link with `q(MAX_WITNESSES) + 1` = 44 votes is refused at decode before any store lookup (counting store; decode
  case); a certificate whose `C(T)` the node does not hold costs zero verifications, is not kept, and is accepted when
  sync brings it after the certificates of the set changes; a bootstrapping node that first receives, by relay, the
  certificate of a point above two set changes it does not hold yet drops it, syncs from the relaying peer and, after
  that one sync with certificates in ascending order, holds the same final entries and counted sets as its peers
  (bootstrap case); a new node whose last finality certificate has a finalizing link that targets an entry above `F`,
  and whose highest justified point lies on a kept competitor, holds after one sync the same final entries,
  provisional head and gate set as its peers (above-`F` case).
- **W11. Counted set and no spanning.** A branch's own `0x03` admissions, grants and expulsions above `F` neither vote
  nor are removed from the count until final; a link that crosses a set change that is not final is not counted (J2,
  J3).
- **W12. Gate, joins and keys on a reorganisation.** The provisional head moves from a branch `R` (which expels `H` and
  rotates) to a sibling: `H` is admitted again at the re-check; `R`'s key is never used and is wiped when the sibling is
  final; no key reaches a node that is a member only of the losing branch; an admission is outside the gate and
  receives no join bundle until final; a key switch happens only at finality.
- **W13. Pruning.** After `F` is final: approvals at heights up to `F`'s height, siblings of final entries and votes
  below `e*` are refused with zero verifications (counting verifier); a node bootstrapped from the shipped certificates
  computes the same final entries and counted sets.
- **W14. Progress rule with witnesses** (ADR 0011 test 14 with witnesses): `Q1` completes first and the witnesses vote
  for it; `A` later completes `Q2` with `C`'s earlier approval: `Q2` loses the provisional head and is refused once `Q1`
  is final; a client refuses to approve at heights up to the last final entry.
- **W15. Batch arrival.** A witness that receives two unvoted siblings in one batch takes the one with more latest
  heads, then seniority, then the batch order; never O4 or O5 (negative control: choosing by O5, with O5 favouring the
  thief's sibling, makes this test fail).
- **W16. Key lifecycle.** A witness restored from a backup older than its last vote never breaks H1 or H2 (H6), and
  raises the H7 alert when it sees its own unrecorded vote; a reclaim changes neither the witness set nor the node's
  votes; no administration action of the node can trigger, block, choose or export a vote (API surface test).
- **W17. Bounds and cost.** Votes from a non-witness, on unknown entries, outside the epoch window, or a third vote for
  one target epoch: zero verifications; a second different vote: one verification, kept as evidence; dishonest-only
  votes at `e* + 1` cannot open the next epoch; at most four votes kept per witness through a long split; an advance
  proof above `e*` costs at most `q(n)` verifications, one at or below `e*` is dropped unverified. **Head flood:** one
  witness signs heads far above the per-link rate (rising counters, alternating entries): honest votes and heads are
  still delivered, and each link's head backlog stays at most one per witness plus evidence pairs (not built yet, per-link
  coalescing). **Batches at the cap:** `MAX_WITNESSES` witnesses, each with its latest head, an evidence pair and a
  floor head (122 880 bytes of heads), and four votes each (131 840 bytes): the connect exchange and sync send only
  messages of whole objects of at most 64 KiB, and a new node and a stale node end with the same latest heads, floor
  heads, evidence pairs, votes and provisional head as their peers (not built yet).
- **W18. Canonical form.** A wrong `network_id` length, a non-canonical `PeerId`, trailing bytes, heights or a previous
  id that do not match the held entries, a small-order key or `R`, a non-canonical `S`: refused. Domain tests in
  `crates/proto/src/signing_domains.rs` ([A19]) cover the new domain.
- **W19. Few member nodes.** `n` from 1 to 4 with zero or one thief-hosted witness, as in the table of §3.1: safety in
  every case; liveness exactly as the table states; the thief's nodes alone never finalize.
- **W20. The same key behind two operations** (requirement 7), both arrival orders, any number of administrators.
- **W21. Quiet witnesses.** No vote is sent while the head is final; epochs advance only with `q(n)` voters.
- **W22. Expelling one witness** at `n` = 2, 3 and 4. An honest expelled witness votes over its governance-only
  connection and the expulsion becomes final. A thief-hosted one that withholds: final at `n = 4`; never final at `n` =
  2 and 3 (R-W11 asserted, Q-W2 (A)); the screen shows the warning while there are fewer than four witnesses. In every case the expelled node gets no new key and nothing but governance
  messages.
- **W23. A seal does not freeze finality.** Two administrators `A` and `B`; the last final entry was approved by both;
  `A`'s seal reaches the witnesses; `B`'s checkpoint that lists the seal is voted final. An entry that needs `A` and was
  justified before the seal arrived becomes final; one that was not yet justified gets no honest vote. When `B` had
  approved that entry, `B`'s vote moves by the relief from R3 (section 2.8) and the checkpoint is still voted final (W27 b).
- **W24. Crossing a set change.** A link whose target is above a set-changing entry that is not final, or whose source
  is below a final one and target above it, does not count; the entries above it are voted only once it is final, and a
  laggard's vote counts over the set in force at its target.
- **W25. Provisional-head liveness without the quorum.** `n = 3` `{G, H2, N}`, `N` withholds from before a routine
  entry `Y`; `X` (expels `N`) child of `Y`: `X` becomes the provisional head and the gate closes `N` (governance-only
  channel left). `n = 3` honest with `H3` offline: two removals in a row both reach the provisional head and the gate.
  `n = 3` with `N` withholding and `H3` offline: the removal waits (1 against 2) and acts when `H3` returns. `n = 2`:
  the removal acts if the honest witness is senior and not otherwise (asserted). Head counters: a lower or equal
  counter is dropped unverified; two heads with one counter count for none. **Restart and late join:** a node that
  restarts with its store, restores an old snapshot, or joins after the heads were sent computes the same provisional
  head and gate set as its peers after one exchange; an old honest head replayed by a dishonest peer is dropped by a node
  that holds a newer one and replaced at the next exchange by one that does not. **Structural stay**:
  `n = 5`, `Y` final by votes that target `Y`, all honest witnesses head for `X` (expels `N`, child of `Y`) before some
  node learns that `Y` is final, `H4` offline: at every node, also one that learned the finality after the heads, `X`
  is the provisional head (heads in `Y`'s subtree count there, whatever their arrival time).
- **W26. Restore race** (H10). A witness's vote reaches only a dishonest node, then its data directory is restored from
  an older backup. Cases: the witness signs an ordinary head between the vote and the crash (the intent floor still
  refuses the restored witness's different intent); the honest holders are offline while the restored witness's counter
  climbs past the lost one (it cannot collect its acknowledgements without them while `b < m(n)`); the same epochs with
  another target (refused: the digest differs); detection at any time from an own head, an own vote or a refusal, and no
  detection from a refusal of its own older request in flight; a declared restore at `b = m(n)` (`n = 4` with one
  thief) closed by the strong wait; an undeclared one there left open, and `n` = 1, 2 and 3 at `b ≥ q(n) − 1` left open
  (R-W12 asserted). **Floor attacks:** a member that sends a bare or forged floor (target epoch `2^63`) for every witness
  in the connect exchange or in sync: rejected, no floor moves, finality continues; a dishonest witness that refuses
  with a forged floor head: rejected, no detection; a dishonest witness that replays a genuine old intent head of the
  requester in a refusal or an answer: below its own floor, no detection; an acknowledger that crashes right after
  acknowledging keeps the floor it stored before sending. Bound: an ordinary restart never waits; a silent dishonest witness holds back only restored
  witnesses. Head flood during the restore: votes, acknowledgements and answers still delivered.

- **W27. A vote moves past a complete entry left out for a seal** (the relief from R3, section 2.8).
  Witnesses `H1` to `H4` (`n = 4`, `q = 3`); every case in both orders of the seal against the last approval and
  against the last head message, at every node.
  - a. **A thief's entry co-approved.** Administrators `A`, `B`, `C`. The seed holder of `A` proposes `X` at height `h`
    (parent `P`, checkpoint without `A`'s seal); `C`'s user approves it, so `X` is complete with `A` and `C`; `X` is not
    justified when `A`'s seal, signed by the owner, reaches the witnesses and the clients of `B` and `C`. Expected:
    the honest witnesses leave `X` out (H4 c), `X` loses the provisional head to stay at `P`; `C`'s client relieves `X`,
    hands the seal to its gateway and moves, without user action and in a higher round, to the checkpoint that S4
    proposes at `P` and that lists the seal; `B`'s client approves it without user action; it completes with `B` and
    `C` (more than half of two after the checkpoint) and becomes final, and `X` is then refused as a sibling of a final
    entry. `C`'s client does not approve a new version of `X`'s operation without its user (R2 does not apply across
    the relief); when its user approves one, it lists the seal and needs `B`. The same with `X` an honest entry
    approved by `A` and `C` (W6 e's Exploit B), the seal timed by the owner and by the seed holder. The same with `C`
    not a contact of `A`: `C`'s client learns the seal only from the seal query to member nodes (not built yet), first from a
    gateway that answers "none", then from another member node, and moves as above. The same when the gateway answers
    with seal bytes that fail S1 (a corrupted ML-DSA signature, or a non-canonical encoding), and when the gateway
    never answers: `C`'s client asks another member node without waiting and moves as above. And the
    bounds of the query round (not built yet): with no member node keeping a valid seal of `A`, `C`'s client asks each member
    node at most once per change of its provisional head or per start, asks nothing more once every one has been asked
    until its provisional head changes or it starts again, moves no vote meanwhile, and moves as above once its gateway
    hands it the seal with the governance updates; and with a dishonest witness flipping `C`'s provisional head
    between answers, no member node ever holds more than one unanswered request of `C`'s client for `A`.
  - b. **A handover approved by both, seal first.** Administrators `A` and `B`; the handover `R` (replace `A` by `A′`)
    approved by `A` and `B` is not justified when `A`'s seal reaches the witnesses and `B`'s client: `R` loses to stay;
    `B`'s client relieves `R` and moves without user action to S4's checkpoint listing the seal; it completes with `B`
    alone and becomes final; `B`'s user adds `A′` at the next height (W23).
  - c. **The move stays refused (R3 holds)** when: the client holds no seal while `X` loses to stay because the
    witnesses' heads are stale or held back from that client (condition b alone); the client holds the seal while `X`
    is still the provisional head (the witnesses have not received the seal); the client holds a certificate that
    justifies `X` (then `X` becomes final); the held seal is of an administrator that `X` does not need (`X` approved by
    `B` and `C`, seal of `A`; W6 f's `R`); the seal fails verification under the pinned keys of `A`. And the freed vote
    goes nowhere without its user but to S4's checkpoint: a different operation `W` at `h`, proposed by `A`'s seed
    holder with `A`'s seal listed (so it needs `B` and `C`), is not approved by `C`'s client without its user.
  - d. **Justification the client does not know.** The seal reaches `C`'s client and `H1`, while `H2` to `H4`
    justify `X` (`q = 3`) before it reaches them and `C`'s client lacks the certificate: `C` moves, the checkpoint completes with `B` and `C`;
    `X` becomes final, the checkpoint is refused as a sibling of a final entry, no two conflicting entries are justified
    in one epoch or final, and `C`'s client then votes above `X`.
  - e. **A vote already cast above the left-out entry** (the ancestor clause of condition a). As a, but while `X` held
    the provisional head, `B` and `C` approved `Z` at `h + 1` above `X` (`Z` does not need `A`), so `Z` is complete;
    then the seal arrives and the witnesses leave out `X` and `Z`. `C`'s client moves at `h` by the main case (no move
    at `h + 1` while its head is at `P`); once the checkpoint at `h` holds the provisional head and is not yet final,
    `C`'s client approves at `h + 1` above it an operation its user approves, and `Z` does not block it.

**Mutation controls** (run on a private copy): use a quorum of more
than half (W7 fails); let an honest witness vote without the surround check (W8 finds two final entries with honest
witnesses only); drop J2's crossing rule (W8's directed stale-view cases and W24 fail); count a link over the set of the last
final entry the node knows instead of the set in force at the target's parent (W8's monotonicity test fails); apply the seal rule to the source or to final
entries (W23 fails); refuse advance proofs (W9's catch-up fails); close the governance-only connection of an expelled
witness (W22's honest case fails); compute L2 from latest votes instead of head messages (W25 fails); leave heads out of sync and of the exchange on
connect (W25's restart and late-join cases fail); place heads by arrival time instead of structurally (W25's structural
case fails); accept a head whose counter is not above the held one (W25's replay case fails); do not re-sign the head
after a start (W16 and W25 restart fail); queue heads without per-link coalescing (W17's head-flood case fails); sign a vote without the acknowledged intent, read
the floor from the latest head instead of the stored intent floor, or acknowledge by epochs without the vote digest
(W26's head-change and same-epochs cases break H1 or H2); accept a floor as bare values (W26's inflated-floor case stops
finality); accept a refusal whose floor head does not verify (W26's forged-refusal case stalls honest witnesses); detect
a restore from an own object the store does not hold instead of one beyond it (W26's replay case stalls honest
witnesses); send the acknowledgement before storing the floor head (W26's acknowledger-crash case breaks H1 or H2); wait for only `q(n) − 1` answers after a declared restore
(W26's declared case at the margin breaks H1 or H2); let a branch's own `0x03` admissions vote before
they are final (W10 or W11 fails); put O1 before the witness weights (W1, W3 or W4 fails); let a witness vote for an
entry that needs a key whose seal it holds (W5 fails); drop a seal whose account is not an administrator after the
provisional head instead of applying the keeping set of rule "Seal keeping" (section 2) (W6 c fails: `R_t` becomes final); answer the read-back
with pending seals only (W6 c's read-back case fails: the first read-back returns "none" and a hand-over follows); apply R3 without the relief of section 2.8 (W27 a and b fail: nothing at `h` becomes final); relieve on condition b alone (W27 c's stale-head case moves); drop condition b (W27 c's case of the seal held while `X` is still the provisional head moves); leave out the seal query (W27 a's case of `C` not a contact of `A` freezes); fall back to another member node only on "none" (W27 a's case of the gateway answering with seal bytes that fail S1 freezes); wait for each answer before asking the next member node (W27 a's case of the silent gateway freezes); ask a member node again within one round (W27 a's round-bound case counts more requests than member nodes per head change); ask a member node again while its earlier request for that administrator is unanswered (W27 a's flipping-head case finds two unanswered requests at one node); drop condition c (W27 c's justified case moves); drop the ancestor clause of condition a (W27 e fails: `C`'s client refuses at `h + 1` until the checkpoint is final); count a held seal for condition a without verifying it under the pinned keys (W27 c's case of the seal that fails verification moves); let the freed vote move without user action to any entry, not only S4's checkpoint that lists the seal (W27 c's case of `W` fails: `C`'s client approves it alone); relieve an entry that does not need the sealed administrator (W27 c's W6 f case moves); let R2 approve a version of the relieved entry's operation without the user (W27 a fails: `C`'s client approves it alone); let S4 refuse a checkpoint for any seal the client holds, also one held for the witnesses (W6 f fails: `B`'s client approves nothing above `R`); drop the S4 refusal (W6 f's epoch-state check fails: the checkpoint at `R`'s parent that omits `A`'s seal is approved); remove the stay candidate from the provisional head (W5 fails);
let the gate admit additions before finality (W12 fails); switch to a rotation's key before finality (W12 fails);
verify approvals at final heights (W13's counting verifier fails); let a witness choose by O5 at a batch (W15 fails);
drop the epoch floor of H6 (W16 fails); accept `0x03` with the admission threshold only (W10 fails); drop the V2 cap
check of WS4 and keep only the list check of WS3 (W10's `0x03` cap cases fail); drop the list check of WS3 and keep
the V2 check (W10's grant-alone case counts approval verifications); refuse at `MAX_WITNESSES` instead of above it,
`≥` for `>` (W10's boundary case fails); verify a link whose distinct voters differ from `q(n)` (W10's voter-count
cases count verifications); drop the decode cap of `q(MAX_WITNESSES)` votes per link (W10's decode case counts a store
lookup); send the connect exchange or sync as one message (W17's batches case: the message passes 64 KiB and is
refused, and the new node does not converge); ship every held vote on a link (W10's full-vote case at `MAX_WITNESSES`
is refused at decode); ship sync certificates in descending order (W10's bootstrap case drops them and does not
converge after one sync); ship the certificates before the part above the last final entry (W10's above-`F` case: the
certificates are dropped and the gate set differs).

## 6. Custom-construction checklist

Constructions touched, and whether they match the governance design: the witness vote (a new signed object of the node key; matches ADR
0001 [A19]); justification and finality (new; the governance design's sentence that a majority prevents conflicting operations
carries the correction); the counted set (new); witness status (a new checkpoint item kind and spine operation); the provisional head with
its head messages (a second signed object of the node key; replaces the role of O1 to O5 above the last final entry); the
witnesses' seal rule (narrows S5); the gate and key rules (amend V7, joining step 3 and key rotations); pruning. The
governance log stays marked for external review. Each row gives the result and the rule of the governance design that holds it.

| Item | Result |
|---|---|
| DoS cost paid before rejection | Everything that needs no signature work is checked first: vote steps 1 to 5 and 7 (not built yet), the grant and cap checks of WS3 and WS4 (not built yet), certificate voter counts and decode caps, pruned heights, the epoch window and advance proofs (not built yet), the head-counter and floor checks (not built yet). Then one `verify_strict`, at most two per (witness, target epoch) and one per new counter or floor head; relayed copies are coalesced per link and sent after votes; a peer that relays a failing signature is disconnected (W-9, not built yet); the seal query of the relief is bounded (not built yet) |
| Bypass paths | Votes travel only on the network's own control plane behind `pnet` and the gate on every transport; a bridge cannot carry a vote into another network; clients cannot vote; the node's own votes pass the same validator; the witness cap is a check on the state after every spine entry (WS4), so `0x03` listings, grants, both in one entry and additions over several entries all meet it; no administration action signs or selects a vote; the ownership attestation of AP2 (ADR 0023) is never read as a vote (not built yet; part "Where votes travel" of the governance design) |
| Revocation and expiry timing | An expelled witness is closed by the gate as soon as the expulsion is on the provisional head, except for a governance-only connection until the expulsion is final (G1′), and leaves the counted set from the first counted set after the expulsion is final (WS5); a withholding thief-hosted witness can keep its expulsion from becoming final where fewer than `q(n)` others remain (Q-W2). A seal acts at each witness on receipt. A new `pnet` key is used from finality (K2). Certificates never expire; no vote carries a time and no rule reads a clock (P6) |
| Bootstrap and stale-state recovery | A new or stale node receives the spine from genesis, the part above the last final entry with the kept competitors, the certificates in ascending order of their point, then the latest heads, and computes the same final entries, provisional head and gate set as its peers (not built yet, J6, L2). A node that is behind catches up by sync and advance proofs, also during a split; a node that held a losing branch switches when a certificate arrives (L4). A restarted witness follows H6 and H9, a restored one H6, H7 and H9; every new member connection exchanges latest heads (not built yet). Conflicting certificates: J8 |
| Secrets reaching env, disk or logs | The witness key stays on the node's disk and never appears in a vote, a log, an error or a metric; logs name entry ids, heights, epochs and `PeerId`s, never key bytes (not built yet). Votes, certificates and evidence are public to the members. Join bundles and `pnet` keys travel E2EE and only to nodes allowed by G3 and K1 |
| Canonical form of every hashed or signed input | Fixed field lengths and two length bytes, one encoding, rebuilt and compared; `network_id` 1 to 255 bytes with its length byte; canonical Ed25519 `PeerId` (rule 6 of the membership gate in the networks design, not published yet); heights and the previous id checked against the held entries; deterministic Ed25519 with `verify_strict`, so no second valid signature and no small-order key; entry ids over rebuilt signed messages only; kind `0x03` items in the checkpoint's (kind, key) order and one kind per admission; the grant list strictly ascending; seniority from the log only (not built yet) |

## 7. Answers to the requirements of ADR 0011 §2.7 (CF4)

**ADR 0011 §2.7, the requirements on witnessed finality:**

| Item | Answer |
|---|---|
| 1. Spine provisional state; gate on a reorganisation; key rotation on a losing branch | Not built yet: G1, G2 (re-check against the new members), K1 to K3 (which key, when the other is wiped, no key to a node that is a member only on the losing branch), G3 |
| 2. O1 below finality | Not built yet (L1, L3, L4): a witnessed entry wins against a taller unwitnessed branch; O1 to O5 decide only where no witness's head lies |
| 3. Witness-set inflation | Not built yet (WS2, WS5): voters fixed by the last final entry; admissions vote only once a final entry lists them with `0x03` (which needs the majority) or a final grant names them |
| 4. `n = 1`, replacement against replacement | §3.2: the first one final wins in both arrival orders; without witnesses the seed holder wins |
| 5. Few member nodes | §3.1; the thief's own nodes alone never make a head final (P3) |
| 6. Progress rule against finality | Not built yet (H4): moves only above the last final entry; first acceptable sibling; never two once it knows one is justified; never by O4 or O5; a later sibling completed by a moved or stale vote loses in both arrival orders; a vote moves past a complete entry left out for a seal (the relief of section 2.8, W27) |
| 7. Same key, two operations | §3.2 |
| 8. Seals and the S4 caveat | Not built yet: S5 narrowed through the witnesses; a seal witnessed first beats a replacement that is not yet justified (the point after which a quorum is committed); final entries and the source stay acceptable, so a seal never freezes finality (W23), also where an honest administrator approved an entry the seal leaves out (the relief of section 2.8, W27); the exemption pending Q3(b) |
| 9. Pruning | Not built yet: what is dropped below the last final entry, what sync ships, and approvals at final heights refused before any verification |

**CF4 of ADR 0023 (section 2.7), the requirement on witnessed finality:** a witnessed head wins against a conflicting operation signed by the
same key, both arrival orders (§3.2, W20); first valid sibling, never two (refined by D2), never by O4 or O5 (not built yet, W15);
the witness quorum in a one-administrator network and with few member nodes (§3.1, §3.2, Q-W1 decided); the thief's member
nodes alone cannot make a head final (P3, W19); a witnessed seal narrows S5 (not built yet; the exemption pending Q3(b)). Tests
of that row: W3, W9 (a witness never breaks H1 or H2), W14 (the move test), W20.

## 8. Reproduce (input to the model check W-S)

The two checkers behind §2.3 and §2.4 were throwaway scripts, not artifacts, and are not in the public tree. The
model check W-S, which has not run yet, rebuilds them: the counting checker A.1, the delivery model A.2 and the
directed restore check A.3. The rules they check are not built yet.

Model v3.1 generates seal-needing entries but states no seal-drop condition, so the rebuild models seal keeping as the governance design states it (rule "Seal keeping", section 2). A counterexample amends this ADR before the node work builds it. No other model check is needed: the vote uses Ed25519 `verify_strict`, as the rendezvous envelope of the networks design does, and the domain rules of [A19] already have tests.

## 9. References

- V. Buterin, V. Griffith, "Casper the Friendly Finality Gadget", 2017: https://arxiv.org/abs/1710.09437 (justification,
  finality, the two slashing conditions, accountable safety, plausible liveness)
- V. Buterin et al., "Combining GHOST and Casper" (Gasper), 2020: https://arxiv.org/abs/2003.03052 (checkpoints as
  (block, epoch) pairs; fork choice from the justified checkpoint with latest messages)
- M. Fischer, N. Lynch, M. Paterson, "Impossibility of Distributed Consensus with One Faulty Process", JACM 1985:
  https://doi.org/10.1145/3149.214121
- RFC 8032, Edwards-Curve Digital Signature Algorithm (Ed25519, deterministic signatures):
  https://www.rfc-editor.org/rfc/rfc8032
- `ed25519-dalek` `VerifyingKey::verify_strict`: https://docs.rs/ed25519-dalek/latest/ed25519_dalek/struct.VerifyingKey.html
