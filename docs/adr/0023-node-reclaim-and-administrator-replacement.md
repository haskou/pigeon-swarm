<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0023 — Reclaiming a node and replacing a network administrator after seed exposure

- Status: **Proposed**. Reviewer: the security lead. Nothing here is implemented. Q1, Q2 and Q3 (section 8)
  are recommendations pending the project owner's decision; no text treats them as settled.
- Spec: every rule and value below is not built yet; see also [`v1-design.md`](../architecture/v1-design.md) §4.8; §7.3
- Source: the project-owner decision that an account move or migration is a non-goal (Non-goals below); Q1, Q2 and Q3 are recommendations pending the user (section 8).
- Related: ADR 0011 §2.7 (governance log, finding G1) and ADR 0024 (witnessed finality; not built yet); ADR 0022; not built yet: seal, owned nodes, closing state; ADR 0001 section 2.3.1 and [A19] (signing domains); threat model
  `docs/security/threat-model.md` §2.6 (a thief who holds the seed) and §2.8 (whoever can write the node's disk)
- Custom construction: **yes, two elements**: the node ownership attestation (a new object signed by a member node's
  per-network key) and the administrator consent (a new identity-key domain), plus the reclaim code, a secret handled
  like the first-start code. Section 2.8 holds the checklist. Everything else reuses the first-start claim and the
  governance operations of the design that is not built yet.
- Non-goals: an account move or migration (project-owner decision); the account seal (ADR 0022); the fork-choice rule
  and witnessed finality (ADR 0011 §2.7, ADR 0024); the format of the first-start code; any code.

## 1. Context

The project owner decided that v1 does not move an account when its recovery seed may be exposed: every step of a
move is signed with the old key, which is no stronger than the stolen seed. The guidance screen tells the user
to create a new account with a new seed and to **reclaim owned nodes and network administration**. This ADR designs that
reclaim. The seed gives two authorities to whoever holds it:

1. **Node ownership** (not built yet, "Of the node"). The identity that redeems the first-start code owns the node, and every
   administration action is signed by that identity. A seed holder derives the owner's key and so administers the node
   remotely; nothing in the spec lets the owner take the node back.
2. **Network administration** (not built yet, "Of a private network"). Administrators are accounts that own nodes of the
   network; a change of administrators needs more than half of them. A seed holder signs as the exposed administrator.

The node's host is already the root of trust for the node: whoever can write its disk can replace its code, and is out
of scope (threat model §2.8). The attacker this ADR stops is a seed holder **without** host access.

**Outcome.** A local command on the host refuses the current owner at once and prints a single-use code that the new
account redeems from the app. A remote seed holder cannot start the reclaim, read the code, redeem it or lock the user
out of redeeming it; it learns that a reclaim happened, and can then only guess a code that is too long to guess. In a
private network the exposed administrator is replaced by one atomic operation under the existing majority rule, and a
seed holder alone never reaches a majority in a network with two administrators. The user's own copy of the old key
counts as a vote there only if the user confirms Q3(a); until then the two-administrator deadlock stands (AR8 of the design that is not
built yet). The residual is the network with one
administrator: the user and the seed holder hold the same single vote, and the replacement that becomes final first
wins (not built yet). The mitigations are to hand over first, to keep at least two administrators on separate
accounts, and, after a loss, to start a new network (section 3).

## 2. Decision

The rules, with every value, are not built yet. This section says why each group has its form. The numbers 2.1 to
2.8, the residual labels R1 to R11 and the question labels Q1 to Q3 are cited elsewhere and stay stable. A label such as
RC1 or AP2 names the rule in the spec.

### 2.1 The host reclaim command

The reclaim is a local command on the host because the host is the one thing a remote seed holder does not have (RC1). It
refuses the old owner from the commit. A rerun keeps the `AccountId` of the **first** run: the pending row names the
owner whose authority ended, never "none" and never the account of an earlier unredeemed code.

- **One file, or a cleanup row (RC2).** A commit that spans several SQLite files is not atomic, even in WAL mode.
- **Terminal only (RC3).** A container's standard output is collected by the logging driver, and logs may be collected
  by other software. The code goes to the host's terminal, never to the node's log.
- **The command lists what survives (RC3, RC4):** UI values a remote owner changed, the networks, and the join requests it
  dropped (2.4).
- **A restored backup brings the old owner back (RC5):** the pending state and the code are rows of the database.

### 2.2 Redeeming the reclaim code

The new account redeems the code as at first start; this ADR adds no second implementation (RD1). The order is cheapest
and least-trusted input first.

- **The limit is per source prefix, with no global counter, no lockout and no burn.** A seed holder that learns of the
  reclaim could otherwise lock the user out for good, and in a one-administrator network the new account would never
  get a member node (R1). An attacker that cycles prefixes changes nothing: the code carries enough entropy that
  guessing it online is infeasible at any rate many prefixes can reach (PD2). The limit bounds the node's work for
  unauthenticated requests, not the secrecy of the code.
- **The proof of possession comes after the code,** so an unauthenticated sender cannot make the node spend
  dual-signature work.
- **The old owner is refused,** and so is an account whose seal the node holds: the old account, in its closing state,
  must not take the node back.

### 2.3 What the node refuses, and what a seed holder cannot do

The node re-reads the ownership row in the transaction that serves each request, so the commit of the command refuses the
old owner from the next request with no signal between the two processes (RN1); a control socket would be a new local
listener (section 7). Streams, administration writes and effects that leave the node (an attestation, a join request)
close the remaining ways an old owner's action could slip past the commit (RN2 to RN4).

**Ownership is not a setting** (RN5). A remote transfer would let the seed holder transfer the node to itself first, and
an action that could cancel or delay a reclaim would let a remote owner pre-empt the host. A seed holder alone cannot
reclaim; it can see that one happened, and cannot use that to lock the user out. A seed holder that shares the user's
source prefix (behind one NAT) can use up that prefix's allowance until the window refills, and the user redeems from
another network (R10). A sealed owner is refused already (not built yet); seal and reclaim work in either order.

### 2.4 The reclaimed node in private networks

Membership belongs to the node's per-network `PeerId`, not to its owner, so a reclaim changes no membership. Four
consequences:

1. **A join request in flight leaks unless the administrators act (RJ1).** The command drops the per-network identity, so
   the node stops entering the network; but the request names the old owner as recipient of the join delivery, and an
   administrator who approves it after the reclaim hands the network's material to the seed holder. Dropping stops the
   entry, not the leak.
2. **No network secret is addressed to an owner after admission (RJ2).** Otherwise the seed holder of the old owner keeps
   receiving every new key.
3. **Secrets delivered before the reclaim are known to the seed holder (RJ3).** The membership gate still refuses it, but
   the old `pnet` key passes the outer layer and opens the sealed rendezvous records (R5).
4. **A network that cannot rotate (RJ4)** (deadlocked, lost, or finality stopped for good) keeps R5 open; the exit is a
   new network.

### 2.5 Replacing an administrator by the majority rule

- **One atomic operation (AR1).** Adding first enlarges the set, and with it the majority needed for the removal; removing
  first empties a one-administrator network.
- **Who signs (AR2).** The log cannot tell the user's copy of A's key from the seed holder's, so both count. The seed
  holder cannot make stand an operation that no honest administrator approved; it can choose which of two
  honest-approved operations stands first, at the cost of one re-proposal (R11). Without Q3(a) the user's copy of A does
  not sign, and the two-administrator row of AR8 deadlocks.
- **Ownership is checked at addition, never afterwards (AR4).** Otherwise any node's host could change the administrator
  set without the majority: a later reclaim would remove an administrator, or owning a node would make an account one.
- **A verified contact (AR5, Q1).** A seed holder can message every administrator from the old account ("this is my new
  account, please add it"); verification over a channel independent of the old account stops that.

### 2.6 The addition proofs: node ownership attestation and administrator consent (custom constructions)

- **The proofs travel outside the approvers' signed bytes,** so they never decide the entry id. A relay that strips or
  corrupts them rejects only that copy; any copy with valid proofs is accepted (AP1).
- **The consent binds the entry id,** so a new version of the operation needs a new consent. It has its own domain and is
  not byte-identical to an approval, so it can never be presented as one (AP4).
- **The attestation binds the previous spine entry id (a position), not the entry id,** so it stays valid across versions of
  the operation while the head does not move, and expires when any entry lands on that head. That shrinks R6 to the
  window in which one operation is approved; the cost is one more request to the node when the head moves. An attestation
  with no position at all would leave R6 open for as long as the node keeps its owner (section 7).
- **The node takes the account and keys from its claim pin, never from the request** (AP2).
- **Cheapest first (AP6):** no forged operation costs a signature before it has passed the cheap checks.
- **An admission already records the owner account of the node it admits** (not built yet), and a reclaim never updates
  it. This design adds no other owner record, only the attestation of each account when it becomes an administrator
  (section 7 says why a mutable owner record was rejected). The cost is R7.

The exact bytes, the domain strings and the known-answer vectors belong to the governance-log work (not built yet) and are reviewed by the security lead.

### 2.7 Why witnessed finality decides every conflicting replacement

Two conflicting quorum-signed replacements exist only if some key approved both: in a one-administrator network, in an
odd network of three or more where the honest administrators split, and, for any number of administrators, where an
honest administrator moved its vote (CF3). The order O1 to O5 of the design that is not built yet is no defence against a key that the user
and the seed holder share: in a one-administrator network the seed holder out-extends the user's branch (O1) and grinds
the bytes of its message (O5); in a network of three it steers which honest proposal completes (O2, O4). So **every
conflicting pair is decided by witnessed finality, and this ADR adds no rule on shared keys** (CF4). In a
one-administrator network that is R1: the replacement that becomes final first wins.

**Seal against replacement (CF2).** Through the witnesses, a seal that reaches them before the replacement is justified
beats it, and a seal that arrives after cannot undo it. So a seed holder that seals A first freezes a one-administrator
network. The S4 exemption (the closing state's own replacement of its own account may omit that account's seal, Q3(b))
helps only if the witnesses justify the replacement before the seal reaches them: a witness cannot tell the user's
replacement of A from the seed holder's, so the witnesses' refusal rule has no exemption (H4 c of the design that is not built yet; ADR 0024, the S4 exemption paragraph). That is one more reason to hand
over first (section 3).

**The pre-vote check and the closing state (Q3(c)).** For an exposed account the check of R4 of the design that is not built yet is a weapon: the
seed holder approves a dummy proposal as A at every new height, the closing-state device sees an approval by A and
refuses to vote, and A never votes for its own replacement, also in a one-administrator network. So the closing state
counts only the votes in its own local record. The cost, a second vote at a height where the seed holder voted, is a move
or an equivocation by a key that the log already cannot tell apart; it needs no extra honest vote.

### 2.8 Custom-construction checklist (the attestation, the consent and the reclaim code)

Precedent: ADR 0022 §4, "Custom-construction checklist".

| Item | Answer |
|---|---|
| DoS cost paid before rejection | Reclaim: the per-prefix limit, then the state, then the constant-time comparison; dual-signature work only after a correct code (RD1). Addition proofs: caps and canonical checks, then approvers and threshold, all before any signature; then approvals, consent and attestation, each at most once (AP6) |
| Bypass paths | The reclaim has no remote entry point except the redemption, behind the code. The attestation is produced only for the node's current owner and re-reads the owner row in the same transaction (RN4); it is verified inside the operation, never as a free-standing credential. A change of administrators without an attestation, with one from a non-member, from a stale head or for another account, or without a consent, is rejected; an invalid attached proof rejects only that copy (AP1, AP3) |
| Revocation and expiry timing | The reclaim acts at the commit (RN1). An attestation is good for one head (AP2); the code expires with its lifetime (PD2) and with the next run of the command; an administrator, once added, stays until the majority removes it (AR4). The node's clock is read only for the code lifetime, a local value; no governance entry needs trusted time |
| Bootstrap and stale-state recovery | A restored backup brings the old owner back; the guide says to rerun (RC5). A crash between commit and print loses the code: rerun. A crash between commit and cleanup: the cleanup row completes at start-up (RC2). A node behind on the log refuses to attest a head it does not hold |
| Secrets in env, disk or logs | The code is a secret type, never in a log or error, printed only to a terminal; the store holds a verifier only (RC1, RD2). The attestation and the consent hold public data. `docker exec -it` and the non-terminal refusal keep the code out of the logging driver (RC3) |
| Canonical form of hashed and signed inputs | Fixed or length-prefixed fields with one encoding; `account_id` is recomputed from the two identity keys of the `IdentityDoc` (`AccountId` v2, ADR 0001 section 2.9.1); `node_peer_id` is checked against the verifying key; the operation lists are sorted, disjoint and free of duplicates (AP2, AP3, AP5) |

## 3. The single-administrator residual and its mitigation

**R1: one administrator, exposed seed.** The seed holder signs with the same single vote as the user. To replace A by an
account of its own, T, it needs T to own a member node (an attestation, AP2): a threshold-1 admission signed as A gives
it one, and it can prepare that long before any reclaim. In a one-administrator network A's approval is the majority, so
that admission can also carry witness status (not built yet): a seed holder that prepares early can come to hold the
witness plurality or quorum and win (ADR 0024 R-W3); an admission approved by A that no device recorded is the
key-exposure signal (not built yet). The two conflicting replacements are then decided as in 2.7: the one that becomes
final first wins, while no witness is online the seed holder wins provisionally, and where no witness is ever online it
wins once it extends its branch. The user does not win by acting second. A seal of A made first by the seed holder
freezes the network unless Q3(b) holds, and then only if the witnesses justify the replacement first. If the user no
longer holds A's key, the network belongs to the seed holder.

Mitigation (the rules HO1 to HO3 are not built yet):

1. **Hand over first, and prepare before the first step that alerts.** The reclaim of A's node is local and quick, and **is
   itself the alert**: the seed holder learns of it from its first refused action. The user therefore prepares everything
   that does not depend on the reclaim, then runs the reclaim, the redemption, the attestation request and the signing
   back to back. The handover is done when the client shows it final; until then a conflicting replacement can still win.
2. **Prevent it,** with the screen warning while a network has fewer than two administrators on separate accounts. With
   two administrators on separate accounts, a lone seed holder of one of them never reaches a majority.
3. **After a loss,** a new network.

Severity, for the security lead to rate: inherent to one-administrator governance, as the seal's R4 is (ADR 0022 R4).

## 4. Per-actor before and after

Each actor with this ADR and without the seal; the seal's own effects are not built yet; see ADR 0022 (abuse cases,
residual risks). Before this ADR, the design that is not built yet had the claim by first-start code, no reclaim, and changes of administrators
by majority.

| Actor | After |
|---|---|
| Owner whose seed may be exposed | Runs the command on the host (`docker exec -it`), redeems the code with the new account; the old account is refused from the command's commit |
| Seed holder, no host access | Administers the user's nodes until the command commits, then nothing; cannot start the reclaim, read the code or redeem it, and cannot lock the user out; learns that a reclaim happened (its next action is refused) and can only guess the code at the per-prefix rate |
| Node host | Installs a new owner with one command; sees the old and the new account (it already sees who claims) |
| The node | Refuses the old owner from the commit (per request and per stream item); pins the new owner; drops join requests in flight and lists them; keeps its memberships and mailboxes |
| New account | Owner of the node after redemption; administrator only after a majority-signed addition with an attestation, its consent and (recommended, Q1) a verified contact |
| Old account in its closing state (not built yet) | Cannot redeem the code; signs "replace A by A′" in every network where A is the only administrator (settled, decision Q2 of ADR 0022) and in every other network where A is an administrator (recommended, pending Q3(a)) |
| Other administrators, three or more | Replace A by A′ in one operation; A's own copy counts toward the majority (pending Q3(a)); see the whole operation on one screen; approve A′ only as a verified contact (recommended, Q1); after a split vote completed by the seed holder, the one that did not stand is proposed again (R11) |
| Remaining administrator, two-administrator network | With the user's copy of A: two of two, replace A by A′ (pending Q3(a)). Without it: deadlocked, and no key rotation either (the seal, not built yet, or a new network) |
| Single-administrator network | Hand over first, prepared, and done only when the client shows it final; screen warning while under two administrators; the replacement that becomes final first wins a conflict, and while no witness is online the seed holder wins provisionally; a new network after a loss (R1) |
| Member nodes | Sign an attestation only for their current owner at a given head; verify the attestation and the consent inside the operation; the log keeps the owner account each admission records, and a reclaim never updates it; those with witness status vote for finality (not built yet), and member nodes never author governance entries |
| Network secrets | Only join bundles go to an owner; later keys go to nodes (2.4); the administrators rotate after a reclaim (not possible in a deadlocked or lost network); administrators deny dropped join requests |
| Wire observers, swarm readers | Unchanged; the reclaim is local and the redemption is a normal authenticated request |

## 5. Residual risks

| # | Residual | Mitigation |
|---|---|---|
| R1 | One administrator, exposed seed: of two conflicting replacements by the user and the seed holder, the one that becomes final first wins; while no witness is online the seed holder wins provisionally; without the key the network is lost | Section 3 |
| R2 | Until the host runs the command, the seed holder administers the node | The seal refuses it earlier where the node learns it (not built yet); the guidance screen puts the reclaim first |
| R3 | Remote changes made before the reclaim persist (UI overrides, memberships) | The command lists them; `--reset-ui-values`; the new owner leaves unwanted networks |
| R4 | Threshold-1 admissions signed as A before the replacement (members without witness status from two administrators on; with one administrator they can carry witness status, WS2 of the design that is not built yet) | The administrators review and expel by majority; the screen explains threshold 1 |
| R5 | `pnet` keys delivered to the old owner before the reclaim, or by a join request approved after it, are known to the seed holder (`pnet` layer, sealed rendezvous records; not the membership gate). **In a deadlocked network (two administrators, A's key lost) or a lost one, the key cannot be rotated** | Majority key rotation after the reclaim; the checklist names the networks, including those with a dropped join request; their administrators deny the request or rotate; a deadlocked or lost network needs a new network |
| R6 | A stale attestation lets the administrators add an account that no longer owns the node | The attestation is bound to the head, so the window is the approval of one operation; the majority removes the account; administrators add only verified contacts (Q1) |
| R7 | An admission records the owner account of the node it admits (not built yet) and a reclaim never updates it, so parties in two networks can link every owner's nodes through the admissions of both logs (the design that is not built yet aims at nodes not being correlated across networks); the attestation adds the administrator's node | Open for the governance log (M3, admission bytes not built yet): decide whether an admission carries the raw owner `AccountId` or a per-network owner value; the design that is not built yet and threat model section 2 state the caveat |
| R8 | The host and the node see that the new account replaced the old one; administrators see it in the log | Inherent to a reclaim and to a replacement; no record outside the node and the network's log names both |
| R9 | Whoever controls the host can reclaim the node from its owner | Inherent; the host is trusted for the node (threat model §2.8) |
| R10 | The reclaim code can be read from the host's terminal, and (by a one-off container) from the Docker logging driver; a seed holder that shares the user's source prefix (ADR 0021 section 2.0, as behind one NAT) can use that prefix's allowance up for a window | Single use, latest code only, expiry (Q2), a code too long to guess online, per-prefix limit with no lockout and no burn, never in the node's log, `docker exec -it` in the guide, refusal on a non-terminal; the user redeems from another network |
| R11 | In a network with an odd number (3 or more) of administrators (or, for any number, when an honest administrator moves its vote, R3 of the design that is not built yet), when two honest administrators approve different operations at one height, the seed holder (holding the third key) completes one or both and so **chooses which honest-approved operation stands first**, until an entry is final; that choice exists only where no witness has voted yet, or where the seed holder controls the witness plurality | Cost: one re-proposal of the other operation at the next height; the seed holder cannot make a non-approved operation stand and cannot manufacture the split alone; the honest majority may propose "remove A" at once |

## 6. Consequences

- **Better.** A seed holder loses a reclaimed node for good, without any step it can block or lock; the
  two-administrator network is no longer deadlocked while the user holds the old key, if the user confirms Q3(a); a
  replacement is one majority-signed operation that the approval screen shows whole.
- **Harder.** One more ownership state and one host command on the node; two new signed objects (the attestation, the
  consent); a verified-contact check on administrator approvals (recommended); rotations must be addressed to nodes
  (RJ2).
- **Remains.** R1 (one administrator), R2 (the window before the host acts), R5 (old `pnet` keys, and no rotation in a
  lost or deadlocked network), R11 (the seed holder chooses which honest-approved operation stands first, where no
  witness has voted yet or where it controls the witness plurality), and the majority assumption of the design that is not built yet.

## 7. Alternatives rejected

- **Reclaim by the old seed or by a recovery statement.** No stronger than the stolen seed; the same reason the
  move was rejected.
- **A remote ownership transfer signed by the owner.** The seed holder could transfer the node to itself first.
- **The reclaim code in the node's log, or on the output of a one-off container.** Logs and logging drivers may be
  collected by other software; the command has its own output on a terminal.
- **A global redemption attempt counter, or a code that a number of failures burns.** A seed holder that learns of the
  reclaim could lock the user out of redeeming for good, and in a one-administrator network the new account would never
  get a member node (R1).
- **A control socket to the running node.** A new local listener; the per-request re-read of the ownership row gives the
  same effect through the store.
- **Owner records in the governance log, updated by a no-quorum "owner changed" entry.** Needed only if the log had to
  follow every node's current owner; it would link the old and the new account of every reclaim in the log, and add a
  third kind of entry below majority. The attestation at addition and node-addressed rotations need neither.
- **A reclaim that removes the old owner from the administrator set, or makes the new owner an administrator.** Any
  node's host could then change the administrator set without the majority (AR4).
- **Replacing an administrator with member nodes' votes in small networks.** It changes the trust model of the design that is not built yet
  (administrators are accounts, not nodes) for one case; not without a project-owner decision.
- **An attestation without a position.** Leaves R6 open for as long as the node keeps its owner; binding the head costs
  one more request when the head moves.
- **Freezing governance on any proven equivocation.** One seed holder could then freeze a network of three
  administrators by completing two operations that two honest administrators approved separately, and the honest
  majority could not replace it, expel its nodes or rotate.
- **"A key in two conflicting quorum-signed siblings counts in neither".** Unsound: in a one-administrator network the
  seed holder extends its own sibling alone and the rule never applies, and the vote release it needs makes nodes that
  hold different siblings diverge. Witnessed finality (ADR 0024) decides every conflicting pair instead.

## 8. Questions

| # | Question | Recommendation |
|---|---|---|
| Q1 (user) | Does approving an administrator addition require the added account to be a verified contact (in-person safety number) of the approving administrator, or only show the unverified warning of ADR 0025 section 10? | **Recommended, pending project-owner decision:** required for every addition (not built yet). Reason: the seed holder can ask every administrator to add its own "new account" from the old one. To be asked together with Q3 |
| Q2 (project lead, then user) | The first-start code has no values in the spec: length or entropy, lifetime, redemption attempt limit. Its work cannot start without them; the reclaim code reuses them | **Recommended, pending project-owner decision:** the values of PD2 of the design that is not built yet. This ADR adds no value of its own beyond them |
| Q3 (project lead, then user) | The closing-state operations go beyond the option the user accepted in ADR 0022 (seal, handover in one-administrator networks, re-publishing the seal): **(a)** the closing state also signs "replace A by A′" in every network where A administers; **(b)** it is exempt from S4 for its own account's seal (2.7); **(c)** it counts only its own local votes against the pre-vote check of R4 of the design that is not built yet (2.7). Does this need the user's re-approval? | **Recommended, pending project-owner decision:** the project lead informs the user and asks for confirmation in the same batch as Q1, naming all three widenings. No security weakening: the seed holder already holds these powers, each is still gated by the password and presence of the closing state, and from two administrators on it needs honest co-approvers; the cost is a longer retention of old signing keys. It does not block this ADR |
