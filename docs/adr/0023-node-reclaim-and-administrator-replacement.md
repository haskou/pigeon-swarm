<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0023 — Reclaiming a node and replacing a network administrator after seed exposure

- Status: **Proposed** (2026-10-25). Reviewer:
  security-lead. It amends spec §4.6; the spec text it proposes (section 6) is applied by a spec card, not by this one.
  Nothing here is implemented. Three values are **recommendations pending a user decision** (Q1, Q2 and Q3, section 10; Q3 has three parts, (a), (b) and (c), defined in its row); no
  text below treats them as settled.
- History: the decision log of section 12; earlier wording in git 79d8b74.
- Date: 2026-10-25
- Author: TD-PS525 (technical-director) · Reviewer: security-lead
- Spec: `docs/architecture/v1-design.md` §1 (row "Seed exposure: a guidance screen, not a migration"; row "Account seal
  in v1"), §3.2 (verification), §3.5 (recovery), §4.1 (the node), §4.2 (per-network `PeerId`), §4.6 (administration of
  the node and of a private network), §4.8 (what each actor can learn), §7.2 (flows F10, F11, F15), §7.3 (attacks)
- Inputs: ADR 0011 §2.7 (governance log: spine, epochs, fork choice with finality; Accepted as a design with
  the external review still pending, amended by ADR 0024, Proposed; its finding G1 is resolved by witnessed finality by
  the per-network keys of member nodes with witness status (ADR 0024), producer decision 2026-10-25); ADR 0022 §2.8 and
  §2.9 (owned nodes, network administrators, the closing state of the old account; Proposed, reworked after the
  independent review PS-528, its §2.8 first-version fork rules withdrawn (ADR 0022 §2.8, "Withdrawn from the first version"), its rules now built on ADR 0011 §2.7 and ADR 0024);
  PS-528 findings F1 (fork choice without a grindable tie-break), F6 (old/new account link through ownership), F10 (the
  closing state keeps only the signing keys), F12/F13 (length-prefixed `network_id`, both keys pinned); ADR 0021 §2.3
  and §2.13 (mailbox registrations name no account; account-named requests on their own connections); ADR 0011 §2.1
  and the `pigeon.governance-op.v1` row; ADR 0012 §2.8 (dual signatures); ADR 0001 [A4] and [A19] (signing-domain
  registry; node-key domains in `NODE_KEY_SIGNING_DOMAINS`); `docs/security/threat-model.md` §2.6 (a thief who holds
  the seed) and §2.8 (whoever can write to the node's disk); the seed-exposure guidance screen SE-01
  (`design/client/flows/seed-exposure/NOTES.md`, item 6 and "Open points for PS-525")
- Custom construction: **yes, two elements**: the node ownership attestation (a new object signed by a member node's
  per-network key) and the administrator consent (a new identity-key domain), both in 2.6; plus the reclaim code, a
  secret handled like the first-start code (2.1, 2.2). Section 2.8 holds the custom-construction checklist.
  Everything else reuses the first-start claim and the governance operations of spec §4.6.
- Non-goals: an account move or migration (user decision 2026-10-24; PS-276 stays out of v1); the account seal itself
  (ADR 0022); the governance fork-choice rule and witnessed finality themselves (ADR 0011 §2.7, ADR 0024: this ADR states
  what it needs from them, 2.7); the format and values of the first-start code (PS-040); any code.

## 1. Context

The user decided on 2026-10-24 that v1 does not move an account when its recovery seed may be exposed: every step a
move signs with the old key is no stronger than the stolen seed. The guidance screen SE-01 tells the user to create a
new account with a new seed and to **reclaim owned nodes and network administration** (spec §1, card PS-525). This ADR
designs that reclaim.

Two authorities are at stake, and the seed gives both to whoever holds it:

1. **Node ownership** (spec §4.6, "Of the node"). On first start the node prints a single-use code; the identity that
   redeems it becomes the owner, and every administration action is signed by the owner's identity. A seed holder
   derives the owner's identity key, so it administers the node remotely, exactly like the owner, and nothing in the
   spec lets the owner take the node back.
2. **Network administration** (spec §4.6, "Of a private network"). Administrators are accounts that own nodes of the
   network; a change of administrators needs more than half of them. A seed holder signs as the exposed administrator.

The node's host is the root of trust for the node already: whoever can write the node's disk can replace its code and
is out of scope (threat model §2.8). A seed holder without host access is the attacker this ADR stops.

**Result in one paragraph.** A local command on the host puts the node into a *reclaim pending* state that refuses the
current owner at once, and prints a single-use code that the new account redeems from the app, as on first start. A
remote seed holder cannot start the reclaim, cannot read the code, cannot redeem it, and cannot lock the user out of
redeeming it; it does learn that a reclaim happened, because its next action on the node is refused, and it can then
only guess the code at a per-source-prefix rate against a code too long to guess. In a private network the exposed
administrator is replaced by one atomic *change administrators* operation under the existing majority rule; a seed holder
alone never reaches a majority in a network with two administrators. The user's own copy of the old key counts as a vote
there only if the user confirms Q3(a) (pending Q3(a); until then the ADR 0022 §2.8 deadlock stands). The residual is the network with one administrator: the user and the seed holder hold the same single
vote, two conflicting replacements are decided only by witnessed finality (this ADR 2.7 and ADR 0024 section 2.5): **the one that becomes final
first wins**, and while no witness is online the seed holder wins provisionally (ADR 0024 §2.14); without the old key
the network is lost. The mitigations are to hand over first, to keep at least two administrators on separate accounts,
and, after a loss, a new network.

## 2. Decision (proposed)

### 2.1 The host reclaim command

`pigeon-node owner reclaim` (the name is the implementation card's to confirm) runs on the host, in the node's
container, against the node's data directory, as `pigeon-node health` does today. It needs no network access and no
key of any account, and it works whether the node is running or stopped.

In **one write transaction** of the ownership store it:

1. moves the ownership state to **reclaim pending**: from the commit on, the node has no remote owner;
2. keeps the `AccountId` of the owner at the time of the command in the pending row only (for rule 5 of 2.2), and
   deletes that owner's pinned `IdentityDoc` keys (ADR 0022 §2.8, the claim pin) and any owner seal kept for that
   owner. **A rerun while the state is already pending keeps the `AccountId` of the first run**: the row names the owner
   whose authority ended, never "none" and never the account of an earlier unredeemed code;
3. stores the verifier of a fresh reclaim code with its expiry (a hash, never the code; the construction, the entropy
   and the lifetime are PS-040's, Q2) and drops any earlier unredeemed reclaim code, so only the latest code can be
   redeemed;
4. drops the per-network identity of every private network the node has asked to join and not yet entered (2.4) and
   keeps the list of those networks for the output below.

**Atomicity.** The transaction must be atomic across everything it touches: the ownership row, the code verifier, the
per-network join identities and the UI overrides (`--reset-ui-values`) live in **one SQLite database file**, because a
commit that spans several files, even in WAL mode, is not atomic. If PS-040 keeps any of them in another file, the
transaction instead writes one *cleanup pending* row in the ownership store, and the node completes the cleanup
idempotently at start-up and before it serves any request; the command prints only after that row is committed. F1
tests the crash between commit and print and between commit and cleanup.

**Output.** Only after the commit does the command print the code and the node's address, in the same presentation as
the first-start code (text and QR), **on its own standard output and never in the node's log**. Two things follow:

- A container's standard output is collected by the Docker logging driver, so the guide (`docs/guide/node.md`) tells the
  host to run the command with `docker exec -it <container> pigeon-node owner reclaim`, never `docker run` or
  `docker compose run` (one-off containers write their output to the driver). The command **refuses to print the code
  when its standard output is not a terminal**, unless an explicit flag (for example `--allow-non-tty-output`) is given;
  it then says so and prints nothing secret. The code, the verifier and the redemption body never appear in any log
  line or error text (2.2).
- If the output is lost, the host runs the command again, which replaces the code.

The command then prints what a remote owner could have changed and that survives the reclaim:

- the values overridden from the UI (spec §4.6, "File and UI"; values only, no account);
- the private networks the node is a member of;
- **the networks with a join request in flight that the command dropped** (2.4 item 1), by `network_id`, with the
  instruction in 2.4.

With `--reset-ui-values` the same transaction drops every UI override, so the node runs on its file values again. When
the node is running, the reset reaches it at its next configuration read; a value that the node applies only at
start-up is listed by the command as "needs a restart". PS-040 classifies each UI-overridable value as live or
start-up-only, and the command prints which. Values locked in the file were never changeable remotely.

**The guide** (`docs/guide/node.md`) also says: restoring a data-directory backup taken before a reclaim brings the old
owner back (the pending state and the code are rows of that database); after a restore, run the command again.

### 2.2 Redeeming the reclaim code

The new account redeems the code from the app exactly as at first start (spec §4.6; flow F10), over a connection
authenticated to the node's `PeerId` printed with the code. The reclaim state machine, the attempt limit and the
redemption message are the ones PS-040 builds for the first-start claim; this ADR adds no second implementation. The
node checks, in this order, **cheapest and least-trusted-input first**:

1. **Rate limit per source prefix.** Failed redemptions are counted **per source prefix** (the prefix notion and the
   in-memory-only accounting of ADR 0021 Q11: the node never writes the prefix to disk), in a window that refills. There
   is **no global attempt counter**, **no lockout of the code, and no burning of the code by failures**: a wrong code
   from any prefix costs only that prefix's allowance. An attacker that cycles prefixes does not change what the code
   protects, because the code carries enough entropy that guessing it online is infeasible at any rate that many
   prefixes can reach (Q2, recommended: at least 128 bits). The limit therefore bounds the work the node does for
   unauthenticated requests, not the secrecy of the code.
2. **State.** The state is reclaim pending, the code is the latest one and has not expired or been spent.
3. **Code comparison** against the stored verifier, in constant time. A refusal carries the same shape for a wrong,
   an expired, a spent and a superseded code, and never echoes the code.
4. **Identity check.** The redemption carries the new account's `IdentityDoc` and a **proof of possession of the new
   identity**: a dual signature (ADR 0012 §2.8) by the new identity over a domain-separated message that binds the
   node's `PeerId` and the session challenge of that connection (domain, bytes and known-answer vector are PS-040's,
   registered in ADR 0001 [A4], shared with the first-start claim). The node verifies both signatures under the keys of
   that `IdentityDoc` and checks that the identity key hashes to the claimed `AccountId` (ADR 0001 §2.9). Only now does
   it spend dual-signature work, so an unauthenticated sender cannot make the node do it.
5. **Rules on the account**, then commit, in one transaction: the node refuses the account that was owner when the
   command ran (a mistake guard: the old account in its closing state, ADR 0022 §2.9, must not take the node back) and
   an account whose seal the node holds (ADR 0022 §2.5); pins the new owner's `IdentityDoc` keys, both of them (ADR 0022
   §2.8, S7); marks the code spent; and deletes the previous owner's `AccountId` from the pending row. Nothing of the
   previous owner stays in the ownership store.

The redemption is an account-named request: the new account's client sends it on a connection of its own, never
shared with the old account's closing operations or with its own-mailbox requests (ADR 0021 §2.13; ADR 0022 §2.9).

**The code is a secret type** (`pigeon-crypto`, or the crate that holds the first-start code): it zeroizes on drop, has
no `Serialize`, `Debug`, `Display`, `Clone` or `Default`, and is shown only by one explicit display function that the
print routine calls (the pattern of the other secret types; trybuild tests that each forbidden trait fails to compile).
The redemption body is never logged, at any level, by the node, a proxy of the project or the client.

### 2.3 What the node refuses, and what a seed holder cannot do

- **Every administration action and every owner-only read** re-reads the ownership row inside the transaction that
  serves it. There is no cached owner outside that transaction, so the command's commit refuses the old owner from the
  next request on, with no signal between the two processes. An action that committed before the reclaim stays
  applied; that is what 2.1 prints.
- **Long-lived owner-only streams** (a subscription or any stream that delivers owner-only data over time) check the
  ownership row **per delivered item**, or compare a generation counter that the reclaim increments; they never keep an
  "owner verified at open" flag.
- **Administration writes use `BEGIN IMMEDIATE`** (a write lock taken at the start), so an action that read the owner row
  and a reclaim commit cannot interleave: either the action commits before the reclaim, or it re-reads the row after it
  and is refused.
- **Actions with an external effect** (signing a node ownership attestation, 2.6; sending a join request) read the
  ownership row in the same transaction that authorizes the effect, and the effect is produced only for the owner that
  transaction saw. The F1 race test covers these effects, not only the database writes: after the reclaim commit, no
  attestation and no join request is produced for the old owner; one produced before it is the "committed before" case.
- **Ownership is not a setting.** No administration action starts, cancels, delays or answers a reclaim, and v1 has no
  remote ownership transfer. A remote owner, honest or not, cannot pre-empt the host.
- A seed holder **alone** therefore cannot reclaim: it cannot run the command (no host access), cannot read the code
  (printed only on the host, to a terminal), cannot redeem an earlier code (the first-start code is spent at the claim; a
  newer reclaim code replaces an older one), cannot redeem with the old account (rule 5 of 2.2), cannot redeem without
  the code or without the new identity's key, and after the reclaim every action signed by the old account is an
  action of a non-owner. **It can see that a reclaim happened**: its first refused action tells it. It cannot use that
  to lock the user out, because failures burn nothing and cost only the failing prefix's allowance (rule 1 of 2.2). A
  seed holder that shares the user's source prefix (the same IPv4 address, /32, or the same IPv6 /56, as behind one NAT;
  spec §4.5) can use up that prefix's allowance until the window refills; the user redeems from another network
  meanwhile (residual R10).
- Mailbox registrations, write grants and intro queues of either account on the node are untouched: the node cannot
  tell whose they are (ADR 0021 §2.3), so the reclaim neither reveals nor breaks them.

**With the seal (ADR 0022).** A node that holds its owner's seal already refuses that owner's actions (ADR 0022 §2.8),
which can happen before the user reaches the host. The reclaim is still what installs the new owner; seal and reclaim
work in either order.

### 2.4 The reclaimed node in private networks

Membership belongs to the node's per-network `PeerId`, not to its owner, so a reclaim does not change any membership.
Four consequences:

1. **Join requests in flight leak unless the administrators act.** A request the old owner sent names a per-network
   identity and, once the admission is final (ADR 0024 G3), the certificate, the `pnet` key and the log are delivered
   E2EE to the owner identity named in the request (spec §4.6, joining step 3), which the seed holder can read. The command drops those per-network
   identities (2.1 item 4): the node stops entering the network, and a later admission for them is ignored. **That stops
   the entry, not the leak**: an administrator who approves the request after the reclaim hands the network's
   material to the seed holder. So:
   - the command **lists the networks with a dropped request** (2.1);
   - the closing checklist (ADR 0022 §2.9) tells the user to warn the administrators of each listed network: deny the
     request, and, if one was already approved, rotate the network key by the majority rule (R5);
   - an administrator's client **refuses to approve a join request whose owner account it knows is sealed or was
     removed as an administrator by a replacement** (F2, F10); this covers only what the client knows, so the warning
     above stays necessary;
   - the new owner asks to join again from the reclaimed node.
2. **No network secret is addressed to an owner after admission.** Key rotations and certificate renewals reach a
   member node over its gated connection, addressed to the node, never to its owner's identity (spec §4.6, "distributed
   encrypted only to the nodes that remain inside"). This is a requirement on PS-044: without it, the seed holder of a
   reclaimed node's old owner would keep receiving every new key. With witnessed finality (ADR 0024 §2.10), a rotation
   goes to the member nodes of the gate set `M` (K1) and a node switches to the new key only once the rotation entry is
   final (K2); join bundles are delivered only once the admission is final (G3).
3. **Secrets delivered before the reclaim** (the join bundles of networks the node entered under the exposed owner)
   are known to the seed holder. The membership gate still refuses it without a member certificate of its own, but the
   old `pnet` key passes the `pnet` layer and opens the sealed rendezvous records of that key (spec §4.3.1). The
   administrators rotate the network key by the majority rule after a reclaim that follows a seed exposure; the closing
   checklist names each such network (residual R5).
4. **A network that cannot rotate.** Rotation needs a majority (spec §4.6). In a network that is deadlocked (two
   administrators and the user no longer holds A's key, 2.5 table) or lost (one administrator and no key), the `pnet`
   key cannot be rotated either, so R5 stays open there; the only exit is a new network. The same holds where finality
   has stopped for good (a withholding thief-hosted witness while fewer than `q(n)` honest witnesses remain, ADR 0024
   §2.12, Q-W2): a rotation entry never becomes final, so no node switches to its key (K2).

### 2.5 Replacing an administrator by the majority rule

1. **One atomic operation.** The *change administrators* operation of spec §4.6 carries a set of removals and a set of
   additions applied together; "replace A by A′" is one such operation. Its threshold, more than half of the
   administrators, is counted on the set **before** the operation, with the exposed account A counted. "The set before
   the operation" is the state **after the entry's checkpoint and before its operation** (ADR 0011 §2.7, V1 and V2), so
   a seal of A that the checkpoint lists removes A from the count and from the approvers. One operation
   avoids an intermediate set: adding first enlarges the set and the majority needed for the removal; removing first
   empties a one-administrator network. Its canonical form and the order in which a verifier checks it are in 2.6.
2. **Who signs.** Any administrator may approve, **including the user's own copy of A's key** (outside a one-administrator network: pending Q3(a), next sentence): the old account's
   closing state (ADR 0022 §2.9) signs this operation in every network where A is an administrator, not only where A is
   the only one (ADR 0022 follow-up F5; **Q3(a), recommended, pending user decision**: until the user confirms, only the
   one-administrator handover of the accepted option is settled). A seed holder's approval of A counts too, since the log cannot tell the two
   holders of one key apart. Honest administrators approve at most one message per (height, round) and move a vote to another message only
   while they know no complete entry at that height, except one left out for a seal (ADR 0011 §2.7, R1 to R3; ADR
   0024 §2.11), so with one compromised key
   two conflicting quorum-signed operations can exist only in the cases of 2.7: a one-administrator network; a
   network with an odd number (3 or more) of administrators in which the honest ones split their votes; and, **for any
   number of administrators, a network in which an honest administrator moved its vote** (the earlier approval stays
   valid, so the seed holder can complete the earlier message with it). The seed holder
   therefore cannot make an operation that no honest administrator approved stand (from three administrators on it
   needs one honest approval). It can choose which of two honest-approved operations stands first, which costs one
   **re-proposal** of the other (2.7, residual R11), but only where no witness has voted yet or where it controls the
   witness plurality (ADR 0024); and in a one-administrator network the replacement that becomes final first wins the
   race of R1 (ADR 0024 §2.14), while no witness is online the seed holder wins provisionally. It adds nothing to an
   operation the others already carry.
3. **The new administrator owns a node of the network** (spec §4.6). Each addition carries a node ownership attestation
   (2.6) from a node that is a member at the operation's position, and the added account's own consent (2.6), which
   also pins both of its public keys in the log (PS-528 F13). The new account owns such a node by reclaiming the old
   account's node (2.1) or by asking its own node to join.
4. **Ownership is checked when an administrator is added, never afterwards.** A later reclaim of that node does not
   remove the administrator, and owning a node never makes an account an administrator. Either would let any node's host
   change the administrator set without the majority.
5. **Approving an addition requires the added account to be a verified contact** of the approving administrator
   (safety number, spec §3.2), enforced in the core operation that signs the approval, as revoking is (spec §3.2).
   **Recommended, pending user decision (Q1):** required for **every** addition, verified over a channel independent of
   the old account (in person or a live call), with one exception: the user's own **new local account**, the one created
   at CA-03 on the device that holds the closing-state old account, needs no comparison there. Reason: a seed holder can
   message every administrator from the old account ("this is my new account, please add it"). Until the user decides,
   the rule is not part of the spec amendment as a settled value.
6. **The approval screen shows the whole operation** (F6): every removal, every addition (account number, the node
   named by the attestation) and the resulting administrator set, with the threshold counted on the set before it. An
   atomic operation must not hide an extra removal behind a replacement.
7. **Until A is replaced**, a seed holder signs as A wherever one approval is enough: threshold-1 admissions (spec
   §4.6, default 1). After the replacement the administrators review admissions signed by A and expel by the majority
   rule (residual R4). From two administrators on, such an admission is listed only with checkpoint kind `0x01`, a
   member without witness status, because kind `0x03` needs the threshold of *change administrators* (ADR 0024 WS2,
   §2.13, test W10); in a one-administrator network it can carry witness status (section 3).

The cases, with and without the old key in the user's hands:

| Administrators | The user still holds A's key (device in closing state, or the paper seed) | The user no longer holds A's key |
|---|---|---|
| Three or more, one exposed | A (user) and the honest administrators replace A by A′ (A's own copy signing is pending Q3(a)); a majority without A also suffices. If two honest administrators approved different operations at one height and the seed holder completed both, one of them stands (the seed holder can choose which until an entry is final (ADR 0024), and only where no witness has voted yet or where it controls the witness plurality) and the other is re-proposed at the next height (2.7, R11) | The honest administrators, if they are more than half (A counted), replace A by A′ |
| Two: A exposed, B honest | A (user) and B are two of two: they replace A by A′ (pending Q3(a); until then the ADR 0022 §2.8 deadlock stands). The seed holder alone is one of two, its lone operation is below the threshold and is ignored | B alone is one of two and cannot; the seed holder alone cannot either. Deadlock until someone seals A (ADR 0022), or a new network. **The key cannot be rotated either** (2.4 item 4) |
| One: A only | A (user) alone replaces A by A′. **The seed holder can sign a conflicting replacement** (residual R1): the one that becomes final first wins (ADR 0024 §2.14); while no witness is online, the seed holder wins provisionally (2.7) | The network belongs to the seed holder; a new network is the only way out (R1). The key cannot be rotated (2.4 item 4) |

This corrects ADR 0022 §2.8, row "Two (A exposed, B honest)", which says A cannot be replaced without the seed holder's
agreement: that holds only when the user no longer signs as A. With the seal (ADR 0022) the right column improves only
if somebody seals A; the user cannot without the key. ADR 0022 §2.8 carries the corrected row; it is pending Q3(a), and until the user
confirms it, the ADR 0022 §2.8 deadlock stands.

**The majority rule assumes that more than half of the administrator keys are held only by honest parties.** A network
where the seed holder controls half or more of them (its own accounts plus exposed ones) is lost to it; this ADR does not
change that.

### 2.6 The addition proofs: node ownership attestation and administrator consent (custom constructions)

A *change administrators* operation (2.5) carries, beside its approvals and outside the bytes the approvers sign, one
**consent** and one **attestation** per addition. Neither counts toward the threshold; the threshold counts approvals of
administrators of the set before the operation, and only those. Everywhere in this section "the set (or state) before
the operation" is the state **after the entry's checkpoint and before its operation** (ADR 0011 §2.7, V1 and V2): a
seal of A listed in the checkpoint has already removed A, and a node listed as admitted there is already a member.
"Member" here is the log-state notion of ADR 0011 §2.7 (V1, V2) that the verifier counts; the gate set `M` and the
join delivery still wait for finality (ADR 0024 G1, G3), which changes who is connected, not whose attestation is valid.

**The proofs travel outside the approvers' signed bytes, so they never decide the entry's identity.** The entry id
(defined under the consent, below) is computed over the rebuilt signed message, which contains neither proof. Therefore:

- A missing or invalid consent or attestation **rejects that copy of the entry, never the entry id**: the node does not
  record the id as void or rejected and does not count it against anyone. It keeps the entry as incomplete and accepts
  **any copy that carries valid proofs**, whichever arrives first or later. A relay that strips or corrupts the proofs
  of an entry in transit therefore cannot poison it.
- The consent binds the entry id (below). When the proposer publishes a new version of the entry with a superset
  checkpoint (ADR 0011 §2.7, R1 and R2: one vote per round, a new version of the same operation in a higher round), the entry id changes, so **the added account signs a
  new consent for each version**; a consent of an earlier version is refused for the new one. The attestation binds the
  previous spine entry id, not the entry id, so it stays good across versions while the head does not move; the
  verifier still checks it against the state after each version's checkpoint.

**The node ownership attestation.** A member node signs, with its per-network key (Ed25519, ADR 0003 §3.1), under a
node-key domain that PS-042 registers in `NODE_KEY_SIGNING_DOMAINS` and in the ADR 0001 [A4] table under the rules of
**[A19]** (form `pigeon.<purpose>.v<N>`, prefix-free against every other signing domain of every key and against the
libp2p signing contexts; the working name is `pigeon.node-owner-attestation.v1`):

```text
domain || u8 len(network_id) || network_id || previous spine entry id (32)
       || u8 len(node_peer_id) || node_peer_id
       || account_id (32) || identity_public_key (33) || identity_pq_public_key (1952)
```

The key fields have the lengths of the `IdentityDoc` row of ADR 0011 §2.2. Every field has one encoding
(length-prefixed or fixed; ADR 0011 §2.1; PS-528 F12). `previous spine entry id` is the id of the canonical head (ADR
0011 §2.7; read the provisional head, ADR 0024 §2.1 and §2.7) on which the operation is built, so **an attestation is good only for one position**: it expires when any
spine entry lands on that head. This shrinks residual R6 (a stale attestation, the node reclaimed again after signing) to
the window in which the operation is being approved. The cost is that the owner's client asks the node again when the
head moves, which is cheap.

The node signs it **only for its current owner, at that owner's request** (an administration action, 2.3): the request
names the network and the head; the node checks that it is a member, that the head is its own canonical head (its provisional head, ADR 0024 §2.7), and
**takes `account_id` and both public keys from the claim pin in its ownership store, never from the request**. It
stores nothing.

A verifier accepts an attestation inside an operation only if, in this order:

1. `network_id` has length 1 to 255 and equals the operation's; `previous spine entry id` equals the operation's;
2. `node_peer_id` is a canonical per-network `PeerId` (ADR 0003 §3.3 rule 6), is a **member in the state before the
   operation** (after the checkpoint, ADR 0011 §2.7, V1), and **equals the `PeerId` derived from the verifying public key** (exact bytes);
3. `account_id` equals the hash of `identity_public_key` (recomputed, ADR 0001 §2.9), and the three key fields equal the
   keys the operation names for that addition;
4. the Ed25519 signature verifies under that key.

All additions of one operation name distinct nodes.

**The administrator consent.** Each added account signs, with both identity keys (ADR 0012 §2.8), under its own identity-key
domain that PS-042 registers in `IDENTITY_KEY_SIGNING_DOMAINS` (ADR 0001 [A4]; working name
`pigeon.administrator-consent.v1`):

```text
domain || u8 len(network_id) || network_id || entry id (32)
```

where the entry id is the id of the operation's spine entry (ADR 0011 §2.7, `SHA-256` of the rebuilt signed message). The
consent is **not byte-identical to an approval** (other domain), so a consent can never be presented as an approval and
the added account, which is not an administrator of the set before the operation, can never be counted by accident.

**The canonical operation.** The operation names removals and additions as two lists, each strictly ascending by
`account_id`; each addition holds `account_id`, both public keys and the attested `node_peer_id`. A verifier rebuilds
and compares, and rejects: a duplicate in either list; an account in both lists (the lists are disjoint); a removal that
is not an administrator in the set before the operation; an addition that already is one (additions are not
administrators); an empty resulting set; more additions than `MAX_ADMINISTRATOR_ADDITIONS_PER_OPERATION`. PS-042 derives
that constant from the largest operation that fits the 64 KiB control-plane message (spec §4.3) with a compile-time
check, and feeds the size of the largest operation into the `MAX_CHECKPOINT_ITEMS` formula of ADR 0011 §2.7.

**Order of verification, cheapest first**, so that no forged operation costs a signature before it has passed the
cheap checks:

1. the 64 KiB cap before decoding, the list caps, the canonical rebuild and the rules above;
2. the approvers: each is an administrator of the set before the operation, distinct, and their number meets the
   threshold counted on that set (both before any signature);
3. the approvals' dual signatures, at most once per approver and entry;
4. the consent of each addition (dual), then its attestation (steps 1 to 4 above).

The exact bytes, the domain strings and the known-answer vectors belong to PS-042, reviewed by security-lead.

This ADR needs no record of each member node's owner in the log, only the attestation of each account at the moment it
becomes an administrator (section 9 says why an owner record was rejected). The join delivery of spec §4.6 step 3 learns
its recipient from the signed join request, not from the log.

### 2.7 Fork choice: what ADR 0011 §2.7 settles for this ADR, and what it must still require

**Basis.** A *change administrators* operation is a spine entry of ADR 0011 §2.7 (a majority kind). Admissions and
seals are side entries and never take a height.

**What §2.7 already settles.** A replacement that met its threshold **stands against every seal and every admission**
as side entries, at any node and in any order of arrival (§2.7, "Finality": side entries take no height). It is
**final** only when the witnesses finalize it: "final" means final under ADR 0024 §2.5 (ADR 0011 §2.7 as amended,
ADR 0024 §2.17 item 3), and until then a conflicting spine sibling can still win (below). With witnesses, ADR 0024 §2.9 narrows this: a seal that reaches
the witnesses before the replacement is justified beats it, and a seal that arrives after it is justified cannot undo
it (first row of the table below).
A seal is a side entry (ADR 0022 §2.8, "The rules now", item 1); the first-version rule under which a sibling
*administrator sealed* entry won by counting the handover without A is withdrawn (ADR 0022 §2.8, "Withdrawn from the
first version"). A seal of A still wins the race of ADR 0024 §2.9: in a one-administrator network, a seal of A that
reaches the witnesses before the replacement is justified freezes the network, even when the user's replacement met
its threshold first (first and third rows; section 3). For a
one-administrator network:

| Order | Result |
|---|---|
| The user's replacement meets its threshold, then a seal of A (by anyone) arrives | Holds only when the witnesses justified the replacement before the seal reached them (ADR 0024 §2.9): the replacement then becomes final and the seal cannot undo it. Which nodes keep the seal meanwhile, and when they drop it (not before the replacement is final), is ADR 0024 §2.9 ("Seal keeping"). A seal that reaches the witnesses before the replacement is justified beats it, even when the provisional head already follows the replacement (ADR 0024 §2.9, test W6 c); see the third row. |
| A seal of A is listed in a checkpoint before the replacement | A is not an administrator and the set is empty: governance is frozen (zero administrators, §2.7; ADR 0022 Q6). |
| A seal of A is pending (kept, A an administrator after the provisional head, not yet listed; ADR 0024 §2.9) when the user composes the replacement | The replacement without the seal is valid (S5), but an honest client refuses to approve a checkpoint that omits a pending seal it holds (S4: A is an administrator of the replacement's epoch state). Once a replacement of A holds the provisional head, A's seal is held for the witnesses only, and S4 refuses no checkpoint above it (ADR 0024 §2.9, test W6 f). **Requirement on PS-550 (pending Q3(b)):** the closing state's own replacement of its own account is exempt from S4 for that account's seal (retiring A is what the seal says), otherwise a seed holder that seals A first can stop the user's handover while it keeps S5 for itself. **The exemption helps only if the witnesses justify the replacement before the seal reaches them:** PS-552 narrows S5 through the witnesses (ADR 0024 §2.9), so a seal that reaches them first still beats a replacement that is not justified yet. This is one more reason to run the handover first (section 3). |

**What §2.7 leaves open, and why it matters here.** Honest administrators approve at most one message per (height, round) and
move a vote to another message only while no entry at that height is complete, except one left out for a seal (R3;
ADR 0024 §2.11); a moved vote leaves the earlier
approval valid. So two conflicting quorum-signed spine entries at one height need a key in both approver sets: an
**equivocation** (same round) or a **move** (different rounds). With one compromised key (held by the user's copy and
the seed holder alike) the approver sets of two quorums intersect in that key, or also in an honest administrator that
moved. This happens in three cases:

- **n = 1.** Both sets are `{A}`: "replace A by A′" (user) and "replace A by T" (seed holder).
- **Odd n ≥ 3** (a quorum is (n+1)/2, and two quorums can share exactly one key). With n = 3, the sets `{A,B}` and
  `{A,C}` when B and C approved different operations at one height; the seed holder completes the other one as A.
- **Any n, when an honest administrator moves its vote (R3).** Example with n = 2: B approves Q1, then moves to Q2
  (the split is visible and no entry is complete). The seed holder completes Q1 with B's earlier approval and its copy
  of A; the user's A and B's moved approval complete Q2. O2 counts 1 to 1 (B's latest vote is Q2, the key A's latest
  vote is the seed holder's, Q1), O4 is equal, and the seed holder chooses O5 by grinding the bytes of its message. The
  pair is decided by witnessed finality (ADR 0024), not by the order.

**Corrected claim.** With **no move** and no equivocation by an honest administrator, a conflict is not possible with
one compromised key for n = 2 (a quorum is both, so a second sibling needs B to approve twice; a lone sibling signed by
the seed holder as A is below the threshold and is **not a candidate**) and for even n ≥ 4 (two quorums share at least
two keys, so one honest administrator would approve both). The even-n claim holds only without moves (ADR 0011 §2.7
test 19, "no move"). With moves, one compromised key can produce a conflicting quorum pair for any n.

The order O1 to O5 of §2.7 picks one sibling, and it is no defence against a key that the user and the seed holder
share (ADR 0011 §2.7: O2, O4 and O5 are not a defence against a compromised key, and nor is O1). In n = 1, O5
decides (the smaller signed message), and the seed holder grinds its message by choosing the new account's keys, so the
thief wins ties; and O1 (the taller branch) is no better, because the seed holder can extend its own branch alone, as
often as it likes, after it sees the user's. In n = 3 the order picks by latest votes (O2, which the seed holder's own
higher-round vote steers) and then by account ids (O4), so the seed holder chooses which honest proposal completes by
signing only that one, and may sign both in different rounds to make the choice arbitrary.

**A rule that was proposed and is dropped: "a key that appears in two conflicting quorum-signed siblings counts in
neither".** It is unsound; section 9 gives the two reasons.

**Decision: every conflicting quorum-signed pair is decided by witnessed finality (PS-552, ADR 0024), and PS-542 adds
no rule on shared keys.**

- **Where no witness has voted yet** (no witness online when the siblings appear), the order of §2.7 decides the
  provisional head (ADR 0024 §2.7, R-W4). In n = 1 the seed holder wins such a
  conflict provisionally (it out-extends the user and grinds O5): the user does not win by acting first. In an odd
  network of three or more administrators the seed holder cannot make a non-approved operation stand (a quorum needs an
  honest approval) but it chooses which of the two honest-approved operations stands first (here, and wherever it
  controls the witness plurality, ADR 0024 §2.8); the other is proposed again at the next height (residual R11). In any network where an honest administrator moved its vote (R3), the order cannot
  be relied on either (the example above): the pair waits for the witnesses.
- **Once witnesses have spoken and before an entry is final**, the provisional head above the last final entry follows
  the witnesses' latest head messages (ADR 0024 §2.7, P8); O1 to O5 decide only where no witness's head lies. That head
  is still provisional and can move.
- **Once an entry is final**, it stands (ADR 0024 P2). ADR 0024 defines the choice between siblings so that a thief
  cannot steer it: **witnesses (member nodes with witness status, ADR 0024 §2.3) vote for the first acceptable sibling
  they receive; once a witness knows that one sibling is justified it never votes for another; before that it changes
  sides only in a later epoch and only by counting head messages, never by O4 or O5** (ADR 0024 §2.6, §2.8; O5 is
  grindable in n = 1; O4 is a choice by account numbers). A final entry wins against a conflicting operation signed by
  the same key, in both arrival orders (ADR 0024 §2.14).

**The pre-vote check and the closing state (proposed, pending Q3(c)).** The §2.7 client rule (R4) says that before
voting, the client asks its gateway node for any approval by its account at that height and votes in a higher round, or
not at all if one is for a complete entry (a complete entry left out for a seal aside, ADR 0024 §2.11). For an account that is exposed, that check is a weapon: the seed holder
approves a dummy proposal as A at every new height, the closing-state device sees an approval by A and refuses to
vote, and the replacement of A never gets the vote of A. This blocks the handover **also in a one-administrator
network** (n = 1: the user's own vote is the whole quorum, so a dummy vote by the seed holder stops it unless Q3(c)
holds), in the two-administrator handover (A user + B) and in the three-administrator case where C is offline (the
last two also need Q3(a)). **Proposed requirement on PS-542 and PS-550, pending Q3(c):** an account in the closing
state (exposed, ADR 0022 §2.9) counts only the votes in its **own local record** (the per-network, per-height record
its own devices keep, ADR 0011 §2.7) and ignores any gateway-visible approval by its key that it did not make, choosing its round as one more than the
highest round in its local record. The cost
is that the closing state may vote at a height where the seed holder voted a dummy: that is a second vote (a move or an
equivocation) by a key that the log already cannot tell apart, and it needs no extra honest vote, so it adds nothing to the seed holder's
power. Every other account also ignores approvals by its own key that none of its devices recorded (ADR 0011 §2.7 R4); the difference for the closing state is only that it keeps voting after such a dummy vote.

**Requirements and tests (F4, F5).** A row or sentence marked pending Q3(a), (b) or (c) applies only if the user confirms that part of Q3 (section 10).

| For | Requirement |
|---|---|
| PS-542 | Answered by ADR 0011 §2.7 (Accepted; "Answer to ADR 0023 §2.7"), among them **no rule on shared keys** (dropped above) and the closing state counting only its own local votes (ADR 0011 §2.7 R4; pending Q3(c)) |
| PS-550 | Rewrite ADR 0022 §2.8 item 3 on §2.7 and PS-552; correct the two-administrator row (2.5); the closing state signs the replacement in every network where A is the only administrator (settled, ADR 0022 question Q2) and in every other network where A administers (pending Q3(a)); **S4 exemption for the account's own replacement, with the caveat that it helps only if the witnesses justify the replacement before the seal reaches them** (ADR 0024 §2.9; pending Q3(b)); **the closing state counts only its own local votes** (above; pending Q3(c)) |
| PS-552 (answered by ADR 0024 section 11, paragraph "ADR 0023 §2.7, row 'PS-552' of the F4 table") | A final entry wins against a conflicting operation signed by the same key, in both arrival orders (ADR 0024 §2.14). **Witnesses vote for the first acceptable sibling they receive; once a witness knows that one sibling is justified it never votes for another; before that it changes sides only in a later epoch and only by counting head messages, never by O4 or O5** (ADR 0024 §2.6, §2.8). Define what a witness quorum is in a one-administrator network and a network with few member nodes (ADR 0024 §2.12, Q-W1 decided); the thief's own member nodes cannot make a head final alone (ADR 0024 P3). State how a witnessed seal narrows S5 (ADR 0024 §2.9; the S4 caveat above; pending Q3(b)) |
| Tests (PS-042, node-engineer; PS-552) | n = 1: two conflicting replacements, both arrival orders; without witnesses the seed holder's branch wins once it extends it, with the user's replacement final first, it stands (ADR 0024 W3). n = 2 with the user's copy of A (pending Q3(a)): A (user) and B carry, a lone seed-holder operation is ignored, both orders, with a seal before and after. **n = 2, the seed holder approves a dummy proposal as A at every height: the closing-state device still votes, and the user + B replacement is valid, in both arrival orders. Same with n = 3 and C offline. (Pending Q3(a) and Q3(c).)** **n = 1, the seed holder approves a dummy proposal as A at every height: the closing-state device still votes, and the user's replacement is valid, in both arrival orders. (Pending Q3(c).)** n = 3 split approvals: B approves X, C approves Y, A completes both: one stands, the other is proposed again and accepted at the next height, both arrival orders, and every node reaches the same head. A late sibling after the first was extended: the extended branch stays. A witness that knows one sibling is justified never votes for another, and never chooses by O4 or O5 (ADR 0024 W9, W15). Property test: with one compromised key, an even number of administrators and **no move**, no conflicting quorum-signed pair exists. Move test (any n, example n = 2): B approves Q1, moves to Q2, the seed holder completes Q1 with B's earlier approval: O2 ties 1 to 1, O4 is equal, O5 is the seed holder's choice, so a conflicting pair exists and the entry that becomes final first stands, in both arrival orders (ADR 0024 W14, W20). Two conflicting operations by an honest administrator who equivocates alone: no effect on entries it did not sign twice |

### 2.8 Custom-construction checklist (the attestation, the consent and the reclaim code)

Precedent: ADR 0022 §2.10.

| Item | Answer |
|---|---|
| DoS cost paid before rejection | Reclaim: the per-prefix rate limit, then the state, then the constant-time code comparison; the dual signature work only after a correct code (2.2). Addition proofs: the cap and canonical checks, then approvers in the pre-set and the threshold count, all before any signature; then approvals, consent and attestation, each at most once (2.6). |
| Bypass paths | The reclaim has no remote entry point except the redemption, behind the code. The attestation is produced only by the node's administration action for its current owner and re-reads the owner row in the same transaction (2.3); it is verified inside the operation, never as a free-standing credential. A change of administrators without an attestation, with an attestation from a non-member, from a stale head or for another account is rejected (F2 tests); a missing consent is rejected; an invalid attached proof rejects only that copy, never the entry id, and a valid copy is accepted (2.6). |
| Revocation and expiry timing | The reclaim acts at the commit (2.3). An attestation is good for one head (2.6); the code expires with its lifetime (Q2) and with the next run of the command; an administrator, once added, stays until the majority removes it (2.5 item 4). The node's clock is read only for the code lifetime, a local value (no trusted time is required for correctness of any governance entry). |
| Bootstrap and stale-state recovery | A restored backup brings the old owner back; the guide says to rerun (2.1). A crash between commit and print loses the code: rerun. A crash between commit and cleanup: the cleanup row completes at start-up (2.1). A node behind on the log refuses to attest a head it does not hold. |
| Secrets in env, disk or logs | The code is a secret type, never in a log or error, printed only to a terminal (2.1, 2.2); the store holds a verifier only. The attestation and the consent hold public data. The docker logging driver is avoided by `docker exec -it` and the non-terminal refusal. |
| Canonical form of hashed and signed inputs | Attestation and consent bytes have fixed or length-prefixed fields and one encoding; `account_id` is recomputed from the identity key (ADR 0001 §2.9); `node_peer_id` is checked against the verifying key; the operation lists are sorted, disjoint and free of duplicates (2.6). |

## 3. The single-administrator residual and its mitigation

**R1 — one administrator, exposed seed.** The seed holder signs with the same single vote as the user. To replace A by
an account of its own, T, the seed holder needs T to own a member node (an attestation, 2.6): it gets one with a
threshold-1 admission signed as A, and can prepare that long before any reclaim. In a one-administrator network A's
approval is the majority, so that admission can also carry witness status (checkpoint kind `0x03`, ADR 0024 WS2): a
seed holder that prepares early can come to hold the witness plurality or the witness quorum and win (ADR 0024 §2.12,
§2.13, R-W3); the early sign is the key-exposure signal for admissions approved by A that no device recorded (ADR 0024
§2.13). Then the two conflicting
replacements are decided as in 2.7: the one that becomes final first wins (ADR 0024 §2.14); **while no witness is
online, the seed holder wins provisionally**, and where no witness is ever online it wins once it extends its branch. Either way the user does not win by acting second, and a seal of A made first by the seed holder
freezes the network unless PS-550 adds the exemption of 2.7 (pending Q3(b)), which helps only if the witnesses justify the
replacement before the seal reaches them (ADR 0024 §2.9). If the user no longer holds A's key, the network belongs to the seed holder.

Mitigation:

1. **Hand over first, and prepare before the first step that alerts.** The closing checklist (ADR 0022 §2.9) puts
   "replace A by A′" in every network where A is the only administrator before any other step that alerts a seed
   holder, and before the seal (sealing the only administrator freezes the network, ADR 0022 Q6). The new account needs a
   member node first: reclaiming A's node from the host (2.1) is local and quick, **and it is itself the alert**: the seed
   holder learns of it from its first refused action on that node (2.3), and the attestation (2.6) can only be requested
   after the redemption and is bound to the current head. So the user prepares everything that does not depend on the
   reclaim (the new account created and its contact verification done, the closing-state device ready, the networks
   listed, and the same for every node to be reclaimed), and then runs the reclaim, the redemption, the attestation
   request and the signing back to back, one network after the other. **The handover is done when the client shows it
   final** (ADR 0024 §2.14, R-W4); until then a conflicting replacement can still win.
2. **Prevent it.** The network administration screen warns, while a network has fewer than two administrators on
   separate accounts, that one exposed seed gives full control of the network, and explains that with an admission
   threshold of 1 any single administrator admits nodes alone. With two administrators on separate accounts, a lone
   seed holder of one of them never reaches a majority (2.5 table).
3. **After a loss.** A new network, created by the new account, and the members' nodes invited again; members verify
   the new administrator in person (spec §3.2).

Severity, for security-lead to rate: inherent to one-administrator governance, as the seal's R4 is (ADR 0022 §4).

## 4. Per-actor before and after

Each actor with this ADR and without the seal; the seal's own effects are ADR 0022's tables. Before this ADR, spec §4.6
has the claim by first-start code, no reclaim, and changes of administrators by majority.

| Actor | After |
|---|---|
| Owner whose seed may be exposed | Runs the command on the host (`docker exec -it`), redeems the code with the new account; the old account is refused from the command's commit |
| Seed holder, no host access | Administers the user's nodes until the command commits, then nothing; cannot start the reclaim, read the code or redeem it, and cannot lock the user out of redeeming; learns that a reclaim happened (its next action is refused) and can only guess the code at the per-prefix rate |
| Node host | Installs a new owner with one command; sees the old and the new account (it already sees who claims) |
| The node | Refuses the old owner from the commit (per request and per stream item); pins the new owner; drops join requests in flight and lists them; keeps its memberships and mailboxes |
| New account | Owner of the node after redemption; administrator only after a majority-signed addition with an attestation, its consent and (recommended, Q1) a verified contact |
| Old account in its closing state (ADR 0022 §2.9) | Cannot redeem the code (2.2 rule 5); signs "replace A by A′" in every network where A is the only administrator (settled: the option the user accepted in ADR 0022 question Q2) and in every other network where A is an administrator (recommended, pending user decision Q3(a)) |
| Other administrators, three or more | Replace A by A′ in one operation; A's own copy counts toward the majority (pending Q3(a)); they see the whole operation on one screen; they approve A′ only as a verified contact (recommended, Q1); after a split vote completed by the seed holder, the one that did not stand is proposed again (R11) |
| Remaining administrator, two-administrator network | With the user's copy of A: two of two, replace A by A′ (pending Q3(a); until then the ADR 0022 §2.8 deadlock stands). Without it: still deadlocked, and no key rotation either (ADR 0022 seal, or a new network) |
| Single-administrator network | Hand over first, prepared, and done only when the client shows it final; screen warning while under two administrators; the replacement that becomes final first wins a conflict (ADR 0024 §2.14), and while no witness is online the seed holder wins provisionally; a new network after a loss (R1) |
| Member nodes | Sign an attestation only for their current owner at a given head; verify the attestation and the consent inside the operation; the log gains no owner records; those with witness status vote for finality (ADR 0024 §2.3), and member nodes still never author governance entries |
| Network secrets | Only join bundles go to an owner; later keys go to nodes (2.4); the administrators rotate after a reclaim (not possible in a deadlocked or lost network); administrators deny dropped join requests |
| Wire observers, swarm readers | Unchanged; the reclaim is local and the redemption is a normal authenticated request |

## 5. Residual risks

| # | Residual | Mitigation |
|---|---|---|
| R1 | One administrator, exposed seed: of two conflicting replacements by the user and the seed holder, the one that becomes final first wins (ADR 0024 §2.14); while no witness is online the seed holder wins provisionally; without the key the network is lost | Section 3 |
| R2 | Until the host runs the command, the seed holder administers the node | The seal refuses it earlier where the node learns it (ADR 0022 §2.8); SE-01 puts the reclaim first |
| R3 | Remote changes made before the reclaim persist (UI overrides, memberships) | The command lists them; `--reset-ui-values`; the new owner leaves unwanted networks |
| R4 | Threshold-1 admissions signed as A before the replacement (members without witness status from two administrators on; with one administrator they can carry witness status, ADR 0024 WS2, §2.13) | The administrators review and expel by majority; the screen explains threshold 1 |
| R5 | `pnet` keys delivered to the old owner before the reclaim, or by a join request approved after it, are known to the seed holder (`pnet` layer, sealed rendezvous records; not the membership gate). **In a deadlocked network (two administrators, A's key lost) or a lost one, the key cannot be rotated** | Majority key rotation after the reclaim; the checklist names the networks, including those with a dropped join request; their administrators deny the request or rotate; a deadlocked or lost network needs a new network |
| R6 | A stale attestation lets the administrators add an account that no longer owns the node | The attestation is bound to the head, so the window is the approval of one operation; the majority removes the account; administrators add only verified contacts (Q1) |
| R7 | The attestation links an administrator's account to one member node in each network where it administers; parties in two networks can link those nodes (spec §4.2 aims at nodes not being correlated across networks) | Only administrators are attested, at the moment they are added; the account is already in both logs as an administrator; spec §4.2 and §4.8 state the caveat (section 6) |
| R8 | The host and the node see that the new account replaced the old one; administrators see it in the log (PS-528 F6 class) | Inherent to a reclaim and to a replacement; no record outside the node and the network's log names both |
| R9 | Whoever controls the host can reclaim the node from its owner | Inherent; the host is trusted for the node (threat model §2.8) |
| R10 | The reclaim code can be read from the host's terminal, and (by a one-off container) from the Docker logging driver; a seed holder that shares the user's source prefix (IPv4 /32 or IPv6 /56, as behind one NAT) can use that prefix's allowance up for a window | Single use, latest code only, expiry (Q2), a code too long to guess online, per-prefix limit with no lockout and no burn, never in the node's log, `docker exec -it` in the guide, refusal on a non-terminal; the user redeems from another network |
| R11 | In a network with an odd number (3 or more) of administrators (or, for any number, when an honest administrator moves its vote, ADR 0011 §2.7 R3), when two honest administrators approve different operations at one height, the seed holder (holding the third key) completes one or both and so **chooses which honest-approved operation stands first**, until an entry is final (ADR 0024); that choice exists only where no witness has voted yet, or where the seed holder controls the witness plurality | Cost: one re-proposal of the other operation at the next height; the seed holder cannot make a non-approved operation stand and cannot manufacture the split alone; the honest majority may propose "remove A" at once |

## 6. Spec amendment proposed for §4.6, §4.2, §4.8, §7.2 and §7.3 (applied by the spec card, follow-up F7)

Under "Of the node", after the first bullet:

> - **Reclaim from the host (ADR 0023).** A local command on the host (`pigeon-node owner reclaim`) puts the node into
>   *reclaim pending*: from that moment the node has no remote owner and refuses every administration action and
>   owner-only read of the previous owner. It prints, on its own output (to a terminal) and never in the log, a
>   single-use code of the same kind as the first-start code (length, lifetime and attempt limit pending the user's
>   decision, ADR 0023 Q2); a new identity redeems it from the app and becomes the owner. The previous owner cannot
>   redeem it. Failed redemptions are limited per source prefix and never burn or lock the code. Ownership is not a
>   setting: no administration action starts, delays or cancels a reclaim, and there is no remote ownership transfer.
>   The command lists the values changed from the UI, can reset them, and lists the networks whose join requests it
>   dropped.

Under "Of a private network", replace "Administrators are always owners of nodes of that network." with:

> Administrators are always owners of nodes of that network **when they are added**: each addition carries an
> attestation signed by a member node's per-network key naming the account, and the account's own consent. A later
> change of the node's owner does not change the administrator set (ADR 0023).

In the default policy, after "more than half of the administrators to change administrators…":

> A change of administrators may remove and add accounts in one operation; its threshold is counted on the set before
> it (the state after the entry's checkpoint). Approving an addition requires the added account to be a verified contact of the approving administrator (ADR
> 0023 §2.5; pending the user's answer to Q1).

After "Expelling a node":

> - **Deliveries after admission.** Only the join delivery goes to the owner's identity; key rotations and certificate
>   renewals go to the member node itself (ADR 0023 §2.4).

§4.2, caveat on the per-network `PeerId`: an administrator's node attestation names one member node of each network
where the account administers, so two parties that are in two such networks can link those nodes (ADR 0023 R7).

§4.8 gains rows "Node host: the accounts that claim and reclaim the node" and "Members and administrators of two networks:
the administrator's member node in each, through the attestation (R7)".

§7.2: F10 becomes "Claim a node with the first-start code; reclaim it from the host" and F15 "Add, remove and replace
administrators with quorum; an operation without quorum is rejected", so no flow is renumbered (later-phase flows
start at F30 by the user's decision on ADR 0022 Q5).

§7.3 gains attack tests: the previous owner acting after a reclaim; a change of administrators without an attestation,
with an attestation from a non-member, from a stale head, and for another account; a change without the added account's
consent; a conflicting pair of replacements in networks of one, two and three administrators (2.7).

The spec §4.6 sentence that a majority prevents two conflicting operations is corrected by PS-545 with the text of
ADR 0024 section 7 item 1, not here.

## 7. Proposed cards and criteria

Points are the proposer's estimates; the producer re-estimates.

| # | Card or criterion | Owner | Reviewer | Points | Depends on |
|---|---|---|---|---|---|
| F1 | Card PS-1043: node host reclaim (2.1 to 2.4): the command; the pending state with the earliest `AccountId` kept on rerun; one SQLite file or the cleanup row; the code from the PS-040 construction on standard output only, refused on a non-terminal; the redemption order of 2.2; the ownership re-read per request, per stream item, `BEGIN IMMEDIATE`; join requests dropped and listed; `--reset-ui-values` with live or "needs a restart" values; `docs/guide/node.md` section (`docker exec -it`, backup restore warning, checklist for dropped requests). Tests: race between an administration action, an attestation signing or a join send and the reclaim commit; a crash between commit and print and between commit and cleanup; the old owner and a sealed account refused; an older code refused after a newer one; a rerun keeping the first `AccountId`; failures from one prefix not blocking another and never burning the code | node-engineer | security-lead | 3 | PS-040 |
| F2 | PS-042 criterion "ADR 0023 §2.5 and §2.6 (F2)", node-side signer PS-1043 criterion "ADR 0023 §2.6 attestation signer (F2)": atomic *change administrators* (2.5, 2.6): canonical lists, threshold on the set before, the consent domain, the attestation (domain in `NODE_KEY_SIGNING_DOMAINS` and ADR 0001 [A4] under [A19], bytes, known-answer vectors), cheapest-first verification, additions cap with a compile-time check; tests for the three rows of the 2.5 table, a seed holder alone below the majority in a two-administrator network, an attestation from a non-member, from a stale head, with mismatched peer id or account id, refused; a missing consent refused; a consent never counted as an approval; a copy with an invalid attached proof rejected while the same entry id is accepted when a copy with valid proofs arrives, in both orders (no poisoning by a relay); a superset-checkpoint version refused with the earlier version's consent and accepted with a new one; a seal of A listed in the checkpoint removing A from the count; admin clients refuse join requests from sealed or replaced accounts | node-engineer | security-lead | +2 inside PS-042 | PS-542 |
| F3 | PS-044 criterion "ADR 0023 §2.4 item 2 (F3)": rotations and renewals addressed to member nodes, never to an owner identity; test that the old owner of a reclaimed node cannot read the next rotation | node-engineer | security-lead | +1 inside PS-044 | F1 |
| F4 | Inputs to PS-542, PS-550 and PS-552: the requirements and tests of the table in 2.7 (the rows marked pending Q3(a), (b) or (c) only if the user confirms that part); done: PS-542, PS-550, PS-552 (ADR 0011 §2.7, ADR 0022, ADR 0024) | security-lead | technical-director | 1 | — |
| F5 | PS-550 input: ADR 0022 §2.8 two-administrator row corrected (2.5); the closing state (§2.9) signs "replace A by A′" in every network where A is the only administrator (settled, ADR 0022 question Q2) and in every other network where A is an administrator (pending Q3(a)), which **widens the closing-state operations beyond the list of the option the user accepted (Q3 below)**; checklist order of section 3; the S4 exemption with its caveat (pending Q3(b)); the closing state counting only its own local votes (2.7; pending Q3(c)); done: PS-550 (ADR 0022 §2.8, §2.9, section 10.1) | security-lead | technical-director | +1 on PS-550 | — |
| F6 | Card PS-1047 (UX): SE-01 network entries (one, two, three or more administrators) worded on 2.5 and section 3; the reclaim steps with `docker exec -it`; the networks with dropped join requests; the warning under two administrators; the verified-contact rule on approval; the approval screen showing every removal, addition and the resulting set | ux-designer | security-lead | 2 | Q1 |
| F7 | PS-545 criterion "ADR 0023 section 7 row F7": spec, section 6 applied to §4.6, §4.2, §4.8, §7.2 and §7.3 | technical-director | security-lead | 1 | this ADR reviewed |
| F8 | Card PS-1051 (threat model §2.6): what a reclaim and a replacement do and do not do; R1, R5, R7, R10, R11 | security-lead | technical-director | 1 | this ADR reviewed |
| F9 | Card PS-1048 (core): the approval gate (verified contact required to sign an addition, with the own-new-account exception, per Q1) and the closing-state operations (replace in every network where A is the only administrator, settled by ADR 0022 question Q2, and in every other network where A administers, pending Q3(a)) | sdk-engineer | security-lead | 3 | Q1, PS-550 |
| F10 | Card PS-1049 (client and SDK): request the attestation, compose the replace operation and collect the consent; refuse to approve join requests from sealed or replaced accounts; show the whole operation | sdk-engineer | security-lead | 3 | F2, F6, F9 |
| F11 | PS-040 criterion "ADR 0023 §2.2 (F11)": reclaim and first-start share one state machine; attempt limit per source prefix, no global counter, no burn; the code as a secret type with trybuild tests; the redemption's proof of possession with its domain; values from Q2 | node-engineer | security-lead | +1 on PS-040 | Q2 |
| F12 | Card PS-1050 (E2E): reclaim (F10) and replace administrator (F15) against real nodes, including a conflicting replacement in a one-administrator network | sdk-engineer | security-lead | 3 | F1, F2, F10 |

## 8. Consequences

- **Better.** A seed holder loses a reclaimed node for good, without any step it can block or lock; the
  two-administrator network is no longer deadlocked while the user holds the old key, if the user confirms Q3(a) (until then the ADR 0022 §2.8 deadlock stands); a replacement is one
  majority-signed operation that the approval screen shows whole.
- **Harder.** One more ownership state and one host command on the node; two new signed objects (the attestation, the
  consent); a verified-contact check on administrator approvals (recommended); PS-044 must address rotations to nodes;
  PS-542, PS-550 and PS-552 carry requirements from section 2.7.
- **Remains.** R1 (one administrator), R2 (the window before the host acts), R5 (old `pnet` keys, and no rotation in a
  lost or deadlocked network), R11 (the seed holder chooses which honest-approved operation stands first, where no witness has voted yet or where it
  controls the witness plurality), and the majority assumption of spec §4.6.

## 9. Alternatives rejected

- **Reclaim by the old seed or by a recovery statement.** No stronger than the stolen seed (spec §1); the same reason
  the move was rejected.
- **A remote ownership transfer signed by the owner.** The seed holder could transfer the node to itself first.
- **The reclaim code in the node's log, or on the output of a one-off container.** Logs and logging drivers may be
  collected by other software; the command has its own output on a terminal.
- **A global redemption attempt counter, or a code that a number of failures burns.** A seed holder that learns of the
  reclaim could lock the user out of redeeming for good, and in a one-administrator network the new account would never
  get a member node (R1).
- **A control socket to the running node.** A new local listener; the per-request re-read of the ownership row gives
  the same effect through the store.
- **Owner records in the governance log, updated by a no-quorum "owner changed" entry.** Needed only if the log had to
  know every node's owner; it would expose every member node's owner to all members, correlate nodes across networks
  through their owner, and add a third kind of entry below majority to the PS-542 rule. The attestation at addition and
  node-addressed rotations need neither.
- **A reclaim that removes the old owner from the administrator set, or makes the new owner an administrator.** Any
  node's host could then change the administrator set without the majority (2.5 item 4).
- **Replacing an administrator with member nodes' votes in small networks.** Changes the trust model of spec §4.6
  (administrators are accounts, not nodes) for one case; not without a user decision.
- **An attestation without a position.** Leaves R6 open for as long as the node keeps its owner; binding the head costs
  one more request when the head moves.
- **Freezing governance on any proven equivocation.** One seed holder could then freeze a network of three
  administrators by completing two operations that two honest administrators approved separately, and the honest
  majority could not replace it, expel its nodes or rotate.
- **"A key in two conflicting quorum-signed siblings counts in neither".** Unsound: in a one-administrator network
  the seed holder extends its own sibling alone and the rule never applies, and the vote release it needs makes nodes
  that hold different siblings diverge. Witnessed finality (PS-552, ADR 0024) decides every conflicting pair instead.

## 10. Questions

| # | Question | Recommendation |
|---|---|---|
| Q1 (user) | Approving an administrator addition requires the added account to be a verified contact (in-person safety number) of the approving administrator, or only shows the unverified warning of spec §3.2? | **Recommended, pending user decision.** Required for every addition, verified over a channel independent of the old account (in person or a live call); the only exception is the user's own new local account created at CA-03 on the device that holds the closing-state old account. Reason: the seed holder can ask every administrator to add its own "new account" from the old one. To be asked together with Q3 |
| Q2 (producer, then user) | The first-start code has no values in the spec: length or entropy, lifetime, redemption attempt limit. PS-040 cannot be Ready without them; the reclaim code reuses them | **Recommended, pending user decision.** Code of at least 128 bits (QR as the primary form; the text form under the parser rules of spec §3.2); reclaim-code lifetime of 1 hour, a rerun gives a new code; the first-start code dies at node restart; a per-source-prefix rate limit with no lockout, no global counter and no burn. This ADR adds no value of its own beyond these recommendations |
| Q3 (producer, then user) | F5 widens the closing-state operations beyond the option the user accepted in ADR 0022 Q2 (option 1: seal, handover in one-administrator networks, re-publishing the seal): three parts: **(a)** the closing state also signs "replace A by A′" in every network where A administers; **(b)** it is exempt from S4 for its own account's seal (2.7); **(c)** it counts only its own local votes against the pre-vote check of ADR 0011 §2.7 R4 (2.7). Does this need the user's re-approval? | **Recommended, pending user decision.** The producer informs the user and asks for confirmation in the same batch as Q1, naming all three widenings. No security weakening: the seed holder already holds these powers, each is still gated by the password and presence of the closing state, and from two administrators on it needs honest co-approvers; the cost is a longer retention of old signing keys. It does not block this ADR; PS-550 carries it. The widening is needed for the two-administrator row of 2.5 |

## 11. Compliance with the card

The criteria of PS-525 (Done): the host reclaim that a holder of the old seed alone cannot run, 2.1 to 2.3; the
replacement by the majority rule, 2.5 with 2.6 and 2.7; the single-administrator residual, section 3 and R1; the
per-actor table, section 4; the spec §4.6 amendment, section 6.

## 12. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-25 | PS-525 | First version, Proposed |
| 2026-10-25 | PS-525 (rework r1, security-lead review SL-PS525R, 15 findings) | 1: 2.7 rewritten on ADR 0011 §2.7 with requirements and tests for PS-542, PS-550, PS-552; 2.5 item 2, R1, table, F4 corrected. 2: redemption order and per-prefix limit without global counter or burn (2.2); summary, 2.3, section 3 and section 4 corrected. 3: join requests in flight listed and handled (2.1, 2.4). 4: node-key domains in ADR 0001 [A19] (2.6, F2). 5: attestation verifier checks and head binding (2.6). 6: consent domain, canonical operation, cheapest-first order (2.6). 7: per-item ownership check, `BEGIN IMMEDIATE`, external effects (2.3). 8: one SQLite file or cleanup row, `--reset-ui-values` on a running node (2.1). 9: rerun keeps the earlier `AccountId`; backup restore (2.1). 10: terminal-only output, `docker exec -it`, secret type, proof of possession (2.1, 2.2). 11: deadlocked network cannot rotate (2.4, table, R5). 12: spec amendment rows (section 6). 13: approval screen (2.5 item 6). 14: cards F3, F9 to F12 (section 7). 15: checklist (2.8). INFO: Q3. Q1 and Q2 written as recommendations pending the user |
| 2026-10-25 | PS-525 (rework r2, security-lead re-review, 2 MEDIUM + 4 LOW) | 1 MEDIUM: the "shared key counts in neither" rule dropped (2.7, section 9); every conflicting pair decided by PS-552 witnessed finality, member nodes attest the first valid sibling seen, never two, never by O4 or O5; R11 reworded; one-administrator text now "otherwise the seed holder wins" (2.5 table, R1, section 3, section 4, R1 row). 2 MEDIUM: the closing state counts only its own local votes against the vote-once-per-height check (2.7, F4 and F5 rows, test, Q3). 3 LOW: spec prefix IPv4 /32, IPv6 /56 (2.3, R10). 4 LOW: proofs outside the signed bytes reject only the copy, consent re-signed per version (2.6, 2.8, F2). 5 LOW: S4 exemption helps only if the replacement is witnessed final before the seal (2.7 table, section 3, F5). 6 LOW: "the set before the operation" is the state after the checkpoint (2.5 item 1, 2.6, section 6) |
| 2026-11-01 | PS-852 (security lead SL-PS852) | 2.7 table row "meets its threshold, then a seal of A arrives" holds only when the witnesses justified the replacement before the seal reached them, cites ADR 0024 §2.9 ("Seal keeping") for which nodes keep the seal and when they drop it, and names the converse (test W6 c); the "What §2.7 already settles" lead-in, the third row and section 3 say "justified before the seal reaches the witnesses" instead of "witnessed final", as ADR 0024 §2.9 states. No rule changes |
| 2026-11-01 | PS-854 (security lead SL-PS854) | 2.7 row "A seal of A is pending": uses the terms of ADR 0024 §2.9 (pending: kept, A an administrator after the provisional head, not yet listed; before, "held" named the kind that is not pending there) and the amended ADR 0011 §2.7 S4 (the refusal covers a pending seal, a seal of an administrator of the checkpoint's epoch state; above a replacement of A that holds the provisional head the seal is held for the witnesses and S4 refuses nothing, ADR 0024 test W6 f). No rule of this ADR changes |
| 2026-11-01 | PS-856 (security lead SL-PS856) | 2.5 item 2, "What §2.7 leaves open" and "The pre-vote check and the closing state": the restated R3 and R4 bar ("only while no entry at that height is complete") points to the relief of ADR 0024 §2.11 (a complete entry left out for a seal the client holds does not block a move); the conclusions (moves listed as a conflict case; the seed holder cannot make an operation no honest administrator approved stand) are unchanged |
| 2026-11-01 | PS-571 (security lead SL-PS571) | The ADR 0023 changes of ADR 0024 section 8 applied. 1: witnesses vote for the first acceptable sibling, never for another once they know one is justified, change sides only in a later epoch by head messages, never by O4 or O5 (2.7 "Decision" bullet "Once an entry is final", F4 rows "PS-552" and "Tests"). 2: the replacement that becomes final first wins, the seed holder wins provisionally while no witness is online (section 1, 2.5 item 2, 2.5 table row "One: A only", 2.7 "Decision", section 3 R1, section 4, section 5 R1, F4 "Tests"). 3: R11 holds until an entry is final and only where no witness has voted yet or the seed holder controls the witness plurality (R11, 2.5 item 2, 2.5 table row "Three or more", section 8). 4: rotations to the nodes of `M` and used at finality, join bundles at finality (2.4 items 1, 2; item 4: no key switch where finality stopped, Q-W2). 5: the handover is done when the client shows it final (section 3 mitigation 1, section 4). 6: already applied by PS-852; the F4 "PS-550" row now says justified before the seal reaches the witnesses. Also: "canonical head" read as the provisional head (2.6); "What §2.7 already settles" separates standing against side entries from finality under ADR 0024 §2.5; section 4 "Member nodes" row and the Inputs line name witness status; threshold-1 admissions signed as A are members without witness status from two administrators on and can carry it with one administrator (ADR 0024 WS2, §2.13, R-W3: 2.5 item 7, section 3 R1, section 5 R4); 2.7 "Decision" gains the state where witnesses have spoken and nothing is final yet (provisional head by head messages, ADR 0024 §2.7, P8). Q3(a), (b) and (c) stay pending and labelled. No rule of this ADR changes |
| 2026-11-07 | PS-1026 (technical-director TD-PS1026) | Body rewritten as the decision in force, still Proposed; no rule added, dropped or changed in meaning; headings, section numbers, numbered items (F1 to F12, R1 to R11, Q1 to Q3, the verifier steps of 2.6), every label pending Q1, Q2, Q3(a), (b) or (c), the 2.6 byte layouts, the 2.7 Order/Result table, the F4 rows PS-550, PS-552 and Tests, section 5, the §6 spec text and section 10 unchanged; contradictions K1 to K3 listed on the card with both texts and ruled by the security lead (rows below; the frozen texts above change only by those ruled edits) |
| 2026-11-07 | PS-1026 (technical-director TD-PS1026, summary) | Header: card and rework chatter cut from the Status line, History line added; Inputs: card ids dropped from the ADR 0011 §2.7 entry, ADR 0022 no longer "under rework by PS-550" (PS-550 Done); its §2.8 entry names the withdrawn first-version fork rules instead of item 3; Non-goals name ADR 0011 §2.7 and ADR 0024 instead of PS-542 and PS-552; history in git 79d8b74 |
| 2026-11-07 | PS-1026 (technical-director TD-PS1026, summary) | 2.5: the correction of the ADR 0022 §2.8 two-administrator row now says ADR 0022 carries it (PS-550 Done), still pending Q3(a); 2.7: the "earlier idea" sentence cut and the dropped shared-key rule cut to one sentence pointing to section 9, which keeps both reasons; F4 row PS-542 points to its answer in ADR 0011 §2.7 (Accepted); history in git 79d8b74 |
| 2026-11-07 | PS-1026 (technical-director TD-PS1026, summary) | Section 4: the Before column cut, the intro keeps the state before in one sentence, the seed holder's After cell names "the user's nodes"; section 11 cut to one paragraph; section 6: the spec majority sentence is corrected by PS-545 with ADR 0024 section 7 item 1 (ADR 0024 §7 names PS-545); section 7: F4 and F5 record that PS-542, PS-550 and PS-552 are Done; history in git 79d8b74 |
| 2026-11-07 | PS-1026 (security-lead ruling SL-RULE-PS1026, K1) | 2.7 "What §2.7 already settles": the false sentence that the "seal wins, network frozen even if the user acted first" outcome does not exist is replaced by the rule in force: only the first-version rule of ADR 0022 §2.8 (a seal winning by a rule) is withdrawn, and in a one-administrator network a seal of A that reaches the witnesses before the replacement is justified still freezes the network when the replacement met its threshold first (ADR 0024 §2.9; as the first row and section 3 R1 already state); the pointer to ADR 0022 §2.8 item 3 (now the S4 fold-in rule) is replaced by "Withdrawn from the first version" and item 1. No rule changes |
| 2026-11-07 | PS-1026 (security-lead ruling SL-RULE-PS1026, K2) | 2.7, paragraph on the order O1 to O5: the sentence that §2.7 argues O5 applies only to "a quorum that is entirely compromised" is cut (ADR 0011 §2.7 makes no such argument and states that O2, O4 and O5, and O1, are not a defence against a compromised key); the lead cites that statement; the n = 1 and n = 3 analysis kept word for word. No rule changes |
| 2026-11-07 | PS-1026 (security-lead ruling SL-RULE-PS1026, K3) | Section 4 row "Old account in its closing state", F4 row PS-550, F5 and F9: the closing-state replacement is split into the one-administrator handover, settled by the option the user accepted in ADR 0022 question Q2, and every other network, pending Q3(a), as 2.5 item 2, ADR 0022 §2.8 item 7 and the Q3 row (a) state; the blanket label read as if the one-administrator handover, on which the section 3 mitigation rests, were unsettled. Q3 row unchanged. No rule changes |
| 2026-11-07 | PS-1040 (technical-director TD-PS1040; producer ruling option (a)) | Section 7: F1 is live (spec §1 row "Seed exposure", ADR 0022 §2.8 owned node with a sealed owner) and is kept, not cut; it names its build card PS-1043; F11 names its criterion "ADR 0023 §2.2 (F11)" of PS-040; the dependencies of F3 and F12 on F1 and the F1 tests cited in 2.1 and 2.3 unchanged. No rule changes |
| 2026-11-07 | PS-1045 (technical-director TD-PS1045) | Section 7: F2 names its PS-042 criterion "ADR 0023 §2.5 and §2.6 (F2)" and, for the node-side signer of the attestation, its PS-1043 criterion "ADR 0023 §2.6 attestation signer (F2)"; F3 its PS-044 criterion "ADR 0023 §2.4 item 2 (F3)" and F7 its PS-545 criterion "ADR 0023 section 7 row F7" (the "or folded into PS-545" choice is made); F6, F8, F9, F10 and F12 name their cards PS-1047, PS-1051, PS-1048, PS-1049 and PS-1050; F10 also depends on F6, so its approval screen is built from the design (design before code). Row contents otherwise unchanged. No rule changes |
