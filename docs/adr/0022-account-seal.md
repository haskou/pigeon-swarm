<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0022 — Account seal: a permanent, absorbing retirement of an account, with no successor

- Status: **Accepted** for sections 2.1 to 2.7 and 2.9; section 2.8, and the rules of 2.4, 2.6 and 2.7 that rest on
  the witnesses, stand only with ADR 0024, which is Proposed. Independent security reviews: 2026-10-24 and 2026-10-25,
  not accepted; 2026-12-10, accepted. Decided on 2026-10-24: the seal ships in v1, whole.
- Amended 2026-12-10: accepted after the independent security review; the rules marked pending ADR 0023 Q3(a), Q3(b)
  and Q3(c) stay provisional until those questions are decided. Every residual of section 4 names what closes it, or why it is inherent.
- Spec: not built yet. The values and rules of the seal are in the account seal design, which is not published yet;
  the work is planned for milestone M2.9 (the record, nodes and clients), milestone M3 (the governance side) and
  milestone M4 (the seal screens and the end-to-end seal flow). In code so far: the outbox drop reason `AccountSealed`
  (`crates/core/src/outbox/state.rs`, mapped by the SDK), which no seal triggers yet, and the reserved domain string
  `pigeon.account-seal.v1` (`crates/proto/src/signing_domains.rs`, listed as designed and not yet in code). Built text this ADR leans on: ADR 0001 section 2.1.1 (the seed and the account), ADR 0021 section 2.0
  (mailboxes and quotas), ADR 0027 section 8 (identity propagation between networks), threat model section 2 (what each
  actor learns) and section 2.15 (attacks that must fail).
- Source: the reasons of the record rules are ADR 0011 sections 2.6 and 2.7.
- Related: ADR 0011 §2.6 and §2.7 (the reasons of the record rules and of the governance side entries S1 to S5; the
  rules S1 to S5 are in the governance design, not published yet); ADR 0014 (directory protocol), ADR 0021 (intro
  queue), ADR 0023 (reclaim, administrator replacement), ADR 0024 (witnessed finality; which seals a node keeps, and
  when it drops one, is rule "Seal keeping" of the governance design, not published yet)
- Custom construction: **yes** (a new identity-signed record with a verifier rule at every node and client, and a
  governance side entry); it had an independent security review, see Status.
- Pending decisions: ADR 0023 Q3(a), Q3(b) and Q3(c), defined in ADR 0023 section 8; sections 2.4, 2.6 and 2.8 below
  mark the text that depends on them.
- Identity key: the post-quantum signature is ML-DSA-87 and the `AccountId` commits to its key (ADR 0012 §2.4), so the seal of a forged `IdentityDoc` is not a first-sight gap (the seal record and its sizes are not built yet).

## 1. Context

Seed exposure is answered by a guidance screen, not a move: every step of a move is signed with the old
identity key, the thief derives the same key from the seed, and a contact cannot tell two competing moves apart. The
screen cannot stop the old account. A seed holder keeps signing `DeviceList`s, publishing bundles, starting sessions and
holding administrative roles, and revoking devices does not help because the next list is signed with the same seed
(threat model §2.6). We want a record signed with the account key that retires the account for good, names no
successor and is absorbing like "a revocation always wins" (ADR 0011 section 2.6). The nearest precedent, the `HandleEntry`
withdrawal, is not absorbing.

**Outcome.** The seal can only end an account and carries no other content, so it does not matter who signs it: owner
and thief both can, and nothing beats a seal. That is what the move lacked. The limit is reach: a verifier that never
receives the seal keeps trusting the account. The seal is irreversible, and a vandal who holds the seed can use it to
end an account that is already compromised.

## 2. Decision

Not built yet. The values and rules are in the account seal design, which is not published yet; the work is planned
for milestones M2.9 and M3, and milestone M4 (the seal screens and the end-to-end seal flow) (header). This section says what was decided and why.

### 2.1 The record

`AccountSeal` is `account_id` plus an XEdDSA and an ML-DSA-87 signature over `domain || account_id`, verified only under
the keys of an `IdentityDoc` the verifier already holds, or, for an account the verifier is looking up now, the
`IdentityDoc` delivered with that lookup, whose two keys must hash to the looked-up `AccountId` (ADR 0001 section
2.9.1). It deliberately carries:

- **No successor, pointer or free text.** Anything that points somewhere can be re-pointed by the thief, any free field
  is a channel for it, and a reason code chosen by the signer would mislead.
- **No time.** No verifier may use a signer-chosen time for a security decision; a time would invite judging earlier
  messages after the fact, and a thief could back-date. The seal acts from the moment a verifier receives it.
- **No `version`, no network id.** A seal is not ordered against anything and retires the account everywhere.
- **No public keys.** A self-contained seal would let anyone fill nodes with seals of fresh accounts; a node stores a
  seal only for an account it holds.

A seal a verifier holds is never un-honoured by a later floor or format ratchet: refusing it would revive the account,
and an owner who deleted the keys cannot sign a `v2` seal. A `v1` seal is verified for ever under the ML-DSA-87 key of the
`IdentityDoc` it was verified under, the key its `AccountId` commits to (ADR 0001 section 2.9.1), so every holder keeps that
`IdentityDoc`.

### 2.2 The absorbing rule

An account is open or sealed at a verifier and sealed absorbs everything: a semilattice like the `DeviceList` merge, so
arrival order does not matter and the state never goes back. It is not retroactive, because the seal carries no trusted
time. "Sealed" proves that someone who holds the identity key wanted the account ended, not who; every other party
should conclude the same: stop trusting this account.

### 2.3 Why this is not the rejected move

The move was rejected because its content depends on the signer. The seal has none: its only meaning is "this account
is over", so both signatures mean the same, two seals are equivalent, and a seal against any other record is decided by
the rule, not by authority or order. A thief cannot use a seal to redirect anyone.

### 2.4 Who may issue it, and the gate

Any holder of the identity key; the design cannot prevent a thief from sealing and does not try. The gate sits in the
core/SDK operation, not only the UI: password or presence as for revoking, plus an explicit acknowledgement, because
revocation can be repaired and a seal cannot. `seal_from_seed` serves "all devices lost, the paper seed may be copied"
and signs and wipes before any network I/O. It is not in the Node.js binding: a seed passed as a JavaScript string
cannot be wiped, so a bot whose seed is exposed is sealed from the CLI. On a device with other profiles it runs on
connections of its own, or a node could link those profiles to the exposed account.

- **Governance entries in flight.** A seal that reaches the witnesses before an entry that needs the account's key is
  justified kills that entry, the owner's own included (2.8, R19). `seal_account` names every such entry and needs an
  acknowledgement for them. It does not refuse outright: a withholding witness can keep an entry from ever becoming
  final, and the seal must still reach the directory and contacts.
- **The seal-only first message has no trigger and goes to every active device of every contact.** A thief can revoke
  the owner's devices only inside the records of its first messages to contacts, which no node sees, and the sealing
  device cannot know which `DeviceList` of its own account a contact holds. Any condition on its own standing would let
  the thief choose who learns the seal. The cost (a bundle fetch and a write per contact device, once; the fetches
  expose the old contact list to the serving nodes at that moment) is accepted: the account is ended, its contacts were
  already exposed to the seed holder, the fetches use the old account's connections, and without them a revoking thief
  keeps every contact unaware.
- The intro fallback is throttled by ADR 0021, with no exempt ticket class (a node cannot recognise a seal blob, so such
  a class would be a free write path for strangers; raising the prefix limits for everybody would give an attacker from
  one prefix that factor more tickets at every target; a "retry after" refusal would tell a prober which targets a node
  serves, ADR 0021 section 2.7.1). Own devices behind one prefix share a bucket and do not see each other's done records, so the
  contact devices told can fall to `120 / D` in the first hour and `100 / D` in each hour after it (the limiter of ADR
  0021 section 2.7): accepted, because it costs time, not safety (contacts also learn by paths 1, 2 and 6 and by the
  notice). Key deletion (2.9) waits for the queue by default, and the user may delete now, which drops the remaining
  sends.
- **Pending ADR 0023 Q3(b):** a closing-state device that did not sign the seal itself may still sign its own replacement of the
  old account where the seal is not yet listed. After a seal this device signed, the core refuses every governance
  signature.

### 2.5 Node-side checks

Cheap checks come before expensive ones; an already sealed account costs a lookup and every other write for it is
refused before any signature, so a sealed account costs a node less than an open one. The non-obvious reasons:

- A node never stores a seal of an account it does not hold, or anyone could mint accounts and seals and fill a disk.
- **The owner exception answers like an unknown account.** If a node answered "applied" to its owner's seal and
  `UNKNOWN_ACCOUNT` to others, anyone could learn which nodes an account owns and link the old account to the new one
  that later reclaims them. The node verifies after the answer, off the request path.
- **A `SEALED` code is never proof**: a lying node could otherwise end any account for a client.
- Intro requests for a sealed target get `DENIED`, not `SEALED`: the mailbox protocol has no such code and ADR 0021 section 2.7.1
  requires one answer shape. The intro store is a separate file, so `PutIntro` re-reads the sealed state after its own
  commit, which covers every interleaving with the purge.
- No node refuses a `Put` by the clear sender header: it is not authenticated to the node (a seed holder names another
  sender), it disappears with the adapted sealed sender (not built yet: designed in milestone M2.4, built in milestone
  M2.8, before Gate M2; the web client in M4), and the node holding a mailbox rarely holds the
  sender's rows. The defence is at the receiver and in the block's write-key rotation.
- The frozen `IdentityDoc` is kept so any peer can verify the seal, and the seal outlives the owner's removal of the
  account unless the owner explicitly purges tombstones: a dropped seal is a revival hole.

### 2.6 Client-side rules

A client verifies a seal under a held `IdentityDoc` (for an account it is looking up now, the `IdentityDoc` delivered
with that lookup, checked against the looked-up `AccountId`) and then, in one transaction, stores it, deletes the account's
sessions, drops queued copies and blocks the account, which rotates the write key away from it (the seed holder holds
the account-wide grants the account received and must lose them).

- A seal for an account without local state (a contact, a contact tombstone, a pending message request, an own
  account, or an account being looked up now) is dropped before any signature, so stored seals are bounded by what the
  client already holds, never by what a remote party sends.
- **A valid seal found in any decrypted frame is applied, whatever happens to the rest of the frame** (missing or bad
  binding, revoked sender): the seal-only exception to ADR 0011 (point 6.5) and to the CB1 rules I1, I2 and I4 ([ADR
  0011, The bound reply session CB1](0011-identity-signing-domains.md#the-bound-reply-session-cb1); reasons in [ADR 0011
  section 2.6.3](0011-identity-signing-domains.md#263-the-bound-reply-session-cb1)). It is safe
  because a seal is self-authenticating and absorbing, checked under keys the client already holds, its only effect is
  to end an account the key holder ended, no other payload is admitted in either direction, a revoked device signs
  nothing with its device key, and denial of service is bounded by lookup-first and by the write proofs and intro
  limits that gate frames.
- A message from a sealed account is refused by a lookup at decrypt-then-bind, before its embedded records are
  verified, so a thief's first message with fresh records costs no signature work. A last "my new account is ..."
  message from the owner is refused too; that is intended, because the thief can send the same.
- **A device that receives a valid seal of its own account re-publishes it before it stops.** Otherwise a seed holder
  could deliver the seal only to the owner's devices, silence them and keep the account toward everyone. The stop then
  shows "if you did not close it, someone else holds the recovery seed": a thief's seal becomes a detection. The
  transaction that stores a seal of the own account, received or signed on this device, also deletes `MK`, `WK`, the
  private prekeys and the device authentication key (the rows of 2.9): the re-publication needs none of them, and the
  account will never read or sign with them again.
- **Pending ADR 0023 Q3(b): order of path 6 and the closing state's replacement.** Path 6 brings the seal to the
  witnesses, and the witnesses have no exemption (ADR 0024 section 2.6): a replacement of `A` not justified when the seal reaches them
  gets no honest vote and dies. A seed holder that seals and delivers the seal only to the owner's devices would use
  that to stop the handover if the device ran path 6 first. So, if ADR 0023 Q3(b) is confirmed: in a network where `A` is the
  only administrator and the handover is not final, a closing-state device that receives a seal it did not sign first
  signs and delivers its replacement of `A`, and runs path 6 for that network only once the replacement is justified
  or when the user chooses "deliver now" and accepts the freeze. For the same window it holds path 1 to that network's
  swarm and path 2 to owned nodes that are members of it, since a member node offers every seal it stores to its
  governance intake. A bridge copy (path 5) cannot be held, so the hold narrows the window and does not close it. Every
  other path and network runs at once. Without ADR 0023 Q3(b), or after a seal this device signed, path 6 runs first
  everywhere.
- Strangers are checked at accept or reply by the existing CB1 `DeviceList` fetch, not at receive time (a check at
  receive time was rejected for its privacy cost: decision Q7, section 4).

### 2.7 Propagation

The seal is the highest-priority publication. Six paths, because no one path reaches everyone: (1) every swarm key of
the account in every listed network, confirmed only by a read-back from another responsible node, so one lying node
that answers "applied" cannot make the closing state delete keys early; (2) owned nodes; (3) contacts, by notice and
seal-only first message; (4) replication under the invariant "any node that stores a row of an account holds its seal",
with a 32-byte announcement before any body and a fixed cross-key pattern, so one seal costs a bounded number of
messages and never a fan-out from every holder to every key (a "send only if mine is newer" rule must never drop a
seal, which is newer than every version); (5) bridges, keeping each network's bridge policy; (6) the governance of
every private network where the account administers.

On path 6 the read-back counts a seal pending **or** held for the witnesses, because the client cannot tell which a
node holds and both mean the network keeps it. "Frozen" is never shown before the read-back, or a network whose
witnesses never got the seal would look frozen while the seed holder keeps its vote there. The client computes every
state from the log, never from a gateway's word. The read-back request is also sent by other administrators' clients under
the relief rule of the governance design (not published yet; [ADR 0024 section 2.8](0024-witnessed-governance-finality.md#28-why-the-relief-from-r3-exists)
gives its reasons). The seal is public, so the answer gives the asker nothing secret and the request gives
the node no authority; a lying "none" only delays. The one new fact is the link between a connection and an
administrator account, which the gateway already holds and each fallback extends to one more member node, at most
once per needed administrator and per change of the client's provisional head (or per start). The cost bound: a
read-back request costs the member node asked one lookup by `account_id` and an answer of at most one seal (4 730
bytes), charged to the per-connection bucket, whatever the number of seals the node keeps; the requests of other
administrators' clients cost the same and use the same bucket. None of it is built yet.

### 2.8 Owned nodes and network administration

**Owned nodes.** Ownership is one node's local decision, so local knowledge of the seal is enough. A thief who seals
leaves the node without a remote owner until the host reclaims it: a denial of remote administration, never control.

**Governance.** Validity must be a function of the log alone. If each node applied the seal from its own knowledge,
nodes that had and had not seen it would disagree on which operations are valid and the network would split. So a seal
is a side entry with no position, wrapper or appender (not built yet); it can never displace a
spine entry nor invalidate one whose checkpoint does not list it. A positioned chain entry with an appender is rejected: an eligible appender could undo the last operation that needed the sealed vote, and its tie-break could be
ground for free.

- **Exploits A and B.** `A` expels the thief's node `N` with entry `X` that needs `A`; later `A` is sealed. Refused in
  every arrival order: displacement (`N` cannot place the seal beside `X`; `B` alone cannot undo a majority decision).
  **Not refused:** a seal that reaches the witnesses before `X` is justified. `X` needs `A` and omits the seal, so no
  honest witness votes for it; it dies, whoever signed it, and with no administrator left nothing can expel `N`. It
  happens when the owner seals too early (closed by the client, 2.4), when a seed holder times a seal, or when a
  thief-hosted witness withholds in a network of at most three witnesses.
- **Why no mechanism closes the last two ways**. The log cannot
  tell the owner's approval from the seed holder's: both carry a valid approval by `A` and no time. A rule by order (a
  witness keeps an entry it saw first) keeps the seed holder's entry too and widens the window a racing seed holder wins.
  A rule by content (a seal never cancels a pure expulsion) lets a seed holder expel the honest witnesses with `A`'s key
  and leave the counted set to its own nodes. The protection is the order of the closing checklist (hand over first,
  expel with the new account, then seal) and at least four witnesses (ADR 0024 §3.1).
- **One and two administrators.** Sealing lowers the share of whoever holds the sealed seeds and raises everyone
  else's, so sealing an honest, exposed administrator raises a compromised co-administrator's share (the sealing screen
  shows the remaining administrators and shares). With two administrators `B` alone folds `A`'s seal in and then decides
  alone, which ends the deadlock that ADR 0023 alone leaves. With one, hand over first (`A` signs "replace `A` by `A′`",
  done when final), then seal; sealing without a handover freezes governance for good (decision Q6: a frozen
  network is safer than one a seed holder can administer). The race with a seed holder who acts first exists without
  the seal too.
- **The freeze and a seed holder.** Sealing the sole administrator without a handover freezes governance. A seed holder
  of that administrator is bound too once the seal has reached the witnesses: its entries that omit the seal get no
  honest vote (ADR 0024 section 2.6, "G1-b closed"; not built yet). Before that it is a race: an entry that the
  witnesses justify before they hold the seal stands. Until witnessed finality is built, the seed holder keeps the power
  to sign spine entries and to rewrite the entries that are not final at heights where its key alone met the threshold.
  Handing over first remains the protection.
- **Pending ADR 0023 Q3(a):** the closing state also signs the replacement where `A` is not the only administrator.
  **Pending ADR 0023 Q3(c):** while voting it counts only the votes in its own local record and chooses its round above
  the highest there, so a seed holder's dummy approvals cannot stop it. Until those questions are decided, only the
  one-administrator handover is settled.

### 2.9 The old account on this device after CA-03

CA-03 is the step that creates the new account on this device.

**Decided (Q2): a closing state, then deletion.** One active account, the new one. The old account can only seal,
re-publish and hand over. The device holds the only copy of the old key that the user certainly controls; the key is
needed to seal and to hand over, but not to reclaim a node (a host code) or re-publish a seal (public bytes). The
history archive is kept by default and holds no key (decision Q3, section 4).

**What goes at entry.** The transaction that creates the closing state deletes every secret of the old account that no
allowed operation needs (decided on 2026-12-10, section 4):

- the seed (`seed.sealed.v1`): it serves no operation and would be one more copy of the secret the user was told is
  exposed;
- the own mailbox keys `MK` and `WK`, the rows of `own_mailboxes` (`mailbox.own.v1.*` and `mailbox.write-key.v1.*`);
- the private prekeys, `prekeys.private.v1`;
- the device authentication key, the sealed key in `device.state.v1`; the registration id beside it stays.

None of the last four comes from the seed. Kept, they would let someone who unlocks the device and knows the profile
password read, with a modified client, what contacts still send to the old account (`MK` reads the old mailbox, the
private prekeys open the sessions contacts start, the device key reads the old intro queue), which a holder of the seed
alone cannot. A device that stores a seal of its own account, received or signed outside the closing state, deletes
the same four in that transaction (2.6). The store overwrites deleted rows on disk (its `secure_delete` policy), so
the keys do not survive in free pages.

**What stays until deletion, and what uses it.** Locked in SQLCipher under the existing wrap:

- the identity private key, in a row of its own: the `XEdDSA` signature of the seal, the handover, and the seal-only
  session start, whose PQXDH runs on it;
- the post-quantum private key, in a row of its own: the ML-DSA-87 signature of the seal and the handover. It goes in
  the transaction that stores a seal this device signed: after that seal the core refuses every governance signature
  (2.4) and a second `seal_account` returns the stored seal, so nothing signs with it. A device that signs a seal while
  it still holds the seed deletes the seed in the same transaction and keeps the identity private key alone, since the
  seed would derive the post-quantum key again;
- the libsignal sessions (`session.v1.*`): the seal notice on an existing session;
- the received write grants (`received_grants`): the write proof of the notice and of a seal-only first message written
  by `Put`;
- the registration id and the device id: the seal-only session start announces the registration id, and every
  seal-only send carries the device id in its envelope;
- the history-access key of ADR 0019, until the archive is built or declined.

The seal-only session start, the path 1 publication and its read-back, the publication of the held seal when the
device connects to a node, and the seal-only sends need none of the deleted keys. The session start reads the identity
private key, the registration id and the device id, and produces no device-key signature (2.6). The publication, the
read-back and the connect step send the stored seal bytes and the account's published records, which are public. The
sends use the sessions, the received grants and the intro fallback, which takes no key. What the kept keys still allow,
signing as the account and writing to contacts, a holder of the seed can do as well.

**Deletion, and "delete now".** Deletion waits by default until the seal is confirmed in every listed network, every
network the account administers shows a done state (2.7), the handovers are done or declined and the seal-only queue
has drained. Two of these waits can last for ever. A network can stay delivered: its member nodes hold the seal, but no
final entry folds it in and it is not frozen, because its witnesses or its other administrators never act. A contact
device can stay untold: its node keeps refusing the intro fallback, or the contact never comes back. After a seal this
device signed, the old keys do nothing for a delivered network: the core refuses every governance signature (2.4), and
re-delivery hands over public bytes that anyone may hand to a member node, so waiting for it protects nothing. Waiting
for an untold contact protects that contact but may never end. So "delete now" is offered for the whole wait, as one
choice the user confirms. The confirmation says, in plain words:

- each network that is not done, by name, and what stays unprotected there: until its witnesses hold the seal, someone
  who holds the old recovery seed can still act there as the old account, and what they get final before that stands
  (R13, R17, R19);
- "x contacts not yet told": deleting now drops the remaining seal-only sends, so those contacts learn of the seal only
  when they fetch a record of the account from a node that holds it (2.5, 2.7);
- before a seal this device signed, each handover that is not done, which deletion gives up.

The release check accepts the confirmation only for what it names: a network, a handover or more untold contact devices
that it did not name ask again. The choice is logged locally, in SQLCipher beside the kept seal bytes, and is never
sent. Deletion keeps the seal bytes and the old `AccountId`, and re-delivery to a network that is not done goes on at
each start (2.7, path 6), since it needs no key.

The seal and every request of the new account use separate connections, so a shared connection does not tell a node the
new account belongs to the sealed one; IP and timing still link them (R8).

## 3. Rejected alternatives

- **A move, or a successor statement signed by the old key**: its content depends on the signer (2.3).
- **Sealing by the highest `DeviceList` version (an empty list at `u64::MAX`)**: it stops neither `IdentityDoc`,
  `Profile`, handle entries nor governance, contacts join lists rather than replace them, and it overloads a record.
- **A seal per network**: retirement is of the account; one signature per network leaves it alive elsewhere.
- **A seal carrying the public keys; a time in the seal** (2.1).
- **Applying the seal to governance from each node's knowledge; a positioned governance entry with an appender and
  tie-break; a member node as appender when none remains** (2.8).
- **Notices only on existing sessions and bound first messages**: they never reach contacts that deleted their sessions
  with a revoked sealing device (2.4).
- **A device that receives its own seal stops silently**: it silences the owner invisibly (2.6).
- **Refusing an entry that would leave no administrator**: it keeps a seed holder in control (2.8).
- **Trusting a `SEALED` answer; refusing `Put`s by the sender header; an exempt ticket class for seal blobs** (2.4, 2.5).
- **One account per device, or several per device** (2.9): the first forces the choice between freezing a
  one-administrator network and not sealing, because the new account must exist and own a node before the handover; the
  second keeps the exposed account usable, against the guidance, and is a feature of its own.

## 4. Consequences

- **Better.** An owner whose seed is exposed, or who retires an account, ends it for every client and node the seal
  reaches. A thief's seal becomes a detection on the owner's devices. Two-administrator networks are no longer
  deadlocked by an exposed administrator. A sealed account costs a node no more than the per-account cap and no
  signature work; a node that holds only the `IdentityDoc` grows from 7 374 to 12 104 bytes at the 4 730-byte seal.
- **Harder.** Every record path of nodes and clients gains a sealed-state check and a race test; governance gains its
  only no-quorum administrator change, as a side entry; the client gains seal-only first messages, own-seal
  re-publication, a governance delivery path and a closing state; the swarm gains a cross-key invariant and a steady
  pull of 32 bytes per held account per cadence period.
- **Why in v1.** A verifier without the rule fails open (most later security features fail closed on old software; a
  seal is a denial). The first-message path carries the sender's records inside the encryption and bypasses nodes, so
  only client software closes it. A governance side-entry kind added later would split existing networks.
- **Decided on 2026-10-24:** Q1 the seal ships in v1, whole; Q2 the closing state (2.9); Q3 a read-only
  archive kept by default, no key; Q4 each network's bridge policy is kept; Q5 the seal flow joins the v1 success
  criterion; its flow id is the next free id of the flow registry, given when the flow is registered (planned for
  milestone M2.0d); Q6 sealing the only administrator freezes
  it, with the handover first and an acknowledgement that names the freeze; Q7 no check at receive time. Decided on
  2026-10-25: deletion waits for the seal-only queue; the client pacing defaults are accepted. Decided on 2026-12-10
  (delete now): one confirmed choice, offered for the whole wait, that names each network not done, what stays
  unprotected there and the contacts not yet told, and drops the remaining seal-only sends (2.9). Decided on
  2026-12-10 (closing-state keys): the closing state on entry, and a device that stores a seal of its own account,
  delete `MK`, `WK`, the private prekeys and the device authentication key, which no allowed operation uses; a seal
  this device signed deletes the post-quantum private key (2.6, 2.9).
- **Elsewhere.** The account seal design (not published yet; the seal flow is not in it yet), the flow registry
  (`e2e/flows.yaml`), the communities design (a seventh check for sealed accounts, the MLS seam; not published yet),
  ADR 0011 §2.6 (the seal-only exception), ADR 0012 section 10.2 V5 and V14, ADR 0014, ADR 0019 F4, ADR 0021 section
  2.7.1 and the threat model §2.6.
- **Open, no value yet:** the reconciliation cadence of the pull and the retention of a closed request's seal (the
  request-list work).

### Custom-construction checklist

- **DoS cost paid before rejection:** fixed-size refusal before decoding; lookup before any signature for a sealed or
  unknown account; at most one `XEdDSA` for a forged seal; every cost sits in a per-connection bucket (2.5, 2.6; not built yet).
- **Bypass paths:** every directory write kind, intro requests, first-message records, sessions, mailboxes, handle
  entries, governance, relays and bridges, MLS (a seed holder can sign new binding certificates, so members must refuse
  a sealed account's; a seam, not built yet), the outbound side of the sealing device (2.4 to 2.8).
- **Revocation and expiry timing:** no expiry, no trusted time, in force from each verifier's first commit, in any order;
  governance acts through the witnesses at the moment the seal reaches them (R13, R17, R19).
- **Bootstrap and stale-state recovery:** new nodes get the seal with the `IdentityDoc` by replication and pull; pending
  purge and announcement rows are finished at start-up; restore and link check for a seal before activating (2.5, 2.7).
- **Secrets reaching env, disk or logs:** none new; the seal is public; `seal_from_seed` wipes before any network I/O;
  the closing state deletes the seed, `MK`, `WK`, the private prekeys and the device authentication key on entry, a
  device that stores its own seal deletes the last four, and a seal this device signed deletes the post-quantum
  private key; nodes log no `AccountId` (2.4, 2.6, 2.9).
- **Canonical form:** fixed size, canonical re-encode, bytes rebuilt from the decoded value, `s < L`, one answer
  encoding; governance lists a seal by `account_id`, never by a hash over seal bytes (2.1, 2.5; not built yet).

### Abuse cases

Delivery only to the owner's devices, a revocation followed by a seal, a lying node and the error-code oracle are
answered in 2.4 to 2.6; the rest:

- **A seed holder seals first** ends an already compromised account: the harm is made permanent, not new (it could
  revoke every device, threat model §2.6). The seal names no successor, so a thief's "new account" is a stranger to
  every contact, and the contact notice says to verify any replacement in person (R11). An unlocked-device grabber
  cannot seal without the password or presence, as for revoking.
- **A lost seed:** paper lost, devices kept: no seal needed; paper possibly found: seal from a device; all devices lost,
  paper held: `seal_from_seed`; both lost: nobody the owner controls can seal (R12).
- **Replay and conflicts:** replaying a seal does nothing new; an older record after a seal is refused whatever its
  version; a seal cannot move to another account (`account_id` is signed) nor be read as another record (its own
  prefix-free domain). Seal against any record, in any order: sealed; against another seal: equivalent; against a
  concurrent node write: the sealed state is re-read inside the write transaction; against governance: 2.8.
- **A flood of minted and sealed accounts** pays an admission per account (registration switch, `max_identities`,
  quota) and costs the swarm the bounded pattern of 2.7 once; with a large `DeviceList` and no bundles the down
  announcements are a bounded amplification, once per admitted account.

### Residual risks

| # | Residual | Severity | Mitigation | Closes it |
|---|---|---|---|---|
| R1 | A verifier that never receives the seal keeps trusting the account | HIGH (inherent) | Six paths, read-back, own-device re-publication. To be narrowed, as far as reachable, by swarm seal propagation, a device that publishes the newer identity records a node lacks (flow F19, not built) and the bridge copy (flow F20, not built), with the proof planned in those e2e flows at Gate M2; what remains is a verifier cut off from every path | Inherent: a verifier cut off from every path cannot learn of the seal. Narrowed by swarm seal propagation and flows F19 and F20 (milestone M2.9), proved in those e2e flows at Gate M2 |
| R2 | A mistaken seal cannot be undone | MEDIUM | Gate, acknowledgement, checklist order | Inherent: a seal that could be undone could be undone by a seed holder too, so permanence is the design (2.2, 2.3). The gate and the acknowledgement are built with the issuing of a seal (milestone M2.9), the checklist on the seal screens (milestone M4) |
| R3 | A seed holder can end the account for good | LOW | Detection notice on the owner's devices | Inherent: anyone who holds the identity key may seal (2.4) |
| R4 | Sealing the only administrator freezes governance; a seed holder can win the handover race | MEDIUM | Hand over first, done when final | Inherent: the seed holder holds the same key as the owner, so no rule can tell their handovers apart (as R13). The order is the closing checklist (milestone M2.9), and the handover shows done only when final on the seal screens (milestone M4) |
| R5 | Networks the `IdentityDoc` never listed, and nodes that never held the account, get no seal | MEDIUM | Bridges and replication where they reach | Inherent: a node that holds no row of the account has nothing to refuse, and it receives the seal with the first row it takes (swarm seal propagation, milestone M2.9); a network the `IdentityDoc` never listed is reached only by a bridge (flow F20, milestone M2.9) |
| R6 | A stranger's request from a sealed account shows before accept | LOW | CB1 fetch before a reply | The effect of a seal on sessions and requests (milestone M2.9): the CB1 `DeviceList` fetch before a reply closes the request on a seal, so no reply goes out. That the request shows until the fetch is inherent: the device knows nothing of a stranger before it |
| R7 | A node that lost its database or purged tombstones can be re-seeded with the account | LOW | Pull at the cadence; the purge warns | Inherent: a node cannot refuse what it no longer holds. The seal comes back at the next pull (reconciliation, milestone M2.5b; swarm seal propagation, milestone M2.9) |
| R8 | The sealing device's IP and timing link old and new account | LOW to MEDIUM | Separate connections; threat model section 2 | Inherent: v1 does not hide a client's address from the node it connects to, since onion routing and OHTTP are not in v1 (threat model section 2.1); the separate connections remove only the link of a shared connection |
| R9 | Software that predates the seal fails open | HIGH if after v1; none in v1 | Ships in v1 | Closed by shipping the seal before the first release (the seal work, milestone M2.9; the end-to-end seal flow, milestone M4) |
| R10 | The seed holder still reads old history and can impersonate the owner under a new account | Inherent | Guidance and notices say so | Inherent: the seed is the account (ADR 0001 section 2.1.1) |
| R11 | A thief uses a seal as a pretext for its own "new account" | LOW | No successor; in-person verification | Inherent: the seal names no successor by design (2.3) |
| R12 | With every device and the paper lost, nobody the owner controls can seal | Inherent | None (ADR 0001 section 2.5.2) | Inherent (ADR 0001 section 2.5.2) |
| R13 | An entry approved with the sealed key that the witnesses justified before the seal reached them stands | MEDIUM with one administrator, LOW otherwise | Path 6 first; hand over first | Inherent (threat model section 2.6, "Governance timing of a seal") |
| R14 | Sealing an honest, exposed administrator raises the share of every other compromised one | MEDIUM with two administrators, LOW otherwise | Sealing screen shows remaining administrators and shares | The seal screens (milestone M4) show each remaining administrator and the share it gets before the user confirms |
| R15 | A peer with a genuine seal can corrupt its ML-DSA signature and cost a node one dual verification per request | LOW | Per-connection bucket (ADR 0014 section 2.1) | Inherent: a node cannot know a signature is bad before it checks it; the per-connection bucket bounds the rate |
| R16 | Withdrawn (the positioned-entry fork cannot arise) | n/a | n/a | n/a |
| R17 | Between a seal and its arrival at the witnesses, an entry they justify stands; in a frozen network those nodes stay for good | MEDIUM with one administrator and no handover, LOW otherwise | Path 6 first; hand over first | Inherent (as R13) |
| R18 | The client cannot confirm an owned node stored the seal (its answer equals `UNKNOWN_ACCOUNT`) | LOW | Re-publication at each start; "seal sent; reclaim from the host" | Inherent: a node answers its owner's seal like an unknown account, or anyone could learn which nodes an account owns (2.5). The re-publication at each start is built with the seal to owned nodes (milestone M3) |
| R19 | An entry that needs the sealed key and is not justified when the seal reaches the witnesses dies, whoever approved it; a seed holder can time a seal to keep its node in a network | MEDIUM with one administrator, or three with one malicious; LOW otherwise | Client names entries in flight; seal after they are final; hand over first; at least four witnesses | Inherent (as R13) |

R13, R17 and R19 are one fact: a seal acts in governance through the witnesses when it reaches them, and the log has no
time to tell which approvals by the sealed key came first. An entry justified before stands; an entry that needs the
sealed key and is not justified dies, whoever signed it. A seed holder can choose the moment; the owner cannot, except
by sealing only after its own entries are final. That is the price of a seal that binds the seed holder. A quantum
adversary that forges `XEdDSA` cannot forge a seal, at a verifier that holds the account's keys or at one that looks
the account up now and verifies under the `IdentityDoc` delivered with the lookup (2.1): the `AccountId` commits to the
ML-DSA-87 key (ADR 0012 §2.4), so an `IdentityDoc` that carries a foreign PQ key names another account, and a seal
verifies only under the keys its `AccountId` commits to. A verifier with no local state for the account drops the seal
before any signature (2.6).
