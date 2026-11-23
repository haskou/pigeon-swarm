<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0021 — A mailbox key separate from the device key, and a cryptographic write permission

- Status: **Accepted (design)** (user decision 2026-11-07, delegated to the security-lead pick). Two user decisions of
  2026-10-24 bind it (1.1). "Design" means the rules of the spec are decided and built where a card built them; the node
  side of both confirms is built; the replication and the open points O1 to O3 (section 8) are requirements on other cards (2.11).
  The whole access-control scheme is a **custom construction (CW1)** built only from `XEdDSA` (libsignal) and SHA-256
  (RustCrypto `sha2`, spec §3.13.5 rule 9): changing a rule of it needs the security lead's review again. This ADR invents
  none of the values of section 7: Q1 to Q3 and Q6 to Q14 are user decisions, Q4 and Q5 the producer's, Q15 the security lead's under the user delegation; every other value is
  a decision of the technical director, reviewed by the security lead.
- Date: 2026-10-24. Amended 2026-11-13 by PS-1193 (standard form; every rule and value moved to the spec). Amended 2026-11-13 by PS-162 (the node side of both confirms is built) and PS-502 (two sentences, no value). Amended 2026-11-15 by PS-169 (the receiver confirms; Q15 and one residual, no value). Amended 2026-11-15 by PS-1180 (the clear header names the `pq_key_hash` claim of the `AccountId` v2, ADR 0012 §2.4; the intro queue key keeps its formula, and its vectors do not move: their `account_id` values are raw inputs of the hash, not derived `AccountId`s; no rule or value changes).
- Author: TD-PS486 (technical-director) · Reviewer: security-lead
- Rules: spec §4.5.1 to §4.5.13 hold every value, layout, order and limit of this decision. This ADR holds the context, the
  reasons, the residuals, the decisions and the rejected alternatives. Its sections 2.1 to 2.14 keep the numbers they always
  had (2.1 to 2.10 and 2.12 to 2.14 are the reasons of spec §4.5.1 to §4.5.13, in the order of the table below).
- Spec: `docs/architecture/v1-design.md` §3.2 (device authentication key, linking), §3.8 (linking), §3.11 (first message,
  bound reply session), §4.4 (swarms), §4.5 (mailboxes, quotas, request limits, one-time prekey limit), §4.8 (what each actor
  can learn), §7.3 (attacks that must fail), §8 (seams for sealed sender, placed in v1 milestone M4), §9 (storage abuse)
- Inputs: spec §4.9.4 to §4.9.11 (linking order, custody of one-time prekeys, their rate limit, what a node learns), ADR 0015
  §2.3 (the listen key: the same self-certifying pattern), ADR 0018 §3.1, §4.1 and §5 (client `PeerId`, one connection per
  node, linkage table, redemption binding), ADR 0013 §3.2 and §3.3 (hedged randomness), spec §3.13.10 (registry of
  `pigeon.` strings), spec §3.12.1 (AG rules) and §3.12.2 V10 (versions, protocol ids), `docs/security/threat-model.md` §2.1, §2.6, §2.9
- Non-goals: sealed sender (its own card, PS-1081, placed in v1 milestone M4, spec §1 decision log); hiding the client's IP
  address (spec §4.8, not protected in v1); the replication of mailbox state between
  swarm nodes (PS-124 and the swarm card) and the temporary bundle of linking (PS-024, ADR 0014 O3), for which this ADR
  states only the requirements.

| ADR section | Reasons of | Rules in spec |
|---|---|---|
| 2.1 | keys and identifiers | 4.5.1 |
| 2.2 | who holds, sees or can decrypt each value | 4.5.2 |
| 2.3 | registration | 4.5.3 |
| 2.4 | reading; the purpose of every challenge | 4.5.4 |
| 2.5 | the write permission of a mailbox | 4.5.5 (grants), 4.5.6 (the `Put` checks) |
| 2.6 | revocation | 4.5.7 |
| 2.7 | the intro queue | 4.5.8 |
| 2.8 | replay window and confirm floor | 4.5.9 |
| 2.9, 2.10 | randomness, strings | 4.5.10 |
| 2.11 | requirements on other cards | none (status) |
| 2.12 | wire | 4.5.11 |
| 2.13 | two-connection rule | 4.5.12 |
| 2.14 | cost per write | 4.5.13 (byte cap, commit time); cost analysis and measurements stay here |

## 1. Context

### 1.1 The two user decisions (2026-10-24)

1. **PS-486, option B.** Design a cryptographic write permission that the node checks before it stores a blob. v1
   must not ship "the mailbox id is the write capability".
2. **PS-477 Q4.** The mailbox key must not be the device authentication key that the public `DeviceList` lists. A
   node must not be able to link a mailbox to an account by itself.

The user's priority order for this design: security, then usability and speed, then maintainability. It must not need
a large redo when sealed sender lands in M4 (no "v1 now, rework later").

### 1.2 The problems of the baseline this decision rejects

The baseline is a design in which the device authentication key registers and reads every mailbox and the mailbox id is
the only thing a writer needs (alternatives 1 and 2, section 5).

- **Read and register.** The key is in the public `DeviceList`, so a node that held the registration and the list would
  know the device and the account behind the mailbox and would recognise that device's reads across connections and IP
  changes (spec §4.8).
- **Write.** Anyone who knew a mailbox id could write to it, up to the quota. Spec §4.5 says "writing requires a
  permission that is only given to contacts, inside an E2EE session", and a mailbox id is no such permission.
- **Challenges.** A challenge book that keys an open challenge by mailbox id and requesting `PeerId`, with no purpose,
  lets a nonce issued for one use be redeemed for another.
- **How a sender finds a mailbox.** A public contact card that carries the node address, the mailbox id and the bundle
  travels out of band; nothing else says how a stranger finds where to write.
- **What every blob shows.** The envelope header is in clear: version, the sender's identity key, a 32-byte claim of the sender's `pq_key_hash` (so a node learns the `AccountId` it names, which commits to both identity keys, spec §3.13.7) and the device id. Sealed
  sender (PS-1081, M4) removes it. The padding is inside the encryption, so the stored blob is a little shorter than its
  bucket and its length also depends on the message type; an outer pad to the exact bucket is PS-033 criterion 3.
- **The pattern already chosen elsewhere.** ADR 0015 §2.3 gives signalling a fresh listen key that is no key of the
  identity and names `signal_id` as the hash of that key, so no node can link it to an account by looking at records.

### 1.3 The constraint that shapes the design

Whatever lets an arbitrary stranger reach a device from its `AccountId` also lets a node, acting as a stranger, link
that `AccountId` to the place it reaches. So no single place can be both reachable by strangers and unlinkable from
the account. The design therefore splits delivery in two:

- **Contact mailboxes**: where every accepted correspondent writes and where the device reads. Not reachable from the
  `AccountId`; named and keyed by values that appear in no public record.
- **The intro queue**: where a stranger's first messages go (and, as a fallback, a contact that lost its grant).
  Reachable from the `AccountId` and the device id by design, at the node that already holds the device's one-time
  prekeys and already learns, from each bundle fetch, who is about to contact that device (spec §4.9.11). It adds
  no new link, and it has a storage budget of its own so that it cannot take the contact mailboxes' space.

## 2. Decision

The rule of each subsection is in the spec section named in the table above; the text here gives the reasons. A reader who
needs a value, a layout or an order reads the spec.

### 2.1 Keys and identifiers

A mailbox has its own random key pair, `MK`, and a write key pair, `WK`, and its id is the hash of `MK_public` (spec §4.5.1).

- **One mailbox per (device, network).** No key and no id repeats across mailboxes, devices or networks, so no node can
  link two mailboxes by a key. Bridge nodes never copy mailboxes (spec §4.7).
- **The device authentication key is never a mailbox key.** It would put the mailbox key in the public `DeviceList`, which
  user decision 2 of 1.1 forbids; it keeps its other jobs (bundles, prekey batches, the bound reply session, the intro-queue
  read).
- **Self-certifying id.** Because the id is the hash of the key, only the holder of `MK` can register that id. A party that
  learns a mailbox id (a contact, a node operator) cannot register it first elsewhere with its own key: squatting is
  closed by construction, with no first-writer rule to coordinate between nodes (this answers PS-124 criterion 3).
- **Logging.** A mailbox id, `MK_public`, `WK_public`, an intro queue key and a ticket are never logged at info level or
  above, because each would link a log line to a mailbox; private halves and grants are never logged at any level.

### 2.2 Who holds, sees or can decrypt each value

The table of what each value's holder, reader and non-reader is is spec §4.5.2.

- A sealed record opens only with the same root key, the same kind, and the mailbox id and public half it was sealed for,
  so a stored key cannot be moved to another mailbox or another kind (the associated data binds them).
- A key read from a grant holds any 32 bytes its granter chose. It is its own type (`ReceivedWriteKey`), with its own seal
  label and nonce domain and no conversion to or from `MailboxWriteKey` (user decision 2026-11-01), so a received key does not
  open as a `WK` nor a `WK` as a received key.
- `MailboxWriteKey` leaves the device only through the one function that puts it into a payload that the libsignal session
  encrypts; `MailboxKey` has no exit in clear.

### 2.3 Registration

The registration is self-certifying, like the identity records of spec §4.9.4: whoever holds a valid one may submit it,
any node verifies it, and it can be replicated (spec §4.5.3).

- **One answer for every refusal of the record itself.** A version at or below the floor, a tombstone, the held version
  with other bytes and a bad signature are all `DENIED`, so a prober that knows only `mailbox_public_key` cannot learn
  whether the node holds or held that mailbox. The distinct codes `REGISTRATION_CLOSED` and `QUOTA_EXCEEDED` come only
  after the signature check, so only a holder of a validly signed record can observe them (security-lead ruling).
- **The signature is checked outside the store mutex, and a refusal opens no write transaction.** The signature is the only
  slow step of a refusal (2.14), so a flood of forged records holds no lock that a `Put` or a `Get` needs.
- **`QUOTA_EXCEEDED` means retry later, never rotate.** A new mailbox key is a new id, so rotating the key is no way round the
  bound. The per-mailbox commit bucket bounds a mailbox; the per-prefix rate bounds a source, and a source can send from many
  prefixes.
- **A `Register` that gets no answer is sent again, byte for byte.** A node that drops a `Register` (its class is full, or
  the source prefix is over its rate) ends the stream with no answer, so a dropped request and a lost answer look alike to
  the owner. The owner signs the record once for a version and sends those same bytes again after 60 s, then after twice
  the wait each time, up to 16 min, the refill time of `MAILBOX_COMMIT_BURST` (SL-DEC-PS597-r2; the 60 s retry of PS-808).
  The node answers a repeat of the held record `Ok` and never charges it to the commit bucket of its mailbox, but the
  per-prefix rate counts it like every `Register`; a second signature is other bytes, `DENIED`, and would rotate the write
  key for nothing. Only a time-out or a failed request is retried: `DENIED` rotates once (above) and every other answer,
  `QUOTA_EXCEEDED` and `REGISTRATION_CLOSED` included, is reported. A linking device stops the retry at its reply deadline
  (ADR 0025 2.8.4): one mailbox waits at most three times (60, 120 and 240 s) in one reply, so it sends a version at most
  four times.
- **Replays cannot hold back the newest version.** Anyone who holds signed older versions of a mailbox that sit above a
  lagging node's floor could spend every refill on one of them, and the owner's newest version, the one that revokes a
  write key (2.6), would wait behind them. The high-water mark makes the delay at most one refill plus the owner's retry,
  whatever number of versions the attacker holds. An entry is dropped only when its bucket is full again, never evicted: a
  drop would be a reset.
- **Every admitted `Register` is charged, a forged one included**, since the node cannot know the signature is bad without
  paying for the check. A `--peer` is not exempt (a `Register` is never replicated by this node), and no `PeerId` is kept
  (a client picks it for every connection). A request whose own effect may change a stored row is a write, so the job
  classes keep a flood of one kind from starving the others.
- **The two confirms are writes and share only part of the write class.** An accepted confirm is a real commit that
  deletes blobs, and nothing like the byte cap bounds it: only a holder of a mailbox key can send a `ConfirmMailbox` that
  commits, but that holder can send many. A confirm takes a share permit and then a write slot, both without waiting, so
  a flood of confirms leaves the rest of the write class to `Put` and the other writes. The share is in spec §4.5.3.
- **The version floor outlives the registration.** Without a tombstone, a replayed older record would register the mailbox
  again with an older write key, for example the one rotated away from a blocked contact (a requirement on O3).
- **The owner spreads a new version only on its class U connections.** Submitting it to every node it reaches would let each
  of them see the owner's address register that mailbox.
- There is no node-bound challenge on `Register`: freshness comes from the version floor, and a replayed
  record only registers the same mailbox again, which replication does anyway. Nothing in the record names a device
  or an account.
- **The device remembers what each node accepted.** A fresh signature over a version the node already holds is other bytes,
  which the node refuses with `DENIED`; the owner would answer by rotating, which retires the write key and every grant held
  for it. The record is read strictly because reading a malformed one as "not registered" would send the same version again
  and end in a rotation.

### 2.4 Reading

The read is signed by `MK` under its own domain; any node that holds the registration verifies it, because the registration
carries `MK_public` (spec §4.5.4).

**Every challenge has a purpose.** The proofs already differ by domain; the purpose tag closes the paths that verify no
signature. An intro ticket can never be had without passing the limiter, because a `Challenge` that names "intro ticket" is
refused, and a read nonce can never admit an intro write, nor the reverse.

### 2.5 The write permission of a mailbox

The grant, its carriers, the accept rules, the store rules and the checks of every `Put` are spec §4.5.5 and §4.5.6.

- **Grants go only to accepted correspondents.** A stranger whose first message was never answered never holds one. A
  received grant is an account-wide secret, so a device that joins an account holds it without any message from the owner and
  joining costs the correspondents nothing.
- **A grant is sent only on a bound and send-ready session** (provenance `0x02`). An honest stale device that a new responder
  bound from a stale attached list (a revoked device, for instance) would otherwise get the write key before R3 ran. So a
  grant reaches the device the `DeviceList` names and nobody else.
- **A grant that arrives on a `0x01` record is kept only after a receive-side R3** (card PS-1307). A correspondent's
  newly linked device has no send-ready session with anyone, so every grant-only message of its fan-out opens on a
  `0x01` record: dropping those grants would make joining cost the correspondents intro writes, and keeping them on the
  attached list alone would let a revoked device that never learned its revocation plant a grant. The receiver checks
  locally first (another account, an accepted correspondent, a listed network, an own mailbox there), so a stranger
  causes no fetch; it holds the grant in memory only, fetches the sender DeviceList once per device address per open on
  its class N connection, and stores the grant only when that served list promoted the record to `0x02` and names the
  sender key active. The assurance is the one R3 gives a send: a node that serves the list the sender holds still
  confirms (spec §4.9.9 row 1, closed by PS-925). The rule is spec §4.5.5.
- **A received key is its own type** because it holds any 32 bytes its granter chose. It signs a `Put` through a sealed trait
  implemented only by the two key types, and the signer takes a crate-private message type, so no caller chooses what is
  signed past the domain.
- **Store rule 2.** A rotation keeps the mailbox and raises only the version (2.1, 2.6), so a different mailbox id is not a
  rotation, and a version number of one mailbox cannot order a different mailbox. v1 has no replacement of a mailbox: an
  account does not move. **Rule 4:** one version of one mailbox has one write key.
- **No delete and no recovery in v1.** The store has no API that deletes a received grant or resets its mailbox id,
except one: every grant a device key gave is deleted, in every network, in the transaction that commits the list that
revokes that key (spec §3.10.4 point 6.5, card PS-923). The module offers `store`, `store_in`, `load`, `held_version`
and `held`, and `delete_sender_in` for that deletion only. A grantee whose sender registered a new mailbox for the
same network (for instance after losing the device) therefore cannot accept it, because rule 2 refuses it. A deliberate re-grant path (an explicit user action that discards the
held grant for a pair, with its own security review) is a later card and is not part of v1; until then, rule 2 fails
closed, so a sender cannot move a correspondent's stored grant to another mailbox.
- **Binding assumption.** The sender, the network and the version of a received grant (and the version and network of an own
  mailbox) are bound by the record name only, not by the seal; the reason and the web store requirement (PS-194) are in the
  [threat model, section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database).
- **The order of the `Put` checks is cheap before expensive, and nothing is stored before the proof verified.** The replica
  flag, the size and the timestamp are refused before the registration is read. Steps 5 to 7 give the same answer and do the
  same work to everyone who does not hold the write key: an unknown id is verified against a stand-in write key whose private
  half was dropped at creation, so it costs the hash and the signature check of a bad proof for a registered mailbox. The
  answer does not tell a prober whether a mailbox exists or where its floor is. The timestamp answer reveals the node's clock
  and nothing about any mailbox, so it may carry the node's time for the client to correct its offset.
- **The replay checks come after the proof, and a confirmed digest is answered as applied, never `DENIED`.** A relay that
  replays a `Put` within `W` would otherwise learn that the reader confirmed it. The floor is not read for a confirmed
  digest, so a node clock that stepped back cannot turn that answer into `DENIED`. The authoritative check is in the
  transaction that inserts the blob, before the caps, so a set hit at the byte cap is answered as applied and never
  `QUOTA_EXCEEDED`.
- **The node checks the grantee's registration at its first `Put`.** The grantee holds no registration of the mailbox (no
  node serves one to a non-owner), so the session layer cannot check the grant against it; `DENIED` at the first `Put` sends
  the grantee to the intro path (2.7). `check_registration` stays for a caller that holds a registration.
- **Replica treatment is bound to an authenticated node and the flag.** A client cannot drop the lower timestamp bound, replay a
  proof it saw as a gateway, or register past a closed admission switch by setting the flag.
- **Registry lookup.** The decode of two curve points costs more than the signature check itself, so a prober could tell a
  registered mailbox from an unknown one by the time of a `Put` or a `Get`; a miss decodes a stand-in record to equalise it.
  **Caveats:** a count does not see the cost of one operation, so the difference measured (0.25 us in release, 0.9%) is not a gate:
  the rule is equal operation counts (user decision 2026-10-28; wall-clock bounds are dropped), and 0.25 us lies under the
  jitter of a network round trip; the memory registry has no decode and is not measured; the equalised work is the decode, not
  the page cache: a hit reads a row that a miss does not, a few hundred nanoseconds on a warm index and not equalised. The index
  lookup of a miss on a cold page can take longer; a prober cannot choose which pages are cold.

### 2.6 Revocation of the permission

The events, the rotation, the pending mark and the delay are spec §4.5.7.

**The stored schedule (card PS-1262).** The pending mark is one record, `own.rotation_mark.v1`, replaced in place (no older
layout): per own mailbox, which keys a rotation has been done for and the rounds that wait, each with the time it was written,
its deadline and whether its rotation has started (sealed). It is written from the observed transition in the transaction
that commits it (ADR 0027 §2.8, point 1), by the compare of the keys and never of list versions; a draw that fails rolls that
transaction back. A sealed round never takes a key again, so a clock set back cannot reopen it, and a key is rotated for only
by a rotation that began after the device learned it. The clamp of a clock that was set back runs at a join that takes a key and
at every due call, so no round is ever appended before one written earlier and the record stays canonical. The code is `crates/store/src/rotation_mark.rs` (the record and the
rules of the rounds) and `crates/sdk/src/profile/devices/rotation_schedule.rs` (the setting of the delay and the draw); the
rotation itself (PS-808, `crates/sdk/src/messenger/rotation_run.rs`) takes three calls from it: the rounds that are due, the
mailbox of a round (the new write key and the link of the round to version + 1 in one transaction, or the version a resumed
round linked already), and the completion of one.

**Why an own-device revoke rotates.** The revoked device holds more than its own mailbox. It may hold the write key of
each sibling's mailbox that the linking provisioning carried (it carries the existing device's own grant and every received grant,
2.5; from Phase 2, own-device sync carries later ones). It also holds every grant the account received (2.5, "Received grants
are account-wide"). Rotating the remaining devices' write keys is the one revocation step that the remaining devices can take
alone, with the blocking mechanics that already exist. It closes the revoked device's write path into the account's own
mailboxes at every node that holds version + 1. It cannot take back the grants the account *received* from
contacts: only each contact can rotate those (residuals below).

**No node-side refusal of a revoked device's reads.** A mailbox key is random, one per device and network, and only
the device that reads the mailbox holds it (2.1, 2.2; spec §4.5), so the remaining devices can neither name nor remove
the revoked device's mailboxes, and re-registering their own mailboxes does not touch the revoked device's. Making the
node remove or refuse the revoked device's mailboxes needs a link from the mailbox to the device that the node can
check: a device field in the record (section 5, 1), or a secret shared by the account's devices (section 5, 12). Both
give the node what PS-477 Q4 took away (section 3.1). The read model of 2.4 and 2.5 therefore stays as it is: **no
node-side refusal of a revoked device's reads** (section 5, 15).

**Why the rotation waits for a deadline and what it needs.**

- A device that learns a verified `DeviceList` of its own account, **or that signs one itself**, rotates. The signing device would
  otherwise never rotate, because its own revocation is no evidence when the list comes back (the keep compare-and-swap of ADR 0027
  §2.8, point 1).
- A further revocation learned before the deadline joins the same mark and does not draw a new delay: a new draw would let a
  stream of revocations postpone the rotation for ever.
- The deadline is clamped to the maximum of Q12 when the clock reads earlier than the time the deadline was written, so a clock
  set back cannot hold a rotation off. The clamp runs at a join that takes a key and at every due call.
- The delay is drawn by rejection sampling, with no modulo bias (ADR 0013).
- **The account's own remaining devices get the new key over the own-device channel** (Q13): the rotating device sends the grant
  of its own mailbox as an ordinary own-device message into the sibling's **intro queue**, never into the sibling's mailbox, so
  no node can tie that mailbox to the account (spec §3.8.11). A sibling that is `DENIED` asks through the rotating device's intro
  queue, as a contact that lost its grant does. Intro blobs are not replicated and expire after 30 days, so the fallback covers a
  grant that was lost with its node or expired unread.

**Why the delay, and what it does not hide.** The `DeviceList` that revokes is published, and fetched by the siblings,
  as account-named class N traffic (2.13). The registration is class U traffic that names no account. No key, record or
  connection links the two (2.13: never on one connection, and on different nodes when two are reachable, Q3); only
  timing could, because a node that holds both, or an observer of both, sees a registration of version + 1 right after a
  revocation. The random delay, or the next app open, spreads the registration away from the `DeviceList`. **It hides
  only that pairing.** The grant-only messages are class N `Put`s whose v1 envelope header names the sender's account
  and device in clear, and they go out as soon as the node accepted version + 1, so a node that holds the registration
  of mailbox M and sees the burst of those `Put`s (or observers that compare them) pairs M with the account and the
  device by timing, whatever the delay: the delay moves both. Class N grant traffic also shares its class, and so may
  share nodes and the address, with the `DeviceList` traffic. Blocking a contact has the same property. It is a
  residual (item 5 below), **accepted by the user on 2026-10-30 (Q14)** until the adapted sealed sender, placed in M4 (PS-1081, 2026-11-08); this ADR adds no mechanism and no
  value to decouple the timing. The residual also holds for a network with one reachable node and for nodes that
  compare notes (section 4, first item).

**What stays after an own-device revoke (residuals, all accepted).**

1. **The revoked device still reads its own mailboxes**: the ciphertexts that contacts that had not yet learned
   the revocation encrypted to it (the F07 window). A locked device cannot sign the read; an unlocked one holds the seed
   anyway. This is what keeps unlinkability (section 3.1) and it is not new: no node-side refusal ever existed.
2. **The revoked device keeps the write grants the account received from contacts** until each contact rotates
   (a contact rotates for its own reasons: a block, a reset, its own device revoke). Until then it can write
   into the contacts' mailboxes with them (storage spam up to the per-mailbox blob and byte cap, section 4). Contacts that learned the
   revocation drop its sessions and refuse what it writes at the session layer (spec §3.11.3); a contact that has not
   learned it yet still accepts (the F07 window).
3. **A window between the revoke and the rotation**: until a remaining device has learned the list, waited out its deadline
   and a node holds version + 1, the revoked device can still write into that device's mailbox. A sibling device
   that stays closed for weeks rotates only when it opens. Messages written then are refused at the session layer,
   as in item 2.
4. **A stolen device that was unlocked, or whose password is known, holds the seed.** Revocation and rotation do not
   stop it (threat model §2.6): the only remedy is a new account (spec §3.5), with a new seed.
5. **The grant-only messages link the new registration to the account and the device** at a node that holds both, by
   timing, whatever the delay (above). **Accepted by the user on 2026-10-30 (Q14) until Phase 2:** the adapted sealed sender
   removes the clear header, and the condition is that the seam check PS-744 confirms that the v1 envelope header can be
   replaced without a rewrite of the wire format. The sealed-sender card re-checks jitter on the grant fan-out. The
   registration alone names nothing. That card is PS-1081, in M4 (Gate PS-057), before the v1 release gate
   (security-lead ruling SL-RULE-SLOTS Q3, user delegated 2026-11-08: safest pick), so "Phase 2" in this item reads M4.
6. **The grant for a sibling travels through the sibling's intro queue** (Q13): intro blobs are not replicated and expire after
   30 days, so a sibling that stays closed longer, or whose custodian node is gone, misses the push and gets the key by the
   `DENIED` fallback. The intro writes are account-named by design (2.7) and link no mailbox.

Why there is still no node-side refusal and no rotation by a contact: revocation protects against a device that is gone
and still locked (`docs/security/threat-model.md` §2.6). A locked device cannot sign a read proof or a write proof (`MK`
and the write keys it holds are inside SQLCipher). An unlocked one holds the seed of its account and has full authority:
a revoked key never becomes active again (spec §3.1, §3.10.4 point 1), so it has to sign a `DeviceList` v+1 that lists
a **new** key of its own, and the account's other devices see that (the own-device change notice of PS-798, user decision 2026-10-30). The new
device is then an active device that gets grants like any other. A blob in the revoked device's own mailbox was
encrypted to that device by a contact who had not yet learned the revocation, so refusing the read at the node would
only hide a ciphertext the device can decrypt, during a window that ends when contacts learn the revocation (F07). The
protection that matters is that contacts stop encrypting to a revoked device, and that the remaining devices rotate. Abandoned mailboxes (revoked
or lost devices) keep their blobs up to the per-mailbox blob and byte cap; garbage collection of mailboxes nobody reads is open point
O3.

**Why there is no grace period.** A grantee that writes with the old key after a rotation gets `DENIED` and follows spec §4.5.7, "In flight". A grace period
would also serve the blocked contact and the revoked device.

### 2.7 A stranger's first message: the intro queue

The queue, its storage, the ticket, the limiter, the three requests, the padding and the linking path are spec §4.5.8.

- **Account-linked by design.** No single place can be both reachable by strangers and unlinkable from the account (1.3), so the
  queue sits at the node that already holds the device's one-time prekeys and already learns, from each bundle fetch, who is about
  to contact that device (spec §4.9.11). It adds no new link. It is never replicated, like the pool, so that a ticket, which exists
  only at the node that issued it, can be checked.
- **A budget of its own.** Intro blobs are counted against an intro storage budget per network, never drawn from the mailbox
  quota, so a flood of intro writes can fill only the intro budget and never refuses a contact's `Put` for lack of space.
- **The 1 MiB floor of a queue** is four largest blobs: below a 64 MiB budget `budget / 64` would be smaller, and the per-prefix
  sub-cap could not admit one largest blob.
- **The per-prefix sub-cap of a queue** means one prefix cannot fill a queue; without a restart, filling it takes at least `d` prefixes.
- **The per-prefix share is released only on confirm or expiry, never on read.** A read does not delete the blob (spec §4.5), so a
  prefix that wrote into a queue of its own and read it without confirming would otherwise refill its share without limit. Without the
  share one prefix could fill the budget by itself through queues of devices of its own that never read; the per-queue cap alone
  bounds one queue, not the number of queues. The link from a prefix to its blobs is kept in memory only, so a stolen disk shows no
  blob-to-source link (spec §4.9.7).
- **The unknown-source share.** The node never writes a prefix to disk, so after a restart it holds blobs whose writer it cannot name;
  their bytes scale every allowance down, never below one largest blob (256 KiB), so strangers are not locked out for the life of
  the restored blobs. Temporary linking queues are not restored (their bundles are memory only).
- **The linking reserve** is drawn on only by temporary linking queues, and they draw on nothing else, so strangers' queues can never
  consume it and linking can never consume the rest. Each live temporary queue earmarks 256 KiB of it, so a temporary queue is always
  sure of its one provisioning blob, whatever four prefixes at their share wrote into queues of their own, and a queue the reserve
  cannot hold is refused when it is published, not at `PutIntro` after the user typed the password.
- **The validation floor** (a budget of at least 64 x 256 KiB, a reserve of at least 4 x 256 KiB) makes the per-prefix share admit one
  blob of the largest bucket and a few provisioning blobs fit. A default derived from a network quota under 256 MiB falls under the floor:
  the operator sets the budget explicitly or the node refuses to start.
- **Expiry.** An unread intro blob expires after the time that libsignal gives an unanswered session start
  (`MAX_UNACKNOWLEDGED_SESSION_AGE`, spec §3.11.4): a session start left unanswered that long is unusable anyway. It applies to intro
  queues only: the spec §4.5 rule of no time-based expiry covers delivery mailboxes only (producer ruling, 2026-10-24).
- **Journal residue.** The rollback journal of `intro.db` is not zeroed, so its pre-images can keep old ciphertext in freed filesystem
  blocks until they are reused; the blobs are sender-sealed ciphertext in plain `SQLite`, the same posture as the mailbox store, and
  at-rest protection is the host's disk encryption (spec §4.5.8; `docs/guide/node.md` says the same).
- **The ticket is a node-issued, single-use entry of the challenge store.** `ReserveIntro` answers a ticket or `DENIED` for every
  refusal, so it reveals no more than the one-time prekey answer of spec §4.9.11, except that a requester can tell, from its own
  request count and the tickets it had before, that it, or the target's budget, is over a limit. Whether this node holds a device's
  bundle is public anyway, through `FetchBundle` (`NOT_FOUND`).
- **A queue with no owner key is verified against a stand-in key** whose private half was dropped when the intro service was built
  (the pattern of the stand-in keys of 2.4 and 2.5), so the answer and the work do not tell a custodian from a node that is not one.
  The device key is the right key for `ReadIntro`: the queue is already named by the account, so using it links nothing new, and it
  lets the node refuse a revoked key and purge its queue (2.6).
- **The intro confirm follows the same pattern, and only a custodian's join owns a queue for it.** The owner is the custodian
  key of the node's join only: a temporary linking queue is confirmed by `ConfirmLinkingIntro`, so a queue without a custodian
  key is verified against the stand-in key and gets the same `DENIED` as a bad proof. The nonce is spent first, the verify
  runs with the intro lock released, and the owner is read again after the verify and before the delete, so a key revoked in
  between deletes nothing. Only the named blobs of the oldest read window (the one `ReadIntro` answers with) are deleted: a device
  names only blobs a read returned, and those stay in the oldest window until they are deleted. A confirm that names nothing held writes nothing. The order is
  spec §4.5.8.
- **Every message through an intro queue is padded to at least the 16 KiB bucket**, so the custodian cannot tell a stranger's first
  message from a known correspondent's fallback by its size.
- **After the first message** the recipient decrypts, verifies the records and shows a message request. The node cannot enforce a
  block on the intro path without learning the sender, which sealed sender will hide; the client drops what it does not want
  (residual: section 4). A recipient with no send-ready session with the sender opens the first message on a `0x01` record,
  so it strips the sender's grant and stores nothing (spec §4.5.5 accepts a grant only from a `0x02` record); its reply goes
  through the intro path or waits for the grant the sender sends once the session is send-ready.
- **A temporary intro queue for linking** keeps the user decision of 2026-10-23 that the QR and text code hold no secret.

**Why this is the stranger's permission.** Anybody who knows an `AccountId` can be a stranger, so a stranger's
permission cannot rest on a secret it lacks; it rests on a scarce, rate-limited issuance that is checked before any
byte is stored and that is spent by one write. It is not "the id is the capability": knowing the account and device
gives a ticket only within the limits, and a ticket admits one blob into the intro queue, never into a contact mailbox.

**What the limiter delivers (the seal-only broadcast).** One requester
can need many tickets at once. The seal-only first message of spec §3.7.3 goes to every active device of every
contact, and it goes through the intro queue wherever the contact's write grant does not work (the contact rotated the
write key away, or the device never gave the sender one). Nothing in this section changes for it: to the node it is a
stranger's first message (the blob is opaque and no signature is verified, so the node cannot tell it from another),
it takes a ticket from the same three buckets and it counts against the same prefix share. A contact device whose
grant works is written with `Put` and takes no ticket, so the table below counts only the devices that fall back.
Two limits apply to one source prefix at one custodian node, and they are separate:

1. **Tickets (the third bucket, Q7; values in spec §4.5.8).** A token bucket with capacity `B` = 20 that refills at `R` = 100 per 3 600 s, one
   ticket per 36 s. From a full bucket, the most tickets issued in an interval of length `T` seconds is
   `B + floor(R x T / 3 600)`, so at most 20 + 100 = **120** in the first hour (the 120th at the last second of it).
   `n` fallback sends need `max(0, n - B) x 36` seconds. A ticket is charged when `ReserveIntro` issues it: one that
   `PutIntro` does not spend within its 30 s, or that `PutIntro` refuses, is lost.
2. **The prefix share (Q11).** At most `max(budget / 64, 256 KiB)` bytes of unconfirmed intro blobs over all queues at
   the node, with `budget` = quota / 16 by default, so quota / 1 024. A seal-only blob is padded to the 16 KiB bucket
   (spec §4.5.8, "Padding of intro blobs"), so the share holds `quota / 16 MiB` of them (64 at the 1 GiB quota of the example above; 16 at
   the 256 KiB floor). A blob counts until its recipient reads and confirms it, or 30 days pass. A `PutIntro` over the
   share is refused with the explicit "full" error and the ticket is spent.

The delivered count in the first hour at one node is `min(n, 120, share - blobs already confirmed)`. The table assumes
one sending device, one source prefix, one custodian node for all `n` devices (the worst case: a one-node private
network), every device through the fallback, full buckets at the start, the sender using each ticket as soon as it
exists, and the node defaults (Q1, Q7, Q11). "Share binds" is the case of a 1 GiB node whose recipients confirm nothing
during the hour; "share free" is a larger quota or recipients that confirm as they come online.

| Contact devices `n` | Delivered in hour 1, share free: `min(n, 120)` | Delivered in hour 1, share binds (1 GiB node): `min(n, 120, 64)` | Waiting after hour 1 (share free / share binds) | Time for all `n`, share free: `max(0, n - 20) x 36 s` |
|---|---|---|---|---|
| 20 | 20 | 20 | 0 / 0 | 0 s (the burst) |
| 100 | 100 | 64 | 0 / 36 | 80 x 36 s = 2 880 s = 48 min |
| 500 | 120 | 64 | 380 / 436 | 480 x 36 s = 17 280 s = 4 h 48 min |

**After a restart.** The table holds for a node whose intro queues hold nothing from
before its last start. With `U` of 768 KiB or more restored (2.7, "After a restart"), the share of every prefix is 256 KiB
whatever the quota: a sender that falls back to the intro queue delivers 16 seal-only blobs of 16 KiB per custodian
node, not 64, until the restored blobs are confirmed or expire, up to 30 days. This tightens a legitimate broadcaster
and an attacker alike, and the retry pacing of spec §3.7.3 (a full queue backs off 5 min doubling to 30 min)
already covers it. The table is unchanged: it states the default node in steady state.

With `m` custodian nodes holding `n_1 ... n_m` of the devices, the buckets are per node and in memory, so the total is
the sum of `min(n_j, 120, share_j)`; the table does not rely on that spread. Users behind one address, a shared
proxy or carrier-grade NAT share one bucket with everyone else there (spec §4.9.7, "Requester"), so the table is a
ceiling. A refusal of `ReserveIntro` is the one `DENIED` answer for every reason (above), so the answer does not tell a
full bucket from a device the node does not serve; spec §3.7.3, "Intro fallback pacing", states what the sender does with that.

**Q7 and Q11 are not changed by this paragraph, and nothing here asks the node to treat a seal-only blob differently:**
a node that could tell it apart would give every stranger the same exemption, and a node cannot (the blob is opaque).
A change of these values for the broadcast is a user decision; the options and their risk are in ADR 0022 §2.4 (the intro fallback bullet).

**Residuals of the linking path.**

Residual: the step-3 reply. The provisioning carries the existing device's write grant and every grant the account received
(2.5, "Received grants are account-wide"; spec §4.5.8), so the new device writes its answers of linking step 3 to the
existing device's mailbox, as an own device, and writes to every correspondent with a normal `Put`. The node that stores the
existing device's mailbox learns from the clear header that the temporary identity wrote there, when, and from which address
(spec §3.8.9; ADR 0025 §2.8.4 keeps this path for the one step-3 reply). The header names the temporary identity, not the
account, so this is not the link that ADR 0025 rejected as C3 (a write into the new device's mailbox).

Residual: anyone who sees the QR can also write into the temporary queue for its 2 minutes, within the limiter; the
new device accepts only a provisioning that passes the linking checks (spec §3.2), so spam can only delay linking,
and the user starts again with a new QR. An attacker that publishes temporary bundles of its own and fills their
queues can hold the linking reserve of one node for as long as it keeps publishing and writing (each queue dies with
its bundle). Four source prefixes at their share of 1/64 hold all of a default reserve (1/16 of the budget) that is
not earmarked: an invitation the node already admitted keeps its 256 KiB, and the next invitation is refused at publish
(`QUOTA_EXCEEDED`) before the user types anything (ADR 0025 R8, spec §3.8.5). The intro limiter bounds their rate, PS-024 allows at most 2 live temporary bundles per source prefix per node and
rate-limits the publication of temporary bundles per requester prefix (spec §3.8.5, §3.8.12), and the user can show a QR for
another node.

### 2.8 Replay window and confirm floor

The rules are spec §4.5.9.

- **The floor is set so that no fresh client write is ever below it.** A confirm is refused beyond the replay window in the node's
  future, and the floor moves to `confirm_ts - 2 W`, so the floor is at most the node's time at the confirm minus `W`, whatever the
  clocks of the reader and the node. The floor applies to a `Put` without replica treatment only, so replication lag loses nothing: an
  unconfirmed blob that reaches a node late is stored.
- **A replayed confirm is idempotent and forces no commit.** The floor only rises and an entry already in the confirmed set is
  never refreshed. The retention is keyed on the signed `confirm_ts`, not on the node's clock at the apply, so a confirm replayed
  after its entries were pruned inserts nothing and cannot refill the cap to evict newer entries. A confirm that changes nothing is
  decided by reads before any transaction (2.14).
- **The eviction watermark tells an evicted confirm from a new one.** Without it, a replay of an evicted confirm would refill the
  set and push other entries out, whether other entries share its time or it was an older late confirm that entered while the set
  had room. A confirm at or below the watermark inserts no entry, the same early drop the cap already causes; its deletes and its
  floor still apply.
- **The confirmed set is capped per mailbox**, oldest entry first, and its bytes count inside the mailbox's byte cap and the
  per-network quota, so a reader that confirms many blobs fast cannot grow node state without bound. An entry dropped before the
  retention ends only reopens the late-duplicate case for that blob (section 4, "Late duplicates"). A confirm is never refused for
  room: it must be able to delete.
- **The confirm window has no lower bound, and its refusals look alike.** A confirm in the node's future is refused with
  `TIMESTAMP_REFUSED` for a held and for an unknown mailbox alike; a replica's late confirm still applies. An id with no
  registration is verified against a stand-in `MK`, as 2.4 and 2.5 do for reads and writes, so every refusal costs one signature
  check and is the same `DENIED`, and nothing is written or deleted before the verify passes.
- **Expired entries are pruned only by the next confirm of that mailbox that changes something**, so a replay stays a read. An
  idle or a tombstoned mailbox keeps its expired entries until then (section 4, "Abandoned mailboxes").
- **Timestamps beyond `now + W` are refused everywhere**, so a writer cannot place a blob above every future floor.
- Intro tickets are single use, and registration records are version-bound with a floor that outlives the registration (2.3), so
  neither has a replay to bound.

### 2.9 Randomness

`MK` and `WK` are hedged draws of the ADR 0013 §3.3 inventory (rows 26 and 27: an OS-only key, a stand-in or a key read from a grant
is never a `MailboxKey` or a `MailboxWriteKey`). The mailbox id is derived, not drawn, and the intro ticket is a challenge nonce
(spec §4.5.10).

### 2.10 Strings for the registry

The strings, their lengths and the prefix-free check are spec §4.5.10. The two confirm domains are registered (spec §3.13.10 [A32]); the grant
record and the challenge purposes are not signed strings and need no registry row. Spec §3.12.2 rows V6, V7 and V10 hold the new domains, the
two hash prefixes and the protocol id of spec §4.5.11.

### 2.11 Requirements this ADR places on other cards

Status of what other cards build; the rules themselves are in the spec.

- **PS-162 (read and confirm). Built.** The node answers `ConfirmMailbox` with the registration lookup, the time window, one
  verify (the stand-in `MK` for an id without a registration), the floor, the confirmed set and the deletion (spec §4.5.9),
  persisted in the mailbox store, and `ConfirmIntro` with the nonce, the custodian key of its join only, the verify with the
  intro lock released, the delete of the named blobs of the oldest read window and the release of their writers' shares
  (spec §4.5.8). Both confirms share the write class within their own share (spec §4.5.3). Both domains are registered and both
  wire requests exist (spec §4.5.11).
- **PS-124 (replication of registrations).** Replicates the registration record with its version floor on connections with replica
  treatment (spec §4.5.6). A conflicting key for one id cannot exist (2.1); the conflict to handle is between versions (higher wins).
  The replication intake must reach the store through `decide_verified`, which asks for the commit bucket (spec §4.5.3).
- **The swarm card.** Defines which public-network peers get replica treatment for a mailbox key; replicates blobs with their stored
  proofs; a replica applies spec §4.5.6 without the lower timestamp bound and without the floor, with the confirmed set and the repair
  horizon of §4.5.9. A blob signed by a write key that the replica already knows as superseded is refused there and stays on the nodes
  that took it before the rotation (section 4, "Rotation race").
- **PS-024 (linking) and ADR 0014 O3.** The publication of the temporary bundle opens the temporary intro queue (spec §3.8.5); the
  provisioning carries every grant (spec §4.5.5).
- **The rotation after an own-device revoke (sdk and core, user decision 2026-10-30).** Implements spec §4.5.7; code cards PS-808 (the rotation, built) and PS-810 (the grants to siblings, built). The delay draw is a new
  use of randomness: the card registers it in ADR 0013 (and its info string in spec §3.13.10 if it derives one) in the same change.
  **Tests that must fail:** a rotation before the deadline; a second
  delay draw; a grant to the revoked device; the registration and the `DeviceList` fetch on one connection; a lost mark
  after a restart; a device whose own key is revoked drawing a mark; a replayed stale list drawing a mark again (set
  compare, not version); the signing device of a revoking list drawing no mark; a revocation learned before the deadline
  not joining the mark, one learned after it not starting a second round with its own draw, or a key marked rotated for
  by a rotation that began before it was learned; a clock set back that holds the deadline later than now plus 48 h; a
  delay draw with modulo bias. For the siblings (Q13): a grant to a sibling that the verified `DeviceList` does not list
  active; a sibling grant written into a mailbox instead of the intro queue; a sibling grant accepted from a device that
  is not an own device or from a session below provenance `0x02`; the `DENIED` fallback not answered. It adds no
  grant-timing decoupling (Q14, accepted until the sealed sender of M4, PS-1081).
  **Built by PS-1262 (the stored schedule, without the rotation).** Its tests, by name (store: `crates/store/src/rotation_mark/tests/`;
  sdk: `crates/sdk/src/profile/devices/own_observation/tests/rotation.rs` and `crates/sdk/src/profile/devices/rotation_schedule/tests.rs`):
  a lost mark after a restart, `a_joined_revocation_is_stored_with_a_deadline_per_mailbox_and_survives_a_restart` and
  `the_rounds_that_are_due_come_back_until_they_complete_and_survive_a_restart`; a device whose own key is revoked drawing a
  mark, `a_device_whose_own_key_is_revoked_draws_no_mark_for_keys_revoked_with_it` and `a_revocation_of_the_own_key_draws_no_mark`;
  the signing device of a revoking list drawing no mark,
  `a_revocation_this_device_keeps_starts_the_rotation_in_the_keep_transaction`; a replayed stale list drawing a mark again (set
  compare, not version), `a_replayed_list_draws_no_mark`, `a_list_older_than_the_kept_one_still_marks_a_new_revocation` and
  `a_list_whose_revoked_keys_are_all_rotated_for_draws_no_mark`; a second delay draw,
  `a_revocation_learned_before_the_deadline_joins_the_round_with_no_new_draw`; a revocation learned after the deadline not
  starting a second round with its own draw, `a_revocation_learned_after_the_deadline_starts_a_second_round_with_its_own_draw`;
  a key marked rotated for by a rotation that began before it was learned, `a_key_learned_after_the_seal_never_joins_the_sealed_round`
  and `completing_the_first_round_leaves_the_second_pending`; a clock set back that holds the deadline later than now plus the
  maximum, `a_clock_set_back_cannot_hold_the_rotation_off`, `a_clamped_deadline_survives_a_reload` and
  `the_clamp_uses_the_maximum_of_the_setting`, a join after a clock set back below a sealed round
  (`a_join_after_a_clock_set_back_below_a_sealed_round_clamps_it_and_stays_canonical`,
  `a_join_after_a_clock_set_back_clamps_an_open_round_and_joins_it`,
  `a_join_after_a_clock_set_back_below_a_sealed_round_leaves_a_record_that_loads_and_completes`,
  `a_clock_set_back_below_a_sealed_round_and_a_new_revocation_leave_a_record_that_completes`) and the property
  `every_sequence_of_joins_dues_and_completions_leaves_a_record_that_decodes`; one draw per mailbox,
  `one_draw_per_mailbox_over_the_range_of_the_setting_so_the_networks_are_not_simultaneous`; a failing generator,
  `a_failing_draw_leaves_neither_the_observed_set_nor_the_mark`; the setting of Q12, `a_minimum_below_one_hour_is_refused`,
  `a_maximum_above_forty_eight_hours_is_refused`, `a_gap_below_one_hour_is_refused`,
  `a_minimum_equal_to_the_maximum_or_above_it_is_refused` and
  `a_changed_setting_applies_to_new_draws_only_and_never_moves_a_stored_deadline`; the post-quantum signature,
  `a_list_that_revokes_a_key_and_fails_the_post_quantum_signature_writes_no_mark`; more own mailboxes than networks,
  `a_device_with_more_own_mailboxes_than_networks_an_identity_lists_rolls_the_observation_back`; the caps of the stored record,
  each at the cap and one over it with every payload complete (store `tests/decode.rs`:
  `a_record_of_the_most_mailboxes_decodes_and_is_encoded_to_the_same_bytes`,
  `a_record_of_one_mailbox_over_the_cap_is_refused_with_every_mailbox_complete`,
  `a_rotated_for_set_of_the_most_keys_decodes`, `a_rotated_for_set_of_one_key_over_the_cap_is_refused_with_every_key_present`,
  `a_rotated_for_set_that_leaves_room_for_one_key_takes_a_round_of_one_key`,
  `a_round_count_over_the_room_is_refused_with_every_round_complete`,
  `a_round_that_takes_the_mailbox_over_the_cap_of_keys_is_refused_with_every_key_present`,
  `a_network_id_of_the_most_bytes_decodes`); the product delay draw not a constant,
  `the_hedged_draw_of_the_product_is_not_a_constant`; a recovery baseline,
  `a_recovery_writes_its_anchor_and_observed_set_from_the_kept_list_and_joins_no_rotation` and
  `a_recovery_with_an_anchor_already_held_writes_nothing_and_returns_none`. The rotation before the
  deadline and the delay draw with modulo bias stay with PS-808 and PS-1261.
  **Built by PS-808 (the rotation).** Its tests, by name (sdk: `crates/sdk/src/messenger/rotation_run/tests/` and
  `rotation_run/grant_queue/tests/`; store:
  `crates/store/src/rotation_mark/tests/decode.rs` and `stored.rs`; real node: `crates/sdk/tests/it/rotation_run.rs`): a rotation
  before the deadline, `a_round_before_its_deadline_is_not_rotated`, with
  `a_round_whose_deadline_passed_while_the_app_was_closed_is_rotated_at_the_next_open`,
  `a_round_whose_deadline_passes_while_the_app_stays_open_is_rotated_by_the_next_run` and the driver tests of `driver.rs`; a grant
  to the revoked device, `a_device_the_held_list_revokes_gets_no_message_even_when_a_node_serves_the_older_list` and
  `no_message_goes_to_a_device_of_this_account`; the registration and the `DeviceList` fetch on one connection,
  `the_registration_goes_to_the_class_u_node_and_no_device_list_request_goes_there` and
  `with_one_reachable_node_the_registration_still_travels_on_a_class_u_connection`; version + 1 with a new write key,
  `the_rotation_registers_version_plus_one_with_a_new_write_key` and
  `a_second_round_registers_the_next_version_with_a_new_key_and_its_grant_carries_it`; the resume without a second version,
  `a_class_u_node_that_cannot_be_reached_leaves_the_round_pending_and_the_next_run_registers_one_version`,
  `a_restart_between_the_registration_and_the_queueing_resumes_without_signing_a_second_version` and
  `the_round_names_the_version_it_registered_and_the_name_survives_a_restart`; the stored link of a round, its codec and its
  transaction (`a_linked_round_decodes_to_its_version_and_is_encoded_to_the_same_bytes`,
  `a_presence_byte_other_than_0_or_1_is_refused`, `a_link_on_an_unsealed_round_is_refused`, `a_version_below_2_is_refused`,
  `a_link_is_stored_with_the_round_and_comes_back_after_a_restart`, `a_second_link_of_the_same_round_is_refused_and_the_first_stays`,
  `a_link_and_a_failing_step_in_one_transaction_store_neither`); the recipients and the floor of the session
  (`each_active_device_of_each_accepted_correspondent_gets_one_grant_only_message`,
  `a_contact_that_is_not_an_accepted_correspondent_gets_no_message`,
  `a_grant_only_message_opens_on_a_post_quantum_session_that_meets_the_floor`,
  `a_device_that_cannot_be_sealed_for_is_skipped_and_the_round_completes`); the sizes of spec §4.5.5,
  `a_grant_of_the_longest_network_id_still_travels_in_the_16_kib_bucket` and
  `records_that_need_the_64_kib_bucket_are_sent_and_the_round_completes`; a removed device,
  `a_removed_device_sends_nothing_and_asks_no_node` and `a_device_removed_after_its_registration_queues_no_grant_only_message`;
  one run per network, `a_run_over_the_nodes_of_one_network_leaves_the_round_of_another_network_due_and_registers_nothing_for_it`;
  the grant gate before any request,
  `a_correspondent_whose_identity_doc_does_not_list_the_network_is_asked_nothing_and_gets_no_message`; damaged local records,
  `a_correspondent_whose_stored_records_cannot_be_read_is_passed_over_and_counted_and_the_round_completes`;
  and at a real node,
  `a_due_rotation_registers_the_next_version_at_a_real_node_and_the_correspondent_keeps_its_grant`, with `receive` of the CLI
  (`crates/cli/src/commands/tests/real_node.rs`) `a_round_due_at_the_open_is_rotated_by_receive_before_it_waits` and
  `a_round_whose_deadline_passes_while_receive_waits_is_rotated_by_its_next_tick`.
  **Built by PS-810 (the grants to siblings).** The step is `crates/sdk/src/profile/sibling_grant_send.rs` (one own-list fetch,
  then per sibling the seal of `crates/sdk/src/profile/sessions/device_send/own_account.rs` and the intro write); the run calls it
  once per round after the queueing. Its tests, by name (sdk: `crates/sdk/src/profile/sibling_grant_send/tests/` and
  `crates/sdk/src/messenger/rotation_run/tests/siblings.rs`; real node: `crates/sdk/tests/it/sibling_grant.rs` and
  `sibling_rotation.rs`): a grant to a sibling that the verified `DeviceList` does not list active,
  `a_sibling_the_served_list_revokes_gets_no_blob_and_the_active_one_does`,
  `a_sibling_the_observed_set_revokes_gets_no_blob_when_a_stale_node_lists_it_active`,
  `a_sibling_the_kept_list_revokes_gets_no_blob_when_a_stale_node_lists_it_active` and
  `a_standby_key_of_a_sibling_id_gets_nothing_and_the_active_holder_gets_the_blob`; a sibling grant written into a mailbox
  instead of the intro queue, `the_step_never_puts_into_a_mailbox_and_opens_no_class_u_connection` and, at a real node,
  `a_due_rotation_leaves_the_grant_of_the_next_version_in_the_intro_queue_of_a_linked_sibling`; a session below the floor or
  to another account, `a_sibling_bundle_below_the_session_floor_gets_no_blob_and_the_other_sibling_does` and
  `a_sibling_bundle_of_another_account_gets_no_blob_and_the_other_sibling_does`; the step before the registration or the
  queueing, `the_sibling_step_starts_after_version_plus_one_was_accepted` and
  `the_sibling_step_starts_after_the_grant_only_messages_of_the_correspondents_are_queued`; a message to the own account by
  the contact paths, `a_grant_only_message_to_the_own_account_is_refused_before_any_directory_request`. The acceptance on the
  sibling is PS-1310's; the `DENIED` fallback stays with PS-1265.
- **Node intro card (`ReserveIntro`, `PutIntro`, `ReadIntro`, intro confirm).** Implements spec §4.5.8. **Tests that must fail the write (spec §7.3):** a queue over its byte cap; one prefix over
  its sub-cap of a queue, so that it cannot fill the queue; a prefix over
  its share through many queues; a restart that gives a prefix more than its cap plus 256 KiB; the share counted across the linking reserve and the normal slice; the earmark of the linking
  reserve (a queue is counted for the larger of its stored bytes and 256 KiB; four prefixes at their share cannot take the earmark of
  an admitted temporary queue; an invitation is refused when 256 KiB is not free; a close and the end of a grace give the earmark back); a share released
  by confirm and by expiry (and a write accepted again), and after a read without a confirm the share stays held and a write over the share is refused; no prefix in any file of the node's data directory
  after a run of intro writes (scan); the reserve refused to strangers' queues and the rest refused to linking
  queues; a budget below 64 x 256 KiB and a reserve below 4 x 256 KiB refused by setting validation; a budget full at
  its limit leaves a contact `Put` unaffected.
- **Own-device sync (Phase 2 card).** Copies a grant received by one device to the account's other active devices, under the accept,
  strip, SQLCipher and no-logging rules of spec §4.5.5.
- **O3 (garbage collection).** Keeps the version tombstone of a removed registration (spec §4.5.3).
- **PS-033.** Its criterion 2 is the write checks of spec §4.5.6 and §4.5.8; its criterion 3 (the outer pad to the exact bucket) makes the
  bucket checks exact.
- **PS-031.** Blobs above 64 KiB move to the data plane with PS-031, intro blobs included.

### 2.12 Wire

The protocol, its requests, the confirm caps and the schema rule are spec §4.5.11. The intro requests ride on the mailbox protocol, not
on `/pigeon/directory/0`, because a first message above the 16 KiB bucket does not fit the directory's 64 KiB message cap (section 5,
8). The mailbox protocol has its own id because the meaning of `Register`, `Get` and `Put` differs from any earlier use (spec §3.12.2 V10).
v1 is a greenfield (spec §0): there is no data migration and no second protocol to run. The mailbox database has one schema, and a database of any other schema number is refused, not stepped (spec §4.5.11).

### 2.13 Connections: the two-connection rule (amends ADR 0018 §3.1 item 2)

ADR 0018 §3.1 item 2 made one connection per node carry every protocol, and §4.2 showed that a connection links all
its requests. With the device key out of the mailbox, the connection would become the strongest link left. So:

The rule, the two classes and the default of Q3 are spec §4.5.12. The cost is at most two connections per node per device instead of
one. Each counts towards the per-prefix share of 16 (spec §4.5); class N connections are short-lived (opened for a request, closed
when idle). A household of many devices behind one IPv4 address uses twice the slots it used before (Q5, section 4).

### 2.14 Cost per write on the node

The byte cap of a mailbox, the commit time `t_c` and the bound on forced commits are spec §4.5.13. This section is the cost analysis that
shows the order of checks in spec §4.5.3, §4.5.6 and §4.5.8 is affordable, and the measurements behind it. The gate is equal operation
counts, not time (user decision 2026-10-28); the figures are records.

**Equal work, measured.** Real crypto, median of 201 interleaved runs: `Register` takes about 262 to 266 us in every case (accepted,
floor, tombstone, held version with other bytes). `Put` with a 64 KiB blob takes about 570 to 650 us and with a 64 byte
blob about 205 to 245 us, and an unknown mailbox takes the same as the registered reference in both. The big blob proves
the hash is done, the tiny blob that the signature check is done. Registry lookup (real crypto, median of 401 interleaved runs, 300 other registrations in the table): debug 199 us (one signature check), 411 us (hit), 408 us (miss), difference 3 us (1.5%); release 27 us, 59.1 us, 58.9 us, difference 0.25 us (0.9%).

Symbols: `B` the blob size (up to 4 096, 16 384, 65 536 or 262 144 bytes); `t_dec(B)` the bounded read and protobuf
decode (`t_dec(cap)` for a confirm: its request at the cap of spec §4.5.11); `t_reg` one registration lookup; `t_sha(B)` SHA-256 over the blob; `t_xv` one `XEdDSA` verification
(libsignal); `t_dup` one digest-set lookup; `t_q` the quota check (the blob count, the byte cap of the mailbox and the node total for a
contact `Put`; the intro budget for intro writes); `t_w(n)` one
transactional write of `n` bytes; `t_tk` one ticket lookup and removal in the challenge store; `t_pq` the queue caps, the source prefix's part of the queue and the source prefix share (a few
in-memory lookups, 2.7); `t_rl` the three intro buckets; `t_cust` one custodian lookup (the read of one pool row, the decode of the stored join, or of the stand-in join of 4 devices when there is none, and the look-up of the device in it; made under the intro state lock).

| Operation | Accepted | Refused at the cheapest point |
|---|---|---|
| Contact `Put` (edge or replica) | `t_dec(B) + t_reg + t_sha(B) + t_xv + t_dup + t_q + t_w(B + 72 + 32)` | replica flag without treatment, size: the bounded read only; timestamp: `t_dec(B)`; unknown id: `t_dec(B) + t_reg`; bad or superseded key: `t_dec(B) + t_reg + t_sha(B) + t_xv` |
| `ReserveIntro` | `t_dec + t_cust + t_rl + t_tk` (insert, one nonce draw) | every refusal (over a limit, not a custodian, unknown or revoked device, a linking queue over a limit): `t_dec + t_cust + t_rl`. A challenge store that cannot insert (limits of zero, an expiry that does not fit, a random source that fails) costs the accepted work without the insert: node-wide, so it tells nothing about one device. The order is the custodian lookup, the limiter, the ticket, the charge; both answers are read before either refuses |
| `PutIntro` | `t_dec(B) + t_tk + t_pq + t_q + t_w(B)` (no signature) | bad ticket or wrong purpose: `t_dec(B) + t_tk`; queue cap, source prefix part of the queue or source prefix share: `t_dec(B) + t_tk + t_pq` |
| Registration | `t_dec + 2 x key form + SHA-256(33) + t_xv` outside the store mutex, then `t_w(138)` under it (an insert or a replace only; `t_w` is bound by the fsync of the commit, `synchronous=FULL`) | size, protobuf or a key not canonical: before the signature (`t_dec`, at most `2 x key form`); a bad signature: `t_dec + 2 x key form + SHA-256(33) + t_xv`, no lock, no floor read, no transaction; a version at or below the floor, a tombstone, the held version with other bytes, a repeat and `REGISTRATION_CLOSED`: that plus one primary-key read of the floor under the mutex and no write transaction; `QUOTA_EXCEEDED`: the accepted work without the write, that is that plus one primary-key read of the floor under the mutex and, for the mailbox quota, one `PRAGMA data_version` read and the kept count (no scan under the store mutex: the count is kept), or, for the per-mailbox commit bound, one in-memory lookup; no scan and no write transaction (2.3, 2.5 equal work). A request over the rate of its source prefix costs `t_dec` and one in-memory lookup on the swarm loop and nothing else |
| Read (`Get`, `ReadIntro`) | one `t_xv` per read plus the challenge | `ReadIntro` on a queue with no linking binding and no custodian key is verified against a stand-in key whose private half was dropped (2.7), so it costs the same signature check and answers the same `DENIED` as a bad proof on a queue with an owner. `ReadIntro` with a bad proof costs the same for a custodian queue, an account the node lists without holding its prekeys, an unknown account and a linking queue: a miss reads one pool row and decodes a stand-in join of 4 devices (`StandInDeviceJoin`), and a linking queue makes the same lookup; the four medians are within 0.5 to 1.1 us of each other in release (127 to 128 us, one signature check 24 us) and within 3.3 us in debug (956 us, signature check 183 us). **The gate is equal operation counts, not a time bound (user decision 2026-10-28):** the four cases do the same signature checks, canonical key checks and hashed bytes, read from `pigeon_crypto::work_count`, and `crates/node/tests/integration/constant_work.rs` fails on any difference of one count (it sees a missing or an extra signature check, key check or hashed byte, however small its time; it does not see a difference in the cost of one operation or in uncounted work). The equality holds under these conditions: (a) a join of `StandInDeviceJoin::TYPICAL_DEVICE_COUNT` = 4 entries, the size of the stand-in; at another size the decode costs one canonical key check per entry and the counts differ, which is the residual (about 24.5 us per device per bad-proof `ReadIntro` in release, one lookup: a bad proof is refused before the second one; measured with real joins, a hit costs 54 us at 1 device, 79 us at 2 and 127 us at 4, so an account with 1 or 2 devices is 73 or 49 us cheaper than the 127 us miss); (b) a warm identity-key cache: a lookup of a stored account whose keys are not in the cache runs `VerifiedIdentityDoc::verify`, for a custodian or a listed account only, and counts more. The cache is cold in two cases: after a restart, and at run time when `remember()` (`crates/node/src/records/identity_doc/sqlite.rs`) clears it on reaching `KEY_CACHE_ENTRIES` = 4096, so a prober can flush it by cycling 4 096 stored accounts. This residual is accepted because the fact it shows, that the node stores the account, is already public through `FetchRecord` (ADR 0014); (c) the work that is not counted: the database row reads (a custodian queue reads the `device_lists` row and the pool row; an unknown account and a linking queue read the `IdentityDoc` row, a miss, and 2 pool rows), the copy and `peek` of the `StandInListRecord`, and the cost of each operation, which stay an on-demand measurement for a human and not an assertion. A gap of 12.7 to 13.7 us in debug has no root cause found and is not attributed to the cache or the heap layout; (d) a linking queue makes the same custodian lookup and drops its answer (`queue_owner` in `intro/service.rs`), so its map hit adds no residual. This is accepted: join presence is already public through `FetchRecord(DeviceList)`, and the lookup still cannot tell a custodian from a listed account without prekeys (`crates/node/tests/integration/constant_work.rs`) |
| `ConfirmMailbox` | `t_dec(cap) + t_reg + t_xv`, then under the store mutex `2n + 1` primary-key reads (the floor, and per named digest the blob and the set entry; `n` at most the digest cap of spec §4.5.9), and no count over the set, and, only when the confirm changes something, `t_w` of the floor row, the deleted blobs and the new entries in one transaction | `confirm_ts` too far ahead: `t_dec + t_reg` (`TIMESTAMP_REFUSED`, no verify); a bad signature, another key, an unknown or a tombstoned id: `t_dec + t_reg + t_xv` against the registered or the stand-in `MK`, the same `DENIED`, no write transaction, the mutex only for the registry lookup (one primary-key read) before the verify; a replay: the accepted cost without the transaction (it forces no commit), that is the `2n + 1` reads under the mutex in every shape, also after a prune or an eviction |
| `ConfirmIntro` | `t_dec(cap) + t_tk + t_cust + t_xv`, then the read of the oldest window and, only when a named blob is held, one delete on the intro store's connection | spent, foreign or wrong-purpose nonce: `t_dec + t_tk`, before any signature; no custodian key (a linking queue, an unknown account, a listed device without prekeys, a revoked key) or a bad proof: `t_dec + t_tk + t_cust + t_xv` against the custodian or the stand-in key, the same `DENIED`; nothing named held: no write |

**`ReserveIntro` equal work.** `IntroService::reserve` (`crates/node/src/intro/service/reserve.rs`) makes the custodian lookup first, under the intro state lock as `ReadIntro` does (a lookup before the lock would leave a revocation window up to the ticket), then reads the limiter, and refuses only after both answers are known; so a limiter refusal, the refusal for a device the node holds no prekeys for and the refusal for an unknown account all pay `t_cust`, which an accepted request pays too. The invariants stay: a ticket is issued only after the limiter said yes, the limiter is charged only after a ticket was issued, and every refusal is the same `DENIED`. The lookup of a refusal reads reader connections only and never waits on the writer, and an unserved device already paid it on every request without charging a bucket, so the per-request ceiling (request rate times one lookup) does not change. The gate is equal operation counts, as for `ReadIntro`: `crates/node/tests/integration/constant_work.rs` pins a ticket on a custodian queue at 0 signature checks, 4 canonical key checks and 58 hashed bytes (the queue key: 25 + 32 + 1), and requires the refusal over the burst of the queue, the refusal over the burst of the source prefix (for a custodian queue, an unserved device, an unknown account and a linking queue), the refusal for a listed device without prekeys and the refusal for an unknown account to equal it, and a ticket on a linking queue too. The limiter, the nonce draw and the charge are in-memory work and are not counted. Condition (a) of the `ReadIntro` row (a join of 4 entries) applies to this row too: for a custodian whose join has another size the lookup of its queue costs one canonical key check per entry more or less than the lookup of an account without a join, with the same accepted residual (join presence is public through `FetchRecord(DeviceList)`); conditions (b) and (d) do not enter (the lookup reads no identity key), and the uncounted row reads of condition (c) stay uncounted.

Compared with a `Put` that checks no permission (`t_dec(B) + t_q + t_w(B)`), an accepted write adds one SHA-256 over the blob and one `XEdDSA`
verification; a refused write without the key costs at most the same and **stores nothing**. Worst case per connection: the request rate (10 per second) times the most expensive refusal, so per node
`128 x 10 x (t_dec(262 144) + t_sha(262 144) + t_xv)` per second at the connection limits (512 at the former default of connections, before 2026-11-22).

**Measured.** `crates/node/tests/integration/write_cost.rs` (release build, run on demand with
`./dev cargo test --release -p pigeon-node --test integration -- write_cost:: --ignored --nocapture`) times each symbol on the largest blob,
as the median of 200 runs (1 000 for `t_xv`); three runs agreed within 1 %. The machine is the project's `./dev` container
(Linux `aarch64`, 6 CPUs, on a macOS host); the repository has no separate CI machine, so repeat the command on the machine
whose figures you need.

| Symbol | What was timed | Median |
|---|---|---|
| `t_dec(262 144)` | `Request::decode` of a `Put` with a 256 KiB blob (size cap, protobuf, canonical re-encode) | 111 to 117 us |
| `t_sha(262 144)` | `BlobDigest::of` over 256 KiB | 121 us |
| `t_sha(4 096)` | the same over 4 KiB | 2.0 us |
| `t_xv` | `MailboxWriteProof::verify` (`XEdDSA`, canonical scalar) | 89 us |
| `t_reg` | `registration` lookup in the in-memory registry; the node's `SQLite` lookup is one primary-key read and is not part of the figure | 42 to 83 ns |
| `t_q` blob count of a mailbox | `SELECT COUNT(*) FROM blobs WHERE mailbox_id = ?`, served by the index alone; 10 000 blobs of 262 144 bytes in one mailbox, median of 50, release | 105 us |
| `t_q` byte sum of a mailbox (not taken) | `SELECT SUM(len) FROM blobs WHERE mailbox_id = ?`, one table row per blob because no index covers `len`; same data | 4.34 ms (first run 24.1 ms) |

A `Put` for a registered mailbox with a bad signature, through `WriteService::put` (registry lookup, hash and verification,
without the decode): 159 us. The worst case of the formula at the defaults of 128 connections and 10 requests per second is
`128 x 10 x (t_dec + t_sha + t_xv)` = `1 280 x 322 us` = **0.41 CPU-seconds per second** (computed from the measured symbols; it was
1.65 at the former default of 512 connections), which is about 7 percent of the six CPUs of the measuring machine and is bounded by the request rate and by the connection limits. The rate check comes
after the bounded read and the decode, so an over-rate request still costs `t_dec` and is dropped before the registry
lookup, the hash and the verification; the decode is paid for every request that reaches the node. The bound therefore
also needs bandwidth: 1 280 requests per second of 256 KiB are about 2.7 Gbit/s of incoming traffic, which is what
reaching 0.41 CPU-seconds per second takes. With 4 KiB blobs (the smallest bucket) the same request count costs about
1 280 x 93 us = 0.12 CPU-seconds per second (`t_dec` + `t_sha(4 096)` + `t_xv`), the realistic worst case and the same
order as the one `t_xv` per `Get` that the node already accepts. An
unknown id and a refusal before the registration cost only the decode.

**Memory bound of `/pigeon/mailbox/1`.** The CPU bound above says how fast a node can be made to work; this one says how much
memory a request holds while it is read, worked and answered. Two ledgers of bytes in flight (spec §4.5, row "Mailbox byte
budgets") bound what the protocol itself holds, whatever the number of connections. A request reserves `request_cap(first byte)`
from the read budget `RB` after its first byte and before any other byte is read, and keeps it until the node drops the request
(when its job ends, or when the node drops it without serving it) or libp2p drops the read (a timeout, a reset, a closed
connection); an answer reserves its largest size from the response budget `SB` and from the share of the source prefix on the
loop, after the class slot and before the job is spawned, and keeps it until the write ends. Both are released by `Drop` alone,
so every end of a request releases (answered, refused, dropped over the rate or a full class, reset, timed out, connection
closed). A request that does not fit is answered `INTERNAL` after one byte, one atomic operation and 56 bytes of answer; nothing
is decoded, stored or spawned.

| Term | At the defaults |
|---|---|
| `RB`: bytes read of requests, never more than their reserve; the read buffer grows by doubling, so the memory behind a reserve is at most twice the reserve | 128 MiB of reserve (`--mailbox-read-budget-mib`), up to 256 MiB of memory |
| `SB`: answers in flight, `MAX_RESPONSE_BYTES` (1 MiB + 4 KiB) for a `Get` or a `ReadIntro`, `MAX_SMALL_RESPONSE_BYTES` (56) for the small kinds, so the answers of the `jobs` (16 + 32 + 32 slots) are inside it. `MailboxV1Codec::write_response` drops the `Response` once it is encoded and before the first byte is written, so a reader that does not read leaves the node holding the encoded bytes only, which are what the reserve counted: `SB` is held once, not twice | 128 MiB (`--mailbox-response-budget-mib`) |
| inline refusals: `connections x stream cap x MAX_SMALL_RESPONSE_BYTES`, answers that hold no reserve | 128 x 4 x 56 B = 28 KiB (computed; 448 KiB at the former defaults of 512 connections and 16 streams) |
| decode and encode copies: a request being decoded exists twice, once in the read buffer (inside `RB`) and once decoded, and an answer being encoded exists twice until the `Response` is dropped; neither awaits, so at most one of each per runtime worker, `W x MAX_REQUEST_BYTES` | 256 KiB per worker, 16 MiB at 64 workers |
| `RBd`: bytes read of `/pigeon/directory/0` requests, the same ledger type and rules as `RB` (`pigeon_net::budget`): `request_cap(first byte)` reserved after the first byte, held until the node drops the request | 32 MiB of reserve (`--directory-read-budget-mib`, 1 to 1024; 512 x `MAX_DIRECTORY_MESSAGE_BYTES`, as many as the 512 directory streams of 128 connections at 4 streams), up to 64 MiB of memory |
| `SBd`: directory answers in flight, reserved on the loop after the job slot and before the spawn: `MAX_DIRECTORY_MESSAGE_BYTES` (64 KiB) for a record fetch, `MAX_FETCH_BUNDLE_RESPONSE_BYTES` for a bundle fetch, `MAX_SMALL_RESPONSE_BYTES` for the publishes; held until the write ends, one share of an eighth per source prefix (never under one 64 KiB answer), one shared bucket for callers without a prefix | 32 MiB (`--directory-response-budget-mib`, 1 to 1024) |
| transport windows: yamux 0.14.1 credits `DEFAULT_CREDIT` (256 KiB, `W`) to every inbound stream it accepts before libp2p has negotiated a protocol on it, so the streams that are negotiating, queued or of another protocol count. The node sets `V = 2 x --max-streams-per-connection + 4` as the yamux stream limit (`set_max_num_streams`, `node/swarm.rs`, `transport_stream_limit`): the two request-response protocols at their cap and the four streams of `identify` (its request and its push, in each direction; the node opens no request stream and serves no `ping`). A peer that opens stream `V + 1` makes yamux terminate the connection. The library also stops negotiating more than `V` inbound streams at once (`with_max_negotiating_inbound_streams(V)`, whose default of 128 is under `V` at the largest cap of 99). `ping` is not served: its inbound stream would live for the whole connection and keep its credit when the peer withholds window. The vendored yamux (`vendor/yamux`, `PIGEON-PATCH.md`) coalesces the bodies of small frames and sets the connection window to `V x W`, so a stream holds at most `H = 3W + 14 880 B` (801 312 B, `f = H / W` about 3.06) whatever the frame size; without it 1-byte frames held about 64 `W` per stream. Held only while the node's write on that stream is blocked, because the peer lets its send credit run out and does not read: three hold classes, below the table | **Computed** at the defaults (`V` = 12, 128 connections, 16 per source prefix): `V x H` per connection: 12 x 801 312 B = 9 615 744 B = 9.17 MiB (3 MiB at `f = 1`); 202 x 801 312 B = 154 MiB at the largest cap. 128 connections at the default: 128 x 12 x 801 312 B = **1 230 815 232 B = 1.15 GiB** (384 MiB at `f = 1`); 16 connections of one source prefix 147 MiB (48 MiB at `f = 1`). The ceiling grows linearly with `--max-streams-per-connection` and `--max-incoming-connections`; at the former defaults (36 streams, 512 connections) it was 13.8 GiB |
| QUIC (off by default): `max_concurrent_stream_limit = V`, `max_stream_data = W`, `max_connection_data = V x W` (`quic_config`; `libp2p-quic` 0.14.0 `config.rs` maps them to `stream_receive_window` and `receive_window`, disables uni streams, `max_concurrent_uni_streams(0)`, and datagrams, `datagram_receive_buffer_size(None)`). Per stream the bound is derived from `quinn-proto` 0.11.19 `connection/assembler.rs`, see "QUIC bound" below: `H_q <= 2.5 W + chunk metadata` = 917 632 B (computed) | buffered bytes `V x W` per connection (flow control): 3 MiB at the default; memory `V x H_q` per connection: 12 x 917 632 B = 11 011 584 B = 10.5 MiB at the default (9.17 MiB with `H` for yamux); 128 connections: 1 409 482 752 B = **1.31 GiB** (computed) |

`2 x RB + SB` is 384 MiB and `2 x RBd + SBd` is 96 MiB: that is what the four ledgers bound (480 MiB together).

**The terms above fit a 2 GiB host with QUIC off (security-lead pick 2026-11-22, card PS-1525; computed).** The defaults are sized so
that the sum of the terms above stays under 2 GiB: the four ledgers 480 MiB, the decode and encode copies 16 MiB (64 workers), the inline
refusals 28 KiB, and the transport windows 1 230 815 232 B = 1 173.8 MiB (128 x 12 x 801 312 B). The sum is 1 669.8 MiB = **1.63 GiB**;
with the 64 MiB baseline that the measurement tests add for the runtime, the database and the code it is 1 733.8 MiB = **1.69 GiB**,
under 2 048 MiB. With a QUIC listener on (off by default) the window term is 1.31 GiB (1 344 MiB) and the sum is 1 840 MiB = 1.80 GiB
(1.86 GiB with the baseline), still under 2 GiB; the connection limit counts TCP and QUIC connections together, so the two window terms
do not add. Not in the sum: the memory of the system itself, the 128 connections in their handshake, the connections the node dials to
its `--peer` nodes (9.17 MiB of windows each, outside the incoming limit) and the node's bounded tables (read challenges, kept request
buckets, caches), which no test measures at their full fill. A 2 GiB host with QUIC off leaves about 314 MiB for them: that is the host the
defaults are sized for (not measured; PS-1088 measures it). With QUIC on a 2 GiB host leaves about 144 MiB, too little. A host with less
memory, or with QUIC on at 2 GiB, lowers `--max-incoming-connections` and `--max-streams-per-connection` (the guide gives a line for the
memory a host needs). The test
`the_transport_window_term_at_the_defaults_is_1_230_815_232_bytes` (`crates/node/src/config/connection_defaults_tests.rs`) binds the
window figure to the defaults. A directory request or answer that does not fit
is dropped unanswered at the first byte (never answered `INTERNAL`: the directory answers `INTERNAL` only for a fault of the
node, never for a request), counted in the 60 s summary line of the
protocol (`over_budget`), and the SDK reports a typed transport error and never retries on its own. Before the budgets the
mailbox protocol could pin 512 connections x 16 streams x (1 MiB + 66 KiB), about 8.6 GiB, and the directory protocol
512 x 16 x (64 KiB + 64 KiB) = 1 GiB (the former defaults, before 2026-11-22).

**The transport term is the largest term, and it is a stated residual.** The budgets bound what the
two protocols hold; the receive windows of streams whose node-side write is blocked are held beside them. With the stream limit and
the vendored yamux the term is `connections x V x H`, derived from the source above: 1.15 GiB at 128 connections and `V` = 12 at the
defaults, 384 MiB if every stream held only its credit (computed; it was 13.8 GiB and 4.5 GiB at the former defaults of 512 connections
and 16 streams, which fitted no real host: about 5 source prefixes held 2 GiB). The defaults keep the terms above under
2 GiB with QUIC off (above); the term is still linear in both limits, so an owner of a host under 2 GiB lowers `--max-incoming-connections` and
`--max-streams-per-connection`. The threat model, section 2.9, "Transport receive windows", carries the residual with its numbers;
the closer is the distributed DoS run of M5 (PS-1088).

*The three hold classes.* A stream's bytes stay in the receive window while the node does not read it. The node stops reading a
stream whose write is blocked: the peer floods `ls` or `na` during the negotiation, or sends on after the node answered, so that
the node's send credit on the stream is zero, and does not read the answer. Three writes can block, each with its own limit:

| Class | Write that blocks | Limit and source | Streams per connection |
|---|---|---|---|
| (a) negotiation | the `multistream-select` listener's reply (`ls`, `na`, the protocol echo) | 10 s, the negotiation timeout (`SubstreamProtocol::new`, `libp2p-swarm` 0.48.0 `handler.rs`) | up to `V` (12) |
| (b) inbound `identify` reply | `send_identify` of an inbound `identify` stream | 60 s, `STREAM_TIMEOUT` in `libp2p-identify` 0.48.0 `handler.rs` | at most 10, `MAX_CONCURRENT_STREAMS_PER_CONNECTION` (the library drops the 11th) |
| (c) a request answered before it ends | the answer of a request stream whose request the codec did not read to its end: a directory request whose first byte starts no request (`Unreadable`, answered `INVALID` by a `Publish` job), a mailbox request over `RB` (`INTERNAL`) | the request timeout, 30 s by default (`--request-timeout-secs`, validated 1 to 120 at start: the hold is the value set, at most 120 s) | up to `V - 10` (2) at the default |

The ceiling `V x H` does not change: every stream of every connection can be held at once. What changes is the price, because
a held stream is replaced as soon as it ends and the classes hold from 10 s to the request timeout. Figures, all **computed** from
the table and from `H` (an upper bound of what a stream holds), counting the attacker's cost as the credit `W` = 262 144 B it
must send for each stream it holds, not the wire bytes of the frame headers:

- Ceiling: 128 x 12 x 801 312 B = 1 230 815 232 B = 1.15 GiB (it was 512 x 36 x 801 312 B = 14 769 782 784 B = 13.8 GiB at the former defaults).
- Bytes held per byte per second sent, for a stream held `T` seconds and replaced: `T x f` with `f` = 3.06: 60 x 3.06 = 183.6,
  **about 184** for class (b) (10 s gave 30.6, the figure before this row; class (a) alone is that 31); class (c) at 30 s,
  91.8, about 92.
- The rate that holds the ceiling, per connection 10 streams of class (b) and 2 of class (c) at the defaults:
  `10 x W / 60 s + 2 x W / 30 s` = 43 691 + 17 476 = 61 167 B/s; at 128 connections 7 829 367 B/s, **about 7.8 MB/s
  (63 Mbit/s)**. Averaged over that mix, the ceiling is 1 230 815 232 / 7 829 367 = 157.2 bytes held per byte per second sent.
  With class (a) alone, replaced every 10 s, the ceiling needs 128 x 12 x `W` / 10 s = 40.3 MB/s (322 Mbit/s), so (b) and (c)
  are the cheap classes. A longer `--request-timeout-secs` (at most 120) lowers the rate for class (c) in proportion.
- What one 1 Gbit/s host (125 MB/s) reaches: the whole ceiling, 1.15 GiB, because the rate that holds it is 7.8 MB/s. That ceiling is
  inside the 1.69 GiB sum above; the figure no longer scales with the bandwidth of the
  attacker (at the former defaults the same host reached about 12 GiB of 13.8 GiB, and a node without that memory was killed with no
  data exposed, stored or acknowledged).

Per peer a client reaches `4 connections x 4 streams x 262 312 B` = 4 196 992 B, about 4 MiB of `RB`; per
source prefix `16 connections x 4 streams x 262 312 B = 16 787 968 B`, which is less than `RB` (134 217 728 B); seven prefixes reach
117 515 776 B, which is less, and eight reach 134 303 744 B, which is not (computed; it was two prefixes at 16 streams, 32
connections). Eight prefixes are 128 connections, all the established slots, and the established slots take 8 IPv4 addresses (the
signed handshake-pool figure, spec §4.5, "Residual, half-open and established connections"), so holding `RB` is no cheaper than the
refusal that row accepts. The per-prefix share of the response budget (an eighth of `SB`) applies to `SB` only: the read codec
has no peer and no address, so `RB` has no per-prefix share, and `RBd` has none either. Eight source prefixes at the stream cap
therefore fill `RB`: the stated residual of the threat model, section 2.9, "Stream count", whose numbers (connections, peer
ids, streams, duration) are there. The same holds for `RBd`, next.

*QUIC bound (off by default).* QUIC holds a stream's bytes in the `quinn-proto` 0.11.19 assembler (`connection/assembler.rs`),
not in yamux chunks. Its rules, read from the source: the unread bytes of a stream are at most its receive window, `W`
(`stream_receive_window`); after each inserted frame the assembler defragments when `over_allocation > max(32 768, buffered x 3
/ 2)` or when it holds more than `COMPACT_THRESHOLD` = 2 048 chunks (`2 x MAX_CHUNKS`, `MAX_CHUNKS` = 1 024) and rejects the
frame if the count is still over `MAX_CHUNKS` after that. So memory behind a stream is at most the buffered bytes plus the
over-allocation: `W + 1.5 W` = 2.5 W = 655 360 B at `W` = 256 KiB (the 32 KiB floor is under 1.5 W), plus the chunk metadata: at
most 2 049 `Buffer` entries of 56 B (`u64`, `Bytes`, `usize`, `bool`, padded; computed from the field layout) in a vector of at
most twice that capacity, 229 488 B, and 16 B of allocator header for each of 2 049 allocations, 32 784 B. Total `H_q <= 917 632 B`
(computed), about 3.5 `W`, against `H` = 801 312 B of yamux (3.06 `W`): the same order, 1.15 times `H`. Per connection the buffered
bytes are at most `V x W` (`receive_window = max_connection_data`), the memory at most `V x H_q`; at 128 connections 128 x 12 x
917 632 B = 1 409 482 752 B = 1.31 GiB (computed), against 1.15 GiB for TCP. The hold classes above apply to QUIC streams as to TCP ones: a blocked write belongs to the stream, not to the transport. QUIC stays off by default until the M5 distributed DoS run (spec row "QUIC stays off by default until the M5
distributed DoS run", PS-190, PS-1088): this bound is derived, the run measures it.

**Residual, read budget held by eight source prefixes: the directory ledger.** `RBd` has no per-prefix share either (the codec has
no peer and no address). One source prefix reaches 16 connections x 4 streams x 65 536 B
(`MAX_DIRECTORY_MESSAGE_BYTES`) = 4 194 304 B = 4 MiB, an eighth of `RBd`; eight prefixes reach 8 x 16 x 4 x 65 536 B = 33 554 432 B
= 32 MiB = `RBd` exactly (computed; 128 connections, all the established slots, 512 streams; at the former defaults two prefixes
did, with 32 connections). Eight IPv4 addresses are the signed handshake-pool figure, so the read budget is held at no lower price than the
refusal of every new connection. Exploit: eight prefixes open 512 directory streams, send the
first byte of a request that names the largest cap and stop; every stream holds a full reserve until the request timeout ends it
(30 s by default, at most 120 s) and is opened again, so while the attacker keeps the eight prefixes at the cap every other directory request on
that node, a fetch of a record or a bundle included, is dropped unanswered after its first byte (`over_budget` in the 60 s
summary). The effect is availability only: no request is stored in part, the memory stays inside the bound, and the SDK returns
a typed transport error to its caller and never sends the request again on its own. The cost of the attacker is eight prefixes and
128 connections. The closer is the distributed DoS run of M5 (PS-1088), which measures it; a per-prefix share of `RBd` would
narrow it and is decided with that run. The test that pins the drop is
`a_directory_request_over_the_read_budget_is_dropped_at_the_first_byte` (`crates/net/src/directory/tests/read_budget.rs`).

*Behaviour of a refused `Put` above the stream window.* The node refuses at the first byte, answers `INTERNAL` and drops the
stream without reading the body. A client that is still within its 256 KiB of credit sees the refusal at once. A client whose
`Put` is larger than the window, with the credit already spent, gets no reset from yamux 0.14 for a stream the node dropped after
the end of its answer, so it learns the refusal when its own request timeout ends the stream; the request is never stored and
the budget is already whole. This is part of the effect of the Q4 residual, not a second residual: it happens only while `RB` is
full, when every request fails anyway, and a reset would drop the typed answer or tie the codec to the yamux window.
`crates/node/tests/integration/memory_budget.rs` pins both cases
(`a_full_size_put_over_the_budget_is_never_stored_and_ends_at_the_clients_timeout`).

*Measured.* Four ignored tests, run on demand in release with
`./dev cargo nextest run --locked --release -p pigeon-node --test integration --run-ignored only --success-output immediate --test-threads 1 -E 'test(/^memory_rss::[a-z_]+::rss_/)'`
(one at a time, so that the node processes do not share the machine); each reads the peak `VmHWM` of the
node process from `/proc/<pid>/status` and fails with a clear message where that file has no such line. The figures below are
all from one run of the final tree of PS-1215, on 2026-11-15, on a Ryzen 7 7800X3D with 32 GB, Linux, Docker; log
`scratch/prod-ps1215-rss-release-3.log` (4 run, 4 passed, 120.2 s).

*Since 2026-11-22 (card PS-1525) the Put, `Get` and directory tests start the node with 512 connections and 16 streams per protocol by
flag (the former defaults, `stress_flags` in `crates/node/tests/integration/memory_rss/mod.rs`): at the new defaults (128 connections, 4
streams) the streams are about as many as the budgets admit, so the budgets would not be what those tests exercise. The transport test
starts it at the same stream cap, so its `V - 4` is 32 streams. The figures below are those of the run of 2026-11-15, in the same
configuration; the release rerun on the final tree of PS-1525 is cited on that card.*

- Put side, `rss_stays_under_the_stated_bound_at_512_connections`: 512 connections, each with 16 stalled full-size `Put` streams
  (the stream cap), and a second group that sends bytes past the cap and closes. It asserts against the terms this pattern
  exercises, `2 x RB` + inline refusals + decode copies + a 64 MiB baseline, about 336 MiB, plus a wave term for the yamux windows
  of the refused streams in flight (the node drops a refused stream after its first byte, so the windows of the 8 064 streams
  are not held together, but one wave of 64 connections x 16 streams x 256 KiB is: 256 MiB), about 592 MiB in all. Not in it:
  `SB` (no answer is built) and the directory term (no directory stream is opened). The same pattern with no read budget would
  hold 512 x 16 x 262 143 B, about **2 GiB**, which is the figure the bound sits below, so a node without the budget fails the
  test. Peak `VmHWM`: **221 MiB** (232 153 088 B, from 14 508 032 B at start) against the
  592 MiB bound (621 226 496 B), and against about 2 049 MiB with no budget (42.4 s).
- `Get` side, `rss_per_reserved_answer_byte_with_stalled_readers`: seven clients on one address, each with 16 signed `Get`
  streams for a mailbox of 1 MiB of blobs that never read their answer (the node's write stalls on the transport window), at
  `--request-burst 32` (16 challenges and 16 `Get`s on one connection are 32 requests, over the default burst of 20) and
  `--mailbox-response-budget-mib 1024` so that the share of one source prefix (128 MiB) holds the 112 answers: 112 x 1 MiB + 4 KiB
  of reserve. It asserts that the growth of the peak is at least half and under 3/2 of the reserve (a factor of 2 would mean the answer is
  held twice) and prints the percentage, the
  RSS-per-reserved-byte factor of `SB` at one prefix share. Factor: peak 150 810 624 B from 16 506 880 B, a growth of **128 MiB**
  for a 112 MiB reserve (112 answers of 1 052 672 B), **113 %** of the reserve (1.139), under the 3/2 the test asserts (30.7 s).
- Directory side, `rss_of_stalled_directory_streams_stays_under_the_directory_budgets`: the Put-side pattern on
  `/pigeon/directory/0` with the request of the largest cap (`MAX_DIRECTORY_MESSAGE_BYTES`): 512 connections of 16 stalled streams
  that stop one byte short of the cap, and eight connections that send past it. Asserted against `2 x RBd` + inline refusals + decode
  copies + the wave term + the 64 MiB baseline, which sits below what the pattern holds with no budget (512 x 16 x 65 535 B,
  512 MiB). Peak `VmHWM`: **84 MiB** (88 592 384 B, from 14 630 912 B at start) against the 388 MiB bound (407 306 240 B), and
  against 511 MiB of requests with no budget (40.0 s).
- Transport term, `rss_of_one_byte_frames_at_the_stream_limit_stays_under_the_transport_term`: one connection of `V - 4` = 32
  streams (the other four are the streams of `identify`) that negotiate and write one-byte frames, each until its credit is spent, to a node whose `ls`
  answers they never read, so the node stops reading and the frames wait in the receive windows. It prints `f`, the growth of
  the peak per byte of credit, and asserts growth under `32 x H` + a 16 MiB margin, and that the clients wrote at least the credit
  of every stream (the windows were full). Figures: peak 25 071 616 B from 14 594 048 B, a growth of **9 MiB** for 32 streams that sent
  8 MiB (the shortest 262 144 B), every credit spent after 5.30 s, against a credit of 8 MiB: **f = 1.25**, under the bound of
  the pattern, 40 MiB (`32 x H` + 16 MiB) (7.0 s).

**Register, contact `Put` and `Get` under load (rows, not gates).** `crates/node/tests/integration/write_cost.rs` (the ignored tests
`the_cost_of_a_register_is_reported_...`, `the_cost_of_a_contact_put_and_get_is_reported_...` and
`the_cost_of_a_reserve_intro_refusal_is_reported_...`, run on demand with `--ignored --nocapture`) times them; no test asserts a time. Machine:
the build container of `./dev` (Linux `aarch64`, the Docker VM at 5 CPUs, overlay file system, `SQLite` rollback journal, `synchronous=FULL`),
release build, a macOS host that is not otherwise idle; the VM had 6 CPUs for the table above, so the figures of the two tables are not
comparable. Medians of 300 runs for the `Register` rows, of 100 for the contact rows and of 1 000 for `t_cust`; three runs each.
The conservative `t_c` of spec §4.5.13 (1.77 ms) is the accepted-`Register` commit time measured when every `Register` held the store
mutex across its signature check (1.774, 1.769, 1.777 and 2.352 ms in four runs).

| Row | Three runs |
|---|---|
| Accepted `Register`, new mailbox, `SQLite` | 1.012, 0.959, 0.937 ms |
| Accepted `Register`, higher version (replace), `SQLite` | 0.996, 0.937, 0.898 ms |
| Accepted `Register`, in-memory registry (no commit) | 28.0, 24.7, 25.3 us |
| Bad signature, `SQLite` | 33.3, 29.9, 29.9 us |
| Refused for the version floor (the held version with other bytes), `SQLite` | 85.6, 78.1, 77.9 us |
| Accepted contact `Put` commit, 4 KiB blob | 970.5, 939.7, 928.3 us |
| Accepted contact `Put` commit, 256 KiB blob | 1.391, 1.317, 1.237 ms |
| `Put` 4 KiB, store idle / while 16 `Register` slots commit accepted replaces | 977.7 us / 17.12 ms; 938.1 us / 17.01 ms; 977.9 us / 17.24 ms |
| `Get` (store read), store idle / while 16 `Register` slots commit accepted replaces | 232.5 us / 16.87 ms; 217.3 us / 16.13 ms; 222.1 us / 16.28 ms |
| Replaces committed while measuring (the saturation) | 3 232, 3 230, 3 101 |
| `ReserveIntro` refused for a device the node does not serve (`t_cust`) | 33.2, 30.2, 29.5 us |

A bad signature costs the signature check alone, outside the mutex, and a refusal that must read the floor adds one plain read under it.
An accepted `Register` is the signature check outside the mutex (about 25 us, the in-memory row) plus `t_w(138)` under it, the commit of about
0.9 ms that is bound by the fsync (the contact `Put` commit has the same cost, 0.93 to 0.97 ms at 4 KiB). **Contention is a count, not a
wait bound:** every store operation takes the one store mutex, so at most `--max-mailbox-register-jobs` (16 by default) `Register` commits
and up to `--max-mailbox-write-jobs` (32 by default) contact `Put` commits, which take the same mutex and an immediate transaction, queue on
one acquisition, and a `Put` or a `Get` that arrives while every `Register` slot is committing waits for the commits ahead of it: 17 ms against
1 ms idle for a `Put`, and 16 to 17 ms against 0.2 ms for a `Get`, which is about 16 commits (measured with the `Register` class alone
saturated; with the write class saturated by contact `Put` commits the count rises by up to 32 more, still a count and not a wait bound). Of those write commits, the accepted confirms hold at
most the confirm share of spec §4.5.3: only a holder of a mailbox's `MK` can send one that commits and nothing like the byte
cap bounds them, so the rest of the write slots stay for `Put`; a forged or replayed confirm forces no commit. A forged confirm
holds the store mutex for one registry read before its verify. A replay holds it for the `2n + 1` primary-key reads of the table
above in every shape, after a prune or an eviction too, and reads no count over the mailbox's set (the eviction watermark, 2.8,
tells an evicted confirm from a new one). A node that holds one accepted confirm can replay it without the `MK`, so the mutex
time of those reads, not a commit, is what it can force. The confirm rows of the table above are not measured yet; the gate is
the equal operation count of `constant_work.rs`. This is
the price of the saturation by accepted work and the reason the number of `Register` slots is a flag and not a constant; a forged record does not
add to it (it holds no lock, and a read of a refusal holds it for one plain read). The saturation test (`measure_contact_costs_under_register_saturation`)
takes a fresh mailbox after 15 commits (one insert and 14 replaces), so one mailbox never meets its bound: about 1 commit in 15 of the saturation
is an insert.

**The registered-mailbox count and the refusal for the quota** (measured once by an ignored test of `write_cost.rs`, since removed
(PS-1233); the figures are kept; release build, on the machine above, medians of 50 runs, the
registrations filled once per size; the refusal itself stays covered by `a_quota_refusal_on_a_filled_registry_answers_quota_exceeded`). The whole `Register` refused for the quota, with the signature check, the quota test from the kept count
and no scan, is 91.3 us at `N` = 1 024 registered mailboxes and 84.3 us at `N` = 65 536, the same at both sizes within the noise of one run.
A `COUNT(*)` scan would grow with `N` (4.75 us at `N` = 1 024 and 2.405 ms at `N` = 65 536, about 500 times for 64 times the rows) and would be paid
under the store mutex by every quota refusal; that is why the count is kept.

*Option taken for the byte sum.* A sum of the stored lengths of one mailbox is not served by an index (`blobs_by_mailbox`
holds `(mailbox_id, seq)` and `blobs_by_mailbox_digest` holds `(mailbox_id, digest)`; neither holds `len`), while the blob
count is read from the index alone. Measured in release on the `./dev` container with 10 000 blobs of 262 144 bytes in one
mailbox (measured once by an ignored test of the same file as above, since removed (PS-1233); the figures are kept; median of
50): `SELECT COUNT(*) ... WHERE mailbox_id` 105 us, `SELECT SUM(len) ... WHERE mailbox_id` 4.34 ms (the first run
24.1 ms), 41 times the count, past the limit of twice the count that the security lead set. So the node does not run
the sum on a `Put`: it keeps the bytes of each mailbox in memory beside `total_bytes`, read and changed only under the
same mutex that `put` holds across its `Immediate` transaction and only after the transaction committed (a write that
failed or rolled back counts nothing), rebuilt when the store opens by one grouped query over the stored lengths (so a
restart keeps the cap), and holding at most the mailboxes that hold blobs, which are registered ones. No schema change.
`t_q` of a contact `Put` is therefore the count query and two in-memory lookups.

## 3. What each actor learns, before and after

"Before" is the baseline that this decision rejects (1.2): mailbox key = device authentication key, no write check.
"After" is this ADR, in v1, with the clear envelope header that sealed sender (PS-1081, M4) removes.

| Actor | Before | After |
|---|---|---|
| **Gateway node** (serves the client's connections) | IP, mailboxes requested, times, padded sizes; for a mailbox whose registration it holds: the device and the account behind it (the key is in the public `DeviceList`), and that device's reads across connections and IP changes; for every blob the sender's account and device (clear header) | IP, mailbox ids, times, padded sizes; for a mailbox it holds: two random public keys that appear in no record, so **not** the device or the account. Reads of one mailbox are linked to each other (it is the same mailbox), not to a device. It can still link a mailbox to an account by the **IP and timing** of class N traffic from the same address (not protected in v1, spec §4.8), and by the clear sender header of the blobs the device writes (class N). Two connections never carry U and N together (2.13) |
| **Swarm node** (holds replicas) | That a mailbox exists, its padded volume, the sender of every blob (clear header); the recipient device and account once it holds the key | That a mailbox exists, its volume, its two random public keys, the sender of every blob (clear header, v1); **not** the recipient device or account. It verifies writes and reads with the keys of the replicated record |
| **Custodian node** (holds the pool and the intro queue) | The bundle fetches: who (IP) is about to contact which device (spec §4.9.11) | The same, plus the intro writes to that device (size, time, requester IP; v1 also the sender from the clear header) and the device's intro reads. The intro queue is account-linked by design and adds no link to any contact mailbox |
| **Network observer** | IPs, timing, padded sizes | The same; the write proof is inside the encrypted transport and of fixed size. A client may show two connections to one node instead of one |
| **Contact** (an accepted correspondent's device, holds a grant) | Writes to the mailbox id; nothing stops anyone else from writing there too | Holds the write key of each mailbox of the owner's devices in that network and the mailbox id, so it knows which mailbox is whose (inherent: it writes there). It can leak the key (spam until the owner rotates) and can tell a node which mailbox is the owner's (collusion; out of the node's reach "by itself"). Without a valid grant it falls back to the intro path and is answered with a grant (2.7) |
| **Stranger** (knows the `AccountId`) | If it learns a mailbox id (from a contact card, from a node), writes without limit up to the quota | Cannot write to any contact mailbox. Reaches each device only through the intro queue at a custodian, one blob per single-use ticket, within the intro limits (Q1, Q7) and the intro budget (Q6) |
| **Blocked contact** | Keeps writing to the mailbox for ever; the client drops its messages | `DENIED` at every node that holds the rotated registration; only the intro path is left, rate-limited, and the client drops what arrives there. From many source prefixes it can use up the target's intro budget (section 4), not the contact mailboxes' space |
| **Revoked device** (own or a correspondent's) | Holds the device key that registers and reads; the node could refuse its reads once it holds the revoking list (never specified, threat model §2.6) | Reads only its own mailboxes (blobs encrypted to itself by contacts that had not learned the revocation); its intro reads are refused and its queue purged once the node holds the revoking list; it gets no new grant (2.6). **Own device:** every remaining device of the account rotates its write key after a random delay or at its next open, so the write keys the revoked device holds for those mailboxes stop working at each node that holds version + 1; the clear sender header of the grant-only messages still links the new registration to the account by timing until the sealed sender of M4 (accepted, Q14). **Both kinds:** the write keys it holds for contacts' mailboxes stay valid until each contact rotates |

### 3.1 Stable-key linkage across mailboxes and IP changes (supersedes the ADR 0018 §4.1 note)

| Two events … | Before | After |
|---|---|---|
| Reads of one mailbox, before and after the client's IP changed | Linked, and tied to the device and account | Linked to each other (same mailbox id), tied to no device or account |
| Reads of two mailboxes of one device (two networks) | Linked by the shared device key at a node that serves both | Not linked by any key (separate `MK` per network); a node in both networks still sees the IP (spec §9 accepts that whoever shares two networks correlates them) |
| A mailbox and the account, at a node that holds the registration and the `DeviceList` | Linked by the key | **Not linked by any key or record.** Linked only by IP and timing of class N traffic from the same address, or by a request on the same connection (forbidden for an honest client, 2.13) |
| A mailbox and the device's intro queue | Linked by the device key | Not linked by any key; IP and timing as above |
| Two connections to one node of one run | IP and timing (ADR 0018 option A) | Unchanged |
| The `DeviceList` that revokes an own device, and the registration of version + 1 that follows it | Not applicable | Not linked by any key, record or connection (the list is class N, the registration class U, 2.13); linked only by timing, which the random delay or the next app open of 2.6 spreads. The grant-only messages of the same rotation are class N `Put`s with the clear sender header and leave with the registration, so a node that holds the registration and sees them pairs the mailbox with the account and device by timing, delay or not (2.6; accepted until the sealed sender of M4, Q14) |

## 4. Consequences

Positive:
- Both user decisions hold: the mailbox key is in no record and is not the device key, and every stored blob passed a
  cryptographic permission check, or a single-use ticket from a rate-limited issuer, before it was stored.
- Squatting a mailbox id is impossible by construction, without coordination between nodes.
- Stranger traffic cannot write into contact mailboxes, and its storage is a separate budget: a flood of intro writes
  cannot make a contact's `Put` fail for lack of space.
- **Sealed sender needs no redo of this design (PS-1081, M4).** The write proof and the intro ticket name no sender, so sealed sender
  removes the clear envelope header and nothing here changes. Per-contact mailboxes or periodic mailbox rotation, if a
  later phase wants them, are new grants of the same kind (a new mailbox id and write key), not a new protocol.
  Own-device sync only copies received grants, which are already account-wide secrets that the linking provisioning
  carries in v1 (2.5); it adds a carrier, not a protocol. A device that joins an account costs its correspondents
  nothing.
- The node's work for an unauthorised write drops from storing up to 256 KiB to a hash and a signature check.

Negative / accepted. A residual stays here only while its bound holds: a bound that is stated in numbers names the test
that pins it (user decision 2026-10-30, backlog audit Q2); a design cost with no resource bound (what a node learns, what
the client drops) names the decision that accepted it; a bound that the code does not build yet is marked as a
requirement on its card. A queue filled by one prefix and a limiter that starts again at zero after a restart are
closed in code (2.7, per (prefix, queue) sub-cap and unknown-source share); only what is left of them is stated below.
- **IP and timing still link** a mailbox to its owner's account at a node that also sees the owner's class N traffic
  from the same address; v1 does not hide the IP (spec §4.8). The two-connection rule removes the certain link on one
  connection, and separate nodes per class (Q3) remove it at one node when two nodes are reachable; nodes that compare
  notes, or a network with one reachable node, still link by IP and timing. **Closer: PS-1089 (slice M4, Gate PS-057):**
  mailbox reads and class N writes go through a relay hop, so the serving node sees the relay address and not the reader's
  (SL-RULE-SLOTS Q1-E, user delegated 2026-11-08); a relay and a node that collude are a global observer, out of scope
  by spec §4.8. **Pins** (the two-connection rule this bound rests on):
  `registering_and_reading_use_class_u_and_the_intro_queue_class_n_never_the_same_connection` (`crates/sdk/tests/it/messenger.rs`),
  `two_connections_to_one_node_have_two_client_peer_ids_and_the_same_node_peer_id` (`crates/sdk/tests/node_wire.rs`). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **The clear sender header** (v1) lets a node that holds several mailboxes guess owners by who writes where and
  when (traffic analysis); sealed sender removes it. **Closer: PS-1081 (slice M4, Gate PS-057)**, placed before the v1
  release gate (SL-RULE-SLOTS Q3, user delegated 2026-11-08); Q14 (7) and the clear-header link of 2.6 end with it.
  **Bound:** the header names the sender's identity key and device id and nothing of the content. **Pins:**
  `the_header_is_67_bytes_at_fixed_offsets` and `an_envelope_survives_encoding` (`crates/core/src/envelope/tests.rs`). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **Blocking is not enforced on the intro path** by the node; the client drops. A blocked sender can also make a new
  identity. The intro limits bound both: a burst of 5 tickets per requester prefix and target, and 200 an hour per
  target over all requesters. **Pins:** `a_requester_gets_a_burst_of_five_for_one_target_and_no_sixth` and
  `a_target_takes_200_tickets_an_hour_over_all_requesters` (`crates/node/src/intro/limiter_tests.rs`). **Closer:** card
  PS-504 (slice M2.7: blocking a contact, its rotation and the client drop), before Gate M2 (PS-038), which depends on
  it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **Intro denial of service: the target's ticket limit.** An attacker with many source prefixes can use up a target
  device's per-target intro limit, so that real strangers, and contacts that lost their grant, cannot reach that device
  through that node for up to an hour. Cost: a burst of 5 per prefix and target, so 40 prefixes drain the 200 per hour in
  one go, and 20 prefixes keep it drained at 10 per hour each. Pinned by
  `a_requester_gets_a_burst_of_five_for_one_target_and_no_sixth` and `a_target_takes_200_tickets_an_hour_over_all_requesters`
  (`crates/node/src/intro/limiter_tests.rs`). The same class of residual as the one-time prekey limit (spec §4.9.7). **Closers
  (SL-RULE-SLOTS Q1-A and Q1-D, user delegated 2026-11-08):** PS-1085 (slice M2.1, Gate PS-038) counts a source by its
  `/48`, `/32` and 6to4 group as well as its `/56` in the intro and `Register` limiters, so the attack needs whole
  allocations, not prefixes; the remainder from many allocations is measured by PS-1088 (slice M5, Gate PS-065, the
  distributed DoS run) against the node-guide host rules (per-source rate rules of PS-1088 criterion 3), and a bound worse
  than this row opens a fix card before Gate PS-065.
- **Intro denial of service: filling the intro budget.** An attacker with many source prefixes can fill the node's intro
  storage budget by writing into queues of devices of its own that never read. At the defaults with a 1 GiB quota
  (budget 64 MiB, strangers' slice 60 MiB) one prefix holds at most 1 MiB over all queues and at most 256 KiB of any one
  queue (2.7, Q11 and the sub-cap), so a prefix needs 4 queues of its own to reach its share, and a fill needs **at
  least 60 source prefixes** (the linking reserve is excluded) with 4 tickets each. Keeping it full needs steady writing,
  because each blob stays at most 30 days (2.7, "Expiry"). While the budget is full no stranger reaches any device
  through that node; linking is not affected (its reserve), and the owner can raise the budget. Contacts that hold a
  valid grant are not affected in storage: their `Put`s draw on the mailbox quota, which intro writes never touch; they
  still share the node-wide connection limits with everyone (threat model §2.9). Pinned by
  `a_prefix_over_its_share_through_many_queues_is_refused` and `one_prefix_cannot_fill_an_intro_queue_but_four_prefixes_do`
  (`crates/node/tests/integration/intro_storage.rs`; unit tests `one_prefix_cannot_fill_a_queue` and
  `a_prefix_over_its_share_through_many_queues_is_refused`, `crates/node/src/intro/`),
  `a_blob_is_still_there_just_before_the_30_days_and_gone_just_after` (expiry) and
  `a_full_intro_budget_leaves_a_contact_put_unaffected`. The linking reserve fills after 4 prefixes
  (`the_linking_reserve_fills_after_four_prefixes_and_then_refuses`); the invitation the node already admitted keeps
  its 256 KiB (ADR 0025 R8, `four_prefixes_filling_their_share_cannot_take_the_earmark_of_an_admitted_invitation`).
  **Closers (SL-RULE-SLOTS Q1-A and Q1-D, user delegated 2026-11-08):** PS-1085 (slice M2.1) applies the `/48`, `/32` and
  6to4 grouping to the share per source, so the fill needs whole allocations; the remainder is measured by PS-1088 (slice
  M5, distributed DoS run), as for the ticket limit above.
- **Intro denial of service: a restart gives each prefix 256 KiB more (user decision 2026-10-31, backlog audit Q2
  option F; PS-820).** The prefix of a blob lives in memory only, so a restart cannot say who wrote the blobs it
  restored (2.7, "After a restart"). The bytes become the unknown-source share `U` and every allowance becomes
  `cap - min(U, cap - 256 KiB)`, never below 256 KiB. What a prefix can hold therefore grows by at most 256 KiB per
  restart: **at most `cap + R x 256 KiB` over all queues** (1 MiB + R x 256 KiB at the defaults; pinned for R = 0 to 3
  by `a_prefix_holds_at_most_the_cap_plus_256_kib_after_each_restart` and for R = 0 to 6 by
  `a_prefix_holds_at_most_the_cap_plus_256_kib_per_restart`) and, in one queue, **at most its sub-cap plus `R x 256 KiB`** in bytes and **`(R + 1) x max_blobs / d`** in blobs (see
  "Per queue" below). The count of prefixes for a fill follows from the first bound: with `R` restarts within the 30
  days, at least `ceil(60 MiB / (1 MiB + R x 256 KiB))` prefixes, that is 60, 48, 40 and 30 for R = 0, 1, 2 and 4, and 8
  for a restart a day (R = 30). The same restored bytes lower the allowance of every other prefix to 256 KiB for as
  long as `U` lasts, so a restart also makes the fill harder for a prefix that has written nothing.
  **Per queue (a stated residual: user decision 2026-11-01, backlog audit Q1 option a).** The per-queue half of the scaling does nothing at the defaults: the sub-cap
  is 256 KiB, which is also the floor of every allowance, so `scaled_allowance(256 KiB, U)` is 256 KiB for any `U`
  (the allowance table row of `an_allowance_is_the_cap_minus_the_unknown_bytes_down_to_one_largest_blob`,
  `crates/node/src/intro/unknown_share_tests.rs`, pins that).
  After a restart the table of (prefix, queue) is empty, so each restart gives a prefix a fresh 256 KiB in every queue:
  after `d - 1` restarts (3 at the default) one prefix can hold a whole 1 MiB queue by itself, where without a restart
  it needs 4 prefixes. The blob sub-cap `max_blobs / d` has no `U` term at all, so after `R` restarts a prefix may hold
  `(R + 1) x max_blobs / d` blobs of one queue; at the default `max_blobs` of 10 000 the bytes bind first, but an
  operator who sets a small `max_blobs` sees the queue filled by count after `d - 1` restarts. Stay inside the node-wide
  bound above: the prefix still holds at most `cap + R x 256 KiB` over all queues. **Impact:** the strangers' path to
  that one target device through that node is refused until the target's reader confirms the blobs or 30 days pass; four
  prefixes do the same with no restart. **Precondition:** the restarts come from the operator or from a fault (the guide
  names no restart policy), never from the attacker: a crash that a remote peer could trigger would make `R` attacker
  input, and no such crash is known. **No proportional fix exists:** a floor of zero after a restart would let one
  blob and one restart lock a queue against every stranger for up to 30 days (the same harm, cheaper), and a persisted
  source tag would give a stolen disk the blob-to-source link (spec §4.9.7). **Pinned by**
  `at_the_default_divisor_one_prefix_fills_one_queue_in_three_restarts` (one prefix, one queue, `R` = 0 to 3 at the
  default divisor: the bytes held are `min(1 MiB, (R + 1) x 256 KiB)` and the next byte is refused),
  `after_three_restarts_the_queue_a_prefix_filled_refuses_every_other_prefix_too` and
  `at_the_least_max_blobs_one_prefix_fills_one_queue_by_count_in_three_restarts` (the blob count, `(R + 1) x max_blobs / 4`)
  (`crates/node/src/intro/ledger_restart_tests.rs`), and `at_the_default_divisor_one_prefix_fills_one_queue_over_three_real_restarts`
  (`crates/node/tests/integration/intro_storage.rs`, real restarts of the store).
  **Restatement 2026-11-22 (security-lead pick, card PS-1525; the text above stays as the user decided it):** a kill for memory is a
  crash for the precondition above. At the former defaults (512 connections, 16 streams) a remote peer could cause one on any real host
  (transport term 13.8 GiB, 2.14); at the defaults since 2026-11-22 the terms of 2.14 fit a 2 GiB host with QUIC off (2.14, "The terms
  above fit a 2 GiB host with QUIC off"), so the precondition holds on a host sized that way; a smaller host lowers
  `--max-incoming-connections` (threat model 2.9, "Intro queue flood").
- **A grantee that spams cannot be singled out.** All grantees of a mailbox share one write key, so garbage written by
  one of them with a forged clear header (and, under sealed sender, any garbage) cannot be attributed; a rotation gives
  the new key to every remaining grantee, the spammer included unless the owner identifies it. Bound: the per-mailbox
  blob cap and byte cap, pinned by `a_full_mailbox_tells_its_writer_and_nobody_else_and_deletes_nothing`
  (`crates/node/tests/integration/mailbox_v1_put.rs`). The receiver (PS-169) closes the cap share of the garbage: it
  confirms and so deletes a blob that can never open in the round it classes it, and one that opened only after the caller
  took the outcome, so garbage does not keep its share of the blob and byte cap of the mailbox. Pinned by
  `a_garbage_blob_from_a_grantee_is_confirmed_and_deleted` and `a_first_page_of_64_never_opening_blobs_is_confirmed_and_the_65th_is_read_on_the_next_poll`
  (`crates/sdk/tests/node_wire/receiver/`), `a_garbage_intro_blob_is_confirmed_and_deleted_by_the_device_key_confirm`
  (the intro queue) and `every_receive_refusal_has_the_class_of_the_holder_table`
  (`crates/sdk/src/messenger/receiver/tests/refusal.rs`). That no one
  can attribute the garbage is a consequence of the design: the alternative, one write key per grantee, would give
  nodes a stable pseudonym per sender (section 5). **Closer:** card PS-504 (slice M2.7: blocking a contact rotates the
  write key and re-grants the rest, so an identified spammer loses the key), before Gate M2 (PS-038), which depends on
  it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **No automatic resend in M1 (residual, closer PS-924, milestone M3).** The receiver treats a refusal that a peer can
  cause and that cannot be told apart from a lost or forged message (the ambiguous variants of the table, for example a
  ratchet message that does not decrypt) as PERMANENT: it confirms and deletes the blob. The same holds for the F2 bound:
  the receiver confirms a blob only after the caller has the text, but the ratchet state is committed when the blob
  opens, so a crash between that commit and the caller showing the text loses the message: the blob is still on the node,
  and the next read of it is a replay of a committed state, which is PERMANENT and is confirmed and deleted. M1 has no
  automatic resend, so the sender recovers by a manual resend. PS-924 (M3) adds the durable outbox and the resend and
  closes the residual. Pinned by `every_receive_refusal_has_the_class_of_the_holder_table`
  (`crates/sdk/src/messenger/receiver/tests/refusal.rs`) and
  `a_delivered_blob_read_again_after_a_restart_is_confirmed_and_shows_nothing`
  (`crates/sdk/src/messenger/receiver/tests/restart.rs`).
- **Rotation race.** A blob signed by a write key that a replica already knows as superseded is refused there and is
  kept only by the nodes that took it before the rotation; the sender's encrypted acknowledgements detect a loss.
  A rotation past `MAILBOX_COMMIT_BURST` (16) accepted commits of one mailbox within its refill time (16 min, one
  commit a minute) waits one refill (60 s) plus the owner's retry: the node answers `QUOTA_EXCEEDED` (2.3), the owner
  waits and retries later with its newest version (the 60 s retry, doubling up to 16 min, of PS-1263, which PS-504 reuses;
  it never gives up while that node may still accept the old write key and never rotates again), and the versions in
  between coalesce into that one commit (PS-1105). Replays of older signed versions cannot lengthen the wait: the mark of the
  bucket refuses them without a charge (2.3), so the newest version meets the next token. **Bound in M1:** a mailbox
  lives on one node (no replication is built), and that node refuses a `Put` under a superseded write key and stores the
  new one; a rotation waits at most one refill plus the owner's retry, which doubles up to 16 min. **Pins:**
  `a_write_key_replaced_by_a_rotation_is_denied_and_the_new_one_is_stored` (`crates/node/src/mailbox_v1/tests/write.rs`),
  `a_commit_rate_refusal_answers_quota_exceeded` (`crates/node/src/registration/tests.rs`),
  `a_refusal_below_the_mark_charges_nothing_and_a_version_at_the_mark_commits`
  (`crates/node/src/registration/rate/mailbox_commits/tests.rs`), `the_wait_after_a_quota_exceeded_doubles_to_the_cap_of_16_minutes`
  (`crates/sdk/src/registration/rotation_retry/tests/schedule.rs`). **Closer:** card PS-936 (slice M2.5: replica
  semantics only from swarm members, the replicated case), before Gate M2 (PS-038), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **A revoked own device (user decision 2026-10-30, 2.6).** It still reads its own mailboxes, whose ciphertexts were
  encrypted to it before contacts learned the revocation; it keeps the write grants the account received from contacts
  until each contact rotates (storage spam up to the per-mailbox blob and byte cap; the session layer of contacts that learned the
  revocation refuses what it writes); a remaining device that stays closed rotates only when it opens; the grant-only messages carry the clear sender header
  and leave with the registration, so the delay does not unlink the new registration from the account and device (accepted until the sealed sender of M4, PS-1081, Q14); the
  grant for a sibling travels through its intro queue, which is not replicated and expires after 30 days, so the `DENIED`
  fallback covers the gap (Q13); and a thief who
  holds the seed unlocked is stopped only by a new account (spec §3.5, threat model §2.6).
- **Late duplicates.** A confirmed blob that reaches a node by replication more than `max(3 W, H)` after its confirm is
  stored again and read as a duplicate (2.8); bounded by the per-mailbox blob and byte cap. The node side is built
  (PS-162): the set keeps each digest from the signed `confirm_ts`, within the mailbox's byte cap, pinned by
  `a_mailbox_that_confirms_and_refills_stops_at_its_own_byte_cap_while_another_still_accepts` and
  `a_put_after_the_horizon_of_a_confirmed_digest_is_stored_again` (`crates/node/src/store/sqlite/confirm/tests.rs`,
  `crates/node/src/mailbox_v1/tests/write.rs`). The replication that brings a late blob belongs to PS-124 and the swarm
  card (2.11), which carry the test of the replicated case. **Closer:** card PS-936 (slice M2.5: replica semantics and
  the replicated intake bound), before Gate M2 (PS-038), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **A reader clock behind by about `H` (low).** The set's retention is keyed on the signed `confirm_ts`, so a reader whose
  clock is behind by about `H` confirms entries that are already expired: the blobs are deleted and the floor still rises,
  but no entry is kept, and that reader loses its own late-duplicate protection. The harm is duplicates to that reader only,
  which the client drops (libsignal refuses a used message key). Pinned by
  `a_reader_clock_behind_by_more_than_h_stores_no_set_rows_and_still_deletes_the_blobs`
  (`crates/node/src/store/sqlite/confirm/tests.rs`). Closing card: PS-916, a row of the M5 hardening list (Gate M5). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **No network binding.** Neither the registration record nor the write proof names a network, so a node that is in
  two networks could copy a registration and its blobs from one into the other. It gains no read or write power; it is
  storage abuse, bounded by the target network's quota (pinned for the quota by `sqlite_store_quota`,
  `crates/node/src/store/sqlite/blobs.rs`; the cross-network copy needs replication, which is not built). A client
  reads no record of another network for this one (`a_record_of_another_network_is_not_read_for_this_one`,
  `crates/sdk/tests/it/mailbox_vault.rs`). **Closer:** card PS-936 (slice M2.5: replicated intake only from swarm
  members of the network, bounded), before Gate M2 (PS-038), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **A write key is shared by all grantees of a mailbox**, so removing one grantee means rotating for all (2.6).
  **Bound:** after a rotation the node refuses the old key and the client drops it from its store. **Pins:**
  `a_write_key_replaced_by_a_rotation_is_denied_and_the_new_key_is_stored` (`crates/node/tests/integration/mailbox_v1_put.rs`),
  `a_rotation_drops_the_superseded_write_key_from_the_store` (`crates/sdk/tests/it/mailbox_vault.rs`). **Closer:** card
  PS-504 (slice M2.7: blocking rotates and re-grants every other grantee), before Gate M2 (PS-038), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **Two connections per node per device** (2.13, Q5). **Bound:** a device holds at most one class U and one class N
  connection to a node, each with its own client peer id, inside the per-prefix connection limits of spec §4.5. **Pins:**
  `registering_and_reading_use_class_u_and_the_intro_queue_class_n_never_the_same_connection` (`crates/sdk/tests/it/messenger.rs`),
  `two_connections_to_one_node_have_two_client_peer_ids_and_the_same_node_peer_id` (`crates/sdk/tests/node_wire.rs`).
  **Closer:** card PS-1089 (slice M4: each class goes through its own relay hop), before Gate M4 (PS-057), which depends
  on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **Intro custody follows the pool**: if the custodian node is gone, unread intro blobs are lost with it, as its
  one-time prekeys are; senders resend through another custodian. **Bound:** only the unread blobs of that one
  custodian are lost; a ticket of an ended custody is refused and spent. **Pins:**
  `a_put_after_the_custody_ended_is_denied_and_spends_the_ticket` (`crates/node/tests/integration/intro_tickets.rs`).
  **Closer:** card PS-924 (milestone M3: the durable outbox resends what got no acknowledgement), before Gate M3
  (PS-046). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **Unread intro blobs expire after 30 days** (2.7): a message request, or a lost-grant fallback, that its device
  leaves unread that long is gone; its session start would be unusable by then anyway (libsignal), and the sender's
  missing acknowledgement shows it. Contact mailboxes keep no time-based expiry. **Pins:**
  `a_blob_is_still_there_just_before_the_30_days_and_gone_just_after` (`crates/node/tests/integration/intro_storage.rs`),
  `the_expiry_is_between_one_and_thirty_days` (`crates/node/src/intro/limits_tests.rs`). **Closer:** card PS-924
  (milestone M3, as above), before Gate M3 (PS-046). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **Put target and intro custody with two nodes (a stated residual; closing card PS-906, slice M2.6; signed 2026-11-14 by the
  security lead under the user's delegation of 2026-11-12, note SL-APP-PS438; PS-503, decisions Q-B of SL-M13A and C1 of
  SL-DEC-G12).** A contact card names the nodes of a device by role: the **first**
  node is the node of its own mailbox (class U), the only one a sender `Put`s to, because the grant names no node; the
  nodes **after it** are the intro nodes (class N), where the device holds its bundle and its accepted batch of one-time
  prekeys and reads its intro queue (2.13). A card of one node names it once and it does all three. With two or more
  nodes a sender asks the directory, the bundle and the intro of the nodes after the first only: the directory is the
  first of them that answers, a first message fetches its bundle at the node it sends the intro to, and a node that
  does not serve the device refuses the ticket (2.7). `receive` writes a card only when its intro node serves the
  intro queue of the device (a read of it that removes nothing and spends no one-time prekey). A mailbox registered elsewhere than the first node answers `DENIED` to a
  `Put`; the sender then reads its own mailbox once for a newer grant and retries once, and otherwise falls back to the
  intro queue; a refusal that is not `DENIED` is a retryable failure and takes no ticket. A sender keeps its own
  mailbox off the nodes of the card it writes to when another node is reachable (spec 4.5.12). Swarm placement of the
  mailbox (PS-906) replaces these rules. **Effect:** availability only. A device that no card node serves is reported
  as `DeviceUnreachable` for that device, never dropped in silence, and the other devices of the account are still
  sent; no message, key or account is exposed by the rules. **Bound:** at most 4 card nodes (card v2); at most 1
  `send_intro` per intro node per device per send; at most 1 own-mailbox read and 1 `Put` retry per device for each
  `DENIED`. **Pinned by:** `a_device_no_card_node_delivers_is_device_unreachable_and_the_others_are_sent`
  (`crates/sdk/tests/it/linked_correspondents.rs`),
  `a_denied_put_reads_the_own_mailbox_on_a_class_u_connection_then_falls_back_to_intro`,
  `a_denied_put_whose_own_mailbox_read_brings_a_new_grant_is_retried_by_put` and
  `a_split_card_takes_the_intro_at_the_intro_node_and_the_reply_by_put_at_the_mailbox_node`
  (`crates/sdk/tests/it/send/nodes.rs`).
- **The type of an intro blob (a stated residual; closing card PS-1081, slice M4; signed 2026-11-14 by the security lead
  under the user's delegation of 2026-11-12, note SL-APP-PS438).** The type tag
  of the ciphertext (3 for a first message, 2 for a ratchet message) sits in clear right after the envelope header, so
  the custodian of an intro queue reads the type of every blob without any size. A fallback ratchet message sent to the
  intro queue is padded to the 16 KiB bucket like a first message (spec 4.5.8) and is shorter than one by a gap that
  `the_intro_custodian_reads_the_message_type_in_clear_so_the_fallback_size_gap_adds_nothing` (`crates/core/tests/it/grant_payload.rs`,
  real libsignal, with and without a one-time prekey) prints and bounds below the headroom of the bucket
  (`BUCKET_BYTES[1] - SESSION_START_PADDED_BYTES`, 3072 bytes). Measured gap: 1664 bytes with a
  one-time prekey and 1658 bytes without (first message 15118 and 15112 bytes, fallback 13454 bytes). The size gap therefore adds nothing to what the tag gives, and the
  marginal effect is nil until the adapted sealed sender of PS-1081 hides the type.
- **Abandoned mailboxes** (a lost device) keep their blobs up to the per-mailbox blob and byte cap (O3, owned by PS-1077, slice M2.7).
  **Pins:** `a_full_mailbox_tells_its_writer_and_nobody_else_and_deletes_nothing` (`crates/node/tests/integration/mailbox_v1_put.rs`),
  `a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed` (`crates/node/src/registration/tests.rs`). **Closer:**
  card PS-1077 (slice M2.7), before Gate M2 (PS-038), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **Mailbox records bind their version, network and sender by record name only (native store).** The seal binds each
  private key to its mailbox id and public half, not to the registration version, the network or the sender, which sit
  in the record name (the "Binding assumption" of 2.5; threat model §2.2). **Bound on the native `SQLCipher` store:** an
  attacker with the database key already holds every key this would protect; one without it cannot read or write a
  page; a record moved to another mailbox, a swapped mailbox id or an edited version does not open as a key.
  **Pins:** `a_write_key_record_moved_to_another_mailbox_does_not_open` and
  `a_version_edited_in_the_mailbox_record_finds_no_write_key_and_is_malformed`
  (`crates/store/tests/it/own_mailboxes/tampered_records.rs`), `a_swapped_mailbox_id_does_not_open`
  (`crates/store/tests/it/received_grants/tampered_records.rs`), `the_database_file_does_not_open_without_its_key`
  (`crates/store/tests/it/database/sqlcipher.rs`), and for the write side (a page copied over another or an edited byte
  fails the read under the right key) `a_page_copied_over_another_page_or_one_flipped_byte_fails_the_read_with_the_right_key`
  (`crates/store/tests/it/database/sqlcipher.rs`, added by card PS-1548, milestone M1.5). **Closer:** card PS-1548
  (milestone M1.5) for the native store, before Gate M1 (PS-029); card PS-194 (milestone M4: the web store binds the
  record name into the AEAD of each record, since it has no page authentication), before Gate M4 (PS-057). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **Mailbox slots (a stated residual; signed 2026-11-12 by the security lead under the user's delegation of that day
  (SL-DELEG-ASKS-2); user decision 2026-11-03 for the byte cap, follow-up of the
  independent review of the M1 network surface).** The byte cap of 2.14 stops one writer from filling the node, and it
  does so by dividing `max_total_bytes` into a fixed number of shares: at the floor of 1 MiB a 1 GiB node holds at
  most 1 024 mailboxes (revisited in M2, spec §4.5), and a node that holds or admits more than `max_total_bytes / 1 MiB`
  mailboxes does not start.
  **Impact:** on a node whose owner opted in with `--allow-new-mailboxes`, a source that registers mailboxes faster than
  the owner's users can take the slots; from then on a new user's `Register` answers `QUOTA_EXCEEDED` until the owner
  raises `--max-mailboxes` (and `--max-total-bytes` with it), and nothing is removed. The `Register` limiter fills 1 024
  slots from one source prefix in about 16 h (60 an hour after a burst of 64, `--register-burst-per-prefix` and
  `--registers-per-hour-per-prefix`; 2.3); a node with several prefixes fills them in proportion, and a connection is not a
  separate figure, since the limiter is per prefix. With the burst alone, 16 source prefixes (1 024 / 64) take all 1 024
  slots at once, in seconds: 16 IPv4 addresses at the default `/32`, or 16 of the 256 `/56` prefixes of one IPv6 `/48`
  (computed, not measured on a node). **Precondition:** the owner turned admission
  on; a node with closed admission, the default, never adds a mailbox. **Closing cards:** PS-1076 (slice M2.1: owner-issued admission tokens close it on a node that admits by token, and a per-source-prefix share of the slots narrows it on an open node) and PS-1077 (slice M2.7: idle slots are reclaimed by the rule of O3, so a slot that its holder does not keep renewing returns); Gate M2 (PS-038) depends on both. **Pinned by**
  `a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed` (`crates/node/src/registration/tests.rs`) and
  `a_store_opens_at_one_mib_per_mailbox_and_is_refused_one_byte_below`
  (`crates/node/tests/integration/registration.rs`). **Limit of the sums:** the totals are kept in memory, so a second
  process that writes the same database file is not seen until the node restarts (the same limit `total_bytes` has).
- **Key custody (a stated residual; signed by the user 2026-11-11).** `ReserveIntro` answers a ticket or `DENIED`, and the
  answer shape tells a requester whether this node is a custodian of a device (2.7, `FetchBundle` answers `NOT_FOUND`
  for a device the node does not hold in any case, spec §4.9.11, so this is not a fact the node can hide). The
  timing gap that carried the same fact was closed in 2.14 (every refusal pays `t_cust`). **Bound:** a refusal is not
  charged to any bucket, so a prober learns custody at the request rate: per connection 10 a second after a burst of 20,
  per source prefix 160 a second, per node 5 120 a second (the defaults), each probe one custodian lookup `t_cust` under
  the intro state lock, measured at 30 to 33 us in release (2.14), a CPU ceiling of `5 120 x t_cust`, about 0.17
  CPU-seconds per second. Nothing is stored for a refused probe. **Closing card:** PS-598 (slice M2.6, Gate M2).
  **Pinned by** `a_prober_from_one_prefix_learns_custody_at_the_request_rate_and_nothing_else_is_charged`
  (`crates/node/tests/integration/intro_node.rs`): more than 20 refused `ReserveIntro` from one prefix are all `DENIED`,
  a custodian `ReserveIntro` from the same prefix still gets a ticket, and `FetchBundle` for the unserved device is
  `NOT_FOUND`.
  **Restatement 2026-11-22 (security-lead pick, card PS-1525; the text above stays as the user signed it):** the figures above
  follow the defaults, and the default of `--max-incoming-connections` is now 128 (it was 512): per connection 10 a second after
  a burst of 20 and per source prefix 160 a second as before, per node 1 280 a second, a CPU ceiling of `1 280 x t_cust`,
  about 0.04 CPU-seconds per second (computed). A guide test (`crates/node/src/guide_tests.rs`, the custody figures) derives the
  per-node figure of this restatement from the defaults.

## 5. Alternatives rejected

1. **Keep the device key as the mailbox key (PS-477 Q4 option a).** Rejected by the user. Its one benefit, a node
   refusing a revoked device's reads, protects nothing in the threat model (2.6).
2. **A fresh mailbox key and no write permission (Q4 option b alone).** Leaves "the id is the capability", rejected by
   the user (PS-486 option B).
3. **A bearer token (a hash stored at the node, the token in each `Put`, as Signal's unidentified-access key).** Every
   node that sees a `Put` learns the token and can then write to the mailbox through every other node. A signature
   key gives nodes nothing they can write with.
4. **A symmetric MAC key per mailbox.** The node needs the key to verify, so it can forge writes at replicas; same
   flaw as 3.
5. **One write key per grantee.** Blocking becomes one removal, but each write names a stable per-sender pseudonym, so
   a node can count a device's correspondents and follow each one's writes over time, which undoes part of sealed
   sender (M4); the registration grows with the contact list.
6. **One mailbox per contact.** Unlinkable writers and exact revocation, but a device polls one mailbox per contact:
   with the request rate of 10 per second per connection, 300 contacts take a minute per poll. A later phase can do it
   with grants (section 4).
7. **Anonymous credentials (libsignal `zkgroup`, group send endorsements).** Not fixed by any ADR, and they need an
   issuer holding secret parameters, which a decentralised network of nodes does not have.
8. **The intro queue on `/pigeon/directory/0`.** The 64 KiB message cap does not fit a first message in the 64 or
   256 KiB bucket (2.12).
9. **The one-time prekey as the stranger's permission** (a first message admitted only with a prekey the node handed
   out). At the prekey limit, or with an empty pool, the stranger could not deliver at all; the user's decision is that
   PQXDH still works there (spec §4.5). The intro ticket has its own limiter.
10. **A pointer to the intro queue or the mailbox in a public record.** It would give every reader the link this ADR
    removes, and spec §3.1 keeps pointers out of the `IdentityDoc`.
11. **Proof of work for strangers.** Unmeasurable cost on phones and in the browser, and it does not bound an attacker
    with hardware; the source-prefix limiter matches the one-time prekey limit.
12. **A node-side refusal of a revoked device's own mailboxes through a shared "close" key.** A new secret shared
    among the account's devices and a sync channel v1 does not have, for no protection in the threat model (2.6).
13. **Intro tickets as plain challenge nonces.** Without a purpose tag any read challenge for the public queue key
    would admit an intro write and skip the limiter (2.4).
14. **A write secret in the linking QR or text code.** It would change the user decision of 2026-10-23 that the code
    holds no secret; the temporary intro queue needs none (2.7).
15. **The remaining devices re-register under new mailbox keys and the old registrations are
    removed (so a revoked device loses mailbox reads).** Infeasible: a mailbox key is random, per device, and held only
    by the device that reads, so the other devices cannot name the revoked device's mailboxes, and re-registering their
    own does not reach them. A node-side removal needs a device link in the record or a shared secret (alternatives 1
    and 12), which breaks PS-477 Q4 (user decision 2026-10-30).
16. **Rotate the write keys only when the user marks a revoked device as stolen.** A mark is a choice the user may not
    make or may make late, and the revocation is the signal the remaining devices can already see; a rotation
    costs one registration and one grant-only message per device of each grantee (4 KiB on a two-way session, at
    least 16 KiB when it starts one, spec §4.5.7; 2.6), so it always runs (user decision 2026-10-30).

## 6. Review checklist for the security lead (CW1)

- **DoS cost before rejection.** 2.5 order: no signature before the replica-flag, size, timestamp and registration
  checks; intro writes verify nothing and are bounded by single-use tickets from a three-bucket limiter and by a
  separate storage budget; registration verifies one signature before the store mutex and the floor (2.3).
- **Canonical form.** Mailbox key before hashing; the record, the write proof, the read proofs: fixed-length fields;
  `s < L` on every `XEdDSA` signature verified by a node.
- **Bypass paths.** `Put` is the only way into a contact mailbox, `PutIntro` the only way into an intro queue; only
  `ReserveIntro` makes an intro ticket (purpose tag); replica treatment only for authenticated swarm nodes; bridges
  never copy mailboxes or intro queues.
- **Revocation timing.** A block takes effect at a node when it holds the new version; a revoked intro reader when the
  node holds the revoking list (spec §4.9.4 window). After an own-device revoke, a remaining device's write key is
  replaced when it has learned the list, its random deadline has passed and a node holds version + 1 (2.6).
- **Replay.** Edge window, confirm floor on client writes only, confirmed set over `max(3 W, H)`, version floors that
  outlive registrations, single-use tickets.
- **Secrets.** `MK` never leaves the device; `WK` leaves only inside an E2EE payload and is stripped before anything
  above the core sees the payload; nothing of either is logged; the intro ticket is a bearer value held in memory and
  never logged.
- **Linkage.** No key or id repeats across mailboxes; nothing in a record names the device; the two-connection rule.

## 7. Open values and questions for the producer

Questions Q1 to Q15 are decided: the user decided Q1 to Q3, Q6 to Q14, the producer Q4 and Q5, the security lead Q15; Q12 to Q14 on 2026-10-30, each option
recommended by an independent security lead. The value of each decision is in the spec section named; this table holds who decided and why.

| # | Question | Decision and why |
|---|---|---|
| Q1 | The intro limiter per requester prefix per target device and per target device over all requesters | **User, 2026-10-24.** Spec §4.5.8. The buckets are separate from the one-time prekey limiter (the same values, reused). At the limit a stranger cannot deliver through that node, where the prekey limit only degrades. It caps **bots** (flow F23): a bot device receives a bounded number of first contacts an hour at each custodian node, so a public bot needs more custodian nodes |
| Q2 | The replay window `W` | **User, 2026-10-24.** Spec §4.5.6. The upper bound of a read challenge's validity (spec §1, read challenge limits); a validated node setting |
| Q3 | Should a client send class U and class N to different nodes when the network has two reachable nodes (2.13)? | **User, 2026-10-24: yes.** Spec §4.5.12. To the same node only when one is reachable |
| Q4 | The intro queue cap per device | **Producer, 2026-10-24:** the node's existing `max_blobs_per_mailbox`, inside the intro storage budget of Q6 (no new setting); a device-side "accept message requests" switch is a Phase 2 UX question. The byte cap per queue, its floor and the part of a queue that one source prefix may hold are user decisions of 2026-10-30 and 2026-10-31; values in spec §4.5.8 |
| Q5 | The per-prefix connection share with two connections per device | **Producer, 2026-10-24:** no change in v1; recorded as a residual for households and offices behind one address (section 4) |
| Q6 | The intro storage budget per network | **User, 2026-10-24:** a validated, configurable node setting, a fraction of the network quota by default (with a 1 GiB quota: 4 096 first messages of 16 KiB or 256 of 256 KiB); spec §4.5.8 |
| Q7 | The per-requester limit over all target devices | **User, 2026-10-24.** Spec §4.5.8, a validated node setting. Bots that open many conversations (F23) are the users this limits |
| Q8 | The repair horizon `H` of the confirmed set | **User, 2026-10-24:** spec §4.5.9, until the swarm card fixes its repair period, which should replace it; the cost is about 40 bytes per blob confirmed in that time, capped per mailbox |
| Q9 | Do unread intro blobs expire? | **User, 2026-10-24:** yes, aligned with libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE`; spec §4.5.8. Contact delivery mailboxes keep no time-based expiry: the spec §4.5 rule covers delivery mailboxes only (producer ruling, 2026-10-24) |
| Q10 | The linking reserve inside the intro budget | **User, 2026-10-24:** a fraction of the intro budget, a validated, configurable node setting, with a floor, and a PS-024 limit of live temporary bundles per source prefix per node (spec §4.5.8, §3.8.12). Temporary queues live minutes, so concurrent linkings at one node are few; an attacker who wants to hold the reserve must keep publishing temporary bundles from at least 4 source prefixes and writing within the limiter |
| Q11 | A cap per source prefix inside the intro budget | **User, 2026-10-24 (option a):** spec §4.5.8. Released only on confirm or expiry, never on read; the prefix link is kept in memory only, never the prefix on disk; the cap also covers temporary linking queues. A fill of the budget then needs at least 60 source prefixes. A restart does not zero the accounting: the restored bytes are one unknown-source share that scales every allowance down (spec §4.5.8) |
| Q12 | The bounds of the random delay before a remaining device rotates its mailbox write keys after an own-device revoke | **User, 2026-10-30.** Spec §4.5.7; one draw per mailbox, a validated client setting that holds the pair of bounds. The long maximum spreads the registration far from the `DeviceList` publish (2.6) and lengthens the window in which the revoked device can still write into the remaining mailboxes (2.6, residual 3) |
| Q13 | How the remaining devices of the account learn each other's rotated write keys | **User, 2026-10-30:** the rotating device sends the grant of its own mailbox over the ordinary own-device session (ADR 0025 option B3, provenance `0x02`, sibling active in the verified `DeviceList`), written into the sibling's intro queue (option C4). Fallback: a sibling that is `DENIED` asks through the owner's intro queue and gets the grant back through its own queue. Residuals: intro blobs are not replicated and expire, so the fallback covers those cases. A custom construction (CW1): the security lead reviews it on the code card |
| Q14 | Decoupling the timing of the grant-only messages from the registration of version + 1, which the clear sender header ties to the account and device | **User, 2026-10-30:** accepted as a residual until the adapted sealed sender removes the header, on the condition that the seam check PS-744 confirms that the header can be replaced without a rewrite of the wire format. The sealed-sender card re-checks jitter on the grant fan-out. No mechanism and no value are added in v1. Blocking a contact has the same property today. Placement moved 2026-11-08 (security-lead ruling SL-RULE-SLOTS Q3, user delegated: safest pick): that card is PS-1081, in v1 milestone M4 (Gate PS-057), before the v1 release gate PS-065 |
| Q15 | What the receiver does with a blob it cannot open: delete it or keep it | **Security lead, 2026-11-15 (SL-HOLD-PS169, user delegation 2026-11-08).** The RULE: a refusal is PERMANENT when the blob can never open (decided by the blob bytes or by forward-only state): confirm and delete it in the round it is classed. It is RETRYABLE when the cause is local (contention, database or I/O fault, own keys, clock): keep the blob and reopen it on every poll. An ambiguous refusal that a peer can cause is PERMANENT, so a peer cannot pin a blob in the mailbox. Residual: no automatic resend in M1 (section 4, closer PS-924, M3) |

## 8. Open points

O1 to O3 are owned by other cards.

| # | Open point | Owner |
|---|---|---|
| O1 | How a stranger reaches a custodian node (ADR 0014 O1) | network-engineer, swarm card |
| O2 | Replication of blobs with their proofs, of the confirm floor and of the confirmed set; replica treatment in the public network (2.5, 2.11) | network-engineer, swarm card; PS-162 |
| O3 | Garbage collection of mailboxes nobody reads (spec §4.5 has no time-based expiry for messages), keeping the version tombstone of 2.3. PS-1077 (slice M2.7, Gate M2) owns it: a node cannot tell an abandoned mailbox from a quiet one, so it reclaims a mailbox slot or a byte share only by a rule that the user sets first, and PS-1077 is not Ready until that value exists; until then the row "Mailbox slots" of section 4 is the stated residual | PS-1077, with the user's value |

## 9. Sources

- Spec `docs/architecture/v1-design.md` §0, §1, §3.1, §3.2, §3.4, §3.8, §3.11, §4.2, §4.4, §4.5, §4.7, §4.8, §7.3, §8, §9.
- spec §3.13.10, [A19]; ADR 0004; spec §3.12.1, §3.12.2 V10; ADR 0013 §3.2, §3.3; spec §4.9.4 to §4.9.11, O3; ADR 0015 §2.3;
  ADR 0018 §3.1, §4, §5, O8; `docs/security/threat-model.md` §2.1, §2.6, §2.9.
- libsignal `MAX_UNACKNOWLEDGED_SESSION_AGE` (30 days), for the intro expiry (Q9).
- Signal's sealed sender and unidentified-access key, for the bearer-token alternative: https://signal.org/blog/sealed-sender/
