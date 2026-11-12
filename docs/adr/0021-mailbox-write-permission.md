<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0021 — A mailbox key separate from the device key, and a cryptographic write permission

- Status: **Accepted (design)** (user decision 2026-11-07, delegated to the security-lead pick once the section 4
  restart rows and the ADR 0025 R2 row were signed). Two user decisions of 2026-10-24 bind it (section 1.1). **Review:**
  the security lead reviewed the design in the rework rounds r1 to r4 of 2026-10-24 (section 11); the user decided Q1
  to Q3, Q6 to Q11 and (on 2026-10-30) Q12 to Q14, and the producer Q4 and Q5 (section 7); the code of each part was
  reviewed on its own card (every row of section 11 names the card). "Design" means the rules of section 2 are decided and built where a card
  built them; parts that need other cards stay requirements on them (2.11): the confirm (PS-162), the replication
  (PS-124 and the swarm card) and the open points O1 to O3 (section 8). The residuals that remain are the ones
  section 4 states, each with its bound and its test. The whole access-control scheme of section 2 is a **custom
  construction (CW1)** built only from `XEdDSA` (libsignal) and SHA-256 (RustCrypto `sha2`, ADR 0001 rule 9):
  changing a rule of it needs the security lead's review again. This ADR invents none of the values of section 7;
  every other value is a decision of the technical director, reviewed by the security lead.
- Date: 2026-10-24
- Author: TD-PS486 (technical-director) · Reviewer: security-lead
- Spec: `docs/architecture/v1-design.md` §3.2 (device authentication key, linking), §4.4 (swarms), §4.5 (mailboxes,
  quotas, request limits, one-time prekey limit), §4.8 (what each actor can learn), §7.3 (attacks that must fail), §8
  (seams for sealed sender, placed in v1 milestone M4 by a decision row of §1), §9 (storage abuse)
- Inputs: ADR 0011 §2.6 (sender records inside the first message; a stranger's first message reaches the recipient
  with no prior contact; the bound reply session CB1; Q4), ADR 0014 §2.4, §2.6, §2.7, §2.10, §2.11 (linking order and
  O3, custody of one-time prekeys, their rate limit, what a node learns), ADR 0015 §2.3 (the listen key: the same
  self-certifying pattern), ADR 0018 §3.1, §4.1 and §5 (client `PeerId`, one connection per node, linkage table,
  redemption binding), ADR 0013 §3.2 and §3.3 (hedged randomness), ADR 0001 §2.3 [A4] (registry of `pigeon.` strings
  and the rules of signing domains), ADR 0012 AG rules and V10 (versions, protocol ids),
  `docs/security/threat-model.md` §2.1, §2.6, §2.9
- Supersedes: the state recorded by PS-485 (spec §1 row "The mailbox key names the device", spec §4.8 gateway and
  swarm rows, ADR 0014 §2.11, ADR 0018 §4.1 note): those described the code before this ADR, which this ADR replaces.
- Non-goals: sealed sender (its own card, PS-1081, placed in v1 milestone M4, spec §1 decision log); hiding the client's IP address (spec §4.8, not protected in v1); the
  node side of the confirm (PS-162; the wire of both confirms is in force, 2.12), the replication of mailbox state between swarm nodes (PS-124 and the
  swarm card) and the temporary bundle of linking (PS-024, ADR 0014 O3), for which this ADR states only the
  requirements; any code.

## 1. Context

### 1.1 The two user decisions (2026-10-24)

1. **PS-486, option B.** Design a cryptographic write permission that the node checks before it stores a blob. v1
   must not ship "the mailbox id is the write capability".
2. **PS-477 Q4.** The mailbox key must not be the device authentication key that the public `DeviceList` lists. A
   node must not be able to link a mailbox to an account by itself.

The user's priority order for this design: security, then usability and speed, then maintainability. It must not need
a large redo when sealed sender lands in M4 (no "v1 now, rework later").

### 1.2 What the code and the documents do today

The state of 2026-10-24 that this ADR replaces; it is the context of the decision, not a description of the tree now.

- **Read and register.** A mailbox was registered and read with the device authentication key. The key is in the
  public `DeviceList`, so a node that held the registration and the list knew the device and the account behind the
  mailbox and recognised that device's reads across connections and IP changes (spec §4.8). The `Register` proof was
  node-bound (`pigeon.mailbox-register.v1`) and registrations were local to one node.
- **Write.** `Put` carried a mailbox id, a blob and a `replica` flag that the sender sets, nothing else. The node
  checked the size, the per-mailbox blob cap, the global quota and the per-connection request rate. **Anyone who knew
  a mailbox id could write to it.** Spec §4.5 says "writing requires a permission that is only given to contacts,
  inside an E2EE session", and no such permission existed.
- **Challenges.** The node's challenge book keyed an open challenge by mailbox id and requesting `PeerId`, with no
  purpose.
- **How a sender finds a mailbox.** A public contact card carried the node address, the mailbox id and the bundle,
  and travelled out of band. Nothing else in the design said how a stranger finds where to write.
- **What every blob shows.** The envelope header is in clear: version, the sender's identity key and device id. Sealed
  sender (PS-1081, M4) removes it. The padding is inside the encryption, so the stored blob is a little shorter than its bucket
  and its length also depends on the message type; an outer pad to the exact bucket is PS-033 criterion 3.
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
  prekeys and already learns, from each bundle fetch, who is about to contact that device (ADR 0014 §2.11). It adds
  no new link, and it has a storage budget of its own so that it cannot take the contact mailboxes' space.

## 2. Decision

### 2.1 Keys and identifiers

| Item | What it is | Made by, from | Lifetime |
|---|---|---|---|
| **Mailbox key** `MK` | A libsignal `KeyPair` (`XEdDSA`), one per mailbox. Never the device authentication key, the identity key or any key in a record; never signed by, or derived from, any of them or the seed | The device, hedged randomness (2.9) | As long as the mailbox |
| **Mailbox id** | `SHA-256("pigeon.mailbox-id.v1" \|\| MK_public (33))`, 32 bytes, computed only from a validated canonical key (33 bytes, type byte `0x05`, canonical encoding; the canonical-form rule of the handbook) | Derived | As the key |
| **Write key** `WK` | A libsignal `KeyPair` (`XEdDSA`), one per mailbox and per registration version | The owner device, hedged randomness (2.9) | Until rotated (2.6) |
| **Registration record** | The binding of a mailbox id to its read key and its current write key, signed by `MK` (2.3) | The owner device | Replaced by a higher version |
| **Write grant** | The mailbox id, the network, the private write key and the registration version, sent inside an E2EE session (2.5) | The owner device | Until the next rotation |
| **Intro ticket** | A 32-byte single-use nonce with the purpose "intro ticket", issued only by `ReserveIntro` after the intro limiter (2.7) | The node that holds the device's intro queue, the challenge-nonce generator (ADR 0013 row 12) | The read-challenge time to live |

- **One mailbox per (device, network).** A device registers one mailbox in each network it is in, each with its own
  `MK` and `WK`. No key and no id repeats across mailboxes, devices or networks, so no node can link two mailboxes by a
  key. Bridge nodes never copy mailboxes (spec §4.7).
- **The device authentication key keeps its other jobs** (bundles, prekey batches, the bound reply session of ADR
  0011 §2.6, the intro-queue read of 2.7) and is never a mailbox key again. The domains it signed for mailboxes
  (`pigeon.mailbox-get.v1`, `pigeon.mailbox-register.v1`) are retired (2.10).
- **Self-certifying id.** Because the id is the hash of the key, only the holder of `MK` can register that id. A party
  that learns a mailbox id (a contact, a node operator) cannot register it first elsewhere with its own key: squatting
  is closed by construction, with no first-writer rule to coordinate between nodes (this answers PS-124 criterion 3).
- **Logging.** A mailbox id, `MK_public`, `WK_public`, an intro queue key and a ticket are never written to a log line
  at info level or above (the rule ADR 0014 §2.10 sets for account ids and swarm keys). Private halves and grants are
  never logged at any level.

### 2.2 Who holds, sees or can decrypt each value

| Value | Secret held by | Seen in clear by | Never seen by |
|---|---|---|---|
| `MK` private half | The owning device only, inside SQLCipher (spec §3.4 invariant 2). Not sent at linking: a new device makes its own mailboxes | Nobody else | Nodes, contacts, the account's other devices |
| `MK` public half, mailbox id | — | Every node that holds the registration (the node it was registered at and the swarm replicas, PS-124); the mailbox id also by every grantee and by every node a `Put` or `Get` passes through | Any public record; network observers (the transport is encrypted) |
| `WK` private half | The owner device and every grantee device (2.5), inside their SQLCipher; it travels only inside an E2EE session | Nobody else | Nodes |
| `WK` public half | — | Nodes that hold the registration | Any public record |
| Write proof (timestamp, signature) | — | Nodes that store the blob (it is stored with it) | Observers |
| Write grant | Inside the E2EE payload | The session peer only | Nodes, observers, the history, the UI, SDK events and the Node binding (2.5) |
| Intro ticket | Bearer, single use, bound to one connection | The issuing node and the requester | Other nodes |
| Intro blob | Content end to end encrypted | The custodian node: the target account and device (in the request), the size, the time, the requester's IP; in v1 also the sender in the clear envelope header | — |
| Device authentication key | Device | Everyone (public `DeviceList`) | — (it is no longer a mailbox key) |

The secret types (`MailboxKey`, `MailboxWriteKey` in `pigeon-crypto`) follow spec §3.4: no `Serialize`, `Debug`
or `Display`, zeroized on drop, `trybuild` tests. `MailboxWriteKey` leaves the device only through an explicit function
that puts it into a payload that the libsignal session then encrypts (spec §1, "Secret exits"); `MailboxKey` has no
exit in clear. Both keys also leave their type sealed under the root key, for the SQLCipher store and for
nothing else: `wrap` and `open` in `crates/crypto/src/local_protection/mailbox_key_wrap.rs` (ADR 0001 [A23]). The record
is `version ‖ nonce (12) ‖ AES-256-GCM of the 32-byte scalar ‖ tag (16)` (61 bytes) under the root key, with AAD
`label ‖ version ‖ mailbox id (32) ‖ public half (33)`; the label is `pigeon.store.mailbox-key.v1` for `MK` and
`pigeon.store.mailbox-write-key.v1` for `WK`. A sealed record opens only with the same root key, the same kind, and the
mailbox id and public half it was sealed for; `open` then checks that the scalar has that public half. The nonce is
hedged (ADR 0013 row 28). A third kind is the `ReceivedWriteKey` of section 2.5 (ADR 0001 [A30], user decision
2026-11-01): the same layout and the same 61 bytes, in `WrappedReceivedWriteKey`
(`crates/crypto/src/local_protection/mailbox_key_wrap/received.rs`), under the label
`pigeon.store.received-write-key.v1` (AAD 100 bytes) and a nonce of its own domain (ADR 0013 row 30). A received key
does not open as a `WK`, nor a `WK` as a received key, under one root key, mailbox id and public half.

### 2.3 Registration (replaces the node-bound proof of possession)

The registration record is self-certifying, like the identity records of ADR 0014 §2.4: whoever holds a valid one may
submit it, any node verifies it, and it can be replicated. Signed by `MK` with `XEdDSA`:

```text
pigeon.mailbox-keys.v1 || mailbox_public_key (33) || u64 version (BE) || write_public_key (33)
```

96 signed bytes, every field fixed length, so one value has one encoding. On the wire the record is
`mailbox_public_key`, `version`, `write_public_key` and the 64-byte signature (138 bytes of content). A node accepts a
record when, in this order: the size cap; the canonical protobuf re-encoding; both keys canonical; the mailbox id
computed from `mailbox_public_key`; the signature under `mailbox_public_key` (canonical scalar, `s < L`, as ADR 0014
amendment PS-310 (g)), checked **before the store mutex is taken and before the floor is read**; the version above the
node's floor for that id, or equal with identical bytes (idempotent); then, for a record of an id the node does not hold that arrives **without replica treatment** (2.5, "Replica
treatment"; this is what "client-submitted" means), the owner's admission policy and `max_mailboxes` (spec §4.5,
unchanged). A record with replica treatment skips the admission switch and is bounded by the per-network quota of
spec §4.4 (as records are, ADR 0014 O6). Every refusal of the record itself (a version at or below the floor, a
tombstone, the held version with other bytes, a signature that does not verify) has the one answer `DENIED`, so a
prober that knows only `mailbox_public_key` cannot learn from the code whether the node holds or held that mailbox;
the distinct codes `REGISTRATION_CLOSED` and `QUOTA_EXCEEDED` come only after the signature check, so only a holder of a
validly signed record (the owner, or a node that holds the registration) can observe them (security-lead ruling,
PS-527). A refusal also costs what an accepted record costs (the equal-work paragraph of 2.5).

- **The signature is checked outside the store mutex, and a refusal opens no write transaction.** The signature is the
  only slow step of a refusal (2.14), so the node does it first, on a blocking thread, before the mutex that every
  store operation shares: a flood of forged records holds no lock a `Put` or a `Get` needs. The signature check
  returns a verified record (`VerifiedMailboxRegistration`, `pigeon-crypto`); the floor is checked on that value, so
  the signature is never checked twice on the `Register` path. Under the mutex the `SQLite` store reads the floor and
  decides on plain reads. Only an insert or a replace opens the write transaction (`BEGIN IMMEDIATE`); inside it the
  node reads the floor again and decides again on the same verified record, so a second handle on the database file
  that registered in between is seen. A refused, repeated, over-quota or over-bound record opens no write transaction. The mailbox
  id is hashed first on every path, so a forged record costs the same hashed bytes as an accepted one
  (`REGISTER_WORK`: 1 signature check, 53 hashed bytes; `crates/node/tests/integration/constant_work.rs`).
- **`QUOTA_EXCEEDED` on `Register` has two causes, and both mean retry later, never rotate (PS-1105).** (1) The node holds
  `--max-mailboxes` and the record is for an id it does not hold; nothing is removed. (2) The record is a new version
  that would be stored (an insert or a replace) and its mailbox has used the accepted commits its bucket allows:
  `MAILBOX_COMMIT_BURST` = 16 at once after being idle, then one a minute (`MAILBOX_COMMITS_PER_HOUR` = 60), whatever
  the number of source prefixes the owner sends from (finding F1 of SL-DEC-PS597; the per-prefix rate below bounds a
  source, not a mailbox). A client that gets `QUOTA_EXCEEDED` waits and retries later with its newest version; a new
  mailbox key is a new id, so rotating the key to get past the bound is no way round it. The bucket is asked after
  admission and before the write transaction, for an insert or a replace only (a repeat, a floor refusal, `Closed` and
  `QUOTA_EXCEEDED` for the mailbox quota never consult it or its mark), so an empty bucket costs the signature check,
  the floor read and one in-memory lookup and opens no transaction. It is charged once, after the commit returned `Ok`
  (an insert included), on the decision made inside the write transaction, and never for a repeat, a refusal, a refusal
  found inside the transaction or a store error: an empty bucket changes no other answer (a replay of the held record
  is still answered as a repeat, an older version and a bad signature still `DENIED`), so a replayer of a victim's
  record learns nothing about its rotation rate. **Replays cannot hold back the newest version (review finding of
  PS-1105).** Anyone who holds signed older versions of a mailbox that sit above a lagging node's floor could spend
  every refill on one of them (each is a valid new version there), and the owner's newest version, the one that
  revokes a write key (2.6), would wait behind them. So each bucket entry keeps a high-water mark, the highest version
  the adapter refused as `CommitRate`. While it is set, a new version below it is refused as `CommitRate` even when a
  token is there, and nothing is charged; a version at or above it may commit, is charged and clears the mark. The
  mark goes with its entry (full again), and only the adapter sets it, under its lock (the store mutex), after a
  `CommitRate` decision, never inside the pure closure of `decide_verified`; the decision inside the write transaction
  reads the same state. An attacker therefore delays the newest version by at most the one refill it waits for plus
  the owner's retry, whatever number of versions it holds. The state is per store handle (the node opens one), a restart
  refills it, and an entry is dropped only when its bucket is full again, never evicted and not on a removal (a drop
  would be a reset): at most the ids committed in the last 16 min, plus the ids removed in that time
  (`crates/node/src/registration/rate/mailbox_commits.rs`, about 0.32 KiB an entry, computed for the Linux targets, the mark included: 8 of the 56 bytes of a bucket). The
  replication intake of PS-124 must reach the store through `decide_verified`, which asks for the bucket. The count of
  registered mailboxes behind cause (1) is kept in the store (`PRAGMA data_version`, finding F2 of SL-DEC-PS597-r2):
  a refusal for the quota reads the version and runs no scan; the count is read again only when another connection
  committed (2.14).
- **`Register` has a rate per source prefix and its own job slots.** The requests of a `Register` take a token bucket of
  their source prefix before a job slot: 64 at once after being idle (one linking device registers one mailbox in each of
  at most `MAX_NETWORKS` = 64 networks) and 60 an hour (`--register-burst-per-prefix`, `--registers-per-hour-per-prefix`,
  ranges 1 to 1 024 and 1 to 3 600). A request over the rate is dropped unanswered, counted in the drop summary, with no
  slot, no thread and no signature check. Every admitted `Register` is charged, a forged one included, since the node
  cannot know the signature is bad without paying for the check; a `--peer` is not exempt (a `Register` is never
  replicated by this node), and no `PeerId` is kept (a client picks it for every connection). The handlers of the mailbox
  protocol run off the swarm loop on blocking threads, in three classes, each with its own bound
  (`--max-mailbox-register-jobs` 16, `--max-mailbox-write-jobs` 32, `--max-mailbox-read-jobs` 32): `Register`; writes
  (`Put`, `PutIntro`, `ReadIntro`, whose expiry deletes rows, and the linking publishes); reads (`Get`, `ReserveIntro`,
  `FetchLinkingBundle` and the challenges). A full class drops the request unanswered and a job that panics answers
  `INTERNAL`. The rule of the classes is that a request whose own effect may change a stored row is a write; `ReserveIntro` and `FetchLinkingBundle` run the due linking expiry first, which deletes only expired linking queues, once each, on the intro store's own connection (the step of the periodic sweep), and stay reads. The bounds, the
  bytes a slot holds and the thread sum are in the node guide and in spec §4.5 (the decision row "Record-verification
  limit, its queue and the directory job bound" has the same shape for the directory).

- **The version floor outlives the registration.** If a registration is ever removed (garbage collection, O3), the
  node keeps a tombstone row (mailbox id, highest version), as ADR 0014 §2.6 keeps floor rows after a purge
  (amendment PS-369). Without it, a replayed older record would register the mailbox again with an older write key,
  for example the one rotated away from a blocked contact. Requirement on O3.
- **The owner spreads a new version.** After a rotation the owner device submits version + 1 only on its class U
  connections (2.13), to the nodes it reads that mailbox from, and replication (PS-124) carries it to the other
  holders. Submitting it to every node it reaches would let each of them see the owner's address register that
  mailbox. The old write key stops working at once where the device reads, and elsewhere
  within the replication delay (the rotation race of section 4).
- There is no node-bound challenge on `Register`: freshness comes from the version floor, and a replayed
  record only registers the same mailbox again, which replication does anyway. Nothing in the record names a device
  or an account.
- **The device remembers what each node accepted.** A registration is local to one node, and a fresh
  signature over a version the node already holds is other bytes, which the node refuses with `DENIED`; the owner would
  answer by rotating, which retires the write key and every grant held for it (2.6). A device therefore records, per
  network and node, the version the node accepted, and a start registers again only when that version is not the
  mailbox's current one. The record is `mailbox.registered.v1.<network id, hex>.<node address, hex>` in the
  `pigeon-store` module `own_mailboxes`, with the value `format (1) = 1 | mailbox id (32) | version (8, BE)` (41
  bytes), no secret and not sealed. It is read strictly: another length, format byte or mailbox id is refused whole
  (`OwnMailboxMalformed`), never read as "not registered", because that reading would send the same version again and
  end in a rotation. The record is written after the node accepted the version, and the transaction that moves the
  mailbox to the next version removes the records of its network, so the move and the removal are stored together or not
  at all.

### 2.4 Reading

Unchanged in shape, with the mailbox key as signer and a new domain. The reader asks the node for a challenge with
the purpose "mailbox read" and the mailbox id as subject, then signs with `MK`:

```text
pigeon.mailbox-read.v1 || u8 len(node_peer_id) || node_peer_id || mailbox_id (32) || nonce (32)
```

The layout is the one of `pigeon.mailbox-get.v1` (node-bound, one-time nonce, the challenge limits of spec §4.5
unchanged, redemption bound to the authenticated `PeerId`, ADR 0018 §5). Any node that holds the registration verifies
it, because the registration carries `MK_public`; that is how "any node of the swarm can verify the signature" (spec
§4.5) holds once PS-124 replicates the record. The read-and-confirm of PS-162 is signed by `MK` too (2.8, 2.11).

**Every challenge has a purpose.** Each open entry of the node's challenge store carries one of four purposes, and a
redemption matches the purpose, the subject, the nonce and the authenticated `PeerId`, and the entry must not have
expired:

| Purpose | Subject | Issued by | Redeemed by |
|---|---|---|---|
| mailbox read | mailbox id | `Challenge` | `Get` only (the mailbox confirm carries no nonce: it is self-certifying, 2.8, 2.11) |
| intro read | intro queue key | `Challenge` | `ReadIntro`, intro confirm (for the temporary queue of device linking: `ConfirmLinkingIntro`, ADR 0025 §2.6.8) |
| intro ticket | intro queue key | `ReserveIntro` only, after the intro limiter (2.7) | `PutIntro` only |
| linking close (ADR 0025 §2.6.5) | intro queue key of (temporary `AccountId`, 1) | `Challenge` | `CloseLinking` only |

A `Challenge` request names the purpose "mailbox read", "intro read" or "linking close"; one that names "intro ticket" is refused, so
an intro ticket can never be had without passing the limiter, and a read nonce can never admit an intro write (and the
reverse). The proofs already differ by domain; the purpose tag closes the paths that verify no signature.

### 2.5 The write permission of a mailbox

**Who holds it.** The holders of the private write key: the owner device and the active devices of every grantee
account. The owner device grants to every active device of an **accepted correspondent**: an account the user (or
the bot's logic) chose to talk to, by starting the conversation, by replying to a message request, or by adding the
contact. A received grant is an **account-wide secret** of the grantee account (below, "Received grants are
account-wide"), so a device that joins that account holds it without any message from the owner. The owner's own
sibling devices get the owner's grant with the linking provisioning (2.7) and, once it exists, with own-device sync
(Phase 2). A stranger whose first message was never answered never holds it.

**How a grantee gets it.** A **write grant** is a payload record (a new kind of the payload envelope seam, spec §8 seam
1): a version byte, `u8 len(network_id) || network_id`, the mailbox id (32), the private write key (32) and the
registration version (u64), at most 329 bytes. The version byte is `1` (the first and only layout; a receiver refuses
any other value), and the network id is 1 to 255 bytes (the length byte caps it at 255; an empty network id is
refused). It travels in two ways:

1. **Inside every message** the owner device sends on a session to that device, for the network of that session's
   mailbox; it sits inside the padding of the 4 KiB bucket.
2. **As a grant-only control message** (a payload with only the grant record, padded to the 4 KiB bucket), sent by
   the owner device, and only to devices of accepted correspondents:
   - at each rotation (2.6), to every active device of every remaining grantee account, as its verified
     `DeviceList` stands at the rotation;
   - when this device learns that a correspondent is accepted (the user accepted here, or the linking provisioning
     or, from Phase 2, an own-device sync record says so), to every active device of that correspondent's verified
     `DeviceList` that holds no grant of the current version from this device. A newly linked device does this once
     for its own mailbox, by a normal `Put` into each correspondent's mailbox with the grants it received at linking;
   - in answer to a message from an accepted correspondent's device that arrived through the intro queue (the
     correspondent had no valid grant, 2.7, "A contact that lost its grant").

   A correspondent that gains a device needs **no** grant-only message from this device: the new device received the
   account's grants with the linking provisioning. A device that never sends a user message to a correspondent
   therefore still grants, and a grantee that was idle at a rotation still gets the new key. A device that sees a new
   active device in an accepted correspondent's `DeviceList` and holds no grant from it yet keeps its messages for that
   device in the outbox until its next read, as in 2.6 ("In flight"), and uses the intro path only if no grant came.

**Received grants are account-wide.** A grant received by one device belongs to the whole account: any active
device of the account may write with it. Two carriers move it between the account's own devices, both under the
rules below (stripped from the payload, stored in SQLCipher, never logged):

1. **The linking provisioning** (spec §3.2 step 2, which already carries the seed) carries every grant the existing
   device holds, its own and the received ones, each with its sender device address, network and registration
   version. About 700 grants fit beside the seed in one 256 KiB intro blob; an account with more sends the rest, after
   linking step 4, as ordinary own-device messages through the new device's intro queue (2.7), never into a mailbox of
   the new device, so that no node can tie that mailbox to the account (ADR 0025 §2.8.6).
2. **Own-device sync** (Phase 2): a grant received later by one device is copied to the account's other active
   devices. Until then, every device of a grantee account receives a rotated grant directly, since grant-only
   messages go to every active device of the account (above).

A grant carried this way is accepted only from an own device: inside a provisioning that passed the linking checks of
spec §3.2, or on a bound session with a device that the account's verified `DeviceList` lists as active. The same rule
accepts the **sender's own grant** (the write key of the sending device's mailbox, rotated after an own-device revoke, 2.6)
from that device, delivered through the receiving device's intro queue; store rules 1 to 5 below do not change. Joining a
device therefore costs its correspondents no intro write and no grant-only message.
It costs the new device one grant-only message by `Put` per correspondent device (for its own mailbox) and the
sessions it needs anyway to send.

**Rules for sending and accepting a grant.**

- A grant is sent only on a session that is **bound and send-ready**: provenance byte `0x02` (ADR 0011 §2.6, R2),
  that is a session this device started from a verified bundle, or a bound session (CB1) whose peer device the
  `DeviceList` fetch of R3 confirmed. A bound session still at `0x01` sends no grant, a grant-only message included:
  an honest stale device that a new responder bound from a stale attached list (a revoked device, for instance)
  would otherwise get the write key before R3 ran. So a grant reaches the device the `DeviceList` names and nobody
  else.
- A grant is accepted only from a message that passed decrypt-then-bind (ADR 0011 §2.6) on such a session; its
  network must be one that the sender's verified `IdentityDoc` lists and that the receiver is in. It is stored per
  (sender device address, network) in SQLCipher and replaces a stored grant of a lower registration version; a lower
  version than the stored one is ignored.
- The grant record is taken out of the payload before the payload reaches the history, the UI, an SDK event or the
  Node binding; it is parsed straight into `ReceivedWriteKey` and never logged. A key read from a grant holds any 32
  bytes its granter chose, so it is its own type and never a `MailboxWriteKey`, with no conversion in either direction
  (user decision 2026-11-01). `WriteGrant::parse` and `parse_prefix` yield a `ReceivedWriteGrant`, which holds a
  `ReceivedWriteKey` and is built otherwise only from typed parts; `WriteGrant` is written from a `MailboxWriteKey` this
  device made and has no key getter. A received key is sealed only as its own kind (2.2), carried on to a linked device
  as the record it was read from (`ReceivedWriteGrant::append_to`, `ProvisioningPlaintext::append_received_grant`) and
  signs a `Put` through the sealed trait `PutSigner` of `crates/crypto/src/mailbox_write_proof.rs`, implemented only by
  the two key types; the signer takes a crate-private message type, so no caller chooses what is signed past the domain
  `pigeon.mailbox-put.v1`. The registration check of a grant (`check_registration`) is on `ReceivedWriteGrant`. The
  stored grant record is format 2 (ADR 0012 V20).

**What the store enforces for a received grant.** The record is named by (sender device address, network), so there is
at most one grant per pair, and `crates/store/src/received_grants.rs` (`store`) decides as follows. The checks run in
this order:

1. No grant is held for the pair: the grant is stored.
2. A grant for **another mailbox id** than the held one, from the same sender and network, is refused
   (`ReceivedGrantMailboxChanged`) and nothing is written. A rotation keeps the mailbox and raises only the version
   (2.1, 2.6), so a different id is not a rotation, and a version number of one mailbox cannot order a different
   mailbox. v1 has no replacement of a mailbox: this matches the decision that an account does not move.
3. A **lower** registration version than the held one is ignored (nothing is written).
4. The **same** version with the same write key (public half) is ignored; the same version with **another** write key is
   refused (`ReceivedGrantConflict`), because one version of one mailbox has one write key.
5. A **higher** version replaces the held grant, by a compare-and-swap on the held bytes. If another handle wrote the
   record in between, the call fails (`ReceivedGrantChanged`) and the caller reads again.

A held record that is not exactly what the module writes is refused whole (`ReceivedGrantMalformed`) and is not
overwritten. These are the store's rules only: that the sender may grant (a bound, send-ready session of an accepted
correspondent, a network its `IdentityDoc` lists) and that the grant matches the registration are checked by the session
layer before `store`.

**No delete and no recovery in v1.** The store has no API that deletes a received grant or resets its mailbox id: the
module offers `store`, `load`, `held_version` and `held` only. A grantee whose sender registered a new mailbox for the
same network (for instance after losing the device) therefore cannot accept it, because rule 2 refuses it. A deliberate re-grant path (an explicit user action that discards the
held grant for a pair, with its own security review) is a later card and is not part of v1; until then, rule 2 fails
closed, so a sender cannot move a correspondent's stored grant to another mailbox.

**Binding and storage assumption.** The sender, the network and the version of a received grant (and the version and
network of an own mailbox) are bound by the record name only, not by the seal. The reason and the web store requirement
(PS-194) are in the [threat model, section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database).

**What the node checks on every `Put`.** The `Put` carries a timestamp and a signature by `WK`:

```text
pigeon.mailbox-put.v1 || mailbox_id (32) || u64 timestamp_ms (BE) || SHA-256(blob) (32)
```

93 signed bytes; `timestamp_ms` is milliseconds since the Unix epoch on the sender's clock; the digest is computed by
`pigeon-crypto` (only `crypto` names a hash, ADR 0004). The proof is not bound to a node, so the node that first takes
the blob and every replica verify the same proof. Order, cheap before expensive, and nothing stored before the proof
verified:

1. **Replica flag.** A request that carries the `replica` flag on a connection without replica treatment (below) is
   refused (`INVALID`) before anything else.
2. Size cap before decoding, and the blob size: exactly a padding bucket (4, 16, 64 or 256 KiB) once the outer pad of
   PS-033 criterion 3 exists; until then the node checks the cap only, because `padding.rs` leaves the stored blob a
   little shorter than its bucket.
3. Canonical decode.
4. Timestamp bounds: refused when `timestamp_ms` is more than `W` in the future, and, without replica treatment, more
   than `W` in the past. `W` is the replay window, 300 s (user decision 2026-10-24, Q2). This answer reveals the node's clock and nothing
   about any mailbox, so it may carry the node's time for the client to correct its offset.
5. The registration of the mailbox id. An unknown id is answered exactly like a bad proof (`DENIED`).
6. The digest of the blob, then the `XEdDSA` signature under the **current** write key of the registration
   (canonical scalar). A superseded write key is refused (`DENIED`).
7. Only now, the replay checks (2.8): without replica treatment, a timestamp below the mailbox's confirm floor is
   `DENIED`; a digest in the mailbox's confirmed set is `DENIED`; a digest of a blob the mailbox holds is answered as
   applied and stores nothing (the sender's own retry). The confirm floor applies only to a `Put` without replica
   treatment; the confirmed set applies with or without it (2.8).
8. The per-mailbox blob cap, the per-mailbox byte cap and the quota (spec §4.5: explicit refusal, nothing deleted),
   then the store. All three are checked in the one transaction that inserts the blob, after the proof, and each
   answers `QUOTA_EXCEEDED`. The byte cap of a mailbox is `max_total_bytes / max(held, max_mailboxes, 1)` (2.14,
   "Mailbox byte cap"). The proof (timestamp and signature, 72 bytes) is stored with the blob, so a replica can verify
   it later.

Steps 5 to 7 give the same **answer** to everyone who does not hold the write key, so the answer does not tell a
prober whether a mailbox exists or where its floor is. They also do the same **work**: an unknown id is verified,
after the digest, against a stand-in write key whose private half was dropped at creation (as the read path does with
its stand-in mailbox key, 2.4), so it costs the hash and the signature check of a bad proof for a registered mailbox.
The same holds for `Register` (2.3): a record refused for the version floor, a tombstone or the held version with
other bytes gets the signature check of an accepted one before it is refused, and a record with a bad signature gets
it before the floor is read, for a held and for an unknown id alike, so the response time does not tell whether the
node holds or held a mailbox. Tests: `crates/node/tests/integration/constant_work.rs` (operation counts of each refusal
against its reference, 2.14).

Constant work is proved by equal operation counts, not by wall-clock bounds (user decision 2026-10-28, with the
conditions of the security-lead review SL-PS653R1): the tests read `pigeon_crypto::work_count` and fail on a difference
in the counted operations (signature checks, canonical key checks, hashed bytes), such as a skipped step or an extra
pass of one of them. A count does not see a difference in the cost of one operation or in uncounted work. The figures
below are a record of what the work costs, not a gate.

Measured (real crypto, median of 201 interleaved runs): `Register` takes about 262 to 266 us in every case (accepted,
floor, tombstone, held version with other bytes). `Put` with a 64 KiB blob takes about 570 to 650 us and with a 64 byte
blob about 205 to 245 us, and an unknown mailbox takes the same as the registered reference in both. The big blob proves
the hash is done, the tiny blob that the signature check is done.

**Registry lookup.** The `sqlite` registry reads the registration by primary key and, on a hit, decodes the stored
record: two canonical public keys, the signature length and the check that the id is the hash of the mailbox key. The
decode of two curve points costs more than the signature check itself, so a prober could tell a registered mailbox from
an unknown one by the time of a `Put` or a `Get`. It is equalised: a lookup that finds nothing decodes a stand-in
record (made at open from fresh keys whose private halves are dropped at once, `store/sqlite/stand_in.rs`) and drops the
result. Measured (real crypto, median of 401 interleaved runs, 300 other registrations in the table): debug 199 us (one
signature check), 411 us (hit), 408 us (miss), difference 3 us (1.5%); release 27 us, 59.1 us, 58.9 us, difference
0.25 us (0.9%). The test `crates/node/tests/integration/registry_lookup_work.rs` asserts equal operation counts for a
hit and a miss; planted bug: a miss that skips the stand-in decode changes the count. **Caveats:** a count does not see
the cost of one operation, so the difference measured above (0.25 us) is not a gate: the rule is equal operation counts (user decision 2026-10-28,
the PS-656 row of section 11; wall-clock bounds are dropped), and 0.25 us lies under the jitter of a network round trip and
under what a median over a few hundred runs on a shared machine resolves (a few microseconds); the memory registry
has no decode and is not measured; the equalised work is the decode, not the page cache: a hit reads a row that a miss does
not, which is a few hundred nanoseconds on a warm index and not equalised. The index lookup of a miss that is on a cold
page can take longer than that; a prober cannot choose which pages are cold.

**Replica treatment.** A `Put` or a `Register` gets replica treatment (no lower timestamp bound, no confirm floor, no
admission switch, not forwarded again) only on a connection whose authenticated node `PeerId` is:

- in this node's configured peers (`--peer`, spec §4.5); or
- in a private network, a member node on the node-to-node endpoint, which the membership gate already authenticates
  (spec §4.2; ADR 0018 O8 keeps clients off that endpoint); or
- in the public network, a peer that the swarm card admits as a holder of that mailbox's key. Until the swarm card
  defines that, the public network has only configured peers.

A request has replica treatment only when it sets the `replica` flag **and** arrives on such a connection; a `Put`
without the flag from such a peer follows the client rules. A client never gets it, whatever it sends: a client cannot drop the lower timestamp bound, replay a proof it saw
as a gateway, or register past a closed admission switch by setting the flag. Tests in spec §7.3.

**Size per write.** 8 bytes of timestamp and 64 of signature, about 76 bytes with protobuf framing, on every `Put`;
the same 72 bytes stored per blob, plus a 32-byte digest index entry while the blob is stored or in the confirmed set.

### 2.6 Revocation of the permission

| Event | What happens | Effect at the node |
|---|---|---|
| **Blocking a contact** | The blocking device drops the contact's messages (client side, at once), makes a new write key, signs registration version + 1, submits it to its class U nodes (2.3) and sends a grant-only message to every remaining grantee device (2.5) | From the moment a node holds version + 1, the blocked contact's `Put`s are `DENIED` there; it can only knock at the intro queue (2.7), where the recipient's client drops it |
| **A grantee leaks the write key**, or the user asks to reset the mailbox | As blocking (the client sees, in v1 from the clear header, writes from senders it never granted) | As blocking |
| **One of the account's own devices is revoked** (user decision 2026-10-30) | **Always a rotation, never conditional.** Every remaining device of the account, the one that signed the `DeviceList` included, rotates the write key of each of its own mailboxes (one per network), exactly as in blocking: one registration write per mailbox and one grant-only message per device of every accepted correspondent (2.5); the account's own remaining devices get the new key as a grant over the own-device session (Q13). It does not depend on a "stolen" mark or on any reason the user gave. When it runs is set below ("When the rotation runs") | From the moment a node holds version + 1 of a mailbox, a `Put` signed with the write key that the revoked device holds is `DENIED` there. The revoked device gets no new grant (grants go only to active devices of a verified `DeviceList`). Its own mailboxes stay registered and readable (below). Its intro queue is purged and its intro reads are refused from the moment the node holds a list that revokes its key (ADR 0014 §2.6) |
| **A correspondent's device is revoked** | **No automatic rotation.** The revoked device gets no later grant (grants go only to active devices of a verified `DeviceList`), so it is excluded at the next rotation. Received grants are account-wide (2.5): until then it keeps the ones it holds | None |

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

**When the rotation runs.** Each mailbox is rotated by the device that owns it. A device that learns a verified
`DeviceList` of its own account, of any version (a list refused for its version still teaches its revocations, spec §3.1),
**or that signs one itself** (the keep compare-and-swap of ADR 0027 §2.8, point 1: the signing device would otherwise never
rotate, because its own revocation is no evidence when the list comes back),
that revokes a key it has not yet rotated for writes a **pending mark** into its local store: the set of newly revoked
keys and a **deadline**, drawn from the hedged generator (ADR 0013) as a random delay, uniform over **1 h to 48 h** (user decision
2026-10-30, Q12), a validated client setting that holds the pair of bounds. The deadline is drawn separately for each mailbox, so the registrations of one device in several
networks are not simultaneous. The mark and its deadline are stored, so closing the app does not lose or reset them.

- The rotation runs at the first moment the app is open and the deadline has passed: after the delay while the app stays
  open, or at the next app open if the deadline passed while it was closed. It never runs before the deadline.
- A further revocation learned before the deadline joins the same mark and does not draw a new delay (a new draw
  would let a stream of revocations postpone the rotation for ever). One rotation covers every revocation pending at
  its deadline. The mark is cleared when the node accepted version + 1 and the grant-only messages are queued in the outbox; a
  rotation that cannot reach a node stays pending and is retried at the next open, as a block is (2.3).
- The steps are those of blocking: the new write key, registration version + 1 to the class U nodes of the device (2.3),
  then a grant-only message (2.5) to every active device of every accepted correspondent account **as its verified
  `DeviceList` stands then**, which excludes the revoked device of a correspondent's account.
- **The account's own remaining devices (user decision 2026-10-30, Q13).** Grant-only messages go to accepted
  correspondents, and the account's own devices are not among them, so a sibling gets the new key by the own-device
  channel of ADR 0025 §2.8.6: the rotating device sends the grant of its own mailbox as the payload of an ordinary own-device
  session (option B3: provenance `0x02`, started from a verified bundle of a sibling that the verified `DeviceList` lists
  active) and writes it into the **sibling's intro queue** (option C4: `ReserveIntro` and `PutIntro`, padded to the intro
  bucket, 2.7), never into the sibling's mailbox. The sibling accepts it by the own-device accept rule of 2.5 (one sentence
  added there) and stores it under store rules 1 to 5, which do not change. **Fallback:** a sibling whose `Put` into the rotated
  mailbox is `DENIED` asks through the rotating device's intro queue, as a contact that lost its grant does (2.7), and gets the
  grant back through its own intro queue. Intro blobs are not replicated and expire after 30 days (2.7), so the fallback covers a
  grant that was lost with its node or expired unread. **This is a custom construction (CW1):** the security lead reviews it on
  the code card.
- **Why the delay, and what it does not hide.** The `DeviceList` that revokes is published, and fetched by the siblings,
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

**Rules of the pending mark.** Each of these needs a test (2.11).

- A device whose own key is revoked draws no mark and rotates nothing: it is not a remaining device.
- The set of revoked keys already rotated for is stored with the mark. A stale list that is replayed, or any list whose
  revoked keys are all in that set, draws no mark; the comparison is on the set of keys, never on the list version.
- A revocation learned before the deadline joins the mark; one learned after it starts a second round with its own draw,
  and the first round completes as it is. A key is marked rotated for only by a rotation that started after the device
  learned it.
- The stored deadline is kept with the time at which it was written. If the clock then reads earlier than that time, the
  deadline is clamped so that it is never later than now plus the 48 h maximum of Q12, so a clock set back cannot hold a rotation
  off.
- The delay is uniform over the range of Q12 (1 h to 48 h) in whole seconds, one draw per mailbox, taken from the hedged generator by rejection sampling, with no
  modulo bias (ADR 0013).

**What stays after an own-device revoke (residuals, all accepted).**

1. **The revoked device still reads its own mailboxes**: the ciphertexts that contacts that had not yet learned
   the revocation encrypted to it (the F07 window). A locked device cannot sign the read; an unlocked one holds the seed
   anyway. This is what keeps unlinkability (section 3.1) and it is not new: no node-side refusal ever existed.
2. **The revoked device keeps the write grants the account received from contacts** until each contact rotates
   (a contact rotates for its own reasons: a block, a reset, its own device revoke). Until then it can write
   into the contacts' mailboxes with them (storage spam up to the per-mailbox blob and byte cap, section 4). Contacts that learned the
   revocation drop its sessions and refuse what it writes at the session layer (ADR 0011 §2.6); a contact that has not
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
   replaced without a rewrite of the wire format. The Phase 2 sealed-sender card re-checks jitter on the grant fan-out. The
   registration alone names nothing. Placement moved on 2026-11-08 (security-lead ruling SL-RULE-SLOTS Q3, user
   delegated: safest pick): that card is PS-1081, in M4 (Gate PS-057), before the v1 release gate, so "Phase 2" in this
   item reads M4.
6. **The grant for a sibling travels through the sibling's intro queue** (Q13): intro blobs are not replicated and expire after
   30 days, so a sibling that stays closed longer, or whose custodian node is gone, misses the push and gets the key by the
   `DENIED` fallback. The intro writes are account-named by design (2.7) and link no mailbox.

Why there is still no node-side refusal and no rotation by a contact: revocation protects against a device that is gone
and still locked (`docs/security/threat-model.md` §2.6). A locked device cannot sign a read proof or a write proof (`MK`
and the write keys it holds are inside SQLCipher). An unlocked one holds the seed of its account and has full authority:
a revoked key never becomes active again (spec §3.1; ADR 0011 §2.6, merge list, point 1), so it has to sign a `DeviceList` v+1 that lists
a **new** key of its own, and the account's other devices see that (the own-device change notice of PS-798, user decision 2026-10-30). The new
device is then an active device that gets grants like any other. A blob in the revoked device's own mailbox was
encrypted to that device by a contact who had not yet learned the revocation, so refusing the read at the node would
only hide a ciphertext the device can decrypt, during a window that ends when contacts learn the revocation (F07). The
protection that matters is that contacts stop encrypting to a revoked device, and that the remaining devices rotate. Abandoned mailboxes (revoked
or lost devices) keep their blobs up to the per-mailbox blob and byte cap; garbage collection of mailboxes nobody reads is open point
O3.

**Cost of a rotation**: one registration write per mailbox of the rotating device, submitted to its class U nodes
(replication does the rest), plus one grant-only message (4 KiB bucket) per device of every accepted correspondent. The registration record names
nothing, but each grant-only message is a `Put` with the clear v1 sender header (account and device), sent at about the
time of the registration (above, residual 5). An own-device revoke costs this once per remaining device and network, however many revocations were pending.

**In flight.** A grantee that writes with the old key after a rotation gets `DENIED`, keeps the message in its outbox,
reads its own mailbox (where the grant-only message arrives) and retries; if no new grant arrives by its next read, it
sends the message through the intro path (2.7), which the owner answers with a grant (for an accepted correspondent; for a
sibling, through the intro queues, 2.6). There is no grace period: a grace
would also serve the blocked contact and the revoked device.

### 2.7 A stranger's first message: the intro queue

**Where.** Each device has one intro queue per custodian node: a node that holds the device's one-time prekey pool,
that is, a node to which the active device key has published a prekey batch (ADR 0014 §2.6 rule 1). Its key is
`SHA-256("pigeon.intro-queue-key.v1" || account_id (32) || u8 device_id)`. The queue is account-linked by design
(1.3) and is never replicated, like the pool: a ticket exists only at the node that issued it, so a replica could not
check it. How a stranger reaches a custodian node is ADR 0014 open point O1 (the swarm card); the queue follows the
pool.

**Storage of its own.** Intro blobs are counted against an **intro storage budget** per network, separate from the
mailbox quota and never drawn from it: a validated, configurable node setting, default one sixteenth of the network
quota (user decision 2026-10-24, Q6). Inside it:

- **Per queue.** Each intro queue holds at most `max_blobs_per_mailbox` blobs (Q4) and at most
  `max(budget / 64, 1 MiB)` in bytes (with a 1 GiB quota: 1 MiB, that is 64 first messages of 16 KiB or 4 of 256 KiB).
  The 1 MiB floor is four largest blobs (user decision 2026-10-31, backlog audit Q1 option d): below a 64 MiB budget
  `budget / 64` would be smaller, and the sub-cap below could not admit one largest blob.
- **Per source prefix and queue (user decision 2026-10-30, backlog audit Q2).** One source prefix may hold
  at most `1 / d` of the queue's byte cap and `max_blobs_per_mailbox / d` blobs (rounded down) of that one queue, not
  yet confirmed. `d` is `--intro-prefix-queue-divisor`, 4 by default (a validated node setting, at least 2). One
  prefix therefore cannot fill a queue: without a restart, filling it takes at least `d` prefixes, whatever the quota
  (after `R` restarts a prefix holds at most its sub-cap plus `R x 256 KiB` of one queue, "After a restart" below and
  section 4). Setting validation
  refuses a `d` under 2, a `d` that leaves the prefix less than 256 KiB of the queue's byte cap (1 MiB / 4 at the
  default) and a `max_blobs_per_mailbox` below `d`. Like the share below, the sub-cap is released only on confirm or
  expiry, never on read, and it counts the linking queues too. The sub-cap is per (prefix, queue); the share below
  still bounds the sum over all queues.
- **Per source prefix (user decision 2026-10-24, Q11).** One source prefix (ADR 0014 §2.7, "Requester") may hold at
  most 1/64 of the intro budget at once, in bytes of intro blobs that it wrote and that are not yet confirmed, over every queue of the node,
  temporary linking queues included. The bytes are released only when the blob is confirmed or expires, never when it is read: a read does not delete the blob (spec §4.5), so a prefix that wrote into a queue of its own and read it without confirming would otherwise refill its share without limit. Without this
  cap one prefix could fill the budget by itself through queues of devices of its own that never read (the per-queue
  cap alone bounds one queue, not the number of queues). The node keeps the link from a prefix to its blobs **in
  memory only**, in a table of prefix to bytes and of blob to prefix and size; if an implementation prefers a
  persisted form it may store only a temporary node-local tag (a keyed hash under a random key that lives in memory
  and is dropped at restart), never the prefix on disk, so a stolen disk shows no blob-to-source link (ADR 0014 §2.7).
  A prefix that is at its cap is refused with the explicit "full" error of `PutIntro` (below) and nothing is deleted.
- **After a restart: the unknown-source share (user decisions 2026-10-30 and 2026-10-31, backlog audit Q2 option F).** The node never writes a prefix to disk, so after a restart it holds blobs whose writer it cannot name. The
  queue and slice totals are restored from the stored blobs, and the bytes of those blobs count as one
  **unknown-source share** `U`, which scales every allowance down: an allowance `cap` becomes
  `cap - min(U, cap - 256 KiB)`. It is applied to the share of a prefix over all queues (with the `U` of the whole node)
  and to its sub-cap in one queue (with the `U` of that queue), for both slices of the budget. An allowance never falls
  below one largest blob (256 KiB), so strangers are not locked out for the life of the restored blobs. `U` shrinks again
  as its blobs are confirmed, expire (at most 30 days) or are deleted with a key change; it is memory only and
  names no prefix. Temporary linking queues are not restored (their bundles are memory only), so only strangers' blobs
  make `U`. **Bound:** across `R` restarts within 30 days a prefix holds at most its cap plus `R x 256 KiB`
  node-wide, and at most its sub-cap plus `R x 256 KiB` in one queue (section 4 states what these allow).
  An allowance is `max(cap - U, 256 KiB)`, so once `U` is 768 KiB or more every prefix share of a 1 MiB cap is 256 KiB
  for as long as `U` lasts, which is up to 30 days (the PS-580 paragraph below counts what this means for a broadcast).
- **Linking reserve.** A slice of the budget, default 1/16 of it (user decision 2026-10-24, Q10; a validated,
  configurable node setting), is reserved for temporary linking queues (below): only their blobs draw on it, and they draw on nothing else, so strangers'
  queues can never consume it and linking can never consume the rest. With a 1 GiB quota the budget is 64 MiB and
  the reserve 4 MiB: sixteen provisioning blobs of 256 KiB (the validation floor below, 1 MiB, holds four). The per-prefix cap above applies to blobs in the reserve too (one prefix counts once
  over both slices); section 4 counts the source prefixes that fill the rest of the budget and the reserve.
  **Each live temporary queue earmarks 256 KiB of the reserve** (ADR 0025 §2.6.1 step 13 and R8): the
  node counts a queue for the larger of its stored bytes and 256 KiB, and the reserve admits a write of another queue, or
  a new temporary queue, only while the sum of those counts stays inside it. A temporary queue is therefore always
  sure of its one provisioning blob, whatever four prefixes at their share wrote into queues of their own, and a
  temporary queue the reserve cannot hold (256 KiB not free) is refused when it is published, not at `PutIntro` after
  the user typed the password. The earmark is memory only and ends with the queue (2.7, "Linking a device").
- **Validation floor.** Setting validation refuses an intro budget below 64 x 256 KiB (16 MiB), so that the per-prefix
  share, `budget / 64`, always admits one blob of the largest bucket (and the per-queue cap, `max(budget / 64, 1 MiB)`,
  four of them, so that the sub-cap `1 / d` admits one at the default `d` of 4); and a linking
  reserve below 4 x 256 KiB (1 MiB, which is 1/16 of that minimum budget), so that a few provisioning blobs fit. The
  default derived from a network quota under 256 MiB falls under the floor: the operator sets the budget explicitly
  or the node refuses to start.
- **Expiry.** An unread intro blob expires 30 days after the node stored it (user decision 2026-10-24, Q9) and is
  deleted with its index entry. The value matches libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE` (30 days, see ADR 0011): a session start left
  unanswered for 30 days is unusable anyway. This applies to intro queues only. Contact delivery mailboxes keep "no
  time-based expiry for messages": that spec §4.5 rule covers delivery mailboxes only (producer ruling, 2026-10-24),
  and an intro queue is not one.

**Journal residue.** Intro storage uses `secure_delete`, so the freed page content of a deleted or expired blob is
zeroed in `intro.db`. The rollback journal is not zeroed: SQLite unlinks it after a commit, so its pre-images can keep
old ciphertext in freed filesystem blocks until those blocks are reused. The blobs are sender-sealed ciphertext in
plain SQLite, the same posture as the mailbox store, and at-rest protection is the host's disk encryption (the node
adds no layer of its own; the guide, `docs/guide/node.md`, says the same).
The mailbox database `mailboxes.db` has the same four settings (`secure_delete`, rollback journal, `synchronous = FULL`,
`temp_store = MEMORY`), applied and read back at open by one shared function, so a deleted mailbox blob is not left in a free page
or a write-ahead log either.

When the budget, the reserve, the queue, the source prefix's part of the queue or the source prefix's share is full,
`PutIntro` is refused with an explicit error and nothing is deleted early (spec §4.5). A flood of intro writes can
therefore fill only the intro budget, and only from at least 60 source prefixes (without a restart, section 4), for at
most 30 days per blob unless the attacker keeps writing; it never refuses a contact's `Put` for lack of space, and strangers' queues never
take the space of a linking provisioning.

**Permission: a node-issued, single-use ticket.**

1. `ReserveIntro(account_id, device_id)` on the custodian. The node issues a ticket only when the **intro limiter**
   allows it. Three buckets are checked before any is charged: per requester per target device; per target device over
   all requesters; and per requester over all target devices. The first two are 10 per hour with a burst of 5, and
   200 per hour (user decision 2026-10-24, Q1), in buckets of their own; the third is 100 per hour with a burst of 20
   (user decision 2026-10-24, Q7), a validated node setting. The requester is the source
   prefix of the connection (ADR 0014 §2.7, "Requester"), never the `PeerId`. The ticket is an entry of the challenge
   store with the purpose "intro ticket" (2.4): 32 bytes from the challenge-nonce generator (ADR 0013 row 12), bound to
   the requester's authenticated `PeerId` (ADR 0018 §5), to the intro queue key, valid for the read-challenge time to
   live (default 30 s, spec §4.5) and counted in the store's limits. When the limiter refuses, when this node is not a
   custodian of that device, when the device or account is unknown and when the key is revoked, the answer is the same:
   no ticket, same shape. It reveals no more than the one-time prekey answer of ADR 0014 §2.11, except that a requester
   can tell, from its own request count and the tickets it had before, that it, or the target's budget, is over a limit.
   The two texts agree on what "no pool state" means: it is the one-time prekey count and the requester's rate state.
   Whether this node holds a device's bundle is public anyway, through `FetchBundle` (`NOT_FOUND`, ADR 0014 §2.11), so a
   ticket or `DENIED` shows a prober no more than that, at the request rate and with refusals uncharged (the row "Key
   custody" of section 4 states the rate).
2. `PutIntro(account_id, device_id, ticket, blob)` on the same connection. The node checks: the replica flag is absent
   (an intro write never has replica treatment); size cap; canonical decode; the blob at least the 16 KiB bucket (exactly
   16, 64 or 256 KiB once PS-033 criterion 3 pads to the bucket; until then, longer than the 4 KiB bucket); the ticket:
   an entry with the purpose "intro ticket", the same `PeerId`, the same queue key, not expired; it consumes the ticket,
   checks that the device's active key is still the one that made this node a custodian, applies in this order the queue
   caps (blobs and bytes), the source prefix's part of this queue (`1 / d` of the queue caps, with the unknown-source
   share of a restart taken off), the source prefix's share (1/64 of the intro budget, over all queues, with the
   unknown-source share taken off) and the intro budget (for a temporary linking queue, the linking reserve), and
   stores. The order is the one of `Ledger::admit` (`crates/node/src/intro/ledger.rs`). No signature is verified: the ticket is a lookup.
3. `ReadIntro(account_id, device_id, auth_proof, challenge_nonce)` by the device, after a challenge with the purpose
   "intro read" for the queue key, with an `XEdDSA` proof by the **device authentication key** that is the active
   holder of `device_id` in the node's join of the `DeviceList`s (ADR 0014 §2.4):

   ```text
   pigeon.intro-read.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id || nonce (32)
   ```

   The device key is the right key here because the queue is already named by the account: using it links nothing
   new, and it lets the node refuse a revoked key and purge its queue (2.6).

   **The intro confirm.** After a read, the device confirms the blobs it has processed with `ConfirmIntro(account_id,
   device_id, names, auth_proof, challenge_nonce)`: 1 to 64 names (the `SHA-256` of each blob, the names of the
   `ReadIntro` answer), strictly ascending, under the nonce of an "intro read" challenge of this node and a proof by the
   same device authentication key:

   ```text
   pigeon.intro-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || n names (32 each)
   ```

   The queue key is derived from `account_id` and `device_id` on both sides. The layout is the one of the linking
   confirm (ADR 0025 §2.8.3) under its own domain, so the domain is the only separator. The encoded request is at most
   3 004 bytes (2.12). The node side (the join lookup, the deletion, the release of the share) is PS-162's (2.11).

   **A queue with no owner key.** A `ReadIntro` on a queue that has no linking binding and no custodian key
   (an unknown account, a listed account whose prekeys this node does not hold, a revoked key, a lookup that failed) is
   verified against a **stand-in key** whose private half was dropped when the intro service was built (the pattern of the stand-in write key of 2.5
   and of the stand-in mailbox key of 2.4). It costs the same signature check as a bad proof on a queue that has an
   owner, and it answers the same `DENIED`, so the answer and the work do not tell a custodian from a node that is not
   one. The challenge is spent first in both cases, the verify runs outside the intro state lock, and the owner key is
   read again under the lock after it (no change between the two reads). Code: `ReadIntro` in
   `crates/node/src/intro/service/data_path.rs`; the equal work of the four cases (custodian, listed account without
   prekeys, unknown account, linking queue) is the gate of 2.14, test `a_read_intro_with_a_bad_proof_does_the_same_work_for_every_queue_owner`
   (`crates/node/tests/integration/constant_work.rs`).

**Padding of intro blobs.** A first message is at least the 16 KiB bucket (spec §4.5). Every other message sent
through an intro queue (a contact that lost its grant, the linking provisioning below) is padded to at least the 16
KiB bucket too, so the custodian cannot tell a stranger's first message from a known correspondent's fallback by its
size.

**Why this is the stranger's permission.** Anybody who knows an `AccountId` can be a stranger, so a stranger's
permission cannot rest on a secret it lacks; it rests on a scarce, rate-limited issuance that is checked before any
byte is stored and that is spent by one write. It is not "the id is the capability": knowing the account and device
gives a ticket only within the limits, and a ticket admits one blob into the intro queue, never into a contact mailbox.

**After the first message.** The recipient decrypts, verifies the records (decrypt-then-bind, ADR 0011 §2.6) and
shows a message request. If the user accepts, the device sends a grant-only message to every active device of the
sender (2.5) and the sender becomes a correspondent who writes to the contact mailbox; a reply on the bound session
carries the grant as well. The sender's own first message carries the sender's grant, since the sender chose the
recipient, so the reply can go straight to the sender's contact mailbox. Until the recipient accepts, every further
message from the stranger needs a new ticket. A blocked or unaccepted sender stays on the intro path, bounded by the
limiter; the client drops what it does not want (by the clear sender header in v1, after decryption once sealed sender
exists). The node cannot enforce a block on the intro path without learning the sender, which sealed sender will hide;
this residual is stated in section 4. A message from a device of the recipient's own account is never a message
request: in v1 it is an own-device grant batch, which the device accepts or drops by the rules of ADR 0025 §2.8.6.

**A contact that lost its grant.** A correspondent's device with no valid grant (never received one, or `DENIED`
after a rotation and no new grant by its next read) sends through the intro queue with a ticket, padded as above. The
owner device answers a message that passes decrypt-then-bind from an accepted correspondent's device with a grant-only
message (2.5). A blocked contact gets no answer.

**Many first messages from one requester: what the limiter delivers (the seal-only broadcast).** One requester
can need many tickets at once. The seal-only first message of ADR 0022 §2.4 item 3 goes to every active device of every
contact, and it goes through the intro queue wherever the contact's write grant does not work (the contact rotated the
write key away, or the device never gave the sender one). Nothing in this section changes for it: to the node it is a
stranger's first message (the blob is opaque and no signature is verified, so the node cannot tell it from another),
it takes a ticket from the same three buckets and it counts against the same prefix share. A contact device whose
grant works is written with `Put` and takes no ticket, so the table below counts only the devices that fall back.
Two limits apply to one source prefix at one custodian node, and they are separate:

1. **Tickets (the third bucket, Q7).** A token bucket with capacity `B` = 20 that refills at `R` = 100 per 3 600 s, one
   ticket per 36 s. From a full bucket, the most tickets issued in an interval of length `T` seconds is
   `B + floor(R x T / 3 600)`, so at most 20 + 100 = **120** in the first hour (the 120th at the last second of it).
   `n` fallback sends need `max(0, n - B) x 36` seconds. A ticket is charged when `ReserveIntro` issues it: one that
   `PutIntro` does not spend within its 30 s, or that `PutIntro` refuses, is lost.
2. **The prefix share (Q11).** At most `max(budget / 64, 256 KiB)` bytes of unconfirmed intro blobs over all queues at
   the node, with `budget` = quota / 16 by default, so quota / 1 024. A seal-only blob is padded to the 16 KiB bucket
   (2.7, "Padding of intro blobs"), so the share holds `quota / 16 MiB` of them (64 at the 1 GiB quota of the example above; 16 at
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

**After a restart (finding F2 of SL-PS820, INFO).** The table holds for a node whose intro queues hold nothing from
before its last start. With `U` of 768 KiB or more restored (2.7, "After a restart"), the share of every prefix is 256 KiB
whatever the quota: a sender that falls back to the intro queue delivers 16 seal-only blobs of 16 KiB per custodian
node, not 64, until the restored blobs are confirmed or expire, up to 30 days. This tightens a legitimate broadcaster
and an attacker alike, and the retry pacing of ADR 0022 §2.4 item 3 (a full queue backs off 5 min doubling to 30 min)
already covers it. The table is unchanged: it states the default node in steady state.

With `m` custodian nodes holding `n_1 ... n_m` of the devices, the buckets are per node and in memory, so the total is
the sum of `min(n_j, 120, share_j)`; the table does not rely on that spread. Users behind one address, a shared
proxy or carrier-grade NAT share one bucket with everyone else there (ADR 0014 §2.7, "Requester"), so the table is a
ceiling. A refusal of `ReserveIntro` is the one `DENIED` answer for every reason (above), so the answer does not tell a
full bucket from a device the node does not serve; ADR 0022 §2.4 item 3 states what the sender does with that.

**Q7 and Q11 are not changed by this paragraph, and nothing here asks the node to treat a seal-only blob differently:**
a node that could tell it apart would give every stranger the same exemption, and a node cannot (the blob is opaque).
A change of these values for the broadcast is a user decision; the options and their risk are in ADR 0022 §2.4 item 3.

**Linking a device (flow F06; requirement on PS-024 and ADR 0014 O3).** The new device has only a temporary identity
and no `DeviceList`, and the QR or text code holds no secret (user decision 2026-10-23, spec §3.2). The path keeps
that decision:

1. When the new device publishes its temporary bundle at the node of the QR (how is ADR 0014 O3, PS-024), that
   publication also opens a **temporary intro queue** at that node, keyed by the same rule with the temporary
   `AccountId` and device id, and bound to the device authentication key that the temporary bundle carries and signs
   with (in place of a `DeviceList` join). The node accepts the temporary bundle, and with it the queue's key binding,
   only when it is signed under the identity key whose hash is the temporary `AccountId` (ADR 0001 §2.9), so nobody
   can open or bind a temporary queue for an `AccountId` whose key it does not hold (requirement on PS-024 and ADR 0014
   O3, closed by ADR 0025). The queue lives as long as the temporary bundle (the 2 minutes of the QR plus a grace the
   linking card fixes: ADR 0025 §2.6.3, LV1)
   and is deleted with it. Its blobs draw on the linking reserve only, with the per-queue caps.
2. After scan, check, confirm and the password or presence gate, the existing device takes a ticket with
   `ReserveIntro` under the same limiter and purpose rules, and puts the provisioning message (a libsignal message to
   the temporary identity, padded to exactly the 256 KiB bucket, ADR 0025 §2.8.1 and LV8, confirmed by the user on
   2026-10-25) with `PutIntro`. Everything it needs to find the queue (the node
   address, the temporary `AccountId`) is public in the code; nothing secret is added.
3. The provisioning carries the existing device's write grant and every grant the account received (2.5, "Received
   grants are account-wide"), so the new device writes its answers of linking step 3 to the existing device's
   mailbox, as an own device, and writes to every correspondent with a normal `Put`. Residual (ADR 0025 §2.8.4, which
   keeps this path for the one step-3 reply): the node that stores the existing device's mailbox learns from the clear
   header that the temporary identity wrote there, when, and from which address. The header names the temporary identity,
   not the account, so this is not the link that ADR 0025 rejected as C3 (a write into the new device's mailbox).
4. The new device reads the temporary queue with `ReadIntro`, proven by the temporary bundle's device key.

Residual: anyone who sees the QR can also write into the temporary queue for its 2 minutes, within the limiter; the
new device accepts only a provisioning that passes the linking checks (spec §3.2), so spam can only delay linking,
and the user starts again with a new QR. An attacker that publishes temporary bundles of its own and fills their
queues can hold the linking reserve of one node for as long as it keeps publishing and writing (each queue dies with
its bundle). Four source prefixes at their share of 1/64 hold all of a default reserve (1/16 of the budget) that is
not earmarked: an invitation the node already admitted keeps its 256 KiB, and the next invitation is refused at publish
(`QUOTA_EXCEEDED`) before the user types anything (ADR 0025 R8). The intro limiter bounds their rate, PS-024 allows at most 2 live temporary bundles per source prefix per node and
rate-limits the publication of temporary bundles per requester prefix (requirements), and the user can show a QR for
another node.

### 2.8 Replay window and confirm floor

- **At the edge.** A `Put` without replica treatment must carry a timestamp within `W` of the node's clock (2.5
  step 4). A proof is therefore usable from a client connection only for `W` after it was made; only the nodes that saw
  it could replay it (the transport is encrypted), and they meet the checks below.
- **Duplicates.** A node refuses to store a second blob with the same digest in the same mailbox while the first is
  stored (answered as applied).
- **Confirm time and floor (requirement for PS-162).** The confirm, `ConfirmMailbox(mailbox_id, confirm_ts, digests,
  signature)`, signed by `MK`, carries `confirm_ts`, the reading device's clock in milliseconds, inside the signed
  bytes, with 1 to 64 blob digests (the `SHA-256` of each blob, the digest its write proof signs, 2.5), strictly
  ascending:

  ```text
  pigeon.mailbox-confirm.v1 || mailbox_id (32) || u64 BE confirm_ts || u8 n || n digests (32 each)
  ```

  It is self-certifying and carries no node peer id and no nonce (2.11), so the replicas apply the same confirm; the
  encoded request is at most 2 960 bytes (2.12). A replay is seen only by nodes (the transport is encrypted) and is
  idempotent: the floor only rises and a digest already in the confirmed set stays there, so it needs no residual row. A node refuses a confirm with `confirm_ts` more than `W` in
  its future. Each accepted confirm moves the mailbox's floor to `max(floor, confirm_ts - 2 W)`. Since
  `confirm_ts <= confirm_node_time + W`, the floor is at most `confirm_node_time - W`, and every later `Put` without
  replica treatment carries a timestamp of at least `now - W >= confirm_node_time - W`: **no fresh client write is ever
  below the floor**, whatever the clocks of the reader and the node. The floor applies to `Put`s without replica
  treatment only.
- **Confirmed set.** A node keeps the digest of each confirmed blob until both (a) the floor has passed the blob's
  timestamp and (b) the **repair horizon** `H` has passed since the confirm (7 days, user decision 2026-10-24, Q8,
  until the swarm card fixes its repair period). A `Put` whose digest is in the set is refused, with or without
  replica treatment. So a confirmed blob cannot be stored again from a client connection at all, nor by replication
  within `H`.
- **Cap of the confirmed set.** Per mailbox the set holds at most `max_blobs_per_mailbox` entries; when it is full,
  the oldest entry is dropped first, and the set's bytes count against the per-network quota (spec §4.4). A reader
  that confirms many blobs fast therefore cannot grow node state without bound. An entry dropped before `H` only
  reopens the late-duplicate case below for that blob (client writes are refused by the floor once it has passed the
  blob's timestamp).
- **Late replicas.** A replica `Put` is never refused by the floor: an unconfirmed blob that reaches a node late (a
  partition, a repair after an outage) is stored, so replication lag loses nothing. A confirmed blob that reaches a node
  by replication more than `H` after its confirm is stored again; the reading device sees a duplicate (libsignal
  refuses a used message key and the client drops a digest it already processed), confirms it again, and the per-
  mailbox cap bounds the cost. Senders keep their rule: a message without an encrypted acknowledgement is sent again.
- **Future timestamps.** Refused beyond `now + W` everywhere, so a writer cannot place a blob above every future floor.
- **Bounds.** The floor is 8 bytes per mailbox; the confirmed set holds about 40 bytes per blob confirmed in the last
  `max(3 W, H)`, at most `max_blobs_per_mailbox` entries per mailbox (about 400 KB at 10 000).
- **Intro tickets** are single use and live for the challenge time to live; there is nothing to replay.
- **Registration records** are version-bound with a floor that outlives the registration (2.3).

### 2.9 Randomness

Values of the ADR 0013 §3.3 inventory:

| Value | Length | Rule | `S` / `X` | Domain | `context` |
|---|---|---|---|---|---|
| Mailbox key `MK` | 32 | Hedged; a profile is always unlocked when a mailbox is made (ADR 0013 row 26: an OS-only key is never a `MailboxKey`, the stand-ins are their own types) | `HK` / — | `pigeon.random.mailbox-key.v1` | u64 BE process start time (ms) ‖ u64 BE process counter (a value made many times, §3.2) |
| Write key `WK` | 32 | Hedged (ADR 0013 row 27: an OS-only key or a key read from a grant is never a `MailboxWriteKey`) | `HK` / — | `pigeon.random.mailbox-write-key.v1` | the same |

The mailbox id is not drawn, it is derived from `MK_public` (ADR 0013 row 10, `pigeon.random.mailbox-id.v1`, is
withdrawn). The intro ticket uses row 12 (the challenge nonce) unchanged. The `Put` timestamp and `confirm_ts` are
read from the clock port, not drawn.

### 2.10 Strings for the registry (follow-up registry card)

The strings of this ADR are held by the registry of `pigeon.` strings (ADR 0001 [A4]; the signing domains are in
`crates/proto/src/signing_domains.rs`) and, for the HKDF infos, by ADR 0013.

| String | Bytes | Kind | Use |
|---|---|---|---|
| `pigeon.mailbox-id.v1` | 20 | hash prefix | Mailbox id = `SHA-256(prefix \|\| MK_public (33))` (2.1) |
| `pigeon.intro-queue-key.v1` | 25 | hash prefix | Intro queue key and challenge subject = `SHA-256(prefix \|\| account_id (32) \|\| u8 device_id)` (2.7), also for the temporary identity of linking |
| `pigeon.mailbox-keys.v1` | 22 | signing domain (**mailbox key**, new key kind) | Registration record (2.3) |
| `pigeon.mailbox-read.v1` | 22 | signing domain (mailbox key) | Read proof (2.4) |
| `pigeon.mailbox-put.v1` | 21 | signing domain (**mailbox write key**, new key kind) | Write proof (2.5) |
| `pigeon.intro-read.v1` | 20 | signing domain (device auth key) | Intro-queue read proof (2.7), by the active device key or, for linking, the temporary bundle's device key |
| `pigeon.mailbox-confirm.v1` | 25 | signing domain (mailbox key) | Mailbox confirm (2.8), self-certifying (ADR 0001 [A32]) |
| `pigeon.intro-confirm.v1` | 23 | signing domain (device auth key) | Intro confirm (2.7), node-bound, by the active device key (ADR 0001 [A32]) |
| `pigeon.random.mailbox-key.v1` | 28 | HKDF info | Hedged `MK` (2.9) |
| `pigeon.random.mailbox-write-key.v1` | 34 | HKDF info | Hedged `WK` (2.9) |
| `pigeon.store.received-write-key.v1`, `pigeon.random.received-write-key-nonce.v1` | 34, 41 | AEAD associated data, HKDF info | Seal of a key read from a grant (2.2, 2.5; ADR 0001 [A30]) |
| `pigeon.mailbox-get.v1`, `pigeon.mailbox-register.v1` | 21, 26 | signing domain (device auth key) | **Retired**: stay registered (old signatures exist), never signed again |
| `pigeon.random.mailbox-id.v1` | 27 | HKDF info | **Withdrawn** (2.9); stays registered so no other card takes it |

The two confirm domains (by `MK`, and by the device key for intro blobs) are registered (ADR 0001 [A32]). The grant
record and the challenge purposes are not signed strings and need no registry row. The grant record has no string at
all, only its version byte, which is `1`, and its network id, which is 1 to 255 bytes with the empty id refused (2.5);
`crates/crypto/src/write_grant.rs` (`WRITE_GRANT_VERSION`, `WriteGrantError::EmptyNetworkId`) holds both.
The local record name of a stored grant (`grant.v1.<sender device address>.<network id>`) is a store key, not a signed or
hashed string, and needs no registry row either; the rules the store applies to it are in 2.5, "What the store enforces
for a received grant".

Checked for the registry rules (ADR 0001 [A4]): the six signing domains of this ADR (the four above and the two
confirms) are prefix-free against each other and
against every registered or proposed domain (`pigeon.mailbox-get.v1`, `pigeon.mailbox-register.v1`,
`pigeon.device-bundle.v1`, `pigeon.prekey-batch.v1`, `pigeon.handle-entry.v1`, `pigeon.identity-doc.v1`,
`pigeon.device-list.v1`, `pigeon.profile.v1`, `pigeon.governance-op.v1`, `pigeon.mls-binding.v1`,
`pigeon.rendezvous-envelope.v1`, and the proposed `pigeon.session-binding.v1` and `pigeon.signal-listen.v1`); every
string is distinct from every other; all start with `p` (`0x70`), never a libsignal key-type byte. The two new key
kinds get their own lists (`MAILBOX_KEY_SIGNING_DOMAINS`, `MAILBOX_WRITE_KEY_SIGNING_DOMAINS`) with the rules of the
device auth key (each key signs only its registered domains; prefix-free against every other list), as [A19] did for
the node network key. ADR 0012 §2.2 gets rows for the new domains, the two hash prefixes and the protocol id of 2.12. The mailbox confirm
differs from `pigeon.mailbox-keys.v1` and `pigeon.mailbox-read.v1` at byte 15 (from 0); the intro confirm differs from
`pigeon.intro-read.v1` at byte 13 and from `pigeon.linking-confirm.v1` at byte 7.

### 2.11 Requirements this ADR places on other cards

- **PS-162 (read and confirm).** The confirm of a mailbox is signed by `MK`, not by the device key, carries
  `confirm_ts` inside the signed bytes, is refused beyond `now + W`, and moves the floor and the confirmed set of 2.8;
  it is self-certifying (not node-bound) so replicas can apply it. The confirm of intro blobs is signed by the device
  key under the node's join (or, for a temporary queue, the temporary bundle's key, `ConfirmLinkingIntro`). Both
  domains are registered and both wire requests exist (2.7, 2.8, 2.12); the node answers them `DENIED` until PS-162
  builds the node side: the registration lookup, the time window, the floor and the confirmed set, the deletion.
- **PS-124 (replication of registrations).** Replicates the registration record of 2.3 with its version floor, on
  connections with replica treatment (2.5). A conflicting key for one id cannot exist (2.1); the conflict to handle is
  between versions (higher wins, floor).
- **The swarm card.** Defines which public-network peers get replica treatment for a mailbox key (2.5); replicates
  blobs with their stored proofs; a replica applies 2.5 without the lower timestamp bound and without the floor, with
  the confirmed set and the repair horizon `H` of 2.8. A blob signed by a write key that the replica already knows as
  superseded is refused there and stays on the nodes that took it before the rotation (residual, section 4).
- **PS-024 (linking) and ADR 0014 O3.** The temporary bundle's publication opens the temporary intro queue and fixes
  its key binding and lifetime (2.7, "Linking a device"); the node accepts the temporary bundle and the queue binding
  only under the identity key whose hash is the temporary `AccountId`; publication of temporary bundles is
  rate-limited per requester prefix, with at most 2 live temporary bundles per source prefix per node (user decision
  2026-10-24, Q10); temporary queues draw on the linking reserve only, and their blobs count in the writing prefix's
  share (2.7). The provisioning carries the
  existing device's grant and every received grant of the account, and an account with more than fit in one blob
  sends the rest through the new device's intro queue after linking step 4 (2.5, "Received grants are account-wide";
  ADR 0025 §2.8.6); the new
  device then sends its own grant to each correspondent device by `Put` (2.5).
- **The rotation after an own-device revoke (sdk and core, user decision 2026-10-30).** Implements 2.6 (the pending mark
  and its rules, the delay of Q12, and the grant of each rotated mailbox to the active siblings, Q13): the registration
  goes on class U and the grants on class N connections (2.13), and the grant-only messages go to the devices of the
  verified `DeviceList` as it stands at the rotation. Tests that must fail: a rotation before the deadline; a second
  delay draw; a grant to the revoked device; the registration and the `DeviceList` fetch on one connection; a lost mark
  after a restart; a device whose own key is revoked drawing a mark; a replayed stale list drawing a mark again (set
  compare, not version); the signing device of a revoking list drawing no mark; a revocation learned before the deadline
  not joining the mark, one learned after it not starting a second round with its own draw, or a key marked rotated for
  by a rotation that began before it was learned; a clock set back that holds the deadline later than now plus 48 h; a
  delay draw with modulo bias. For the siblings (Q13): a grant to a sibling that the verified `DeviceList` does not list
  active; a sibling grant written into a mailbox instead of the intro queue; a sibling grant accepted from a device that
  is not an own device or from a session below provenance `0x02`; the `DENIED` fallback not answered. It adds no
  grant-timing decoupling (Q14, accepted until the sealed sender of M4, PS-1081).
  The delay draw is a new use of randomness: the card registers it in ADR 0013 (and its info string in ADR 0001 [A4] if it derives one) in the same change.
- **Node intro card (`ReserveIntro`, `PutIntro`, `ReadIntro`, intro confirm).** Implements the intro storage of 2.7:
  the budget with its validation floor, the per-queue byte cap (`max(budget / 64, 1 MiB)`), the per-(prefix, queue)
  sub-cap of `1 / d` of it, the per-source-prefix share of 1/64 of the budget
  over all queues (kept in memory only, released on confirm or expiry, never on read), the unknown-source share of a
  restart, the linking reserve, the 30-day expiry
  and the three-bucket limiter. Tests that must fail the write (spec §7.3): a queue over its byte cap; one prefix over
  its sub-cap of a queue, so that it cannot fill the queue; a prefix over
  its share through many queues; a restart that gives a prefix more than its cap plus 256 KiB; the share counted across the linking reserve and the normal slice; the earmark of the linking
  reserve (a queue is counted for the larger of its stored bytes and 256 KiB; four prefixes at their share cannot take the earmark of
  an admitted temporary queue; an invitation is refused when 256 KiB is not free; a close and the end of a grace give the earmark back); a share released
  by confirm and by expiry (and a write accepted again), and after a read without a confirm the share stays held and a write over the share is refused; no prefix in any file of the node's data directory
  after a run of intro writes (scan); the reserve refused to strangers' queues and the rest refused to linking
  queues; a budget below 64 x 256 KiB and a reserve below 4 x 256 KiB refused by setting validation; a budget full at
  its limit leaves a contact `Put` unaffected.
- **Own-device sync (Phase 2 card).** Copies a grant received by one device to the account's other active devices,
  under the accept, strip, SQLCipher and no-logging rules of 2.5.
- **O3 (garbage collection).** Keeps the version tombstone of a removed registration (2.3).
- **PS-033.** Its criterion 2 is the write checks of 2.5 and 2.7; its
  criterion 3 (the outer pad to the exact bucket) makes the bucket checks of 2.5 and 2.7 exact.

### 2.12 Wire and migration

- **Protocol.** These changes alter the meaning of `Register`, `Get` and `Put`, so they are a new protocol id,
  `/pigeon/mailbox/1` (package `pigeon.mailbox.v1`, file `crates/proto/proto/mailbox_v1.proto`), by ADR 0012 V10 ("a new package version and protocol id for any
  change of meaning"). It keeps one request and one response per stream and the limits of `pigeon-proto`. It adds
  `ReserveIntro`, `PutIntro` and `ReadIntro`; `ChallengeRequest` takes a purpose ("mailbox read", "intro read" or "linking close"; "intro ticket" is refused, 2.4) and a
  32-byte subject (a mailbox id or an intro queue key); `KEY_CONFLICT` disappears (an id cannot have two keys); a
  timestamp refusal carries the node's time. Inside `/1` it carries the two confirms: `ConfirmMailbox` (request field
  12, response field 14; at most 2 960 bytes: mailbox id, 64 digests, signature and framing) and `ConfirmIntro`
  (request field 13, response field 15; at most 3 004 bytes: account id, device id, 64 names, proof, nonce and
  framing), both caps applied from the first byte before protobuf reads anything; both answers are empty and say
  nothing about whether a named blob was stored. The intro requests ride on the mailbox protocol, not on
  `/pigeon/directory/0`, because a first message above the 16 KiB bucket (64 or 256 KiB, spec §4.5) does not fit the
  directory's 64 KiB message cap. Blobs above 64 KiB move to the data plane with PS-031, intro blobs included.
- **Migration, and `/pigeon/mailbox/0`.** v1 is a greenfield (spec §0: no data migration, no compatibility with
  current formats) and nothing is released, so there is no live data to carry. `/pigeon/mailbox/0` is removed, not run
  side by side: its protocol id, node handler and codec, `mailbox.proto` and the generated types do not exist, so a dial
  to it fails as an unsupported protocol; the two retired signing domains stay registered (ADR 0001 [A21]). The node's
  mailbox registry has a schema of its own; a node that opens a database with an older schema drops the old
  registrations and their blobs (development data only) and logs it once at warn level. The step from schema 2 to
  schema 3 drops the blobs stored without a write proof and keeps the registrations and tombstones; its warn line says
  so and carries only counts. Clients register a new mailbox per network with a fresh `MK` and `WK` at their next start,
  and the contact card carries the `AccountId` (and node addresses), not a mailbox id: the first message goes through
  the intro path. A messenger can register only a fresh mailbox key, never the device key (guard follow-up,
  section 8).

### 2.13 Connections: the two-connection rule (amends ADR 0018 §3.1 item 2)

ADR 0018 §3.1 item 2 made one connection per node carry every protocol, and §4.2 showed that a connection links all
its requests. With the device key out of the mailbox, the connection would become the strongest link left. So:

- **Class U (own, unnamed):** requests that prove possession of a key only this device holds and that name no account:
  `Register`, `Challenge` with the purpose "mailbox read", `Get` and confirm of the device's **own** mailboxes, and
  signal `Listen` (ADR 0015 §2.3).
- **Class N (named or outbound):** everything else: directory requests, `ReserveIntro`, `PutIntro`, `Challenge` with
  the purpose "intro read" (its subject is derived from the account), `ReadIntro` and intro confirm, `Put` into other
  mailboxes (in v1 the clear envelope header names the sender), signal `Send`; and the linking requests of ADR 0025
  §2.5: `PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking` and `Challenge` with the purpose "linking close".
- **Rule.** A client never sends class U and class N requests on the same connection. Each connection has its own
  fresh `PeerId` (ADR 0018 option A). A client that holds mailboxes in several networks uses separate connections per
  network anyway (each network is its own libp2p instance, spec §4.2).
- **Default (user decision 2026-10-24, Q3).** When at least two nodes of the network are reachable, the client sends
  class U and class N to different nodes, so that no single node sees both from one address; it uses one node for both
  only when one node is reachable.
- **Cost.** At most two connections per node per device instead of one. Each counts towards the per-prefix share of
  16 (spec §4.5); class N connections are short-lived (opened for a request, closed when idle). A household of many
  devices behind one IPv4 address uses twice the slots it used before (Q5).

### 2.14 Cost per write on the node

Symbols: `B` the blob size (up to 4 096, 16 384, 65 536 or 262 144 bytes); `t_dec(B)` the bounded read and protobuf
decode; `t_reg` one registration lookup; `t_sha(B)` SHA-256 over the blob; `t_xv` one `XEdDSA` verification
(libsignal); `t_dup` one digest-set lookup; `t_q` the quota check (the blob count, the byte cap of the mailbox and the node total for a
contact `Put`; the intro budget for intro writes); `t_w(n)` one
transactional write of `n` bytes; `t_tk` one ticket lookup and removal in the challenge store; `t_pq` the queue caps, the source prefix's part of the queue and the source prefix share (a few
in-memory lookups, 2.7); `t_rl` the three intro buckets; `t_cust` one custodian lookup (the read of one pool row, the decode of the stored join, or of the stand-in join of 4 devices when there is none, and the look-up of the device in it; made under the intro state lock).

| Operation | Accepted | Refused at the cheapest point |
|---|---|---|
| Contact `Put` (edge or replica) | `t_dec(B) + t_reg + t_sha(B) + t_xv + t_dup + t_q + t_w(B + 72 + 32)` | replica flag without treatment, size: the bounded read only; timestamp: `t_dec(B)`; unknown id: `t_dec(B) + t_reg`; bad or superseded key: `t_dec(B) + t_reg + t_sha(B) + t_xv` |
| `ReserveIntro` | `t_dec + t_cust + t_rl + t_tk` (insert, one nonce draw) | every refusal (over a limit, not a custodian, unknown or revoked device, a linking queue over a limit): `t_dec + t_cust + t_rl`. A challenge store that cannot insert (limits of zero, an expiry that does not fit, a random source that fails) costs the accepted work without the insert: node-wide, so it tells nothing about one device. The order is the custodian lookup, the limiter, the ticket, the charge; both answers are read before either refuses |
| `PutIntro` | `t_dec(B) + t_tk + t_pq + t_q + t_w(B)` (no signature) | bad ticket or wrong purpose: `t_dec(B) + t_tk`; queue cap, source prefix part of the queue or source prefix share: `t_dec(B) + t_tk + t_pq` |
| Registration | `t_dec + 2 x key form + SHA-256(33) + t_xv` outside the store mutex, then `t_w(138)` under it (an insert or a replace only; `t_w` is bound by the fsync of the commit, `synchronous=FULL`) | size, protobuf or a key not canonical: before the signature (`t_dec`, at most `2 x key form`); a bad signature: `t_dec + 2 x key form + SHA-256(33) + t_xv`, no lock, no floor read, no transaction; a version at or below the floor, a tombstone, the held version with other bytes, a repeat and `REGISTRATION_CLOSED`: that plus one primary-key read of the floor under the mutex and no write transaction; `QUOTA_EXCEEDED`: the accepted work without the write, that is that plus one primary-key read of the floor under the mutex and, for the mailbox quota, one `PRAGMA data_version` read and the kept count (the count was a `SELECT COUNT(*)` scan under the store mutex, `T_count(N)`, which grew with the number `N` of registered mailboxes; PS-1105 keeps it), or, for the per-mailbox commit bound, one in-memory lookup; no scan and no write transaction (2.3, 2.5 equal work). A request over the rate of its source prefix costs `t_dec` and one in-memory lookup on the swarm loop and nothing else |
| Read (`Get`, `ReadIntro`) | one `t_xv` per read plus the challenge | `ReadIntro` on a queue with no linking binding and no custodian key is verified against a stand-in key whose private half was dropped (2.7), so it costs the same signature check and answers the same `DENIED` as a bad proof on a queue with an owner. `ReadIntro` with a bad proof costs the same for a custodian queue, an account the node lists without holding its prekeys, an unknown account and a linking queue: a miss reads one pool row and decodes a stand-in join of 4 devices (`StandInDeviceJoin`), and a linking queue makes the same lookup; the four medians are within 0.5 to 1.1 us of each other in release (127 to 128 us, one signature check 24 us) and within 3.3 us in debug (956 us, signature check 183 us). **The gate is equal operation counts, not a time bound (user decision 2026-10-28, conditions from the security-lead review SL-PS653R1):** the four cases do the same signature checks, canonical key checks and hashed bytes, read from `pigeon_crypto::work_count`, and `crates/node/tests/integration/constant_work.rs` fails on any difference of one count (it sees a missing or an extra signature check, key check or hashed byte, however small its time; it does not see a difference in the cost of one operation or in uncounted work). The equality holds under these conditions: (a) a join of `StandInDeviceJoin::TYPICAL_DEVICE_COUNT` = 4 entries, the size of the stand-in; at another size the decode costs one canonical key check per entry and the counts differ, which is the residual (about 24.5 us per device per bad-proof `ReadIntro` in release, one lookup: a bad proof is refused before the second one; measured with real joins, a hit costs 54 us at 1 device, 79 us at 2 and 127 us at 4, so an account with 1 or 2 devices is 73 or 49 us cheaper than the 127 us miss); (b) a warm identity-key cache: a lookup of a stored account whose keys are not in the cache runs `VerifiedIdentityDoc::verify`, for a custodian or a listed account only, and counts more. The cache is cold in two cases: after a restart, and at run time when `remember()` (`crates/node/src/records/identity_doc/sqlite.rs`) clears it on reaching `KEY_CACHE_ENTRIES` = 4096, so a prober can flush it by cycling 4 096 stored accounts. This residual is accepted because the fact it shows, that the node stores the account, is already public through `FetchRecord` (ADR 0014); (c) the work that is not counted: the database row reads (a custodian queue reads the `device_lists` row and the pool row; an unknown account and a linking queue read the `IdentityDoc` row, a miss, and 2 pool rows), the copy and `peek` of the `StandInListRecord`, and the cost of each operation, which stay an on-demand measurement for a human and not an assertion. A gap of 12.7 to 13.7 us in debug has no root cause found and is not attributed to the cache or the heap layout; (d) a linking queue makes the same custodian lookup and drops its answer (`queue_owner` in `intro/service.rs`), so its map hit adds no residual. This is accepted: join presence is already public through `FetchRecord(DeviceList)`, and the lookup still cannot tell a custodian from a listed account without prekeys (`crates/node/tests/integration/constant_work.rs`) |

**`ReserveIntro` equal work.** `IntroService::reserve` (`crates/node/src/intro/service/reserve.rs`) makes the custodian lookup first, under the intro state lock as `ReadIntro` does (a lookup before the lock would leave a revocation window up to the ticket), then reads the limiter, and refuses only after both answers are known; so a limiter refusal, the refusal for a device the node holds no prekeys for and the refusal for an unknown account all pay `t_cust`, which an accepted request pays too. Before, the limiter ran first and a limiter refusal cost one lookup less than the refusal of an unserved device, so the response time told an exhausted bucket from a device this node does not serve. The invariants stay: a ticket is issued only after the limiter said yes, the limiter is charged only after a ticket was issued, and every refusal is the same `DENIED`. The lookup of a refusal reads reader connections only and never waits on the writer, and an unserved device already paid it on every request without charging a bucket, so the per-request ceiling (request rate times one lookup) does not change. The gate is equal operation counts, as for `ReadIntro`: `crates/node/tests/integration/constant_work.rs` pins a ticket on a custodian queue at 0 signature checks, 4 canonical key checks and 58 hashed bytes (the queue key: 25 + 32 + 1), and requires the refusal over the burst of the queue, the refusal over the burst of the source prefix (for a custodian queue, an unserved device, an unknown account and a linking queue), the refusal for a listed device without prekeys and the refusal for an unknown account to equal it, and a ticket on a linking queue too. The limiter, the nonce draw and the charge are in-memory work and are not counted. Condition (a) of the `ReadIntro` row (a join of 4 entries) applies to this row too: for a custodian whose join has another size the lookup of its queue costs one canonical key check per entry more or less than the lookup of an account without a join, with the same accepted residual (join presence is public through `FetchRecord(DeviceList)`); conditions (b) and (d) do not enter (the lookup reads no identity key), and the uncounted row reads of condition (c) stay uncounted.

The quota check `t_q` of a `PutIntro` into a temporary queue reads two in-memory totals (the stored bytes of the reserve and the
unused part of the earmarks, kept as one running sum), so the earmark of 2.7 adds no walk over the queues and no store read to it. A
publish of a temporary bundle that the reserve cannot hold is refused at step 11 of ADR 0025 §2.6.1 with the same one in-memory lookup
as the global cap, before any signature.

Compared with a `Put` that checks no permission (`t_dec(B) + t_q + t_w(B)`), an accepted write adds one SHA-256 over the blob and one `XEdDSA`
verification; a refused write without the key costs at most the same and **stores nothing**. Worst case per connection: the request rate (10 per second) times the most expensive refusal, so per node
`512 x 10 x (t_dec(262 144) + t_sha(262 144) + t_xv)` per second at the connection limits.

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
without the decode): 159 us. The worst case of the formula at the defaults of 512 connections and 10 requests per second is
`512 x 10 x (t_dec + t_sha + t_xv)` = `5 120 x 322 us` = **1.65 CPU-seconds per second**, which is about a quarter of the six
CPUs of the measuring machine and is bounded by the request rate and by the connection limits. The rate check comes
after the bounded read and the decode, so an over-rate request still costs `t_dec` and is dropped before the registry
lookup, the hash and the verification; the decode is paid for every request that reaches the node. The bound therefore
also needs bandwidth: 5 120 requests per second of 256 KiB are about 10.7 Gbit/s of incoming traffic, which is what
reaching 1.65 CPU-seconds per second takes. With 4 KiB blobs (the smallest bucket) the same request count costs about
5 120 x 93 us = 0.48 CPU-seconds per second (`t_dec` + `t_sha(4 096)` + `t_xv`), the realistic worst case and the same
order as the one `t_xv` per `Get` that the node already accepts. Peers in the node's `--peer` list are exempt from the
request rate of a `Put` (they are trusted by configuration), so their writes are bounded only by the connection limits;
they are not exempt from the rate of a `Register`. An
unknown id and a refusal before the registration cost only the decode.


**Register, contact `Put` and `Get` under load (rows, not gates).** `crates/node/tests/integration/write_cost.rs`
(`the_cost_of_a_register_is_reported_...`, `the_cost_of_a_contact_put_and_get_is_reported_...` and
`the_cost_of_a_reserve_intro_refusal_is_reported_...`, run on demand with `--ignored --nocapture`) times them. These are
figures to read, not limits: no test asserts a time (user decision 2026-10-28, PS-656), and the equal-work gate stays
the operation counts of `constant_work.rs`. **Machine:** the build container of `./dev` (Linux `aarch64`, the Docker VM
at 5 CPUs, overlay file system, `SQLite` rollback journal, `synchronous=FULL`), release build, a macOS host that is
not otherwise idle; the VM had 5 CPUs here and 6 for the table above, so figures of the two tables are not comparable.
Medians of 300 runs for the `Register` rows, of 100 for the contact rows and of 1 000 for `t_cust`. "Before M2" is the
same test on the tree before the signature moved out of the lock (four runs, the last under host load); "after M2" is
the tree of this change (three runs).

| Row | Before M2 | After M2 |
|---|---|---|
| Accepted `Register`, new mailbox, `SQLite` | 1.774, 1.769, 1.777, 2.352 ms | 1.012, 0.959, 0.937 ms |
| Accepted `Register`, higher version (replace), `SQLite` | not measured | 0.996, 0.937, 0.898 ms |
| Accepted `Register`, in-memory registry (no commit) | 34.3, 42.8 us (two runs) | 28.0, 24.7, 25.3 us |
| Bad signature, `SQLite` | 107.2, 110.0, 111.6, 146.8 us | 33.3, 29.9, 29.9 us |
| Refused for the version floor (the held version with other bytes), `SQLite` | 108.8, 108.8, 113.3, 146.4 us | 85.6, 78.1, 77.9 us |
| Accepted contact `Put` commit, 4 KiB blob | not measured | 970.5, 939.7, 928.3 us |
| Accepted contact `Put` commit, 256 KiB blob | not measured | 1.391, 1.317, 1.237 ms |
| `Put` 4 KiB, store idle / while 16 `Register` slots commit accepted replaces | not measured | 977.7 us / 17.12 ms; 938.1 us / 17.01 ms; 977.9 us / 17.24 ms |
| `Get` (store read), store idle / while 16 `Register` slots commit accepted replaces | not measured | 232.5 us / 16.87 ms; 217.3 us / 16.13 ms; 222.1 us / 16.28 ms |
| Replaces committed while measuring (the saturation) | not measured | 3 232, 3 230, 3 101 |
| `ReserveIntro` refused for a device the node does not serve (`t_cust`) | not measured | 33.2, 30.2, 29.5 us |

What the rows say. Before M2 every `Register` took the store mutex, opened a write transaction and, for a refusal, committed it
unchanged, with the signature check inside; that is why a bad signature cost about 110 us; after M2 it costs the signature check alone, outside the mutex, and a
refusal that must read the floor adds one plain read under it. An accepted `Register` is the signature check outside the
mutex (about 25 us, the in-memory row) plus `t_w(138)` under it, the commit of about 0.9 ms that is bound by the fsync
(the contact `Put` commit has the same cost, 0.93 to 0.97 ms at 4 KiB). **Contention is a count, not a wait bound:** every
store operation takes the one store mutex, so at most `--max-mailbox-register-jobs` (16 by default) `Register` commits
and up to `--max-mailbox-write-jobs` (32 by default) contact `Put` commits, which take the same mutex and an immediate
transaction, queue on one acquisition, and a `Put` or a `Get` that arrives while every `Register` slot is committing waits for the commits ahead of
it: 17 ms against 1 ms idle for a `Put`, and 16 to 17 ms against 0.2 ms for a `Get`, which is about 16 commits
(measured with the `Register` class alone saturated; with the write class saturated by contact `Put` commits the
count rises by up to 32 more, still a count and not a wait bound). This is
the price of the saturation by accepted work and the reason the number of `Register` slots is a flag and not a
constant; a forged record does not add to it (it holds no lock, and a read of a refusal holds it for one plain read).
**Who can force a commit.** With closed admission (the default) an unauthenticated source can force none (a new
mailbox is refused `REGISTRATION_CLOSED` after the signature, and a refusal opens no transaction). With open admission an unauthenticated
source can force an insert for each mailbox up to `max_mailboxes`. An authenticated owner can force a replace each
time it sends a higher version, bounded by the rate of its source prefix (60 an hour after a burst of 64) and, per
mailbox, by its commit bucket (PS-1105, 2.3): an authenticated `Replace` is accepted until the mailbox has used 16
commits at once, then at one a minute (60 an hour), from however many prefixes it is sent. With open admission, `N`
attacker-held mailboxes behind `P` source prefixes force at most `min(N x 60, P x 60)` commits an hour sustained and
at most `min(N x 16, P x 64)` in one burst window; at the defaults (1 GiB, so `N` is at most 1 024) that is 17 commits
a second, about 3 percent of the about 565 a second the class serves at the before-M2 `t_c` of 1.77 ms (the larger
`t_c` is the conservative one: the after-M2 figure is 0.94 to 1.01 ms), and a burst window of about 29 s, refilled in
16 min (spec §4.5, the open-admission sentence of the `Register` residual). The `QUOTA_EXCEEDED` refusal costs the
accepted work without the write and no scan, and is charged to the same prefix rate. The saturation test of this
section (`measure_contact_costs_under_register_saturation`) takes a fresh mailbox after 15 commits (one insert and 14
replaces), so one mailbox never meets its bound: about 1 commit in 15 of the saturation is an insert.
**`T_count(N)` and the refusal that replaced it** (rows, not gates; ignored test
`the_cost_of_the_registered_mailbox_count_and_of_a_quota_refusal_is_reported`, release build, on the machine of the
rows above, the `./dev` build container, release build, one run of the card PS-1105 rework, log
`NE-PS1105-tcount-release.log`; medians of 50 runs, the registrations filled once per size): the `COUNT(*)` scan before
PS-1105 is 4.75 us at `N` = 1 024 and 2.405 ms at `N` = 65 536; the whole `Register` refused for the quota after it, with
the signature check, the quota test from the kept count and no scan, is 91.3 us at `N` = 1 024 and 84.3 us at
`N` = 65 536, the same at both sizes within the noise of one run. The scan grew with `N` (about 500 times for 64 times
the rows) and was paid under the store mutex by every quota refusal; the refusal after PS-1105 shows no growth with `N`.

**Mailbox byte cap.** One mailbox may hold at most `max_total_bytes / max(held, max_mailboxes, 1)` bytes, where `held`
is the number of registered mailboxes when the node starts and `max_mailboxes` counts only when admission is open
(`--allow-new-mailboxes`; closed admission, the default, never adds a mailbox, so the divisor stays the held count).
The node computes it once, in `SqliteMailboxStore::open`, with one pure function (`mailbox_byte_cap`,
`crates/node/src/store/mailbox_cap.rs`), and refuses to start when the result is below 1 MiB (`MIN_MAILBOX_BYTES`, spec
§4.5): at the floor a 1 GiB node holds at most 1 024 mailboxes. The refusal names its fix: raise `--max-total-bytes`
(the least value is in the message), and, when `--max-mailboxes` is what leaves too little, lower it (the most value
is in the message too). A node that holds more mailboxes than `--max-mailboxes` after the owner lowered it divides by
the held count, so the caps never add up to more than the total. A mailbox can hold more than its share when an earlier
start gave it a larger one (more `--max-mailboxes`, less `--max-total-bytes`, admission opened); its blobs stay, since
the node deletes none, and its excess is part of the start: at open the node sums `max(0, stored - cap)` over the
mailboxes that hold blobs (the same grouped query that restores the byte map) and refuses to start when that sum is
more than `max_total_bytes - divisor x cap` (the remainder of the division, less than `divisor`), because otherwise one
mailbox over its share and `divisor - 1` mailboxes that fill theirs would pass the total and a mailbox below its share
would be refused (the crowd-out the cap exists to stop). The refusal names `--max-total-bytes` of `divisor x
max(1 MiB, largest stored)`, at which every share covers every mailbox, so the excess is zero, and every larger total
starts too; it names `--max-mailboxes` only when the held mailboxes alone pass at this total, at the most
`max_total_bytes / max(1 MiB, largest stored)` (`mailbox_byte_cap_over`, same file; pinned by
`the_total_that_a_stored_bytes_refusal_asks_for_starts_and_so_does_every_larger_one`). The check runs for a contact `Put` only, after the proof, in the same
`Immediate` transaction as the blob count; it answers `QUOTA_EXCEEDED`, and an exact copy of a blob the mailbox already
holds is still answered as stored (2.5 step 7). Nothing releases the bytes of a mailbox today: the node has no expiry
of mailbox blobs and deletes none (`crates/node/src/store.rs`). The intro queues are outside it: their blobs live in
their own database and budget (2.7, "Storage of its own"), `max_total_bytes` does not cover them, and their bytes
count neither against the node total nor against the cap of a mailbox
(`intro_bytes_do_not_count_against_the_mailbox_byte_cap`, `crates/node/tests/integration/intro_storage.rs`). The disk
bound of the blobs is therefore `max_total_bytes` plus the intro budget (17/16 of `max_total_bytes` at the defaults),
without the database overhead of rows, indexes and the 72-byte proofs.

*Option taken for the byte sum.* A sum of the stored lengths of one mailbox is not served by an index (`blobs_by_mailbox`
holds `(mailbox_id, seq)` and `blobs_by_mailbox_digest` holds `(mailbox_id, digest)`; neither holds `len`), while the blob
count is read from the index alone. Measured in release on the `./dev` container with 10 000 blobs of 262 144 bytes in one
mailbox (`the_cost_of_the_byte_sum_of_a_full_mailbox_is_reported_against_the_count`, the same file as above, median of
50): `SELECT COUNT(*) ... WHERE mailbox_id` 105 us, `SELECT SUM(len) ... WHERE mailbox_id` 4.34 ms (the first run
24.1 ms), 41 times the count, past the limit of twice the count that the security lead set. So the node does not run
the sum on a `Put`: it keeps the bytes of each mailbox in memory beside `total_bytes`, read and changed only under the
same mutex that `put` holds across its `Immediate` transaction and only after the transaction committed (a write that
failed or rolled back counts nothing), rebuilt when the store opens by one grouped query over the stored lengths (so a
restart keeps the cap), and holding at most the mailboxes that hold blobs, which are registered ones. No schema change.
`t_q` of a contact `Put` is therefore the count query and two in-memory lookups.

## 3. What each actor learns, before and after

"Before" is the code and the spec as PS-485 left them (mailbox key = device authentication key; no write check).
"After" is this ADR, in v1, with the clear envelope header that sealed sender (PS-1081, M4) removes.

| Actor | Before | After |
|---|---|---|
| **Gateway node** (serves the client's connections) | IP, mailboxes requested, times, padded sizes; for a mailbox whose registration it holds: the device and the account behind it (the key is in the public `DeviceList`), and that device's reads across connections and IP changes; for every blob the sender's account and device (clear header) | IP, mailbox ids, times, padded sizes; for a mailbox it holds: two random public keys that appear in no record, so **not** the device or the account. Reads of one mailbox are linked to each other (it is the same mailbox), not to a device. It can still link a mailbox to an account by the **IP and timing** of class N traffic from the same address (not protected in v1, spec §4.8), and by the clear sender header of the blobs the device writes (class N). Two connections never carry U and N together (2.13) |
| **Swarm node** (holds replicas) | That a mailbox exists, its padded volume, the sender of every blob (clear header); the recipient device and account once it holds the key | That a mailbox exists, its volume, its two random public keys, the sender of every blob (clear header, v1); **not** the recipient device or account. It verifies writes and reads with the keys of the replicated record |
| **Custodian node** (holds the pool and the intro queue) | The bundle fetches: who (IP) is about to contact which device (ADR 0014 §2.11) | The same, plus the intro writes to that device (size, time, requester IP; v1 also the sender from the clear header) and the device's intro reads. The intro queue is account-linked by design and adds no link to any contact mailbox |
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
  by spec §4.8.
- **The clear sender header** (v1) lets a node that holds several mailboxes guess owners by who writes where and
  when (traffic analysis); sealed sender removes it. **Closer: PS-1081 (slice M4, Gate PS-057)**, placed before the v1
  release gate (SL-RULE-SLOTS Q3, user delegated 2026-11-08); Q14 (7) and the clear-header link of 2.6 end with it.
- **Blocking is not enforced on the intro path** by the node; the client drops. A blocked sender can also make a new
  identity. The intro limits bound both.
- **Intro denial of service: the target's ticket limit.** An attacker with many source prefixes can use up a target
  device's per-target intro limit, so that real strangers, and contacts that lost their grant, cannot reach that device
  through that node for up to an hour. Cost: a burst of 5 per prefix and target, so 40 prefixes drain the 200 per hour in
  one go, and 20 prefixes keep it drained at 10 per hour each. Pinned by
  `a_requester_gets_a_burst_of_five_for_one_target_and_no_sixth` and `a_target_takes_200_tickets_an_hour_over_all_requesters`
  (`crates/node/src/intro/limiter_tests.rs`). The same class of residual as the one-time prekey limit (ADR 0014 §2.7). **Closers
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
  long as `U` lasts (finding F2, INFO), so a restart also makes the fill harder for a prefix that has written nothing.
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
  source tag would give a stolen disk the blob-to-source link (ADR 0014 §2.7). **Pinned by**
  `at_the_default_divisor_one_prefix_fills_one_queue_in_three_restarts` (one prefix, one queue, `R` = 0 to 3 at the
  default divisor: the bytes held are `min(1 MiB, (R + 1) x 256 KiB)` and the next byte is refused),
  `after_three_restarts_the_queue_a_prefix_filled_refuses_every_other_prefix_too` and
  `at_the_least_max_blobs_one_prefix_fills_one_queue_by_count_in_three_restarts` (the blob count, `(R + 1) x max_blobs / 4`)
  (`crates/node/src/intro/ledger_restart_tests.rs`), and `at_the_default_divisor_one_prefix_fills_one_queue_over_three_real_restarts`
  (`crates/node/tests/integration/intro_storage.rs`, real restarts of the store).
- **A grantee that spams cannot be singled out.** All grantees of a mailbox share one write key, so garbage written by
  one of them with a forged clear header (and, under sealed sender, any garbage) cannot be attributed; a rotation gives
  the new key to every remaining grantee, the spammer included unless the owner identifies it. Bound: the per-mailbox
  blob cap and byte cap, pinned by `a_full_mailbox_tells_its_writer_and_nobody_else_and_deletes_nothing`
  (`crates/node/tests/integration/mailbox_v1_put.rs`). The read-and-confirm (PS-162) does not remove it: a reader
  confirms a blob only after its plaintext is stored or shown (PS-169), never a refused one, so the garbage keeps its
  share of the blob and byte cap of the mailbox until PS-1083 lets a reader delete a blob that can never open. That no one
  can attribute the garbage is a consequence of the design: the alternative, one write key per grantee, would give
  nodes a stable pseudonym per sender (section 5).
- **Rotation race.** A blob signed by a write key that a replica already knows as superseded is refused there and is
  kept only by the nodes that took it before the rotation; the sender's encrypted acknowledgements detect a loss.
  A rotation past `MAILBOX_COMMIT_BURST` (16) accepted commits of one mailbox within its refill time (16 min, one
  commit a minute) waits one refill (60 s) plus the owner's retry: the node answers `QUOTA_EXCEEDED` (2.3), the owner
  waits and retries later with its newest version (the 60 s retry of PS-808 and PS-504), and the versions in between
  coalesce into that one commit (PS-1105). Replays of older signed versions cannot lengthen the wait: the mark of the
  bucket refuses them without a charge (2.3), so the newest version meets the next token.
- **A revoked own device (user decision 2026-10-30, 2.6).** It still reads its own mailboxes, whose ciphertexts were
  encrypted to it before contacts learned the revocation; it keeps the write grants the account received from contacts
  until each contact rotates (storage spam up to the per-mailbox blob and byte cap; the session layer of contacts that learned the
  revocation refuses what it writes); a remaining device that stays closed rotates only when it opens; the grant-only messages carry the clear sender header
  and leave with the registration, so the delay does not unlink the new registration from the account and device (accepted until the sealed sender of M4, PS-1081, Q14); the
  grant for a sibling travels through its intro queue, which is not replicated and expires after 30 days, so the `DENIED`
  fallback covers the gap (Q13); and a thief who
  holds the seed unlocked is stopped only by a new account (spec §3.5, threat model §2.6).
- **Late duplicates.** A confirmed blob that reaches a node by replication more than `H` after its confirm is stored
  again and read as a duplicate (2.8); bounded by the per-mailbox blob and byte cap. **The bound is not built yet:** the confirm,
  the confirmed set with its cap and the replication belong to PS-162, PS-124 and the swarm card (2.11), and each of
  them must carry the test that pins this bound; until then this is a requirement, not a residual with a pin.
- **No network binding.** Neither the registration record nor the write proof names a network, so a node that is in
  two networks could copy a registration and its blobs from one into the other. It gains no read or write power; it is
  storage abuse, bounded by the target network's quota (pinned for the quota by `sqlite_store_quota`,
  `crates/node/src/store/sqlite/blobs.rs`; the cross-network copy needs replication, which is not built).
- **A write key is shared by all grantees of a mailbox**, so removing one grantee means rotating for all (2.6).
- **Two connections per node per device** (2.13, Q5).
- **Intro custody follows the pool**: if the custodian node is gone, unread intro blobs are lost with it, as its
  one-time prekeys are; senders resend through another custodian.
- **Unread intro blobs expire after 30 days** (2.7): a message request, or a lost-grant fallback, that its device
  leaves unread that long is gone; its session start would be unusable by then anyway (libsignal), and the sender's
  missing acknowledgement shows it. Contact mailboxes keep no time-based expiry.
- **Abandoned mailboxes** (a lost device) keep their blobs up to the per-mailbox blob and byte cap (O3, owned by PS-1077, slice M2.7).
- **Mailbox slots (a stated residual; user sign-off pending; user decision 2026-11-03 for the byte cap, follow-up of the
  independent review of the M1 network surface).** The byte cap of 2.14 stops one writer from filling the node, and it
  does so by dividing `max_total_bytes` into a fixed number of shares: at the floor of 1 MiB a 1 GiB node holds at
  most 1 024 mailboxes (revisited in M2, spec §4.5), and a node that holds or admits more than `max_total_bytes / 1 MiB`
  mailboxes does not start.
  **Impact:** on a node whose owner opted in with `--allow-new-mailboxes`, a source that registers mailboxes faster than
  the owner's users can take the slots; from then on a new user's `Register` answers `QUOTA_EXCEEDED` until the owner
  raises `--max-mailboxes` (and `--max-total-bytes` with it), and nothing is removed. The `Register` limiter fills 1 024
  slots from one source prefix in about 16 h (60 an hour after a burst of 64, `--register-burst-per-prefix` and
  `--registers-per-hour-per-prefix`; 2.3); a node with several prefixes fills them in proportion, and a connection is not a
  separate figure, since the limiter is per prefix. **Precondition:** the owner turned admission
  on; a node with closed admission, the default, never adds a mailbox. **Closing cards:** PS-1076 (slice M2.1: owner-issued admission tokens close it on a node that admits by token, and a per-source-prefix share of the slots narrows it on an open node) and PS-1077 (slice M2.7: idle slots are reclaimed by the rule of O3, so a slot that its holder does not keep renewing returns); Gate M2 (PS-038) depends on both. **Pinned by**
  `a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed` (`crates/node/src/registration/tests.rs`) and
  `a_store_opens_at_one_mib_per_mailbox_and_is_refused_one_byte_below`
  (`crates/node/tests/integration/registration.rs`). **Limit of the sums:** the totals are kept in memory, so a second
  process that writes the same database file is not seen until the node restarts (the same limit `total_bytes` has).
- **Key custody (a stated residual; signed by the user 2026-11-11).** `ReserveIntro` answers a ticket or `DENIED`, and the
  answer shape tells a requester whether this node is a custodian of a device (2.7, `FetchBundle` answers `NOT_FOUND`
  for a device the node does not hold in any case, ADR 0014 §2.11, so this is not a fact the node can hide). The
  timing gap that carried the same fact was closed in 2.14 (every refusal pays `t_cust`). **Bound:** a refusal is not
  charged to any bucket, so a prober learns custody at the request rate: per connection 10 a second after a burst of 20,
  per source prefix 160 a second, per node 5 120 a second (the defaults), each probe one custodian lookup `t_cust` under
  the intro state lock, measured at 30 to 33 us in release (2.14), a CPU ceiling of `5 120 x t_cust`, about 0.17
  CPU-seconds per second. Nothing is stored for a refused probe. **Closing card:** PS-598 (slice M2.6, Gate M2).
  **Pinned by** `a_prober_from_one_prefix_learns_custody_at_the_request_rate_and_nothing_else_is_charged`
  (`crates/node/tests/integration/intro_node.rs`): more than 20 refused `ReserveIntro` from one prefix are all `DENIED`,
  a custodian `ReserveIntro` from the same prefix still gets a ticket, and `FetchBundle` for the unserved device is
  `NOT_FOUND`.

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
    costs one registration and one 4 KiB message per grantee (2.6), so it always runs (user decision 2026-10-30).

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
  node holds the revoking list (ADR 0014 §2.4 window). After an own-device revoke, a remaining device's write key is
  replaced when it has learned the list, its random deadline has passed and a node holds version + 1 (2.6).
- **Replay.** Edge window, confirm floor on client writes only, confirmed set over `max(3 W, H)`, version floors that
  outlive registrations, single-use tickets.
- **Secrets.** `MK` never leaves the device; `WK` leaves only inside an E2EE payload and is stripped before anything
  above the core sees the payload; nothing of either is logged; the intro ticket is a bearer value held in memory and
  never logged.
- **Linkage.** No key or id repeats across mailboxes; nothing in a record names the device; the two-connection rule.

## 7. Open values and questions for the producer

Questions Q1 to Q14 are decided: the user decided Q1 to Q3, Q6 to Q14, the producer Q4 and Q5; Q12 to Q14 on
2026-10-30, each option recommended by an independent security lead. The last column holds the decision of each.

| # | Question | Recommendation |
|---|---|---|
| Q1 | The intro limiter values per requester prefix per target device and per target device over all requesters | **Decided by the user, 2026-10-24:** 10 per hour with a burst of 5 per requester per target device, and 200 per hour per target device, in buckets separate from the one-time prekey limiter (the same values, reused). At the limit a stranger cannot deliver through that node, where the prekey limit only degrades. It caps **bots** (flow F23): a bot device receives at most 200 first contacts per hour at each custodian node, so a public bot needs more custodian nodes |
| Q2 | The replay window `W` | **Decided by the user, 2026-10-24: 300 s**, the upper bound of a read challenge's validity (spec §1, read challenge limits). A validated node setting |
| Q3 | Should a client send class U and class N to different nodes when the network has two reachable nodes (2.13)? | **Decided by the user, 2026-10-24: yes.** By default the client sends class U and class N to different nodes when two are reachable, and to the same node only when one is reachable |
| Q4 | The intro queue cap per device | **Decided by the producer, 2026-10-24:** the node's existing `max_blobs_per_mailbox`, inside the intro storage budget of Q6 (no new setting); a device-side "accept message requests" switch is a Phase 2 UX question. **Added in the second security review (producer, 2026-10-24):** each queue also holds at most 1/64 of the intro budget in bytes (2.7). **Amended 2026-10-31 (PS-516, from PS-820):** the byte cap has a floor of 1 MiB, and one source prefix holds at most 1/4 of a queue (user decisions 2026-10-30 and 2026-10-31) |
| Q5 | The per-prefix connection share (16) with two connections per device | **Decided by the producer, 2026-10-24:** no change in v1; recorded as a residual for households and offices behind one address |
| Q6 | The intro storage budget per network | **Decided by the user, 2026-10-24:** a validated, configurable node setting, default one sixteenth of the network quota (with a 1 GiB quota, 64 MiB: 4 096 first messages of 16 KiB or 256 of 256 KiB) |
| Q7 | The per-requester limit over all target devices | **Decided by the user, 2026-10-24:** 100 per hour with a burst of 20 per source prefix, a validated node setting. Bots that open many conversations (F23) are the users this limits |
| Q8 | The repair horizon `H` of the confirmed set (2.8) | **Decided by the user, 2026-10-24:** 7 days, until the swarm card fixes its repair period, which should replace it; the cost is about 40 bytes per blob confirmed in that time, capped per mailbox (2.8) |
| Q9 | Do unread intro blobs expire? | **Decided by the user, 2026-10-24:** yes, 30 days after the node stored them, aligned with libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE`. Contact delivery mailboxes keep no time-based expiry: the spec §4.5 rule covers delivery mailboxes only (producer ruling, 2026-10-24) |
| Q10 | The linking reserve inside the intro budget (2.7) | **Decided by the user, 2026-10-24:** 1/16 of the intro budget, a validated, configurable node setting, never below 4 x 256 KiB (with a 1 GiB quota, 4 MiB: sixteen provisioning blobs of 256 KiB; the validation floor, 1 MiB, holds four); and a PS-024 requirement of at most 2 live temporary bundles per source prefix per node. Temporary queues live minutes, so concurrent linkings at one node are few; an attacker who wants to hold the reserve must keep publishing temporary bundles from at least 4 source prefixes and writing within the limiter |
| Q11 | A cap per source prefix inside the intro budget (2.7) | **Decided by the user, 2026-10-24 (option a):** each source prefix may hold at most 1/64 of the intro budget at once, in bytes of intro blobs it wrote that are not yet confirmed, released only on confirm or expiry, never on read; the node keeps the prefix-to-blob link in memory only (or as a temporary node-local tag), never the prefix on disk; the cap also covers temporary linking queues. A fill of the budget then needs at least 60 source prefixes. The validation floor: a budget of at least 64 x 256 KiB and a linking reserve of at least 4 x 256 KiB (the floor holds 4 blobs; the default holds 16). **Amended 2026-10-31 (PS-516, from PS-820):** a restart no longer zeroes the accounting; the restored bytes are one unknown-source share that scales every allowance down, never below 256 KiB (2.7, "After a restart") |
| Q12 | The bounds of the random delay before a remaining device rotates its mailbox write keys after an own-device revoke (2.6) | **Decided by the user, 2026-10-30:** uniform over **1 h to 48 h**, one draw per mailbox, from the hedged generator (ADR 0013), a validated client setting that holds the pair of bounds. The long maximum spreads the registration far from the `DeviceList` publish (2.6, "Why the delay, and what it does not hide") and lengthens the window in which the revoked device can still write into the remaining mailboxes (residual 3) |
| Q13 | How the remaining devices of the account learn each other's rotated write keys after an own-device revoke (2.6) | **Decided by the user, 2026-10-30:** the rotating device sends the grant of its own mailbox over the ordinary own-device session (ADR 0025 option B3, provenance `0x02`, sibling active in the verified `DeviceList`), written into the sibling's intro queue (ADR 0025 §2.8.6 option C4). Fallback: a sibling that is `DENIED` asks through the owner's intro queue and gets the grant back through its own queue. 2.5 gets one sentence for the sender's own grant; store rules 1 to 5 are unchanged. Residuals: intro blobs are not replicated and expire after 30 days, so the fallback covers those cases. A custom construction (CW1): the security lead reviews it on the code card |
| Q14 | Decoupling the timing of the grant-only messages from the registration of version + 1, which the clear sender header ties to the account and device (2.6, residual 5) | **Decided by the user, 2026-10-30:** accepted as a residual until Phase 2, when the adapted sealed sender removes the header, on the condition that the seam check PS-744 confirms that the header can be replaced without a rewrite of the wire format. The Phase 2 sealed-sender card re-checks jitter on the grant fan-out. No mechanism and no value are added in v1. Blocking a contact has the same property today. **Placement moved 2026-11-08** (security-lead ruling SL-RULE-SLOTS Q3, user delegated: safest pick): that card is PS-1081, in v1 milestone M4 (Gate PS-057), before the v1 release gate PS-065, so "Phase 2" in the decision above reads M4 |

## 8. Follow-up cards (proposed in the PS-486 hand-back)

Registry (new strings, ADR 0013 rows, ADR 0012 rows); crypto (the two key types, the id, the record, the proofs,
frozen vectors); proto (`/pigeon/mailbox/1`); node (challenge purposes, write check with the measured cost of 2.14,
replica treatment, registration and floor, confirmed set with its cap, intro queue with its budget, per-queue byte cap,
linking reserve, 30-day expiry and limiter); store (own mailbox keys and account-wide received grants); sdk and core (registration and read path with the two
connection classes, grants and grant-only messages, send path with the intro fallback, block and rotation, and the own-device
revoke rotation of 2.6 with its pending mark, deadline and retry); linking
(the temporary intro queue with its key binding and publication limit, every grant in the provisioning, inside
PS-024); own-device sync of received grants (Phase 2); a guard that no mailbox is ever registered or read with the device key;
e2e attacks of spec §7.3; the documentation outside this card's paths. Points, owners and dependencies are on the board.

| # | Open point | Owner |
|---|---|---|
| O1 | How a stranger reaches a custodian node (ADR 0014 O1) | network-engineer, swarm card |
| O2 | Replication of blobs with their proofs, of the confirm floor and of the confirmed set; replica treatment in the public network (2.5, 2.11) | network-engineer, swarm card; PS-162 |
| O3 | Garbage collection of mailboxes nobody reads (spec §4.5 has no time-based expiry for messages), keeping the version tombstone of 2.3. PS-1077 (slice M2.7, Gate M2) owns it: a node cannot tell an abandoned mailbox from a quiet one, so it reclaims a mailbox slot or a byte share only by a rule that the user sets first, and PS-1077 is not Ready until that value exists; until then the row "Mailbox slots" of section 4 is the stated residual | PS-1077, with the user's value |

## 9. Sources

- Spec `docs/architecture/v1-design.md` §0, §1, §3.1, §3.2, §3.4, §4.2, §4.4, §4.5, §4.7, §4.8, §7.3, §8, §9.
- ADR 0001 §2.3 [A4], [A19]; ADR 0004; ADR 0011 §2.6; ADR 0012 AG rules, V10; ADR 0013 §3.2, §3.3; ADR 0014 §2.4 to
  §2.11, O3; ADR 0015 §2.3; ADR 0018 §3.1, §4, §5, O8; `docs/security/threat-model.md` §2.1, §2.6, §2.9.
- Code read when the ADR was written (2026-10-24, before the new protocol id; some of these files no longer exist, 1.2): `crates/proto/proto/mailbox.proto`, `crates/proto/src/challenge.rs`, `crates/proto/src/limits.rs`,
  `crates/node/src/auth.rs`, `crates/node/src/challenge.rs`, `crates/node/src/registration.rs`,
  `crates/node/src/service.rs`, `crates/node/src/store.rs`, `crates/sdk/src/mailbox_auth.rs`,
  `crates/sdk/src/messenger.rs`, `crates/core/src/contact.rs`, `crates/core/src/envelope.rs`,
  `crates/core/src/padding.rs`.
- libsignal `MAX_UNACKNOWLEDGED_SESSION_AGE` (30 days), as cited in ADR 0011, for the intro expiry (2.7, Q9).
- Signal's sealed sender and unidentified-access key, for the bearer-token alternative:
  https://signal.org/blog/sealed-sender/

## 10. Compliance with the card

The ADR answers the two user decisions of 1.1. A mailbox key that is not the device key and is in no record (2.1, 2.2);
a write permission checked before storing: holders (2.5), a stranger's first message (2.7), revocation (2.6), size
(2.5), domains and labels (2.10), replay window (2.8); the per-actor table (3) and the cost formula (2.14). The follow-up
cards and the requirements on PS-124 and PS-162 are in section 8 and 2.11.

## 11. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-24 | PS-486 | ADR written; status Proposed |
| 2026-10-24 | PS-486 (rework, security-lead review) | H1: every challenge-store entry has a purpose (mailbox read, intro read, intro ticket) matched at redemption; only `ReserveIntro` issues tickets, after the limiter (2.4, 2.7). M2: a separate intro storage budget and a per-requester limit over all targets; the "contacts unaffected" claims narrowed to storage (2.7, 4, Q6, Q7). M3: grant-only control messages at rotation, at acceptance, for new devices and in answer to an intro fallback; padding of every intro blob to at least 16 KiB (2.5, 2.6, 2.7). M4: `confirm_ts` inside the signed confirm, floor `confirm_ts - 2 W` on client writes only, confirmed set over the repair horizon `H` for replicas; the invariant restated (2.8, Q8). M5: replica treatment only for authenticated swarm nodes; a client's replica flag refused; "client-submitted" defined (2.3, 2.5). M6: the linking path through a temporary intro queue, with no secret in the code (2.7, 2.11). L1 grant send and accept rules, stripping, no logging (2.5); L2 no automatic rotation on any device revocation, aligned in 2.6, 3 and the threat model; L3 the version floor outlives the registration (2.3); L4 unattributable grantee spam (4); L5 timing differs (2.5); L6 the intro-read challenge is class N (2.13). Logging rule, owner spreads v + 1, no network binding (2.1, 2.3, 4). Bucket checks aligned with `padding.rs` (2.5, 2.7) |
| 2026-10-24 | PS-486 (rework) | **Decisions recorded.** User, 2026-10-24: Q1 intro limiter 10 per hour with a burst of 5 per requester per target device and 200 per hour per target device, in separate buckets (bots of flow F23 are capped by it); Q2 `W` = 300 s; Q3 class U and class N go to different nodes by default when two are reachable, to one node only when one is reachable. Producer, 2026-10-24, within existing values: Q4 the intro queue cap is `max_blobs_per_mailbox`; Q5 no change to the per-prefix share of 16, kept as a residual. Q6 (intro storage budget), Q7 (per-requester limit over all targets) and Q8 (repair horizon) stay open with a recommendation each |
| 2026-10-24 | PS-486 (rework, second security-lead review) | **Decisions recorded.** User, 2026-10-24: Q6 intro budget one sixteenth of the network quota, a validated, configurable node setting; Q7 per-requester limit over all targets 100 per hour with a burst of 20; Q8 repair horizon `H` 7 days; Q9 unread intro blobs expire after 30 days (libsignal `MAX_UNACKNOWLEDGED_SESSION_AGE`). Producer ruling: the spec §4.5 no-expiry rule covers contact delivery mailboxes only. **Fixes.** M1: per-queue byte cap of 1/64 of the intro budget, a linking reserve strangers cannot consume (Q10 open, 1/16 recommended), 30-day expiry; residuals in 2.7 and 4 bounded. M2: received grants are account-wide secrets carried by the linking provisioning (v1) and own-device sync (Phase 2); no grant-only message from correspondents when a device joins; the Phase 2 claim and 2.6, 2.11 aligned (2.5, 2.7). L-a confirmed set capped at `max_blobs_per_mailbox` entries per mailbox, oldest dropped first, counted in the quota (2.8). L-b a new registration version goes only to class U connections, replication does the rest (2.3, 2.6). L-c the temporary bundle and its queue binding are accepted only under the key whose hash is the temporary `AccountId` (2.7, 2.11) |
| 2026-10-24 | PS-486 (rework r4, security-lead r3) | **Decisions recorded.** User, 2026-10-24: Q10 linking reserve 1/16 of the intro budget, a validated, configurable node setting, plus a PS-024 requirement of at most 2 live temporary bundles per source prefix per node; Q11 each source prefix may hold at most 1/64 of the intro budget at once (bytes of intro blobs it wrote that are not yet confirmed, released only on confirm or expiry, never on read), the prefix link kept in memory only or as a temporary node-local tag and never the prefix on disk, the cap also covering temporary linking queues. **Fixes.** M (prefix share): 2.7 "Storage of its own" and the `PutIntro` check order, 2.11 node intro card with its required tests, 2.14 cost, 4 residual (a fill needs at least 60 source prefixes, the linking reserve excluded, not 64 queues), Q10, Q11. L (validation floor): an intro budget below 64 x 256 KiB and a linking reserve below 4 x 256 KiB are refused by setting validation (2.7) |
| 2026-10-24 | PS-486 (rework r5, security-lead r4) | M: the per-source-prefix share is released only on confirm or expiry, never on read, because a read does not delete the blob (spec §4.5); otherwise a prefix could write into its own queue, read it without confirming and refill its share without limit. Aligned in 2.7, 2.11 (new node intro test: after a read without a confirm the share stays held and a write over the share is refused), Q11, the threat model 2.9 and the spec decision row |
| 2026-10-24 | PS-507 (finding F2 of the independent review PS-490) | 2.5: a grant, a grant-only message included, goes only on a session that is bound and send-ready (provenance `0x02`, ADR 0011 §2.6 R2/R3), not on any bound session: a stale revoked device that a new responder bound from a stale attached list would otherwise get the write key before the `DeviceList` fetch. Test in the sending card (PS-484) |
| 2026-10-25 | PS-497 | 2.14: the cost of a refused `Put` is measured and recorded with the formula (`t_dec`, `t_sha`, `t_xv`, worst case 1.65 CPU-seconds per second at the default limits). No rule of section 2.5 changes |
| 2026-10-25 | PS-554 | 2.3, 2.5: the timing residual of 2.5 (unknown id cheaper than a known one) is removed, not accepted: a `Put` of an unknown mailbox is verified against a stand-in write key, and a `Register` refused for the version floor, a tombstone or the held version with other bytes still gets the signature check. Answers do not change (`DENIED`). Test `crates/node/tests/constant_work.rs` |
| 2026-10-25 | PS-559 | 2.5: the `sqlite` registry lookup of a hit (index read plus decode of the stored record) was measured against a miss: over 200% of a signature check, so it is equalised with a stand-in decode on a miss; numbers and caveats in the equal-work paragraph. `mailboxes.db` takes the storage policy of `intro.db` (`secure_delete`, rollback journal, `synchronous = FULL`, `temp_store = MEMORY`, read back at open), shared in `crates/node/src/storage_policy.rs`. Answers do not change |
| 2026-10-25 | PS-497 (security-lead review) | 2.5: clarified (no rule changes) that replica treatment needs an authenticated `--peer` connection and the `replica` flag, that the confirm floor applies to clients only and the confirmed set to both (2.8). 2.12: schema 2 to 3 drops blobs without a proof and keeps registrations and tombstones. 2.14: the rate check follows the decode (an over-rate request still costs `t_dec`), the 1.65 CPU-seconds figure needs about 10.7 Gbit/s of ingress, the 4 KiB case is about 0.48 CPU-seconds per second, `--peer` peers are exempt from the rate |
| 2026-10-25 | PS-579 | 2.7, Q10, Q11: one number for the linking reserve with a 1 GiB quota: the budget is 64 MiB, the reserve (1/16) is 4 MiB, which holds **sixteen** provisioning blobs of 256 KiB; section 2.7 said four, which is the count of the validation floor (1 MiB), not of the default. Checked against the built node (PS-499, `crates/node/src/intro/limits.rs`: `BUDGET_DIVISOR` 16, `RESERVE_DIVISOR` 16, `MIN_RESERVE_BUCKETS` 4; test `the_default_budget_is_a_sixteenth_of_the_network_quota` asserts a 4 MiB reserve and a 1 MiB share cap): the code enforces 4 MiB by default (sixteen blobs) and refuses a reserve below 1 MiB (four blobs); no code change. PS-497, PS-554 and PS-559 do not touch these limits. The Q11 phrase "recommended 4 blobs" is aligned (floor 4, default 16). No rule changes: only the number in the text |
| 2026-10-25 | PS-585 | 2.12, 8: `/pigeon/mailbox/0` is gone from the code, not only denied: the protocol id (`PROTOCOL_NAME` of `pigeon-proto`), the node handler (`on_mailbox_event`, `MailboxService`, the `/0` codec and the `DenyAll` auth), `crates/proto/proto/mailbox.proto` with its generated `pigeon.mailbox.v0.rs`, and the `/0` message, limit and error types only they used. A dial to `/pigeon/mailbox/0` fails as an unsupported protocol (tests `crates/node/tests/mailbox_v0_retired.rs`). The signing-domain constants `GET_PROOF_DOMAIN` and `REGISTER_PROOF_DOMAIN` stay (ADR 0001 [A21]); `pigeon_proto::mailbox` keeps only `MailboxId`, `MAILBOX_ID_BYTES` and `ProtoError`. No rule of section 2 changes |
| 2026-10-25 | PS-588 | 2.14: the `ReadIntro` custodian lookup is measured for a custodian queue, a listed account without prekeys, an unknown account and a linking queue: a hit cost 3 times a miss (80.5 us against 27.3 us in release), so a prober could tell an account whose device list the node holds from a stranger. A miss now does the work of a hit (a pool row read and the stand-in join `StandInDeviceJoin` of `pigeon-crypto`, 4 devices) and a linking queue makes the same lookup; the medians are within 10% of one signature check for accounts near 4 devices (test `constant_work.rs`; of four planted bugs, three fail it in the debug build and the pool-row-read mutant only in the release build). Answers do not change (`DENIED`). Residual: the decode cost grows with the real device count of an account (about 24.5 us per device in release), so accounts with 1 or 2 devices stay 73 or 49 us under a miss; accepted, join presence is public via `FetchRecord(DeviceList)` |
| 2026-10-25 | PS-592 (ADR 0025, CE-PS592) | Sentences only, pointing to ADR 0025 (Proposed): 2.4 the fourth challenge purpose "linking close" (issued by `Challenge`, redeemed only by `CloseLinking`); 2.7 linking step 1 names ADR 0025 for O3 and the grace, step 2 pads the provisioning to exactly the 256 KiB bucket (ADR 0025 LV8, confirmed by the user on 2026-10-25); 2.13 lists the linking requests as class N. No other rule of this ADR changes |
| 2026-10-25 | PS-580 (SL-PS580) | 2.7: new paragraph "Many first messages from one requester": what the intro limiter delivers to a requester that falls back to the intro queue for many devices at once, as the seal-only first message of ADR 0022 §2.4 item 3 does. Formula and table for 20, 100 and 500 contact devices: tickets at most `B + floor(R x T / 3 600)` = 120 in the first hour (burst 20, one per 36 s), and the prefix share of Q11 (64 blobs of 16 KiB at a 1 GiB quota) as a second, separate limit; 500 devices take 4 h 48 min through tickets alone. No limit, check order or answer changes: Q7 and Q11 stay as the user decided them, and the sender-side order, retry and notice are in ADR 0022 §2.4 item 3 |
| 2026-10-28 | PS-656 (user decision 2026-10-28, producer, SL-PS653R1 conditions) | 2.5, 2.14: the constant-work property is proved by equal operation counts (`pigeon_crypto::work_count`, `test-support` feature), not by wall-clock bounds. Replaces the 10% of one signature check bound for `ReadIntro` and the registry lookup, and the 50% lower bound for `Register` and `Put`. Conditions of the `ReadIntro` equality in 2.14, items (a) to (d): a join of 4 entries, a warm identity-key cache, uncounted work (row reads, the `StandInListRecord` copy and `peek`, the cost of each operation), and the linking-queue map hit adds no residual. The measured figures stay as records. No wire, rule or answer changes. The timing stage and the `constant_work` nextest override of PS-625 are dropped |
| 2026-10-29 | PS-708 (ADR 0025 §2.8.6, TD-PS708) | Sentences only, no rule, value or wire change: 2.5 "Received grants are account-wide", item 1, and 2.11 "PS-024 (linking) and ADR 0014 O3": the grants that do not fit the provisioning go, after linking step 4, as ordinary own-device messages through the new device's intro queue (2.7), never by `Put` into a mailbox of the new device, so that no node can tie that mailbox to the account (ADR 0025 §2.8.6, option C4). The session and the accept rule of 2.5 are unchanged; the intro requests of 2.7 are used as they are. 2.7 "After the first message": a message from an own device (the grant batch) is never a message request (ADR 0025 §2.8.6) |
| 2026-10-29 | PS-767 (D6 amended, SL-PS767 round 1) | **Record stores: deletion and re-keying are enforced by the database (amends ADR 0014 §2.5 and §2.10, not a rule of this ADR).** Every table of the records file except the flag table gets, derived from the schema when the file is opened (a table added later is guarded without a list), a `BEFORE DELETE` guard trigger and a `BEFORE UPDATE OF <primary key>` guard trigger, dropped and created again on every open so an older file never keeps an old body; the connections run `PRAGMA recursive_triggers = ON`, so `REPLACE`, `INSERT OR REPLACE`, `UPDATE OR REPLACE` and a column-level `ON CONFLICT REPLACE` delete through the guard. Only the removal and purge helpers pass, through one scoped call (`with_deletes`) that inserts the one-row flag (`record_delete_flag`, a regular table because a SQLite trigger cannot read a `TEMP` table) after the helper's transaction begins and deletes it before the call returns, on success and on error, so a rollback clears it and a commit never holds it. A flag row found when the file is opened is stale and is cleared. After the schema is set up both connections are locked: SQLite's defensive mode is on and an authorizer refuses every schema change, `ATTACH`, `DETACH` and every `PRAGMA` that sets a value (`recursive_triggers`, `query_only`, `writable_schema`), so no statement on a records connection switches the guards off; the same authorizer refuses a write to the flag table outside the two statements of `with_deletes`, a write to the quota counter (`admitted_identity_counter`) that is not issued by its count triggers, and a write to any SQLite table (`sqlite_sequence`). The source-text statement scan of PS-390, PS-381 and PS-398 and the source part of the purge test are replaced by behaviour tests (`crates/node/src/records/delete_guard_tests.rs`, `delete_lock_tests.rs`, `database_tests.rs`, `bundle/purge_tests.rs`). No mailbox rule, wire value or answer changes |
| 2026-10-30 | PS-601 (ADR 0025 R8) | 2.7, 2.11, 2.14: each live temporary linking queue earmarks 256 KiB of the linking reserve (counted for the larger of its stored bytes and 256 KiB); a queue the reserve cannot hold is refused at publish; an admitted queue always finds its provisioning room. Memory only. `t_q` of a `PutIntro` into a temporary queue stays two in-memory totals. No wire change, no new setting. |
| 2026-10-30 | PS-797 (user decision 2026-10-30, SL-ASK-1030 Q3 option D) | 2.6, 3, 3.1, 4, 5 (new 15, 16), 6, 7 (new Q12 to Q14, decided 2026-10-30), 2.11, 8: an own-device revoke always rotates the write key of every remaining device's mailbox with the blocking mechanics, after a random delay or at the next app open, on separate connections and nodes (2.13); the 2026-10-24 wording "the revoked device loses mailbox reads because the remaining devices re-register under new keys" is withdrawn as infeasible (mailbox keys are per device and held only by the reading device; the removal needs the device link that PS-477 Q4 took away). The read model is unchanged: no node-side refusal. 2.6 corrected: a revoked key never becomes active again (spec 3.1), an unlocked revoked device has to add a new key. Residuals stated. A correspondent's revoked device still causes no rotation. No wire change, no new signing domain. Q12 to Q14 decided by the user on 2026-10-30: delay uniform 1 h to 48 h per mailbox; sibling grant over the own-device session into the sibling's intro queue with the `DENIED` fallback (2.5 gets one sentence; custom construction for the security lead); the clear-header link accepted until Phase 2 on the PS-744 condition. 2.7 item 3 residual added (the temporary identity header, not the C3 link). Review r2 (SL-PS797): the clear header of the grant-only messages links the new registration to the account whatever the delay (residual, Q14 accepted until Phase 2); the gap in the channel to the account's own devices named (Q13 decided); the rules of the pending mark added (device revoked itself, stored rotated-for set, revoke during a retry, clock clamp, unbiased draw) |
| 2026-10-31 | PS-827 (ADR 0025 §2.6.8) | 2.4 challenge table: the intro read purpose is also redeemed by `ConfirmLinkingIntro`, the confirm of the temporary queue of device linking (no new purpose) |
| 2026-11-01 | PS-864 (user decision 2026-11-01, SL-HOLD863 option A, SL-ACCEPT864) | 2.2 a third sealed kind; 2.5 a key read from a grant is `ReceivedWriteKey`, never `MailboxWriteKey`, and how it is sealed, carried on and signs; 2.9 the `MK` and `WK` rows match ADR 0013 rows 26 and 27 (SL-PS741 F1); 2.10 two strings. The grant record on the wire does not change. The stored grant record is format 2 (ADR 0012 V20) |
| 2026-11-07 | PS-1053 (technical-director TD-PS1053; TD-PS1034 follow-up) | 2.6 citation of ADR 0011 §2.6 names its list (merge list, point 1). No rule, value or wire text changes |
| 2026-11-07 | PS-516 (merges PS-586 and PS-590; carries PS-820, PS-848 and SL-PS820) | **Status Accepted (design)** (header; user decision 2026-11-07, delegated to the security-lead pick, after the user signed the section 4 restart rows (backlog audit Q1 option a, 2026-11-01) and the ADR 0025 R2 row (2026-11-07)). **PS-820 in the text:** 2.7 "Per queue" (cap `max(budget / 64, 1 MiB)`, user decision 2026-10-31 Q1 option d), new "Per source prefix and queue" (sub-cap `1 / d`, `d` = 4, user decision 2026-10-30 Q2) and "After a restart" (the unknown-source share, `cap - min(U, cap - 256 KiB)`, bound `cap + R x 256 KiB`; replaces "a restart starts the accounting at zero"), the validation floor, the `PutIntro` check order (four checks), the PS-580 paragraph (F2, INFO: after a restart with `U` of 768 KiB or more a prefix share is 256 KiB), 2.11 node intro card tests, 2.14 `t_pq`, Q4 and Q11 notes. **Section 4:** the two residuals of the first version (queue filled by one prefix, limiter reset at restart) are closed in code; what is left is stated with its bound and the test that pins it (ticket limit, budget fill with the restart-adjusted prefix count, restart refill node-wide and per queue (the per-queue case, inert scaling at the defaults and the blob dimension, is pinned by the four tests of PS-848), grantee spam, quota); late duplicates marked as a requirement on PS-162, PS-124 and the swarm card, whose bound is not built. **PS-590:** 2.7 item 3 and the 2.14 Read row state the `ReadIntro` stand-in key (PS-584); 1.2 marks every cited path as the PS-486-era state (`mailbox.proto`, `node/src/service.rs`, `sdk/src/mailbox_auth.rs` are gone). No wire change, no new setting, no rule of 2.1 to 2.6 changes |
| 2026-11-07 | PS-1024 (technical-director TD-PS1024) | Cleanup, no rule, value, wire text, section number or heading changes: the body states the decision in force and the history is in this log. Moved here: the closed conditions of the status (the `IntroService::open_linking_queue` gate of PS-024, which takes only a `VerifiedLinkingBundle` witness, PS-615, ADR 0025 2.6.2; the `ReadIntro` stand-in verify, PS-584; the removal of `/pigeon/mailbox/0`, PS-585); the file paths of 1.2 that no longer exist (`crates/proto/proto/mailbox.proto` with its generated types, the `/pigeon/mailbox/0` wire, while `mailbox_v1.proto` is the `/pigeon/mailbox/1` wire; `crates/node/src/service.rs`, `crates/sdk/src/mailbox_auth.rs`; `crates/node/src/store.rs` and `crates/node/src/challenge.rs` (`ChallengeBook::issue` and `redeem`) exist but were rewritten); the amendment marks and the card ids that only marked a change, by section (every id that the body no longer names): the status PS-497, PS-554, PS-559, PS-584, PS-585, PS-601, PS-615 (examples of the cards that reviewed parts, and the closed conditions); 1.2 PS-392, PS-585; 2.2 PS-510, PS-864; 2.3 PS-501, PS-569; 2.5 PS-554, PS-559, PS-656, PS-864; 2.7 PS-559, PS-584, PS-601; 2.9 PS-239, PS-741, PS-864; 2.10 PS-488; 2.11 PS-797; 2.12 PS-392, PS-497, PS-585; 2.14 PS-497, PS-584, PS-588, PS-620, PS-652, PS-656; 8 PS-498, PS-585 (PS-820 and PS-580 marks of 2.7 and 2.11 are gone too; both ids stay in section 4 and 2.7); the figures measured before the equalisation (PS-559: with one signature check at 184 us in debug and 37 us in release, a registry hit took 379 us and a miss 6 us in debug, 80 us and 5 us in release, a hit-to-miss difference of about 204% of one signature check; PS-588: a custodian lookup of `ReadIntro` took 80.5 us against 27.3 us unknown and 25.5 us linking in release, 3 times as much; the 10% bound of 12 to 25 us that PS-656 replaced was below the scheduler noise of a loaded machine, BUG-015 and BUG-016; the gap of 12.7 to 13.7 us in debug that PS-620 measured has no root cause and PS-620 is dropped); the narrative of the withdrawn 2026-10-24 wording of 2.6 (a revoked device loses mailbox reads because the remaining devices re-register under new keys), whose rule, no node-side refusal, stays in 2.6 and in section 5, 15; PS-392's reversed rule (2.12). Section 4 intro: the history sentence about the first version of the section and PS-820 is reworded to state the closed residuals without it. Kept as they were, on purpose: section 4 (the bullets and intro sentence 1), 2.6 residuals 1 to 6, section 7, the strings of 2.10, the before and after columns of sections 3 and 3.1 (ADR 0018 cites 3.1) and every heading (the links of the threat model and M1-review use their anchors). Four contradictions between 2.3, 2.4, 2.5, 2.6, 2.7, 2.12 and 2.14 were ruled by the security lead (SL-RULE-PS1024): the next four rows |
| 2026-11-07 | SL-RULE-PS1024 | 2.14 Registration refused cell aligned with 2.3, 2.5 and `verify_with_constant_work` (PS-554): every refusal of the record, and the admission refusals after it, cost the signature check of an accepted record; only size, protobuf and key form refuse before it. No rule, value or answer changes |
| 2026-11-07 | SL-RULE-PS1024 | 2.7 item 1 and the PS-580 paragraph state one fact: every refusal of `ReserveIntro` is the one `DENIED` answer, so the answer does not tell a full bucket from a device the node does not serve; a requester learns that a limit is reached only from its own request count and the tickets it had before. Wording only; no rule, limit, order or answer changes |
| 2026-11-07 | SL-RULE-PS1024 | 2.12 `ChallengeRequest` names the three purposes of 2.4, "linking close" included (PS-592, ADR 0025 §2.6.5), and that "intro ticket" is refused, as `mailbox_v1.proto` does. No wire change |
| 2026-11-07 | SL-RULE-PS1024 | 2.14 Registration write is `t_w(138)`, the record content of 2.3 (`REGISTRATION_CONTENT_LEN`); 146 matched no layout. The row written is 170 bytes with the 32-byte mailbox id key, which is not counted, as in the `Put` row. No rule changes |
| 2026-11-08 | PS-949 | 2.5 step 8, 2.14 ("Mailbox byte cap"), section 4, section 8 (O3): a mailbox holds at most `max_total_bytes / max(held, max_mailboxes, 1)` bytes, checked with the blob count in the one `Put` transaction after the proof and answered `QUOTA_EXCEEDED`; a start whose share is below 1 MiB is refused with the fix named; the byte sum is kept in memory (the index-free sum measured 41 times the count). Section 4 gains the residual "Mailbox slots" (user sign-off pending) and states why it has no closing card; O3 states why it has no card. No wire change |
| 2026-11-08 | PS-949 (r2, SL-PS949 F1) | 2.14 ("Mailbox byte cap"): a start refuses when the blobs a mailbox holds above its new share, summed over the mailboxes, are more than the remainder of the total after the shares (`max_total_bytes - divisor x cap`); before, a mailbox over its share kept its blobs and the shares of the others still added up to the full total, so a mailbox below its share could be refused. The refusal names a `--max-total-bytes` proven to start (`divisor x max(1 MiB, largest stored)`) and `--max-mailboxes` only when it passes; the Measured row "`t_q` byte count" reads "blob count" (it is `COUNT(*)`). The residual row "Mailbox slots" of section 4 is unchanged in numbers and wording (user sign-off pending). No wire change |
| 2026-11-08 | PS-1078 (technical-director TD-PS1078; SL-RULE-SLOTS, user rule 2026-11-08: no residual without an end) | Section 4, "Mailbox slots": the closer sentence names PS-1076 (slice M2.1) and PS-1077 (slice M2.7) and Gate M2 (PS-038) (before: "No closing card, and why none", with the reason that the registration rate limit of PS-597 is the one lever); section 4, "Abandoned mailboxes" and section 8, O3: owned by PS-1077, which waits for the user's value (before: "no card on purpose", owner "producer, with the user"); section 4, "A grantee that spams": the storage effect of garbage is not removed by PS-162 (a reader confirms a blob only after its plaintext is stored or shown, PS-169) and stays until PS-1083 lets a reader delete a blob that can never open, and attribution is stated as a consequence of the design (before: "per-contact mailboxes are the later remedy"); 2.5, "Registry lookup": the 0.25 us difference is not a gate, the rule is equal operation counts (PS-656 row; before: "a residual that no gate resolves"). No rule, value or wire change |
| 2026-11-08 | PS-1062 (SL-RULE-PS1024 F1) | 2.14: the `ReserveIntro` refusals cost the same. The custodian lookup now runs before the limiter, so a limiter refusal pays it like a refusal for an unserved device and like a ticket (before, the limiter ran first and the response time told an exhausted bucket from a device the node does not serve). New symbol `t_cust` (notation, not a value); accepted `t_dec + t_cust + t_rl + t_tk`, refused (every reason) `t_dec + t_cust + t_rl`, a challenge store that cannot insert costs the accepted work without the insert; order lookup, limiter, ticket, charge; residual (a) applies. `constant_work.rs` gains the cases. No wire, value, setting or answer change |
| 2026-11-08 | PS-1092 (technical-director TD-PS1092; security-lead SL-RULE-SLOTS Q1 and Q3, user delegated 2026-11-08: safest, security-lead pick) | Section 4: the rows "IP and timing still link" (closer PS-1089, M4), "The clear sender header" (closer PS-1081, M4), "Intro denial of service: the target's ticket limit" and "filling the intro budget" (closers PS-1085, M2.1, and PS-1088, M5) name their closing cards; the ticket-limit closer says PS-1088 measures the remainder against the node-guide host rules and that a bound worse than the row opens a fix card before Gate PS-065 (no claim that a host rule ends it). Sealed sender is placed in v1 milestone M4, not Phase 2: header, non-goals, "What every blob shows" (1.2), 2.6 (Q14 residual, item 5), 2.11 (the Q14 sentence), section 3, section 4 (including its revoked-device row), section 5 item 5 and Q14 (section 7) read M4; own-device sync stays Phase 2. The user decision of Q14 (accepted until the adapted sealed sender) is unchanged; only its placement moved. No value, rule or wire change |
| 2026-11-09 | PS-597 (security-lead SL-HOLD-PS597, SL-DEC-PS597, SL-DEC-PS597-r2; user delegated 2026-11-08: safest, SL pick) | 2.3: the signature is checked first, before the store mutex and the floor, on a verified record; the `SQLite` store reads on plain reads and opens `BEGIN IMMEDIATE` only for an insert or a replace, which reads the floor again and decides again; a refusal opens no write transaction; `Register` has a rate per source prefix (burst 64, 60 an hour) and job slots (16/32/32 by class) off the swarm loop. 2.7: one sentence reconciles "no pool state" with ADR 0014 §2.11. 2.14: the Registration row prices the accepted record as the signature outside the mutex plus `t_w(138)` under it and `QUOTA_EXCEEDED` as the accepted work without the write plus `T_count(N)` (closer PS-1105); measured rows before and after M2, the contact `Put` and `Get` under `Register` saturation, `t_cust`, the contention count and who can force a commit (rows, not gates); the 1 ms rule of the step 0 is withdrawn. Section 4: "Mailbox slots" figures follow the `Register` limiter (about 16 h from one prefix, user sign-off pending kept); new residual "Key custody" (user sign-off pending, closer PS-598). No wire change |
| 2026-11-11 | PS-597 (user sign-off) | Section 4, "Key custody": the residual is signed by the user (closer PS-598). Spec section 4.5, the `Register` prefix table at its cap: the residual is signed by the user (closers PS-1085 and PS-1088). No wire change |
| 2026-11-11 | PS-1004 (CE-PS1004; holder SL-HOLD-PS1004, ADR 0001 [A32]) | 2.4: the mailbox read challenge is redeemed by `Get` only; the mailbox confirm carries no nonce (it is self-certifying, 2.11; the old row contradicted 2.11, security-lead pick, user delegated 2026-11-07). 2.7 and 2.8: the layouts of the intro confirm and the mailbox confirm. 2.10: both confirm domains registered, six domains prefix-free. 2.11: the PS-162 bullet in force. 2.12: `ConfirmMailbox` (fields 12 and 14, 2 960 bytes) and `ConfirmIntro` (fields 13 and 15, 3 004 bytes). Header non-goal: the wire of the confirms is in force |
| 2026-11-11 | PS-1105 (security-lead SL-PRE-PS1105; user delegated 2026-11-08: safest, SL pick) | 2.3: `QUOTA_EXCEEDED` on `Register` has two causes (the mailbox quota and a per-mailbox commit bound, 16 at once and 60 an hour, charged only by a commit that returned `Ok`, never on a repeat or a refusal), both retry later; the registered-mailbox count is kept under the store mutex and read again when `PRAGMA data_version` changes. 2.14: the `QUOTA_EXCEEDED` cell is the accepted work without the write and no scan; who can force a commit. Section 4: the rotation-race row. No wire change (`QUOTA_EXCEEDED` is the existing code), no schema change |
| 2026-11-12 | PS-1105 (sign-off) | Spec section 4.5, the open-admission sub-bullet under the `Register` prefix table: signed by the security lead under the user's delegation of 2026-11-12 (SL-DELEG-ASKS). Decision row of the `Register` rate: stale "user sign-off pending" replaced by the 2026-11-11 user signature. No wire change |
