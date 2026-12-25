<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0035 — History synchronisation, object level: locators, references, the payload schema, the root counter, rewrite and loss

- Status: **Accepted** (2026-12-10). Nothing of this ADR is built.
- Custom construction: **yes, four**. (1) The locator derivation of rule (a): a new HKDF label
  under `HistoryKey_k`. (2) The root counter, its per-device ratchet with a ceiling, the join (a standard add-wins set
  with a causal context, a bounded union) and the root quorum, rule (d). (3) The payload schema with its split of a large payload over several objects,
  rule (c). (4) The node-side authorisation of rules (e), (f) and (h): the history request and its proof, the replica
  rule for stored proofs, the `DeviceList` fetch rule and the delete (section 2.7). Each gets a security review before
  its code merges.
- Spec: follow-up F4 of [ADR 0019](0019-encrypted-history-format.md#7-open-points-and-follow-ups), both halves: the
  object level (rules (a) to (d), (g) and (i)) and the node side (rules (e), (f) and (h)).
  Its byte layouts and values are in the design text of the unbuilt parts (history synchronisation; not published yet).
- Related: ADR 0019 (the object format; sections 2.3 rule 3, 2.4, 2.7, 2.10 and 2.11), ADR 0001 section 2.3.1 (the
  registry), ADR 0002 section 2.12 (record tags), ADR 0012 sections 10.1 (AG1 to AG9) and 10.6 (dual signatures),
  ADR 0013 (randomness inventory), ADR 0032 (the per-device ML-DSA-87 key), ADR 0033 (placement and loss), and for the
  node side ADR 0009 section 2.7 (the control-plane cap), ADR 0011 (the `DeviceList` and its join), ADR 0014 section
  2.4 (the node's join), ADR 0021 sections 2.0, 2.4.1, 2.5.2 and 2.8.1 (limits, challenges, replica treatment, the
  repair horizon), ADR 0022 (the seal) and ADR 0025 section 10 (linking and revoking); threat model sections 2.1, 2.6
  and 2.12.
- Date: 2026-12-10
- Amended 2026-12-22: the history objects are the only source of a chat row between the devices of one account (section
  2.3 item 12); account-state items 6 (conversation cuts) and 7 (read places); item 5 holds every accepted
  correspondent; the key of a history entry is fixed.

## 1. Context

An account writes two things into the swarms under `HistoryKey_k` (ADR 0019): the **account state** (the records its
devices share) and the **history** (its messages). This ADR decides the four duties ADR 0019 leaves to this work (its
sections 2.3 rule 3, 2.7 step 6, 2.11 and 7) for what the account's own devices write and read: where a device finds its
objects, how objects name each other, what the plaintext holds, and what stops a node from serving an old root.

1. **Only a root has no pin.** An object reached by a reference is pinned by its object id (ADR 0019 section 2.7 step
   6); the object found by a locator is not, and a node can serve an older genuine one.
2. **Every device holds the seed, so every device can write**, and two can write a root at once. The design must name
   one result without a coordinator.
3. **A node stores opaque padded objects** (ADR 0019 section 2.11); the kind of an object is inside its plaintext.

## 2. Decision

### 2.0 The rules and where each one lives

| Rule | Subject | Written |
|---|---|---|
| (a) | Locators: the label `pigeon.history.locator.v1`, how a device finds its objects, what a node links | here, 2.1 |
| (b) | References: kind, size class and object id | here, 2.2 |
| (c) | The payload schema: kinds, version, canonical encoding, split, compression, account-state items | here, 2.3 |
| (d) | Root rollback and merge: the counter, the ratchet, the state join, two roots with one counter, first sight | here, 2.4 |
| (e), (f), (h) | The node side: authorisation, the `DeviceList` source, stored proofs, the wire and its protocol, deletion, the seal paths | here, 2.7 |
| (g) | Rewrite: a new object id every time | here, 2.5 |
| (i) | Loss: re-encryption under a new object id | here, 2.6 |

**Objects.** One **root** per account is found by a locator. It lists **references** to one `AccountState` object and to
the `HistorySegment` objects; a payload that does not fit one object is a `SplitHead` that lists its `SplitPart`
objects. The root is the only commit point (rule (b) item 4).

### 2.1 Rule (a): locators

1. **Label.** `pigeon.history.locator.v1` (25 bytes; the purpose is `locator`, the shape of ADR 0019 section 2.3 rule 3).
   The string is named here and registered with the code (ADR 0001 section 2.3.1); this ADR adds no registry row.
2. **Derivation.** `locator_k = HKDF-Expand(PRK = HistoryKey_k, info = label ‖ 0x00 ‖ key_version, L = 32)`: one fixed
   context byte, so the `info` is 27 bytes with one parse. There is one locator per key version `k` of ADR 0019
   section 2.3 rule 4; nothing else enters it. The locator is the storage key of the root, as the object id is the
   storage key of every other object.
3. **How a device finds its objects.** It derives `locator_k` for every key version in `[MIN_KEY_VERSION,
   KEY_VERSION]`, asks for the root there, verifies it (rule (d)), and then reads every object by the reference that
   names it (rule (b)). During a key rotation (ADR 0019 section 2.3 rule 4) it may find a root at two locators; rule
   (d) item 12 joins them.
4. **What a node can link.** A holder of the root learns the account from the authenticated request (ADR 0019 section
   2.10). A holder sees each write of the root and its time, and a party on a lookup path sees one locator asked for
   again over time: the metadata of ADR 0019 section 2.10 and of the threat model row of section 2.1. No party can compute a locator from an `AccountId` or any public value, so
   nobody without the seed can test whether an account has a root. The locator carries no network id: a node of a
   second network can link two locators of one account no better than it can link the same `DeviceList`, which both
   serve. Object ids are random and share no byte with each other or with the locator.

### 2.2 Rule (b): references

1. **A reference is 34 bytes:** `kind` (1) ‖ `size_class` (1) ‖ `object_id` (32). `kind` is the kind of the payload
   the reference promises (rule (c) item 2). `size_class` is the index 0 to 4 of the five bucket lengths of ADR 0019
   section 2.11 (4 096, 16 384, 65 536, 262 144, 1 048 576 bytes); any other value is refused.
2. **The reader.** It asks a node for the object by its id and checks, in this order and before it downloads the body:
   the declared length equals the bucket length of `size_class`; then ADR 0019 section 2.7 with the reference's
   `object_id` as the expected id (`ObjectIdMismatch`); then, after the padded form is unpadded, that the payload kind is
   the reference's `kind`, or `SplitHead` for a reference to a split payload (rule (c) item 7). A mismatch refuses the
   object and nothing from it is used.
3. **An object that cannot be found** is the typed error `ObjectUnavailable` of ADR 0033 section 2.6 with its id. The
   reference stays in the state; the reader shows a gap and reads the other references. A reference is never skipped,
   dropped or replaced because its object is missing, except by rule (d) item 10a.
4. **Order of writing: children first, the root last.** A writer stores the parts, then the head, then the segments and
   the account state, and the root only after the node accepted each of them. A write answered *deleted here* (rule
   (f)) is not a stored child: nothing was stored, so the writer does not count it as accepted. A reference in a
   stored root therefore names an object that was stored. A failed child sends no root. A root goes in a write request of its own (rule (d)
   item 3a). A root write is complete when `q` holders of the locator's set accepted it (rule (d) item 9); until then
   the writer retries. A writer answered *root slots full* deletes at that holder its own roots there other than the
   newest one the holder accepted (it keeps the ids of its own roots not yet deleted with the ratchet records) and
   every root that rule (f) item 8 (b) lets it delete there, then writes again; a holder that still answers it
   counts as one that did not accept (the write completes at `q` holders).
5. A root lists no pair (reference and dot, rule (d)) twice, and no id of a kind that rule (c) item 2 forbids at that
   place (a `SplitPart` is referenced only by a `SplitHead`). The reader refuses a root that does. An honest writer adds
   an id once; one id under two dots comes only from a re-add (rule (d) item 7) and costs room in the cap.

### 2.3 Rule (c): the payload schema

**Envelope.** The padded plaintext of ADR 0019 section 2.11 is `u32 BE L ‖ payload ‖ zero bytes`. The payload is `kind`
(1) ‖ `schema_version` (1) ‖ `body`. Both bytes are inside the plaintext, so the AEAD authenticates them (AG1) and a
node cannot read them. This ADR does not decide the padding scheme, the bucket values or the cap again: ADR 0019
section 2.11, "Decided 2026-12-10", is the home of 1 048 281 bytes as the largest payload of one object.

1. **Kinds.** `0` is reserved and never valid.

   | Kind | Name | Body |
   |---|---|---|
   | 1 | `Root` | counter, causal context, optional `AccountState` reference, the `HistorySegment` references with their dots (rule (d), 2.4) |
   | 2 | `AccountState` | the items of item 9 |
   | 3 | `HistorySegment` | message entries of the history |
   | 4 | `SplitHead` | total length and the references of the parts (item 7) |
   | 5 | `SplitPart` | the index and one piece of a split payload |

   An unknown kind is refused before any field is read. A kind is a table row, never computed (AG2).
2. **Where a kind may appear.** A locator yields only `Root`. A root's references carry `AccountState` or
   `HistorySegment`. A `SplitHead` lists `SplitPart` references only. A kind at another place is refused.
3. **Version.** `schema_version` is `1`; `0` is reserved. The reader has a floor `MIN_SCHEMA_VERSION = 1` and accepts
   `[MIN, NEWEST]` (AG3, AG4); a value outside gives its own typed error before any field is read. The writer writes the
   newest. There is no negotiation: only the account reads its objects (AG5). There is no per-account format ratchet:
   during a rotation objects of two versions are legitimately live; recency is the root counter's task (AG6, rule
   (d)). Cost is the size of the objects (AG8). A frozen vector and the downgrade tests are required (section 3; AG9).
   A change is a new version, never an edit (AG2); before the first public release it replaces the old form in place
   (ADR 0012 section 10.1, amendment to AG2 and AG4).
4. **One canonical encoding.** Integers are big-endian and fixed width; a list is a count then its elements; a list
   whose order is defined is strictly ascending in it; nothing is optional except where a flag byte says `0` or `1`;
   nothing follows the last field. The reader refuses any other form, and re-encoding what it decoded must give
   the bytes it read.
5. **Sizes before processing.** Every count and length is checked against the bytes that remain, before any allocation
   or loop (`count × minimum element size ≤ remaining`). A split payload's declared total is checked against its cap
   before its first part is fetched. The object cap and `max_object_len` are those of ADR 0019 section 2.7.
6. **Padding.** The padded form, its read checks and the one-form rule are ADR 0019 section 2.11. This schema adds
   nothing to it; its payload sits in the smallest bucket that holds it.
7. **A payload above one object.** The payload of ADR 0019 section 2.11 rule 3 is the whole payload `W` =
   `kind ‖ schema_version ‖ body`. If `len(W) ≤ 1 048 281` it is one object. Otherwise `W` is cut into pieces of exactly
   1 048 275 bytes (the last holds 1 to 1 048 275) and each piece is a `SplitPart`: `5 ‖ version ‖ u32 index ‖ piece`;
   a full piece fills the 1 MiB bucket and the last part sits in the smallest bucket that holds it (ADR 0019 section
   2.11 rule 3). The `SplitHead` is `4 ‖ version ‖ u32 total_len ‖ part references`, with the count implied
   by `total_len`. The reader fetches the parts by their references, checks each index equals its position, joins the
   pieces, checks the length equals `total_len`, and then decodes `W` as an ordinary payload whose kind must equal
   the reference's. A payload that fits one object is never split, and an empty last piece is refused (one form per
   payload). At most 16 parts (16 772 400 bytes): the reader holds the parts and `W` until they verify, about 35 MiB
   at the cap [D]; a larger set needs a new schema version. A node sees the number and sizes of the objects of a
   write and nothing else (ADR 0019 section 2.11).
8. **No compression.** Schema version 1 does not compress. The bucket of a compressed write would be a function of its
   content, and a write mixes the account's own text with messages that others chose; whoever chose part of the
   content could learn from a bucket step whether a guess repeats text in the same write. A later version that compresses
   must state what the bucket reveals before it ships (ADR 0019 section 2.11 rule 5).
9. **Account state: the items.** Schema version 1 carries exactly these items; a new item type is a new row here with its
   gain column and a new schema version. An item is `type` (1) ‖ `stamp` (8, the root counter at which it was last
   set, at most the counter of the root that references the state; the greater stamp wins and, at an equal stamp, the smaller value bytes) ‖ `u32 length` ‖ `value`, types strictly ascending, each at most once. A seed holder reads every item (the key
   derives from the seed alone, ADR 0019 section 2.10); the table says what that reading gives, in the form of
   [threat model section 2.6](../security/threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed).

   | Type | Item | Merge | What a seed holder gains by reading | What it can do by writing, and the bound |
   |---|---|---|---|---|
   | 1 | The networks of the account: network ids, the gateway endpoints its clients dial (with their `PeerId`s), and the username publication choice per network | last (stamp, bytes) wins | Which networks the account is in, including private ones, and the endpoints of its gateways. No credential: clients never hold a network key | Name an endpoint it runs. **Bound:** a device dials an endpoint first learned from account state only when it holds no address of that network from its peer cache, an invitation or its provisioning (the recovery bootstrap); otherwise it ignores it. So it cannot redirect a device that has any address, nor learn its IP. A device recovered from the seed with no address of that network dials it once confirmed: that holder learns its IP and can withhold that network from it, at the visible cost below |
   | 2 | The chosen name and the signed username records kept for a retry | last (stamp, bytes) wins | The chosen name even where it is not published; the signed records are public once published | Change the name field. The records are signed by the identity key, so it adds no power a seed holder lacks |
   | 3 | The networks where the account is an administrator and the addresses of the nodes it owns | last (stamp, bytes) wins | Where its owned nodes run and which networks it administers: targets for denial of service. No signing power: node and administration keys are not in the state | Name an address it runs. **Bound:** the endpoint rule of type 1 applies to owned-node addresses too |
   | 4 | The governance vote record: network, height, round and message id of each approval | union, the `N` greatest by stamp | Which operations the account approved and at which round; the log shows approvals to members anyway | Add an entry. It has the effect of the same approval signed with the identity key, which a seed holder can sign anyway (governance vote rules) |
   | 5 | Accepted correspondents (added, written to or accepted by the user), the set of [ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules) | union, the `N` greatest by stamp | The set of accepted correspondents: part of the social graph, never a message or a key | Add its own account: the request screen is skipped for it on every device. **Bound:** its messages pass every other check of a message from a contact, and the accepted list shows it |
   | 6 | Conversation cuts (not built yet) | union, the `N` greatest by stamp; a cut too far ahead of the reader's clock stays out of the join (below) | Which chats were deleted, and when | Hide copies up to a cut from the devices that do not hold them; writers leave them out of the swarm copy, rule (i) does not bring them back, and nothing undoes a cut that entered a join. Push other cuts out of the `N`, so that a device that did not make them takes those copies again where a copy is left. **Bound:** no row that a device holds is deleted; a cut enters a join only at or below the clock of the reader plus one hour, so a cut planted for a later time ends with the key that wrote it; no more than its power to delete the swarm copy and to write entries, at the same visible cost |
   | 7 | Read places (not built yet) | for each account the greatest (stamp, value bytes), then the `N` greatest by (stamp, then smaller `AccountId`) | Which chats were read, up to which received text, and when | Move a read place, so that rows which a device holds show as read. **Bound:** a device applies a read place only forward, and only when it names a received row that the device holds, so no entry marks a later message as read |
   | | The message entries of the history segments (kind 3) | pairs by rule (d) | Every message, as ADR 0019 section 2.10 says | Write an entry that shows as received from, or sent to, any correspondent. **Bound:** an entry read from the swarm is the account's own record, shown as restored history and never as a message verified from the correspondent (it holds no signature of the contact) |
   | | The root itself: its pairs and causal context, its counter | join by rule (d) | How many segments exist and which device keys wrote | Remove references from every device's state (a context that covers dots it lists no pair for) and hold the account at `RootFull` within the bounds of R4 A2 and A2b. **Bound:** a join changes the swarm index, never the local history of a device; nothing is deleted at a node except by rule (f); a device that holds the plaintext lists it again (rule (i)) |

   Every write needs a key that a node serves as active in the `DeviceList`, so it has the visible cost of the residual
   "Reading history with the seed after a revoke" in the threat model (section 2.6).

   **A union item** (types 4, 5 and 6): its value is a list of entries `stamp (u64) ‖ entry`, strictly ascending by
   `entry` bytes (the stamp is not in the order), each entry once, every stamp 1 to the counter of the root that
   references the state; the item stamp of a union item equals its greatest entry stamp. A union item with more than
   `N` entries (`N5 = 8 192` for type 5, 40 bytes per entry, 327 680 bytes; `N4 = 1 024` for type 4, at most 306 bytes
   per entry, 313 344 bytes; `N6 = 4 096` for type 6, 56 bytes per entry, 229 376 bytes) is refused at the read, its count checked before any loop. Types 4 and 5 at their caps take 641 024 bytes. 8 192 accepted correspondents is far above a person's count; a bot with more keeps the newest 8 192
   in the swarm copy and all of them locally. Votes are pruned below the last final height, so 1 024 open approvals is
   far above an honest count. The join is rule (d) item 6.

   **Conversation cuts** (type 6, not built yet) are a union item: `stamp u64 ‖ AccountId (32) ‖ sent cut u64 ‖ received
   cut u64`, at most 4 096 (`N6`), and one account may have several. A cut is a time in milliseconds. A delete of a chat
   adds one entry, and no other act writes one.
   - *What it does.* For each account and direction the greatest cut in the stored state, or of a delete made on this
     device, counts. An entry whose sender time is at or below it is never taken from an object, and writers leave it
     out at the next rewrite. A cut never deletes a row that a device holds. A device keeps the greatest cuts of its own
     deletes beside the state, one record for each account, so they count also when the join leaves them out for room;
     it never adds them again by itself.
   - *Which cut enters a join.* Of a root that the device reads, only one whose two times are both at or below the clock of the reader plus `W` (3 600 s). The cut of the device's own delete enters its state without this check. The reader joins the root as if it did not hold a later one. It keeps the cuts that it left out of the
     newest root of each asked key beside the state (at most `N6` for each key, 229 376 bytes), in none of its roots,
     decides them again at each later pass, and drops them when it closes that key (rule (d) item 14) or the key is
     retired (item 7). In a union a missing entry removes nothing, so a wrong clock only delays a cut. After the join
     nothing reads the clock: a cut in the state counts also when the clock goes back.

   **An item with one entry per account** (type 7, not built yet): its value is a list of entries, strictly ascending by
   the `AccountId`, with the stamp rules of a union item. Read places: `stamp u64 ‖ AccountId (32) ‖ sender time u64 ‖
   SHA-256(text) (32)`, at most 1 024 (`N7`). A read place names the last received row that was read, so it needs no
   direction: the user's own rows are never unread. When the received cut of a delete made on this device is at or above
   a read place whose hash is not zero, the device writes that entry again with that cut as the sender time and 32 zero
   bytes as the hash, under the stamp of that write, and a device writes no read place for a row at or below a received cut that counts. So the hash of a deleted text leaves the state: the hash of a short text can be guessed. One such hash can stay until the next read place of that chat, when a device wrote it before it had the cut and the device that made the delete is gone. A device marks rows as read only up to a received row that it holds. An entry with 32 zero bytes names no row, and an entry whose row the device does not hold waits: neither marks a row as read, and neither holds back the next read place that the device writes.

   The join takes for each account the entry with the greatest (stamp, value bytes), then keeps the `N7` greatest entries
   by (stamp, then smaller `AccountId`). At one stamp the greater value bytes stay, not the smaller as in types 1 to 3,
   because the value starts with a big-endian time: the later read place stays. The join of this item reads no clock. An
   entry that it leaves out for room stays on the device, the device never writes it again by itself, and the item never
   fails a write. An item over its cap is refused at the read, its count checked before any loop. Types 6 and 7 at their
   caps take 311 296 bytes together; one object still holds items 1 to 7, with about 95 900 bytes for items 1 to 3
   before a split.

10. **Per-device secrets never go in.** The device authentication key, the device ML-DSA-87 key (ADR 0032), the
    libsignal sessions, the private prekeys, `HK`, the database key and the root key are per-device secrets, and so are
    the mailbox keys, write keys and received grants and the recovery seed. A state that carried any of them would
    hand every seed holder what today needs a device: a mailbox, a write permission, a session. The codec has one
    encoder per item of the table and **no generic encoder** (no `Serialize` bound); a type outside the table has no
    way in, and the secret types already have no `Serialize`, `Debug` or bytes accessor (ADR 0001 section 2.7.1). A
    compile-fail test per secret type proves it (section 3).
11. **An item is data, not an instruction.** The writer is any seed holder, so a reader validates every item as it
    validates any input and acts on it only through its own checks: an endpoint is dialled only by the endpoint rule of
    the table and after the `PeerId` it names has authenticated, a signed record is verified before it is sent, a vote
    is counted only as the governance rules count it. A forged item is bounded by the "can do" column above.
12. **One source of a chat row (not built yet; milestone M2.10).** Between the devices of one account the history
    objects of a joined root are the only source of a chat row: no message from one own device to another creates,
    changes or removes one, and a faster path, if one is built, carries the same entry under the same key and never
    replaces the object.

### 2.4 Rule (d): root rollback and merge

The account's state is a standard state-based CRDT: an add-wins observed-remove set of references with a causal context
and no tombstones (the optimized OR-Set of Bieniusa et al., 2012, in the dot-store form of Almeida, Shoker and Baquero,
"Delta state replicated data types", 2018), with last-writer-wins registers and bounded union sets (the `N` greatest by
stamp) for the account-state items. Each root carries one such state; each device keeps one and only ever joins into it.

Body of a `Root`: `counter` (u64) ‖ `retired` (u64) ‖ `u16` count ‖ that many **context entries** (`key` 33 ‖ `added_at`
u64 ‖ `max` u64 ‖ `closed` u8, 50 bytes), strictly ascending by `key`, at most `MAX_DEVICE_ENTRIES` (640, ADR 0032 section 6.2) ‖ flag (`0` or `1`) ‖ the `AccountState` reference if the
flag is `1` ‖ `u16` count ‖ that many **pairs** (reference 34 ‖ `entry` u16 ‖ `seq` u64), strictly ascending by (object id,
`entry`, `seq`), at most 22 000. The largest root is `20 + 640 × 50 + 1 + 34 + 2 + 22 000 × 44` = **1 000 057 bytes** (1 000 061
padded, in the 1 MiB bucket; below 1 048 281) [D]. The context cap is the `DeviceList` entry cap and follows it (ADR 0032 section
6.2: values equal to the entry cap follow it).

- A context entry names a device authentication key with its `added_at`, as the reader's joined `DeviceList` holds them
  (ADR 0011). A **dot** (`key`, `seq`) is the write of that key at root counter `seq` (in a pair: the key of entry `entry`,
  and `seq`); a device that adds a reference in its write at counter `c` gives it the dot (own key, `c`).
- A key is **retired** when the reader's joined `DeviceList` revokes it by its floor: the list does not hold it and its
  `added_at` is below the list's floor (ADR 0011, merge list point 7.2). A listed key is never retired, whatever its
  `added_at`, and neither is a revoked key the list still carries as a tombstone.
- A context **covers** a dot (`k`, `s`) when it has an entry for `k` whose `max` is at least `s`, or when `k` is retired.
  `max` of a key means: every write of that key up to `max` is in this state, which holds because each write of a key
  carries the whole stored state of its device.
- The **state** of a root is its pairs, its context and its account-state items. A key gets an entry when it first adds
  a pair and keeps it until it is retired (item 7); only keys the list holds have entries, so at most
  `MAX_DEVICE_ENTRIES`.

1. **The counter** is an unsigned 64-bit integer compared as a number, inside the plaintext. It never wraps: a writer at
   `2^64 − 1` refuses to write (`RootCounterExhausted`), because a wrap would make an old root look new. It is reached
   only above the cap of item 1a, after `2^32 − 1` writes of the device's own.
1a. **The ceiling.** A device joins a verified root, and counts it for `accepted` or item 13, only if its counter is at
   most `ceiling(now) = J × min(floor(now / W) + 2, 2^32 − 1)`, where `now` is the device's wall clock in Unix seconds
   when it decides (a time before 1970 counts as 0), `J = 2^32` and `W = 3 600` seconds. A root above it is **held
   back**: not joined, not counted, not "a root it joined" for item 2 or item 8, and `RootAhead` is reported; its object
   id, hash and counter are kept with the ratchet records so it is not downloaded again, and it is decided again by this
   rule at each later read pass. Nothing of the ceiling is stored. Honest counters step by one per write from 1 (and
   crash gaps, item 2), so with no attacker every counter stays below `2J = 2^33` for 272 years at one root per second
   and every device admits every honest root whatever its clock reads. A party served as active (R4) raises counters at
   most to the ceiling of the reader whose clock is furthest ahead: `J` per `W` of wall-clock time, about `2^51` on
   2026-12-10. The cap `2^64 − 2^32` is reached only by a clock about 490 000 years ahead, and every writer keeps at
   least `2^32 − 1` writes of its own above it (136 years at one root per second), so no served root and no clock
   exhausts a device. `W` is the largest clock skew any rule accepts (ADR 0021 section 2.6.2, "The ahead limit"; the
   skew range of ADR 0030 section 2.1): a root an honest device writes just after it joined a root at its own ceiling is
   admitted within `2W` (7 200 s) by a reader whose clock lags the writer's by at most `W`. The clock decides only which roots, and which conversation cuts of a root (rule (c) item 9), enter a join: the ratchet of item 2, the comparison of item 4 and the name of item 5 never read it, so a wrong clock delays joins and changes no counter or order, and removes nothing from a state (R4 A10).
2. **The ratchet and the stored state.** Each device keeps `accepted` (the highest counter of a root it joined), `allocated` (the highest counter it issued) and its **stored state** `S`, in records of the SQLCipher store
   under the record tag and the record-set sum of ADR 0002 section 2.12; a bad tag, or a partial restore of the file, is
   refused at the open. The counters only go up, and `S` only ever becomes `join(S, X)` for a verified root's state or
   its own change `X`: never the state of a root alone. A writer takes `max(allocated, highest counter it joined) + 1` and
   stores that counter and the new `S` in one commit before it sends the root; a failed commit sends nothing, and a
   crash after it leaves a gap, never a reused counter or a lost change.
3. **Order of a read.** The checks of ADR 0019 section 2.7 and of rule (b); then the payload kind (`Root`), the version,
   that the header's `key_version` is the `k` of the locator it was found at, and the field relations: every `max` is 0
   to `counter`, and 0 only in an entry whose `closed` byte is 1; every `closed` byte is 0 or 1; every `entry` names an entry, every `seq` is 1 to the `max` of its entry, and every item stamp of the
   state it references is at most `counter`. A failure refuses the root. Then each context entry is checked against the
   reader's joined `DeviceList`: an entry the list holds (same key and `added_at`) is kept, an entry of a retired key is
   dropped (its dots are covered), and any other entry, or a `retired` above the list's floor, holds the root back until
   the reader holds a list that decides it (it fetches the list). No state changes before the root verified in full.
3a. **Root admission: asked by key, proved by the stored proof.** A device reads roots only through the root-heads read
   (section 2.7.2, kind `0x05`): per locator it asks each holder of the locator's computed set for the heads of its
   **asked keys**: every key its held `DeviceList` lists active (its own included), from a list that a fetch of the
   served own list refreshed within the last 45 minutes (the longest re-check interval of ADR 0027 O1), and every key
   that list revokes by a tombstone while the device holds that key **open** (item 14). It never asks a key the list
   does not hold (never listed, newer than the list, or dropped by a floor), a standby key or a revoked key it holds
   closed (item 14); a `closed` byte on the entry of a key its list lists active changes nothing here. When the list
   fetch does not complete, the pass asks and admits nothing. A holder answers per asked key at most 2 heads (object id,
   length, SHA-256 of the root bytes): the roots it keeps under that locator whose stored proof names that key (section
   2.7.1 item 2).

   A device fetches a root only for a head (id and hash) that `q` holders (item 9) name under the same asked key, once
   per head (verified heads are kept with their verdict and counter while a holder names them). It fetches the stored
   proof first (at most 7 816 bytes, section 2.7.12) and admits the root only when the proof verifies as replica intake
   does (section 2.7.5 item 2, steps (3) and (5)): its entry is the locator, the id, the length and the head's hash;
   stage 1 of ADR 0032 section 4.3 passes; its device key is the asked key; and stage 2 binds it to that key's entry in
   the reader's held list: the active entry for an active key, the tombstone entry for a key in its cut (the
   revoked-entry holder of ADR 0032 section 4.3, used by this read only, never to authorise). Then it fetches the body
   once, from any holder that named the head, and its SHA-256 must equal the head's hash. When a proof or a body fails,
   the device fetches it again in the same pass from another holder that named the head, still counts and was not yet
   asked for it in that pass; a fetch that does not complete (a timeout, a failed connection) gets that holder no
   further fetch in that pass, and it still counts toward `q`. The head fails for the pass when fewer than `q` counting
   holders name it or no such holder is left. An admitted root may be joined (items 4 and 14), held back (item 1a) or
   counted (item 13).

   **A holder that misbehaves gets no further fetch in that pass and its heads stop counting toward `q` in it:** an
   answer that does not decode (more than 2 heads under one key cannot be encoded), a proof that fails stage 1, the
   entry check or stage 2, a proof whose key is not the asked key, a body whose SHA-256 is not the head's hash. Per pass
   and per locator a dishonest holder costs a reader at most one heads answer, one proof and one body; a holder whose
   fetch does not complete costs it at most one request timeout; a key the reader does not ask costs it nothing. A root
   write goes in a write request of its own, and honest holders refuse any other (section 2.7.2 item 3).
4. **Comparison.** Every admitted root by an active asked key at or below the ceiling (item 1a) is joined into `S`
   whatever its counter (after item 7 when the list changed); a root by a key in its cut is joined only by item 14.
   Above `accepted`, `accepted` rises. Equal with the same payload bytes: the same root, whatever its object id (rule
   (i)). Below: `RootRolledBack` is reported, `accepted` stays; joining an older root of the lineage changes nothing (no
   rollback power), and a late sibling branch keeps its unique changes.
5. **Two roots with one counter** are both joined; neither wins. The one named as current has the smaller payload bytes
   at the first differing byte; valid roots of one counter are never prefixes of each other (each count precedes its
   list).
6. **The join.** The pairs are those listed by both, plus each pair of one side whose dot the other side's context does
   not cover; the context takes per key the larger `max` (both sides carry the reader's `added_at`, item 3), the larger
   `retired` and the logical or of `closed`; a last-stamp item keeps the greater stamp and, at an equal stamp, the
   smaller value bytes; a union item (rule (c) item 9, entries `stamp ‖ entry`) takes per entry the greater stamp, then
   the type's pruning rule (the governance rule for type 4, below the last final height; none for types 5 and 6), then keeps
   the `N` greatest entries by (stamp, then smaller entry bytes): `N5 = 8 192` for type 5, `N4 = 1 024` for type 4 and `N6 = 4 096` for type 6, constants of schema version 1, the same on every device (a conversation cut above the clock limit of rule (c) item 9 is not part of the join); the item of type 7 takes for each account the greatest (stamp, value bytes), then keeps the `N7 = 1 024` greatest entries by (stamp, then smaller `AccountId`) (rule (c) item 9). Per-entry max (for type 7 the greatest (stamp, value bytes) of each account) is a join-semilattice, and "the `N` greatest
   under a total order" satisfies `top(top(A ⊔ B) ⊔ C) = top(A ⊔ B ⊔ C)` (an entry cut from `A ⊔ B` is below `N` entries
   that stay in every larger set, and a copy of it with a smaller stamp ranks lower still, and one with the same stamp and smaller value bytes no higher), so the join never brings a
   pruned or cut entry back. An entry the join cuts is not removed from the device's local accepted set, vote record, cuts of its own deletes or read places,
   and a device never re-adds a cut entry by itself: that would make honest devices evict each other in turn once the
   honest set passes `N`. For a reader that holds one list the join is **commutative, associative and idempotent**, so
   every order of joins gives one state: the retired keys only add one fixed set of covered dots to every context.
   Revocation by a floor is monotone (a joined list never holds a retired key again; listing it anew gives a new
   `added_at`, a new key, ADR 0011 point 7.8), so as the devices' lists join, their joins converge. A device **removes**
   a reference by dropping its pair and keeping its context; it **adds** one as a pair with its own new dot; a rewrite
   does both in one write (rule (g)). A pair leaves a join only when the other side saw its add and removed it, when its
   key is retired after the device re-added what it held (item 7), or when item 10a drops it. **Convergence is kept:**
   the ceiling of item 1a, the clock limit of a conversation cut, the asked keys and quorum of items 3a and 9, the cut of item 14 and the pause of item 10 decide only which roots and which conversation cuts enter a join and when, which a state-based CRDT tolerates in any order and with any delay. An
   honest root by an active key that `q` holders hold is joined by every device at its first complete pass after its
   list lists that key, or within `2W` of it when it followed a root at the ceiling (item 1a). The asked keys change
   only with the list: a key enters when the list lists it active, and leaves only by a tombstone (then the cut of item
   14 joins its roots once, and each device that joined one writes it into a root of its own, item 8) or by a floor
   (item 7). So a pair any device joined reaches every device through that device's later roots, which an active key
   wrote. `closed` is a logical or and is taken only from roots by active keys (item 14). Item 10a is the ordinary
   remove above; the union join is a join-semilattice with `N` fixed per schema version.
7. **Retirement**, the only rule that forgets, acts on retired keys only. A confirmed device that comes to hold a
   `DeviceList` that retires a key whose dots `S` lists first adds those references again under its own dot (the same
   object id; nothing is sealed again), in one commit with a new counter (item 2), before it joins any root under that
   list; then it drops the entries of those keys, sets `retired` to the list's floor and writes (item 8). An unconfirmed
   device takes the list and counts roots under it as answers (item 13), but joins them only once confirmed, re-adding
   under a dot above its raised `allocated`. A listed device keeps its entry across a compaction.
8. **When a device writes.** When it has a change, or when no root it joined **by a key its list lists active** holds
   `S`, or when the root by an active key that holds `S` was named by fewer than `q` holders of its locator's set in a
   complete pass (rule (i) item 3); it writes `S` joined with every root it joined and its change. Marking a key closed
   (item 14) is a change. A held-back root (item 1a) never triggers a write, and neither does a conversation cut that was left out of a join (rule (c) item 9). Nothing `S` holds is retired by reading
   (item 7), so a change is in every later `S` whatever roots, counters and order nodes served. A write that adds no
   pair takes no dot, so two devices that join the same roots write equal states and stop; when one of them left a conversation cut out, its state is part of the state of the other, and they stop too.
9. **What a node can hide, and the root quorum.** A root enters a join (and counts toward `accepted`, or is held back)
   only when `q = min(2, ceil(s / 2))` distinct holders of its locator's computed holder set (`s` its size) named its
   head (id and hash) under the same asked key, each over a connection authenticated end to end to its `PeerId`, and its
   proof and body verified by item 3a; answers one relay or gateway carried for several holders count as one (as item
   13); a holder cut off by item 3a does not count. `q` by `s`: 1 gives 1, 2 gives 1, 3 gives 2, 4 to 20 give 2. Byte
   equality through the hash: a seed holder can seal two different objects under one object id, so an id alone does not
   pin a root's bytes across holders; the head's hash does, because the proof's entry binds it and the body must match
   it. A writer's root write is complete when `q` holders accepted it; until then it retries (rule (b) item 4). By
   serving one of two roots, an old root, or none, a node delays the join and shows a stale state, and only while
   `s − q + 1` holders hide the same root (7 of 8; every holder at `s <= 2`). It cannot forge, merge, remove, lower a
   counter or roll `S` back. A change is lost only if its author's store is gone and every holder dropped every root
   that carries it before a device read one, or fewer than `q` holders ever held such a root (how long a holder keeps a
   root is the node side, section 2.7; R3, R5). **What the quorum bounds.** Injection is closed by item 3a: a root is
   admitted only with a stored proof by an asked key, which colluding holders cannot make; for a key in its cut, `q`
   colluding holders with the revoked key's private key can offer at most `floor(2s / q)` roots per locator, once per
   device (R4 A8). The quorum is kept because it bounds the heads a device fetches (`floor(2s / q)` per asked key per
   locator: 8 at `s` = 8, 20 at `s` = 20) and sets the hiding threshold `s − q + 1`; its cost is one proof and one body
   per new head.
10. **Caps.** At 22 000 pairs a writer first merges segments (rule (g)); if the state still does not fit, it fails with
    `RootFull` and sends nothing. A pair is never dropped to make room (only by item 10a), and the same state gives the
    same error on every device. A union item never fails a write: the join keeps its `N` greatest entries (item 6), and
    a union item with more than `N` entries is refused at the read. Readable junk segments are no `RootFull` case: rule
    (g) merges them, at the cost of reading them, bounded by the account limit at honest holders; junk that a dishonest
    holder serves is R4 A2b. **The pause.** A device whose stored state holds more than 22 000 pairs joins no further
    root (it still reads, admits and holds back; cut members wait with their bytes, item 14) until rule (g) or item 10a
    brings it to 22 000 pairs or fewer; a join that started at 22 000 or fewer completes, so `S` never holds more than
    44 000 pairs (one root adds at most 22 000; 1 936 000 bytes of pairs).
10a. **An unusable reference.** A **confirmed** device drops a pair (drops it and keeps its context: the remove of item
    6) when all hold: (1) it holds no plaintext of the object (otherwise it repairs it by rule (i)); (2) in two client
    audit passes (ADR 0033 rule (g)) at least `H` apart (7 days, ADR 0021 section 2.8.1), no holder of the object's
    computed holder set served a usable copy (one that passes rule (b) item 2 and decodes by rule (c); for a `SplitHead`
    every part), and at least `s − q + 1` of them answered (`s` the size of that set; the hiding threshold of item 9, 7
    of 8), each "not held" or with bytes that fail those checks, over connections authenticated end to end; (3) the pair
    was in `S` at the first of the two passes. A stale root cannot bring the pair back (its context covers the dot), and
    a concurrent re-add under a new dot is kept once and dropped after its own two passes.
11. **A store that went back.** A root whose entry for the device's own key has a `max` above `allocated`, or that lists
    a pair with the device's own dot at `allocated` that `S` does not hold, shows a whole restore of the profile file or
    a seed holder writing under its key: the device becomes unconfirmed (item 13) before it writes (residual R2).
12. **Several locators.** Roots found under every key version are joined into the one `S` of the account; the counters
    are per account, not per key version.
13. **First sight.** A device with no `accepted` value (recovered from the seed, or whose store reports a restore) is
    **unconfirmed**. A **complete pass** is a read pass in which, at every locator, heads answers arrived from `m`
    distinct holders over connections authenticated end to end. A linked device is not: it takes `accepted` from its
    provisioning, which the linking device authenticates and sends only while it is confirmed itself (ADR 0025 section
    9.7, "The accepted root counter"). It asks every holder of the locator's computed holder set (ADR 0033: `k` = 8 by
    default, up to 20 in full mode, fewer only in a network with fewer members) and is confirmed after
    `m = min(3, size of that set)` verified answers; a silent or unreachable holder never lowers `m`. An authenticated
    answer that the holder keeps no root at the locator (a heads answer with no head under any asked key, section 2.7.2
    item 7) counts as an answer at counter 0, so the device of an account that never wrote a root is confirmed too; a
    holder that hides a root this way withholds, the `a^m` of R1. An answer counts only over a connection authenticated
    end to end to its holder's `PeerId`; answers one relay or gateway carried for several holders count as one. An
    answer counts at the highest counter of an admitted root (item 3a) with the quorum of item 9 that it served at or
    below the ceiling (item 1a), or at 0 when it served none, as an empty answer. On confirmation it takes the highest
    counted counter as `accepted`, raises `allocated` to at least `accepted` (so every own `max` it saw is below its
    next dot), re-adds by item 7 and joins every answer's root that has the quorum of item 9, and the members of every
    cut it runs in that pass (item 14); held-back roots are not joined on confirmation. Until then it writes no root,
    deletes nothing and acts on no item. An older genuine root alone is taken only if every answer is old (`a^m`,
    residual R1); behind one gateway the device stays unconfirmed; a stale view is never forged.
14. **A revoke never waits; the cut of a revoked key.** A revoke (row D14 of ADR 0025 Appendix A) has no history step:
    no read, write, acceptance or confirmation comes before its keep, and `RootFull`, an unconfirmed state, or holders
    that withhold or cannot be reached never delay or refuse it. A device that revokes its own key (row D16) does
    nothing more here.

    A device holds a key K **open** from the commit that gives it a list revoking K by a tombstone (row D14 when it
    signed that list, row D15 when it learned it, the first list of a linked or recovered device included) until it
    holds K **closed**: its stored state has a context entry for K, with the `added_at` of the list's tombstone, whose
    `closed` byte is 1. Every device does this alike; none needs to know whether it made the revoke. An open key is
    asked (item 3a). At the first complete pass (item 13; for an unconfirmed device, the pass that confirms it), after
    it joined that pass's roots by active keys, the device:
    - reads nothing more for K if K is now closed in its stored state;
    - otherwise runs K's **cut**: the members are the heads under K that `q` holders named in that pass and whose roots
      item 3a admits, at most `floor(2s / q)` per locator. The set is frozen: no root by K enters it later. A member at
      or below the ceiling is joined (when the device is confirmed and not paused; else at its confirmation or when the
      pause ends, its bytes kept with the ratchet records until then); a member above the ceiling is held back and
      joined once the ceiling reaches it within `2W` (7 200 s) of the cut pass, and dropped after that, never deleted. A
      member is joined with its `closed` bytes read as 0: a closed mark is taken only from roots by active keys.
    - once every member is joined or dropped, marks K closed in its stored state (a context entry for K with `max` 0
      when it has none) and never asks K again.

    A device that holds K open, has not run its cut, and joins a root by an active key whose entry for K is closed,
    holds K closed and runs no cut. No root by K enters a join outside its cut once the list revokes K. While its cut
    waits, the device fetches no head under K that is not a member. A retirement of K (item 7) ends an open cut and
    drops its waiting members. Each write carries the whole stored state of its writer (item 8), so a member holds every
    change of K up to it. A device never re-attests a root (section 2.7.5 item 3): a re-attestation would give a root by
    a revoked key a proof by an active one. Waiting members take at most `floor(2s / q) × 1 048 576` bytes per open key
    per locator (8 388 608 at `s` = 8).

### 2.5 Rule (g): rewrite

1. A rewrite is any second encryption of a logical object: new content, a re-encryption under a new key version (ADR
   0019 section 2.3 rule 4), a loss repair (rule (i)), a merge of segments, a retry that seals again. **Every rewrite gets
   a new object id**, drawn by the writer of ADR 0019 section 2.8; the SDK passes no id to it and the test entry that
   takes one is `cfg(test)` only. The same id with a new nonce is never made (ADR 0019 section 2.4). Before a root is
   sent, the SDK checks that no id the writer returned is among the references of its stored state (`ObjectIdReused`);
   on a failure nothing is sent.
2. The rewrite adds the new reference under its own dot and drops the old pair in one root (rule (d) item 6); a parent
   of the object is rewritten with it: **children first, the root last** (rule (b) item 4). An old id is not deleted
   before the root that drops it is stored. How a delete is made is rule (f).
3. A retry that **sends again the same sealed bytes** keeps the id; a retry that **seals again** draws a new one.

### 2.6 Rule (i): loss

The class table of ADR 0033 section 2.6 is the home of the recovery of a history object.

1. An unavailable segment or state object is repaired by a device that holds its plaintext: rule (g), then a new root.
   Until then the reader shows the gap (rule (b) item 3).
2. An unavailable part makes its whole logical payload unavailable. Repair re-seals the part, then the head, then the
   segment, then the root.
3. A lost root: a device whose root by an active key that holds its `S` is named by fewer than `q` holders of the
   locator's set in a complete pass writes a root of its own (rule (d) item 8), or resends the same sealed bytes of its
   own root (rule (g) item 3). It never writes the bytes of another key's root: the stored proof names the writer, so
   the copy would be a root of its own key in its own slots (section 2.7.1 item 2).
4. A device that holds no plaintext of an object keeps the reference until rule (d) item 10a drops it, shows the gap,
   and never invents the content.

### 2.7 Rules (e), (f) and (h): the node side

The node side: who may list, read, write and delete a history object, the proof a request carries and what a node keeps
of it, where a node gets the `DeviceList`, the wire and its protocol, deletion and the seal paths. It decides the two
open cases of threat model section 2.6 ("History after a revoke"): how a history node gets the current list (2.7.4) and
what a node that holds no list does (2.7.4 item 4). Every rule holds in full mode and in `k` mode; where the two differ
the rule says so. The byte layouts and values are in the design text of the unbuilt parts (history synchronisation; not
published yet); the limits that bound the node's work reuse ADR 0021 section 2.0 with no second budget. Nothing here is
built: the node history store and its protocol are built in milestone M2.10.

#### 2.7.1 What a node keeps

1. **Objects.** A history holder keeps, per network and account, opaque objects under a **storage key**: the object id,
   or, for a root, the locator (rule (a) item 2). A row holds the object bytes, the object id, the storage key, the
   object length (one of the five object lengths of ADR 0019 section 2.11; any other is refused before a byte of the
   body is read) and a link to the stored proof that admitted it (2.7.5). The account of an object is the account its
   proof names. Object rows, delete records, write states and reconciliation items are keyed by (network, account id,
   object id): an id is looked up only inside the account of the request or proof, so the same id under two accounts
   is two rows and one account can never block another's id.
2. **Every root, until a delete names it.** A node keeps each root written at a locator under its own object id and
   never replaces one by a newer one: it cannot read counters (they are in the plaintext), and keeping only the last
   write would let one writer drop another's sibling (rule (d) items 5 and 9). A device asks the heads at a locator by key and
   reads the roots by id (2.7.2 items 3 and 7). So the time a holder keeps a root (rule (d) item 9, R3) is: until a device that
   joined it deletes it by rule (f) item 8. **Root slots.** An honest holder keeps at most 2 roots per (account,
   locator, device key named by the stored proof). A root write (an entry whose storage key is not its object id)
   that would pass it is answered *root slots full*: nothing is stored and nothing is evicted. The 2 slots per key are
   an honest writer's newest accepted root plus the next one before the delete of the previous (rule (f) item 8 (b)).
   The node answers the root-heads read (2.7.2) from these rows.
3. **The stored proofs:** the proof of each write request that stored an object, once per request (2.7.5), and the
   proof of each delete while its records last (rule (f)).
4. **The gate records** of an account (2.7.4): its `IdentityDoc` and its `DeviceList` join, at a node that is not a
   holder of them in the directory, and only while it holds a history row of the account.
5. **Delete records** (rule (f)).
6. **One limit per account.** Everything above counts against the account's history limit at the node: the "space
   limit per identity" of ADR 0021 section 2.0, set by the owner with no default (as `max_identities`), inside the
   network quota and never in its redirect reserve (ADR 0033 rule (d)). It counts the object lengths (the size class,
   not the payload), the stored proof bytes, the delete records, the gate records and a fixed overhead per row that is
   measured when the store is built. A write over it is `QUOTA_EXCEEDED` before any object byte is read, with the
   redirect marker of ADR 0033 rule (d), and nothing is evicted. The pre-flight (2.7.3 step 9) **reserves**, in the
   same step as its check, the length of every entry it answers *send* plus the bytes of the request's stored proof,
   against the account's limit and the network quota, until the grant ends; the check counts the reservations of every
   open grant as used, so grants open at once on several connections never pass the limit together. When the grant
   ends, the entries that never moved are released, and the proof bytes too if none moved. A list, a read, a delete
   or a gate record is never refused for it (a delete adds at most the bound of rule (f) item 2). It is a fairness bound per account, not a Sybil bound: many accounts are
   bounded by the network quota and, for accounts that enter through this node, by `max_identities`.

#### 2.7.2 Rule (e): the request and its proof

1. **Five kinds, one domain.** A history request has one signing domain and a kind byte right after it (ADR 0011
   section 2.2, the rules of a kind byte): `0x01` list, `0x02` read, `0x03` write, `0x04` delete, `0x05` root heads. Any other value is
   refused before anything after it is decoded, and a kind is never reused.
2. **The challenge.** A device first asks the node for a challenge with a new purpose, **history**, whose subject is
   the account id (the purpose table of ADR 0021 section 2.4.1). It is an entry of the one challenge store of that
   section, under the "Challenge limits" of
   [ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), with no cap
   of its own; a cap per requesting `PeerId` is never a security bound
   ([ADR 0018 rule 3.2](0018-client-peer-id.md#32-a-per-peerid-limit-is-never-a-security-bound-section-5)): the
   limits that bound a requester are kept per source prefix. It is bound to the handshake-authenticated `PeerId`, and
   redeemed by a history request only; a history
   request redeems nothing else. The node removes the entry at the lookup, before any signature, so one nonce is never
   verified twice. There is no clock-based window: the request carries no time.
3. **The signed bytes.** One fixed layout: fixed field order, fixed widths, one length byte before the one variable
   field, no optional field. The node rebuilds them from the decoded fields, its own `PeerId`, the handshake `PeerId`
   of the connection and the network the connection serves, and never verifies a signature over bytes it did not
   rebuild (ADR 0011 section 2.2, "Canonical form").

   ```text
   M = "pigeon.history-request.v1" (25)
       ‖ kind (1)
       ‖ u8 len(network_id) ‖ network_id (1 to 255)
       ‖ node_peer_id (38)            the canonical Ed25519 PeerId of the node that answers
       ‖ client_peer_id (38)          the handshake PeerId of the requesting connection
       ‖ nonce (32)                   the open challenge
       ‖ account_id (32)
       ‖ device_id (1) ‖ device_auth_public_key (33)
       ‖ body

   body of a list   = scope (1) ‖ storage_key (32) ‖ after (32)                                   65 bytes
   body of a read   = u16 n ‖ n × object_id (32)            strictly ascending, n from 1 to 1 666
   body of a delete = as a read
   body of a write  = u16 n ‖ n × ( storage_key (32) ‖ object_id (32) ‖ u32 object_len ‖ object_hash (32) )
                      strictly ascending by object_id, n from 1 to 580
   body of a root heads = storage_key (32) ‖ u16 n ‖ n × device_auth_public_key (33)
                      canonical keys strictly ascending, n from 1 to 478
   ```

   `scope` is `0x00` (every object of the account, with `storage_key` all zero) or `0x01` (the objects under one
   storage key); `after` lists the ids strictly above it, all zero for the first page. `object_len` is one of the five
   object lengths; `object_hash` is SHA-256 of the whole object (header, chunks and tags). A write that names a root
   has exactly one entry (refused `INVALID` at step 2 of 2.7.3, before any lookup or signature). The node PeerIds and the
   client PeerIds are the canonical 38-byte form of an Ed25519 key (ADR 0034); any other form is refused.

   So the proof binds the domain, the network id, both `PeerId`s, the challenge, the kind, the account, the device,
   the sorted object ids and, for a write, the length and hash of each object. A proof made for one node, one
   connection, one network, one kind, one account or one list of objects verifies for nothing else. The list is
   signed as it is, not as a hash of it: a request is at most 64 KiB (2.7.12), so the list costs no more than a hash
   would, and it keeps one construction (the confirm of ADR 0021 section 2.8.1 signs its digests the same way). The
   proof binds the asked keys as it binds ids.
4. **The device proof.** Every request, of each of the five kinds, carries the device proof of ADR 0032 section 4.1
   over `M`: the `XEdDSA` signature of the device authentication key (64 bytes), the ML-DSA-87 signature of the device
   PQ key with the domain as the FIPS 204 context (4 627 bytes) and the device ML-DSA-87 public key (2 592 bytes). The
   node checks the key's hash against the active entry of the device in its join (2.7.3 step 7). A request names many
   objects and carries one proof, so the 7 243 bytes of the history-request row of ADR 0032 section 6.1 are paid once
   per request, never per object (2.7.12). `pigeon.history-request.v1` (25 bytes) is the device-key domain of the
   history request row of ADR 0032 section 1, named here and registered with the code.
5. **A delete also carries the identity dual signature** (ADR 0012 section 10.6): the `XEdDSA` signature (64 bytes)
   and the ML-DSA-87 signature (4 627 bytes) of the account identity keys over `"pigeon.history-delete.v1" (24) ‖ F`,
   where `F` is `M` without its domain, so the two signatures name the same request. `pigeon.history-delete.v1` is an
   identity-key domain (ADR 0011 section 2.2), named here and registered with the code. The node verifies it under
   the account's `IdentityDoc` (the keys that hash to the `AccountId`), after the device proof and the `DeviceList`
   check. Why: a delete destroys and lasts, so it is a statement of the account itself under the post-quantum identity
   key that the `AccountId` commits to; a replica verifies a delete record from the `IdentityDoc` alone (rule (f) item
   4); and the device keys alone, without the identity key, delete nothing. It adds no power against a holder of the
   seed, who holds both.
6. **One answer shape for "unknown" and "not authorised".** Every request that is not authorised is answered `DENIED`:
   no open challenge, a sealed account, no list held or found, a device key that is not the active holder of its id, a
   PQ key whose hash is not the entry's, a failed signature. The node reads no object, locator or history row before
   the authorisation passed, so the answer `DENIED` is the same whether or not the account, the device or any object
   is known here. Everything that decides the authorisation is public (the `DeviceList`, the `IdentityDoc`) or the
   requester's own (its challenge), so no stand-in key is needed, unlike the mailbox of ADR 0021 section 2.5.2, whose
   registration is not public. Its time is not always the same: in `k` mode, at a node that is not a holder of the
   `DeviceList` key, a request that reaches step 7 of 2.7.3 is decided at once when the node holds a join refreshed
   within the challenge lifetime (only while it holds history rows of the account, 2.7.4 item 3) and after a fetch
   otherwise. **The hold:** at such a node a `DENIED` decided at step 7 is sent no earlier than `T_hold` after stage 1
   ended, whether the join was fresh or fetched; `T_hold` is half the node request timeout (15 s at the default 30 s;
   derived, no setting of its own); a fetch still running at `T_hold` answers when it ends. Authorised answers and
   holders of 2.7.4 item 2 are not held. The hold costs one held stream of the prober's own connection (its cap of 4),
   inside the held-stream class of ADR 0021 section 2.14, which holds up to the request timeout. What it leaves is
   residual R15. Other answers: `INVALID` for a malformed request, before any
   lookup; `INTERNAL` for a refusal the requester may retry (a byte budget, a fetch limit or share of 2.7.4 item 8, a refresh that did not complete, item 7); `QUOTA_EXCEEDED`
   for a write over the account limit or the quota. The codes are those of `/pigeon/mailbox/1`.
7. **The answer of an authorised request.** A list: a page of at most 949 items (storage key, object id, object
   length and one flag, "the stored proof's key is not active here", 2.7.5 item 3), ascending by object id, and
   whether more follow. A read: one state per id, held or not held, and a transfer grant for the held ones (2.7.6). A
   write: one state per entry: *send* (a grant is opened), *held* (the same id with the same bytes is held; nothing to
   send), *deleted here* (a delete record holds the id; nothing is stored and it is answered as applied, rule (f)) or
   *conflict* (the id is held for this account with other bytes; nothing is stored) or *root slots full* (a root
   write over the slots of 2.7.1 item 2; nothing is stored or evicted; one state byte, caps unchanged). A delete: one state per id,
   deleted or not held. A root-heads read: for each asked key, in the order asked, `u8 c` (0 to 2) and `c` heads (object
   id 32, u32 object length, object hash 32) ascending by object id: the roots under that storage key whose stored proof
   names that key.
8. **Class N.** A history request names its account, so it is a class N request of ADR 0021 section 2.13.1 and never
   shares a connection with the device's own-mailbox requests.

#### 2.7.3 Order of checks

Cheap before expensive; a fetch only after two valid signatures; the same order whether or not the node holds the list.

| Step | Check | Work before the refusal | Refusal |
|---|---|---|---|
| 1 | The size cap of the message, read from its first byte (the field tag of `HistoryRequest` or of `OfferDeviceList`, one cap of 65 536 bytes for each), and the reservation of the mailbox read budget for that cap (ADR 0021 section 2.0) | one byte | stream dropped, or `INTERNAL` over the budget |
| 2 | Canonical decode: the kind in the closed list and the message length within the cap of that kind (2.7.12); exact lengths (nonce 32, account 32, a canonical device key of 33, PQ key 2 592, signatures 64 and 4 627; the identity pair present on a delete only); the body (its count from 1 to the cap and its length exact, ids strictly ascending, each `object_len` one of the five, the zero rules of a list; a write that names a root has exactly one entry; a root-heads read: n from 1 to 478, keys canonical and strictly ascending) | the decode | `INVALID` |
| 3 | The request rate: the one per-connection bucket of `/pigeon/mailbox/1` (10 per second, burst 20, kept per source prefix on reconnect) and its stream cap of 4 | the decode | dropped unanswered (ADR 0021 section 2.0) |
| 4 | The seal: the account is sealed in this network (rule (h)) | one lookup | `DENIED` |
| 5 | The challenge: an open entry of purpose history whose subject is the account id, issued to the handshake `PeerId`, with this nonce and not expired; it is removed | one lookup | `DENIED`, **no signature checked** |
| 6 | The device proof over the rebuilt `M`: stage 1 of the two-stage form of ADR 0032 section 4.3 over the carried keys: `XEdDSA`, then ML-DSA-87 only if the `XEdDSA` signature passed, and the hash of the carried PQ key | one or two signature checks, then one hash of 2 621 bytes | `DENIED` |
| 7 | The `DeviceList`: the node's join (2.7.4), refreshed or fetched only now; then stage 2 of ADR 0032 section 4.3 with the holder of `device_id` that the join yields (the active entry of a verified list, never one built from carried bytes): the carried device key is that holder's key and the hash of stage 1 is its `device_pq_key_hash` | map lookups; a fetch of at most `m` requests | `DENIED`; `INTERNAL` over a fetch limit or when a needed refresh did not complete (2.7.4 item 7) |
| 8 | A delete only: the identity `XEdDSA` signature, then the ML-DSA-87 one only if it passed, under the held `IdentityDoc` | one or two signature checks | `DENIED` |
| 9 | The operation: object lookups inside the account; for a write the state of each entry and the quota pre-flight, which reserves the bytes to send and the proof bytes (2.7.1 item 6); for a root write the slot count of 2.7.1 item 2, a lookup inside the account; a root-heads read: at most n lookups inside the account | lookups | `QUOTA_EXCEEDED` for a write; *root slots full* for a root write |

- **No challenge, no signature.** Step 5 comes before every signature, so a request with no matching open challenge
  costs a decode and two lookups. A challenge is issued only by the node and under the caps of ADR 0021 section 2.0.
- **No fetch before two signatures.** Step 7 is the only step that may fetch, and it comes after a redeemed challenge
  and two valid signatures, so every fetch costs the requester one challenge and two signatures of its own. A forger
  that cannot produce an `XEdDSA` signature costs one `XEdDSA` check and never the ML-DSA-87 check (about 31 µs);
  the hash of stage 1 (step 4 of ADR 0032 section 4.3) runs only after both signatures passed. Someone with keys of
  its own costs both checks, the hash and, at a node that must fetch, one
  fetch at a time per account, under the limits of 2.7.4 item 8.
- **One verifier, in two stages.** Step 6 is stage 1 of the two-stage form of ADR 0032 section 4.3: it checks both
  signatures over the carried keys and returns a value that only stage 1 makes. Step 7 is stage 2: it takes that
  value and a holder from the verified join, and compares the key and the PQ key hash. No holder is ever built from
  carried keys. Together the stages are the checks of that section against the active entry, in an order that lets a
  node that holds no list fetch only after the signatures; the authorisation needs both.

#### 2.7.4 The `DeviceList`: source and freshness

1. **The view is the join.** A node authorises against the join of every `DeviceList` it took for the account: the
   highest accepted list, with the revocations of every older, stale or `CONFLICT` list learned, versions only up, and
   a revoked key never active again (ADR 0014 section 2.4; ADR 0011 points 3, 6 and 7). One join per network and
   account. A holder of item 2 runs the directory's code unchanged. A holder of item 3 runs the same steps with one
   change for the `m` answers of a fetch: the stale step for every answer, and the higher-version step of ADR 0014
   section 2.4 only for the answer of the **lowest** version among them, and only when that version is above the held
   one. So a list is taken whole only when every answer is at least as new, and one dishonest holder cannot add a key
   (R8).
2. **A holder of the `DeviceList` key** (every node in full mode; in `k` mode a node of the computed holder set of the
   key `SHA-256("pigeon.device-list-key.v1" ‖ account_id)`, ADR 0014 section 2.3 and ADR 0033 rule (a)) uses its
   directory join, filled by publish, relay, replication and reconciliation as for any record. A list it holds is a
   list it serves to every device that fetches from it and offers to the other holders, so it is a list "where the
   devices fetch lists" (ADR 0019 section 2.10).
3. **Any other history holder** (`k` mode) keeps a join of its own for the gate, filled only by **fetches** from the
   holders of the `DeviceList` key. A fetch asks `m = min(3, size of that computed holder set)` distinct live holders,
   drawn at random, each over a connection authenticated to its `PeerId`, and fetches the `IdentityDoc` once (its keys
   must hash to the account id). The draw is not secret; it uses the random source of `pigeon-crypto` (ADR 0013) under
   its own purpose (section 4.3, "Randomness"). The revocations of any one answer count at once (ADR 0011 point 6.1);
   the version and the keys are taken by item 1, so a key that the held join does not list as active becomes active
   only when every one of the `m` answers is a verified list that lists it as active. `m` is the value of rule (d) item
   13, for the same reason: a set of colluding holders must be `m` distinct holders of the computed set. The gate
   records are kept with the account's history rows and count against its limit; for an account with no history row
   here they are dropped when the request that fetched them ends, so no table of foreign accounts grows.
4. **No list: fail closed.** A node that holds no list for the account, and whose fetch got an answer from each of the
   `m` holders with none holding a list, answers `DENIED` and keeps a negative entry for the challenge lifetime; it
   never authorises on a list a device offers. **The older-list attack** (a revoked device that holds the seed offers
   an older, validly signed list that still lists its key to a node that holds none) is answered by this rule: a node
   that holds no join takes no offer (item 5), the node fetches, and the holders of the `DeviceList` key hold the
   revoking list. In full mode every node holds every list, so the case arises only at a node that just joined and
   holds none yet; it fetches as item 3 says.
5. **A list a device offers** (`OfferDeviceList`, the client-submitted list) is processed only for an account whose
   join the node holds (as a holder of item 2, or in the gate records of item 3). For any other account it is answered
   empty, with no verification and no fetch: a revocation verifies only under the account's `IdentityDoc`, and an
   offer carries no challenge and no signature, so it never starts the fetch whose price step 7 of 2.7.3 sets. A
   processed offer is taken for its revocations only: the stale step of ADR 0014 section 2.4 and ADR 0011 point 6.2,
   whatever its version (its tombstones and the revocations its floor implies; no signature when none is new, at most
   one dual verification when one is). No key, device id or version is taken from it, so it never authorises, and a
   list given to a history node only cannot serve a key that the account's other devices do not see. This departs from
   "the highest valid version wins" for an offered list on purpose: that rule would let a seed holder's list reach one
   node only and skip the own-device notice (threat model section 2.6); the node takes a newer list's additions where
   the devices fetch (items 2 and 3). **A new device** (ADR 0025 section 10), linked or recovered, publishes its list
   to the directory first; a node takes the new key from the holders of the `DeviceList` key, up to one challenge
   lifetime later at a node that is not one of them (R9). An offer never adds the key, so a new device does not offer
   its list to be served.
6. **The revocation push.** After a revoke, the revoking device offers the revoking list, in each network of the
   account, to every holder of each locator of the account (every key version) and to every holder of each object its
   stored state references (the computed holder sets of ADR 0033, one offer per holder). Every client audit pass of ADR
   0033 rule (g) (daily) offers the newest list that revokes a key to each holder it lists, for `H` (7 days) after the
   revoke. Every holder of the account's history rows holds a join (item 3), so it processes the offer and refuses the
   revoked key from its commit, whatever version it holds; a holder the push missed refuses it at the latest one audit
   period later (R7).
7. **Freshness.** At a holder of item 3 a request is authorised only on a join refreshed within the challenge
   lifetime: a request that finds it older refreshes it at step 7 (one fetch). A refresh completes only when each of
   the `m` holders asked answered with a verified list; when each answered and none holds a list, it is the case of
   item 4. Any other outcome (a timeout, a failed connection, an answer that does not verify, lists from some holders
   and none from others) is `INTERNAL`: the revocations of every answer that arrived are joined at once, and the older
   join never authorises later than one challenge lifetime after its last completed refresh. One fetch per account
   runs at a time and the requests of that account wait for it. At a holder of item 2 the join is as current as the
   directory makes it (publish to the responsible set, replication and reconciliation; ADR 0014 section 2.4 and O7),
   and the offers of the remaining devices (items 5 and 6) make it current at every holder they reach. **Bound:** a
   revoked key is refused by a holder of item 2 from the commit of the first revoking list it takes, by any path, and
   by a holder of item 3 at most one challenge lifetime after the holders it asks hold that list or at the push of
   item 6, whichever comes first (residual R7). A fetch also asks for the account's seal, as ADR 0022 section 2.7 path
   4 has rows that no join shows pull it; a seal acts by rule (h).
8. **Limits** (no second budget; values and derivations in the design text, from ADR 0021 sections 2.0 and 2.14 and
   the directory byte budgets and record-verification limit of ADR 0014): one fetch at once per account; one outbound
   directory request at once per connection, paced by the bucket; at most `F` outbound requests at once per node, of
   which at most `D` on connections dialed for the fetch (64 and 18 at the defaults). Each answer is reserved from an
   eighth of the directory read budget before its first byte and verified through the record-verification limit and
   queue of ADR 0014. **Fair share,** on every cap that a fetch holds: requests of fetches for an account of which the
   node holds no history row take at most the **no-row share** of each cap at once, and at most the **per-prefix
   share** of it for the requests of connections of one source prefix (about half and an eighth, after the per-prefix
   share of an eighth of the directory byte budgets):
   - of the `F` outbound requests (32 and 8 at the default); as each request reserves one answer of at most 64 KiB,
     and `F` is that eighth of the read budget divided by 64 KiB, this also holds them to about half of the reserved
     answer bytes;
   - of the `D` dialed connections (9 and 2 at the default);
   - of the places of the record-verification gate (its permits plus its wait queue, ADR 0014), for the answers of
     such fetches (34 and 8 at the default on 8 cores).

   **The shares of a cap `c`:** the no-row share is `min(max(1, floor(c / 2)), c − 1)` and the per-prefix share is
   `min(max(1, floor(c / 8)), no-row share)`, so the rest kept for refreshes is at least 1 for every `c` of at least 1,
   and at `D = 0` no fetch dials. At the defaults (no-row share / per-prefix share / rest): `F` = 64 gives 32 / 8 / 32;
   `D` = 18 gives 9 / 2 / 9; the gate of 68 places (8 cores: 4 permits, queue 64) gives 34 / 8 / 34; with the
   parallelism unknown (1 permit, queue 64), 65 gives 32 / 8 / 33; at the top (256 permits, queue 1 024), 1 280 gives
   640 / 160 / 640. At the smallest settings: `F` = 2 (read budget 1 MiB) gives 1 / 1 / 1; a gate of 2 (1 permit,
   queue 1) gives 1 / 1 / 1; `D` = 1 gives 0 / 0 / 1 (a fetch for an account with no row here uses an existing
   connection or is `INTERNAL`); `D` = 2 or 3 gives 1 / 1 / 1 or 2; `D` = 0 dials nothing.

   The refreshes of the accounts whose rows the node holds are held to no share, so the rest of `F` and `D` is theirs.
   Of the gate, the answers of fetches for accounts with no row here never hold more than the no-row share, and the
   other users of the gate (directory publishes and the other paths of ADR 0014 section 2.5.2) are bounded by ADR 0014
   R4, not by this share. A request over `F`, `D`, a share or the gate is answered `INTERNAL` and starts no fetch:
   never `DENIED`, so a full queue never looks like a revoked device. The dial cap closes an outbound bypass: an
   attacker that grinds account ids whose `DeviceList` key lands on its own nodes would make this node dial them and
   hold their stream windows outside the incoming-connection limit. The fair share bounds the stall of the same nodes:
   fetches for accounts with no row here that hang to the request timeout fill at most 8 requests and 2 dials per
   source prefix, and 32 requests and 9 dials in all, never the rest of `F` and `D` kept for the accounts the node
   serves (R13).

#### 2.7.5 Stored proofs and replica intake

1. **What a stored write proof signs:** the `M` of the request that stored the object (2.7.2 item 3): the `PeerId` of
   the node that took it and of the requesting connection, the nonce of that node's challenge, the network, the
   account, the device and the entry (storage key, id, length, hash) of every object of the request. The node stores
   `F` (`M` without its domain) and the three proof fields once per request, `7 283 + len(F)` bytes, linked from each
   object of it; at every node that keeps them they count against the account's limit.
2. **Replica intake** (a repair copy, a reconciliation pull, any node-to-node copy) runs only on a connection with
   replica treatment as ADR 0021 section 2.5.2 defines it; a client never gets it. An object arrives with its stored
   proof. The replica did not issue the challenge, so it checks what needs no challenge, in this order: (1) the caps
   and the canonical form of the proof and of the object; (2) the seal (rule (h)); (3) the proof's network is this
   network and its kind is write, the object's storage key, id and length are one entry of it and the SHA-256 of its
   bytes is that entry's hash, the header's object id is the entry's; (4) the delete records (rule (f)): an id
   deleted here for the proof's account within their retention is answered as applied and nothing is stored; (5) the
   device proof over the rebuilt `M` (stage 1, 2.7.3 step 6); (6) its own join, as 2.7.4 makes it current (fetched
   under the same limits): stage 2 with the holder its join yields, the device key active and the PQ key hash equal;
   (7) the account's limit and the quota (`QUOTA_EXCEEDED`, nothing evicted) and, for a root, the root slots of
   2.7.1 item 2 (refused, nothing evicted, availability only); (8) the store, the proof once. It does not check the nonce or the two `PeerId`s
   beyond their form: they bound the request at the node that took it.
3. **A proof by a device revoked after the write.** A replica cannot tell a proof signed before the revoke from one
   signed after it by the revoked device, which keeps its keys: the proof carries no time a node could trust. So a
   replica refuses, at its step (6), an object whose stored proof's key its join does not hold active, whenever it was
   signed. A node that already holds the object keeps and serves it: a revoke deletes nothing (threat model section
   2.6). To keep such objects repairable, the account's devices **re-attest** them: a write by an active device that
   names a held object with the same storage key, length and hash replaces its stored proof when the node's join does
   not hold the old proof's key active, and only then, so an object has one stored proof. A list answer flags the
   objects whose proof's key is not active at that node, and the client audit of ADR 0033 rule (g) lists each holder
   and re-attests the flagged ones. A device re-attests only an object that its stored state references and that it read and verified itself (ADR 0019 section
   2.7 and rule (b) item 2) and signs the hash of the bytes it verified, never a hash a node told it: a proof over a
   hash that a node chose would let that node pass other bytes under the id to replicas. It never re-attests a root
   (rule (d) items 3a and 14). Until then such an object
   stays at the nodes that hold it and is not copied to new ones (availability only, R12).
4. **A replayed write is idempotent.** An object held with the same id and bytes is answered *held* and nothing
   changes but the re-attestation of item 3; one with that id and other bytes for the same account is a *conflict*
   and nothing is stored; the same id under another account is another row (2.7.1 item 1). After a delete, a replayed write or replica of the id is answered as applied and
   stores nothing while the delete record lasts (rule (f) item 4).

#### 2.7.6 Transfers and the read path

1. **Grants.** Object bytes travel on the data plane (2.7.7). A transfer is admitted only under an open grant that an
   authorised read or write opened on the same connection (the handshake `PeerId`), for an object id it names; for a
   write the grant also fixes the length and hash. A grant ends when each of its objects moved, when the connection
   closes, or when none of its objects moved for the challenge lifetime. It keeps the read-budget reservation of its
   request until it ends (no new budget), and a connection holds at most as many open grants as its stream cap. A
   write grant also holds the quota reservation of its pre-flight until it ends (2.7.1 item 6). A read transfer of a root (an
   object whose storage key is a locator) carries the stored write proof that admitted it before the body, so the
   device checks it first (rule (d) item 3a; at most 7 816 bytes, 2.7.12). The device may end the transfer after the
   proof.
2. **Upload checks**, all before the commit: the length is the entry's (checked before more bytes are read); the
   header is canonical (ADR 0019 section 2.7: format version, cipher, key version) and names the entry's object id;
   the SHA-256 of the bytes is the entry's hash. A mismatch stores nothing and refuses that entry. Children first and
   the root last (rule (b) item 4): the device sends the root's write after every child's transfer was confirmed.
3. **The transport rule of rule (d) item 13.** A node answers history requests only from its own store, for requests
   signed to its own `PeerId` by the `PeerId` of the connection; it never answers for another node, and no kind
   forwards a history request. Because `M` binds `node_peer_id` and `client_peer_id`, a request is redeemed only on a
   connection authenticated end to end between the device and that holder: a gateway or relay that ends the encrypted
   connection cannot present it (the rebuilt `M` would carry its own `PeerId` and the proof fails), and one that only
   forwards encrypted bytes can neither read nor change the answer. So each holder answer a device counts reaches it
   over a connection authenticated end to end to that holder's `PeerId`. A relayed connection shows its relay in its
   address, and the device counts the answers that one relay or gateway carried for several holders as one (rule (d)
   item 13), for the root quorum of item 9 too.

#### 2.7.7 Protocol placement

History requests and their answers are **new kinds of `/pigeon/mailbox/1`**, on the control plane; the object bytes go
on the **data plane** of ADR 0009. Reasons:

- **Sizes.** Every history request and answer is at most 64 KiB (the largest request is a delete of 1 666 ids or a
  write of 580 entries, 2.7.12), within the control-plane cap of ADR 0009 section 2.7, with no new exception to it.
- **One bucket, no restated rule.** The request bucket and the stream cap of ADR 0021 section 2.0 are per connection
  and per protocol. As kinds of `/pigeon/mailbox/1`, history requests count in the mailbox bucket (10 per second, burst
  20, kept per source prefix) and under its stream cap of 4 without a new rule. The five kinds share one request
  message, `HistoryRequest`, and the offer has its own: each reserves the mailbox read budget for its cap of 65 536
  bytes, named by its first byte (the field tag), and the response budget for its largest answer, and the cap of the
  kind is checked at the decode (2.7.3 steps 1 and 2): no new budget and no new flag.
- **No own protocol id.** A third request-response protocol at the stream cap of 4 would raise the stream limit `V`
  from 12 to 16 and add two byte budgets, which puts the admitted worst case of ADR 0021 section 2.14 above the 2 GiB
  host of section 2.14.2 (2.23 GiB of terms; the arithmetic is in the design text). It would need a new decision of
  that row first.
- **Not a directory kind.** `/pigeon/directory/0` has its own budgets; the shared-bucket rule above would have to be
  restated for it.
- **The data plane for every object.** Objects of 4 KiB to 1 MiB are bulk data. The 4 and 16 KiB objects would fit a
  control-plane message, but one transfer path with one set of upload checks for all five lengths is simpler and
  shows the node nothing more; the data plane's own configuration values bound the transfers (ADR 0009 section 2.6).
- **The challenge** is the existing `Challenge` kind with the new purpose.

#### 2.7.8 What the authorisation shows a node

- **From every request:** the account id and the device (its id, its authentication key and its PQ key), so all
  requests of one device link across connections and addresses whatever fresh client `PeerId` each connection has
  (ADR 0018); the time and kind of every request and how many ids it names; and the source address and `PeerId` of the
  connection, which as a class N connection never carries the device's own-mailbox traffic.
- **From what it stores:** the link between all objects of one account (each object's stored proof names the account
  and the device, and a list answer enumerates them), which locators the account uses, and which device wrote each
  object and when.
- **Not:** the content, the payload kind, the counter, any key or the seed (rule (c); ADR 0019 section 2.10).

This is the sentence of the claim row "Swarm node storing encrypted history" of threat model section 2.1 (R11).

#### 2.7.9 Rule (f): deletion

1. **Who.** An active device of the account, by a delete request: the device proof and the identity dual signature
   (2.7.2 items 4 and 5). Only a confirmed device deletes (rule (d) item 13).
2. **What the node keeps.** In one transaction it removes the bytes and the row of each named object it holds for that
   account, keeps a **delete record** (the object id) for each object it removed, linked to the stored delete proof
   (once per request), and drops a stored write proof once no object links to it. An id it does not hold gets no
   record, and a request that removes nothing stores nothing. The records count against the account's limit; a
   delete is never refused for that limit. **What a delete adds.** A delete of `n` held objects frees at least
   `n × (4 096 + o)` and adds `n × (40 + o)` for the records and one stored delete proof of `11 974 + len(F) + o`,
   where `len(F) = 178 + len(network_id) + 32 n`: at most `12 152 + len(network_id) + o − 4 024 n` bytes net, so a
   request of four ids or more frees more than it adds while `len(network_id) + o` is below 3 944, and a request of
   one id adds at most `8 383 + o` net. **Worst case over `H`:** the account passes its limit only by deletes and by its
   gate records (one `IdentityDoc` and one join, each within the record cap), since a write over the limit is refused; each delete that adds net bytes removes at least one object, and at its last
   accepted write the account held at most `limit / (4 096 + o)` objects. So it holds at most
   `limit × (1 + (8 383 + o) / (4 096 + o))` plus its gate records (about 3.05 times the limit at `o = 0`) for at
   most `H`, while no
   write is accepted; the excess goes when the records expire.
3. **Retention.** A delete record lasts the repair horizon `H` of ADR 0021 section 2.8.1 (7 days) from the moment this
   node applied it; the delete proof goes when its last record goes.
4. **While a record lasts,** a write or a replica of the id for that account is answered as applied and stores nothing (2.7.5 item 4),
   and reconciliation never offers the id as an object. The record is an item of the reconciliation inventory: a peer
   that holds the object gets the delete proof (once per proof) and applies it after the replica checks of 2.7.5 item
   2 that a delete needs: the seal, the network, the device proof, the device active in its join, and the identity
   dual signature under the `IdentityDoc` it holds. A replica refuses a delete whose device its join does not hold
   active, as it refuses a write; under-deleting fails safe, because the device sends every delete itself (item 5).
5. **How a delete replicates.** The device sends each delete to every holder of each id (the computed holder sets of
   ADR 0033, ids grouped per holder). Nodes pass deletes on only by reconciliation (item 4), never by sending the whole
   request to every holder of every id it names, which would cost up to `(k − 1) × n` requests of 64 KiB for one
   delete.
6. **Why reconciliation cannot bring a deleted object back.** Within `H` every node that applied the delete refuses the
   id on every intake path (client write, replica, reconciliation) and offers the delete in its place, so a holder that
   missed it learns it from any peer that applied it. A copy can come back only from a holder that missed the delete
   for longer than `H` and kept the object. Such a copy is an object that every root dropped before it was deleted
   (item 8), sealed, never read by a device, counted against the account's limit and readable only by an active
   device (R10).
7. **Nothing else deletes.** A revoke deletes nothing; the node never deletes to make room (ADR 0021 section 2.0); only
   a delete request and the seal purge of rule (h) remove history rows.
8. **What a device deletes, and when.** (a) After a rewrite (rule (g) item 2), each old id, once the root that drops it
   was accepted by the holders it sent that root to. (b) A root, once the device verified and joined it and a root of
   its own whose state holds that join was accepted by the same holder; so a root is deleted only after its state is
   in a newer root (rule (d) item 9), and its own previous root at a holder, once its next root was accepted there. A root of which a conversation cut still waits outside the join (rule (c) item 9) is not deleted by this. (c)
   The confirmed delete of item 9. (d) **An abandoned write.** A device records the ids of the objects of each write with the ratchet records before their
   first upload, and drops them from that record in the commit of rule (d) item 2 that puts them in `S`. A confirmed
   device deletes, automatically as in (a) and (b) and with the device proof and the identity dual signature, at the
   holders of their computed sets, the recorded ids of a write it abandoned (a failed child, a crash before that commit,
   a retry that seals again), once two of its complete passes (rule (d) item 13) at least `H` apart, both after it
   abandoned the write, showed none of them in `S`, named by a root it joined or holds back, or named by a member of a
   cut it runs (rule (d) item 14); it drops an id from the record once every holder of its set answered deleted or not
   held. An unconfirmed device deletes nothing. No other object is deleted automatically because no root references it.
   Each automatic delete removes an object that a root of the deleting device, accepted at that holder, superseded ((a),
   (b)), or one that no root ever referenced ((d)); none reads the state of a key. **Bound on what a node keeps:** an
   abandoned write goes from every honest holder of its set at the device's first complete pass at least `H` after its
   first complete pass after the abandonment (until then, and while no confirmed device reads, the account's limit
   bounds it); every other unreferenced object (a reference another device's root removed whose remover never deleted
   it, a copy brought back after `H`, junk a key served as active wrote, roots of keys no device joined) stays within
   the account's limit at that node until the confirmed cleanup or the confirmed delete of item 9 (R10).
9. **The confirmed delete and the confirmed cleanup** (ADR 0025 section 10, "History after a revoke"; threat model section 2.6). Only after the
   user confirms it, the device, in each network of the account: first writes a root that drops every pair it holds
   (its context kept, rule (d) item 6), so no device repairs the deleted objects later (rule (i)); then sends delete
   requests for every object its stored state referenced, every split part and every id the list answers show at the
   locators of every key version, to every holder of each; in full mode, or in a network of at most `k` nodes, it also
   lists every member with the scope "every object of the account" and deletes all it lists. Each request carries the
   device proof and the identity dual signature. Neither deletes without that confirmation. The local histories of
   the devices are not touched (rule (d) item 9: a join changes the swarm index, never the local history). In a large
   `k`-mode network an object that no root references and the device does not know stays (R10).
   **The confirmed cleanup.** Only after the user confirms it, a confirmed device that is not paused, holds back no root
   and holds no key open (rule (d) items 1a, 10 and 14) lists each holder of the account with the scope "every object of
   the account" (`0x00`) and deletes there, with the device proof and the identity dual signature, every object id that
   it saw in two audit passes at least `H` apart, the second after the confirmation, and that at the second is neither
   in `S`, nor named by a root it joined or holds back, nor a part of such a split head, nor a root at a locator, nor in
   a write it has in flight; the screen states how many objects and bytes it deletes. It never runs without that
   confirmation.

#### 2.7.10 Rule (h): the seal paths

A node holds an account as sealed once it holds a seal that verified under the account's `IdentityDoc` (ADR 0022
section 2.1), received by any path of ADR 0022 section 2.7 or by a fetch (2.7.4 item 7). The seal refuses every history
path of that account:

1. **History requests of clients** (each kind, and `OfferDeviceList`): step 4 of 2.7.3, one lookup after the decode and
   before the challenge and any signature, answered `DENIED`; the mailbox protocol has no `SEALED` code and one answer
   shape is kept, as for intro requests (ADR 0022 section 2.5).
2. **Reconciliation and repair intake:** step (2) of 2.7.5 item 2, before any signature; a sealed account's objects,
   proofs and delete records are not offered.
3. **Bridge intake:** history objects do not cross networks. A stored proof names its network, and a replica refuses
   a proof of another network (2.7.5 item 2, step (3)); the seal check comes first on that path too, so a sealed
   account's copy is refused at the cost of one lookup. A seal that a bridge carries into a network (ADR 0022 section
   2.7 path 5) acts there by item 4.
4. **The stored rows.** When a node stores a seal of an account whose history rows it holds, it deletes every history
   row of that account (objects, stored proofs, delete records, gate records) after the seal's commit, by a pending
   purge row that start-up finishes, as ADR 0022 does for the intro queues; it keeps the frozen `IdentityDoc` and the
   seal. No device of a sealed account is ever active again, so no honest node can serve, write or delete those
   objects; keeping them would only cost the node. The purge is the account's own signed decision, not deletion to
   make room (ADR 0021 section 2.0). A holder of the seed can seal and so end the swarm history with the account; that
   is the meaning of a seal (ADR 0022 sections 2.2 and 2.4), not the wipe order that threat model section 2.6 refuses
   for a revoke, after which the account goes on. The devices' local histories are not touched.
5. **A store that meets a seal.** The history store is its own file, so every store of a history row (a client
   write, a replica intake, a delete record and its proof, gate records) re-reads the sealed state after its commit
   and deletes what it stored if a seal arrived meanwhile, as `PutIntro` does (ADR 0022 section 2.5).
6. **The invariant** "any node that stores a row of an account holds its seal" (ADR 0022 section 2.7 path 4) covers
   history rows: they are rows that no join shows, so the node pulls the seal on its first write of the account, at
   the reconciliation cadence, and with every fetch of 2.7.4.

#### 2.7.11 Every device state against every node behaviour

| Device state | What an honest node with the current list does |
|---|---|
| Active, confirmed | Serves list and read; stores a write; applies a delete that carries the identity dual signature |
| Active, unconfirmed (recovered from the seed, or a restored profile) | The same; the node cannot tell, and the device itself writes no root and deletes nothing (rule (d) item 13) |
| Linked or recovered, its list not yet at the node | `DENIED` until the node's join lists the key: the device publishes its list to the directory, and a holder of 2.7.4 item 3 adds the key at its next refresh, at most one challenge lifetime later (R9) |
| Standby (a second key under one id) | `DENIED`: not the active holder (ADR 0011 point 4) |
| Revoked, or never listed | `DENIED` from the first revoking list the node takes, by the directory, a fetch or the revocation push (2.7.4 items 6 and 7) |
| A seed holder that listed a new key of its own | Served, at the visible cost of a list that every device of the account sees (threat model section 2.6) |
| Account sealed | `DENIED` on every path; history rows purged (2.7.10) |

| Node behaviour | Bound |
|---|---|
| Withholds (serves nothing, a subset, or claims a store it did not make) | The device sees `ObjectUnavailable` or a gap and repairs by rule (i); never a forged object (R3) |
| Replays | A request is bound to its node, its connection and a used nonce: replayed, it is `DENIED`. A stored write proof replayed to a replica is idempotent; a replayed delete deletes only what it named, and an id is never reused (rule (g)) |
| Holds a stale list | The window of 2.7.4 item 7 (R7) |
| Holds no list | Fails closed and fetches (2.7.4 item 4) |
| A holder of the `DeviceList` key that lies | A key is added at a holder of 2.7.4 item 3 only when all `m` holders asked serve it (R8) |
| Dishonest history node | Serves anyone and keeps everything it held: the rule decides whom an honest node answers (ADR 0019 section 2.10; R10, R14) |

#### 2.7.12 Sizes

The limits-file rule of ADR 0032 section 6: content plus 12 bytes per field, and one more field for the envelope.

| Message | Derivation | Cap (bytes) |
|---|---|---|
| Fixed part of every request | kind 1, nonce 32, account 32, device id 1, device key 33, `XEdDSA` 64, PQ key 2 592, PQ signature 4 627: 7 382; 10 fields x 12 = 120 | 7 502 |
| Write | 7 502 + 2 + 100 n, n at most 580 | **65 504** |
| Read | 7 502 + 2 + 32 n, n at most 1 666 | **60 816** |
| Delete | 7 502 + identity pair 4 691 + 2 x 12 = 12 217; + 2 + 32 n, n at most 1 666 | **65 531** |
| List | 7 502 + 65 | **7 567** |
| Root heads | 7 502 + 32 + 2 + 33 n, n at most 478 | **23 310** |
| `OfferDeviceList` | a `DeviceList` record at the record cap of ADR 0011 (65 520) and the envelope of a directory publish (16) | **65 536** |
| Answer of a list | 2 + 69 c + 1 and 2 x 12, c at most 949 | **65 508** |
| Answer of a root-heads read | Σ(1 + 68 c) <= 137 n and 2 x 12, n at most 478 | **65 510** |
| Answer of a read, a write or a delete | one state byte per entry and 2 x 12 | at most **1 690** |
| Stored write proof | `len(F)` (176 + `len(network_id)` + the body) + 7 283 | at most **65 716** |
| Stored write proof of a root (a write request of one entry, rule (d) item 3a) | 7 283 + 176 + `len(network_id)` + 102 | at most **7 816** |

The device-proof increment of ADR 0032 section 6.1, `P + S + A` = 7 243 bytes, is inside the fixed part once per
request. The five kinds share the `HistoryRequest` message, whose cap at step 1 of 2.7.3 is 65 536 bytes; the cap
of each kind above is checked at step 2. A write of more than 580 objects is several requests, and so is a heads read
of more than 478 asked keys (a device whose asked keys, its active and open keys, are more than 478 sends several
root-heads reads). The caps 580, 1 666, 949 and 478 are the largest counts
that keep each message within 64 KiB, derived and not chosen, and the limits file derives them by the same rule.

### 2.8 Where the code lives

Where the code of each piece lives, by the placement rule of
[ADR 0028 section 2.2](0028-where-rules-and-ports-live.md#22-the-placement-rule) and the crate rules of
ADR 0004 section 13.2. This is a design: the building work may refine file names, not crates. The owners of section 3
name test areas; the crate of each piece is this table.

| Piece | Crate | Reason |
| --- | --- | --- |
| The locator derivation (rule (a)) and the open of a history object (built, `crypto/src/history`) | `pigeon-crypto` | The locator is an HKDF and the open is the AEAD of ADR 0019: only `crypto` depends on those libraries (ADR 0004 13.2) |
| The payload codec (rule (c)) and a decoded root type that only its decoder builds from the bytes the open returned; the counter compare and `ceiling(now)` (now passed in; rule (d) items 1, 1a and 4); the join with the union top `N` (item 6); the predicate of rule (d) item 10a; the asked-key set, the heads quorum and the misbehaviour stop (items 3a and 9), the cut choice and its frozen members (item 14), the abandoned-write and cleanup predicates (rule (f) items 8 (d) and 9), the pause test (item 10) | `pigeon-core` | Client-only verdicts, pure functions over decoded values (ADR 0028 2.2 item 3); a node never reads a plaintext. The counter is a field of the root body, so it is checked where the root is decoded, by one parser; the AEAD authenticates bytes and mints no counter |
| The ratchet records: `accepted`, `allocated`, `S`, held-back and verified heads, the ids of own roots, the write record of rule (f) item 8 (d), waiting cut members with their bytes, the conversation cuts of own deletes and those left out of a join | `pigeon-store` (the record layout), written by one commit in `pigeon-sdk` | A persistence invariant of one record set (ADR 0028 2.2 item 5); the commit is a transaction (item 4) |
| Reads, writes, the writer, first sight, the client audit and its deletes, the revocation push, and the client-side check of a root's stored proof (rule (d) item 3a), which calls the verifier of `pigeon-crypto` below with a holder from the device's joined list | `pigeon-sdk` | I/O, a transaction and a clock (ADR 0028 2.2 item 4); each calls the functions above and holds no rule of its own |
| The two-stage verifier of ADR 0032 section 4.3 (`CarriedProof`, `bind_to_holder` with a `RemoteDevice`), and the revoked-entry holder of stage 2 (ADR 0032 section 4.3), made only by the verified-list code | `pigeon-crypto`, beside the device proof | A signature act; the result and the holder have private constructors, so the seal is Rust privacy (ADR 0028 2.2 item 2); a node and a client both run it (item 1) |
| The gate join of section 2.7.4 item 1 (the directory join with the lowest-version step) | `pigeon-crypto`, `identity_records` | The device-list rules stay in `crypto` (ADR 0028 section 2.3); `node` runs it (ADR 0028 2.2 item 1) |
| The history request kinds (kind `0x05` and its answer included), `HistoryRequest`, `HistoryResponse` and `OfferDeviceList` of `/pigeon/mailbox/1`: wire form, the layout of `M` and its rebuild, caps, canonical decode, domain strings | `pigeon-proto` | A node and a client both parse it (ADR 0028 2.2 item 1) |
| The node history store, the handler and its order of checks, the root slot count of section 2.7.1 item 2, the heads answer from the key rows, the fetch limiter and its shares, grants, the hold of section 2.7.2 item 6, delete records, the seal purge | `pigeon-node` | I/O, a transaction and a clock (ADR 0028 2.2 item 4); it calls the verifier and the gate join of `pigeon-crypto` and holds no rule of its own beyond the store |

## 3. Tests this design requires

Each is a numbered case. Owners: **crypto** (the locator, the revoked-entry holder), **core** (the counter compare and the ceiling), **sdk codec and writer**, **sdk
restore**, **padding** (the padded form of ADR 0019 section 2.11), **node side** (rules (e), (f), (h)), **sdk linking**
(the provisioning field of ADR 0025). Rows 31 to 63 come from rules (e), (f) and (h) and that field; rows 64 to 70
come from the bounds of rule (d) and rule (f) item 8 (d) against R4 and from the hold of R15; rows 71 to 87 come
from root admission by key, the cut, the pause, the root slots, the clock ceiling, the abandoned-write delete and the
confirmed cleanup (rule (d) items 1a, 3a, 10, 11 and 14, rule (f) items 8 (d) and 9, section 2.7.1 item 2). Row 88 comes from rule (c) item 9, types 6 and 7. "Work counter" is the
operation count of `pigeon_crypto::work_count` that ADR 0021 section 2.5.2 uses for equal work.

| # | Case | Expected | Owner |
|---|---|---|---|
| 1 | Locator vector; label has no `0x00`; context is one byte; two key versions give two locators | Known answer matches; shape holds | crypto |
| 2 | A rolled-back root: counter below `accepted` | `RootRolledBack` reported, `accepted` unchanged; its state joined, which changes nothing for an older root of the lineage | core, sdk restore |
| 3 | Equal counter, same payload bytes, two object ids | One root; nothing changes | core |
| 4 | Two roots, equal counter, different payloads, from two devices, seen in either order | Both joined; the smaller payload is the one named; each device writes the join once; the two joins have equal states and nobody writes again | core, sdk writer |
| 5 | Withheld sibling: A reads its own root back, a node then serves only B's smaller root of the same counter | A's change is in the state of the next root; none is lost | sdk writer |
| 6 | A root at `2^64 − 1`; a fake clock at `2^63` s; a writer with `allocated` `2^64 − 1` (fixture); 255 vs 256 | Held back at every clock; `ceiling` = `2^64 − 2^32` at and past the cap; `RootCounterExhausted`, no wrap; numeric order | core |
| 7 | Failed persist of `allocated`; restart | Nothing sent; next counter above the persisted value | sdk writer |
| 8 | A reference to an unknown object id | `ObjectUnavailable` with the id; reference kept; the other references read | sdk restore |
| 9 | An object whose header id differs from its reference | `ObjectIdMismatch` before any key derivation | sdk restore |
| 10 | An oversized object: declared length above `max_object_len`, or not the bucket of `size_class`, or not one of the five | Refused before the body is read | sdk restore |
| 11 | Non-canonical padding: a nonzero pad byte, `L` too large, a larger bucket than needed | `Malformed`, buffer wiped | padding |
| 12 | An unknown payload kind, kind `0`, a kind at a forbidden place | Refused before any field | sdk codec |
| 13 | `schema_version` `0` and `NEWEST + 1`; a planted floor of `0` | Own errors; the planted floor fails the test | sdk codec |
| 14 | Non-canonical encoding: trailing bytes, items out of order or twice, a count beyond the bytes left, a pair listed twice; field relations: a `max` of 0 or above `counter`, an `entry` past the context, a `seq` above its entry's `max`, an item stamp above `counter` | Refused before allocation | sdk codec |
| 15 | A payload above the object cap: parts joined, a missing or repeated index, a short last part, a split of a payload that fits, total above 16 parts | Joined only when canonical; the rest refused, the cap before the first fetch | sdk codec |
| 16 | A rewrite whose writer returns an id already among the stored references (a fake writer; only the `cfg(test)` entry takes an id) | `ObjectIdReused`, nothing sent; a real rewrite lists a new id under a new dot and drops the old pair | sdk writer |
| 17 | A per-device secret type (each of item 10) encoded into an account-state payload | Each fails to compile on the missing bytes path of that secret type, stderr pinned; a type the sdk cannot name is stated as a visibility fact (as ADR 0019 F1 does); no twin of an existing compile-fail case of `crates/crypto` | sdk codec |
| 18 | A child fails to store; a root is rebuilt | No root sent; no old id deleted | sdk writer |
| 19 | A lost segment repaired from a local copy; a device with no copy | New id and new root; a gap | sdk writer, sdk restore |
| 20 | First sight: one holder serves an older genuine root; every holder of the computed set asked; silent holders; answers through one relay; an account that never wrote a root, every holder answering an authenticated empty heads answer; a root at `2^64 − 1` at every holder and an honest root at `ceiling(now) − 1` | Every answer with the quorum joined, `accepted` the highest counted counter, after `m = min(3, set size)` answers; silent holders never lower `m`; relayed answers count as one, for `q` too; unconfirmed: no root, no delete; the empty answers count at counter 0 and the device is confirmed at 0; confirmed at the honest counter, the high root held back, the honest root joined at once | sdk restore |
| 21 | A root found at a locator of another key version than its header's `key_version` | Refused | sdk restore |
| 22 | The join laws, property test over random states: commutative, associative, idempotent; every order of joining N roots; last-stamp items (greater stamp, then smaller bytes); a union entry with per-entry max stamp and the top `N`; a pruned entry and a cut entry in a stale root; the remove of rule (d) item 10a | One state for every order; the pruned entry is pruned again and the cut entry stays cut | sdk writer |
| 23 | A canary in an item and in a segment, published | No canary on a node's disk, in its logs or in the bytes sent; no kind byte outside the plaintext | sdk writer, node side |
| 24 | A partition of N counters: two devices add and remove references in N roots each without seeing the other, then see both | Every add of either side is kept unless the other side removed it; no removed reference returns | sdk writer |
| 25 | Remove against a concurrent re-add: A drops (X, d1), B adds X under d2 unseen by A; then a remove that saw d2. Device gone with an older branch: a sibling root met after `accepted` passed it, its author gone | X kept under d2 (add wins), then removed; the gone device's change is in the next root | sdk writer |
| 26 | Caps: 22 000 pairs, readable segments first; pairs unusable at every holder; a union item at `N + 1` after a join; a union item over `N` read from a payload; a state over 22 000 pairs after a join | Readable segments merged first; the unusable pairs keep `RootFull` until two audit passes `H` apart, then are dropped and the root is written (row 66); the join keeps the `N` greatest and never fails a write; the payload refused; the same result on every device; joins pause (row 77) | sdk writer |
| 27 | A gateway endpoint or an owned-node address in account state when the device holds an address of that network | Ignored; used only in the recovery bootstrap | sdk restore |
| 28 | A forged item 5 entry; a forged item 4 entry; a history entry from the swarm | No request screen skipped beyond the rule; counted as the governance rules count it; shown as restored, not as verified from the correspondent | sdk restore |
| 29 | A store that went back: a root with the device's own `max` above `allocated`; a pair under its own dot at `allocated` that it does not hold; a restored unconfirmed device takes a list that retires a key its `S` lists | Unconfirmed before any write; after confirmation it writes again, under a dot above every own `max`; no own dot before confirmation, the re-add dot above every own `max`, the reference kept | sdk restore |
| 30 | A list compaction while every device stays listed with an `added_at` below the new floor; a revoked device the compaction drops; that key listed again; a context key the reader's list does not hold above its floor; a `retired` above the reader's floor; X joined a reference of the dropped key, R did not, R retires the key and writes, X takes the list and then joins R's root | None retired, their later adds kept on every device and their roots valid; the dropped key retired, its references re-added under the writer's dot and a stale root with its pairs adds nothing back; a new entry for the key listed again; the next two held back until the list is fetched; X re-adds the reference under its own dot before the join, so it is kept | sdk writer, sdk restore |
| 31 | Each field of `M` changed in turn under an otherwise valid proof: the domain, the kind, the network id, the node `PeerId`, the client `PeerId`, the nonce, the account id, the device id, the device key, one object id swapped, added or removed, and for a write the storage key, `object_len` and `object_hash` of one entry; for a list the scope and `after` | `DENIED` for each; no object, locator or history row read | node side |
| 32 | A request with no open challenge; an expired one; one issued to another `PeerId`, for another purpose or for another account; a nonce used a second time; a mailbox-read nonce in a history request and a history nonce in a `Get` | `DENIED`; the work counter shows zero signature checks | node side |
| 33 | For each of list, read, write and delete: a revoked key, a never-listed key, a standby key, a PQ key whose hash is not the entry's, a forged ML-DSA-87 half, a forged `XEdDSA` half | `DENIED`; for a forged `XEdDSA` half no ML-DSA-87 verification (work counter) | node side |
| 34 | A delete with the identity pair missing, either half forged, or signed under `pigeon.history-request.v1` instead of `pigeon.history-delete.v1`; the pair on a list, a read or a write | `DENIED` and nothing deleted; `INVALID` for the pair on another kind | node side |
| 35 | Stale list. (a) A holder of the `DeviceList` key takes the revoking list in either order with a newer list that never saw it (ADR 0014 section 2.4). (b) A holder of 2.7.4 item 3 whose join lists key K active; the directory holders take the revoking list | (a) K refused from the commit of the first revoking list taken. (b) K served until the join is one challenge lifetime old, refused at the first request after the refresh | node side |
| 36 | A new device: a linked device whose list has not reached a holder of 2.7.4 item 3; it offers its list anyway; the fetch then finds it at fewer than `m` holders, then at `m` | `DENIED`, `DENIED` after the offer, `DENIED` while fewer than `m` serve it, served once all `m` asked serve it; the offer alone never authorises | node side, sdk restore |
| 37 | The older-list attack: a node that holds no list; a revoked device offers an older, validly signed list that lists its key; the directory holders hold the revoking list | `DENIED`; the offered list adds nothing; the fetch learns the revocation | node side |
| 38 | No list anywhere: every holder asked serves none | `DENIED`; a negative entry; a second request within the challenge lifetime starts no fetch; a list the node takes as a directory holder removes the entry, an offered list does not | node side |
| 39 | Split view: of the `m` holders asked, one or two serve a newer list with a new key, the rest the older list; three answers of versions v + 1, v + 2 and v + 3 at a node that holds v, the new key only in v + 3 | The new key is not active; every answer's revocations are learned; the join takes v + 1 whole and the revocations of all three, never a key of v + 2 or v + 3 alone | node side |
| 40 | Fetch limits: a request over `F`, over `D`, over the record-verification queue; a second request for an account whose fetch runs; a request with a forged device proof for an account whose list the node lacks; `floor(F / 8) + 1` stalled fetches for accounts with no row here from one source prefix, and `floor(F / 2) + 1` from several prefixes; `floor(D / 8) + 1` stalled dials for such accounts from one prefix, and `floor(D / 2) + 1` from several; answers of such fetches over the no-row share of the record-verification gate; then a refresh for an account whose rows the node holds, one that needs a dial, and one whose answer needs the gate; at `D` = 1, a fetch for an account with no row here that needs a dial, then a refresh that needs one | `INTERNAL` and no fetch for the first three, never `DENIED`; the second waits for the running fetch; the forged one starts no fetch; each fetch over a share is `INTERNAL`; the refresh and the refresh dial run, and the refresh whose answer needs the gate runs when a gate place outside the no-row share is free; at `D` = 1 the no-row fetch is `INTERNAL` and the refresh dial runs | node side |
| 41 | A replayed request: the same bytes again on the same connection, on another connection of the same device, at another node | `DENIED` each time (the nonce is gone; the client `PeerId` differs; the node `PeerId` differs) | node side |
| 42 | A replica receives an object whose stored proof is by a device revoked after the write; an active device then re-attests it at the first node; the replica receives it again | Refused, the object kept and served at the first node, and flagged in its list answer; the re-attestation replaces the proof, uploads nothing; the second intake is accepted | node side |
| 43 | Replica intake of a proof of another network, of a kind that is not a write, of an object whose length, id or hash is no entry of its proof, of a proof with one forged half; a replica flag from a client connection | Refused before the store; a client never gets replica treatment | node side |
| 44 | A replayed write, as a client write and as a replica: the same id with the same bytes; the same id with other bytes; an id held for another account; a delete record of another account for the id | *held* and nothing changes; *conflict* and nothing stored, twice; stored for each account as its own row, and the other account's record changes nothing | node side |
| 45 | Delete then reconcile: X deleted at A; B holds X and missed the delete; A and B reconcile, each starting; within `H` a client write and a replica of X reach A; after `H` X is offered again | A never stores X within `H` and B applies the delete; after `H` the id is accepted again (R10) | node side |
| 46 | A delete of ids the node holds and of ids it does not; a delete at the account's limit; deletes of one id each until every object is gone | Records for the held ids only; never refused for the limit; the count changes by at most the bound of rule (f) item 2 and never passes `limit × (1 + (8 383 + o) / (4 096 + o))`; writes refused until the records expire | node side |
| 47 | A sealed account on each path: a client request of each kind and an offer; a reconciliation intake; a bridge intake; a client write, a replica intake and a delete record whose commit races the seal; a restart during the purge | `DENIED` or refused before any signature (work counter zero); every history row purged after the seal's commit, the purge finished at start-up, each racing row deleted | node side |
| 48 | An oversized request: a `HistoryRequest` and an offer one byte over 65 536; each kind one byte over its own cap below 65 536; a write of 581 entries; a read and a delete of 1 667 ids; an offer above the record cap | The first two refused at the cap before the decode; the others `INVALID`; no lookup and no signature | node side |
| 49 | A non-canonical request: ids not strictly ascending or repeated; a count that does not match the body; an `object_len` that is not one of the five; a non-canonical device key; a PQ field of the wrong length, or one of the pair empty; a list of scope `0x00` with a nonzero storage key; an unknown kind | `INVALID` before any lookup or signature | node side |
| 50 | The transport rule: a request signed to holder A presented by node B on B's own connection to A; a request forwarded as encrypted bytes over a relayed connection to A; two holders whose answers reach the device through one relay | `DENIED`; served (end to end to A); the device counts the two answers as one | node side, sdk restore |
| 51 | Grants: a transfer with no grant, on another connection, after the grant ended, of an id outside the grant; an upload of the wrong length, with another object id in its header, with another hash | Refused and nothing stored; the wrong length before more bytes are read | node side |
| 52 | A write over the account's limit or the network quota; a list, a read and a delete at the limit; the limit setting missing or out of its range while the node offers quota; two writes of one account on two connections, each within the free space and together over it; a grant that ends with entries unmoved | `QUOTA_EXCEEDED` before any object byte, nothing evicted; the others served; the node refuses to start and names the setting; the second write `QUOTA_EXCEEDED`; the unmoved entries released | node side |
| 53 | Two roots written at one locator; a list of that locator; a delete of one of them | Both kept and listed until one is deleted; the other stays | node side |
| 54 | The stored proof of a write of n objects; deletes of all n; a re-attestation of one | The proof stored once and counted once; dropped when no object links to it | node side |
| 55 | An offer of a list whose revocations the node holds; an offer of an older list with a new revocation; an offer of a newer list with a new key; an offer for an account whose join the node does not hold | No signature check; the revocation learned after one dual verification; the key not taken; answered empty, no verification and no fetch (work counter zero) | node side |
| 56 | The node's logs at every level above `DEBUG` during each kind, a refusal of each step, a fetch and a purge | No account id, device key, object id, locator or nonce | node side |
| 57 | The confirmed delete: after a revoke and the user's confirmation, and without it | With it, a root that drops every pair, then deletes of every referenced id, every split part and every root listed at every locator, at every holder; without it nothing is deleted | sdk writer |
| 58 | Audit flags: a referenced segment, an unreferenced object, a root, each by a revoked key | The first re-attested (write uploads nothing); the second not; the root never | sdk writer |
| 59 | Roots deleted by a device: one not joined; one joined whose state no own accepted root holds yet; one joined and held by its newer root (active key; cut member); its own previous root; a root of an absent, standby or closed key never joined | Not; not; deleted; deleted; never | sdk writer |
| 60 | Linking: the provisioning carries the linking device's `accepted` c; the new device reads a root below c, then one at or above c; an unconfirmed device asked to link; a fresh account with no root (c = 0); a device recovered from the seed of an account with no root, its holders answering empty heads answers, then asked to link | `RootRolledBack`, its state joined and no first sight; the root joined and `accepted` raised; the unconfirmed device refuses with a typed error before anything is sent; the new device starts confirmed at 0; the recovered device is confirmed at 0 and links | sdk linking |
| 61 | A refresh that does not complete, at a holder of 2.7.4 item 3 whose join lists key K: one of the `m` holders times out; one answer fails to verify; one answer revokes K and another times out; a request at one lifetime after the last completed refresh while refreshes keep failing | `INTERNAL` each time, never served on the old join past one lifetime; the revocation of K joined at once | node side |
| 62 | The revocation push: a device revokes K; holders of the locators and of the referenced objects that missed the directory publish; a holder unreachable at the push and reached by the next audit pass; an audit pass after `H` | Each holder refuses K from the commit of the offer; the unreachable one at the audit pass; no offer after `H` | node side, sdk writer |
| 63 | The two stages of ADR 0032 section 4.3: the stage-1 value and the holder type made from bytes; stage 2 given a holder whose key or PQ key hash differs from the carried ones | Neither can be made outside its code (a compile-fail case, or a visibility fact stated as ADR 0019 F1 does); `DENIED` | crypto, node side |
| 64 | A1 with a fake clock at hour h: a root at `J(h + 2)`, one at `J(h + 2) + 1`; the clock moves one window; a clock at 0 with honest counters below `2^33`; a clock at 0 after a root at `2^51` was joined elsewhere; a clock moved back; a restart | The first joined; the second held back (`RootAhead`, not downloaded again, no write triggered, writer counter not raised), joined after the window; every honest root admitted; roots above its ceiling held back until the clock is fixed, nothing else changes; `accepted` never lowered; no ceiling stored | core, sdk restore |
| 65 | Recovered device at hour h with an honest root below the ceiling and a root at `2^64 − 1`; a linked device with provisioning `c` | Confirmed at the honest counter, the high root held back; the linked device the same | sdk restore, sdk linking |
| 66 | A2. An attacker root with 22 000 pairs naming absent ids, joined; two audit passes `H` apart; an unconfirmed device; a device that holds the plaintext; one holder serving a usable copy; answers from fewer than `s − q + 1` holders of the object's set (the others unreachable at both passes); passes less than `H` apart; the attacker root served again after the drop; a concurrent re-add under a new dot; answers from `s − q + 1` holders at 90 % availability (fake transport); a pair with fewer answers at either pass | `RootFull`; a confirmed device drops the pairs and writes; the unconfirmed one drops nothing; the plaintext holder repairs instead; no drop, no drop, no drop; nothing comes back; the re-add kept, then dropped after its own two passes; `RootFull` ends once the dropped pairs make room; not dropped | sdk writer |
| 67 | A3. Union item 5 filled with `N5` entries at the attacker's stamp; an honest entry added later; older honest entries cut from the join; the same for type 4 with entries above the last final height | The honest entry kept and the lowest attacker entry cut; the cut entries stay in the local accepted set and no device re-adds a cut entry; the same for type 4 | sdk writer |
| 68 | A4, the quorum. `s = 8`: verified proofs at 2 holders naming one id and one hash; proofs naming two hashes under one id; 1 holder; `s = 2` and 1 holder; two holders behind one relay; a body whose SHA-256 is not the proof's hash; a writer whose root reached 1 holder of 8 | Joined after one body download; not joined; not joined; joined; counted once; refused, that holder cut off for the pass; it retries until 2 accepted it | sdk restore, sdk writer |
| 69 | Abandoned writes: a failed sibling, a crash before the commit, a reseal on retry; the same ids named by `S`, a joined, held-back or cut-member root; passes less than `H` apart or not complete; an unconfirmed device; a restored profile whose record names a write the newer timeline committed, its newer root served by `q` holders; an unreferenced object of another key; a copy brought back after `H` | Deleted after two complete passes `H` apart and dropped from the record; kept; not deleted; nothing; item 11 makes it unconfirmed, nothing deleted; never deleted automatically; never deleted automatically | sdk writer |
| 70 | F4, the hold. At a holder of 2.7.4 item 3, a request with self-made keys: with a fresh join, and with a fetch that ends sooner than `T_hold`; a fetch slower than `T_hold`; at a holder of item 2; an authorised request (a fake clock; real keys) | `DENIED` at `T_hold` after stage 1 in both; answered at the end of the fetch; no hold; never held | node side |
| 71 | Bombs: K, active, writes roots up to `ceiling(now)` and one at `ceiling(now) + 10^6 J`, each with dangling pairs; the user revokes K | While active: joined at or below the ceiling, each an A2 episode (row 66); the cut takes at most `floor(2s / q)` per locator, the far one held back then dropped after `2W`, never deleted; after the cut K never asked | core, sdk restore, sdk writer |
| 72 | Admission by key: a head named by 1 holder of 8; by `q`; no proof; a proof with another locator, id, length or hash; a forged half; a proof by a key other than the asked key; a body whose SHA-256 is not the head's hash; a key the list does not hold (D1 links D2, D3 holds v, D2 writes); a standby key; a list fetch older than 45 min; one of `q + 1` namers serves a bad body (bad proof); the `q` namers of a head stall the proof (body) fetch to the request timeout | Not fetched; proof then body, once; none admitted, the holder stops counting for the pass; never asked, admitted at D3's first pass after its list lists D2; never asked; the list fetched before any heads read; fetched again from another namer, admitted; each fetched once, the head fails for the pass, no further fetch from them in it | core (the asked-key set and the misbehaviour stop), sdk restore |
| 73 | A revoke at `RootFull`, unconfirmed, with every holder unreachable or withholding; K's roots at c1 < c2 <= ceiling; a member `J` above the ceiling and one `10^6 J` above; an active root marking K closed joined before the cut; a cut member marking another key closed; a recovered device whose first list revokes its only (lost) phone, answers holding only the phone's roots; the same after a thief wrote at the ceiling a month earlier; every locator short of `m`; a device revoking its own key; a re-attestation of a root; one of `q + 1` namers serves a bad body (bad proof); one of `q + 1` namers of a cut member stalls the body fetch | Keep at once, no history request first; both joined, own root written, K closed and never asked; the first joined within `2W`, the second dropped, neither deleted; no cut, K closed; the mark ignored; history joined at confirmation and written into its own root, nothing deleted; the same; K asked each pass, nothing deleted; no cut; never; fetched again from another namer, admitted; in the cut: a member; fetched from another namer; in the cut: a member | sdk writer, sdk restore |
| 74 | Reader cost: two dishonest holders of 8 name one fake head under an active key; 640 self-made keys' roots at dishonest holders; an answer that does not decode; one id under one key with two hashes at two holders; a replayed verified head; all 8 holders dishonest; the `q` namers of a head stall the proof (body) fetch to the request timeout | One proof fetched, that holder stops counting, nothing more; never asked, no cost; that holder stops; neither head reaches `q`; not fetched again; at most 8 451 136 bytes per pass and locator beyond the heads answers; each fetched once, the head fails for the pass, no further fetch from them in it | sdk restore |
| 75 | Slots and the heads read: a third root by one key at one locator; a root write with two entries; replica intake over the slots; a write after a delete freed a slot; a heads read with 0 or 479 keys, keys not ascending, a non-canonical key; heads of a key with 3 rows (replica of a dishonest node, fixture) | *Root slots full*, nothing stored or evicted; `INVALID` before any lookup or signature; refused; stored; `INVALID` at step 2; at most 2 heads per key in the asked order, ascending by id, answer <= 65 510 bytes | node side |
| 76 | A writer answered *root slots full*; a holder still full after the deletes | The writer deletes its own older root there and writes again; counted as not accepted, the write completes at `q` | sdk writer |
| 77 | The pause: `S` at 22 000 joins a root of 22 000 new pairs; then more roots, each 22 000 pairs under the dots of other keys with contexts that do not cover the earlier ones; then a merge or 10a brings `S` to 22 000 | `S` holds at most 44 000, no root joined while above 22 000, roots still read, admitted and held back; joins resume; every device ends with one state | sdk writer |
| 78 | Freshness: last fetch older than 45 min; the fetch fails; a reader served a withheld older list asks K as active | Fetched before any heads read; nothing asked or admitted that pass; joins at most K's cut set and writes it (A9) | sdk restore |
| 79 | 22 000 pairs joined from K's root while K was active, their objects served after the revoke as sealed junk by one dishonest holder of each object's set | 10a drops none; the merge of rule (g) reads and rewrites them, then the root is written; the confirmed delete of rule (f) item 9 clears them; nothing else drops them | sdk writer |
| 80 | The `closed` byte: the join laws with `closed` (property test of row 22 extended); `closed` 2; `max` 0 with `closed` 0; `max` 0, `closed` 1 and a pair under that entry; an entry marked closed for a key the list lists active | Logical or, laws hold; refused; refused; refused; the key still asked and its roots joined | core |
| 81 | Re-home: N joined D's root and has no change; N's list revokes D | N writes its own root holding D's state; once every device joined it, nobody writes again | sdk writer |
| 82 | A root by an active key claiming every device's own `max` at its counter; a second one a pass later | Each device unconfirmed once per root, confirmed at its next complete pass with `allocated` above the claim, writes again; nothing deleted meanwhile | sdk restore |
| 83 | Clocks: reader `W` behind a writer that wrote after a root at its ceiling; a reader 10 days ahead under an active-key root at its ceiling; a reader 10 days behind | Admitted within `2W`; its later roots held back by correct-clock devices for at most 10 days + `2W`, its reads unaffected; it holds back roots above its ceiling until fixed | sdk restore |
| 84 | The cut while paused (`S` over 22 000) | Members kept with bytes, joined when the pause ends, then K closed | sdk writer |
| 85 | The revoked-entry holder of stage 2: made from bytes; passed where an active holder is expected; on a node path; its stage-2 result passed where the active result is expected | Cannot be made outside the verified-list code (compile-fail or visibility fact); type error; no node API takes it; type error | crypto |
| 86 | A heads read with each field of `M` changed (as row 31); by a revoked, standby or never-listed key | `DENIED`; no row read | node side |
| 87 | The confirmed cleanup: with and without confirmation; while paused, unconfirmed, holding back a root, holding a key open | Deletes only ids unreferenced in two audit passes `H` apart, the second after the confirmation, and shows count and bytes first; nothing without it; refused in each guard state | sdk writer |
| 88 | Items 6 and 7. (a) The join laws (property test of row 22 extended): two entries of type 6, and two accounts of type 7, at one stamp at the edge of the `N`; one account of type 7 with two values at one stamp; one account with several cuts. (b) An item over its cap, out of order, with one cut entry twice, or with one account twice in type 7. (c) With a fake clock: a cut at the clock plus `W`, one a millisecond above it, one at `2^64 − 1` beside a good cut of the same account; then the clock moves on; then the key that wrote them is revoked and closed. (d) A reader 2 h behind with a writer on time, and a reader on time with a writer 2 h ahead; the clock set back after a join; an own delete whose cut is above the own clock plus `W`; a text sent 5 min after a delete by a device 10 min behind. (e) Two devices delete one chat, one of them offline. (f) An own cut pushed out of the `N`. (g) A read place at or below the received cut of an own delete; the user reads an old row below a cut that another device made; a read place with 32 zero bytes, and one at `2^64 − 1` whose row the device does not hold, each before a new message comes and is read | One state for every order. Refused. The first joined; the other two left out, in no root of the reader, no write triggered; the good cut counts; a cut is joined once the clock reaches it, `2^64 − 1` never; all left-out cuts gone after the close. The cut joined 1 h later, nothing lost from any state, the root with the waiting cut not deleted by the reader; a joined cut still counts; the own cut is in the next own root; the text stays on its sender and no other device takes it from the objects. Both entries kept, the greater counts, each device writes once and then nobody writes. It still counts on the device that made it and is not added again. Written again with the cut and 32 zero bytes, once; no read place written for the old row; the new message counts as unread until it is read, then its read place is written | core, sdk codec, sdk writer |

## 4. Security

Each residual has the form of threat model section 2.12: the attacker, the bound today, what closes it (or "inherent").

### 4.1 Checklist

| Item | Finding |
|---|---|
| DoS cost before refusal | The length of an object is checked against the five bucket lengths and the reference's class before the body is read; the counter is inside the plaintext, so a stale root costs one download of at most 1 MiB and one AEAD. A device asks roots by key (rule (d) item 3a): per pass, holder and locator one heads answer of at most 65 510 bytes per 478 asked keys; a head is fetched only when `q` holders name it under one asked key, at most `floor(2s / q)` new heads per asked key per locator (8 at `s` = 8), each one proof (at most 7 816 bytes, one or two signature checks and one hash) then one body; a dishonest holder costs at most one heads answer, one proof and one body per pass and locator before it stops counting (8 451 136 bytes with all 8 dishonest); a key the reader does not ask costs nothing. A held-back root costs one download and one AEAD per head, once. A cut costs at most `floor(2s / q)` proofs and bodies per revoked key per locator, once per device (8 388 608 bytes of bodies at `s` = 8), waiting members as much. At a holder, the one-entry rule is checked at the decode and the slot count is one lookup at step 9. `S` holds at most 44 000 pairs (the pause of item 10); a union item over `N` is refused by its count before any loop; item 10a costs two audit passes the audit runs anyway; the merge of readable junk is bounded by the account limit at honest holders and, for junk a dishonest holder serves, by the pause (at most 44 000 references, R4 A2b). Caps: 22 000 pairs, `MAX_DEVICE_ENTRIES` (640) context entries, 16 parts, `N4`, `N5` and `N6` union entries, `N7` entries of type 7, `N6` conversation cuts left out of a join for each asked key; a join is linear in the sorted lists |
| Canonical form | Fixed widths, counts checked against the bytes left, strictly ordered lists, no trailing byte, zero padding (2.11), re-encoding equals the input |
| Domains and prefixes | One new string, `pigeon.history.locator.v1`, of the form `pigeon.history.<purpose>.v1`; it is not a prefix of `pigeon.history.v1` or `pigeon.history.object-key.v1`; named here, registered with the code |
| Signature mode | None: the payload is authenticated by the AEAD of ADR 0019. The node-side proofs are rules (e) and (f) |
| Randomness | None: no draw is added; first sight asks every reachable holder, so no choice needs one |
| Secrets in env, disk or logs | None: counters are inside the plaintext and ids are seen by holders; neither is secret. The held-back and verified heads, the write record, the waiting cut members and the conversation cuts kept beside the state are local records in SQLCipher with the ratchet; no log line above `DEBUG` names an id, a counter or an item (test 56); the clock reading is not secret and is not logged above `DEBUG`; no constant-time compare is needed |
| Bypass paths | A reader reaches an object only through a reference or the locator; the codec has no generic encoder. Each answer to a locator read must come over a connection authenticated end to end to its holder; a relay that answers for several holders counts as one (rule (d) item 13); a root enters a join only with the quorum `q` (item 9); replica intake applies the root slots; a root is admitted only with a stored proof by an asked key; a revoked key only in its one cut, with stage 2 against its tombstone through a holder type no node takes; cut members' closed marks are read as 0; the node side provides that path (2.7.6 item 3) |
| Revocation and expiry | A revoked device reads and writes as any seed holder (ADR 0019 section 2.10, the 2.6 residual); the node side gates it. The keep never waits. Once the reader holds the revoking list, a root by the revoked key enters its index only in its one cut (rule (d) item 14); no automatic delete reads a key state (rule (f) item 8); the push and the audit run for `H` unchanged |
| Stale-state recovery | Rule (d) items 1a, 3a, 8, 9, 10a, 11, 13 and 14: the ceiling is a function of the clock, so a recovered, linked or restored device admits every honest root at once; roots are admitted only on a list fetched within 45 minutes; a recovered device runs the cut of a key it revoked in its confirming pass and writes it into its own root; a restored profile deletes only ids of its own restored write record (R2) |

### 4.2 Residuals

**R1. A device recovered from the seed trusts its first root on first sight (ADR 0019 O3).** Only recovery from the
seed has no earlier state: a linked device takes its `accepted` from its provisioning, which the linking device
authenticates (ADR 0025 section 9.7, "The accepted root counter"), so it is never in this case; a profile reported as
restored is R2. *Attacker:* the holders of a locator that serve an older genuine root to a recovered device. *Bound
today:* every holder of the computed holder set is
asked, `m = min(3, size of that set)` verified answers over connections authenticated to their holders are needed (a
silent holder never lowers `m`), and every answer with the quorum `q` and at or below the ceiling is joined (rule
(d) items 1a and 9); an old root alone is taken only if all of them serve it,
at most `a^m` for a share `a` of the holders (12.5 % at `a = 1/2`, `m = 3`). An authenticated answer of no root counts
at counter 0 (rule (d) item 13), so holders that hide every root are the same case, with the same bound. Answers
through one gateway count as one:
the gateway can serve an older root it saw, its own withholding power, and the device stays unconfirmed (it writes
and deletes nothing) until answers from distinct holders arrive. No forgery, because every root is sealed. *Closes
it:* inherent for recovery from the seed, which has no earlier state; the share `a` is bounded only by the identity
limits of ADR 0033 (T3).

**R2. A whole-file restore of the profile rolls the ratchet back (ADR 0002 section 2.10, R7).** *Attacker:* whoever puts
an older copy of the profile file back. *Bound today:* the store refuses a partial restore at the open (ADR 0002 section
2.12); a whole restore brings back the older counters and the older `S` together. The first root that carries a newer
write of its own key makes the device unconfirmed before it writes (rule (d) item 11); joining the newer roots into the
older `S` loses nothing of either. If every holder it reads hides every root newer than its copy, it can write under a
dot it already used, and a pair added under that dot can be dropped when the two writes meet; that needs every holder
to hide (as R1, `a^m`), the messages stay in the local stores, and the next newer root makes the device unconfirmed; confirmation raises `allocated`
above every own `max`, so it then writes under fresh dots. A restored profile deletes by rule (f) item 8 (d) only ids
its own restored write record names; an object the newer timeline committed is deleted only for the writes in flight
at the backup's moment and only when `s − q + 1` holders hide every newer root through two complete passes `H` apart.
*Closes it:* the restore detection of milestone M3 (ADR 0002 section 2.10, R7), which makes the device unconfirmed at
the open.

**R3. A node withholds or serves a stale root.** *Attacker:* every holder a device reads (or the one gateway it reads
through). *Bound today:* it cannot forge, merge, remove, lower a counter or roll the stored state back (rule (d) item
4); a root it hides only delays the join, and only while `s − q + 1` holders hide it (item 9). A change is lost only
when its author's store is gone and every holder dropped every root that carries it before a device read one, or when
fewer than `q` holders ever held such a root; how long a holder keeps a root is the node side (section 2.7). Hiding an
object turns into a drop of its reference (rule (d) item 10a) only when `s − q + 1` holders of the object's set hide
it at two audit passes at least `H` apart. *Closes it:* inherent: a client cannot prove the freshness of what a storage node serves.

**R4. A root write that would stop the account's root writes.** *Attacker:* any party a node serves as active: a
stolen or malware-held unlocked device before its revoke, a revoked device inside the R7 window or at a node the
revoking list has not reached, a seed holder that listed a key of its own; after the revoke, dishonest holders of the
locator, which a seed holder can grind into its set because it knows the locator. *Bound today:*

| Attack (party served as active) | Bound |
|---|---|
| A1: a root at any counter | Held back above `ceiling(now)` (rule (d) item 1a), about 2^51 on 2026-12-10; counters rise by at most `J` per `W` (3 600 s) of wall-clock time; the cap `2^64 − 2^32` leaves every writer `2^32 − 1` own writes, so no device is exhausted; an honest root written after a root at the ceiling is admitted within `2W` by readers whose clocks lag by at most `W` |
| A2: about 22 000 pairs naming absent ids (`RootFull`) | Joined only while the reader's list holds K active, in K's cut (A8) or through a stale reader (A9). `RootFull` ends by item 10a: each pair drops once its object set had `s − q + 1` answers at two passes at least `H` apart (p = 0.813 per pass at 90 % availability, `s` = 8); at `H` + 2 audit periods about 66 % of the poison pairs are dropped, which makes room; a given pair waits past `H` + 2 + j periods with probability 9.2 % (j = 1), 2.2 % (2), 0.12 % (4) |
| A2b: about 22 000 pairs naming readable junk segments | Readable junk at honest holders: rule (g) merges it, bounded by the account limit. Junk that a dishonest holder of the objects' sets serves after the revoke (sealed by the thief, a seed holder, under ids it named while active): 10a never drops it; `RootFull` lasts until one device merges it (at most 44 000 references, 46 137 344 000 bytes read and written once, the pause bound) or the user confirms the delete of rule (f) item 9. No worse than the delete the thief could make while active, which needs the same seed (threat model section 2.6) |
| A3: union item 5 (or 4 or 6) filled to its cap (`RootFull` before this rule) | Never `RootFull`: a union item no longer fails a write; at most `N` honest entries are cut from the swarm copy, local sets unchanged; entries added after the attack rank above (their stamps pass the attacker's counter) |
| A4: a revoked seed holder plus dishonest locator holders, after the revoke | Closed: a root is admitted only with a stored proof by an asked key (item 3a); for a revoked key only in its cut (A8). Without item 3a it would need any `q` of the `s` holders, `P[Bin(s, a) >= q]` (96.5 % at `s` = 8, `a` = 1/2), at the cost of twice the targeted grind of ADR 0034 section 4.3 |
| A8: the cut of a revoked key | At most `floor(2s / q)` roots per locator (8 at `s` = 8), once per device that holds K open and runs its cut (none that joined a closed mark of an active root first). When the thief wrote them (before the revoke, or after it with `q` colluding holders of the locator's set and K's private key), each is one A2 or A2b episode with its bound; members still above the ceiling `2W` after the cut pass are dropped, never deleted |
| A9: a stale reader | Its served-list fetch hit a node that withholds the revoking list (probability `a` per fetch, `a^n` over `n` passes); it asks K as active and joins at most what K's cut would take (2 heads per holder, `floor(2s / q)` per locator), and writes them into its own root; each one A2 or A2b episode with its bound. It ends at its first fetch that gets the revoking list (a list is a join) |
| A10: a device clock wrong by D | Ahead, while a party served as active writes at that device's ceiling, its later roots are held back by correct-clock devices for at most D + `2W`; behind, after such a root, it holds back roots above its ceiling for at most D. With no root above `2J` no root is held back whatever the clock. Conversation cuts (rule (c) item 9): behind, the device takes a cut late, by at most D, or not at all when the key that wrote it is closed first and no other root carries it; until then it takes copies of a deleted chat, and those rows stay on it. Ahead, a delete made on it hides copies of that chat with a sender time up to D after the delete, on this device at once and on the others once their clocks come within `W` of the cut (never when its key is closed first and no other root carries the cut), and it takes a planted cut up to D earlier and passes it on. A text sent after a delete by a device or a contact whose clock is behind by D can carry a sender time at or below the cut for up to D: a device that sent it or received it live keeps it, and no other device takes it from the history objects, a device recovered from the seed included. A contact can choose such a time for its own texts. No row that a device holds is deleted and no state loses an entry. Availability only. *Closes it:* inherent to a time bound; the bound is the clock error |
| A11: item 11 forced | A root by an asked key that claims another device's own `max` above its `allocated`, or a pair under its own dot, makes that device unconfirmed once per such root; it confirms again at its next complete pass with `allocated` above the claimed `max`; while unconfirmed it writes and deletes nothing. Availability only, while the writer's key is asked (active until the revoke reaches the holders, R7; or once, in its cut) |
| A12: an early closed mark | A party served as active marks a key closed before every device ran its cut (or before the key is revoked); roots of that key that no device joined before the mark reached it stay unindexed, at most 2 per holder per locator, stored and never deleted automatically. Weaker than the remove of the root row of rule (c) item 9, which the same party holds |
| A5: a seed holder that keeps listing keys of its own | Can renew A2 while listed; visible on every device (threat model section 2.6) |

*Closes it:* rule (d) items 1a, 3a, 9, 10 (the pause), 10a and 14, the union join of item 6, rule (f) item 8 (b) and
(d), the root slots of section 2.7.1 item 2, built with the history synchronisation (milestone M2.10). What stays is inherent: a seed holder that keeps listing keys of its own holds the
account's writes at `RootFull` while listed, as it can delete history, at the visible cost of threat model section
2.6; only a new account ends it.

**R5. What the join keeps of concurrent edits.** *Attacker:* none; honest devices and a withholding node. *Bound today:*
(1) two edits of one last-stamp item at once keep one: the greater stamp, or the smaller bytes at a tie. (2) Two
rewrites of one segment at once (A deletes an entry, B appends one) both add a new object and drop the old, so B's
version keeps the deleted entry: a deletion is undone only for a segment rewritten on two devices before either saw the
other; an entry is identified by its key (section 7), and the cuts of rule (c) item 9 (type 6) keep a deleted
conversation out. (3) Retirement (rule (d)
item 7) acts only on keys a `DeviceList` floor revokes (a revoked key that a compaction dropped, once the list reached
the entry cap); a listed device is never retired. A write of such a key that no device joined before it took a list that
retires the key is dropped, and a removal concurrent with a re-add is undone. Of a revoked
key K, a root that no device joined before it took a list that revokes K enters the index only through a cut (rule
(d) item 14). It is left out, stored at its holders and never deleted automatically, when fewer than `q` holders
named it at the cut pass (hidden by `s − q + 1`, R3), when it is still above the ceiling `2W` after the cut pass (for
an honest root only when the cutting device's clock lags the writer's by more than `W` after a root at the ceiling,
A10), when a party served as active marked K closed first (A12), or when a floor retired K first (only at the entry
cap). The messages stay in the local histories of the devices that hold them; a lost device's roots that miss every
cut are lost from the index only. References and union entries are otherwise never lost to a sibling, a partition of any length or the order of joins, but for a conversation cut that was left out of a join (A10). *Closes it:* inherent to concurrent edits
without a coordinator; (2) is narrowed by the conversation cuts and the grouping rule, before the writer is built.

**R6. Sizes, counts and times of objects.** *Attacker:* a node. *Bound today:* the sentence of the claim row in threat
model section 2.1; the size of the root also shows roughly how many segments exist. *Closes it:* inherent.

**R7. The revocation window at a history node.** *Attacker:* a revoked device that kept its keys and the seed. *Bound
today:* a holder of the `DeviceList` key refuses it from the commit of the first revoking list it takes, by publish,
replication, reconciliation or a device's offer; any other history holder refuses it at most one challenge lifetime
(30 s by default, at most 300 s) after the holders it asks hold that list (2.7.4 item 7). Every holder of a locator or
of a referenced object, key holder or not, also refuses it at the revocation push of 2.7.4 item 6, and a holder the
push missed at the latest one client audit period (daily) later, for `H` after the revoke. Meanwhile it gets at that
node what an active device gets: it can read, and a seed holder can write roots there, bounded by R4, until the push
or the list reaches the node. *Closes it:* inherent below the push: no node can refuse a key for a revocation it was
never given (ADR 0011 point 6.8); the directory propagation of milestone M2.5b (replication and reconciliation of
records) closes the rest, for holders the push and the audit do not reach.

**R8. A split view of the `DeviceList`.** *Attacker:* a holder of the seed that signs a list with a new key of its own
and runs holders of the `DeviceList` key that serve that list to history nodes and the older one to the account's
devices, so that no own-device notice fires. *Bound today:* a history node that is not a holder of the key adds the
new key only when all `m = min(3, size of the computed holder set)` holders it asks, drawn at random, serve it (the
lowest version of the `m` answers is the one taken, 2.7.4 item 1): at most `a^m` for a share `a` of the holders (12.5 %
at `a = 1/2`); a holder of the key serves the list it took to every device that fetches from it and offers it to the
other holders, so the notice fires as for any listing; an offered list never adds a key. The draw is over the
**live** holders, so an attacker that makes honest holders unreachable raises `a` to its share of the reachable ones;
it then holds that denial of service for as long as the window it wants, against nodes bounded by the limits of
threat model section 2.9. A seed holder that publishes its list to one honest key holder only is served by that one
node (its own directory join, 2.7.4 item 2) and by no other, until a device's re-check of its own list asks that node
(every 15 to 45 minutes while a device is unlocked, at a node drawn at random; ADR 0027) or the record replication of
milestone M2.5b copies the list to the other holders; then the notice fires. *Closes it:* the identity limits of ADR
0033 (T3) bound `a`; the replication of milestone M2.5b closes the one-holder case; beyond them, inherent.

**R9. A device whose list has not reached a history node is refused.** *Attacker:* none (propagation), or holders of
the `DeviceList` key that withhold the list. *Bound today:* availability only, fail closed: the device is answered
`DENIED` until the node's join lists its key; a node that is not a holder of the key refreshes at most one challenge
lifetime later and adds the key once `m` holders serve it; the device retries after that lifetime. *Closes it:*
inherent to failing closed.

**R10. A deleted object comes back after the delete records expire, and unreferenced objects.** *Attacker:* a holder
that kept a copy and missed the delete for longer than `H` (7 days), or a dishonest holder, which can keep and serve
copies anyway. *Bound today:* within `H` no honest node stores the id again on any path (rule (f) item 6); after it,
the copy is an object that every root dropped before it was deleted, sealed, never read by a device, counted against
the account's limit and readable only by an active device (a holder of the seed must list a key, at the visible cost
of threat model section 2.6). The objects of a write a device abandoned go from every honest holder of their set within two complete passes `H` apart
(rule (f) item 8 (d)). Every other object no root references (a reference another device's root removed whose remover
never deleted it, a copy brought back after `H`, junk a key served as active wrote, roots and objects of keys no device
joined, at most 2 roots per key per holder per locator) stays within the account's limit at each node until the
confirmed cleanup or the confirmed delete of rule (f) item 9; at a full node the account's writes go down the placement
order (ADR 0033 rule (d)). Availability only. *Closes it:* inherent: a node that held a
ciphertext can keep it.

**R11. What the authorisation shows a node.** *Attacker:* a history node. *Bound today:* section 2.7.8: the account and
device of every request, the link between all objects of one account, and the time of every request; never the
content, the kind or a key. *Closes it:* inherent to a rule that authorises by an account's device keys (ADR 0019
section 2.10, decided 2026-11-03).

**R12. An object proved by a key revoked later is not copied to new holders until it is re-attested.** *Attacker:*
none; a revoke. *Bound today:* availability only; the object stays at every node that holds it, and the client audit
re-attests it at its next pass over a holder (daily, ADR 0033 rule (g)). *Closes it:* the re-attestation of 2.7.5 item
3, built with the history synchronisation and its audit (milestone M2.10).

**R13. Fetches caused by keys made for the purpose.** *Attacker:* anyone who makes an `XEdDSA` and an ML-DSA-87 key,
with member nodes of its own that hold the `DeviceList` keys of account ids it grinds and stall each fetch to the
request timeout. *Bound today:* each fetch costs it a challenge and two valid signatures of its own; a node runs one
fetch at a time per account (and, for an account whose history it holds, one per challenge lifetime; for an account
with no list anywhere, one per lifetime through the negative entry), at most `F` outbound requests at once and `D`
dials, within an eighth of the directory read budget and the request bucket of the connection (2.7.4 item 8).
Fetches for accounts with no history row at the node take at most the no-row share of each cap and the per-prefix
share of it (2.7.4 item 8): 32 of the 64 requests and 8 per prefix, 9 of the 18 dials and 2 per prefix, 34 of the 68
places of the record-verification gate and 8 per prefix (8 cores). About 22 fetches per 30 s from one connection keep
its prefix's 8 requests busy and no more; every prefix together, with 9 or more attacker nodes to dial, fills 32
requests and 9 dials. The refreshes of the accounts whose history the node holds always keep the rest of `F` and `D`:
32 requests and 9 dials (at least 1 of each cap of at least 1, at every setting). The gate is not kept for them: it is one per node,
and directory publishes and the other users of ADR 0014 section 2.5.2 take places with no history share. Publishes
from `ceil((L + Q) / 2)` source prefixes (`L` permits, `--max-concurrent-record-verifications`, and `Q` queue places, `--max-queued-record-verifications`), 34 at the defaults on 8 cores and 640 at the top (ADR 0014 R4: 2 publishes
in flight per prefix), hold every permit and queue place; then every refresh answer is `INTERNAL`, and one challenge
lifetime after the last completed refresh the account's requests at this node are `INTERNAL`. To take the rest of `F` and `D`, the attacker needs 32 accounts (9 for the dialed refreshes) with history rows at this node, each
with one stored object and its proof, within its account limit and the network quota, and `DeviceList` key holders it
controls. While the share of accounts with no row is full, a first write or a first read of an account at this node
is `INTERNAL`, and the writer goes down the placement order (ADR 0033 rule (d)). A request refused for a share is
`INTERNAL` and retried, never `DENIED`. Availability only. *Closes it:* inherent to fetching a list it does not hold;
the identity limits of ADR 0033 (T3) bound the attacker's nodes and accounts; the bounds are those of the limits. The
gate filled by publishes from many prefixes is closed by the per-IPv6-prefix connection caps of ADR 0014 R4, before
Gate M2.

**R14. A dishonest history node.** *Attacker:* a node that ignores rules (e), (f) and (h). *Bound today:* it can serve
a revoked device, keep deleted objects and refuse honest requests; it cannot forge, edit or read an object (ADR 0019
section 2.10), and the device reads from several holders (R3). *Closes it:* inherent: the rule decides whom an honest
node answers.

**R15. The time of a refusal shows where an account's history is used.** *Attacker:* anyone with keys of its own, who
asks a history node in `k` mode that is not a holder of an account's `DeviceList` key. *Bound today:* a request with
self-made keys is decided at once when the node holds a join of the account refreshed within the challenge lifetime,
and after a fetch otherwise. The node keeps the join only while it holds history rows of the account, and a request
refreshes it. The hold of 2.7.2 item 6 sends every `DENIED` decided at step 7 no earlier than `T_hold` (15 s at the
default) after stage 1 ended, so a fresh join and a fetch that ends sooner look the same. What stays: a fetch slower
than `T_hold`, or one that fails (`INTERNAL`), still shows "no fresh join"; and a prober that controls one of the `m`
drawn `DeviceList` holders sees the fetch: about `1 − (1 − a)^m` for its share `a` of the key's holder set. Each probe
costs a challenge, two signatures of its own, one held stream of its own connection and, when there is no fresh
join, a fetch under the fair share of R13; the answer is `DENIED` either way. Full mode shows nothing: every node
holds every list. *Closes it:* inherent to fetching on demand for what the hold leaves; equal time for every fetch
would need a fetch for every request, which R13 bounds the other way.

### 4.3 Checklist of the node side (rules (e), (f) and (h))

| Item | Finding |
|---|---|
| DoS cost before refusal | Section 2.7.3: the size cap before the decode; the decode; the bucket; one seal lookup; one challenge lookup, and no signature without an open challenge; one `XEdDSA` check before an ML-DSA-87 check (about 31 µs), and the hash of stage 1 only after both signatures passed; a fetch only after both signatures, one at a time per account, under `F`, `D` and the record-verification queue; the identity pair of a delete only after the list check. An offer costs the stale step (no signature unless a revocation is new). Replica intake runs the same steps without the challenge. Fetches for accounts with no history row here take at most the no-row share of each cap they hold and the per-prefix share of it (2.7.4 item 8): of the outbound requests, the dials and the record-verification gate; the refreshes of the accounts with rows keep the rest of `F` and `D`, at least 1 of each cap of at least 1; the gate is shared with directory publishes, bounded by ADR 0014 R4 (R13). An offer for an account whose join the node does not hold is answered empty with no verification and no fetch (2.7.4 item 5). The quota pre-flight reserves what it admits, so concurrent grants cannot pass the account's limit (2.7.1 item 6); a delete adds at most the bound of rule (f) item 2 |
| Bypass paths | Every path that stores, serves or deletes a history object needs an active device's proof: the five kinds (2.7.3), replica intake (2.7.5), transfers (grants bound to the connection and the authorised ids, 2.7.6), deletes passed on by reconciliation (rule (f) item 4); bridges carry no history object (rule (h) item 3); no kind forwards a request (2.7.6 item 3); an offered list never authorises (2.7.4 item 5); every lookup is inside one account, so one account cannot block another's ids (2.7.1 item 1); the holder of the device check comes only from a verified join, never from carried keys (ADR 0032 section 4.3) |
| Revocation and expiry timing | The revoking list acts from its commit at a holder of the key, at the revocation push at every holder of the account's history rows, and at most one challenge lifetime later elsewhere; a holder the push missed refuses at the latest one audit period later, for `H` (R7); a refresh that does not complete is `INTERNAL` and an old join never authorises past one lifetime (2.7.4 item 7); a challenge lives 30 s by default; a delete record lives `H`; a seal acts on receipt |
| Bootstrap and stale state | No list: fail closed, fetch, negative entry (2.7.4 item 4); a new device publishes first and is served once the key holders hold its list (item 5, R9); a node that just joined fetches; a linked device takes its ratchet from its provisioning (R1), and a recovered device of an account with no root is confirmed by empty answers (rule (d) item 13); a revoked device's older list adds nothing |
| Replay | A single-use nonce bound to the handshake `PeerId`; `M` binds the node, the connection and the network; a stored write proof replays only as an idempotent replica; a delete deletes only what it names and ids are never reused; delete records for `H` (R10) |
| Canonical form | One fixed layout rebuilt by the node and compared, exact lengths, a closed kind list, strictly ascending ids, five object lengths, zero rules for a list; the SHA-256 of an object is computed over bytes whose length and header were checked first |
| Domains and prefixes | Two new strings, named here and registered with the code: `pigeon.history-request.v1` (25 bytes, device-key domain, in the closed list of ADR 0032 section 2.1) and `pigeon.history-delete.v1` (24 bytes, identity-key domain, ADR 0011 section 2.2). Neither is a prefix of the other (they differ at byte 15) or of `pigeon.history.v1`, `pigeon.history.object-key.v1` and `pigeon.history.locator.v1` (byte 14) |
| Signature mode | The hybrid device proof of ADR 0032 (both halves, one verifier, hedged ML-DSA-87 with the domain as context) and, on a delete, the identity dual signature of ADR 0012 section 10.6; a missing or malformed half refuses the request |
| Randomness | The challenge nonce of the existing challenge store, and one new draw: the choice of the `m` live holders of a `DeviceList` fetch (2.7.4 item 3). It is an index draw (`random_range`) from the aborting OS source of `pigeon-crypto` (ADR 0013 section 3.6, as row 2 of its inventory), with the purpose "history gate holder choice"; it must be unpredictable before the fetch and is not secret after it (the holders asked see it). Its inventory row in ADR 0013 section 3.3 is added with the code |
| Secrets in env, disk or logs | None at the node: everything it checks is public; no log line above `DEBUG` names an account, a device key, an object id, a locator or a nonce (test 56) |
| Timing | The work of each refusal step is fixed, but in `k` mode a node that is not a holder of the `DeviceList` key decides at once with a fresh join and after a fetch without one; the hold of 2.7.2 item 6 sends each `DENIED` of step 7 no earlier than `T_hold` after stage 1, so only a fetch slower than `T_hold`, a failed fetch, or a prober among the `m` drawn holders shows the bit (R15). Everything else is decided by public inputs |
| Custom construction | Yes: the request layout, the replica rule for stored proofs with the re-attestation, and the fetch rule with `m` and the lowest-version step. Standard parts: challenge and response (ADR 0021), hybrid signatures (ADR 0032, its two-stage verifier of section 4.3; ADR 0012), canonical rebuild (ADR 0011), the `DeviceList` join (ADR 0014). Two departures, each with its reason: an offered list is taken for its revocations only (2.7.4 item 5), and a replica refuses a proof whose key is no longer active (2.7.5 item 3) |

## 5. Consequences

- The locator label and the ratchet record are named here and added to ADR 0001 section 2.3.1 and the code together,
  with the frozen vector file of the locator.
- A root carries a causal context (at most `MAX_DEVICE_ENTRIES` entries of 50 bytes, with the `closed` byte; the largest
  root is 1 000 057 bytes) and a 10-byte dot per reference; nothing in it grows with removals. Each device keeps with
  its ratchet the heads of the roots it holds back and of the roots it verified, the ids of its own roots, the write
  record of rule (f) item 8 (d), the waiting members of a cut with their bytes (rule (d) items 1a, 3a and 14), and the conversation cuts of its own deletes and those it left out of a join (rule (c) item 9);
  nothing of the ceiling is stored. A root is asked by key on wire kind `0x05` and enters a join only with the quorum
  `q` (item 9) on a list fetched within 45 minutes (item 3a), joins pause while `S` holds more than 22 000 pairs, so `S`
  holds at most 44 000 (item 10), and a union item keeps at most `N4 = 1 024`, `N5 = 8 192` or `N6 = 4 096` entries (type 7: `N7 = 1 024`), constants of schema version 1 (item 6); the ceiling step `J = 2^32` and window `W = 3 600` s with the cap `2^64 − 2^32` (item 1a),
  the cut wait `2W` (item 14), the rule of item 10a, the abandoned-write delete (rule (f) item 8 (d)), the 2 root slots
  per writer key (section 2.7.1 item 2), the 1 to 478 keys of a root-heads read (section 2.7.12) and `T_hold` (section
  2.7.2 item 6) are values of this page (section 7). Account state has the seven items of rule (c) item 9; an eighth
  needs a row and a schema version.
- ADR 0019 section 7 closes O3 by this ADR and marks F4 written (both parts); the threat model row of section 2.1
  quotes ADR 0019 section 2.11 and section 2.7.8 of this ADR.
- The node side adds two signing domains, `pigeon.history-request.v1` and `pigeon.history-delete.v1`, a challenge
  purpose (history), two request kinds of `/pigeon/mailbox/1` and a node history store with its own file. The code
  registers the domains (ADR 0001 section 2.3.1; the identity-key table of ADR 0011 section 2.2) and the versioned
  constructions (ADR 0012 section 10.2) when it builds them.
- **Edits made with this decision:** ADR 0019 section 2.10 ("Who a node serves": the list source is decided here),
  ADR 0025 section 10 ("The first history request of a new device"), the threat model section 2.6 ("History after a
  revoke": the two open cases are decided by section 2.7.4, with the bounds R7, R8 and R9; "What a seal does": the
  purge of rule (h) item 4) and ADR 0032 section 4.3 (the two-stage form of the verifier, 2.7.3).
- **Edits that the build makes in milestone M2.10**, with the node history store (none is made here): ADR 0021
  section 2.4.1 (the purpose history in the purpose table), section 2.13.1 (history requests in class N) and section
  2.0 (the space limit per identity counts history as section 2.7.1 item 6 says); ADR 0022 sections 2.5 and 2.7
  (history rows in the purge and in the invariant of path 4); ADR 0032 section 1, section 6.1 (the history-request
  row: the caps of section 2.7.12), section 8 and section 9.1 (V1 answered); the inventory row of the holder draw in
  ADR 0013 section 3.3. The re-attestation that closes R12 is built in the same milestone, on the node and in the
  client audit. The register of section 3 of the threat model lists this construction.
- The linking provisioning gains the accepted root counter (ADR 0025 section 9.7), so first sight stays for recovery
  from the seed only (R1).

## 6. Alternatives rejected

| Alternative | Why not |
|---|---|
| Object ids derived from the content or the logical name | A rewrite with other content would reuse key and nonces (ADR 0019 section 6) |
| A per-counter locator, `locator_c` | A recovering device does not know `c`; it would scan; the node still links the sequence |
| A network id in the locator | The `DeviceList` already links the account across networks; one more byte string adds no protection |
| Winner by object id | Two seals of one payload have two ids and would be siblings; the id is computed over the whole plaintext, so it cannot be inside it |
| Tombstones pruned below a floor | A pruned removal and an add the other side never saw look alike: the join either loses the add or brings the removed entry back. The causal context needs no prune |
| Retiring a change when a read root contains it (a pending set) | An author reads its own root back and retires the change; a withheld sibling then wins and the change is lost for good (no finite rule fixes a partition). The join of rule (d) item 6 keeps every change in every later state |
| A coordinator or a lock at the node | A dishonest node ignores it |
| Compress, then pad | The bucket would follow the content (rule (c) item 8) |

## 7. Open points

- **The values of this page** (`m = 3`, 16 parts, 22 000 pairs, `MAX_DEVICE_ENTRIES` context entries, the items of
  rule (c) item 9, the counter step `J = 2^32` of rule (d) item 1a, the root quorum `q = min(2, ceil(s / 2))` of item
  9, the union caps `N4 = 1 024` and `N5 = 8 192` of item 6, the caps `N6 = 4 096` and `N7 = 1 024` of rule (c) item 9 and its limit of a conversation cut (the clock plus `W`), the rule of item 10a (two audit passes at least `H` apart,
  answers from `s − q + 1` holders), the ceiling of item 1a (`J × min(floor(now / W) + 2, 2^32 − 1)`, `W = 3 600` s, the largest clock skew any
  rule accepts, ADR 0021 section 2.6.2 and ADR 0030 section 2.1; `+ 2` keeps one window for skew; the cap `2^64 − 2^32`
  leaves `2^32 − 1` own writes), the honest delay after a root at the ceiling and the cut wait of item 14 (`2W` =
  7 200 s), the heads per key per holder (at most 2, the root slots) and fetched per asked key per locator (at most
  `floor(2s / q)`: 8 at `s` = 8, 20 at `s` = 20, 4 at `s` <= 2), the list freshness of 45 minutes for admission (item
  3a, the longest re-check interval of ADR 0027 O1), the pause above 22 000 pairs with `S` at most 44 000 (item 10),
  the abandoned-write delete of rule (f) item 8 (d) (two complete passes at least `H` apart after the abandonment),
  and for the node side the 2 root slots per (account, locator, device key) of section 2.7.1 item 2, the 1 to 478 keys
  of a root-heads read (the largest n with `137 n + 24 <= 65 536`), `T_hold` of section 2.7.2 item 6, the caps of section 2.7.12, `m` reused by the fetch of section 2.7.4 item 3, the fair shares of
  section 2.7.4 item 8 (for a cap `c`, `min(max(1, floor(c / 2)), c − 1)` and `min(max(1, floor(c / 8)), no-row
  share)`, on `F`, `D` and the record-verification gate) and the retention `H` of delete records) are decided by
  this ADR (Accepted on 2026-12-10); no code fixes one differently. The overhead per stored row of section 2.7.1
  item 6 is measured when the node history store is built (milestone M2.10), before its limit check merges.
- **The grouping of message entries into a segment** (which entries share an object and when it closes) is a rule of
  the writer, fixed before the writer is built. It never changes a rule here: each object is padded on its own. The
  identity of an entry is not open: its key is the conversation, the direction, the sender time and the text, so every
  device names one message alike (layout in the design text; not built yet). The entries of a deleted conversation go
  by the cuts of rule (c) item 9.

## 8. Sources

- `crates/crypto/src/history` (the built object format and the locator's HKDF); [ADR 0019](0019-encrypted-history-format.md)
  sections 2.3, 2.4, 2.7, 2.10, 2.11 and 7.
- ADR 0001 sections 2.3.1 and 2.4.1, ADR 0002 section 2.12, ADR 0004 section 13.2, ADR 0009 section 2.7, ADR 0011,
  ADR 0012 sections 10.1 and 10.6, ADR 0013, ADR 0014 sections 2.4 and R4, [ADR 0018 rule
  3.2](0018-client-peer-id.md), [ADR 0021](0021-mailbox-write-permission.md) sections 2.0, 2.4.1, 2.5.2, 2.6.2, 2.8.1 and
  2.14, ADR 0022, ADR 0025 section 10 and Appendix A, ADR 0027 O1, [ADR 0028 section
  2.2](0028-where-rules-and-ports-live.md#22-the-placement-rule), ADR 0030 section 2.1, ADR 0032, ADR 0033, ADR 0034.
- The design text of the unbuilt parts, history synchronisation (not published yet).
- NIST FIPS 204 (ML-DSA, the signature context of the device proof).
- The optimized OR-Set of Bieniusa et al., 2012, and the dot-store form of P. S. Almeida, A. Shoker and C. Baquero,
  "Delta state replicated data types", 2018 (the state-based CRDT of rule (d)).
- [Threat model](../security/threat-model.md) sections 2.1, 2.6 and 2.12 (section 2.6, "History after a revoke").
