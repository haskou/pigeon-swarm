<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0035 — History synchronisation, object level: locators, references, the payload schema, the root counter, rewrite and loss

- Status: **Proposed.** Custom construction: **yes, four**. (1) The locator derivation of rule (a): a new HKDF label
  under `HistoryKey_k`. (2) The root counter, its per-device ratchet and the join of two roots (a standard add-wins
  set with a causal context), rule (d). (3) The payload schema with its split of a large payload over several objects,
  rule (c). (4) The node-side authorisation of rules (e), (f) and (h): the history request and its proof, the replica
  rule for stored proofs, the `DeviceList` fetch rule and the delete (section 2.7). Each gets a security review before
  its code merges. Nothing of this ADR is built.
- Spec: follow-up F4 of [ADR 0019](0019-encrypted-history-format.md#7-open-points-and-follow-ups), both halves: the
  object level (rules (a) to (d), (g) and (i)) and the node side (rules (e), (f) and (h)).
  Its byte layouts and values are in the design text of the unbuilt parts (history synchronisation; not published yet)
  and move into this ADR when it is Accepted.
- Related: ADR 0019 (the object format; sections 2.3 rule 3, 2.4, 2.7, 2.10 and 2.11), ADR 0001 section 2.3.1 (the
  registry), ADR 0002 section 2.12 (record tags), ADR 0012 sections 10.1 (AG1 to AG9) and 10.6 (dual signatures),
  ADR 0013 (randomness inventory), ADR 0032 (the per-device ML-DSA-87 key), ADR 0033 (placement and loss), and for the
  node side ADR 0009 section 2.7 (the control-plane cap), ADR 0011 (the `DeviceList` and its join), ADR 0014 section
  2.4 (the node's join), ADR 0021 sections 2.0, 2.4.1, 2.5.2 and 2.8.1 (limits, challenges, replica treatment, the
  repair horizon), ADR 0022 (the seal) and ADR 0025 section 10 (linking and revoking); threat model sections 2.1, 2.6
  and 2.12.
- Date: 2026-12-10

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
   dropped or replaced because its object is missing.
4. **Order of writing: children first, the root last.** A writer stores the parts, then the head, then the segments and
   the account state, and the root only after the node accepted each of them. A reference in a stored root therefore
   names an object that was stored. A failed child sends no root.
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
   | 4 | The governance vote record: network, height, round and message id of each approval | union | Which operations the account approved and at which round; the log shows approvals to members anyway | Add an entry. It has the effect of the same approval signed with the identity key, which a seed holder can sign anyway (governance vote rules) |
   | 5 | The correspondents whose message request the account accepted | union | The set of accepted correspondents: part of the social graph, never a message or a key | Add its own account: the request screen is skipped for it on every device. **Bound:** its messages pass every other check of a message from a contact, and the accepted list shows it |
   | | The message entries of the history segments (kind 3) | pairs by rule (d) | Every message, as ADR 0019 section 2.10 says | Write an entry that shows as received from any correspondent. **Bound:** an entry read from the swarm is the account's own record, shown as restored history and never as a message verified from the correspondent (it holds no signature of the contact) |
   | | The root itself: its pairs and causal context, its counter | join by rule (d) | How many segments exist and which device keys wrote | Remove references from every device's state (a context that covers dots it lists no pair for) and stop writes (a counter near `2^64`, R4). **Bound:** a join changes the swarm index, never the local history of a device; nothing is deleted at a node except by rule (f); a device that holds the plaintext lists it again (rule (i)) |

   Every write needs a key that a node serves as active in the `DeviceList`, so it has the visible cost of the residual
   "Reading history with the seed after a revoke" in the threat model (section 2.6).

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

### 2.4 Rule (d): root rollback and merge

The account's state is a standard state-based CRDT: an add-wins observed-remove set of references with a causal context
and no tombstones (the optimized OR-Set of Bieniusa et al., 2012, in the dot-store form of Almeida, Shoker and Baquero,
"Delta state replicated data types", 2018), with last-writer-wins registers and grow-only sets for the account-state
items. Each root carries one such state; each device keeps one and only ever joins into it.

Body of a `Root`: `counter` (u64) ‖ `retired` (u64) ‖ `u16` count ‖ that many **context entries** (`key` 33 ‖ `added_at`
u64 ‖ `max` u64), strictly ascending by `key`, at most 1 024 ‖ flag (`0` or `1`) ‖ the `AccountState` reference if the
flag is `1` ‖ `u16` count ‖ that many **pairs** (reference 34 ‖ `entry` u16 ‖ `seq` u64), strictly ascending by (object id,
`entry`, `seq`), at most 22 000. The largest root is 1 018 233 bytes and fits the 1 MiB bucket [D].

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
  a pair and keeps it until it is retired (item 7); only keys the list holds have entries, so at most 1 024.

1. **The counter** is an unsigned 64-bit integer compared as a number, inside the plaintext. It never wraps: a writer at
   `2^64 − 1` refuses to write (`RootCounterExhausted`), because a wrap would make an old root look new.
2. **The ratchet and the stored state.** Each device keeps `accepted` (the highest counter of a root it verified in
   full), `allocated` (the highest counter it issued) and its **stored state** `S`, in records of the SQLCipher store
   under the record tag and the record-set sum of ADR 0002 section 2.12; a bad tag, or a partial restore of the file, is
   refused at the open. The counters only go up, and `S` only ever becomes `join(S, X)` for a verified root's state or
   its own change `X`: never the state of a root alone. A writer takes `max(allocated, highest counter it read) + 1` and
   stores that counter and the new `S` in one commit before it sends the root; a failed commit sends nothing, and a
   crash after it leaves a gap, never a reused counter or a lost change.
3. **Order of a read.** The checks of ADR 0019 section 2.7 and of rule (b); then the payload kind (`Root`), the version,
   that the header's `key_version` is the `k` of the locator it was found at, and the field relations: every `max` is 1
   to `counter`, every `entry` names an entry, every `seq` is 1 to the `max` of its entry, and every item stamp of the
   state it references is at most `counter`. A failure refuses the root. Then each context entry is checked against the
   reader's joined `DeviceList`: an entry the list holds (same key and `added_at`) is kept, an entry of a retired key is
   dropped (its dots are covered), and any other entry, or a `retired` above the list's floor, holds the root back until
   the reader holds a list that decides it (it fetches the list). No state changes before the root verified in full.
4. **Comparison.** Every verified root is joined into `S` whatever its counter (after item 7 when the list changed).
   Above `accepted`, `accepted` rises. Equal with the same payload bytes: the same root, whatever its object id (rule
   (i)). Below: `RootRolledBack` is reported, `accepted` stays; joining an older root of the lineage changes nothing (no
   rollback power), and a late sibling branch keeps its unique changes.
5. **Two roots with one counter** are both joined; neither wins. The one named as current has the smaller payload bytes
   at the first differing byte; valid roots of one counter are never prefixes of each other (each count precedes its list).
6. **The join.** The pairs are those listed by both, plus each pair of one side whose dot the other side's context does
   not cover; the context takes per key the larger `max` (both sides carry the reader's `added_at`, item 3) and the
   larger `retired`; a last-stamp item keeps the greater stamp and, at an equal stamp, the smaller value bytes; a union
   item keeps the union of the entries less its pruning rule (the governance rule for type 4, below the last final
   height; none for type 5), a function of the entries that never brings a pruned entry back. For a reader that holds one list the join is
   **commutative, associative and idempotent**, so every order of joins gives one state: the retired keys only add one
   fixed set of covered dots to every context. Revocation by a floor is monotone (a joined list never holds a retired
   key again; listing it anew gives a new `added_at`, a new key, ADR 0011 point 7.8), so as the devices' lists join,
   their joins converge. A device **removes** a reference by dropping its pair and keeping its context; it **adds** one
   as a pair with its own new dot; a rewrite does both in one write (rule (g)). A pair leaves a join only when the other
   side saw its add and removed it, or when its key is retired after the device re-added what it held (item 7).
7. **Retirement**, the only rule that forgets, acts on retired keys only. A confirmed device that comes to hold a
   `DeviceList` that retires a key whose dots `S` lists first adds those references again under its own dot (the same
   object id; nothing is sealed again), in one commit with a new counter (item 2), before it joins any root under that
   list; then it drops the entries of those keys, sets `retired` to the list's floor and writes (item 8). An unconfirmed
   device takes the list and counts roots under it as answers (item 13), but joins them only once confirmed, re-adding
   under a dot above its raised `allocated`. A listed device keeps its entry across a compaction.
8. **When a device writes.** When it has a change, or when no root it read holds `S` (`join(S, R)` is not the state of
   `R`); it writes `S` joined with every root it read and its change. Nothing `S` holds is retired by reading (item 7),
   so a change is in every later `S` whatever roots, counters and order nodes served. A write that adds no pair takes no
   dot, so two devices that join the same roots write equal states and stop.
9. **What a node can hide.** By serving one of two roots, an old root, or none, it delays the join and shows a stale
   state, and only while every holder a device reads hides the same root; it cannot forge, merge, remove, lower a
   counter or roll `S` back. A change is lost only if its author's store is gone and every holder dropped every root
   that carries it before a device read one (how long a holder keeps a root is the node side, section 2.7; R3, R5).
10. **Caps.** At 22 000 pairs a writer first merges segments (rule (g)); if the state still does not fit, or a union
    item is over its validated cap, it fails with `RootFull` and sends nothing. A pair or an entry is never dropped to
    make room, and the same state gives the same error on every device.
11. **A store that went back.** A root whose entry for the device's own key has a `max` above `allocated`, or that lists
    a pair with the device's own dot at `allocated` that `S` does not hold, shows a whole restore of the profile file or
    a seed holder writing under its key: the device becomes unconfirmed (item 13) before it writes (residual R2).
12. **Several locators.** Roots found under every key version are joined into the one `S` of the account; the counters
    are per account, not per key version.
13. **First sight.** A device with no `accepted` value (recovered from the seed, or whose store reports a restore) is
    **unconfirmed**. A linked device is not: it takes `accepted` from its provisioning, which the linking device
    authenticates and sends only while it is confirmed itself (ADR 0025 section 9.7, "The accepted root counter"). It
    asks every holder of the locator's computed holder set (ADR 0033: `k` = 8 by default, up to 20 in full mode, fewer
    only in a network with fewer members) and is confirmed after `m = min(3, size of that set)` verified answers; a
    silent or unreachable holder never lowers `m`. An authenticated answer that the holder keeps no root at the locator
    (an empty list answer, section 2.7.2 item 7) counts as an answer at counter 0, so the device of an account that
    never wrote a root is confirmed too; a holder that hides a root this way withholds, the `a^m` of R1. An answer
    counts only over a connection authenticated end to end to its holder's `PeerId`; answers one relay or gateway
    carried for several holders count as one. On
    confirmation it takes the highest counter as `accepted`, raises `allocated` to at least `accepted` (so every own
    `max` it saw is below its next dot), re-adds by item 7 and joins every answer. Until then it writes no root, deletes
    nothing and acts on no item. An older genuine root alone is taken only if every answer is old (`a^m`, residual R1);
    behind one gateway the device stays unconfirmed; a stale view is never forged.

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
3. A lost root is republished by a device that holds the newest one: the same sealed bytes, or a re-seal of the same
   payload under a new id, at the same counter. Neither is a sibling (rule (d) item 4).
4. A device that holds no plaintext of an object keeps the reference, shows the gap, and never invents the content.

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
   write would let one writer drop another's sibling (rule (d) items 5 and 9). A device lists the ids at a locator and
   reads them by id (2.7.2 item 7). So the time a holder keeps a root (rule (d) item 9, R3) is: until a device that
   joined it deletes it by rule (f) item 8.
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

1. **Four kinds, one domain.** A history request has one signing domain and a kind byte right after it (ADR 0011
   section 2.2, the rules of a kind byte): `0x01` list, `0x02` read, `0x03` write, `0x04` delete. Any other value is
   refused before anything after it is decoded, and a kind is never reused.
2. **The challenge.** A device first asks the node for a challenge with a new purpose, **history**, whose subject is
   the account id (the purpose table of ADR 0021 section 2.4.1). It is an entry of the one challenge store of that
   section, under its caps (lifetime 30 s by default, at most 300 s; 65 536 open by default, at most 262 144; 16 per
   requesting peer), bound to the handshake-authenticated `PeerId`, and redeemed by a history request only; a history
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
   ```

   `scope` is `0x00` (every object of the account, with `storage_key` all zero) or `0x01` (the objects under one
   storage key); `after` lists the ids strictly above it, all zero for the first page. `object_len` is one of the five
   object lengths; `object_hash` is SHA-256 of the whole object (header, chunks and tags). The node PeerIds and the
   client PeerIds are the canonical 38-byte form of an Ed25519 key (ADR 0034); any other form is refused.

   So the proof binds the domain, the network id, both `PeerId`s, the challenge, the kind, the account, the device,
   the sorted object ids and, for a write, the length and hash of each object. A proof made for one node, one
   connection, one network, one kind, one account or one list of objects verifies for nothing else. The list is
   signed as it is, not as a hash of it: a request is at most 64 KiB (2.7.12), so the list costs no more than a hash
   would, and it keeps one construction (the confirm of ADR 0021 section 2.8.1 signs its digests the same way).
4. **The device proof.** Every request, of each of the four kinds, carries the device proof of ADR 0032 section 4.1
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
   otherwise. That shows one bit per probe and node per lifetime (residual R15). Other answers: `INVALID` for a malformed request, before any
   lookup; `INTERNAL` for a refusal the requester may retry (a byte budget, a fetch limit or share of 2.7.4 item 8, a refresh that did not complete, item 7); `QUOTA_EXCEEDED`
   for a write over the account limit or the quota. The codes are those of `/pigeon/mailbox/1`.
7. **The answer of an authorised request.** A list: a page of at most 949 items (storage key, object id, object
   length and one flag, "the stored proof's key is not active here", 2.7.5 item 3), ascending by object id, and
   whether more follow. A read: one state per id, held or not held, and a transfer grant for the held ones (2.7.6). A
   write: one state per entry: *send* (a grant is opened), *held* (the same id with the same bytes is held; nothing to
   send), *deleted here* (a delete record holds the id; nothing is stored and it is answered as applied, rule (f)) or
   *conflict* (the id is held for this account with other bytes; nothing is stored). A delete: one state per id,
   deleted or not held.
8. **Class N.** A history request names its account, so it is a class N request of ADR 0021 section 2.13.1 and never
   shares a connection with the device's own-mailbox requests.

#### 2.7.3 Order of checks

Cheap before expensive; a fetch only after two valid signatures; the same order whether or not the node holds the list.

| Step | Check | Work before the refusal | Refusal |
|---|---|---|---|
| 1 | The size cap of the message, read from its first byte (the field tag of `HistoryRequest` or of `OfferDeviceList`, one cap of 65 536 bytes for each), and the reservation of the mailbox read budget for that cap (ADR 0021 section 2.0) | one byte | stream dropped, or `INTERNAL` over the budget |
| 2 | Canonical decode: the kind in the closed list and the message length within the cap of that kind (2.7.12); exact lengths (nonce 32, account 32, a canonical device key of 33, PQ key 2 592, signatures 64 and 4 627; the identity pair present on a delete only); the body (its count from 1 to the cap and its length exact, ids strictly ascending, each `object_len` one of the five, the zero rules of a list) | the decode | `INVALID` |
| 3 | The request rate: the one per-connection bucket of `/pigeon/mailbox/1` (10 per second, burst 20, kept per source prefix on reconnect) and its stream cap of 4 | the decode | dropped unanswered (ADR 0021 section 2.0) |
| 4 | The seal: the account is sealed in this network (rule (h)) | one lookup | `DENIED` |
| 5 | The challenge: an open entry of purpose history whose subject is the account id, issued to the handshake `PeerId`, with this nonce and not expired; it is removed | one lookup | `DENIED`, **no signature checked** |
| 6 | The device proof over the rebuilt `M`: stage 1 of the two-stage form of ADR 0032 section 4.3 over the carried keys: `XEdDSA`, then ML-DSA-87 only if the `XEdDSA` signature passed, and the hash of the carried PQ key | one hash of 2 621 bytes, one or two signature checks | `DENIED` |
| 7 | The `DeviceList`: the node's join (2.7.4), refreshed or fetched only now; then stage 2 of ADR 0032 section 4.3 with the holder of `device_id` that the join yields (the active entry of a verified list, never one built from carried bytes): the carried device key is that holder's key and the hash of stage 1 is its `device_pq_key_hash` | map lookups; a fetch of at most `m` requests | `DENIED`; `INTERNAL` over a fetch limit or when a needed refresh did not complete (2.7.4 item 7) |
| 8 | A delete only: the identity `XEdDSA` signature, then the ML-DSA-87 one only if it passed, under the held `IdentityDoc` | one or two signature checks | `DENIED` |
| 9 | The operation: object lookups inside the account; for a write the state of each entry and the quota pre-flight, which reserves the bytes to send and the proof bytes (2.7.1 item 6) | lookups | `QUOTA_EXCEEDED` for a write |

- **No challenge, no signature.** Step 5 comes before every signature, so a request with no matching open challenge
  costs a decode and two lookups. A challenge is issued only by the node and under the caps of ADR 0021 section 2.0.
- **No fetch before two signatures.** Step 7 is the only step that may fetch, and it comes after a redeemed challenge
  and two valid signatures, so every fetch costs the requester one challenge and two signatures of its own. A forger
  that cannot produce an `XEdDSA` signature costs one hash and one `XEdDSA` check (about 18 µs) and never the
  ML-DSA-87 check (about 31 µs). Someone with keys of its own costs both checks and, at a node that must fetch, one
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
   under the same limits): stage 2 with the holder its join yields, the device key active and the PQ key hash equal; (7) the account's limit and the quota
   (`QUOTA_EXCEEDED`, nothing evicted); (8) the store, the proof once. It does not check the nonce or the two `PeerId`s
   beyond their form: they bound the request at the node that took it.
3. **A proof by a device revoked after the write.** A replica cannot tell a proof signed before the revoke from one
   signed after it by the revoked device, which keeps its keys: the proof carries no time a node could trust. So a
   replica refuses, at its step (6), an object whose stored proof's key its join does not hold active, whenever it was
   signed. A node that already holds the object keeps and serves it: a revoke deletes nothing (threat model section
   2.6). To keep such objects repairable, the account's devices **re-attest** them: a write by an active device that
   names a held object with the same storage key, length and hash replaces its stored proof when the node's join does
   not hold the old proof's key active, and only then, so an object has one stored proof. A list answer flags the
   objects whose proof's key is not active at that node, and the client audit of ADR 0033 rule (g) lists each holder
   and re-attests the flagged ones. A device re-attests only an object it read and verified itself (ADR 0019 section
   2.7 and rule (b) item 2) and signs the hash of the bytes it verified, never a hash a node told it: a proof over a
   hash that a node chose would let that node pass other bytes under the id to replicas. Until then such an object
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
   write grant also holds the quota reservation of its pre-flight until it ends (2.7.1 item 6).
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
   item 13).

#### 2.7.7 Protocol placement

History requests and their answers are **new kinds of `/pigeon/mailbox/1`**, on the control plane; the object bytes go
on the **data plane** of ADR 0009. Reasons:

- **Sizes.** Every history request and answer is at most 64 KiB (the largest request is a delete of 1 666 ids or a
  write of 580 entries, 2.7.12), within the control-plane cap of ADR 0009 section 2.7, with no new exception to it.
- **One bucket, no restated rule.** The request bucket and the stream cap of ADR 0021 section 2.0 are per connection
  and per protocol. As kinds of `/pigeon/mailbox/1`, history requests count in the mailbox bucket (10 per second, burst
  20, kept per source prefix) and under its stream cap of 4 without a new rule. The four kinds share one request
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
   in a newer root (rule (d) item 9). (c) The confirmed delete of item 9.
9. **The confirmed delete** (ADR 0025 section 10, "History after a revoke"; threat model section 2.6). Only after the
   user confirms it, the device, in each network of the account: first writes a root that drops every pair it holds
   (its context kept, rule (d) item 6), so no device repairs the deleted objects later (rule (i)); then sends delete
   requests for every object its stored state referenced, every split part and every id the list answers show at the
   locators of every key version, to every holder of each; in full mode, or in a network of at most `k` nodes, it also
   lists every member with the scope "every object of the account" and deletes all it lists. Each request carries the
   device proof and the identity dual signature. Nothing deletes without that confirmation. The local histories of
   the devices are not touched (rule (d) item 9: a join changes the swarm index, never the local history). In a large
   `k`-mode network an object that no root references and the device does not know stays (R10).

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
| `OfferDeviceList` | a `DeviceList` record at the record cap of ADR 0011 (65 520) and the envelope of a directory publish (16) | **65 536** |
| Answer of a list | 2 + 69 c + 1 and 2 x 12, c at most 949 | **65 508** |
| Answer of a read, a write or a delete | one state byte per entry and 2 x 12 | at most **1 690** |
| Stored write proof | `len(F)` (176 + `len(network_id)` + the body) + 7 283 | at most **65 716** |

The device-proof increment of ADR 0032 section 6.1, `P + S + A` = 7 243 bytes, is inside the fixed part once per
request. The four kinds share the `HistoryRequest` message, whose cap at step 1 of 2.7.3 is 65 536 bytes; the cap
of each kind above is checked at step 2. A write of more than 580 objects is several requests; the caps 580, 1 666 and 949 are the largest counts
that keep each message within 64 KiB, derived and not chosen, and the limits file derives them by the same rule.

## 3. Tests this design requires

Each is a numbered case. Owners: **crypto** (the locator and the counter compare), **sdk codec and writer**, **sdk
restore**, **padding** (the padded form of ADR 0019 section 2.11), **node side** (rules (e), (f), (h)), **sdk linking**
(the provisioning field of ADR 0025). Rows 31 to 63 come from rules (e), (f) and (h) and that field; "work counter" is
the operation count of `pigeon_crypto::work_count` that ADR 0021 section 2.5.2 uses for equal work.

| # | Case | Expected | Owner |
|---|---|---|---|
| 1 | Locator vector; label has no `0x00`; context is one byte; two key versions give two locators | Known answer matches; shape holds | crypto |
| 2 | A rolled-back root: counter below `accepted` | `RootRolledBack` reported, `accepted` unchanged; its state joined, which changes nothing for an older root of the lineage | crypto, sdk restore |
| 3 | Equal counter, same payload bytes, two object ids | One root; nothing changes | crypto |
| 4 | Two roots, equal counter, different payloads, from two devices, seen in either order | Both joined; the smaller payload is the one named; each device writes the join once; the two joins have equal states and nobody writes again | crypto, sdk writer |
| 5 | Withheld sibling: A reads its own root back, a node then serves only B's smaller root of the same counter | A's change is in the state of the next root; none is lost | sdk writer |
| 6 | Counter at `2^64 − 1`; numeric compare of `255` and `256` | `RootCounterExhausted`; no wrap; numeric order | crypto |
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
| 20 | First sight: one holder serves an older genuine root; every holder of the computed set asked; silent holders; answers through one relay; an account that never wrote a root, every holder answering an authenticated empty list | Every answer joined, `accepted` the highest counter, after `m = min(3, set size)` answers; silent holders never lower `m`; relayed answers count as one; unconfirmed: no root, no delete; the empty answers count at counter 0 and the device is confirmed at 0 | sdk restore |
| 21 | A root found at a locator of another key version than its header's `key_version` | Refused | sdk restore |
| 22 | The join laws, property test over random states: commutative, associative, idempotent; every order of joining N roots; last-stamp items (greater stamp, then smaller bytes); a union entry; a pruned entry in a stale root | One state for every order; the pruned entry is pruned again | sdk writer |
| 23 | A canary in an item and in a segment, published | No canary on a node's disk, in its logs or in the bytes sent; no kind byte outside the plaintext | sdk writer, node side |
| 24 | A partition of N counters: two devices add and remove references in N roots each without seeing the other, then see both | Every add of either side is kept unless the other side removed it; no removed reference returns | sdk writer |
| 25 | Remove against a concurrent re-add: A drops (X, d1), B adds X under d2 unseen by A; then a remove that saw d2. Device gone with an older branch: a sibling root met after `accepted` passed it, its author gone | X kept under d2 (add wins), then removed; the gone device's change is in the next root | sdk writer |
| 26 | Caps: 22 000 pairs (segments merged first, else `RootFull`), a union item over its cap | Never a silent drop, the same error on every device | sdk writer |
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
| 58 | Re-attestation by the client audit: a holder's list flags objects whose proof's key is revoked there | Each flagged object re-attested by a write that uploads nothing | sdk writer |
| 59 | A root deleted by a device: one it has not joined; one it joined whose state no own accepted root holds yet; one it joined and its newer root holds | Not deleted, not deleted, deleted | sdk writer |
| 60 | Linking: the provisioning carries the linking device's `accepted` c; the new device reads a root below c, then one at or above c; an unconfirmed device asked to link; a fresh account with no root (c = 0); a device recovered from the seed of an account with no root, its holders answering empty lists, then asked to link | `RootRolledBack`, its state joined and no first sight; the root joined and `accepted` raised; the unconfirmed device refuses with a typed error before anything is sent; the new device starts confirmed at 0; the recovered device is confirmed at 0 and links | sdk linking |
| 61 | A refresh that does not complete, at a holder of 2.7.4 item 3 whose join lists key K: one of the `m` holders times out; one answer fails to verify; one answer revokes K and another times out; a request at one lifetime after the last completed refresh while refreshes keep failing | `INTERNAL` each time, never served on the old join past one lifetime; the revocation of K joined at once | node side |
| 62 | The revocation push: a device revokes K; holders of the locators and of the referenced objects that missed the directory publish; a holder unreachable at the push and reached by the next audit pass; an audit pass after `H` | Each holder refuses K from the commit of the offer; the unreachable one at the audit pass; no offer after `H` | node side, sdk writer |
| 63 | The two stages of ADR 0032 section 4.3: the stage-1 value and the holder type made from bytes; stage 2 given a holder whose key or PQ key hash differs from the carried ones | Neither can be made outside its code (a compile-fail case, or a visibility fact stated as ADR 0019 F1 does); `DENIED` | crypto, node side |

## 4. Security

Each residual has the form of threat model section 2.12: the attacker, the bound today, what closes it (or "inherent").

### 4.1 Checklist

| Item | Finding |
|---|---|
| DoS cost before refusal | The length of an object is checked against the five bucket lengths and the reference's class before the body is read; the counter is inside the plaintext, so a stale root costs one download of at most 1 MiB and one AEAD per answer: at most 20 at first sight, one per read after. Caps: 22 000 pairs, 1 024 context entries, 16 parts; a join is linear in the sorted lists |
| Canonical form | Fixed widths, counts checked against the bytes left, strictly ordered lists, no trailing byte, zero padding (2.11), re-encoding equals the input |
| Domains and prefixes | One new string, `pigeon.history.locator.v1`, of the form `pigeon.history.<purpose>.v1`; it is not a prefix of `pigeon.history.v1` or `pigeon.history.object-key.v1`; named here, registered with the code |
| Signature mode | None: the payload is authenticated by the AEAD of ADR 0019. The node-side proofs are rules (e) and (f) |
| Randomness | None: no draw is added; first sight asks every reachable holder, so no choice needs one |
| Secrets in env, disk or logs | None: counters and ids are public and no log line names an id, a counter or an item; no constant-time compare is needed |
| Bypass paths | A reader reaches an object only through a reference or the locator; the codec has no generic encoder. Each answer to a locator read must come over a connection authenticated end to end to its holder; a relay that answers for several holders counts as one (rule (d) item 13); the node side provides that path (2.7.6 item 3) |
| Revocation and expiry | A revoked device reads and writes as any seed holder (ADR 0019 section 2.10, the 2.6 residual); the node side gates it |
| Stale-state recovery | Rule (d) items 4, 8, 9, 11 and 13 |

### 4.2 Residuals

**R1. A device recovered from the seed trusts its first root on first sight (ADR 0019 O3).** Only recovery from the
seed has no earlier state: a linked device takes its `accepted` from its provisioning, which the linking device
authenticates (ADR 0025 section 9.7, "The accepted root counter"), so it is never in this case; a profile reported as
restored is R2. *Attacker:* the holders of a locator that serve an older genuine root to a recovered device. *Bound
today:* every holder of the computed holder set is
asked, `m = min(3, size of that set)` verified answers over connections authenticated to their holders are needed (a
silent holder never lowers `m`), and every answer is joined; an old root alone is taken only if all of them serve it,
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
above every own `max`, so it then writes under fresh dots.
*Closes it:* the restore detection of milestone M3 (ADR 0002 section 2.10, R7), which makes the device unconfirmed at
the open.

**R3. A node withholds or serves a stale root.** *Attacker:* every holder a device reads (or the one gateway it reads
through). *Bound today:* it cannot forge, merge, remove, lower a counter or roll the stored state back (rule (d) item
4); a root it hides only delays the join (item 9). A change is lost only when its author's store is gone and every
holder dropped every root that carries it before a device read one; how long a holder keeps a root is the node side
(section 2.7). *Closes it:* inherent: a client cannot prove the freshness of what a storage node serves.

**R4. A seed holder writes a root with a very high counter.** *Attacker:* a holder of the seed that a node serves as an
active device (threat model section 2.6). *Bound today:* the visible cost of any write of such a holder (a
`DeviceList` that lists its key, seen on every device); no further root can be written and the devices stay at a stale
state; reading is unchanged. *Closes it:* inherent, as "Reading history with the seed after a revoke": only a new account.

**R5. What the join keeps of concurrent edits.** *Attacker:* none; honest devices and a withholding node. *Bound today:*
(1) two edits of one last-stamp item at once keep one: the greater stamp, or the smaller bytes at a tie. (2) Two
rewrites of one segment at once (A deletes an entry, B appends one) both add a new object and drop the old, so B's
version keeps the deleted entry: a deletion is undone only for a segment rewritten on two devices before either saw the
other; entry identity and entry deletion are part of the writer's grouping rule (section 7). (3) Retirement (rule (d)
item 7) acts only on keys a `DeviceList` floor revokes (a revoked key that a compaction dropped, once the list reached 1
024 entries); a listed device is never retired. A write of such a key that no device joined before it took a list that
retires the key is dropped, and a removal concurrent with a re-add is undone. References and union entries are otherwise
never lost to a sibling, a partition of any length or the order of joins. *Closes it:* inherent to concurrent edits
without a coordinator; (2) is narrowed by the grouping rule before the writer is built.

**R6. Sizes, counts and times of objects.** *Attacker:* a node. *Bound today:* the sentence of the claim row in threat
model section 2.1; the size of the root also shows roughly how many segments exist. *Closes it:* inherent.

**R7. The revocation window at a history node.** *Attacker:* a revoked device that kept its keys and the seed. *Bound
today:* a holder of the `DeviceList` key refuses it from the commit of the first revoking list it takes, by publish,
replication, reconciliation or a device's offer; any other history holder refuses it at most one challenge lifetime
(30 s by default, at most 300 s) after the holders it asks hold that list (2.7.4 item 7). Every holder of a locator or
of a referenced object, key holder or not, also refuses it at the revocation push of 2.7.4 item 6, and a holder the
push missed at the latest one client audit period (daily) later, for `H` after the revoke. Meanwhile it gets at that
node what an active device gets: it can read, and a seed holder can write roots there (rule (c) item 9), until the push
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

**R10. A deleted object comes back after the delete records expire.** *Attacker:* a holder that kept a copy and missed
the delete for longer than `H` (7 days), or a dishonest holder, which can keep and serve copies anyway. *Bound today:*
within `H` no honest node stores the id again on any path (rule (f) item 6); after it, the copy is an object that
every root dropped before it was deleted, sealed, never read by a device, counted against the account's limit and
readable only by an active device (a holder of the seed must list a key, at the visible cost of threat model section
2.6). *Closes it:* inherent: a node that held a ciphertext can keep it.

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
self-made keys is refused at once when the node holds a join of the account refreshed within the challenge lifetime,
and after a fetch otherwise (2.7.2 item 6). The node keeps the join only while it holds history rows of the account,
and a request refreshes it. So a probe shows one bit per node and per challenge lifetime (30 s by default): two probes
within one lifetime show whether the node holds the account's history (the second is fast only there), and probes one
lifetime apart show whether a device of the account used that node in the last lifetime. Each probe costs a
challenge, two signatures of its own and, when the bit is 0, a fetch under the fair share of R13; the answer is
`DENIED` either way. Full mode shows nothing: every node holds every list. *Closes it:* inherent to fetching on demand;
equal time would need a fetch for every request, which R13 bounds the other way.

### 4.3 Checklist of the node side (rules (e), (f) and (h))

| Item | Finding |
|---|---|
| DoS cost before refusal | Section 2.7.3: the size cap before the decode; the decode; the bucket; one seal lookup; one challenge lookup, and no signature without an open challenge; one hash and one `XEdDSA` check (about 18 µs) before an ML-DSA-87 check (about 31 µs); a fetch only after both signatures, one at a time per account, under `F`, `D` and the record-verification queue; the identity pair of a delete only after the list check. An offer costs the stale step (no signature unless a revocation is new). Replica intake runs the same steps without the challenge. Fetches for accounts with no history row here take at most the no-row share of each cap they hold and the per-prefix share of it (2.7.4 item 8): of the outbound requests, the dials and the record-verification gate; the refreshes of the accounts with rows keep the rest of `F` and `D`, at least 1 of each cap of at least 1; the gate is shared with directory publishes, bounded by ADR 0014 R4 (R13). An offer for an account whose join the node does not hold is answered empty with no verification and no fetch (2.7.4 item 5). The quota pre-flight reserves what it admits, so concurrent grants cannot pass the account's limit (2.7.1 item 6); a delete adds at most the bound of rule (f) item 2 |
| Bypass paths | Every path that stores, serves or deletes a history object needs an active device's proof: the four kinds (2.7.3), replica intake (2.7.5), transfers (grants bound to the connection and the authorised ids, 2.7.6), deletes passed on by reconciliation (rule (f) item 4); bridges carry no history object (rule (h) item 3); no kind forwards a request (2.7.6 item 3); an offered list never authorises (2.7.4 item 5); every lookup is inside one account, so one account cannot block another's ids (2.7.1 item 1); the holder of the device check comes only from a verified join, never from carried keys (ADR 0032 section 4.3) |
| Revocation and expiry timing | The revoking list acts from its commit at a holder of the key, at the revocation push at every holder of the account's history rows, and at most one challenge lifetime later elsewhere; a holder the push missed refuses at the latest one audit period later, for `H` (R7); a refresh that does not complete is `INTERNAL` and an old join never authorises past one lifetime (2.7.4 item 7); a challenge lives 30 s by default; a delete record lives `H`; a seal acts on receipt |
| Bootstrap and stale state | No list: fail closed, fetch, negative entry (2.7.4 item 4); a new device publishes first and is served once the key holders hold its list (item 5, R9); a node that just joined fetches; a linked device takes its ratchet from its provisioning (R1), and a recovered device of an account with no root is confirmed by empty answers (rule (d) item 13); a revoked device's older list adds nothing |
| Replay | A single-use nonce bound to the handshake `PeerId`; `M` binds the node, the connection and the network; a stored write proof replays only as an idempotent replica; a delete deletes only what it names and ids are never reused; delete records for `H` (R10) |
| Canonical form | One fixed layout rebuilt by the node and compared, exact lengths, a closed kind list, strictly ascending ids, five object lengths, zero rules for a list; the SHA-256 of an object is computed over bytes whose length and header were checked first |
| Domains and prefixes | Two new strings, named here and registered with the code: `pigeon.history-request.v1` (25 bytes, device-key domain, in the closed list of ADR 0032 section 2.1) and `pigeon.history-delete.v1` (24 bytes, identity-key domain, ADR 0011 section 2.2). Neither is a prefix of the other (they differ at byte 15) or of `pigeon.history.v1`, `pigeon.history.object-key.v1` and `pigeon.history.locator.v1` (byte 14) |
| Signature mode | The hybrid device proof of ADR 0032 (both halves, one verifier, hedged ML-DSA-87 with the domain as context) and, on a delete, the identity dual signature of ADR 0012 section 10.6; a missing or malformed half refuses the request |
| Randomness | The challenge nonce of the existing challenge store, and one new draw: the choice of the `m` live holders of a `DeviceList` fetch (2.7.4 item 3). It is an index draw (`random_range`) from the aborting OS source of `pigeon-crypto` (ADR 0013 section 3.6, as row 2 of its inventory), with the purpose "history gate holder choice"; it must be unpredictable before the fetch and is not secret after it (the holders asked see it). Its inventory row in ADR 0013 section 3.3 is added with the code |
| Secrets in env, disk or logs | None at the node: everything it checks is public; no log line above `DEBUG` names an account, a device key, an object id, a locator or a nonce (test 56) |
| Timing | The work of each refusal step is fixed, but in `k` mode a node that is not a holder of the `DeviceList` key answers at once with a fresh join and after a fetch without one: one bit per probe, node and lifetime (R15). Everything else is decided by public inputs |
| Custom construction | Yes: the request layout, the replica rule for stored proofs with the re-attestation, and the fetch rule with `m` and the lowest-version step. Standard parts: challenge and response (ADR 0021), hybrid signatures (ADR 0032, its two-stage verifier of section 4.3; ADR 0012), canonical rebuild (ADR 0011), the `DeviceList` join (ADR 0014). Two departures, each with its reason: an offered list is taken for its revocations only (2.7.4 item 5), and a replica refuses a proof whose key is no longer active (2.7.5 item 3) |

## 5. Consequences

- The locator label and the ratchet record are named here and added to ADR 0001 section 2.3.1 and the code together,
  with the frozen vector file of the locator.
- A root carries a causal context (at most 1 024 entries of 49 bytes) and a 10-byte dot per reference; nothing in it
  grows with removals. Account state has the five items of rule (c) item 9; a sixth needs a row and a schema version.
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
  client audit. The register of section 3 of the threat model takes this construction in milestone M2.0c.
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

- **The values of this page** (`m = 3`, 16 parts, 22 000 pairs, 1 024 context entries, the items of rule (c) item 9,
  and for the node side the caps of section 2.7.12, `m` reused by the fetch of section 2.7.4 item 3, the fair shares
  of section 2.7.4 item 8 (for a cap `c`, `min(max(1, floor(c / 2)), c − 1)` and `min(max(1, floor(c / 8)), no-row
  share)`, on `F`, `D` and the record-verification gate) and the retention `H` of
  delete records) are proposed here and are decided when this ADR is Accepted; no code fixes one before. The
  overhead per stored row of section 2.7.1 item 6 is measured when the node history store is built (milestone
  M2.10), before its limit check merges.
- **The grouping of message entries into a segment** (which entries share an object, when it closes, how one entry is
  identified across devices and how an entry is deleted) is a rule of the writer, fixed before the writer is built. It never changes a rule here: each object is padded on its own.
