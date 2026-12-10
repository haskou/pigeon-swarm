<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0035 — History synchronisation, object level: locators, references, the payload schema, the root counter, rewrite and loss

- Status: **Proposed.** Custom construction: **yes, three**. (1) The locator derivation of rule (a): a new HKDF label
  under `HistoryKey_k`. (2) The root counter, its per-device ratchet and the join of two roots (a standard add-wins
  set with a causal context), rule (d). (3) The payload schema with its split of a large payload over several objects, rule (c). Each gets a security
  review before its code merges. Nothing of this ADR is built. The rules (e), (f) and (h), which cover the node side,
  are written after this part (section 2.7).
- Spec: the object-level half of follow-up F4 of [ADR 0019](0019-encrypted-history-format.md#7-open-points-and-follow-ups).
  Its byte layouts and values are in the design text of the unbuilt parts (history synchronisation; not published yet)
  and move into this ADR when it is Accepted.
- Related: ADR 0019 (the object format; sections 2.3 rule 3, 2.4, 2.7, 2.10 and 2.11), ADR 0001 section 2.3.1 (the
  registry), ADR 0002 section 2.12 (record tags), ADR 0012 section 10.1 (AG1 to AG9), ADR 0013 (randomness
  inventory), ADR 0032 (the per-device ML-DSA-87 key), ADR 0033 (placement and loss), threat model sections 2.1, 2.6 and
  2.12.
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
| (e), (f), (h) | The node side: authorization, deletion, protocol placement | written after this part, 2.7 |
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
    **unconfirmed**. It asks every holder of the locator's computed holder set (ADR 0033: `k` = 8 by default, up to 20 in full
    mode, fewer only in a network with fewer members) and is confirmed after `m = min(3, size of that set)` verified
    answers; a silent or unreachable holder never lowers `m`. An answer counts only over a connection authenticated end
    to end to its holder's `PeerId`; answers one relay or gateway carried for several holders count as one. On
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

### 2.7 Rules (e), (f) and (h)

The node side: who may read, write and delete a history object and its proofs (ADR 0019 section 2.10), where a node gets
the `DeviceList`, the wire messages and protocols, deletion, the seal paths, and the two open cases of threat model
section 2.6. This part assumes only what ADR 0019 section 2.10 says today.

## 3. Tests this design requires

Each is a numbered case. Owners: **crypto** (the locator and the counter compare), **sdk codec and writer**, **sdk
restore**, **padding** (the padded form of ADR 0019 section 2.11), **node side** (rules (e), (f), (h)).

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
| 20 | First sight: one holder serves an older genuine root; every holder of the computed set asked; silent holders; answers through one relay | Every answer joined, `accepted` the highest counter, after `m = min(3, set size)` answers; silent holders never lower `m`; relayed answers count as one; unconfirmed: no root, no delete | sdk restore |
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
| Bypass paths | A reader reaches an object only through a reference or the locator; the codec has no generic encoder. Each answer to a locator read must come over a connection authenticated end to end to its holder; a relay that answers for several holders counts as one (rule (d) item 13), and the node-side part must provide that path |
| Revocation and expiry | A revoked device reads and writes as any seed holder (ADR 0019 section 2.10, the 2.6 residual); the node side gates it |
| Stale-state recovery | Rule (d) items 4, 8, 9, 11 and 13 |

### 4.2 Residuals

**R1. The first root of a device is trusted on first sight (ADR 0019 O3).** *Attacker:* the holders of a locator that
serve an older genuine root to a device with no ratchet. *Bound today:* every holder of the computed holder set is
asked, `m = min(3, size of that set)` verified answers over connections authenticated to their holders are needed (a
silent holder never lowers `m`), and every answer is joined; an old root alone is taken only if all of them serve it,
at most `a^m` for a share `a` of the holders (12.5 % at `a = 1/2`, `m = 3`). Answers through one gateway count as one:
the gateway can serve an older root it saw, its own withholding power, and the device stays unconfirmed (it writes
and deletes nothing) until answers from distinct holders arrive. No forgery, because every root is sealed. *Closes it:* inherent for a device that has no
earlier state; the share `a` is bounded only by the identity limits of ADR 0033 (T3).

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

## 5. Consequences

- The locator label and the ratchet record are named here and added to ADR 0001 section 2.3.1 and the code together,
  with the frozen vector file of the locator.
- A root carries a causal context (at most 1 024 entries of 49 bytes) and a 10-byte dot per reference; nothing in it
  grows with removals. Account state has the five items of rule (c) item 9; a sixth needs a row and a schema version.
- ADR 0019 section 7 closes O3 by this ADR and marks F4 "part A written"; the threat model rows of sections 2.1 and 2.6
  quote ADR 0019 section 2.11.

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

- **The values of this page** (`m = 3`, 16 parts, 22 000 pairs, 1 024 context entries, the items of rule (c) item 9)
  are proposed here and are decided when this ADR is Accepted; no code fixes one before.
- **The grouping of message entries into a segment** (which entries share an object, when it closes, how one entry is
  identified across devices and how an entry is deleted) is a rule of the writer, fixed before the writer is built. It never changes a rule here: each object is padded on its own.
