<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0028 — Where rules and ports live: the record backend, the placement rule, the ports of `sdk` and the handles of `Profile`

- Status: **Accepted** (2026-11-25). A technical-director decision within spec §2.1 and §2.2, on the user decisions of
  2026-11-25 (section 2.7) and the picks and conditions of the security-lead of the same day, which are the rules of
  the text below. Custom construction: **yes, two**. (1) The verdict token of section 2.6 is a compile-time seal of the
  kind `ObservedTransition` already is (visibility only, no cryptographic step) and it carries the subject it was decided
  for; the security-lead reads every change that builds it. (2) The record protection of a backend that has no encryption and authentication of its own
  (section 2.1, rules 2 and 6): this ADR does not design it, and no such backend is an implementation until the
  security-lead has accepted a design for it, which is then read once.
- Date: 2026-11-25
- Spec: `docs/architecture/v1-design.md` §2.1 (`store`, `core`, `sdk`), §2.2, §2.2.1 and §2.2.2 (gate G4). Builds on
  ADR 0002 section 2.12 (the record tags and the record-set sum, PS-1553). Amended with this ADR: ADR 0004 (section 14,
  the text of sections 3 and 7, the copy of the spec in section 13), ADR 0005 (G4), and the lines of ADR 0017 and of
  `docs/architecture/how-it-works.md` that state the edge `core -> image` (section 3).
- Source: user decision 2026-11-25 on the card PS-1599 (store port now, no web work now, the rest as the security-lead
  picks); the options paper of the technical-director and the picks and conditions of the security-lead of the same
  day; the architecture audit of 2026-11-24, section 1 (layers); ADR 0002 section 2.12 for the record tags (the
  security-lead review SL-PS1599-R1 asked that they sit above the trait). The numbers of this page are measured; the
  command behind each one is in Appendix A.

## 1. Context

Spec §2.1 describes `store` as "trait; native=SQLCipher, web=encrypted IndexedDB" and `core` as "No direct I/O
(ports/traits)"; ADR 0005 gate G4 says "behind the `store` trait". The code has neither: `core` holds no trait [C1] and
`store` is one concrete `SQLCipher` crate. The audit of 2026-11-24 asked four questions about where rules and ports
live, and the user added one requirement on 2026-11-25: the storage backend must be swappable (SQL, Mongo or any other).
The facts the answers start from:

1. **The store is a record key-value table with typed modules on top.** One table `records(name, seq, tag, value)` and
   one head row; every row has a tag and the head holds the sum of the elements of the tags, so that an old page put
   back into the file is refused (ADR 0002 section 2.12, `database/rows.rs` and `database/record_set.rs`). 8 record
   operations (`get`, `put`, `put_if_absent`, `replace_if`, `names_with_prefix`, `delete`, `delete_if_present`,
   `delete_name_range`) and one write transaction with 3 control steps (begin, commit, rollback) [A1, A2]; the
   `SQLCipher` page-authentication check runs after the statement at 17 call sites [A3]; 17 typed modules sit on it
   and hold the layouts and rules of the records [A9]. `sdk` names `pigeon_store` in 118 files and `Database` in
   28, `cli` in none, and no caller outside `store` uses `Database::pragma` [A5]. 7 of the 21 variants of
   `StoreError` name SQLite or `SQLCipher` [A7]; `sdk` matches every variant in one exhaustive function
   (`messenger/receiver/refusal/store.rs`) and maps all seven to "retryable". The reserved-name check of the sessions
   namespace sits in the public writers of `Database` and `Transaction`, above the unchecked writer [A4].
2. **Rules sit in `store`.** Contact trust (177 code lines, with 159 more in `sdk`), the rotation rounds (141) and the
   received grants (345) [A10]. Contact trust and the rounds decide what a caller may do next; the received grants
   hold the version order of one record.
3. **The device-list rules are in `crypto`**: 1 202 code lines of observation, 1 860 of `device_list`, 3 751 of
   `identity_records` [B1]. `DeviceSet` is named by `node` (2 files), `sdk` (9) and `core` (3); `VerifiedDeviceList` by
   `sdk` (28) and `core` (4), not by `node`; the observation types by `crypto` (10 files), `sdk` (14), `store` (7) and
   `core` (1), never by `node` [B2, B5]. `core` names `identity_records` in 9 files and `node` in 36 [B4].
   `IntendedChange` is `pub(crate)` and is not in the public inventory of `crypto` [B3].
4. **The ports and their adapters are in `sdk`.** `port.rs` holds 8 traits (150 code lines); `core` holds none and
   calls no port [C1]. The adapters (`libp2p_node`, `transport`, `directory_node`) are 679 code lines [C3]. `sdk`
   names `pigeon_net` in 20 files, `libp2p::` in 5 and `PeerId` or `Multiaddr` in 5 [C2]. The ports take sdk-owned
   seals by value: `SendPermit`, `PreActivationPermit`, `ViaClient`; their constructors are `pub(super)` or a
   `cfg(test)` `for_test` [C4]. The closure of `node` is `crypto`, `net`, `platform`, `proto` [C6].
5. **`Profile` is one struct.** 15 fields, 219 methods in `impl Profile` blocks (55 `pub`), 65 files with such a block;
   the root key is read in 22 of them, the device key state in 18, the database in 49 [D1, D2, D3]. Privacy by
   descendant: every module under `profile` can read the private fields. Beyond `sdk`, `Profile::device()` is `pub`,
   `DeviceState::auth_key()` is `pub` and `DeviceAuthKey::sign(&[u8])` is `pub`; no non-test code outside `sdk` uses
   the path today [D5, D6].

## 2. Decision

### 2.1 The store port: the trait is the record key-value, the tags are above it

**Rule.** The port of the store is the record key-value, as a trait `RecordBackend` in `crates/store`. `SQLCipher` is the
only implementation now. `Database` becomes a handle over a boxed backend. The record tags and the record-set sum of
ADR 0002 section 2.12 are in `Database`, above the trait, so that every backend inherits them and none designs them: the
backend stores rows `(name, seq, tag, value)` and one head row, never computes or checks a tag and never holds the record
keys. The typed modules, their record layouts and every rule in them are not ports and are written once, not once per
backend.

The operations of the trait. The handles keep the operations of today (`Database` six, `Transaction` six, 8 record
operations and 3 control steps [A1, A2]); each of them is composed of these 12, inside one backend write transaction:

| # | Operation | Contract |
|---|---|---|
| 1 | `read_row(name)` | The row `(seq, tag, value)` or none, the value in a zeroizing buffer. Authenticated by the container (rule 2, layer 1). The backend does not check the tag. |
| 2 | `rows_in_range(first, end)` | The rows with `first <= name < end`, in byte order, values included; as a range on the key, never a scan of the table. `Database` checks every tag before it removes a range. |
| 3 | `names_with_prefix(prefix)` | The names that start with `prefix`, in byte order. Names only. |
| 4 | `scan_set()` | From one snapshot, the head and the `(name, tag)` of every row in byte order of the name, never a value. The open check of ADR 0002 section 2.12 rule 3 uses it. A commit of another handle cannot split the snapshot. |
| 5 | `read_head()` | The head `(writes, sum)`. |
| 6 | `write_row(name, row)` | Stores or replaces the row. |
| 7 | `remove_row(name)` | Removes the row; `true` when it was there. |
| 8 | `remove_range(first, end)` | Removes every row with `first <= name < end` in byte order, as a range on the key and never a scan; returns the count. |
| 9 | `write_head(head)` | Replaces the head. |
| 10 | `begin` | Opens the one write transaction and takes the write lock at once, so a read, a comparison and a write inside it cannot be split by another writer (rule 5). |
| 11 | `commit` | All or nothing: the rows and the head of the transaction commit together. |
| 12 | `rollback` | Drops every write of the transaction. |

Every operation outside a transaction is one transaction of its own. A read inside a transaction sees its own writes,
so `delete_if_present` removes a record only while its required record is stored, also when `required` was written
earlier in the same transaction. The atomic steps of the handles are `Database` steps over `begin`: of two callers
racing on a missing name, exactly one `put_if_absent` gets `true`; of two that read the expected value, exactly one
`replace_if` gets `true`; a superseded secret goes only together with its successor. `Database::pragma` is not an
operation of the port: it is a method of the `SQLCipher` backend only, for its policy checks, and `PRAGMA quick_check`
stays in that backend too.

**Rules every backend meets** (a backend that cannot meet one is not an implementation):

1. **No check of names in the backend.** The reserved-name check of the sessions namespace stays in the public
   writers of `Database` and `Transaction` (`put`, `put_if_absent`, `replace_if`: 5 call sites [A4]), above the
   backend. The backend receives the unchecked operations only, and the crate-private `RecordWriter` stays the one
   raw writer of the typed modules. A second backend therefore cannot leave the check out, and a test backend that
   accepts every name still sees no write into the sessions namespace through the handles.
2. **Every read is authenticated, in two layers, and what is authenticated is the state.**
   - *Layer 1, the container, is the backend's.* No value reaches the caller from a page, row or record of the medium
     that failed the authentication of the medium; the failure is its own error class (rule 7). On `SQLCipher` that is
     the page authentication, with `cipher_status` read after every statement (17 call sites [A3]); once a page failed,
     `SQLCipher` keeps `cipher_status` at 0 on that connection, so every later statement of it fails the same way. That
     is a property of `SQLCipher`, not a clause of the contract: no handle is "poisoned", and the rule asks for none.
     The page authentication covers one page and not its version, so it does not refuse a partial restore.
   - *Layer 2, the records and the record set, is `Database`'s, above the trait, once for every backend.* The tag
     `T = HMAC-SHA256(Kt, name, seq, value)` of every row, checked at every read; the head with the sum of the
     elements of all tags, checked together with the strict name order at every open; the keys `Kt` and `Ks` derived
     from the database key by `DatabaseKey::record_keys` and kept in `Database`, never given to the backend. This is
     ADR 0002 section 2.12 (the code is `database/rows.rs` and `database/record_set.rs`), moved above the trait and not
     changed. The backend stores `seq`, `tag` and the head as fields it does not interpret.

   **The bound is the one ADR 0002 sections 2.10 (R7) and 2.12 sign, and no stronger.** An attacker without the database
   key who can write the store can, at rest, put back only a whole older valid copy: a copy in which only some rows are
   older fails the next open (the sum, the name order), and a record whose value comes from two records fails its read
   (the tag). On `SQLCipher` one case differs: an older overflow page put back under a current cell passes the open and
   is refused at the read of that record, which then stays unreadable, and the recovery is the seed (ADR 0002 section
   2.12, Bound). Inside one session a read can return an earlier whole value of a record or none, never a mixed one,
   until the next open; the names that `names_with_prefix` lists are covered by the open check and not by a tag at each
   call. A backend that cannot meet this bound with these two layers is not an implementation. A per-record AEAD with
   the name in the associated data authenticates values only; it does not replace layer 2, and a backend that keeps its
   records in a medium without container authentication is not an implementation until rule 6 is met.
3. **Reads are zeroizing and removed values are overwritten.** `read_row` and `rows_in_range` return `Zeroizing`
   buffers; `remove_row` and `remove_range` leave no copy of the value in free space (`secure_delete` on `SQLCipher`).
4. **`commit` returns `Ok` only once the write is durable** on the storage medium. A committed revocation, ratchet
   advance or secret deletion cannot come back after a crash or power loss (`synchronous = EXTRA` and
   `journal_mode = DELETE` on `SQLCipher`). A working set that is flushed later does not meet this rule.
5. **One writer per profile.** The backend runs under the profile lock (`ProfileLock` of `platform`, held by `sdk` for
   as long as the profile is open); a backend that cannot keep a second process or handle off its store waits or
   fails, it never interleaves.
6. **Protection at rest of the whole record set under the profile's database key** (spec §3.3, §3.4): the values, the
   record names, and the number and order of the names under a prefix are not readable without the key. The names
   carry identities: `contact.v1.<account hex>`, `correspondent.v1.<hex>`, the session names with the device address,
   `grant.v1.<sender device address>.<network>`. A backend that exposes a name, or the number or order of names under a
   prefix, in clear is not an implementation. The same holds for three more things, protected today to the
   granularity of `SQLCipher` (one page of 4 KiB; a long value spills to overflow pages): the length of each value
   (a session size, an attachment size), the total number of records, and which record changes at a write. A backend
   whose container shows one of them finer (a per-record ciphertext whose length is the value length, whose changes
   a storage host sees one by one) is not an implementation unless the design of the second way below bounds the leak
   in numbers and the security-lead accepts the bound. The tags and the sum of rule 2 authenticate and hide nothing,
   so they do not meet this rule. Two ways meet it. The backend encrypts and authenticates its container or its pages
   as `SQLCipher` does and holds the database key (`DatabaseKey::with_sqlcipher_key_statement` is today the one entry
   for it; `DatabaseKey::record_keys` is the other reader of the key, and it stays in `Database`). Or the `Database`
   handle in `store` protects every record through one `pigeon-crypto` function, so that the backend receives only
   ciphertext and names it does not interpret and never the `DatabaseKey`; that way is a custom construction, it
   defines the operations that take or return names or ranges (2, 3, 4 and 8) over the names it protects, and it keeps
   the tags and the sum of rule 2 working over what the backend stores. It is not designed in this ADR: it is a design
   for the security-lead before any backend that needs it. Where the storage is another host, the store host is an
   adversary that the review of the adapter must answer.
7. **The error type is backend-neutral.** The 7 variants of `StoreError` that name `SQLite` or `SQLCipher` [A7] become
   classes: key refused, container authentication failed (the page of `SQLCipher`), backend without encryption, policy
   not applied, storage missing or already present, and one fault class that carries a backend code and nothing else.
   `RecordAuthentication` and `RecordSetAuthentication` name no backend and stay: `Database` raises them for every
   backend (rule 2, layer 2). A backend code never carries a key, a path or a value. The `sdk` mapping keeps the
   answers it gives today.

**Construction and place.** `Database::create` and `Database::open` stay as the `SQLCipher` constructors. A second
implementation enters through one more constructor, `Database::with_backend(Box<dyn RecordBackend>, &DatabaseKey,
Tables)` (`Tables` is the existing choice between a creation and an open, made public): it derives the record keys,
writes the head of the empty set at a creation, runs the open check of rule 2 at an open, and gives the key to no
backend. It joins the file-ban list of the members that carry the file-ban block (ADR 0004 section 13.3, "The clippy ban
list", item 5), as `Database::create` does (5 members today [C8]). A second backend is a crate of its own that depends
on `store` for the trait: `store` keeps `SQLCipher` only, holds no `cfg(target_arch)` and no `cfg(target_os)` (only
`platform` and `win32` may), and a platform primitive of another backend (IndexedDB, for one) lives in `platform`.

**The set of backends is closed.** A product caller never passes a backend. The environment draft of the profile
entries (`DraftEnvironment`) gains no public backend setter. The backend is chosen in one reviewed place of `sdk`,
by a selector that takes no argument and fills a field no caller fills, in the way `os_keychain_source` chooses the
keychain; it is never chosen through a Cargo feature or a `cfg` of `sdk` (section 2.7). The selector, its place and
the profile lifecycle of a second backend are designed by the card that builds that backend, with the security-lead;
none exists now, and the three `Database::open` sites of `sdk` (create, key unlock, staging) do not change until
then. The profile lifecycle (the staging database, its promotion by rename and its removal, `KeyFiles`,
`ProfileLock`) is file work of the native store and is not an operation of the port. A backend whose storage is not a
file brings its own lifecycle in the card that builds it, and that card decides whether a lifecycle trait is needed.

**Test code stays out of products.** The test backend and the exported suite are test code. They live under
`cfg(test)` of `store` and under a `test-support` feature of `store` that only `[dev-dependencies]` may enable; the
guard of the `test-support` features (`tools/guards/src/testsupport.rs`) takes the row of `pigeon-store`, as it has
one for `pigeon-platform` and `pigeon-crypto`, so a product build never compiles them. The test backend has hooks that
plant a raw row, a raw head and a raw removal below the tags; they exist only there.

**Conformance.** The 12 operations, rule 1 and layer 2 of rule 2 are one test suite in `store`, run against `SQLCipher`
and against a test backend that implements the trait with no checks of its own (it proves the suite and rule 1).
Layer 2 is tested through the planting hooks: an old row put back alone (a partial restore) fails the next open; a row
whose value is another record's under its own tag fails its read; a head older than the rows fails the open; every
operation refuses a row that does not match its tag and changes nothing; the failed-authentication case of layer 1
returns an error and no value. The page-level cases (an old leaf, an overflow page under a current cell, a freelist
trunk, `quick_check`; `crates/store/tests/it/database/page_authentication/splice.rs` and
`database/record_set/free_page_tests.rs`) stay tests of the `SQLCipher` backend, because they plant pages. A later
backend runs the same suite from its own crate through the `test-support` feature. Rule 7 is a type. Rules 3 to 6 are
claims about a storage medium that no suite proves: `SQLCipher` holds them by its policy tests and by the `Zeroizing`
read type, and the security-lead reviews every other adapter against them. Passing the suite is necessary, not
sufficient.

**Synchronous.** The trait is synchronous because `Profile` is. A store that is asynchronous only cannot meet rule 4
with a working set flushed later, so a later client that needs one has a user decision to take on an asynchronous
`Profile` before any such code is written (section 2.7).

### 2.2 The placement rule

A rule lives in the lowest crate that all its consumers may depend on and that may hold its inputs:

1. A rule that `node` also runs lives in `proto` (wire form, limits) or in `crypto`.
2. **A rule whose inputs are minted by a cryptographic act (a signature, a verification) stays in the crate of that
   act**, so the seal on those inputs is Rust privacy and never a public constructor.
3. A rule that only clients run lives in `core`, as a pure function over values that returns a verdict.
4. A rule that needs I/O, a transaction or a clock lives in `sdk`.
5. A persistence-only invariant (the layout of a record, its canonical form, the version order of one record) lives in
   `store`. `store` does not decide what a caller may do next.

Rules found in the wrong place by this test: contact trust (`store/correspondents/trust.rs`, 177 code lines, and
`sdk/profile/directory/trust.rs`, 159) and the rotation rounds (`store/rotation_mark/rounds.rs`, 141) decide what the
caller does next, so they become verdicts in `core` (item 3) and `store` applies them with the token of section 2.6.
The received grants (345 lines with their folder) stay: their rule is the version order of one record and the seal
that binds the key to its mailbox and public key is a `crypto` act [A10].

### 2.3 The device-list rules stay in `crypto`

The state logic of `crypto/identity_records` (`device_list`, `device_join`, `observation`, `linking_bundle`) stays.
Two moves were weighed and are rejected.

- **A new crate between `crypto` and `core` for all the state logic.** It costs an estimated 21 to 26 points and moves
  about 3 700 code lines [B1], and the 182 non-test files that name `identity_records` change their `use` paths [B4].
  It weakens a type-level seal: today
  "only verified values reach the state logic" is `pub(super)` privacy of `VerifiedDeviceList`, `Entry` and
  `PinnedView`; a crate boundary forces constructors and fields to `pub` or a sealed-token pattern, and an inherent
  `impl DeviceSet` cannot live outside its crate (rustc E0116), so the API turns into free functions. That is a
  security regression traded for purity, in the code reviewed longest.
- **Moving only `observation` (1 202 code lines [B1]) to `core`.** It is client-only (`node` names none of its
  types [B2]), so the placement rule item 1 alone would allow it. Item 2 forbids it. `IntendedChange` is `pub(crate)`
  [B3] and is minted only by `RecordSigner::device_list_with_intent`, in the same call that signs the list it
  describes, or inside `ObservedTransition::activation`. In `core`, `activation` and the observation functions would
  need a public mint of the exemption, and any caller could mint one for a list it merely received and so suppress
  the own-device notice that ADR 0027 makes the only defence against a seed holder. The move would buy purity and no
  security, so it is not probed either.

Residual, accepted: 1 202 lines of client-only rules sit in the facade crate. The reason is item 2 of the placement
rule, recorded here so that the question does not come back.

### 2.4 Ports stay in `sdk`; the adapters go to `pigeon-libp2p-client`

**Why not ports in `core` with the adapters in `net`.** An adapter in `net` that implements a `core` trait needs the
edge `net -> core`; `node -> net`; so `core` enters the closure of `node` (today `crypto`, `net`, `platform`,
`proto` [C6]). Spec §2.2 and rule 5 of §2.2.1 forbid exactly that, and `Rule::Direction` refuses it. It cannot be
built.

**Why not ports in `core` with the adapters in a new crate.** `core` calls no port [C1]. The ports take
`SendPermit`, `PreActivationPermit` and `ViaClient` by value (`port.rs` names `SendPermit` 16 times) [C4]; moving the
traits would move an authorization seal across a crate boundary for no consumer. The consumer of the ports is `sdk`
(the messenger, linking and directory flows), and an abstraction belongs to its consumer: `new-device` already has
the same shape, with ports it owns and `sdk` implements.

**Decision.** The ports stay in `sdk`. The adapters move to a new crate `pigeon-libp2p-client` (`crates/libp2p-client`):
`libp2p_node.rs` with its folder, `transport.rs` and `directory_node.rs`, 679 code lines [C3]. The crate may depend
on `sdk`, `core`, `crypto`, `proto`, `net` and `platform` (the edge row lists what it uses) and on `libp2p`. A
composition root depends on it: `cli` now (14 files name the adapters [C5]), `client` and `sdk-node` when they wire a
node. `sdk` has no edge to it. Spec §2.1 changes: `core` is pure rules with no I/O and no ports, `sdk` owns the ports.

Effects: `sdk` loses its direct `libp2p` dependency; after the directory wire layer is in `proto` its only use of
`pigeon_net` is the `mailbox_v1` codec in the adapter files (5 files [C2]), so its edge to `net` goes as well and
`ring` and `aws-lc-*`, which are reached below `libp2p`, are expected to leave the closure of `sdk`; the change proves
it with `cargo tree -p pigeon-sdk -i ring` and `-i aws-lc-rs`. The two lines of
`crypto-exceptions.txt` that name `pigeon-sdk` [C6] name the new member instead.

**Seals tighten.** Out of `sdk` the adapters can no longer mint the three seals. The rules of the move:

- No permit mint of any kind: no `pub` constructor and no `test-support` mint of `SendPermit`, `PreActivationPermit`
  or `ViaClient`.
- The tests that move drive a real `Profile` or a scripted node (70 files name the real adapter today, 513 uses
  [C5]); the tests that stay in `sdk` use no adapter.
- A compile-fail probe from the new crate shows that none of the three can be built there.
- No accessor that returns `DeviceAuthKey`, or any other reference to a secret key, becomes `pub` for the move. The
  intro adapter signs `IntroReadProof` and `IntroConfirmProof` with the device key, and `OwnIntroQueue::auth_key()` is
  `pub(crate)` while `OwnIntroQueue::of(&Profile)` is `pub`; making `auth_key()` `pub` would give any composition
  root `DeviceAuthKey::sign(&[u8])` in every signing domain, with no `SendPermit`, after the device was removed. `sdk`
  hands the adapter a sealed intro signer instead, whose methods sign typed statements only (the intro read and the
  intro confirm over the node peer id and the nonce), as `TemporaryIdentity` already does for linking and as the
  `DeviceSigner` of section 2.5 does. The signer holds the device key, so it has the shape of the capability types of
  section 2.5: no `Debug`, `Display`, `Serialize` or `Clone`, and it zeroizes on drop any key bytes it owns. It takes
  no `SendPermit` in this move, because the move changes no behaviour (today the proofs are signed with no permit,
  after `OwnIntroQueue::of`); the inventory of section 2.5 lists it as an entry and decides whether a permit is added,
  which is a change of its own. A compile-fail probe from the new crate and from `cli` shows that
  `OwnIntroQueue::auth_key` cannot be named there, with the typed signer compiling as the control.
- The new crate carries the file-ban block of every member whose closure holds `pigeon-sdk` (7 members carry it
  today [C6]), and it takes the libp2p lines of `crypto-exceptions.txt` in place of `pigeon-sdk`.

**Two steps.** Step one is the domain code: `PeerId` and `Multiaddr` (4 domain files, and the adapter `transport.rs`
[C2]) come from `libp2p-identity` and `multiaddr` instead of the `libp2p` facade, with the check that the chosen
features pull no package of the transitive crypto list (`Rule::TransitiveCrypto`); if they cannot, the step stops and
is reported. Step one also makes the tests of `sdk` independent of the real adapter and adds the sealed intro signer.
Step two is the
move above. Step two comes before the web gate that checks the web members for `wasm32`; it moves the code that signs
the mailbox proof and splits the node classes, so it is done once, right before the web needs it.

### 2.5 `Profile` gets capability handles: design, a pilot, then the waves

**Decision.** Inside `sdk`, `Profile` becomes a holder of capability handles and the public API does not change. One
design, one pilot on `directory` (707 code lines [D4]); the other waves are released after the security-lead
review of the pilot.

**The capabilities.**

- `Vault`: seals and opens under the root key; no method returns the key.
- `DeviceSigner`: signs **typed statements**, never `&[u8]`, with the device key; **each signing method takes the
  `SendPermit`**, so "a removed device signs nothing with its device key" (ADR 0027 section 2.4) is a type rule for
  every signature, where today it is a type rule for sends only and holds for signatures by review.
- `Records`: typed access to the store, the database and its transactions.
- `Clocks`, `Ledgers` (the per-open in-memory ledgers) and `Events`.

**What the capability types are.** `Vault` and `DeviceSigner` own, or hold the only path to, the root key and the
device key. They have no `Debug`, no `Display`, no `Serialize` and no `Clone`, and they zeroize on drop any key bytes
they own directly (a shared key state is held by reference, never copied out). The proof is by type, one assertion
per capability type and one per field type that holds key bytes, so that neither a `derive` on the capability nor a
marker impl on a field can pass: an `assert_not_impl!` assertion in the `tests` of the capability module (the technique
of `crates/sdk/src/linking/new_device_side/new_device/ports/provisioning/tests.rs`) while the type is not `pub`, and a
`trybuild` probe on the type if it becomes `pub`, as `crates/crypto/tests/ui/fail/record_keys_*.rs` does for
`RecordKeys`. The same holds for the sealed intro signer of section 2.4.

The open, create and unlock lifecycle stays on `Profile`.

**How the seal is held.** Each capability type lives in a module of its own with private fields; `Profile` holds the
values. A domain module (`devices`, `sessions`, `directory`, ...) is a descendant of `profile` and not of the
capability modules, so it cannot name the root key or the device key at all: that is visibility, the first mechanism
that can hold a rule. A compile-fail probe (`trybuild`) compiles an external crate and sees only the public surface
of `sdk`, so it cannot sit inside a module of `sdk`; it proves what is public (the path beyond `sdk`, below) and
nothing about sibling modules. The claim about sibling modules is held by the absence of any accessor in the
capability modules: no method of them, of any visibility, returns the key or the key state. The design names this
holder and the escapes it closes (an accessor of any visibility that returns a key; a `pub(super)` re-export; a
method that takes a key by reference and returns it inside another type), one line each, for the security-lead to
accept before the pilot starts; it also decides whether a clippy entry on those accessor shapes is needed. The pilot
proves the claim with a search that finds no root-key and no device-state use under `directory`, and the review of
the pilot reads the capability modules for an accessor. Today 22 files read the root key and 18 the device key state
[D3].

**The path beyond `sdk`.** `Profile::device()`, `DeviceState::auth_key()` and `DeviceAuthKey::sign(&[u8])` are public
[D5]: code in a composition root could sign bytes of any signing domain with the device key, with no `SendPermit`,
after the device was removed. Today only a test uses it [D6]. `Profile::device()` becomes crate-private and a probe from
`cli` shows the path closed; this is a change of its own and does not wait for the design. The same holds for the
adapter move: no key accessor becomes `pub` for it (section 2.4).

**The gate.** The estimated waves after the pilot are sessions 8 points, devices in two waves 16, publication and key
protection 8 and the close (dead accessors removed, probes updated) 3: 35 points. If the pilot shows that the handles
do not pay, the rest stays on `Profile` and this section records the pilot as the reason. Not decided: public domain
handles such as `profile.sessions().send(..)`; the public API belongs to the design of the client.

### 2.6 `store` may depend on `core`; a verdict token that only `core` mints

**Decision.** One new internal edge, `store -> core`. A rule that decides is a pure function in `core` that returns a
verdict; the record writer in `store` takes the verdict, never the facts. Without the edge `store` would accept any
trust or rotation transition its caller writes.

**The token.** A `core` type with private fields and no public constructor, no `Default`, no `Clone` and no
`Deserialize`, marked `#[must_use]`, made only by the `core` function that decides. **It carries its subject** (a typed
value of `core`: the contact account of a trust verdict, the network of a rotation round), **the bytes the verdict was
decided from and the transition.** The writer in `store` takes it by value, derives the record name from the subject
with the one name function of its module and takes no second name argument, and applies exactly the transition the
token names as a compare-and-swap against the carried bytes. So a stale verdict fails closed with the changed error
that exists today, and a verdict decided for one subject cannot be applied to the record of another, whatever bytes
both records hold: a "round complete" verdict of network A passed to the writer of network B writes nothing. A test
holds it: a token of A applied to B, whose mark holds the same bytes, is refused and nothing is written, and the same
token applied to A writes (the control). This is the pattern of `ObservedTransition` in `crypto`. The token proves
where the decision came from; the facts still come from the loads of `sdk`, and the compare-and-swap is what holds a
wrong load. A compile-fail probe from `store` and from `sdk` shows that the token cannot be built outside `core`.

**Graph.** `core` reaches neither `store` nor `net`, so there is no cycle. The closure of `store` becomes `core`,
`crypto`, `platform`, `proto` (today `crypto`, `platform`, `proto` [C6]), and `image` as well as soon as `core`
depends on it: since PS-1597 the edge `core -> image` is allowed and has no dependency, so `closure()`, which is built
from `ALLOWED_EDGES`, already lists `image` in the closure of `core` and so in that of `store` once its edge is
declared, and `cargo tree` lists it with the first use of the codec. `image` is pure computation on bytes
and depends on no internal crate (ADR 0017 section 2.8), so `store` gains no I/O and no platform path. The consequences
for the rules of ADR 0004 section 13.3: rule 7 ("only `core` has an edge to `image`; no other closure contains it
except `sdk`'s") is rewritten to "no closure contains it unless the crate reaches `core`; `node`'s does not", and the
guard test `image_is_a_leaf_that_only_core_depends_on` (`tools/guards/src/rules.rs`) stops asserting that
`closure("pigeon-store")` lacks `pigeon-image`. Rule 3 is reworded (`store` reaches `core` only through rule 10 and never reaches `sdk`); rules 5 and 6 hold
unchanged apart from the text on adapters in rule 6. The closure of `node` does not change.
The edge is declared by one change: the table of ADR 0004 section 3 and `rules::ALLOWED_EDGES` are compared by a test,
so both change together and in no other change. The first verdict that `store` takes adds the dependency itself, so no
dependency exists before something uses it. It has the shape that `core -> image` has since PS-1597 (an allowed edge
in the table and in `ALLOWED_EDGES`, the dependency with the first use): until that verdict, `closure()` lists `core`
in the closure of `store` and `cargo tree` does not.

### 2.7 The web client is out of scope now; what stays ready

**Decided by the user on 2026-11-25.** No web work now: the focus is native, and the code is kept ready for a later
web client. The storage backend must be swappable (SQL to Mongo or to any other), so the store trait is built now and
not at the web adapter. The web-store spike is dropped. The rest follows the security-lead picks of section 2.

**Not decided, not built.** Any web adapter or web-store code; whether an asynchronous backend needs an asynchronous
`Profile` (section 2.1, "Synchronous"). ADR 0005 stays as it is: the web stays in v1 behind its gates, and none of
them is worked now. Its gate G4 now reads "behind the record backend trait of `store`".

**What stays ready.**

1. The record backend trait with its durable-commit rule (section 2.1), so a web backend is a crate of its own that
   passes the same suite and is judged by the same rules.
2. Ports in `sdk` with no `libp2p` type in the domain code and the adapters in a crate of their own (section 2.4):
   a web client links `sdk` without the native transport; the workspace `libp2p` features are native ones (`tokio`,
   `tcp`, `quic`, `noise`, `yamux`, `request-response`, `identify`, `ping`, `macros`, `ed25519`) [C7].
3. Platform `cfg` only in `platform` and `win32`, and none in `store` or `sdk` (spec §2.2).
4. The clock injected through `platform` (ADR 0004 section 4), the one place with the browser clock.

A web client adds its backend crate and its adapter crate as siblings; the domain code of `sdk` does not change. The
selector of its backend and its profile lifecycle are the work of the card that builds it (section 2.1, "The set of
backends is closed").

### 2.8 Alternatives rejected

| Option | Why not |
|---|---|
| One repository trait per aggregate in `core` (about 17 traits, `store -> core` for records) | An estimated 28 to 35 points over the 118 files of `sdk` that name `pigeon_store` [A5]; moves secret-bearing record types (`private_prekeys`, `sessions`) into `core`; a second backend would implement 17 traits, 17 times the review surface. |
| Keep `store` concrete and amend the spec | Ends the swappability the user requires; the trait is mechanical now (the typed modules do not change) and a late refactor under a web gate is the riskiest time for it. |
| New crate for the device-list state logic; `observation` to `core` | Section 2.3. |
| Ports and adapters both stay in `sdk` | Every future adapter lands in `sdk`, and a web build must gate `libp2p` inside it by feature. |
| Ports in `core`, adapters in `net` | Cannot be built (section 2.4). |
| Ports in `core`, adapters in a new crate | Moves authorization seals across a crate for no consumer in `core` (section 2.4). |
| Keep one `Profile` | Leaves 22 files able to unseal with the root key and 18 able to sign with the device key; every new rule adds one more `impl Profile` file. |
| Public domain handles now | The public API belongs to the design of the client. |

## 3. Consequences

**Amended with this ADR.** Spec §1 (the rows "Internal crate graph" and "Crypto-library exceptions" gain a not-built
note, and a row for this ADR is added; the rows "Internal crate graph" and "Image codec" say that `core` may depend on
`image`, which no crate does since PS-1597), §2.1 (the `store`, `core` and `sdk` lines and a `libp2p-client` line), §2.2
(two bullets and the `image` bullet), §2.2.1 (rules 3, 6 and 7, the new rules 10 and 11, the image paragraph, the
`libp2p` toolkit line), §2.2.2 (gate G4), the Web bullet of §3.14.2 and the first lines of §3.17.8; the same text in ADR
0004 section 13, including the decision rows of 13.5, and in its section 6 row; ADR 0004 (header, the "why" text of six
rows of the section 3 table, section 7, the new section 14); ADR 0005 (the G4 text in sections 2.2 and 2.4); ADR 0017
(section 2.8 and the drop rule of section 2.2: the edge `core -> image` is allowed and not built) and
`docs/architecture/how-it-works.md` (the `pigeon-image` line). The `image` lines are wording only, true once PS-1597
has removed the unused dependency of `core`; no value changed. Every value that did not change is byte for byte as it
was.

**Not changed by this ADR, and why.** The edge table of ADR 0004 section 3 gains no row (six why-cells change, no
package cell), `ALLOWED_EDGES` gains no entry and no guard test changes: the table and the constant are compared by a test, so the rows arrive in the change
that builds the edge or the crate. Section 14 of ADR 0004 lists them.

**Guard and gate hunks the code changes carry** (each is read by the security-lead): the two edge rows and the test
`image_is_a_leaf_that_only_core_depends_on`; the lines of `crypto-exceptions.txt` for `pigeon-sdk`; the file-ban
block and the `clippy.toml` of the new crate; the `site` digests of `tools/guards/keylint/suppression-sites.txt` that
cover the code the backend trait moves; the row of `pigeon-store` in the guard of the `test-support` features; the rows of `REUSE.toml` and `tools/guards/reuse-lint.sh` for the new crate.

**What the backend change carries in ADR 0002.** The code change of section 2.1 edits ADR 0002 section 2.12 in the
same card: the line "Bypass" of the custom-construction checklist (every statement on `records` is in `rows.rs` and
`record_set.rs`) says that the statements are now the `SQLCipher` backend's and that the tags, the sum and the order
are one implementation in `Database`, and the list of Pins gets the new paths. No rule and no value of 2.12 changes.

**Residuals.**

1. **A backend is as safe as its adapter.** The contract and the suite are a checklist and a proof of behaviour, not
   of the medium; rules 2 to 6 of section 2.1 are claims about storage. Closed per backend by the review of its
   adapter, which is the card that builds it.
2. **The token proves provenance and subject, not the facts.** `sdk` loads the facts; a wrong load gives a wrong
   verdict. The compare-and-swap against the bytes decided from fails a stale one closed, and the subject in the token
   fails a verdict applied to another record; a wrong load of current bytes is held by review and by the tests of the
   loads.
3. **1 202 lines of client-only observation stay in `crypto`.** Accepted, with the reason of section 2.3.
4. **The handles beyond the pilot are not yet committed.** Released on the security-lead review of the pilot; if the
   pilot fails the rest stays on `Profile` (section 2.5).
5. **An asynchronous backend is a user decision**, taken before any code (section 2.7).
6. **A second backend contradicts claims that name `SQLCipher`.** The threat model says that secrets are on disk
   only inside `SQLCipher`, and accepts the record-name binding of the mailbox records only on the native `SQLCipher`
   store; spec §3.3 ("Local data": everything in `SQLCipher`) and §3.4 invariant 2 say the same; ADR 0002 R7 and section
   2.12 accept only a rollback of the whole file at rest, and the page-level cases of 2.12 (a partial restore of
   pages, an overflow page under a current cell) are claims about `SQLCipher` pages. A second backend ships only
   together with the amendment of those texts,
   reviewed by the security-lead: the claims are restated for the backend (rules 2 and 6 of section 2.1), the R7
   residual covers a whole-store rollback and nothing wider, and a backend on another host adds the store host as an
   adversary. Until a second backend exists, `SQLCipher` is the only one and every current claim is true.

**Cost of the plan this ADR decides, in points:** store error classes 3 and the record backend trait 8 (at the cap: it
moves the SQL out of `rows.rs` and `record_set.rs` and keeps their tag logic in `Database`; if the measure at the claim
shows more, the card is split in two, the trait with the `SQLCipher` backend, then the test backend, the suite and the
guard rows, and the total grows); the declared
edge 2 and the verdict of the rotation rounds 5; the domain types step 3, the tests made independent of the adapter
with the sealed intro signer 4 and the adapter crate 8; the handle design 3 and its pilot 5. Total 41, in 9 changes,
none above 8. The contact-trust verdict (`store/correspondents/trust.rs` and `sdk/profile/directory/trust.rs`, section
2.2) is carried by an existing change of 5 points that depends on the declared edge; it is not in this total. The
estimated waves after the pilot (35) are not committed.

## Appendix A. Measurements

Every number of this page, with the command that gives it, run from the repository root on 2026-11-25 at commit
`26538cc2` (the milestone tip with PS-1553, the record tags and the record-set sum, and before this change). The first
version of this page was measured at `61859380`; A3, A7, A8, A9, B1 and D4 changed with PS-1553 and the cards between,
and the numbers above are the new ones. Two helpers:

```sh
NT='(^|/)(tests?|test_[a-z_]+)(/|\.rs$)|_tests?(/|\.rs$)'
nontest() { grep -vE "$NT"; }          # drops test files from a list of paths
loc_under() { python3 -B tools/refactor/loc.py "crates/$1/src" | awk -v p="$2" '$1 ~ /^[0-9]+$/ && index($2,p)>0 {s+=$1} END{print s+0}'; }
```

"Code lines" are the lines `tools/refactor/loc.py` counts: no blank lines, no comment lines, no test code. "Files"
are files that `grep -l` finds, test files dropped with `nontest`.

**A. Store**

- **[A1]** Record operations: `grep -hoE 'pub(\(crate\))? fn (get|put|put_if_absent|replace_if|names_with_prefix|delete|delete_if_present|delete_name_range)\b' crates/store/src/database.rs crates/store/src/database/transaction.rs | sed 's/.* fn //' | sort -u | wc -l`
  gives 8 (`delete`, `delete_if_present`, `delete_name_range`, `get`, `names_with_prefix`, `put`, `put_if_absent`,
  `replace_if`).
- **[A2]** Control steps of the transaction: `sed -n 1,241p crates/store/src/database/transaction.rs | grep -cE 'new_unchecked|\.commit\(\)|\.rollback\(\)'` gives 3.
- **[A3]** Authentication checks: `grep -c 'authenticated(' crates/store/src/database.rs crates/store/src/database/rows.rs crates/store/src/database/transaction.rs`
  gives 4, 9 and 4 (17 call sites; the test modules of these files hold none).
- **[A4]** Reserved-name check: `grep -rn 'refuse_reserved_name(' crates/store/src | grep -vc 'fn refuse_reserved_name'` gives 5
  (3 in `database.rs`, 2 in `database/transaction.rs`).
- **[A5]** Users: `grep -rlw pigeon_store crates/sdk/src --include='*.rs' | nontest | wc -l` gives 118;
  `grep -rlw Database crates/sdk/src --include='*.rs' | nontest | wc -l` gives 28;
  `grep -rlw pigeon_store crates/cli/src --include='*.rs' | nontest | wc -l` gives 0;
  `grep -rn '\.pragma(' crates apps --include='*.rs' | grep -vc '^crates/store/'` gives 0.
- **[A6]** Call sites in the typed modules of `store`, non-test, outside `src/database`:
  `grep -rnw <op> crates/store/src --include='*.rs' | grep -v 'src/database' | nontest | wc -l` gives `put_if_absent` 30,
  `replace_if` 17, `names_with_prefix` 12, `delete_if_present` 1, `delete_name_range` 2; `.delete(` 4.
  Transactions: `grep -rn '\.transaction(' crates/store/src --include='*.rs' | grep -v 'src/database' | nontest | wc -l`
  gives 14, and `grep -rn '\.transaction(' crates/sdk/src --include='*.rs' | nontest | wc -l` gives 19.
- **[A7]** `StoreError` variants: `grep -cE '^\s+[A-Z][A-Za-z]+(\(|,)' crates/store/src/error.rs` gives 21 (the 19 of the
  first measure and `RecordAuthentication` and `RecordSetAuthentication` of PS-1553, which name no backend);
  `grep -cE '^\s+(WrongDatabaseKey|PageAuthentication|NotSqlcipher|PolicyNotApplied|DatabaseFile|Sqlite|SqliteDriver)(\(|,)' crates/store/src/error.rs`
  gives 7.
- **[A8]** `rusqlite` named outside the database files: `grep -rl rusqlite crates/store/src --include='*.rs' | nontest`
  gives `database.rs`, `database/rows.rs`, `database/record_set.rs`, `database/transaction.rs` and
  `error/conversions.rs`.
- **[A9]** Typed modules: `ls crates/store/src/*.rs | grep -vE '/(lib|database|error|key_files|device_state)\.rs$' | wc -l`
  gives 17. Code lines: `loc_under store crates/store/src/` gives 6 446; `loc_under store crates/store/src/database`
  gives 597.
- **[A10]** Rules in `store`: `loc_under store correspondents/trust.rs` gives 177; `loc_under store rotation_mark/rounds.rs`
  gives 141; `loc_under store crates/store/src/received_grants` gives 345; `loc_under sdk profile/directory/trust.rs`
  gives 159.

**B. Device-list rules**

- **[B1]** `loc_under crypto device_list/observation` gives 1 202; `loc_under crypto identity_records/device_list` gives
  1 860; `loc_under crypto crates/crypto/src/identity_records` gives 3 751; `loc_under crypto crates/crypto/src/` gives
  15 826.
- **[B2]** Files naming the observation types, per crate:
  `grep -rlE 'ObservedTransition|ObservedSet|IntendedDeviceList|device_list::observation' crates/<crate>/src --include='*.rs' | nontest | wc -l`
  gives `crypto` 10, `sdk` 14, `store` 7, `core` 1, `node` 0.
- **[B3]** `grep -c 'pub(crate) struct IntendedChange' crates/crypto/src/identity_records/device_list/observation/intended.rs`
  gives 1; `grep -c IntendedChange crates/crypto/public_items.txt` gives 0.
- **[B4]** Files naming `identity_records`: `grep -rl identity_records crates/<crate>/src --include='*.rs' | nontest | wc -l`
  gives `core` 9, `node` 36, `sdk` 116, `store` 21.
- **[B5]** `grep -rlw DeviceSet crates/<crate>/src --include='*.rs' | nontest | wc -l` gives `node` 2, `sdk` 9, `core` 3;
  the same with `VerifiedDeviceList` gives `node` 0, `sdk` 28, `core` 4.

**C. Ports and graph**

- **[C1]** Traits in `core`: `grep -rnE '^\s*(pub )?trait ' crates/core/src --include='*.rs' | grep -vc Otherwise`
  gives 0 (the two lines the plain command shows are inside doc-test snippets). Traits in `sdk/src/port.rs`:
  `grep -cE '^pub trait ' crates/sdk/src/port.rs` gives 8; `loc_under sdk crates/sdk/src/port.rs` gives 150.
- **[C2]** `grep -rlw pigeon_net crates/sdk/src --include='*.rs' | nontest | wc -l` gives 20 (`pigeon_net::directory`
  15 files, `pigeon_net::mailbox_v1` 5); `grep -rl 'libp2p::' crates/sdk/src --include='*.rs' | nontest | wc -l` gives 5;
  `grep -rlwE 'PeerId|Multiaddr' crates/sdk/src --include='*.rs' | nontest | wc -l` gives 5, and with
  `| grep -v 'src/transport.rs'` (the adapter) 4: `contact_card.rs`, `linking_code.rs`, `linking/new_device_side/publish.rs`,
  `linking/wire/connect.rs`.
- **[C3]** Adapters: `loc_under sdk crates/sdk/src/libp2p_node` gives 510 (file and folder); `loc_under sdk crates/sdk/src/transport.rs`
  gives 128; `loc_under sdk crates/sdk/src/directory_node.rs` gives 41; sum 679.
- **[C4]** Seals: `grep -rnE 'const fn (for_test|for_reply)' crates/sdk/src/mailbox_vault/send_permit.rs crates/sdk/src/linking/new_device_side/receive.rs crates/sdk/src/directory.rs`
  gives `pub(crate) const fn for_test` (`SendPermit`, under `cfg(test)`), `pub(super) const fn for_reply`
  (`PreActivationPermit`) and `pub(crate) const fn for_test` (`ViaClient`). `grep -cw SendPermit crates/sdk/src/port.rs`
  gives 16.
- **[C5]** Tests and users of the real adapter: `grep -rlE 'Libp2p(Connector|Node)|libp2p_node|directory_node' crates/sdk/src crates/sdk/tests crates/sdk/examples --include='*.rs' | grep -vE 'sdk/src/(libp2p_node|transport|directory_node)' | wc -l`
  gives 70 (7 under `src`); `grep -rhoE 'Libp2pConnector|Libp2pNode' crates/sdk/src crates/sdk/tests crates/sdk/examples --include='*.rs' | wc -l`
  gives 513; `grep -rlE 'Libp2p|libp2p_node' crates/cli/src --include='*.rs' | wc -l` gives 14.
- **[C6]** Closures, `./dev cargo tree -p <package> --locked --offline -e normal,build,dev --prefix none --no-dedupe | grep -E '^pigeon-' | sed 's/ v.*//' | sort -u`:
  `pigeon-node`: `crypto`, `net`, `platform`, `proto`; `pigeon-store`: `crypto`, `platform`, `proto`; `pigeon-core`:
  `crypto`, `platform`, `proto`; `pigeon-sdk`: `core`, `crypto`, `net`, `new-device`, `platform`, `proto`, `store` (each
  plus the package itself; `win32` is a Windows-only dependency and does not show on Linux). The run at `26538cc2`
  also lists `image` for `core`, `sdk`, `new-device` and `cli`, and only through the dependency of `core` that PS-1597
  removes (`pigeon-image` has no other dependant), so the lists above are the ones after PS-1597.
  Lines of `tools/guards/crypto-exceptions.txt` that name `pigeon-sdk`: `grep -c 'member=pigeon-sdk' tools/guards/crypto-exceptions.txt`
  gives 2. Members that carry the file-ban block with the `ProfileLock` paths: `grep -l 'pigeon_platform::profile_lock::ProfileLock' crates/*/clippy.toml apps/*/clippy.toml | wc -l`
  gives 7.

- **[C7]** `sed -n 68,71p Cargo.toml` prints the feature list of the workspace `libp2p` dependency quoted in section 2.7.
- **[C8]** Members that ban `Database::create`: `grep -l 'Database::create' crates/*/clippy.toml apps/*/clippy.toml | wc -l`
  gives 5 (`cli`, `core`, `sdk`, `sdk-node`, `client`).

**D. `Profile`**

- **[D1]** Fields: `awk '/^pub struct Profile/,/^}/' crates/sdk/src/profile.rs | grep -cE '^\s+[a-z_]+:'` gives 15. Files with
  an `impl Profile` block: `grep -rlE '^impl(<[^>]*>)? Profile( |<)' crates/sdk/src/profile crates/sdk/src/profile.rs --include='*.rs' | nontest | wc -l`
  gives 65.
- **[D2]** Methods at four spaces of indent inside the `impl Profile` blocks of those 65 files (a block runs from its
  `impl` line to the next line that starts with `}`): 55 `pub`, 129 `pub(crate)` or `pub(super)`, 35 private, 219 in
  all. The command:

  ```sh
  python3 -I - <<'EOF'
  import re, subprocess
  nt = re.compile(r'(^|/)(tests?|test_[a-z_]+)(/|\.rs$)|_tests?(/|\.rs$)')
  head = r'^impl(<[^>]*>)? Profile( |<)'
  files = subprocess.run(["grep", "-rlE", head, "crates/sdk/src/profile", "crates/sdk/src/profile.rs",
                          "--include=*.rs"], capture_output=True, text=True).stdout.split()
  count = {"pub": 0, "restricted": 0, "private": 0}
  for path in (f for f in files if not nt.search(f)):
      inside = False
      for line in open(path):
          if re.match(head, line):
              inside = True
          elif inside and line.startswith("}"):
              inside = False
          elif inside and re.match(r"^    pub (const )?(async )?fn", line):
              count["pub"] += 1
          elif inside and re.match(r"^    pub\(.*\bfn\b", line):
              count["restricted"] += 1
          elif inside and re.match(r"^    (const |async |unsafe )*fn\b", line):
              count["private"] += 1
  print(count)
  EOF
  ```
- **[D3]** Files that read the fields, in `crates/sdk/src/profile` and `profile.rs`, non-test:
  `grep -rl '\.root_key'` gives 22, `grep -rl 'self\.device\b'` gives 18, `grep -rl '\.database\b'` gives 49.
- **[D4]** `loc_under sdk crates/sdk/src/profile` gives 9 336; `loc_under sdk crates/sdk/src/profile/directory` gives 707;
  `loc_under sdk crates/sdk/src/` gives 23 168; `loc_under core crates/core/src/` gives 1 917.
- **[D5]** `grep -n 'pub const fn device' crates/sdk/src/profile.rs` (line 207); `grep -n 'pub fn sign' crates/crypto/src/device_auth.rs`
  (line 118); `grep -n 'pub const fn auth_key' crates/store/src/device_state.rs` (line 175).
- **[D6]** `grep -rln '\.device()' crates/cli/src crates/sdk-node/src apps/client/src` gives one file,
  `crates/cli/src/commands/tests/real_node/handoff.rs`, a test.
