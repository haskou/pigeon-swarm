<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0028 — Where rules and ports live: the record backend, the placement rule, the ports of `sdk` and the handles of `Profile`

- Status: **Accepted**. A technical-director decision within ADR 0004 section 13.1 and ADR 0004 section 13.2, on the user decisions
  (section 2.7) and the picks and conditions of the security-lead, which are the rules of
  the text below. Custom construction: **yes, two**. (1) The verdict token of section 2.6 is a compile-time seal of the
  kind `ObservedTransition` already is (visibility only, no cryptographic step) and it carries the subject it was decided
  for; the security-lead reads every change that builds it. (2) The record protection of a backend that has no encryption and authentication of its own
  (section 2.1, rules 2 and 6): this ADR does not design it, and no such backend is an implementation until the
  security-lead has accepted a design for it, which is then read once.
- Spec: `docs/architecture/v1-design.md` §2.1 (`store`, `core`, `sdk`), §2.2, §2.2.1 and §2.2.2 (gate G4). Builds on
  ADR 0002 section 2.12 (the record tags and the record-set sum). Amended with this ADR: ADR 0004 (section 14,
  the text of sections 3 and 7, the copy of the spec in section 13), ADR 0005 (G4), and the lines of ADR 0017 and of
  `docs/architecture/how-it-works.md` that state the edge `core -> image` (section 3).
- Source: user decision (store port now, no web work now, the rest as the security-lead
  picks); the options paper of the technical-director and the picks and conditions of the security-lead
  (the options paper is not in the repository); the architecture audit (not in the repository), section 1 (layers);
  ADR 0002 section 2.12 for the record tags (the
  security-lead review asked that they sit above the trait). The numbers of this page are measured; the
  command behind each one is in Appendix A, and Appendix E for the handle design of section 2.5
  (user decision: design, a pilot on `directory`, the rest after the pilot review).

## 1. Context

ADR 0004 section 13.1 describes `store` as "trait; native=SQLCipher, web=encrypted IndexedDB" and `core` as "No direct I/O
(ports/traits)"; ADR 0005 gate G4 says "behind the `store` trait". The code has neither: `core` holds no trait [C1] and
`store` is one concrete `SQLCipher` crate. The audit asked four questions about where rules and ports
live, and the user added one requirement: the storage backend must be swappable (SQL, Mongo or any other).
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
   descendant: every module under `profile` can read the private fields. Beyond `sdk`, `Profile::device()` was `pub` when this page was
   measured, with `DeviceState::auth_key()` and `DeviceAuthKey::sign(&[u8])`, and no non-test code outside `sdk` used
   the path [D5, D6]; `Profile::device()` has been crate-private since then (section 2.5.6, [E9]).

## 2. Decision

### 2.1 The store port: the trait is the record key-value, the tags are above it

**Rule.** The port of the store is the record key-value, as a trait `RecordBackend` in `crates/store`. `SQLCipher` is the
only implementation now. `Database` becomes a handle over a boxed backend. The record tags and the record-set sum of
ADR 0002 section 2.12 are in `Database`, above the trait, so that every backend inherits them and none designs them: the
backend stores rows `(name, seq, tag, value)` and one head row, never computes or checks a tag and never holds the record
keys. The typed modules, their record layouts and every rule in them are not ports and are written once, not once per
backend. The OpenMLS `StorageProvider` is one of these typed modules (ADR 0006 section 2.3, not built yet): MLS state is
records under a prefix reserved like the sessions namespace (rule 1), inside the tags and the sum, and no backend hands a
raw connection to it.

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
   backend. The backend receives the unchecked operations only, and the crate-private `RawRecords` stays the one
   raw writer of the typed modules. A second backend therefore cannot leave the check out, and a test backend that
   accepts every name still sees no write into the sessions namespace through the handles.
2. **Every read is authenticated, in two layers, and what is authenticated is the state.**
   - *Layer 1, the container, is the backend's.* No value reaches the caller from a page, row or record of the medium
     that failed the authentication of the medium; the failure is its own error class (rule 7). On `SQLCipher` that is
     the page authentication, with `cipher_status` read after every statement by one function that every operation
     and transaction step passes through (`Checked::run` in `crates/store/src/database/sqlcipher/checked.rs`; it
     replaced the 17 call sites of [A3]); once a page failed, `SQLCipher` keeps `cipher_status` at 0 on that
     connection, so every later statement of it fails the same way. That is a property of `SQLCipher`, not a clause of the contract: no handle is "poisoned", and the rule asks for none.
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
6. **Protection at rest of the whole record set under the profile's database key** (ADR 0002 section 2.1.1, ADR 0001 section 2.7.2): the values, the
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
Tables)` (`Tables` is the existing choice between a creation and an open): it derives the record keys, writes the
head of the empty set at a creation, runs the open check of rule 2 at an open, and gives the key to no backend. It and
`Tables` are crate-private, so the set of backends is closed by visibility: rustc refuses every spelling of the
constructor outside `store` (a path, an alias, a qualified path, a function value), and no member needs a file-ban row
for it beside the one of `Database::create` (5 members today [C8]); a compile-fail case of
`crates/store/tests/key_files_ui` pins it. The change that adds a second backend crate opens the constructor and its
access to the suite, with its own hold, under security-lead review. A second backend is a crate of its own that depends
on `store` for the trait: `store` keeps `SQLCipher` only, holds no `cfg(target_arch)` and no `cfg(target_os)` (only
`platform` and `win32` may), and a platform primitive of another backend (the OPFS sync handle, for one) lives in `platform`.

**The set of backends is closed.** A product caller never passes a backend. The environment draft of the profile
entries (`ProfileEnvironment`) gains no public backend setter. The backend is chosen in one reviewed place of `sdk`,
by a selector that takes no argument and fills a field no caller fills, in the way `os_keychain_source` chooses the
keychain; it is never chosen through a Cargo feature or a `cfg` of `sdk` (section 2.7). The selector, its place and
the profile lifecycle of a second backend are designed by the change that builds that backend, with the security-lead;
none exists now, and the three `Database::open` sites of `sdk` (create, key unlock, staging) do not change until
then. The profile lifecycle (the staging database, its promotion by rename and its removal, `KeyFiles`,
`ProfileLock`) is file work of the native store and is not an operation of the port. A backend whose storage is not a
file brings its own lifecycle in the change that builds it, and that change decides whether a lifecycle trait is needed.

**Test code stays out of products.** The test backend and the suite are test code. They live under `cfg(test)` of
`store` only, and `store` has no `test-support` feature, so a product build never compiles them and no manifest can
enable them (the unchanged sync check of `tools/dev/product-artifact-check.sh` refuses a `test-support` feature in
`crates/store`). The change that adds a second backend crate decides its access to the suite under security-lead
review. The test backend has hooks that
plant a raw row, a raw head and a raw removal below the tags, and one that makes its container fail its authentication
(layer 1: an injected error in memory, a page whose HMAC fails on `SQLCipher`); they exist only there.

**Conformance.** The 12 operations, rule 1 and layer 2 of rule 2 are one test suite in `store`, run against `SQLCipher`
and against a test backend that implements the trait with no checks of its own (it proves the suite and rule 1).
Layer 2 is tested through the planting hooks: an old row put back alone (a partial restore) fails the next open; a row
whose value is another record's under its own tag fails its read; a head older than the rows fails the open; every
operation refuses a row that does not match its tag and changes nothing; the failed-authentication case of layer 1
returns an error and no value. The page-level cases (an old leaf, an overflow page under a current cell, a freelist
trunk, `quick_check`; `crates/store/tests/it/database/page_authentication/splice.rs` and
`database/record_set/free_page_tests.rs`) stay tests of the `SQLCipher` backend, because they plant pages. A later
backend runs the same suite; the change that builds it decides how (above). Rule 7 is a type. Rules 3 to 6 are
claims about a storage medium that no suite proves: `SQLCipher` holds them by its policy tests and by the `Zeroizing`
read type, and the security-lead reviews every other adapter against them. Passing the suite is necessary, not
sufficient.

**The absence rule.** Every new required record states how its absence is handled: refused at the open, created at the
first use with a named default, or optional, its absence a normal state (section 2.5.9 is the full text). The first case
is `profile.format`: a missing record is `ProfileFormatError::Missing` and refuses the open. A reviewer of a record
module finds the rule here, at the port, and sends back a required record whose absence no open handles.

**Synchronous.** `Profile` and `RecordBackend` stay synchronous (security-lead pick under the user's delegation).
A medium that is asynchronous only, IndexedDB for one, cannot meet rule 4 with a working set flushed later,
so it is not a backend. The web backend is page-encrypted SQLite over the OPFS sync access handle in the Worker of ADR
0005 gate G6 (a): `sqlite-wasm-rs` with the `sahpool` VFS and SQLite3MultipleCiphers, in the SQLCipher scheme. The
rules bind it like any backend:
- `xSync` flushes OPFS before `commit` returns `Ok` (rule 4);
- the exclusive access handle refuses a second tab (rule 5);
- the wasm cipher library needs an ADR and a security-lead review in the change that builds the backend (the web store adapter, M4);
- browser eviction of the OPFS origin is a residual, measured and closed in that change (section 3, residual 5).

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
`sdk/profile/directory/trust.rs`, 159) and the rotation rounds (141 code lines in `store`) decide what the
caller does next, so they are verdicts in `core` (`core/rotation/rounds.rs`, item 3) and `store` applies them with the token of section 2.6.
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
`proto` [C6]). ADR 0004 section 13.2 and rule 5 of §2.2.1 forbid exactly that, and `[direction]` of `metadata_check.py` refuses it. It cannot be
built.

**Why not ports in `core` with the adapters in a new crate.** `core` calls no port [C1]. The ports take
`SendPermit`, `PreActivationPermit` and `ViaClient` by value (`port.rs` names `SendPermit` 16 times) [C4]; moving the
traits would move an authorization seal across a crate boundary for no consumer. The consumer of the ports is `sdk`
(the messenger, linking and directory flows), and an abstraction belongs to its consumer: `new-device` already has
the same shape, with ports it owns and `sdk` implements.

**Decision.** The ports stay in `sdk`. The adapters are in a crate of their own, `pigeon-libp2p-client` (`crates/libp2p-client`), built:
`libp2p_node.rs` with its folder, `transport.rs` and `directory_node.rs`, 679 code lines [C3]. The crate may depend
on `sdk`, `core`, `crypto`, `proto`, `net` and `platform` (the edge row lists what it uses) and on `libp2p`. A
composition root depends on it: `cli` now (14 files name the adapters [C5]), `client` and `sdk-node` when they wire a
node. `sdk` has no edge to it. ADR 0004 section 13.1 changes: `core` is pure rules with no I/O and no ports, `sdk` owns the ports.

Effects: `sdk` loses its direct `libp2p` dependency; after the directory wire layer is in `proto` its only use of
`pigeon_net` is the `mailbox_v1` codec in the adapter files (5 files [C2]), so its edge to `net` goes as well and
`ring` and `aws-lc-*`, which are reached below `libp2p`, left the closure of `sdk` (`cargo tree -p pigeon-sdk -i ring` and
`-i aws-lc-rs` match no package). The two lines of `crypto-exceptions.txt` that named `pigeon-sdk` [C6] name the new
member instead.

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
  `DeviceSigner` of section 2.5 does. The signer holds a `&DeviceSigner`, which owns the state and lends no key, and
  the account id and device id of the profile (section 2.5.2). It has the
  shape of the capability types of section 2.5: no `Debug`, `Display`, `Serialize`, `Clone` or `Copy`, and no key
  bytes of its own. It checks no refusal in this move, because the move changes no behaviour (today the two port
  methods that need the proofs take a `SendPermit` and ignore it, and the proofs are signed with no refusal checked);
  the inventory of section 2.5 lists it as an entry and decides how the refusal reaches it, which is a change of its
  own: section 2.5.2 replaces the `SendPermit` argument of the two intro port methods by the by-value intro signer, in the `DeviceSigner` wave. A compile-fail probe from the new crate and from `cli` shows that
  `OwnIntroQueue::auth_key` cannot be named there, with the typed signer compiling as the control.
- The new crate carries the file-ban block of every member whose closure holds `pigeon-sdk` (7 members carry it
  today [C6]), and it takes the libp2p lines of `crypto-exceptions.txt` in place of `pigeon-sdk`.

**Two steps.** Step one is the domain code: `PeerId` and `Multiaddr` (4 domain files, and the adapter `transport.rs`
[C2]) come from `libp2p-identity` and `multiaddr` instead of the `libp2p` facade, with the check that the chosen
features pull no package of the transitive crypto list (`[transitive-crypto]` of `metadata_check.py`); if they cannot, the step stops and
is reported. Step one also makes the tests of `sdk` independent of the real adapter and adds the sealed intro signer.
Step two is the
move above. Both steps are built. Step two comes before the web gate that checks the web members for `wasm32`; it moves the code that signs
the mailbox proof and splits the node classes, so it is done once, right before the web needs it.

### 2.5 `Profile` gets capability handles: design, a pilot, then the waves

**Decision.** Inside `sdk`, `Profile` becomes a holder of six capability handles and the public API does not change
(the 55 `pub` methods and the `impl Profile` blocks stay where they are; public domain handles are not decided). Two of
the six carry a security claim and four only group state:

| Handle | Owns | Claim it carries |
|---|---|---|
| `Vault` | the root key | a domain module cannot unseal: no method returns the key, and every use of the key is a method that seals or opens one family of records |
| `DeviceSigner` | the device key state | a removed device signs nothing with its device key: every signing method is on `PermittedSigner`, which only `Profile::permitted_signer` makes, after the refusal of the same profile, and signs a typed statement, never `&[u8]` (ADR 0027 section 2.4 for every signature, where today it holds for sends by type and for signatures by review) |
| `Records` | the database | none (typed access to the store, the database and its transactions) |
| `Clocks` | the wall clock | none |
| `Ledgers` | the per-open in-memory ledgers | none |
| `Events` | the two event hubs | none |

One design (this section), one pilot on `directory` (707 code lines [D4]), then the waves of 2.5.7. The measures of
this design are in Appendix E, taken at commit `c282d8c7`.

**Why the waves go by handle and not by domain.** A field of `Profile` is visible to every descendant module of
`profile`. A key is therefore sealed from a domain only when its field is no longer on `Profile`, and that is one change
for all its readers: 16 files read the root key and 24 read the device key state [E1]. A plan by domain (sessions, then
devices, then publication) would leave both fields readable by every domain until the last one moved, so the claim
would hold at the end only, after the full cost. The plan of 2.5.7 moves one field family per wave.

**What the pilot can and cannot show.** `directory` reads no root key and no device state outside a `cfg(test)` module
(`correspondents/blob_probe.rs`, 3 lines) and it reads the database in 8 files and the event hub in 2 [E1]. So the
pilot proves the shape of the grouping handles (borrow shapes, call sites, tests unchanged, diff size) and nothing about
`Vault` and `DeviceSigner`. Those two are proved by their holders (2.5.5) and by their own waves; the pilot review
does not stand in for either.

#### 2.5.1 The 15 fields of `Profile` and their owners

| # | Field | Type | Owner | Reason |
|---|---|---|---|---|
| 1 | `device` | `Arc<DeviceState>` | `DeviceSigner` (`DeviceState`, by value: nobody clones the `Arc` [E9]) | holds the device key |
| 2 | `linking` | `OwnLinking` | stays on `Profile` | one shared handle per profile file, handed out by the public `Profile::linking()`; holds no key |
| 3 | `device_id` | `DeviceId` | stays | public datum |
| 4 | `account_id` | `AccountId` | stays | public datum |
| 5 | `database_path` | `PathBuf` | stays | where the key files are, for the password confirmation, the password change and the removal (open and create lifecycle) |
| 6 | `kdf_cost` | `KdfCost` | stays | policy of the key files, same lifecycle |
| 7 | `wall_clock` | `Arc<dyn Clock>` | `Clocks` | |
| 8 | `rotation_delay` | `Mutex<RotationDelay>` | `Ledgers` | per-open setting, in memory, default at every open |
| 9 | `database` | `Database` | `Records` | |
| 10 | `lists_fetched` | `ListsFetched<VerifiedListFetch>` | `Ledgers` | in memory, empty at every open |
| 11 | `intro_answers` | `IntroAnswers<SenderDeviceAddress>` | `Ledgers` | in memory, empty at every open |
| 12 | `events` | `EventHub` | `Events` | |
| 13 | `contact_events` | `ContactEventHub` | `Events` | |
| 14 | `root_key` | `RootKey` | `Vault` | holds the root key |
| 15 | `_lock` | `HeldLock` | stays, declared last | released after the database is closed (drop order of the fields) |

`Profile` ends with 12 fields: the six handles and `linking`, `device_id`, `account_id`, `database_path`, `kdf_cost`,
`_lock`. `_lock` stays last, so `Records` drops before it. The open chain makes `Vault` and `DeviceSigner` once
(`open/from.rs`, the only constructor of `Profile`) and the create chain reaches them through the open chain.

#### 2.5.2 The six types

Each type is in a module of its own under `crates/sdk/src/profile/capability/` (`vault.rs`, `device_signer.rs`,
`records.rs`, `clocks.rs`, `ledgers.rs`, `events.rs`, joined by `capability.rs`), with private fields. The module is a
sibling of the domain modules, not an ancestor, so no domain module can read a private field of it. The types are
`pub(in crate::profile)`, except `DeviceSigner` and `PermittedSigner`, which are `pub(crate)` with private fields:
`Profile::signer()` and `permitted_signer()` are called from 13 files outside `profile` [E4], and a
`pub(in crate::profile)` type in a `pub(crate)` signature is a `private_interfaces` warning, red under `-D warnings`.
The same rule holds for any other accessor reached outside `profile`: its type is widened to `pub(crate)` in the same
change, with the field private; today only `signer()` is [E4]. The methods are as written; `PermittedSigner` is a carrier of the
`DeviceSigner` wave and not a seventh handle.

```rust
// vault.rs: every method is one record family sealed under the root key (ADR 0001 section 2.3.1).
pub(in crate::profile) struct Vault { root_key: RootKey }
impl Vault {
    pub(in crate::profile) const fn new(root_key: RootKey) -> Self;
    // private prekeys: store::private_prekeys::{load, load_with_seal, keep_in, replace, replace_in, drop_retired}
    pub(in crate::profile) fn private_prekeys(&self, database: &Database, registration_id: RegistrationId, device_id: DeviceId)
        -> Result<Option<PrivatePrekeys>, StoreError>;
    pub(in crate::profile) fn sealed_prekeys(&self, database: &Database, registration_id: RegistrationId, device_id: DeviceId)
        -> Result<Option<HeldPrekeys>, StoreError>;
    pub(in crate::profile) fn keep_prekeys_in(&self, transaction: &Transaction<'_>, prekeys: &PrivatePrekeys)
        -> Result<(), StoreError>;
    pub(in crate::profile) fn replace_prekeys(&self, database: &Database, registration_id: RegistrationId,
        device_id: DeviceId, expected_sealed: &[u8], new_set: &PrivatePrekeys) -> Result<(), StoreError>;
    pub(in crate::profile) fn replace_prekeys_in(&self, transaction: &Transaction<'_>, registration_id: RegistrationId,
        device_id: DeviceId, expected_sealed: &[u8], new_set: &PrivatePrekeys) -> Result<(), StoreError>;
    pub(in crate::profile) fn drop_retired_prekeys(&self, database: &Database, registration_id: RegistrationId,
        device_id: DeviceId, clock: &dyn Clock) -> Result<Option<StaticPrekeyIds>, StoreError>;
    // received write grants: store::received_grants::{load, store, store_in}
    pub(in crate::profile) fn received_grant(&self, database: &Database, sender: &SenderDeviceAddress, network: &NetworkId)
        -> Result<Option<ReceivedGrant>, StoreError>;
    pub(in crate::profile) fn store_received_grant(&self, database: &Database, sender: &SenderDeviceAddress,
        grant: &ReceivedWriteGrant) -> Result<GrantOutcome, StoreError>;
    pub(in crate::profile) fn store_received_grant_in(&self, transaction: &Transaction<'_>, sender: &SenderDeviceAddress,
        grant: &ReceivedWriteGrant) -> Result<GrantOutcome, StoreError>;
    // own mailboxes: mailbox_vault::{load_mailbox, create_mailbox, rotate_mailbox, rotate_mailbox_for_round}
    pub(in crate::profile) fn mailbox(&self, database: &Database, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError>;
    pub(in crate::profile) fn create_mailbox(&self, database: &Database, network: &NetworkId, clock: &dyn Clock)
        -> Result<OwnMailbox, StoreError>;
    pub(in crate::profile) fn rotate_mailbox(&self, database: &Database, mailbox: &OwnMailbox, clock: &dyn Clock)
        -> Result<OwnMailbox, StoreError>;
    pub(in crate::profile) fn rotate_mailbox_for_round(&self, database: &Database, (mailbox, round): (&OwnMailbox, &DueRound),
        clock: &dyn Clock) -> Result<OwnMailbox, StoreError>;
    // the sealed seed: stored_seed::open_stored
    pub(in crate::profile) fn stored_seed(&self, database: &Database) -> Result<Seed, ProfileError>;
    // the hedged bounded draw: random::uniform::uniform_below
    pub(in crate::profile) fn uniform_below(&self, purpose: UniformUse, bound: NonZeroU64, clock: &dyn Clock)
        -> Result<u64, CryptoError>;
    // test hooks: no product caller, none returns a `RootKey`
    #[cfg(test)] pub(in crate::profile) fn keep_prekeys(&self, database: &Database, prekeys: &PrivatePrekeys)
        -> Result<(), StoreError>;                                              // store::private_prekeys::keep
    #[cfg(test)] pub(in crate::profile) fn scratch_database_key(&self)
        -> Result<(DatabaseKey, WrappedDatabaseKey), LocalProtectionError>;
    #[cfg(test)] pub(in crate::profile) fn create_mailbox_with_keys(&self, database: &Database, network: &NetworkId,
        (mailbox_key, write_key): (&MailboxKey, &MailboxWriteKey), registration_version: u64)
        -> Result<MailboxId, StoreError>;                                       // store::own_mailboxes::create
}
```

The free functions of `crate::mailbox_vault` that take `&RootKey` become private helpers that `Vault` and `DatabaseVault`
call; the carriers that hold a `&RootKey` today (`HedgedDelayDraw`, `WipedDevice`, the `baselines.rs` parameter) take
`&Vault` or a draw closure instead. The create and open chain of the profile (`stored_seed::check_open_account`,
`bind_with_seed`, `create.rs`, `open/*`, `key_protection/*`) works on the local `RootKey` before a `Vault` exists and
stays as it is: that is the lifecycle set of 2.5.5. Three `#[cfg(test)]` hooks, none of which returns a `RootKey`,
replace the reads of the field in tests: `scratch_database_key` for the `create_database_key(&self.root_key)` of
`correspondents/blob_probe.rs`, `keep_prekeys` for `Profile::keep_private_prekeys` and `create_mailbox_with_keys` for
the fixed-key mailbox of `profile/test_mailboxes.rs`.

```rust
// device_signer.rs: the state of the device key, and the one value that signs with it.
pub(crate) struct DeviceSigner { state: DeviceState }
impl DeviceSigner {
    pub(in crate::profile) const fn new(state: DeviceState) -> Self;
    pub(crate) const fn registration_id(&self) -> RegistrationId;             // public datum, no refusal
    pub(crate) fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError>; // public datum, no refusal
    // No signing method here: every signature is a method of `PermittedSigner`.
}

// A refusal and the signer of one profile, made together and spent by one signature.
#[must_use = "a permitted signer is spent by the one signature it was made for"]
pub(crate) struct PermittedSigner<'a> { signer: &'a DeviceSigner, account_id: AccountId, device_id: DeviceId }
impl Profile {
    // The one constructor, an `impl Profile` block inside device_signer.rs: it makes the refusal of `self`
    // (`refuse_sending_when_removed`, ADR 0027 section 2.4), drops the permit it returned (the `Ok` is the proof) and
    // lends the signer of `self`. The field of `PermittedSigner` is private to the module.
    pub(crate) fn permitted_signer(&self) -> Result<PermittedSigner<'_>, SdkError>;
}
// Each method signs one typed statement of crypto or core and takes `self` by value.
impl<'a> PermittedSigner<'a> {
    // I1: pigeon.device-bundle.v1
    pub(crate) fn device_bundle(self, own: &AccountKeys, version: u64, bundle: &PublicBundle)
        -> Result<DeviceBundle, DirectoryError>;
    pub(crate) fn first_records(self, account: &Account, networks: Vec<NetworkId>, clock: &dyn Clock,
        creation: &AccountCreation) -> Result<FirstRecords, CoreError>;
    pub(crate) fn recovery_bundle(self, account: &Account, version: u64, clock: &dyn Clock)
        -> Result<RecoveryBundle, CoreError>;
    pub(crate) fn linked_device_bundle(self, seed: &Seed, version: u64, clock: &dyn Clock)
        -> Result<RecoveryBundle, CoreError>;
    // I2: pigeon.prekey-batch.v1
    pub(crate) fn prekey_batch(self, order: BatchOrder<'_>, again: &[OneTimePrekey],
        is_used: &dyn Fn(u32) -> bool) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), CoreError>;
    pub(crate) fn one_time_prekeys(self, order: BatchOrder<'_>, private: &mut PrivatePrekeys,
        is_used: &dyn Fn(u32) -> bool) -> Result<PrekeyBatch, CoreError>;
    // I3: pigeon.session-binding.v1, signed for the one send it is called for
    pub(crate) fn seal_from_device(self, conversation: &mut OutboundConversation, payload: &OutgoingPayload<'_>,
        class: SizeClass, own_records: &PublishedRecords) -> Result<Vec<u8>, SdkError>;
    pub(crate) fn bind_provisioning<'s>(self, session: &'s mut ProvisioningSession,
        own_devices: &VerifiedDeviceList) -> Result<PendingProvisioning<'s>, ProvisioningError>;
    // I4, I5: pigeon.intro-read.v1 and pigeon.intro-confirm.v1, through the intro signer of section 2.4
    pub(crate) fn intro_signer(self) -> IntroSigner<'a>;
}
// IntroSigner: `pub`, three private fields (`signer: &'a DeviceSigner`, `account_id` and `device_id`); from W2 it is defined in device_signer.rs, and its
// two methods, `sign_intro_read` and `sign_intro_confirm`, take `self` by value.
// BatchOrder<'a> { node_peer_id: &'a [u8], sequence: u64, room: PublicationRoom }: one order type for both batch
// methods, so that the methods stay under the argument limit; the account id and the device id come from the signer.
```

Rules of `DeviceSigner` and `PermittedSigner`:

- **Typed statements only.** Every statement above is built inside `pigeon-crypto` or `pigeon-core` from typed inputs, and
  the five domains are the five of the profile's device key [E5]. `DeviceAuthKey::sign(&[u8])` has no caller in `sdk`
  outside tests, and H1 bans it.
- **A refusal and a signer are made together and spent together.** `DeviceSigner` has no signing method. Every signing
  method is on `PermittedSigner`, takes `self` by value, and the only way to hold one is `Profile::permitted_signer`,
  which refuses for `self` and lends the signer of `self`. So: a signature with no refusal does not compile (there is
  nothing to call); a refusal of one profile cannot be spent on the signer of another (no signing method takes a refusal
  as an argument, and the constructor reads both from the same `self`); a discarded refusal signs nothing (the sites
  today hold a refusal and discard it with `let _ =` [E5]; they call `permitted_signer()?` in its place, and a value
  that is dropped unused makes no signature); one refusal covers one signature. Where one flow signs twice
  (`publish_through` signs a bundle and a batch), the second signature calls `permitted_signer()` again: one more read
  of the observed set per signature, at most two per flow, local. `seal_from_device` and `bind_provisioning` read the
  refusal right before the binding they sign, so a device that learns of its removal during a send signs no further
  binding.
- **A signer of one profile signs for that profile only.** A method that takes an account, account keys or a seed
  refuses one of another profile before it signs. `first_records` also takes the `AccountCreation` witness, which only
  `identity.rs` can make.
- **The intro signer is made from the same value.** `PermittedSigner::intro_signer` gives an `IntroSigner` that holds
  `&DeviceSigner` and signs one intro read or one intro confirm. The intro port methods that need the proof,
  `read_own_intro` and `confirm_own_intro`, take a `SendPermit` and ignore it today (`_permit`) [E6]. In W2 they take
  the `IntroSigner` by value in place of the `SendPermit`: the callers (`messenger.rs`, `messenger/receiver/open.rs`,
  `messenger/receiver/confirm.rs`) call `self.profile.permitted_signer()?.intro_signer()` where they call
  `refuse_when_removed()` today, and `OwnIntroQueue` loses its key (the field and `auth_key()` go; it keeps the account
  and the device id). The rule of ADR 0027 section 2.4 (a send takes its refusal by value) holds by type, because the
  only path to an `IntroSigner` is the `Ok` of the refusal; any assertion that pins the two port signatures moves with
  them, in the same wave (a hunk for the security-lead). The intro signer of section 2.4 holds a `&DeviceSigner`, which owns the state and
  lends no key, so it is not a carrier of a `&DeviceAuthKey` (below).
- **No type outside `device_signer.rs` holds a `&DeviceAuthKey`.** After W2 the three external types that hold one are
  `SendingDevice`, `BatchSigner` and `SigningDevice` (`pigeon-core`). They are built and spent inside `device_signer.rs`
  and are never a parameter, field or return value of another sdk item. `PermittedSigner` and `IntroSigner` hold a
  `&DeviceSigner`, which owns the state; its one key reader is private to the module. The carriers of
  today go: `OwnIntroQueue` (its `auth_key` field and accessor); `OwnListOperation::RecoveryListing`,
  `Work::Listing` and `ListingContext`, which use `public_key()` only and take a `DeviceAuthPublicKey` by value;
  `OwnDevice` loses its `device_key` field and holds no signer. The seal step calls `permitted_signer` on the profile of
  the send, right before `bind_provisioning`. Tests keep the `OwnDevice` literal without the key. No public field
  and no accessor holds a device key, and a type that held one would need the `&DeviceAuthKey` from
  `DeviceState::auth_key`, which H1 bans outside `device_signer.rs`.

```rust
// records.rs, clocks.rs, ledgers.rs, events.rs: grouping handles, no secret.
pub(in crate::profile) struct Records { database: Database }
impl Records {
    pub(in crate::profile) const fn new(database: Database) -> Self;
    pub(in crate::profile) const fn database(&self) -> &Database;
    pub(in crate::profile) fn transact<T, E: From<StoreError>>(&self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, E>) -> Result<T, E>;
}
pub(in crate::profile) struct Clocks { wall: Arc<dyn Clock> }
impl Clocks {
    pub(in crate::profile) const fn new(wall: Arc<dyn Clock>) -> Self;
    pub(in crate::profile) fn wall(&self) -> &dyn Clock;
    pub(in crate::profile) fn shared(&self) -> Arc<dyn Clock>;
    pub(in crate::profile) fn unix_seconds(&self) -> Result<u64, CryptoError>;
}
pub(in crate::profile) struct Ledgers {
    lists_fetched: ListsFetched<VerifiedListFetch>,
    intro_answers: IntroAnswers<SenderDeviceAddress>,
    rotation_delay: Mutex<RotationDelay>,
}
impl Ledgers {
    pub(in crate::profile) fn new() -> Self;
    pub(in crate::profile) const fn lists_fetched(&self) -> &ListsFetched<VerifiedListFetch>;
    pub(in crate::profile) const fn intro_answers(&self) -> &IntroAnswers<SenderDeviceAddress>;
    pub(in crate::profile) fn rotation_delay(&self) -> RotationDelay;
    pub(in crate::profile) fn set_rotation_delay(&self, delay: RotationDelay);
}
pub(in crate::profile) struct Events { own: EventHub, contact: ContactEventHub }
impl Events {
    pub(in crate::profile) fn at_unlock(database: &Database, account_id: &AccountId) -> Result<Self, StoreError>;
    pub(in crate::profile) const fn own(&self) -> &EventHub;
    pub(in crate::profile) const fn contact(&self) -> &ContactEventHub;
}
```

`Records::database()` hands out the database, which holds the record keys inside and gives none out; it is not a key
accessor. `Profile::rotation_delay` and `set_rotation_delay` stay `pub` and call `Ledgers`. During the waves the four
grouping handles are reached through `Profile::records()`, `clocks()`, `ledgers()` and `events()`; while the field is
still on `Profile` each returns a borrowed view built from it, and when the field moves the accessor returns the owned
handle. A call such as `self.records().database()` compiles in both forms, and helpers keep taking the types of the
store and of `core` (`&Database`, as `Vault` does) and never a handle, so no signature changes between the two.

#### 2.5.3 The files: handles per `impl Profile` file

Appendix E, [E2], maps each of the 65 files of [D1] to the handle or handles it needs, from the reads of the field in
non-test code; [E3] does the same for the 22 other files of the `profile` tree that read a field and for the files
outside it that use `Profile::device()` ([E4]). The totals, over the 61 product files of the 65 (4 are `cfg(test)`
modules): root key 12 files with the 4 outside the 65 that read it (16 in all), device key state 19 and 5 (24), database
35 and 9 (44), clock 5 and 1, ledgers 8 and 3, events 4 and 0, and 15 of the 61 read no field that moves (the rows
marked "Profile only" in [E2]: they read `device_id`, `account_id`, `database_path`, `kdf_cost` or `linking`, or call
other `Profile` methods). The figures of [D3] (22, 18, 49) are greps over the raw text: the root-key grep matches the wrapped
key of the key files in three files, a struct field in one and a test in one, and the device grep misses the reads
through `Profile::device()`. The figures above are the ones the plan uses.

#### 2.5.4 `DeviceSigner`: the inventory of the signing sites of the device key

Appendix E, [E5], lists every place where `sdk` makes the device key sign: 13 call paths in 11 files, with the signing
domain, the typed statement, the refusal in scope today and the method that replaces it. Nine signing domains of the
device authentication key are registered; five are signed with the profile's key (I1 to I5), two are retired and never
signed again, and two are signed with a temporary key of a linking, which is not the device key. The inventory is
what the security-lead signs, with the decision of 2.5.2 that a refusal and the signer are made together.

#### 2.5.5 Holders, escapes and probes

**H1. "A domain module cannot name the root key or the device key."**

Scope. A domain module is any module of `profile` that is not a capability module and not in the lifecycle set.
The lifecycle set is the code that runs before a `Vault` and a `DeviceSigner` exist or that handles the key files:
`open/*`, `create.rs`, `key_unlock.rs`, `stored_seed.rs` (the open chain functions), `key_protection/*`,
`password_change.rs`, `removal.rs`, `held_lock.rs` (the signature pin of `unlock`), the unit tests of the lifecycle
modules (`profile/tests/device_id.rs`), and `authorization.rs` (the password confirmation: it unlocks the key file and
checks that the root key opens the seed of this profile, the same work as `key_unlock.rs`; it reads no `Vault` and takes
the root key from the key file each time). The other holders of a root key outside `Profile` are `mailbox_vault.rs` with
`mailbox_vault/database_vault.rs` (the vault of an embedder, generic over `K: Borrow<RootKey>`) and the new-device draft
(`new_device_draft/secrets.rs`, `carried.rs`, `stage.rs`, `drafter.rs`), which make a key that is not yet a profile's.
The `Vault` claim covers the root key. `Vault::stored_seed` hands the `Seed` to a domain module, and the seed is held by
its own entries of `clippy.toml` (`Seed::from_provisioning`, `Seed::parse_typed`, `Account::seed`,
`DeviceAccount::seed`, `ProvisionedSeed::seed`).

Holder 1, visibility (the first mechanism). `Profile` has no field of type `RootKey`, `DeviceState` or `DeviceAuthKey`.
`Vault.root_key` and `DeviceSigner.state` are private fields of types defined in modules that are not ancestors of any
domain module. A trybuild probe cannot hold this (it compiles an external crate against the public surface of `sdk`,
and the capability types are not public); a probe on a method that does not exist forbids nothing, so none is listed
for `Vault`.

Holder 2, clippy (the third mechanism; needed). Visibility does not hold what is written inside the capability
modules, which is the whole of the escapes below. The `clippy.toml` of `sdk` gains, below the marker, six
`disallowed-methods` entries and no `disallowed-types` entry (the reason follows): a type entry on `DeviceState` needs `expect`s on a struct, `use` items and `const` assertions, which no site kind
admits (`NodeKind::admits`), and widening the kinds is a change of the suppression rule. `DeviceState` is held without
the entry by its private fields (it has no `Clone`, `Debug` or `Serialize`, and `auth_key` is its only key accessor), by
the producers of a `RootKey` that `DeviceState::load`, `load_or_create` and `store_new` need (held by W1 and the method
entries below), and by the `auth_key` entry:

| Method entry | Why | Calls today |
|---|---|---|
| `pigeon_store::device_state::DeviceState::auth_key` | the one source of a `&DeviceAuthKey` that is the profile's | 33 in product code and 64 in tests [E8] |
| `pigeon_crypto::device_auth::DeviceAuthKey::sign` | raw signing of any bytes in any domain, with no refusal | 0 in product code, 3 in tests of `sdk` [E5], which call `re_signed_device_bundle` of the crypto mothers (no `expect`) |
| `pigeon_crypto::local_protection::Unlocked::into_parts` | the way a root key enters `sdk` from a key file with no type spelled at the call | 2: `key_unlock.rs`, `authorization.rs` |
| `pigeon_sdk::profile::key_unlock::unlock`, `pigeon_sdk::profile::create::create`, `pigeon_sdk::profile::key_protection::set_up::write_new_key_files` | the sdk functions that return a `RootKey` to their caller (alone, in a tuple or in the alias `OpenedKeyFile`); `draft_root_key` is on the list already, as the precedent | 6 pins in the lifecycle set: `unlock` in `open/from.rs` and `held_lock.rs`; `create` in `open/from.rs` and `profile/tests/device_id.rs`; `write_new_key_files` in `create.rs` and `key_protection/staged/tests.rs` |

`RootKey` has no type entry (decided in W1, a finding of the security-lead). A reviewed lint-suppression site
(ADR 0002 section 2.4) pins a `disallowed_types` expect only on a `fn`, an impl `fn`, a `let` or an expression, and a
`disallowed_methods` expect only on a `let` or an expression statement (`NodeKind::admits`). The type entry for the root
key needed about 27 expects on `use`, struct, impl, alias, static and const nodes (the fields of `Vault` and
`DatabaseVault`, the draft secrets, an impl bound, the vault alias of a test), for which no site can exist, and widening
the kinds is a change of the suppression rule, which is not taken here. The root key is held without the type entry by
H1 visibility (`Vault` is `pub(in crate::profile)` with a private field and lends nothing), by the assertions of H2 and by
the method entries, which ban every producer of a root key (`into_parts`, `unlock`, `create`, `write_new_key_files`,
`draft_root_key`, `into_attempt`). What it no longer forbids is a new getter that returns `&RootKey` from `Vault` or
`mailbox_vault` (E-a for the root key): that stays with the security-lead lane on key code (finding of medium severity,
recorded, not a regression: on `main` the profile holds the key as a field).

Every call of one of the methods carries `#[expect(clippy::disallowed_methods, reason = "...")]` on its `let` or
expression statement, never at module or file level, so a call outside the reviewed site is red until a reviewed
`expect` is added. Cost today:
54 lines name `RootKey` in 16 non-test files and 8 lines name `DeviceState` in 3 [E8]; after W1 and W2 the product names
`RootKey` in the lifecycle set, the draft, `mailbox_vault` and `vault.rs` only, and `DeviceState` in `device_signer.rs`,
`open/from.rs` (`load_or_create`) and `new_device_draft/stage.rs` (`store_new`); the sdk does not export it (a
trybuild fail fixture holds that). Not entered: the type `DeviceAuthKey` (198 lines in 67
test files name it). A `&DeviceAuthKey` of the profile's has one source, `auth_key`, banned outside `device_signer.rs`
(the other `DeviceAuthKey` values in `sdk` are fresh keys of the draft and test keys); a type or method that names it
cannot be given one. The test code calls `DeviceState::auth_key` in 64 places in 42 files [E8] (12 through
`device_for_test()` in `crates/sdk/tests`, the rest through `Profile::device()`); W2 converts them because
`Profile::device()` goes: a read of the public half becomes `signer().public_key()` and a key reference goes through
one hook, `Profile::device_key_for_test(&self) -> &DeviceAuthKey` under `test-support`, the one test `expect` of the
entry. Each entry has a negative control: `crates/sdk/tests/clippy_controls/` gets a source that calls the method in every shape of `guards-and-source-rules.md` (path, `use` rename, glob, alias, `<T>::`, `Self`,
function value, field type, return type, generic bound; for `RootKey`, which has no type entry, the control source
`forbidden_root_key.rs` holds the `into_parts` shapes only) and, for the `RootKey` producers, the inferred binding with
no type spelled (`let (key, _) = unlocked.into_parts();`, `let (key, database, _) = unlock(..)?;`), compared with the
entries of `clippy.toml` in both directions, as `crates/sdk/tests/clippy_disallowed.rs` does for its entries.

Escapes closed, one line each (E-a to E-f read as written for `DeviceState`, which is held by its private fields and the
`auth_key` entry, and for `RootKey`, which is held by H1, the assertions of H2, the method entries on the producers and
the review; neither has a type entry, see Holder 2):

- E-a. A method of a capability module that returns `&RootKey`, `&DeviceState` or `&Arc<DeviceState>`: no entry
  stops the return type, so it is held by review and, for `DeviceState`, by the fact that a held `DeviceState` signs
  nothing without `auth_key`. One that returns `&DeviceAuthKey`: the body needs a `&DeviceAuthKey`, whose only source is
  `auth_key`, red outside `device_signer.rs`.
- E-b. A `pub(super)` or `pub(crate)` re-export or alias of the key type (`pub(super) use ... RootKey`, `type K = RootKey`):
  held by review; for `DeviceState`, a re-export lends nothing without `auth_key`, red outside `device_signer.rs`.
- E-c. A method that takes a key by reference and returns it inside another type (a tuple, an `Option`, a struct with a
  reference field, a `Box<dyn ...>`): for a root key there is no type entry, so it is held by the assertions of H2
  (`Vault` lends no key and holds no field of another type), the closed list of producers and the review of the
  capability files. For a device key a carrier (a struct with a `&DeviceAuthKey` field, or a getter on `IntroSigner` or the provisioning
  carrier that returns one, the shape `OwnIntroQueue::auth_key` has today) needs the reference from `auth_key`, red
  outside `device_signer.rs`; and after W2 no `sdk` type outside that file holds one (2.5.2).
- E-d. `Deref`, `AsRef` or `Borrow<RootKey>` on a capability type: for `DeviceState` and for the root key there is no
  type entry, so the assertions of H2 hold it: `Vault` implements none of
  `Borrow<RootKey>`, `AsRef<RootKey>` and `Deref` (`capability/vault/tests.rs`). The one existing use is
  `DatabaseVault<K: Borrow<RootKey>>`, a generic bound on the closed list (the type has no `Borrow` impl of its own).
- E-e. A closure that receives the key (`with_key(|key| ...)`): no entry sees the bound, so it is held by the review
  of the capability files (`Vault` has no method that takes a closure over the key) and by the producer entries.
- E-f. `Any` and `downcast_ref::<RootKey>()`: no entry sees the turbofish, so it is held by the review of the capability
  files (no capability type implements or stores `Any`).
- E-g. A read of a private field by a sibling module: a compile error (privacy), no tool needed.
- E-h. A method that returns an opaque `impl Trait` that hides the key from the type but exposes an operation
  (`impl Fn(&Records) -> Result<..>`): that is an operation of the vault and not the key; reviewed with the capability
  modules, which are six small files read at each wave. This is one of the two escapes that stay with review, because
  an operation closure is the shape of a `Vault` method.
- E-i. A key kept alive past the profile by an `Arc` clone: `DeviceSigner` holds the state by value and `Profile`
  holds the handles by value, so there is no `Arc` to clone; a new `Arc<Vault>` spells no key type, so the capability
  modules are the six files the review reads.
- E-j. `unsafe` and `transmute`: `unsafe_code` is forbidden in `sdk`; a deliberate repository writer is a residual
  of ADR 0029 and not a finding.
- E-r. A root key obtained by inference from a reviewed producer, with no line that spells `RootKey`
  (`let (key, _) = unlocked.into_parts();` as `authorization.rs` does today; a tuple or alias returned by `create` or
  `unlock`; the `StagingRecords` closure parameter): each producer is a method entry, so the call is red without an
  `expect`, and `authorization.rs` is in the lifecycle set with its one `expect`. The closure parameter is reached only
  through `write_new_key_files` and `draft_root_key`, both entries. The closed list of sdk items that yield a `RootKey`
  to their caller (return, tuple, alias, closure parameter), with the visibility each has: `create::create`
  (`pub(super)`), `key_unlock::unlock` with `OpenedKeyFile` (`pub(super)`), `set_up::write_new_key_files` with
  `StagingRecords` (`pub(in crate::profile)`) and `set_up::draft_root_key` (`pub(crate)`). A visibility cannot name the set of
  lifecycle modules, so it bounds and the entry holds: W1 narrowed `write_new_key_files` and `StagingRecords` to
  `pub(in crate::profile)` (`draft_root_key` stays `pub(crate)`: `new_device_draft` calls it). `RootKey` has no type
  entry, so a new item that yields a key (a new producer or a getter in the lifecycle set) is red only when it calls an
  entry above; any other one is held by review (the security-lead lane on key code, as Holder 2 states for E-a) and
  joins the list in the same change with its visibility.

**H2. "The capability types leak no key and are not copied."**

Holder. No `Debug`, `Display`, `Serialize`, `Clone` or `Copy` on `Vault`, `DeviceSigner`, `PermittedSigner` and the
intro signer, and no `Default`; the key bytes they own are the fields `RootKey` and `DeviceState`, which zeroize on
drop in `pigeon-crypto` and `pigeon-store`. Two kinds of proof, each compiled:

- *The traits.* One assertion per type and per trait with the `assert_not_impl!` macro defined in
  `crates/sdk/src/profile/capability/tests.rs` (one definition, shared by the capability tests; the linking tests keep
  their own copies): in `capability/vault/tests.rs` for
  `Vault`, in `capability/device_signer/tests.rs` for `DeviceSigner`, `PermittedSigner`, `IntroSigner` and
  `SendingDevice` (the core carrier of the device key), and for each field type that holds key bytes: `RootKey`
  (probes exist in `crypto/tests/ui/fail/root_key_*.rs`; the assertion in `sdk` adds the view from `sdk`),
  `DeviceAuthKey` (`device_auth_*.rs` the same) and `DeviceState`, which has no probe or assertion today and gets all
  of them. The `Serialize` and `Deserialize` assertions name `serde::Serialize` and `serde::Deserialize`; `serde` is not
  in `[dependencies]` of `sdk` (so product code cannot write a derive or an impl), and it was added by PS-1621 to
  `[dev-dependencies]` of `crates/sdk/Cargo.toml` with a comment that says it is there for the assertions and the
  probes only, as `crates/crypto/Cargo.toml` does (a gate file: a hunk for the security-lead; ADR 0004 names no rule
  on `serde` for `sdk`, and W1 runs `just guards` to confirm). Without it the assertion does not compile and a probe
  fails on `E0433` (an unresolved crate), which proves nothing; with it the probe fails on `E0277` (the trait bound),
  and its `.stderr` names the trait. The compiler answers: a `derive` or an `impl` in any module or crate of the build
  shows here. The assertions on `DeviceState` and on `RootKey` need no `expect`: neither type has an entry.
- *The fields.* A field-bound assertion, as `root_key_is_zeroize_on_drop_heap_storage` is in
  `crates/crypto/src/local_protection/key_material.rs`: it destructures the struct without `..`, so a new field or
  another field type does not compile. In `capability/vault/tests.rs`:
  `const _: fn(Vault) -> RootKey = |Vault { root_key }| root_key;`; in `capability/device_signer/tests.rs`:
  `const _: fn(DeviceSigner) -> DeviceState = |DeviceSigner { state }| state;` and, for the carriers,
  `const _: for<'a> fn(PermittedSigner<'a>) -> (&'a DeviceSigner, AccountId, DeviceId) = |PermittedSigner { signer,
  account_id, device_id }| (signer, account_id, device_id);` and the same for `IntroSigner` (three fields, no `..`); in the tests of `crates/store/src/device_state.rs` (a file W2 adds to its paths):
  `const _: fn(DeviceState) -> (RegistrationId, DeviceAuthKey) = |DeviceState { registration_id, auth_key }|
  (registration_id, auth_key);`. The two crypto types are bound to their zeroizing storage where they are defined
  (`RootKey` by the test above; `DeviceAuthKey` by `device_auth_key_is_zeroize_on_drop_heap_storage` in
  `crates/crypto/src/device_auth.rs`, which binds the hand marker to the field type `CurvePrivateKey` the same way). `DeviceState`
  has no `ZeroizeOnDrop` of its own and gets none: the destructuring shows that its only secret field is
  the zeroizing `DeviceAuthKey`, and dropping the state drops it. A copy of the key bytes into a `[u8; 32]` or a
  non-zeroizing wrapper in `Vault` changes a field type and does not compile.

A trybuild probe where a type is `pub`: the intro signer only, as `crates/crypto/tests/ui/fail/record_keys_*.rs`:
`intro_signer_{clone,copy,debug,display,default,serialize,deserialize}.rs`, each failing on the trait (`E0277`), with the
compiling control `intro_signer_names_the_type.rs` that names it and calls a typed method.

Escapes closed, one line each:

- E-k. A `derive` on the capability: the assertion for that trait fails to build.
- E-l. A hand `impl` of one of the traits, in any module or crate: the same assertion, because the blanket and the trait
  impl both apply and the path is ambiguous.
- E-m. A marker impl on a field type (`impl Debug for RootKey`): the assertion on the field type, and the probes in `crypto`.
- E-n. A wrapper type that derives the trait over a capability: the derive needs the capability to implement the trait
  (a bound), so it fails to compile; a wrapper that derives it over a reference copies the reference, not the key.
- E-o. A `Deref<Target = RootKey>` or `Deref<Target = DeviceState>` to the key: E-d of H1.
- E-p. A clone through a shared reference (`(&vault).clone()`): there is no `Clone`, so the call copies the reference
  only, and the assertion holds that no `Clone` is added.
- E-q. A `Serialize` impl: in product code of `sdk` the trait cannot be named (`serde` is a dev-dependency); in a test
  module the assertion fails; on a field type in another crate it is E-m.
- E-s. A field changed to a copy of the key bytes (`Vault.root_key: [u8; 32]`, a non-zeroizing wrapper): the
  field-bound assertion does not compile.

**H3. "A removed device signs nothing with its device key" (the type rule of 2.5.2).** Holder: `DeviceSigner` has no
signing method; every signing method is on `PermittedSigner` (taking `self`) or on the `IntroSigner` made from it; the
only constructor is `Profile::permitted_signer`, an `impl Profile` block in `device_signer.rs` that reads the refusal
and the signer from the same `self`; `PermittedSigner` has a private field, no `Clone`, `Copy` or `Default`
(assertions of H2). `DeviceState::auth_key` is banned outside `device_signer.rs` and `DeviceAuthKey::sign` in `sdk`
(H1, holder 2), so there is no other way to get a signature out of the device key. The refusal itself is the
`SendPermit` of ADR 0027 section 2.4 (private field, no constructor outside `crate::mailbox_vault`, its existing
compile-fail probes), and `permitted_signer` is its one caller in the signing path. Proof, compiled: a signature pin
for every method, in `capability/device_signer/tests/permitted.rs`: a function generic over `'a` that holds one
`let _: fn(PermittedSigner<'a>, ..) -> .. = PermittedSigner::method;` for each method (the lifetime belongs to the
`impl`, so a `const` with `for<'a>` does not compile). A method that does not take `self` by value, or that changes its
parameters or its result, does not coerce and does not compile. The behaviour test of each flow,
`<flow>_signs_nothing_for_a_removed_device`, drives a removed profile through the flow and checks that no signature
exists; it is evidence of behaviour and no longer the holder of the type rule, since a flow refuses earlier than the
method.

Escapes closed, one line each:

- E-t. A refusal of profile `a` spent on the signer of profile `b` (`a.refuse_sending_when_removed()?` then
  `b.signer().device_bundle(..)`): no signing method takes a refusal, and `permitted_signer` reads both from one `self`.
  `SendPermit<'a>` binds a borrow and not the profile, which is why the signing methods do not take it.
- E-u. A discarded refusal (`let _ = refuse...`, a `_permit` parameter that is not passed on): there is no separate
  refusal to discard; a `PermittedSigner` dropped unused signs nothing, and its `#[must_use]` flags a call that drops
  the `Ok`.
- E-v. One refusal, two signatures: `PermittedSigner` and `IntroSigner` have no `Clone` or `Copy` (assertions), and the
  signing methods take `self`.
- E-w. A signing call added to `DeviceSigner` itself, or in another type of `device_signer.rs`, outside `impl
  PermittedSigner` and the intro signer: held by review of that one file, read at W2 and at every later change to it.
  `DeviceSigner` has `new`, `registration_id` and `public_key` only, so a signing method is a visible hunk. This is the
  second escape that stays with review.

**Probes that `trybuild` can build** (the public surface of `sdk`; the existing driver in `crates/sdk/tests/ui`, each
with its compiling control):

| Probe | Shows | Control |
|---|---|---|
| `fail/profile_signer_is_crate_private.rs`: `profile.signer()` from an external crate | the path to the signer is closed beyond `sdk` | `pass/profile_public_key_is_readable.rs` (exists) |
| `fail/profile_permitted_signer_is_crate_private.rs`: `profile.permitted_signer()` from an external crate | the only way to sign is closed beyond `sdk` | the same control |
| `fail/intro_signer_{clone,copy,debug,display,default,serialize,deserialize}.rs` | the pub intro signer leaks and copies nothing; each fails on the trait | `pass/intro_signer_names_the_type.rs` |

`fail/profile_device_is_crate_private.rs` is deleted in W2: a probe on a method that does not exist forbids nothing, and
the two probes above replace it. The `fail/` probes on `OwnIntroQueue::auth_key` and `OwnIntroQueue::intro_signer` go
in W2 with the accessors, for the same reason. No probe is listed for the claim "a domain
module cannot name the key" (inside `sdk`, not buildable) or for `Vault` (no public path to name).

**Acceptance.** The security-lead accepts H1 to H3 and signs the inventory of [E5] in a note `HOLDER ACCEPTED` before
the pilot starts. The accepted holder is the six method entries
with their controls,
the closed list of root-key producers, the assertions of H2 (traits and fields), the signature pins, the carrier list
and the capability files read at each wave.

#### 2.5.6 The path beyond `sdk`

`Profile::device()` has been `pub(crate)` since the change that closed the gap (probe
`crates/sdk/tests/ui/fail/profile_signer_is_crate_private.rs`, control `profile_public_key_is_readable.rs`). `Profile`
has `pub fn device_public_key()` (the public half) and, under the `test-support` feature that only a `[dev-dependencies]`
entry may enable, `device_for_test()`. The design replaces `device()` by `Profile::signer() -> &DeviceSigner`, also
`pub(crate)`, with `Profile::permitted_signer() -> Result<PermittedSigner<'_>, SdkError>` beside it, and
`device_for_test()` by `device_key_for_test()` (H1, W2). W2 adds one more test entry point under the same feature,
`intro_signer_for_test()`, which makes the refusal of `permitted_signer` and returns an `IntroSigner`. No key accessor becomes `pub` for the adapter
move (section 2.4).

#### 2.5.7 The waves and the decision at the pilot review

The waves move one field family each. The points are estimates from the measures of Appendix E, at the scale of the
rest of this page; a work item whose measure at the start is above 8 is split, as the record backend work is.

| Wave | Content | Product files | Test files | Sites | Points |
|---|---|---|---|---|---|
| Pilot | `capability/` with `Records` and `Events` over `directory` (10 files, 707 code lines); the accessors `records()` and `events()` | 10 | `directory` tests | 21 `database` and 2 `events` sites in `directory` | 5 |
| W1 `Vault` | `root_key` leaves `Profile`; 15 methods and 3 cfg(test) hooks; `authorization.rs` joins the lifecycle set; the four `RootKey` method entries (`into_parts` and the three producers) with their controls, the inferred bindings among them, and no type entry; the assertions of H2 (traits and fields); `blob_probe` hook | 16 [E2, E3] | 8 | 28 (product files and their inline tests), 12 (test files) | 5 |
| W2 `DeviceSigner` | `device` leaves `Profile`; `device_key_for_test`; 14 signing sites in 12 files; `PermittedSigner` and `permitted_signer()`; the carriers go (`OwnIntroQueue` loses its key, the intro port methods take the `IntroSigner`); the `auth_key` and `DeviceAuthKey::sign` entries with their controls (no type entry); the field-bound test in `store`; the signature pins; `Profile::device()` becomes `signer()`; the 13 files outside `profile` [E4]; the reviewed-site `expect` of `first_records` moves into `DeviceSigner::first_records` (a gate hunk for the security-lead) | 24 in `profile`, 13 outside, 6 carriers | 42 files with 64 test sites [E8] | 13 signing, 13 public key, 10 registration id | 8 |
| W3 `Records` | `database` leaves `Profile`; `transact`; `Profile::records()` returns the owned handle | 44 | 39 | 113 (product files and their inline tests), 90 (test files) | 3 |
| W4 `Clocks`, `Ledgers`, `Events` | the three fields leave `Profile`; `rotation_delay` and `set_rotation_delay` stay `pub` and delegate | 6 + 11 + 4 | in W3's count where shared | 14 + 16 + 4 | 2 |
| W5 close | dead accessors and test hooks removed; the documents that name `device()` | `profile.rs`, the probes | none | | 3 |

Total of the waves after the pilot: 21 points in five changes, none above 8 (W2 is the heaviest: if its measure at the claim is above 8 it
is two changes in this order: the reads, `signer()` and the test conversion first, with `device()` kept for the signing
sites; then the signing sites, the carriers, the intro port change, the removal of `device()` and the clippy entries of
the two methods). It replaces the earlier estimate of 35
by domain (section 3): that plan re-homed methods domain by domain and could not seal a key before its last domain.
W1 and W2 are independent of the grouping handles: they carry the two claims and take `&Database` as the store
argument, so they do not wait for the types of the pilot. The order is the pilot, W1, W2, W3, W4, W5; W3 and W4 may swap.

**Gate files and gate shapes of W1 and W2** (each hunk is read by the security-lead, `review.md`, "Gate files"). W1
changes `crates/sdk/clippy.toml` (four `RootKey` method entries), `crates/sdk/Cargo.toml` (the
registration of the control source), `crates/sdk/tests/clippy_controls/` and
`crates/sdk/tests/clippy_disallowed.rs` (the controls and their comparison with the entries). W2 changes the same four
files (the `auth_key` and `DeviceAuthKey::sign` entries and their controls) and
`crates/store/src/device_state.rs` (the field-bound test). Each new item-level `#[expect(clippy::disallowed_*)]` is a
gate shape, and the change names them in its submit. W1 lists those on `into_parts` (`key_unlock.rs`,
`authorization.rs`) and on the three producers (their callers in the lifecycle set), each with its row in
`tools/guards/keylint/suppression-sites.txt`. W2 lists those on `auth_key` (the one private key reader of `device_signer.rs`, which `device_key_for_test` also
goes through) and the `expect` of `first_records` named in the W2 row; there is none on `DeviceAuthKey::sign`, because
the three tests that signed with it call `re_signed_device_bundle` of the crypto mothers.

**Criteria at the pilot review** (the security-lead reads the pilot diff and the capability files; the producer decides
with the numbers the pilot report states):

1. The `sdk` nextest count and every assertion of the tests of `directory` are unchanged, and no `#[allow]` or `expect`
   is added outside the list of H1.
2. The six capability files hold no accessor of any visibility that returns a key or a key state (H1), and the
   assertions of H2 exist for every capability type the pilot made.
3. The report states, for `directory`: files and lines touched, the sites moved (21 `database` sites and 2 `events` sites
   at the base), what read better and what did not, and the new size measured with `tools/refactor/loc.py` (the 707 of
   [D4] is the figure before the trust rules leave `directory`).
4. W1 and W2 are scheduled when 1 and 2 hold. W3 and W4 are scheduled only when 3 shows that the grouping handles narrow what
   a module reads or clarify ownership; if they do not, the four grouping handles stay on `Profile`, W3 and W4 are
   dropped, and this section records the pilot as the reason. W5 follows whichever waves are scheduled.
5. If a pilot finding shows that `Vault` or `DeviceSigner` cannot meet H1 to H3 in the shapes of 2.5.2, W1 and W2 are
   redesigned with the security-lead before any code.

**Verdict of the pilot review.** W1 and W2 are released (criteria 1 and 2 hold). W3 and W4 are stopped by criterion 4: `Records` and `Events` narrow nothing a module reads, so the four grouping handles stay on `Profile` and the pilot views are reverted.

Not decided: public domain handles such as `profile.sessions().send(..)`; the public API belongs to the design of the
client.

#### 2.5.8 The profile module map and the open chain

`crates/sdk/src/profile.rs` points here for what it no longer carries in its module doc. The map below is the one the
code is compared against: the folders are the output of `ls -d crates/sdk/src/profile/*/` (15), the root files of
`ls crates/sdk/src/profile/*.rs` (31: 27 product files and the 4 test files `tests.rs`, `sharing.rs`,
`test_environment.rs`, `test_mailboxes.rs`). A root file `x.rs` is the module `x`, with the folder `x/` when it has one.

**The open chain.** `Profile::open_or_create` (ADR 0002 section 2.1.1; ADR 0002; ADR 0008) runs four steps in this order
(`open/from.rs`):

1. No `<db>.rootkey` yet: a new root key is made under the password, hedged with the account's seed (ADR 0013 row 3), at
   the tier of the first-run selection (ADR 0008 section 2.3 rule 3, `key_protection`): T1 through the attempt list and
   the OS credential store when it answers, else T2. The database key is made and wrapped under it, the key file is
   written, and only then is the database file created: a database without its key file could never be opened again.
2. A key file exists: the root key is unlocked by the kind of the key file (the password, Argon2id, ADR 0002, and on T1
   the factor of the store), the parameters are raised and the key file rewritten when the machine allows it (ADR 0002
   section 2.5), the database is opened with the database key that the root key opens, and once the open is decided
   the attempt list of the path is cleaned up (ADR 0008 section 2.10).
3. The profile is bound to the account of the seed (ADR 0001, the sealed seed): a new profile holds the account id and
   the seed sealed under the root key from its first moment (one transaction, ADR 0001), and every open after it checks
   them. A seed of another account is `ProfileError::AccountMismatch`, before anything is sent to a node, so the device
   key and the published prekeys of one account never run under the identity of another. `Profile::open_existing_in` takes the
   password only and opens the sealed seed instead (`stored_seed`).
4. Only then is the `DeviceState` read from the database, or drawn and written on the first use (ADR 0025 section 10): the
   registration id and the device authentication key of the bundles. The binding comes first, so a refused seed leaves
   no device state behind.

The key files go through the store's `FileSystem` port, and the memory reading and the clock through the crypto crate's
ports, so a test can make a write fail or force a raise (`Profile::open_in`). The password arrives as bytes and goes
straight into the zeroizing `Password` type; the profile module never copies, logs or stores it. A wrong password and an
edited key file are one error on purpose (ADR 0002).

**The order of the domains**, lowest first: `directory`, `devices`, `sessions` (the code maps each row of the
state tables to its function). A module of a domain imports its own domain and the domains below it, never one above:
`directory` imports neither `devices` nor `sessions`, and `devices` does not import `sessions`. What two domains share
lives in the lowest domain that needs it (the sender address of a grant in `directory/address.rs`), and a rule that
reads a higher domain is in that domain (the own half of the deletion of revoked rows, `devices/own_revoked_rows.rs`;
the answer to an intro message, `sessions/intro_answer.rs`). Test support that more than one domain needs is at the
profile level (`test_mailboxes.rs`). `key_protection`, `pending_publication` and `prekeys` stand outside that order: they import no
domain (`prekeys` imports `pending_publication`, which never imports `prekeys`) and no domain imports them (a search of the `super::` and `crate::profile::` imports of the product files finds none).

**The folders**, one line each:

| Folder | Kind | What it holds |
|---|---|---|
| `directory/` | domain, lowest | the contacts, the accepted correspondents, their trust, the notice of a removed contact device and the deletion of the session rows and grants of a revoked contact key |
| `devices/` | domain | the devices of the own account, their observed set, standing and exits, and the write grants with the one grant gate (`devices/grants/gate.rs`) |
| `sessions/` | domain, highest | the session rows, the send path (`device_send`), the receive path (`first_message`) and the answer to an intro message (`intro_answer.rs`) |
| `open/` | lifecycle | every entry that opens, creates or checks a profile, and the one function under them (`from.rs`) |
| `key_protection/` | lifecycle | how the root key of the profile is protected (ADR 0008) |
| `pending_publication/` | lifecycle | the publication of a linked device's bundle and one-time prekeys, kept so that a stop in the middle can be finished, and the refill, custody ledger and retired list of the one-time pool |
| `prekeys/` | lifecycle | the rotation of the own static prekey pair, the held private prekeys and the publication status, with the one entry `keep_prekeys` of the receiver |
| `own_recheck/` | facade | the profile side of the periodic re-check of the own device list: the production draw (`draw.rs`) |
| `tests/` | test code | the unit tests of the profile as a whole |
| `activation_records/`, `environment/`, `error/`, `linking_send/`, `sibling_grant_send/`, `transaction/`, `wall_clock/` | test code | the tests of the root file of the same name |

**The other root files**, by group (the root files that have a folder above are described there): lifecycle: `open_mode`,
`create`, `exists`, `key_unlock`, `stored_seed`, `environment`, `error`, `held_lock`, `password_change`, `removal`;
parts that several domains use: `authorization`, `claims`, `activation_records`, `transaction`,
`wall_clock`, `vault`; flows across domains: `linking_route`, `linking_send`, `sibling_grant_send`; the maps of the three
domains: `directory`, `devices`, `sessions`; test code: `tests`, `sharing`, `test_environment`, `test_mailboxes`.

**The two draw adapters.** `own_recheck/draw.rs` and `devices/rotation_schedule.rs` are the two product adapters of
`uniform_below`, and their failure policies differ on purpose: the re-check trait (`UniformDraw::below`) has no error
channel, so a failed draw is the last value of the range with a warning (the longest interval, never a shorter one than
the settings allow), while the rotation delay (`DelayDraw::below`) returns the error and the transaction of the
observation rolls back, because a substituted value would be a delay outside the setting of decision Q12. Each module
doc states its own policy.

#### 2.5.9 The profile format record and the absence rule

**The record.** A profile database holds one record, `profile.format`, whose value is exactly one byte: the format
number this build writes and opens (`1`). `Database::create` writes it as the first row of the new file, in its own
transaction, after the record set of ADR 0002 section 2.12 verified. `Database::open` requires it after the same
verification and before any other record is read. A missing record is `ProfileFormatError::Missing`; any other number,
or a value of another length, is `ProfileFormatError::Unknown`. Both refuse the open, and neither writes, repairs or
migrates anything. The generic writers and removers of `Database` and `Transaction` refuse the name
(`ProfileFormatError::ReservedRecordName`), so only the creation writes it.

**The rule.** Every new required record states, in the module that owns it and in the ADR that introduces it, how its
absence is handled: refused at the open (the profile format record), or created at the first use with a named
default, or an optional record whose absence is a normal state. A required record that no open checks is a defect of
the change that adds it, found at review. There is no third answer such as "a missing record is read as an empty one"
for a record the rules need.

**No migration, no old format.** There are no users yet (user decision): a database without the format
record or with another number is not opened, no converter reads it, and the fixtures of a changed format are
regenerated. A migration step is designed together with the first format change that has a profile to keep, and it
is a change of its own that amends this section.

### 2.6 `store` may depend on `core`; a verdict token that only `core` mints

**Decision.** One new internal edge, `store -> core`. A rule that decides is a pure function in `core` that returns a
verdict; the record writer in `store` takes the verdict, never the facts. Without the edge `store` would accept any
trust or rotation transition its caller writes.

**The token.** A `core` type with private fields and no public constructor, no `Default`, no `Clone` and no
`Deserialize`, marked `#[must_use]`, made only by the `core` function that decides. **It carries its subjects** (typed
values of `core`: the contact account of a trust verdict; for a rotation verdict the networks whose schedule it changes,
a clamp of a mailbox that no longer holds an own mailbox included), **the bytes of the whole record the verdict was
decided from, the transition and the next state of each subject.** The writer in `store` takes it by value, takes no
second name or network argument, and applies exactly the transition the token names as a compare-and-swap against the
carried bytes. The trust record has one name per account, derived from the subject with the one name function of its
module, so a verdict decided for one account cannot be applied to the record of another, whatever bytes both records
hold. The rotation record is one record for all networks, `own.rotation_mark.v1`: the writer requires the stored bytes
to equal the carried bytes and replaces only the schedules of the subjects, so a verdict that completes the round of
network A leaves the schedule of network B as it was, also when both schedules are equal byte for byte. Tests hold it:
the trust token of A applied to B, whose record holds the same bytes, is refused and nothing is written, and the same
token applied to A writes (the control); the completion of A writes A and leaves B byte for byte, the same verdict
applied after another write to the record is refused and nothing is written. A stale verdict fails closed with the
changed error that exists today. This is the pattern of `ObservedTransition` in `crypto`. The token proves where the
decision came from; the facts still come from the loads of `sdk`, and the compare-and-swap is what holds a wrong load.
A compile-fail probe from `store` and from `sdk` shows that the token cannot be built outside `core`. The sealed round
of the rotation is a second value of the same shape, `DueRound`: only `due` makes one, it carries no record bytes, and
`complete` takes it by value, so one round completes once; each step decides against the record read in its own
transaction, so a handle whose seal was not applied is refused.

**Graph.** `core` reaches neither `store` nor `net`, so there is no cycle. The closure of `store` becomes `core`,
`crypto`, `platform`, `proto` (today `crypto`, `platform`, `proto` [C6]), and `image` as well as soon as `core`
depends on it: the edge `core -> image` is allowed and has no dependency, so the closure of the edge table (`ALLOWED_EDGES` of `tools/guards/metadata_check.py`) already lists `image` in the closure of `core` and so in that of `store` once its edge is
declared, and `cargo tree` lists it with the first use of the codec. `image` is pure computation on bytes
and depends on no internal crate (ADR 0017 section 2.8), so `store` gains no I/O and no platform path. The consequences
for the rules of ADR 0004 section 13.3: rule 7 ("only `core` has an edge to `image`; no other closure contains it
except `sdk`'s") is rewritten to "no closure contains it unless the crate reaches `core`; `node`'s does not", and the
guard test `Graph.test_image_is_a_leaf_that_only_core_depends_on` (`tools/guards/tests/support/metadata_check_units.py`) stops asserting that
the closure of `pigeon-store` lacks `pigeon-image`. Rule 3 is reworded (`store` reaches `core` only through rule 10 and never reaches `sdk`); rules 5 and 6 hold
unchanged apart from the text on adapters in rule 6. The closure of `node` does not change.
The edge is declared by one change: the table of ADR 0004 section 3 and `ALLOWED_EDGES` of `tools/guards/metadata_check.py` are compared by a test,
so both change together and in no other change. The first verdict that `store` takes adds the dependency itself, so no
dependency exists before something uses it. It has the shape that `core -> image` has (an allowed edge
in the table and in `ALLOWED_EDGES`, the dependency with the first use): until that verdict, the closure of the edge table lists `core`
in the closure of `store` and `cargo tree` does not.

### 2.7 The web client is out of scope now; what stays ready

**Decided by the user.** No web work now: the focus is native, and the code is kept ready for a later
web client. The storage backend must be swappable (SQL to Mongo or to any other), so the store trait is built now and
not at the web adapter. The web-store spike is dropped. The rest follows the security-lead picks of section 2.

**Not built.** Any web adapter or web-store code. `Profile` and the trait stay synchronous (section 2.1,
"Synchronous"), so the web backend is the OPFS one named there and no asynchronous `Profile` is planned. ADR 0005 stays
as it is: the web stays in v1 behind its gates, and none of them is worked now. Its gate G4 now reads "behind the
record backend trait of `store`".

**What stays ready.**

1. The record backend trait with its durable-commit rule (section 2.1), so a web backend is a crate of its own that
   passes the same suite and is judged by the same rules.
2. Ports in `sdk` with no `libp2p` type in the domain code and the adapters in a crate of their own (section 2.4):
   a web client links `sdk` without the native transport; the workspace `libp2p` features are native ones (`tokio`,
   `tcp`, `quic`, `noise`, `yamux`, `request-response`, `identify`, `ping`, `macros`, `ed25519`) [C7].
3. Platform `cfg` only in `platform` and `win32`, and none in `store` or `sdk` (ADR 0004 section 13.2).
4. The clock injected through `platform` (ADR 0004 section 4), the one place with the browser clock.

A web client adds its backend crate and its adapter crate as siblings; the domain code of `sdk` does not change. The
selector of its backend and its profile lifecycle are the work of the change that builds it (section 2.1, "The set of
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
| Keep one `Profile` | Leaves 16 files able to unseal with the root key and 24 able to read the device key state, 5 of them to sign with it ([E1]); every new rule adds one more `impl Profile` file. |
| Handles moved domain by domain (the plan of the first version of this section) | A key field stays readable by every domain until the last domain has moved, so the claim holds only at the end, after the full cost (section 2.5). |
| The `SendPermit` as an argument of each signing method (the first version of this design) | The permit binds a borrow and not a profile: a refusal of one profile compiles against the signer of another, and a method that ignores the argument stays green (`_permit`). `PermittedSigner` makes the refusal and the signer together and has no argument to ignore. |
| A profile identity inside `SendPermit` | Changes ADR 0027 section 2.4 for every send; two of the three mints belong to vaults that are no profile. |
| Public domain handles now | The public API belongs to the design of the client. |
| `Box::leak` the profile to a `&'static` | The root key is never zeroized, the file lock is never released and the profile cannot be reopened. |
| A self-referential struct (`ouroboros`, `self_cell`) | Needs `unsafe` inside a new dependency of the crypto-adjacent closure; the workspace forbids `unsafe`. |
| Make `Profile` `Sync` (a `Mutex` instead of the `RefCell`) | Touches the 65 files that implement `Profile`, and a `Messenger` future would still hold a guard across awaits; it widens the exposure of the secrets to every thread and contradicts section 2.1. |
| `Arc<Mutex<Profile>>` with one blocking task per operation | A `Messenger` holds `&Profile` across awaits, so it does not compile, and the secrets would move between pool threads. |
| A generic `execute(FnOnce(&Profile))` on the handle | Gives every caller the profile and voids the claims of `Vault` and `DeviceSigner` (section 2.5); the command set is closed on purpose. |
| A multi-thread runtime, or a thread per operation | Two readers of one mailbox break rule A1 (one cursor, one linking state). |
| An awaited send on the command queue | Every waiter holds its plaintext outside the bound; `try_send` and `Busy` make the bound hard (section 2.9). |
| The re-check only between commands | A long `receive` starves it and a removed device keeps sending past the schedule of ADR 0027 open point O1. |

### 2.9 The owned handle: the owner thread

`Messenger` and `Receiver` borrow `Profile`, and `Profile` is `Send` but not `Sync` (its `Database` holds a `rusqlite`
connection and a `RefCell`), so a `Messenger` future is not `Send`: no `tokio::spawn`, no async function of the Node
binding and no task of the desktop client can run one. Section 2.1 keeps `Profile` synchronous, so the answer is an owner,
not a `Sync` profile. `pigeon_sdk::Handle` is that owner: one concrete type, not generic over the connector, that
`sdk-node` and the client hold. The compile-fail cases `profile_is_not_sync`, `messenger_is_not_send` and
`receiver_is_not_send` keep the premise true.

**Thread.** `Handle::spawn` starts one OS thread named `pigeon-sdk-owner` per profile, with a `current_thread` tokio
runtime. The closure `open` runs on that thread and builds the `Profile` there, so the profile never crosses a thread; a
password that `open` holds moves with it once, so the caller keeps it in a wiping type. Only the closure, the connector,
the clock and the ends of the channels move, once, at spawn. The thread then makes the `Messenger` over the profile as
a local of one function and keeps every `Receiver` in a `Session` that borrows it, so the borrow checker orders their
drops and no `unsafe` and no self-referential type is needed.

**Commands.** The `Handle` holds a bounded `mpsc::Sender` of a closed `Command` enum, and each command carries a oneshot
for its reply. There is no accessor for the profile, the messenger or a receiver and no closure that runs on them, so the
set of things a caller can do is the set of variants. Execution is serial, in arrival order: rule A1 of ADR 0025 section
2.8.4 (one reader, one cursor, one linking state), one `SQLCipher` connection and the `&mut Receiver` borrow all need it.
Every `Messenger` operation is a command that calls the same method with the same arguments, so `refuse_when_removed`
and the send permit are the ones of the messenger, and the error is the one it returns inside `HandleError::Sdk`:

| Command | Calls |
|---|---|
| `contact_card`, `add_contact`, `confirm_senders`, `rotation_status` | the `Messenger` method of that name |
| `publish_inbox` | `Messenger::publish_inbox`; the `Receiver` it returns stays on the thread and the caller gets a `ReceiverId` |
| `send`, `accept` | `Messenger::send` and `accept` on the receiver the id names; the plaintext is passed as a slice, never copied |
| `run_due_rotations` | `Messenger::run_due_rotations` with the grant queue that belongs to the thread (a `GrantQueue` is not `Send`, so it is not a parameter) |
| `start_own_list_recheck`, `stop_own_list_recheck` | the re-check of `Messenger::own_list_recheck`, run beside the commands |
| `linking_status`, `cancel_linking` | the linking state of the profile reduced to a view and to one wipe (`cancel_linking` also ends the live offer and the sent one, see "Linking"); no guard and no `&OwnLinking` crosses |
| `link_offer` | `ExistingDevice::offer` (E1 to E7) on the profile's one linking state, dialled with the connector of the thread |
| `link_confirm` | `LinkingOffer::confirm_displayed_match` or `confirm_typed` (E8) on the offer the id names |
| `link_send` | the gate (`Profile::authorize`) and then `Profile::send_linking` (E9), in one command; the `UserAuthorization` never leaves the thread |
| `link_confirm_account_number` | `PendingLinking::confirm_account_number` (A6), for the offer whose account was sent |
| `link_apply_reply` | `ExistingDevice::apply_reply` (step four, A9), built from the own records like the command line builds it, over the directory of the node the roles name (`roles.named()`, class N; ADR 0021 section 2.13.1), never the node of the own mailbox, which must not learn the account |
| `poll`, `receive` | `Receiver::poll` and `receive`, read in the form that hands the outcome out (see "Caller cancels"); `receive` takes a wait of at most `MAX_RECEIVE_WAIT` |
| `poll_linking`, `confirm_delivered`, `last_mailbox_error`, `last_intro_error`, `close_receiver` | the `Receiver` method of that name |

The two rotation drivers that take a future (`run_rotations_while_unlocked` and `run_with_rotation`) are not commands:
a front end calls `run_due_rotations` at the open and on every `ROTATION_TICK` while the profile is unlocked.

**Receiver ids.** A `ReceiverId` is opaque and `Copy`. Its two numbers are a process-wide counter of owners and a counter
of this owner, which is advanced with `checked_add`; neither is ever reused, so an id never names the receiver of
another network and an
id of another handle names nothing. `publish_inbox` checks `ReceiverExists` (one live receiver per network, rule A1) and
`ReceiverLimit` (at most `MAX_NETWORKS` live receivers) before it connects to any node, so a refusal costs no network
work. A `publish_inbox` whose caller stopped waiting still completes, and its receiver is closed, not kept under an id
nobody holds.

**Linking.** The existing device's side of device linking (spec section 3.2, steps 2 to 4; ADR 0025 sections 2.7 and
2.8) is five commands, in the order of the flow: `link_offer` (the pasted code, answered with an `OfferId` and the check
code of the fetched bundle), `link_confirm` (the answer to the check code: `DisplayedMatch` or the typed code), `link_send`
(the password of the gate; answered with the `ProvisioningReceipt`), `link_confirm_account_number` (the yes to the account
number, `false` when the linking is over) and `link_apply_reply` (step four; `None` while no confirmed reply is held, with
no node dialled). The behaviour is that of the direct API, which is the reference: the same checks, the same errors
(`LinkingError` inside `HandleError::Sdk`, `SendError` as `HandleError::Send` (over; after a transport error in the put
the account may have reached the new device), `StepFourError` as `HandleError::StepFour`,
the gate's `ProfileError` as `HandleError::Gate`), the same receipt, number and listing. That equality is tested against
real nodes, the same scene once through
the direct API and once through the handle, in `crates/libp2p-client/tests/it/handle/linking.rs`.

- *One live offer, named.* The thread holds one offer slot. A `link_offer` while it is full, or while the account of the
  last offer was sent and its linking still runs, is refused with `LinkingError::LinkingInProgress` before any node is
  dialled. An `OfferId` is minted by the owner thread alone, carries the number of that thread as a `ReceiverId` does,
  counts
  with `checked_add` (the last id is given once and the next `link_offer` is refused with `OfferLimit`, never wrapped), is
  never reused, and has no constructor from numbers, so the id of one handle is `UnknownOffer` on another. Without the name,
  a late command of an offer that was cancelled would reach the next offer, whose check code the user never compared (E8).
- *An id is compared before anything is taken.* A stale or wrong id is `UnknownOffer` and touches nothing: the live offer
  stays as it is. The thread keeps `sent`, the id of the offer whose account was sent, from a successful `link_send` until
  the linking ends (applied, refused, cancelled, expired, or the thread ends); `link_confirm_account_number` and
  `link_apply_reply` carry that id, and a mismatch is `UnknownOffer` that consumes nothing. So the yes to the account number
  of one linking cannot reach the next.
- *The gate order.* `link_send` compares the id and takes the offer (an offer that was not confirmed answers `NotConfirmed`
  and stays, and no key derivation ran); then it runs the gate, then it sends. A refused gate (a wrong password, or a key
  store that cannot answer) ends the offer: the slot is empty, a second `link_send` is `UnknownOffer`, and the next try
  needs a new code and a new check code. So the handle offers no loop that guesses the password against a held node
  connection, as the command line gives none. The key derivation of the gate (Argon2id, one run of the profile's cost) runs
  on the owner thread itself, never on a pool, so a `close` that arrives during it returns after that run. The account
  leaves only for a caller that still waits and a handle that still runs: `link_send` asks "caller gone or shutdown
  requested" once, after the gate (the command may have waited in the queue, and the gate takes a key derivation), and when
  either holds the offer is dropped, nothing is put and the answer is `Closed`. A caller that left in the queue therefore
  costs one key derivation run. Once `send_linking` began the command is `Whole` and is not cut: it
  makes at most nine puts, 20 s apart, each with a reservation and a request of up to 30 s, so the bound is nine tries of
  60 s and eight waits of 20 s, about 12 minutes, and a `close` that arrives then waits for the send to end. The 180 s of
  the invitation limit only when a try may start (`put_retry.rs`). `Profile::send_linking` refuses a removed device and
  the offer is over; a code that expired is `BundleTooOld` at the offer, with the slot free.
- *Two secret types.* `LinkingCodeText` (the pasted text, which carries the nonce) and `GatePassword` (the password typed at
  the gate) are `wire_secret`, in `Zeroizing` buffers, with no `Debug`, `Display`, `Clone` or `Serialize`.
  `LinkingCodeText::new` refuses more than `MAX_CODE_INPUT_BYTES` before the text is queued. `GatePassword` is not the
  crypto `Password`: `new(&str)` checks the text with `Password::for_unlock`, so crypto's own `Empty` and `TooLong`
  refuse it
  and no cap is copied, and keeps the typed bytes in a buffer of their exact size, which `link_send` passes to
  `Profile::authorize` as a slice, without a copy, and drops, wiped, on every path (the queue full, the handle closed, an
  unknown offer, a refused gate, a sent account). The password is spent by one `link_send`.
- *An offer nobody can name ends.* The owner places the offer, then answers. When the caller left before it read the
  answer, the `OfferId` is lost, so the offer (its nonce and its node connection) would stay with no time limit and every
  later `link_offer` would say `LinkingInProgress` while `linking_status` says `None`. The answer therefore goes through
  the return path of "Caller cancels": an unread `OfferStarted` tells the owner its `OfferId` (`UnnamedOffer`), and the
  owner empties the slot only when it still holds that id, so a late return of an old id never reaches the next offer.
- *Step four asks the named node.* Directory requests are class N (ADR 0021 section 2.13.1): `link_apply_reply` dials
  `roles.named()` and never `roles.own()`, as `publish_inbox` does, so the node that keeps the own mailbox is not told
  which account the mailbox belongs to. The command line has one node for both and cannot show the difference; the tests
  of the handle use two nodes. A node that cannot be reached, and a list that the node serves but the device refuses, both
  leave the linking pending and named by the same offer, as the library does: the next call asks again. Every other
  refusal of step four (for example a reply whose key the fetched list already holds) ends the linking: the handle
  clears the offer, `linking_status` is `None`, the next `link_apply_reply` is `UnknownOffer`, and a new `link_offer` is
  taken.
- *Cheap refusals first.* The cap of the code, the slot, the ids and the id compare all run before a node is dialled.

**Values** (a row of this ADR, not of the design index):

| Value | Setting |
|---|---|
| Command queue | 32 by default, `HandleLimits` accepts 1 to 256 and refuses the rest; `mpsc::channel(0)` would panic, and 256 bounds the plaintext in flight at about 66 MB |
| A full queue | `HandleError::Busy`; the call enqueues when it is made (`try_send`), so nothing is queued and the payload is dropped, which zeroizes it |
| Worst case in the queue | 32 commands of at most 258 032 bytes (the largest padded ratchet payload) is about 8.3 MB |
| Receivers per network | 1, not configurable: it is rule A1, enforced by `ReceiverExists` |
| Live receivers per handle | at most `MAX_NETWORKS` (64, `pigeon_proto`), enforced by `ReceiverLimit` |
| Largest text | `MAX_RATCHET_PAYLOAD_BYTES` of `pigeon_core::padding` (258 032 bytes): `OutgoingText::new` refuses more with `OutgoingTextError::TooLong`, after wrapping the buffer in `Zeroizing`, so the queue bound above holds |
| Largest linking code or check code text | `MAX_CODE_INPUT_BYTES` of `linking_code` (1 024 bytes): `LinkingCodeText::new` and `CheckCodeText::new` refuse more, so 32 queued commands hold at most 32 KiB of them |
| Live offers per handle | 1, not configurable; a second is `LinkingInProgress` |
| Longest `receive` | `MAX_RECEIVE_WAIT`, 60 s: a longer wait is refused with `HandleError::ReceiveWaitTooLong` at the call, before it is queued, because a receive holds the one owner thread (a bot that wants a longer wait calls `receive` again, or `poll` on its own timer) |
| Shutdown | its own signal in the shared state; it never waits behind the queue |

An awaited send would let every waiter hold its command outside the bound, and the Node binding turns each JavaScript call
into a waiter; `try_send` is what makes the bound hard. A deeper queue adds no throughput because execution is serial.

**Caller cancels.** Each command is `Whole` or `Interruptible`, and the one function `Command::care` says which (its table
is a test). `Interruptible` ones (`poll`, `poll_linking`, `receive`, `run_due_rotations`, `link_offer`) are dropped when
the caller drops
its future or when the handle shuts down. A rotation run that is cut resumes at the next run
(`messenger/rotation_run/driver.rs`), so
a close never waits for every correspondent. `Whole` ones (`send`, `accept`, `add_contact`, `publish_inbox`,
`confirm_senders`, `confirm_delivered`, `contact_card`, `rotation_status`, `start_own_list_recheck`,
`stop_own_list_recheck`, `link_confirm`, `link_send`, `link_confirm_account_number`, `link_apply_reply`,
`linking_status`, `cancel_linking`, `last_mailbox_error`, `last_intro_error` and `close_receiver`: 19 in all, as the
`match` of `Command::care` in `handle/command.rs` lists them) run to the end whether or not anyone waits, and their
reply is discarded when nobody waits (a `publish_inbox` whose caller left closes its
receiver, see "Receiver ids"): a message half sent whose outcome nobody can learn is worse than a finished one. One
`Whole` command asks once whether it may still go on: `link_send`, after the gate and before anything is put (see
"Linking"). Each dial and each request of
a connector is bounded by 30 s (`OPERATION_TIMEOUT` of `crates/libp2p-client/src/transport.rs`); a `Whole` command is
bounded by that times the dials and requests it makes (a few for `contact_card`, `add_contact`, `confirm_senders` and
`publish_inbox`; one per device of the correspondent for `send`, `accept` and the grant fan-out of `publish_inbox`), and
`link_send` also waits between the puts of its send: at most nine puts, 20 s apart, each with a reservation and a request
of up to 30 s (about 12 minutes in all, see "Linking"). "Accepted" means started: a command still in the queue at shutdown
gets `Closed` and never runs.

A cut read must not lose a message: a blob that opens moves the ratchet, so its plaintext is the only copy. The receiver
therefore parks every outcome in `opened_early` before the first await that follows the open (the answer of an intro, the
keep of a grant, the confirm of the round), and a round takes it out only when it returns it; a read cut at any of those
awaits leaves the message for the next read. The handle reads in the form that hands the outcome out (`poll_handing`,
`receive_handing`): the blob stays unconfirmed, and the answer is a `Handed` with a ticket. The caller's side tells the
owner on an unbounded return path (`handle/delivery.rs`) that it read the answer (`Read`: the confirm is due at the next
read) or that its future was dropped first (`Unread`, with the outcome: the receiver parks it again, ahead of the others).
An answer whose caller is gone before the owner sends it comes back the same way, and a shutdown that cuts a read hands the
waiting caller the outcome the read had parked instead of `Closed`. So a message is confirmed to the node only after a
caller has it, and `confirm_delivered` never releases an unread one. A receiver id that no caller read is closed
(`Unnamed`), and so is an offer id no caller read (`UnnamedOffer`, see "Linking"). Two things stay outside this, and
neither is a loss of text. The event of `poll_linking` is not handed out (the pending linking holds the reply,
`linking_status` shows it). A cut in the finish step of an open drops the grant it held and the answer to an intro: a
contact that lost its grant is handled by spec section 4.5.8, but a grant that a sibling device sent is not sent again.
In v1 no device writes into a sibling's mailbox (ADR 0021 section 2.6.1), so nothing stops working; a later rotation
brings a newer grant, and the way to ask for a lost one is the fallback of ADR 0021 section 2.6.1, which is not built.
Closing a receiver drops what it still parked, as the library does.

**Shutdown and drop order.** `close` asks for shutdown on a `watch` signal that is not in the queue, waits until the
thread has ended and returns; the last `Handle` clone dropping fires the same signal, but a drop does not join, so it
never blocks a UI or an async thread: a bare drop releases the file lock shortly after, and `close().await` releases it
before it returns (a reopen inside that window fails closed on the held lock with `OpenFailed`, never a second writer).
The loop polls the signal before it takes the next command, so a queued command never starts after shutdown. The thread
drops, in this order: the queue of commands (a command still in it gets `Closed`), what callers left unread, the
receivers, the re-check and the shutdown wait, the connector clone of the session, the live offer (its nonce and its
node connection), the messenger (and with it the last connector clone and the connections), the profile (database
closed, root key zeroized, then the file lock released: the field order of `Profile`), the runtime, and last a guard
that tells `close` how the thread ended. Section 2.5 pins the fields of `Profile`.

**Re-check beside every command.** The re-check of the own device list (ADR 0027 open point O1) is polled in the same
`select!` as the command in flight and the cut-short signals, so a long `receive` cannot starve it: a removed device would
otherwise go on sending as the account for as long as the receive timeout the caller chose (at most 60 s). The rotation of
the write keys has no such loop: the front end calls `run_due_rotations` on its tick, and a receive delays that call by at
most its 60 s. The re-check has no thread of its own.

**What may cross.** `handle/wire.rs` holds the sealed trait `Wire`, `Slot<T: Wire>` and the three macros `wire_public!`,
`wire_secret!` and
`commands!`, and names no other type of the crate. Besides the classed types, `()`, `Option`, `Vec` and `Result` of `Wire`
types are `Wire`. The enum of the commands is written only by the `commands!` macro of that file, which writes
`Slot<Type>` for
every field and `Reply<Type>` for every answer, so a raw field cannot be written (the compile-fail cases
`command_with_a_field_that_is_not_wire` and `command_with_an_answer_that_is_not_wire`, with a pass control). A payload
cannot ride the channel without a line in `handle/classes.rs`. `wire_public!(T)` asserts that `T` has `Debug`;
`wire_secret!(T)` asserts, with the
ambiguity trick, that `T` has neither `Debug` nor `Display`. The type's own derives decide, so a class cannot disagree with
them, and a secret type that gains `Debug` stops compiling. `OutgoingText` and `InboxOutcome` are secret classes:
message plaintext, in `Zeroizing` buffers, in both directions; `LinkingCodeText` and `GatePassword` are the other two (see
"Linking"); `Handed` (an outcome with its ticket) and `Ticket` are secret
too, so the return path holds nothing that prints. Never `Wire`: key types, `Profile`,
`Messenger`, `Receiver`, `AcceptedReply`, `RotationGrantMessage` and every write grant, `LinkingOffer`, `ConfirmedOffer`,
`UserAuthorization`, `PendingLinking`, `LinkedDevice`, `StepFour`, `DeviceAccount`, `LinkingCode`, `PermittedSigner`,
`DeviceSigner`, `IntroSigner` and `SendPermit`. `Password` (the crypto type) is never `Wire`; `GatePassword` is
`wire_secret`, spent by one `link_send`. `sdk` has no `serde`
dependency outside its tests, so `Serialize` cannot be named in product code; unit tests with the `implements!` probe
(`handle/tests/classes.rs`) hold `OutgoingText`, `InboxOutcome`, `LinkingCodeText` and `GatePassword` to none of
`Serialize`, `Deserialize`, `Debug` and `Display`, with `Vec<u8>` as the positive control, and `handle/tests/delivery.rs`
holds `Handed` and `Ticket` to no `Debug` and no `Serialize`. `SdkError` is
public: no variant or nested error carries a key, a seed, plaintext or a blob, and a new variant with bytes inside is a
security-lead hunk. `Command` and `Reply` have no `Debug`, and no `#[instrument]` covers a function of the thread
without `skip_all`.

**Errors and panic.** `HandleError` is `#[non_exhaustive]`: `Sdk`, `Closed`, `Busy`, `Spawn`, `OpenFailed`,
`UnknownReceiver`, `ReceiverExists`, `ReceiverLimit`, `RecheckRunning`, `ReceiveWaitTooLong`, `UnknownOffer`,
`NotConfirmed`, `AlreadyConfirmed`, `OfferLimit`, `Gate`, `Send`, `StepFour` and `ActorPanicked`. A panic on the owner
thread
unwinds, which drops the profile (zeroize, lock release); every pending reply gets `Closed` and `close` returns
`ActorPanicked`. There is no `catch_unwind`, and neither the payload nor the message is logged or returned. The process
panic hook belongs to the binary (item 8 of section 3).

**Spawn errors.** A `spawn` that fails after the thread started (`OpenFailed`, `Sdk`, `ActorPanicked` when `open` or the
connector panics) waits for the thread to end before it returns, so the file lock is free when the error arrives. A caller
that drops the spawn future leaves the thread to end by itself the same way.

**The spawn bound.** `Handle::spawn` takes `C: NodeConnector + DirectoryConnector + LinkingConnector + 'static` and
`F: FnOnce() -> Result<Profile, ProfileError> + Send + 'static`. `link_offer` dials the node of a code and
`link_apply_reply` the directory of step four with it. The messenger takes the connector by value and has no accessor to
it, so the thread wraps it once in an `Arc` (`handle/shared.rs`), gives a clone to the messenger and keeps one in the
session; every clone is on the owner thread, so the connector is still made, used and dropped there. A test double that
spawns a handle implements `LinkingConnector` (refusing) where it has none.

**Claims.** S1: no private or secret key, profile, signer, permit, authorization or grant is on the channel (a public
device key crosses in `LinkedView`). The secrets that cross are only the `wire_secret` types of `classes.rs`: message
plaintext (`OutgoingText`, `InboxOutcome`), the linking code text,
the gate password, and `Handed` and `Ticket`. The profile, the keys, the receivers, the messenger and every
guard are built on the owner thread and die there; the command set is closed (the compile-fail cases of
`wire_*` and the list in `classes.rs`). S2: the receivers drop before the re-check and the messenger, the messenger before
the profile, and the root key is zeroized and the lock released before `close` returns. S3: the handle adds no way to
sign or to get a
permit, and goes around no refusal of the library; its own refusals only refuse more; a removed device gets from
`Handle::send` the error `Messenger::send` gives (a test compares
them). S4: the owner thread logs and returns no panic payload. S5: message plaintext is secret-class in both directions.
S6: the handle adds no accessor to an offer, an authorization or a
grant; the `UserAuthorization` is made and spent inside `link_send` and never crosses; a refused gate ends its offer; a
late command of an ended offer touches nothing of the next (`UnknownOffer`).

## 3. Consequences

**Amended with this ADR.** Project decisions (the rows "Internal crate graph" and "Crypto-library exceptions" gain a not-built
note, and a row for this ADR is added; the rows "Internal crate graph" and "Image codec" say that `core` may depend on
`image`, which no crate does), §2.1 (the `store`, `core` and `sdk` lines and a `libp2p-client` line), §2.2
(two bullets and the `image` bullet), §2.2.1 (rules 3, 6 and 7, the new rules 10 and 11, the image paragraph, the
`libp2p` toolkit line), §2.2.2 (gate G4), the Web bullet of §3.14.2 and the first lines of §3.17.8; the same text in ADR
0004 section 13, including the decision rows of 13.5, and in its section 6 row; ADR 0004 (header, the "why" text of six
rows of the section 3 table, section 7, the new section 14); ADR 0005 (the G4 text in sections 2.2 and 2.4); ADR 0017
(section 2.8 and the drop rule of section 2.2: the edge `core -> image` is allowed and not built) and
`docs/architecture/how-it-works.md` (the `pigeon-image` line). The `image` lines are wording only, true because `core` holds
no `image` dependency; no value changed. Every value that did not change is byte for byte as it
was.

**Not changed by this ADR, and why.** The edge table of ADR 0004 section 3 gains no row (six why-cells change, no
package cell), `ALLOWED_EDGES` of `tools/guards/metadata_check.py` gains no entry and no guard test changes: the table and the constant are compared by a test, so the rows arrive in the change
that builds the edge or the crate. Section 14 of ADR 0004 lists them.

**Guard and gate hunks the code changes carry** (each is read by the security-lead): the two edge rows and the test
`image_is_a_leaf_that_only_core_depends_on`; the lines of `crypto-exceptions.txt` for `pigeon-sdk`; the file-ban
block and the `clippy.toml` of the new crate; the `site` digests of `tools/guards/keylint/suppression-sites.txt` that
cover the code the backend trait moves; the rows of `REUSE.toml` and `tools/guards/reuse-lint.sh` for the new crate.

**What the backend change carries in ADR 0002.** The code change of section 2.1 edits ADR 0002 section 2.12 in the
same change: the line "Bypass" of the custom-construction checklist (every statement on `records` is in `rows.rs` and
`record_set.rs`) says that the statements are now the `SQLCipher` backend's and that the tags, the sum and the order
are one implementation in `Database`, and the list of Pins gets the new paths. No rule and no value of 2.12 changes.

**Residuals.**

1. **A backend is as safe as its adapter.** The contract and the suite are a checklist and a proof of behaviour, not
   of the medium; rules 2 to 6 of section 2.1 are claims about storage. Closed per backend by the review of its
   adapter, which is the change that builds it.
2. **The token proves provenance and subject, not the facts.** `sdk` loads the facts; a wrong load gives a wrong
   verdict. The compare-and-swap against the bytes decided from fails a stale one closed, and the subject in the token
   fails a verdict applied to another record; a wrong load of current bytes is held by review and by the tests of the
   loads.
3. **1 202 lines of client-only observation stay in `crypto`.** Accepted, with the reason of section 2.3.
4. **The handles beyond the pilot are not yet committed.** Closed by W1 (`Vault`) and W2
   (`DeviceSigner`), both in M1.5 and after the pilot. W3 and W4 are scheduled at the security-lead review of the pilot, on the
   criteria of section 2.5.7, when criterion 3 shows a gain; if the pilot fails, the rest stays on `Profile` (section
   2.5).
5. **Browser eviction of the OPFS origin.** The browser may evict the origin that holds the web store, and the user
   then loses the local state. Accepted as a residual until the web store adapter (M4) closes it: it measures how often it
   happens and what the user sees, and anything left gets a bound signed by the security-lead in that change (section 2.1,
   "Synchronous").
6. **A second backend contradicts claims that name `SQLCipher`.** The threat model says that secrets are on disk
   only inside `SQLCipher`, and accepts the record-name binding of the mailbox records only on the native `SQLCipher`
   store; ADR 0002 section 2.1.1 ("Local data": everything in `SQLCipher`) and §3.4 invariant 2 say the same; ADR 0002 R7 and section
   2.12 accept only a rollback of the whole file at rest, and the page-level cases of 2.12 (a partial restore of
   pages, an overflow page under a current cell) are claims about `SQLCipher` pages. A second backend ships only
   together with the amendment of those texts,
   reviewed by the security-lead: the claims are restated for the backend (rules 2 and 6 of section 2.1), the R7
   residual covers a whole-store rollback and nothing wider, and a backend on another host adds the store host as an
   adversary. Until a second backend exists, `SQLCipher` is the only one and every current claim is true.
7. **The pilot does not exercise the two key handles.** `directory` reads neither key outside a test module, so the
   claims of `Vault` and `DeviceSigner` have no code until W1 and W2. Held until then by the holders of 2.5.5, accepted
   by the security-lead before the pilot starts, and closed by W1 (`Vault`) and W2
   (`DeviceSigner`) (M1.5), each tests-first with its assertions, entries and controls in the same
   change.
8. **The process panic hook prints the panic message.** The owner thread logs and returns no payload, but the standard
   hook of the process prints the message to stderr and a library cannot own it. Closed by each binary that installs a
   hook that prints none: `sdk-node` (PS-055, M4) and the desktop client (PS-255, M4).
9. **Plaintext ends its `Zeroizing` at the Node copy.** A JavaScript string or buffer cannot be wiped. Closed by PS-055
   (M4), in the same class as its seed-sealing criterion.
10. **Web has no threads.** On `wasm32` the spawn fails closed with `HandleError::Spawn` and nothing opens; a web
    client holds its `Profile` on its one thread through the same command set. Closed by PS-072 (the web threat model,
    M4); section 2.7 keeps the web out of scope now.
11. **No event stream on the handle.** The own-device and contact-device notices of the profile are not a `Messenger`
    operation and are not on the handle; they get an owned stream whose payloads are classed through `Wire` like every
    other. Closed by PS-051 (M4).

**Cost of the plan this ADR decides, in points:** store error classes 3 and the record backend trait 8 (at the cap: it
moves the SQL out of `rows.rs` and `record_set.rs` and keeps their tag logic in `Database`; if the measure at the claim
shows more, the work is split in two, the trait with the `SQLCipher` backend, then the test backend, the suite and the
guard rows, and the total grows); the declared
edge 2 and the verdict of the rotation rounds 5; the domain types step 3, the tests made independent of the adapter
with the sealed intro signer 4 and the adapter crate 8; the handle design 3 and its pilot 5. Total 41, in 9 changes,
none above 8. The contact-trust verdict (`store/correspondents/trust.rs` and `sdk/profile/directory/trust.rs`, section
2.2) is carried by an existing change of 5 points that depends on the declared edge; it is not in this total. The
estimated waves after the pilot (21, in five changes by handle, section 2.5.7; the first version of this page
estimated 35 by domain) are not committed.

## Appendix A. Measurements

Every number of this page, with the command that gives it, run from the repository root at commit
`26538cc2` (the milestone tip that holds the record tags and the record-set sum, before this change). Two helpers:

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
- **[A7]** `StoreError` variants: `grep -cE '^\s+[A-Z][A-Za-z]+(\(|,)' crates/store/src/error.rs` gives 21 (19 variants plus
  `RecordAuthentication` and `RecordSetAuthentication`, which name no backend);
  `grep -cE '^\s+(WrongDatabaseKey|PageAuthentication|NotSqlcipher|PolicyNotApplied|DatabaseFile|Sqlite|SqliteDriver)(\(|,)' crates/store/src/error.rs`
  gives 7.
- **[A8]** `rusqlite` named outside the database files: `grep -rl rusqlite crates/store/src --include='*.rs' | nontest`
  gives `database.rs`, `database/rows.rs`, `database/record_set.rs`, `database/transaction.rs` and
  `error/conversions.rs`.
- **[A9]** Typed modules: `ls crates/store/src/*.rs | grep -vE '/(lib|database|error|key_files|device_state)\.rs$' | wc -l`
  gives 17. Code lines: `loc_under store crates/store/src/` gives 6 446; `loc_under store crates/store/src/database`
  gives 597.
- **[A10]** Rules in `store`: `loc_under store correspondents/trust.rs` gives 177; `loc_under store rotation_mark/rounds.rs`
  gives 141 (the measurement at the base: the rules have since moved to `core::rotation::rounds`); `loc_under store crates/store/src/received_grants` gives 345; `loc_under sdk profile/directory/trust.rs`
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
  also listed `image` for `core`, `sdk`, `new-device` and `cli`, and only through an unused dependency of `core`
  that the tree no longer has (`pigeon-image` has no other dependant), so the lists above are the lists without it.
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

## Appendix E. The handle design: measures, files and inventory

Run from the repository root at commit `c282d8c7` (the base of the change that wrote section 2.5). [D5] and
[D6] describe the tree before the change that made `Profile::device()` crate-private; [E9] is the present state.

- **[E1]** The reads of the fields of `Profile` in non-test code. A read counts when it comes before the inline
  `#[cfg(test)] mod` of its file, and a file that is itself a `#[cfg(test)] mod name;` of its parent is marked and left
  out of the totals. Columns of the tables below: `V` reads `root_key`; `sign` passes `auth_key()` on without
  `public_key()` (the key reference goes into a signing call or a carrier); `pub` reads `auth_key().public_key()`;
  `reg` reads the registration id; `R` reads `database`; `C` reads `wall_clock` or `kdf_cost`; `L` reads
  `lists_fetched`, `intro_answers` or `rotation_delay`; `E` reads an event hub; `P` reads a field that stays on
  `Profile` (`device_id`, `account_id`, `database_path`, `kdf_cost`, `linking`). The number is the count of reads in the
  file. The script prints one line per file and the totals:

```sh
python3 -I - <<'EOF'
import re, subprocess
nt = re.compile(r'(^|/)(tests?|test_[a-z_]+)(/|\.rs$)|_tests?(/|\.rs$)')
head = r'^impl(<[^>]*>)? Profile( |<)'
roots = ["crates/sdk/src/profile", "crates/sdk/src/profile.rs"]
def grep(*args):
    return subprocess.run(["grep", *args, *roots, "--include=*.rs"], capture_output=True, text=True).stdout
impl = {f for f in grep("-rlE", head).split() if not nt.search(f)}
touch = r"\.root_key|\.database\b|\.device\b|\.device\(\)|\.events\b|\.contact_events\b|\.wall_clock\b|\.kdf_cost\b|\.lists_fetched\b|\.intro_answers\b|\.rotation_delay\b|\.linking\b"
files = sorted(({f for f in grep("-rlE", touch).split() if not nt.search(f)}) | impl)
cfg_test = set()  # files that are `#[cfg(test)] mod name;` of their parent
lines = grep("-rn", "-A1", r"^\s*#\[cfg(test)\]").split("\n")
for line in lines:
    m = re.match(r"(.*\.rs)-\d+-\s*(?:pub(?:\([a-z]+\))? )?mod ([a-z_]+);", line)
    if m:
        cfg_test.add(f"{m.group(1)[:-3]}/{m.group(2)}.rs")
F = r"(?<![A-Za-z_])(?:self|profile)(?:\.profile)?\."
pat = {
    "V": F + r"root_key\b",
    "sign": r"\.auth_key\(\)(?!\.public_key)",
    "pub": r"\.auth_key\(\)\.public_key\(",
    "reg": r"\.device(?:\(\))?\.registration_id",
    "R": F + r"database\b",
    "C": F + r"(?:wall_clock|kdf_cost)\b",
    "L": F + r"(?:lists_fetched|intro_answers|rotation_delay)\b",
    "E": r"\.(?:events|contact_events)\b",
    "P": F + r"(?:device_id|account_id|database_path|linking)\b",
}
total = {k: 0 for k in pat} | {"S": 0}
for path in files:
    text = open(path).read().split("\n")
    stop = next((i for i, l in enumerate(text) if re.match(r"#\[cfg\(test\)\]", l)
                 and i + 1 < len(text) and re.match(r"(pub(\([a-z:]+\))? )?mod ", text[i + 1])), len(text))
    body = "\n".join(l for l in text[:stop] if not l.lstrip().startswith("//"))
    body = re.sub(r"\s*\n\s*\.", ".", body)  # a method chain split over lines
    hit = {k: len(re.findall(p, body)) for k, p in pat.items()}
    if path not in cfg_test:
        for k, n in hit.items():
            total[k] += bool(n)
        total["S"] += bool(hit["sign"] or hit["pub"] or hit["reg"])
    print(path.replace("crates/sdk/src/", ""), "impl" if path in impl else "-",
          "test-module" if path in cfg_test else "-", {k: n for k, n in hit.items() if n})
print(len(impl), "impl files;", len(files), "files read a field; files without a cfg(test) module:", total)
EOF
```

  Its last line gives, over the files that are not `cfg(test)` modules: root key 16, device key state 24 (`sign` 5,
  `pub` 13, `reg` 10), database 44, clocks 6, ledgers 11, events 4, fields that stay 26. The 65 files of [D1] split into
  61 product files and 4 `cfg(test)` modules (`directory/correspondents/blob_probe.rs`,
  `directory/correspondents/fanout_plants.rs`, `directory/grantees/damage.rs`, `sharing.rs`). Occurrences, in product
  files with their inline tests, and in test files: `grep -rEo '(self|profile)(\.profile)?\.database\b'` over `profile`
  and `profile.rs` gives 113 and 90; the same for `root_key` gives 28 and 12; for `events` and `contact_events` 4
  (product); for `wall_clock` and `kdf_cost` 14; for `lists_fetched`, `intro_answers` and `rotation_delay` 16.
- **[E2]** The 65 files with an `impl Profile` block of [D1], the reads of [E1] and the handles each needs. Four more
  files have an `impl Profile` block outside the `profile` tree (`own_devices.rs`, `identity/reconcile.rs`,
  `identity/revoke.rs`, `mailbox_vault/send_permit.rs`; they reach the fields only through crate-private accessors) and
  are in [E4]. Paths are under `crates/sdk/src/profile/` unless they start with `profile.rs`.

| File | Reads | Handles |
|---|---|---|
| `profile.rs` | pub1 R2 P2 | DeviceSigner, Records |
| `activation_records.rs` | R5 | Records |
| `authorization.rs` | reg1 R1 C1 P9 | DeviceSigner, Records, Clocks |
| `devices/device_id.rs` | reg1 R1 P2 | DeviceSigner, Records |
| `devices/grants/gate.rs` | V2 R4 L1 P4 | Vault, Records, Ledgers |
| `devices/grants/gate/answer.rs` | none | Profile only |
| `devices/grants/linked.rs` | V1 R2 | Vault, Records |
| `devices/grants/listing.rs` | V1 R2 | Vault, Records |
| `devices/grants/lookup.rs` | V1 R6 | Vault, Records |
| `devices/grants/receive.rs` | none | Profile only |
| `devices/grants/send.rs` | none | Profile only |
| `devices/own_exit.rs` | pub1 P2 | DeviceSigner |
| `devices/own_observation.rs` | pub2 R1 E1 | DeviceSigner, Records, Events |
| `devices/own_observation/adopt.rs` | R2 L1 | Records, Ledgers |
| `devices/own_observation/baselines.rs` | pub1 | DeviceSigner |
| `devices/own_observation/queries.rs` | R4 E1 | Records, Events |
| `devices/own_observation/rotation_join.rs` | V1 R1 C2 L1 | Vault, Records, Clocks, Ledgers |
| `devices/own_records.rs` | R2 | Records |
| `devices/own_records/holder.rs` | R1 P3 | Records |
| `devices/own_records/listing.rs` | pub1 R5 P1 | DeviceSigner, Records |
| `devices/own_records/offered_keys.rs` | R6 | Records |
| `devices/own_standing.rs` | pub2 | DeviceSigner |
| `devices/recovery_mark.rs` | R1 | Records |
| `devices/removal_preview.rs` | pub1 R4 P8 | DeviceSigner, Records |
| `devices/rotation_schedule.rs` | V3 pub1 R6 C1 L3 P1 | Vault, DeviceSigner, Records, Clocks, Ledgers |
| `directory/contact_device_notices.rs` | R2 E1 | Records, Events |
| `directory/correspondents.rs` | R2 | Records |
| `directory/correspondents/blob_probe.rs` (test module) | V1 pub1 reg1 P1 | Vault, DeviceSigner |
| `directory/correspondents/carried.rs` | R1 | Records |
| `directory/correspondents/fanout.rs` | R3 | Records |
| `directory/correspondents/fanout_plants.rs` (test module) | R3 | Records |
| `directory/grantees.rs` | R2 P1 | Records |
| `directory/grantees/damage.rs` (test module) | R2 | Records |
| `directory/stored_contacts.rs` | R2 E1 | Records, Events |
| `directory/trust.rs` | R8 | Records |
| `exists.rs` | none | Profile only |
| `key_protection/plan.rs` | C1 P1 | Clocks |
| `linking_send.rs` | sign1 R1 P2 | DeviceSigner, Records |
| `open/check_new.rs` | none | Profile only |
| `open/device.rs` | none | Profile only |
| `open/entries.rs` | P1 | Profile only |
| `open/from.rs` | none | Profile only |
| `open/stored.rs` | none | Profile only |
| `open/with_choice.rs` | none | Profile only |
| `password_change.rs` | C1 | Clocks |
| `pending_publication.rs` | V1 reg1 R6 P1 | Vault, DeviceSigner, Records |
| `pending_publication/send.rs` | V1 reg1 R3 P1 | Vault, DeviceSigner, Records |
| `prekeys/held_prekeys.rs` | V4 reg3 R4 P3 | Vault, DeviceSigner, Records |
| `prekeys/status.rs` | R1 | Records |
| `removal.rs` | none | Profile only |
| `sessions/device_send.rs` | none | Profile only |
| `sessions/device_send/commit.rs` | none | Profile only |
| `sessions/device_send/confirmation.rs` | none | Profile only |
| `sessions/device_send/first_send.rs` | L6 | Ledgers |
| `sessions/device_send/first_send/contact_fetch.rs` | L1 | Ledgers |
| `sessions/device_send/grant_confirm.rs` | L1 | Ledgers |
| `sessions/device_send/own_account.rs` | sign1 pub1 P5 | DeviceSigner |
| `sessions/device_send/resolve.rs` | none | Profile only |
| `sessions/device_send/rounds.rs` | sign1 | DeviceSigner |
| `sessions/first_message.rs` | V1 reg1 R1 P1 | Vault, DeviceSigner, Records |
| `sessions/intro_answer.rs` | V1 R1 L1 | Vault, Records, Ledgers |
| `sharing.rs` (test module) | none | Profile only |
| `sibling_grant_send.rs` | pub1 | DeviceSigner |
| `stored_seed.rs` | V1 reg1 R2 P1 | Vault, DeviceSigner, Records |
| `transaction.rs` | R1 | Records |

  Handles over the 65 (61 product files): `Vault` 13 (12), `DeviceSigner` 20 (19), `Records` 37 (35), `Clocks` 5 (5),
  `Ledgers` 8 (8), `Events` 4 (4), none 16 (15: these read only the fields that stay on `Profile`, or call other
  methods).
- **[E3]** The other files of the `profile` tree that read a field of `Profile` in non-test code and have no
  `impl Profile` block of the counted kind. Six files that the greps of [D3] match read no field of `Profile`:
  `devices/own_revoked_rows.rs`, `directory/address.rs`, `key_protection/change.rs`, `key_protection/set_up.rs`, `key_protection/unlock.rs`, `pending_publication/retired.rs`. They read no field in non-test code: they name the wrapped key of the key files, take a key as a
  parameter, or read a field only in a test. The columns are those of [E2].

| File | Reads | Handles |
|---|---|---|
| `claims.rs` | R1 | Records |
| `devices/grants/gate/support.rs` (test module) | R2 P1 | Records |
| `environment.rs` | C8 | Clocks |
| `linking_route.rs` | P1 | Profile only |
| `own_recheck/draw.rs` | V1 | Vault |
| `pending_publication/exits.rs` | sign1 pub1 R1 P1 | DeviceSigner, Records |
| `pending_publication/exits/moving.rs` | R1 | Records |
| `pending_publication/exits/replacement.rs` | V2 sign1 reg2 R2 P3 | Vault, DeviceSigner, Records |
| `pending_publication/first_refusal.rs` | R2 | Records |
| `pending_publication/signed_floor.rs` | R1 | Records |
| `sessions/first_message/begin.rs` | pub1 reg1 R2 P1 | DeviceSigner, Records |
| `sessions/first_message/contact.rs` | L1 | Ledgers |
| `sessions/first_message/established.rs` | L1 | Ledgers |
| `sessions/first_message/own_account.rs` | pub1 L1 P1 | DeviceSigner, Ledgers |
| `sessions/first_message/store.rs` | V2 reg1 R1 P1 | Vault, DeviceSigner, Records |
| `vault.rs` | V3 R5 P1 | Vault, Records |

- **[E4]** Files outside the `profile` tree that reach the device state through the crate-private `Profile::device()`
  (13): `identity.rs` (`sign`: I3, I4, I7; `reg`), `identity/revoke.rs` (`pub`), `own_devices.rs`
  (`pub`), `own_list/plan.rs` (`pub`), `own_list/endings.rs` (`pub`), `port/own_intro_queue.rs` (carrier, I12 and I13),
  `new_device_draft/publish.rs` (`pub`), `new_device_draft/publish/build.rs` (`sign`: I2, I6; `reg`),
  `new_device_draft/publish/resume.rs` (`pub`), `recovery/activate.rs` (`reg`; carrier `ListingContext`),
  `recovery/publication.rs` (`sign`: I4, I8), `recovery/resume.rs` (`reg`), `recovery/finish/rounds.rs` (`reg`; carrier
  `ListingContext`). Command: `grep -rn 'auth_key()\|\.device()' crates/sdk/src --include='*.rs'` with the `profile`
  tree and the test files taken out. Files that hold a `&DeviceAuthKey` as a carrier and are not in the list:
  `own_list/operation.rs` (`RecoveryListing`), `own_list/engine.rs` and `own_list/plan.rs` (`Work::Listing`),
  `recovery/listing.rs` and `recovery/finish/stuck.rs` (`ListingContext`), `linking/wire/provisioning.rs`
  (`OwnDevice`), `libp2p_node/intro.rs` (I12, I13). All carriers except `OwnDevice` and `OwnIntroQueue` use
  `public_key()` only.
- **[E5]** The signing sites of the device key in `sdk` (14 call paths in 12 files). Domain, typed statement and the
  signing function are those of `pigeon-crypto` and `pigeon-core`; the registry is ADR 0001 section 2.3.1 and the list
  `DEVICE_AUTH_SIGNING_DOMAINS` of `crates/proto/src/signing_domains.rs`. "Refusal today" is the removed-state refusal
  that the flow already makes and discards with `let _ =` (or that the port passes as an argument). "Method after" is a
  method of `PermittedSigner` (2.5.2), except I12 and I13, which are methods of `IntroSigner`.

| # | Domain | Typed statement (signing function) | Site in `sdk` | Refusal today | Method after |
|---|---|---|---|---|---|
| I1 | `pigeon.device-bundle.v1` | device bundle (`sign_device_bundle(&DeviceAuthKey, &AccountKeys, u64, &PublicBundle)`) | `profile/pending_publication/exits.rs`, `resign_bundle` | `exits.rs` `resign`, start | `device_bundle` |
| I2 | `pigeon.device-bundle.v1` | the bundle of a linked device (`core::recovery::recovery_bundle` over a `SigningDevice`) | `new_device_draft/publish/build.rs` | `new_device_draft/publish.rs`, start | `linked_device_bundle` |
| I3 | `pigeon.device-bundle.v1` | the bundle of the first records (`core::registration::first_records`) | `identity.rs`, `publish_through` | same function, start | `first_records` |
| I4 | `pigeon.device-bundle.v1` | the bundle of a recovery (`core::recovery::recovery_bundle`) | `recovery/publication.rs` | same file, start of each publication | `recovery_bundle` |
| I5 | `pigeon.prekey-batch.v1` | one-time prekey batch for one node (`core::registration::signed_batch` over a `BatchSigner`, through `pending_publication/new_batch.rs`) | `profile/pending_publication/exits/replacement.rs`, `fresh_batch` | `exits.rs` and `pending_publication/send.rs`, start | `prekey_batch` |
| I6 | `pigeon.prekey-batch.v1` | the batch of a linked device (`core::registration::one_time_prekey_batch` over a `BatchSigner`) | `new_device_draft/publish/build.rs` | `new_device_draft/publish.rs`, start | `one_time_prekeys` |
| I7 | `pigeon.prekey-batch.v1` | the batch of the first publication (`core::registration::one_time_prekey_batch`) | `identity.rs`, `publish_through` | same function, start | `one_time_prekeys` |
| I8 | `pigeon.prekey-batch.v1` | the batch of a recovery (`one_time_prekey_batch`) | `recovery/publication.rs` | same file | `one_time_prekeys` |
| I9 | `pigeon.session-binding.v1` | session binding, built from the session record by `Session::session_binding(&DeviceAuthKey, &VerifiedDeviceList)` inside `OutboundConversation::seal_from_device` | `profile/sessions/device_send/rounds.rs` (`SendingDevice::new`) | same function, start | `seal_from_device` |
| I10 | `pigeon.session-binding.v1` | the same, to a sibling | `profile/sessions/device_send/own_account.rs`, `sibling_sender`, called there and in `profile/sibling_grant_send.rs` | `own_account.rs` (three refusals), `sibling_grant_send.rs`, start | `seal_from_device` |
| I11 | `pigeon.session-binding.v1` | the binding of a linking provisioning (`ProvisioningSession::bind`) | `linking/wire/provisioning.rs`, refusal at the bind | `linking/existing_side/existing/send.rs`, `may_send`; its permit is spent by the put, so a fresh refusal precedes the bind | `bind_provisioning` |
| I12 | `pigeon.intro-read.v1` | intro read proof (`IntroReadProof::sign(&DeviceAuthKey, &[u8], &AccountId, DeviceId, &ChallengeNonce)`) | `libp2p_node/intro.rs`, `read_request`, key from `OwnIntroQueue::auth_key` | `read_own_intro` takes a `SendPermit` and ignores it [E6] | `IntroSigner::sign_intro_read` |
| I13 | `pigeon.intro-confirm.v1` | intro confirm proof (`IntroConfirmProof::sign(..., &IntroBlobNames)`) | `libp2p_node/intro.rs`, `confirm_request` | `confirm_own_intro` takes a `SendPermit` and ignores it [E6] | `IntroSigner::sign_intro_confirm` |
| I14 | `pigeon.device-bundle.v1` | the re-signed bundle of a rotation (`sign_device_bundle`) | `profile/prekeys/rotation/rotate.rs`, `sign_rotated_bundle` | same function, start | `device_bundle` |

  Not entries. `pigeon.mailbox-get.v1` and `pigeon.mailbox-register.v1` are retired: no code path signs them (the
  constants only keep the strings registered; the spec marks them "Retired"). `pigeon.linking-close.v1` and
  `pigeon.linking-confirm.v1` are signed by a `TemporaryDeviceAuthKey` of a linking invitation (`crypto/src/identity_records/linking_bundle/`),
  a different key that the new device holds, through typed proofs, with no permit by ADR 0027 section 2.4; the temporary
  variant of `pigeon.intro-read.v1` is the same. The wrap of the key at rest (`DeviceAuthKey::wrap`, `open_sealed`) is in
  `DeviceState` of `store` and signs nothing. 5 + 2 + 2 of the 9 registered domains of the device authentication key are
  accounted for. Other callers of `DeviceAuthKey::sign` outside `crypto`: three tests of `sdk`
  (`peer/tests/fixture.rs`, `tests/it/recovery/restored_beyond_window.rs`,
  `tests/it/linking_new_device/restored_beyond_window.rs`; W2 moves them to `re_signed_device_bundle` of the crypto
  mothers), the tests of `node` and of `store`: no product code.
- **[E6]** `grep -n 'permit' crates/sdk/src/libp2p_node/intro.rs` shows `_permit: SendPermit<'_>` in `send_intro`,
  `read_own_intro` and `confirm_own_intro`; the callers `messenger.rs` (`require_intro_node_keys`),
  `messenger/receiver/open.rs` and `messenger/receiver/confirm.rs` hold `let permit = self.profile.refuse_when_removed()?`
  and pass it. `grep -rn 'let _ = .*refuse_sending_when_removed\|let _ = .*refuse_when_removed' crates/sdk/src` lists the
  flows that discard the permit today. In W2 these three callers take `self.profile.permitted_signer()?.intro_signer()`
  in its place (2.5.2).
- **[E7]** Users of `OwnDevice { ... }`: `grep -rln 'OwnDevice {' crates apps --include='*.rs'` gives one product file
  (`profile/linking_send.rs`), 2 unit-test files (`linking/wire/provisioning/tests.rs`, `linking/wire/tests/accounts.rs`),
  6 files in `crates/sdk/tests` (`support/existing.rs`, `it/linking_existing_device.rs`, `it/linking_support.rs`,
  `f06_link_device.rs`, `f07_revoke_device/linking.rs`, `os_keychain_profile_daemon.rs`) and 2 probes in `tests/ui`.
- **[E8]** Lines that name the key types in `crates/sdk/src`, product code (before the inline `#[cfg(test)] mod`) and test
  code, from a script that classifies a file by `NT` and by the inline module: `RootKey` 54 in 16 files and 0;
  `DeviceAuthKey` 15 in 6 files and 198 in 67; `DeviceState` 8 in 3 files and 1 in 1. Calls of the method
  `DeviceState::auth_key` through `Profile::device()`, `self.device`, `self.state` or `device_for_test()` (a call chain
  split over lines is joined first): 33 in product code and 64 in test code in 42 files, of which 12 are in
  `crates/sdk/tests`. Product files naming `RootKey`:
  `mailbox_vault.rs`, `mailbox_vault/database_vault.rs`, `new_device_draft/{secrets,carried}.rs`,
  `profile.rs` and `profile/{key_unlock,pending_publication,stored_seed,create}.rs`, `profile/prekeys/held_prekeys.rs`,
  `profile/devices/rotation_schedule.rs`, `profile/devices/own_observation/baselines.rs`, `profile/open/{staging,from}.rs`,
  `profile/key_protection/set_up.rs`, `profile/pending_publication/retired.rs`. `new_device_draft/secrets.rs` has a method
  `root_key(&self) -> Result<&RootKey, StoreError>`: the accessor of the draft's own key, on the closed list of H1.
- **[E9]** `grep -n 'pub(crate) const fn device' crates/sdk/src/profile.rs` gives `device(&self) -> &Arc<DeviceState>`
  and `grep -n 'device_for_test' crates/sdk/src/profile.rs` the `test-support` hook; `grep -rn 'Arc::clone' crates/sdk/src/profile.rs
  crates/sdk/src/profile/open` shows no clone of the device state `Arc` and `grep -rn 'Arc<DeviceState>' crates apps` finds
  only `profile.rs` and `profile/open/from.rs`, so the `Arc` is not needed; the probes
  `crates/sdk/tests/ui/fail/profile_device_is_crate_private.rs` (deleted in W2) and `pass/profile_public_key_is_readable.rs` existed.
