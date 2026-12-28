<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0028 — Where rules and ports live: the record backend, the placement rule, the ports of `sdk` and the handles of `Profile`

- Status: **Accepted**. An architecture decision within ADR 0004 section 13.1 and ADR 0004 section 13.2. Custom construction: **yes, two**. (1) The verdict token of section 2.6 is a compile-time seal of the
  kind `ObservedTransition` already is (visibility only, no cryptographic step) and it carries the subject it was decided
  for; every change that builds it gets a security review. (2) The record protection of a backend that has no encryption and authentication of its own
  (section 2.1, rules 2 and 6): this ADR does not design it, and no such backend is an implementation until a
  security review has accepted a design for it, which is then read once.
- Spec: `docs/architecture/v1-design.md` §2.1 (`store`, `core`, `sdk`), §2.2, §2.2.1 and §2.2.2 (gate G4). Builds on
  ADR 0002 section 2.12 (the record tags and the record-set sum). Amended with this ADR: ADR 0004 (section 14,
  the text of sections 3 and 7, the copy of the spec in section 13), ADR 0005 (G4), and the lines of ADR 0017 and of
  `docs/architecture/how-it-works.md` that state the edge `core -> image` (section 3).
- Source: ADR 0002 section 2.12 for the record tags. The numbers of this page are measured; the bracket labels
  `[A..]`, `[B..]`, `[C..]`, `[D..]` and `[E..]` name the measurements, `[E5]` is Appendix A, and `W1` to `W5` name
  the waves of section 2.5.7.

## 1. Context

ADR 0004 section 13.1 describes `store` as "trait; native=SQLCipher, web=encrypted IndexedDB" and `core` as "No direct I/O
(ports/traits)"; ADR 0005 gate G4 says "behind the `store` trait". The code has neither: `core` holds no trait [C1] and
`store` is one concrete `SQLCipher` crate. Four questions decide where rules and ports
live, and the storage backend must be swappable.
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
   the path [D5, D6]; today the crate-private `Profile::signer()` takes its place (section 2.5.6, [E9]).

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
operations and 3 control steps [A1, A2]); each of them is composed of these 13, inside one backend write transaction:

| # | Operation | Contract |
|---|---|---|
| 1 | `read_row(name)` | The row `(seq, tag, value)` or none, the value in a zeroizing buffer. Authenticated by the container (rule 2, layer 1). The backend does not check the tag. |
| 2 | `rows_in_range(first, end)` | The rows with `first <= name < end`, in byte order, values included; as a range on the key, never a scan of the table. `Database` checks every tag before it removes a range. |
| 3 | `names_with_prefix(prefix)` | The names that start with `prefix`, in byte order. Names only. The `SQLCipher` backend walks the primary key from `prefix` and stops at the first name that does not start with it, so a large value that the range crosses is never loaded (ADR 0021 section 2.6.2, "How the caps and the delivery states are read"). |
| 4 | `scan_set()` | From one snapshot, the head and the `(name, tag)` of every row in byte order of the name, never a value. The open check of ADR 0002 section 2.12 rule 3 uses it. A commit of another handle cannot split the snapshot. |
| 5 | `read_head()` | The head `(writes, sum)`. |
| 6 | `write_row(name, row)` | Stores or replaces the row. |
| 7 | `remove_row(name)` | Removes the row; `true` when it was there. |
| 8 | `remove_range(first, end)` | Removes every row with `first <= name < end` in byte order, as a range on the key and never a scan; returns the count. |
| 9 | `write_head(head)` | Replaces the head. |
| 10 | `begin` | Opens the one write transaction and takes the write lock at once, so a read, a comparison and a write inside it cannot be split by another writer (rule 5). |
| 11 | `commit` | All or nothing: the rows and the head of the transaction commit together. |
| 12 | `rollback` | Drops every write of the transaction. |
| 13 | `sum_value_lengths(first, end)` | The sum of the stored value lengths, in bytes, of the rows with `first <= name < end`, as a range on the key; 0 for an empty range. The `SQLCipher` backend walks the key from `first` and stops at the first name at or above `end`, reading the length of each value and no content. The outbox byte cap reads it inside the commit transaction, so two handles on one store cannot drift past the cap. |

Every operation outside a transaction is one transaction of its own. A read inside a transaction sees its own writes,
so `delete_if_present` removes a record only while its required record is stored, also when `required` was written
earlier in the same transaction. The atomic steps of the handles are `Database` steps over `begin`: of two callers
racing on a missing name, exactly one `put_if_absent` gets `true`; of two that read the expected value, exactly one
`replace_if` gets `true`; a superseded secret goes only together with its successor. `Database::pragma` is not an
operation of the port: it is a method of the `SQLCipher` backend only, for its policy checks, and `PRAGMA quick_check`
stays in that backend too.

**Rules every backend meets** (a backend that cannot meet one is not an implementation):

1. **No check of names in the backend.** The reserved-name check stays in the public writers and deleters of
   `Database` and `Transaction` (`put`, `put_if_absent`, `replace_if`, `delete`, `delete_if_present`), above the
   backend. The reserved names are the namespaces in `NAMESPACES` of `crates/store/src/database/reserved.rs`, the
   sessions among them. The backend receives the unchecked operations only, and the crate-private `RawRecords`
   stays the one raw writer of the typed modules. A second backend therefore cannot leave the check out, and a test
   backend that accepts every name still sees no write into a reserved namespace through the handles.
2. **Every read is authenticated, in two layers, and what is authenticated is the state.**
   - *Layer 1, the container, is the backend's.* No value reaches the caller from a page, row or record of the medium
     that failed the authentication of the medium; the failure is its own error class (rule 7). On `SQLCipher` that is
     the page authentication, with `cipher_status` read after every statement by one function that every operation
     and transaction step passes through (`Checked::run` in `crates/sqlcipher/src/checked.rs`; it
     replaced the 17 call sites of [A3]); once a page failed, `SQLCipher` keeps `cipher_status` at 0 on that
     connection, so every later statement of it fails the same way. That is a property of `SQLCipher`, not a clause of the contract.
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
   `grant.v1.<sender device address>.<network>`, `history.v1.<account hex>.m.<index hex>`. A backend that exposes a name, or the number or order of names under a
   prefix, in clear is not an implementation. The same holds for three more things, protected today to the
   granularity of `SQLCipher` (one page of 4 KiB; a long value spills to overflow pages): the length of each value
   (a session size, an attachment size), the total number of records, and which record changes at a write. A backend
   whose container shows one of them finer (a per-record ciphertext whose length is the value length, whose changes
   a storage host sees one by one) is not an implementation unless the design of the second way below bounds the leak
   in numbers and a security review accepts the bound. The tags and the sum of rule 2 authenticate and hide nothing,
   so they do not meet this rule. Two ways meet it. The backend encrypts and authenticates its container or its pages
   as `SQLCipher` does and holds the database key (`DatabaseKey::with_sqlcipher_key_statement` is today the one entry
   for it; `DatabaseKey::record_keys` is the other reader of the key, and it stays in `Database`). Or the `Database`
   handle in `store` protects every record through one `pigeon-crypto` function, so that the backend receives only
   ciphertext and names it does not interpret and never the `DatabaseKey`; that way is a custom construction, it
   defines the operations that take or return names or ranges (2, 3, 4 and 8) over the names it protects, and it keeps
   the tags and the sum of rule 2 working over what the backend stores. It is not designed in this ADR: it is a design
   that passes a security review before any backend that needs it. Where the storage is another host, the store host is an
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
access to the suite, with its own hold, under security review. A second backend is a crate of its own that depends
on `store` for the trait: `store` keeps `SQLCipher` only, whose code is the crate `pigeon-sqlcipher` (`crates/sqlcipher`), holds no `cfg(target_arch)` and no `cfg(target_os)` (only
`platform` and `win32` may), and a platform primitive of another backend (the OPFS sync handle, for one) lives in `platform`.

**The set of backends is closed.** A product caller never passes a backend. The environment draft of the profile
entries (`ProfileEnvironment`) gains no public backend setter. The backend is chosen in one reviewed place of `sdk`,
by a selector that takes no argument and fills a field no caller fills, in the way `os_keychain_source` chooses the
keychain; it is never chosen through a Cargo feature or a `cfg` of `sdk` (section 2.7). The selector, its place and
the profile lifecycle of a second backend are designed by the change that builds that backend, under security review;
none exists now, and the three `Database::open` sites of `sdk` (create, key unlock, staging) do not change until
then. The profile lifecycle (the staging database, its promotion by rename and its removal, `KeyFiles`,
`ProfileLock`) is file work of the native store and is not an operation of the port. A backend whose storage is not a
file brings its own lifecycle in the change that builds it, and that change decides whether a lifecycle trait is needed.

**Test code stays out of products.** The test backend and the suite are test code. They live under `cfg(test)` of
`store` only, and `store` has no `test-support` feature, so a product build never compiles them and no manifest can
enable them (the unchanged sync check of `tools/dev/product-artifact-check.sh` refuses a `test-support` feature in
`crates/store`). The change that adds a second backend crate decides its access to the suite under security
review. The test backend has hooks that
plant a raw row, a raw head and a raw removal below the tags, and one that makes its container fail its authentication
(layer 1: an injected error in memory, a page whose HMAC fails on `SQLCipher`); they exist only there.

**Conformance.** The 13 operations, rule 1 and layer 2 of rule 2 are one test suite in `store`, run against `SQLCipher`
and against a test backend that implements the trait with no checks of its own (it proves the suite and rule 1).
Layer 2 is tested through the planting hooks: an old row put back alone (a partial restore) fails the next open; a row
whose value is another record's under its own tag fails its read; a head older than the rows fails the open; every
operation refuses a row that does not match its tag and changes nothing; the failed-authentication case of layer 1
returns an error and no value. The page-level cases (an old leaf, an overflow page under a current cell, a freelist
trunk, `quick_check`; `crates/store/tests/it/database/page_authentication/splice.rs` and
`crates/sqlcipher/src/backend/tests/page_tests.rs`) stay tests of the `SQLCipher` backend, because they plant pages. A later
backend runs the same suite; the change that builds it decides how (above). Rule 7 is a type. Rules 3 to 6 are
claims about a storage medium that no suite proves: `SQLCipher` holds them by its policy tests and by the `Zeroizing`
read type, and a security review checks every other adapter against them. Passing the suite is necessary, not
sufficient.

**The absence rule.** Every new required record states how its absence is handled: refused at the open, created at the
first use with a named default, or optional, its absence a normal state (section 2.5.9 is the full text). The first case
is `profile.format`: a missing record is `ProfileFormatError::Missing` and refuses the open. A code review of a record
module finds the rule here, at the port, and refuses a required record whose absence no open handles.

**Synchronous.** `Profile` and `RecordBackend` stay synchronous (a pick of the security review).
A medium that is asynchronous only, IndexedDB for one, cannot meet rule 4 with a working set flushed later,
so it is not a backend. The web backend is page-encrypted SQLite over the OPFS sync access handle in the Worker of ADR
0005 gate G6 (a): `sqlite-wasm-rs` with the `sahpool` VFS and SQLite3MultipleCiphers, in the SQLCipher scheme. The
rules bind it like any backend:
- `xSync` flushes OPFS before `commit` returns `Ok` (rule 4);
- the exclusive access handle refuses a second tab (rule 5);
- the wasm cipher library needs an ADR and a security review in the change that builds the backend (the web store adapter, M4);
- browser eviction of the OPFS origin is a residual, measured and closed in that change (section 3, residual 5).

#### 2.1.1 Module notes: the transaction of `crates/store`

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. These notes are the module docs as of 2026-11-29; where a note and the code or its module doc differ, the code, the numbered rules of this ADR and those of ADR 0002 apply.

**Module notes: `crates/store/src/database/transaction.rs`.**

Several record writes that commit together or not at all.

`Database::transaction` opens one `SQLite` write transaction, hands the
caller a `Transaction` to write through, and commits only if the caller's
closure returns `Ok`. Any error, including a lost compare-and-swap, drops
the transaction and rolls back every write the closure made, so a caller can
store a contact and spend a prekey in one step: either both are stored or
neither is.  A read through the `Transaction` sees
the writes made earlier in it; a caller that reads and then writes in one
step uses that one handle for both (a read on the `Database` would be a
different handle, and nothing would tie it to the transaction). The
compare-and-swap checks the value again at the write.

The transaction is `IMMEDIATE`: it takes the write lock at once, so a second
handle or process waits for the driver's busy timeout instead of failing at
the first write after a long closure.

`Transaction::delete_name_range` removes a run of names in one statement,
for a record module that owns the meaning of its names (the session rows of
one device key, ADR 0011 section 2.6, merge list, point 6.5). It is a range on
the primary key of `records`, never a scan, and it is private to this crate.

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

- **A new crate between `crypto` and `core` for all the state logic.** It moves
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
rule.

The decision of rule R3 (ADR 0011 section 2.6.5) stays here too. `SendReadyConfirmation::decide_answers` reads every
answer of one fetch through the join and stale step of `VerifiedDeviceList` and mints the proof that
`Session::confirm_send_ready` takes by value (`decide` is the same rule on one answer), so `core` and `sdk` cannot
promote a bound session by any other route and need no lint ban. The linking reply is decided here as well
(`BoundProvisioning::decide_reply`, ADR 0025 section 9.7), and its two seals take the confirmation or a fixed body, so no
caller seals a key or a grant without R3. The seam that makes a `FetchedDeviceList` or a `FetchedAnswers` is the small
crate `pigeon-directory` behind `pigeon-directory-charter` (ADR 0004 section 3, Graph rules 15 and 16): it also runs the
loop over the nodes of a rotation (`fetch_every_answer`), so the loop that must not drop an answer is in the one crate
that can make the set and has no other dependent than `sdk`. The directory client, the node ports and the permits stay
in `sdk` (section 2.4): moving the client would make the send permit and the served-list exits public (ADR 0027
sections 2.2 and 2.4). `sdk` keeps the contact rules in front of the decision (what a fetch teaches is stored in every
case), implements the source ports of the seam over its directory connection, and returns the bytes of each node
unfiltered; `pigeon-new-device` names no transport and asks the SDK's source for every answer in one call.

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
member instead. One coupling by file path stays: the tests of `pigeon-libp2p-client` compile four files of `pigeon-sdk`
with `#[path]` (`src/faulty.rs`, `src/test_open_files.rs`, `tests/support/networks.rs` and
`tests/support/test_profile.rs`), so a rename or move of one of them breaks the test build of the adapter crate and the
file layout of those four is an input of another crate. The tests of `pigeon-cli` include
`tests/support/node_process.rs` of `pigeon-libp2p-client` the same way, and with it `tests/support/node_binary_path.rs`. A shared test-support crate would be a new crate and a new row
of ADR 0004 section 3, which this move does not add.

**Seals tighten.** Out of `sdk` the adapters can no longer mint the three seals. The rules of the move:

- No permit mint of any kind: no `pub` constructor and no `test-support` mint of `SendPermit`, `PreActivationPermit`
  or `ViaClient`.
- The tests that move drive a real `Profile` or a scripted node (70 files name the real adapter today, 513 uses
  [C5]); the tests that stay in `sdk` use no adapter.
- A compile-fail probe from the new crate shows that none of the three can be built there.
- No accessor that returns `DeviceAuthKey`, or any other reference to a secret key, becomes `pub` for the move. The
  intro adapter signs `IntroReadProof` and `IntroConfirmProof` with the device key, and `OwnIntroQueue::auth_key()` was
  `pub(crate)` while `OwnIntroQueue::of(&Profile)` is `pub`; making `auth_key()` `pub` would have given any composition
  root `DeviceAuthKey::sign(&[u8])` in every signing domain, with no `SendPermit`, after the device was removed. `sdk`
  hands the adapter a sealed intro signer instead, whose methods sign typed statements only (the intro read and the
  intro confirm over the node peer id and the nonce), as `TemporaryIdentity` already does for linking and as the
  `DeviceSigner` of section 2.5 does. The signer holds a `&DeviceSigner`, which owns the state and lends no key, and
  the account id and device id of the profile (section 2.5.2). It has the
  shape of the capability types of section 2.5: no `Debug`, `Display`, `Serialize`, `Clone` or `Copy`, and no key
  bytes of its own. `Profile::permitted_signer` makes the refusal, and `PermittedSigner::intro_signer` hands the by-value `IntroSigner` to the two
  intro port methods, `read_own_intro` and `confirm_own_intro` (section 2.5.2); the probes of section 2.5.5 hold
  the path to the signer closed beyond `sdk`, and `crates/libp2p-client/tests/ui/fail/intro_signer_made_by_hand.rs`
  holds that no caller builds an `IntroSigner`.
- `OwnMailboxNode::fetch_on` and `IntroNode::read_own_intro_on` go on with the read that a dropped call left out; `fetch` and
  `read_own_intro` always ask anew. Their provided bodies ask anew, so an adapter that keeps no read is slower and never wrong.
  The signer is still lent by value for one call: what the adapter keeps between two calls is a public name, the number of the
  node or its answer, never a key or a signer (ADR 0021 section 2.14, "A read that outlives its call").
- `DirectoryNode::request_on` and `IntroNode::send_intro_on` do the same for a request with equal bytes and for the delivery of
  an equal blob, and `DirectoryNode::forget_request` drops the one that is out. Only the connection of a receiver uses them
  (`DirectoryClient::of_receiver`): every other request is asked anew. Which work goes on, and for how long, is decided in the
  SDK (`messenger/receiver/after_open.rs`), never in an adapter.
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

**Decision.** Inside `sdk`, `Profile` holds two capability handles, `Vault` and `DeviceSigner`, and plain fields for
the rest; the public API does not change
(the 55 `pub` methods and the `impl Profile` blocks stay where they are; public domain handles are not decided). The
design had six handles; two carry a security claim and four only group state:

| Handle | Owns | Claim it carries |
|---|---|---|
| `Vault` | the root key | a domain module cannot unseal: no method returns the key, and every use of the key is a method that seals or opens one family of records |
| `DeviceSigner` | the device key state | a removed device signs nothing with its device key: every signing method is on `PermittedSigner`, which only `Profile::permitted_signer` makes, after the refusal of the same profile, and signs a typed statement, never `&[u8]` (ADR 0027 section 2.4 for every signature, which holds by type for sends; for signatures it holds by type and by the lint entries of section 2.5.5 outside `device_signer.rs`, and by review inside that file (E-w)) |
| `Records` | the database | none (typed access to the store, the database and its transactions) |
| `Clocks` | the wall clock | none |
| `Ledgers` | the per-open in-memory ledgers | none |
| `Events` | the event hub of the own-device notices | none |

One design (this section), one pilot on `directory` (707 code lines [D4]), then the waves of 2.5.7. The measures of
this design carry the labels `[E1]` to `[E4]` and `[E7]` to `[E9]` and were taken at commit `c282d8c7`.

**Status.** Built: `Vault` (W1) and `DeviceSigner` with `PermittedSigner` (W2). Not built and not planned, by the pilot verdict of 2.5.7: `Records`, `Clocks`, `Ledgers` and `Events`; what they would have held stays as plain fields of `Profile` (`crates/sdk/src/profile.rs`). Sections 2.5.1 to 2.5.3 give the design as decided, with the measures of the base; they describe built code only for the two key handles.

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

#### 2.5.1 The fields of `Profile` at the time of the decision, and their planned owners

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
| 10 | `lists_fetched` | `ListsFetched<SpentListFetch>` | `Ledgers` | in memory, empty at every open |
| 11 | `intro_answers` | `IntroAnswers<SenderDeviceAddress>` | `Ledgers` | in memory, empty at every open |
| 12 | `events` | `EventHub` | `Events` | |
| 13 | `contact_device_notices` | `ContactDeviceNotices` | stays | in memory: the number of this open, which every line of a contact's devices carries, and the wake |
| 14 | `root_key` | `RootKey` | `Vault` | holds the root key |
| 15 | `lock` | `Mutex<Box<dyn FileLock>>` | stays, declared last | released after the database is closed (drop order of the fields); the `Mutex` lends it through a shared reference to one password change at a time |

`Profile` holds the two key handles and plain fields for the rest. `lock` stays the last field, so the database is closed
before the lock is released. The open chain makes `Vault` and `DeviceSigner` once
(`open/from.rs`, the only constructor of `Profile`) and the create chain reaches them through the open chain.

#### 2.5.2 The six types

Each type is in a module of its own under `crates/sdk/src/profile/capability/` (`vault.rs`, `device_signer.rs`,
`records.rs`, `clocks.rs`, `ledgers.rs`, `events.rs`, joined by `capability.rs`), with private fields. The module is a
sibling of the domain modules, not an ancestor, so no domain module can read a private field of it. The types are
`pub(in crate::profile)`, except `DeviceSigner` and `PermittedSigner`, which are `pub(crate)` with private fields:
`Profile::signer()` and `permitted_signer()` are called from 13 files outside `profile` [E4], and a
`pub(in crate::profile)` type in a `pub(crate)` signature is a `private_interfaces` warning, red under `-D warnings`.
The same rule holds for any other accessor reached outside `profile`: its type is widened to `pub(crate)` in the same
change, with the field private; only `signer()` is [E4]. The methods are as written; `PermittedSigner` is a carrier of
`DeviceSigner` and not a seventh handle.

```rust
// vault.rs: every method is one record family sealed under the root key (ADR 0001 section 2.3.1).
pub(in crate::profile) struct Vault { key: RootKeyHandle } // the handle of pigeon-key-protection: each method below calls one of its operations
impl Vault {
    pub(in crate::profile) const fn new(key: RootKeyHandle) -> Self;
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
    // own mailboxes: mailbox_vault::{load_mailbox, create_mailbox, rotate_mailbox}
    pub(in crate::profile) fn mailbox(&self, database: &Database, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError>;
    pub(in crate::profile) fn create_mailbox(&self, database: &Database, network: &NetworkId, clock: &dyn Clock)
        -> Result<OwnMailbox, StoreError>;
    pub(in crate::profile) fn rotate_mailbox(&self, database: &Database, mailbox: &OwnMailbox, clock: &dyn Clock,
        also: impl FnOnce(&Transaction<'_>, u64) -> Result<(), StoreError>) -> Result<OwnMailbox, StoreError>;
    // the sealed seed, moved into a new account: stored_seed::open_stored
    pub(in crate::profile) fn stored_account(&self, database: &Database, device_id: DeviceId, registration_id: RegistrationId)
        -> Result<Account, ProfileError>;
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

The free functions over a database and a root key (`load_mailbox`, `create_mailbox`,
`rotate_mailbox`) and the mailbox keys they handle are operations of `RootKeyHandle` in `pigeon-key-protection`,
which `Vault` calls; no `sdk` item takes or returns a `RootKey`, so the carriers that held one (`HedgedDelayDraw`,
`WipedDevice`, the `baselines.rs` parameter) take `&Vault` or a `&dyn DelayDraw`. The create and open chain of the profile
(`create`, `unlock_or_create`, `check_open_account`, `bind_with_seed`) works on the local root key before a `Vault`
exists, inside `pigeon-key-protection`: that is the lifecycle set of 2.5.5, and it returns the handle that `Vault::new`
takes. Three hooks, none of which returns a `RootKey`, replace the reads of the field in tests: `scratch_database_key` for
the `create_database_key(&self.root_key)` of `correspondents/blob_probe.rs`, `keep_prekeys` for
`Profile::keep_private_prekeys` and `create_mailbox_with_keys` for the fixed-key mailbox of
`profile/test_mailboxes.rs`.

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
        creation: CreationWitness) -> Result<FirstRecords, CoreError>;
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
    // I16: pigeon.network-access.v1, through the signer of one network
    pub(super) fn access_signer(self, network: NetworkId) -> AccessSigner<'a>;
}
// IntroSigner: `pub`, three private fields (`signer: &'a DeviceSigner`, `account_id` and `device_id`); it is defined in `device_signer.rs`, and its
// two methods, `sign_intro_read` and `sign_intro_confirm`, take `self` by value.
// BatchOrder<'a> { node_peer_id: &'a [u8], sequence: u64, room: PublicationRoom }: one order type for both batch
// methods, so that the methods stay under the argument limit; the account id and the device id come from the signer.
```

Rules of `DeviceSigner` and `PermittedSigner`:

- **Typed statements only.** Every statement above is built inside `pigeon-crypto` or `pigeon-core` from typed inputs, and
  the five domains are the five of the profile's device key (Appendix A). `DeviceAuthKey::sign(&[u8])` has no caller in `sdk`
  outside tests, and H1 bans it.
- **A refusal and a signer are made together and spent together.** `DeviceSigner` has no signing method. Every signing
  method is on `PermittedSigner`, takes `self` by value, and the only way to hold one is `Profile::permitted_signer`,
  which refuses for `self` and lends the signer of `self`. So: a signature with no refusal does not compile (there is
  nothing to call); a refusal of one profile cannot be spent on the signer of another (no signing method takes a refusal
  as an argument, and the constructor reads both from the same `self`); a discarded refusal signs nothing (before this
  type the sites held a refusal and discarded it with `let _ =`; they call `permitted_signer()?` now, and a value
  that is dropped unused makes no signature); one refusal covers one signature. Where one flow signs twice
  (`keep_first_records`, which `publish` calls, signs a bundle and a batch), the second signature
  calls `permitted_signer()` again: one more read of the observed set per signature, at most two per flow,
  local. `seal_from_device` and `bind_provisioning` read the
  refusal right before the binding they sign, so a device that learns of its removal during a send signs no further
  binding.
- **A signer of one profile signs for that profile only.** A method that takes an account, account keys or a seed
  refuses one of another profile before it signs. `first_records` also takes the `CreationWitness` that
  `PendingSeed::confirm` returns (ADR 0001 section 2.5), and passes it by value to `RecordSigner::first_device_list`, which refuses a witness of another account with
  `WrongAccount` before it signs, so the first list of an account is signed once per confirmation. `identity.rs` keeps
  the witness in an `Option` and takes it on the first publication: a first publication that fails after the take leaves
  the identity unable to publish a first list again in that process (`FirstRecordsAlreadySigned`); the kept records are sent again without a witness (ADR 0014 section 2.9.1).
- **A signed own list spends a unit of the grant of a gated act.** `RecordSigner::own_device_list` takes a
  `ListingUnit` by value and refuses a unit of another account (`WrongAccount`) before it signs. A grant and its units
  are typed by the act that made them, `ListingGrant<PasswordAct>` and `ListingGrant<TypedSeedAct>` (sealed markers of
  `pigeon-crypto`), and `sign_own_list` of `pigeon-core` takes a `GrantedChange`, which pairs a password unit only with
  a `PasswordListChange` (`Rejoin`, `ListLinked`, `ListedAgain`, `RevokeChosen`, `RemoveThisDevice`) and a typed-seed
  unit only with a `TypedSeedListChange` (`Rejoin`, `ListRecovering`, `ListedAgain`, `RevokeOwn`): a password
  confirmation cannot sign the listing of a recovery nor the revocation of the own key. The engine of `sdk` builds the
  pair from the planned change by `TryFrom`; a change of the other act is `OwnListError::WrongWitness` before a unit is
  taken, and nothing is signed. Only
  `pigeon-crypto` makes a `ListingGrant`: `ListingGrant::of_password_unlock` (from the fresh unlock of the password
  confirmation, which opens the sealed seed of the profile) and `ListingGrant::of_typed_seed` (the seed typed in full);
  both bind the grant to the classical identity key of the seed they read. `of_password_unlock` takes any fresh
  `Unlocked`, so the functions that make one (`unlock_password_only` and `unlock_with_factor`) are banned in `sdk`,
  `libp2p-client` and, at zero sites, in `pigeon-core` and `pigeon-store`, the crates that hold the account seed or its
  sealed form: of the crates that hold the account seed, only `pigeon-key-protection` reaches them
  (`confirm_password`), and a helper of core or store cannot unlock a wrap of its own and mint a grant. The test
  `the_core_and_store_bans_on_the_unlock_functions_fire_and_match_their_block` of `pigeon-sdk` runs the control with
  each of the two blocks. A grant gives at most
  `MAX_LISTING_ATTEMPTS` units (ADR 0025, LV15), never persisted and never raised again. `confirm_password` returns the
  password grant with the account, `UserAuthorization` and `SpentAuthorization` carry it, the pending linking and the recovery
  candidate carry it to the engine, and `sign_own_list` spends one unit per list, so `sign_own_list` and the
  crate-private `device_list_with_intent` need no clippy entry and no suppression site. The grain of three claims changes
  with it: where one reviewed statement signed, now any holder of a grant
  signs for its own account, at most `MAX_LISTING_ATTEMPTS` lists per act of the person and only for that account;
  the bytes of a signed own list leave by value only as a `KeptDeviceList`, which `ObservedTransition::observe_kept`
  returns for the `IntendedDeviceList` it takes by value (so a list is observed once) and
  `IntendedDeviceList::without_exemption` returns where no kept list is observed yet; an `IntendedDeviceList` has no
  byte accessor, so the keeps of `sdk` are their callers, store the bytes of the kept list they just made, and the
  engine can publish nothing but that kept list (compile-fail case `kept_list_unkept_bytes_are_private`). No product code outside `pigeon-store` reads
  the device key of the profile: `DeviceState::auth_key` is `pub(crate)`, and a `DeviceState` uses it only through its
  ten typed operations (nine signatures and `public_key`: `public_key`, `device_bundle`,
  `first_records`, `account_signing_device`, `seed_signing_device`, `batch_signer`, `sending_device`,
  `bind_provisioning`, `intro_read_proof`, `intro_confirm_proof`).
- **The intro signer is made from the same value.** `PermittedSigner::intro_signer` gives an `IntroSigner` that holds
  `&DeviceSigner` and signs one intro read or one intro confirm. The intro port methods that need the proof,
  `read_own_intro` and `confirm_own_intro`, take the `IntroSigner` by value, not a `SendPermit` that they would ignore.
  The callers (`messenger.rs`, `messenger/receiver/open.rs`, `messenger/receiver/confirm.rs`) call
  `self.profile.permitted_signer()?.intro_signer()`, and `OwnIntroQueue` holds no key (it keeps the account and the
  device id). The rule of ADR 0027 section 2.4 (a send takes its refusal by value) holds by type, because the
  only path to an `IntroSigner` is the `Ok` of the refusal, and the assertions that pin the two port signatures name
  the `IntroSigner`. The intro signer of section 2.4 holds a `&DeviceSigner`, which owns the state and
  lends no key, so it is not a carrier of a `&DeviceAuthKey` (below).
- **The signer of the account proof is made from it too, with the network.** `PermittedSigner::access_signer` gives an
  `AccessSigner` (`pub`, four private fields: the three of `IntroSigner` and the network) that signs one proof for that network
  and takes `self` by value ([ADR 0039](0039-account-proof-on-a-private-connection.md)). Its only caller is
  `Profile::entry_to` in `capability/network_entry.rs`, which makes the `NetworkEntry` that a port takes for a connection of
  class N. A `NetworkEntry` is the public network, or a private one with its signer: a private network without a signer does not
  compile outside that file (probe `crates/sdk/tests/ui/fail/network_entry_of_a_private_network_without_a_signer.rs`). `Profile::network_entry`
  is `pub`, for a program that opens a connection to a directory itself; it makes the same refusal.
- **No type outside `device_signer.rs` holds a `&DeviceAuthKey`.** The three external types that hold one are
  `SendingDevice`, `BatchSigner` and `SigningDevice` (`pigeon-core`). The typed operations of `DeviceState` build them,
  they are spent inside `device_signer.rs`, and they are never a parameter, field or return value of another sdk item.
  `PermittedSigner`, `IntroSigner` and `AccessSigner` hold a `&DeviceSigner`, which owns the state and reads no key. The carriers that held one
  are gone: `OwnIntroQueue` has no `auth_key` field or accessor; `OwnListOperation::RecoveryListing`,
  `Work::Listing` and `ListingContext` use `public_key()` only and take a `DeviceAuthPublicKey` by value; `OwnDevice`
  has no `device_key` field and holds no signer. The seal step calls `permitted_signer` on the profile of the send,
  right before `bind_provisioning`. Tests build the `OwnDevice` literal without the key. No public field
  and no accessor holds a device key: `DeviceState::auth_key` is private to `pigeon-store` (the trybuild case
  `device_state_lends_no_raw_key` of `sdk` holds it, E0624), and raw signing stays banned (`DeviceAuthKey::sign`, H1).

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
    lists_fetched: ListsFetched<SpentListFetch>,
    intro_answers: IntroAnswers<SenderDeviceAddress>,
    rotation_delay: Mutex<RotationDelay>,
}
impl Ledgers {
    pub(in crate::profile) fn new() -> Self;
    pub(in crate::profile) const fn lists_fetched(&self) -> &ListsFetched<SpentListFetch>;
    pub(in crate::profile) const fn intro_answers(&self) -> &IntroAnswers<SenderDeviceAddress>;
    pub(in crate::profile) fn rotation_delay(&self) -> RotationDelay;
    pub(in crate::profile) fn set_rotation_delay(&self, delay: RotationDelay);
}
pub(in crate::profile) struct Events { own: EventHub }
impl Events {
    pub(in crate::profile) fn at_unlock(database: &Database, account_id: &AccountId) -> Result<Self, StoreError>;
    pub(in crate::profile) const fn own(&self) -> &EventHub;
}
```

`Records::database()` hands out the database, which holds the record keys inside and gives none out; it is not a key
accessor. `Profile::rotation_delay` and `set_rotation_delay` stay `pub` and call `Ledgers`. During the waves the four
grouping handles are reached through `Profile::records()`, `clocks()`, `ledgers()` and `events()`; while the field is
still on `Profile` each returns a borrowed view built from it, and when the field moves the accessor returns the owned
handle. A call such as `self.records().database()` compiles in both forms, and helpers keep taking the types of the
store and of `core` (`&Database`, as `Vault` does) and never a handle, so no signature changes between the two.

#### 2.5.3 The files: handles per `impl Profile` file

The measure [E2] maps each of the 65 files of [D1] to the handle or handles it needs, from the reads of the field in
non-test code; [E3] does the same for the 22 other files of the `profile` tree that read a field and for the files
outside it that use `Profile::device()` ([E4]). The totals, over the 61 product files of the 65 (4 are `cfg(test)`
modules): root key 12 files with the 4 outside the 65 that read it (16 in all), device key state 19 and 5 (24), database
35 and 9 (44), clock 5 and 1, ledgers 8 and 3, events 4 and 0, and 15 of the 61 read no field that moves (the rows
marked "Profile only" in [E2]: they read `device_id`, `account_id`, `database_path`, `kdf_cost` or `linking`, or call
other `Profile` methods). The figures of [D3] (22, 18, 49) are greps over the raw text: the root-key grep matches the wrapped
key of the key files in three files, a struct field in one and a test in one, and the device grep misses the reads
through `Profile::device()`. The figures above are the ones the plan uses.

#### 2.5.4 `DeviceSigner`: the inventory of the signing sites of the device key

Appendix A lists every place where `sdk` makes the device key sign: 16 call paths in 12 files, with the signing
domain, the typed statement, the site and the method of `PermittedSigner`, `IntroSigner` or `AccessSigner` that signs it. Eleven signing domains of the
device authentication key are registered; seven are signed with the profile's key (device bundle, prekey batch, session binding, intro read, intro confirm, intro notify and network access: I1 to I16), two are retired and never
signed again, and two are signed with a temporary key of a linking, which is not the device key. The inventory is
what the security review signs off, with the decision of 2.5.2 that a refusal and the signer are made together.

#### 2.5.5 Holders, escapes and probes

**H1. "A domain module cannot name the root key or the device key."**

Scope. A domain module is any module of `profile` that is not a capability module and not in the lifecycle set.
The lifecycle set is the code that runs before a `Vault` and a `DeviceSigner` exist or that handles the key files. Its
root-key part is the crate `pigeon-key-protection` (ADR 0004 section 3), the only dependent of which is `pigeon-sdk`:
the key-protection code (tier selection, staged creation, the attempt list, remove-anyway, unlock hints aside), the key
file unlock and creation, the open chain `unlock_or_create` and the clearing of leftovers, the held lock with its
signature pin, the password confirmation (`confirm_password`: it unlocks the key file and checks that the root key opens
the seed of this profile, taking the root key from the key file each time), the change of the password and the keys of
the new-device draft (`new_draft`). The crate keeps the root key behind `RootKeyHandle` (a private field, no `Clone`,
`Debug`, `Display` or `Serialize`, zeroized on drop, made only inside the crate) and offers the operations that use it:
the stored seed, the database key, the keys of the mailbox vault and the load of the device state. No public item of the
crate names `RootKey` (`crates/key-protection/public_items.txt`, held both ways by
`crates/key-protection/tests/it/public_inventory.rs`) and the crate re-exports no function of a lower crate. What stays
in `sdk` is no holder of a root key: `open/*`, `stored_seed.rs`, `password_change.rs`, `removal.rs`, `authorization.rs`
and the protection offer and unlock hint of `key_protection/` call the crate and keep the handle; `Vault` holds the
handle and `mailbox_vault` takes it. The unit tests of the lifecycle modules (`profile/tests/device_id.rs`) are in the
same set. The new-device draft (`new_device_draft/`) holds only the draft keys that `new_draft` returns.
The `Vault` claim covers the root key. `Vault::stored_account` opens the sealed seed into a new `Account` and lends
no seed: `Account::seed` is `pub(crate)` of `pigeon-core`, the account writes its own seed into a provisioning
(`Account::provision_seed_into`) and nothing else reads it, so no domain module outside `core::account` reads or passes a `Seed`. The seed of a received
provisioning leaves `pigeon-crypto` only through `BoundProvisioning::take_seed` (ADR 0025 section 2.8.3). The compiler holds
this (`crates/sdk/tests/linking_state_ui.rs`, the cases `own_api_account_seed_is_crate_private` and
`received_payload_lends_no_seed_bytes`). The seeds that a member can provision are those it can hold: a `Seed` comes
only from its constructors (`parse_typed`, `from_provisioning`, `SealedSeed::open`, `PendingSeed::confirm` and
`BoundProvisioning::take_seed`) and from `Account::seed`, which is `pub(crate)`; no `clippy.toml` entry stands in for
that, and none is needed.

Holder 1, visibility (the first mechanism). `Profile` has no field of type `RootKey`, `DeviceState` or `DeviceAuthKey`.
`DeviceSigner.state` is a private field of a type defined in a module that is not an ancestor of any domain module, and
the root key is a private field of `RootKeyHandle`, in another crate: no module of `sdk` can read it (privacy across the
crate boundary), and `RootKeyHandle::new` is `pub(crate)` to `pigeon-key-protection`, so no `sdk` code makes a handle
from a key. A trybuild probe cannot hold this (it compiles an external crate against the public surface of `sdk`,
and the capability types are not public); a probe on a method that does not exist forbids nothing, so none is listed
for `Vault`.

Holder 2, the compiler (the third mechanism; needed). Visibility does not hold what is written inside the capability
modules, which is the whole of the escapes below. No `clippy.toml` of `sdk` or of a member above it carries a row for
it: the calls that only `pigeon-key-protection` may make are held by the types.

| Callee | How the compiler refuses it outside `pigeon-key-protection` |
|---|---|
| The root key functions of `pigeon-crypto` (`create_password_only`, `create_password_only_with_seed`, `unlock_password_only`, `change_password`, `create_with_factor`, `unlock_with_factor`, `change_password_with_factor`, `create_with_os_keychain`, `rewrap_onto_os_keychain`, `create_with_new_hardware_key`, `rewrap_onto_new_hardware_key`, `ExistingRootKeyT1Wrap::into_attempt`) and `Unlocked::into_parts`, the one function that would hand a root key to a caller with no type spelled | the last argument is a `&KeyProtectionCharter`; a crate with no edge to `pigeon-key-protection-charter` cannot name it, and the charter has no public constructor without the feature `mint` that only `pigeon-key-protection` enables on a normal edge (ADR 0004 section 13.3, Graph rule 17) |
| The key file items of `pigeon-store` that edit the attempt list and the key files (`record_attempt`, `create_t1`, `create_staging_database_for_attempt`, `clean_up_attempts`, `remove_anyway`, `remove_anyway_preview`, `RemoveAnywayConfirmation::confirmed_by_the_user`, `change_kind`, `change_kind_to_t1`, `create`, `replace_root_key`) | the same last argument |
| `os_keychain_source` of `pigeon-platform`, the only product constructor of the T1 store source | the same argument |
| `DeviceAuthKey::sign`, the signing of any fields in any domain of the device key, with no refusal | the method is `pub(crate)` of `pigeon-crypto`, and it takes a `SigningDomain<DeviceAuth>`, so no domain of another key kind compiles; tests of other crates sign fields of their own through `DeviceAuthKey::sign_for_tests`, which exists only under `test-support` (a marker of the product artifact check) |
| `RootKey`, `DeviceState` and the listing grant parts | no type entry: the type is reachable from `sdk` only through `pigeon-crypto`, and the charter on `into_parts` and on the constructors above stops every producer of a root key |

`RootKey` is held in `sdk` at zero sites by H1 (the handle has a private field and lends nothing: its operations return
the account of the stored seed, the database key, the mailbox vault keys and the device state, never the key), by the
assertions of H2 and by the charter on `into_parts`. The listing rule of `public_items.txt` is red on any public item of
`pigeon-key-protection` that names `RootKey`, so the crate cannot pass one on either, and it is also red on a public
item that names `KeyProtectionCharter` or `OsKeychainSource` outside the `test-support` lines, so the crate never
returns the charter or a T1 source either. `DeviceState` is held by its private fields (it has no `Clone`, `Debug` or
`Serialize`, and its key accessor `auth_key` is `pub(crate)`), by the crate boundary of the producers of a `RootKey` that
`DeviceState::load`, `load_or_create` and `store_new` need, and by the signing method above. A `&DeviceAuthKey` of the
profile has one source, `DeviceState::auth_key`, private to `pigeon-store`; the other `DeviceAuthKey` values in `sdk` are
fresh keys of the draft and test keys; a type or method that names one can hold it, and signs nothing raw with it. Tests
read the public half with `signer().public_key()` and get a key reference through one hook,
`Profile::device_key_for_test(&self) -> &DeviceAuthKey` under `test-support`, which reads
`DeviceState::auth_key_for_tests` (`test-support` of `pigeon-store`, a marker of the product artifact check).

**H1 and the T1 store.** The T1 store port that a set-up, an unlock, a change or a clean-up borrows is `T1Store` of
`pigeon-key-protection`: an opaque value that holds the `FactorSource` of the `os-keychain` kind and has no `Clone`,
`Debug`, `Display` or `Serialize`. `T1Store::of_this_target()` makes it from the charter that the crate mints, and the
test-support constructor `for_a_test` takes a double; `Ports.os_keychain` is a `&T1Store`, and `sdk` keeps one in its
profile environment and passes it back, so no `sdk` module can call `os_keychain_source` (it has no charter) nor build a
source of its own. `T1Store::remove_profile` removes the files of a profile and its T1 item through the store, and
`T1Store::remove_key_file_alone` does so for a key file without a database and never removes a database, so the removals and
the discard of `sdk` call no key protection callee themselves.

The compile-fail cases hold each row: `crates/crypto/tests/secret_types_ui.rs` (`key_protection_*_takes_the_charter`,
`key_protection_charter_twins`), `crates/store/tests/key_files_ui.rs`, `crates/key-protection/tests/handle_ui.rs` (the
charter has no derive, literal, `Default`, `From` or static, and only `pigeon-key-protection` makes one),
`crates/platform/tests/ui/both/key_protection_charter_has_no_mint_without_the_feature.rs`, and in `sdk`,
`libp2p-client` and `node` the cases `key_protection_charter_is_not_*`, `os_keychain_source_takes_the_charter` and
`device_auth_key_sign_is_crate_private`.

Escapes closed, one line each (E-a to E-f read as written for `DeviceState`, which is held by its private fields and the
crate-private `DeviceAuthKey::sign`, and for `RootKey`, which is held by H1, the assertions of H2 and the charter on
`into_parts`; neither has a type entry, see Holder 2):

- E-a. A method of a capability module that returns `&RootKey`, `&DeviceState` or `&Arc<DeviceState>`: for `RootKey` no `sdk`
  module can obtain one to return (see E-r); for `DeviceState` nothing stops the return type, so it is held by review and by
  the fact that a held `DeviceState` signs nothing but through a typed signer. One that returns `&DeviceAuthKey`: nothing
  stops the return type either, and the key it returns signs nothing raw, since `DeviceAuthKey::sign` is crate-private to
  `pigeon-crypto`.
- E-b. A `pub(super)` or `pub(crate)` re-export or alias of the key type (`pub(super) use ... RootKey`, `type K = RootKey`):
  a re-export or an alias lends nothing: the key it names cannot be obtained in `sdk` (E-r) and a `DeviceAuthKey` it reaches signs nothing raw, since `DeviceAuthKey::sign` is crate-private to `pigeon-crypto`.
- E-c. A method that takes a key by reference and returns it inside another type (a tuple, an `Option`, a struct with a
  reference field, a `Box<dyn ...>`): for a root key no `sdk`
  module can obtain one to wrap (see E-r); the assertions of H2 (`Vault` lends no key and holds no field of another type) and
  the review of the capability files hold the rest. For a device key a carrier (a struct with a `&DeviceAuthKey` field, or a getter on `IntroSigner` or the provisioning
  carrier that returns one, the shape `OwnIntroQueue::auth_key` had before W2) holds a key that signs nothing raw
  (`DeviceAuthKey::sign` is crate-private to `pigeon-crypto`); and no `sdk` type outside that file holds one (2.5.2).
- E-d. `Deref`, `AsRef` or `Borrow<RootKey>` on a capability type: the assertions of H2 hold it:
  `Vault` implements none of `Borrow<RootKey>`, `AsRef<RootKey>` and `Deref` (`capability/vault/tests.rs`). The one `Borrow` impl of the key protection (`staged.rs`) is for `DatabaseKey`.
- E-e. A closure that receives the key (`with_key(|key| ...)`): no `sdk` module can obtain a root key to pass (the charter on `into_parts`,
  E-r); for a device key it is held by the review of the capability files (`Vault` has no method that takes a closure
  over the key).
- E-f. `Any` and `downcast_ref::<RootKey>()`: no `sdk` module can obtain a root key to downcast to, and for a device key it is held by
  the review of the capability files (no capability type implements or stores `Any`).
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
- E-r. A root key obtained by inference from a producer, with no line that spells `RootKey`
  (`let (key, _) = unlocked.into_parts();`): the one `pigeon-crypto` function that hands a root key to its caller
  untyped, `Unlocked::into_parts`, takes a `&KeyProtectionCharter`, which `sdk` cannot make, and every function of `sdk` that used to return a `RootKey`
  (`create`, `unlock`, `write_new_key_files`, `draft_root_key`) is in `pigeon-key-protection` and returns a
  `RootKeyHandle` or a draft key set. The crate lists no public item that names `RootKey`
  (`public_items.txt`), so there is no inference to hold: an `sdk` item that yields a root key cannot be written.

**H2. "The capability types leak no key and are not copied."**

Holder. No `Debug`, `Display`, `Serialize`, `Clone` or `Copy` on `Vault`, `DeviceSigner`, `PermittedSigner` and the
intro signer, and no `Default`; the key bytes they own are the fields `RootKeyHandle` and `DeviceState`, which zeroize on
drop in `pigeon-key-protection` (the handle owns the `RootKey` of `pigeon-crypto`) and `pigeon-store`. Two kinds of proof, each compiled:

- *The traits.* One assertion per type and per trait with the `assert_not_impl!` macro defined in
  `crates/sdk/src/test_type_probes.rs` (one definition, shared by every test of the crate that asserts a missing
  trait): in `capability/vault/tests.rs` for
  `Vault`, in `capability/device_signer/tests.rs` for `DeviceSigner`, `PermittedSigner`, `IntroSigner`, `AccessSigner` and
  `SendingDevice` (the core carrier of the device key), and for each field type that holds key bytes: `RootKeyHandle`
  (probes in `crates/key-protection/tests/ui/fail/handle_is_not_*.rs`, each with a pass twin; `Vault` asserts the view from
  `sdk`) and `RootKey` (probes in `crypto/tests/ui/fail/root_key_*.rs`),
  `DeviceAuthKey` (`device_auth_*.rs` the same) and `DeviceState`, which gets all of them in the same file. The `Serialize` and `Deserialize` assertions name `serde::Serialize` and `serde::Deserialize`; `serde` is not
  in `[dependencies]` of `sdk` (so product code cannot write a derive or an impl), and it is in
  `[dev-dependencies]` of `crates/sdk/Cargo.toml` with a comment that says it is there for the assertions and the
  probes only, as `crates/crypto/Cargo.toml` does (a gate file, so the hunk gets a security review; ADR 0004 names no rule
  on `serde` for `sdk`). Without it the assertion does not compile and a probe
  fails on `E0433` (an unresolved crate), which proves nothing; with it the probe fails on `E0277` (the trait bound),
  and its `.stderr` names the trait. The compiler answers: a `derive` or an `impl` in any module or crate of the build
  shows here. The assertions on `DeviceState` and on `RootKeyHandle` need no `expect`: neither type has an entry.
- *The fields.* A field-bound assertion, as `root_key_is_zeroize_on_drop_locked_block` is in
  `crates/crypto/src/local_protection/key_material.rs`: it destructures the struct without `..`, so a new field or
  another field type does not compile. In `capability/vault/tests.rs`:
  `const _: fn(Vault) -> RootKeyHandle = |Vault { key }| key;`; in `capability/device_signer/tests.rs`:
  `const _: fn(DeviceSigner) -> DeviceState = |DeviceSigner { state }| state;` and, for the carriers,
  `const _: for<'a> fn(PermittedSigner<'a>) -> (&'a DeviceSigner, AccountId, DeviceId) = |PermittedSigner { signer,
  account_id, device_id }| (signer, account_id, device_id);` and the same for `IntroSigner` (three fields, no `..`) and `AccessSigner` (four, the network with them); in the tests of `crates/store/src/device_state.rs`:
  `const _: fn(DeviceState) -> (RegistrationId, DeviceAuthKey) = |DeviceState { registration_id, auth_key }|
  (registration_id, auth_key);`. The two crypto types are bound to their zeroizing storage where they are defined
  (`RootKey` by the test above, `RootKeyHandle` by `the_handle_zeroizes_on_drop_because_its_one_field_does` of `pigeon-key-protection`; `DeviceAuthKey` by `device_auth_key_is_zeroize_on_drop_locked_block` in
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
- E-m. A marker impl on a field type (`impl Debug for RootKey`): the assertion on the field type, and the probes in `crypto` and in `pigeon-key-protection`.
- E-n. A wrapper type that derives the trait over a capability: the derive needs the capability to implement the trait
  (a bound), so it fails to compile; a wrapper that derives it over a reference copies the reference, not the key.
- E-o. A `Deref<Target = RootKeyHandle>` or `Deref<Target = DeviceState>` to the key: E-d of H1.
- E-p. A clone through a shared reference (`(&vault).clone()`): there is no `Clone`, so the call copies the reference
  only, and the assertion holds that no `Clone` is added.
- E-q. A `Serialize` impl: in product code of `sdk` the trait cannot be named (`serde` is a dev-dependency); in a test
  module the assertion fails; on a field type in another crate it is E-m.
- E-s. A field changed to a copy of the key bytes (`RootKeyHandle.root_key: [u8; 32]`, a non-zeroizing wrapper): the
  field-bound assertion does not compile.

**H3. "A removed device signs nothing with its device key" (the type rule of 2.5.2).** Holder: `DeviceSigner` has no
signing method; every signing method is on `PermittedSigner` (taking `self`) or on the `IntroSigner` or the `AccessSigner` made from it; the
only constructor is `Profile::permitted_signer`, an `impl Profile` block in `device_signer.rs` that reads the refusal
and the signer from the same `self`; `PermittedSigner` has a private field, no `Clone`, `Copy` or `Default`
(assertions of H2). `DeviceAuthKey::sign` is banned in `sdk`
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
- E-v. One refusal, two signatures: `PermittedSigner`, `IntroSigner` and `AccessSigner` have no `Clone` or `Copy` (assertions), and the
  signing methods take `self`.
- E-w. A signing call added to `DeviceSigner` itself, or in another type of `device_signer.rs`, outside `impl
  PermittedSigner`, the intro signer and the access signer: held by review of that one file at every change to it.
  `DeviceSigner` has `new`, `registration_id` and `public_key` only, so a signing method is a visible hunk. This is the
  second escape that stays with review.

**Probes that `trybuild` can build** (the public surface of `sdk`; the drivers in `crates/sdk/tests/ui` and
`crates/libp2p-client/tests/ui`, each with its compiling control):

| Probe | Shows | Control |
|---|---|---|
| `crates/libp2p-client/tests/ui/fail/profile_signer_is_crate_private.rs`: `profile.signer()` from an external crate | the path to the signer is closed beyond `sdk` | `crates/sdk/tests/ui/pass/profile_public_key_is_readable.rs` (exists) |
| `crates/libp2p-client/tests/ui/fail/permitted_signer_is_crate_private.rs`: `profile.permitted_signer()` from an external crate | the only way to sign is closed beyond `sdk` | the same control |
| `crates/sdk/tests/ui/fail/intro_signer_{clone,copy,debug,display,default,serialize,deserialize}.rs` | the pub intro signer leaks and copies nothing; each fails on the trait | `crates/sdk/tests/ui/pass/intro_signer_names_the_type.rs` |

A probe on a method that does not exist forbids nothing, so none is listed for `Profile::device()`,
`OwnIntroQueue::auth_key` or `OwnIntroQueue::intro_signer`. No probe is listed for the claim "a domain
module cannot name the key" (inside `sdk`, not buildable) or for `Vault` (no public path to name).

**Acceptance.** A security review accepts H1 to H3 and signs off the inventory of Appendix A before
the pilot starts. The accepted holder is the six method entries
with their controls,
the closed list of root-key producers, the assertions of H2 (traits and fields), the signature pins, the carrier list
and the capability files read at each wave.

#### 2.5.6 The path beyond `sdk`

`Profile::signer() -> &DeviceSigner` and `Profile::permitted_signer() -> Result<PermittedSigner<'_>, SdkError>` are `pub(crate)`
(probe `crates/libp2p-client/tests/ui/fail/profile_signer_is_crate_private.rs`, control
`crates/sdk/tests/ui/pass/profile_public_key_is_readable.rs`). `Profile` has `pub fn device_public_key()` (the public
half) and, under the `test-support` feature that only a `[dev-dependencies]` entry may enable, `device_key_for_test()`
and `intro_signer_for_test()`, which makes the refusal of `permitted_signer` and returns an `IntroSigner`. No key
accessor is `pub` for the adapter move (section 2.4).

#### 2.5.7 The waves and the decision at the pilot review

The waves move one field family each, in the order: the pilot, W1, W2, W3, W4, W5 (W3 and W4 may swap). W1 and W2 were independent of the grouping handles: they carry the two claims and take `&Database` as the store argument, so they did not wait for the types of the pilot.

**Gate files and gate shapes of W1 and W2** (each hunk gets a security review). W1
changed `crates/sdk/clippy.toml` (four `RootKey` method entries) and `crates/sdk/Cargo.toml`. W2 changed the same two
files (the `auth_key` and `DeviceAuthKey::sign` entries; the `auth_key` entry left with the own-list grant) and
`crates/store/src/device_state.rs` (the field-bound test). The key protection later moved to `pigeon-key-protection` with
those methods, and the entries and their control sources are gone: the charter of Holder 2 holds the calls, and the root
manifest sets both ban-list lints to `forbid`, so no `expect` can be written.

**Criteria at the pilot review** (a security review reads the pilot diff and the capability files; the decision follows
the numbers the pilot report states):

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
   redesigned under security review before any code.

**Verdict of the pilot review.** W1 and W2 are released (criteria 1 and 2 hold). W3 and W4 are stopped by criterion 4: `Records` and `Events` narrow nothing a module reads, so what the four grouping handles would have held stays as plain fields of `Profile`, and the pilot views are reverted.

Not decided: public domain handles such as `profile.sessions().send(..)`; the public API belongs to the design of the
client.

#### 2.5.8 The profile module map and the open chain

`crates/sdk/src/profile.rs` points here for what it no longer carries in its module doc. The map below is the one the
code is compared against: the folders are the output of `ls -d crates/sdk/src/profile/*/`, the root files of
`ls crates/sdk/src/profile/*.rs`, of which `tests.rs`, `sharing.rs`, `test_environment.rs` and
`test_mailboxes.rs` are test code. A root file `x.rs` is the module `x`, with the folder `x/` when it has one.

**The open chain.** `Profile::open_or_create` (ADR 0002 section 2.1.1; ADR 0002; ADR 0008) runs four steps in this order
(`open/from.rs`; steps 1 and 2 are `pigeon_key_protection::open::unlock_or_create`, which returns a `RootKeyHandle`, and
step 3 is an operation of that handle), after the cryptographic self-test of the process (ADR 0001 section 2.15):

1. No `<db>.rootkey` yet: a new root key is made under the password, hedged with the account's seed (ADR 0013 row 3), at
   the tier of the first-run selection (ADR 0008 section 2.3 rule 3, `pigeon-key-protection`): T1 through the attempt list and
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
the answer to an intro message, `sessions/intro_answer.rs`). The order is held by review: no guard or test checks it. The files that carry what the domains share
upward are `directory/address.rs`, `directory/queue_drop.rs` (the drop of the queued copies that rides on the deletion of
session rows) and `devices/grants/receive.rs` (the duties of the receiving connection that the grants own), and the files
that sit in `sessions` because they call the domain below are `sessions/first_message/received.rs` (the choke of the receive
path, `Profile::received_holding`) and `sessions/device_send/grant_only.rs` (the grant-only message, sealed through the one
send path). A search of the product files of `directory` and `devices` for `profile::sessions`, `super::sessions` and every item that the `use self::sessions::` lines of `profile.rs` re-export at the profile root (such as `AckDue`, `Replies`, `Received` and `QueueCopy`) finds nothing. Test support that more than one domain needs is at the
profile level (`test_mailboxes.rs`). `key_protection`, `pending_publication` and `prekeys` stand outside that order: they import no
domain (`prekeys` imports `pending_publication`, which never imports `prekeys`) and no domain imports them (a search of the `super::` and `crate::profile::` imports of the product files finds none).

**The folders**, one line each:

| Folder | Kind | What it holds |
|---|---|---|
| `directory/` | domain, lowest | the contacts, the accepted correspondents, their trust, the notices of the removed and the added devices of a contact and the deletion of the session rows and grants of a revoked contact key |
| `devices/` | domain | the devices of the own account, their observed set, standing and exits, and the write grants with the one grant gate (`devices/grants/gate.rs`) |
| `sessions/` | domain, highest | the session rows, the send path (`device_send`), the receive path (`first_message`) and the answer to an intro message (`intro_answer.rs`) |
| `open/` | lifecycle | every entry that opens, creates or checks a profile, and the one function under them (`from.rs`) |
| `key_protection/` | lifecycle | what the profile adds to the key protection of `pigeon-key-protection` (ADR 0008): the protection offer, the unlock hint, the class of the key store, and the forgetting of the attempts of a key store |
| `pending_publication/` | lifecycle | the publication of a linked device's bundle and one-time prekeys, kept so that a stop in the middle can be finished, and the refill, custody ledger and retired list of the one-time pool |
| `prekeys/` | lifecycle | the rotation of the own static prekey pair, the held private prekeys and the publication status. Its entries: `keep_prekeys` of the receiver, on the directory connection, and those that need no node: `settle_cut_step` of the receiver, for the bundle that a step left on its way when nobody goes on with it, and the wipes of the retired prekeys, `wipe_read_to_end` of the receiver and `check_late_wipe` of the start of the messenger, of the opening of an inbox and of the receiver |
| `own_recheck/` | facade | the profile side of the periodic re-check of the own device list: the production draw (`draw.rs`) |
| `capability/` | handles | the owned values that hold a secret and expose only the operations that use it: the vault of the root key and the device signer (section 2.5.2); beside them the network that a connection of class N names, with the signer of its proof (`network_entry.rs`) |
| `history/` | local data | the local chat history: its rows, the list of the conversations, the settings, the retention and the usage (section 2.10) |
| `username/` | flow | the username a profile publishes in one network: its settings, its steps, the renewal, the withdrawal and what a front end reads of it |
| `environment/` | lifecycle | the parts of `environment`: the environment of an open and the unlock budget |
| `error/` | lifecycle | the part of `error` that says why a password was refused, and the tests of `error` |
| `tests/` | test code | the unit tests of the profile as a whole |
| `activation_records/`, `admission/`, `authorization/`, `contact_local_name/`, `linking_send/`, `node_address/`, `own_device_local_name/`, `own_node/`, `sibling_grant_send/`, `transaction/`, `vault/`, `wall_clock/` | test code | the tests of the root file of the same name |

**The other root files**, by group (the root files that have a folder above are described there): lifecycle: `open_mode`,
`exists`, `stored_seed`, `environment`, `error`, `password_change`, `removal`;
parts that several domains use: `authorization`, `claims`, `activation_records`, `transaction`,
`wall_clock`, `vault`; flows across domains: `linking_route`, `linking_send`, `sibling_grant_send`; the maps of the three
domains: `directory`, `devices`, `sessions`; test code: `tests`, `sharing`, `test_environment`, `test_mailboxes`;
and these, one line each:

| Root file | What it holds |
|---|---|
| `admission` | keeping the admission token of a public invitation |
| `capability` | the map of the capability handles, the folder above |
| `closed_removal` | removing a profile that is not open |
| `contact_deletion` | the delete of a contact by the user |
| `contact_local_name` | the local name of a held contact: a label that only this profile keeps |
| `own_device_local_name` | the local name of an own device, under its device key: a label that only this profile keeps |
| `history` | the map of the local chat history, the folder above: the two writes, the paged read and the delete |
| `kept_public_profiles` | the public profiles the profile file keeps: the own one, as signed, and the newest verified one of each contact |
| `node_address` | the home of the node of the account: the record that a caller that opens the account takes the node from |
| `own_mailbox_reads` | what this open proved of its own queues, and when it last acted on it; in memory only |
| `own_node` | the node the grants of this device's mailbox name |
| `request_deletion` | the delete of a message request by the user, of one and of all |
| `stored_profile` | what the folder of a profile holds, asked before a password |
| `stranger_setting` | the setting that refuses the first messages of strangers, read and written by the user |
| `unsent` | the unsent texts of the profile |
| `username` | the username a profile publishes in one network: the one call that is the whole path, over the folder above |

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

**No migration, no old format.** A database without the format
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

**Decision.** No web work now: the focus is native, and the code is kept ready for a later
web client. The storage backend must be swappable, so the store trait is built now and
not at the web adapter.

**Not built.** Any web adapter or web-store code. `Profile` and the trait stay synchronous (section 2.1,
"Synchronous"), so the web backend is the OPFS one named there and no asynchronous `Profile` is planned. ADR 0005 stays
as it is: the web stays in v1 behind its gates, and none of them is worked now. Its gate G4 now reads "behind the
record backend trait of `store`".

**What stays ready.**

1. The record backend trait with its durable-commit rule (section 2.1), so a web backend is a crate of its own that
   passes the same suite and is judged by the same rules.
2. Ports in `sdk` with no `libp2p` type in the domain code and the adapters in a crate of their own (section 2.4):
   a web client links `sdk` without the native transport; the workspace `libp2p` features are native ones (`tokio`,
   `tcp`, `quic`, `tls`, `yamux`, `request-response`, `identify`, `ping`, `macros`, `ed25519`) [C7].
3. Platform `cfg` only in `platform` and its two leaves `win32` and `fsio`, and none in `store` or `sdk` (ADR 0004
   section 13.2).
4. The clock injected through `platform` (ADR 0004 section 4); the browser clocks are in `platform` and its leaf `fsio`.

A web client adds its backend crate and its adapter crate as siblings; the domain code of `sdk` does not change. The
selector of its backend and its profile lifecycle are the work of the change that builds it (section 2.1, "The set of
backends is closed").

### 2.8 Alternatives rejected

| Option | Why not |
|---|---|
| One repository trait per aggregate in `core` (about 17 traits, `store -> core` for records) | Touches the 118 files of `sdk` that name `pigeon_store` [A5]; moves secret-bearing record types (`private_prekeys`, `sessions`) into `core`; a second backend would implement 17 traits, 17 times the review surface. |
| Keep `store` concrete and amend the spec | Ends the required swappability; the trait is mechanical now (the typed modules do not change) and a late refactor under a web gate is the riskiest time for it. |
| New crate for the device-list state logic; `observation` to `core` | Section 2.3. |
| Ports and adapters both stay in `sdk` | Every future adapter lands in `sdk`, and a web build must gate `libp2p` inside it by feature. |
| Ports in `core`, adapters in `net` | Cannot be built (section 2.4). |
| Ports in `core`, adapters in a new crate | Moves authorization seals across a crate for no consumer in `core` (section 2.4). |
| Keep one `Profile` | Leaves 16 files able to unseal with the root key and 24 able to read the device key state, 5 of them to sign with it ([E1]); every new rule adds one more `impl Profile` file. |
| Handles moved domain by domain | A key field stays readable by every domain until the last domain has moved, so the claim holds only at the end, after the full cost (section 2.5). |
| The `SendPermit` as an argument of each signing method | The permit binds a borrow and not a profile: a refusal of one profile compiles against the signer of another, and a method that ignores the argument stays green (`_permit`). `PermittedSigner` makes the refusal and the signer together and has no argument to ignore. |
| A profile identity inside `SendPermit` | Changes ADR 0027 section 2.4 for every send; two of the three mints belong to vaults that are no profile. |
| Public domain handles now | The public API belongs to the design of the client. |
| `Box::leak` the profile to a `&'static` | The root key is never zeroized, the file lock is never released and the profile cannot be reopened. |
| A self-referential struct (`ouroboros`, `self_cell`) | Needs `unsafe` inside a new dependency of the crypto-adjacent closure; the workspace forbids `unsafe`. |
| Make `Profile` `Sync` (a `Mutex` instead of the `RefCell`) | Touches the 65 files that implement `Profile`, and a `Messenger` future would still hold a guard across awaits; it widens the exposure of the secrets to every thread and contradicts section 2.1. |
| `Arc<Mutex<Profile>>` with one blocking task per operation | A `Messenger` holds `&Profile` across awaits, so it does not compile, and the secrets would move between pool threads. |
| A generic `execute(FnOnce(&Profile))` on the handle | Gives every caller the profile and voids the claims of `Vault` and `DeviceSigner` (section 2.5); the command set is closed on purpose. |
| A multi-thread runtime, or a thread per operation | Two readers of one mailbox break rule A1 (one cursor, one linking state). |
| An awaited send on the command queue | Every waiter holds its plaintext outside the bound; `try_send` and `Busy` make the bound hard (section 2.9). |
| Reads only between two node requests of a command, or a confirm that the caller drives node by node | Each read still waits up to 30 s for a silent node, and a page of chats is many reads one after another. |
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
drops and no `unsafe` and no self-referential type is needed. `Handle::spawn_confirmed` is the start of a front end: it
takes a `ConfirmedProfile` that was opened elsewhere (see "The start of a session"), which moves into the thread once
inside the same `spawn` body. The thread has a stack of 3 MiB, and of 1.5 MiB in the unit tests of `pigeon-sdk`: the
deepest command, the first text to a contact, takes 1127 KiB over a real connection in a build without optimisation, and
a send behind a queued acknowledgement 1006 KiB, so a change that makes a command deeper ends those tests before it can
end a program. The future of each command is on the heap, so a new command does not add its size to the stack of every
other one.

**Commands.** The `Handle` holds a bounded `mpsc::Sender` of a closed `Command` enum, and each command carries a oneshot
for its reply. There is no accessor for the profile, the messenger or a receiver and no closure that runs on them, so the
set of things a caller can do is the set of variants of `Command`, `UsernameCommand`,
`ProfileCommand`, `LocalRead`, `DeletionRequest` and `UnsentRequest`. Commands run one at a time, in arrival order: rule A1 of ADR 0025 section 2.8.4 (one reader, one cursor,
one linking state), one `SQLCipher` connection and the `&mut Receiver` borrow all need it. A request to store or delete an
unsent text does not wait for them. The reads of the profile that ask no node are not commands: they are the closed enum
`LocalRead`, on a queue of their own, and the owner thread answers them also while a command waits for a node (see "Reads
beside every command"). Every `Messenger` operation is a command or such a read, and calls the same method with the
same arguments, so `refuse_when_removed` and the send permit are the ones of the messenger, and the error is the one it
returns inside `HandleError::Sdk`:

| Call | Calls |
|---|---|
| `contact_card`, `add_contact`, `confirm_senders`, `rotation_status` | the `Messenger` method of that name; `confirm_senders` takes a card the contact issued or a target (`MessagingTarget`, ADR 0021 section 2.16). `add_contact` refuses an account marked changed that was never accepted (`SdkError::ChangedIdentityNotAccepted`, the rule of `pigeon_core::contacts::trust::accept_gate`; ADR 0021 section 2.5) |
| `target_of_contact` | `Messenger::target_of_contact`: the target of a contact this profile holds, for the calls that take a card or a target; it reads the store only and dials no node, names the nodes kept with the contact or, when it has none, `roles.named()`, and no mailbox node (a send to it `Put`s only at the node of a held grant, ADR 0021 section 2.16.1), and refuses an account the profile holds no contact for with `ProfileNotAContact` inside `HandleError::Sdk`. The target is public data with no `encode` |
| `own_profile`, `publish_own_profile`, `fetch_contact_profile`, `contact_profile` | the `Messenger` method of that name (`fetch_contact_profile` takes a card or a target); the edit, the profile and the fetch outcome are `wire_public` types whose `Debug` prints lengths and states, never the name or the bio |
| `stored_node` | `Messenger::stored_node`, which reads `Profile::stored_node`: the record `node.address.v1` in `SQLCipher`, the home of the node of the account: a caller that opens the account must take the node from here when there is one; a file outside the encrypted profile is not authenticated, so it may only give a start value to a profile that kept none. `keep_node` and the publication of the account (`DeviceIdentity::publish`, `Profile::resend_first_publication`) replace it; `publish_inbox` writes it only when there is no record, so opening an inbox never replaces the node a person chose, and a record that cannot be read stays as it was (layout: `u8 format (1) || u8 length || binary multiaddr`; the reader takes only the canonical node address of ADR 0025 value LV6, 1 to 255 bytes ending in `/p2p/<peer id>`, and a damaged record is `SdkError::NodeAddressMalformed`, never "no node"); it asks no node, and the `StoredNode` type prints neither address nor peer id in `Debug` |
| `networks_at_node` | `Profile::networks_at_node` with a `KnownNode`: asks the node with one proof of the account on a connection of its own which networks of the account it serves (ADR 0039 section 2.1) and gives every network of the account as available, not available from this node (with the other nodes this device knows) or not known. A node that gives no answer is no error, and no network is shown that only the node names |
| `keep_node` | `Messenger::keep_node` with a `KnownNode` (an endpoint and a node id in the stored form; the type proves the form, not a handshake, so the caller keeps only a node whose id a handshake proved and that the person chose): replaces the record above, also a malformed one (`SdkError::NodeAddressMalformed`); it asks no node, and a failed write, or a stored row that fails its tag, is the error of the call and leaves the old record |
| `own_devices` | `Profile::own_device_rows`: the keys of the own account with their state (active, standby, revoked), from the held list and the observed set, each with the local name the user gave the device or none ("Local names", below); no node. The row is a `wire_secret` type |
| `own_device_notices` | `Profile::pending_own_device_notices` grouped by change: the changes with a pending notice, ascending by change id, each with its notices in notice id order. It reads the stored record on the owner thread and asks no node, so it lists on a removed device too. The layout of the whole record is checked and the key of each returned notice, each distinct key once (section 2.10); a record that does not decode is `SdkError::OwnRecordInvalid`, never an empty list. The change id is an `OwnDeviceChangeId`: it carries the number of the owner thread that listed it and has no constructor from numbers, so the id of another handle is compared and refused before any store read. The change and the id are `wire_public` (a key, a device id and counts: the kinds of ADR 0027 section 2.4 carry no secret and no message text) |
| `answer_own_device_change` | `Profile::answer_own_device_list_change`: "mine" or "not mine" for one change, a `Whole` command that writes the notices record alone (the two answers differ only in the stored state byte). It signs, revokes, rotates, sends and dials nothing, and it works on a removed device. An id of another handle or a change that no longer exists is `HandleError::OwnDeviceAnswer(AnswerError::UnknownChange)`; a change answered already is `AlreadyAnswered` and the first answer stands; a notices record that does not decode or a store that fails is `HandleError::Sdk` and nothing is written. A taken answer fires the wake |
| `contact_device_changes` | `Profile::contact_device_changes`: the lines about the removed and the added devices of one contact, at most one of each kind and the removed ones first, each by value (`ContactDeviceChange`: the kind, the number of devices, and the time of the last one, or none when a clock could not be read). It reads the one stored record on the owner thread, checks its layout and no key (the line holds none that a caller can read), and asks no node; a record that does not decode is an error inside `HandleError::Sdk`, never an empty list. No call lists all contacts. The line is `wire_public`, not `Clone`, and carries the number of the open of the profile that listed it |
| `acknowledge_contact_device_change` | `Profile::acknowledge_contact_device_change`: takes one line back by value, a `Whole` command that writes the notices record of that contact alone. A line of another handle, or of an earlier open, is `HandleError::ContactDeviceChange(ContactDeviceChangeError::OfAnotherHandle)` before any read. It ends the line of its own kind only. A change that came after the list stays pending, and a count above the stored one is stale (ADR 0011, the merge list, point 6.6). A taken line fires the wake |
| `add_contact_from_entry` | `Messenger::add_contact_from_entry`: the entry of a username lookup names an account and no node, so the one add path of a card runs over the directory node of the roles (`roles.named()`, class N); the keys of the served `IdentityDoc` must hash to the account of the entry, and a failure is `HandleError::Sdk` with `PeerRecord`; no second check exists. An account marked changed that was never accepted is refused as by `add_contact` |
| `publish_username` | `Profile::publish_username` over the directory node of the roles, with the account of this device, which the thread unseals for the call and never hands out; a removed device is refused before any node is dialled, a removal that is stored while the command runs stops it before the next record is signed or sent, and what the choice takes back of the held name is signed and kept as a withdrawal before the dial. The typed name is made canonical at the call (`HandleError::UsernameName`, nothing queued); the library's refusals (reserved name, `RenameTooSoon`, a node answer such as `KeyFull`, `Stale` or `AccountCapReached`) are `HandleError::Username` and carry no key and no account; `NodeRefused` holds the username of the refused step in its field, for the program, and the `Display` and `Debug` texts show no username |
| `withdraw_username`, `rename_username` | `Profile::publish_username` with what the store holds: a withdrawal is the held name in the state not published, signed and kept before the dial (no name in the store: `Unchanged`, no node dialled), a rename is the new name with the choice of the person (none left, also while a withdrawal waits: `HandleError::NoUsername`); the store is read on the owner thread when the command runs, so no other command changes it between, and a rename keeps the library's limit of one per 24 hours; a removal that is stored while the command runs stops it before the next record is signed or sent |
| `renew_username_if_due` | `Profile::renew_username_if_due` over the directory node of the roles, with the account of this device, which the thread unseals for the call and never hands out: the step an earlier call left kept goes first, then an entry for the held name, one signed record for each key that is in the choice and that a node may hold when the oldest held entry is `renew_after_days` old (`Unchanged` otherwise); a removed device is refused, a removal that is stored while the command runs stops it before the next record is signed or sent, and a call with no kept step and no renewal due dials no node |
| `username_status` | `Profile::own_username` reduced to a `UsernameStatus` (name, state, the full username, the time from which a rename is allowed, the time from which the name is renewed, whether a signed step is still to send, whether that step renews the name); the full username is a `FullHandle` of the held name and `HandleSuffix::of` the own account id, written by its `Display` as `name#XXXX-XXXX-XXXX-XXXX` and absent while no node may hold it under the full handle, because it would find nobody; no other part of the account is in the view; it reads the store and asks no node; the seed is not unsealed; a removed device gets `SdkError::OwnDeviceRemoved` |
| `find_username`, `find_full_handle`, `search_usernames` | `Profile::lookup_handle` and `Profile::search_handles` over the same node; reads, so they may be cut short (`Care::Interruptible`); each record is verified before it is shown, a search reads at most four pages. `find_full_handle` first reads the typed text with `FullHandle::parse` (text that is not a full handle is `HandleError::FullHandle`, nothing is queued and no character of it is kept), then runs the lookup of `find_username` |
| `contact_trust`, `contact_safety_number`, `verify_contact`, `reconfirm_contact` | the `Profile` method of that name, with the account of this device, which the thread unseals for the call and never hands out; none asks a node. The number the user typed is a `TypedSafetyNumber`, a `wire_secret` type, so no log line prints a digit; a wrong number writes nothing and the refusal (`HandleError::Trust`) carries no digit. All four take any account the profile holds a contact of, the writer of an open message request included, so the number of an account whose acceptance was refused can be read and reconfirmed |
| `held_account_of_claim` | `Profile::held_account_of_claim_crypto`: the account of the contact that the profile holds for 32 claimed account bytes (`ContactCard::account_bytes`, `AccountHandle::account_id`), or `None` when it holds none. The account comes from the stored contact, never from the claim, and a stored contact that does not give its own account is `HandleError::Sdk` with `ContactMalformed`. It reads one row, asks no node, unseals nothing and writes nothing. That an account is held does not say that it is accepted, verified or marked. It is the way from an add that was refused with `ChangedIdentityNotAccepted` to the number of the account, when no list shows it |
| `check_paper_seed` | `check_paper_seed` of `pigeon_crypto` (ADR 0001 section 2.5.2) with the `AccountId` the profile was bound to at open; the seed of the profile is not unsealed and no node is asked. The typed seed is a `TypedSeed`, a `wire_secret` type handed by value, so its one copy is wiped on every answer; the answer `PaperSeedCheck` is a match, no match, the groups to retype (numbered from 1) or a format error, and never names a character |
| `change_password` | `Profile::change_password` over the open profile (ADR 0008 section 2.10, "The change while the profile is open"): the current password is a `GatePassword`, the new one a `NewPassword`, checked by the rules of a new password when it is made. A refusal is `HandleError::PasswordUnchanged` and means that nothing was changed; `PasswordChanged` says whether the write was confirmed. No node is asked; the two key derivations run on the owner thread, so the other calls wait |
| `contact_list` | the contacts the user accepted (the one enumeration of the accepted correspondents this profile holds a contact of, ADR 0021 section 2.5; never a stranger whose first message was not answered, never the own account), each with its account, the name to show, the name the user gave it (`ContactRow::local_name`, below), the username it was added by and one trust state (verified, not verified, keys changed; keys changed wins). **Name.** The display name of the held profile, verified by the body that `contact_profile` uses, with the keys the contact record pins; the signatures of the same bytes are checked once in an open account ("Contact list page" in the values). The fallback is the account id in hexadecimal: when no profile is held, when the profile or the contact record does not verify, and when no character of the name draws anything (white space, the control characters, which no signed name can hold, the default ignorable code points of Unicode, U+2800: the one public rule `draws_nothing`, which a front end uses for the names it judges itself); `ContactRow::has_display_name` tells the two apart. **Username.** `ContactRow::username` is the name the contact was added by (`add_contact_from_entry` keeps the name of the entry in the contact record, ADR 0011 section 2.6.7), or `None` for a contact added any other way; it comes from the one read of the contact record, with no signature check. It is a label the account showed once: never looked up again, so it can be out of date, never part of the order, and never an identity (the contact is its account). The bare name is not unique: several accounts, so several rows, can carry the same username, and a front end tells them apart by the suffix it derives from `account_id` (spec 3.6.6 item 1). **Local name.** `ContactRow::local_name` is the name the user gave the contact, read from its own row of the profile file (one point read for a contact that has one, no signature check) and given apart from the name above, which stays what the contact chose; a stored local name that does not read back gives `None` and keeps the row. **How it was added, and whether it wrote.** A row also says how the contact was added (`ContactRow::added_by`: card, username, request, not known) and whether a text of it was stored here (`ContactRow::has_written`): the first from the correspondent record that lists the contact, the second one point read for a contact that has the mark, no key check. The first way stays. `has_written` is `Yes` when the mark of the contact is there; with no mark it is `NoneStored` for a contact added by card or username and `NotKnown` for the other two, because a request can keep no text. `NoneStored` speaks of this device alone and never says that the contact did not write. A damaged value leaves the row out and counts it. **Order.** By the local name when the user gave one, else by that name, in lower case (the lower-case mapping of Unicode, no locale, no normalization, no collation), then by the name as written, then by the bytes of the account id. It is not the order of a language: a name that starts with a letter outside ASCII comes after `z`, and a front end that wants the order of the user's language reads every page and sorts the rows itself. **Pages.** A `ContactListCursor` is a position in that order, in pages of a `ContactListPageSize`. Every call reads the list anew, so a page shows the names and the trust states of the moment. The owner thread remembers the order of the accounts of the list it read last and numbers every change of it (`handle/contact_list/revision.rs`; the orders are compared account by account, with no digest). A cursor carries that number and the number of its owner thread and has no constructor from numbers; a cursor of another order or of another handle is refused with `HandleError::ContactListChanged` and no row, because its position would skip a contact or give one twice. A trust state or a name that changes and moves no row keeps the cursor. **Damage.** It reads the store and asks no node. A contact record of an accepted correspondent that names no account or does not read back (a stored username that is not canonical, a record held beside a tombstone; the contact of a stranger is never read), and a correspondent record, a trust record or a mark that the contact wrote that is not in the form the store writes, leave the contact out and are counted in the page (a malformed trust record is never read as not verified). A contact record that can be read and no longer verifies keeps its row, with the fallback name and the trust state its trust record stores: the trust state of a row is that stored state and does not say that this call checked the stored keys (a contact with no held profile gets no signature check). Only a failure of the database is `HandleError::Sdk`, and it is the error of the whole call, never a shorter list. The page is a `wire_secret` type: it holds the contact graph of the user |
| `contact_names` | every contact of `contact_list` in one answer: the same enumeration, the same rows and the same count of what does not read back, ascending by the bytes of the accounts, with no page, no cursor and no node. It is for the names that look equal (below): a contact with an equal name can be on a page that nobody read. The answer is a `wire_secret` type, as the page is |
| `publish_inbox` | `Messenger::publish_inbox`; the `Receiver` it returns stays on the thread and the caller gets a `ReceiverId` |
| `send`, `accept` | `Messenger::send` and `accept` on the receiver the id names, to a card the contact issued or a target (`target_of_contact`); the plaintext is passed as a slice, never copied. An account marked changed that was never accepted is refused with `SdkError::ChangedIdentityNotAccepted`: nothing is sent or kept and its request waits; after `reconfirm_contact` the same call goes on. `accept` answers with an `AcceptReport` once the account is accepted, also when the reply could not be made, and a `send` that accepted a request and committed no copy is `SdkError::RequestAcceptedNotSent` (ADR 0021 section 2.6.2, "What a send reports") |
| `run_due_rotations` | `Messenger::run_due_rotations`: the due rounds of one network, then the messages to the contacts and to the other devices that are still to be told of a new grant (ADR 0021 section 2.15) |
| `end_network` | `Profile::end_network`, and the receiver of that network closes: one store transaction, no node; ADR 0021 section 2.6.2, "The end of the use of a network" |
| `use_network_again` | `Profile::use_network_again`: one store transaction, no node; ADR 0021 section 2.6.2, "The end of the use of a network" |
| `start_own_list_recheck`, `stop_own_list_recheck` | the re-check of `Messenger::own_list_recheck`, run beside the commands |
| `linking_status`, `cancel_linking` | the linking state of the profile reduced to a view and to one wipe (`cancel_linking` also ends the live offer and the sent one, see "Linking"); no guard and no `&OwnLinking` crosses |
| `link_offer` | `ExistingDevice::offer` (E1 to E7) on the profile's one linking state, dialled with the connector of the thread |
| `link_confirm` | `LinkingOffer::confirm_displayed_match` or `confirm_typed` (E8) on the offer the id names |
| `link_send` | the gate (`Profile::authorize`) and then `Profile::send_linking` (E9), in one command; the `UserAuthorization` never leaves the thread |
| `link_confirm_account_number` | `PendingLinking::confirm_account_number` (A6), for the offer whose account was sent |
| `link_apply_reply` | `ExistingDevice::apply_reply` (step four, A9), built from the own records like the command line builds it, over the directory of the node the roles name (`roles.named()`, class N; ADR 0021 section 2.13.1), never the node of the own mailbox, which must not learn the account |
| `poll`, `receive` | `Receiver::poll` and `receive`, read in the form that hands the outcome out (see "Caller cancels"); `receive` takes a wait of at most `MAX_RECEIVE_WAIT`. When the receiver has no directory connection, both dial its intro node again before the read, at most once every 24 hours (`Messenger::dial_missing_directory`): `receive` for at most its own timeout, which the read then has in full, and `poll` for at most the time limit of a dial. A dial that fails is no error of the read |
| `poll_linking`, `confirm_delivered`, `inbox_reads`, `close_receiver` | the `Receiver` method of that name |
| `history_page`, `delete_conversation` | `Profile::history_page` and `Profile::delete_history` (section 2.10): one short store call each, no node |
| `mark_conversation_read` | `pigeon_store::history::mark_read_in` (section 2.10, "Read place"): one store transaction that writes the counter of the conversation and nothing else; no node and no acknowledgement |
| `set_history_retention`, `history_retention` | `Profile::set_history_retention` and `Profile::history_retention` (section 2.10, "Retention"): one store transaction that writes or removes the setting record, or one point read; the first starts a run of the prune when it turns retention on or lowers the count, with no node. The run goes on part by part between the other commands ("The retention run between the commands"), and the answer comes at its end. The value is a core `RetentionSetting` (`wire_public`: a count, no account), refused outside 100 to 100 000 when it is made, so a bad count never reaches the thread. The getter answers `HandleError::HistoryDamaged` for a record that is not in the shape the store writes |
| `history_usage` | `Profile::history_usage` (section 2.10): the charged bytes of one conversation and of the profile with the two bounds, from two point reads (the counter of the conversation and the total; the counter range only when the total is missing or below the counter), no node; the answer is an sdk-owned `HistoryUsage`, public data that names no account |
| `delete_contact` | `Profile::delete_contact`: one store transaction (`pigeon_store::contact_removal::delete_contact_in`) that removes every record of the contact, ends its queued copies, deletes its history and writes its tombstone (ADR 0011 section 2.6.7), then, after the commit, forgets the lists fetched and the answers sent for the account in this open; no node, and the write grant the contact holds at a node is not touched. An account with no contact is `SdkError::UnknownContact` |
| `set_contact_local_name`, `clear_contact_local_name` | `Profile::set_contact_local_name` and `Profile::clear_contact_local_name` (ADR 0011 section 2.6.7, `crates/store/src/local_names.rs`): one store transaction that checks the contact record and writes or removes the row of the local name, a label only the user sees; it is never published, signed or sent, and no node is asked. The text is a `LocalName`, a `wire_secret` type refused when it is made (empty, over 128 bytes, a control character), so a bad text never reaches the thread; both calls are the one command `SetContactLocalName` (a `None` name clears). An account with no contact record is `SdkError::UnknownContact` |
| `contact_local_name` | `Profile::contact_local_name`: one point read of the row, `None` when the user gave no name or the profile holds no such contact; a row that does not read back is the store error, never `None`, and a set or a clear replaces it |
| `set_own_device_local_name`, `clear_own_device_local_name` | `Profile::set_own_device_local_name` and `Profile::clear_own_device_local_name` ("Local names", below): the device is named by its device key, and a key that `own_devices` has no row of is `SdkError::UnknownOwnDevice`, with nothing written. One store transaction, no node; both calls are the one command `SetOwnDeviceLocalName` (a `None` name clears). The name is read in the row of `own_devices` |
| `contact_row` | `Messenger::listed_contact`: the row that `contact_list` gives for one account at this moment, built by the same function (`Messenger::contact_of`), with the signature checks of that one row, unless a read of the list made them for the same bytes, and no read of another contact, so its cost does not grow with the number of contacts. `None` for an account the list neither holds nor counts: one the user did not accept (an open message request, a stranger), an accepted account with no contact record, a deleted contact, an unknown account, the own account. A contact that the list leaves out and counts (a contact record, a correspondent record, a trust record or a mark that the contact wrote that does not read back) is the store error, never `None`; damage that keeps the row in the list keeps it here. The row is a `wire_secret` type. It is the one read of the username of a contact by its account |
| `conversations` | `Profile::conversation_list` over `pigeon_store::history::conversations_in` (section 2.10, "Conversation list"): one store transaction that reads the counters, then the correspondent record, the contact, its local name, its trust record and the newest message of each row of the page and, for the own newest messages of the page, their delivery (one outbox walk and a pointer read for each, as `delivery_of_rows` does by the id of a row); no node. The preview is cut here, in the sdk |
| `message_requests` | `Messenger::listed_message_requests` over `Profile::request_page`: the open message requests (accounts with a head record and no correspondent record), apart from the contacts, as one page of at most `MAX_MESSAGE_REQUEST_PAGE_SIZE` (16, a quarter of the most requests a profile holds) rows, newest first and ties by account; the order is read from the heads and only the contacts of the page are read (section 2.10, "Cost of the request list"); a row is the account, when it was first seen, the trust and the shown name of a held verified profile, never a message text. The cursor carries the revision of the order and a position, and a changed order is `HandleError::MessageRequestsChanged`; `total` counts every place in the order. A head or a correspondent record that does not read back has no place and is counted in `unreadable`, for the whole list; a request whose contact or trust record does not read back keeps its place, has no row and is counted in `left_out`, for its page alone, so a page can be empty and still have a next cursor. Beside the two counts the page names the requests with no row that a delete can be asked for (`MessageRequestName`, below): in `unreadable_names` each damaged head of the whole list, in `left_out_names` each request of the page whose trust record does not read back. A damaged contact, a head whose name is not that of an account and an account with a correspondent record, damaged or not, have no name there. Whether the contact of a damaged head reads back is not looked at, since the page reads no contact outside its rows: the delete finds it and counts it. A stranger who keeps sending changes the order, so a walk over several pages can be refused and has to start at the first page again: at most 200 times an hour for each custodian, the tickets that the intro limiter gives for one device (ADR 0021 section 2.7.1). The list has at most 4 pages of the largest size; the desktop client reads it from the start up to three times and then shows that the list cannot be read. The page is `wire_secret` (it holds names); the cursor and the page size are `wire_public`. No node |
| `message_request_texts` | `Profile::message_request_texts` over `pigeon_store::message_requests::texts`: the texts of one open request, oldest first, each with the local time it was received, and whether a text was not kept (section 2.10, "The texts of a message request"). One bounded answer, at most 61 texts and 64 KiB, with no cursor. It is `wire_secret`: plaintext of a sender that nothing confirms, in `Zeroizing` buffers. An account with no open request is `HandleError::NoMessageRequest`; a request that does not read back is `HandleError::MessageRequestDamaged`, and its delete is the way out. No node, and nothing is marked as read or acknowledged |
| `delete_message_request`, `delete_message_requests` | `Profile::delete_message_request` and `Profile::delete_message_requests`: one store transaction each (`pigeon_store::message_requests::delete_in`, `delete_named_in`) through the one removal body of the eviction and the delete of a contact (`remove_account_in`, ADR 0011 section 2.6.7), which settles the acknowledgements owed to the account in the same transaction; a tombstone is written only where the request had removed one, or where a damaged head no longer says so; an account that has a correspondent record is never deleted by either call (`DeleteRequestError::Accepted`, or gone for the delete of many), and an account with no request is `NotARequest`. A damaged head or list of base keys does not stop either call. The delete of many removes exactly the requests the caller names that are still there. A name (`MessageRequestName`) comes from a row or a page of the list and from nowhere else, and is `wire_secret` as the page is: it holds the account and the time the request was first seen, or that its head did not read back, and fits only a head that still says the same. The time is in whole seconds: a request of the same account that was removed and came again within the same second, or after the clock was set back to it, has the same name and goes with it. A request that arrived later, one that replaced a named one and one that does not read back stay with every row unchanged unless they are named themselves. A named request that is not there any more (evicted, deleted, accepted or replaced by a newer one of its account) changes nothing, does not stop the others and is counted (`gone`); two names of one request count once. A text that a named request got after the list was read goes with it, as in the delete of one. A named request that the delete of one refuses as unreadable (its contact or its own history counter does not read back) stays and is counted (`unreadable`); any other failure rolls back the whole call, a close of the handle does too (it is asked for before each stored head, named or not, and the answer is then `Closed`), and a malformed history counter of any other conversation is one, for both calls (`DeleteRequestError::HistoryUnreadable`): it is a fault of the whole profile, which also makes the list of conversations fail (section 2.10, "Absence rule"). No delete removes a request with a damaged contact record, and one damaged counter stops every delete, until milestone M2.9. After the commit the lists fetched and the answers sent for each removed account, and for no other, are forgotten in this open. No node, and a deletion is not synchronised to the linked devices of the account |
| `refuses_strangers`, `set_refuse_strangers` | `Profile::refuses_strangers` and `Profile::set_refuses_strangers`: one point read, or one store transaction that writes or removes the setting record (`crates/store/src/message_requests/setting.rs`), of the setting that refuses the first messages of strangers (ADR 0021 section 2.7.1, "Refusing strangers"). Off by default, of this device only, no node. The getter answers `HandleError::StrangerSettingDamaged` for a value the store does not write, which a receive reads as on; the next set replaces it. An open request stays |
| `outbox_state` | `Messenger::outbox_state`: the state of one queued copy of the durable outbox (ADR 0021 section 2.6.2), read from the profile with no node; the answer is an sdk-owned `DeliveryState`, public data |
| `outbox_states` | `Messenger::outbox_states`: the states of the copies of one history page, each as `outbox_state` gives it and in the order asked, from one batched read of the profile (ADR 0021 section 2.6.2, "How the caps and the delivery states are read"), never one read for each message; the error of one record is the answer of that message alone |
| `delivery_of_rows` | `Messenger::delivery_of_rows`: the delivery of the own rows of one history page asked by the lasting id of the row (`HistoryRowId`, ADR 0021 section 2.6.2, "The id of a sent message"), at most 100 ids (`HandleError::Sdk` for more, before anything is read), in the order asked: `RowDelivery::Unknown` for an id no sent row has, else `RowDelivery::Copies`: the number of devices the send reaches (`devices`, read from the pointer record, no other read) and one entry per device a copy was committed for with the state of its copy or `CopyOfRow::Gone` for a copy whose finished record was pruned, so a device that could not be sealed shows as a missing entry. One walk of the outbox for the whole call and, for each id, the point reads of its pointer record and of the row the pointer names (section 2.10), no node; the error of one record is the answer of that id alone. The id and the answer are `wire_public`: random bytes of this device and delivery states, no account and no text |
| `contacts_to_send` | `Messenger::contacts_to_send` over `pigeon_store::outbox::accounts_to_send`: the stored contacts with a queued copy, a kept text or a copy awaiting its acknowledgement, from the names of the outbox and one contact row of each account that holds a name, no node. One page of 1 to 100 rows (`ContactListPageSize`, 50 by default), ascending by account bytes; the cursor is a `Revision` of the list (`Session::to_send`, the order of its own) and a changed list is `HandleError::ToSendChanged`. A row is the account and its `ToSendKinds`; the page and the row are `wire_secret` (they name accounts), the cursor and the page size `wire_public` |
| `unsent_texts`, `accounts_with_unsent` | `Profile::unsent_texts` and `Profile::accounts_with_unsent` over `pigeon_store::outbox` (ADR 0021 section 2.6.2, "Unsent"): the unsent texts of one account in the order of the calls that stored them, each with its row id, the time of the press and the text, and the accounts that have one. Both ask no node and write nothing, and a row that does not read back is counted in the answer (`unreadable`). The answers are `wire_secret`: one holds texts, the other names contacts |
| `store_unsent`, `delete_unsent` | `Profile::store_unsent` and `Profile::delete_unsent`, beside the queue and not commands of it ("Shutdown and drop order"): one local transaction that seals and signs nothing. With `replaces` the old text goes and the new one comes in one commit |
| `send_unsent` | `Messenger::send_unsent` on the receiver the id names: `send` with the text, the network and the row id of an unsent text, at the time of the call. The text is read before the first wait, so one that is not there or belongs to another account is `SdkError::UnsentRefused` with no node asked. The transaction that writes the history row ends the unsent text; one that was deleted or replaced while the send ran ends the whole send, and nothing of it leaves |
| `keep_text` | `Messenger::keep_text`: moves an unsent text to the pending rows until an inbox of its network is open (ADR 0021 section 2.6.2, "Pending"). It reads and writes the profile only, asks no node and does not wait for the first check of the own device list, because nothing leaves the device. The handle refuses it with `ReceiverExists` while a receiver of the network is live: a text then goes by `send_unsent`. The answer is a `KeptText` with the id of the history row; every error but `Closed` and `ActorPanicked` leaves the unsent text as it was. After those two the unsent texts say whether it was not kept. After a call that the caller dropped they can still show a text whose keep waits, so the caller gives the same row again, which is kept once, and never stores the text as a new one |
| `resend_queued` | `Messenger::resend_queued` on the receiver the id names, to a card or a target: the queued copies of one account are sent again in queue order; a `Whole` command, so a copy never stops half way between the node taking it and its row saying so |

The rotation driver that takes a future (`run_with_rotation`) is not a command:
a front end calls `run_due_rotations` at the open and on every `ROTATION_TICK` while the profile is unlocked.

**Idle work.** While no command waits, the thread sweeps the rows that the revoked keys of contacts left (ADR 0011 section
2.6 point 6.5), one contact at a time, until every contact is swept; it looks for a command, a shutdown and a deletion before
each of them, so a command waits for one contact at most. A failure is logged and ends the idle sweep of this thread: a send
or a receive that needs the sweep runs it itself and returns its error.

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
  60 s and eight waits of 20 s, about 12 minutes; a `close` that arrives then ends its requests and waits at most for one
  pause of 20 s. Every put carries the same one blob, so the account is at the node whole or not at all; which of the two, a
  failure of the wire does not say, whether a close or the network ended the request: the node may have taken the blob
  before its answer was lost. The 180 s of
  the invitation limit only when a try may start (`put_retry.rs`). `Profile::send_linking` refuses a removed device and
  the offer is over; a code that expired is `BundleTooOld` at the offer, with the slot free.
- *Two secret types.* `LinkingCodeText` (the pasted text, which carries the nonce) and `GatePassword` (the password typed at
  the gate) are `wire_secret`, in `Zeroizing` buffers, with no `Debug`, `Display`, `Clone` or `Serialize`.
  `LinkingCodeText::new` refuses more than `MAX_CODE_INPUT_BYTES` before the text is queued. `GatePassword` is not the
  crypto `Password`: `new(&str)` checks the text with `Password::for_unlock`, so crypto's own `Empty` and `TooLong`
  refuse it
  and no cap is copied, and keeps the typed bytes in a buffer of their exact size, which `link_send` passes to
  `Profile::authorize` as a slice, without a copy, and drops, wiped, on every path (the queue full, the handle closed, an
  unknown offer, a refused gate, a sent account). The password is spent by one `link_send`; `change_password` and
  `delete_this_device_profile` take the same type for the current password.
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
| Requests to delete the profile | 1 place, beside the queue and never behind it; a second request while one waits is `HandleError::Busy` |
| Requests to store or delete an unsent text | 1 place, beside the queue; a second while one waits is `HandleError::Busy`; at most one text of 60 000 bytes |
| Unsent texts of one account | one answer, at most 256 texts and 16 MiB at the default caps |
| Command queue | 32 by default, `HandleLimits` accepts 1 to 256 and refuses the rest; `mpsc::channel(0)` would panic, and 256 bounds the plaintext in flight at about 15 MB |
| Queue of the reads | as deep as the command queue (`HandleLimits`), with places of its own; full is `HandleError::Busy`, and neither queue fills the other |
| A full queue | `HandleError::Busy`; the call enqueues when it is made (`try_send`), so nothing is queued and the payload is dropped, which zeroizes it |
| Worst case in the queue | 32 commands of at most 60 000 bytes (the largest text) is about 1.9 MB |
| Receivers per network | 1, not configurable: it is rule A1, enforced by `ReceiverExists` |
| Live receivers per handle | at most `MAX_NETWORKS` (64, `pigeon_proto`), enforced by `ReceiverLimit` |
| Largest text | `MAX_TEXT_BYTES` of `pigeon_proto::payload_envelope` (60 000 bytes, a limit that every kind of send can carry; ADR 0021 section 2.5.3, "Text body", derives it): `OutgoingText::new` refuses more with `OutgoingTextError::TooLong`, an empty text with `Empty` and bytes that are not strict UTF-8 with `NotUtf8`, after wrapping the buffer in `Zeroizing`, so the queue bound above holds |
| Largest linking code, check code, typed seed or typed safety number text | `MAX_CODE_INPUT_BYTES` of `linking_code` (1 024 bytes): `LinkingCodeText::new`, `CheckCodeText::new`, `TypedSeed::new` and `TypedSafetyNumber::new` refuse more, so 32 queued commands hold at most 32 KiB of them |
| Live offers per handle | 1, not configurable; a second is `LinkingInProgress` |
| Longest `receive` | `MAX_RECEIVE_WAIT`, 60 s: a longer wait is refused with `HandleError::ReceiveWaitTooLong` at the call, before it is queued, because the commands behind a receive wait for it (a bot that wants a longer wait calls `receive` again, or `poll` on its own timer) |
| History page | `HistoryPageSize`: 50 messages by default, `HistoryPageSize::new` accepts 1 to 100 and refuses the rest with `HistoryPageSizeError::OutOfRange` at the call, before it is queued; the worst page is 100 messages of 60 000 bytes of text, about 6.0 MB (section 2.10) |
| History delete chunk | 100 rows per `delete_name_range` (the page maximum), so a delete never loads more than 100 values at once (section 2.10) |
| Contact list page | `ContactListPageSize`: 50 contacts by default, `ContactListPageSize::new` accepts 1 to 100 and refuses the rest with `ContactListPageSizeError::OutOfRange` at the call, before it is queued; a row holds an account id, a name of at most 128 bytes and a username of at most 24 bytes, so the names of the worst page are 12.8 kB and its usernames 2.4 kB. Every call reads the whole list, whatever the page, and reads each record of a contact once: one range of the correspondent records, the contact record, the held profile, and a trust record, a mark that it wrote, a local name or a tombstone only where the names of the stored rows show one. The signatures of the two stored records of a contact and of its held profile are checked once in an open account: the thread that serves the reads keeps, for each contact of the last whole read whose checks passed, the exact bytes of the contact record and of the profile with the display name they gave (`messenger/contact_list/checked.rs`). A later read compares the bytes it read; one changed byte in either runs every check again, and a check that fails leaves no entry. Nothing says "checked" in the profile file. The layout, the account, the username and the row tag of a record are checked at every read. A contact with no held profile costs no signature check. Measured for 1000 contacts with a held profile, the median of 10 openings through the handle (release build, x86-64 Linux, AMD Ryzen 7 7800X3D, with no other build or test running, 2026-12): 1.24 s for the first read of an open account, 1.2 ms a contact, and 0.39 s for each read after it, 0.39 ms a contact. Beside other builds, at a one-minute load average of 14 to 17, the two were 1.3 s and 0.44 s, and every read took 2.9 s before the checks were kept. No limit is derived from it. What is kept is bounded by the number of contacts: about 20 kB for a contact with one device and no picture in its profile (a contact record of 14.8 kB and a profile of 4.8 kB, measured), so about 20 MB for 1000 of them (computed). With both pictures at their largest it is about 57 kB a contact, 57 MB for 1000, and no contact can make its own entry larger than about 291 kB, the largest contact record and profile record that the store holds (both computed). The number of accepted contacts has no cap, and only the user adds one. The entry of a contact that was deleted answers nothing and goes with the next read of the whole list; all of it goes when the account is locked. It is signed public records and names, no key that is secret. The thread also keeps the order of the accounts of the last read, 32 bytes a contact |
| Names of all contacts | `contact_names` costs what one page of the contact list costs, because every page reads the whole list, and shares its checks: 1.2 ms a contact with a held profile when it is the first read of an open account, 1.24 s for 1000 of them, and 0.39 ms a contact after a page or another read of the names (measured, with the build and the machine of the row above). A row holds two names of at most 128 bytes and a username of at most 24 bytes, so 1000 contacts are at most about 310 kB with the account ids. Only the user adds contacts: the writer of a message request is none. A front end reads them once and then only the contacts that changed. A reader of the changes may leave 64 unread (`UNREAD_NAME_CHANGES`); one that falls behind is told to read every name again |
| Conversation list page | `ConversationListPageSize`: 16 conversations by default, `ConversationListPageSize::new` accepts 1 to 16 (the size that was measured: its read, added to the open and to the larger send, took 900 ms at the range maximum of every outbox cap with 16 contacts at the largest record: section 2.10, "The whole unlock, measured in one fill") and refuses the rest with `ConversationListPageSizeError::OutOfRange` at the call, before it is queued; a row holds an account id, a time and a preview of at most `PreviewLength` bytes (section 2.10) |
| Preview length | `PreviewLength`: 256 bytes by default, `PreviewLength::new` accepts 16 to 1 024 and refuses the rest with `PreviewLengthError::OutOfRange` at the call, before it is queued; the worst page is 16 previews of 1 024 bytes, about 16 kB |
| Shutdown | its own signal in the shared state; it never waits behind the queue. The lock bound: `close` ends at most 5 s after it was called, whatever a node or a name server does (figures and what they leave out: "The lock bound, measured" below); a `link_send` that waits after a full queue adds at most 20 s |
| Username configuration | `UsernameConfig` (the reserved names, the clock skew and the renewal age; values in ADR 0030 sections 1 to 3), set with `HandleLimits::with_usernames`; without it `UsernameConfig::standard` applies. It is built once, at spawn, and a standard configuration that is not valid is `HandleError::UsernameConfig` |

An awaited send would let every waiter hold its command outside the bound, and the Node binding turns each JavaScript call
into a waiter; `try_send` is what makes the bound hard. A deeper queue adds no throughput, because one thread serves both
queues.

**Caller cancels.** Each command is `Whole` or `Interruptible`, and the one function `Command::care` says which (its table
is a test). `Interruptible` ones (`poll`, `poll_linking`, `receive`, `run_due_rotations`, `networks_at_node` and
`link_offer`: 6 in `Command::care`, plus `find_username` and `search_usernames`: 2 in `UsernameCommand::care`, and
`fetch_contact_profile`: 1 in `ProfileCommand::care`) are dropped when the caller drops
its future or when the handle shuts down. A `poll` or `receive` that is dropped, or whose window ends, leaves the read that is
out with the connection of its receiver, and the next one goes on with it (ADR 0021 section 2.14, "A read that outlives its
call"): the next command gets its turn at once and does not make the read start again, unless it reads the mailbox itself. The work
that a received message or the day sets off (the list of the sender, a grant, the answer to a first message, the acknowledgement,
the prekey step) stays with the receiver in the same way, and is never waited for by another command (ADR 0021 section 2.6.2,
"The work after an open"). A close ends the read with its connection, and loses a grant or an answer that waits; a text, an
acknowledgement and a key are in the store or at the node. A rotation run that is cut resumes at the next run
(`messenger/rotation_run/driver.rs`), so
a close never waits for every correspondent. `Whole` ones (`send`, `accept`, `add_contact`, `publish_inbox`,
`confirm_senders`, `confirm_delivered`, `contact_card`, `keep_node`, `answer_own_device_change`,
`acknowledge_contact_device_change`, `verify_contact`, `reconfirm_contact`, `change_password`,
`rotation_status`, `start_own_list_recheck`, `stop_own_list_recheck`, `link_confirm`, `link_send`,
`link_confirm_account_number`, `link_apply_reply`, `linking_status`, `cancel_linking`, `inbox_reads`,
`close_receiver`, `mark_conversation_read`, `delete_conversation`, `set_history_retention`, `delete_contact`,
`set_contact_local_name`, `set_own_device_local_name`, `delete_message_request`, `delete_message_requests`,
`set_refuse_strangers`, `contacts_to_send`, `send_unsent`, `keep_text`, `resend_queued`, `end_network` and
`use_network_again`: 39, as the `match` of `Command::care` in
`handle/command.rs` lists them; and `publish_username`, `withdraw_username`, `rename_username`, `renew_username_if_due`
and `add_contact_from_entry`: 5, as the `match` of `UsernameCommand::care` in `handle/username_command.rs` lists them;
and `publish_own_profile`: 1, in `ProfileCommand::care` of `handle/profile_command.rs`; `Command::care` passes both groups on) run to the end whether or not anyone waits, and their reply is discarded when
nobody waits (a `publish_inbox` whose caller left closes its
receiver, see "Receiver ids"): a message half sent whose outcome nobody can learn is worse than a finished one. Two
`Whole` commands ask once whether they may still go on: `link_send`, after the gate and before anything is put (see
"Linking"), and `change_password`, before it reads or writes anything. Each dial and each request of
a connector is bounded by 30 s (`OPERATION_TIMEOUT` of `crates/libp2p-client/src/transport.rs`); a `Whole` command is
bounded by that times the dials and requests it makes (a few for `contact_card`, `add_contact`, `confirm_senders` and
`publish_inbox`; one per device of the correspondent for `send`, `accept` and the grant fan-out of `publish_inbox`)
while the handle runs;
`send`, `accept`, `resend_queued`, `publish_username`, `withdraw_username`, `rename_username`, a `renew_username_if_due`
that has something to send, and `publish_own_profile` also wait at most 10 s for the first check of the own device list
(see "Re-check beside every command"); and `link_send` also waits between the puts of its send: at most
nine puts, 20 s apart, each with a reservation and a request of up to 30 s (about 12 minutes in all, see "Linking"); a
close ends its requests and waits at most for one pause of 20 s. "Accepted" means started: a command still in the queue at shutdown
gets `Closed` and never runs. A `LocalRead` has no class: it runs in one step that nothing can cut.

A close cuts no `Whole` command. It ends the requests: from the shutdown on, every dial and request of the owner thread
that waits for a node ends as a failure of the wire, and no new one starts (`handle/shared.rs`). The command then runs to
its end as it does with a node that is gone: a confirm stores nothing, and an add stores nothing unless an intro node of the card had already served both records of the account: then the contact is stored whole, with the nodes that had served them; a signed step stays kept, and a text for
an accepted contact stays in the outbox when the answer of the send says so (`Delivery::Queued`). A copy for the intro queue
stays queued unless every intro node of the target refused it for good (ADR 0021 section 2.6.2, rule 9): a node that was
not asked any more refused nothing. A loop over stored rows stops between two rows, and what it did not reach waits for the
next open. The prune of the history and the sweep of the seen message ids stop between two of their chunks, each a
transaction of its own; the next open that gets a receiver does the rest, and the retention setting stays stored. The delete of many message requests is one transaction and asks for the close before each stored head: a close rolls it back whole, its answer is `Closed`, and no open does it again. After the last head it is not asked any more, and the delete is stored. A send that reads its own mailbox
after a refused `Put` stops between two blobs, with the error of a lost node, so its copy stays queued and the blobs it did not
open stay at the node. So no commit is cut, and no close waits for a node.

*The lock bound, measured* (three runs of each, the longest is given; unless the row says otherwise: development build, on the reference box of section 2.10,
on a machine busy with other builds: load average 15 to 32, and 27 to 35 for the password change; no figure is claimed for a
quiet machine):

| The close comes | Time to the end of the close |
| --- | --- |
| at the first dial of a send | 14 ms to a contact with 10 devices; 130 ms with 127 devices, computed |
| at the first copy of a send | 151 ms to a contact with 10 devices; 2.11 s with 127 devices, computed |
| in the settle of 4 096 owed acknowledgements, the most the caps allow | 103 ms (the listing and the first row); the longest later row took 36 ms |
| in the delete of the most message requests, all 64 named, each of the largest size | 0.69 s: one request and the rollback, or the last request and the commit (release build, on a disk, load average 1.4 at the start and 1.5 at the end) |
| in a change of the password, which is not cut | 2.91 s (two key derivations) |

A figure for 127 devices is not measured: each run computes it from its one sample with 1 device and its one with 10.
The 4 095 entries that a replaced device of one contact leaves behind are settled in one transaction, 766 ms. One long read of the
own store is not cut, and these figures do not hold it: `contact_list` with many contacts ("The read bound, measured",
below), and the listing of the expired entries that starts a sweep, about 0.23 s at the cap (ADR 0021 section 2.6.2, "Expiry and sweep").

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
thread has been joined and returns; the last `Handle` clone dropping fires the same signal, but a drop does not join, so it
never blocks a UI or an async thread: a bare drop releases the file lock shortly after, and `close().await` releases it
before it returns (a reopen inside that window fails closed on the held lock with `OpenFailed`, never a second writer).
The loop polls the signal before it takes the next command, so a queued command never starts after shutdown.

`delete_this_device_profile` ends the thread the same way, once the password was right. It is not in the queue either: its
channel holds one request (a second one is `Busy`), and the loop looks at it before the next command. A request that
arrives while an `Interruptible` command runs is decided between two polls of that command: the key derivation of
`Profile::authorize` runs on the owner thread, a refusal (`HandleError::Gate`, whatever its cause) cuts nothing, and only
an accepted password drops the command as a shutdown does. It waits for a `Whole` command to end, except a `link_send`,
which may take minutes: then it is refused with `HandleError::LinkingSendRunning` and no password is checked. A caller
that left, or a shutdown that came, before the password was accepted leaves everything as it was. After the session and
the messenger dropped, in the order below, the thread gives the profile by value to
`Profile::delete_this_device_profile`: the lock the profile took at its open is held up to the last removal, so no other
opener finds the profile in between. A refusal from there on is another variant, `HandleError::Deletion`, because the
handle is over. The answer is given after the thread was joined, as for `close`, so the lock is free when it arrives.

The requests to store and to delete an unsent text (ADR 0021 section 2.6.2, "Unsent") have a channel of one place too. The
loop serves them between two polls of any command, `Whole` ones included, and cuts none. One runs also when its caller
stopped waiting. When the session ends, the channel is closed and what is in it runs after the running command ended and
before the messenger drops: one local transaction, and no node is asked. After an allowed deletion of the profile it does
not run and its caller gets `Closed`.

The thread
drops, in this order: the queue of commands and, with the session, the queue of the reads (a command or a read still in one gets `Closed`), what callers left unread, the
receivers, the re-check and the shutdown wait, the connector clone of the session, the live offer (its nonce and its
node connection), the messenger (and with it the last connector clone and the connections), the profile (database
closed, root key zeroized, then the file lock released: the field order of `Profile`), and the runtime. The runtime ends
without waiting for a name lookup that still runs on its blocking pool. The profile is dropped before it, so the root key
is zeroized and the file lock is released by then. The thread
does not signal its own end: a reaper thread joins it and only then tells `close` how it ended (a join that returned an
error is a panic), so `close` completes when the operating system thread is gone, its thread-local destructors
included. The struct `Profile` in `crates/sdk/src/profile.rs` states the drop order of its fields.

At process exit, `SQLCipher` and `OpenSSL` free their global state. `SQLCipher` registers `atexit(sqlcipher_atexit)`
and a `.fini_array` entry, and both run `sqlcipher_extra_shutdown`, which frees its crypto provider, its private heap
and its mutexes; the `OpenSSL` it links registers `atexit(OPENSSL_cleanup)`. Both run when `main` returns or
`std::process::exit` is called, beside every thread that still runs: a thread inside a keyed write then faults, and a
thread still in its thread-local destructors can abort the heap. No build flag removes either on Linux. So every thread
that opened or used a `SQLCipher` connection is joined before `main` returns: by `JoinHandle::join`, by the drop of the
tokio runtime it runs on (a plain drop joins its worker and blocking threads), or by `Handle::close().await`; and no root
calls `std::process::exit` while such a thread lives. The runtime of the owner thread of a `Handle` ends with
`Runtime::shutdown_background` instead, which joins no blocking thread. The one blocking task that our code starts on it
is the lookup of a node name (`crates/libp2p-client/src/resolve.rs`). A lookup cannot be cancelled, so its thread may
still run when `main` returns. It holds the name and the addresses it found, no key, no password and no connection. The
commands that run on this runtime only borrow the open profile, and a blocking task must own what it uses (`'static`), so
the compiler refuses to move the open profile into one. No check refuses another blocking task there: a change that adds
one is reviewed against this paragraph. A crash at exit loses at most the transaction in flight, which
rolls back from the journal as after a kill, as long as the exit handler of `OpenSSL` stays on (next paragraph).

That handler is never switched off: no `OPENSSL_INIT_NO_ATEXIT`, no `OpenSSL` built with `no-atexit`, and no early
initialisation of `OpenSSL` by our own code, `openssl_sys::init()` included. It looks like a remedy for the faults above
and does harm. The cleanup of `SQLCipher` first overwrites the mask that covers the page keys in memory with random bytes
and frees it a moment later; a thread that writes a page in between encrypts it under a wrong key, and the database cannot
be opened again. With the handler on, `OpenSSL` stops first (`SQLCipher` registers its own handler before it first uses
`OpenSSL`, and exit handlers run in reverse order), so a page write in that moment fails instead. Measured on Linux with
`SQLCipher` 4.20.0 and `OpenSSL` 3.6.3, one process per run, which ends while a thread of it writes to its database, and
the database opened again after each run:

| Exit handler of `OpenSSL` | Set-up | Databases that did not open again |
|---|---|---|
| off | file system in memory | 151 of 8,500 |
| off | file system in memory, each memory unlock of the cleanup slowed by 2 ms | 990 of 1,000 |
| off | disk | 0 of 1,000 |
| on | file system in memory | 0 of 13,500 |
| on | file system in memory, slowed the same way | 0 of 2,500 |
| on | disk | 0 of 4,000 |

`deny.toml` holds the rule for dependencies: only `libsqlite3-sys` may depend on `openssl-sys`.

The roots:

| Root | Threads that use a connection | How they end before `main` returns |
|---|---|---|
| `cli` | the main thread and the tokio runtime of each command | Holds: the store work runs on the main thread and in per-command runtimes that drop before `main` returns, which joins every worker; the threads of `on_thread` read standard input only; no `std::process::exit`. |
| `node` | none with a key | Holds: its build links plain `SQLite` and keys no database, and its runtime drops inside `main`, which joins the `spawn_blocking` jobs. |
| `sdk` `Handle` | the owner thread | The root awaits `close()`; a drop of the last handle does not join, and neither does a `spawn` future dropped before it answered. |
| desktop client | the owner thread of its `Handle`, and the account worker thread, which creates and opens profiles | Open: the client root awaits `Handle::close()` on every exit path (window close, quit, a fatal error), gives no code that outlives `main` a `'static` handle and never calls `std::process::exit` while the handle lives; a child-process test quits during a keyed write. The drop of the first-run backend joins the account worker thread. The runtime of that thread ends with `Runtime::shutdown_background`, which joins no blocking thread: the one blocking task that our code starts on it is the lookup of a node name (`crates/libp2p-client/src/resolve.rs`), which holds a name and addresses, no key, no password and no connection, and which may still run when `main` returns. The worker owns the profiles it opens and uses them on its own thread; a confirmed one moves once, into the owner thread of its `Handle`. The compiler does not keep such a profile out of a blocking task and no check does: a change that adds a blocking task there is reviewed against this row. |
| Node.js binding | the owner thread of its `Handle` | Open: an environment cleanup hook of the binding requests the shutdown and joins the owner thread before the Node.js process exits, `process.exit()` from JavaScript included; a child-process test exits during a keyed write. |

Every later change to a root keeps its row true, and a new root adds its row before it opens a profile.

**Re-check beside every command.** The re-check of the own device list (ADR 0027 open point O1) is polled in the same
`select!` as the command in flight and the cut-short signals, so a long `receive` cannot starve it: a removed device would
otherwise go on sending as the account for as long as the receive timeout the caller chose (at most 60 s). The rotation of
the write keys has no such loop: the front end calls `run_due_rotations` on its tick, and a receive delays that call by at
most its 60 s. The re-check has no thread of its own. A send, an acceptance, a resend, a username command that has
something to sign or send and a publication of the own profile wait through `Messenger` for the first check of their
network, the own profile for the one of each network (at most 10 s from its start, ADR 0027 section 10), and the re-check
goes on beside them; the commands queued behind such a send wait with it, the reads of the profile do not.

**Reads beside every command.** A command can wait for a node that a stranger's contact card names, for minutes when
the node is silent. A read of the profile does not wait for it. `LocalRead` (`handle/local_read.rs`) is the closed set
of the 28 reads that ask no node, write no row and take no async lock: `contact_list`, `contact_row`, `contact_names`,
`contact_profile`, `contact_local_name`, `contact_trust`, `contact_safety_number`, `contact_device_changes`,
`held_account_of_claim`, `target_of_contact`, `conversations`, `history_page`, `history_usage`, `history_retention`,
`message_requests`, `message_request_texts`, `refuses_strangers`, `outbox_state`, `outbox_states`, `delivery_of_rows`,
`unsent_texts`, `accounts_with_unsent`, `own_profile`, `stored_node`, `own_devices`, `own_device_notices`,
`check_paper_seed` and `username_status`. They are polled in the same `select!` as the command in flight, as its last
arm: after the re-check, the cut-short signals, the command itself, a request on an unsent text and a request to delete
the profile, so one read at most runs between two polls of the command. The server of the reads is a synchronous
function, so a read that awaits does not compile, and a command cannot reach it because it has another type and another
queue.

No store transaction can be open at an await (`Database::transaction` takes a synchronous closure), so a read shows
committed rows only, the ones a reopen after a crash at that point would show. It can show a step of a running command:
an own message is in the history before its send answers, a message that is still being sealed has fewer copies than
the contact has devices, and a copy that one node refused reads as failed while the next node is asked. A front end
calls the state of a message final only after its send answered. The records of a contact and its identity mark are
stored together, so no read shows new keys with an old mark.

**Order of the reads.** A read given after the answer of a command shows what the command stored. A read given while a
command has no answer yet may be answered before it. Every write waits behind a running command, except the store and
the deletion of an unsent text. A request on an unsent text goes before a read given after it. After a shutdown was
requested or a deletion of the profile was allowed no read starts, and its caller gets `Closed` at once, also while a
`Whole` command still runs. A read whose caller left is not run.
After each read the owner yields once to its runtime, so many reads do not hold up the connections; while no command
runs, a waiting command goes before a waiting read and one waiting read is answered after each command.

**The retention run between the commands.** A run of the retention rule (section 2.10, "Retention") can delete many
thousand texts, so it is no command. It is a state of the session (`HistoryPrune` in `profile/history/retention.rs`), and
the owner does one part of it at a time: at most 100 rows of one conversation, in one transaction, after at most 63
conversations with nothing to delete, each read in a transaction of its own; 64 of those are a part too. So each part deletes rows or passes 64 conversations. What is deleted stays deleted, but the run of the next open begins with the first conversation again. An open reaches the last one when it has a part for each 100 rows or fewer that it deletes in one conversation, and one for each 64 conversations with nothing to delete: about 1 700 of those in a minute beside one `receive` of 2 s after another, 64 in a minute beside windows of 60 s (computed). A program that always closes sooner leaves the old texts of the last ones on the disk. Before each part go a
shutdown, a request on an unsent text, a request to delete the profile and one waiting read. After each command comes one
part, also when the next command waits already, and while no command waits the parts follow one another. So a call waits
for at most one part more, and a program that always has a command or a read waiting does not stop the run. After each part
the owner yields once to its runtime. No part runs beside a command: a `receive` with a long window holds the run up for
that window.

`set_history_retention` stores the setting in its command. Its answer comes at the end of the run, so a front end that says
"each chat now keeps the newest messages" says what is true. The run goes on when the caller leaves. A second call while a
run is open is answered at the end of the run too, and each part reads the setting in its own transaction: a higher count
and off delete nothing more, and a lower count starts the list of the conversations again. The run that a receive round finds
due is only noted by the round and starts after its command; an open run is not started twice. When the handle ends, for a
close or for an allowed deletion of the profile, the run ends before its next part and its callers get their answer: the
setting is stored, and the next open does the rest.

**The read bound.** A read waits for no node. For each read given before it and for itself it waits at most for one
step of the re-check, one step of the command that runs, one request on an unsent text, one password check of a request
to delete the profile, one part of a retention run and, while no command waits for a node, one command that asks no node. The longest such command
that a stranger can lengthen is the delete of the most message requests, 3.5 to 6.6 s with all 64 named, each of the
largest size (section 2.10):
a read given during it waits for its end or for its rollback. A loop over stored rows ends its step between two rows, the point at which a close
leaves it. `contacts_to_send` is a command, because it deletes a malformed queue name; `linking_status` is one, because
it waits for the linking state, which a linking command holds across its requests; `rotation_status`
and `inbox_reads` are, because they read the memory of a running command.

*The read bound, measured* (one run of each, no other read waiting, the profile on a disk, a machine with no other job:
one-minute load average 0.8 to 2.3; release build, but for the first row, which is a development build over the real
connector; the tests are in `handle/tests/local_reads/cost.rs` and, for the first row,
`crates/libp2p-client/tests/it/handle/local_reads.rs`; the steps of a poll were timed with a test that is not kept):

| What runs or is read | Time |
| --- | --- |
| `contact_list` beside a confirm at 4 nodes that accept the connection and never answer | 0.73 ms; 30.0 s when reads waited behind the commands |
| the longest wait of one read beside a resend with 4 096 copies whose confirmation is late | 477 ms, of 5 501 reads |
| the longest step of a poll that takes a grant with 4 096 owed acknowledgements of one contact | 142 ms; 517 ms when all but one are of a replaced device |
| the longest wait beside a page of 64 introductions that do not open | 8.7 ms sealed for another device, 0.9 ms noise; the longest step 203 ms when sealed for this device |
| `contact_list`, 100 of 101 contacts; `contact_names`, 101 | 340 ms; 343 ms |
| `conversations`, 16 rows; `history_page`, 100 of the largest texts | 36 ms; 20 ms |
| `delivery_of_rows`, 100; `outbox_states`, 100 | 78 ms; 1.3 ms |
| `unsent_texts`, 256 of the largest; `accounts_with_unsent` | 53 ms; 1.8 ms |
| a retention prune of 15 716 texts of one byte to 100; of 540 of the largest | 3.7 s; 0.95 s |
| the delete of a conversation of 15 716 texts of one byte; of 540 of the largest | 0.54 s; 1.04 s |

A page of the message requests is in section 2.10, "Cost of the request list". The figures of the steps that write
depend on the disk: beside other builds, where one synced write took up to 2.9 s, the longest wait beside the same resend
was 3.0 to 10.7 s and the prune took 10.9 to 13.2 s. No bound is claimed for a disk that is that busy.

*A retention run, measured* (2026-12-26, release build, the profile on a disk, no other build or test running; the tests are
in the same `cost.rs`). The first figure is a run over 15 716 texts of one byte, the second one over 540 of the largest, both
down to 100, and each is the longest of three runs:

| What | Time |
| --- | --- |
| the longest part | 0.04 s, of 158; 0.21 s, of 6 |
| the longest wait of one read beside the run and a program that sends one text after another | 0.10 s; 0.27 s |
| the longest send beside the run and a program that reads without a pause | 0.10 s; 0.29 s |
| from the call to its answer, beside one poll in each window of 2 s | 3.8 s; 0.92 s |
| the same, beside one `receive` of 2 s after another | 320 s; 11.0 s |

A run over 300 contacts with nothing to delete has 5 parts. The first one took 0.51 s when its 64 contacts held the most
copies that a profile keeps, 16 384 that await their acknowledgement and 32 MiB of queued ones past their age limit; the
longest wait of one read beside such a run was 0.48 s. Beside two to four other containers that built and tested, at a
one-minute load average of 12 to 28 on 16 threads, one part took 3.7 s once, and the longest wait was 1.34 s.

The last row is one part in each window: a program that always waits in a `receive` gets its answer late, about 2.6 hours
for the first run beside windows of 60 s, the longest that `receive` takes (computed), and the old texts stay on the disk
until then. Its reads and sends wait no longer for that.

**What may cross.** `handle/wire.rs` holds the sealed trait `Wire`, `Slot<T: Wire>` and the three macros `wire_public!`,
`wire_secret!` and
`commands!`, and names no other type of the crate. Besides the classed types, `()`, `Option`, `Vec` and `Result` of `Wire`
types are `Wire`. The enum of the commands is written only by the `commands!` macro of that file, which writes
`Slot<Type>` for
every field and `Reply<Type>` for every answer, so a raw field cannot be written (the compile-fail cases
`command_with_a_field_that_is_not_wire` and `command_with_an_answer_that_is_not_wire`, with a pass control). The commands are
one flat enum and groups of commands (`UsernameCommand`, `ProfileCommand`): a `groups` block of `commands!` accepts only an enum that
`commands!` wrote, because the macro emits for each enum the sealed marker `CommandGroup` and asserts it for every group
type, so a hand-written enum with an unclassed field cannot sit in the closed set (the compile-fail case
`command_group_that_is_not_a_command_enum`, with the pass control `command_group_of_a_command_enum`). A payload
cannot ride the channel without a line in `handle/classes.rs`. `wire_public!(T)` asserts that `T` has `Debug`;
`wire_secret!(T)` asserts, with the
ambiguity trick, that `T` has neither `Debug` nor `Display`. The type's own derives decide, so a class cannot disagree with
them, and a secret type that gains `Debug` stops compiling. `OutgoingText`, `InboxOutcome` and `HistoryPage` are secret classes:
message plaintext, in `Zeroizing` buffers, in both directions and in the pages read back from the history; `LinkingCodeText` and `GatePassword` are two more (see
"Linking"), `TypedSafetyNumber`, the number a user typed, and `TypedSeed`, the seed a user typed for the paper-copy check, are secret as well, and so is `ClaimedAccount`, the 32 account bytes of a card or of an entry of a lookup (a raw byte array has no class); `Handed` (an outcome with its ticket) and `Ticket` are secret
too, so the return path holds nothing that prints. `MessageRequestTexts` is secret as well: the plaintext of a sender that nothing confirms. `ContactListPage` and `ContactNames` are secret-class as well: they hold no key and no
plaintext, but the contact graph of the user and the names the contacts chose, which no log line may print (their rows
are not wiped: a name the contact chose is text of a public record, and a name the user gave is a private label that no public record holds). Never `Wire`: private key types, `Profile`,
`Messenger`, `Receiver`, `AcceptedReply` and every write grant, `LinkingOffer`, `ConfirmedOffer`,
`UserAuthorization`, `PendingLinking`, `LinkedDevice`, `StepFour`, `DeviceAccount`, `LinkingCode`, `PermittedSigner`,
`DeviceSigner`, `IntroSigner` and `SendPermit`. `Password` (the crypto type) is never `Wire`; `GatePassword` is
`wire_secret`, spent by one `link_send`, one `change_password` or one `delete_this_device_profile`, and `NewPassword` is `wire_secret`, spent by one
`change_password`. `sdk` has no `serde`
dependency outside its tests, so `Serialize` cannot be named in product code; unit tests with the `implements!` probe
(`handle/tests/classes.rs`) hold `OutgoingText`, `InboxOutcome`, `HistoryPage`, `HistoryMessage`, `ConversationPage`, `ConversationRow`, `MessageRequestName`, `MessageRequestPage`, `MessageRequestRow`, `MessageRequestTexts`, `MessageRequestText`, `ToSendPage`, `ToSendRow`, `ContactListPage`, `ContactNames`, `ContactRow`, `OwnDeviceRow`, `NameKey`, `LocalName`, `LinkingCodeText`, `GatePassword`, `NewPassword`, `TypedSafetyNumber` and `TypedSeed` to none of
`Serialize`, `Deserialize`, `Debug` and `Display`, with `Vec<u8>` as the positive control (`OwnDeviceChange`, `OwnDeviceChangeId`, `NoticeAnswer` and `ContactDeviceChange` are public data with `Debug` and no serde), and `handle/tests/delivery.rs`
holds `Handed` and `Ticket` to no `Debug` and no `Serialize`. `SdkError` is
public: no variant or nested error carries a key, a seed, plaintext or a blob, and a new variant with bytes inside needs a
security review. `Command` and `Reply` have no `Debug`, and no `#[instrument]` covers a function of the thread
without `skip_all`.

**Local names.** The user gives a name to two kinds of things: a held contact (ADR 0011 section 2.6.7) and a device of his own account, which a list can otherwise show only by its fingerprint. Both follow one rule and share one table, `crates/store/src/local_names.rs`: 1 to 128 bytes of UTF-8 with no control character, checked by `LocalName::new` before a write and again on every read, in a row of the profile file under the closed prefix `local-name.v1.`. Neither is synchronised: another device of the user has names of its own for the same contacts and devices. A name is in no signed record, publication, message, log line or error, and no type that holds one has `Debug`, `Display` or `Serialize`; for that reason `OwnDeviceRow` is a `wire_secret` type.

- The name of a device is the record `local-name.v1.device.<device key>`, the 33 canonical bytes of the key in lower-case hex, with the layout of the name of a contact. It stands under the key and never under the device id, so a key that takes over an id takes no name with it.
- Only a key that has a row in `Profile::own_device_rows` takes a name. A standby, revoked or removed device keeps its name while its row is shown, so the user knows which device he removed. A compaction of the own list drops the rows of revoked keys; the next set or clear of a device name removes the names of the keys that have no row, in the same transaction, so the names left are never more than the rows.
- A malformed stored name gives a row with no name: the device and its state stay in the list, and a set or a clear replaces the malformed name. A name row that fails its record tag is the store error of the whole read.

**Names that look equal.** A shown name is chosen by the contact and proves nothing, so a front end marks the accounts whose names look equal and shows the account number beside a name wherever the user decides about an account (`ContactRow::account_number`, `MessageRequestRow::account_number`, `AccountHandle::account_number`, `ContactCard::account_number`: all `CheckCode::of` the whole account id, the function of the own number). `NameKey::of` (`crates/sdk/src/name_key.rs`) is the one rule: the key of a name is a few texts, and two names look equal when they share one. It is a pure function of the shown name and of the account numbers of the accounts that are compared, in this order:
1. Drop every character that draws nothing (`draws_nothing`).
2. Read the name in more than one way: whole, and without each end part that imitates an account number. Such a part is one to four whole groups of four symbols of its alphabet that has a digit or starts one of the compared numbers; of the longer parts only the longest counts. A symbol is read after NFKC, and a letter that is none by its look: a letter of another script by its skeleton, `l` and `i` as `1`, `o` as `0`. The digit that makes a part a number is a real one, so "Ada Will" and "Ada Cool" stay whole. Each such part gives two names. The first goes without the plain signs between the name and the number (`#`, brackets, a dot or a dash, also a wide one by its look), and keeps a picture, a sign from U+2190 on that looks like none before it, and a sign that stands at its end: "Ada :) K7Q2" shares a text with "Ada :)". The second is cut by position: it goes without everything from the first gap after its last letter or digit on, whatever stands there, so "Ada -- K7Q2" and "Ada ★★ K7Q2" share a text with "Ada"; with no gap up to the number all the signs go. A part that would leave no name stays. The whole name is always one of the ways, so an end part can add a match and never take one away: "Ana Vega K7Q2" still shares a text with "Ana Vega".
3. Fold each reading. The letters in dark circles, in dark squares and of flags (U+1F150 to U+1F169, U+1F170 to U+1F189, U+1F1E6 to U+1F1FF) become `A` to `Z`; NFKC; the skeleton of Unicode UTS #39 (`unicode-security`); case folding; the skeleton again; then the skeleton of a username (spec 3.6.3), whose dropped `.` and `_` stay when nothing else is left. A second fold has case folding also before the first skeleton, because many Cyrillic, Greek and other small letters have a shape of their own where the capital looks Latin: with one fold a capital and a small Cyrillic Em would differ. The skeleton table is of Unicode 18 and NFKC of Unicode 17, by the pins of the two crates.
4. Cut the folded text, never the name, because "rn" and "m" are cut at one place only once they are one letter. A combining mark counts with its letter.

A name has at most 11 readings and 22 texts. Each text has two lengths. 8 characters are for the quiet mark in a list and in the head of a chat: the narrowest row draws 8 wide letters. 16 are for a warning: at 8 it would stand between any two people with one long first name. Keys compare only when they were made with the same account numbers: when a contact comes or goes, the front end makes every key again.

What it does not find: names that are only similar, and that is also an accent, a dot under a letter, and a sign written at the name with no gap ("Ada:" and "Ada", so also "Ada- K7Q2" and "Ada"). What it finds and is no trick: a year reads as an account number, so "Juan 1990", "Juan 1985" and "Juan" look equal, for a warning too. So do a name with a year after separate signs and the name before them ("Ada :) 1990" and "Ada"): that is the form of the trick, and the price is a mark or a warning too many. A key is never an identity and never a reason to trust.

**Changes of names.** `contact_name_changes` gives a `ContactNameChanges` with an async `next`: a `broadcast` of account ids that the profile tells after the commit of every write that can change the name of a contact: an account that becomes a contact, a deletion, a local name set or removed, a newer held profile and a contact record with other bytes. The first answer is `Every`, at once, so a front end takes the changes, reads `contact_names`, and misses nothing in between; a reader that fell behind gets `Every` again; `next` gives `None` when the owner thread ends. It carries no name, and an account it names may show the name it had. It does not keep the thread alive.

**Own-device notices.** The handle takes no payload stream of the profile. It lists the stored notices (`own_device_notices`) and takes a wake (`own_device_notice_wake`, an `OwnDeviceNoticeWake` with an async `next`): a `watch` with no payload that the profile fires right after a commit that raised notices and after a taken answer. The wake fires before the profile reads the notices back for an event, so a read-back that fails cannot keep the app from being told; and it fires whether or not any stream exists. Several firings before a read are one wake, so it needs no bound; a new wake is ready at once, so a front end lists when it starts; it ends, after an unseen wake is given first, when the owner thread ends, and it holds no clone of the shared state of the handle, so it does not keep the thread alive. The profile makes an event stream only when a front end takes it (ADR 0027 section 2.5), so a handle has no queue that grows while the app is open. The list is a read of the profile, so it does not wait for the command in flight, and the wake is how the app learns that something came while one ran; an answer is a command and waits for it. The detection delay is the one of the re-check: the first check of a network runs when the re-check starts, the next ones 15 to 45 minutes apart, or 5 minutes after a check that failed while none has worked (ADR 0027 section 10). A removed device still lists, answers and shows its history, and the re-check stops there, but every send is refused. A removal that the device made through its own gated operation raises no notice. A request whose permit was taken before a commit may finish after it; nothing in this section claims that nothing leaves after the commit.

**Notices about the devices of a contact.** The same shape with one rule of its own. The front end lists the lines of one contact (`contact_device_changes`: at most one for the removed devices and one for the added ones), shows them, and gives a line back when the user says so (`acknowledge_contact_device_change`); being shown is no acknowledgement. The wake (`contact_device_notice_wake`, a `ContactDeviceNoticeWake`) is a `watch` with no payload that the profile fires after each commit that raised a notice and after each line taken back; it names no contact, so a front end lists the contact it shows again, and it lists again after a failure too. A line is taken by value and is not `Clone`, so one list gives one acknowledgement. `Profile` has the two calls with the same bodies for a program without a handle, so the number a line carries is the one of the open of the profile, which a handle has exactly one of.

**Errors and panic.** `HandleError` is `#[non_exhaustive]`: `Sdk`, `Trust` (the refusal of a trust command), `Closed`, `Busy`, `Spawn`, `OpenFailed`,
`UnknownReceiver`, `ReceiverExists`, `ReceiverLimit`, `RecheckRunning`, `ReceiveWaitTooLong`, `UnknownOffer`,
`NotConfirmed`, `AlreadyConfirmed`, `OfferLimit`, `Gate`, `PasswordUnchanged` (the refusal of a password change: nothing
was changed), `LinkingSendRunning` (the profile cannot be deleted while a linking sends the account; nothing was
changed), `Deletion` (the deletion of the profile did not end as asked; the handle is over), `Send`, `StepFour`, `HistoryCursorOutOfRange`, `HistoryDamaged`, `HistoryMessageUnknown` (a mark named a place where the conversation holds no such message; nothing was changed), `ContactListChanged` (a cursor of the contact list
whose order changed, or of another handle), `ConversationListChanged` (the same for the list of conversations), `OwnDeviceAnswer` (an answer to an own-device change that no change takes: `UnknownChange` or `AlreadyAnswered`; it carries no key), `ContactDeviceChange` (a line about the devices of a contact that was not taken back: it came from another handle or an earlier open; a store that refuses is `Sdk`), `MessageRequestsChanged` (the same for the list of message requests),
`DeleteRequest` (the refusal of the delete of a message request), `NoMessageRequest` and `MessageRequestDamaged` (the texts of a request were asked for an account that has none, or do not read back; the second is also the error of an accept, a send or an add that met such a request, which accepts nobody), `FullHandle` (a typed text that is not a full handle;
nothing is queued), `Username` (the refusal of a username
publication or read: it names key kinds and node answers, never a key or an account; `NodeRefused` holds the username of the refused step in its field, and no `Display` or `Debug` text shows it), `UsernameName` (a
typed name that breaks a rule of the format; names the rule, nothing is queued), `NoUsername` (a rename with no published
name), `UsernameConfig` and `ActorPanicked`. A panic on the owner
thread
unwinds, which drops the profile (zeroize, lock release); every pending reply gets `Closed` and `close` returns
`ActorPanicked`. There is no `catch_unwind`, and neither the payload nor the message is logged or returned. The process
panic hook belongs to the binary (item 8 of section 3).

**Spawn errors.** A `spawn` that fails after the thread started (`OpenFailed`, `Sdk`, `ActorPanicked` when `open` or the
connector panics) waits for the thread to end before it returns, so the file lock is free when the error arrives. A caller
that drops the spawn future leaves the thread to end by itself the same way. `spawn_confirmed` has no `OpenFailed`: every
refusal of an open came from `OpenedAccount::open_in` as a `ProfileError`, with the same unlock classes and the token of
Try anyway. On `UsernameConfig`, `Sdk` and `ActorPanicked` the profile is gone and the lock is free; on `Spawn` it is free
too, except when only the reaper thread could not start, and then it is free shortly after.

**The start of a session.** A session starts only over a profile whose first publication is confirmed (ADR 0014 section
2.13). The types hold that for a front end that opens through `OpenedAccount::open_in`; the older opens and
`Handle::spawn` are public, so the bans of the client, named below, hold the rest. `OpenedAccount::open_in` opens a
profile with the password alone and answers `Confirmed(ConfirmedProfile)`, `Unfinished(UnfinishedProfile)` (never signed, or signed and kept and unconfirmed)
or `RestoreKeysNotPublished` (a listed restore whose keys are not published; no profile is kept), with no wildcard arm
to write. `Handle::spawn_confirmed` takes only the first. None of the types lends a `Profile`, is built by hand, cloned
or printed; the one maker of a `ConfirmedProfile` is the read of the state, for the open and for the resend that
`UnfinishedProfile::resend` makes, which reads the state again after every answer. "Confirmed" speaks of the first
publication only, not of the standing of the device. `Handle::spawn` and the older opens of `Profile` stay public for
the end-to-end tests and for the command line, which builds a `Messenger` over a `Profile` and keeps its own check of the
same state (`Profile::first_publication`); the client bans them in its `clippy.toml`. `MemoryDrafter::activate` gives a
plain `Profile`, which starts through `spawn_confirmed` only after a new `OpenedAccount::open_in`.

**The spawn bound.** `Handle::spawn` takes `C: NodeConnector + DirectoryConnector + LinkingConnector + 'static` and
`F: FnOnce() -> Result<Profile, ProfileError> + Send + 'static`. `link_offer` dials the node of a code and
`link_apply_reply` the directory of step four with it. The messenger takes the connector by value and has no accessor to
it, so the thread wraps it once in an `Arc` (`handle/shared.rs`), gives a clone to the messenger and keeps one in the
session; every clone is on the owner thread, so the connector is still made, used and dropped there. A test double that
spawns a handle implements `LinkingConnector` (refusing) where it has none.

**Claims.** S1: no private or secret key, profile, signer, permit, authorization or grant is on the channel (a public
device key crosses in `LinkedView`, in `OwnDeviceRow`, in `OwnDeviceChange` and in `SetOwnDeviceLocalName`). The secrets that cross are only the `wire_secret` types of `classes.rs`: message
plaintext (`OutgoingText`, `InboxOutcome`, `HistoryPage`), the linking code text,
the current and the new password, the typed safety number, the typed seed, the local names of contacts and own devices, `Handed` and
`Ticket`, the page of the contact list (the contact graph, no key and no plaintext), the page of the contacts that have
something to send, the page of the conversation list (with a part of the newest message of each) and the page of the
message requests. The profile, the keys, the receivers, the messenger and every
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

### 2.10 The local chat history

A conversation with a contact is kept on the device, in the profile store and nowhere else: one record family of
`crates/store` (placement rule 5, a persistence-only invariant), so every row is under the record tag and the record-set
sum of ADR 0002 section 2.12 and inside `SQLCipher` like every other record. No new table, no new key and no new
construction: the `HistoryKey` of ADR 0019 is for swarm objects and is not used.

**Layout** (`crates/store/src/history.rs`, `history/`; the bounds are pure rules in `crates/core/src/history/`):

| Record | Value |
|---|---|
| `history.v1.<account hex>.m.<index 16 hex>` | one message, written once (`put_if_absent`; a row already there is `HistoryDamaged`): format `0x03` (no reader of another format: an older row is `HistoryMalformed`), direction (`0x01` sent, `0x02` received), the local time in milliseconds as `u64` big endian, the lasting id of the message (16 bytes, below), then the text (1 to `MAX_TEXT_BYTES` = 60 000 bytes of strict UTF-8, the text rule of `pigeon_proto::payload_envelope`; 27 to 60 026 bytes in all, the header being 26) |
| `history.v1.i.<id hex>` | the pointer of a **sent** row (`history/pointer.rs`), named by the lasting id in lower-case hex (32 digits): format `0x01`, the account (32), the index of the row (`u64` big endian), `D` (`u8`, the number of devices the send reaches, 1 to 127), `n` (`u8`, the copies listed so far, 1 to `D`) and `n` pairs of a device id (`u8`, strictly ascending) and the 16 bytes of the id of its copy: `43 + 17 n` bytes. A received row has none |
| `history.v1.n.<account hex>` | the counter of the conversation (`history/counter.rs`): format `0x03`, then six `u64` big endian: `low` (the lowest live index), `next` (the index the next message takes), the sum of the stored value lengths of its rows, `last_ms` (the local time of row `next - 1`, set by every append and kept by a prune), `read` (the first index the user did not read yet) and `unread` (the received rows from `read` on; "Read place" below), then the account (32 bytes); 81 bytes. The reader recomputes the name from the account the value holds and refuses a counter under another name. The rows are `low..next`, so their number is `next - low`; `low` is 0 until a retention prune moves it, and a prune never moves `next`, so an index is never used twice |
| `history.v1.total` | the total of the profile (`history/total.rs`): format `0x01`, the number of rows as `u64` big endian (the sum of `next - low` over every conversation), then the sum of the stored value lengths as `u64` big endian; 17 bytes |
| `history.v1.retention` | the retention setting (`history/retention.rs`): format `0x01`, then the number of rows to keep as `u32` big endian; 5 bytes; no record is retention off |

A counter or a total is never stored with 0 rows: absence is the one encoding of an empty conversation and of an empty
history. The reader refuses (`HistoryMalformed`) every other length and format byte (a counter does not read the form of a
total, nor the other way round), a counter with `low >= next`, with `read` outside `low` to `next` or with `unread` above `next - read`, a total with a row count of 0, and a value sum outside
`rows x 27` to `rows x 261 284` (`rows` being `next - low` for a counter). The upper end is the 26 bytes of a row header, the largest envelope (258 032) and the largest pointer charge (3 226). It is above what the longest message adds, 63 252 bytes, on purpose: it does not hang on the text limit, so a change of that limit never makes a counter unreadable, and a counter that does not read back stops the delete of its conversation. The names `history.v1.n.`, `history.v1.total` and `history.v1.retention` cannot meet a message name:
`n`, `t` and `r` are not hex digits, and none starts with `history.v1.n.` but the counters; a pointer
(`history.v1.i.`) starts with `i`, which is none of `m`, `n`, `t` and `r`, so no pointer meets a message, a counter, the total or the setting.

The names use lower-case hex of a fixed width and are computed, never parsed back, so one message has one name. The prefix
`history.` is reserved: the generic writers and deleters of `Database` and `Transaction` refuse it
(`StoreError::ReservedRecordName`), and only the history module writes and removes it, through the crate-private
`RawRecords`. Nothing else is stored: no envelope, padding,
ciphertext, blob, session or ratchet state, grant, prekey, key or sender device id.

**Absence rule** (section 2.5.9). A missing counter is a conversation with no message yet: the first write creates it with
0. A missing counter while row 0 exists is not read as "empty": the write-once insert of row 0 fails and the write is
`HistoryDamaged`. The rows of a conversation are contiguous `low..next`, so a page read that does not find exactly the names it
expects, in order, is `HistoryDamaged` too. A stored row or counter that is not exactly what the writer writes is
`HistoryMalformed` and fails the whole page read. A delete is the way out of a damaged conversation: it removes whatever
exists in the chunks of `low..next` and the one bounded chunk `[next, next + 100)` past the counter (where a stray row that blocks the
next write would sit), then the counter, and returns `Ok`. A row below `low` cannot exist: each prune chunk is one transaction, and a row planted from outside fails its tag and the set sum. A gap cannot be planted from outside (row tag and keyed set sum, checked at
every open), so a damaged conversation comes only from a defect of the module. A counter that the writer would not write is a
fault of the whole profile, whichever conversation owns it: it makes every page of the list of conversations fail (the order
decodes every counter, those of open requests included) and every removal of an account, a contact or a message request, fail
(a delete rebuilds the total from every counter), each with `HistoryMalformed` and nothing written. The delete or eviction of the
request that owns the counter is refused as `RequestUnreadable` instead. Only removing the profile clears it. The total is derived: a total that is missing while a counter exists, or that is below the
counter being written, is rebuilt from the range `history.v1.n.` in the same transaction, and a delete always rebuilds it
(never reads the stored one), so a delete also repairs a malformed or drifted total, and removes it when no row is left. A
malformed total refuses every append and every read of the usage until a delete repairs it.

**Who is the contact.** The key of a conversation is the `AccountId`. A received message is written with the account of the
`ConfirmedSender` that `core` mints (section 2.6): the session authenticated it and a fetched `DeviceList` confirmed it, so
`record_received` takes the token and no account argument. The move at an acceptance is the one other writer of received rows
(`append_request_text_in`, crate-private): it takes the account of the request, and only the texts of devices that the list
served for that acceptance names. A sent message is written with the account the send proved
(`resolve_at_answering_node`), never the claim of the card (`record_sent` takes the `AccountId`). Never the account claimed in
a clear header, the identity key alone or a device id.

**What is written, and when.** One row per received message, written in `Profile::received_holding` (the one choke that
every caller reaches, after the ratchet commit) only when the outcome is a `Received::Message` of a confirmed sender: a refused
blob, a control message, a linking message and a message of an own device (a sibling) are never stored, and a text of an accepted
account whose device no served list confirmed in this open (`UnconfirmedMessage`, which has no sender; ADR 0002 section 2.10, R7) is
handed out once and not stored, with no id and no acknowledgement; before that it waits at the node for up to 10 minutes while no
node answers the fetch of the list (the same row of ADR 0002). The text of a message request is kept with its request and enters the history only when the user
accepts ("The texts of a message request" below). One row per send, written in the commit transaction of the
first copy of the send (the transaction that stores its session row and its q row, `Profile::enqueue_in`, or the transaction of the
keep that stores its p rows, `Profile::keep_pending`), only for a text: a send
that queued or kept nothing writes nothing, and the grant-only reply of an `accept` writes nothing (the acceptance itself moves the texts of the request). Every later copy of the send (another device, the copy of
the next route) carries the index of that row, and a re-seal or the seal of a pending row reads the text by it (ADR 0021 section 2.6.2, "Re-seal" and "Pending"): a pending row
holds that index and never the text. A write that
fails fails the whole send with `SdkError::HistoryWrite` (`HistoryWriteError`: `Damaged`, `Unavailable`, `ConversationFull` or `ProfileFull`) before any other device is
routed: the transaction rolls back, so no ratchet moves, no copy is queued for any device and no row exists, and the caller keeps the
text and retries. A later copy of the send commits only while the pointer of its row (above) still lists the send at that index: a
conversation delete (`Profile::delete_history`) that replaced the row in between removed the pointer with it and refuses that commit the same way, the send fails and no
further device is routed, while an earlier copy of the send may already be committed. A received message keeps its own rule: the text
is handed out once with `MessageSender::history_error` beside it, which marks it as not saved, logged without text, account or index, and there is no retry: a
second write for one opened blob would break "once per blob". The id of such a text is not added to the seen message ids and no
acknowledgement is owed for it: an acknowledgement says that this device stored the text (ADR 0021 section 2.6.2, "Acknowledged
means stored"). The sender's second copy is stored and acknowledged once the history has room; while the history stays full, a text
may be shown twice, and the sender sees the copy as not acknowledged. The row is written with the id in one transaction, so a
crash between the ratchet commit and the row leaves no id, and the second copy recovers the text.

**The texts of a message request** (`crates/store/src/message_requests/texts.rs`). They are rows of the request and not of the
history: as history rows a stranger would spend the bound that also decides whether the user can send, and a page would show a
stranger as a contact. One text is `message-request.v1.t.<account hex>.<index>`, the index 16 lower-case hex digits from 0; its value is
the format byte `0x01`, the local time in milliseconds (8, big endian), the hash of the key of the sender device (32), the device id
(1, 1 to 127) and the text, under the text rule of the payload envelope. There is no counter: the names of an account are exactly `0..n`,
the next text takes `n`, and any other set of names, length, format, device id or text is `RequestMalformed`, never "no text". The
prefix `message-request.` is reserved. The rule of the bound is one pure function,
`pigeon_core::message_requests::request_text_fits`: each text is charged its value and `ROW_OVERHEAD`, as a row of the history, and the
sum of one request is at most `REQUEST_TEXT_BYTES` = 65 536; a sum equal to it fits. So a request holds at most 61 texts, and one that holds none always has room for the longest text (60 000 + 42 + 1 024 = 61 066 bytes), which a compile-time check holds. A text over the bound sets bit 1 of the flags in the head of the request and is not stored. The texts
live as long as the request: no expiry, no retention and no delete of a conversation touches them, and every removal of the request
takes them by name. An acceptance moves them (`message_requests::move_texts_in`): it reads every row, writes one received history row
for each text that may enter the chat, with an id of its own and the stored time, and deletes them all, in the transaction that writes
the correspondent record. The behaviour is in ADR 0021 section 2.7.1, "The texts of a request".

`heard-from.v1.` is one row for each contact that wrote (ADR 0011 section 2.6.7), not charged to the
history bound and outside the capped fill.

*What the texts cost at the open.* Measured on 2026-12-23 (release, `--cpu-shares=262144`, a quiet box, the
profile in memory, median of 5 opens, three runs): the 64 worst requests with 61 shortest texts each add 3.8 to 6.4 ms to the open, and
with one text of 64 470 bytes each 6.1 to 8.6 ms. The full fill holds them, so its largest sum, 900 ms ("The whole unlock, measured in one
fill" under "Cost of the whole open"), takes the place of the sums to which the worst delta was added. It stays within 1 000 ms, so the bound of a
request stays 65 536. The limits of that sum hold for these too ("Outside the measured figure"). Test:
`measure_the_open_cost_of_the_texts_of_the_message_requests` in `crates/store/tests/it/open_cost.rs` (ignored, run by hand).

**The lasting id and the pointer.** Every row carries `RowId`, 16 random bytes from `pigeon_crypto::random::history_row_id` (ADR 0013, row 46), made when the message is stored (a send makes it before its first copy, a received message when its row is written) and never derived from the text, the time, the index or any message id. It is local: it is in no blob, no copy record and no record of a node, equals no message id of a copy (the integration test of the sdk checks the ids of a send against the ids of its copies) and is not the index, which a delete lets another message take. A sent row has a pointer, `history.v1.i.<id hex>`, written in the transaction of the first copy beside the row, with the copy of that first device; each later fresh copy of the same send (another device, another seal of a device that had none) adds its pair in its own transaction, in the transaction that commits that copy. A reroute and a re-seal keep the id of their copy and add none. A second pair for a device, more pairs than `D` or an id twice is `HistoryDamaged`, and the pointer is never overwritten. The pointer is how the delivery of a message is read by its id (`states_of_rows`): one walk of the outbox for the ids of the call (at most 100, the width of a page), then, for each id, its pointer and the row at the index the pointer holds. A listed copy that no outbox row holds is `Gone` (its finished record was pruned); an id with no pointer, a pointer whose row is missing, is a received row or holds another id (the second barrier: a pointer a delete missed, or that outlives its row, answers for nothing) is `Unknown`; a pointer that does not read back is the error of its id alone. A conversation delete and the retention prune remove the pointers of the rows they remove, in the same transaction: the pointer is found by the id the row holds, read from each chunk before the chunk goes (the bounded chunk past the counter included), and a row that cannot be read as a sent row has none to find, so a delete never stops on a damaged conversation. A pointer whose row was removed by anything else stays and, by the second barrier, answers for nothing. The pointer is charged (below), so the history bound also bounds the pointers.

The seen message ids of ADR 0021 section 2.6.2 are pruned apart from the history: no history delete, by the user, with a contact removal or by retention, removes a seen id, an eviction watermark or the floor of the set, and the expiry sweep of the seen ids never removes a history row.

**Size bound.** The history is bounded in charged bytes, never in rows (`crates/core/src/history/`): checking every page at
the open of the profile costs about 3 ms per MiB of value and about 3 us per row, and 10 000 rows hold anywhere from 270 KB to 600 MB of values, so a count of rows bounds nothing. A row is charged its stored value length (27 to 60 026 bytes) plus
`ROW_OVERHEAD`, 1 024 bytes for its name, tag and record cell. A sent row also pays its pointer, charged as a row of its own: `ROW_OVERHEAD + 43 + 17 D` bytes for a send to `D` devices (1 to 127), added to the value bytes of both scopes once, at the first copy, at the full `D` the send reaches (a later pair adds nothing, and a prune gives back exactly this), so a sent row is charged between 2 135 bytes (a one-byte text to one device: 27 + 1 084 + 1 024) and 64 276 (the longest text, 60 000 bytes, to 127 devices); a received row has no pointer, a one-byte text is charged 1 051 bytes and the longest text 61 050. Two bounds, both validated by `HistorySettings::new` and never clamped or derived from each other:

| Bound | Default | Range |
|---|---|---|
| The whole profile | 64 MiB | 4 MiB to 64 MiB |
| One conversation | 32 MiB | 1 MiB to 32 MiB, and at most half the profile bound (else the relation error `ConversationAboveHalfProfile`) |

The profile bound caps the unlock cost; the conversation bound, at most half of it, lets no one contact fill the profile or
block the history of another. The worst shape at the default is 63 852 rows of one received byte (1 051 charged each), so `seen_messages::TOTAL_CAP` (65 536)
is above the rows a full history shows (a const assert in the core tests). The bounds are held in memory by the profile
(`Profile::history_settings`, the defaults at every open), like the outbox settings; lowering one deletes nothing. The one history setting that is persisted is the retention count (below).

The rule is one pure function, `pigeon_core::history::charge::admit`: it takes the usage of the conversation and of the profile
(rows and value bytes, from the two records above) and the value length of the new row, checks the conversation first and gives
`Room::Fits` or `Room::Full(Scope)`; a total equal to the bound fits and one byte more is full, and an overflow of the sums is
full, never a wrap. The store runs it in the one append behind `record_sent` and `record_received`, inside the transaction,
after its two reads and before any write, so a refusal leaves every name and value as it was. The sdk asks the same rule
read-only before it does anything else for a send (`Profile::check_history_room`, two point reads before the contact is
resolved, a bundle fetched or a text sealed) and again in the transaction of the first copy. A bound never deletes to make room,
whether the history reaches a bound or a bound is lowered; the user deletes a conversation, or turns on the retention below, which is a
setting of the user and not a reaction to a bound.

At a bound: a send is refused with `SdkError::HistoryWrite(HistoryWriteError::ConversationFull)` or `ProfileFull`, nothing is
sent, sealed or kept and the caller keeps the text; a refusal in the transaction of the first copy rolls the whole send back like
any other write error. Only the first copy of a send is charged: a later copy of the same send carries the index of the row.
A text received at a bound is handed out once with the same error beside it and is not stored; its message id is not recorded
and no acknowledgement is owed for it, while the blob is confirmed to the node as any other. The sender seals the text once more
("What is written, and when" above). Only text rows are bounded: a full
history never stops an acknowledgement, a control copy or the accept of a request that holds no text, none of which writes a history
row. The accept of a request with texts writes one row for each of them, so it is refused at a bound with the same error, before any
node is asked and again in its transaction, and the request stays as it was. The handle command
`history_usage` answers with the charged bytes of one conversation and of the profile and the two bounds (public data, no
account in the reply). The seen-set rows of ADR 0021 section 2.6.2 (their entries, the counters and the total, and the
watermark records) are a second family that the open also checks; the history threshold below is the history family alone, with every
other family empty, and "Cost of the whole open" after it is the sum of all of them.

**Order and cursor.** The index is a per-conversation counter given out inside the write transaction (read `next`, write row
`next`, write `next + 1`), so the order is the order of local commits; the time is for display only (the wire carries the same time as a sender time entry, kind `0x10`, that the history neither
stores nor displays; only the eviction watermark of the seen ids reads it, and keeps it in its seen ids (ADR 0021 section 2.6.2), and the clock can step back; a clock before 1970 reads 0 and never fails the write). A page is the indexes
`[max(low, c - k), c)` newest first, where `c` is the cursor or `next` for the first page, read with one `read_name_range` over at most
`k` names. The next cursor is the lowest index returned if it is above `low`, else none. A cursor above `next` is
`CursorOutOfRange` before any row is read, and a cursor at or below `low` is an empty page. The cursor is a `u64` newtype that the sdk never
computes with. The counters are incremented with `checked_add` (`HistoryCounterOverflow`).

**Values.** Page size: 50 by default, 1 to 100 (`HistoryPageSize`, refused at the call before it is queued); the worst page is 100 x 60 026 bytes, about 6.0 MB. Delete chunk: 100 rows (`MAX_PAGE_ROWS`). A conversation is deleted in one transaction, walking the
indexes from `low` in chunks of 100 with `delete_name_range` and then removing the counter, never one range over the whole conversation
(`delete_name_range` loads and tags every value it removes). Removing the profile removes the database file and so the
history. The history is read by the owner thread through `history_page` and `delete_conversation` (section 2.9); `HistoryPage` is a
secret-class wire type: no `Debug`, `Display`, `Clone` or `Serialize`, and the text is in `Zeroizing` buffers from the row to the
caller.

**The longest text of the figures.** The figures below that name the longest text, and give no other length, were taken with texts of 257 991 bytes. A text is at most 60 000 bytes (section 2.9, "Values"). A page or a list that reads such texts reads less than a quarter of those bytes, with the same number of rows. A full history of the longest texts to one device holds 1 080 of them; that shape was not measured, and both its bytes and its rows lie between those of the two shapes of the table below with 4 KiB and with 257 991 bytes.

**Cost at the unlock (measured).** `Database::open` reads and checks every row (ADR 0002 section 2.12), so the time of an unlock
grows with the size of the history, and the size bound above is what limits it. `crates/store/tests/it/history/unlock.rs` (three
ignored tests of sent rows, each with the pointer of its row, run by hand in the release profile with `--release --run-ignored only --no-capture --test-threads=1`) fills two
conversations to the conversation bound (texts of one length, then one-byte texts until the bound refuses one more), reopens the file five times
and prints the median; the time is printed, never asserted. The fourth shape is the one with the most rows, received texts of one byte, which
have no pointer and are charged least (1 051 bytes): `crates/store/src/history/tests/open_cost.rs`, an ignored test of the library
(`--lib`), because only a unit test can make the token of a confirmed sender. Reference box: AMD Ryzen 7 7800X3D, 8 cores and 16 threads, 32 GB,
Linux, inside the Docker image of the repository, the profile files in memory (`--tmpfs`, the method of the whole open below). It is the time of `Database::open` only: the key derivation of the unlock
(Argon2id) is not in it. The threshold is 300 ms for the default bound on this box; a measurement above it lowers the default and the
maximum of the profile bound (64, then 48, then 32 MiB).

| Full history at the default bound (64 MiB, charged) | Messages (each sent one has a pointer row besides) | File | Open, release profile (median of 5) | Same open, no history |
|---|---|---|---|---|
| Sent texts of 1 byte, one device | 31 432 | 11.6 MB | 91 ms | 1.0 ms |
| Sent texts of 4 KiB, one device | 10 774 | 52.2 MB | 147 ms | 1.0 ms |
| Sent texts of 257 991 bytes, one device | 498 | 68.5 MB | 134 ms | 0.9 ms |
| Received texts of 1 byte (the most rows) | 63 852 | 12.5 MB | 102 ms | 1.0 ms |

All four are below the threshold. The pointer costs the open next to nothing (the sent one-byte shape, 31 432 messages and as many
pointers, opens in 91 ms, and the received one-byte shape, 63 852 rows, in 102 ms) and takes 1 084 bytes of the bound for each message
to one device, which is why a full history of one-byte sent texts holds half the messages it held before the pointer. A bound never deletes old rows by itself: a full history
refuses new texts, and the user deletes a conversation to make room. The retention below makes room only when the conversation
holds more rows than its count N; a count above the rows a full conversation can hold never does.

**Conversation list** (`crates/store/src/history/conversations.rs`, `crates/sdk/src/handle/conversations.rs`). One row for each contact with a history, newest first: the order is `last_ms` of the counter descending, then the account bytes ascending, so a clock that went back or two equal times give one fixed order. There is no SQL and no second index: the read is one `read_name_range` over `history.v1.n.` (at most the conversations the profile bound allows), each counter decoded under the name it must have, minus the accounts of the open message requests (`message_requests::open_accounts_in`: their heads that read back and have no correspondent record, with no contact read, because the contact of a request is the largest record of the profile; they have their own list and join this one when accepted), sorted in memory. The page is a window of that order. For each row of the page the store reads the correspondent record (`correspondents::contains_bytes_in`), the contact (`contacts::account_of_claim_in`, the account derived from its signed document), the local name and the trust record of the contact (one `get` each) and the newest message at `next - 1` (one `get`, never a walk back), so a page costs at most 16 reads of each of these five records whatever the history holds. The number of unread messages is `unread` of the counter, so no message is read for it; it is not part of the order, so a mark leaves the cursors valid. The trust state comes from the trust record alone: no device key and no signature is checked for it. A local name or a trust record that does not read back keeps the row: the name is absent, and the trust is absent, which claims neither that the contact is verified nor that it is not. A conversation with no correspondent record, whose correspondent record does not read back, or whose contact is not stored or does not read back is left out of the rows and stays in the order, so the cursor positions do not move: a damaged request record, which hides the account from the list of requests, never puts a stranger among the conversations; a counter that does not decode, a newest row that is missing and a row that does not decode fail the whole read (`HistoryMalformed`, `HistoryDamaged`). The read takes the whole order, so the cost grows with the number of conversations, not with the rows (the figures are in "Cost of the conversation list"). A contact removal and `delete_conversation` remove the counter in their own transaction, so the row leaves the list with it. The store returns the full newest message; the preview is cut in the sdk at the last character boundary at or below `PreviewLength` and copied into a `Zeroizing` buffer of exactly its length, so the full text drops wiped. The delivery of a row is that of the newest message when it is the user's own, else none: in the same transaction, the pointer of the row is read and must name the place of the newest message (so that row is not read a second time), and one walk of the outbox names serves every copy of the page, with no read of the value of a queued or pending copy and one range read of the small records for each account with copies that a node took, the answer that `delivery_of_rows` gives for the id of that row; a row of another place answers unknown and the newest message of a conversation is never walked back from. The cursor holds the revision of the order (the rule of the contact list, one `Revisions` for each list) and the position of the page; a cursor of another order is `ConversationListChanged`. The page and the row are secret-class wire types (no `Debug`, `Display`, `Clone` or `Serialize`), and no error names an account or a text.

**Read place** (`crates/store/src/history/read_place.rs`). The counter of a conversation keeps the place up to which the user read
it, as the first index not read yet (`read`), and how many received messages are at that index and above (`unread`). It is an
index and never a time, so a message with an old sender time, which takes the next index, is unread like any other. An append of a
received row adds one to `unread`; a row the user sent adds none and does not move the place. A second copy of a message has no
row, so it is not counted twice. A text that the history refused (the conversation or the profile is at its bound) is handed out
but has no row, so it is not counted either: `unread` stands still while such texts arrive. A new conversation starts with nothing read and nothing unread, and the removal of a conversation
or of a contact removes the place with the counter, in the same transaction, so a contact that is added again starts anew. The
texts of an open message request are not history rows and are not counted; an acceptance appends them as received messages, and
they are unread then.

`mark_read_in` (`Handle::mark_conversation_read`) marks a conversation as read up to one message, that message included. The caller
names the message by the place a history page gave with it (`MessagePlace`: the index and the lasting id of the row, with no
constructor from numbers), and the store believes the index only while the row there holds that id. A place outside `low..next`, of
another conversation or of a message that was deleted is `MessageUnknown`, and nothing is written; so is every place in a
conversation with no message, which gets no counter. A place at or below the one held changes nothing and succeeds, so the place
never moves back. A mark of the newest message sets `unread` to 0 and reads that one row. A mark of an older one takes off the
received rows between the old place and the new one, read in chunks of at most 100 rows; a missing or malformed row among them fails
the mark. The call writes the counter and no other record. A mark is held to 300 ms. Measured in a
conversation of unread received messages at its bound (`crates/store/src/history/tests/open_cost.rs`, an ignored test; release, the
file in memory, median of 5, the box of the figures below, 2026-12-23), a mark of the newest message but one, which reads almost
every row, took 158 ms with texts of 257 991 bytes (129 rows) and 84 ms with texts of one byte (31 926 rows); a mark of the newest
message took 10 ms and 0.3 ms.

The place stays on the device: no message, acknowledgement, record or request carries it, and it is not a read receipt. The
acknowledgement of a message says that the device stored it (ADR 0021 section 2.6.2) and does not depend on the place. Another
device of the account keeps a place of its own.

**Retention** (`pigeon_core::history::retention`, `crates/store/src/history/retention.rs`,
`crates/sdk/src/profile/history/retention.rs`). Retention is a choice of the user to delete the oldest rows of every 1:1
conversation, and it is off unless set. When on it keeps the newest `N` rows of each conversation, `N` from 100 to 100 000
(`RetentionSetting::new`, which refuses a value outside the range and never clamps it). The value is persisted in the record
`history.v1.retention` (above), because a setting that is reset to off at every open would silently stop a rule the user chose,
and because a value under the record tag and the set sum cannot be planted by an attacker with the disk, which a file outside
the store could (a planted small `N` would delete history). Off is the absence of the record; `N = 0` is never stored. The reader
refuses another length, another format byte and a count outside the range with `HistoryMalformed`: the getter reports it to the
user, the prune treats it as off and never deletes on a damaged record, and a new setting replaces it. `delete_conversation`
and the removal of a contact never remove the record; removing the profile does, with the database file.

The prune is a sequence of chunks, each one transaction of at most 100 rows (`MAX_PAGE_ROWS`, the width of a page). A chunk
reads the setting, the counter, the outbox rows of the account and the lowest history index of the account's awaiting rows
that may still be sealed again,
asks the pure verdict `prune_verdict(low, next, N, floor, unfinished copy)`, and only then deletes the rows `[low, end)` and
writes the counter (a new `low`) and the total in the same transaction. The chunks of one run share its time and the names of
the queued copies found past sending at that time (`PruneRun`), which nothing can change, and no other fact, so a
send or a keep between two chunks makes the next one skip when its copy is not finished, and the store writer is free between
chunks. What the commands between two chunks change is read by the next chunk in its own transaction: a copy that a node took,
a text that was kept, a new seal, an acknowledgement, a deleted conversation, a contact removed and added again
(`sessions/retention/parts.rs` has one case for each). The time of the run is the one of its start. When the clock moves
forward meanwhile, a copy that could be sealed again at the start still holds its text; when it moves back, a copy that was
too old at the start holds none, as in a run that ended before the clock moved. The verdict, in this
order: skip when the account has a pending (`p`) outbox row, a queued (`q`) row that may still go out, or a queued or awaiting row
that is not a record the writer writes; skip when `next - low <= N`; otherwise delete `[low, min(low + 100, next - N, floor))`, where `floor` is the lowest history
index of the account's awaiting (`s`) rows that may still be sealed again (none: no limit), and skip when that range is empty. An
awaiting row may be sealed again in its first round and below the age limit of its text (`OutboxSettings::may_seal_again`). A
conversation with a copy that is not yet taken, or that a new seal may still follow, therefore keeps every row it may still read
(section 2.6.2 of ADR 0021). A copy that awaits its acknowledgement after that holds no row: it has no time limit of its own ("The
inbox comes first" there), so a node that never lets the mailbox run empty would otherwise keep rows the user chose to delete on the
disk for ever. For the same reason a queued copy that
was sealed again and is past its age limit holds no row: it is never sent, and it waits only for the inbox. Its round is in its row
name, so the value of a queued row is read only for a copy of that round, and once in a run whatever the number of its chunks. An awaiting copy whose row was pruned ends as `Dropped(HistoryGone)`. A run with a clock that gives no time prunes nothing.
A chunk whose range is not exactly the rows the counter says is `HistoryDamaged` and changes nothing. A prune moves `low`
and the read place with it when that is below the new `low`, and takes the deleted received rows that were not read off `unread`; `next` and every index stay, so no index is used twice, a page and a delete work from `low`, and a text that was pruned
cannot come back from a replay, because no seen message id and no eviction watermark is ever removed by a prune.

The sdk runs the prune over every stored contact, chunk by chunk until a chunk deletes nothing: after the first receive round of
each open that hands out nothing (`Receiver::poll`), whether the node answered the reads of the mailbox and the intro queue or refused
one or both, so a node cannot keep the rows by refusing its reads; a later refused read starts no second run. When the calls of one
hour ended no round, the next call makes the run that is due before its reads (ADR 0021 section 2.14).
An open that gets no receiver, because the node cannot be reached or refuses the registration, runs no prune: the rows above the
count that were added since the last run, or that a run ended by a close did not reach, stay until an open that gets one, or until the user lowers the count. Milestone M2.5, a
mailbox at more than one node, closes it. Then once every 24 hours
(`pigeon_core::schedule::period_elapsed`, the one due rule that the sweep of the seen ids shares), and at once when `set_history_retention` turns retention on or lowers the count. Under a handle the
chunks run in the owner thread between the commands, part by part (section 2.9, "The retention run between the
commands"); a profile with no handle runs them one after another. A close of the handle does not wait for the run: it ends before its next part. A run never fails its caller; when a store fails it logs the error chain of that error, and nothing else (no count, no account, no text).

**Cost of the whole open.** The threshold above is the history family alone. `Database::open` reads and checks every row
of every family (ADR 0002 section 2.12), so the time of an unlock is the sum of all of them, and the threshold of the whole
is **1 000 ms** for the unlock of a profile whose capped families are all full (`Database::open` and three reads of the profile open after it: the layout of the own-device notices, the layout of the notices about the devices of the contacts, and the sweep of the rows of revoked own keys): release profile, median of 5
reopens, the key derivation (Argon2id) not included, on the reference box above. It is the unlock budget of ADR 0002
section 2.5.1 (1 000 ms of key derivation time by default), so at the default budget the check of the records at most
doubles the time of an unlock. A smaller value is not chosen because the history and the seen message ids alone already take about 0.42 s at the
default caps (measured), and those caps carry security properties (ADR 0021 section 2.6.2, "Seen message ids
(receiver)"), so a lower threshold would force lowering them. It holds at the default caps and at the range maximum of every outbox cap (ADR 0021 section 2.6.2, "Values"); a
cap is set only in tests today, but the ranges are the promise for any setter. No seen-id cap and no history bound is
lowered by it.

*Covered families* (every one filled to its cap through the public writers of `pigeon-store`): the history rows with the pointers of
their sent rows, their counters and the total; the unsent texts of the outbox (`outbox.u.`) at the half of the total and of the byte cap that they may take, the queued rows (`q`) and the pending texts (`p`) in the rest of both, the
awaiting records (`s`), filled to the most the caps let a profile hold (the awaiting cap less one, plus the queued total,
ADR 0021 section 2.6.2, "Values"), and the finished records (`t`); the seen message ids: 65 536 entries in the owed form (52 to
306 bytes with the id of its network, the largest form the cap counts; the fill used the 50 bytes it had before), their 65 536
counters, the total, 65 536 eviction watermarks and the floor;
the message requests: `N` = `REQUEST_CAP` = 64 worst requests, each from an account of its own, with their texts at the bound, and one accepted account
at `C` seen base keys. The fill also holds the own account at its maximum (the observed set of 1 024 keys
with its anchor, 3 199 notices about the own devices and a session of a sibling, for which the sweep reads the set) and 16
accepted contacts at the largest record, one for each row of the conversation page. The fill of the awaiting records reaches one row fewer than that count (20 478 at the default caps,
24 574 at the range maximum, as the table shows), because the queue of the fill keeps one slot free for the timed send; one
row costs about 0.6 microseconds, so the medians stand.

*Message requests* (ADR 0014 section 2.6.2, ADR 0021 section 2.7). One worst request stores `W` = 473 280 bytes in names and
values (measured from the rows of one request, printed by the delta test): its contact record at an upper reading of the largest a verified contact reaches (139 395
bytes: its `DeviceList` is filler at the size cap, which no read of the store decodes, and a real list is shorter; a signed `IdentityDoc` with 64 networks of 255 bytes, 32 capabilities and 4 096 bytes of extensions, 28 231 bytes, a `DeviceList` at 65 520 bytes, the pin, the username length byte, 1 024 entries of 42 bytes and a reload guard; a username would add at most 24 more, and a stranger's record holds none), the session rows of its 127
devices, `X` = `SESSION_BYTES_BOUND` = 262 144 bytes in all, its device notices at their maximum (44 061 bytes: 1 024 notices,
the aggregate of the removed devices and the count of the added ones, 13 bytes; the open checks no key of them, and the fill of 64 requests and
16 accepted contacts was measured before that count existed, with 1 040 bytes fewer.
A contact with an addition that waits and no removal holds a record of 16 bytes until the user acknowledges it; at the
bound that record exists already), its head (10 bytes) and a list of `L` = 64 seen base keys (2 626 bytes) with their 64 rows. Each request
adds about 2.0 ms to the open (the median of 5 opens of a profile holding only 64 worst requests, 128.8 ms, minus the empty
profile, 0.8 ms, over 64). The count `N` is the first of 1 024, 512, 256, 128 and 64 whose open and sum at the default caps
stay within the threshold: the delta predicted 2 667 ms of open for 1 024, 1 643 ms for 512 and 1 131 ms for 256, and those
counts were skipped (a prediction wrong by a factor of two cannot make them pass); 128 gave an open of 977 ms and a sum of
1 172 ms, over the threshold, and 64 gave 744 ms and 905 ms (with the history of a full bound and the pointers of its sent rows). `N` is never lowered for a maximum of the outbox.
These figures of the derivation of `N` were taken with 65 520 bytes of filler as the document, 510 556 bytes for a request. That is
more than a verified document reaches, so `N` is not chosen too large by it; but such a contact names no account, and every read that
goes through the contact skipped it. The fill now holds documents that are signed and read back, and each timed list asserts how many rows it returned.

The accepted account at `C` = 254 seen base keys (its correspondent record, its list of 10 416 bytes and 254 rows) adds
0.333 ms to the open (the median of 5 opens of a profile holding only it, minus the empty profile), under the ceiling of 10 ms
(1 % of the threshold); `C` is never lowered silently, because it carries the property that an honest device always opens its
sessions, for up to 12 devices of one account whose texts stay unanswered while the queues are read to the end and the node
confirms the new prekey bundle, and for fewer when one of the two fails (ADR 0014 section 2.6.2).

*Covered by a cap, and filled in the measurement:* the seen base key rows, each listed under its sender account in one list (ADR 0014 section 2.6.2, "The per-account list"): at most `L` = 64 live entries with each message request and `C` = 254 (two fresh states for each of the 127 device ids) for each accepted or own account, a fresh state past the cap refused for good and no kept row evicted. The contact, session and notice rows that a first message from a new account creates are held to the message requests: at most `REQUEST_CAP` requests, each with at most `SESSION_BYTES_BOUND` bytes of session rows (ADR 0014 section 2.6.2, ADR 0021 section 2.7).

*Families grown only by the user's own actions* (not in the measurement, no sender can add to them): the rows the user's own actions create (correspondents, received grants and the own records other than the notices below), and the seen base keys and list of each account the user accepted, so the open time of the base keys grows with the number of accepted accounts times the cost of one at `C` (0.333 ms); the user decides that number. The nodes kept with a contact added by its card (ADR 0021 section 2.16.1, item 4) are one row of at most 770 bytes for each such contact, written only by an add of the user and by nothing received; the open reads the row as any other and parses no address in it. By the row and size costs of this section, 1 000 such contacts with rows of that size add about 3.7 ms to an open: an estimate, not a measurement.

*The own-device notices* (ADR 0027 section 2.4): at most 3 199 notices (about 221 KB), which only a holder of the seed can add (a list signed with the identity keys), so the family is not one "grown only by the user's own actions", and it is measured: the fill holds it, and its delta is taken on a fill of its own. The threshold covers the read of this record at the profile open: the open reads the notices for their layout alone (`check_notices_layout`, 0.69 ms with 3 199 notices) and checks no key, and so does the one load of the observed set and the anchor, which reads the layout for the version of the one `ObservationFull` record. The list of the pending notices is a call after the open, held to the same sum as a page. A key is checked for canonical form in every read that returns it, once for each distinct key of a read (a record names at most the 1 024 keys of the observed set), and a read that returns no key checks none; so a record whose only fault is a key that is not canonical no longer refuses the open or a send permit, and it makes the list (when that key is pending), the event stream, an answer and every commit of an own list fail with a typed error until the record is repaired; a commit that changes no notice reads the layout alone. A removal already stored in the observed set still refuses every send: the removed state is read from the observed set and its anchor, for every rule of their layout but the canonical form of a key (ADR 0027 section 2.4, "What the refusal reads"); a new removal cannot be stored while the record is damaged. Only a writer with the database key can damage the record.

Measured (release, `--cpu-shares=262144`, a fill of 3 199 pending notices that name 1 024 distinct keys, the observed set of 1 024 keys and its anchor, delta of the open, median of 5): the open grows by 0.94 ms, the layout read is 0.69 ms, the list of every notice (one change each) reads in 33.2 ms and groups in 0.25 ms (one pending notice: 0.7 ms), one answer on a full record takes 34.8 ms, one raise on 3 198 notices commits in 48.4 ms and its read-back for an event (made only for a stream that was taken, so never on the owned handle) takes 35.5 ms, and a 1 024-entry list is observed in 34.5 ms and committed in 1.2 ms. The first check of the own list after the unlock (ADR 0027 section 10) runs on the same thread and is in none of the sums below: item (3) of "Outside the measured figure".

*The whole unlock, measured in one fill* (one fill for each row of caps, 2026-12-24). The fills ran beside other jobs, and no figure here is of that part; everything below was measured with no other job running (one-minute load average 1.4 to 1.7), two runs for each fill, and the figures are those of the second run, which has the larger sums (those of the first run are 2 to 9 ms lower). The longest text of these fills is 60 000 bytes, and a copy that awaits its acknowledgement was a record of 76 bytes in these fills; with the id of its network it is 78 to 332 bytes. The larger records were not measured. With network ids of 255 bytes, the longest, the owed entries hold 16 MiB more and the awaiting records about 6 MiB more. At about 2.6 ms for each MiB that adds about 58 ms to the open (computed), so the largest sum is about 960 ms and about 40 ms are left to 1 000 ms; the page that reads the awaiting records costs a little more too, which is not in that figure. The rows are those of the table below, where unsent texts hold half of the room of the queue: 2 048 unsent, 1 551 queued and 496 pending at the default caps, 4 096, 3 087 and 1 008 at the range maximum. At the range maximum `Database::open` took 712.1 ms (median of 5; 701 to 714 ms in the ten opens of both runs) and the reads after it 56.1 ms: the layout of the notices about the own devices 0.8 ms, the layout of the notices of the 80 contacts and requests 53.2 ms and the sweep of the rows of revoked own keys 2.1 ms. At the default caps the open took 689.7 ms (685 to 694 ms).

| Sum, in milliseconds | Default caps | Range maximum of every outbox cap |
|---|---|---|
| Open, reads after it, slowest history page, larger send | 689.7 + 54.8 + 64.6 + 12.0 = 821 | 712.1 + 56.1 + 75.7 + 21.8 = 866 |
| Open, reads after it, slowest conversation page (16 contacts at the largest record), larger send | 689.7 + 54.8 + 108.4 + 12.0 = 865 | 712.1 + 56.1 + 110.3 + 21.8 = 900 |

The largest sum leaves 100 ms. The conversation page of this fill did not read the local names and the trust records of its rows; they add at most 1.6 ms (measured on a smaller profile, "Cost of the conversation list"), which makes 902 ms and leaves 98 ms (added, not measured on this fill). The list of the notices about the own devices (36.6 ms for 3 199) is a call after the open; with it and the slowest page in one go the sum is 937 ms (added). A front end shows the notice list before it asks for the page because the notices come before the main view (ADR 0027 section 2.4), not because of these sums. A send takes more than one send permit; each reads the observed set and its anchor for their layout and checks no key of them, 1.6 ms at 1 024 keys. The rule is one of medians, and no more is claimed: with the slowest of the opens (714 ms) in place of the median the largest sum is 902 ms on a quiet box, and an earlier fill had one open of 883 ms: with that open in place of the median the sum is 1 071 ms, over the threshold (added). Tests: `measure_the_open_of_a_full_profile_at_the_default_caps`, `measure_the_open_of_a_full_profile_at_the_range_maximum_of_every_cap` and `measure_the_open_cost_of_the_own_device_notices` in `crates/store/tests/it/open_cost.rs` (ignored, run by hand like the others) and the key-check counts of `crates/store/tests/it/own_records/own_device_notices/key_checks.rs`.

*Outside the measured figure.* This section does not claim that the unlock, a page or a send stays within 1 000 ms against these. (1) The number of accepted contacts has no cap, and the unlock reads two things of each: all its records, which `Database::open` authenticates as it does every row, and its record of device notices again, for the layout. A contact as in the fill, at the largest record and with one session row of one byte, adds 0.40 ms to the first and 0.84 ms to the second (measured between 16 and 64 of them). Its seen base keys at the cap add 0.333 ms to the first, and with 127 session rows of 262 144 bytes in all the first is about 2.0 ms (the figure of a message request); the session rows of an accepted contact have no byte bound. So the figure holds for the 16 contacts of the fill and not for any number: the 98 ms are used up after about 62 further contacts with their seen base keys at the cap, or about 30 that hold those session rows too. With the 16 of the fill grown like that the largest sum is about 931 ms in place of 900, and about 21 further ones use up the rest (all computed). An unlock that does not grow with the number of accepted contacts is planned for milestone M2.10. (2) The rows of the revoked keys of the contacts are not swept in the unlock (ADR 0011 section 2.6 point 6.5). A first send to an account sweeps that account; the first receive waits for the accounts that the idle profile has not swept yet, 144 ms for all 80 accounts of the fill and about 1.9 ms for each further contact, of which there is no cap (measured between 16 and 64). The idle profile sweeps one contact at a step, so one that was idle long enough waits for none. Milestone M2.10 ends this growth too. (3) The check of the own list runs on the owner thread, first when the re-check starts and then at every interval, once for each network that answers, at most 64. With 1 024 entries in the own list, which only a holder of the seed can make, and the notices full, one answer costs 100 ms and 64 cost 6 413 ms: 3 074 key checks each, one for each key in the served list, in the kept list it is compared with and in the observed set. A forged list of 1 024 entries costs 32.3 ms, and 2 075 ms from 64 networks: 1 024 key checks, because the keys are checked before the signatures, and no read of a stored record. The client sets how often this happens and the node only what it serves. The checks of all networks run together once in an open of the profile, and then each network has its own random interval of 15 to 45 minutes: with a forged list from the picked node of every one of 64 networks, at most 0.23 % of the time of the owner thread, and 0.69 % at the shortest interval a setting allows (5 minutes). While a grant for the other own devices is still to be sent, each try to send it fetches the own list once from one node for each network and verifies it twice, about 65 ms for a forged one and 4.2 s for 64 networks (computed as twice the figures above); the tries wait 60 s, doubling up to 16 minutes. A refused message of another own device causes one such fetch in an open. A command given meanwhile waits for it. Test: `measure_the_check_of_the_own_list` in `crates/sdk/src/profile/devices/own_observation/tests/key_checks.rs` (ignored, run by hand). (4) The unlock also reads capped records of the own device, which no contact and no node can grow: the sealed seed, from which it derives the account, the state of the own listing, the device id and state, and the held private prekeys, at most 100 one-time keys, each checked and derived when it is decoded (the 100 checks alone about 3.2 ms, computed). Their time is not measured. (5) A device list holds up to 1 024 entries, its owner chooses them, and the transaction that stores it deletes the rows of the keys it revokes (`revoked_keys::delete_rows_in`, ADR 0011 section 2.6 point 6.5). That costs 6 store calls for any number of keys. A revoked key that holds a row costs more only in the families that hold it: 4 calls for its sessions, 4 for its grants, and 5 for each of the three families of copies that are not finished, with 4 for the finished record of each copy. Each session of such a key took one earlier message of the peer. A message request holds no grant and no copy, at most 64 seen base keys, so at most 64 new sessions while those live, and at most 262 144 bytes of session rows. An accepted contact holds at most 254 seen base keys, and its session rows have no byte bound. Its keys with a row are not limited to the 127 devices that can be active at once, because a key that becomes standby keeps its session until it is revoked: the limit is the 1 023 other entries of the list. The first messages of an account that is no accepted contact come through the intro queue only, whose limiter issues at most 200 tickets for one device in any hour at one custodian (ADR 0021 section 2.7.1); a device reads the queue of each of its custodians, so the share of an hour that they can take is the share for one custodian multiplied by their number. The tickets do not limit an accepted contact that holds a write grant: its first messages also come through the mailbox, so only the caps of the mailbox limit them, and the user can delete the contact. Measured (`measure_the_first_store_of_a_list_that_revokes_the_most_keys` and `measure_a_first_message_and_a_newer_list_that_revoke_the_most_keys_at_the_cap_of_requests` in `crates/sdk/src/handle/tests/message_requests/cost/revocation.rs`, ignored, release, the profile file in memory, `--cpu-shares=262144`, median of 5, 2026-12-24, no other job running, one-minute load average 1.0 to 1.6), every list really signed, with 1 023 revoked keys of which none holds a row, beside requests at their largest: the first store of a new account took 195 ms with no request held, 200 ms with 16, 201 ms with 56, and 204 ms with 56 and 4 096 finished records. With a deletion key by key, which makes 24 552 store calls, the same four took 265 ms, 2.9 s, 2.5 s and 6.4 s. A whole first message of a new account to a profile with 64 requests, the eviction of one included, took 294 ms, so 200 of them are 59 s, 1.6 % of an hour of the owner thread for each custodian (computed). An account that the profile already holds can send a newer list whose floor drops its old tombstones and that revokes 1 023 other keys. In the same profile the store of that list took 381 ms when none of those keys holds a row and 412 ms when 127 of them hold a session (the time of the first message and these two are from one run on 2026-12-25, one-minute load average 0.8 to 0.9). For a message request 200 of them are 76 s, 2.1 % of an hour for each custodian (computed). An accepted contact can hold a session for each of the 1 023 keys, which makes about 0.6 s (computed, 0.24 ms for each session). About 197 of the 381 ms are the checks of device keys, six passes over the 1 024 keys of a list (computed); the other half is not attributed. Milestone M2.10 ends three parts of this: a lookup by name reads no large row beside it any more, the session rows of an accepted contact get a byte bound or a stated reason why they need none, and the keys of a newer list are checked fewer times before it is stored.

*Reads of a contact without its keys.* A contact record holds up to 1 024 device keys that its owner chose, and the check of one key for canonical form is a curve operation of about 32 microseconds. A read that returns no device key checks none: the account of a contact, its username, a conversation row, the notices at the open. It reads the layout of the record, which applies every rule but the canonical form of a key, and 1 024 entries in all are the limit before any key is looked at (ADR 0011 section 2.6.7). The sweep hashes each revoked key, compares it with the key hashes of the session names and checks the hits only. It runs before the first use of a session of that account in an open, not in the unlock (ADR 0011 section 2.6 point 6.5). The sweep of the own account does the same with the observed set, at the open. A read that returns keys checks each one.

Measured (`measure_the_reads_of_the_largest_contacts` in `crates/store/tests/it/open_cost/contact_reads.rs`, release, the profile file in memory, `--cpu-shares=262144`, median of 5, 2026-12-23) on a profile that holds only 64 worst message requests and 16 accepted contacts at the largest record, each with 1 024 entries, its notices at their maximum and a session. The first column was read on a busy box (one-minute load average 14 to 16), the other two on a quiet one (2 to 3), so a part of each gain is the load: the page with small contacts, which the layout read does not change, went from 76 to 55 ms:

| Read | Every key checked | Layout only | Its bytes alone |
|---|---|---|---|
| Notices of the 80 contacts, at the open | 5 551 ms | 46 ms | 42 ms |
| Sweep of the revoked keys, at the open then, before the first receive now | 6 019 ms | 144 ms | 113 ms (contacts 102.8, session names 10.5) |
| Accounts of the 16 accepted contacts | 568 ms | 41 ms | |
| List of the 64 message requests, all of them at once (replaced by a page, "Cost of the request list") | 2 614 ms | 152 ms | |
| Page of 16 conversations, contacts at the largest record, newest message of one byte | 711 ms | 65 ms | |
| The same page with small contacts | 76 ms | 55 ms | |

An accepted contact can fill its records to the same maximum, and the user decides how many there are: with 64 of them in place of 16 the reads after `Database::open` grew by 3.5 ms and the open by 0.5 ms for each further contact (189 ms for each before); in the quiet run, without the sweep in the unlock, the two are 0.84 ms and 0.40 ms. `OPEN_COST_CONTACTS` sets how many a fill holds (unset: 16, the rows of one page). A record whose only fault is a device key that is not canonical, which only a writer with the database key can make, therefore names its account and keeps its conversation; a use of its devices refuses it with `ContactMalformed`.

*Lowered maximum.* The queued-bytes maximum of the outbox is 32 MiB, its default (range `16 x MAX_QUEUED_VALUE_BYTES` to
32 MiB). At the former maximum of 512 MiB the open of a full profile took 1.93 s: the open reads and authenticates every
page, about 2.6 ms for each MiB of queued bytes. The maximum of `awaiting_total` is 16 384, its default: at 65 536 (and
81 918 awaiting records) the open took 803 ms and, with the 50 delivery states of the worst page and the larger send, the
sum took 1 061 ms; at 32 768 with the 64 worst message requests added the open took 862 ms and the sum 1 095 ms; at 16 384
(with `awaiting_per_account` at most 8 192, half of it) 828 ms and 1 044 ms. The maximum of `terminal_total` is 4 096, its
default: 16 384 gave the sum 1 044 ms, 8 192 gave 806 ms and 1 022 ms, and 4 096 gave 806 ms and 1 017 ms. The maxima of
`total` and `per_account` are 8 192 and 4 096 (the relation `OutboxSettings::new` keeps, twice `per_account` at most `total`):
the range maximum then holds 6 207 queued, 1 984 pending, 24 574 awaiting and 4 096 finished records and took an open of
758 ms and a sum of 939 ms. These sums were taken with the delivery states of the copy page; the page asked by the lasting id of its rows
reads a pointer and a row of 257 991 bytes for each id and costs more (221 ms against 115 ms), and at 64 MiB the sum with it was 1 029 ms at the default caps and 1 058 ms at the range
maximum, so the queued-bytes maximum was lowered to 32 MiB, its default (the open fell to 689 ms and 712 ms, the sums to 937 ms and 968 ms; the run after a page stopped reading the value of a queued copy gave 834 and 895 ms; the figures of today are in the table below). The order, when a measurement is over the threshold: queued bytes (512, 256, 128, 64, 32 MiB), then
`awaiting_total` (65 536, 32 768, 16 384), `terminal_total` (16 384, 8 192, 4 096), `total` (16 384, 8 192, 4 096), each
never below its default and with the relations of `OutboxSettings::new` following. The test files that measure it are
`crates/store/tests/it/open_cost.rs` (nine ignored tests: the delta of a request and of an accepted account, one fill
and one measurement for each row, the texts of the requests, the own-device notices, the reads of the largest contacts, and the delete of all message requests) and, for the history alone, `history/unlock.rs`. A profile of this size takes about 40 minutes to fill (the
65 536 watermarks need 32 rounds of 2 048 accounts each: a full set gives up one entry per insert and a sweep empties it
again), so the run is by hand and in two steps: the fill keeps the profile in the folder that `OPEN_COST_KEPT` names, and the measurement
opens a copy of it, in a few minutes and as often as wanted. The folder is in the build volume, because the memory file system ends with the container; it
holds only made-up rows and random keys, and it is deleted after the figures were read. Both steps run with the profile files in memory (a commit on disk waits for a sync and is ten times slower)
and with `cargo test` (the `slow-timeout` of nextest ends a test after 120 s); `OPEN_COST_REQUESTS` sets the number of
requests of a fill (unset: `REQUEST_CAP`; `OPEN_COST_BASELINE_OPEN_MS` and `OPEN_COST_BASELINE_SUM_MS` give the delta test
the open and the sum of the default fill that it predicts from):

```
export DEV_DOCKER_ARGS='--tmpfs /scratch:size=14g,mode=1777 -e TMPDIR=/scratch -e OPEN_COST_KEPT=/target/open-cost-kept'
./dev mkdir /target/open-cost-kept
./dev cargo test --release -p pigeon-store --test it -- --ignored --nocapture --test-threads=1 open_cost::fill_a_profile
./dev cargo test --release -p pigeon-store --test it -- --ignored --nocapture --test-threads=1 open_cost::measure_ open_cost::contact_reads::
./dev rm -r /target/open-cost-kept
```

On a box that other jobs use, add `--cpu-shares=262144` to `DEV_DOCKER_ARGS`: the test is one thread, and without the weight a
median waits for a core. Measured on the same box on 2026-12-21, with and without the weight: the default fill gave a median of 554 ms for
the open with the 64 requests added against 3.9 s, and the unlock shape of 4 KiB texts 147 ms against 1.4 s.

The figure is the median of hot reopens of a profile in memory; an on-disk profile is read from the page cache the same way
(the method of the history row). Each row is one run of 2026-12-24 on a quiet box, with the CPU weight above and with texts of 60 000 bytes as the longest,
on the fill that was made before the record of a copy that awaits its acknowledgement had 76 bytes; the later fill, with those records, is in
"The whole unlock, measured in one fill" above. A load only adds time: the default caps timed under a load of 23 on an earlier fill gave opens of 713 to 1 271 ms.

| Full profile (every covered family) | Rows (history with its pointers, unsent, queued, pending, awaiting, finished, seen entries, counters, watermarks) | Rows of the requests and the accounts (contacts, session rows, device notices, heads, lists, seen base keys, correspondents) | File | Open, release (median of 5, range) | Reads after the open | 50 delivery states (one batch, worst page) | One send (check, enqueue) | Check of a message copy | 50 ids of rows of the longest text, each with 127 copies that a node took (one batch, worst page; in brackets with one queued copy each) | Open, reads after it, rows and larger send (the sum of the rule) | Page of 16 conversations (newest own rows of the longest text, each with 127 copies that a node took; in brackets with one queued copy each) | Open, reads after it, conversation page and larger send (the sum of the rule; in brackets with one queued copy each) | One-minute load |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Default caps | 21 551, 2 048, 1 551, 496, 20 478, 4 096, 65 536, 65 536, 65 536 | 80, 8 145, 80, 64, 65, 4 350, 17 | 190 525 440 B | 682 ms (677 to 684 ms) | 55.9 ms | 21.9 ms (finished records: 24.3 ms) | 7.5 ms (3.9, 3.6) | 0.9 ms | 63.7 ms (49.3 ms) | 809 ms | 100 ms (92 ms) | 845 ms (837 ms) | 1.4 |
| Range maximum of every outbox cap (queued bytes 32 MiB, awaiting total 16 384, total 8 192) | 21 551, 4 096, 3 087, 1 008, 24 574, 4 096, 65 536, 65 536, 65 536 | 80, 8 145, 80, 64, 65, 4 350, 17 | 192 937 984 B | 696 ms (695 to 699 ms) | 55.4 ms | 27.4 ms (finished records: 29.7 ms) | 22.1 ms (6.9, 15.2) | 6.8 ms | 72.6 ms (54.9 ms) | 846 ms | 112 ms (96 ms) | 885 ms (869 ms) | 1.6 |

*Calls after the open.* The call rows are printed and never asserted. The same sum is printed for one page of the conversation list (the last two figure columns of the table before the load; the page size is the one that was measured, see "Cost of the conversation list"). The sum rule: the open with the reads after it, plus the delivery of one
default history page (50 sent rows of the longest text, asked by the lasting id of their rows with `states_of_rows` in one call, never 50
single reads), taken as the worst page: each id reads its pointer and its row, about 3.0 MB of values (12.9 MB in the runs with texts of 257 991 bytes), and each row lists 127 copies
that a node took, the small records of one contact of 127 devices that never acknowledges (the same page with one queued copy for each row, the page of 50 messages
whose copies are still queued at the largest stored size, asked with `states_of_copies`, and a page of finished records are printed beside it), plus the more costly of
one send (`check_room` and `enqueue_in` of a control copy) and the check of a text copy (`check_room`, which reads every
awaiting name), is held to 1 000 ms on the same terms as the open, with the same maxima lowered in the same order when it is
over. The records of the 127 copies are read in one range for each account and family: read one by one they took that page from 181 to 321 ms on a
smaller fill of a loaded box, which puts the sum over the threshold by estimate. The table gives the sums measured on the fill it describes (809 to 885 ms); the later fill, with records of 76 bytes, gave at most 865 ms at the default caps and 900 ms at the range maximum ("The whole unlock, measured in one fill"). The calls read the names and the stored value lengths of the outbox ranges and, for copies that await their acknowledgement
or are finished, their records (78 to 332 and 27 bytes) in one range for each account; the state of a queued or pending copy comes from its name (a queued name carries the kind of its copy), so no call reads the value of a
queued copy and the calls do not grow with the queued bytes; they grow with the rows of the ranges, which the
count caps bound, and with the copies the rows of a page list, up to 127 for each row (ADR 0021 section 2.6.2, "How the caps and the delivery states are read"). A range read whose end is
compared with each row would load the overflow pages of every large queued copy: on a loaded box that took about 13 s for 50
single reads and 0.74 s for one send at the default caps.

**Cost of the conversation list.** The page is one transaction: the order from the counters, then for each row of the page the correspondent record, the contact (its layout, no device key checked, `account_of_claim_in`), its local name, its trust record, the newest message (full, 60 000 bytes at the longest text) and, for an own newest message, its delivery (the pointer of the row, then one walk of the outbox names for the whole page; the value of no queued or pending copy is read, the state comes from the name; the records of awaiting and finished copies are read in one range for each account). Readings from `crates/store/tests/it/open_cost.rs` (release, the profile file in memory, `--cpu-shares=262144`, median of 5 reads, the box of the figures above, 2026-12-22 to 2026-12-24, printed and never asserted).

*The page on the full profile* (the fill of "Cost of the whole open", with the newest message of each of the rows at the longest text, a real accepted contact for each row, and the delivery of its copies): the sum of the rule is the open, plus one page, plus the larger send. The default and the maximum page is 16 conversations. One shape costs the most: 16 contacts whose newest message lists 127 copies each that a node took, the records of 2 032 copies, read in one range for each contact, which also holds the other awaiting records of that contact between them. On the fill of the table above (2026-12-24, texts of 60 000 bytes), at the range maximum of every outbox cap the page of the 16 contacts alone took 112 ms (the sum 885 ms), and 96 ms (869 ms) with one queued copy for each row, 94 ms (868 ms) when the largest queued copies are shared by the 16 rows, and 45 ms (818 ms) for one row that lists all of them (a contact of 127 devices that stay offline); at the default caps 100 ms (845 ms), 92 ms (837 ms), 90 ms (835 ms) and 39 ms (784 ms). On the later fill the page of the 16 contacts took 110.3 ms (900 ms) at the range maximum and 108.4 ms (865 ms) at the default caps ("The whole unlock, measured in one fill"). The queued bytes do not enter the cost: the shapes that hold the largest copies are not slower than the one with a copy for each row. The largest sum of the table leaves 115 ms for the spread of the open, which took 677 to 704 ms in the twenty reopens of the four runs, and a page of 20 conversations measured 1 012 ms in an earlier run on a loaded box (one-minute load average 20 to 40, an open of 776 ms), so no larger size is claimed. The page costs about 6 ms for each row and about 46 ms that do not depend on the page (the heads of the open requests, 15 to 28 ms, and the walk of the outbox names, 25 ms); a diagnosis run on a smaller profile gave the newest message about 1.9 ms (64 pages of the store for 258 KB), the contact about 1.1 ms and the correspondent record 0.2 ms for each row.

*Contacts at the largest record.* The contacts of the measured page are accepted contacts with a signed document of one account and the usual short key list. A contact with a long key list adds the read of its bytes and no key check: a page of 16 contacts at the largest record took 65 ms against 55 ms with small ones, with newest messages of one byte ("Reads of a contact without its keys" above). The full fill holds 16 of them, and its slowest page of 16 took 110.3 ms ("The whole unlock, measured in one fill").

*The order alone* (the first page of 16 rows with no delivery, `history/conversations_cost.rs`, 16 real contacts, the newest message of each row at the longest text): 54 ms with 10 000 conversations of one row (file of 10 MB) and 24 ms with 16 conversations of 100 rows (file of 5 MB). With a newest message of one byte the page of the 10 000 conversations took 29 ms (file of 6 MB): that is the read of 10 000 counters, their order and 16 contacts and rows, so the rest of the first figure is the read of the newest rows of the page. The order is read whole at every call, so the cost grows with the number of conversations (29 ms at 10 000), which only the profile bound of the history bounds; a front end calls it once for the screen and then by cursor. With the longest local name and the largest trust record for each contact of the page, the same three pages took 59, 32 and 30 ms (2026-12-23, with other builds running on the box), of which the 32 reads of those records took at most 1.6 ms. The sums on the full profile were taken without these reads; with them the largest is 902 ms ("The whole unlock, measured in one fill").

*The open requests in the order* are read by their heads only (`message_requests::open_accounts_in`, 19 to 28 ms for the 64 worst requests). The list of the requests reads the contacts of one page ("Cost of the request list" below).

*Cost of the request list* (`message_requests::page_in`, behind `Handle::message_requests`, which a user waits on). The order comes from the heads of all requests, at most 64; the contacts of one page are read, at most 16 (`REQUEST_PAGE_ROWS`), and no text of a request is. A row costs the read of its contact record and one check of a key, the identity key of its document; a name costs the signatures of that document and of the held profile, two each. No device key is checked, however long the device list of the stranger is: a contact whose only fault is a device key that is not canonical is therefore listed, and accepting it refuses it. Measured (`measure_the_page_of_the_largest_message_requests` in `crates/sdk/src/handle/tests/message_requests/cost.rs`, ignored, release, the profile file in memory, `--cpu-shares=262144`, median of 5, 2026-12-24, no other job running, one-minute load average 1.2) through the handle on 64 requests, each with a signed identity document of 64 networks of 255 bytes, a signed device list of 1 024 entries, a held signed profile with every field at its largest size, two texts that fill the request, the notices of 1 023 removed devices and 127 session rows of 262 144 bytes in all (planted), every row of the page with its name: a page of 16 requests 120 ms, the page at the last position (one request) 62 ms, and 117 ms for the largest page asked with a cursor that no longer holds, which is refused after it was read.

A front end shows this page in place of the page of the conversations, so it takes the place of that page in the sum of the unlock ("The whole unlock, measured in one fill"): open and the reads after it 768.2 ms, the page 120 ms and the larger send 21.8 ms are 910 ms (added from two fills, not measured in one). The sum leaves 210 ms for the page. Before the texts were in the fill, 16 requests took 113 to 146 ms in three runs and 32 took 213 and 228 ms on the busy machine, so 16 is the largest page, the same number as for the conversations.

In the store alone, with no name and no trust record read, a page of 16 contacts at the largest record took 117 to 143 ms in four runs beside requests full of the shortest texts and 150 to 196 ms beside requests full with one longest text (one-minute load average 25 to 47, `measure_the_open_cost_of_the_texts_of_the_message_requests`); that fill holds the session rows and the notices of each request too, as the fill of the handle does. The delete of all 64 requests with their texts is one transaction that writes: 3.5 to 6.6 s on the same fills with the profile file in memory, 3.6 to 5.3 s on a disk (release, load average 1.4 at the start and 1.5 at the end). A read and every other call that comes in it wait for its end, and it is not part of any sum. A close does not: it takes the delete back whole and waits for one request and the rollback, at most 0.69 s in the three fills. Most of its reads end in milestone M2.10, when a lookup by name no longer reads the large rows beside it.

**Not here.** The history of
the own account, attachments, search and a second index.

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
no `image` dependency; no value changed.

**Not changed by this ADR, and why.** The edge table of ADR 0004 section 3 gains no row (six why-cells change, no
package cell), `ALLOWED_EDGES` of `tools/guards/metadata_check.py` gains no entry and no guard test changes: the table and the constant are compared by a test, so the rows arrive in the change
that builds the edge or the crate. Section 14 of ADR 0004 lists them.

**Guard and gate hunks the code changes carry** (each gets a security review): the two edge rows and the test
`image_is_a_leaf_that_only_core_depends_on`; the lines of `crypto-exceptions.txt` for `pigeon-sdk`; the file-ban
block and the `clippy.toml` of the new crate; the rows of `REUSE.toml` and `tools/guards/reuse-lint.sh` for the new crate.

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
4. **The handles beyond the pilot were not committed.** Closed: W1 (`Vault`) and W2 (`DeviceSigner`)
   are built, and the security review of the pilot stopped W3 and W4 on criterion 4 of
   section 2.5.7, so the rest stays on `Profile` (section 2.5).
5. **Browser eviction of the OPFS origin.** The browser may evict the origin that holds the web store, and the user
   then loses the local state. Accepted as a residual. Closed in milestone M4 (the web store adapter measures how often it
   happens and what the user sees, and anything left gets a bound, signed off in a security review, in that change; section 2.1,
   "Synchronous"), before Gate M4.
6. **A second backend contradicts claims that name `SQLCipher`.** The threat model says that secrets are on disk
   only inside `SQLCipher`, and accepts the record-name binding of the mailbox records only on the native `SQLCipher`
   store; ADR 0002 section 2.1.1 ("Local data": everything in `SQLCipher`) and §3.4 invariant 2 say the same; ADR 0002 R7 and section
   2.12 accept only a rollback of the whole file at rest, and the page-level cases of 2.12 (a partial restore of
   pages, an overflow page under a current cell) are claims about `SQLCipher` pages. A second backend ships only
   together with the amendment of those texts,
   under security review: the claims are restated for the backend (rules 2 and 6 of section 2.1), the R7
   residual covers a whole-store rollback and nothing wider, and a backend on another host adds the store host as an
   adversary. Until a second backend exists, `SQLCipher` is the only one and every current claim is true.
7. **The pilot did not exercise the two key handles.** `directory` reads neither key outside a test module, so the
   claims of `Vault` and `DeviceSigner` had no code in the pilot. Held until then by the holders of 2.5.5, accepted
   in a security review before the pilot started. Closed: W1 (`Vault`) and W2 (`DeviceSigner`)
   built them, each tests-first with its assertions, entries and controls in the same
   change.
8. **The process panic hook prints the panic message.** The owner thread logs and returns no payload, but the standard
   hook of the process prints the message to stderr and a library cannot own it. Closed for the desktop client: `install_panic_hook` of
   `apps/client/src/startup.rs` prints one fixed line and nothing of the panic, for every thread
   (`a_panic_of_any_thread_prints_one_fixed_line_and_nothing_of_its_message` in `apps/client/tests/panic_hook.rs`), and
   `secure_start` of the same file checks the random generator before anything can draw from it
   (`the_generator_check_runs_before_the_key_log_guard` in `apps/client/tests/process_guards.rs`). Closed in milestone M4
   for the Node.js binding `sdk-node`, whose binary installs a hook that prints none, before Gate M4.
9. **Plaintext ends its `Zeroizing` at the Node copy.** A JavaScript string or buffer cannot be wiped. Closed in milestone M4
   (the Node.js binding, in the same class as its sealing of the seed), before Gate M4.
10. **Web has no threads.** On `wasm32` the spawn fails closed with `HandleError::Spawn` and nothing opens; a web
    client holds its `Profile` on its one thread through the same command set. Closed in milestone M4 (the web threat model),
    before Gate M4; section 2.7 keeps the web out of scope now.
11. **No event stream on the handle for the contact-device notices.** Closed: the handle has the list, the answer and
    the wake of that kind ("Notices about the devices of a contact" in section 2.9), and no stream of either exists.


## Appendix A. The signing sites of the device key

The inventory of section 2.5.4: every place where `sdk` makes the device key of the profile sign, at the tree this
page describes. The signing domain, the typed statement and the signing function are those of `pigeon-crypto` and
`pigeon-core`; the registry is ADR 0001 section 2.3.1 and the list `DEVICE_AUTH_SIGNING_DOMAINS` of
`crates/proto/src/signing_domains/registry.rs`. "Method" is the method of `PermittedSigner` (2.5.2) that signs, except I12,
I13 and I15, which are methods of `IntroSigner`, and I16, the method of `AccessSigner`. At every site the removed-state refusal is read by `Profile::permitted_signer`
right before the signature, and its result is used (`?`), except I11, where the refusal becomes
`SendError::of_standing_refusal`, I12, I13 and I15, where the callers (`messenger.rs`, `messenger/receiver/open.rs`,
`messenger/receiver/confirm.rs`) call `permitted_signer()?.intro_signer()` and `crates/libp2p-client` signs, and I16, where
`Profile::entry_to` reads it before the dial and `crates/libp2p-client` signs after the handshake. Sites are
under `crates/sdk/src/` unless they start with `crates/`.

| # | Domain | Typed statement (signing function) | Site | Method |
|---|---|---|---|---|
| I1 | `pigeon.device-bundle.v1` | device bundle (`sign_device_bundle(&DeviceAuthKey, &AccountKeys, u64, &PublicBundle)`) | `profile/pending_publication/exits.rs`, `resign_bundle` | `device_bundle` |
| I2 | `pigeon.device-bundle.v1` | the bundle of a linked device (`core::recovery::recovery_bundle` over a `SigningDevice`) | `new_device_draft/publish/build.rs`, `build` | `linked_device_bundle` |
| I3 | `pigeon.device-bundle.v1` | the bundle of the first records (`core::registration::first_records`) | `identity/first_publication.rs`, `keep_first_records` | `first_records` |
| I4 | `pigeon.device-bundle.v1` | the bundle of a recovery (`core::recovery::recovery_bundle`) | `recovery/publication.rs`, `sign_publication` | `recovery_bundle` |
| I5 | `pigeon.prekey-batch.v1` | one-time prekey batch for one node (`core::registration::sign_drawn_batch` over a `BatchSigner`) | `profile/pending_publication/new_batch.rs` | `prekey_batch` |
| I6 | `pigeon.prekey-batch.v1` | the batch of a linked device (`core::registration::sign_drawn_one_time_prekeys` over a `BatchSigner`) | `new_device_draft/publish/build.rs`, `build`, through `profile/prekeys/held_prekeys.rs` | `sign_drawn_prekeys` |
| I7 | `pigeon.prekey-batch.v1` | the batch of the first publication (`core::registration::sign_drawn_one_time_prekeys`) | `identity/first_publication.rs`, `keep_first_records`, through `profile/prekeys/held_prekeys.rs` | `sign_drawn_prekeys` |
| I8 | `pigeon.prekey-batch.v1` | the batch of a recovery (`sign_drawn_one_time_prekeys`) | `recovery/publication.rs`, `sign_publication`, through `profile/prekeys/held_prekeys.rs` | `sign_drawn_prekeys` |
| I9 | `pigeon.session-binding.v1` | session binding to a contact device, built from the session record by `Session::session_binding(&DeviceAuthKey, &VerifiedDeviceList)` inside `OutboundConversation::seal_from_device` | `profile/devices/grants/send.rs`, `seal_content` | `seal_from_device` |
| I10 | `pigeon.session-binding.v1` | the same, to a sibling device | `profile/sessions/device_send/own_account.rs`, `seal_and_commit_sibling` | `seal_from_device` |
| I11 | `pigeon.session-binding.v1` | the binding of a linking provisioning (`ProvisioningSession::bind`) | `linking/wire/provisioning.rs` | `bind_provisioning` |
| I12 | `pigeon.intro-read.v1` | intro read proof (`IntroReadProof::sign(&DeviceAuthKey, &[u8], &AccountId, DeviceId, &ChallengeNonce)`) | `crates/libp2p-client/src/libp2p_node/intro.rs`, `read_request` | `IntroSigner::sign_intro_read` |
| I13 | `pigeon.intro-confirm.v1` | intro confirm proof (`IntroConfirmProof::sign(..., &IntroBlobNames)`) | `crates/libp2p-client/src/libp2p_node/intro.rs`, `confirm_request` | `IntroSigner::sign_intro_confirm` |
| I14 | `pigeon.device-bundle.v1` | the re-signed bundle of a rotation (`sign_device_bundle`) | `profile/prekeys/rotation/rotate.rs`, `sign_rotated_bundle` | `device_bundle` |
| I15 | `pigeon.intro-notify.v1` | subscribe proof of the intro notify stream (`IntroNotifySubscribe::sign(&DeviceAuthKey, &[u8], &AccountId, DeviceId, &ChallengeNonce)`) | `crates/libp2p-client/src/notify.rs`, `intro_subscribe` | `IntroSigner::sign_intro_notify` |
| I16 | `pigeon.network-access.v1` | account proof for one connection (`AccessConnection::sign(&self, &DeviceAuthKey, &AccountId, DeviceId, &ChallengeNonce)`) | `crates/libp2p-client/src/transport/entry.rs`, `prove` | `AccessSigner::sign` |

The count: 16 call paths in 12 files (`exits.rs`, `build.rs` with I2 and I6, `identity/first_publication.rs` with I3 and I7,
`recovery/publication.rs` with I4 and I8, `new_batch.rs`, `grants/send.rs`, `own_account.rs`, `provisioning.rs`,
`libp2p_node/intro.rs` with I12 and I13, `notify.rs`, `transport/entry.rs`, `rotate.rs`); `profile/prekeys/held_prekeys.rs` is the shared body of I6 to I8
and signs through the `PermittedSigner` it is handed. `grep -rn 'permitted_signer()' crates/sdk/src` over the non-test
files lists the sites of I1 to I11 and I14, the callers of `intro_signer` and the one caller of `access_signer`.

Not entries. `pigeon.mailbox-get.v1` and `pigeon.mailbox-register.v1` are retired: no code path signs them (the
constants only keep the strings registered; the spec marks them "Retired"). `pigeon.linking-close.v1` and
`pigeon.linking-confirm.v1` are signed by a `TemporaryDeviceAuthKey` of a linking invitation
(`crates/crypto/src/identity_records/linking_bundle/`), a different key that the new device holds, through typed proofs,
with no permit by ADR 0027 section 2.4; the temporary variant of `pigeon.intro-read.v1` is the same. The wrap of the
key at rest (`DeviceAuthKey::wrap`, `open_sealed`) is in `DeviceState` of `store` and signs nothing. 5 + 2 + 2 of the 9
registered domains of the device authentication key are accounted for. `DeviceAuthKey::sign` has no caller in product
code of `sdk` or `libp2p-client`; its callers outside `crypto` are none: the method is crate-private, and the tests of `node` and `store`
sign through `sign_for_tests`. Three tests use `re_signed_device_bundle` of the crypto mothers
instead of calling it (`peer/tests/fixture.rs`, `tests/it/recovery/restored_beyond_window.rs` and
`tests/it/linking_new_device/restored_beyond_window.rs`).
