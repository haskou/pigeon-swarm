<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0030 — Usernames: the handle store, its wire path and the publication rules

- Status: **Accepted.** Custom construction: **no**. No new signed or hashed input: the record, its two
  signatures and both hash prefixes are those of ADR 0012 section 10.6 and ADR 0001 section 2.9 (the registry
  rows `pigeon.handle-entry.v1`, `pigeon.handle-index-key.v1`, `pigeon.handle-name-key.v1`). The store, the limits
  and the wire bodies are security-relevant, so the security lead reviews their code.
- Spec: the design is `internal/design/username.md`, sections 3.6.1 to 3.6.5; this ADR holds the part that is built,
  with the values that the code and the tests pin. What is not built is in section 4.
- Related: ADR 0012 section 10.6 (the dual signature of a `HandleEntry`), ADR 0014 (the directory protocol and the
  identity limits), ADR 0021 (the record cap), ADR 0028 (where the rules and ports live).

## 1. What a username is, as built

- **The name** is 3 to 24 characters of `a-z`, `0-9`, `_` and `.`; it starts with `a-z`, does not end with `.` or `_`,
  has no two of `.` and `_` in a row, has fewer than 7 digits and holds no `@`. Typed text is normalised (NFKC, then case
  folding); a received name is only checked, never normalised. The reserved names are a value of the validated
  configuration of the node (`--reserved-handle-name`) and of the client (`UsernameConfig`); both default to the same seven
  names, `pigeon`, `admin`, `administrator`, `support`, `system`, `security` and `root`, which live once in
  `pigeon_proto::directory::handle_limits`. A list with a name that is not canonical, or one listed twice, is refused at
  start-up.
- **The record** is the `HandleEntry` of the design: kind (entry or withdrawal), name, account id, both identity public
  keys, network id, version and `published_at`, with the XEdDSA and the ML-DSA-87 signature over the same bytes. Its size
  cap is the exact maximum of its encoding, 7 646 bytes, derived in code.
- **Two index kinds.** The full-handle key is `SHA-256("pigeon.handle-index-key.v1" || len(name) || name || suffix)`
  with the first 10 bytes of the account id as suffix; the name key is
  `SHA-256("pigeon.handle-name-key.v1" || len(name) || name)`. The node recomputes the key from the record and compares it
  with the key the record came under; a record under any other key is refused for each kind.

## 2. The node

### 2.1 The refusal order

A published record passes these checks in order and stops at the first failure; nothing is stored before the last.

1. The checks of the record that need no store and no signature: size cap, decode and canonical form, exact lengths, field
   rules (the name is canonical and not reserved, the network is this one, `published_at` is no later than the clock plus
   the skew and no older than 90 days), the canonical key, the post-quantum key hash, the account id recomputed from the
   carried keys, and the storage key (`PendingHandleEntry::check`).
2. The checks against what the node holds, still with no signature: a record byte-equal to the held one is `AlreadyHeld`;
   a version at or below the held one, or a `published_at` below the held one, is `Stale` with the held version (a replay
   with other bytes at an equal version is `Stale` too); a held `published_at` later than the node's clock plus its skew
   refuses no lower time, since the node would refuse that record at the time step now (`HandleEntryRules::usable_published_at`); a record under a key where the account holds nothing must be on a
   network the node serves, the node must take new identities, and the key, the account, the share and the identity limit
   must have room (`KeyFull`, `AccountCapReached`, `ShareFull`, `IdentityLimitReached`; 2.2, 2.3, 2.4).
3. Both signatures, XEdDSA then ML-DSA-87, behind the node's one verification gate. Only the `VerifiedHandleEntry` that
   they give reaches the store; the store has no other way in.

Tests pin this with the counts of `work_count`: every refusal of steps 1 and 2 runs with 0 signature checks, and a
stored record costs one XEdDSA and one ML-DSA-87 check.

### 2.2 The store

- One table, one row per (network, index kind, key, account): the received bytes of the highest accepted version of that
  account under that key. The version is read back from the bytes, never kept as a second number.
- **Slots per key:** at most 8 accounts under a full-handle key and 32 under a name key, withdrawals included; a new
  account over it is `KeyFull` and none is evicted; an account that holds a slot replaces its record
  under the same key whatever the count. Both numbers are node settings with a range of 2 to 8 and 2 to 32 (a range that starts at 1 would hide the case of several accounts under one key, or let the first account of a name hide every other from a search).
- **Share:** all the handle records of a network on a node, withdrawals included, both index kinds, take at most
  `--max-handle-share-percent` of `--max-total-bytes` (encoded bytes; default 25, range 1 to 50). The node reads the bytes
  of a network from one counter row per network (`handle_network_bytes`), kept by triggers inside every insert, update and
  delete of a record row and writable by no other statement, so the check costs one read by key before any signature,
  whatever the network holds. The counter includes expired rows that are not purged yet; a record answered `ShareFull`
  makes the node purge expired rows, a batch at a time, and decide again, so rows that expired never keep a share full. A
  record under a key where the account holds nothing yet that would pass it is answered `ShareFull` before any signature, and nothing is evicted; a
  replacement under the same key has the same size and always passes. The config refuses a share in bytes below
  `--max-handle-records-per-account` records of 7 646 bytes. Step 8 runs in this order: the per-key cap (`KeyFull`), the
  per-account bound (`AccountCapReached`), the share (`ShareFull`).
- **Per account:** at most `--max-handle-records-per-account` records in one network, default 192, range 184 to 1024. It is
  checked before any signature and grows only when a record is stored; a replacement adds nothing, so renewals and
  withdrawals work at the bound.
- **Expiry:** a record is live while `published_at` is at or after the clock minus 90 days. Counts and reads see live rows
  only, so an expired record frees its slot at once. A put deletes at most 64 expired rows, oldest first; a node that is
  about to answer `IdentityLimitReached` or `ShareFull` deletes such rows, a batch at a time, and decides again.
- **One write function.** Every change of the table is a `HandleChange` given to one function, which takes a
  `VerifiedHandleEntry` for a put; the one guard of the write path decides the same rules again inside the write
  transaction, so a count that another writer moved cannot be overrun. A test reads the sources and fails if a second
  function writes the table.
- **Clock skew** is a node setting with a range of 60 to 3 600 seconds (59 and 3 601 are refused), default 300. The
  boundary window `W` of the rendezvous epochs is not a setting yet; the top of the range equals the recommended `W` of one
  hour, so the rule `W` at least the skew holds for every accepted value.

### 2.3 Identities

An account that holds a handle record counts against `max_identities` and the quota of the node like an account that
published an `IdentityDoc`: a node at its limit answers `IdentityLimitReached` to a record of a new account; a node that takes no new identity or
not this network answers `Refused(NotAdmitted)`; both before any signature. The place is taken when the first record is stored and is
freed when the last record is deleted, if the account has no `IdentityDoc`; the first `IdentityDoc` of an account that
holds records takes no second place. Removing an account deletes its handle records in the same transaction.

### 2.4 The wire

Three bodies of `/pigeon/directory/0`, each with its own request cap in `caps.rs`, checked before decoding:
`PublishHandleRequest` (index kind, network, key, record), `LookupHandleRequest` (network, full-handle key) and
`SearchHandlesRequest` (network, name key, optional account id to continue after). Both reads answer
`FetchHandlesResponse`: at most 8 whole records in order of account id, when another record may follow the account
id to continue after, and `key_capacity`, the most accounts this node holds under the key that was read (1 to 32; its own
setting, which can be below the protocol maximum; a decoder refuses any other value). Eight records of the cap fit one response, which a compile-time check keeps true. A publish is
answered by `PublishHandleResponse`, one typed result of a closed list: `Stored` and `AlreadyHeld` with the version held,
`Stale` with the version held, `KeyFull`, `AccountCapReached`, `ShareFull`, `IdentityLimitReached`, or `Refused` with the
step of the refusal order that failed (encoding, name, network, time, keys, account, index key, signature, or not
admitted). A result carries a version only when it is one of the first three and a step only when it is a refusal; a
decoder refuses any other shape.

## 3. The client

- **Verdicts are pure** (`pigeon_core::handle_publication`): the three publication states (not published, full handle
  only, findable by name), the steps that lead from the last name and state to the wanted ones (withdrawals before entries),
  and the rename limit of one per 24 hours measured from the `published_at` of the entry that introduced the current name.
  Leaving state 3 withdraws the name-key entry only; a rename withdraws the old name under every key it still holds and then
  publishes the new one; a repeated choice costs no version.
- **The runner** (`Profile::publish_username`) reads the clock and the store, runs the verdicts, signs each step as the next
  version of the network, **keeps it before anything is sent**, and sends the one signed record under every key of the step,
  writing each answer into the store. A step whose request failed is kept as signed, and the next call sends the same bytes
  before anything else: a version is never signed twice. The node is reached through `HandleNode`. The result is typed: the
  node's answer for each key, or `NodeRefused`, or, before anything is signed, `RenameTooSoon` or a reserved name.
- **A rename that stops half way.** The new entry is sent only after every withdrawal of the old name is `Stored` or
  `AlreadyHeld`; a withdrawal is retried with the same bytes until it is, because no cap refuses it. Before the first
  withdrawal the runner reads the new name key and stops with `KeyFull` when it already holds as many accounts besides this
  one as the node says it holds at most (`key_capacity` of the page, at most 32), so a node with a lowered cap does not take the
  old name away for nothing. A refusal the client cannot read beforehand (the share of the network, the account bound, a second
  publisher that fills the key first) still ends the rename as described next; the rename clock has then started if the
  full-handle entry is held, so the user keeps the new name in state 2 and asks for state 3 when the name key has room.
  A new entry that a key refuses ends the rename as `RenameIncomplete`, which names the keys that hold the entry and the
  answer for each other key; the account then has no published name or only the full-handle one, and the user chooses
  another name or the old one again, each a new publication. The kept entry of a rename ends it the same way when a later
  call resumes it and a key refuses it. A refused entry does not start the 24-hour clock (the time of
  the earlier name is put back when no key holds the entry); an entry whose answer was lost does.
- **The own record** (`pigeon_store::own_handles`, `own.handle.v1.<network id in hex>`) holds the last name and its state,
  the `published_at` that introduced it, the highest version signed in the network with the `published_at` of the last record a node held, and
  the pending step. A record is signed with the later of the clock and that `published_at`, so a
  clock that went back never makes a record expire before the one it follows (a node answers `Stale` to a lower time
  under the same key). The time of a record joins that floor only when a node answers `Stored` or `AlreadyHeld` for it:
  a record that every node refused, such as one signed by a clock years ahead and refused at the time step, supersedes
  nothing. The sdk follows the floor, and the `published_at` that introduced the name (which the rename limit reads),
  only while it is not later than its clock plus `UsernameConfig::max_clock_skew_seconds` (equal is used,
  `HandleEntryRules::usable_published_at`); a later one counts as 0 and is written as 0 at the next version, so a clock
  pushed ahead and one node that took the record cannot lock later steps or renames until the wall clock catches up
  (design 3.6.4, bound of `published_at`). A first record may carry any time inside the node's window: ahead by no more than the skew, and
  not older than 90 days. It moves forward by
  compare-and-swap only; a damaged value is refused whole and never rewritten.
- **Reading** (`verify_served`): every record of a lookup or search runs the whole refusal order, a record that fails any
  step is dropped, and the highest version of each account stays. A lookup by full handle says, per account, `Found` or
  `Withdrawn` (the old key still says whose name it was), and `NotFound` when no valid record is under the key. A search by
  name lists `Found` accounts only, over every page of the key, and an empty list is a normal result.

## 4. Not built

- The seal check of step 8 (an account with a seal holds no handle entries) comes with the account seal.
- Replication and bridges: a client is the only writer of a handle store.
- Per-network quotas: until they exist, the share of a network is taken of `--max-total-bytes`.
