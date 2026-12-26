<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0030 — Usernames: the handle store, its wire path and the publication rules

- Status: **Accepted.** Custom construction: **no**. No new signed or hashed input: the record, its two
  signatures and both hash prefixes are those of ADR 0012 section 10.6 and ADR 0001 section 2.9
  (the registry rows `pigeon.handle-entry.v1`, `pigeon.handle-index-key.v1`, `pigeon.handle-name-key.v1`; the
  kind byte, which also names the index, is in the table of ADR 0011 section 2.2). The store, the limits
  and the wire bodies are security-relevant, so their code gets a security review.
- Spec: the design of the username is sections 3.6.1 to 3.6.5 and 3.6.8 (reading a typed full handle) of the
  [design index](../architecture/v1-design.md#36-username-handle) and is not published; this ADR holds the part that is built, with the values that the code and the tests pin. What is not built is
  in section 4.
- Shape: Context first, then the decision in sections 1 to 4, then
  Consequences, Alternatives rejected and Sources.
- Related: ADR 0012 section 10.6 (the dual signature of a `HandleEntry`), ADR 0014 (the directory protocol and the
  identity limits), ADR 0021 (the record cap), ADR 0028 (where the rules and ports live).

## Context

A contact is added today from a card file. A person who knows only a name has no way to find the account, and
the network has no server and no global registry that could map a name to one. The design (3.6.1, 3.6.2) therefore makes a
username a public alias for an `AccountId`, published by the account itself in a network it chooses. It is never a
credential: contacts stay pinned by `AccountId` and the safety number stays the proof of who someone is.

- **Why a second directory family.** The directory records of ADR 0014 (`IdentityDoc`, `DeviceList`, `Profile`) are keyed by
  `AccountId`, which a reader must already know. A username is looked up by name, so the node needs records under a key
  that is derived from the name. A name is not unique, so there are two keys: the full-handle key (name plus the first 10
  bytes of the account id) for an exact lookup, and the name key for a search by bare name. Each key holds its
  own signed `HandleEntry`: the record names the index it is for, so a copy of it is refused under the other key. The
  handle records have their own wire bodies and per-key caps, and one share per network covers both
  kinds.
- **The squatting problem.** Nobody can take `alice`: the full handle is unique up to an 80-bit suffix match, because
  its suffix comes from the account, and the bare name is not unique. A deliberate match costs about 2^80 classical work
  (about 2^40 Grover calls for an attacker with a quantum computer; no post-quantum level is claimed), so a full handle
  is an alias and never proof of identity: the safety number stays the proof, and the residual is in the
  [threat model, section 2.12](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals). A first-come claim cannot be made reliable in the public network without a trust anchor,
  and a unique bare name needs a registry that the requirements exclude. What an attacker can still do is fill the slots
  of a key with accounts it made (cheap under a name key, which has no suffix), so a search by name can be incomplete.
- **The share problem.** One account can sign an entry for any number of names, and many accounts together can sign
  many more. Without a bound, handle records alone would fill the storage a node offers a network and push out
  identity records. The node bounds them per key, per account and as a share of its byte budget, and an account that holds
  records counts against the identity limit like any other.
- **Why two signatures.** The ML-DSA-87 signature keeps an attacker who derives the classical identity key (an attacker with
  a quantum computer) from forging or withdrawing an entry for the account; the XEdDSA signature alone would not
  (ADR 0012 section 10.6; the threat model, "Forgery or withdrawal of handle entries" in
  [section 2.12](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals)). A node that holds the
  index may hold no `IdentityDoc` of the account, so the record also carries both identity public keys, and a verifier checks
  that the keys hash to the account before it checks a signature.

## 1. What a username is, as built

- **The name** is 3 to 24 characters of `a-z`, `0-9`, `_` and `.`; it starts with `a-z`, does not end with `.` or `_`,
  has no two of `.` and `_` in a row, has fewer than 7 digits and holds no `@`. Typed text is normalised (NFKC, then case
  folding); a received name is only checked, never normalised. The reserved names are a value of the validated
  configuration of the node (`--reserved-handle-name`) and of the client (`UsernameConfig`); both default to the same seven
  names, `pigeon`, `admin`, `administrator`, `support`, `system`, `security` and `root`, which live once in
  `pigeon_proto::directory::handle_limits`. A list with a name that is not canonical, or one listed twice, is refused at
  start-up. The list refuses entries. A withdrawal under a reserved name passes this check, because it only takes a name
  back; the node then takes it only over an entry it holds (2.1).
- **The record** is the `HandleEntry` of the design: kind (entry or withdrawal, and for which of the two indexes: one byte
  with four values, `0x03` to `0x06`), name, account id, both identity public keys, network id, version and
  `published_at`, with the XEdDSA and the ML-DSA-87 signature over the same bytes. Its size cap is the exact maximum of its encoding, 7 646 bytes, derived in code.
- **Two index kinds.** The full-handle key is `SHA-256("pigeon.handle-index-key.v1" || len(name) || name || suffix)`
  with the first 10 bytes of the account id as suffix; the name key is
  `SHA-256("pigeon.handle-name-key.v1" || len(name) || name)`. The node and every reader compute the key from the
  signed index kind, name and account, and compare it with the key the record came under. A record under any other key,
  also the other key of the same name, is refused before any signature is checked.
- **The full handle as text.** A typed or pasted `name#SUFFIX` is read by one pure parser, `pigeon_core::full_handle`,
  in this order, so no decoding or normalisation runs on a hostile input before its cheap limits: (1) an input of more
  than 128 bytes (`MAX_FULL_HANDLE_INPUT_BYTES`) is refused before anything else reads it; (2) ASCII whitespace is dropped
  at both ends only, and whitespace inside is refused by the name or suffix rules; (3) the text holds exactly one ASCII
  `#`, split before any normalisation, so a compatibility form such as U+FF03 is never a separator; (4) the suffix is
  16 Crockford symbols (80 bits, no padding), either in one piece or with `-` at the 5th, 10th and 15th place, never
  with only some of the three; letters fold by case only, and `I`, `L`, `O` and `U` are refused, never read as `1` or
  `0`; (5) the name goes through the normaliser of the first bullet, and the reserved list is not checked, because a
  lookup drops every record the verifier refuses. Every accepted input gives one name and one suffix, and its canonical
  text is `name#XXXX-XXXX-XXXX-XXXX` with the suffix in upper case. A refusal is one of `TooLong`, `MissingTag`,
  `SeveralSeparators`, `BadTag` or the rule the name breaks, and holds no byte of the input. `Handle::find_full_handle`
  reads the text this way and looks up the full-handle key over the same `Find` command as `find_username`, with no new
  wire format; it returns every account under the key and picks none, and only the entry of a `Found` account is added as
  a contact, unverified (the safety number is the check). A `Withdrawn` account is a `WithdrawnHandle`, a type that
  no add call takes.

## 2. The node

### 2.1 The refusal order

A published record passes these checks in order and stops at the first failure; nothing is stored before the last.

1. The checks of the record that need no store and no signature: size cap, decode and canonical form, exact lengths, field
   rules (the name is canonical and, for an entry, not reserved, the network is this one, `published_at` is no later than
   the clock plus the skew and no older than 90 days), the canonical key, the post-quantum key hash, the account id recomputed from the
   carried keys, and the storage key, computed from the index kind that the record names (`PendingHandleEntry::check`).
2. The checks against what the node holds, still with no signature: a record byte-equal to the held one is `AlreadyHeld`.
   Under a name that is reserved now, the only record that goes on is a withdrawal over an entry that the account holds
   under that key; a withdrawal where the account holds nothing, or holds a withdrawal already, is refused at the name
   step. Then: a version at or below the held one, or a `published_at` below the held one, is `Stale` with the held version (a replay
   with other bytes at an equal version is `Stale` too); a held `published_at` later than the node's clock plus its skew
   refuses no lower time, since the node would refuse that record at the time step now (`HandleEntryRules::usable_published_at`); a record under a key where the account holds nothing must be on a
   network the node serves, the node must take new identities or the account must already hold a place (2.3), and the key, the account, the share and the identity limit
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
- **A name reserved after it was published.** The node goes on serving the entry until it expires, 90 days after its
  `published_at`, and takes no renewal of it. That time was at most the clock skew ahead of the node's clock when the
  entry was taken; if the node's clock was wrong then, the end moves by the same error. The node does not hide the entry:
  a client reads "no entry served" as "the withdrawal is settled", so a hidden entry could come back when the list
  changes. The account can withdraw the name at any time. The withdrawal takes the row of the entry and stays until 90
  days after its own `published_at`, so the old entry cannot be replayed if the name leaves the list, except an entry dated ahead by a wrong clock, which can outlive the withdrawal (threat model section 2.12, "Pre-dated replay of a handle entry"); it cannot be
  renewed, so the records under a reserved name only become fewer. A client drops entries under the names of its own list.
- **One write function.** Every change of the table is a `HandleChange` given to one function, which takes a
  `VerifiedHandleEntry` for a put; the one guard of the write path decides the same rules again inside the write
  transaction, so a count that another writer moved cannot be overrun. `apply` and `HandleChange` are `pub(super)` in
  the handle store, and a put takes a `VerifiedHandleEntry`, so no bytes reach the table that did not pass both
  signatures. A delete or a key change outside a removal or purge helper is refused by the delete guard triggers. No other
  statement writes the table; that is held by review, since SQL text is no Rust item.
- **Clock skew** is a node setting with a range of 60 to 3 600 seconds (59 and 3 601 are refused), default 300. The
  boundary window `W` of the rendezvous epochs is not a setting yet; the top of the range equals the recommended `W` of one
  hour, so the rule `W` at least the skew holds for every accepted value.

### 2.3 Identities

An account that holds a handle record counts against `max_identities` and the quota of the node like an account that
published an `IdentityDoc`: a node at its limit answers `IdentityLimitReached` to a record of a new account; a node that
takes no new identities answers `Refused(NotAdmitted)` to a new key of an account that holds no place; both before any
signature. An account that holds a place, by its first `IdentityDoc` or by a handle record, is not new: it can publish
under a new key on a node that takes no new identities, within the same limits. In a private network the owner of the
node brings every account in, which gives it its place ([ADR 0038 section
2.2](0038-client-access-to-the-networks-of-a-node.md)). An account whose document came another way than from
a client holds no place, so a closed node treats it as new. Whoever knows the account id can learn that the account holds a place on this node; for such an account the
answers on room (the key, the account bound, the share) are those of an open node.

The place is taken when the first record is stored and is freed when the last record is deleted, if the account has no
`IdentityDoc`; expired records are deleted by later writes, so an account without an `IdentityDoc` whose records all
expired can lose its place at any time, and a closed node then treats it as new. A record that such an account stores
before that keeps the place. The first `IdentityDoc` of an account that holds records takes no second place. Removing an account deletes its handle records in the same transaction.

### 2.4 The wire

Three bodies of `/pigeon/directory/0`, each with its own request cap in `caps.rs`, checked before decoding:
`PublishHandleRequest` (index kind, key, record), `LookupHandleRequest` (full-handle key) and
`SearchHandlesRequest` (name key, optional account id to continue after). None names a network: it is the one of the
connection ([ADR 0038 section 2.1](0038-client-access-to-the-networks-of-a-node.md)), and an entry signed for another is refused. Both reads answer
`FetchHandlesResponse`: at most 8 whole records in order of account id, when another record may follow the account
id to continue after, and `key_capacity`, the most accounts this node holds under the key that was read (1 to 32; its own
setting, which can be below the protocol maximum; a decoder refuses any other value). Eight records of the cap fit one response, which a compile-time check keeps true. A publish is
answered by `PublishHandleResponse`, one typed result of a closed list: `Stored` and `AlreadyHeld` with the version held,
`Stale` with the version held, `KeyFull`, `AccountCapReached`, `ShareFull`, `IdentityLimitReached`, or `Refused` with the
step of the refusal order that failed (encoding, name, network, time, keys, account, index key, signature, or not
admitted). A result carries a version only when it is one of the first three and a step only when it is a refusal; a
decoder refuses any other shape.

## 3. The client

- **Verdicts are pure** (`pigeon_core::handle_publication`): the three choices of a person (not published, full handle
  only, findable by name), the steps that lead from what the record holds to the wanted choice (withdrawals before entries),
  and the rename limit of one per 24 hours measured from the `published_at` of the entry that introduced the current name.
  Leaving state 3 withdraws the name-key entry only; a rename withdraws the old name under every key it still holds and then
  publishes the new one; a repeated choice costs no version.
- **The runner** (`Profile::publish_username`) reads the clock and the store, runs the verdicts, signs each step as the next
  version of the network, **keeps it before anything is sent**, and sends each key of the step its own signed record; the
  records of one step have the same version and time. It writes each answer into the store. A step whose
  request failed is kept as signed, and the next call sends the same bytes before anything else: a version is never
  signed twice for one key. The node is reached through `UsernameNode`. The result is typed: the node's answer for each
  key, or `NodeRefused` with the username of the refused step, or, before anything is signed, `RenameTooSoon` or a
  reserved name.
- **The choice and what a node may hold.** The own record keeps both: the choice of the person, and the keys under which
  a node may still hold an entry. A withdrawal changes the choice when it is signed, and no answer of a node changes it
  back; the key leaves the second set only when the withdrawal is settled. A withdrawal is signed and kept before the node
  is dialled, and it replaces a kept entry, so an entry that waited is never sent after the person took the name back. It
  is settled under a key when the node answers `Stored` or `AlreadyHeld`, or when the node, after any other answer, serves
  no entry of the account under that key. While an entry is still served, `Stale` over an entry of
  the same or a higher version ends the step (another device signed that record, and only the person withdraws again);
  `Stale` over an entry of a lower version (the withdrawal is dated before it, by a clock that was behind) and every other
  refusal leave the withdrawal kept as signed for the next call. One new withdrawal is signed as the next version, at most
  one a call, when the kept one can no longer pass: the node refused its time, and that time is outside the skew or the 90
  days by the clock of the device; or it is dated before the served entry, and the new one is not. An entry of this device
  that is answered `Stale` over a served entry of a lower version is dated before it too: the key stays wanted and the next
  call renews. Over a served entry of the same or a higher version it ends its step. The key stays among the ones a node
  may hold, so the name still counts as found and can be withdrawn, and it leaves the choice, so no renewal takes it; when
  it is the full-handle key, nothing is left in the choice. `username_status` tells what a node may hold: a
  name is not published only when its withdrawal is settled. An entry that the node holds under the name key alone (it
  had no room for the full handle) is findable by name, has no full username, can be withdrawn, and is not renewed.
  **Residual:** a device does not take over the version of a record that another device of the account signed. When that
  version is higher than its own, each withdrawal the person asks for is one version higher than the last and is refused
  until it passes the held one, so the name stays public meanwhile. The effect is privacy of an unpublish, never a new
  publication: the call ends as `NodeRefused` and the status goes on saying that the name is found. It takes at most as many
  requests as the held version is ahead, plus one; a withdrawal on the device that published last works at once; and with no
  further renewal the entry ends 90 days after its `published_at`. Closed in milestone M2.10 (a `Stale` answer makes the
  device read and verify the held record and adopt its version), before Gate M2.
- **Renewal** (`Profile::renew_username_if_due`, `Handle::renew_username_if_due`): an entry is valid for 90 days from its
  signed `published_at`, so a device republishes it before then. The verdict is pure (`plan_renewal`): once the oldest
  entry a node holds for the account is at least `renew_after_days` old, the step is an entry for the same name, one signed
  record for each key that is in the choice and that a node may hold, never a key the person withdrew, and none when the
  full-handle key is not among them, as the next version, and nothing otherwise. `renew_after_days` is a value of `UsernameConfig`
  (`with_renew_after_days`, default 60, allowed 30 to 80, refused outside), so a renewal lands well before the 90 days
  and the skew. The age is read from `entries_from` of the own record: the oldest signed `published_at` among the entries a
  node holds, never later than the true oldest (a key added to the same name keeps the older time, a withdrawal that
  leaves a key keeps it too, so a renewal comes early and never late; a stored value later than the clock plus the skew
  counts as 0 and renews at once). The runner signs, keeps and sends the step by the path of any other step: the step an
  earlier call left kept goes first, the kept bytes are resent on a retry, and the floor and the skew bound above apply, so
  a clock behind the floor renews with the floor time. A key the node refused at a check of the refusal order (`Refused`)
  leaves the state as it was (the node kept the older entry) and sets `entries_from` to 0, so the next call renews again,
  and so does a key answered `Stale` when the node serves an entry of a lower version (a clock that was behind).
  A key answered `KeyFull`, `AccountCapReached`, `ShareFull` or `IdentityLimitReached` (the account holds nothing under
  the key) leaves the record like any refused entry, and so does one answered `Stale` (the node holds a record of the
  account that this device did not sign) when the node serves no entry there; when it serves one of the same or a higher
  version, the key stays among the ones a node may hold and leaves the choice. No later call renews any of them: a renewal never signs a higher version over a record
  it has not read, and the user sees `NodeRefused` and publishes again by hand if wanted. A kept renewal counts from its
  own time before a node holds it; it is sent before anything else. A renewal leaves the time that introduced the name
  alone, so it does not restart the rename limit. The call signs nothing and dials no node when no step is kept and no
  renewal is due, and `username_status` gives `renewal_due_at`. The desktop client calls `renew_username_if_due`
  when an account opens and every 24 hours while it stays open. A kept renewal whose time is over is refused: the kept
  step goes, the name counts as due at once, and the next call signs a new renewal. The refused call does not sign
  again; only the one of a withdrawal does. Such a step waited 90 days, so the name had lapsed already: the cost is at
  most one more day, or the next open.
  A name whose device does not open the client
  lapses 90 days after its last signed `published_at` (plus the skew); the next open publishes it again.
  **Residual:** a device renews only the name its own record
  holds, so the name of a device that stops renewing (lost, wiped, removed or unused) drops at the oldest held entry's
  `published_at` plus 90 days plus the skew, at most about 90 days after the last renewal a node held; other devices of
  the account show no username and renew nothing. The effect is availability only: no other account can sign under this
  account's keys, the full handle stays bound to the `AccountId` suffix, and contacts pinned by `AccountId` keep
  messaging. Publishing again on any device restores the name. Closed in milestone M2.10 (every device of the
  account renews the name from own-handle state that the devices share, and a `Stale` answer makes the device read and
  verify the held record and adopt its version and state), before Gate M2.
- **A rename that stops half way.** The new entry is sent only after every withdrawal of the old name is settled; until
  then the withdrawal is kept and sent again as signed. Before the first
  withdrawal the runner reads the new name key and stops with `KeyFull` when it already holds as many accounts besides this
  one as the node says it holds at most (`key_capacity` of the page, at most 32), so a node with a lowered cap does not take the
  old name away for nothing. A refusal the client cannot read beforehand (the share of the network, the account bound, a second
  publisher that fills the key first) still ends the rename as described next; the rename clock has then started if the
  full-handle entry is held, so the user keeps the new name in state 2 and asks for state 3 when the name key has room.
  A new entry that a key refuses ends the rename as `RenameIncomplete`, which names the keys under which a node may hold
  the entry and the answer for each refused key. With no such key the account has no published name and the user can
  choose any name at once; with one, the 24 hours have started. The sdk never publishes the earlier name again by itself.
  The kept entry of a rename ends it the same way when a later call resumes it and a key refuses it. An entry that
  introduces a name and is refused under every key leaves no time, so the next entry of a name starts the 24 hours; an
  entry whose answer was lost starts them.
- **A removed device.** A device that was removed from the account stops at once from the moment it has stored the device
  list that removes it, also in the middle of a step: at most the one record already on its way still arrives. Until then
  it does not know of the removal and goes on: it still signs, publishes, renews and withdraws. That lasts until the list
  reaches it: with a node that answers, at the latest at the next check (15 to 45 minutes after the last one by default,
  ADR 0027 section 10), and longer while it reaches no node, or a node answers late or withholds the list (ADR 0027,
  residual R2). A step stopped half way stays as the nodes hold it. Until the devices of an account share the state of
  the username (milestone M2.10), a device that never published this name cannot withdraw it directly: it first publishes
  the same name, is refused as `Stale`, and then withdraws until its version passes the held one. Otherwise the entry
  ends 90 days after its `published_at` plus the clock skew.
- **The own record** (`pigeon_store::own_handles`, `own.handle.v1.<network id in hex>`; the layout of the stored bytes is
  in section 3.1) holds the last name, the
  choice of the person and the keys a node may hold (one byte, eight values),
  the `published_at` that introduced it, the highest version signed in the network with the `published_at` of the last record a node held,
  the oldest `published_at` among the entries a node holds (`entries_from`), and the pending step (one signed record for each key it has not
  reached, with its role: plain, renewal, first name or rename). A record is signed with the latest of the clock, that
  `published_at` and the one of a kept step that it replaces, so a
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

### 3.1 The stored bytes of the own record

The encrypted database of the profile holds one record for each network, written and read by
[`crates/store/src/own_handles.rs`](../../crates/store/src/own_handles.rs). Its key is `own.handle.v1.` followed by the
network id (1 to 255 bytes) in lower-case hex. The value is **format 3**: the fields below in this order, with nothing
between them and nothing after them. Every number is an unsigned integer, big endian. A flag is one byte: 0 says that the
field is absent and that nothing follows for it, 1 says that its value follows.

| # | Field | Bytes |
| --- | --- | --- |
| 1 | format | 1 byte, `0x03` |
| 2 | current name | flag; if 1: the row (1 byte, table below), the length of the name (1 byte, 3 to 24), the canonical name |
| 3 | `name_published_at`, the `published_at` of the entry that introduced the name | flag; if 1: 8 bytes |
| 4 | `last_version`, the highest version this device signed in the network | 8 bytes |
| 5 | `last_published_at`, the `published_at` of the last record a node held, 0 before the first | 8 bytes |
| 6 | `entries_from`, the oldest `published_at` among the entries a node holds | flag; if 1: 8 bytes |
| 7 | pending step | flag; if 1: the role (1 byte), the count of the records (1 byte, 1 or 2), then for each record its length (2 bytes) and the signed record |

The row is the choice of the person with the keys a node may hold:

| Row | Choice | Keys a node may hold |
| --- | --- | --- |
| 0 | not published | none |
| 1 | full handle only | full handle |
| 2 | findable by name | full handle and name |
| 3 | findable by name | name |
| 4 | not published | full handle |
| 5 | not published | name |
| 6 | not published | full handle and name |
| 7 | full handle only | full handle and name |

The role of the pending step is 0 (plain), 1 (renewal), 2 (first name) or 3 (rename). A signed record is one canonical
`HandleEntry` of section 1, at most 7 646 bytes, for one key that the step has not reached yet; with two, the one for the
full-handle key comes first. The kind, the keys and the `published_at` of the step are those inside its records and are
not stored a second time.

**Refused.** A read gives one error (`OwnRecordsMalformed`), and nothing is written over the value, for each of these:

- another format byte (an older format too), a value that ends early, or a byte after the last field;
- a flag that is not 0 or 1, a row above 7, or a role above 3;
- a name that is not canonical by the rules of section 1;
- a count that is not 1 or 2, or a signed record that is not one canonical `HandleEntry`;
- two signed records that are not the full-handle one and then the name one, or that differ in another signed field;
- a withdrawal with another role than plain;
- an entry for a key that is not both held and in the choice, a withdrawal for a key that is not held or that is in the
  choice, and any step without a current name.

The store checks no signature, and it does not compare the name, the network, the account or the version inside a signed
record with the own record: this device signed the kept record and wrote both together, and a node checks the record
whole before it stores it (section 2.1).

**Replaced.** A write names the value it read (or says that there was none) and changes nothing when another one is
stored (`OwnRecordsChanged`). It is refused (`OwnRecordsNotNewer`) when `last_version` is lower. At the same version the
pending step may only go away or keep fewer of its records, each with the same bytes and with the same role; only
together with that may the name, its row, `name_published_at` and `entries_from` change and `last_published_at` rise.
`last_published_at` never falls at the same version.

## 4. Not built

- The seal check of step 8 (an account with a seal holds no handle entries) comes with the account seal.
- Replication and bridges: a client is the only writer of a handle store.
- Per-network quotas: until they exist, the share of a network is taken of `--max-total-bytes`.
- A command of the command line.

## Consequences

- **A node operator** carries one more store in `directory.db` and its settings (the slots per key, the records per account,
  the share, the clock skew and the reserved names; the node guide lists flags, defaults and ranges). Handle records take a
  share of `--max-total-bytes` and a place of `--max-identities`. A stored record costs one XEdDSA and one ML-DSA-87 check,
  the most expensive work a node does; every refusal at step 1 or 2 of 2.1 costs none, and a refusal at step 3 costs at most the two
  checks, XEdDSA first. A full key or share is never made room for by
  eviction: a record frees its slot only by expiring, or when the node's owner removes the account (2.3) (the store has the
  call; no command of the node uses it yet), and a withdrawal holds its slot like an entry until then. Expired rows
  count against the share until they are purged.
- **A client** must keep what it signs before it sends it and send the same bytes again, because both signatures are randomized and
  a version is never signed twice for one key. It alone enforces the rename limit, since no node sees the old and the new name together, and a
  rename can stop half way (`RenameIncomplete`). It reads a held time only within its own clock plus the skew. It checks every
  served record itself and drops one that fails.
- **The threat model** states these claims in [the threat model](../security/threat-model.md): the squat and
  impersonation row (slots, share, identity limit), "Forgery or withdrawal of handle entries" (the dual signature and the floor of
  `published_at`) and "Pre-dated replay of a handle entry". The last is an open residual of severity low: it needs a spoofed
  device clock and a node that keeps the record, and the threat model names the work that closes it. The display risk (a bare name shown when the real owner
  did not publish) is bounded by the account number beside the name, the label "Not verified" and the marks for a name
  that several accounts share ([rule 13 of the desktop client](../security/desktop-client.md)). It is not closed: a
  similar name gets no mark, and a person can fail to read one.
- **Cost of the design.** Two signature checks per stored record; a name key that is cheap to fill, so a search is a convenience and
  a full-handle lookup, a link or a card is the reliable path; no list of all names, because the node answers only a lookup by
  full-handle key and a search by name key.

## Alternatives rejected

- **A first-come claim per name, or a global registry.** Rejected in the design (3.6.2): it needs a trust anchor or a
  ledger that the requirements exclude, and partitions would accept different claims.
- **One index kind.** A name key alone would make the exact lookup a search among up to 32 accounts; a full-handle key alone
  would give no search by bare name. Two kinds keep the reliable path small (the smaller cap of the full-handle key) and
  the search possible.
- **Eviction when a key is full.** An attacker that grinds enough matching keys could push the real owner out of a
  full-handle key; refusal makes the attacker fill the slots first (design 3.6.4). The per-account bound and the share
  refuse in the same way.
- **A range of slots per key that starts at 1.** It would hide the case of several accounts under one key, or let the first account of a name
  hide every other from a search (2.2).
- **One signed record for both keys.** Anyone who read a record could send the same bytes under the other key: a withdrawal
  of the name key would withdraw the full handle, and an entry of the full handle would list its owner in a search by name.
  A rule of the node alone does not stop it, because a reader could not tell such a copy from the real record.

## Sources

- The design of the username, sections 3.6.1 to 3.6.5 (not published; the
  [design index](../architecture/v1-design.md#36-username-handle) lists the headings).
- ADR 0012 section 10.6 (dual signature), ADR 0001 section 2.9 (the registry rows), ADR 0014 (directory protocol), ADR 0021 (the record
  cap), ADR 0028 section 2.9 (the owner thread and the username commands).
- Tests that pin the values, by crate:
  - `pigeon-proto`: `the_cap_and_the_signed_bytes_are_the_numbers_of_the_spec` (`handle_entry/tests.rs`: the record cap and the
    lifetime) and `a_page_with_a_key_capacity_outside_1_to_32_is_refused_on_both_sides` (`directory/wire_tests/handles.rs`).
  - `pigeon-crypto`: the tests of `handle/name/tests.rs` (the name rules, the reserved list).
  - `pigeon-node`, `records/handle_entry/limits/tests.rs`: `the_ranges_are_the_numbers_of_the_design`,
    `the_defaults_make_a_valid_configuration_with_the_design_numbers`,
    `a_clock_skew_of_60_and_3600_is_accepted_and_59_and_3601_are_refused`,
    `a_per_account_bound_of_184_and_1024_is_accepted_and_183_and_1025_are_refused`,
    `the_default_reserved_list_holds_the_seven_names_of_the_design`,
    `a_share_of_1_and_50_percent_is_accepted_and_0_and_51_are_refused`; the signature counts of 2.1 in
    `records/handle_entry/work_tests.rs`, the share in `share_tests.rs`, the expiry in `store_tests.rs`
    (`a_record_older_than_ninety_days_is_not_served_and_frees_its_slot`).
  - `pigeon-core`, `handle_publication/tests.rs`: `a_rename_at_exactly_24_hours_is_allowed`,
    `a_rename_one_second_short_of_24_hours_is_refused_with_the_time_it_opens`,
    `the_rename_interval_is_24_hours_in_seconds`.
  - `pigeon-sdk`, `profile/username/tests.rs`: the rename and the reserved-name cases of 3, and `far_future.rs` (the bound of
    `published_at`).
- The threat model, [section 2.12 and the squat row](../security/threat-model.md).
