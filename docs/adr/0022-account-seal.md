<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0022 — Account seal: a permanent, absorbing retirement of an account, with no successor

- Status: **Proposed** (2026-10-24, card PS-526). Reviewer: technical-director. **Whether it ships in v1 is the user's
  decision** (section 6 gives a recommendation, not a decision). Nothing here is implemented.
- Date: 2026-10-24
- Author: SL-PS526 (security-lead) · Reviewer: technical-director (card PS-526)
- Spec: `docs/architecture/v1-design.md` §1 (row "Seed exposure: a guidance screen, not a migration"), §3.1 (identity
  records, "a revocation always wins"), §3.2 (devices, the password-or-presence gate of linking and revoking), §3.5
  (recovery), §3.6.4 and §3.6.5 (`HandleEntry`, the withdrawal tombstone), §4.4 (swarms), §4.5 (directory, mailboxes,
  intro queue), §4.6 (administration and governance), §4.7 (propagation, bridge nodes, revocations with priority), §4.8
  (what each actor learns), §7.3 (attacks that must fail)
- Inputs: ADR 0011 §2.1 (one domain per record, canonical rebuild), §2.6 (identity records, version rule, the join per
  key, contacts learning tombstones, decrypt-then-bind and CB1); ADR 0012 AG1 to AG9, §2.2 rows V5 and V14, §2.8 (dual
  signatures), PQ-17 (the successor statement, PS-276); ADR 0014 §2.2 to §2.10 (the `/pigeon/directory/0` protocol,
  writers, order of checks, floors, storage), O6 and O7; ADR 0019 §2.10 and F4 (history access); ADR 0021 §2.7 and
  §2.13 (intro queue, separate connections); ADR 0006 §2.4 (the MLS binding certificate); the threat model
  `docs/security/threat-model.md` §2.6 (a thief who holds the seed); the guidance screen of PS-230
  (`design/client/flows/seed-exposure/NOTES.md`); the criteria of PS-525 (node reclaim and administrator replacement),
  PS-464 (contacts keep the newest `DeviceList` and a revoked-key set), PS-042 (governance log), PS-040 (node claim),
  PS-032 (swarms) and PS-036 (bridges).
- Custom construction: **yes**. It is a new identity-signed record with a new verifier rule at every node and client,
  and a new governance-log entry kind. It needs the independent review that the other identity constructions had before
  it moves to Accepted.

## 1. Context

The user decided on 2026-10-24 that v1 does not move an account when its recovery seed may be exposed (spec §1, row
"Seed exposure"; card PS-230). The reason is sound: every step of a move is signed with the old account's identity key,
and the thief derives the same key from the seed. The thief can sign a competing move to an account of its own, and a
contact has no way to tell the two apart. The guidance screen SE-01 therefore tells the user to start a new account,
verify each contact in person, and reclaim owned nodes and network administration (PS-525).

What the guidance screen cannot do is stop the old account. Whoever holds the seed keeps using it: they can sign a
`DeviceList` that lists their own device, publish bundles, start sessions with every contact and keep administrative
roles (threat model §2.6). Revoking devices does not help, because the next list is signed with the same seed.

The user asked for a design of an **account seal**: a record signed with the account key that retires the account
permanently and names no successor, with an absorbing rule in the spirit of "a revocation always wins" (spec §3.1).
Every client and node that has seen the seal refuses every later record of that `AccountId`, whatever its version, so
the holder of the seed cannot revive the account. The closest existing precedent is the `HandleEntry` withdrawal
tombstone (spec §3.6.4), which is not absorbing: a higher `version` can follow it.

This ADR answers six questions (the card's criteria): the record and its rule, and why it differs from the rejected
move (2.1 to 2.3); who may issue it, how it propagates and what nodes check (2.4 to 2.7); the abuse analysis (3); the
effect on owned nodes and network administration (2.8); what happens to the old account on the device after the user
starts a new one at CA-03 (2.9); and the cost, as proposed cards, with a recommendation on v1 (6).

**Result in one paragraph.** The seal is sound as far as it reaches. Because it can only end an account and carries no
other content, it does not matter who signs it: the owner and the thief can both seal, and neither can produce
anything that beats a seal. That is exactly the property the rejected move lacked. Its limit is reach: a client or a
node that has never received the seal keeps trusting the account, and nothing can change that for a verifier that is
never told. The seal is also irreversible, and a vandal who holds the seed can use it to end an account that is
already compromised. No blocking flaw was found. The cost is about 58 points over nineteen new cards and criteria on
six existing ones, plus an independent review of about 3 points, plus a general governance fork-choice rule of about 2
points that PS-042 needs with or without the seal; several cards touch code that is already Done (section 6).

## 2. Decision (proposed)

### 2.1 The record: `AccountSeal`

**Signed bytes.**

```text
domain || account_id (32)
domain = "pigeon.account-seal.v1"   (22 bytes, ASCII, no NUL, no length prefix)
```

**Signatures.** Dual, as for `IdentityDoc`, `DeviceList` and `Profile` (ADR 0012 §2.8): an `XEdDSA` signature by the
identity key over `domain || account_id`, and an ML-DSA-65 signature by the account's post-quantum identity key over the
same bytes with the domain as the FIPS 204 context. Verifiers require both and refuse a non-canonical `XEdDSA` scalar
(`s >= L`, ADR 0011 §2.6).

**Wire form** (`pigeon.identity.v1` records travel as protobuf; the signatures never cover the protobuf bytes):

```proto
message AccountSeal {
  bytes account_id = 1;            // exactly 32
  bytes classical_signature = 2;   // exactly 64, XEdDSA
  bytes pq_signature = 3;          // exactly 3309, ML-DSA-65
}
```

Every field has an exact length, so an encoded seal has exactly one size: 3 412 bytes (34 + 66 + 3 312). A receiver
refuses any other size before decoding, decodes, refuses unless the values re-encode to exactly the received bytes
(ADR 0011 §2.6 steps 1 to 3), rebuilds `domain || account_id` from the decoded value and verifies both signatures over
the rebuilt bytes, never over received bytes.

**Which keys verify.** The keys of a verified `IdentityDoc` of that account (the one the verifier holds or pins), or the
account's own `AccountKeys` on the owner's device. Never a key carried by the seal: the seal carries none. This is the
`DeviceList` rule of ADR 0011 §2.6 ("Which keys verify"); a PQ key other than the one pinned for the account is refused
(ADR 0012 §2.8).

**What the record deliberately does not carry, and why.**

| Not carried | Why |
|---|---|
| A successor, a pointer, a contact address, a hash of another account | The seal must not be a move. Anything that points somewhere can be signed by the thief to point elsewhere (2.3). |
| Free text, a reason code | A thief would use any free field as a channel ("my new account is …"). A reason code is set by whoever signs, so it would mislead, not inform. |
| A time (`sealed_at`) | No verifier may use a time chosen by the signer for a security decision (threat model; spec §3.6.5 bounds `published_at` only because entries expire). A time would invite judging earlier messages after the fact, which a thief could exploit by back-dating; and a displayed date the thief chose misleads. The seal acts from the moment each verifier receives it (2.2). |
| A `version` | A seal is not ordered against anything: it wins over every version of every record of the account. ADR 0011 §2.1 binds `account_id` and `version` to records that have an order; the seal binds `account_id` only, which is all its meaning needs. |
| A network id | Retirement is of the account, in every network (2.7). |
| The public keys | Verified under the keys the verifier already holds; carrying the 1 952-byte PQ key would only allow a node to store seals of accounts it does not hold, which is a storage-exhaustion path (2.5). |

**Registry.** `pigeon.account-seal.v1` is a new identity-key signing domain: a row in ADR 0011 §2.2 and in the ADR
0001 §2.3 [A4] table, a line in `IDENTITY_KEY_SIGNING_DOMAINS`, and a row under V5 in ADR 0012 §2.2. It is prefix-free
against every registered string (the nearest, `pigeon.account-id.v1`, differs at byte 16, `s` against `i`), and its
first byte is `p`, as the identity-key rule of spec §3.6.4 requires. The existing registry tests cover it once the
string is listed.

**Format ratchet (AG6) and floors (AG3) do not apply backwards to a seal.** A later `pigeon.account-seal.v2` may make a
verifier refuse *new* `v1` seals, but a seal a verifier already holds stays in force forever: refusing it would revive
the account. A retired seal domain stays registered (AG2).

**A floor for `v1` seals is raised only if `v1` becomes forgeable** (both `XEdDSA` and ML-DSA-65 broken for this use,
the AG3 trigger), never for format hygiene. The reason is that a raise strands seals: a verifier that has not received
a `v1` seal before the raise refuses it afterwards, so the account stays open at that verifier until someone signs a
`v2` seal, which needs the account key; an owner who already deleted the key (2.9) cannot, and only the seed holder
can. The seal bytes the owner kept do not help. The ADR that would raise the floor must weigh exactly this.

### 2.2 The absorbing rule

The state of an account at a verifier is either *open* (its records, under the version rule and the per-key join of ADR
0011 §2.6) or *sealed*. The join of the two is *sealed*: sealed ⊔ anything = sealed. This is a semilattice, as the
`DeviceList` merge is (ADR 0011 §2.6 point 3), so the result does not depend on the order in which records and seals
arrive, and it never moves back.

**Rule.** From the commit of the first valid seal of an `AccountId` that reaches a verifier, that verifier refuses every
record, bundle, prekey batch, intro reservation, governance or administration action, message and session of that
`AccountId`, **whatever its version and whatever its signatures**. A second valid seal of the same account (ML-DSA and
XEdDSA signatures are randomized, so two seals of one account differ in bytes) changes nothing and costs no signature
work (2.5 step 4).

**Not retroactive.** A verifier does not judge what it accepted before the commit: it has no trusted time to do so (the
seal carries none, on purpose). Messages already shown stay shown; the conversation is marked closed from that point.

**What "the account is sealed" does not mean.** It does not prove who sealed it. It proves that someone who holds the
account's identity key wanted the account ended. If the owner did it, that is their decision; if a thief did it, the
seed was stolen and the account was already compromised. In both cases the right conclusion for every other party is
the same: do not trust this account any more. This is why the signer does not matter (2.3).

### 2.3 Why this is not the rejected move

The move was rejected because its **content depends on who signs it**. "My account moves to X" signed by the owner and
"my account moves to Y" signed by the thief are both valid under the same key; contacts receive two conflicting
statements of equal authority and cannot choose. Whichever arrives first, or the one a contact happens to believe, wins.
And a retired account could be brought back by the thief with ordinary records signed by the same key.

The seal has **no content that depends on the signer**. Its only meaning is "this account is over". Both the owner and
the thief can sign it, and both signatures mean the same thing. There is nothing to conflict with: two seals are
equivalent, and a seal against any other record is decided by the absorbing rule, not by authority or order. The thief
cannot produce a record that beats a seal, and cannot use a seal to redirect anyone, because it points nowhere. The
only thing a thief can do with a seal is end the account, which is what the owner whose seed is exposed wants anyway
(3, "a thief who seals first").

**Correction of the spec §1 row (proposed text, for the card that amends the spec).** The current row says that "the
thief can send the same notice to contacts and revive a retired account". With a seal that wording is wrong for a
sealed account. Proposed replacement of its first two sentences:

> A move signed only with the old account cannot be stronger than the stolen seed: the thief can sign a competing move
> to an account of its own, and contacts cannot tell which is real. So v1 does not move an account. A **seal** (ADR
> 0022) is different: it names no successor and only ends the account, so whoever signs it, owner or thief, achieves
> the same thing, and no later record of a sealed account is accepted by a client or node that has seen the seal,
> whatever its version. It does not reach clients and nodes that never receive it.

If the user decides against the seal, the existing wording stays, and "revive a retired account" should still be
narrowed to "keep using the old account", because without a seal nothing is retired.

### 2.4 Who may issue it, and the confirmation

**Who.** Any holder of the account's identity key: every device of the account, a revoked device that kept its keys,
and anyone who enters the seed. The design cannot prevent a thief from sealing and does not try (3).

**Where the gate sits.** In the `pigeon-core` / `pigeon-sdk` operation that signs the seal, not only in the client UI,
like the gates of linking and revoking (spec §3.2): the operation takes the result of the password check or the
presence confirmation, with the same presence rule as linking (presence replaces the password only where the hardware
key itself enforces it, otherwise the password is asked). No front end (client, CLI, Node.js binding) can skip it.

**An explicit acknowledgement, in addition.** Revocation can be repaired (link the device again); a seal cannot. The
operation therefore also takes an acknowledgement value that the caller constructs only from an explicit,
non-secret confirmation that the action is permanent (in the UI a separate confirming step whose wording belongs to the
UX card; in the CLI and the SDK an explicit argument, never a default). The acknowledgement is not a secret and not an
authenticator; it is a guard against a mistaken or scripted call. The password or presence remains the authenticator.

**Operation shapes (for the SDK card).**

1. `seal_account(account, gate, acknowledgement)` on an unlocked profile that holds the account's keys. It works even
   when the device's own key is revoked in the account's `DeviceList` (a thief may have revoked the owner's devices; the
   identity key is still on the device), and even when the account is in the closing state of 2.9.
2. `seal_from_seed(seed, acknowledgement)` on a device with no profile: the user enters the 64-character seed; `pigeon-crypto`
   derives the keys, the client fetches the account's `IdentityDoc` from a node and checks that its keys are the
   derived ones, signs, publishes (2.7) and wipes everything. The seed never leaves `pigeon-crypto` (the `Seed` type has
   no general accessor, ADR 0001 §2.5); nothing is stored. The seed is the authority here, so no password exists or is
   asked. This serves the case "all my devices are lost, and my paper seed may have been copied".

**After the seal, on the sealing device.** The core keeps the account in the sealed state and allows exactly these
operations, nothing else. Anything outside the list is refused by the core, not only hidden by the UI, and a test per
refused operation kind shows it:

1. **Publish the stored seal bytes** (2.7 paths 1, 2 and 4): to directory nodes, owned nodes and peers. No new
   signature: the seal is signed once, and a second `seal_account` call returns the stored seal.
2. **Send a seal notice on an existing session** to a contact (2.7 path 3): a frame that carries only the seal, encrypted
   on the session, written with the mailbox write proof of the grant that contact gave the account (ADR 0021). The
   ratchet step and the write proof are the only key operations; no identity-key signature.
3. **Send a seal notice through the intro fallback** (ADR 0021 §2.7) to a contact with no usable session or grant: a new
   session whose first message carries the stored, already signed `IdentityDoc` and `DeviceList` bytes and the CB1
   binding signed with the device authentication key under `pigeon.session-binding.v1` (ADR 0011 §2.6). The core allows
   that one binding signature only for a session whose only frame is the seal notice, and drops the session after the
   send.
4. **Delete the key material** as described in 2.9.

Refused after the seal: every other identity-key or PQ-key signature (records, bundles, prekeys, handle entries,
governance and administration actions, MLS binding certificates), every other device-key signature, every message
other than a seal notice, every mailbox read and every receive. A device that sealed with `seal_from_seed` holds no
sessions and no grants, so it can do only item 1; contacts then learn the seal by paths 1, 4 and 5 of 2.7.

### 2.5 Node-side checks

The seal travels on `/pigeon/directory/0` as a fourth record kind, `RECORD_KIND_ACCOUNT_SEAL = 4`, in a
`PublishRecordRequest`. `RecordKind` is a closed list whose new values are additive (ADR 0014 §2.2); `ErrorCode` gets
`ERROR_CODE_SEALED = 11` (append-only, ADR 0014 §2.2, amendment PS-353), and `FetchRecordResponse` gets a field
`bytes seal = 2` (below). These are additive inside `/pigeon/directory/0` under ADR 0012 AG2 and V10; a reader that
predates them refuses the unknown field (canonical-form rule), which is a refusal, not an acceptance.

**Order of checks for a published seal** (the ADR 0014 §2.5 order: cheap before expensive, the same on every node):

1. **Size.** Exactly 3 412 encoded bytes for the `record` field; anything else is `INVALID` before decoding.
2. **Decode and canonical re-encode**; exact field lengths.
3. **Account known.** The node holds an `IdentityDoc` for `account_id`; otherwise `UNKNOWN_ACCOUNT`. A node never
   stores a seal of an account it does not hold. Without this rule anyone could mint accounts and seals for free and
   fill a node's disk (each costs one key generation), and the seal would have no keys to be verified under. **One
   exception: the node's owner account.** The claim pins the owner's `IdentityDoc` keys (both, classical and
   post-quantum) in the ownership store (2.8, PS-040), so a seal whose `account_id` is the owner's is verified under
   the pinned keys (steps 4 and 5 against the ownership store) and kept in the ownership store even when the
   directory store does not hold the account. That is at most one seal per node, so it opens no storage path.
4. **Already sealed.** If the node holds a seal for the account: identical bytes are answered as applied, different
   bytes are answered as applied too, **with no signature work**. A sealed account can be sealed only once; replays and
   other seals of it cost a lookup.
5. **Signatures**, under the stored `IdentityDoc`'s keys: `XEdDSA` first (with the `s < L` check), ML-DSA-65 only if
   that passed (ADR 0014 §2.5 step 5). A failure is `INVALID` and stores nothing. A forged seal therefore costs one
   `XEdDSA` verification, the same as a forged `DeviceList`. Residual (low, the same as the stale-list residual of ADR
   0014 §2.4 "Cost"): a peer that holds a genuine seal (it is public) of an account this node has not sealed yet can
   corrupt its ML-DSA signature and make the node spend one `XEdDSA` and one ML-DSA-65 verification per request until
   a valid copy arrives; it is bounded by the per-connection bucket of ADR 0014 §2.1 and needs no new knob.
6. **Store, in one `IMMEDIATE` transaction on the directory database** (`directory.db`) that re-reads the sealed state
   and the stored `IdentityDoc`'s keys (the race A guard of ADR 0014 §2.5), and in the same transaction applies the
   directory purge below and records a pending intro purge for the account.
7. **Answer.** A `PublishRecordResponse` with `version = 0` (the empty encoding), for a new seal and for an already
   sealed account alike. A seal has no version; the client reads the response to a seal as "applied" and never reads
   its `version`, and a test pins both the encoding and that the client ignores the field for kind 4.

**Every other write for a sealed account is refused first.** For `IdentityDoc`, `DeviceList`, `Profile`, device bundle
and prekey batch of the account, the node checks the sealed state right after step 2 of ADR 0014 §2.5 (decode and
canonical form), before admission, floors and signatures, and answers `SEALED` on `/pigeon/directory/0`. A sealed
account therefore costs the node less than an open one: no signature is ever verified for it again.

**Intro requests are refused with `DENIED`, not `SEALED`.** `ReserveIntro` and `PutIntro` whose **target** is a device of
the account (the `account_id` and `device_id` the request names) are checked at the same point, after decode and
canonical form and before the limiter, the ticket lookup and any other work. They travel on the mailbox protocol
(`crates/proto/proto/mailbox_v1.proto`, ADR 0021 §2.12), whose `ErrorCode` has no `SEALED` value, and ADR 0021 §2.7
("Permission", item 1) requires one answer shape for every reason a ticket is not issued (the limiter, not a
custodian, unknown device or account, revoked key), so that the custodian reveals no more than the one-time prekey
answer. A sealed target is one more reason in that list: the answer is `ERROR_CODE_DENIED`, the same shape as the
others, for `ReserveIntro` and for `PutIntro` alike. No mailbox error code is added; card S3c extends the comment of
`ERROR_CODE_DENIED` in `mailbox_v1.proto` to name the sealed target. The stranger learns that the account is closed
from the directory (`FetchRecord` serves the seal), never from the intro queue. The sealed check is also in the guard
of every `IMMEDIATE` write transaction of the directory database for the account (a write decided outside the lock
must not commit after a concurrent seal: the race pattern of ADR 0014 §2.5 path 1 item 2 and path 2 item 1), with a
test for each store.

**The intro store is a separate file** (`crates/node/src/intro/store.rs` opens its own path; the directory stores live
in `directory.db`), so no transaction spans the seal and the intro queues. The intro paths therefore key their refusal
on the sealed state read from the directory store: `ReserveIntro` checks it before issuing a ticket, and `PutIntro`
checks it again inside its own write transaction, after the ticket check and before the insert. The intro purge (below)
runs after the sealing commit, is idempotent, and is re-run at start-up for every pending intro purge row. A `PutIntro`
that read the open state just before the seal committed could still insert one blob after the purge. To close that
race without waiting for the next run, `PutIntro` **re-reads the sealed state after its own commit**; if the account is
now sealed, it deletes the blob it just inserted (idempotent with the purge) and answers `DENIED`. Every interleaving is
then covered: if the purge runs after the `PutIntro` commit, the purge deletes the blob; if the seal committed before
the re-read, the re-read deletes it. Only a crash between the `PutIntro` commit and its re-read can leave a blob behind;
the purge that any later refused intro request of the account triggers removes it, and in any case it expires with
every unread intro blob after 30 days (ADR 0021 §2.7, "Expiry"). Such a blob is bounded by the tickets issued before
the seal, and the sealed device never reads it.

**A first `IdentityDoc` of a sealed account.** A node that holds the seal refuses it as above. A node that has never
held the account cannot know; that is the residual of 4 (R5), bounded by replication (2.7).

**The purge.** In the sealing transaction (directory database) the node deletes the account's `DeviceList`, its join
and the floor rows of its device keys, its `Profile`, every device bundle and one-time prekey pool, and writes a
pending intro purge row. After that transaction commits, the node deletes every intro queue of the account's devices
(ADR 0021 §2.7) from the intro store and then deletes the pending row; a crash in between leaves the row, and the
start-up run finishes the purge. It keeps exactly two things: the latest `IdentityDoc` bytes, frozen (never updated
again), and the seal bytes. The `IdentityDoc` is kept so that the seal can be verified by any peer this node replicates it to (2.7); a
seal reaches a node only with its account's `IdentityDoc` or when the node already holds it (2.7 path 4). This is deletion by the account's own signed decision,
not deletion to make room, so the rule of spec §4.5 ("nothing is ever deleted silently") is not touched. The floors
are no longer needed: every write of the account is refused before any floor is read.

**Storage per `AccountId`.** After the purge an account costs one `IdentityDoc` (at most about 23 KB, ADR 0014 §2.8;
5 414 bytes with one network id, ADR 0011 §2.6 "Size") and one seal (3 412 bytes): less than the open account
(below 1 MiB at the caps). A sealed account still counts against `max_identities` and the per-network quota, because it
is still stored. No new configuration value is needed.

**How long the seal is kept.** As long as the node keeps anything of the account, and **past an owner's removal of the
account**: removing a sealed account keeps the `IdentityDoc` and the seal as a tombstone, unless the node owner
explicitly purges tombstones, which the administration UI must state reopens that node to a re-introduction of the
account by a seed holder (R7). This is the same reasoning as "a floor lives as long as the account on the node" (ADR
0014 §2.9): a dropped seal is a revival hole.

**Fetch answers.** `FetchRecord` of any kind for a sealed account answers a `FetchRecordResponse` whose `seal` field
holds the seal bytes; for `RECORD_KIND_IDENTITY_DOC` its `record` field also holds the frozen `IdentityDoc`, so that a
client that never held the account can verify the seal; for the other kinds `record` is empty. `FetchBundle` for a
sealed account answers `SEALED` (the bundle response cap of 4 352 bytes does not hold a seal); the client then fetches
the `IdentityDoc` to get the proof. The response cap of 65 536 bytes holds an `IdentityDoc` and a seal together; card
S2 pins it with a compile-time assertion that the largest `IdentityDoc` (ADR 0014 §2.8), the seal and the response's
protobuf framing add up to at most 65 536 bytes.

**A `SEALED` answer is never a proof.** A client never treats an account as sealed because of an error code or an empty
answer: a lying node could otherwise end any account for that client. The client acts only on seal bytes that verify
under the account's keys (2.6). A `SEALED` code without a verifiable seal is handled as a node that refused to serve:
the client asks another node.

**Handle entries.** A `HandleEntry` is verified with the key it carries and lives at index keys that usually sit on
other nodes than the account's records (spec §3.6.4), so handle-index nodes are not made seal-aware in general. A node
that does hold both a seal and handle entries of the account (always the case in full-replication mode, spec §4.4)
drops those entries and refuses new ones for that account, by the `account_id` computed from the entry before any
signature. Elsewhere a handle of a sealed account can still be published by a seed holder; it resolves to an account
that every seal-aware client refuses (2.6).

**Mailboxes.** A node cannot apply the seal to mailboxes: by design a mailbox key and id name no device or account
(ADR 0021 §2.1, spec §4.5). The effect on mailboxes comes from contacts (2.6: they stop writing and rotate their write
keys) and from the owner's client (it stops reading).

**Why a node does not refuse mailbox writes by the sender in the envelope header.** In v1 the envelope header names
the sender's account and device in clear (spec §4.8, correction PS-477), so a node could in principle refuse a `Put`
whose header names a sealed account. It does not, for three reasons. The header is not authenticated to the node (the
write is authorized by the mailbox write proof, not by a sender signature), so a seed holder would simply name another
sender and the refusal would protect nothing. The header disappears with the adapted sealed sender of Phase 2 (spec
§8), so the rule would have no future. And the node that holds a mailbox usually holds no row of the sender's account
in k-copies mode, so it would not know the seal anyway. The defence is at the receiver, which refuses the message
(2.6), and in the write-key rotation of the block (2.6 step 4).

**Logs.** The node logs a seal event without the `AccountId` at info level or above (ADR 0014 §2.10 log rule).

### 2.6 Client-side rules

**State.** The contact record (PS-464: the newest `DeviceList` and the revoked-key set) gains a sealed state holding the
seal bytes (3 412 bytes), stored in SQLCipher. It never goes back to open. Deleting a sealed contact keeps the seal in a
tombstone record, so that re-adding the account from a handle, a link or a QR shows it as closed without a fetch. The
same state exists for the user's own accounts.

**Which seals a client keeps (storage bound).** A client keeps a seal only for an account it has local state for: a
contact, a contact tombstone (a deleted sealed contact, above), a pending message request, one of the user's own
accounts, or an account it is looking up right now (a handle, link or QR resolution, or a fetch it started). Any other
seal is dropped **before** its signatures are verified, by a lookup of its `account_id` in those sets. So the stored
seals are bounded by the contacts, tombstones, requests and own accounts the client already has (each seal adds 3 412
bytes plus the `account_id`), never by what a remote party sends; minting accounts and seals does not grow the store.
A pending request is the only set a stranger can grow, and each request already holds a first message of at least
16 KiB (spec §4.5), so its seal adds at most about a fifth to what the request costs, and the seal replaces the
request when the request is closed. Tombstones grow only by the user's own deletions of sealed contacts.

**How long the seal of a closed request is kept.** The seal that closed a message request stays in place of the request
entry (a closed-request tombstone, 3 412 bytes plus the `account_id`, instead of a first message of at least 16 KiB),
so that the same sealed account cannot open a new request on this client. It is kept exactly as long as the request
entry would have been kept, and deleted with it: when the user deletes the request from the list, or when the request
list's retention rule removes the entry. That rule is not a seal decision and no value for it exists in the spec yet;
the card that builds the request list fixes it (follow-up in section 6, S4c). So closed-request seals never outnumber
the request entries the client keeps, which the intro limiter and the intro budget already bound at their source (ADR
0021 §2.7). After a closed-request seal is deleted, a new request from the same sealed account is shown again as a
request and is closed again by the `DeviceList` fetch at accept or reply (R6).

**Accepting a seal.** From any path (a fetch answer, a seal notice in a session, a relay, the first-message records
path), for an account in the sets above, the client verifies the seal under the keys of the account's verified
`IdentityDoc` it holds; for an account it is looking up but does not hold yet, under the `IdentityDoc` delivered with
it, verified by the ADR 0011 §2.6 receiver rules. Then, **in one SQLCipher transaction**, the client:

1. stores the seal and marks the account sealed;
2. deletes every libsignal session under every device address of the account (`device_address(account, key)`, ADR 0011
   §2.6 decision S2) and every pending unbound first message of it;
3. drops the outgoing copies queued for the account's devices;
4. marks the account blocked, which rotates the user's mailbox write key away from it as a block does (spec §4.5, ADR
   0021): the seed holder holds the account-wide grants the sealed account received, and must lose them.

At start-up the client deletes any session of a sealed account it still finds (a crash between the seal and the
deletion leaves nothing usable), as for revoked keys (ADR 0011 §2.6 point 6.5).

**Refusals after the commit.** Every message claiming the sealed account is refused before it is shown: on an existing
session there is none left; a session-starting message is refused at decrypt-then-bind (spec §4.5) by a lookup of the
claimed `AccountId` in the sealed set, **before** the embedded records are verified, so the thief's first message with
fresh, validly signed records is refused for no signature work. Sending to the account is refused by the core.
Every record of the account from any path is refused before its signatures are checked.

**A batch of messages.** When the client fetches a batch from a mailbox and one of its messages is a seal notice, it
applies the seal before it hands out any other message of that account in the batch. A message of a sealed account
read later from the mailbox is refused even if it was stored before the seal: there is no trusted time to say otherwise.
This also refuses a last "my new account is …" message from the owner sent before sealing; that is intended, because
the thief can send the same message (2.3).

**Every answer counts.** A fetch that asks several nodes passes every answer on (ADR 0011 §2.6 point 6.1); one answer
with a valid seal seals the account, whatever the others say.

**Strangers.** A session-starting message from an account the user does not hold is verified from its embedded records
with no node lookup (spec §4.5, the user's privacy decision for first messages). The receiver cannot know of a seal it
never received, so such a message can appear as a message request. Before the user accepts it or replies, the client
already fetches the sender's `DeviceList` once (CB1, spec §4.5); that fetch returns the seal if the node holds it, and
the request is then closed. A fetch at receive time would add a privacy cost the user rejected, so it is not proposed
(question Q7).

**The user's own account.** A device that receives a valid seal of its own account (from another of the user's
devices, or from a thief) commits the same transaction for its own sessions, stops all operations of the account (2.4)
and shows a full-screen notice: the account was closed with its key, and **if the user did not close it, someone else
holds the recovery seed**; it links to the guidance screen SE-01. This turns a thief's seal into a detection. A device
restored from the seed checks its own records first and refuses to activate a sealed account.

**What contacts see.** The safety number does not change (the identity key is the same). In each conversation with the
account, one system notice says that the account was closed by someone who holds its key, that its messages are no
longer accepted, and that any account claiming to be the same person must be verified in person before it is trusted.
The notice never suggests a replacement account. The wording belongs to the UX card.

### 2.7 Propagation

**Priority.** A seal is the highest-priority publication of spec §4.7 step 3: the sealing client publishes it before
anything else, and the UI shows it in red until it is confirmed ("closed in 2 of 3 networks").

**Paths, in order.**

1. **To every swarm key of the account, in every network of its `IdentityDoc`.** The account's rows sit at different
   DHT positions (ADR 0014 §2.3: one key each for `IdentityDoc`, `DeviceList` and `Profile`, one per device id for the
   bundle and its pool), and every node that stores a `DeviceList`, `Profile`, bundle or prekey pool also stores the
   `IdentityDoc` (ADR 0014 §2.4 refuses those writes without it), so each of them can verify a seal. In full-replication
   mode one node per network suffices. In k-copies mode the sealing client first fetches the account's `DeviceList` from
   each network and joins it with the one it holds, then sends the seal, with the frozen `IdentityDoc`, to the nodes
   responsible for each of: the `IdentityDoc` key, the `DeviceList` key, the `Profile` key, the bundle key of every
   device id in that join (active or revoked), and every intro custodian it knows (the nodes its own devices published
   prekey batches to, ADR 0021 §2.7). It counts a network confirmed when a node answered "applied" for every key.
   Rows at keys the client cannot see (a device id a seed holder published only to some nodes, a custodian of another
   device) are reached by the swarm invariant of path 4.
2. **To every node the account owns** (2.8), directly, by the node addresses the account state holds. The node
   verifies the seal under the owner keys pinned at the claim and keeps it in its ownership store (2.5 step 3).
3. **To every contact, inside the end-to-end encrypted sessions**, as a seal notice: a session frame that carries only
   the seal bytes. It waits in the contact's delivery mailbox (no time-based expiry, spec §4.5) until the contact reads
   it, so it reaches contacts that are offline today. A seed holder cannot remove it: only the mailbox's reader confirms
   blobs. If the write key was rotated away, the notice goes through the intro queue's fallback (ADR 0021 §2.7). These
   are items 2 and 3 of the operations allowed after a seal (2.4). The notice is a payload type of the versioned message
   envelope (spec §8 seam 1, PS-313). Seal notices travel on connections separate from any request of another account
   the device holds (2.9).
4. **Replication and the swarm invariant** (spec §4.4). A seal reaches a node only together with its account's
   `IdentityDoc`, or when the node already holds that `IdentityDoc` (then the seal body alone is sent). **Requirement on PS-032 (ADR 0014 O7): any node that stores any row of an account (`IdentityDoc`,
   `DeviceList`, `Profile`, bundle, prekey pool, intro queue) holds the account's seal if one exists anywhere in the
   swarm it can reach.** Reconciliation is per key in ADR 0014 O7; for seals it crosses keys, but only along the fixed
   pattern below, so that one seal costs a bounded number of messages and never a fan-out from every holder to every
   key. A "send only if mine is newer" rule must not drop a seal, because a seal is newer than every version.

   - **Announcement before body.** A node offers a seal by a 32-byte announcement: the `account_id`. The receiver
     answers "want" only if it stores a row of that account and no seal of it, and "not needed" otherwise; nothing more
     is sent then. On "want" the sender sends the seal bytes (3 412). The receiver already holds the account's
     `IdentityDoc` (every row needs it, ADR 0014 §2.4) and verifies the seal under it (2.5); a node that newly becomes
     responsible for the `IdentityDoc` key receives the frozen `IdentityDoc` with the seal, as the replication of that
     key sends it anyway. A receiver asks one announcer at a time for the body and stops at the first valid seal.
   - **Who announces to whom, once, when a node first stores a seal.** (a) **Within a key:** for each key of the account
     the node is responsible for, to the other responsible nodes of that key (the ordinary re-replication of spec §4.4).
     (b) **Up:** to the responsible nodes of the account's `IdentityDoc` key. (c) **Down, from two positions only:** a
     node responsible for the `IdentityDoc` key announces to the responsible nodes of the `DeviceList` and `Profile`
     keys; a node responsible for the `DeviceList` key announces to the responsible nodes of the bundle key of every
     device id in **its own join** (active or revoked). The purge (2.5) deletes the join, so the sealing transaction
     first copies those device ids into a pending-announcement row, which is deleted when the announcements are done; a
     row left by a crash is finished at start-up, like the pending intro purge. No other node announces across keys, and no node computes the
     bundle key of a device id that is not in its own join: bundle-key nodes always hold the join that authorized their
     bundles (ADR 0014 §2.4), so the device ids that matter are the ones some join holds.
   - **Pull, for rows the pattern cannot see.** A bundle key whose device id is in no `DeviceList`-key node's join (a seed
     holder published that list only to the bundle-key node), a `DeviceList` or `Profile` copy held outside the
     responsible set, and a custodian's prekey pool and intro queues (never replicated, ADR 0021 §2.7) are covered by a
     pull: every node that stores a row of an account at a key other than the `IdentityDoc` key, custodians included,
     asks the responsible nodes of the account's `IdentityDoc` key for a seal on its **first write of the account** and
     again at the reconciliation cadence that PS-032 fixes (the spec has no value for it yet; the producer must set it before PS-032 goes Ready), batched per neighbourhood. A pull entry is the same 32 bytes;
     the answer is the seal or "none". This is a steady cost of every held account, sealed or not: at most one 32-byte
     entry per held account per cadence period, bounded by the accounts the node stores (its quota). An archive node
     (spec §4.4) gets seals by the same mechanism that gives it every other object.
   - **Membership changes.** When the responsible set of one key changes, the seal moves with the account's rows at that
     key as part of the ordinary re-replication of that key (spec §4.4): it is offered only to the nodes newly
     responsible for that key, never to the other keys of the account, and no other trigger exists. After the purge the
     rows at every key of a sealed account are only the frozen `IdentityDoc` and the seal, so a sealed account
     re-replicates fewer bytes than the open account it replaced. In full-replication mode the seal is one object of the
     inventory reconciliation of spec §4.4, fetched once by each node that lacks it.

   **Per-seal message bound.** With `k` copies per key (default 8, spec §4.4), `D` device ids in the joins (1 to 127, ADR
   0014 §2.2), `B ≤ D` of them with a stored bundle, and `C` custodians:

   | When | Announcements (32 bytes each) | Seal bodies (3 412 bytes each) | DHT lookups |
   |---|---|---|---|
   | First storage, over the whole swarm | (a) `(3 + B)·k·(k − 1)` + (b) `((3 + B)·k + C)·k` + (c) `(2 + D)·k²`, so at most `3·(3 + D)·k² + C·k` | at most one per node that stores a row and did not get the seal from the client: `(3 + B)·k + C` | at most `(3 + B)·k + C + (2 + D)·k` |
   | Each change of one key's responsible set | at most `k − 1` per newly responsible node | one per newly responsible node | none beyond the re-replication |
   | Full-replication mode (`N` nodes, below `1.25·T`, default 20) | inside the inventory reconciliation | at most `N − 1` | none |

   Only nodes that store a row hold the seal and announce; responsible nodes of a bundle key with no bundle answer "not
   needed" and stay silent. Numbers: with `k = 8` and `D = B = 3`, a seal costs at most 1 152 announcements plus 8 per
   custodian (about 37 KB), 48 bodies plus one per custodian (about 164 KB) and 88 lookups plus one per custodian, once.
   At the maximum `D = B = 127`: at most 24 960 announcements plus 8 per custodian (about 0.8 MB) and 1 040 bodies plus
   one per custodian (about 3.5 MB), once. For comparison, the previous revision of this ADR had every holder
   offer the seal with its `IdentityDoc` to every key including all bundle keys: `48 × 130 × 8 = 49 920` offers of 8.8
   to 26 KB each (about 440 MB at `D = 3`) and 6 240 lookups, again on every membership change near any of 130 keys.

   **An attacker who mints and seals accounts** pays per account an admission (the registration switch, `max_identities`
   and the per-network quota, which a sealed account keeps counting against, 2.5), an `IdentityDoc`, a `DeviceList` and a
   seal publication, about 13 KB at `D = 3`, for about 200 KB of swarm traffic once. At small `D`, or when the bundles
   exist, that is the same order as the `k`-fold replication that the rows it published already cost (`(3 + B)·k`
   copies). **For a large `D` with `B = 0` it is not the same order**: the down announcements (c) go to the responsible
   nodes of the bundle key of every device id in a `DeviceList`-key node's join, whether or not a bundle exists there
   (the receiver only answers "not needed"), so one `DeviceList` of `D` entries costs `(2 + D)·k` lookups and
   `(2 + D)·k²` announcements whatever `B` is. At `D = 127` that is about 1 030 lookups and about 8 300 announcements
   (about 265 KB) from one 127-entry `DeviceList`, against the `3·k = 24` row copies that an attacker with no bundles
   stored. Seal bodies still need stored bundles (at most one per node that stores a row), each a signed write that the
   per-account caps bound (ADR 0014 §2.8). The cost is an amplification, bounded and paid once per admitted account: a
   node announces only when it first stores a seal, so the total is at most the admitted accounts times the bound of
   the table above, and the admission, the quota and the `DeviceList` cap limit the accounts and `D`. Churn adds nothing
   beyond the ordinary re-replication of the remaining rows. Announcements, "want" answers and pulls are charged to the
   per-connection bucket of ADR 0014 §2.1 (criterion of S8a, section 6), and S8a may cut the term to one designated
   down-announcer per target key, or to a pull for bundle keys only.

   PS-032 implements this pattern (or one with an equal or lower bound, stated as a formula) and ships two tests: the
   invariant (a node at a bundle key and a custodian that never received the seal from the client hold it after
   reconciliation) and the bound (one seal in a swarm with `k = 8` and `D = 3` sends at most `3·(3 + D)·k² + C·k`
   announcements and at most one body per node that stores a row; a change of one key's responsible set sends nothing
   at any other key of the account).
5. **Bridge nodes** (spec §4.7 step 2). A bridge that holds a seal copies it, with the frozen `IdentityDoc`, to every
   other network of the bridge in which it holds any record of the account, with priority. A private network that
   disabled its bridges gets no copy (question Q4: this ADR keeps the network's policy).

**Offline contacts.** Path 3 reaches them when they next read their mailbox; path 4 reaches them on their next fetch of
any record of the account (CB1 replies, verification, adding a contact).

**The residual (R1): a client or a node that never receives the seal keeps trusting the account.** This is inherent:
no verifier can refuse a seal it was never given, exactly as for revocations (ADR 0014 §2.4, ADR 0011 §2.6 point 6.8).
It covers: a contact the user never had a session with that only ever talks to the seed holder; a contact whose client
never fetches the account's records and whose mailbox notice was never written (the sealing device had no session with
it); networks the user's `IdentityDoc` did not list (a seed holder can introduce the account into a new network,
where nobody holds a seal); nodes that lost their database (the trust-on-first-use gap of ADR 0012 AG6, ADR 0014
§2.9). The seal narrows the thief's reach to these; it does not remove it.

### 2.8 Owned nodes and network administration (criterion 4; PS-525)

**Owned nodes** (spec §4.6, "Of the node"). Administration actions are signed by the owner's identity. A node that
holds a valid seal of its owner account refuses every administration action signed by that account from the commit of
the seal, logs (without the `AccountId`) that the node has no usable owner, and keeps running with its last
configuration. Ownership is a single node's local decision, so local knowledge of the seal is enough here; no other
node needs to agree. **The claim pins the owner's `IdentityDoc`** (both identity public keys, classical and
post-quantum, PS-040) in the ownership store, because the directory store of the node may not hold the owner's account
(it may serve other networks, or not be responsible for the owner's keys in k-copies mode). The node learns the seal by
path 2 of 2.7, by any publish on the directory protocol (2.5 step 3, the owner exception), or from its own directory
store when it holds the account; it verifies the seal under the pinned keys and keeps it in the ownership store, which
no tombstone purge touches. The new owner is installed by the host reclaim of PS-525 (a local command prints a
single-use code that the new account redeems), which needs nothing from the old key.

Effect: the seal removes a seed holder's remote control of the user's nodes **before** the user can reach the host,
which PS-525 alone cannot do. A thief who seals leaves the node without a remote owner until the host reclaims it: a
denial of remote administration, never control.

**Network administrators** (spec §4.6, "Of a private network"). Governance validity must be a function of the log alone:
"an operation is valid only if it meets the policy in force at its position in the chain". If each node applied the
seal from its own knowledge, nodes that have and have not seen it would disagree on which operations are valid, and the
network would split. So:

1. **A seal affects governance only through a log entry.** PS-042 adds an operation kind *administrator sealed*. Its
   **authority** is the seal it carries, verified under the sealed administrator's identity keys that the log pins
   (dual, ADR 0012 §2.8); it needs no quorum, because it is equivalent to the administrator's own resignation.
2. **It is bound to its position like every governance entry** (ADR 0011 §2.1: governance fields bind `network_id` and
   the hash of the previous log entry). The seal binds neither, so the entry wraps it:

   ```text
   signed bytes = "pigeon.governance-op.v1" || u8 kind (administrator sealed, value fixed by PS-042)
                  || network_id || previous_entry_hash || seal bytes (3 412, canonical)
   ```

   and the **appender** signs the wrapper: a remaining administrator, with its identity keys under
   `pigeon.governance-op.v1`, dual-signed as every governance operation; only when no administrator other than sealed
   ones remains, a member node, with the per-network node key that its admission entry names (PS-042 criterion 3),
   under a node-key domain that PS-042 registers in ADR 0001 [A4]. The appender's signature gives the entry a position
   and an accountable author; it adds no authority.
3. **Acceptance, and the rules this entry adds to the fork choice (for PS-042).** Terms: an operation is
   **quorum-signed** when its approvals meet the threshold of its kind in the policy in force at its position (strict
   majority for administrator changes, expulsion, key rotation and policy; the configured admission threshold, default
   1, for an admission); it is **majority-signed** when that threshold is more than half of the administrators. An
   **entry below majority** is a quorum-signed operation whose threshold is not a majority (a threshold-1 admission) or
   an *administrator sealed* entry, which needs no approval at all. **Tip-only governs where a node
   appends, not which branch wins.** A node appends an *administrator sealed* entry of its own only at its current tip,
   and only if the seal verifies and the administrator is still in the set at that position. A node that holds a seal
   and sees an entry beside entries it already holds, or whose own entry lost a fork, **re-appends** the seal at its tip
   in a new wrapper. An entry that a node receives with an older previous hash is a sibling branch: the node validates it
   like any entry and holds it as a candidate, and the choice between the sibling branches a node holds is made by the
   fork rules below, as a function of the log alone, **independent of the order in which the entries arrived**. (A
   rule that accepted the entry only at the receiver's tip would make a node whose tip is `Q` drop `E` and a node whose
   tip is `E` drop `Q`, so the result would depend on arrival order.) On top of the general fork-choice rule of PS-042
   (below), this entry adds four rules:
   - **It never displaces by itself.** A branch whose only entries after the fork point are *administrator sealed*
     entries loses to a branch with a quorum-signed operation at the same or a later position; the losing seal is
     re-appended at the tip of the winning branch.
   - **The sealed administrator cannot outrun it.** Against an administrator's own *administrator sealed* entry at the
     same position, a sibling operation of any kind is counted without that administrator's approval; if it then falls
     below its threshold, the entry wins and the operation must be proposed again. Without this rule a seed holder could
     delay the entry for as long as it likes by signing a threshold-1 admission at every new tip before the entry lands,
     and admit nodes of its own meanwhile; the same holds for a majority that exists only with the sealed vote.
   - **Sibling seals.** Two *administrator sealed* entries on sibling branches are not conflicting operations: for
     different administrators both apply (the one with the lower entry hash first, the other re-appended after it); for
     the same administrator the one with the lower entry hash stays and the other is dropped. A second entry for an
     administrator already removed is invalid.
   - **No older position.** A member node holding a public seal cannot use it to win at an older position (for example
     beside its own expulsion): the entry is a candidate branch whose only entry after the fork point is an
     *administrator sealed* one, so by the first rule it loses to the quorum-signed expulsion, on every node, in either
     arrival order.

   **What these rules do not claim.** They do not make the entry harmless to every quorum-signed operation. The entry
   moves the tip without a quorum, so honest administrators can give approvals at two positions: `T → Q1` (an operation
   whose approvals were given at `T`, before the entry, and that is completed late, by the sealed key or by an honest
   administrator's device that was offline) against `T → E → Q2` (the entry `E`, then an operation `Q2` approved at `E`).
   Both branches carry a quorum-signed operation, so the rules above do not choose, and whichever branch the general
   rule picks, one operation that a majority signed is not applied and must be proposed again. The same class of fork
   already exists without the seal for every entry below majority: a threshold-1 admission moves the tip just as `E`
   does. So the choice between `Q1` and `Q2` belongs to **a general fork-choice rule for entries below majority**, which
   PS-042 must define (a deterministic function of the log alone; never a branch whose only advantage is a
   below-majority entry over a branch with a majority-signed operation, counted as the second rule above says when the
   entry is an *administrator sealed* one; the loser's operation re-proposed and its below-majority entries re-appended;
   designed by security-lead, implemented by node-engineer, section 6). PS-042 ships
   this exact scenario as a required test, both orders of arrival, with every node ending on the same branch, and a second
   one: `E` against a `Q` that needs the sealed administrator's vote, at the same position, both orders of arrival, every
   node converging (card S6b).
4. **From its position, the sealed administrator counts as removed**: it is no longer in the administrator set, its
   approvals count only for operations at earlier positions, and every operation it signs afterwards is invalid.
   Nothing before the entry is judged again, except as the general fork-choice rule of PS-042 decides between sibling
   branches. A seed holder cannot delay the entry for ever: it cannot make an entry at an older position win, a branch whose
   advantage is only its own approval loses to the entry (item 3, second rule), and an operation that keeps its
   threshold without the sealed vote is signed by the other administrators, not by the seed holder.
5. The entry is never refused because of the size of the administrator set it leaves, including zero (below).
6. **The one exception to the majority rule.** Spec §4.6 requires more than half of the administrators to change
   administrators and relies on that majority to stop two conflicting operations. The *administrator sealed* entry is
   the only administrator change without a quorum; the position binding and the rules of item 3 replace the majority
   for it, inside the general fork-choice rule. PS-042 criteria 1 ("an operation without quorum is rejected") and 2
   ("strict majority for admin changes") must name this one exception, with a test that a no-quorum operation of any
   other kind is still rejected.

**Who gains weight when an administrator is sealed.** Sealing lowers the share of whoever holds the sealed seeds and
raises the share of every other party. For a holder of the seeds of `k` of `n` administrators who seals `s` of **its
own** `k`: it holds `k - s` of `n - s`, and `(k - s) / (n - s) < k / n` whenever `k < n`, so sealing never raises
that holder's share. But when the sealed administrator is not one of that holder's (an honest administrator whose seed
was exposed to someone else, sealed by its owner), the holder's `k` of `n` becomes `k` of `n - 1`: **sealing an honest,
exposed administrator raises the share of every other compromised or malicious administrator.** The two-administrator
row below ("the owner seals A while B is the compromised one") is one instance. That is why the sealing screen shows
the remaining administrators and what share each gets before the user confirms.

**The one- and two-administrator cases.**

| Administrators | Without a seal (PS-525 alone) | With a seal entry |
|---|---|---|
| Three or more | The others replace the old account by the majority rule (more than half of all administrators, the old account counted); a seed holder's vote counts until then | The old account leaves the set at the entry; the others need a majority of the smaller set to add the new account (which must own a node of the network, spec §4.6) |
| Two (A exposed, B honest) | B alone is not more than half of two; A's seed holder and B block each other; A cannot be replaced without the seed holder's agreement | **Resolved.** After the entry, B is the only administrator and alone adds the new account. A seed holder who seals A gives the same result |
| Two (the owner seals A while B is the compromised one) | — | B gets sole control. The seal removed the vote that could block B. The sealing screen must show the remaining administrators and say that they get full control |
| One (A only) | Nobody else can act; the residual named by PS-525 | **Hand over first, then seal:** while A is still an administrator, A adds the new account (more than half of one is A alone; the new account must first own a node of the network, for example by reclaiming A's node from the host, PS-525), then A seals, leaving the new account as the only administrator. **Seal without handover:** the set becomes empty; governance is frozen for good (no admission, expulsion, key rotation or policy change); existing members keep working, and the only way forward is a new network. A frozen network is safer than one a seed holder can administer, so the entry is accepted (question Q6); the member node that appends it signs the wrapper (item 2). The sealing operation then requires an acknowledgement that names the freeze of each such network, in addition to the one of 2.4 |

**What the seal cannot fix in the one-administrator case.** A seed holder can act first: add an account of its own as a
second administrator before the owner hands over. Whoever acts first wins, and if the seed holder already added its
account, sealing A hands it the network. This race exists with or without the seal (it is the PS-525 residual); the seal
adds only that the owner must look at the administrator list before sealing, which the screen shows.

**Absolute thresholds** (spec §4.6, "configurable threshold (default 1) to admit a new node"). A threshold above the
size of the remaining set blocks admission until the remaining administrators lower it by a policy change, which their
majority can do. PS-042 must state that the threshold is never applied as unreachable silently.

### 2.9 The old account on this device after CA-03 (criterion 5)

PS-230 hands off from the guidance screen SE-01 to the create-account sequence at CA-03, and its notes leave open what
happens to the old account on the device. The seal makes the question concrete: the device holds the only copy of the
old key that the user certainly controls, and the key is needed to seal and, in a one-administrator network, to hand
over (2.8). The old key is **not** needed to reclaim a node (PS-525 uses a host code) or to re-publish a seal (public
bytes).

**Option 1 — a closing state, then deletion (recommended).** The device keeps one active account, the new one. The old
account moves into a *closing* state: its identity key, PQ key and seed stay locked in SQLCipher under the existing
wrap, and it is not usable: no mailbox reads, no sending, no receiving, no record publication. The only operations are
the gated seal (2.4), the gated handover operation in networks where it is the only administrator (2.8), and
re-publishing the seal. Security and recovery shows a short checklist: reclaim each owned node from its host with the
new account (PS-525); hand over each network where the old account is the only administrator, or accept that it will
freeze; seal. When the seal is confirmed in every listed network (2.7) and the handover steps are done or declined,
the client deletes the old account's keys, seed, sessions, mailbox keys and write grants in one transaction (wiped as
secret types are, ADR 0001 §2.5; the deletion test is bound to the actual stored rows and field types, not to a marker
trait), keeps the seal bytes and the old `AccountId` (to re-publish and to recognise it), and, as the user chooses,
keeps a read-only local archive of the old account's history or deletes it (question Q3). The archive holds decrypted
messages only, under the profile's SQLCipher key: no key, session, grant or seed of the old account stays with it, and
nothing in it can sign, send or receive. A user who decides not to
seal ends the closing state with the same deletion, after a confirmation that says the old account then stays usable by
whoever has the seed and can only be sealed later from the paper seed (`seal_from_seed`).

- For: the seal can wait for the handover in one-administrator networks; one active account in the UI, so the user
  never keeps using the exposed account by mistake; no account switcher.
- Cost: one more state in the store and the SDK, the checklist screen, and the deletion path.
- Security cost: none found. Someone who unlocks the device could seal the old account (already compromised) or sign
  a handover as it; a seed holder can do both anyway.

**Option 2 — a single account per device.** CA-03 replaces the old account: the seal, if any, must be signed before
CA-03 (or later only from the paper seed with `seal_from_seed`), and the old key is deleted at CA-03. Simplest. But the
one-administrator handover needs the new account to exist and own a node first, which is impossible before CA-03, so
the user must choose at the worst moment between freezing the network and not sealing; or keep the exposed paper seed to
seal later, which is the secret the user was told is no longer safe.

**Option 3 — several accounts per device.** Both accounts fully usable side by side, with an account switcher (spec
§3.6.8 mentions choosing among local identities, without a design). For the exposure path this is the wrong tool: it
keeps the exposed account usable, which is the opposite of the guidance, and it is a large feature (per-account stores,
unlock, notifications, network membership, connections kept apart). If multi-account is wanted for other reasons, it is
its own design, and even there a closing or sealed account must not be usable.

**Recommendation: Option 1.** Order in the flow: SE-01, then CA-03 onward for the new account, then the closing
checklist. Seal as early as possible, except where a one-administrator handover is pending; nodes do not need to wait
(sealing before the host reclaim only leaves the node without a remote owner for a while). The seal and every request
of the new account go on separate connections (the ADR 0021 §2.13 rule, applied to two accounts), so no node is told by
a shared connection that the new account belongs to the sealed one. The same IP address and timing still link them
(not protected in v1, spec §4.8; R8).

### 2.10 Custom-construction checklist

| Item | Answer |
|---|---|
| DoS cost paid before rejection | Fixed-size refusal before decoding; canonical decode; account-known lookup; an already sealed account answers with no signature work; a forged seal costs one `XEdDSA` verification; a genuine seal with a corrupted ML-DSA signature costs one dual verification per request until a valid copy arrives, inside the per-connection bucket (ADR 0014 §2.1; the stale-list residual, 2.5 step 5). Every write for a sealed account, and every intro request that targets one of its devices, is refused after decode, before any signature (2.5). On the client, a seal of an account without local state is dropped by a lookup before any signature, and a sealed sender's first message is refused by a lookup before its records are verified (2.6). Storage of a sealed account is smaller than of an open one; a node stores no seal of an account it does not hold (the owner seal is one per node); a client's seals are bounded by its local state (2.6). **Propagation cost, bounded per seal** (2.7 path 4): a 32-byte announcement before any body, a body only to a node that stores a row and lacks the seal, cross-key announcements only up to the `IdentityDoc` key and down from the `IdentityDoc` and `DeviceList` keys; at most `3·(3 + D)·k² + C·k` announcements and `(3 + B)·k + C` bodies of 3 412 bytes once per seal (with `k = 8`, `D = 3`: at most 1 152 announcements, about 37 KB, and 48 bodies, about 164 KB), and on a change of one key's responsible set at most `k − 1` announcements and one body per newly responsible node, at that key only. Minting and sealing accounts costs the swarm the same order as replicating the rows the attacker published when the bundles exist; with a large `DeviceList` and no bundles the down announcements are an amplification of `(2 + D)·k` lookups and `(2 + D)·k²` announcements (about 1 030 and 8 300 at `D = 127`), bounded once per admitted account and inside the admission and quota limits (2.7). |
| Bypass paths | Directory writes: every kind refused (2.5). Other DHT positions in k-copies mode: the client publishes to every swarm key it can see and PS-032 must keep the invariant that any node holding any row holds the seal, by bounded announcements and a pull for rows no join shows (2.7 paths 1 and 4). Intro queue (mailbox protocol): `ReserveIntro`/`PutIntro` targeting the account refused at the node with `DENIED`, the one answer shape of ADR 0021 §2.7, keyed on the sealed state across the two store files, `PutIntro` re-reading it after its commit, purge re-run at start-up (2.5). First-message records inside E2EE: refused at decrypt-then-bind by the client (2.6). Existing sessions: deleted. Mailboxes: not linkable by a node by design, covered by contacts' block and write-key rotation; the clear sender header is not a refusal key (2.5). Handle entries: co-located nodes only, otherwise resolved by the client (2.5). Governance: only through the position-bound log entry, appended only at the tip and chosen between siblings by the fork rules, independent of arrival order, which never displaces a quorum-signed operation by itself and cannot be outrun by the sealed administrator's own approvals; a fork between two quorum-signed operations around it is decided by the general fork-choice rule of PS-042 (2.8). Node ownership: local refusal under the keys pinned at the claim (2.8). **MLS (Phase 6 communities, Phase 8 small groups):** `pigeon.mls-binding.v1` certificates are signed with the identity key (ADR 0006 §2.4), so a seed holder can sign new binding certificates for the sealed account and join or stay in groups; members must refuse a certificate of a sealed account and remove its leaves (spec §8 seam, section 7). Relays and bridges: they carry seals like records (2.7). Outbound side: the sealing device's core allows only the four operations of 2.4 and refuses the rest. Error-code path: a `SEALED` code is never a proof (2.5). |
| Revocation and expiry timing | No expiry, ever. In force at each verifier from the commit of the first valid seal it receives, in any order of arrival; not retroactive; no trusted time is used (2.2). Governance effect from the entry's chain position; approvals the sealed administrator signed at earlier positions still count, except against its own entry at the same position (2.8 item 3, R13). A floor for `v1` seals is raised only if `v1` becomes forgeable (2.1). |
| Bootstrap and stale-state recovery | A new node gets the `IdentityDoc` and the seal together by replication; reconciliation announces a seal within each key, up to the `IdentityDoc` key and down from the `IdentityDoc` and `DeviceList` keys, and every node holding a row elsewhere, custodians included, pulls it on its first write of the account and at the PS-032 cadence (2.7). A crash before the down announcements are done is finished at start-up from the pending-announcement row (2.7). A node that lost its database accepts the first record it sees until a seal reaches it again (AG6 gap, R7). A crash between the sealing commit and the intro purge is finished at start-up (2.5). A client that lost its store re-learns from any fetch or notice; a device restored from the seed checks for a seal before activating the account (2.6). An owner's removal of a sealed account keeps a tombstone (2.5); the ownership store keeps the owner's seal (2.8). |
| Secrets reaching env, disk or logs | No new secret type. The seal is public. The old key stays in SQLCipher under the existing wrap until deletion (2.9); the history archive keeps no key (2.9); `seal_from_seed` keeps the seed inside `pigeon-crypto` and stores nothing (2.4); the acknowledgement value is not a secret. Nodes log no `AccountId` at info or above. Nothing about the new account goes on a connection with the old one (2.9). |
| Canonical form of every hashed or signed input | Signed bytes `domain || account_id`, rebuilt from the decoded value; exact field lengths and one encoded size; canonical protobuf re-encode; `XEdDSA` `s < L`; `account_id` is verified against the `IdentityDoc` whose identity key hashes to it (ADR 0001 §2.9); the governance wrapper binds `network_id`, the previous entry hash and the canonical seal bytes under `pigeon.governance-op.v1` (2.8), its exact encoding fixed by PS-042 under ADR 0011 §2.1; the publish answer for a seal has one encoding (`version = 0`, 2.5 step 7). |

## 3. Abuse analysis (criterion 3)

**A seed holder seals first.** The thief ends the account before the owner does. The owner's devices learn it on their
next fetch or from the seal notice and show "if you did not close it, someone else holds your recovery seed" (2.6),
which is a detection the owner did not have before. The thief gains a permanent end of an account that was already
compromised; before the seal it already had a repeatable version of the same harm (revoking all the owner's devices,
threat model §2.6), so the harm is made permanent, not new. In governance the thief loses its own votes (2.8). The thief
can use the moment as a pretext ("I had to close my account, here is my new one"); the seal names no successor, so the
thief's new account is a stranger to every client, and the contact notice tells contacts to verify any replacement in
person (R11).

**A seed holder sealed without the owner knowing.** Same as above, discovered later: until the owner's device receives
the seal, it keeps operating and contacts that have the seal refuse its messages. The owner cannot undo it. The owner
follows SE-01 (a new account), which the guidance already asks of anyone whose seed is exposed.

**A seed holder who does not seal.** The silent thief, who reads history and impersonates the owner quietly, is not
affected until the owner seals. The seal is the owner's tool against this thief.

**An unlocked-device grabber (no seed knowledge).** Cannot seal without the password or presence (2.4), as for
revoking.

**A mistaken seal.** Irreversible, with no recovery, even with the seed. Mitigations: the gate and the explicit
acknowledgement in the core operation (2.4), and the closing checklist that puts the seal after the steps that need the
old key (2.9). Residual R2.

**A lost seed.** (a) The paper is lost, devices remain, nobody else has it: no seal is needed. (b) The paper may have
been found by someone: seal from a device. (c) All devices lost, the paper is held: `seal_from_seed`. (d) All devices
and the paper lost: nobody the owner controls can seal; if someone found the paper, they keep the account toward
everyone (R12). The seal needs the key, by construction.

**Replay.** Replaying a seal does nothing new (idempotent, no signature work). Replaying any older record after a seal
is refused whatever its version. A seal cannot be moved to another account (`account_id` is signed) or read as another
record (its own prefix-free domain). Replaying a seal into another network's swarm or governance log is its intended
effect: retirement is global.

**Conflicting records.** Seal against any record, in any order: sealed. Seal against seal: equivalent. Seal against a
concurrent governance operation of the sealed administrator: decided by chain position; an operation that keeps its
threshold without the sealed vote wins and the seal is re-appended at its tip, one that needs the sealed vote loses to
the entry at the same position (2.8 item 3). Two quorum-signed operations on either side of the entry (`T → Q1`
against `T → E → Q2`): decided by the general fork-choice rule of PS-042, one of them is proposed again (2.8 item 3,
"What these rules do not claim"). An administrator-sealed entry wrapped at an older position by a node that wants to
undo its own expulsion: never wins (2.8 item 3, first rule). Seal against a concurrent write on a node: the sealed state is
re-read inside the write transaction of the directory database; the intro store re-checks it inside `PutIntro` and
after its commit, and is purged again at start-up (2.5).

**A seal flood from minted accounts.** An attacker that mints accounts and seals each one pays an admission per
account (registration switch, `max_identities`, per-network quota; a sealed account keeps counting), and each seal
costs the swarm a bounded number of messages once (2.7 path 4: at most `3·(3 + D)·k² + C·k` announcements of 32 bytes
and one 3 412-byte body per node that stores a row). That is the same order as replicating the rows the attacker
published when the bundles exist, but not for a large `DeviceList` without bundles: the down announcements cost
`(2 + D)·k` lookups and `(2 + D)·k²` announcements whatever `B` is, about 1 030 lookups and 8 300 announcements at
`D = 127` from one `DeviceList`, an amplification bounded once per admitted account (2.7 path 4). Membership changes move a
seal only with its own key's rows. A client drops seals of accounts it has no state for
before any signature (2.6).

**A lying or withholding node.** Cannot forge a seal (dual signature). Cannot make a client believe a seal with an error
code (2.5). Can refuse to store or serve a seal (withholding): the client asks other nodes and the seal travels by the
other paths (2.7).

**A quantum adversary able to forge `XEdDSA`.** Cannot forge a seal without also forging ML-DSA-65 (dual signature),
so it cannot end arbitrary accounts.

**Per-actor before and after.** "Before" is v1 with the guidance screen only; "after" is with the seal, once the actor
has received it unless the row says otherwise.

| Actor | Before (guidance screen only) | After (seal) |
|---|---|---|
| Owner, seed exposed | Starts a new account; the old one stays alive in the thief's hands for good | Starts a new account, seals the old one (at any time while a device or the paper holds the key); the old account is dead wherever the seal arrives |
| Owner, seed not exposed, retiring | Can only go silent; the account stays usable by any future finder of the seed | Can end the account for good |
| Seed holder (thief) | Keeps the account: new devices, bundles, sessions, messages, history, administrative roles, without any visible change | Can still read the old history (seed-derived, ADR 0019) and still use the account toward verifiers that never received the seal (R1); refused by every client and node that has it, in every record, message, governance and administration path; can seal first (permanent end of an already compromised account) |
| Contact that received the seal | Keeps trusting the old account; a "new account" is a stranger it must verify | Refuses every message and record of the old account; sees one notice; must still verify the new account in person |
| Contact that never received it | Keeps trusting the old account | Unchanged (R1) |
| Stranger contacted by the seed holder | Sees a message request from the account | The same until it accepts or replies, when the CB1 fetch returns the seal (if the node holds it) |
| Node that holds the seal | Accepts the thief's signed records and bundles | Refuses every write of the account before any signature; serves the seal on every fetch; stores less |
| Node that never held the account | Accepts a first `IdentityDoc` from the thief if it allows new identities | Unchanged until replication or a bridge brings the seal (R5) |
| Node that lost its database | Accepts the first record it sees (AG6 gap) | Unchanged until the seal reaches it again (R7) |
| Bridge node | Copies the thief's newer records to its other networks | Copies the seal, with priority; copies nothing else of the account |
| Owned node (owner sealed) | Takes administration actions from the thief until the host reclaims it (PS-525) | Refuses them from the seal's commit; no remote owner until the host reclaim |
| Other administrators (two-administrator network) | Blocked by the thief's vote (more than half of two) | The remaining administrator decides alone after the entry (2.8) |
| Single-administrator network | Thief and owner race; nobody else can act | Owner hands over then seals; or seals and freezes governance; the race remains |
| Unlocked-device grabber | Can revoke devices with the password or presence | Can also seal with the password or presence and the acknowledgement |
| Lying node | Can withhold records | Can withhold the seal; cannot fake one |
| Node at another DHT position of the account (k-copies mode) | Accepts the thief's `DeviceList`, bundles and prekeys and serves them to strangers | Receives the seal from the sealing client (every swarm key) or by the PS-032 invariant, then refuses and purges as any sealed node (2.7) |
| MLS group member (Phase 6, Phase 8) | Accepts new binding certificates the thief signs with the identity key | Refuses certificates of the sealed account and removes its leaves, once the seam is implemented (section 7) |
| Member node of a private network | Cannot change the administrator set | Can append an administrator-sealed entry at its tip when it holds the seal; cannot make one win at an older position or displace a quorum-signed operation (2.8) |
| Swarm readers, wire observers | See the account's public records | See a seal (the account is closed) and, at publication, the IP and time of the sealing device |

## 4. Residual risks

Severity is the security lead's rating of what remains with the design as proposed.

| # | Residual | Severity | Mitigation in this design |
|---|---|---|---|
| R1 | A client or node that never receives the seal keeps trusting the account | HIGH (inherent; it is the reason the seal is not a full defence) | Four propagation paths with priority (2.7); copy that claims no more (2.6) |
| R2 | A mistaken seal cannot be undone | MEDIUM | Gate plus acknowledgement in the core operation; checklist order (2.4, 2.9) |
| R3 | A seed holder can end the account permanently | LOW (the account is already compromised; the harm already existed as a repeatable revocation) | Detection notice on the owner's devices (2.6) |
| R4 | Sealing the only administrator freezes the network's governance; a seed holder can win the handover race | MEDIUM | Hand over, then seal; administrator list on the sealing screen (2.8) |
| R5 | Networks the owner's `IdentityDoc` never listed, and nodes that never held the account, never get the seal | MEDIUM | Bridges and replication where they reach; nothing else can |
| R6 | A stranger can see a message request from a sealed account before accepting it | LOW | The CB1 fetch before a reply; question Q7 |
| R7 | A node that lost its database, or whose owner purged tombstones, can be re-seeded with the account | LOW | Reconciliation always offers seals; the purge is explicit and warns |
| R8 | The sealing device's IP and timing link the old account to the new one | LOW to MEDIUM | Separate connections (2.9); IP and timing are not protected in v1 (spec §4.8) |
| R9 | Software that predates the seal fails open (it trusts a sealed account) | HIGH if the seal ships after v1; none at v1 launch if it ships in v1 | Section 5 |
| R10 | The seal does not stop the seed holder from reading the old history, or from impersonating the owner under a new account | Inherent (not a property the seal claims) | The guidance and the notices say so |
| R11 | A seed holder can use a seal as a pretext for its own "new account" | LOW | The seal names no successor; the contact notice asks for in-person verification |
| R12 | With every device and the paper lost, nobody the owner controls can seal | Inherent | None; same as "without devices and without the seed, the account is unrecoverable" (spec §3.5) |
| R13 | Approvals a sealed administrator signed before its entry's position still count, even if signed after the seal existed (no trusted time), except against its own entry at the same position | LOW (a quorum still needs the other administrators; see the timing note below the table) | The entry is appended as early as any holder of the seal can; a sibling that needs the sealed vote loses to the entry, so the seed holder cannot delay it (2.8 item 3) |
| R14 | Sealing an honest administrator whose seed was exposed raises the share of every other compromised administrator | MEDIUM in two-administrator networks, LOW otherwise | The sealing screen shows the remaining administrators and their resulting share (2.8) |
| R15 | A peer with a genuine seal can make a node spend one dual verification per request by corrupting the ML-DSA signature, until a valid copy arrives | LOW | Per-connection bucket (ADR 0014 §2.1); same as the ADR 0014 stale-list residual |
| R16 | A fork around an *administrator sealed* entry (`T → Q1` against `T → E → Q2`) leaves one majority-signed operation unapplied until it is proposed again | LOW (the operation is re-proposed, nothing is applied that lacked its threshold; the same class exists for every threshold-1 admission) | The general fork-choice rule of PS-042, deterministic over the log, with this scenario as a required test (2.8 item 3) |

**Timing note for R13 (and card S12b).** A seed holder of honest administrator A (A's exposed seed) who times a seal of A
cancels A's own concurrent approval of an operation in flight: the operation is counted without A's vote at the same
position (2.8 item 3, second rule), so an expulsion of the thief's node that A approved and that needed A's vote falls
below its threshold and the entry wins. The operation is proposed again under `n - 1` administrators, where a second
compromised administrator can block it. This is the price of making the entry impossible to outrun, and the sealing
screen already shows the remaining administrators and their shares (2.8, R14). S12b records it in the threat model §2.6.

## 5. Does it matter that the seal ships in v1?

The argument for v1: honoring the seal is a protocol rule; clients and nodes that ship without it would trust the thief
forever. Judged point by point:

- **Correct: a verifier without the rule fails open.** Most later security features fail closed on old software (an old
  reader cannot verify a new signature format and refuses it). A seal is a denial: software that does not know it
  simply keeps the account alive. Old nodes would also refuse to store a seal (an unknown record kind is `INVALID`),
  so they would keep serving the thief's records.
- **Correct, and stronger than stated: governance.** The validity of a governance log is a function every node of a
  network must compute identically (2.8). Adding a new entry kind after networks exist changes that function; nodes
  that do and do not know it disagree on which later operations are valid, and the network splits until all nodes
  upgrade. Putting the entry kind into PS-042 from its first version avoids a governance format change later. PS-042 is
  in the backlog, so this is cheapest now.
- **Overstated: "forever".** A later release can raise floors (ADR 0012 AG3, V10): a new protocol id that carries
  seals, a client `min_protocol_version` that refuses nodes without it, and the update channels of ADR 0020. Old
  clients stay exposed **until they update**, not forever; but some never update, and in a peer-to-peer network with
  no server there is no way to force it.
- **Also true: the first-message path bypasses nodes.** A session-starting message carries the sender's records inside
  the encryption (spec §4.5), so even with every node upgraded, a client that does not know seals accepts a sealed
  sender's first message. Only client software can close that path.
- **Timing.** The directory protocol and the node record stores are Done (PS-309, PS-353), but the changes are additive
  in their wire (2.5). Linking, revoking, propagation, swarm reconciliation, governance, node claim and the client
  screens are all in the backlog, so the seal can be designed into them rather than retrofitted.

**Conclusion.** The argument holds in substance. If the seal is wanted at all, the verifier side (node and client
rules, propagation, the governance entry) costs the least and protects the most when it is in the first release that
users install. Shipping only the verifier side in v1 and the issuing operation later would not be a shortcut that
needs redoing, but it gives v1 users with an exposed seed nothing, and the issuing side is a small part of the cost, so
this ADR does not recommend splitting.

## 6. Implementation cost and v1 fit (criterion 6)

Proposed cards. Points use the board's scale; each card ships its negative tests and, where it adds a rule, a
negative control that proves the rule fires. Cards are 2 or 3 points and split at crate boundaries (the card-size rule
of the studio); inside `pigeon-node` they split by module, so each stays inside the file-size budget. Owners and
reviewers follow the role table of `.studio/producer.md`: `crates/store` belongs to crypto-engineer, e2e user flows to
sdk-engineer, `docs/flows.yaml` and its checker to qa-engineer, spec amendments to technical-director, and
security-lead reviews all crypto-engineer work and governance.

| # | Card | Owner | Reviewer | Points | Crates / paths | Depends on |
|---|---|---|---|---|---|---|
| S1 | `AccountSeal` record: layout, domain registration (ADR 0001 [A4] row, ADR 0011 §2.2 row, ADR 0012 V5 note, `IDENTITY_KEY_SIGNING_DOMAINS`), sign from `AccountKeys` and from `Seed`, verify under a verified `IdentityDoc`, canonical rebuild, `s < L`, frozen vector checked against an independent oracle, negative tests (wrong account, wrong keys, each signature corrupted, non-canonical encodings, every size off by one) | crypto-engineer | security-lead | 3 | `pigeon-proto` (the message only), `pigeon-crypto` | — |
| S2 | Directory wire for seals: `RECORD_KIND_ACCOUNT_SEAL`, `ERROR_CODE_SEALED`, the `seal` field of `FetchRecordResponse`, the seal's `PublishRecordResponse` (`version = 0`), caps, the compile-time assertion that the largest `IdentityDoc` plus the seal plus framing fits 65 536 bytes, codec and client calls; ADR 0014 amendment | network-engineer | security-lead | 2 | `pigeon-proto`, `pigeon-net`, `docs/adr/0014-*` | S1 |
| S3a | Node, publish path: seal store, order of checks 1 to 7 (2.5), the sealing transaction with the directory purge, the pending intro purge row and the pending-announcement row (2.7 path 4), frozen `IdentityDoc`, tombstone on removal, fetch answers; ADR 0014 amendment (2.4, 2.5, 2.9, 2.10) | node-engineer | security-lead | 3 | `pigeon-node` (directory), `docs/adr/0014-*` | S2 |
| S3b | Node, absorbing checks: the sealed check after decode on every other directory write path (`IdentityDoc`, `DeviceList`, `Profile`, bundle, prekey batch) and in the guard of every `IMMEDIATE` write transaction, a race test per store, co-located handle entries | node-engineer | security-lead | 3 | `pigeon-node` (records) | S3a |
| S3c | Node, intro queue: `ReserveIntro`/`PutIntro` refused with `ERROR_CODE_DENIED` (no new code, the one answer shape of ADR 0021 §2.7) when the target is a device of a sealed account, keyed on the sealed state, re-checked inside the `PutIntro` transaction and re-read after its commit (the blob deleted if sealed); a test that a sealed target and an unknown target give byte-identical answers; idempotent intro purge after the sealing commit, re-run at start-up and on a refused intro request; crash test between the commit and the purge; the `ERROR_CODE_DENIED` comment names the sealed target; a note that a sealed refusal may be faster than `t_dec + t_rl` (ADR 0021 §2.7 timing table) because it does no limiter work, which is harmless because the seal is public; ADR 0021 amendment | node-engineer | security-lead | 2 | `pigeon-node` (intro), `crates/proto/proto/mailbox_v1.proto` (comment only), `docs/adr/0021-*` | S3a |
| S4a | Store: sealed state and seal bytes in the contact store, the contact tombstone, the closed-request tombstone (2.6), the user's own accounts' sealed state, the local-state lookup that bounds which seals are kept (2.6) | crypto-engineer | security-lead | 2 | `pigeon-store` | S1, PS-464 (Done) |
| S4b | Core verifier: seal acceptance (local-state filter before any signature, verification under the held or delivered `IdentityDoc`, proof only, never an error code), the sealed lookup at decrypt-then-bind before record verification, refusal of every record path and of sending, the batch rule | sdk-engineer | security-lead | 3 | `pigeon-core` | S4a, S2, PS-481 (decrypt-then-bind with CB1) |
| S4c | SDK effect: the one-transaction effect (sessions per device address, pending unbound first messages, queued copies, block with write-key rotation), every answer counts, start-up cleanup, own-account detection event, the CB1 `DeviceList` fetch closes a request on a seal, the closed-request tombstone deleted with the request entry (its retention value comes from the request-list card; none exists in the spec yet) | sdk-engineer | security-lead | 3 | `pigeon-sdk` | S4b, PS-484 (session store, after PS-483), PS-504 (block rotates the write key), PS-491 (CB1 fetch before the first reply) |
| S4d | Restore and link refuse a sealed account: a device restored from the seed (the PS-026 path) and a newly linked device fetch the account's records first and, on a valid seal, refuse to activate the account and raise the detection event (2.6); tests for both, with the seal arriving before and after the restore starts | sdk-engineer | security-lead | 2 | `pigeon-sdk` | S4b, S2, PS-026 (recover with the seed) |
| S5a | Core issuing: `seal_account` and `seal_from_seed` with the gate and the acknowledgement (and the freeze acknowledgement of 2.8), the list of operations allowed after a seal (2.4) and the closing-state restrictions (2.9), each refusal tested | sdk-engineer | security-lead | 3 | `pigeon-core` | S1, S4b, PS-025 (the gate) |
| S5c | Store: the closing state and the deletion transaction of the old account (2.9), with the deletion test bound to the actual stored rows and field types; the history archive holds no key | crypto-engineer | security-lead | 2 | `pigeon-store` | S5a |
| S5b | SDK publication: the seal to every swarm key in every network (2.7 path 1) and to owned nodes, confirmation per network, seal notices on existing sessions and through the intro fallback, separate connections, the closing checklist state | sdk-engineer | security-lead | 3 | `pigeon-sdk` | S5a, S5c, S2, S4c, PS-313 (envelope type for the seal notice, spec §8 seam 1), PS-503 (intro fallback) |
| S5d | CLI exposes the seal: a `seal` command over `seal_account` with an explicit acknowledgement argument that has no default, the password asked as for revoking; a `seal-from-seed` command over `seal_from_seed` that reads the seed only with the hidden input of PS-408 and refuses a non-terminal input as PS-431 does; flag rows in the CLI guide | sdk-engineer | security-lead | 2 | `crates/cli`, `docs/guide/cli.md` | S5b (so S5d also waits for M2, through PS-313), PS-408, PS-431 |
| S6 | Governance: the *administrator sealed* entry (2.8 items 1 to 6): the position-bound wrapper, the appender's signature (an administrator, or a member node's per-network key under a domain registered in ADR 0001 [A4]), append only at the tip with the choice between sibling branches made by the fork rules, independent of arrival order, the four rules of item 3 and the re-append, the exception named in criteria 1 and 2, the zero-administrator state, thresholds never silently unreachable | node-engineer | security-lead | +3 inside PS-042 | `pigeon-node` | S1, S6a, S6b |
| S6a | Governance fork choice, design: a general, deterministic fork-choice rule for entries below majority (threshold-1 admissions and *administrator sealed* entries) as defined in 2.8 item 3, as a short section of the PS-042 design or an amendment of ADR 0011; it also states the bound on the sibling branches a node holds as candidates. A card of its own because the board takes one owner per card (the previous revision gave S6b two) | security-lead | technical-director | 1 | `docs/adr/` (the PS-042 design or an ADR 0011 amendment) | — |
| S6b | Governance fork choice, implementation (needed by PS-042 with or without the seal): the rule of S6a as a criterion on PS-042, owned by node-engineer. Required tests: `T → Q1` against `T → E → Q2` in both orders of arrival; the same fork with a threshold-1 admission in place of `E`; **`E` against `Q` at the same position, where `Q` needs the sealed administrator's vote (counted without it, 2.8 item 3, second rule), in both orders of arrival, every node ending on the same branch** (this proves the choice does not depend on which entry a node appended first) | node-engineer | security-lead (code) | +2 inside PS-042 | `pigeon-node` | S6a |
| S7 | Node ownership: the claim pins the owner's `IdentityDoc` keys; the owner seal verified under them and kept in the ownership store; the owner exception of 2.5 step 3; refusal of administration actions of a sealed owner | node-engineer | security-lead (see below) | +2 inside PS-040 | `pigeon-node` | S3a |
| S8a | Swarm invariant (2.7 path 4): any node that stores any row of an account holds its seal; 32-byte announcement before the body; announcements within a key, up to the `IdentityDoc` key, down from the `IdentityDoc` and `DeviceList` keys only; pull on first write and at the reconciliation cadence; on a membership change, offer only to the nodes newly responsible for that key; tests for the invariant and for the **per-seal bound** (at most `3·(3 + D)·k² + C·k` announcements and one body per node that stores a row for one seal; nothing at other keys on a change of one key's responsible set); ADR 0014 O7 amendment; the added criteria listed after this table | network-engineer | technical-director, with security-lead on these criteria (see below) | +3 inside PS-032 | `pigeon-node`, `docs/adr/0014-*` | S3a, S3c |
| S8b | Bridges copy seals with the frozen `IdentityDoc`, with priority (2.7 path 5) | sdk-engineer | security-lead (see below) | +1 inside PS-036 | `pigeon-node`, `pigeon-sdk` | S3a |
| S5e | Node.js binding: `seal_account` with the gate and the acknowledgement; `seal_from_seed` is **not** exposed in the binding, because a seed passed as a JavaScript string cannot be wiped (a bot whose seed is exposed is sealed from the CLI, S5d) | sdk-engineer | security-lead | +1 inside PS-055 | `crates/sdk-node` | S5b |
| S13 | MLS seam (spec §8): ADR 0006 §2.4 gains the seventh check (the certificate's account is not sealed at the checking member; a member that learns a seal of a member account proposes the removal of its leaves), written while PS-187 resolves B1 to B10; design only in v1 | security-lead | technical-director | +1 inside PS-187 | `docs/adr/0006-*` | this ADR Accepted |
| S9 | Screens (desktop and mobile): the sealing confirmation with the administrator list, each remaining administrator's resulting share and the acknowledgement (including the freeze of a network where the account is the only administrator), the closing checklist after CA-03, "your account was closed" (detection), the contact notice, `seal_from_seed`, the SE-01 update and the PS-230 notes line (they currently say no retire step exists) | ux-designer | security-lead | 3 | `design/client/` | user's choice in Q2 |
| S10 | Client implementation of S9 | client-engineer | security-lead (see below) | 3 | `apps/client` | S5b, S5c, S9 |
| S11a | End-to-end flow (F29 if Q5 is accepted), driven by the CLI: seal an account; nodes and contacts refuse its records and messages afterwards, in both arrival orders; a seed holder cannot revive it; a restore from the seed refuses it; a node at a bundle key in k-copies mode refuses after reconciliation; the two-administrator case | sdk-engineer | security-lead | 3 | `e2e/` | S11b, S5d, S3b, S3c, S4d, S6, S7, S8a, S8b |
| S11b | Flow registry for the seal flow: the `docs/flows.yaml` entry and header ("F01-F28"), the built-in id list of `tools/flows/check_flows.py` and its fixtures under `tools/flows/fixtures/` | qa-engineer | technical-director | 1 | `docs/flows.yaml`, `tools/flows/` | S12a |
| S12a | Spec amendments of section 7 (§0, §1, §3.1, §3.2, §3.5, §3.6.4, §3.6.5, §4.4 to §4.8, §7.2, §7.3, §8) and the decision-log row | technical-director | security-lead | 2 | `docs/architecture/v1-design.md` | this ADR Accepted |
| S12b | Threat model §2.6 (what a seal does and does not do) and the ADR amendments of section 7 not made by another card (ADR 0012 §2.2 V14, ADR 0019 F4); in the threat model, the R13 note below: a seed holder who times a seal cancels an honest administrator's concurrent approval of an operation in flight | security-lead | technical-director | 2 | `docs/security/`, `docs/adr/0012-*`, `docs/adr/0019-*` | this ADR Accepted |

**Review of seal criteria on host cards whose board reviewer is not security-lead.** PS-040 (S7), PS-036 (S8b) and
the client card S10 would have code-reviewer as their reviewer, and PS-032 (S8a) has technical-director. The board
accepts one reviewer role per card. For PS-040, PS-036 and S10 the producer sets security-lead as the board reviewer
when it adds the seal criteria, and runs the code review first and passes its findings to security-lead, who decides
once on the merged list (`.studio/producer.md`, the loop, step 3). That loop applies to every new code card of this
table whose reviewer is security-lead, not only to the host cards: code-reviewer reviews first and security-lead decides
once on the merged list. PS-032 keeps technical-director as its reviewer
(it is mostly network work); security-lead reviews the S8a criteria first, and technical-director does not approve
while a security-lead finding of high or critical severity on them is open. **No card is verified by its own owner:**
S11b is a 1-point registry card owned by qa-engineer, so under the merged review-and-QA rule for 1-point cards its
reviewer (technical-director) runs its QA commands and the producer records the verification; S11a, the e2e flow, is
owned by sdk-engineer and verified by qa-engineer. Changes to `planning/tasks.yaml` (the criteria added to PS-032,
PS-036, PS-040, PS-042, PS-055 and PS-187, and the reviewer changes) are the producer's, outside the points.

**Added criteria and notes from the third technical-director review (2026-10-24).**

- **S8a, added criteria (PS-032).** (1) A body timeout per announcer: when the first announcer withholds the body, the
  receiver asks the next announcer, and then pulls; a test where the first announcer withholds the body and the seal
  still arrives. (2) A cap on the outstanding "want" answers per peer. (3) Announcements, "want" answers and pulls are
  charged to the per-connection bucket of ADR 0014 §2.1. (4) One designated down-announcer per target key (or a pull
  only for bundle keys), to cut the `(2 + D)·k²` term (2.7 path 4). (5) The bound test counts lookups and "want"
  replies as well as announcements and bodies. (6) The pull asks one node of the `IdentityDoc` key, skips accounts it
  already holds sealed, and also runs at start-up. (7) The pending-announcement row covers every announcement kind
  (within a key, up, down), not only the down announcements.
- **Reconciliation cadence.** The cadence of the pull and of the reconciliation has no value in the spec yet; the
  producer must obtain one before PS-032 goes Ready.
- **S6a and S6b.** The previous S6b had two owners, which the board forbids: S6a is the design card (security-lead,
  reviewer technical-director) and S6b is a criterion on PS-042 (node-engineer; code reviewer security-lead).
- **S12b and R13.** The timing note under the residual table (section 4).
- **Process.** Code review first and one decision by security-lead on the merged list applies to every new code card
  with security-lead as reviewer. S5d also waits for M2, because it depends on S5b, which waits for PS-313.

**Total, re-counted.**

| Group | Cards | Points |
|---|---|---|
| New cards | S1 3, S2 2, S3a 3, S3b 3, S3c 2, S4a 2, S4b 3, S4c 3, S4d 2, S5a 3, S5b 3, S5c 2, S5d 2, S9 3, S10 3, S11a 3, S11b 1, S12a 2, S12b 2 (19 cards) | 47 |
| Criteria on existing cards | S6 +3 (PS-042), S7 +2 (PS-040), S8a +3 (PS-032), S8b +1 (PS-036), S5e +1 (PS-055), S13 +1 (PS-187) (6 cards) | 11 |
| **Seal, total** | | **58** |
| Independent security review of the construction before Accepted (pattern of PS-490) | security-lead or an external reviewer | about 3 |
| General fork choice (PS-042 needs it with or without the seal): S6a design card 1, S6b criterion +2 inside PS-042 | new card and criterion | 3 |
| **All of it** | | **about 64** |

The previous revision said about 49 plus the review. The difference is honest growth from the second review: the
bounded propagation pattern and its bound test (+1 on S8a), restore and link refusal (S4d, 2), the CLI and Node.js
exposure (S5d 2, S5e 1), the MLS seventh check on PS-187 (+1), splitting the e2e card from the registry card (+1) and
the documentation card into a spec card and a security card (+1), and the general fork choice (3, with its design card S6a), which the seal
exposed but did not create. The new work falls in M1 (S1 to S5d, which change crates whose identity, directory and
session cards are Done or in M1; S5b and S5d wait for PS-313 in M2), M2 (S8a, S8b), M3 (S6, S6a, S6b, S7), M4 (S9, S10, S5e) and M6
(S13 on PS-187), with the e2e flow at the end.

**Recommendation: include the seal in v1, whole** (verifier, issuer, governance, screens). Reasons: section 5 (old
software fails open; a later governance entry splits networks; the backlog is where the hooks are cheapest); the seal is
the only v1 tool that ends a stolen account for anyone; and splitting it saves little (the issuing side, S5a to S5e,
S9 and S10, is about 17 of the 58 points). The cost is real: about 58 points plus a review, a new e2e flow, a
larger v1 success criterion, and permanent complexity in every record path of nodes and clients. The user decides (Q1).

If the user decides against it for v1: the spec §1 wording is narrowed (2.3), the guidance screen stays as designed,
and when a seal comes later it needs a new directory protocol id with a raised client floor and a governance-log format
version, with R9 for every client that does not update.

## 7. Spec and ADR changes needed (not made by this card)

- **Spec §1:** the seed-exposure row reworded (2.3); a new row "Account seal" with the user's decision and its values
  (none new: sizes and codes are derived).
- **§3.1:** a fourth identity record, `AccountSeal`, with the absorbing rule next to "a revocation always wins".
- **§3.2:** sealing requires the password or user presence, enforced in the core/SDK operation, plus the
  acknowledgement; `seal_from_seed`.
- **§3.5:** a bullet: a seal ends an account permanently; it is not a rotation and names no successor.
- **§3.6.4 / §3.6.5:** handle entries of a sealed account are dropped by nodes that hold the seal; elsewhere they resolve
  to a closed account.
- **§4.5 (directory):** the seal record kind, the `SEALED` code, the order of checks, the purge and what is kept.
- **§4.4:** the swarm invariant: any node that stores any row of an account holds the account's seal, with the
  bounded propagation pattern and its per-seal message bound (2.7 path 4).
- **§4.6:** a sealed owner's node refuses administration actions, and the claim pins the owner's `IdentityDoc` keys;
  the *administrator sealed* log entry, its position binding and fork rule, and the zero-administrator state; and an
  **explicit exception** in the default policy: "more than half of the administrators to change administrators" does
  not apply to the *administrator sealed* entry, whose authority is the seal (2.8 item 6); the sentence "requiring a
  majority prevents two conflicting operations" names the rules that replace the majority for that entry and the
  general fork-choice rule for entries below majority (2.8 item 3), which threshold-1 admissions need as well.
- **§4.7:** seals propagate with the highest priority, to every swarm key of the account, through bridges and
  reconciliation.
- **§4.8:** rows for the seal (swarm readers and nodes see that an account is closed; the sealing device's IP and time).
- **§7.2:** a new flow (number per Q5). **§7.3:** attacks that must fail: any record, bundle, batch or intro write for a
  sealed account; a message from a sealed account; a seal for another account or under other keys; a `SEALED` answer
  without a seal taken as proof; a revival in either order of arrival; a governance operation by a sealed
  administrator after its entry; an *administrator sealed* entry placed at an older position or displacing a
  quorum-signed operation.
- **§0:** the v1 success criterion names the new flow if it is in v1.
- **§8:** if the seal flow takes F29, the sentence "New flows of the later phases are numbered from F29" becomes
  "from F30", and the Phase 1 row says F01-F29. A **new seam**: MLS binding certificates of a sealed account
  (`pigeon.mls-binding.v1` is signed with the identity key, ADR 0006 §2.4, so a seed holder can sign new ones for
  communities in Phase 6 and small groups in Phase 8) are refused by every member, and a member that learns a seal
  commits the removal of the account's leaves; design only in v1.
- **Flow registry and checker (card S11b):** the `docs/flows.yaml` header ("One entry per flow F01-F28", "id F01..F28")
  and the built-in F01-F28 id list that `tools/flows/check_flows.py` uses with `--no-spec`, with its fixtures under
  `tools/flows/fixtures/`.
- **`planning/tasks.yaml` (the producer):** PS-042 criteria 1 ("an operation without quorum is rejected") and 2
  ("strict majority for admin changes") name the *administrator sealed* exception, and PS-042 gains a criterion for the
  general fork-choice rule for entries below majority with the `T → Q1` against `T → E → Q2` scenario as a required
  test (S6a, security-lead design, 1 point, and S6b, node-engineer implementation, about 2 points); PS-040 gains the owner pin and the
  owner seal; PS-032 the swarm invariant and the per-seal bound; PS-036 the bridge copy; PS-055 `seal_account` in the
  Node.js binding; PS-187 the MLS seventh check; and PS-040 and PS-036 get security-lead as their board reviewer
  (section 6, S5e to S13).
- **ADR 0021 (card S3c):** §2.7 "Permission", item 1 adds a sealed target to the reasons that give no ticket, with the
  same answer shape, and item 2 says that `PutIntro` for a sealed target is refused with `ERROR_CODE_DENIED`, checked
  inside its transaction and re-read after its commit; §2.7 and the purge rules gain the intro purge of a sealed
  account (outside the sealing transaction, idempotent, re-run at start-up); §2.12 names no new mailbox error code; the
  block on seal (2.6). `crates/proto/proto/mailbox_v1.proto` changes only the comment of `ERROR_CODE_DENIED`.
- **ADR 0001 [A4], ADR 0011 §2.2 and ADR 0012 §2.2 V5 (card S1); ADR 0012 §2.2 V14 for the governance entry and ADR
  0019 F4 (card S12b)** (the history-synchronisation ADR decides whether nodes may delete a sealed account's history
  objects, if they can link them to it); **ADR 0014 (card S2 for 2.2 and the caps; card S3a for 2.4, 2.5, 2.9 and 2.10;
  card S8a for O7: reconciliation across keys for seals with the bounded pattern of 2.7 path 4)**; **ADR 0006 §2.4 (card S13)** (a
  seventh check on every credential: the certificate's account is not sealed at the checking member; a member that
  learns a seal of a member account proposes the removal of its leaves); **threat model §2.6 (card S12b)**; and the
  PS-230 notes, the "no retire step" line (card S9).
- **Numbering:** if PS-525 writes an ADR, its number is 0023 (0022 is this one).

## 8. Consequences

- **What gets better.** An owner whose seed is exposed, or who retires an account, can end it for every client and
  node the seal reaches; a seed holder's seal becomes a detection on the owner's devices; two-administrator networks
  are no longer deadlocked by an exposed administrator; a sealed account costs nodes less storage and no signature work
  (2.5, 2.6, 2.8, section 3).
- **What gets harder.** Every record path of nodes and clients gains a sealed-state check and a race test; the governance
  log gains its only no-quorum administrator change, with a position binding and fork rules, and PS-042 needs a general
  fork-choice rule for entries below majority (2.8); the swarm gains a cross-key invariant with a bounded announcement
  pattern and a steady pull of 32 bytes per held account per cadence period (2.7); the client gains a closing state
  (2.9). The total is about 58 points plus a review of about 3, plus the fork choice of about 3 (section 6).
- **What remains.** A verifier that never receives the seal keeps trusting the account (R1), a mistaken seal is final
  (R2), sealing the only administrator freezes a network (R4), and sealing an honest administrator raises other
  administrators' share (R14); the full list is section 4.
- **What must change elsewhere.** The spec, seven ADRs, the threat model, the flow registry, the comment of one mailbox
  error code and six existing cards (section 7).

## 9. Alternatives rejected

- **A move, or a successor statement signed by the old key.** Rejected by the user for the reason in 2.3; PQ-17 stays
  conditional and needs a key the seed does not hold (PS-276).
- **Sealing by the highest `DeviceList` version (an empty list at `u64::MAX`).** Uses the version rule as a seal: a
  revoked-everything list at the last version cannot be followed. Rejected: it does not stop `IdentityDoc`, `Profile`,
  handle entries or governance; contacts join lists rather than replace them, so it would need the same new rule anyway;
  and it overloads a record with a meaning its readers do not know.
- **A seal per network.** Retirement is of the account; a per-network seal leaves the account alive elsewhere and needs
  one signature per network.
- **Self-contained seals carrying the public keys**, so that any node can store one. Rejected in 2.1: it lets anyone
  fill nodes with seals of fresh accounts.
- **Applying a seal to governance from each node's local knowledge.** Splits the network (2.8).
- **Refusing a governance entry that would leave no administrator.** Keeps a seed holder in control of a one-administrator
  network; a frozen network is safer (2.8, Q6).
- **Trusting a node's `SEALED` answer.** Lets any node end any account for its clients (2.5).
- **A time in the seal**, to judge earlier messages. No trusted time exists, and a back-dated seal would discredit the
  owner's real messages (2.1).

## 10. Questions for the user

These are recommendations; the user decides each one. The last column records the technical director's view as stated
on the board in the second review of this card (2026-10-24), with its conditions; it is a view, not an endorsement of
the decision, which stays with the user.

| # | Question | Recommendation | Technical director's view (second review) |
|---|---|---|---|
| Q1 | Does the seal ship in v1? | Yes, whole (section 6) | Yes, whole, provided the bounded propagation (2.7 path 4) and the narrowed fork claim with the general fork-choice rule (2.8 item 3) are fixed, and the independent review of the construction is done before Accepted |
| Q2 | The old account on the device after CA-03 | Option 1, a closing state, then deletion (2.9) | Option 1 |
| Q3 | When the closing state ends, keep a read-only local archive of the old account's history? | Keep by default, with a delete choice: the seed holder can already read that history from the swarm, so keeping it locally costs no confidentiality | Agreed, on condition that the archive keeps no key of the old account (2.9) |
| Q4 | Do seals cross bridges of a network that disabled bridging? | No: keep the network's policy; the sealing client publishes to every listed network itself | Keep each network's bridge policy |
| Q5 | Flow number of the seal flow and whether it joins the v1 success criterion (spec §0, §8 numbers later-phase flows from F29) | F29, in the v1 criterion, if Q1 is yes | F29, with later-phase flows numbered from F30 (section 7) |
| Q6 | Sealing the only administrator of a network freezes its governance for good | Accept it; offer the handover first | Accept, with an acknowledgement on the sealing screen that names the freeze (2.8, S9) |
| Q7 | Check a stranger's first message against the nodes for a seal before showing it (a fetch at receive time, the privacy cost the user rejected for first messages) | No; check at accept or reply, as CB1 already fetches | No; check at accept or reply through the CB1 `DeviceList` fetch |

**User decision (2026-10-24).** The user accepted all seven recommendations: the seal ships in v1, whole (Q1); option 1, a closing state then deletion (Q2); a read-only archive kept by default with a delete choice and no key of the old account (Q3); each network's bridge policy is kept (Q4); the seal flow is F29 and joins the v1 success criterion, later-phase flows start at F30 (Q5); sealing the only administrator freezes the network, with the handover offered first and an acknowledgement that names the freeze (Q6); no check at receive time, the seal is checked at accept or reply (Q7). The status stays Proposed until the independent review (card PS-528); the implementation cards are PS-529 to PS-548.

## 11. Compliance with the card

1. Record, absorbing rule, difference from the move, §1 wording: 2.1, 2.2, 2.3.
2. Who issues and the confirmation in the core/SDK operation: 2.4; propagation with priority, bridges, offline contacts,
   residual: 2.7; node-side checks (canonical form, caps, storage per `AccountId`): 2.5; checklist: 2.10.
3. Abuse analysis and per-actor before and after table: 3; residuals: 4.
4. Owned nodes and network administration, the one- and two-administrator cases: 2.8.
5. The old account on the device after CA-03, three options and a recommendation: 2.9.
6. Proposed cards and the v1 recommendation: 5, 6; consequences: 8; questions for the user: 10.

## 12. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-24 | PS-526 (rework, before Accepted) | Technical-director review findings applied: the seal reaches every swarm key and the swarm invariant (2.7 paths 1 and 4); the position-bound governance wrapper, the fork rule and the majority exception, and the corrected share claim (2.8); the client storage bound (2.6); the operations allowed after a seal (2.4); the owner pin at the claim (2.5 step 3, 2.8); the intro store purge outside the sealing transaction (2.5); the MLS bypass (2.10, section 7); cards split and dependencies added, about 49 points (section 6); section 7 completed; Consequences added as section 8 (later sections renumbered); seal-floor rule (2.1); the seal's publish answer (2.5 step 7); the corrupted-signature residual (2.5 step 5, R15); why the clear sender header is not a refusal key (2.5); the compile-time size check (2.5, S2) |
| 2026-10-24 | PS-526 (second rework, before Accepted) | Second technical-director review applied: the swarm propagation of a seal is a bounded pattern (32-byte announcement before the body; announcements within a key, up to the `IdentityDoc` key and down from the `IdentityDoc` and `DeviceList` keys only; pull on first write and at the cadence; offer on a membership change only to nodes newly responsible for that key), with a per-seal message bound in 2.7 path 4, 2.10 and card S8a; device ids are 1 to 127; intro refusals for a sealed target answer `DENIED` on the mailbox protocol (ADR 0021 §2.7), with `PutIntro` re-reading the sealed state after its commit (2.5, S3c, section 7); the fork claim narrowed, "quorum-signed" defined, the sealed administrator unable to outrun its own entry, and the `T → Q1` against `T → E → Q2` fork deferred to a general PS-042 fork-choice rule with a required test (2.8, S6b, R16); closed-request seals kept as long as the request entry (2.6); card owners and reviewers aligned with the studio role table, S11 and S12 split, restore and link refusal (S4d), CLI and Node.js exposure (S5d, S5e), MLS seventh check on PS-187 (S13); re-counted at about 58 points plus a review and the fork choice; section 10 records the technical director's view as of this review |
| 2026-10-24 | PS-526 (third technical-director review, before QA) | Fork choice: tip-only governs where a node appends, and the choice between sibling branches is made by the fork rules independent of arrival order, with the `E` against `Q` test in S6b (2.8 item 3, section 3, section 6); seal flood: the down announcements cost `(2 + D)·k` lookups and `(2 + D)·k²` announcements whatever `B` is, an amplification bounded once per admitted account (2.7 path 4, section 3, checklist); S8a criteria, cadence without a spec value, S6b split into S6a and S6b (about 64 points in all), the timing note for R13, process notes (section 6) |
