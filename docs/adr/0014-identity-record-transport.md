<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0014 — Transport of the identity records, the device bundles and the one-time prekeys

- Status: **Accepted** (card PS-308 Done, 2026-10-23). The body states the decision in force; every amendment, with
  its card and history, is in section 8. The rate-limit values of 2.7 are a **user decision** (2026-10-24); everything
  else, including the bounds in 2.7, the requester definition and the caps, is a decision of the technical director,
  for the security lead to confirm or change; the security lead confirmed the ranges of 2.7 and the requester definition in review SL-R-PS308 of PS-308 (2026-10-23), and the caps of 2.8 against the code in SL-RULE-PS1023 (2026-11-07).
- Date: 2026-10-24 (last amended 2026-11-14, section 8)
- Author: TD-PS308 (technical-director); the author of each amendment is named in section 8 · Reviewer: security-lead
- Spec: `docs/architecture/v1-design.md` §3.1 (identity records), §3.2 (devices, bundles), §4.3 (64 KiB control-plane
  cap), §4.4 (swarms), §4.5 (mailboxes, quotas, request limits), §4.7 (propagation between networks), §4.8 (what each
  actor can learn), §7.3 (attacks that must fail)
- Inputs: spec §3.9.1, §3.10 (reasons: ADR 0011 §2.1, §2.6); spec §3.12.1 AG3 and AG6, §3.12.6; spec §3.13.10, §3.13.7; the code and sources of
  section 6
- Versions: libsignal **v0.105.4**, commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d`; `prost` **0.14.4**

## 1. Context

The three public records (`IdentityDoc`, `DeviceList`, `Profile`) exist, and the per-device bundle (signed prekey,
Kyber prekey, one-time prekey) is not signed by the identity (spec §3.10.7).
Nothing says how any of it gets to a node, how another client gets it back, where it is stored, who may write it, or
what stops a stranger from draining the one-time prekeys of a victim. The mailbox protocol (`/pigeon/mailbox/1`;
`/pigeon/mailbox/0` is retired) carries `Put`, `Get`, `Challenge` and `Register` of opaque blobs, keyed by 256-bit
mailbox ids that are not tied to an identity (spec §4.5); no identity can be published on it.

Facts this ADR builds on, each checked in the sources:

- A record is self-certifying. Its dual signature (`XEdDSA` and ML-DSA-87) is made by the identity, `AccountId` commits to
  both identity keys (spec §3.13.7), and the version rule refuses an equal or lower version (spec §3.10.2). Who submits a
  record therefore adds nothing to its authenticity.
- The bundle is not identity-signed. Only the signed prekey and the Kyber prekey are signed (by libsignal's own
  messages, spec §3.9.3 (b)). The registration id and the one-time prekeys are unsigned (ADR 0011 §2.6, bundle list, point 3).
- A revoked device that holds the seed has the same identity key. A signed prekey and a Kyber prekey of a revoked
  holder of a device id still carry a valid identity signature. A bundle slot that is addressed only by (account,
  device id) is reused when the id is reused (spec §3.10.4).
- libsignal accepts a bundle without a one-time prekey: `process_prekey_bundle` sets the one-time key only
  `if let Some(key) = bundle.pre_key_public()?` (`rust/protocol/src/session.rs` at `b2a5c30`, lines 241 to 260). The
  receiving side is not as forgiving: a first message that names a one-time prekey id the receiver no longer holds
  fails with `InvalidPreKeyId` (`session.rs` lines 158 to 161 read the named id from the store, `storage/inmem.rs` lines 127 to 133 refuse a
  missing one). **So handing the same one-time prekey to two senders makes the second first-message undeliverable.**
- A node already has a request policy (PS-128): a token bucket per connection (10 requests per second, burst 20), the
  source prefix of a connection (IPv4 /32, IPv6 /56), the Noise-authenticated `PeerId`, and peers named by `--peer`
  that skip the rate. The challenge store, `MailboxAuth` and `MailboxStore` are ports.
- The spec caps a control-plane message at 64 KiB (§4.3) and the record code already enforces
  `MAX_RECORD_BYTES = 65 536` before the protobuf decoder runs (`crates/proto/src/identity_records/limits.rs`).

## 2. Decision

### 2.1 One new protocol, `/pigeon/directory/0`

A libp2p request-response protocol, one request and one response per stream, the same shape as `/pigeon/mailbox/1`
(spec §3.12.2 V10: the version is the protocol id, additive fields inside a version only, a floor in the client's
validated configuration, card PQ-4). Protobuf package `pigeon.directory.v0`, file `crates/proto/proto/directory.proto`
(the sketch in 2.2 is the contract). It is a separate protocol, not new variants of the mailbox
messages, because the mailbox protocol's limits (`MAX_BLOB_BYTES` 256 KiB in `crates/proto/src/limits.rs`,
`MAX_REQUEST_BYTES` above 64 KiB in `crates/proto/src/mailbox_v1/limits.rs`) are knowingly above the control-plane
cap, and this one must stay at or below it.

A node is a "prekey directory" (spec §4.1). It serves this protocol next to the mailbox one, behind the same
connection gate and the same per-connection request bucket (PS-128): every request on a stream of either protocol
spends one token of its connection, and a request over the rate is dropped unanswered. Configured peers (`--peer`)
keep the exemption of the user decision of 2026-10-23, **except from the one-time prekey limit of 2.7**, which has no
exemption.

Every message of the protocol obeys the canonical-form rule of spec §3.10.1: it is accepted only if it re-encodes to
exactly the received bytes (no unknown field, no field out of order, no explicit default, no padded varint).

### 2.2 Messages

```proto
syntax = "proto3";
package pigeon.directory.v0;

// Closed list. A new kind is a new value (never reused), as in spec §3.9.1.
enum RecordKind {
  RECORD_KIND_UNSPECIFIED = 0;
  RECORD_KIND_IDENTITY_DOC = 1;
  RECORD_KIND_DEVICE_LIST = 2;
  RECORD_KIND_PROFILE = 3;
}

message DirectoryRequest {
  oneof body {
    PublishRecordRequest publish_record = 1;
    FetchRecordRequest fetch_record = 2;
    PublishBundleRequest publish_bundle = 3;
    PublishPrekeysRequest publish_prekeys = 4;
    FetchBundleRequest fetch_bundle = 5;
  }
}
message DirectoryResponse {
  oneof body {
    PublishRecordResponse publish_record = 1;
    FetchRecordResponse fetch_record = 2;
    PublishBundleResponse publish_bundle = 3;
    PublishPrekeysResponse publish_prekeys = 4;
    FetchBundleResponse fetch_bundle = 5;
    ErrorResponse error = 6;
  }
}

// An IdentityDoc, DeviceList or Profile exactly as PS-020 encodes it
// (`pigeon.identity.v1`). `kind` only chooses the decoder; the signature domain is the guard.
message PublishRecordRequest { RecordKind kind = 1; bytes record = 2; }
message PublishRecordResponse { uint64 version = 1; }       // version now stored
message FetchRecordRequest { RecordKind kind = 1; bytes account_id = 2; }   // 32 bytes
message FetchRecordResponse { bytes record = 1; }           // the stored bytes, unchanged

// The static part of a device bundle, signed by the device authentication key (2.6).
message DeviceBundle {
  bytes account_id = 1;                // 32
  uint32 device_id = 2;                // 1 to 127
  uint64 version = 3;                  // strictly increasing per (account_id, device_id)
  uint32 registration_id = 4;
  bytes identity_public_key = 5;       // 33, canonical; must equal the IdentityDoc's
  bytes device_auth_public_key = 6;    // 33, canonical; must be the active key of device_id
  PublicPrekey signed_prekey = 7;      // key 33, signature 64 by the identity (libsignal)
  PublicPrekey kyber_prekey = 8;       // key 1569 (type byte 0x0A, ML-KEM-1024), signature 64 by the identity
  bytes signature = 9;                 // 64, XEdDSA by device_auth_public_key, domain pigeon.device-bundle.v1
}
message PublicPrekey { uint32 id = 1; bytes public_key = 2; bytes signature = 3; }
message OneTimePrekey { uint32 id = 1; bytes public_key = 2; }             // key 33

message PublishBundleRequest { DeviceBundle bundle = 1; }
message PublishBundleResponse { uint64 version = 1; }

// A batch of one-time prekeys, bound to ONE node and to a strictly increasing sequence (2.6).
message PublishPrekeysRequest {
  bytes account_id = 1;                // 32
  uint32 device_id = 2;                // 1 to 127, checked before any narrowing (2.5 step 2)
  uint64 sequence = 3;                 // strictly increasing per (account_id, device_id), per node
  repeated OneTimePrekey one_time_prekeys = 4;   // 0 to 100; zero is a status query
  bytes signature = 5;                 // 64, XEdDSA by the active device key, domain pigeon.prekey-batch.v1
}
message PublishPrekeysResponse { uint32 stored = 1; uint32 rejected = 2; }  // stored: total now in the pool

// Fetch-and-consume (2.6, 2.7).
message FetchBundleRequest { bytes account_id = 1; uint32 device_id = 2; }   // device_id 1 to 127 (2.5 step 2)
message FetchBundleResponse {
  DeviceBundle bundle = 1;
  OneTimePrekey one_time_prekey = 2;   // absent when none was handed out, whatever the reason
}

enum ErrorCode {
  ERROR_CODE_UNSPECIFIED = 0;
  ERROR_CODE_INVALID = 1;              // a limit, a structure, a key form or a signature failed
  ERROR_CODE_STALE = 2;                // version or sequence not above the floor; `current` says which
  ERROR_CODE_CONFLICT = 3;             // a DeviceList would bring back a revoked key (2.4)
  ERROR_CODE_UNKNOWN_ACCOUNT = 4;      // a prerequisite record is missing (2.4)
  ERROR_CODE_DEVICE_NOT_ACTIVE = 5;    // the writer is not the active key of the device id
  ERROR_CODE_NOT_FOUND = 6;
  ERROR_CODE_QUOTA_EXCEEDED = 7;       // nothing is deleted to make room (spec §4.5)
  ERROR_CODE_REGISTRATION_CLOSED = 8;  // the owner does not accept new identities (spec §4.5)
  ERROR_CODE_INTERNAL = 9;
  ERROR_CODE_NETWORK_NOT_LISTED = 10;  // a client's first IdentityDoc does not list the network this node serves (2.4; amendment PS-353)
}
message ErrorResponse { ErrorCode code = 1; uint64 current = 2; }   // current only with STALE
```

**Adding an error code is additive and stays inside `/pigeon/directory/0`.** `ErrorCode` is not a
closed list in the sense of `RecordKind`: its values are only ever added, never renumbered, reused or given a new
meaning (spec §3.12.1 AG2: "a change is a new ... enum member with a new row"; §3.12.2 V10: "additive fields inside a version
only; a new package version and protocol id for any change of meaning"). A new code changes the meaning of no existing
one, so it does not need `/pigeon/directory/1`. A reader built before the code existed decodes the number as an unknown
enum value and reads it as `UNSPECIFIED`, a refusal it cannot name (`crates/net/src/directory/response.rs`, function
`error`; test `a_code_this_version_does_not_know_reads_as_unspecified`): it still treats the request as refused and
does not retry it, it only cannot say why. The code carries no `current` (it comes only with `STALE`).

There is no challenge round trip. Freshness comes from the versions and the sequence (2.9), which also cover the
case a challenge cannot: the device's own retry of a request that was already applied.

### 2.3 Swarm keys

Spec §4.4: every stored object has a key in the DHT key space. All keys here are SHA-256 of one registered hash prefix
and **fixed-length** inputs, so there is no length prefix and one input has one encoding:

| Object | Swarm key |
|---|---|
| `IdentityDoc` | `SHA-256("pigeon.identity-doc-key.v1" \|\| account_id (32))` |
| `DeviceList` | `SHA-256("pigeon.device-list-key.v1" \|\| account_id (32))` |
| `Profile` | `SHA-256("pigeon.profile-key.v1" \|\| account_id (32))` |
| Device bundle (static part and one-time prekey pool) | `SHA-256("pigeon.device-bundle-key.v1" \|\| account_id (32) \|\| u8 device_id)` |

The bundle is located from the `AccountId` and the device id, as spec §3.10.3 and §3.1 say (no pointer field).
The device id is **not** the device key, because a client that wants to message a device id does not know its key
before it has read the `DeviceList`; the binding of the slot to the right key is done by the signature of 2.6, not by
the address.

- One prefix per object, not one prefix and a kind byte: the keys of different kinds can then never be confused, and a
  new object type is a new string (spec §3.12.1 AG2), as with the handle index keys (spec §3.6.4).
- The prefixes are **hash prefixes** in the spec §3.13.10 registry. They end in `-key` so that none is a prefix of a
  signing domain or of another string (`pigeon.profile-key.v1` against `pigeon.profile.v1`), and none is reused for a
  signature. Registered in spec §3.13.10 [A14] and in `crates/proto/src/signing_domains.rs` (2.12).
- The key does not include a network id: an `IdentityDoc` lists its networks in the clear, each network is its own
  swarm, and the key would only be different, not private, for anybody who knows the `AccountId`.
- In full-replication mode (spec §4.4) a node holds everything it can; in k-copies mode the key is the DHT position.
  The records and the static bundle are replicated by the rules of §4.4. The one-time prekey pool is not (2.6).

### 2.4 Who may write

A node answers every write by the first matching row. "Verified" means checked by `pigeon-crypto` (the node may depend
on it, ADR 0004), never by a hand-written check in the node.

| Record | Who may write | What the node checks |
|---|---|---|
| `IdentityDoc` | **Anyone who holds a valid record** (the identity made it; clients, other devices and bridge nodes relay it, spec §4.7). The signature is the authorization, not the submitter. | Canonical form and caps; the keys canonical (the classical key 33 bytes, the ML-DSA-87 key exactly 2 592 bytes) and `AccountId::of(identity_public_key, pq_key_hash)` equal to `account_id` (spec §3.13.7), recomputed before any signature, so a record whose keys do not hash to its account costs no signature verification (spec §3.12.6, refusal order); both signatures under the record's own keys; the ML-DSA key equals the one in the stored document, if any (spec §3.12.6, pinned; a foreign PQ key under the real classical key is already another account); version rule (2.9). **A first document of an unknown account that a client submits on this protocol** is also subject to the node's admission policy: the owner allows new identities (`REGISTRATION_CLOSED` otherwise), the identity count is below `max_identities` (`QUOTA_EXCEEDED`), and the document lists the network this node serves (spec §4.2, §4.5; `NETWORK_NOT_LISTED` otherwise). The three refusals are answered in the order of the two stages of the node: the two that depend only on the document and the policy first (`REGISTRATION_CLOSED`, then `NETWORK_NOT_LISTED`), the count against `max_identities` last, because it is read under the write lock (2.5, path 1 item 2). A document with several faults gets the first, so every node gives the same answer (the rule of 2.5). **That switch gates only identities that enter a network through this node** (spec §4.5). A record that was admitted at another node and reaches this one by replication (spec §4.4) or by a bridge (spec §4.7) is not refused by the switch or counted by `max_identities`; its intake is bounded by the per-network quota of §4.4, which the swarm card specifies (open point O6). An update of a known account is accepted whatever networks it lists, so that a leave is learned. |
| `DeviceList` | Anyone who holds a valid record (same reason). | The account has a stored `IdentityDoc` (`UNKNOWN_ACCOUNT` otherwise: publish the document first); both signatures verified with **that document's** keys, never with a key from an unsigned field (spec §3.10.2); version rule, except that a stale list still teaches its tombstones (below); **no revival** (below). |
| `Profile` | Anyone who holds a valid record. | As for `DeviceList`, without the revival rule. Image bytes are not parsed by the node; only the declared fields are checked. |
| Device bundle (static part) | **The device authentication key that is the active holder of `device_id` in the node's view of the account's `DeviceList`** (`DEVICE_NOT_ACTIVE` otherwise). | `DeviceBundle.device_auth_public_key` is that key; its `XEdDSA` signature verifies over the rebuilt bytes (2.6); the bundle's identity key equals the stored `IdentityDoc`'s; both prekey signatures verify under that identity key, each with a canonical scalar (`s < L`, one encoding); key forms and lengths; the Kyber prekey, checked by `pigeon-crypto` itself before libsignal reads it: exactly 1 569 bytes, Kyber type byte `0x08` only (ADR 0012 V8; `0x0A` is refused whatever libsignal features are compiled in), and every packed 12-bit coefficient below 3 329 (FIPS 203 section 7.2, `KemPublicKey::from_serialized` in `crates/crypto/src/keys/kem.rs`), so a second encoding is refused before the signature is checked; version rule. |
| One-time prekey batch | The same key. | In this order (2.5, "Order for a prekey batch"): signature over the rebuilt, node-bound message (2.6); sequence rule against the floor; then, only for a batch that will be stored, the key forms; then the pool cap. |

**The node's view of the `DeviceList` is the join, not the latest list.** An owner device may publish a higher version
that did not see a revocation yet (spec §3.10.4 point 4). The node would then authorize writes by a revoked key. So
the node keeps, per account, the join of every `DeviceList` it accepted (the entry-wise join of spec §3.10.4 point 3, computed with the same `pigeon-crypto` code as the contacts' `VerifiedDeviceList::verify(…, Some(&known))`), and
**refuses a new list that lists as not revoked a key the join holds as revoked** (`CONFLICT`: the publisher fetches,
merges and publishes v+1). It serves the signed bytes of the highest accepted version, unchanged; the client joins on
its own side. A revoked key is therefore never an active writer on this node once the node holds any signed list
that revokes it, in any order of arrival (spec §3.1, §7.3 "resurrecting a revoked device through a merge"); a list
that revokes it and arrives below the floor counts (next paragraph), and so does a higher list refused as `CONFLICT`
("Revocations carried by a list refused as `CONFLICT`", below).

The join is `pigeon_crypto::identity_records::device_join::DeviceListJoin`, persisted as the fixed layout `u8 format
0x01 || account_id (32) || u64 version || u16 count || count x (device_auth_public_key (33) || u8 device_id || u8
state)` in ascending key order (state as in the `DeviceList` layout), read back with every check a received list
gets; past the 1 024-entry cap it keeps the contacts' rule (the received revocations applied, nothing added).

**Revocations that arrive below the floor.** The floor of 2.9 refuses a `DeviceList` at or below
the stored version before any signature (2.5 step 4). Alone, that would lose a revocation: the node stores v6 from an owner
device that never saw v4, then v4, which revokes key K, arrives and is `STALE`, and K stays an active writer until a
merged v7 arrives; if the revoker is offline and v4 reached the node only by a relay, by replication or by a bridge,
that may be never. So the node **learns the tombstones of a stale list, and nothing else**:

1. **Which lists.** A `DeviceList` whose version is below the floor, or equal to it with different bytes (a fork that
   picked the same number), after steps 1 to 3 of 2.5 (size, canonical decode, key forms, the account's `IdentityDoc`
   stored) and the format ratchet of 2.9 (a refused format teaches nothing).
2. **Cheap test first.** The node computes the list's **new tombstones**: the keys the list marks revoked that the join
   holds as not revoked, and the keys the list marks revoked that the join does not hold, as far as the join has room
   for them under the 1 024-entry cap (in ascending key order). If there is none, the answer is `STALE` with `current`,
   and **no signature is verified**: a replayed old list, or one whose tombstones the node already holds,
   costs a decode and map lookups.
3. **Then the signatures**, under the stored `IdentityDoc`'s keys, `XEdDSA` first and ML-DSA-87 only if that passed (2.5
   step 5), without the version rule. A failure is `INVALID` and teaches nothing.
4. **What changes.** In the transaction of 2.5 step 6, which re-reads the join, the new tombstones are applied: a key
   the join holds is marked revoked; a key it does not hold is added as a revoked entry under the device id the list
   gives it. Nothing else of the stale list is taken: no addition, no device id, no listed key. The bundle and the
   pool of every key that stops being the active holder of its id are purged in the same transaction (2.6), and from
   its commit that key's writes are `DEVICE_NOT_ACTIVE`.
5. **What does not change.** The floor, the stored bytes and what `FetchRecord` serves. The stale list is still
   refused as a record (spec §3.1), and the answer is `STALE` with `current` whether or not a tombstone was learned, so
   the publisher fetches, merges and publishes the next version, as for `CONFLICT`.
6. **At the cap.** A tombstone for a key the join does not hold and has no room for is dropped and is not new. Nothing
   is lost: a join at the cap never adds a key (spec §3.10.4 point 5), so that key can never become active here.

Both orders of arrival of v4 (revokes K) and v6 (lists K, never saw v4):

| Arrival | Node after both | K's bundle and batch writes |
|---|---|---|
| v4, then v6 | floor 4, serves v4, join holds K revoked; v6 refused `CONFLICT` | refused from v4's commit |
| v6, then v4 | floor 6, serves v6, join holds K revoked (learned from the stale v4); K's bundle and pool purged at v4's commit; v4 answered `STALE` | accepted between v6 and v4 (the node has not been told), refused from v4's commit |
| either, then a v8 that lists K | `CONFLICT` | refused |
| either, then the merge v7 | v7 accepted, join holds K revoked | refused |

"Refused throughout" (2.13, spec §7.3 "in either order of arrival") therefore means **from the commit of the first
signed list that revokes K to reach the node, whatever its version**. No node can refuse a key for a revocation it was
never given; the rule guarantees that after it, no list of any version makes K active again on this node.

- **Stored.** Nothing new: the learned tombstones are entries of the join of 2.10 (same 1 024-entry cap, same
  persisted layout, above); the stale list's bytes are not kept.
- **Cost.** A stale list with no new tombstone costs a decode and map lookups (point 2). One with a new tombstone costs at most
  one dual verification, as an accepted write does, within the per-connection bucket of 2.1; once learned, every
  replay of it is cheap. Residual (low): a peer that holds a genuine stale list whose tombstones this node has not
  learned can corrupt its ML-DSA signature and make the node spend one ML-DSA-87 verification per request until any
  valid copy arrives. That is bounded by the same bucket, is the order of cost a new identity's first document already
  has on an open node, and needs no new knob. An unauthenticated peer who fabricates a tombstone (a list with a new
  tombstone and a forged signature) costs the node one `XEdDSA` verification per request, which fails before ML-DSA
  (2.5 step 5): the same cost as a forged higher-version list.
- **Readers.** In the order v6 then v4 the node keeps serving v6, which lists K. Once it holds a list that revokes K
  (here, from the commit of the stale v4; the order table above), it serves no bundle that K signed (2.6), so no new
  session with K starts through this node from then on; until then K is still an active writer here and a bundle that
  K signed may be served. A contact's existing session with K lasts until the contact holds a list that revokes K. The merged v7 closes it: the revoker's device gets `STALE` and merges, and
  revocations propagate with priority (spec §4.7 step 3). Two follow-ups close what remains: the same learning rule on
  the client side (the client version rule of spec §3.10.2 also refuses v4 after v6), **closed by spec §3.10.4 point 6 (code `VerifiedDeviceList::learn_from_stale`)**, and reconciliation that offers a lower
  `DeviceList` to a peer that holds a higher one (O7).

**Revocations carried by a list refused as `CONFLICT`.** A list above the floor can revive one key
and revoke another. The node holds v4, which revokes K and lists J; an owner device that never saw v4 publishes v6,
which lists K and revokes J. v6 is `CONFLICT`; if its revocation of J were dropped with it, J would stay an active
writer on this node until a merged list arrived, which may be never if v6 reached the node by a relay, by replication
or by a bridge and its publisher is offline (the gap the rule above closes for stale lists). So a list
refused as `CONFLICT` **teaches its tombstones, and nothing else**, by the rule for stale lists above:

1. **Which lists.** A `DeviceList` above the floor whose two signatures verified under the stored `IdentityDoc`'s keys
   and that the revival rule refuses. The node answers `CONFLICT` only after both signatures verified, so the
   tombstones come from a list that is already verified: **no signature work is added**, only the
   map lookups of point 2 of the stale rule. A list whose signature fails is `INVALID` before the revival rule is
   asked, and teaches nothing. A list at or below the floor, an equal-version fork included, never reaches the revival
   rule: it is a stale list (above), answered `STALE`, never `CONFLICT`.
2. **What changes.** The list's new tombstones, computed and applied exactly as in points 2, 4 and 6 of the stale rule
   (the same code, the same 1 024-entry cap: a key the join does not hold is added as revoked only while the join has
   room, in ascending key order; a held key is marked revoked and keeps its id), in the transaction of 2.5 step 6,
   against the join that transaction re-read, so two concurrent lists with the same tombstone apply it once. The
   bundle and the pool of every key that stops being the active holder of its id are purged in the same transaction,
   and from its commit that key's writes are `DEVICE_NOT_ACTIVE`. Nothing else of the list is taken: no listed key
   (the key it revives stays revoked), no addition, no device id, no version. The stored join is **not** the received
   list joined with the stored one (the merge that `VerifiedDeviceList::verify` computes), which would take the list's
   additions and its version.
3. **What does not change.** The answer is `CONFLICT`, with no `current` (2.2: `current` comes only with `STALE`),
   whether or not a tombstone was learned, so the publisher still fetches, merges and publishes the next version. The
   floor, the stored bytes and what `FetchRecord` serves do not move, and the list's bytes are not kept. A tombstone
   only adds a revocation: it cannot remove an entry, change a held key's id or make a key active, so a list refused
   as `CONFLICT` cannot be used to remove or replace anything in the join.
4. **Cost.** Nothing new: the first copy costs the dual verification it already cost, plus map lookups. Residual
   (low): the floor never moves past a `CONFLICT` list, so unlike a
   stale list its replay never becomes signature-free, and a peer that holds a copy (lists are public) can make the
   node spend one dual verification per request, bounded by the per-connection bucket of 2.1; the order of cost of the
   stale residual above.

In either order of arrival of v4 and v6 the node ends with K and J revoked: v4 then v6 learns J from the `CONFLICT`
list; v6 then v4 accepts v6 (which revokes J) and learns K from the stale v4. "Refused throughout" above therefore
holds for every signed list the node receives, whatever it answers: accepted, `STALE` or `CONFLICT`.

**What authorization does not give.** A revoked device that still holds the seed can sign a `DeviceList` v+1 and so
re-authorize itself; revocation protects against lost devices that stay locked, not against a thief who has the seed
(the threat model states it, O4; the remedy is a new account). The node cannot tell that device from the owner.

**Linking order.** A new device can write its bundle only after a `DeviceList` that lists its
authentication key is stored. Spec §3.2 step 4 ("the new device publishes its prekeys and the existing one signs the
`DeviceList` v+1") is therefore executed as: the existing device publishes the `DeviceList` v+1 first, then the new
device publishes its bundle. The temporary identity of linking steps 1 and 2 has no `DeviceList`; how the existing
device downloads that bundle is decided by ADR 0025 (open point O3, closed).

**After a linking publication that may have reached a node.** A `DeviceList` v+1 that the existing
device sent for a linking, and whose storage it did not learn (no answer, a transport error, a refusal, a fetch that
does not list the new key), may still be held and served by a node: it is signed by the account, so anyone who holds
its bytes can publish it, and a join never drops an addition (spec §3.10.4 point 3). The device's next own
`DeviceList` is therefore signed above the highest of three versions, the list it kept before sending, the list it
holds and the verified list it fetches, and revokes the key that list offered. It never signs another list at the kept
version (a fork, 2.9) and never publishes the kept bytes again unchanged. The rule, where it applies, and its residuals
are in spec §3.8.9 (A9, "The A9 failure rule") and ADR 0025 §4 (R12, R13). The recovery from the seed lists
its own new key and follows the same principle, adapted because its new profile is that key's only holder: once one of its `DeviceList` requests left the device it keeps the profile, which holds the key and the kept
list, until a verified served list lists the key or revokes it; it revokes the key itself only when another key
carries the same device id or when the user gives the recovery up; and every list it signs afterwards is above the kept version (spec §3.8.9, "The recovery
from the seed after a publication that may have reached a node", and ADR 0025 §4 R17).

### 2.5 Order of checks

Cheap before expensive, no signature work for what a counter refuses, and the same order on every node so the
answers do not depend on the implementation:

1. **Size**, while reading the stream: more than the cap of 2.8 for this message is refused before any decoding.
2. Decode and the canonical-form re-encode check; exact lengths and caps; key forms (spec §3.13.7), **except the
   one-time keys of a prekey batch: here only their length (33 bytes), their count (0 to 100) and their ids' width are
   checked, and the type byte and the curve-point check wait for step 5 (see "Order for a prekey batch" below)**.
   **Every `device_id` field (`DeviceBundle`, `FetchBundleRequest`, `PublishPrekeysRequest`) outside 1 to 127 is refused
   (`INVALID`) here, as a `uint32`, before any conversion to `u8` for a swarm key or a signed message**, so a value
   such as 257 can never wrap to a valid id.
3. Admission and prerequisites (account known or admissible, `DeviceList` stored, writer active).
4. **Version or sequence against the floor, for the three public records**: before the signatures, because the
   ML-DSA-87 verification is the expensive step and the version is public. **For a `DeviceList` at or below the floor,
   this step also computes its new tombstones** (2.4, "Revocations that arrive below the floor"): none means `STALE`
   with no signature work; otherwise steps 5 and 6 run for those tombstones only, and the answer is still `STALE`.
   A list **above** the floor that the revival rule refuses is a second case, found only after step 5 verified it (see
   step 5 and 2.4, "Revocations carried by a list refused as `CONFLICT`").
5. Signatures, over bytes rebuilt from the decoded fields, never over received bytes (spec §3.9.1). **A dual-signed
   record is verified with the `XEdDSA` signature first and the ML-DSA-87 signature only if that one passed**, so the
   expensive check is spent only on a record that already has a valid classical signature (both are still required,
   spec §3.12.6); the order is in `dual_verify` itself, so every verifier of a dual-signed record, node and client,
   follows it. **For the bundle
   and the prekey batch this step comes before the floor check of step 4**, so a peer that cannot sign with the device
   key never learns a floor (2.9, 2.11); the `XEdDSA` check is cheap. **A `DeviceList` above the floor that the revival
   rule then refuses as `CONFLICT` has passed both signatures here, and its new tombstones are applied in step 6 by the
   same code as those of a stale list, with no further signature work** (2.4, "Revocations carried by a list refused as
   `CONFLICT`").
6. Store in one transaction that **re-reads the floor** it just compared against (a concurrent writer cannot slip
   an equal or lower version in between).

**The node write path (code `crates/node/src/records/write_path.rs`, `database.rs`).** How the node does step 6, and
why; it changes no check, no order and no answer of the steps above. There are two paths, because two kinds of record
differ in where the floor lives.

**Path 1: `DeviceList`, `IdentityDoc` and `Profile` (the three stores that call `write_path::publish`).**

1. **Decide outside the locks.** The node reads the account's row on a read connection, without the write lock, and
   runs steps 4 and 5 (floor checks, then signatures) on that snapshot. An answer that needs no write (`STALE`, a
   byte-identical retry, `INVALID`, a refusal) is given there and never takes the write lock. Why: the signature
   checks are the expensive step (2.5 step 5); if they ran inside `BEGIN IMMEDIATE` with the store's mutex held, one
   publisher of records that are expensive to check would keep every other account's writes and fetches waiting.
   Outside the locks, a signature check holds neither the store's mutex nor the database write lock.
2. **Guard inside an `IMMEDIATE` transaction.** A change to store takes the write lock (`BEGIN IMMEDIATE`) and first
   runs the store's guard, on the transaction's own connection. For the `DeviceList` and the `Profile` the guard is
   the race A key re-check (path 2, item 1 (a)). The `IdentityDoc` guard does **not** re-check keys (its row is the
   keys' source, and the snapshot comparison of item 3 covers it); it counts the admitted first documents against
   `max_identities`, under the write lock, so two first documents cannot both take the last place.
3. **Re-decide when the row changed.** Still inside the transaction, the node reads the row again and compares it by
   value with the snapshot. Equal: the decision stands and the change is stored. Different (another write of the
   same account committed between the snapshot and the lock): the node decides again on the row it just read, floor
   checks and signatures included, and stores that answer. Why: the floor, the byte-identical retry test and the
   digest of 2.10 were compared against the snapshot; storing the old decision over a newer row would lower the
   floor (a rollback, 2.9) or replace a newer record with an older one. The stored floor is then the highest, as step
   6 requires. A refused write rolls back when its transaction is dropped.

**Path 2: the device bundle and the prekey batch (`bundle/store.rs`, `publish_bundle` and `publish_prekeys`).** These
have no snapshot and no re-decide. The node looks up the account's keys and the active holder before the lock, checks
the **signature before the lock** (the single `XEdDSA` check of 2.5 step 5, which also comes before the floor check
for these two records), then takes the write lock (`BEGIN IMMEDIATE`) and does the rest inside it: the re-check below,
the floor read, and the `STALE` / byte-identical-retry decision. So a stale bundle or batch, and an identical retry,
are answered inside the `IMMEDIATE` transaction, after the signature check, and do take the write lock; they cost one
`XEdDSA` verification, not an ML-DSA one. Nothing needs deciding again: the signature does not depend on the stored
row, and the floor is read in the same transaction that raises it, so a concurrent writer cannot lower it.

1. **The re-check of the keys and the holder (`bundle/authority.rs`).** The keys of the account and the holder are
   looked up before the lock (a store that held its lock while asking another store would wait for it), so inside the
   transaction the node asks again from the same file, with no signature work (a stored document is decoded, never
   re-verified). (a) **Race A**, the keys the record was verified under are still the stored `IdentityDoc`'s
   (account, identity key and ML-DSA key); an account removed since is `UNKNOWN_ACCOUNT`, one created again with other
   keys is refused as `INVALID`, and nothing is stored. This re-check is made for the `DeviceList` and the `Profile`
   (their guard, path 1) and for the bundle and the batch (here); the `IdentityDoc` has none. (b) **Race B**, for a
   bundle or a batch only, the writer is still the active holder of the device id in the join stored in the same
   file. Why: a removal and re-creation of the account, or a revocation followed by a write of the new holder of the
   same device id, that commits in the window between the lookup and the lock would otherwise let the old, authorized
   write reach the lock last and be stored under keys, or over a row and a floor, that are no longer its own (TOCTOU
   races A and B). The guard triggers of the tables ("no row for an account without
   an `IdentityDoc`") remain the last line on both paths, and their abort is answered `UNKNOWN_ACCOUNT`.

**Reads, on both paths.** Every store opens its file through one helper that creates every table and guard trigger in
one fixed order and gives the store a write connection and a **read-only** connection (`PRAGMA query_only`), each
behind its own mutex. Snapshots, fetches, the join and the key lookup use the read connection and, with WAL, never
wait for a writer. The write connection is taken last, released first, and on path 1 never held while a signature is
checked. `FetchBundle` serves the bundle from the read connection; only the consumption of a one-time prekey (2.6
rule 2) takes the write lock, and it checks the pool again inside that transaction.

Residuals of the PS-370 review, accepted for v1 and stated so that nobody reads them as closed: (i) **the re-decide
verifies under the write lock** (path 1 only; path 2 has no re-decide). It runs only for a write whose first decision
already passed the signature checks and that was overtaken by another write of the same account, so it needs a valid
signer of that account, and it costs one more verification per overtaken write. (ii) **The busy wait holds the store's
writer mutex.** A write that does need the write lock waits for it up to 5 seconds (`BUSY_TIMEOUT`, behind a slow
publisher on another handle or process) with its store's writer mutex held; writes are serialized by SQLite anyway,
and reads do not use that mutex. (iii) **The number of concurrent verifications is bounded by one gate per node (PS-397).** The signatures hold no
lock, so without a bound many requests could verify at once. Every record store takes the same gate at open; a
request takes one permit before its first signature and keeps it through the commit (path 1) or until just before
the write lock (path 2, bundle and prekey batch), and the re-decide of path 1 reuses it, so one request never holds
two. A request that finds every permit taken waits in a bounded FIFO queue and is dropped without an answer when the
queue is full: the stream ends with no bytes, nothing is decided or stored, and the sender may retry. Fetches and
answers that need no signature never take a permit. The values and the cases are in spec section 4.5. One source
prefix may have at most 2 publishes in flight (card PS-399, clamped to the limit, taken in front of the job slot and
the queue, so one prefix cannot fill the queue of the others). Residuals, standing under the user rule of 2026-11-04 (most
security; values per the security-lead picks): (R1) a dropped publish is a dropped revocation, so a revoked key stays
active on that node until the list is sent again; (R2) a publish can also be dropped at the bound of directory jobs
with room in the queue, because a publish that waits for the write lock holds its job until it is stored; (R4) an
attacker with many source prefixes has one share for each, so the global limit and the job bound are the protection
against many prefixes: holding every permit and queue place takes ceil((L + Q) / share) prefixes (34 at the defaults on
8 cores, 640 at the top values), filling the publish job class takes 128, and one /48 holds 256 /56; R4 is permanent and
PS-216 only raises its cost; (R5) clients behind one prefix share one share (R4 and R5 are signed by the user, 2026-11-06). An update to
an identity document verifies the received document first, against the post-quantum key pinned by the stored bytes,
and the stored document only after that, on the same permit, so a forged classical signature costs no ML-DSA check.

**Order for a prekey batch.** A batch carries up to 100 one-time keys, and the form check of a key (type
byte `0x05` and the decompression of the curve point, `curve_public_key`) is the expensive part of its structure: 100
of them cost far more than the one `XEdDSA` verification, and anyone can send a batch. So the node pays for them last:

1. Size (step 1), then decode and the canonical re-encode check, with the cheap structural rules: `device_id` 1 to 127
   as a `uint32`, the node peer id of 1 to 255 bytes, the count 0 to 100, every key exactly 33 bytes and every id a
   `uint32`. These stay first because the signed message is built from them, and a message built from a
   malformed field would not be the exact bytes the device signed.
2. Account and writer (step 3): the `account_id` equals the join's, the `device_id` is the active holder's. Both are
   comparisons on values already decoded; the answers are `INVALID` for another account (the typed `DirectoryError::WrongAccount`, which has no wire code of its own, 2.2) and `DEVICE_NOT_ACTIVE` for another device id; before them, an account with no stored `IdentityDoc` is `UNKNOWN_ACCOUNT` (2.4).
3. **The single `XEdDSA` signature** under the device key of the join, over the message rebuilt from the decoded
   fields with the node's own peer id (2.6 rule 3). A failure is `INVALID`.
4. **The sequence against the floor** (step 4, after the signature for a batch, as above): a sequence below the floor,
   or equal to it with a body that is not byte-identical (the digest of 2.10), is `STALE`; equal with a byte-identical
   body is answered as applied, changing nothing (2.6 rule 3). Neither path checks a key form: the identical retry
   was checked when it was first accepted, and a stale batch is never stored.
5. **Then the key forms**, for every key of the batch, only for a batch that is going to be stored; a key that fails
   is `INVALID`, and the whole batch is refused. Then the pool cap, the duplicate ids and the store (step 6).

In `pigeon-crypto` the verifier is two calls with the node's floor and retry test between them:
`VerifiedPrekeyBatch::verify_signature` (items 2 and 3) and `SignedPrekeyBatch::check_key_forms` (item 5);
`sign_prekey_batch` checks the keys before it signs.

Why this is safe: the signed message and the digest of 2.10 (SHA-256 of the canonical request encoding) hold each
key as the 33 received bytes, so the type byte and the curve point change no signed byte, the checks that fix the
layout stay before the signature, and no key is stored or served unless the signature and the key forms both passed.
A peer without the device key, or one that replays an old batch, costs comparisons and one `XEdDSA` check, never 100
decompressions, which are spent only on a fresh batch signed by the active device key, bounded by the sequence rule and the request limiter; the fixed order gives the same answer on every node (a wrong device, a bad signature and `STALE` each
win over a bad key) and tells a peer that cannot sign nothing about its keys. If the signed message or the digest
ever depends on a parsed key, that parse is part of step 1 again and this order no longer applies.

### 2.6 The device bundle and the one-time prekeys

The bundle is split in two, because its two halves have opposite properties.

**Static part** (`DeviceBundle`): registration id, identity key, the signed prekey, the Kyber prekey. It changes when
the prekeys rotate, it is public, and it can be replicated like a record. spec §3.10.7 keeps the identity from signing it, and that stays. This ADR adds a signature by the **device authentication key** (not the identity), with
the domain `pigeon.device-bundle.v1`, a device-auth-key domain of the spec §3.13.10 list:

```text
pigeon.device-bundle.v1 || account_id (32) || u8 device_id || u64 version (BE) || u32 registration_id (BE)
|| identity_public_key (33) || device_auth_public_key (33)
|| u32 signed_prekey_id (BE) || signed_prekey (33) || signed_prekey_signature (64)
|| u32 kyber_prekey_id (BE) || kyber_prekey (1569) || kyber_prekey_signature (64)
```

Why this signature exists. The libsignal signatures on the two prekeys are made by the identity key, which a revoked
holder of the same device id also has. Without a signature by the device key, a stale or malicious node could serve
the bundle of a revoked holder under a reused device id, and a client that opens a session with the **new** holder's
address (S2) would encrypt to the old holder's keys. With it, the client rebuilds the bytes and verifies the signature
under the key that the verified `DeviceList` makes active for that id, and refuses anything else. The context
binding of spec §3.9.1 is in the bytes: `account_id`, `device_id`, `version`, and the key itself. A device-bound
session (decision S2) starts only from the verified bundle: `initiate_to_device_with_registration_id`
(`crates/crypto/src/session/start.rs`) takes the `VerifiedDeviceBundle` and the optional one-time prekey, and refuses a
bundle verified for another device than the `RemoteDevice` it is given, so a bundle with no device key (generated, or
read from bytes) or one verified for a revoked holder of a reused id cannot start a session that the revoked device
could read.

The node also deletes the bundle and the pool of a key as soon as an accepted `DeviceList` makes that key no longer the active holder of its id, or tombstones learned from a list answered `STALE` or `CONFLICT` do so (2.4), and never serves a bundle whose `device_auth_public_key` is not the active one.

**The purge deletes the bytes and the keys, never the floors.** A key can stop being the active
holder and become it again without a revocation: it is standby while a concurrent key with a larger byte order holds
the id, and active again when that key is revoked (spec §3.10.4 point 4). If the purge also deleted the floors, an
older bundle or batch of that key, signed by it and still valid, could be replayed after the purge and accepted:
the node would serve prekeys the device rotated out (an undeliverable first message, or less forward secrecy than the
current bundle, at a time the replayer picks) or a one-time prekey already served (2.6 rule 1). It is not a
confidentiality break and needs a standby period that only a signed `DeviceList` of the owner creates, but spec §4.5
says "a floor lives as long as the account on the node", a floor dropped with its record is a rollback hole (2.10),
and the price is one small row. So the purge deletes the bundle bytes and the pool keys and **keeps one
floor row per (account, device authentication key)**: the highest accepted bundle `version` and the highest accepted
batch `sequence`, nothing else (no bytes, no digest). Rules: (a) the floor belongs to the **key**, not to the id, so a
new holder of a reused id starts at its own floor and the old holder's floor refuses only the old holder; (b) after a
purge a write at or **below** the kept floor is `STALE`, an equal one included, because there are no stored bytes to
compare with (the "byte-identical" idempotence of 2.9 needs a stored body); a device that comes back learns `current`
after its signature verified (2.5 step 5) and continues above it, inside a window: it signs again at
`max(own, current) + 1` only when `current <= own + 1 024`, where `own` is the highest bundle version (or batch
sequence) it signed under that key, kept durably in the profile (`publication.signed.v1`); above the window, with no
`current`, or with no number above it, the answer is a fault of that node and the device tries the next one (2.9,
"Resend of a signed bundle and batch"); (c) the rows are bounded by the entries of the
account's join, so by 1 024, and only a signed `DeviceList` adds an entry; at about 80 bytes per row the worst case is
under 100 KiB per account, inside the 1 MiB of spec §4.5; (d) they go with the account (removal, 2.10) and with
nothing else; a revoked key's row is kept too (simpler than a rule on the reason, and bounded the same). The node
keeps one row per (account, key) in `crates/node/src/records/device_floors.rs`, and the purge
(`crates/node/src/records/bundle/purge.rs`) deletes only the bundle bytes and the pool keys (5, F7).

**One-time prekeys** are unsigned (ADR 0011 §2.6, bundle list, point 3) and have a different job: each must be handed out **at most
once, to one sender**. Five rules follow.

1. **Custody.** A one-time prekey is held by **exactly one node** and is never replicated, never put into the set
   reconciliation inventory of spec §4.4 and never copied by a bridge node. A device that publishes to several nodes
   publishes a **different** set to each. This is the only way two senders cannot receive the same one (Context, last
   libsignal fact). It refines the word "prekeys" in spec §4.4. How a fetch that arrives at a node without the pool
   reaches the custodian is the swarm card's (open point O1); the four rules below hold wherever the pool is.
2. **Consume on fetch.** `FetchBundle` reads the oldest one-time prekey and deletes it in the **same transaction**
   that decides to hand it out. If the node dies after the commit and before the answer, that prekey is lost, which
   is safe; the opposite order could hand it out twice.
3. **Batches are bound and ordered.** `PublishPrekeys` is signed by the active device key with the domain
   `pigeon.prekey-batch.v1` over

   ```text
   pigeon.prekey-batch.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id
   || u64 sequence (BE) || u8 count || count x (u32 id (BE) || public_key (33))
   ```

   The node peer id binds the batch to one node (as the mailbox proofs do, spec §3.13.10 rows for `pigeon.mailbox-get.v1`),
   so a batch cannot be replayed to another node. It is 1 to 255 bytes; an empty one is refused by the signer and
   the verifier, since it would bind the batch to no node. The `sequence` must be higher than the node's floor for that device.
   A request that repeats the floor with a byte-identical body is answered as applied without changing anything, so the
   device's own retry after a timeout cannot put a consumed key back; any other request at or below the floor is
   `STALE`. Ids already in the pool are not added twice, and two equal ids inside one batch are not refused by the
   decoder: the node stores the id once and counts the rest in `rejected`.
4. **Random ids (requirement for the device code).** A device draws every one-time prekey id at random from
   the 24-bit range with the OS generator, as `generate_prekeys_with_registration_id` does (`MAX_PREKEY_ID`), and never reuses an id it
   still holds or has served. Sequential ids would show a node how many keys the device has made and used, and let an
   id come back after it was served. The node ignores an id already in the pool (counted in `rejected`).
   **The valid ids are `1..=0xFFFFFF`** (`MAX_PREKEY_ID`, public in `pigeon-crypto`). Both ends refuse any other id, whole
   batch and `INVALID`: `sign_prekey_batch` will not sign one, and the node refuses it on receipt, in the key-form step
   of 2.5 (`SignedPrekeyBatch::check_key_forms` checks the ids first, because that costs nothing next to a point
   decompression), with its own range check after it as a second guard that uses the same constant.
5. **A pool cap.** At most `max_one_time_prekeys_per_device` (2.7) per device. Keys that do not fit are not stored and
   counted in `rejected`; nothing is deleted to make room (spec §4.5). A batch of zero keys is valid and answers
   `stored`, which is how a device learns when to refill (it spends one sequence number).

**Without a one-time prekey.** A bundle served without one is a valid libsignal bundle (Context). The first message
then has one property less: without the one-time key the initial message can be replayed (X3DH §4.2); the receiver
refuses the replay through its persisted set of seen base keys (ADR 0011 §2.6, "Replay and delivery order"), so a
replay is not accepted again after a restart or after its state left the session record. Its forward secrecy depends
on how soon the signed prekey is rotated (X3DH §4.6, §4.7; PS-163). That is the cost the user accepted at the limit
(2.7).

Unsigned stays unsigned: a node that swaps a one-time prekey for its own makes the first message undeliverable (the
receiver does not hold the id) and learns nothing; that is the "withhold or swap" case of ADR 0011 §2.6, bundle list, point 3 (which covers both the withheld and the
swapped one-time prekey), a denial of service on first contact that the client answers by trying another node.

### 2.7 One-time prekey rate limit (user decision 2026-10-24)

The values are the user's. A node hands out a one-time prekey, and in the same step spends the allowance, only when
**all** of these hold; otherwise it serves the bundle **without** one and answers success, indistinguishably from an
empty pool (no error, no flag):

| Rule | Default (user) | Meaning |
|---|---|---|
| Per requester, per target device | **10 per hour, burst 5** | A token bucket per (requester, `account_id`, `device_id`): capacity 5, one token regained every 360 s (10 per 3 600 s); a new bucket starts full. |
| Per target device, over all requesters | **200 per hour** | At most 200 one-time prekeys handed out for one (`account_id`, `device_id`) in any sliding window of 3 600 s. |
| The requester is known | | See "requester" below. |
| The pool is not empty | | An empty pool costs no token. |

Both limits are checked before either is charged, so a requester over its own limit cannot burn the target's overall
budget, and nothing is charged for a bundle served without a prekey.

**Requester.** The requester is the **source prefix** of the connection as the connection gate cuts it (PS-128: IPv4
/32, IPv6 /56 by default), **not** the `PeerId`: a `PeerId` costs one key generation, so a limit on it would be
decoration against anybody who wants to drain a target. A connection with no IP source (one the node dialed, or an
address with no IP component) is not given a one-time prekey (fail closed, the rule of PS-128). Users behind one
address share a bucket, which only means a later contact is served without the one-time key. The same holds for
clients that reach a node through one reverse proxy or relay: the node sees the proxy's address, so they all share one
requester prefix (an owner who puts a proxy in front of a node accepts that; the node does not read forwarded-address
headers, which a client could forge). If a gateway ever
forwards a fetch for a client (open point O1), it must carry the client's prefix, or the forwarded fetch is served
without a one-time prekey. Configured peers have no exemption.

**State.** In memory, never persisted; a restart resets it. It is bounded without a new knob: a bucket exists only
after it handed out a key and is dropped once full again (a full bucket carries no information, as in PS-128), so
the table cannot hold more entries than one-time prekeys were handed out in the last 1 800 s (a bucket with all five
tokens spent is full again after 5 x 360 s); the per-target window holds at most 200 timestamps and exists only
for a target served in the last hour. Each entry is paid for with a real one-time prekey of the pool.

**Node configuration** (validated at start-up like the PS-128 values; the node refuses to start with a value outside
its range, with the check on the pair where noted; zero is refused everywhere). The **defaults are the user's**; the
**ranges are the technical director's** safety rails, to be confirmed by the security lead:

| Key | Default | Valid range | Cross-check |
|---|---|---|---|
| `prekey_requester_per_hour` | 10 | 1 to 60 | |
| `prekey_requester_burst` | 5 | 1 to 20 | at most `prekey_requester_per_hour` |
| `prekey_target_per_hour` | 200 | 1 to 1 000 | at least `prekey_requester_per_hour` |
| `max_one_time_prekeys_per_device` | 100 | 1 to 100 | the wire maximum of 2.8 |
| `allow_new_identities` | off | on or off | spec §4.5 |
| `max_identities` | none | at least 1 | required with `allow_new_identities`, forbidden without it; the spec gives no number, so the owner chooses (as `max_mailboxes`). Counts identities that enter through this node, not replicated or bridged ones (O6) |

The security lead confirmed these ranges (review SL-R-PS308 of PS-308, 2026-10-23); the node enforces them in `crates/node/src/records/prekeys/limits.rs`.

The default pool of 100 is half of the hourly overall limit: an attacker with 20 source prefixes empties a pool of
100 at once (20 x burst 5), and from then on every sender gets the bundle without the one-time key until the device
refills. That is the accepted outcome of the decision ("PQXDH still works"), not a defect. The device refills when a
status query or a publish shows `stored` below its own threshold (a client value, not a node value).

### 2.8 Size caps

Every request and response of `/pigeon/directory/0` is at most **65 536 bytes** (64 KiB, spec §4.3), read with a
hard stream limit before decoding (2.5 step 1). Tighter caps per message, so a field cannot use the room of another:

| Message | Cap (encoded bytes) | Why |
|---|---|---|
| `FetchRecordRequest`, `FetchBundleRequest` | 128 | kind or id, 32-byte account id, framing |
| `PublishRecordRequest` | 65 536, and its `record` field at most **65 520** | the whole message is the 64 KiB cap, so the record field is 16 bytes less than `MAX_RECORD_BYTES`; no legal record is that large (below) |
| `FetchRecordResponse` | 65 536, `record` at most 65 520 | same |
| `PublishBundleRequest`, bundle inside `FetchBundleResponse` | 4 096 for the `DeviceBundle` | content is 1 913 bytes (sum of the fields in 2.6); 4 KiB is a round ceiling with room for framing |
| `FetchBundleResponse` | 4 352 | bundle 4 096 plus one one-time prekey and framing, 256 |
| `PublishPrekeysRequest` | 8 192 | 100 keys of at most 45 bytes encoded (4 500), signature and header |
| `ErrorResponse` and the small responses | 128 | |

- **Records.** A record is at most `MAX_RECORD_BYTES` (65 536) by PS-020, and the largest record the structural caps
  allow is far below the message cap: `DeviceList` at 1 024 entries about 45 KB, `Profile` about 42 KB, `IdentityDoc`
  about 23 KB (computed in `crates/proto/src/identity_records/limits.rs`). Each of those must also fit in the 65 520 bytes of the `record` field, so that every record PS-020 accepts can be published and served here. The compile-time checks today hold each against 65 536 (`crates/proto/src/identity_records/limits.rs`) and the field cap at 65 520 (`crates/net/src/directory/caps.rs`); the check against 65 520 is open (PS-404, section 5).
- **One-time prekeys.** At most **100** per `PublishPrekeys` (`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`, a wire constant, checked
  after the size cap) and at most `max_one_time_prekeys_per_device` stored per device (2.7). A one-time prekey is 37
  bytes of content (`u32` id, 33-byte key). 100 is a round number of the order other prekey directories use for a
  batch; it is a decision, not a derived value.
- **Per account.** Worst case stored for one account, all structural caps at their maximum: the three records
  (about 110 KB), 127 bundles of about 2 KB, 127 pools of 100 keys of 37 bytes: **below 1 MiB**. The spec's "space
  limit per identity" (§4.5) needs no new number for this. `max_identities` bounds only the identities that enter
  through this node; the total a node holds, replicated and bridged records included, is bounded by the per-network
  quota of spec §4.4 (open point O6).

The caps of the whole message, the bundle and the batch live with their compile-time checks in one module of `pigeon-proto` (`directory::limits`), like `mailbox_v1::limits`; the caps of the fetch requests, the small responses, the `FetchBundleResponse` and the `record` field are in `pigeon-net` (`crates/net/src/directory/caps.rs`) until PS-404 moves them there (section 5).

### 2.9 Replay and rollback: version floors

The version rule of spec §3.10.2 and spec §3.12.1 AG3 and AG6, made concrete for a node. **A floor is a stored number per
subject that only goes up.**

| Subject | Floor | A new write is accepted when |
|---|---|---|
| `IdentityDoc`, `DeviceList`, `Profile` of an account | the highest accepted `version` of that kind | `version` is above the floor, or equal to it with byte-identical content (idempotent: success, nothing changes). `u64::MAX` has no successor. An equal version with different bytes is `STALE`. |
| Device bundle | the highest accepted `DeviceBundle.version` of that (account, device id, device authentication key) | as above |
| One-time prekey batches | the highest accepted `sequence` of that (account, device id, device authentication key) **on this node** | strictly above, or equal with a byte-identical body (2.6 rule 3) |

**A key carries one device id in the join** (spec §3.10.4 point 3: the entries of one key join to one device id), so a floor
for (account, device id, key) and a floor for (account, key) are the same row; 2.6 and 2.10 write it (account, key).

**The floors of a key survive its purge (2.6).** After the bundle and the pool of a key were deleted,
the floor row is all that is left: a bundle version or a batch sequence at or below it is `STALE`, an equal one too.

- **A stale `DeviceList` still teaches its revocations** (2.4, "Revocations that arrive below the floor"): it is
  refused as a record and the floor does not move, but its verified tombstones join the node's view. So does a higher
  list refused as `CONFLICT` (2.4, "Revocations carried by a list refused as `CONFLICT`"): its verified tombstones join
  the node's view and the floor does not move.
- `STALE` carries `current` only for the public records (the version is public) and, for the bundle and the batch,
  only after the `XEdDSA` signature verified (2.5 step 5).
- A device that lost its counter (restored from a backup), or whose `DeviceList` was refused because another device
  published in between, learns the floor from `STALE` **only up to the version of a verified list the node serves**.
  The `current` of the answer is not signed: a node, or
  anything that can answer for it, could report `u64::MAX - 1` and make the device sign, keep and publish a list at
  `u64::MAX`, which has no successor and locks the account out of every later `DeviceList` (no revocation, no linking,
  no recovery listing). So after `STALE` the device fetches the list the node serves, verifies it fully (both
  signatures under the account's `IdentityDoc` keys, canonical form), joins its devices to the ones it knew and signs
  again above **that list's** version. It signs nothing more on that answer when the node serves no verified list, when
  `current` names a version above the served list, or when the served list is no newer than the floor the device
  already knew (an honest `STALE` means the node holds at least the version just sent, so it serves a list above that
  floor): the linking step (spec §3.8.9, A9) or the recovery step ends, in the code with `StepFourError::StaleNotConfirmed`
  and `RecoveryError::StaleNotConfirmed` (a fetch that fails ends it with its own error; in the linking a node that serves no list ends it with `StepFourError::Sdk`). `current` never raises a
  floor by itself. The number of such rounds is LV15 (spec §3.8.12). A recovery step that ends after its first request
  keeps its new profile and the kept list, so the next list is still signed above the kept version (2.4, "After a
  linking publication that may have reached a node").
- **Format ratchet (AG6).** With each floor the node keeps the record's signing-domain version. Today only `.v1`
  exists; when a `.v2` of a record is accepted for an account, `.v1` of that kind is refused afterwards. The rule and
  its tests belong to PQ-3 (PS-261); this ADR only requires that the stored floor row has room for it.
- **Client-side bundle floor (optional).** A client may keep the highest bundle `version` it saw per (account, device key)
  and refuse a lower one. v1 does not require it: a rolled-back bundle can make a first message undeliverable, not
  readable, and the device-key signature already ties the bundle to the active key (2.6).
- **What a floor does and does not protect.** It keeps an honest node from being rolled back by a replayed old record,
  by a bridge, or by an attacker who recorded traffic. It does not protect against a node that lies or that lost its
  database (a node with no floor accepts the first record it sees: the trust-on-first-use gap of AG6, written down).
  The client floors are the ones that count for a reader: the version rule of spec §3.10.2 and the format ratchet of
  AG6, applied to what it fetched; a client that reaches only a stale node sees a stale list until it reaches a
  current one (spec §4.7 step 1 compares versions on every connect).
- **Residuals of a client that reaches a stale node (two rows; user delegation of 2026-11-07, `SL-M13A` U4 option A,
  security-lead picks; added by the amendment of 2026-11-14 in section 8).** Neither is an escape: the rule that protects a
  client against honest staleness only is rule R3 and its first-send form (spec §3.11.4, R4), no input shape defeats a stated
  bound below, and the single node set of M1 is what the closers widen.
  1. **A stale contact list on the send path (finding F3 of review SL-PS928, option B).** A sender that asks one directory
     node (M1 asks the first intro node of the card that answers; no second node) can be served a `DeviceList` older than
     the contact's current one. The sender then seals for a key the current list revokes, and delivers it. The effect
     is confidentiality: the copy can be read by whoever holds that device's keys, and an inline grant hands that device
     this device's write key. **The bound at the defaults:** per send, at most one copy per device id that the stale list
     shows active (ids 1 to 127, so at most 127 copies); the product path (`Messenger::send` and `accept`) asks for the list once
     per send, and the profile path (`Profile::seal_for_device`, `seal_grant_only_for_device`, `accept_correspondent`) once
     per device address per profile open (spec §3.11.4, R4). Against a node that withholds the newer list or lies, the
     exposure is **unbounded in time**; against an honest stale node it lasts until that node stores the newer list: on the
     product path no send after the node serves it reaches the revoked key, on the profile path the same holds from the next
     open. The attacker needs the keys of a revoked device of the contact, and has to be, or to isolate the sender onto,
     the one directory node a send asks. **Closed by** the second-source fetch of slice S6 of milestone M2 (PS-925, before Gate M2
     (PS-038), which depends on it). **Pins:** `a_stale_node_lets_a_send_reach_a_revoked_key_until_it_serves_the_revoking_list`
     (`messenger` path) and `a_direct_seal_learns_a_newer_list_only_at_the_next_open` (profile path), in
     `crates/sdk/src/profile/first_message/tests/sessions/first_send_after_open/stale_node_send.rs` and `first_send_after_open.rs`.
     **Receive side** (user decision 2026-11-14; R7 row of ADR 0002 §2.10): a message names its sender only when a list a
     node served in this open of the profile confirmed the device, so a restored profile shows no message of a removed
     device as the contact's at a node that serves the revoking list. The same node set is what stays: a node that
     withholds the revoking list, or an honest node that has not stored it, confirms the revoked device at the first fetch
     of the open, and its messages are then shown as the contact's (unbounded in number and time against a withholding
     node; against an honest node until the next product send or accept, or the next open on the profile path, after it
     stores the list). Same closer. Pin:
     `a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_after_a_restore`
     (`first_send_after_open/receive_standing.rs`).
     Marker: signed 2026-11-14 by the security lead under the user's delegation of 2026-11-12.
  2. **Recovery from a stale node row (host of PS-694).** A device that recovers its account from a node that serves
     version `v_s` while the account's current list is `v_cur` takes the **lowest free device id of the list it fetched** and
     signs `v_s + 1` over it. The id can be taken in `v_cur` (a device added after `v_s`), so a current node answers `STALE`,
     `CONFLICT` or `DeviceIdTaken` and the recovered device stays unlisted there; the recovery ends after at most LV15 (spec
     §3.8.12, three) `STALE` rounds. The effect is availability for the recovered device, plus row 1 for the contacts that reach
     only that node. **No revocation is undone where the newer list is held:** the join keeps tombstones, and a list of
     version at most `v_cur` is refused or is a fork that teaches nothing (the contact keeps the key revoked and its rows at 0).
     **Bound at the defaults:** against a node that withholds the newer list, unbounded in time; against an honest node,
     until it serves a list above `v_s + 1` that carries the revocation. When `v_s + 1 == v_cur` the node refuses `v_cur` as
     `CONFLICT` and keeps serving `v_s + 1` until a device of the account signs the join above it (this section, "A device
     that lost its counter"; LV15). The own view of the recovered device catches up at its next own-list fetch from a node
     that holds the newer list; M1 has no product driver of the 15 to 45 minute own-list recheck (spec §3.8.12), so that catch-up is
     event-driven. **Closed by** the card that makes a recovery fetch from more than one node (PS-694, slice M2.6; Gate M2
     depends on it). **Pins:** `a_recovery_from_a_stale_node_takes_the_free_id_of_the_list_it_serves`
     (`crates/sdk/src/recovery/tests/stale_node.rs`; control: a current node leaves the next id),
     `a_list_signed_over_a_stale_node_does_not_undo_a_revocation_a_contact_holds` and
     `a_recovered_list_above_the_held_version_joins_and_keeps_the_revocation` (`first_send_after_open.rs`).
     Marker: signed 2026-11-14 by the security lead under the user's delegation of 2026-11-12.
- **Replay of a signed request.** The records need no nonce: replaying a valid record that is at or below the floor
  does nothing. The bundle is version-bound. The batch is bound to the node, to the device and to a sequence, so a
  captured batch cannot be replayed to the same node (sequence), to another node (peer id) or for another device
  (account and device id are signed).
- **Resend of a signed bundle and batch.** A device that stopped after it signed its bundle and its batch sends the
  same bytes again, which the node answers as already applied (2.6 rule 3, the table above). Every other refusal of
  a resend signs nothing and keeps the record and the profile. The exit from a `STALE` answer (2.6 rule (b), after a
  purge) is the device's: it checks that it is not removed, fetches and verifies the account's `DeviceList` in the
  same call and requires that it lists the key as the active holder of its id, verifies its kept bundle under the
  account keys and that device, and signs the same public content again at `max(own, reported) + 1` (the bound of
  2.6 rule (b); the largest `u64` is never signed). The batch that goes with it is always **new**: new one-time keys
  with new ids (2.6 rules 1 and 4), never the kept public keys, since some may have been served before the purge; its
  count is the kept count, or the room under the cap of held private keys when that is smaller (no room is a batch
  of no keys, which is valid). The record, the counter `publication.signed.v1` and the sealed private keys are
  written in one transaction before the request leaves, and the one-time private keys of the replaced batch are
  retired (the bullet "Retired one-time keys" below). At most one message is signed again per message per call; a
  `STALE` answer to the bytes signed again is the same node fault. One path does it for the linking tail,
  `activate`, `finish` and `resume`. This exit never deletes the first refusal of the next bullet, so a kept node
  that answers `STALE` cannot restart its 24 hours.
- **A publication kept for a node that never returns (exit O1).** The batch is signed for one node (2.6 rule 3), so
  a call at another node is refused with no request, naming the node it was signed for and the time from which it
  moves. The first such refusal is stored once, `publication.first_refusal.v1` (`u8 format (1) || u64 BE Unix
  seconds`, exactly 9 bytes, a time of 1 or later, strict decode), with `put_if_absent`, so a later refusal never
  moves it; the time comes only from the clock the caller injects, and a clock at or before 1970 is refused with
  nothing written. A call at another node at or after the first refusal plus 86 400 seconds (24 hours, spec
  section 1, decision row "Re-sign window and publication exits") checks that the device is not removed, fetches
  and verifies the account's `DeviceList` at that node in the same call and requires that it lists the key as the
  active holder of its id, requires that the kept record is still the one the call read, and signs a fresh batch
  for the node it reached (the peer id of the authenticated connection, never one parsed from the address) at the
  highest batch sequence signed plus 1, with new one-time keys and the count of the `STALE` exit above; the kept
  bundle is sent as it was signed. The record, the counter, the sealed private keys, the retired list and the
  deletion of the first refusal are one transaction, written before the request leaves. The first refusal is also
  deleted in the transaction that finishes the publication and in the one that keeps a new publication. One path
  does it for the linking tail and the recovery.
- **Retired one-time keys.** The one-time private keys of a batch that a move or a `STALE` re-sign replaces are
  retired, never wiped at once: a first message may already have used one. `publication.retired.v1` (`u8 format
  (1) || u16 BE count || count × (u32 BE id || u64 BE stamp)`, ids strictly increasing in `1..=0xFFFFFF`, a count
  from 1 to the cap of held one-time private keys, re-encoded and compared, an empty list is no record) lists them
  at stamp 0 (not yet published), and every write is pruned to the held set read for that write, so it never grows
  past that cap. The transaction that finishes the publication stamps every
  entry at 0 with the finish time, so the 30 days start when the fresh batch is published, never at signing; a later
  move keeps the stamps already set. At every open, after the used ids are recorded, the entries stamped at least
  2 592 000 seconds (30 days, the same spec row) before the clock are removed from the sealed set and from the list
  in one transaction; their `prekey.used.v1` records stay, so a wiped id is never drawn again. A clock set back or
  one that gives no time wipes nothing and the open goes on; a damaged record of either kind fails the call or the
  open with a typed error and is never read as absent. The signed prekey and the Kyber prekey of the kept bundle are
  not retired. `Profile::publication_status` shows the state (pending since, first refusal, the time of the move,
  the next wipe, the number of retired keys) and holds no key, id or batch.
- **The exit of a stuck publication.** A floor more than 1 024 above the highest number the device signed (a profile
  restored from a backup, or a key whose other copy went on) is answered with `ProfileError::PublicationNodeFault`
  and the cause `BeyondWindow`; the other causes (no floor reported, no number above the floor, `STALE` to the bytes
  just signed again) are a node that answers badly and never open the exit. No signature of the profile can answer
  that floor, so the device gives the key up and re-keys under the recovery gate, never by itself: the number a node
  reports is not signed, so one lying node could otherwise steer the user to an exit that drops local data. The
  call, in this order: the gate (the typed seed and the password or presence check); the profile is opened with the
  typed seed; the user's preview must be of this profile (account, device key and device id) and no family of data
  may hold more than it showed (stored contacts, accepted correspondents, write grants, contacts with a session,
  registered mailboxes); a publication must be in progress and the listing confirmed; the kept publication is sent
  again at the node it was signed for, and only the `BeyondWindow` answer to it goes on (a node that takes it, or a
  floor inside the window, ends the call with nothing revoked); the key is revoked through the give-up of the
  recovery (the list of 2.4, signed above everything kept and fetched, the rounds of LV15); and the profile is
  removed only after a verified list that a node serves shows the key revoked. A call whose answer was lost keeps
  the profile and the revocation it kept, signs nothing again, and removes the profile once a served list shows
  the revocation. If the revoking list never reached a node, no served list shows it and the call returns `RevocationNotServed`, keeping the profile: another device of the account revokes the key (or the user recovers on another path and revokes it there), and the same call then removes the profile. The user then recovers on the same path: a new profile, a fresh key and its own floor. The
  counter `publication.signed.v1` is per profile and goes with the file; the floor of a node belongs to the key
  (2.6 rule (a)), so the fresh key signs its bundle at version 1. The revocation holds for every copy of the key,
  including one that published after the backup, which is why the preview says so. No wire, stored-by-node or
  signed layout changes and no new durable record. A lying custodian of the kept publication (the unsigned
  `current`) can make the user wait at most 24 hours from the first refusal at another node, after which a call at
  another node of the account moves the publication there (exit O1 above), so the exit is never the only way on;
  it cannot make the exit run unconfirmed, revoke without the live re-proof, or remove a profile that no served list
  shows revoked.

### 2.10 What a node stores, and for how long

| Item | Stored | Kept until |
|---|---|---|
| The latest accepted `IdentityDoc`, `DeviceList`, `Profile` of an account | the received bytes, unchanged | the node's owner removes the account or the network ends it; **no time-based expiry** (spec §4.5 states it for mailboxes; these records have no lifetime in §3.1). Nothing is deleted to make room: a new account that enters through this node is refused at `max_identities` (replicated and bridged accounts: O6) |
| The floors of each kind, and the join of the accepted `DeviceList`s (2.4) | numbers and a set of up to 1 024 entries, derived (tombstones learned from stale lists and from lists refused as `CONFLICT` included, 2.4) | as long as the account is kept (a floor that is dropped with the record is a rollback hole) |
| The latest `DeviceBundle` of each device id | the received bytes and the writer key | until an accepted `DeviceList`, or tombstones learned from a list answered `STALE` or `CONFLICT` (2.4), make the writer key not the active one for that id (immediate purge; the floor stays, next row), or the account is removed |
| The one-time prekey pool of each device id | id and key of each unserved key, in arrival order; the sequence floor; **the SHA-256 digest of the last accepted batch request body** (a local comparison value, never sent, so it needs no domain), which is what makes the byte-identical retry of 2.6 rule 3 answerable after the keys were served | until the key is handed out (deleted in the same transaction), or the writer key stops being active (purge; the sequence floor stays, next row) |
| The floor row of each device authentication key that ever wrote a bundle or a batch here (2.6) | the highest bundle `version` and the highest batch `sequence`, nothing else; at most one row per entry of the account's join (1 024) | as long as the account is kept; a purge does not delete it |
| Rate-limit buckets and windows | memory only | until full again or an hour old (2.7) |
| The intro queue of each device id (spec §4.5.8; a node holds one only where it holds the device's pool) | the first-message blobs strangers wrote with a single-use ticket of this node (and the fallback messages of contacts without a valid write key), never replicated, counted against an intro storage budget separate from the mailbox quota; the tickets in memory, in the challenge store, with the purpose "intro ticket" | until the device reads and confirms them, or the device key stops being the active holder of its id (purged with the bundle and the pool) |

The node never stores a private key, a password or a seed (spec §4.1), nor a log of who fetched which account. The
existing log rules apply and this protocol adds one: an `AccountId`, a swarm key, a prekey id or a requester prefix
is never written to a log line at info level or above.

### 2.11 What a node learns from fetches (privacy)

- **Reads of the records are public reads.** A node that serves `FetchRecord` learns the swarm key, the kind of record
  (the kind is part of the key), the time, and the requester's IP and prefix. **The request carries the raw 32-byte
  `account_id` (and the device id for a bundle), not only the swarm key** (the node computes the key from it), so every
  node that serves a fetch, and every gateway that forwards one, learns exactly which account was asked for, with
  nothing to guess. So **it learns who looks up whom**, as a gateway learns which mailboxes a client requests (spec
  §4.8, first row). Only the swarm key being a hash protects what is stored; it does not protect the request.
- **A bundle fetch is a stronger signal than a record fetch**: it says "this IP is about to start a session with
  that account's device", at a known time. Signal's directory sees the same. v1 does not hide it (onion routing
  and OHTTP are "not protected in v1", spec §4.8; the adapted sealed sender of milestone M4, card PS-1081, hides the
  sender of a blob from the node, not a bundle fetch). The client lessens it by fetching a bundle only to
  open a session and by caching records.
- **The request never names the requester.** There is no account, no device key and no signature on a fetch, so a
  node learns an IP and a `PeerId`, not an identity. The rate limit uses the prefix, which the node already holds as
  a connection fact; it stores nothing about the requester's identity.
- **The answer reveals no pool state.** An exhausted pool, a rate-limited requester, an unknown requester prefix and
  a device that never published a pool all give the same response shape: a bundle without a one-time prekey.
  `STALE` reveals a floor only to a peer that proved it holds the device key (2.5 step 5).
  "No pool state" means the count of one-time prekeys and the requester's rate state. Whether a node holds a bundle
  for a device is not hidden: a fetch for a device the node does not hold answers `NOT_FOUND`. The `ReserveIntro`
  answer of spec §4.5.8 (a ticket or `DENIED`) therefore shows a prober no more than this answer does.
- **A node that publishes learns** the device's IP and the time of the publication (when a device was linked, when it
  refilled its prekeys), and, from the rate state, how many prekeys were handed out; it learns no key it can use.
- **Not learned:** content and any private key. A fetch or a publication adds no link between a mailbox and an identity
  (it carries no mailbox key). **The mailbox key is not the device authentication key** (user decision
  2026-10-24, spec §4.5.1): each mailbox has its own random key and write key, which appear in no record, and its id
  is the hash of that key, so a node that holds a mailbox's registration and every public record still cannot tell
  which device or account the mailbox belongs to. What can still link them is outside the records: the IP and timing
  of the same client's account-named requests (not protected in v1, spec §4.8), and any request on the same connection,
  which is why a client never sends its own-mailbox requests and its directory requests on one connection (spec §4.5.12, amending ADR 0018 §3.1 item 2). The intro queue of spec §4.5.8 sits next to the
  one-time prekey pool and is named by the account and device by design: a node that serves it learns who writes a first
  message to that device, as it already learns who fetches its bundle (above).

Spec §4.5 carries a short statement of these points and the §4.8 table has a row for them (O5, done).

### 2.12 Strings registered by this ADR (spec §3.13.10 [A14])

Four hash prefixes (2.3) and two device-auth-key signing domains (2.4 and 2.6). **Two are in code, four are designed,
not yet in code.** The two signing domains of the bundle and of the batch, `pigeon.device-bundle.v1` and
`pigeon.prekey-batch.v1`, are defined as `DEVICE_BUNDLE_DOMAIN` and `PREKEY_BATCH_DOMAIN` in
`crates/proto/src/directory.rs` (next to the layouts they sign), and are off the designed list. The four hash prefixes
(`pigeon.identity-doc-key.v1`, `pigeon.device-list-key.v1`, `pigeon.profile-key.v1`, `pigeon.device-bundle-key.v1`)
are still on `DESIGNED_NOT_YET_IN_CODE` in `crates/proto/src/signing_domains.rs`, and the registry table of spec §3.13.10
has their rows with "not yet in code (PS-309)". No code computes a swarm key yet. Card PS-1033 defines the four prefixes in `pigeon-proto` and the SHA-256 builders in `pigeon-crypto` (ADR 0004: only `crypto` names a hash), from a typed `AccountId` and `DeviceId`, so no id outside 1 to 127 is narrowed to a `u8`, with test vectors, and takes them off the designed list; no card computes a swarm key before it.

| String | Bytes | Kind |
|---|---|---|
| `pigeon.identity-doc-key.v1` | 26 | hash prefix |
| `pigeon.device-list-key.v1` | 25 | hash prefix |
| `pigeon.profile-key.v1` | 21 | hash prefix |
| `pigeon.device-bundle-key.v1` | 27 | hash prefix |
| `pigeon.device-bundle.v1` | 23 | signing domain (device auth key) |
| `pigeon.prekey-batch.v1` | 22 | signing domain (device auth key) |

The two signing domains are prefix-free against the other eight domains of both lists (the existing test
`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain` runs over all of them), and the device auth key
signs nothing but registered domains (spec §3.13.10). No new identity-key domain is registered: the identity key signs no new message (spec §3.9.1, §3.10.7).

### 2.13 Tests PS-309 must ship

Each rule above has a test that violates it (spec §7.3, handbook rule on guards):

- Message size: a request one byte over its cap is refused **before** decoding (a counting reader proves no byte
  beyond the cap is read); every cap of 2.8 has a limit-plus-one case; the compile-time checks fail on a planted bad
  constant.
- Canonical form: unknown field, field out of order, explicit default, padded varint.
- Swarm keys: a known-answer vector for each of the four keys (checked with `shasum -a 256`), and a test that two
  objects never share a key.
- Writers: a record with a bad classical signature, with a bad post-quantum signature, with the PQ key swapped (the real classical key next to a foreign PQ key hashes to another account), with an
  `account_id` that is not the hash of the record's key set, a `DeviceList` before the `IdentityDoc`, a bundle from a revoked key, from a
  standby key, from a key not in the list, and with the signature of another device or another account.
- Floors: lower, equal-with-different-bytes, equal-identical (idempotent), `u64::MAX`, a stale batch sequence, a replayed
  batch to another node (different peer id), the device's own retry after a consumed key, and the check order (a stale
  bundle with a bad signature does not reveal `current`).
- Revival (v4 revokes K, v6 lists K and never saw v4; "throughout" as defined in 2.4):
  - **v4 first:** v6 is `CONFLICT`, the floor stays 4 and the join is unchanged (v6 revokes nothing the join lacks);
    K's bundle and batch are `DEVICE_NOT_ACTIVE`; the merge v7 is accepted.
  - **v6 first:** v6 is accepted and K's bundle is accepted (control: the node has not been told); v4 is `STALE` with
    `current` 6, the floor and the served bytes stay v6's, the join holds K revoked, K's bundle and pool are gone in
    the same transaction, K's bundle and batch are then `DEVICE_NOT_ACTIVE` and `FetchBundle` for K's id never
    returns K's bundle; a v8 that lists K is `CONFLICT`; the merge v7 is accepted.
  - **Equal-version fork:** a second, different v6 that revokes K is `STALE` and K is revoked in the join.
  - **Unknown key:** after a v6 from a fork that never listed K, a v4 that revokes K adds K as revoked; a later list
    that lists K is `CONFLICT`.
  - **No signature work without a new tombstone:** a stale list with no new tombstone and a corrupted signature is
    `STALE`, not `INVALID`; with a new tombstone and a corrupted `XEdDSA` or ML-DSA signature it is `INVALID` and
    nothing is learned; a stale list's listed keys and additions are never taken.
  - **Cap:** with the join at 1 024 entries, a stale list whose only tombstone is an unknown key is `STALE` without
    signature work; one that revokes a known key is learned.
  - **Stale list that lists K active:** a stale list that lists K active while the join holds K revoked, with no new
    tombstone, is `STALE` (not `CONFLICT`) with no signature work (counting verifier).
  - **Refused format:** a stale list in a refused signing-domain format teaches nothing (2.4 point 1, the format
    ratchet of 2.9).
  - **Replay after learning:** after a tombstone is learned, a replay of the stale list is signature-free (counting
    verifier), and the learned tombstone survives a restart (persisted join).
  - **Unknown-key tombstone under a held id:** an unknown-key tombstone under a device id held by an active key does
    not change the active holder.
  - **Concurrent stale lists:** two concurrent stale lists with the same new tombstone: it is applied once, because
    the transaction of 2.5 step 6 re-reads the join.
  - **Planted-bug control:** with the stale path answering `STALE` before the tombstone test (no learning from stale
    lists), the "v6 first" test fails.
- Lists refused as `CONFLICT` (2.4 "Revocations carried by a list refused as `CONFLICT`"; v4 revokes
  K and lists J, v6 lists K and revokes J). Tests tagged (crypto) are PS-342's, in `pigeon-crypto` (`device_join`, on
  `DeviceListJoin::accept`); tests tagged (node) are PS-309's (a node answer, a purge or a transaction):
  - **Revives one, revokes another (crypto):** after v4, v6 is refused as reviving K and J is revoked in the join
    afterwards; K stays revoked; the join's version (the floor) stays 4; the merge v7 is accepted.
  - **Revives one, revokes another (node):** after v4, v6 is answered `CONFLICT` with no `current`; the floor and the
    served bytes stay v4's; J's bundle and pool are gone in the same transaction, and J's bundle and batch are then
    `DEVICE_NOT_ACTIVE`.
  - **Both orders (crypto):** v4 then v6 and v6 then v4 end with the same revoked set (K and J).
  - **Bad signature teaches nothing (crypto):** v6 with a corrupted `XEdDSA` signature, and v6 with a corrupted
    ML-DSA signature, are refused as an invalid signature, not as a revival, and the join is unchanged.
  - **No extra signature work (crypto):** with a counting verifier, a `CONFLICT` list that teaches a tombstone costs
    exactly the one `XEdDSA` and one ML-DSA-87 verification of a `CONFLICT` list that teaches none; a replay after
    learning is refused as a revival and changes nothing.
  - **Nothing but tombstones (crypto):** a `CONFLICT` list that also lists a key the join does not hold, gives a held
    key another device id, or leaves a held key out, changes none of those: the unknown listed key is not in the join,
    the held keys keep their ids and states, and the version stays.
  - **Unknown-key tombstone (crypto):** a `CONFLICT` list that revokes a key the join does not hold adds it as revoked
    under the list's id, and an active key that holds that id stays its active holder.
  - **Cap (crypto):** with the join at 1 024 entries, a `CONFLICT` list whose only new tombstone is an unknown key is
    refused as a revival and changes nothing; one that revokes a known key is learned.
  - **Equal-version fork (crypto):** a v4' different from the stored v4, which lists K and revokes J, goes to the stale
    path (not a revival) and J is learned there.
  - **Concurrent `CONFLICT` lists (node):** two with the same new tombstone apply it once (the transaction of 2.5
    step 6 re-reads the join).
  - **Order proptest over received lists (crypto):** F4 of section 5; the harness checks the tombstones of every
    received list whose signatures verify, `CONFLICT` lists included, instead of skipping them.
  - **Planted-bug control (crypto):** with the revival refused without applying the tombstones (no learning from
    `CONFLICT` lists), the "revives one, revokes another (crypto)" test and the order proptest (on v4, v6 in that order) fail.
- Prekey batch order (2.5, "Order for a prekey batch"; PS-309 and the crypto follow-up ship them):
  - **Signature before key form:** a batch with a bad key form and a bad signature answers the signature error,
    not the key error (both are `INVALID` on the wire; the typed errors of `pigeon-crypto` differ); a batch with a bad
    key form and a good signature answers the key error.
  - **Device before key form:** a batch with a bad key form and another device id answers `DEVICE_NOT_ACTIVE`.
  - **No key form checked early:** a counting seam, or a timing-free probe, shows that no key form is checked when the
    account, the device or the signature fails.
  - **Stale batch with a bad key:** a batch below the floor, or equal to it with a body that is not byte-identical,
    that carries a key with a bad type byte or a bad curve point, is answered `STALE`, and no key form is checked (a
    counting seam shows zero key-form checks).
  - **Identical retry with a bad key:** a byte-identical retry of an applied batch, with a bad key in it, is answered as
    applied and changes nothing, because the key forms were checked when the batch was first accepted and the retry
    never reaches them.
- One-time prekeys: two fetches never return the same key; consume-on-fetch is in one transaction (a failing store
  hands nothing out); a fetch from a connection with no IP source gets none; no pool, empty pool and rate-limited
  responses are byte-identical in shape; revocation purges the bundle and the pool.
- Rate limit (the user's values): the first 5 fetches of one requester for one device get a key, the 6th does not, one
  is regained after 360 s (injectable clock); a second requester is independent; with enough requesters (more than 13 at
  their own limits) the 201st fetch in an hour gets none and a requester over its own limit does not use up the target's budget; nothing is charged when the
  pool is empty; both limits and the pair checks of 2.7 are validated at start-up, with a zero and an out-of-range
  value refused; a configured peer is not exempt.
- Admission: new identities submitted by a client refused when not allowed and at `max_identities`; an update of a known account is accepted.
- Registry: the six strings are in the lists and the spec §3.13.10 table (the existing registry tests).

## 3. Consequences

- PS-022 can publish an identity: `IdentityDoc` v1, `DeviceList` v1, `DeviceBundle`, `PublishPrekeys`, in that order, and
  another client can start a session from `FetchRecord` + `FetchBundle`.
- The node holds two sorts of state with different rules: public, replicable, self-certifying records and static
  bundles; and a custodial, non-replicated pool of one-time prekeys. A swarm card that replicates "prekeys" must
  exclude the pool (O1).
- Revocation takes effect on a node at once for writes (the bundle and the pool are purged) but a client still has to
  fetch the new `DeviceList`; propagation with priority is spec §4.7 step 3.
- The device must persist two counters per node it publishes to (the bundle `version`, the batch `sequence`) and can
  recover them from `STALE`.
- The one-time prekey limit means that an attacker who can reach a node can degrade first messages to the no-one-time-key
  form for any account, at a cost of 20 source prefixes for a pool of 100 (2.7). The overall 200 per hour is the
  ceiling; the user accepted this.
- `crates/crypto` needs a small API for the node and the client: build and verify the `DeviceBundle` and the batch
  messages with the device auth key; assemble a `PublicBundle` from a static part and an optional one-time prekey (`bundle_wire`
  version 2 makes it optional; `generate_prekeys_with_registration_id` makes one); the join of `DeviceList`s as persistent
  state (follow-ups F1, F2).

## 4. Alternatives rejected

- **New variants in the mailbox protocol.** The mailbox limits are above 64 KiB on purpose until PS-031 and share the
  mailbox request vocabulary and challenge machinery that fetches here do not need. A separate protocol id also lets a
  node floor each independently (spec §3.12.2 V10).
- **A challenge for every authenticated write** (as `Register` does). It adds a round trip and draws on the 16 open
  challenges per peer (spec §4.5), and it does not stop the device's own retry from re-adding a consumed prekey. A
  signed, node-bound sequence does both.
- **Requiring a listed device key to submit `IdentityDoc`, `DeviceList` and `Profile`.** It would stop bridge nodes and
  other relaying clients (spec §4.7), and adds nothing: the record's own signature already decides whether it is the
  owner's.
- **Replicating one-time prekeys.** Two nodes would hand out the same key and the second first-message fails (Context).
  A consume protocol between replicas is a distributed counter for a key that is worth little.
- **Identity-signing the bundle.** Rejected by ADR 0011 §2.6, bundle list (a 3.3 KB dual signature on every refill); this ADR signs
  only the static part, with the device key, 64 bytes.
- **Rate limit by `PeerId`.** Free to mint. By `PeerId` and prefix together would add a second table for no stronger
  bound than the prefix gives.
- **Telling the requester that the limit was hit.** An error would let anyone measure the pool and the limit state
  with one request, and the user decided on serving the bundle without a prekey.
- **Network id in the swarm key.** No gain for anyone who knows the `AccountId` (2.3).
- **One swarm key per account for all three records.** A fetch would return 100+ KB when a client wants a 2 KB
  `IdentityDoc`, and a single key could not hold three independent version floors.

## 5. Open points and follow-ups

- **O1 (network-engineer, swarm card, M2).** How a `FetchBundle` or a `PublishPrekeys` that reaches a non-custodial node
  gets to the custodian (it may route by swarm key alone, so that only the custodian learns the `account_id`, 2.11), and how a gateway forwards the client's prefix for the rate limit. The rules of 2.6 and 2.7
  hold unchanged.
- **O2 (PQ-3, PS-261; PQ-4, PS-262).** The format ratchet and the `min_protocol_version` for `/pigeon/directory/0`.
  spec §3.12.2 has the rows V6 (the two device-auth domains), V7 (the four hash prefixes) and V10 (the protocol
  id).
- **O3 (PS-024).** The bundle of the temporary identity of linking, before any `DeviceList` exists, and the order in
  2.4 ("Linking order"). spec §4.5.8 adds: the node accepts the temporary bundle, and the temporary intro queue's
  key binding with it, only under the identity key whose hash is the temporary `AccountId`; publication of temporary
  bundles is rate-limited per requester prefix; the temporary queue draws on the linking reserve only.
  **Closed by ADR 0025 (Accepted):** the temporary bundle is published and fetched on `/pigeon/mailbox/1`
  (`PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking`), never on this protocol; its layout, signature,
  fingerprint, node checks and lifetime are in spec §3.8.2 to §3.8.5.
- **O4 (PS-306).** The threat-model note about a revoked device that holds the seed (2.4).
- **O5 (done).** Spec §3.1 and §3.2 point to this ADR for the swarm keys; §3.2 and §4.4 name
  the one-time prekey pool as the exception to replication; §4.8 has the rows for the directory fetches.
- **O6 (network-engineer, swarm card, M2).** Intake of records that arrive by replication (spec §4.4) or by a bridge
  (spec §4.7): the "allow new identities" switch and `max_identities` do not apply to them (2.4), so the swarm card
  specifies how the per-network quota of §4.4 bounds the identities and bytes a node accepts that way, and what a node
  does when the quota is full (reject, never evict, as §4.5 says).
- **O7 (network-engineer, swarm card, M2).** Reconciliation of `DeviceList`s (spec §4.4, §4.7) must
  also offer a node's stored list to a peer that holds a higher version, or that answered `CONFLICT`, so the peer
  learns its tombstones (2.4, "Revocations that arrive below the floor"); a "send only if mine is newer" rule would
  leave the peer without the revocation. The receiving node pays no signature work when nothing is new.
- **Caps (PS-404, network-engineer).** The caps of 2.8 still in `pigeon-net` move into `pigeon-proto` `directory::limits`, with a compile-time check that the largest `IdentityDoc`, `DeviceList` and `Profile` the structural caps allow each fit in the 65 520-byte `record` field (2.8).
- **Follow-ups of the stale rule of 2.4**: F4, crypto-engineer: `DeviceListJoin` learns the
  tombstones of a verified stale list (2.4), with an outcome that says "nothing new" before any signature is verified,
  and the order proptest (for every order of arrival of a generated set of signed lists of one account, forks,
  revocations and the merge, after each step no key that a received list revokes is active in the join, and with the
  merge in the set the final join is the same for every order). **"Received" means every list whose two signatures
  verify, whatever the node answers: accepted, `STALE` or `CONFLICT`** (a list refused as `CONFLICT` teaches its
  tombstones, 2.4); a list whose signature fails is not counted, and teaches nothing. Done (PS-322, PS-342). F5,
  security-lead with crypto-engineer: the same rule for contacts (the client version rule also refuses v4 after v6).
  **Closed by spec §3.10.4 point 6** (code and tests: `VerifiedDeviceList::learn_from_stale`, the cap fallback,
  `crates/crypto/tests/it/contact_stale_lists.rs`). F6,
  sdk-engineer, inside PS-024: an owner device that gets `STALE` or `CONFLICT` for a `DeviceList`, or whose join holds
  a tombstone the latest list lacks, publishes the merge v+1.
- **F7 (node-engineer; closed by PS-372).** The floor row of a purged key (2.6, "The purge deletes the bytes and
  the keys, never the floors"): one row per (account, key), not per (account, device id), **updated on every accepted
  write** (the same row, not a second copy for purged keys), deleted with the account and covered by `guard_table`;
  `BundlePurge` deletes only the bundle bytes and the pool keys, in the lent transaction
  (`crates/node/src/records/device_floors.rs`, table `device_floors`; the tests below are in
  `crates/node/src/records/bundle/floor_tests.rs`). Tests: `the_purge_keeps_the_floor_and_deletes_the_bundle_and_the_pool`,
  `a_key_that_is_active_again_refuses_a_bundle_at_or_below_its_old_floor` (K1 v7, a larger key K2 on the same id makes
  K1 standby, K2 revoked, replay of v5 and of v7 is `STALE`, v8 is stored; control without the kept row accepts v5),
  `a_key_that_is_active_again_refuses_a_batch_at_or_below_its_old_sequence`,
  `a_new_holder_of_a_reused_id_starts_at_its_own_floor` (the old holder's floor must not refuse it),
  `removing_an_account_deletes_its_floor_rows`, `floor_rows_are_bounded_by_the_join`.
- **Followups for the producer** (cards): F1, crypto-engineer, 3 points: `DeviceBundle` and batch message builders and
  verifiers, assembly of a `PublicBundle` with an optional one-time prekey, persistent join of `DeviceList`s for the
  node's view. F2, sdk-engineer: device-side counters, refill logic and random one-time prekey ids (2.6 rule 4) in the PS-022 flow (inside PS-022). F3,
  devops-engineer or qa-engineer: an e2e case for the attacks listed in the spec §7.3 amendment (inside PS-022's e2e).

## 6. Sources

- Spec `docs/architecture/v1-design.md` §3.1, §3.2, §4.3, §4.4, §4.5, §4.7, §4.8, §7.3.
- spec §3.9.1, §3.9.3, §3.10 (reasons: ADR 0011); spec §3.12.1 AG2, AG3, AG6, §3.12.2 rows V5 to V10, §3.12.6; spec §3.13.10, [A5], §3.13.7.
- libsignal `b2a5c30f3245c1bcad04b27b1e752a38321c793d`, read in the cargo volume `pigeon-cargo-git`:
  `rust/protocol/src/session.rs` lines 158 to 165 (receiver: `get_pre_key` for a named id; no id is allowed) and 241 to
  260 (sender: the one-time key is optional), `rust/protocol/src/storage/inmem.rs` lines 127 to 133 (`InvalidPreKeyId`),
  `rust/protocol/src/state/bundle.rs`.
- Code: `crates/proto/proto/identity.proto`, `crates/proto/proto/mailbox_v1.proto`, `crates/proto/src/limits.rs`,
  `crates/proto/src/identity_records/limits.rs`, `crates/crypto/src/identity_records/`, `crates/crypto/src/prekeys.rs`, `crates/crypto/src/bundle_wire.rs`
  (layout version 2, one-time key optional), `crates/node/src/node/request_policy.rs`, `crates/node/src/request_limiter.rs`.
- The Signal X3DH specification on a missing one-time prekey (replay of the initial message, dependence on the signed
  prekey): https://signal.org/docs/specifications/x3dh/ (sections 4.2, 4.6 and 4.7).
- User decision of 2026-10-24 on the one-time prekey rate limit (via the producer, card PS-308).

## 7. Compliance with the card

1. Wire messages, swarm keys, writers, caps, version floors: 2.2, 2.3, 2.12, 2.4, 2.8, 2.9.
2. Rate limit with the user's values in validated node configuration: 2.7.
3. Spec §1, §4.5 and §7.3: the spec rows carry these values and point here.

## 8. Amendments

The decision log: each row is one decision on this ADR, oldest first; the parenthesis or the list in a row names
where the rule lives in the body. The inline amendment marks and the superseded wording the rows describe are in git,
commit 79d8b74.

| Date | Card | Change |
|---|---|---|
| 2026-10-24 | PS-310 | **Implementation details, no decision changed.** (a) `crates/proto/proto/directory.proto` is written in full from the sketch of 2.2; `pigeon_proto::directory` has the validated types and codec of `DeviceBundle`, `OneTimePrekey` and `PublishPrekeysRequest` (`PrekeyBatch`), the caps of 2.8 they need in `directory::limits` (4 096, 8 192, 100, with compile-time checks) and the two signing domains of 2.12 (`DEVICE_BUNDLE_DOMAIN`, `PREKEY_BATCH_DOMAIN`); PS-309 adds the other messages, caps and the four swarm-key prefixes. (b) The node peer id of the batch layout (2.6 rule 3) is 1 to 255 bytes; an empty one is refused by the signer and the verifier, since it would bind the batch to no node. (c) The digest of the last accepted batch (2.10) is SHA-256 of the canonical `PublishPrekeysRequest` encoding, which equals the received body; `pigeon-crypto` computes it (`VerifiedPrekeyBatch::body_digest`), because only `crypto` may name a hash (ADR 0004). (d) The node's join of 2.4 is `pigeon_crypto::identity_records::device_join::DeviceListJoin`, persisted as the fixed layout `u8 format 0x01 \|\| account_id (32) \|\| u64 version \|\| u16 count \|\| count x (device_auth_public_key (33) \|\| u8 device_id \|\| u8 state)` in ascending key order (state as in the `DeviceList` layout), read back with every check a received list gets; past the 1 024-entry cap it keeps the contacts' rule (the received revocations applied, nothing added). (e) The revival refusal (`CONFLICT`) is checked after both signatures verified, so only a list the identity signed gets that answer. (f) The `XEdDSA`-first order of 2.5 step 5 is in `dual_verify` itself, so every verifier of a dual-signed record (node and client) follows it. (g) The bundle verifier also requires a canonical scalar (`s < L`) on both identity prekey signatures, so a bundle has one encoding (handbook rule on canonical form). (h) Two equal ids inside one batch are not refused by the decoder; the node stores the id once and counts the rest in `rejected`, as for ids already in the pool (2.6 rules 3 and 4). (i) `generate_one_time_prekeys` draws each id from 1 to `0xFF_FFFF`, never one the device marks as used, with at most 64 draws per key. (j) **What is checked on the Kyber key.** The Kyber prekey of a bundle is checked for its exact length (1 569 bytes) and for the type byte `0x08` (the allow-list of ADR 0012 V8, checked by `pigeon-crypto` itself before libsignal reads the key, so it holds whatever libsignal features are compiled in: `0x0A` is refused), and nothing else: libsignal (`b2a5c30`, `kem.rs` `Key::deserialize`) keeps the bytes as they came and does not range-check the coefficients, so there is no "canonical Kyber form" beyond these two rules. A key with an out-of-range coefficient is stopped by the identity signature on the prekey, which covers its exact bytes, not by the parser. **Closed by PS-785:** `KemPublicKey::from_serialized` (`crates/crypto/src/keys/kem.rs`) now also refuses a key with a packed 12-bit coefficient of 3 329 or more (FIPS 203 section 7.2, spec §3.13.7 "The typed key funnel"), and every Kyber public key of the crate is that type, so a second encoding is refused before the signature is checked. (k) **The device-bound session takes the verified bundle.** `Session::initiate_to_device` takes the `VerifiedDeviceBundle` and the optional one-time prekey instead of a `PublicBundle`, and refuses a bundle verified for another device than the `RemoteDevice` it is given, so a bundle with no device key (generated, or read from bytes) or one verified for a revoked holder of a reused id cannot start a session that the revoked device could read (2.6, "the client refuses anything else") |
| 2026-10-24 | PS-330 | **Cheaper rejection order for a prekey batch (decision, security-lead; no wire or stored value changes).** SL-R-PS310 found that the verifier ran the form check of up to 100 keys (type byte and curve-point decompression each) before the account and device comparisons and before the single signature, so an unauthenticated peer could make a node do 100 point decompressions per request for nothing. 2.5 step 2 now leaves the key forms of a batch out of the structural checks, and a new paragraph "Order for a prekey batch" fixes the order: size, decode and canonical re-encode with the cheap structural rules (device id range, peer id length, count, 33-byte keys), account and device, the one `XEdDSA` signature, then the floor and the byte-identical-retry test, then the key forms (only for a batch to be stored), then the pool cap and the store. The paragraph explains why it is safe: the signed message and the digest of 2.10 contain the received 33 bytes verbatim, so the type byte and the point check change no signed byte; the layout-fixing checks stay before the signature; no key is stored or served unless both the signature and the key forms passed; a replayed old valid batch is answered `STALE` before any key form is checked. Tests that PS-309 and the crypto follow-up must ship: a batch with a bad key form and a bad signature answers the signature error; a batch with a bad key form and a good signature answers the key error; a batch with a bad key form and another device id answers `DEVICE_NOT_ACTIVE`; a stale batch (below the floor, or equal with a different body) with a bad key answers `STALE` and checks no key form; a byte-identical retry with a bad key is answered as applied; a counting seam or a timing-free probe shows that no key form is checked when the account, the device or the signature fails. `pigeon_crypto::prekey_batch::VerifiedPrekeyBatch::verify` today calls `check_key_forms` before the account, device and signature checks and must move it after the signature and after the floor test, which belongs to the node: the verifier is split in two calls, signature first and key forms last, with the node's floor and retry test between them (crypto-engineer follow-up; `sign_prekey_batch` may keep checking before it signs). The spec states no order for the keys of a batch (§4.5, "Who may write", says "canonical form and caps" in general), so it is not contradicted; a clarification sentence for §4.5 is listed for the producer in the card's hand-back |
| 2026-10-24 | PS-318 | **Revocations learned out of order (decision, security-lead).** The version floor of 2.9 refused a `DeviceList` below it before any signature, so a revocation that arrived after a higher list that never saw it was lost until a merged list arrived, which contradicted the revival rule of 2.4 and its test in 2.13 ("in both orders of arrival", "throughout"). The node now learns the tombstones, and only the tombstones, of a verified stale list: new 2.4 paragraph "Revocations that arrive below the floor" (which lists, the cheap test before any signature, what changes and what does not, the cap, both orders, cost and readers), 2.5 step 4, 2.9 (first bullet), 2.10 (join row), 2.13 (revival tests), 5 (O7, F4 to F6). The record is still refused (`STALE`), the floor and the served bytes do not move, nothing new is stored beyond join entries under the existing cap. `DeviceListJoin` (PS-310) needs a new operation for it: follow-up F4 |
| 2026-10-24 | PS-343 | **Lists refused as `CONFLICT` teach their tombstones (decision, security-lead).** SL-R-PS322 found the same gap PS-318 closed for stale lists one step higher: a list above the floor that revives a revoked key (v6 lists K, which v4 revoked) and revokes another (J) was answered `CONFLICT` and its revocation of J dropped, so J stayed an active writer until a merged list arrived, possibly never for a list that came by relay, replication or bridge. That contradicted "refused from the commit of the first signed list that revokes K to reach the node, whatever its version" (2.4). The list's signatures are already verified before `CONFLICT` is answered (PS-310 (e)), so its new tombstones are now applied in the transaction of 2.5 step 6 by the stale rule's code (same cap, same handling of unknown keys and held ids), with no extra signature work: new 2.4 paragraph "Revocations carried by a list refused as `CONFLICT`", the revival paragraph of 2.4, 2.13 (new group of tests, split between PS-342 and PS-309), 5 F4 (stated over every received list whose signatures verify). Unchanged: the answer (`CONFLICT`, no `current`), the floor, the stored and served bytes, the wire, the stored layout; the list's additions, ids and version are not taken, and an equal-version fork still goes to the stale path. Implemented by PS-342 |
| 2026-10-24 | PS-369 | **A key that goes standby and active again keeps its floors (decision, security-lead; behaviour change in the node).** SL-R-PS351 F2: the purge of 2.6 deleted the floors with the bundle and the pool, so after active, standby and active again one older public bundle of the key (signed by it, so still valid) was accepted once. Decision: the purge deletes the bundle bytes and the pool keys and keeps one floor row per (account, key), strictly-above after a purge; floors are per key, not per id. Reasoning, cost (about 80 bytes per join entry, at most 1 024 per account) and the rejected alternative (accept the replay: it gives the replayer a choice of rotated-out prekeys, which undermines the rotation bound of PS-163, and the spec says a floor lives as long as the account) are in the new 2.6 paragraph; 2.9 (key in the floor subject, new paragraph), 2.10 (floor row), 5 (F7, the node card and its tests). The landed node deletes the floors, so F7 is needed before the property holds; no wire or signed byte changes |
| 2026-10-24 | PS-380 | **Node write path recorded; F7 mismatch closed (documentation of landed code, no decision changed; security-lead).** PS-370 landed the write path of the record stores and PS-372 the kept floors. 2.5 gets the paragraph "The node write path", with two paths. Path 1 (`DeviceList`, `IdentityDoc`, `Profile`, through `write_path::publish`): the decision (floors, signatures) on a snapshot outside the locks so that fetches and other accounts are never starved; an `IMMEDIATE` transaction with the store's guard (the key re-check, race A, for `DeviceList` and `Profile`; the admitted-count check for `IdentityDoc`); and, if the row changed, a new decision so the floor cannot roll back. Path 2 (bundle and prekey batch, `bundle/store.rs`): the signature is checked before the lock, then one `IMMEDIATE` transaction re-checks the keys (race A) and the active holder (race B), reads the floor and decides `STALE` or the retry, with no snapshot and no re-decide. Reads of both go through a separate read-only connection. It also records the residuals the PS-370 review left: the re-decide (path 1) verifies under the write lock, the 5 s busy wait holds the store's writer mutex, and concurrent verifications are bounded by PS-381 (open). 2.6 ("Open mismatch") and 5 (F7) are marked closed by PS-372. No wire, stored or signed byte, no order of checks and no answer changes |
| 2026-10-24 | PS-353 | **Wire code for the refusal of a first `IdentityDoc` that does not list the network the node serves (decision, technical-director; additive wire change).** 2.4 named the refusal but gave it no code, and the 2.2 list had none that fits. New `ERROR_CODE_NETWORK_NOT_LISTED = 10` (the numbers 0 to 9 are taken; `crates/proto/proto/directory.proto` has exactly 0 to 9 today, and the owner of PS-353 adds the value there). Why not an existing code: `REGISTRATION_CLOSED` says the owner takes nobody and the client would stop; `INVALID` hides a cause the client can fix itself (add this network to its `IdentityDoc`, publish version + 1, send the first document again) and would be indistinguishable from a bad signature; `QUOTA_EXCEEDED` says the node is full. Wire evolution: allowed inside `/pigeon/directory/0` because it is an added enum member that changes no existing meaning (spec §3.12.1 AG2 and §3.12.2 V10); the 2.2 `ErrorCode` is append-only, and a client of an earlier build reads 10 as `UNSPECIFIED` (the decoder maps an unknown value to it and a test pins that), so it still treats the request as refused. What the code reveals: that the node serves a network the document does not list, which the client already knows from the address it dialed and from the node's published networks (spec §4.2); nothing about any account. Changed: 2.2 (the `ErrorCode` list and a paragraph on adding a code), 2.4 (the `IdentityDoc` row names the code and fixes the order of the three admission refusals: `REGISTRATION_CLOSED`, then `NETWORK_NOT_LISTED`, then `QUOTA_EXCEEDED`, as `judge_document` and the counted guard of `crates/node/src/records/identity_doc/admission.rs` already do). Tests PS-353 must ship: a first document that lists another network only gets code 10 and is not stored; the same document on a node that is closed gets `REGISTRATION_CLOSED`; a document that lists the network on a full node gets `QUOTA_EXCEEDED`, while one that does not list it on a full node gets `NETWORK_NOT_LISTED`; an update of a known account that drops this network is still accepted (2.4, "a leave is learned"); a response with code 10 round-trips through the codec, and a reader that maps unknown values still reads 10 as `UNSPECIFIED`. No stored byte, signed byte, swarm key or other answer changes |
| 2026-10-24 | PS-414 | **One-time prekey id range enforced in the crypto crate (documentation of landed code and a stricter signer; security-lead; no wire or stored value changes).** PS-412 made the node refuse ids outside `1..=0xFFFFFF` but kept its own copy of the bound, and `sign_prekey_batch` and the verifier did not look at ids. Now `MAX_PREKEY_ID` is public in `pigeon-crypto`, the node uses it, `sign_prekey_batch` refuses a batch with an id outside the range (`InvalidKey`), and `SignedPrekeyBatch::check_key_forms` refuses it before the first point decompression. `verify_signature` does not check ids, so a stale batch is still answered `STALE` before any id is read (2.5 order unchanged). Changed: 2.6 rule 4. Tests: `crates/crypto/src/prekey_batch/tests.rs` (signer and verifier refuse 0, 0x1000000 and above; the lowest and highest id pass; the decompression counter does not move for a bad id), plus the node tests of PS-412, which now reach the refusal through the crypto check. |
| 2026-10-24 | PS-485 | **2.11 "Not learned" corrected (documentation, no decision changed; technical-director).** The bullet said that nothing links a mailbox to an identity. The mailbox key is the device authentication key, listed in the public `DeviceList` (spec §3.2), so a node that holds a mailbox's registration knows the device and the account behind it (spec §4.8 as corrected by PS-477; ADR 0011 §2.6). The bullet now says so and keeps what is true: a fetch or a publication carries no mailbox key and adds no link by itself. |
| 2026-10-24 | PS-486 | **The mailbox key is no longer the device key; the intro queue sits next to the pool (decision, technical-director, on the user decisions of 2026-10-24; ADR 0021, Proposed).** 2.11 "Not learned": a mailbox has its own random key and write key in no record, so a node that holds the registration cannot tell the device or the account; what still links (IP and timing, one connection) and the two-connection rule of spec §4.5.12 are stated; the PS-485 wording is superseded. 2.10: a new row for the intro queue of a device (first messages of strangers, admitted by a single-use ticket of this node under a rate limit, never replicated, purged with the bundle and the pool when the key stops being active). No wire, stored or signed byte of this protocol changes: the intro requests ride on `/pigeon/mailbox/1` (spec §4.5.11). Open point O1 (how a request reaches the custodian) now covers the intro queue too |
| 2026-10-25 | PS-592 (ADR 0025, CE-PS592) | O3 closed by ADR 0025 (Proposed): the temporary bundle travels on `/pigeon/mailbox/1`, not on this protocol. No rule of this ADR changes |
| 2026-10-29 | PS-714 (proposed; security-lead review on that card; reviews SL-PS697 and SL-PS715) | **The `STALE` floor and the linking publication failure (decision, technical-director, on the findings of the security lead).** 2.9: a device learns the floor from `STALE` only up to the version of a verified list the node serves; `current` is not signed and never raises a floor by itself; the step ends when the node serves no verified list, reports above it, or serves one no newer than the known floor (the code of PS-697, `crates/sdk/src/linking/existing/step_four/listing.rs`, and PS-715, `crates/sdk/src/recovery/listing.rs`). 2.4 "Linking order": a new paragraph gives the rule of A9 (spec §3.8.9) for a linking publication that may have reached a node (the next own list above the kept, held and fetched versions, revoking the offered key; implemented by PS-710). No wire, stored or signed byte and no node behaviour changes |
| 2026-10-29 | PS-727 (proposed; security-lead review on that card) | **The recovery after a publication that may have reached a node (decision, technical-director).** 2.4 "After a linking publication that may have reached a node" and the 2.9 `STALE` bullet: the recovery keeps its new profile (its own key and the kept list) once one of its `DeviceList` requests left the device, until a verified served list lists that key or revokes it, and signs every later list above the kept version; the rule is in spec §3.8.9 and residual R17 in ADR 0025 §4. Implemented by cards PS-710 and PS-693. No wire, stored or signed byte of this protocol and no node behaviour changes |
| 2026-10-29 | PS-745 (technical-director) | Status line updated 2026-10-29 (PS-745): the condition "moves to Accepted when the security lead approves the card" is met by PS-308 Done. No rule of this ADR changes |
| 2026-10-30 | PS-327 (technical-director; documentation only, no rule, wire or stored value changes) | 2.4 "Readers": the sentence that the node never serves a bundle that K signed holds only once the node holds a list that revokes K, which is what the order table says (between v6 and v4 K is still an active writer). 2.4 table, prekey batch row, and 2.5: the order is signature, then the floor, then key forms for a batch that will be stored, then the pool cap, as the PS-330 paragraph says. 2.5 steps 4 and 5: pointers to the PS-343 paragraph (a list refused as `CONFLICT` teaches its tombstones after step 5). 2.10: the join row names the tombstones learned from lists refused as `CONFLICT`. 2.13: the PS-330 order tests are listed, among them the stale batch with a bad key (`STALE`, no key form checked) and the identical retry with a bad key (answered as applied). Spec §3.1, §4.5 and §7.3 carry the matching sentences |
| 2026-11-05 | PS-738 (sdk-engineer; security-lead holder SL-HOLD-PS738; residual signed by the user 2026-11-04) | **Residual of the resend of a signed bundle and batch (2.6 rules 1 to 3, 2.9).** A device that stopped after it signed its bundle and its batch sends the same bytes again (card PS-738; spec §3.8.9, recovery point 2 case 4), which the node answers as already applied. Two cases have no way out in this version, and both **refuse and sign nothing, keeping the record and the profile**, until card PS-962 (M1.3): (O2) a resent bundle that the node answers `STALE` after a purge (the key was active, then standby while a larger key held the id, then active again, so the node holds a floor above the kept bundle, 2.6 "The purge deletes the bytes and the keys, never the floors"); (O1) a publication pending for a node that never returns, since the batch is signed for one node only (2.6 rule 3) and every other node refuses the resend with `PublicationForAnotherNode`. The device stays listed without a bundle until another of the account's devices revokes it. Signing the kept public content again above the floor reported by the node needs a written bound that this ADR does not have, and PS-962 owns it; no value is invented here. The test `a_stale_answer_to_a_resend_signs_nothing_and_keeps_the_record` pins the refusal. No wire, stored or signed byte of this protocol and no node behaviour changes |
| 2026-11-07 | PS-1023 (technical-director; user decision 2026-11-07) | **Rewrite: the body states only the decision in force (documentation, no rule, wire, stored or signed value changes).** Rules that lived only in the rows above moved into the body, in their wording: PS-310 (b) peer id length (2.6 rule 3), (d) the persisted join (2.4), (f) `XEdDSA` first in `dual_verify` (2.5 step 5), (g) the canonical scalar and (j) with PS-785 the Kyber checks (2.4 table), (h) equal ids in one batch (2.6 rule 3), (k) the device-bound session from the verified bundle, under its current name `initiate_to_device_with_registration_id` (2.6); PS-330 the verifier split (2.5); a pointer to the PS-738 residual (2.9); PS-310 (c) and (i) are already stated by 2.5 ("Why this is safe") and 2.6 rule 4. The tests the rows of PS-330, PS-353, PS-369 and PS-414 list stay in those rows (shipped). Removed: the inline amendment marks and card trail (2.2, 2.4, 2.5, 2.6, 2.9, 2.10, 2.13, 5); the "Unblocks" header line; the superseded rationale "before this amendment", "as before", "the node used to run them", "mismatch closed" (2.4, 2.5, 2.6, 5 F7); the 2.11 sentence on the PS-485 correction, superseded by the PS-486 row; the point sizes of F4, F5, F7; "landed code" for the node (2.4 table). Unified: the `IdentityDoc` row of the 2.4 table on one table row (it was split over several lines, so the table broke); the linking order points to ADR 0025 for O3; the path 1 guard cites path 2 item 1 (a) for race A (it cited an item 2 that does not exist). Kept byte for byte: the 2.2 sketch, every table of 2.3, 2.4 (order of arrival), 2.7, 2.8, 2.9 and 2.12, both signed layouts of 2.6, the PS-370 residual paragraph of 2.5 (R1, R2, R4 and R5; R4 and R5 signed by the user 2026-11-06) and every row above. Shortened: the header "Inputs" to the ADRs and a pointer to section 6, the card trail of section 1, F7 (its rule is in 2.6), O2 and O5 (applied: spec §3.12.2 has the rows V6, V7, V10), section 7 to one line per card criterion; the rationale of 2.5 "Why this is safe" and of the 2.6 purge to the reason in a few sentences (producer decision 2026-11-07), the full argument in git 79d8b74. History in git 79d8b74 |
| 2026-11-07 | PS-1023 (security-lead ruling SL-RULE-PS1023) | **Rulings on the contradictions found by the rewrite (documentation; the code was right in each case; no wire, stored or signed value and no node behaviour changes).** 2.5 batch item 2: a batch for another account is answered `INVALID` (`DirectoryError::WrongAccount` has no wire code, 2.2). 2.6 and 2.10: the purge also runs on tombstones learned from a list answered `STALE` or `CONFLICT`, as 2.4 says and the node does. 2.8: that the largest record fits the 65 520-byte `record` field is a requirement still open (PS-404, section 5), and the caps not yet in `directory::limits` are named where they are. Status and 2.7: the security lead confirmed the 2.7 ranges and the requester definition (SL-R-PS308) and the 2.8 caps (SL-RULE-PS1023). 2.4 bundle row: the Kyber checks of PS-310 (j) and PS-785 confirmed. 2.12: the four swarm-key prefixes are not in code; their builders belong in `pigeon-crypto` and are owned by card PS-1033, not PS-309 |
| 2026-11-07 | PS-1023 (producer ruling on C4 and the C9 card id) | **Stale facts updated (documentation; the code was right).** Section 1 and 2.1: `/pigeon/mailbox/0` is retired; the mailbox protocol is `/pigeon/mailbox/1`, one request and one response per stream; `MAX_REQUEST_BYTES` is in `crates/proto/src/mailbox_v1/limits.rs`. Sections 3 and 6: `bundle_wire` version 2 makes the one-time prekey optional; the mailbox wire file is `crates/proto/proto/mailbox_v1.proto`. 2.12: the swarm keys are card PS-1033 |
| 2026-11-07 | PS-1053 (technical-director TD-PS1053; SL-PS1034-REV INFO) | Context: the unsigned one-time prekeys cite ADR 0011 §2.6, bundle list, point 3 (was "last paragraph"). 2.6 "Unsigned stays unsigned": bundle point 3 covers both the withheld and the swapped one-time prekey. Every citation of a numbered point of ADR 0011 §2.6 names its list (merge list or bundle list). No rule, value or wire text changes |
| 2026-11-08 | PS-1099 (technical-director TD-PS1099; SL-PS1092-REV FU1) | 2.11 bundle-fetch bullet: sealed sender no longer listed as "not protected in v1" (spec §4.8 drops it, spec §1 row of 2026-11-08, card PS-1092); the bullet says the adapted sealed sender of milestone M4 (card PS-1081) hides the sender of a blob from the node, not a bundle fetch. No rule, value or wire change |
| 2026-11-09 | PS-597 (security-lead SL-DEC-PS597; user delegated 2026-11-08: safest, SL pick) | 2.11 "The answer reveals no pool state": one sentence states that "no pool state" means the one-time prekey count and the requester's rate state, and that custody of a bundle is public through the `NOT_FOUND` of a fetch, which reconciles it with spec §4.5.8 (the `ReserveIntro` answer shows no more). No rule, value or wire change |
| 2026-11-11 | PS-962 (sdk-engineer; security-lead holder SL-HOLD-PS962; values: spec section 1, decision row "Re-sign window and publication exits", user decision 2026-11-07) | **The exit from a `STALE` answer to a resend (2.6 rule (b), 2.9 "Resend of a signed bundle and batch").** Closes the O2 case of the 2026-11-05 PS-738 row, which stays in force as the history of the refusal: a device whose resent bundle (or batch) is answered `STALE` signs its kept public content again at `max(own, reported) + 1` when `reported <= own + 1 024`, with a new batch of new one-time keys, once per message per call, after the removed check and a list verified in the same call, in one transaction with the counter `publication.signed.v1` (17 bytes: format 1, highest bundle version signed, highest batch sequence signed, strict decode, raised before the request leaves, bootstrap from the kept record). Beyond the window, with no floor reported or at the largest number, the answer is `ProfileError::PublicationNodeFault`: nothing is signed or written and the next node is tried. Still open and not closed here: (O1) a publication pending for a node that never returns is closed by card PS-1097 (M1.3: another node after 24 hours from the first refusal, the old batch keys kept 30 days after the new batch is published and then wiped, the state shown to the user); (a restored profile) a counter more than 1 024 below the floor of a node is closed by card PS-1098 (M1.3), which gives the stuck key up under the recovery gate and re-keys the device. The tests `a_stale_answer_to_a_resend_after_a_purge_is_signed_again_and_the_node_serves_the_new_bundle_and_a_new_key` (it replaces `a_stale_answer_to_a_resend_signs_nothing_and_keeps_the_record`) and `a_floor_one_above_the_window_is_a_node_fault_that_signs_nothing_and_the_next_resume_sends_the_kept_bytes` pin the exit. No wire, stored-by-node or signed layout and no node behaviour changes |
| 2026-11-14 | PS-1098 (sdk-engineer; security-lead holders SL-HOLD-PS1098 and SL-PRE-PS1098) | **The exit of a publication stuck beyond the re-sign window (2.9 "The exit of a stuck publication"; closes the restored-profile residual of the 2026-11-11 row).** A profile whose resend is answered with a floor above `own + 1 024` is given up under the recovery gate (typed seed plus the gate result, through the existing `RecoveryGiveUp` list operation) and removed only after a verified served list shows its key revoked; the user then recovers on the same path with a fresh key on its own floor (rule (a) of 2.6; `publication.signed.v1` is per profile and goes with the file, so nothing binds the new key). `ProfileError::PublicationNodeFault` carries a public cause, and only `BeyondWindow` opens the exit; the exit is never taken by the refusal, shows a typed preview of what is removed (counts per family, no key or account), refuses a preview of another profile or one older than the data, and proves the refusal again at the kept node before it signs anything. Finding F1 (MEDIUM, unsigned `current`) stays as the residual named in 2.9, closed by PS-1097. No wire, stored-by-node or signed layout, no new list operation and no node behaviour changes |
| 2026-11-14 | PS-1097 (sdk-engineer; security-lead holders SL-HOLD-PS1097, SL-HOLD-PS962 and SL-PRE-PS1097; values: spec section 1, decision row "Re-sign window and publication exits", user decision 2026-11-07) | **The exit of a publication kept for a node that never returns, and retired one-time keys (2.9 "A publication kept for a node that never returns (exit O1)" and "Retired one-time keys").** Closes the O1 case of the 2026-11-05 PS-738 and 2026-11-11 PS-962 rows, which stay in force as history: from 24 hours after the first refusal at another node (`publication.first_refusal.v1`, 9 bytes, stored once) a call at another node, after the removed check and a list verified at that node in the same call, signs a fresh batch for it at the batch sequence plus 1 in one transaction; the one-time private keys of the batch a move or a `STALE` re-sign replaces go to `publication.retired.v1` (pruned to the held ids at every write), are stamped when the replacing publication finishes and are wiped at the first open 30 days after that, their used records kept. Closes the lying-custodian residual of the 2026-11-14 PS-1098 row: such a node forces at most a 24-hour wait, then the move. Still open, LOW (L1): the cap of 100 held one-time private keys equals the default batch, so a moved default batch keeps no room and the new node gets a batch of no keys until the wipe and a refill; card PS-452 (M2.8, refill at or below the threshold) closes it. The tests `at_first_plus_86400_the_batch_moves`, `at_first_plus_86399_the_move_is_refused_and_nothing_is_signed`, `a_list_at_the_new_node_that_revokes_the_key_refuses_before_any_signature`, `retired_keys_are_kept_until_30_days_after_the_finish_and_wiped_then` and `an_o2_resign_retires_the_replaced_batch_at_stamp_0_and_the_finish_stamps_it` pin it. No wire, stored-by-node or signed layout and no node behaviour changes |
| 2026-11-14 | PS-947 (sdk-engineer; security-lead holders SL-HOLD-PS947 and SL-PICK-PS947; user rule of 2026-11-03, delegation of 2026-11-07, user decision of 2026-11-14) | **2.9 gains the two residual rows of a client that reaches a stale node** (a stale contact list on the send path, finding F3 of SL-PS928, with its receive side; recovery from a stale node, host of PS-694), each with its effect, its bound in numbers at the defaults, its closer (PS-925 and PS-694, slice M2.6, before Gate M2), its pins and the marker of the security lead. The rule that narrows row 1 on the profile path is the first send per device address after each profile open (spec §3.11.4, R4; `crates/sdk/src/profile/device_send/first_send.rs`); on the receive side a message names its sender only when a list a node served in this open confirmed the device, so a node that withholds the revoking list is what stays (pin `a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_after_a_restore`). No wire value, stored value or node behaviour changes |
| 2026-11-14 | PS-457 (sdk-engineer; security-lead holder SL-HOLD-PS457) | **2.6 "Without a one-time prekey": a replayed first message is no longer accepted.** The sentence "can be replayed and is accepted" now says that the receiver refuses the replay through its persisted set of seen base keys (the rule is ADR 0011 §2.6, "Replay and delivery order"); forward secrecy without a one-time prekey is unchanged. |
| 2026-11-15 | PS-1180 (technical-director TD-PS1180; spec §1 rows of 2026-11-12 and 2026-11-15) | **References follow the `AccountId` v2 and ML-DSA-87 decisions (documentation; no record layout or swarm key changes):** the self-certification fact and the `IdentityDoc` write check name the key set (`AccountId::of(identity_public_key, pq_key_hash)`, recomputed before any signature, spec §3.13.7, §3.12.6); every ML-DSA-65 reads ML-DSA-87; the `kyber_prekey` comment is `0x0A`. The swarm keys, built from `account_id`, keep their form; their vectors move with the `AccountId` values. |
