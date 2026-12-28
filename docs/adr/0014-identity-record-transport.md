<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0014 — Transport of the identity records, the device bundles and the one-time prekeys

- Status: **Accepted**.
- Builds on: ADR 0011 section 2.6.4 (identity records), ADR 0025 section 10 (devices, bundles), ADR 0009
  section 2.7 (control-plane cap), ADR 0021 section 2.0 and the node guide (mailboxes, quotas, request limits),
  threat model section 2 (what each actor can learn) and section 2.15 (attacks that must fail). The propagation of
  records between networks is not built yet; its design is not published, and the work is planned for milestone M2.9.
- Inputs: ADR 0011 (reasons: ADR 0011 sections 2.1 and 2.6); ADR 0012 section 10.1 AG3 and AG6, section 10.6; ADR 0001 section 2.9.1,
  ADR 0001 section 2.3.1; libsignal at the pin of ADR 0001 section 2.8.1
- Open points and follow-ups: section 5; residual risks: section 6; decision rows: section 8

## 1. Context

The three public records (`IdentityDoc`, `DeviceList`, `Profile`) exist, and the per-device bundle (signed prekey, Kyber
prekey, one-time prekey) is not signed by the identity (ADR 0011). Nothing said how any of it gets to a node, how
another client gets it back, where it is stored, who may write it, or what stops a stranger from draining the one-time
prekeys of a victim. The mailbox protocol (`/pigeon/mailbox/1`) carries `Put`, `Get`, `Challenge` and `Register` of opaque
blobs, keyed by mailbox ids that are not tied to an identity (ADR 0021 section 2.0); no identity can be published on it.

Facts this ADR builds on, each checked in the sources:

- A record is self-certifying. Its dual signature (`XEdDSA` and ML-DSA-87) is made by the identity, `AccountId` commits to
  both identity keys (ADR 0001 section 2.9.1), and the version rule refuses an equal or lower version (ADR 0011). Who submits a
  record therefore adds nothing to its authenticity.
- The bundle is not identity-signed. Only the signed prekey and the Kyber prekey are signed (by libsignal's own
  messages, ADR 0011 (b)). The registration id and the one-time prekeys are unsigned (ADR 0011 section 2.6, bundle list,
  point 3).
- A revoked device that holds the seed has the same identity key. A signed prekey and a Kyber prekey of a revoked holder
  of a device id still carry a valid identity signature. A bundle slot addressed only by (account, device id) is reused
  when the id is reused (ADR 0011).
- libsignal accepts a bundle without a one-time prekey: `process_prekey_bundle` (`rust/protocol/src/session.rs`) sets the
  one-time key only `if let Some(key) = bundle.pre_key_public()?`. The receiving side is not as forgiving: a first
  message that names a one-time prekey id the receiver no longer holds fails with `InvalidPreKeyId` (`session.rs` reads
  the named id from the store; `storage/inmem.rs` refuses a missing one). **So handing the same one-time prekey to two
  senders makes the second first-message undeliverable.**
- A node already has a request policy: a token bucket per connection, the source prefix of a connection, the
  TLS-authenticated `PeerId`, and peers named by `--peer` that skip the rate (values: ADR 0021 section 2.0). The challenge store,
  `MailboxAuth` and `MailboxStore` are ports.
- ADR 0009 section 2.7 caps a control-plane message and the record code already enforces its record cap before the protobuf
  decoder runs (`crates/proto/src/identity_records/limits.rs`).

## 2. Decision

Each subsection 2.N states the decision and its reasons, then, in a block "values and rules" (2.N.1), the values, layouts, orders
and limits of the same topic. Section 8 holds the decision rows of the protocol. The limits that the node applies to every protocol (the connection gate, the request rate) are in ADR 0021 section 2.0 and the node guide; the verification gate is section 2.5.2. Every rule below has a test that violates it, in the crate that enforces it; threat model section 2.15 lists the attacks that must fail.

### 2.1 One new protocol, `/pigeon/directory/0`

A libp2p request-response protocol, one request and one response per stream, the same shape as `/pigeon/mailbox/1`
(ADR 0012 section 10.2 V10: the version is the protocol id, additive fields inside a version only). It is a separate protocol,
not new variants of the mailbox messages, because the mailbox limits are knowingly above the control-plane cap, and this
protocol must stay at or below it; a separate id also lets a client floor each protocol on its own (ADR 0012 section 10.2, row V10). A node serves it next
to the mailbox protocol, behind the same connection gate and the same per-connection request bucket. Configured peers
keep their exemption from the request rate, but not from the one-time prekey limit (2.7). Every message must re-encode
to exactly the received bytes (ADR 0011), so one message has one encoding.

#### 2.1.1 Values and rules

A libp2p request-response protocol, one request and one response per stream, the same shape as `/pigeon/mailbox/1`
(ADR 0012 section 10.2 V10: the version is the protocol id, additive fields inside a version only, a floor in the client's
validated configuration, PQ-4). Protobuf package `pigeon.directory.v0`, file `crates/proto/proto/directory.proto` (the sketch in section 2.2.1 is the contract). It is a separate protocol, not new variants of the mailbox messages: its messages stay at or below the control-plane cap (ADR 0009 section 2.7), and the mailbox limits (`MAX_BLOB_BYTES` in `crates/proto/src/limits.rs`, `MAX_REQUEST_BYTES` in `crates/proto/src/mailbox_v1/limits.rs`) are knowingly above it.

A node is a "prekey directory" (ADR 0021 section 2.0). It serves this protocol next to the mailbox one, behind the same
connection gate and the same per-connection request bucket: every request on a stream of either protocol
spends one token of its connection, and a request over the rate is dropped unanswered. Configured peers (`--peer`)
keep their exemption from the request rate, **except from the one-time prekey limit of section 2.7.1**, which has no
exemption.

Every message of the protocol obeys the canonical-form rule of ADR 0011 section 2.6.4 ("Signed bytes, wire form and the receiver order"): it is accepted only if it re-encodes to
exactly the received bytes (no unknown field, no field out of order, no explicit default, no padded varint).

### 2.2 Messages

Five requests (publish and fetch of a record, publish of a bundle, publish of a prekey batch, fetch of a bundle) and one
error reply. `RecordKind` is a closed list. `ErrorCode` is append-only: a new code is additive and stays inside
`/pigeon/directory/0` because it changes the meaning of no existing one (ADR 0012 section 10.1 AG2 and section 10.2 V10). A reader
refuses a code it does not know (`InvalidField(ErrorCode)`), as the `/pigeon/mailbox/1` reader does, so one response has
one encoding; node and client ship together (ADR 0025 section 9.4; ADR 0012 section 10.1, pre-release amendment: no dual accept). The client
takes such a response as no answer about the request, as it takes any response it cannot decode
(`TransportError::Request`), never as a refusal (section 2.2.1).

There is no challenge round trip. Freshness comes from the versions and the batch sequence (2.9), which also cover the
case a challenge cannot: the device's own retry of a request that was already applied.

#### 2.2.1 Values and rules

```proto
syntax = "proto3";
package pigeon.directory.v0;

// Closed list. A new kind is a new value (never reused), as in ADR 0011 section 2.2, "The rules".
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

// An IdentityDoc, DeviceList or Profile exactly as ADR 0011 section 2.6.4 defines it
// (`pigeon.identity.v1`). `kind` only chooses the decoder; the signature domain is the guard.
message PublishRecordRequest { RecordKind kind = 1; bytes record = 2; }
message PublishRecordResponse { uint64 version = 1; }       // version now stored
message FetchRecordRequest { RecordKind kind = 1; bytes account_id = 2; }   // 32 bytes
message FetchRecordResponse { bytes record = 1; }           // the stored bytes, unchanged

// The static part of a device bundle, signed by the device authentication key (section 2.6.1).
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

// A batch of one-time prekeys, bound to ONE node and to a strictly increasing sequence (section 2.6.1).
message PublishPrekeysRequest {
  bytes account_id = 1;                // 32
  uint32 device_id = 2;                // 1 to 127, checked before any narrowing (section 2.5.1 step 2)
  uint64 sequence = 3;                 // strictly increasing per (account_id, device_id), per node
  repeated OneTimePrekey one_time_prekeys = 4;   // 0 to 100; zero is a status query
  bytes signature = 5;                 // 64, XEdDSA by the active device key, domain pigeon.prekey-batch.v1
}
message PublishPrekeysResponse { uint32 stored = 1; uint32 rejected = 2; }  // stored: total now in the pool

// Fetch-and-consume (section 2.6.1, section 2.7.1).
message FetchBundleRequest { bytes account_id = 1; uint32 device_id = 2; }   // device_id 1 to 127 (section 2.5.1 step 2)
message FetchBundleResponse {
  DeviceBundle bundle = 1;
  OneTimePrekey one_time_prekey = 2;   // absent when none was handed out, whatever the reason
}

enum ErrorCode {
  ERROR_CODE_UNSPECIFIED = 0;
  ERROR_CODE_INVALID = 1;              // a limit, a structure, a key form or a signature failed
  ERROR_CODE_STALE = 2;                // version or sequence not above the floor; `current` says which
  ERROR_CODE_CONFLICT = 3;             // a DeviceList would bring back a revoked key (section 2.4.1)
  ERROR_CODE_UNKNOWN_ACCOUNT = 4;      // a prerequisite record is missing (section 2.4.1)
  ERROR_CODE_DEVICE_NOT_ACTIVE = 5;    // the writer is not the active key of the device id
  ERROR_CODE_NOT_FOUND = 6;
  ERROR_CODE_QUOTA_EXCEEDED = 7;       // nothing is deleted to make room (ADR 0021 section 2.0)
  ERROR_CODE_REGISTRATION_CLOSED = 8;  // the owner does not accept new identities (section 2.4.1)
  ERROR_CODE_INTERNAL = 9;
  ERROR_CODE_NETWORK_NOT_LISTED = 10;  // a client's first IdentityDoc does not list the network this node serves (section 2.4.1)
}
message ErrorResponse { ErrorCode code = 1; uint64 current = 2; }   // current only with STALE
```

**Adding an error code is additive and stays inside `/pigeon/directory/0`.** `ErrorCode` is not a closed list in the
sense of `RecordKind`: its values are only ever added, never renumbered, reused or given a new meaning (ADR 0012 section 10.1 AG2: "a
change is a new ... enum member with a new row"; ADR 0012 section 10.2 V10: "additive fields inside a version only; a new package
version and protocol id for any change of meaning"). A new code changes the meaning of no existing one, so it does not
need `/pigeon/directory/1`. Like every additive field it ships with a reader update (ADR 0012 section 10.2 V10, as in ADR 0025 section 9.4): a
reader refuses a code it does not know (`crates/proto/src/directory/response.rs`, function `error`,
`DirectoryWireError::InvalidField(WireField::ErrorCode)`; test `a_code_this_version_does_not_know_is_refused`), so one
response has one encoding (ADR 0011 section 2.6.4), and node and client ship together (ADR 0012 section 10.1, pre-release amendment: no dual accept).
The client takes that response as no answer about the request, as it takes any response it cannot decode
(`TransportError::Request`), never as a refusal: an answer it cannot read does not say whether the node applied the
request. It goes on as it does when no answer came; for a revocation or a reconcile one fetch decides (ADR 0025 section 10, "A
revocation that no node confirmed"). The code carries no `current` (it comes only with `STALE`).

There is no challenge round trip. Freshness comes from the versions and the sequence (section 2.9.1), which also cover the
case a challenge cannot: the device's own retry of a request that was already applied.

### 2.3 Swarm keys

**Not built yet:** no code computes a swarm key; the work is planned for milestone M2.5b, and section 2.3.1 is its
design.

Every key is SHA-256 of one registered hash prefix and fixed-length inputs, so there is no length prefix and one input
has one encoding. One prefix per object, not one prefix and a kind byte: keys of different kinds can never be confused,
and a new object type is a new string. The prefixes end in `-key`, so none is a prefix of a signing domain. The key
carries no network id: the `IdentityDoc` lists its networks in the clear, so the id would make the key different, not
private. A bundle is located by `AccountId` and device id, not by device key, which a client does not know before it has read the
`DeviceList`; the signature of 2.6 binds the slot to the right key. The one-time prekey pool is the exception to
replication (2.6).

#### 2.3.1 Values and rules (Not built yet)

**Not built yet.** No code computes a swarm key; the work is planned for milestone M2.5b. The text of this block is the design that the swarm-key build follows; it is not a rule that holds today.

Every stored object has a key in the DHT key space of its network's swarm (swarms are not built yet; their design is
not published). All keys here are SHA-256 of one registered hash prefix
and **fixed-length** inputs, so there is no length prefix and one input has one encoding:

| Object | Swarm key |
|---|---|
| `IdentityDoc` | `SHA-256("pigeon.identity-doc-key.v1" \|\| account_id (32))` |
| `DeviceList` | `SHA-256("pigeon.device-list-key.v1" \|\| account_id (32))` |
| `Profile` | `SHA-256("pigeon.profile-key.v1" \|\| account_id (32))` |
| Device bundle (static part and one-time prekey pool) | `SHA-256("pigeon.device-bundle-key.v1" \|\| account_id (32) \|\| u8 device_id)` |

The bundle is located from the `AccountId` and the device id: the records carry no pointer field (ADR 0011 section
2.6.4, "Fields and caps").
The device id is **not** the device key, because a client that wants to message a device id does not know its key
before it has read the `DeviceList`; the binding of the slot to the right key is done by the signature of section 2.6.1, not by
the address.

- One prefix per object, not one prefix and a kind byte: the keys of different kinds can then never be confused, and a
  new object type is a new string (ADR 0012 section 10.1 AG2), as with the handle index keys (ADR 0030 section 1).
- The prefixes are **hash prefixes** in the registry of ADR 0001 section 2.3.1. They end in `-key` so that none is a prefix of a
  signing domain or of another string (`pigeon.profile-key.v1` against `pigeon.profile.v1`), and none is reused for a
  signature. Registered in ADR 0001 section 2.3.1 [A14] and in `crates/proto/src/signing_domains/registry.rs` (section 2.12.1).
- The key does not include a network id: an `IdentityDoc` lists its networks in the clear, each network is its own
  swarm, and the key would only be different, not private, for anybody who knows the `AccountId`.
- In full-replication mode a node holds everything it can; in k-copies mode the key is the DHT position.
  The records and the static bundle are replicated by the swarm rules. The one-time prekey pool is not (section 2.6.1).
  Swarms and their replication are not built yet; their design is not published.

### 2.4 Who may write

The signature is the authorization, not the submitter: the three records are written by **anyone who holds a valid one**
(clients, other devices and bridge nodes relay them, not built yet); requiring a listed device key would stop the relays and
add nothing. A bundle and a prekey batch are written only by the device authentication key that is the active holder of
the device id.

The node's view of the `DeviceList` is the **join** of every list it accepted, not the latest list: an owner device may
publish a higher version that did not see a revocation yet, and the node would then authorize writes by a revoked key. It
refuses a list that lists as not revoked a key the join holds as revoked (`CONFLICT`). A stale list and a `CONFLICT` list
**teach their tombstones**, and nothing else: the version floor refuses a list below it before any signature, which alone
would lose a revocation that reaches the node late (by relay, replication or bridge, from a publisher that is offline).
So from the commit of the first signed list that revokes a key, whatever its version and in whatever order the lists
arrive, the key writes nothing on that node. No node can refuse a key for a revocation it was never given.

A revoked device that still holds the seed can sign a `DeviceList` v+1 and re-authorize itself: revocation protects
against lost devices that stay locked, not against a thief who has the seed (the remedy is a new account; the threat model
states it). A new device writes its bundle only after a `DeviceList` that lists its key is stored, so linking publishes
the list first (ADR 0025 section 10 step 4).

#### 2.4.1 Values and rules

A node answers every write by the first matching row. "Verified" means checked by `pigeon-crypto` (the node may depend
on it, ADR 0004), never by a hand-written check in the node.

| Record | Who may write | What the node checks |
|---|---|---|
| `IdentityDoc` | **Anyone who holds a valid record** (the identity made it; clients, other devices and bridge nodes relay it; relays between networks are not built yet). The signature is the authorization, not the submitter. | Canonical form and caps; the keys canonical (the classical key 33 bytes, the ML-DSA-87 key exactly 2 592 bytes) and `AccountId::of(identity_public_key, pq_key_hash)` equal to `account_id` (ADR 0001 section 2.9.1), recomputed before any signature, so a record whose keys do not hash to its account costs no signature verification (ADR 0012 section 10.6, refusal order); both signatures under the record's own keys; the ML-DSA key equals the one in the stored document, if any (ADR 0012 section 10.6, pinned; a foreign PQ key under the real classical key is already another account); version rule (section 2.9.1). **A first document of an unknown account that a client submits on this protocol** is also subject to the node's admission policy: the owner allows new identities (`REGISTRATION_CLOSED` otherwise), the identity count is below `max_identities` (`QUOTA_EXCEEDED`), and the document lists the network this node serves (`NETWORK_NOT_LISTED` otherwise). The three refusals are answered in the order of the two stages of the node: the two that depend only on the document and the policy first (`REGISTRATION_CLOSED`, then `NETWORK_NOT_LISTED`), the count against `max_identities` last, because it is read under the write lock (section 2.5.1, path 1 item 2). An account that already holds a place on this node, because the node stored a username record of it, is not new: its first document needs no free place and is taken while new identities are off, if it lists the network of the set of stores it is sent to: `public`, or on a connection that named a private network, that one ([ADR 0038 section 2.2](0038-client-access-to-the-networks-of-a-node.md)). The place is looked up by the account id that the document claims, before its keys are checked, so whoever knows the account id can learn that the account holds a place (ADR 0030 section 2.3). A document with several faults gets the first, so every node with the same policy that holds a place for the account, or none, gives the same answer (the rule of section 2.5.1). `max_identities` is the only limit of a node that answers `QUOTA_EXCEEDED` on this protocol, and only to a first `IdentityDoc`: the SDK reports it for that record alone as `SdkError::AccountLimitReached` (beside `SdkError::RegistrationClosed`), and the same code to any other record stays a transport error. It is the word of the node about now; a place can come free, and the kept first records can then be sent again (section 2.9.1). **That switch gates only identities that enter a network through this node.** A record that was admitted at another node and reaches this one by replication or by a bridge (neither is built yet) is not refused by the switch or counted by `max_identities`; its intake is to be bounded by a per-network quota of the swarm design, which is not published yet (section 5, O6). An update of a known account is accepted whatever networks it lists, so that a leave is learned. |
| `DeviceList` | Anyone who holds a valid record (same reason). | The account has a stored `IdentityDoc` (`UNKNOWN_ACCOUNT` otherwise: publish the document first); both signatures verified with **that document's** keys, never with a key from an unsigned field (ADR 0011 section 2.6.4, "Which keys verify, the identity conflict, the version rule"); version rule, except that a stale list still teaches its tombstones (below); **no revival** (below). |
| `Profile` | Anyone who holds a valid record. | As for `DeviceList`, without the revival rule. Image bytes are not parsed by the node; only the declared fields are checked. |
| Device bundle (static part) | **The device authentication key that is the active holder of `device_id` in the node's view of the account's `DeviceList`** (`DEVICE_NOT_ACTIVE` otherwise). | `DeviceBundle.device_auth_public_key` is that key; its `XEdDSA` signature verifies over the rebuilt bytes (section 2.6.1); the bundle's identity key equals the stored `IdentityDoc`'s; both prekey signatures verify under that identity key, each with a canonical scalar (`s < L`, one encoding); key forms and lengths; the Kyber prekey, checked by `pigeon-crypto` itself before libsignal reads it: exactly 1 569 bytes, Kyber type byte `0x0A` only (ML-KEM-1024; ADR 0012 V8; `0x08` is refused whatever libsignal features are compiled in), and every packed 12-bit coefficient below 3 329 (FIPS 203 section 7.2, `KemPublicKey::from_serialized` in `crates/keys/src/kem.rs`), so a second encoding is refused before the signature is checked; version rule. |
| One-time prekey batch | The same key. | In this order (section 2.5.1, "Order for a prekey batch"): signature over the rebuilt, node-bound message (section 2.6.1); sequence rule against the floor; then, only for a batch that will be stored, the key forms; then the pool cap. |

**The node's view of the `DeviceList` is the join, not the latest list.** An owner device may publish a higher version
that did not see a revocation yet (ADR 0011 section 2.6.4, merge list point 4). The node would then authorize writes by a revoked key. So
the node keeps, per account, the join of every `DeviceList` it accepted (the entry-wise join of ADR 0011 section 2.6.4, merge list point 3, computed with the same `pigeon-crypto` code as the contacts' `VerifiedDeviceList::verify(…, Some(&known))`), and
**refuses a new list that lists as not revoked a key the join holds as revoked** (`CONFLICT`: the publisher fetches,
merges and publishes v+1). Under the checkpoint of ADR 0011 section 2.6.4, merge list point 7.5 a key the join's floor revokes (its `added_at` below
the join's floor, listed again under that `added_at`) counts as held revoked, and a newer list is also `CONFLICT` when
its floor is below the served list's, when it omits a tombstone of the served list whose `added_at` is at or above its
own floor (it drops a tombstone without a checkpoint), or when its `compacted_count` is below the served list's. These
three compare with the **served view** (the floor, count and tombstones of the highest accepted list), not with the floor,
count and tombstones the join learned from stale and `CONFLICT` lists, which the publisher cannot fetch; the revival
check reads the whole join (ADR 0011 section 2.6.4, merge list point 7.5). It serves the signed bytes of the highest accepted version, unchanged; the client joins on
its own side. A revoked key is therefore never an active writer on this node once the node holds any signed list
that revokes it, in any order of arrival (ADR 0011 section 2.6.4; threat model section 2.15, "resurrecting a revoked device through a merge"); a list
that revokes it and arrives below the floor counts (next paragraph), and so does a higher list refused as `CONFLICT`
("Revocations carried by a list refused as `CONFLICT`", below).

The join is `pigeon_crypto::identity_records::device_join::DeviceListJoin`, persisted as the fixed layout `u8 format
0x02 || account_id (32) || u64 version || u64 floor || u32 compacted_count || u64 served_floor || u32
served_compacted_count || u16 count || count x (device_auth_public_key (33) || u8 device_id || u8 state || u64
added_at)` in ascending key order. `floor` and `compacted_count` are the join's (the larger of every list it took or
learned from); `served_floor` and `served_compacted_count` are those of the served list. The state is `0x01` listed,
`0x02` a tombstone of the served list, `0x03` revoked by a lesson only (a key the served list does not carry as a
tombstone; a stored value, never on the wire): the served view of the rollback checks above is the two served numbers
and the `0x02` entries. Read back with every check a received list gets, the canonical rules of the checkpoint included
except its two version bounds, which a lesson from a `CONFLICT` list can pass (ADR 0011 section 2.6.4, merge list point 7.1), and with the rules of
the served view: `served_floor` at most `floor` and at most `version`, `served_compacted_count` at most
`compacted_count`, `served_floor` 0 exactly when `served_compacted_count` is 0, the `added_at` of a `0x01` or `0x02`
entry at most `version`, no `0x02` entry below `served_floor` and no `0x03` entry below `floor`. An accepted list
becomes the served view (its tombstones `0x02`, every other revoked entry of the join `0x03`); a lesson marks what it
revokes `0x03` and drops only `0x03` entries below the raised floor, so a tombstone of the served list stays until a
newer accepted list's floor covers it; a stored join of format `0x01`, or one without the checkpoint fields, is corruption, never read.
It is the join under floors of ADR 0011 section 2.6.4, merge list point 7.3, kept canonical under its two floors (row
D22 of ADR 0025 Appendix A); past the 1 024-entry cap it keeps the contacts' rule (the received revocations applied, nothing added).

**Revocations that arrive below the floor.** The floor of section 2.9.1 refuses a `DeviceList` at or below
the stored version before any signature (section 2.5.1 step 4). Alone, that would lose a revocation: the node stores v6 from an owner
device that never saw v4, then v4, which revokes key K, arrives and is `STALE`, and K stays an active writer until a
merged v7 arrives; if the revoker is offline and v4 reached the node only by a relay, by replication or by a bridge,
that may be never. So the node **learns the tombstones of a stale list, and nothing else**:

1. **Which lists.** A `DeviceList` whose version is below the floor, or equal to it with different bytes (a fork that
   picked the same number), after steps 1 to 3 of section 2.5.1 (size, canonical decode, key forms, the account's `IdentityDoc`
   stored) and the format ratchet of section 2.9.1 (a refused format teaches nothing).
2. **Cheap test first.** The node computes the list's **new tombstones**: the keys the list marks revoked that the join
   holds as not revoked, and the keys the list marks revoked that the join does not hold, as far as the join has room
   for them under the 1 024-entry cap (in ascending key order), and the keys the join holds as listed that the list
   omits with an `added_at` below the list's floor (the revocations its floor implies, ADR 0011 section 2.6.4, merge list point 7.6). If there is
   none, the answer is `STALE` with `current`,
   and **no signature is verified**: a replayed old list, or one whose tombstones the node already holds,
   costs a decode and map lookups.
3. **Then the signatures**, under the stored `IdentityDoc`'s keys, `XEdDSA` first and ML-DSA-87 only if that passed (section 2.5.1
   step 5), without the version rule. A failure is `INVALID` and teaches nothing.
4. **What changes.** In the transaction of section 2.5.1 step 6, which re-reads the join, the new tombstones are applied: a key
   the join holds is marked revoked; a key it does not hold is added as a revoked entry under the device id the list
   gives it; the join takes the larger floor and the larger `compacted_count` and drops its tombstones below the floor
   (ADR 0011 section 2.6.4, merge list point 7.6). Nothing else of the stale list is taken: no addition, no device id, no listed key. The bundle and the
   pool of every key that stops being the active holder of its id are purged in the same transaction (section 2.6.1), and from
   its commit that key's writes are `DEVICE_NOT_ACTIVE`.
5. **What does not change.** The floor, the stored bytes and what `FetchRecord` serves. The stale list is still
   refused as a record (ADR 0011 section 2.6.4), and the answer is `STALE` with `current` whether or not a tombstone was learned, so
   the publisher fetches, merges and publishes the next version, as for `CONFLICT`.
6. **At the cap.** A tombstone for a key the join does not hold and has no room for is dropped and is not new. Nothing
   is lost: a join at the cap never adds a key (ADR 0011 section 2.6.4, merge list point 5), so that key can never become active here.

Both orders of arrival of v4 (revokes K) and v6 (lists K, never saw v4):

| Arrival | Node after both | K's bundle and batch writes |
|---|---|---|
| v4, then v6 | floor 4, serves v4, join holds K revoked; v6 refused `CONFLICT` | refused from v4's commit |
| v6, then v4 | floor 6, serves v6, join holds K revoked (learned from the stale v4); K's bundle and pool purged at v4's commit; v4 answered `STALE` | accepted between v6 and v4 (the node has not been told), refused from v4's commit |
| either, then a v8 that lists K | `CONFLICT` | refused |
| either, then the merge v7 | v7 accepted, join holds K revoked | refused |
| a compacted v20 (floor 15, K revoked and dropped), then a v14 that lists K live | v14 answered `STALE`, nothing learned; K stays revoked by the floor (ADR 0011 section 2.6.4, merge list point 7.5) | refused |

"Refused throughout" (threat model section 2.15, "in either order of arrival") therefore means **from the commit of the first
signed list that revokes K to reach the node, whatever its version**. No node can refuse a key for a revocation it was
never given; the rule guarantees that after it, no list of any version makes K active again on this node.

- **Stored.** Nothing new: the learned tombstones and floor are part of the join of section 2.10.1 (same 1 024-entry
  cap, same persisted layout, above); the stale list's bytes are not kept.
- **Cost.** A stale list with no new tombstone costs a decode and map lookups (point 2). One with a new tombstone costs at most
  one dual verification, as an accepted write does, within the per-connection bucket of section 2.1.1; once learned, every
  replay of it is cheap. Residual R7 (section 6) states the corrupted-signature case.
- **Readers.** In the order v6 then v4 the node keeps serving v6, which lists K. Once it holds a list that revokes K
  (here, from the commit of the stale v4; the order table above), it serves no bundle that K signed (section 2.6.1), so no new
  session with K starts through this node from then on; until then K is still an active writer here and a bundle that
  K signed may be served. A contact's existing session with K lasts until the contact holds a list that revokes K. The merged v7 closes it: the revoker's device gets `STALE` and merges, and
  revocations are to propagate between networks with priority (not built yet; the design is not published, and the
  work is planned for milestone M2.9). The client applies the same learning rule (ADR 0011 section 2.6.4, merge list point 6, code `VerifiedDeviceList::learn_from_stale`), since its version rule also refuses v4 after v6. Reconciliation that offers a lower
  `DeviceList` to a peer that holds a higher one is open (section 5, O7).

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
   room, in ascending key order; a held key is marked revoked and keeps its id), in the transaction of section 2.5.1 step 6,
   against the join that transaction re-read, so two concurrent lists with the same tombstone apply it once. The
   bundle and the pool of every key that stops being the active holder of its id are purged in the same transaction,
   and from its commit that key's writes are `DEVICE_NOT_ACTIVE`. Nothing else of the list is taken: no listed key
   (the key it revives stays revoked), no addition, no device id, no version. The stored join is **not** the received
   list joined with the stored one (the merge that `VerifiedDeviceList::verify` computes), which would take the list's
   additions and its version.
3. **What does not change.** The answer is `CONFLICT`, with no `current` (section 2.2.1: `current` comes only with `STALE`),
   whether or not a tombstone was learned, so the publisher still fetches, merges and publishes the next version. The
   floor, the stored bytes and what `FetchRecord` serves do not move, and the list's bytes are not kept. A tombstone
   only adds a revocation: it cannot change a held key's id, make a key active or lower the join's floor (the join takes
   the larger floor, so a list with a lower floor keeps the join's), and a floor it raises drops only tombstones whose
   revocation that floor still carries, so a list refused as `CONFLICT` cannot be used to remove or replace a
   revocation in the join.
4. **Cost.** Nothing new: the first copy costs the dual verification it already cost, plus map lookups. The floor never moves past a `CONFLICT` list, so its replay never becomes signature-free (residual R8 (section 6)).

In either order of arrival of v4 and v6 the node ends with K and J revoked: v4 then v6 learns J from the `CONFLICT`
list; v6 then v4 accepts v6 (which revokes J) and learns K from the stale v4. "Refused throughout" above therefore
holds for every signed list the node receives, whatever it answers: accepted, `STALE` or `CONFLICT`.

**What authorization does not give.** A revoked device that still holds the seed can sign a `DeviceList` v+1 and so
re-authorize itself; revocation protects against lost devices that stay locked, not against a thief who has the seed
(the threat model states it; the remedy is a new account). The node cannot tell that device from the owner.

**Linking order.** A new device can write its bundle only after a `DeviceList` that lists its
authentication key is stored. Step 4 of ADR 0025 section 10 ("the new device publishes its prekeys and the existing one signs the
`DeviceList` v+1") is therefore executed as: the existing device publishes the `DeviceList` v+1 first, then the new
device publishes its bundle. The temporary identity of linking steps 1 and 2 has no `DeviceList`; how the existing
device downloads that bundle is decided by ADR 0025 (section 5, O3, closed).

**After a linking publication that may have reached a node.** A `DeviceList` v+1 that the existing
device sent for a linking, and whose storage it did not learn (no answer, a transport error, a refusal, a fetch that
does not list the new key), may still be held and served by a node: it is signed by the account, so anyone who holds
its bytes can publish it, and a join never drops an addition (ADR 0011 section 2.6.4, merge list point 3). The device's next own
`DeviceList` is therefore signed above the highest of three versions, the list it kept before sending, the list it
holds and the verified list it fetches, and revokes the key that list offered. It never signs another list at the kept
version (a fork, section 2.9.1) and never publishes the kept bytes again unchanged. The rule, where it applies, and its residuals
are in ADR 0025 section 9.9 ("The A9 failure rule") and ADR 0025 section 4 (R12, R13). The recovery from the seed lists
its own new key and follows the same principle, adapted because its new profile is that key's only holder: once one of its `DeviceList` requests left the device it keeps the profile, which holds the key and the kept
list, until a verified served list lists the key or revokes it; it revokes the key itself only when another key
carries the same device id or when the user gives the recovery up; and every list it signs afterwards is above the kept version (ADR 0025 section 9.9, "The recovery
from the seed after a publication that may have reached a node", and ADR 0025 section 4 R17).

### 2.5 Order of checks

Cheap before expensive, no signature work for what a counter refuses, and the same order on every node, so the answers do
not depend on the implementation. A dual-signed record is verified with `XEdDSA` first and ML-DSA-87 only if that passed.
For a bundle and a batch the signature comes before the floor, so a peer that cannot sign with the device key never
learns a floor. For a prekey batch the form check of the one-time keys (type byte and curve point) comes last, only for a
batch that will be stored: a full batch of point decompressions costs far more than the one `XEdDSA` verification and anyone can send
a batch. This is safe because the signed message and the stored digest hold each key as the received 33 bytes, so the
form check changes no signed byte; it is the order of section 2.5.1, so a wrong device, a bad signature and `STALE` each win
over a bad key and a peer that cannot sign learns nothing about its keys.

The write path decides outside the locks and stores in one transaction that re-reads the floor. The signature checks of the
three public records run on a snapshot, holding neither the store's mutex nor the write lock, so one publisher of
expensive records cannot starve the others; if the row changed in between, the node decides again on the row it read, so
an overtaken write cannot lower the floor. For a bundle and a batch the signature is checked before the lock and the keys
and the holder are re-checked inside it (races A and B: the account removed and created again, or the holder revoked and
replaced, between the lookup and the lock).

#### 2.5.1 Values and rules

Cheap before expensive, no signature work for what a counter refuses, and the same order on every node so the
answers do not depend on the implementation:

1. **Size**, while reading the stream: more than the cap of section 2.8.1 for this message is refused before any decoding.
2. Decode and the canonical-form re-encode check; exact lengths and caps; key forms (ADR 0001 section 2.9.1), **except the
   one-time keys of a prekey batch: here only their length (33 bytes), their count (0 to 100) and their ids' width are
   checked, and the type byte and the curve-point check wait for step 5 (see "Order for a prekey batch" below)**.
   **Every `device_id` field (`DeviceBundle`, `FetchBundleRequest`, `PublishPrekeysRequest`) outside 1 to 127 is refused
   (`INVALID`) here, as a `uint32`, before any conversion to `u8` for a swarm key or a signed message**, so a value
   such as 257 can never wrap to a valid id.
3. Admission and prerequisites (account known or admissible, `DeviceList` stored, writer active).
4. **Version or sequence against the floor, for the three public records**: before the signatures, because the
   ML-DSA-87 verification is the expensive step and the version is public. **For a `DeviceList` at or below the floor,
   this step also computes its new tombstones** (section 2.4.1, "Revocations that arrive below the floor"): none means `STALE`
   with no signature work; otherwise steps 5 and 6 run for those tombstones only, and the answer is still `STALE`.
   A list **above** the floor that the revival rule refuses is a second case, found only after step 5 verified it (see
   step 5 and section 2.4.1, "Revocations carried by a list refused as `CONFLICT`").
5. Signatures, over bytes rebuilt from the decoded fields, never over received bytes (ADR 0011 section 2.2, "The rules"). **A dual-signed
   record is verified with the `XEdDSA` signature first and the ML-DSA-87 signature only if that one passed**, so the
   expensive check is spent only on a record that already has a valid classical signature (both are still required,
   ADR 0012 section 10.6); the order is in `dual_verify` itself, so every verifier of a dual-signed record, node and client,
   follows it. **For the bundle
   and the prekey batch this step comes before the floor check of step 4**, so a peer that cannot sign with the device
   key never learns a floor (section 2.9.1, section 2.11.1); the `XEdDSA` check is cheap. **A `DeviceList` above the floor that the revival
   rule then refuses as `CONFLICT` has passed both signatures here, and its new tombstones are applied in step 6 by the
   same code as those of a stale list, with no further signature work** (section 2.4.1, "Revocations carried by a list refused as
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
   checks are the expensive step (section 2.5.1 step 5); if they ran inside `BEGIN IMMEDIATE` with the store's mutex held, one
   publisher of records that are expensive to check would keep every other account's writes and fetches waiting.
   Outside the locks, a signature check holds neither the store's mutex nor the database write lock.
2. **Guard inside an `IMMEDIATE` transaction.** A change to store takes the write lock (`BEGIN IMMEDIATE`) and first
   runs the store's guard, on the transaction's own connection. For the `DeviceList` and the `Profile` the guard is
   the race A key re-check (path 2, item 1 (a)). The `IdentityDoc` guard does **not** re-check keys (its row is the
   keys' source, and the snapshot comparison of item 3 covers it); for a first document from a client it judges the
   admission policy again and counts the places against `max_identities`, under the write lock, so two first documents
   cannot both take the last place, and an account that lost its place after the decision is not taken by a node with new
   identities off.
3. **Re-decide when the row changed.** Still inside the transaction, the node reads the row again and compares it by
   value with the snapshot. Equal: the decision stands and the change is stored. Different (another write of the
   same account committed between the snapshot and the lock): the node decides again on the row it just read, floor
   checks and signatures included, and stores that answer. Why: the floor, the byte-identical retry test and the
   digest of section 2.10.1 were compared against the snapshot; storing the old decision over a newer row would lower the
   floor (a rollback, section 2.9.1) or replace a newer record with an older one. The stored floor is then the highest, as step
   6 requires. A refused write rolls back when its transaction is dropped.

**Path 2: the device bundle and the prekey batch (`bundle/store.rs`, `publish_bundle` and `publish_prekeys`).** These
have no snapshot and no re-decide. The node looks up the account's keys and the active holder before the lock, checks
the **signature before the lock** (the single `XEdDSA` check of section 2.5.1 step 5, which also comes before the floor check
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
checked. `FetchBundle` serves the bundle from the read connection; only the consumption of a one-time prekey (section 2.6.1
rule 2) takes the write lock, and it checks the pool again inside that transaction. A write that needs the write lock
waits for it at most 5 seconds (`BUSY_TIMEOUT`, `crates/node/src/records/database.rs`), holding its store's writer
mutex; reads do not use that mutex. An update to an identity document verifies the received document first, against
the post-quantum key pinned by the stored bytes, and the stored document only after that, on the same permit (section 2.5.2), so a forged classical signature costs no ML-DSA check.

**Order for a prekey batch.** A batch carries up to 100 one-time keys, and the form check of a key (type
byte `0x05` and the decompression of the curve point, `curve_public_key`) is the expensive part of its structure: 100
of them cost far more than the one `XEdDSA` verification, and anyone can send a batch. So the node pays for them last:

1. Size (step 1), then decode and the canonical re-encode check, with the cheap structural rules: `device_id` 1 to 127
   as a `uint32`, the node peer id of 1 to 255 bytes, the count 0 to 100, every key exactly 33 bytes and every id a
   `uint32`. These stay first because the signed message is built from them, and a message built from a
   malformed field would not be the exact bytes the device signed.
2. Account and writer (step 3): the `account_id` equals the join's, the `device_id` is the active holder's. Both are
   comparisons on values already decoded; the answers are `INVALID` for another account (the typed `DirectoryError::WrongAccount`, which has no wire code of its own, section 2.2.1) and `DEVICE_NOT_ACTIVE` for another device id; before them, an account with no stored `IdentityDoc` is `UNKNOWN_ACCOUNT` (section 2.4.1).
3. **The single `XEdDSA` signature** under the device key of the join, over the message rebuilt from the decoded
   fields with the node's own peer id (section 2.6.1 rule 3). A failure is `INVALID`.
4. **The sequence against the floor** (step 4, after the signature for a batch, as above): a sequence below the floor,
   or equal to it with a body that is not byte-identical (the digest of section 2.10.1), is `STALE`; equal with a byte-identical
   body is answered as applied, changing nothing (section 2.6.1 rule 3). Neither path checks a key form: the identical retry
   was checked when it was first accepted, and a stale batch is never stored.
5. **Then the key forms**, for every key of the batch, only for a batch that is going to be stored; a key that fails
   is `INVALID`, and the whole batch is refused. Then the pool cap, the duplicate ids and the store (step 6).

In `pigeon-crypto` the verifier is two calls with the node's floor and retry test between them:
`VerifiedPrekeyBatch::verify_signature` (items 2 and 3) and `SignedPrekeyBatch::check_key_forms` (item 5);
`sign_prekey_batch` checks the keys before it signs.

Why this is safe: the signed message and the digest of section 2.10.1 (SHA-256 of the canonical request encoding) hold each
key as the 33 received bytes, so the type byte and the curve point change no signed byte, the checks that fix the
layout stay before the signature, and no key is stored or served unless the signature and the key forms both passed.
A peer without the device key, or one that replays an old batch, costs comparisons and one `XEdDSA` check, never 100
decompressions, which are spent only on a fresh batch signed by the active device key, bounded by the sequence rule and the request limiter; the fixed order gives the same answer on every node (a wrong device, a bad signature and `STALE` each
win over a bad key) and tells a peer that cannot sign nothing about its keys. If the signed message or the digest
ever depends on a parsed key, that parse is part of step 1 again and this order no longer applies.

#### 2.5.2 The verification limit and its wait queue

**Verification limit and its wait queue.** A node bounds how many record signatures it verifies at once with one gate for the whole node, which every record store takes at open. A request takes one permit before its first signature check and keeps it until the record is stored or refused (path 1), or until just before the write lock (bundle and prekey batch); a re-decide reuses the permit, so one request never holds two and never waits twice. An identity document update verifies the received document first, against the post-quantum key pinned by the stored bytes, and only then the stored document, on the same permit: a forged classical signature stops at the first check and never costs the ML-DSA check of the stored document. A request that finds every permit taken waits in a queue served in arrival order, and is dropped unanswered only when that queue is full: the stream ends with no bytes, never an `INTERNAL` answer, nothing is decided or stored, the sender may retry, and the node logs no error. **Values (node configuration, validated at start-up; zero or out of range refuses to start):** `--max-concurrent-record-verifications` default half of the available parallelism rounded up, at most 64, and 1 when the node cannot tell, range 1 to 256; `--max-queued-record-verifications` default 64, range 1 to 1024, zero refused; `--max-directory-jobs` default 256 per class, range 1 to 2048, which must exceed the limit plus the queue (the top must exceed the tops of the limit and the queue, 256 + 1024 = 1280, or valid pairs could never start; at the top the node spawns up to 4097 blocking threads on demand and holds up to 256 MiB of requests over both classes; the floor of 1 is harmless because the pair check refuses a bound that does not exceed the limit plus the queue). The node allows `2 x jobs + 1` blocking threads, so no job waits in the unbounded queue of the runtime. **What takes a permit.** A publish of any of the five records whose answer needs a signature check: an identity document, a profile or a device list above the stored version; a device bundle or a prekey batch in every case that reaches the signature (a STALE or identical bundle too, because the signature is checked before the version, so the answer does not reveal the stored version); a device list below the stored version only when it carries a tombstone the node has not learned; a device list refused as `CONFLICT` (its verification takes a permit); a lookup of an account's keys that finds none in memory (after a start, after a removal of the account, or when the memory of keys is full), which verifies the stored identity document. **What takes none:** a fetch, ever; a record that does not decode or fails a check before the signature (`INVALID`, a wrong account, a post-quantum key of a wrong form or a changed pinned key); a version at or below the stored one for an identity document or a profile; a byte-identical retry; an unknown account; a writer that is not the active holder of a device; a refusal of a closed or full node; a join, an `active_device` check, a custodian lookup and the verification of a fetched bundle, which check no signature (a join is by the stored bytes, already verified when stored). A fetch and an answer without a permit are served while every permit is held and the queue is full. **Residuals (stated; section 6, R1 and R2):** (R1) a dropped publish includes a revocation, which stays pending until the sender retries; (R2) a publish can also be dropped at the job bound with room in the queue, since one that waits for the write lock holds its job. **Share per source prefix.** A source prefix may have at most `--max-concurrent-publishes-per-prefix` publish requests in flight, counted from the moment the node takes the request until the loop has taken the answer: default 2, clamped to the global limit when the flag is not given (a node with one verification place has a share of 1 and starts), range 1 to the global limit, so zero and a value above the limit refuse to start. The key is the source prefix as the connection gate cut it, never the `PeerId`, which a client picks anew for every connection (ADR 0018 section 1.1): the base prefix (IPv4 /32, IPv6 /56 by default) and, for a native IPv6 source only, its /48 and its /32; an IPv4 source and an IPv6 source that embeds one (IPv4-mapped, 6to4, Teredo, NAT64 well-known prefix) has the one level of its base prefix (ADR 0021 section 2.0, "Source prefix grouping"). A place counts at every level of its source from admission until the loop has taken the answer. The /48 holds at most as many as the base share `q` and the /32 at most `min(4 x q, floor(L / 2))`, never less than `q` (L is `--max-concurrent-record-verifications`): at the default share of 2 a /48 holds 2 publishes in flight and a /32 holds min(8, floor(L / 2)), never fewer than the share, however many connections and reconnects the source makes. Every level is checked before any is charged, a refused publish charges none, and a level that holds nothing has no entry. No flag is added: the two caps are derived from the share and the global limit. A connection with no source (one the node dialed, or a request that outlived its connection) is one shared bucket, not an exemption, and a configured `--peer` has no exemption (the exemption is from the request rate only). The share is taken on the swarm loop in front of the job slot and held by it, so it returns when the loop has taken the answer, on an unwind too: a publish over its share is dropped unanswered with no job slot, no place in the verification queue and no permit (the order is: rate token, share, job slot, permit or queue), a fetch and an unreadable request take none, and closing the connection does not free a place while its job runs: the places count at the /48 and the /32 for the life of their jobs, so a /48 that publishes, closes and reconnects from its next /56 finds its /48 share still held. The share counts requests in flight, not signature checks, so every publish counts against its own prefix: those the rules above answer without a permit (a version at or below the stored one of an identity document or a profile, a byte-identical retry of those, an `INVALID` before the signature) count and never wait for a permit (the rule "never wait for a permit" above stands); those that take a permit (a `STALE` or identical bundle or prekey batch, an `INVALID` at the signature) count the same way and queue like any other publish. The share also bounds how many requests of one prefix run at once on the post-quantum check of the stale key-cache path, which no permit covers. One map per node, built with the stores, counts every service of that node. **Residuals (section 6, R4 and R5):** (R4) many prefixes. The share is per prefix, so an attacker with many prefixes has one share for each and the share does not bound it; the global limit, the queue and the job bound do. The cost: to hold every permit and every queue place an attacker needs ceil((L + Q) / share) prefixes, 34 at the defaults on 8 cores (L 4, Q 64, share 2) and 640 at the top values (L 256, Q 1024); to fill the publish job class (256 at the default) it needs 128 prefixes; each prefix needs a connection of its own, and one IPv6 /48 holds at most 2 publishes in flight and one /32 at most min(8, floor(L / 2)), never fewer than the share, whatever its connections and reconnects, so the first takes 34 /48s in 34 /32s at the defaults (L 4: a /32 holds 2) and 640 /48s in 160 /32s at the top values (L 256: a /32 holds 8), and the second 128 /48s in 128 /32s at the defaults and 1024 /48s in 256 /32s at the top job bound with L 256 (computed). R4 is permanent: a distributed attacker is bounded by the global limit and nothing else. (R5) clients that share one prefix (co-tenants, a reverse proxy, a NAT or a CGNAT that presents many clients as one address) share one share, so a co-tenant can hold the share of its neighbours; at 2, a proxy in front of the node limits all its clients together to 2 publishes in flight, and an operator behind one raises the flag (`docs/guide/node.md`). There is no proportional fix: a key by account is chosen by the attacker and would be an escape. The prefix is the one of the established connection (TCP and QUIC, each after its TLS handshake), which a spoofed source cannot complete; an on-path attacker of a prefix is out of scope.

### 2.6 The device bundle and the one-time prekeys

The bundle is split in two, because its two halves have opposite properties. The **static part** is public and
replicable; this ADR adds a signature by the device authentication key (the identity does not sign it, ADR 0011).
Why: the libsignal signatures on the two prekeys are made by the identity key, which a revoked holder of the same device
id also has, so a stale or malicious node could serve the bundle of a revoked holder under a reused id and a client would
encrypt to the old holder's keys. With the device-key signature the client verifies the bundle under the key the verified
`DeviceList` makes active for that id and refuses anything else; a device-bound session starts only from the verified
bundle.

The node deletes the bundle and the pool of a key as soon as the key is no longer the active holder, but **keeps one floor
row per (account, device authentication key)**: a key can become standby and active again without a revocation, and
without the floor an older, still valid bundle or batch of that key could be replayed after the purge (prekeys the device
rotated out, or a one-time prekey already served). The price is one small row, bounded by the join.

The **one-time prekeys** are unsigned and must be handed out at most once, to one sender. They are held by exactly one node
and never replicated. A fetch consumes one in the same transaction that decides to hand it out (a crash between commit
and answer loses the key, which is safe; the opposite order could hand it out twice). A batch is signed by the active
device key, bound to one node and to a strictly increasing sequence, so it cannot be replayed to another node, and the
device's own retry cannot put a consumed key back. Ids are random (sequential ids would show a node how many keys the
device made and used). The pool is capped and nothing is deleted to make room. A bundle served without a one-time prekey
has one property less: the first message could be replayed (X3DH §4.2), and the receiver refuses the replay through its
persisted set of seen base keys (ADR 0011 section 2.6, "Replay and delivery order"); forward secrecy then depends on how soon the
signed prekey is rotated. A node that swaps a one-time prekey for its own makes the first message undeliverable and learns
nothing (ADR 0011 section 2.6, bundle list, point 3); the client tries another node.

#### 2.6.1 Values and rules

The bundle is split in two, because its two halves have opposite properties.

**Static part** (`DeviceBundle`): registration id, identity key, the signed prekey, the Kyber prekey. It changes when
the prekeys rotate, it is public, and it can be replicated like a record. The identity does not sign it (ADR 0011 section 2.6.4, "The device bundle is not signed by the identity key"), and that stays. This ADR adds a signature by the **device authentication key** (not the identity), with
the domain `pigeon.device-bundle.v1`, a device-auth-key domain of the registry of ADR 0001 section 2.3.1:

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
binding of ADR 0011 section 2.2 ("The rules") is in the bytes: `account_id`, `device_id`, `version`, and the key itself. A device-bound
session (decision S2) starts only from the verified bundle: `initiate_to_device_with_registration_id`
(`crates/crypto/src/session/start.rs`) takes the `VerifiedDeviceBundle` and the optional one-time prekey, and refuses a
bundle verified for another device than the `RemoteDevice` it is given, so a bundle with no device key (generated, or
read from bytes) or one verified for a revoked holder of a reused id cannot start a session that the revoked device
could read.

The node also deletes the bundle and the pool of a key as soon as an accepted `DeviceList` makes that key no longer the active holder of its id, or tombstones learned from a list answered `STALE` or `CONFLICT` do so (section 2.4.1), and never serves a bundle whose `device_auth_public_key` is not the active one.

**The purge deletes the bytes and the keys, never the floors.** A key can stop being the active
holder and become it again without a revocation: it is standby while a concurrent key with a larger byte order holds
the id, and active again when that key is revoked (ADR 0011 section 2.6.4, merge list point 4). If the purge also deleted the floors, an
older bundle or batch of that key, signed by it and still valid, could be replayed after the purge and accepted:
the node would serve prekeys the device rotated out (an undeliverable first message, or less forward secrecy than the
current bundle, at a time the replayer picks) or a one-time prekey already served (section 2.6.1 rule 1). It is not a
confidentiality break and needs a standby period that only a signed `DeviceList` of the owner creates, but this ADR's
rule is that a floor lives as long as the account on the node (a floor dropped with its record is a rollback hole,
section 2.10.1), and the price is one small row. So the purge deletes the bundle bytes and the pool keys and **keeps one
floor row per (account, device authentication key)**: the highest accepted bundle `version` and the highest accepted
batch `sequence`, nothing else (no bytes, no digest). Rules: (a) the floor belongs to the **key**, not to the id, so a
new holder of a reused id starts at its own floor and the old holder's floor refuses only the old holder; (b) after a
purge a write at or **below** the kept floor is `STALE`, an equal one included, because there are no stored bytes to
compare with (the "byte-identical" idempotence of section 2.9.1 needs a stored body); a device that comes back learns `current`
after its signature verified (section 2.5.1 step 5) and continues above it, inside a window: it signs again at
`max(own, current) + 1` only when `current <= own + 1 024`, where `own` is the highest bundle version (or batch
sequence) it signed under that key, kept durably in the profile (`publication.signed.v1`); above the window, with no
`current`, or with no number above it, the answer is a fault of that node and the device tries the next one (section 2.9.1,
"Resend of a signed bundle and batch"); (c) the rows are bounded by the entries of the
account's join, so by 1 024, and only a signed `DeviceList` adds an entry; at about 80 bytes per row the worst case is
under 100 KiB per account (the whole account stays below 1 MiB, section 2.8.1; the per-identity space limit of ADR 0021 section 2.0 is not built yet and has no value); a key the join's floor drops (ADR 0011 section 2.6.4, merge list point 7.7) takes its row
with it in the same commit, so the bound holds per floor; (d) they go with the account (removal, section 2.10.1) and
with the key when a floor drops it, and with nothing else; a revoked key's row is kept while the join carries its
tombstone (simpler than a rule on the reason, and bounded the same). A bundle or batch of a dropped key is refused
because no list the node holds lists it. The node
keeps one row per (account, key) in `crates/node/src/records/device_floors.rs`, and the purge
(`crates/node/src/records/bundle/purge.rs`) deletes only the bundle bytes and the pool keys .

**One-time prekeys** are unsigned (ADR 0011 section 2.6, bundle list, point 3) and have a different job: each must be handed out **at most
once, to one sender**. Five rules follow.

1. **Custody.** A one-time prekey is held by **exactly one node** and is never replicated, never put into the set
   reconciliation inventory of the swarm design (not built yet; planned for milestone M2.5b) and never copied by a
   bridge node. A device that publishes to several nodes
   publishes a **different** set to each. This is the only way two senders cannot receive the same one (section 1, last
   libsignal fact). It refines the word "prekeys" of the swarm design. How a fetch that arrives at a node without the pool
   reaches the custodian is the swarm design's (section 5, O1); the four rules below hold wherever the pool is.
2. **Consume on fetch.** `FetchBundle` reads the oldest one-time prekey and deletes it in the **same transaction**
   that decides to hand it out. If the node dies after the commit and before the answer, that prekey is lost, which
   is safe; the opposite order could hand it out twice.
3. **Batches are bound and ordered.** `PublishPrekeys` is signed by the active device key with the domain
   `pigeon.prekey-batch.v1` over

   ```text
   pigeon.prekey-batch.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id
   || u64 sequence (BE) || u8 count || count x (u32 id (BE) || public_key (33))
   ```

   The node peer id binds the batch to one node (as the mailbox proofs do; their domains are rows of ADR 0001 section 2.3.1),
   so a batch cannot be replayed to another node. It is 1 to 255 bytes; an empty one is refused by the signer and
   the verifier, since it would bind the batch to no node. The `sequence` must be higher than the node's floor for that device.
   A request that repeats the floor with a byte-identical body is answered as applied without changing anything, with
   the `rejected` count of the original batch (kept beside the digest, section 2.10.1) and not 0, so the
   device's own retry after a timeout cannot put a consumed key back and learns the same count; any other request at or below the floor is
   `STALE`. Ids already in the pool are not added twice, and two equal ids inside one batch are not refused by the
   decoder: the node stores the id once and counts the rest in `rejected`.
4. **Random ids (requirement for the device code).** A device draws every one-time prekey id at random from
   the 24-bit range with the OS generator, as `generate_prekeys_with_registration_id` does (`MAX_PREKEY_ID`), and never reuses an id it
   still holds or has served. Offering a held key again with its own id and public key, to the one node whose answer to its first request showed that nothing was stored, is not a reuse (refill paragraph below). Sequential ids would show a node how many keys the device has made and used, and let an
   id come back after it was served. The node ignores an id already in the pool (counted in `rejected`).
   **The valid ids are `1..=0xFFFFFF`** (`MAX_PREKEY_ID`, public in `pigeon-crypto`). Both ends refuse any other id, whole
   batch and `INVALID`: `sign_prekey_batch` will not sign one, and the node refuses it on receipt, in the key-form step
   of section 2.5.1 (`SignedPrekeyBatch::check_key_forms` checks the ids first, because that costs nothing next to a point
   decompression), with its own range check after it as a second guard that uses the same constant.
5. **A pool cap.** At most `max_one_time_prekeys_per_device` (section 2.7.1) per device. Keys that do not fit are not stored and
   counted in `rejected`; nothing is deleted to make room (ADR 0021 section 2.0). A batch of zero keys is valid and answers
   `stored`, which is how a device learns when to refill (it spends one sequence number).

**Without a one-time prekey.** A bundle served without one is a valid libsignal bundle (section 1). The first message
then has one property less: without the one-time key the initial message can be replayed (X3DH §4.2); the receiver
refuses the replay through its persisted set of seen base keys (ADR 0011 section 2.6, "Replay and delivery order"), so a
replay is not accepted again after a restart or after its state left the session record. Its forward secrecy depends
on how soon the signed prekey is rotated (X3DH §4.6, §4.7). That cost is accepted with the limit of section 2.7.1.

**Rotation of the static part and the retired pair.** `rotate_static_prekeys` makes a new signed prekey and a new Kyber
prekey with random ids in `1..=MAX_PREKEY_ID`, distinct from the current ones, signed by the identity key; the old pair
becomes the retired pair and the bundle is re-signed at version + 1. A device holds at most one retired pair: a rotation
while one is held is refused (`CryptoError::RetiredPrekeysHeld`) and changes nothing. The retired pair still opens first
messages for the grace period `G` of 30 days (2 592 000 s). It is stamped with the wall-clock time at which a node first
confirmed the version + 1 bundle, never at rotation or signing; a later confirmation does not move the stamp, and a pair
is not wiped before it is stamped, because nodes still serve the old bundle. The device's own profile wipes it, never a
node: the private halves of both keys and every seen base key of the pair leave in one transaction. Two rules decide
when, and neither needs a connection to the directory of a node. **Read to the end.** A receive round that hands out no
message wipes the pair when each network in which the profile has an own mailbox was read to the end, in this open of
the profile, by a round that began at or after the stamp plus `G`. A round began when the older of its two reads was asked
for, never when one was answered; on a slow line it may go on over several calls of the program. A network is read to the end when its own mailbox and
its own intro queue both answered in one round, neither answer was full, and every blob in them was opened or refused
for good. A read that fails, a blob kept for a later try and a network that is not open prove nothing. The rule is
checked at the first such round of an open and then once every 24 hours. **The late rule.** At the stamp plus `G` plus
the longest intro expiry (`MAX_INTRO_EXPIRY_DAYS`, 30 days: 60 days after the stamp) every blob that reached an intro
queue within `G` has expired, so from then on the pair goes whatever was read. Each start of the messenger on an open
profile, each opening of an inbox and each receive round is an attempt, and an attempt looks for late keys once per open
and then once every 24 hours. The first one that finds a late key notes its time in the profile (`prekeys.late-wipe.v1`:
`u8 format (1) || u64 BE` Unix milliseconds). One that comes 24 hours or more after the noted time wipes the keys that
were late at the noted time, before it asks a node for anything; a key that got late after it gets a new note. A note
later than the clock, or in any other form, counts as old enough; the note goes with a wipe that leaves no late key and
when nothing is late. So a node that refuses, does not answer, cannot be reached or refuses the registration, a queue
that is kept full, a sender whose next text always waits, a network that is never opened and a removed device hold a
wipe back by at most 30 days and then at most two days of a profile that is open and reads its inbox, or until the first
open that is a day or more after the one that wrote the note. An app that stays open and never opens an inbox makes no
further attempt until its next start. What the late rule can lose is a session start that still waits in a delivery
mailbox, which has no expiry, and a copy that was sent after `G`; the app of the sender then shows the message as
failed. The proof is for the nodes that this open reads. No round reads a message left at a node that the device no
longer uses, and if the device goes back to that node after the wipe, such a message is refused. A clock earlier than
the stamp plus `G`, a clock that gives no time and a sum that overflows wipe nothing, and a read that began later than
the clock says now proves nothing.

**When the pair rotates, and what is kept.** The rotation period `R` is 30 days of 24 hours (2 592 000 s), the constant
`STATIC_PREKEY_ROTATION_PERIOD` beside `G`, not a setting: a set rotates only while it holds no retired pair, so
rotations are at least `G` apart whatever `R` is, and a longer `R` only widens the forward-secrecy window (a key lives
about `R + G`, 60 days, plus the time between two opens; about 120 days when the node takes the new bundle and never
confirms it, or when the queues of the device are not read to the end, and about 180 days with both, because the next
rotation waits for the wipe; a pair with no stamp is kept until it has one). The static prekey step of the open, in its
row order P1, P2 to P4, after the wipe (P5) of its round ([ADR 0025 Appendix A, "Transitions of the own static prekey
pair"](0025-device-linking-bundle.md#transitions-of-the-own-static-prekey-pair)), runs on the class N directory
connection of the intro node of its network, at an open and then once every 24 hours while the receiver runs, in a round
that hands out no message, after both reads were tried, whatever they came to, and before the refill. When the calls of
one hour ended no round, because of slow nodes, of a program that pauses or of a message in every call, the next call
makes the step before its reads (ADR 0021 section 2.14, "Which source is waited for"). Its time is noted
when it ends. A step that the end of a call cut goes on at the next call from the request it was at (ADR 0021 section
2.6.2, "The work after an open"), so it sends the bundle once and signs one batch. When a request of it ended with no
answer, the next step comes 1 hour later (`PREKEY_RETRY`) and not a day: it sends the same bytes, at most two requests
to a silent node, and signs no new key while a batch has no answer, and a pair that is due should not wait a day for one
lost answer. A request whose connection was lost is made once more at once, one time in a step: the same bundle, or the
batch, which is marked before as sent again, so a refusal of it retires its keys and offers none of them. The node
closes a connection that opens no stream for some time, and on some lines the first request of the step meets that at
every unlock; without the second try a program that is never open for an hour would never publish a new pair. A second
loss waits the hour, so a node that closes its connections gets three requests. In a private network the receiver opens
another connection for a step that goes on (ADR 0021 section 2.14), so there a request whose connection was lost between
two calls is made again on each new connection, the batch marked as above, until the 120 s of the step are over. The
connection never sends a publication
again by itself: it cannot tell a first sending from a second one, and a refusal would offer keys again that the node
may hold. When the directory connection could not be made, the handle dials the same node again once every 24 hours,
before a read, and the next step uses the connection. The daily step sends what the step of an open sends, on the same
connection and to no other node, so it tells the node no more than an open does. It rotates when no retired pair is
held, the current signed prekey was created
at least `R` before on the profile wall clock, the publication is `Published` and the own key is not removed; a clock
that gives no time or is before the creation (for less than `G`, see below), a sum that overflows and a signed counter
with no successor never rotate.
The rotation signs the bundle with the device key at the signed counter + 1 and writes the sealed set
(compare-and-swap), the record `prekeys.rotation.v1` and the raised counter in one transaction before any request
leaves; the seed is opened only then, through `Profile::stored_account`, and the account and the identity key are
dropped before the first await. The record is `u8 format (1) || u64 BE rotated_at (Unix seconds, 1 or later) || bundle`,
the canonical `DeviceBundle` wire encoding of at most the bundle cap of section 2.8.1, its length checked before the
decode. It is kept because `XEdDSA` signatures are randomized: every step sends the stored bytes unchanged, and a
refusal, `STALE`, a timeout or an answer that does not parse leaves both pairs, the record and the counter as they are,
with no new signature. The reader is strict and opens no seed: the bundle re-encodes to exactly the stored bytes, names
the bound account and the own device key, and its version is at most the signed counter;
`PrivatePrekeys::holds_current_static_bundle` requires that its registration id and device id are those of the sealed
set, that its signed and Kyber prekeys equal the current pair of the set byte for byte, and that the identity key it
names is canonical and verifies both signatures of that pair, which binds it to the own identity through the root-key
seal of the set. Any other shape, and a retired pair held with no record, is a typed error: the step sends and writes
nothing.

**Confirmation, the silent bound and the wipe.** While a retired pair is held, each step sends the record. Only a
`PublishBundle` answer on that connection whose version is the kept bundle's confirms it, and the first confirmation
stamps the pair with the wall clock of that answer. A step at or after `rotated_at` plus `G` that sent the kept bytes
and got no confirmation stamps the pair with the time of that step (the silent bound), so a pair whose new bundle was
sent, in a step that ran to its end, and that no node ever confirms is still wiped, about `2G` after the rotation, or
`2G` plus 30 days when the queues of the device are not read to the end, plus the time between two opens; a step that
sent nothing stamps nothing, and a step whose connection could not be opened sent nothing. A dial that ends with no
answer at all is the exception: the device cannot tell it from a request that got no answer, so it counts as sent,
and at the silent bound it stamps the pair. The end of a call does not end the request of the kept
bundle, which has 30 s for its answer, so the stamp comes 30 s after the step at most. A step whose receiver was closed, or whose
time was over, while the kept bundle was on its way counts as one that timed out, and the next round that hands out no
message settles it, so a node that takes the bundle and never answers does not escape the silent bound. An open that ends
before that round settles nothing, and the step of the next open sends the bundle again. A pair whose new bundle reached
no node has no stamp and no time limit. The node
still serves the old bundle, so a wipe at any fixed time would refuse the first messages that honest senders seal
from it for as long as the outage lasts. What limits it is the next step with a connection, tried at every open and
once every 24 hours while the profile is open; from its confirmation, or from the silent bound, the two rules of the
wipe count. Until then the device holds that one retired pair and rotates no other. A lying confirmation only starts
the wipe early (the withhold case of ADR 0011 section 2.6). The wipe of a round comes before its static step, which
may then rotate, so the order in a round is: drop, rotate, send. The record stays after the wipe (it is not sent)
until the next rotation replaces it. Why 30 days: it is libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE` (ADR 0011
section 2.6.3), so a sender that started a session from the old bundle before the stamp stops sending on that start,
and fetches the new bundle, by about the time the pair is wiped; it is also the value and shape of the retired
one-time batch keys (section 2.9.1) and the intro expiry (ADR 0021 section 2.7.1). A shorter grace gains forward
secrecy only inside that window and leaves such senders on sessions the receiver can no longer open. A stale or
malicious node that keeps serving the old bundle after the wipe makes first contacts fail (the withhold case of ADR
0011 section 2.6) and learns nothing. A device that was removed from its account sends nothing, so no answer can
stamp its pair: the first look of the late rule after the removal stamps the pair, and the one-time keys that wait
for a publication, with its own time. A stamp, a creation time or a rotation time that is later than the clock was made
under a clock that was ahead, or the clock is behind now. The device cannot tell which, so it notes the time
(`prekeys.clock-ahead.v1`: `u8 format (1) || u64 BE` Unix milliseconds) and acts only when this has lasted for `G`:
such stamps are then set to the time of the look, a pair with such a creation time is due for rotation and such a
rotation time counts as past the silent bound. The note goes when nothing is later than the clock, and a rotation that
finds it `G` old deletes it, so the times of the new pair have their own `G`. One note serves all these times: while an
old one stands, a clock that is behind a second time moves a newer stamp at once, back by at most the time since the
note became `G` old.

**Refill of the one-time prekeys and the custody ledger.** At each app open and then once every 24 hours while a receiver runs, in a round that hands out no message, after both reads were tried, or before the reads of a call when no round ended for one hour, the device sends one prekey batch to the intro node of each network it reads, and to no other node: first, as the same bytes, a refill batch it kept unconfirmed for that node, then a new batch of the room under the cap of held private keys (`MAX_HELD_ONE_TIME_PREKEYS` minus the keys held), a batch of no keys when there is no room (rule 5), with random unused ids at the next sequence of that node. There is no refill threshold. The device keeps a custody ledger (`prekeys.custody.v1`): for each node, the batches it signed for it in increasing sequence, their ids, whether an answer confirmed them, whether kept bytes were sent again, the keys held back to be offered again (the list), the time of the last answer, and the network of the step that last sent the node a batch (an entry made by a publication or an exit has none until a step reaches that node). A node hands out its oldest key first, so an answer that reports `stored` keys shows that the oldest confirmed ids beyond `stored` have left the pool: they join the retired keys (section 2.9.1) stamped with the time of that answer, never earlier than the time they left. After that refill, a node that gave no answer for 30 days has all its ids stamped with the time of that step, but only if that step sent a batch to a node and only for the nodes whose network is the network of the step; a step that sent nothing stamps nothing. A node of the network that is no longer its intro node is stamped after 30 days all the same. The keys of a network that is never opened again, and of a node no step ever reached, stay held until they are spent, at most the cap of 100 keys. Residual: a node that is reached but sends no receipt (the batch is refused, `STALE` is answered to the batch and again to the batch signed again, the receipt cannot be true of the batch, or an `INTERNAL` answer or a timeout comes after the batch was sent) refreshes no time of last answer, and a node that cannot be reached at all, at exactly the step that follows 30 days of silence, is treated the same way: its ids are stamped although it may still pool them; those keys are wiped by the two rules of the retired pair, so a first message for a key that the node still serves opens for at least 30 days after the stamp and is refused after the wipe. Retired keys, of a move, a re-sign or the ledger, are wiped by the two rules of the retired pair, counted from their own stamp: 30 days after it once every own network was read to the end by a round that began at or after that time, and from 60 days after it by the late rule. The wipe of a round comes before the refill at its end. No answer frees a key: every key stays held until a first message spends it or the retired list wipes it. Only the **first request** of a batch (the one request that the calling handle signed in this call and that no other handle sent) shows by a refusal or a `STALE` answer that an honest node stored nothing of it. Its keys go on a **list** of that node, kept in the ledger with the sequence `L` of the batch, in the order of the batch. `STALE` with a `current` at most 1 024 above the highest number signed is answered once, by signing the same ids and public keys again, in the same order, at `max(own, current) + 1`, with no new key drawn (rule (b)); a second `STALE`, a `current` beyond the window or no `current` is a node fault, and the keys of the call go on the list. The next batch for that node offers the keys of its list first, in list order, then fresh keys for the room; their public halves are read from the sealed set, no private half is made or moved for them. The list keys are offered **once**, to **that node only** (never in a batch for another peer id, so no other node sees a key meant for this one), and only while nothing was signed since `L`: the larger of the highest sequence sent to the node and the signed counter (`publication.signed.v1`) must still be `L`; otherwise they are retired in the transaction that writes the new batch. A key taken from the list that the node answers with anything but a receipt (a refusal, `STALE`) is retired at the time of that answer and never offered again. A valid receipt lists the keys it counts in `rejected` in the same way (they stay held). Kept bytes that are sent again (from an earlier call, or marked as sent again by another handle) and answered with a refusal or `STALE` prove nothing about the request before them, since a purge can follow a store: every key of that batch is retired. A handle marks kept bytes as sent again in the ledger, in a compare-and-swap of the record, before it sends them, and it does not send a batch that is no longer in the ledger; the handle that signed a batch and finds it marked reads its own refusal as one to a resend. A timeout, `INTERNAL` or an answer that does not parse proves nothing, so the keys and the signed bytes stay and are sent again first; anything else is a node fault. A restored profile (accepted risk R7 of ADR 0002) shares its list with the other copy of the profile: the gap rule, the single offering and the strict floor of the node keep a key from reaching two senders, because the next batches of the two copies compete for one sequence, so at most one is stored and the other is answered `STALE` or refused and its keys are retired. A clock that gives no time retires at stamp 0: the key is never offered, and it is wiped only after a stamp. A lying node can strand, withhold or misreport keys, which makes first messages lose the one-time key or fail (the withhold case of ADR 0011 section 2.6) and learns nothing; it cannot raise the held keys above the cap. **The id bound.** No answer frees room under the cap (a refused, `STALE` or rejected key is listed or retired, and stays held), so room grows only when a first message spends a key or a retired key is wiped, at least 30 days after its stamp. A refill call draws once, at most the room under the cap and at most 100 fresh ids, so a node that lies at every open and at every daily step makes the device draw at most the cap of 100 ids per 30 days (about 2^24 / 100 x 30 days, some 13 800 years to use up the 2^24 ids), plus one id for each key a first message spends: an honest node hands out at most 200 an hour for a device (section 2.7.1); a lying custodian frees room only by sending first messages that open, one new session the device receives for each id.

Unsigned stays unsigned: a node that swaps a one-time prekey for its own makes the first message undeliverable (the
receiver does not hold the id) and learns nothing; that is the "withhold or swap" case of ADR 0011 section 2.6, bundle list, point 3 (which covers both the withheld and the
swapped one-time prekey), a denial of service on first contact that the client answers by trying another node.

#### 2.6.2 Module notes: the prekey and seen-base-key records of `crates/store`

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/store/src/batch_sequence.rs`.**

The highest prekey batch sequence this device sent to each node (section 2.6.1 rule 3).

One record per node, `batch.sequence.v1.<node peer id, lower case hex>`.
Layout, big endian:

```text
format (1) = 1
highest sequence sent (8)
```

**The value only goes up.** `record_sent` writes a sequence only if it is
above the stored one; a lower or equal one is
`BatchSequenceError::BatchSequenceNotHigher`, so two handles that both take
sequence 5 cannot both send it. The raise (`raise_if`) is a
compare-and-swap (`Database::replace_if`) against the value the caller
read, so a writer holding an older read cannot lower what a newer one
wrote: the loser gets `BatchSequenceError::BatchSequenceChanged` and reads again.

**Strict reading.** `highest_sent` refuses anything the writer would not
have produced (format byte, exact length) and a node peer id of zero bytes
or above `MAX_NODE_PEER_ID_BYTES` is refused before a name is built.

**Recovery of a malformed record.** A record that the database returns and that is not exactly what the writer produces is replaced by the next refill to that node, and by nothing else. The new number is one above the signed counter (`publication.signed.v1`). The counter is at or above every batch sequence this device ever signed for any node, because it is raised in the transaction that keeps a batch, before the batch leaves. No number a node reports chooses the new one: a `STALE` floor only applies its window (rule (b)) above the counter. The replacement is a compare-and-swap of the malformed bytes, so a valid record is never replaced. When the counter has no successor, nothing is written or signed. The keys held back for that node are retired and not offered.

**A missing or malformed counter.** Every device writes the counter with its first signed bundle and batch: a new identity in the one transaction that keeps its first records, a linked or restored device in the transaction that keeps its publication, before its private prekeys are stored. So a profile that holds private prekeys or a kept publication and no counter is damaged, and a missing counter is treated like a malformed one: the device signs no new batch and no new bundle, and writes no number. This holds for a refill, a prekey rotation, a signature after `STALE` and a move to another node, whatever the state of the sequence record. The counter is not rebuilt from other records or from what a node reports, because none of them shows every number that was signed. The device can still send the exact bytes of a batch it kept, and it keeps its sessions. It publishes new prekeys again only as a new device, linked again or restored from the seed, with a new key and its own counter.

**Module notes: `crates/store/src/prekey_ids.rs`.**

The one-time prekey ids this device has used (section 2.6.1 rule 4):
every id it published, which it either still holds or has served.

One record per id, `prekey.used.v1.<id as 6 lowercase hex digits>`, with an
empty value. A set of one record per id is written with `put_if_absent`
inside one `Database::transaction` per batch, which takes the write lock at
its start and commits before the batch is signed; a batch that fails records
none of its ids. Records are never rewritten, so two handles that add
ids at the same time cannot lose each other's ids (a single record holding
the whole set would be read, changed and replaced). An id is public once
published; the record sits inside the `SQLCipher` page encryption like every
other. Ids are recorded **before** the batch that carries them is sent: an
id recorded and never sent costs one of 2^24 values, an id sent and not
recorded could come back.

Recording is also the claim: `UsedPrekeyIds::claim` reports
whether this call inserted the id. A second process that drew the same id
gets `false` and draws another, so two live processes on one profile never
publish the same id even though each loaded its set before the other wrote.

`UsedPrekeyIds::load` refuses a record whose name is not canonical (wrong
length, upper-case or non-hex digits, an id outside `1..=MAX_PREKEY_ID`):
one id has one name, and nothing is ignored silently.

**Module notes: `crates/store/src/private_prekeys.rs`.**

The private halves of the prekeys a device published, kept next to its
device state (ADR 0025 section 10).

One record, `prekeys.private.v1`, holds the whole set sealed under the root
key by `PrivatePrekeys::seal`. The seal binds the keys to the
device's registration id and device id, so a record moved to another row, or
an edited id, does not open. Without these keys nobody could open a session
with a published one-time prekey.

**Replacing is a compare-and-swap.** `keep` writes the first set with
`Database::put_if_absent` and refuses a second one; `keep_in` does the
same inside a transaction, beside the writes that must stand or fall with it. A set that changes
(a spent one-time prekey removed) goes through `replace`: the
caller reads the record with `load_with_seal`, which returns the open set
together with the exact sealed bytes it came from, changes the set, and
hands those bytes back as `expected_sealed`. The new set is written only if
the stored bytes are still exactly that, in one
`UPDATE ... WHERE value = <expected>` statement
(`Database::replace_if`). Two handles that read the same record and each
remove another key cannot both win: the loser gets
`PrekeyError::PrivatePrekeysChanged`, nothing is written, and it reads
again, so it never drops the private keys the winner kept. A sealed record
has a fresh nonce on every seal, so the comparison is on the stored bytes,
not on a re-sealed copy.

**The cap.** A device holds at most `MAX_HELD_ONE_TIME_PREKEYS` private
one-time prekeys (ADR 0021 section 2.0). `room.rs` of
`pigeon_core::registration` is the one place the cap is computed: `PublicationRoom::check`
refuses a first publication that would go above it, before any id is drawn (the sdk reports it
as `PrekeyError::HeldPrekeysOverCap`), and `PublicationRoom::up_to` cuts a refill or an exit
to the room that is left. `draw_one_time_prekeys`, the one draw of every batch, takes the room by
value, so no batch is drawn without it; `PrivatePrekeys::seal` stays the backstop. Nothing is evicted to make room (section 2.6.1 rule 5).

**Errors.** A record that does not open because its registration id or
device id do not match is `PrekeyError::PrivatePrekeysDoNotOpen`, not a
wrong password: the caller opens this record only after the device state
opened under the same root key, so the password is not in doubt. A record of
an unknown version or of a length the writer cannot produce keeps the
crypto facade's error (`StoreError::Protection`).

**Module notes: `crates/store/src/seen_base_keys.rs`.**

**Record name and layout.**

```text
seen-base-key.v1.<signed prekey id, 8 hex>.<Kyber prekey id, 8 hex>.<base key, 66 hex>
  format (1) = 1                                                       1 byte
```

Digits are lower-case. The name is computed from a `SeenBaseKey`, which
`pigeon-crypto` builds only from the key libsignal marked, after the
canonical check of the 33-byte encoding (ADR 0001 section 2.9): one key has
one name, so a re-encoded replay cannot look new. The name is never parsed
back. The prekey pair comes first so that the rows of a retired pair can be
removed together when the retired pair is wiped, never when it rotates.
Every row names one held pair: `pigeon-crypto` refuses a first message
that names the signed prekey of one pair with the Kyber prekey of another.

The value is exactly one format byte. A stored value that is anything else
is refused whole (`SessionError::SeenBaseKeyMalformed`): it is never read as
"not seen" (that would let the replay open again) and never written over.

**The per-account list** (`crates/store/src/seen_base_keys/list.rs`). Every row that a first-message
commit stores is listed under its sender account, for a message request, an accepted correspondent
and the own account (a sibling device) alike, in one record per account:

```text
seen-base-key.list.v1.<account id, 64 hex>
  format (1) = 1 | count k (1) in 1..=254 | k entries, strictly ascending as bytes:
  signed prekey id (4 BE) | Kyber prekey id (4 BE) | base key (33, type byte 0x05)
                                                       exactly 2 + 41 k bytes
```

Any other form (a count of 0 or 255, a length that is not `2 + 41 k`, entries out of order or
repeated, another format byte, a base key without the type byte) is refused whole
(`SessionError::BaseKeyListMalformed`, permanent): it is never read as "no list". A missing list is
an empty one (ADR 0028 section 2.5.9). The prefix `seen-base-key.` is reserved: the generic
writers and deleters of `Database` and `Transaction` refuse it, so a row is removed only by the
wipe of its pair, by `delete_listed_in` of an eviction or not at all, and a list is written only
by the one public writer of a row, `insert_listed_in`.

The room is a rule of core (`crates/core/src/base_key_list.rs`). The store reads, in the
transaction of the commit, the owner state of the account (the own account when it is the bound
account of the profile, else an accepted correspondent when a correspondent record exists, else a
request), the exact list bytes and the live count, and `base_key_room` decides. The cap is
`REQUEST_BASE_KEY_CAP` = 64 for a request (one per device and session an honest stranger starts,
with room) and `ACCOUNT_BASE_KEY_CAP` = 254 = 2 x 127 for an accepted correspondent and the own
account: two fresh states for each of the 127 device ids of an account in one prekey pair window
(the first session, and one restart or reinstall: libsignal repeats the pending base key until an
answer, and a stale start comes only after 30 days without one). A device that seals an unanswered
text again adds at most one base key for each re-seal wait (72 hours by default), and a base key
stays as long as its prekey pair. A device whose texts are never answered adds about 20 in 60 days
when the queues are read to the end and the node confirms the new bundle, about 40 in 120 days when
one of the two fails, and about 60 in 180 days when both fail. At the default wait 254 covers 12, 6
and 4 such devices of an accepted account, and 64 covers 3, 1 and 1 of a request. Beyond that a new
state is refused until entries free, and the text ends as failed at its sender. 254 fits the count
byte, so the codec is the same for both. A fresh state of an account whose live count is at its cap
is refused as permanent (`ReceiveError::BaseKeysFull`): nothing is stored, the message is never
retried and nothing is evicted. The decision is a token, `BaseKeyRoom` (ADR 0028 section 2.6), that carries
the owner, the exact list bytes it was decided from, the live count and the dead pairs of the
probe; the store applies it as a compare-and-swap on the list bytes and on the owner state (a
lost swap is `BaseKeyListChanged` or `BaseKeyOwnerChanged`, retryable, nothing written), and
`seen_base_keys::insert_in`, the bare writer of a row, is crate-private.

**Why a refusal and not an eviction for an accepted account.** An evicted row would let a node that
holds the blob replay the last-resort first message: libsignal would start the old state again and
make it current for that device, and the conversation, which sends on the state, would desync (the
text stays a seen hit, but the next send runs on a state the contact left); the replay re-adds its
row and evicts the next one, a loop the node can repeat. So until the wipe a replay to that pair
stays refused, and the cost of the cap falls on new sessions of that account only: its held
sessions (a repeated first message with the same base key, the established path) and every other
account are unaffected. The room frees by itself: the entries of a retired pair leave with its
wipe: about 60 days after the entry was made, at most about 120 days when the node does not confirm
the new bundle or when the queues of the device are not read to the end, and about 180 days with
both, plus the time between two opens. A pair with no stamp keeps its entries until it has one. No
user action is needed or added.

**The liveness probe.** An entry is live while its prekey pair still has a seen-base-key row.
Only when the stored count is at the cap does the decision probe: one point read of the row of the
first listed entry of each distinct pair of the list (at most one name per pair, about three).
This is sound because the rows of a pair leave together (the wipe) or with their own list (the
eviction); a pair whose probe finds no row has all its entries dropped in the write of the same
transaction that adds the new key. A reused (signed, Kyber) id tuple after a wipe (about 2^-48 per
rotation) only over-counts, never under-counts. Below the cap nothing is probed and the decision
reads the list once; the write reads the list once more (its compare-and-swap) and probes
nothing.

**Owner states.** Accepting a request (`correspondents::add_in`, `add_carried_in`)
removes its head and keeps the list byte for byte; it is refused (`RequestTextsLeft`) while the request still holds a
text, so an acceptance moves or deletes every text first, in the same transaction (ADR 0021 section 2.7.1). The delete of a contact removes the list
without reading it (a malformed list never blocks the delete) and keeps the rows: at most 254
orphan rows per user delete until the wipe, grown only by the user's own deletes. The eviction of a
request removes the list and the rows it names. The profile holds at most `REQUEST_CAP` requests;
at the cap the commit of a new one evicts the request first seen longest ago and never refuses the
new one. A removed request (evicted, or deleted by the user: one removal body, ADR 0011 section 2.6.7) keeps the seen
message ids (they expire by themselves). The first message of an account that has no head and no correspondent record
whose text is already in the seen ids, or is refused by the sender-time rules, is refused as a duplicate or by
that rule and the whole commit of the step rolls back, so a replay of a last-resort first message of a removed request
builds no request, stores no session and queues no acknowledgement, and its text is never shown twice; a replay
of a one-time-prekey first message fails on the spent prekey. A first message whose text was never shown
can build a request again. A first message that carries no text (a grant-only message) is refused for an account with no
request and no correspondent record, and nothing of it is stored (`ReceiveError::RequestWithoutText`). The rows of a removed
request may go because no send rests on a request state: a request holds no grant and no
acknowledgement that a replay could not rebuild from the message itself. A later message of the session that the removal
deleted depends on the session: a ratchet message finds no contact (`NoActiveHolder`) and stores nothing; a text that starts
the session again on a one-time prekey fails on the spent prekey and stores nothing; and a text that starts the session again on
the last-resort prekey, which the sender sends until it has had a reply, opens as a fresh text (its base key row went with the
request) and makes a new request unless its id was shown. A new session of the same sender is a new request. A user-deleted accepted
contact leaves no list and every row, so a replay of one of its first messages is refused at the
open, and its next first message makes a request whose list holds one entry. A contact with
neither a correspondent record nor a head record is not counted and gets its head at its next
first message, with that commit's clock (no migration). The rows of a retired pair go with its
private keys (`delete_pair_in`, called only by the wipe of `crate::private_prekeys::drop_retired`,
section 2.6.1), never at the rotation or the stamp: until the wipe a replay to that pair must
still be refused.

**Cost.** A row is about 110 bytes (name 101, value 1, tag); at the cap of 254 an account holds
about 28 KB of rows and a list of 10 416 bytes, about 38.6 KB. One accepted account at the cap
adds 0.333 ms to the open (the median of 5 opens of a profile holding only it, minus the empty
profile; ADR 0028 section 2.10), under the ceiling of 10 ms. A first message pays one list read
and rewrite (at most 10 418 bytes) after its decapsulation and decrypt. A repeated first message
from a known device replaces its session row and keeps its contact, so these rows are its only
growth; a first message from a new account already stores a contact of kilobytes. Base keys are
public (they travel in clear in the message); a row names nothing secret and is not logged.

#### 2.6.3 Module notes: the prekeys, the device bundle, the device join and the directory forms of `crates/crypto` and `crates/proto`

The module doc of each named file points here; where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/crypto/src/bundle_wire.rs`.**

Byte format of a `crate::prekeys::PublicBundle` (crate-private).

libsignal's `PreKeyBundle` has no serialization of its own. This fixed
layout carries a bundle between processes; the directory form is the signed `DeviceBundle` of
ADR 0014 (`crate::device_bundle`). Every field has a fixed length, so each
of the two total lengths is exact and any other length is refused before a
field is read.

Version 2 makes the one-time prekey optional (ADR 0014 section 2.6,
"Without a one-time prekey"; libsignal accepts a bundle without one).
Any other version byte is refused.

```text
version(1)=2 | registration_id(4 BE) | device_id(1) | one_time_present(1)=0|1
| [one_time_prekey_id(4 BE) | one_time_prekey(33)]     only when present
| signed_prekey_id(4 BE) | signed_prekey(33) | signed_prekey_signature(64)
| kyber_prekey_id(4 BE) | kyber_prekey(1569) | kyber_prekey_signature(64)
| identity_key(33)
```

Every curve key goes through the canonical-form check of ADR 0001 section
2.9 and the Kyber key must have the length, the type byte `0x0A` of
ML-KEM-1024 and reduced coefficients (`KemPublicKey`, FIPS 203 section 7.2),
before the bundle is built; the signatures are checked later, by libsignal, when a session is
started from the bundle.

**Module notes: `crates/crypto/src/device_bundle.rs`.**

The static part of a device bundle, signed by the device authentication
key (ADR 0014 section 2.6): `sign_device_bundle` for the
device, `VerifiedDeviceBundle::verify` for the node that stores it and
for the client that fetched it, and
`VerifiedDeviceBundle::public_bundle` to start a session from it with or
without a one-time prekey.

**Why the device key signs.** The libsignal signatures on the two prekeys
are made by the identity key, which a revoked holder of the same device id
also has. Signing the bundle with the device key, and verifying it under
the key that the verifier's `DeviceList` makes active for the id, stops a
node from serving the bundle of a revoked holder under a reused id.

The verifier, in the order of ADR 0014 section 2.5:

1. the structure (`pigeon-proto`: exact lengths, device id in 1 to 127 as
   received, Kyber type byte `0x0A` of ML-KEM-1024);
2. every key in canonical form: the identity, device, signed prekey
   (ADR 0001 section 2.9); the Kyber key is checked for its length and
   type byte only;
3. the account (the bundle's account and identity key are the ones of the
   `AccountKeys` from a verified `IdentityDoc`), then the writer (the
   device id and the device key are the active holder's, from the
   verifier's `DeviceList`);
4. the device key's `XEdDSA` signature over the layout rebuilt from the
   values, then both prekey signatures under the identity key. Every
   `XEdDSA` signature must have a canonical scalar (`s < L`), so a bundle
   has one encoding.

The version floor is the node's (ADR 0014 section 2.9) and comes after the
signature (section 2.5 step 5), so a peer without the device key never
learns it.

**Module notes: `crates/crypto/src/identity_records/device_join.rs`.**

The node's view of an account's devices (ADR 0014 section 2.4.1): the join of every
`DeviceList` the node accepted, never the latest list alone, kept as persistent state next to
the stored record; the node serves the signed bytes of the highest accepted version unchanged.
An owner device may publish a higher version that did not see a revocation (ADR 0011 section
2.6, merge list, point 4), so `DeviceListJoin::accept` verifies a list as a contact does and
**refuses** (`CONFLICT`) one that revokes less than the join: it lists as not revoked a key the
join revokes (by a tombstone or by its floor), omits a tombstone of the served list that its own
floor does not cover, or lowers the served floor or the served compacted count (ADR 0011
section 2.6.4, merge list point 7.5): a revoked key is never an active writer on the node, in any order of arrival. The
floor, count and omission checks read the **served view** (the checkpoint and tombstones of the
highest accepted list), never what a lesson taught: a publisher fetches the served list and
cannot learn those, so a device that never saw the teaching list is not locked out. The revival
check reads the whole join, lessons included.

A refused list teaches its new tombstones and nothing else, at the same version: no listed key
(a revived key stays revoked), addition, id, version or merge (ADR 0014 section 2.4.1,
"Revocations carried by a list refused as `CONFLICT`" and "Revocations that arrive below the
floor"). A `CONFLICT` list adds no signature work. `DeviceListJoin::learn_from_stale` runs the
cheap checks first (canonical decode, key forms, account; a newer list is
`StaleOutcome::NotStale`), then the new tombstones (none: `StaleOutcome::NothingNew`, no
signature verified), then both signatures, `XEdDSA` first; a list whose signature fails teaches
nothing. Both steps are pure on `current`, which the node re-reads in the transaction that
stores the result, so two concurrent lists with one tombstone apply it once. Only the current `.v2`
signing domain verifies here; the node refuses another format before this call (section
2.9.1). `order_tests` is the order proptest of ADR 0014 section 5 F4: no key a received list
revokes (both signatures verify, whatever the answer) is ever active, and with the merge in the
set the final join is the same.

**Persistent state** (`DeviceListJoin::to_bytes`,
`DeviceListJoin::from_bytes`), a fixed layout with one encoding, big-endian
integers, the entries in strictly ascending key order:

```text
u8 format = 0x02 || account_id (32) || u64 version || u64 floor
|| u32 compacted_count || u64 served_floor || u32 served_compacted_count
|| u16 count
|| count x (device_auth_public_key (33) || u8 device_id || u8 state || u64 added_at)
state: 0x01 listed, 0x02 tombstone of the served list,
       0x03 revoked by a lesson only (stored, never on the wire)
```

`floor` and `compacted_count` are the join's, the served pair and the
`0x02` entries the served view. It is public data (threat model section 2), stored by the
node with the account's floors (ADR 0014 section 2.10). It is read back with
every check a received list gets (exact length, count cap, key order,
canonical keys, device ids, closed states, and the checkpoint rules a join
keeps: a floor 0 exactly when its count is 0, no `added_at` of 0) and the
rules of the served view (`served_floor` at most `floor` and `version`,
`served_compacted_count` at most `compacted_count`, the `added_at` of a
`0x01` or `0x02` entry at most `version`, no `0x02` entry below
`served_floor`, no `0x03` entry below `floor`), so a damaged row is refused,
never trusted; format `0x01` is corruption (section 2.4). A lesson may raise
the join's floor and teach an `added_at` from a `CONFLICT` list above the
version, so neither is bounded by the version (ADR 0011 point 7.1).

**Module notes: `crates/crypto/src/identity_records/device_join/stand_in.rs`.**

The stand-in for a missing device list (ADR 0021 sections 2.4
and 2.7, equal work).

A node that answers "am I the custodian of this device?" reads the account's
stored join, decodes it (`DeviceListJoin::from_bytes`: every key is
checked for canonical form) and looks up the active holder of the device id
(`DeviceListJoin::active_device`). For an account the node does not know
that work would be skipped, and the response time of a read would then tell
a custodian from a stranger. `StandInDeviceJoin` does the same work on a
join that belongs to nobody, so a miss costs what a hit costs.

**Why this is not a weakness of the verified types.** The stand-in is not a
`DeviceListJoin` or a `VerifiedDeviceList` and cannot become one: it
holds the stored bytes of a join and an account id, and its only operation,
`StandInDeviceJoin::decode_and_look_up`, returns nothing but success or
the decoding error. No key, no `RemoteDevice` and no join leave it. It
belongs to a fresh account whose two identity keys nobody holds (an
`AccountId` is a hash of both, so no real account can have it) and its device keys are fresh
public keys whose private halves were dropped (and zeroized) at once
inside `crate::device_auth` (`DeviceAuthPublicKey::stand_in`). The
stored bytes decode only for the stand-in's own account id: decoding them
for a real account fails like a damaged row. The stand-in holds no secret.

**Custom construction** (flagged for security review): a made-up join that
runs through the real decoder, kept outside the types that carry authority.

**Module notes: `crates/crypto/src/local_protection/prekey_wrap.rs`.**

The private prekeys of a device, sealed under the root key for the
`SQLCipher` store (ADR 0025 section 10: the private halves of the prekeys stay on the
device; ADR 0002 section 2.1.1: everything local is encrypted under the root key).

```text
sealed form     = version (1) ‖ nonce (12) ‖ AES-256-GCM ciphertext of the plaintext ‖ GCM tag (16)
plaintext       = signed prekey ‖ Kyber prekey ‖ retired (1) ‖ [retired pair]
                  ‖ count (1) ‖ count × one-time prekey
                  (one canonical form: `crate::prekeys::PrivatePrekeys::encode`)
AES-256-GCM key = the root key
AAD             = "pigeon.store.private-prekeys.v1" ‖ version ‖ registration_id (4, big endian)
                  ‖ device_id (1)
```

This is the **only** way the private prekeys leave the type, and they leave
encrypted: `PrivatePrekeys::seal` for the store to write,
`PrivatePrekeys::open` to read them back. There is no plaintext accessor.
The layout is the one of the sealed device key (`super::device_key_wrap`),
with another purpose string in the AAD and a variable-length body, so a
sealed set of prekeys cannot be opened as a device key or a database key,
or the other way round. The seal, the open and the AAD are in `seal::prekeys`;
this file keeps the checks of the record and the hedged nonce.

**The registration id and the device id are in the AAD.** Both are public
and stored next to the sealed record, so nothing else would notice an edit
of one of them; `open` takes the pair the device state holds and the tag
only verifies for the pair the prekeys were sealed for, so the keys and the
pair stay one unit and a record moved to another device's row does not open.

**The length says the shape.** The count and the retired byte are inside
the ciphertext, but each record holds exactly `FIXED + 69 × count` plaintext
bytes, plus 4963 with the retired pair, so `open` checks that the stored
length is one the encoder can produce (at most
`crate::prekeys::MAX_HELD_ONE_TIME_PREKEYS` one-time prekeys) before it
decrypts, and the retired byte and count read after the tag have to agree.

**The nonce is hedged** (ADR 0013 row 24, section 3.2; domain
`pigeon.random.private-prekeys-nonce.v1`, ADR 0001 `[A18]`): `S` is the
client hedge key `HK` of the root key, `X` = `u32 BE len(plaintext) ‖
plaintext` (a variable-length plaintext, section 3.2), and the context
`u16 BE len(AAD) ‖ AAD`. The record is sealed again whenever a one-time
prekey is added or spent, so a root key seals it far more often than the
device key. With a working generator the nonce is a fresh uniform 96-bit
value (2^32 seals under one key is the bound, and a profile stays orders of
magnitude below it); under a generator stuck on one `R` it is a function of
(`HK`, plaintext, AAD), so two seals share a nonce only when they seal the
same prekeys for the same device, and then the records are identical.

Residual risk, as for every secret in this crate: the AES key schedule and
the GHASH state inside `signal_crypto` have no `Drop` (ADR 0002 section
2.10 R1). The plaintext and the decrypted copy live in `Zeroizing` buffers
reserved at full size.

**Module notes: `crates/crypto/src/prekey_batch.rs`.**

One-time prekeys and the batches that publish them to one node (ADR 0014
section 2.6).

- `generate_one_time_prekeys` draws every id at random from the 24-bit
  range with the OS generator and never one the device marks as used (rule
  4): sequential ids would show a node how many keys the device made and
  used, and let an id come back after it was served.
- `sign_prekey_batch` signs a batch with the device key for one node
  (its peer id is in the signed bytes, not in the request) and one
  sequence number (rule 3).
- The node's check is two calls with its own floor test between them (ADR
  0014 section 2.5, "Order for a prekey batch"), so an unsigned
  batch cannot make it decompress 100 curve points:
  1. `VerifiedPrekeyBatch::verify_signature`: the structural rules the
     signed bytes depend on, the account, the writer (the active holder of
     the device id in the node's `DeviceListJoin`), then the signature over
     the bytes rebuilt with the node's own peer id. It returns a
     `SignedPrekeyBatch` with the sequence and the body digest, and
     without the keys.
  2. The node's sequence floor and byte-identical retry test (sections
     2.6, 2.9; not in this crate).
  3. `SignedPrekeyBatch::check_key_forms`, only for a batch that will be
     stored: it returns the `VerifiedPrekeyBatch`, the only holder of
     the keys. The pool cap and the duplicate ids come after.

**Module notes: `crates/crypto/src/prekeys.rs`.**

Prekey bundles: what a device publishes so others can start a session with
it, and the private halves it keeps (ADR 0025 section 10, ADR 0001).

`generate_static_prekeys_with_registration_id` makes the static part of a bundle: one signed
prekey and one Kyber prekey (ML-KEM-1024, PQXDH), both signed with the identity
key; the device publishes it as a `DeviceBundle` signed by its device key
(ADR 0014 section 2.6, `crate::device_bundle`). The one-time prekeys are
made in batches by `crate::prekey_batch::generate_one_time_prekeys` and
added to the private halves with `PrivatePrekeys::add_one_time_prekeys`.
`generate_prekeys_with_registration_id` makes the static part and one
one-time prekey in one bundle. `PrivatePrekeys::rotate_static_prekeys`
replaces the static part and keeps the old pair as the retired pair for
`RETIRED_STATIC_PREKEY_GRACE` (ADR 0014 section 2.6.1).

**The registration id is the device's, drawn once** (ADR 0025 section 10,
`RegistrationId`): the generators take it, so every bundle a device makes
carries the same value. There is no generator that draws a fresh one per
call.

A `PublicBundle` may carry no one-time prekey: libsignal accepts that
(`process_prekey_bundle` at `b2a5c30`), and a node serves one without when
the pool is empty or the requester is over its limit (ADR 0014 sections
2.6, 2.7).

**Item notes: `generate_static_prekeys_with_registration_id` in `crates/crypto/src/prekeys.rs`.**

Generates the static prekeys of one device (a signed prekey and a Kyber
prekey, both signed with `identity`) and no one-time prekey, for the
device's own `registration_id` (ADR 0025 section 10): the value the device drew once
and keeps with its state, so that every bundle and session of the device
carries the same one.

Returns the `PublicBundle` to publish (as a `DeviceBundle`, ADR 0014
section 2.6) and the `PrivatePrekeys` to keep. The creation time stored
in the signed and Kyber prekey records comes from `clock`; the system clock
is never read here, because libsignal's own `KyberPreKeyRecord::generate`
would call it (it panics on `wasm32-unknown-unknown`) and `clippy.toml`
forbids that call.

**Errors.**

`CryptoError::ClockBeforeEpoch` if `clock` is before 1970;
`CryptoError::Internal` if libsignal refuses to sign.

**Module notes: `crates/crypto/src/prekeys/plaintext.rs`.**

The plaintext of the sealed private prekeys: the one canonical byte form of
a `PrivatePrekeys`.

```text
signed prekey (141) ‖ Kyber prekey (4814) ‖ retired (1) ‖ [retired pair (4963)]
  ‖ count (1) ‖ count × one-time prekey (69)
retired pair = signed prekey (141) ‖ Kyber prekey (4814) ‖ stamp (8, BE ms, 0 = unstamped)
```

The field layouts are in `secrets::codec`. The retired byte is 0 or 1 and
says whether the retired pair follows (ADR 0014 section 2.6.1); its ids
differ from the current ones. The count is at most
`MAX_HELD_ONE_TIME_PREKEYS` (100: ADR 0021 section 2.0, ADR 0014 section 2.8),
so the plaintext is at most 16 820 bytes, and its length alone says whether
a retired pair is held and how many one-time prekeys: `plaintext_shape`.
The registration id and the device id are in the AAD of the seal, not here:
the caller of `open` supplies the ones it expects. Not a public format: only
the sealed form (`crate::local_protection::prekey_wrap`) leaves the crate.

**Module notes: `crates/crypto/src/prekeys/secrets/codec.rs`.**

The byte form of the three private prekey holders, for sealing under the
root key (`crate::local_protection::prekey_wrap`).

```text
one-time prekey  = id (4, BE) ‖ public key (33) ‖ private key (32)                        69 bytes
signed prekey    = id (4, BE) ‖ created (8, BE ms) ‖ public key (33) ‖ signature (64)
                   ‖ private key (32)                                                     141 bytes
Kyber prekey     = id (4, BE) ‖ created (8, BE ms) ‖ public key (1569) ‖ signature (64)
                   ‖ secret key (3169)                                                    4814 bytes
```

Every field has a fixed length, so there is exactly one encoding of a
value and nothing is parsed past a fixed size. The decoder refuses what
the encoder never writes: an id outside `1..=MAX_PREKEY_ID` (ADR 0014
section 2.6 rule 4), a Curve25519 public key that is not canonical (bit 255
set or a value of p or more; `CurvePublicKey::from_serialized`, ADR 0001
section 2.9), a Kyber public key whose type byte is not ML-KEM-1024 (`0x0A`,
ADR 0012 section 4 work item PQ-15; `KemPublicKey::from_serialized`), a Curve25519
private key that
is not clamped (libsignal serializes it clamped, so another bit pattern is
a second encoding of the same key), and a Kyber secret key whose type byte
is not ML-KEM-1024. A stored round-3 `Kyber1024` prekey (`0x08`) is refused,
never converted. It also refuses a pair that does not belong together:
libsignal's `KeyPair::from_public_and_private` checks nothing, so
each Curve25519 private key must derive the public key stored beside it, and
the Kyber public key stored beside the secret key must equal the one the
secret key embeds (the ML-KEM-1024 decapsulation key of FIPS 203 algorithm
16 is `dk_PKE (1536) ‖ ek (1568) ‖ H(ek) (32) ‖ z (32)`; libsignal at
`b2a5c30` stores it after its one type byte). The Kyber secret key is
checked twice: its embedded `ek` must equal the stored public key,
and a decapsulation round-trip must work: the decoder encapsulates to the
stored public key with the crate's own generator (`AbortingRng`, ADR 0013)
and decapsulates with the secret key, and the two shared secrets must be
equal (compared in constant time). That ties `dk_PKE` and `H(ek)` to `ek`:
a wrong `dk_PKE` decrypts to another message, and a wrong `H(ek)` gives the
decapsulation another `(K, r)` pair, so the re-encryption check fails and
ML-KEM returns its implicit-rejection secret instead of the shared one. The
one part left unchecked is `z`, the implicit-rejection seed, which
decapsulation reads only for a ciphertext that fails the re-encryption
check: no valid ciphertext reaches it, and its value cannot be derived from
the rest of the key, so a corrupted `z` is a documented limit (pinned by
`a_changed_kyber_rejection_seed_is_not_detected_a_documented_limit`). An
independent `H(ek)` check would need SHA3-256, and no ADR fixes a `sha3`
crate for this crate (ADR 0012 names `libcrux-sha3` for another purpose
only), so none is made. The `SecretKey` that libsignal builds for the
round-trip is a plain copy the crate cannot wipe, as the `PrivateKey` at
`derives_public_key` and the records at accept (ADR 0001 section 3). The
decoder runs on bytes that already passed the AES-GCM tag, so these checks
are the canonical-form rule (a value is checked for its exact length and encoding before it is hashed or signed), not a defence against a forger.

The encoders append to a `Zeroizing` buffer the caller reserved at full
size, so nothing is copied by a reallocation; the decoders copy each private
key into its wiped block at once.

**Module notes: `crates/crypto/src/signature_gate.rs`.**

The gate in front of the signature checks of received records (section 2.5.2, and the section 8 row
"Record-verification limit, its queue and the directory job bound: values"):
at most `limit` requests hold a permit, at most
`queue` more wait for one in arrival order, and any further request is
refused at once without running a signature.

**Why here, and concrete.** A gate behind an open trait could be replaced by
an implementation that always admits, so the node gets no such trait: the
only `Slot` comes from a `VerificationGate`, and each gated entry (for
example `VerifiedProfile::verify_gated`) takes `&mut Slot` and calls it after
every check that needs no signature and right before the first signature.
The entries without a slot keep their signature for the clients and the
SDK, which verify what they asked for and hold no shared limit. Both forms of
an entry run one body, generic in its error, with a hook called right before
the first signature: `|| Ok(())` without a slot, so they cannot drift apart.

**One request, one permit.** A slot belongs to one request. Its first call
admits or refuses, and the answer stands for the life of the slot: a slot
holding a permit never waits again, so a second verification of the same
request cannot deadlock against a third request, and a refused slot stays
refused, so a request that ignored the refusal cannot go on to wait. The
permit returns when the slot drops, on an unwind too.

**One gate, built by its owner.** `VerificationGate<O>` takes a `GateOwner`
`O`, and `VerificationGate::new` consumes the `O::Charter` that only the owning
crate can make, so a gate of that owner exists once per charter. The node's
owner is `DirectoryGate` and its charter is `DirectoryCharter`, whose only
field and builder live in a private module of `directory::stores`, so the one
function that builds the gate (`DirectoryStores::open_for`) is the only caller
in the crate. Every record store takes a
`NodeGate` (`Arc<VerificationGate<DirectoryGate>>`), so none can build a gate
of its own with a limit of its own, and a gate of another owner is another type.
`VerificationGate::for_tests` stays under `test-support` and takes no charter.

**What the caller keeps in mind.** A wait parks the calling thread on a
`Condvar`, so a slot is for a blocking worker thread and never for an event
loop; on `wasm32-unknown-unknown` the standard library has no wait, and the
browser client only uses the entries without a slot. Never wait while holding
a database reader, writer or transaction: drop or finish with the slot first.

**Fairness.** Requests are served by ticket. A new request takes a free permit
only when nobody waits; otherwise it queues, so it cannot pass a waiter that
has not woken yet.

**Module notes: `crates/proto/src/directory.rs`.**

The messages of `/pigeon/directory/0` (sections 2.1, 2.2, 2.5.1 steps 1
and 2, 2.6 and 2.8): the typed `DirectoryRequest` and
`DirectoryResponse`, and the messages a device signs with its
authentication key, the static part of a device bundle (`DeviceBundle`)
and a batch of one-time prekeys (`PrekeyBatch`), with their signing
domains (section 2.12), the canonical bytes the device key signs and their
protobuf form (`proto/directory.proto`). It turns untrusted bytes into
typed values and typed values into canonical bytes, and does not touch the
network: `pigeon-net` carries these messages over `libp2p`.

What this module guarantees, before any other code sees a message:

- **Size first.** `decode` refuses more than the stream cap of 64 KiB and
  the cap of the kind of message (section 2.8.1, `limits`), chosen from
  the first byte (`request_cap`, `response_cap`), before protobuf
  touches the input.
- **Device id as received.** A `device_id` outside 1 to 127 is refused as
  the `uint32` it arrived as, before any conversion to `u8` (section 2.5.1 step 2),
  so 257 can never wrap to 1.
- **One value, one encoding.** A message is accepted only if it re-encodes
  to exactly the received bytes (ADR 0011 section 2.6).
- **Exact lengths**, the Kyber type byte `0x0A`, at most 100 one-time
  prekeys per batch.
- **Signed bytes rebuilt, never received** (`signed_message`, ADR 0011
  section 2.1).

What it does not check (no cryptography here, ADR 0004): that the keys are
canonical curve points, that the account is the identity key's, which key
is active, and the signatures. `pigeon-crypto` does that on top of this
module (`pigeon_crypto::device_bundle`, `pigeon_crypto::prekey_batch`).
It also has no policy: which request is served, how fast, and what a store
answers belongs to the node (`pigeon-node`).

**Module notes: `crates/proto/src/directory/prekey_batch.rs`.**

A batch of one-time prekeys (`PublishPrekeysRequest`, section 2.2,
section 2.6.1 rule 3): its validated values, the bytes the device key signs and its
protobuf form.

The signed layout (section 2.6.1; ADR 0001 section 2.3.1 \[A14\]), integers big-endian:

```text
"pigeon.prekey-batch.v1" || u8 len(node_peer_id) || node_peer_id
|| account_id (32) || u8 device_id || u64 sequence || u8 count
|| count x (u32 id || public_key (33))
```

The node peer id is not in the request: the node puts its own in, so a
batch signed for one node never verifies at another (section 2.9.1). The
one variable part has a length prefix and the list a count, so the message
parses without its total length.

**Module notes: `crates/proto/src/directory/prekey_count.rs`.**

What the decoder counts from the bytes of a `PublishPrekeysRequest` before
protobuf runs: how many entries the repeated `one_time_prekeys` field
holds.

Why: protobuf collects every entry of a `repeated` field into a `Vec`
before any cap applies, and an empty entry costs two bytes on the wire but a
whole `OneTimePrekey` in memory. A
`MAX_PUBLISH_PREKEYS_REQUEST_BYTES`
request of empty entries would make protobuf allocate about 4 000 items, and
the count is checked only after that. Walking the tags first, with the count
checked before the next entry is read, bounds the work to
`MAX_ONE_TIME_PREKEYS_PER_PUBLISH` whatever the bytes say.

Only top-level fields are walked: the contents of an entry are protobuf's
to read. A body the walk cannot read (a varint that does not end, a length
that runs past the body) is refused here and never handed to protobuf.

**Module notes: `crates/proto/src/directory/request.rs`.**

The requests of `/pigeon/directory/0` (ADR 0014 section 2.2): typed values
built from untrusted bytes in the order of section 2.5 steps 1 and 2.

1. **Size, before protobuf.** The stream cap and the cap of the kind of
   request, chosen from the first byte (`caps`); a first byte that is no
   request tag is refused here, before protobuf reads anything.
2. **One body field, before protobuf.** The body named by that first byte
   must be the only field of the envelope: it spans the whole message. A
   `publish_prekeys` body is also walked for its `one_time_prekeys`
   count, so protobuf never collects more entries than the cap.
3. **Protobuf, then the canonical re-encode check:** a request is accepted
   only if it re-encodes to exactly the received bytes (no unknown field, no
   explicit default, no padded varint; ADR 0011 section 2.6).
4. **Fields:** exact lengths, a `device_id` outside 1 to 127 refused as
   the `uint32` it arrived as, a record kind of the closed list, the bundle
   and the batch by `DeviceBundle` and `PrekeyBatch`.

No cryptography happens here (ADR 0004): keys are not checked for form and
no signature is verified.

### 2.7 One-time prekey rate limit

The ranges are safety rails. A node hands out a one-time prekey, and spends the allowance,
only when every rule holds; otherwise it serves the bundle without one and answers success, indistinguishably from an
empty pool. Why no error: an error would let anyone measure the pool and the limit state with one request. Both limits
are checked before either is charged, so a requester over its own limit cannot burn the target's budget.

Why the requester is the **source prefix**, not the `PeerId`: a `PeerId` costs one key generation, so a limit on it would
be decoration against anybody who wants to drain a target. A connection with no IP source is given no prekey (fail
closed). Users behind one address, or one reverse proxy, share a bucket; the node does not read forwarded-address headers,
which a client could forge. Configured peers have no exemption. The state is in memory, bounded without a new knob (a
bucket exists only after it handed out a key and is dropped when full again).

**Residual.** The pool of a device that is away can be emptied by its own contacts, at most one key for each contact
device and re-seal wait. While the outbox of the contact device is at its byte cap, each text that fails for it can cost
one more, one for each wait of the address. The node then serves the bundle without a one-time prekey, and the device
fills the pool at its next open.

#### 2.7.1 Values and rules

A node hands out a one-time prekey, and in the same step spends the allowance, only when
**all** of these hold; otherwise it serves the bundle **without** one and answers success, indistinguishably from an
empty pool (no error, no flag):

| Rule | Default | Meaning |
|---|---|---|
| Per requester, per target device | **10 per hour, burst 5** | A token bucket per (requester, `account_id`, `device_id`): capacity 5, one token regained every 360 s (10 per 3 600 s); a new bucket starts full. |
| Per target device, over all requesters | **200 per hour** | At most 200 one-time prekeys handed out for one (`account_id`, `device_id`) in any sliding window of 3 600 s. |
| The requester is known | | See "requester" below. |
| The pool is not empty | | An empty pool costs no token. |

Both limits are checked before either is charged, so a requester over its own limit cannot burn the target's overall
budget, and nothing is charged for a bundle served without a prekey.

**Requester.** The requester is the **source prefix** of the connection as the connection gate cuts it (IPv4
/32, IPv6 /56 by default), **not** the `PeerId`: a `PeerId` costs one key generation, so a limit on it would be
decoration against anybody who wants to drain a target. A connection with no IP source (one the node dialed, or an
address with no IP component) is not given a one-time prekey (fail closed). Users behind one
address share a bucket, which only means a later contact is served without the one-time key. The same holds for
clients that reach a node through one reverse proxy or relay: the node sees the proxy's address, so they all share one
requester prefix (an owner who puts a proxy in front of a node accepts that; the node does not read forwarded-address
headers, which a client could forge). If a gateway ever
forwards a fetch for a client (section 5, O1), it must carry the client's prefix, or the forwarded fetch is served
without a one-time prekey. Configured peers have no exemption.

**Levels of the source (decided on 2026-12-18).** The sentence above, "The requester is the **source prefix** of the connection as the connection gate cuts it (IPv4 /32, IPv6 /56 by default), **not** the `PeerId`", stays as written; restated for a native IPv6 source, the requester bucket is kept at three keys, the base prefix, its `/48` and its `/32`, by the level rule of ADR 0021 section 2.0 ("IPv6 levels"). The `/48` bucket is the base shape (burst 5, 10 an hour); the `/32` bucket is `min(4 x burst, 20)` = 20 at once and `min(4 x rate, 60)` = 40 an hour at the defaults (the largest value of each range is the ceiling, because the bucket has no total). Every level and the target's hour are checked before any is charged, a refused request takes from no level, a bucket that is full again is dropped at its own level, a restart starts every level full, and an IPv4 or folded source has one level. One `/48` therefore drains one `/48` share of a target, not one share per `/56`: draining the 200 an hour of a target at once takes 10 distinct `/32` allocations (200 / 20) and keeping it drained 5 (200 / 40), where 40 and 20 `/56` prefixes did (computed, not measured). The residual of section 5 is unchanged in kind: a prefix is scarcer than a key, not unforgeable.

**State.** In memory, never persisted; a restart resets it. It is bounded without a new knob: a bucket exists only
after it handed out a key and is dropped once full again (a full bucket carries no information), so
the table cannot hold more entries than one-time prekeys were handed out in the last 1 800 s (a bucket with all five
tokens spent is full again after 5 x 360 s); the per-target window holds at most 200 timestamps and exists only
for a target served in the last hour. Each entry is paid for with a real one-time prekey of the pool.

**Node configuration** (validated at start-up like the connection-gate values; the node refuses to start with a value outside
its range, with the check on the pair where noted; zero is refused everywhere). The **ranges** are safety rails:

| Key | Default | Valid range | Cross-check |
|---|---|---|---|
| `prekey_requester_per_hour` | 10 | 1 to 60 | |
| `prekey_requester_burst` | 5 | 1 to 20 | at most `prekey_requester_per_hour` |
| `prekey_target_per_hour` | 200 | 1 to 1 000 | at least `prekey_requester_per_hour` |
| `max_one_time_prekeys_per_device` | 100 | 1 to 100 | the wire maximum of section 2.8.1 |
| `allow_new_identities` | off | on or off | section 2.4.1 |
| `max_identities` | none | at least 1 | required with `allow_new_identities`, forbidden without it; no number is decided, so the owner chooses (as `max_mailboxes`). Counts identities that enter through this node, not replicated or bridged ones (section 5, O6) |

The node enforces them in `crates/node/src/records/prekeys/limits.rs`.

### 2.8 Size caps

Every message stays at or below the control-plane cap, read with a hard stream limit before decoding, with a tighter cap
per message so one field cannot use the room of another. The batch cap is a decision, not a derived value. The worst case
for one account is below 1 MiB (section 2.8.1); the per-identity space limit of ADR 0021 section 2.0 is not built yet
and has no value.

#### 2.8.1 Values and rules

Every request and response of `/pigeon/directory/0` is at most **65 536 bytes** (64 KiB, ADR 0009 section 2.7), read with a
hard stream limit before decoding (section 2.5.1 step 1). Tighter caps per message, so a field cannot use the room of another:

| Message | Cap (encoded bytes) | Why |
|---|---|---|
| `FetchRecordRequest`, `FetchBundleRequest` | 128 | kind or id, 32-byte account id, framing |
| `PublishRecordRequest` | 65 536, and its `record` field at most **65 520** (`MAX_RECORD_BYTES`) | the whole message is the 64 KiB cap, so the record field is the 16 bytes of framing less; no legal record is that large (below) |
| `FetchRecordResponse` | 65 536, `record` at most 65 520 (`MAX_RECORD_BYTES`) | same |
| `PublishBundleRequest`, bundle inside `FetchBundleResponse` | 4 096 for the `DeviceBundle` | content is 1 913 bytes (sum of the fields in section 2.6.1); 4 KiB is a round ceiling with room for framing |
| `FetchBundleResponse` | 4 352 | bundle 4 096 plus one one-time prekey and framing, 256 |
| `PublishPrekeysRequest` | 8 192 | 100 keys of at most 45 bytes encoded (4 500), signature and header |
| `ErrorResponse` and the small responses | 128 | |

- **Records.** A record is at most `MAX_RECORD_BYTES` (65 520), defined once in `crates/proto/src/identity_records/limits.rs`, and the largest record the structural caps
  allow is far below the cap: `DeviceList` at 1 024 entries about 50 KB, `Profile` about 48 KB, `IdentityDoc`
  about 28 KB, each with its capabilities and extensions at their caps (ADR 0011 section 2.6.4, "Fields and caps"; computed in `crates/proto/src/identity_records/limits.rs`). The compile-time checks of that file hold each against `MAX_RECORD_BYTES`, and `directory::limits` asserts that it is the message cap less the framing, so every record that decodes can be published and served here and none is accepted at decode and refused at fetch. Every runtime check of the `record` field, in `pigeon-net` and in the node (`fits_record_field` of `directory::limits`), reads that one value and is defense in depth, never a second cap.
- **One-time prekeys.** At most **100** per `PublishPrekeys` (`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`, a wire constant, checked
  after the size cap) and at most `max_one_time_prekeys_per_device` stored per device (section 2.7.1). A one-time prekey is 37
  bytes of content (`u32` id, 33-byte key). 100 is a round number of the order other prekey directories use for a
  batch; it is a decision, not a derived value.
- **Per account.** Worst case stored for one account, all structural caps at their maximum: the three records
  (about 126 KB), 127 bundles of about 2 KB, 127 pools of 100 keys of 37 bytes: **below 1 MiB**. The "space
  limit per identity" of ADR 0021 section 2.0 is not built yet and has no value. `max_identities` bounds only the
  identities that enter through this node; the total a node holds, replicated and bridged records included, is to be
  bounded by a per-network quota of the swarm design, which is not published yet (section 5, O6).
  [ADR 0032](0032-device-auth-pq-signature.md) (Accepted, not built) moves this worst case to below 2 MiB, by the
  rule of this section (its section 6.4), when the device ML-DSA-87 key of milestones M2.6a and M2.6b is built.
- **Linking bundle (not on this protocol).** The temporary linking bundle is exactly 1 881 bytes and its four requests have their own caps (ADR 0025 section 9.4; section 5, O3).

The caps of the whole message, the bundle and the batch live with their compile-time checks in one module of `pigeon-proto` (`directory::limits`), like `mailbox_v1::limits`; the caps of the fetch requests, the small responses and the `FetchBundleResponse` live there too, and so does `fits_record_field` (`crates/proto/src/directory/limits.rs`), which reads `MAX_RECORD_BYTES`, the one cap of the `record` field, from `identity_records::limits` (`crates/proto/src/identity_records/limits.rs`); `crates/proto/src/directory/caps.rs` applies them per message kind, and `pigeon-net` holds the libp2p codec (`crates/net/src/directory/codec.rs`).

### 2.9 Replay and rollback: version floors

A floor is a stored number per subject that only goes up. A write is accepted above the floor, or equal to it with
byte-identical content (idempotent). `STALE` carries `current` only for the public records, and for a bundle and a batch
only after the `XEdDSA` signature verified. Why a device does not trust `current`: it is not signed, so a node could
report `u64::MAX - 1` and make the device sign a list at `u64::MAX`, which has no successor and locks the account out
of every later `DeviceList`. After `STALE` the device fetches the list the node serves, verifies it fully and signs again
above **that list's** version, and signs nothing when the node serves no verified list or the numbers do not agree.

A floor protects an honest node from a replayed old record, a bridge or a recorded-traffic attacker. It does not protect
against a node that lies or that lost its database (the trust-on-first-use gap of AG6); the floors that count for a
reader are the client's (ADR 0011, AG6). The exits from a publication that cannot go on (resend after a purge, a node
that never returns, a floor beyond the window) are rules of section 2.9.1 for the same reason: a number a node reports is
not signed, so no single node can steer a device into dropping data.

#### 2.9.1 Values and rules

The version rule of ADR 0011 section 2.6.4 and ADR 0012 section 10.1 AG3 and AG6, made concrete for a node. **A floor is a stored number per
subject that only goes up.**

| Subject | Floor | A new write is accepted when |
|---|---|---|
| `IdentityDoc`, `DeviceList`, `Profile` of an account | the highest accepted `version` of that kind | `version` is above the floor, or equal to it with byte-identical content (idempotent: success, nothing changes). `u64::MAX` has no successor. An equal version with different bytes is `STALE`. |
| Device bundle | the highest accepted `DeviceBundle.version` of that (account, device id, device authentication key) | as above |
| One-time prekey batches | the highest accepted `sequence` of that (account, device id, device authentication key) **on this node** | strictly above, or equal with a byte-identical body (section 2.6.1 rule 3) |

**A key carries one device id in the join** (ADR 0011 section 2.6.4, merge list point 3: the entries of one key join to one device id), so a floor
for (account, device id, key) and a floor for (account, key) are the same row; section 2.6.1 and section 2.10.1 write it (account, key).

**The floors of a key survive its purge (section 2.6.1).** After the bundle and the pool of a key were deleted,
the floor row is all that is left: a bundle version or a batch sequence at or below it is `STALE`, an equal one too.

- **A stale `DeviceList` still teaches its revocations** (section 2.4.1, "Revocations that arrive below the floor"): it is
  refused as a record and the floor does not move, but its verified tombstones join the node's view. So does a higher
  list refused as `CONFLICT` (section 2.4.1, "Revocations carried by a list refused as `CONFLICT`"): its verified tombstones join
  the node's view and the floor does not move.
- `STALE` carries `current` only for the public records (the version is public) and, for the bundle and the batch,
  only after the `XEdDSA` signature verified (section 2.5.1 step 5).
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
  floor): the linking step (ADR 0025 section 9.9, A9) or the recovery step ends, in the code with `StepFourError::StaleNotConfirmed`
  and `RecoveryError::StaleNotConfirmed` (a fetch that fails ends it with its own error; in the linking a node that serves no list ends it with `StepFourError::Sdk`). `current` never raises a
  floor by itself. The number of such rounds is LV15 (ADR 0025 section 9.12). A recovery step that ends after its first request
  keeps its new profile and the kept list, so the next list is still signed above the kept version (section 2.4.1, "After a
  linking publication that may have reached a node").
- **Format ratchet (AG6).** With each floor the node keeps the record's signing-domain version, read from the
  record's `format` field (ADR 0011 section 2.6.4; `RecordFormat::of_received_record`). Only format 2
  (`.v2`) is read, `.v1` is retired (ADR 0012 section 10.2 V5); when a format 3 of a record is accepted for an account,
  format 2 of that kind is refused afterwards. Built: the node stores the format with each floor and applies the
  ratchet on every accept, with unit tests (`crates/node/src/records/format.rs`). Not built: a decoder for a format 3
  and its end-to-end test, which belong to PQ-3 (ADR 0012 section 10).
- **Client-side bundle floor (optional).** A client may keep the highest bundle `version` it saw per (account, device key)
  and refuse a lower one. v1 does not require it: a rolled-back bundle can make a first message undeliverable, not
  readable, and the device-key signature already ties the bundle to the active key (section 2.6.1).
- **What a floor does and does not protect.** It keeps an honest node from being rolled back by a replayed old record,
  by a bridge, or by an attacker who recorded traffic. It does not protect against a node that lies or that lost its
  database (a node with no floor accepts the first record it sees: the trust-on-first-use gap of AG6, written down).
  The client floors are the ones that count for a reader: the version rule of ADR 0011 section 2.6.4 and the format
  ratchet of AG6, applied to what it fetched; a client that reaches only a stale node sees a stale list until it
  reaches a current one (when the propagation of records is built, planned for milestone M2.9, a client compares
  versions on every connect; its design is not published yet).
- **Replay of a signed request.** The records need no nonce: replaying a valid record that is at or below the floor
  does nothing. The bundle is version-bound. The batch is bound to the node, to the device and to a sequence, so a
  captured batch cannot be replayed to the same node (sequence), to another node (peer id) or for another device
  (account and device id are signed).
- **Resend of a signed bundle and batch.** A device that stopped after it signed its bundle and its batch sends the
  same bytes again, which the node answers as already applied (section 2.6.1 rule 3, the table above). Every other refusal of
  a resend signs nothing and keeps the record and the profile. The exit from a `STALE` answer (section 2.6.1 rule (b), after a
  purge) is the device's: it checks that it is not removed, fetches and verifies the account's `DeviceList` in the
  same call and requires that it lists the key as the active holder of its id, verifies its kept bundle under the
  account keys and that device, and signs the same public content again at `max(own, reported) + 1` (the bound of
  section 2.6.1 rule (b); the largest `u64` is never signed). The batch that goes with it is always **new**: new one-time keys
  with new ids (section 2.6.1 rules 1 and 4), never the kept public keys, since some may have been served before the purge; its
  count is the kept count, or the room under the cap of held private keys when that is smaller (no room is a batch
  of no keys, which is valid). The record, the counter `publication.signed.v1` and the sealed private keys are
  written in one transaction before the request leaves, and the one-time private keys of the replaced batch are
  retired (the bullet "Retired one-time keys" below). At most one message is signed again per message per call; a
  `STALE` answer to the bytes signed again is the same node fault. One path does it for the linking tail,
  `activate`, `finish` and `resume`. This exit never deletes the first refusal of the next bullet, so a kept node
  that answers `STALE` cannot restart its 24 hours.
- **A first publication that no node confirmed.** The first publication keeps its IdentityDoc, its DeviceList, its signed bundle and batch (`publication.pending.v1`), the counter `publication.signed.v1`, the sealed private prekeys and the ledger entry in one transaction before the first request leaves, so a stop leaves all of them or none. The publication is confirmed when the node took the four messages and served the two records back; only then is the pending record deleted. Until then the device sends the same four messages again, only to the node whose peer id the batch is signed for, only when the user asks, after it checked that they verify for this account and device and that it holds the private half of every prekey in them. It signs nothing, whatever the node answers: the exits after `STALE` and to another node do not apply, because both need a list that a node serves. The kept records have no age limit; the static prekey pair rotates by its own rule at the first static step after the confirmation. While the publication is unconfirmed the device sends no refill and rotates no prekey. **Open residual (availability, low):** a node that the batch is signed for and that never returns, or refuses for good, leaves that account unpublished. The bound is one new account with no contacts; when the node took the `IdentityDoc` and the `DeviceList`, restoring from the seed works. Milestone M2.8 closes it with a first publication signed for another node.
- **Removing a profile whose account was never signed.** A creation that stopped before it signed its first records leaves
  a profile that can never publish: the witness of the creation went with the process. `UnfinishedProfile::remove_never_signed`
  removes such an open profile whole, by the removal order of ADR 0008 section 2.10, and refuses every other one with no file
  changed. It reads all of this again from the profile, under the lock that the open took and that is held to the last
  removal: (1) the first publication is `NotSigned`; (2) the device id is 1, because only the first device creates an account;
  (3) the profile holds each of the five records that a creation writes (`account.id.v1`, `device.id.v1`, `device.state.v1`,
  `profile.format`, `seed.sealed.v1`) and beside them only canonical rows of drawn ids (`prekey.used.v1.<id>`). It lists what
  is allowed, not what forbids: any other name refuses, so a kind of record that is added later refuses by itself. A
  record that cannot be read refuses too. **Limit.** "Never signed" is what this profile knows, not proof that no
  account exists. Two profiles of an account that exists read the same: an older copy of the folder, from before the
  signature, that was put back; and a profile that an open with the seed of that account made again. No check on this device can
  tell them apart, and a node that answers "unknown" proves nothing. The account itself is not lost: it is restored from its
  seed. So a front end tells the user to keep the seed and never says that no account exists.
- **A publication kept for a node that never returns (exit O1).** The batch is signed for one node (section 2.6.1 rule 3), so
  a call at another node is refused with no request, naming the node it was signed for and the time from which it
  moves. The first such refusal is stored once, `publication.first_refusal.v1` (`u8 format (1) || u64 BE Unix
  seconds`, exactly 9 bytes, a time of 1 or later, strict decode), with `put_if_absent`, so a later refusal never
  moves it; the time comes only from the clock the caller injects, and a clock at or before 1970 is refused with
  nothing written. A call at another node at or after the first refusal plus 86 400 seconds (24 hours, section 8, decision row "Re-sign window and publication exits: values") checks that the device is not removed, fetches
  and verifies the account's `DeviceList` at that node in the same call and requires that it lists the key as the
  active holder of its id, requires that the kept record is still the one the call read, and signs a fresh batch
  for the node it reached (the peer id of the authenticated connection, never one parsed from the address) at the
  highest batch sequence signed plus 1, with new one-time keys and the count of the `STALE` exit above; the kept
  bundle is sent as it was signed. The record, the counter, the sealed private keys, the retired list and the
  deletion of the first refusal are one transaction, written before the request leaves. The first refusal is also
  deleted in the transaction that finishes the publication and in the one that keeps a new publication. One path
  does it for the linking tail and the recovery.
- **Retired one-time keys.** The one-time private keys of a batch that a move or a `STALE` re-sign replaces are retired,
  never wiped at once: a first message may already have used one. `publication.retired.v1` (`u8 format (1) || u16 BE
  count || count × (u32 BE id || u64 BE stamp)`, ids strictly increasing in `1..=0xFFFFFF`, a count from 1 to the cap of
  held one-time private keys, re-encoded and compared, an empty list is no record) lists them at stamp 0 (not yet
  published), and every write is pruned to the held set read for that write, so it never grows past that cap. The
  transaction that finishes the publication stamps every entry at 0 with the finish time, so the 30 days start when the
  fresh batch is published, never at signing; a later move keeps the stamps already set. The refill adds entries
  (section 2.6.1, the paragraph on the refill and the custody ledger): the keys that a node's answer shows gone, stamped
  with the time of the answer, all the ids of a node that gave no answer for 30 days, stamped with the time of the step
  of the network that last sent it a batch (section 2.6.1 says which nodes a step stamps), the keys taken from the list
  of a node that the node answers with anything but a receipt, the keys of kept bytes sent again that a node refuses or
  answers `STALE`, and the keys of a list that a batch was signed after (the gap rule of the same paragraph), each
  stamped with the time of the answer or of the new batch, or at 0 when the clock gives no time. By the two rules of the
  retired pair (section 2.6.1), never at the opening of the profile itself, the entries stamped at least 2 592 000
  seconds (30 days, the same row of section 8) before the time up to which every own network was read to the end, and by
  the late rule those stamped at least 5 184 000 seconds (60 days) before the clock, are removed from the sealed set and
  from the list in one transaction; their `prekey.used.v1` records stay, so a wiped id is never drawn again. A clock set
  back or one that gives no time wipes nothing and the open goes on; a damaged record of either kind fails the call or
  the step with a typed error and is never read as absent (the custody ledger `prekeys.custody.v1` is damaged the same
  way). The signed prekey and the Kyber prekey of the kept bundle are not retired. `Profile::publication_status` shows
  the state (pending since, first refusal, the time of the move, the next wipe, the number of retired keys) and holds no
  key, id or batch.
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
  recovery (the list of section 2.4.1, signed above everything kept and fetched, the rounds of LV15); and the profile is
  removed only after a verified list that a node serves shows the key revoked. A call whose answer was lost keeps
  the profile and the revocation it kept, signs nothing again, and removes the profile once a served list shows
  the revocation. If the revoking list never reached a node, no served list shows it and the call returns `RevocationNotServed`, keeping the profile: another device of the account revokes the key (or the user recovers on another path and revokes it there), and the same call then removes the profile. The user then recovers on the same path: a new profile, a fresh key and its own floor. The
  counter `publication.signed.v1` is per profile and goes with the file; the floor of a node belongs to the key
  (section 2.6.1 rule (a)), so the fresh key signs its bundle at version 1. The revocation holds for every copy of the key,
  including one that published after the backup; the front end says so beside the preview, before the person confirms. No wire, stored-by-node or
  signed layout changes and no new durable record. A lying custodian of the kept publication (the unsigned
  `current`) can make the user wait at most 24 hours from the first refusal at another node, after which a call at
  another node of the account moves the publication there (exit O1 above), so the exit is never the only way on;
  it cannot make the exit run unconfirmed, revoke without the live re-proof, or remove a profile that no served list
  shows revoked.

### 2.10 What a node stores, and for how long

The latest accepted bytes of each record, the floors and the join, the latest bundle and pool of each device id, the floor
row of each key, the rate state (memory only) and the intro queue (ADR 0021 section 2.7.1). The records, bundles and pools
have no time-based expiry; an unread intro blob expires (ADR 0021 section 2.7.1). Nothing is deleted to make room. The node never stores a private key, a password or a seed, nor a log of who fetched which account;
no `AccountId`, swarm key, prekey id or requester prefix reaches a log line at info level or above.

#### 2.10.1 Values and rules

| Item | Stored | Kept until |
|---|---|---|
| The latest accepted `IdentityDoc`, `DeviceList`, `Profile` of an account | the received bytes, unchanged | the node's owner removes the account or the network ends it; **no time-based expiry** (ADR 0021 section 2.0 states it for delivery mailboxes; these records have no lifetime in ADR 0011 section 2.6.4). Nothing is deleted to make room: a new account that enters through this node is refused at `max_identities` (replicated and bridged accounts: O6) |
| The floors of each kind, and the join of the accepted `DeviceList`s (section 2.4.1) | numbers and a set of up to 1 024 entries with the checkpoint floor and count of ADR 0011 section 2.6.4, merge list point 7 and the served floor and count (section 2.4.1), derived (tombstones and floors learned from stale lists and from lists refused as `CONFLICT` included, section 2.4.1); the tombstones below the floor are dropped in the commit that raises it (row D22 of ADR 0025 Appendix A), except a tombstone of the served list, kept until the served floor covers it (section 2.4.1) | as long as the account is kept (a floor that is dropped with the record is a rollback hole) |
| The latest `DeviceBundle` of each device id | the received bytes and the writer key | until an accepted `DeviceList`, or tombstones learned from a list answered `STALE` or `CONFLICT` (section 2.4.1), make the writer key not the active one for that id (immediate purge; the floor stays, next row), or the account is removed |
| The one-time prekey pool of each device id | id and key of each unserved key, in arrival order; the sequence floor; **the SHA-256 digest of the last accepted batch request body** (a local comparison value, never sent, so it needs no domain) **and the `rejected` count of that batch**, which is what makes the byte-identical retry of section 2.6.1 rule 3 answerable after the keys were served | until the key is handed out (deleted in the same transaction), or the writer key stops being active (purge; the sequence floor stays, next row) |
| The floor row of each device authentication key that ever wrote a bundle or a batch here (section 2.6.1) | the highest bundle `version` and the highest batch `sequence`, nothing else; at most one row per entry of the account's join (1 024) | as long as the key is an entry of the account's join; a purge does not delete it; the rows of a key the join's floor drops are deleted in that commit (section 2.6.1 (c), (d)) |
| Rate-limit buckets and windows | memory only | until full again or an hour old (section 2.7.1) |
| The intro queue of each device id (ADR 0021 section 2.7.1; a node holds one only where it holds the device's pool) | the first-message blobs strangers wrote with a single-use ticket of this node (and the fallback messages of contacts without a valid write key), never replicated, counted against an intro storage budget separate from the mailbox quota; the tickets in memory, in the challenge store, with the purpose "intro ticket" | until the device reads and confirms them, until they expire (ADR 0021 section 2.7.1), or until the device key stops being the active holder of its id (purged with the bundle and the pool) |

The node never stores a private key, a password or a seed, nor a log of who fetched which account. The
existing log rules apply and this protocol adds one: an `AccountId`, a swarm key, a prekey id or a requester prefix
is never written to a log line at info level or above.

#### 2.10.2 Record stores enforce deletion and re-keying in the database

**Record stores enforce deletion and re-keying in the database.** Every table of the records file except the flag table gets, derived from the schema when the file is opened (a table added later is guarded without a list), a `BEFORE DELETE` guard trigger and a `BEFORE UPDATE OF <primary key>` guard trigger, dropped and created again on every open so an older file never keeps an old body; the connections run `PRAGMA recursive_triggers = ON`, so `REPLACE`, `INSERT OR REPLACE`, `UPDATE OR REPLACE` and a column-level `ON CONFLICT REPLACE` delete through the guard. Only the removal and purge helpers pass, through one scoped call (`with_deletes`) that inserts the one-row flag (`record_delete_flag`, a regular table because a SQLite trigger cannot read a `TEMP` table) after the helper's transaction begins and deletes it before the call returns, on success and on error, so a rollback clears it and a commit never holds it. A flag row found when the file is opened is stale and is cleared. After the schema is set up both connections are locked: SQLite's defensive mode is on and an authorizer refuses every schema change, `ATTACH`, `DETACH` and every `PRAGMA` that sets a value (`recursive_triggers`, `query_only`, `writable_schema`), so no statement on a records connection switches the guards off; the same authorizer refuses a write to the flag table outside the two statements of `with_deletes`, a write to the quota counter (`admitted_identity_counter`) that is not issued by its count triggers, and a write to any SQLite table (`sqlite_sequence`). Pinned by behaviour tests (`crates/node/src/records/delete_guard_tests.rs`, `delete_lock_tests.rs`, `database_tests.rs`, `bundle/purge_tests.rs`).

### 2.11 What a node learns from fetches (privacy)

The request carries the raw `account_id` (and the device id), so a serving node or a forwarding gateway learns **who looks
up whom**, and a bundle fetch is a stronger signal (this address is about to open a session with that device). v1 does
not hide it (threat model section 2). A fetch carries no account, device key or signature, so the node learns an IP and a `PeerId`, not
an identity. The answer reveals no pool state: an exhausted pool, a rate-limited requester, an unknown prefix and a device
that never published a pool give the same shape; that a node holds a bundle is not hidden (`NOT_FOUND`). The mailbox key
is not the device authentication key (a decision, ADR 0021 section 2.1.1), so a node that holds a mailbox registration
and every public record still cannot tell which device or account the mailbox belongs to; what can link them is outside
the records (IP, timing, one connection), which is why a client never sends its own-mailbox and its directory requests on
one connection.

#### 2.11.1 Values and rules

- **Reads of the records are public reads.** A node that serves `FetchRecord` learns the swarm key, the kind of record
  (the kind is part of the key), the time, and the requester's IP and prefix. **The request carries the raw 32-byte
  `account_id` (and the device id for a bundle), not only the swarm key** (designed, not built: the node will compute the key from it, section 2.3.1; today it stores and looks up records by the raw `account_id`), so every
  node that serves a fetch, and every gateway that forwards one, learns exactly which account was asked for, with
  nothing to guess. So **it learns who looks up whom**, as a gateway learns which mailboxes a client requests (threat model section 2, first row). When swarm keys are built (milestone M2.5b, section 2.3.1), the key being a hash will protect only what is stored, never the request.
- **A bundle fetch is a stronger signal than a record fetch**: it says "this IP is about to start a session with
  that account's device", at a known time. Signal's directory sees the same. v1 does not hide it (onion routing
  and OHTTP are "not protected in v1", threat model section 2; the adapted sealed sender (not built yet) hides the
  sender of a blob from the node, not a bundle fetch). The client lessens it by fetching a bundle only to
  open a session and by caching records.
- **The request never names the requester.** There is no account, no device key and no signature on a fetch, so a
  node learns an IP and a `PeerId`, not an identity. The rate limit uses the prefix, which the node already holds as
  a connection fact; it stores nothing about the requester's identity.
- **The answer reveals no pool state.** An exhausted pool, a rate-limited requester, an unknown requester prefix and
  a device that never published a pool all give the same response shape: a bundle without a one-time prekey.
  `STALE` reveals a floor only to a peer that proved it holds the device key (section 2.5.1 step 5).
  "No pool state" means the count of one-time prekeys and the requester's rate state. Whether a node holds a bundle
  for a device is not hidden: a fetch for a device the node does not hold answers `NOT_FOUND`. The `ReserveIntro`
  answer of ADR 0021 section 2.7.1 (a ticket or `DENIED`) therefore shows a prober no more than this answer does.
- **A node that publishes learns** the device's IP and the time of the publication (when a device was linked, when it
  refilled its prekeys), and, from the rate state, how many prekeys were handed out; it learns no key it can use.
- **Not learned:** content and any private key. A fetch or a publication adds no link between a mailbox and an identity
  (it carries no mailbox key). **The mailbox key is not the device authentication key** (a decision,
  ADR 0021 section 2.1.1): each mailbox has its own random key and write key, which appear in no record, and its id
  is the hash of that key, so a node that holds a mailbox's registration and every public record still cannot tell
  which device or account the mailbox belongs to. What can still link them is outside the records: the IP and timing
  of the same client's account-named requests (not protected in v1, threat model section 2), and any request on the same connection,
  which is why a client never sends its own-mailbox requests and its directory requests on one connection (ADR 0021 section 2.13.1, amending ADR 0018 §3.1 item 2). The intro queue of ADR 0021 section 2.7.1 sits next to the
  one-time prekey pool and is named by the account and device by design: a node that serves it learns who writes a first
  message to that device, as it already learns who fetches its bundle (above).

### 2.12 Strings

Four hash prefixes and two device-authentication-key signing domains are registered in ADR 0001 section 2.3.1 [A14] and listed in
section 2.12.1. No identity-key domain is added: the identity key signs no new message (ADR 0011 sections 2.2 and 2.6.4).

#### 2.12.1 Values and rules

Four hash prefixes (section 2.3.1) and two device-auth-key signing domains (section 2.4.1 and section 2.6.1). **Two are in code, four are designed,
not yet in code.** The two signing domains of the bundle and of the batch, `pigeon.device-bundle.v1` and
`pigeon.prekey-batch.v1`, are defined as `DEVICE_BUNDLE_DOMAIN` and `PREKEY_BATCH_DOMAIN` in
`crates/proto/src/directory.rs` (next to the layouts they sign), and are off the designed list. The four hash prefixes
(`pigeon.identity-doc-key.v1`, `pigeon.device-list-key.v1`, `pigeon.profile-key.v1`, `pigeon.device-bundle-key.v1`)
are still on `DESIGNED_NOT_YET_IN_CODE` in `crates/proto/src/signing_domains/registry.rs`, and the registry table of ADR 0001 section 2.3.1
has their rows with "not yet in code". No code computes a swarm key yet. Their definition in `pigeon-proto` and the SHA-256 builders in `pigeon-crypto` (ADR 0004: only `crypto` names a hash), from a typed `AccountId` and `DeviceId` so that no id outside 1 to 127 is narrowed to a `u8`, with test vectors, belong to the build of the swarm keys (section 2.3.1, not built yet); no code computes a swarm key before it.

The six strings, with their byte lengths and kinds, are rows of the registry of strings in ADR 0001 section 2.3 (ADR 0001 section 2.3.1, [A14]); this block holds no copy of them.

The two signing domains are prefix-free against the other eight domains of both lists (the existing test
`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain` runs over all of them), and the device auth key
signs nothing but registered domains (ADR 0001 section 2.3.1). No new identity-key domain is registered: the identity key signs no new message (ADR 0011 sections 2.2 and 2.6.4).

### 2.13 Module notes: `crates/sdk`

Reasoning that the module docs of `crates/sdk` anchor here; what the sections above already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**`crates/sdk/src/identity/reconcile.rs` (the reconcile).**

A node serves the signed bytes of the highest accepted version and never merges: the devices of an account join on
their own side. A revocation can therefore sit in a list that is not the one served (a stale list a relay delivered, a
list refused as `CONFLICT`), and the answer to the list that carries it is `STALE` or `CONFLICT` with the instruction
"fetch, merge and publish the next version". The reconcile is the finishing operation of a revocation that was kept
and that no node confirmed. A standby, removed or unconfirmed device is refused before any request, and a removed
device sends nothing for its own kept revocation (ADR 0027 section 2.4). The join is of the served list, every list
the caller received and the list this device kept (`Profile::next_list_base`, which also revokes every key whose
linking did not settle); it is published as v+1 unless nothing is left to sign: no offered key is recorded, the served
list holds the devices of the join, and the list this device kept is the served one or older than it (a kept list
that is newer than the served one, or has its version and other bytes, is one no node serves, so it is signed
over again). A key that a served list shows revoked is still a recorded change until this device signs and keeps
a list that revokes it (ADR 0025 section 9.9, "The A9 failure rule"). The standing of the device in the join is
checked before it signs: a standby or removed device signs nothing. Calling it again after a success publishes
nothing.

Received means every list whose two signatures verify against the `IdentityDoc` of the account, whatever the node
answered (accepted, `STALE` or `CONFLICT`). A list that does not decode or verify teaches nothing: it is left out of
the join, counted in `Reconciled::ignored_lists`, and cannot start a publication. A refusal is followed by a fresh
fetch and, if the join still differs, another publication, at most `MAX_LISTING_ATTEMPTS` in all (the one value of
every loop that publishes the own list, ADR 0025 LV15). A refusal is believed no further than a verified served list
shows, because the `current` of a `STALE` is not signed: after a `STALE`, a served list that is not above the version
floor the refused list was signed over ends the loop (`ReconcileError::StaleNotConfirmed`, the floor rule of
`own_list::proof`); after a `CONFLICT`, a served list that is not newer than the one the round was built from, or that
adds nothing to the join, ends it (`ReconcileError::ConflictNotResolved`), because another publication would only sign
the same join at the next version.

**`crates/sdk/src/recovery/finish/stuck.rs` (the stuck exit).**

The profile has a confirmed listing or is a linked device's, so `give_up` refuses it
(`RecoveryError::ListingAlreadyConfirmed`); no signature of the profile can answer the floor
(`ProfileError::PublicationNodeFault` with `NodeFaultCause::BeyondWindow`) and the batch can go to the node it was
signed for only. The exit runs under the recovery gate (the typed seed and the `GateResult`) through the operation of
the giving up of an unconfirmed recovery (`OwnListOperation::RecoveryGiveUp`). The user then recovers on the same path
with a new profile, a fresh key and its own floor (section 2.6.1 rule (a)); the signed floor record of the old profile
goes with its file, so nothing of it binds the new key. Order of the call: (1) the gate, before anything is opened;
(2) the profile is opened with the typed seed (a seed of another account is refused there); (3) the preview must be of
this profile and must not show less data than the profile holds now; (4) the publication must be in progress and the
listing confirmed; (5) the live resend of the kept publication at the node it was signed for: a node that takes it, or
answers `STALE` inside the window, ends the call as `StuckExit::Resumed` and nothing is revoked, any other error is
returned, only `BeyondWindow` goes on; (6) the list that revokes the key is signed with the rounds of the giving up,
and the profile is removed once a served list shows it. A profile that already kept the revocation (an earlier call
lost the answer) signs nothing again: the engine refuses a removed device, so the call reads the served list and
removes the profile only when it shows the key revoked.

**`crates/sdk/src/identity/first_publication.rs` (the first publication).**

`publish` runs in this order, and nothing is signed or sealed while a connection is open. (1) A probe connection to
the node proves the peer id its address ends in and is closed at once: a node that cannot be reached, or proves
another peer, ends the call before an id is drawn or a signature is made, and the creation witness stays for another
node. (2) The network ids, the room under the cap of held one-time prekeys, the creation witness and the removed-device
refusal are checked. (3) The ids of the batch are drawn and claimed in one durable store transaction (rule 4 of
section 2.6: an id is durable before it is signed or sent). (4) The records and the batch are signed for the peer id
the probe proved. (5) The records, the signed bundle and batch and the sealed private halves are kept in one transaction. (6) A second connection proves
the same peer id again and is refused if it proves another. (7) The records are sent. (8) The two records are read
back; only then is the batch confirmed in the ledger, the pending record deleted and the node kept as the node of the
account (`Profile::remember_node`, which replaces a kept one, for a resend too; an inbox writes that record only when
there is none, `Profile::remember_node_if_none`). The signing and sealing of
a batch takes seconds on a slow device, and a node drops a connection whose handshake outlasts its handshake timeout
(ADR 0021 section 2.14); the order keeps all of that work off an open connection, so the first request leaves right
after the second dial, and the probe is the one extra handshake, once per identity. A node lost between the two
connections leaves the records kept and the witness spent, as a failure after the first request does (the kept records are sent again, see below); a crash between
(3) and (5) burns at most one batch of the 2^24 ids and the witness goes with the process. `publish_through` (tests
only) takes the peer id from the connection it is given.

The private halves of the published one-time prekeys are sealed under the root key of the profile and written to it
before anything is sent: if that fails nothing is published, and if the publication fails afterwards the keys stay,
which is safe. A profile that already holds private prekeys refuses a second publication, because the held set cannot
be extended yet (`pigeon_store::private_prekeys`). The exact signed `IdentityDoc` and `DeviceList` bytes are written
to the profile before the first request and `DeviceIdentity::published_records` returns them verified: the records are
signed once and never again, because a second randomized signature at one version is a fork that every receiver
reports. The identity holds the `CreationWitness` of the confirmation (ADR 0001 section 2.5) and the first publication
takes it: a second call, or a call after a first one that failed once the witness was taken, ends in
`SdkError::FirstRecordsAlreadySigned`, so one confirmation signs one first list. `publish` and `publish_through` take
`&mut self` for that reason. After the node took the records they are read back to check that the node serves what it was given.
A publication that failed after the keep is sent again by `resend_first_publication`, which takes no witness.
`Profile::first_publication` tells at every open whether the first records were never signed, are unconfirmed or are confirmed; as far as this profile knows, a never-signed account is held by no node. A front end opens no mailbox and starts no linking before they are confirmed. For a front end that opens through `OpenedAccount::open_in` the types hold that: it answers a `ConfirmedProfile`, which alone starts a session, an `UnfinishedProfile`, which only gives its state, sends the kept records again and removes a profile that was never signed (section 2.9.1), or `RestoreKeysNotPublished`, which holds no profile. The older opens and `Handle::spawn` are public, so the `clippy.toml` of the client, which bans them there, holds the rest (ADR 0028 section 2.9, "The start of a session").

**`crates/sdk/src/recovery/publication.rs` (the tail of a recovery).**

The signed bundle and batch are written to the record `publication.pending.v1` and the private prekeys are sealed
before the first request leaves (`Profile::keep_publication`). With a fresh publication nothing was sent, so the
bundle and the batch are signed, kept, then sent. With a publication to send again a request may have left: nothing is
signed, no prekey id is drawn and `one_time_prekeys` is ignored; the kept bytes go to the node they are signed for.
Another node refuses them, with no request, until 24 hours after the first such refusal
(`RecoveryError::PublicationForAnotherNode` names that node and the time from which this one is served); from then on
that node gets a fresh batch and the kept bundle bytes (exit O1 of `profile::pending_publication::exits`). The private
halves a resend returns are the ones the kept batch names. A profile that published already (private prekeys held, no
record) is refused before any request, as the second set of private prekeys always was. A refusal of a resend
(`DEVICE_NOT_ACTIVE`, any other) signs nothing and keeps the record and the profile. A `STALE` after a purge is the
one answer signed again: the bundle and a new batch above the floor the node reports, once per message and only inside
the window of `exits` (section 2.6.1 rule (b)); beyond it the answer is `ProfileError::PublicationNodeFault` with its cause. A floor
beyond the window (a restored copy of a key that went on, or a node that reports a floor it does not hold) is the exit
of a stuck publication (`finish::stuck`): the user confirms what it removes and the key is given up under the recovery
gate.

## 3. Consequences

- A client can publish an identity (`IdentityDoc`, `DeviceList`, `DeviceBundle`, `PublishPrekeys`, in that order), and
  another client can start a session from `FetchRecord` and `FetchBundle`.
- The node holds two sorts of state with different rules: public, replicable, self-certifying records and static
  bundles, and a custodial, non-replicated pool of one-time prekeys. A swarm design that replicates "prekeys" must exclude
  the pool (section 5, O1).
- Revocation takes effect on a node at once for writes (the bundle and the pool are purged), but a client still has to
  fetch the new `DeviceList`; propagation with priority is not built yet (planned for milestone M2.9).
- The device must persist two counters per node it publishes to (the bundle `version`, the batch `sequence`) and can
  recover them from `STALE`.
- An attacker who can reach a node can degrade first messages to the no-one-time-key form for any account, at the cost
  of one burst per source prefix: 20 prefixes empty the default pool, which is half of the target's hourly limit (section 2.7.1). From then on every sender gets the bundle without the one-time key until the device refills. This is accepted: PQXDH still works without the one-time key. The device refills at every open and once every 24 hours while it stays open (section 2.6.1).
- `crates/crypto` offers the node and the client the builders and verifiers of the `DeviceBundle` and the batch with the
  device authentication key, the assembly of a `PublicBundle` from a static part and an optional one-time prekey, and the
  join of `DeviceList`s as persistent state.

## 4. Alternatives rejected

- **New variants in the mailbox protocol.** The mailbox limits are above the control-plane cap on purpose and the
  protocol shares a request vocabulary and challenge machinery that fetches here do not need. A separate protocol id also
  lets a client floor each independently (ADR 0012 section 10.2, row V10).
- **A challenge for every authenticated write** (as `Register` does). It adds a round trip and draws on the open
  challenges per peer (ADR 0021 section 2.0), and it does not stop the device's own retry from re-adding a consumed prekey. A
  signed, node-bound sequence does both.
- **Requiring a listed device key to submit `IdentityDoc`, `DeviceList` and `Profile`.** It would stop bridge nodes and
  other relaying clients (not built yet), and adds nothing: the record's own signature already decides whether it is the
  owner's.
- **Replicating one-time prekeys.** Two nodes would hand out the same key and the second first-message fails (section
  1). A consume protocol between replicas is a distributed counter for a key that is worth little.
- **Identity-signing the bundle.** Rejected by ADR 0011 section 2.6, bundle list (a 3.3 KB dual signature on every refill);
  this ADR signs only the static part, with the device key, 64 bytes.
- **Rate limit by `PeerId`.** Free to mint. By `PeerId` and prefix together would add a second table for no stronger
  bound than the prefix gives.
- **Telling the requester that the limit was hit.** An error would let anyone measure the pool and the limit state with
  one request, so the node serves the bundle without a prekey.
- **Network id in the swarm key.** No gain for anyone who knows the `AccountId` (2.3).
- **One swarm key per account for all three records.** A fetch would return 100+ KB when a client wants a 2 KB
  `IdentityDoc`, and a single key could not hold three independent version floors.
- **Deleting the floors with the bundle and the pool of a purged key.** It would accept once an older public bundle of a
  key that goes standby and active again, a replay that gives the replayer a choice of rotated-out prekeys and undermines
  the rotation bound. The kept row is the price of this ADR's rule that a floor lives as long as the account (section 2.6.1).

## 5. Open points and follow-ups

- **O1.** How a `FetchBundle` or a `PublishPrekeys` that reaches a non-custodial node
  gets to the custodian (it may route by swarm key alone, so that only the custodian learns the `account_id`, 2.11), and
  how a gateway forwards the client's prefix for the rate limit. The rules of 2.6 and 2.7 hold unchanged.
- **O2 (PQ-3).** The format ratchet for `/pigeon/directory/0`. Its `min_protocol_version` (PQ-4) is built as a client setting (ADR 0012 section 10.2, row V10).
  ADR 0012 section 10.2 has the rows V6 (the two device-auth domains), V7 (the four hash prefixes) and V10 (the protocol id).
- **O3 (closed by ADR 0025).** The bundle of the temporary identity of linking, before any `DeviceList` exists, travels on
  `/pigeon/mailbox/1` (`PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking`), never on this protocol; its rules are
  in ADR 0025 sections 9.2 to 9.5.
- **O6.** Intake of records that arrive by replication (not built yet) or by a bridge
  (not built yet): the "allow new identities" switch and `max_identities` do not apply to them (section 2.4.1), so the swarm
  design (not published yet) must specify how a per-network quota bounds the identities and bytes a node accepts that
  way, and what a node does when the quota is full (reject, never evict, as ADR 0021 section 2.0 says for mailboxes).
  Amended 2026-12-10: the intake rule is rule (d) of [ADR 0033](0033-swarm-placement-capacity-and-loss.md) section 2.5
  (Accepted, not built): at quota a node refuses an incoming replica with `QUOTA_EXCEEDED` and evicts nothing; O1 is
  unchanged.
- **O7.** Reconciliation of `DeviceList`s (not built yet; planned for milestone M2.5b) must also offer a node's
  stored list to a peer that holds a higher version, or that answered `CONFLICT`, so the peer learns its tombstones; a
  "send only if mine is newer" rule would leave the peer without the revocation. The receiving node pays no signature
  work when nothing is new.
- **F4.** `DeviceListJoin` learns the tombstones of a verified stale list, with
  an outcome that says "nothing new" before any signature is verified, and the order proptest over every received list
  whose signatures verify, whatever the node answers (accepted, `STALE` or `CONFLICT`).
- **F6.** An owner device that gets `STALE` or `CONFLICT` for a `DeviceList`, or whose join
  holds a tombstone the latest list lacks, publishes the merge v+1. It signs only behind the gate of ADR 0025 section 10 (password or presence, enforced in the SDK operation), as every own DeviceList signature does.

## 6. Residual risks

Each row states its bound and the date it was accepted; every row except R4 and R5 also names the work that closes it. R4 and R5 have no closer: R4 is permanent and R5 has no proportional fix (section 2.5.2).

| ID | Residual | Bound, status |
|---|---|---|
| R1 | A dropped publish is a dropped revocation: a node drops a publish unanswered when every verification permit and queue place is taken (R4), when its publish job class is full (R2), or when the share of the publish's source prefix is in flight (R5) (section 2.5.2, and the section 8 row "Record-verification limit, its queue and the directory job bound: values"), or when the directory read budget or response budget has no room for it (section 8, decision row "Directory byte budgets and the stream limit"; ADR 0021 section 2.14.1), or when its connection is over its request rate (ADR 0014 section 2.1), so a revoked key stays active on that node until the list is sent again | **Bound today** (ADR 0025 section 10, "A revocation that no node confirmed"): the revoking list is kept before it leaves (D14), so the key is revoked on the revoking device from the keep, whatever the answer. A dropped publish is a request with no answer: it is followed by one fetch of the served list, which signs and sends nothing; when that list shows the key revoked the revocation is done, and otherwise the call ends as an error that says the list is kept and that no node confirmed it, and the CLI names the finishing operation (`publish-device-list`, the gated reconcile). A revocation that no node confirmed never counts as done; the next list a gated action of this device signs carries every kept tombstone; nothing is signed without the gate, and the kept list itself is sent again by the own-list check of each network that has not shown it (ADR 0025 section 10, "A revocation in every network of the account"). A removed device does none of this for its own key (ADR 0027 section 2.4): the CLI names a revocation from another device of the account, or from a device recovered from the seed. At the node a dropped publish decides and stores nothing, and the same list sent again with a free place is taken. **What stays:** the revoked key stays active at that node from the drop until a sending finds a place, and an attacker keeps it there while, at each sending, it holds every verification permit and queue place of that node (ceil((L + Q) / share) source prefixes, 34 at the defaults on 8 cores (L 4, Q 64, share 2), 640 at the top values (L 256, Q 1024); 34 IPv6 /48s in 34 /32s at the defaults, 640 /48s in 160 /32s at the top, since a /48 holds at most one share of publishes and a /32 at most min(8, floor(L / 2)), never fewer than the share, R4), the publish job class (128 prefixes, R2), or the share of the revoking device's own source prefix (one client behind the same IPv4 address or IPv6 /56, R5), or the directory read budget (at the defaults, eight source prefixes and 128 connections, all the established slots, holding 512 streams at the first byte of a largest-cap request: 8 x 16 x 4 x 65 536 B = 33 554 432 B, `RBd` exactly; threat model section 2.9 "Denial of service against a node: open residuals", item "Residual, read budget of the directory protocol held by eight source prefixes") or the directory response budget (at most 8 IPv6 /48s in at least 2 /32s holding their eighth with stalled readers, at the default 32 MiB: 4 MiB for a /48 and 16 MiB for a /32; the share of the revoking device's own prefix at the R5 cost), or the store of kept request buckets at its total, so that a new connection from a prefix with no kept bucket starts empty and its first request within 100 ms is dropped (threat model section 2.9, "Residual, kept request buckets", accepted on 2026-11-04: 4096 source prefixes and 32768 handshakes a second at the defaults), or the kept bucket of the revoking device's own prefix (the R5 cost); a sending from another network escapes R5. A node the attacker makes unreachable keeps the key active there as well, with the client bound unchanged (the list is kept before it leaves): its handshake pool or its established slots (threat model section 2.9, "Handshake pool and established slots", accepted on 2026-11-08, and "QUIC Initial flood" while a QUIC listener is on); open connections keep working. A contact that fetches from that node meanwhile meets R9. **Pins:** `a_lost_answer_that_no_served_list_confirms_is_an_error_with_the_list_kept`, `a_revocation_taken_by_the_node_whose_answer_was_lost_is_read_back_and_published` and `a_stale_answer_that_nothing_confirms_ends_with_the_list_kept` (`crates/sdk/src/own_list/tests/kept_result.rs`); `a_publish_over_a_full_queue_gets_no_answer_on_the_wire` (`crates/node/tests/integration/directory.rs`); `a_connection_started_empty_earns_at_the_configured_rate` (`crates/node/src/request_limiter/tests.rs`, the request-rate path); `a_revocation_refused_at_a_full_queue_is_taken_on_retry` (`crates/node/src/records/gate_tests/busy.rs`); `the_publish_over_the_share_is_dropped_unanswered_and_reaches_no_store` (`crates/node/tests/integration/directory_publish_share.rs`, the R5 path); `a_publish_job_over_the_bound_is_dropped_before_any_task_starts` and `a_publish_the_job_bound_refuses_gives_its_share_back` (`crates/node/src/node/directory_jobs/tests.rs`, the R2 path: the bound there is the slot check, which refuses the request on the loop before any task exists; no test asserts the unanswered end of that path on the wire, and the client bound does not rest on it, because a refusal answered after the keep also ends with the list kept, `a_refusal_after_the_keep_is_a_kept_list_whatever_the_code`, `kept_result.rs`); `a_kept_revocation_of_a_sibling_names_publish_device_list` and `a_kept_own_revocation_names_another_device_and_the_recovery` (`crates/cli/src/commands/tests/device_commands/kept_texts.rs`); `a_directory_request_over_the_read_budget_is_dropped_at_the_first_byte` (`crates/net/src/directory/tests/read_budget.rs`, the read-budget path); `a_directory_fetch_over_the_response_budget_spawns_nothing` and `a_stalled_directory_reader_keeps_the_response_reserve_until_the_write_ends` (`crates/node/src/node/directory_jobs/tests/budget_tests.rs`, the response-budget path). **Closed by** the per-IPv6-prefix connection cap work (built: the connection caps per IPv6 /48 and /32, and the fold of 6to4, Teredo and NAT64 addresses into their IPv4 address, ADR 0021 section 2.0; the prefix cost of the node's slots is recomputed under them, computed from the defaults and not measured: 16 IPv4 addresses, or 16 /48s in at least 4 /32s, fill the handshake pool, and 8 IPv4 addresses, or 8 /48s in at least 2 /32s, hold the established slots left for strangers; the share of R4 stays per prefix, so the node side stays bounded by cost), the second-source list fetch work, before Gate M2, and the distributed denial-of-service run work, before Gate M5 (planned work, not built yet): a fetch from several nodes folds every answer, so a contact learns the revocation from any node that took it; and a distributed DoS run measures the directory read budget held by eight source prefixes and 128 connections and decides with that measurement whether a per-prefix share of `RBd` narrows it (a bound worse than its row opens a fix). Accepted on 2026-11-22; the read-budget clause, restated to the current defaults, accepted on 2026-11-23 |
| R2 | A publish can also be dropped at the bound of directory jobs with room in the queue, because a publish that waits for the write lock holds its job until it is stored | **Bound today:** the client bound of R1 holds for this path unchanged (the list is kept before it leaves, a publish with no answer is followed by one served-list fetch that signs nothing, a revocation no node confirmed never counts as done). At the node a publish takes a slot of the publish class after its share and before any task (`--max-directory-jobs`, J = 256 per class at the default, 2048 at the top; section 2.5.2, and the section 8 row "Record-verification limit, its queue and the directory job bound: values"); one that finds the class full is dropped unanswered on the loop, decides and stores nothing, takes no thread and gives its share place back, and a fetch keeps its own class. **What stays:** the revoked key stays active at that node while an attacker, at each sending, holds every publish slot: ceil(J / share) source prefixes, 128 at the defaults (share 2) and 1024 at the top job bound with that share; 128 IPv6 /48s in 128 /32s at the defaults (L 4), 1024 /48s in 256 /32s at the top job bound with L 256 (a /48 holds one share and a /32 at most min(8, floor(L / 2)), never fewer than the share, R4); a sending finds a slot only when one is free at its arrival; a sending from another network does not escape it. **Pins:** `a_publish_job_over_the_bound_is_dropped_before_any_task_starts`, `a_publish_the_job_bound_refuses_gives_its_share_back` and `a_fetch_is_served_while_publish_jobs_are_parked_on_real_blocking_threads` (`crates/node/src/node/directory_jobs/tests.rs`); `the_defaults_are_the_recorded_values` (`crates/node/src/config/verification_limits_tests.rs`, J = 256); the client pins of R1 (`kept_result.rs`, `kept_texts.rs`). **Closed by** the per-IPv6-prefix connection cap work (built: the connection caps per IPv6 /48 and /32, and the fold of 6to4, Teredo and NAT64 addresses into their IPv4 address, ADR 0021 section 2.0; the prefix cost of the node's slots is recomputed under them, computed from the defaults and not measured: 16 IPv4 addresses, or 16 /48s in at least 4 /32s, fill the handshake pool, and 8 IPv4 addresses, or 8 /48s in at least 2 /32s, hold the established slots left for strangers) and the second-source list fetch work, before Gate M2 (planned work, not built yet): the connection caps raise the prefix cost of the job class as of R4, and a contact learns the revocation from any node that took it. Accepted on 2026-11-22. |
| R3 | The re-decide of path 1 (section 2.5.1) verifies under the write lock. It runs only for a write whose first decision already passed the signature checks and that was overtaken by another write of the same account, so it needs a valid signer of that account, and it costs one more verification per overtaken write | LOW, availability. **Bound:** one more dual verification per overtaken write, only for a writer that holds a valid signing key of that account, and each such write first spent a token of its connection's request bucket (section 2.1.1); an overtaken write is decided again and is never stored below the floor. **Pins:** `an_overtaken_write_decides_again_without_waiting_for_a_permit` (`crates/node/src/records/gate_tests/lifetime.rs`), `a_device_list_overtaken_before_the_lock_is_stale_and_does_not_lower_the_floor` (`crates/node/src/records/overtaken_tests.rs`). **Closed by** the distributed denial-of-service run work, before Gate M5 (planned work, not built yet): a distributed DoS run measures the directory write path against the node-guide host rules and opens a fix for a bound worse than this row. Accepted on 2026-11-22. |
| R4 | An attacker with many source prefixes has one share for each, so the global limit and the job bound are the protection against many prefixes: holding every permit and queue place takes ceil((L + Q) / share) prefixes (34 at the defaults on 8 cores, 640 at the top values), filling the publish job class takes 128, and one /48 holds at most 2 publishes in flight and one /32 at most min(8, floor(L / 2)), never fewer than the share, whatever its connections and reconnects (section 2.5.2). R4 is permanent; the /48 and /32 caps only raise its cost | **Bound:** as stated in the residual column; the global limit, the queue and the job bound hold it. Permanent, so no closer. Accepted on 2026-11-06; the /48 and /32 counts restated on 2026-12-12 and again on 2026-12-17 for the group caps of the share. |
| R5 | Clients behind one prefix share one share: co-tenants, a reverse proxy, a NAT or a CGNAT that presents many clients as one address | **Bound:** the clients behind one source prefix (IPv4 /32, IPv6 /56) together have at most `--max-concurrent-publishes-per-prefix` publishes in flight, 2 at the default, so a co-tenant can hold the share of its neighbours and their publishes are dropped unanswered, with the client bound of R1; an operator behind a reverse proxy raises the flag (`docs/guide/node.md`). No closer: a key by account is chosen by the attacker and would be an escape (section 2.5.2). **Pins:** `the_publish_over_the_share_is_dropped_unanswered_and_reaches_no_store` (`crates/node/tests/integration/directory_publish_share.rs`). Accepted on 2026-11-06. |
| R6 | The busy wait holds the store's writer mutex: a write that needs the write lock waits for it up to the busy timeout of section 2.5.1 behind a slow publisher on another handle or process, with its store's writer mutex held; writes are serialized by SQLite anyway, and reads do not use that mutex | LOW, availability. **Bound:** the wait ends at the busy timeout of section 2.5.1 (5 s); a write gives its verification permit back before it goes for the write lock, so a slow publisher holds no permit or queue place of others, and the waiting write holds one publish job slot (R2). **Pins:** `a_bundle_gives_its_permit_back_before_the_write_lock` (`crates/node/src/records/gate_tests/lifetime.rs`), `a_fetch_is_served_while_publish_jobs_are_parked_on_real_blocking_threads` (`crates/node/src/node/directory_jobs/tests.rs`). **Closed by** the distributed denial-of-service run work, before Gate M5 (planned work, not built yet), as R3. Accepted on 2026-11-22. |
| R7 | A peer that holds a genuine stale `DeviceList` whose tombstones this node has not learned can corrupt its ML-DSA signature and make the node spend one ML-DSA-87 verification per request until any valid copy arrives. An unauthenticated peer who fabricates a tombstone (a new tombstone and a forged signature) costs one `XEdDSA` verification per request, which fails before ML-DSA: the same cost as a forged higher-version list | LOW. Bounded by the per-connection bucket (section 2.1.1); the order of cost a new identity's first document already has on an open node; no new knob. **Pins:** `a_bad_post_quantum_signature_costs_one_classical_and_one_post_quantum_check` (`crates/crypto/tests/work_count.rs`, the cost per request), `the_post_quantum_signature_is_checked_only_after_the_classical_one_passed` (`crates/crypto/src/dual_signature/tests.rs`, the fabricated tombstone costs one `XEdDSA` check), `a_connection_over_its_request_rate_is_not_served_and_others_are` (`crates/node/tests/integration/limits.rs`, the bucket). **Closed by** the distributed denial-of-service run work, before Gate M5 (planned work, not built yet): a distributed DoS run measures the verification cost per source against the host rules. Accepted on 2026-11-22. |
| R8 | The floor never moves past a `CONFLICT` list, so unlike a stale list its replay never becomes signature-free: a peer that holds a copy (lists are public) can make the node spend one dual verification per request | LOW. Bounded by the per-connection bucket; the order of cost of R7. **Pins:** `a_replay_of_a_refused_list_after_learning_is_a_plain_conflict_and_changes_nothing` (`crates/crypto/src/identity_records/device_join/conflict_tests.rs`), `a_list_takes_its_tombstones_and_nothing_else` (`crates/node/src/records/device_list/stale_tests.rs`), `a_connection_over_its_request_rate_is_not_served_and_others_are` (`crates/node/tests/integration/limits.rs`). **Closed by** the distributed denial-of-service run work, before Gate M5 (planned work, not built yet), as R7. Accepted on 2026-11-22. |
| R9 | **A stale contact list on the send path**. A sender that asks one directory node (today the client asks the first intro node that answers; no second node) can be served a `DeviceList` older than the contact's current one. The sender then seals for a key the current list revokes, and delivers it. The effect is confidentiality: the copy can be read by whoever holds that device's keys, and an inline grant hands that device this device's write key. **Receive side** (decided; R7 row of ADR 0002 section 2.10): a message names its sender only when a list a node served in this open of the profile confirmed the device, so a restored profile shows no message of a removed device as the contact's at a node that serves the revoking list | **Bound at the defaults:** per send, at most one copy per device id that the stale list shows active (ids 1 to 127, so at most 127 copies); the product path (`Messenger::send` and `accept`) asks for the list once per send, and the profile path (`Profile::seal_for_device` and `seal_grant_only_for_device`; `add_correspondent` only records the correspondent and fetches nothing) once per device address per profile open (ADR 0011 section 2.6.3, rule R4). Against a node that withholds the newer list or lies, the exposure is **unbounded in time**; against an honest stale node it lasts until that node stores the newer list. A removal publishes the new list to one node of each network of the account, so every other node that served the account before is a stale node, and so is every node of a network that did not take the list (ADR 0025 section 10, "A revocation in every network of the account"), until the own-list check sends the list to that network, nodes copy lists between each other or the owner publishes the list there (`publish-device-list` with the address of that node and the network; test `a_removal_published_to_a_node_that_served_the_account_reaches_the_contact_that_asks_it`, `crates/cli/tests/notices/device_commands/other_node.rs`). On the product path no send after the node serves it reaches the revoked key, on the profile path the same holds from the next open. The attacker needs the keys of a revoked device of the contact, and has to be, or to isolate the sender onto, the one directory node a send asks. On the receive side a node that withholds the revoking list, or an honest node that has not stored it, confirms the revoked device at the first fetch of the open, and its messages are then shown as the contact's (unbounded in number and time against a withholding node; against an honest node until the next product send or accept, or the next open on the profile path, after it stores the list). **Closed by** the second-source list fetch work, before Gate M2: the second-source fetch (planned, not built yet). **Pins:** `a_stale_node_lets_a_send_reach_a_revoked_key_until_it_serves_the_revoking_list` (`messenger` path), `a_direct_seal_learns_a_newer_list_only_at_the_next_open` (profile path), in `crates/sdk/src/profile/sessions/first_message/tests/sessions/first_send_after_open/stale_node_send.rs` and `first_send_after_open.rs`; receive side `a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_after_a_restore` (`first_send_after_open/receive_standing.rs`). Accepted on 2026-11-14. |
| R10 | **Recovery from a stale node row**. A device that recovers its account from a node that serves version `v_s` while the account's current list is `v_cur` takes the **lowest free device id of the list it fetched** and signs `v_s + 1` over it. The id can be taken in `v_cur` (a device added after `v_s`), so a current node answers `STALE`, `CONFLICT` or `DeviceIdTaken` and the recovered device stays unlisted there; the recovery ends after at most LV15 (ADR 0025 section 9.12) `STALE` rounds. The effect is availability for the recovered device, plus R9 for the contacts that reach only that node. **No revocation is undone where the newer list is held:** the join keeps tombstones, and a list of version at most `v_cur` is refused or is a fork that teaches nothing (the contact keeps the key revoked and its rows at 0) | **Bound at the defaults:** against a node that withholds the newer list, unbounded in time; against an honest node, until it serves a list above `v_s + 1` that carries the revocation. When `v_s + 1 == v_cur` the node refuses `v_cur` as `CONFLICT` and keeps serving `v_s + 1` until a device of the account signs the join above it (section 2.9.1, "A device that lost its counter"; LV15). The own view of the recovered device catches up at its next own-list fetch from a node that holds the newer list; there is no product driver of the own-list recheck of ADR 0025 section 9.12 yet, so that catch-up is event-driven. **Closed by** the multi-node recovery fetch work, before Gate M2: the change that makes a recovery fetch from more than one node (planned, not built yet). **Pins:** `a_recovery_from_a_stale_node_takes_the_free_id_of_the_list_it_serves` (`crates/sdk/src/recovery/tests/stale_node.rs`; control: a current node leaves the next id), `a_list_signed_over_a_stale_node_does_not_undo_a_revocation_a_contact_holds` and `a_recovered_list_above_the_held_version_joins_and_keeps_the_revocation` (`first_send_after_open.rs`). Accepted on 2026-11-14. |
| R11 | The cap of held one-time private keys equals the default batch, so after a move of a publication to another node (section 2.9.1, "A publication kept for a node that never returns") a default batch keeps no room, and the new node gets a batch of no keys until the retired keys are wiped and a refill runs | LOW, availability. **Bound:** the new node still gets the bundle and the batch of no keys, so a first message there is a session start without a one-time prekey; the retired keys are wiped 30 days after the finish, or about 60 when the queues of the device are not read to the end, and a refill has room from then on. **Pins:** `with_no_room_a_batch_of_no_keys_is_signed_and_the_bundle_still_is` (`crates/sdk/src/profile/pending_publication/exits/tests.rs`), `retired_keys_are_kept_until_30_days_after_the_finish_and_wiped_then` (`crates/sdk/src/profile/pending_publication/retired/tests.rs`), `a_publication_above_the_cap_of_held_prekeys_is_refused_with_the_cap_error` (`crates/sdk/src/identity/tests.rs`). **Closed by** the one-time prekey refill work (built): the refill of section 2.6.1 (one batch per open and per day of an open receiver, of the room under the cap, no threshold), which a refill after the wipe pins with `a_full_pool_is_refilled_only_after_the_retired_keys_are_wiped_at_30_days` (`crates/sdk/src/profile/pending_publication/refill/tests/answers.rs`). Accepted on 2026-11-22. |

## 7. Sources

- ADR 0011 sections 2.2 and 2.6.4; ADR 0025 sections 9.4, 9.9, 9.12 and 10; ADR 0009 section 2.7; ADR 0021
  sections 2.0, 2.1.1, 2.7.1 and 2.13.1; threat model sections 2 and 2.15; ADR 0012 section 10.1 AG2, AG3, AG6,
  section 10.2 rows V5 to V10, section 10.6; ADR 0001 sections 2.3.1 and 2.9.1.
- libsignal at the pin of ADR 0001 section 2.8.1: `rust/protocol/src/session.rs`
  (receiver: `get_pre_key` for a named id, no id is allowed; sender: the one-time key is optional),
  `rust/protocol/src/storage/inmem.rs` (`InvalidPreKeyId`), `rust/protocol/src/state/bundle.rs`.
- Code: `crates/proto/proto/identity.proto`, `crates/proto/proto/mailbox_v1.proto`, `crates/proto/src/limits.rs`,
  `crates/proto/src/identity_records/limits.rs`, `crates/crypto/src/identity_records/`, `crates/crypto/src/prekeys.rs`,
  `crates/crypto/src/bundle_wire.rs`, `crates/node/src/node/request_policy.rs`, `crates/node/src/request_limiter.rs`.
- The Signal X3DH specification on a missing one-time prekey (replay of the initial message, dependence on the signed
  prekey): https://signal.org/docs/specifications/x3dh/ (sections 4.2, 4.6 and 4.7).

## 8. Decision rows of the directory protocol

These rows are the decision log of the identity records, the device bundles and the one-time prekeys, with the values each one fixes. The values and rules are in the blocks 2.1.1 to 2.12.1. In sections 2.9.1, 2.13 and 8, "exit O1" (move a kept publication to another node after 24 hours) and "exit O2" (the re-sign window) name the two publication exits; the row title "O2 re-sign retires the replaced batch keys" means exit O2. They are not the open points O1 and O2 of section 5.

| Topic | Decision |
|---|---|
| Identity record transport and the one-time prekey limit (the limit decided on 2026-10-24; ADR 0014) | A second request-response protocol, `/pigeon/directory/0`, publishes and fetches `IdentityDoc`, `DeviceList`, `Profile` and device bundles and fetches-and-consumes one-time prekeys (ADR 0021 section 2.0). **Not built yet (no code computes a swarm key, block 2.3.1):** swarm keys are SHA-256 of a registered hash prefix and the `AccountId` (and the device id for a bundle). A record is self-certifying, so anyone who holds a valid one may relay it; a bundle and a prekey batch are written only by the device authentication key that is the active holder of the device id in the node's join of the `DeviceList`s, and a `DeviceList` that would bring back a revoked key is refused. Every message is at most 64 KiB, a bundle at most 4 KiB, at most 100 one-time prekeys per publish and per device; versions and sequences only go up. Each one-time prekey is held by one node and is never replicated. **Rate limit:** per requester (source prefix) per target device **10 per hour with a burst of 5**; per target device over all requesters **200 per hour**; at the limit the node serves the bundle **without** a one-time prekey, and PQXDH still works. The values are defaults of the validated node configuration, with ranges (section 2.7.1) |
| Waiting queue before the record-verification limit | When a node holds the most record-signature verifications it allows at once, the directory request waits in a short queue and is dropped unanswered only when the queue is full (section 2.5.2). The values are in the row "Record-verification limit, its queue and the directory job bound: values" and in section 2.5.2 |
| Record-verification limit, its queue and the directory job bound: values | Limit of concurrent record signature verifications: default half of the available parallelism rounded up, at most 64, 1 when unknown, range 1 to 256. Wait queue: default 64, range 1 to 1024, zero refused. Directory jobs per class (publish and fetch): default 256, range 1 to 2048, greater than limit plus queue; blocking threads `2 x jobs + 1`. Dropped requests get no answer and no error log. A publish can be dropped at the job bound with room in the queue (residual R2); a dropped revocation stays pending until retried (R1). An update of an identity document is verified received-first, so no residual remains for a forged classical signature. Per-source-prefix share of publishes in flight: value 2 per source prefix, clamped to the global limit by default, range 1 to the global limit, so zero and a value above it refuse to start; keyed by source prefix (never by `PeerId`, a client picks one per connection) at the base prefix and, for a native IPv6 source, at its /48 (the same share) and its /32 (at most min(4 x share, floor(L / 2)), never below the share), checked at every level before any is charged; no exemption for `None` or for `--peer`; taken before the job slot, released with it; flag `--max-concurrent-publishes-per-prefix`. Residuals R4 (many prefixes: the global limit is the bound, with the cost in section 2.5.2) and R5 (clients behind one prefix): accepted on 2026-11-06. The crypto side (the gate type, gated entries, the canonical-form and pinning checks) is built (section 2.5.2) |
| Directory byte budgets and the stream limit (decided on 2026-11-15; vendored `yamux`) | `/pigeon/directory/0` has the two ledgers of the mailbox protocol (same type, `pigeon_net::budget`): a **read budget**, default **32 MiB**, range 1 to 1024 (`--directory-read-budget-mib`; 512 x `MAX_DIRECTORY_MESSAGE_BYTES`, the 512 directory streams of 128 connections at 4 streams), reserved after the first byte of a request for the cap that byte names and held until the request is dropped, and a **response budget**, default **32 MiB**, range 1 to 1024 (`--directory-response-budget-mib`), reserved on the loop after the job slot and before the job is spawned for the largest answer of the kind of request and held until the write ends, with a share of an eighth (never under one 64 KiB answer) per source prefix, held at its /48 as well (the same share) and at its /32 for a native IPv6 source (at most min(4 shares, half the budget), never below the share: 4 MiB, 4 MiB and 16 MiB at the default 32 MiB), and one bucket for callers without a prefix. A request that does not fit a directory budget is dropped unanswered after its first byte (never answered `INTERNAL`, as the mailbox does: no wire change; the directory `ErrorCode` has the values `UNSPECIFIED` to `NETWORK_NOT_LISTED`, `INTERNAL` = 9 among them, and `INTERNAL` is answered only for a fault of the node, never for a request: a record store that fails, a stored record over the record cap (`MAX_RECORD_BYTES`) or an answer that does not fit the protocol caps, and a job that panics), counted in the one summary line a minute (`over_budget`, protocol `directory/0`) and writing no line of its own; the SDK returns a typed transport error and never sends it again on its own. No `--peer` is exempt. **Stream limit `V = 2 x --max-streams-per-connection + 4`** (12 at the default of 4, 36 at 16, 202 at 99: the two request-response protocols at their cap and the four streams of `identify`; the node opens no request stream): the yamux stream limit, so stream `V + 1` is refused with a go-away (an honest peer closes the connection, one that ignores the go-away keeps at most `V` streams); the swarm negotiates at most `V` inbound streams at once; the connection receive window is `V x 256 KiB`; QUIC gets the same stream limit and windows. The node does not serve `ping`: its inbound stream would live for the whole connection and keep its credit. The vendored `yamux` (`vendor/yamux/PIGEON-PATCH.md`) coalesces the bodies of small frames, so a stream holds at most `H = 3 x 256 KiB + 14 880 B` (about 3.06 x its credit) whatever the frame size. Memory: `2 x RBd + SBd` = 96 MiB, and the transport term `connections x V x H` = 128 x 12 x 801 312 B = 1.15 GiB at 128 connections at the defaults (computed), and the terms of ADR 0021 section 2.14 sum to 1.76 GiB, under 2 GiB (the system and the node's bounded tables outside the sum), a stated residual (ADR 0021 section 2.14; threat model section 2.9, "Stream count"; closer for its measurement: a planned distributed DoS run, not built yet) |
| Re-sign window and publication exits: values (decided on 2026-11-08) | Exit O2, the re-sign window: the device keeps a durable highest bundle version and batch sequence it signed per key and re-signs at max(own, reported) + 1 only when reported <= own + 1 024; above that the answer is a node fault and the next node is tried; a restored profile beyond the window stays on the accepted residual. Exit O1: after 24 hours from the first refusal, at the next open, the device signs a fresh batch for another node of the account networks; the old batch private keys are kept 30 days after the new batch is published, then wiped by the rules of section 2.6.1; the user sees the state. The private keys of a batch replaced by an O2 re-sign are retired with the same 30 days, stamped when the O2 re-sign finishes and wiped by the same rules. |
| Exit of a publication stuck beyond the re-sign window (decided on 2026-11-14) | Closes the restored-profile residual named in the row "Re-sign window and publication exits: values", which stays as written. A profile whose resend is answered with a floor above its highest signed number plus the window of that row is given up under the recovery gate, and the user recovers again on the same path with a fresh key on its own floor (the floor of a node belongs to the key, section 2.6.1 rule (a), and the counter of the profile goes with its file). Never automatic: the refusal names a cause, the user reads a preview of what is removed (counts per family; no key or account) and confirms it, and the exit proves the refusal again at the kept node before it signs anything. The rule is ADR 0025 section 9.9 (recovery, point 5) and section 2.9.1. No value is added: the window and the 24 hours of the exit of the other row are that row's. Residual (MEDIUM): the floor a node reports is not signed, so a lying custodian of the kept publication can make the user wait or confirm an exit that drops local data, never run it unconfirmed or remove a profile that no served list shows revoked; closer: the exit of the re-sign window (section 2.9.1) |
| O2 re-sign retires the replaced batch keys | The rule is the sentence of the row titled "Re-sign window and publication exits: values"; this row does not repeat it and adds no value: the 30 days are that row's. Timing: the stamp is taken when the publication of the re-signed batch is confirmed (the finish of the re-sign), never when it is signed; the keys are wiped by the two rules of section 2.6.1, 30 days after the stamp once the queues were read to the end and from 60 days after it by the late rule; a clock earlier than the stamp wipes nothing. Closer: the implementation of the rule (section 2.9.1). One related low residual: the cap of 100 equals the default batch, so a moved default batch can leave a batch of no keys at the old node until the wipe and a refill; its closer is the refill of section 2.6.1, which closes R11 |
| Retired signed and Kyber prekey pair | G = 30 days from the first confirmed publish of the version + 1 bundle, or from the first step at or after the rotation + G that sent the kept bytes and got no confirmation (the silent bound), or, on a removed device, from the first look of the late rule after the removal; one retired pair; wiped by the device, with its seen base keys, in one transaction: once every own network was read to the end by a round that began at or after stamp + G, or by the late rule from stamp + G + 30 days (the longest intro expiry) whatever was read, at an attempt that comes 24 hours or more after the first one that found the pair late. Rules: section 2.6.1. |
| Rotation period of the signed and Kyber prekey pair | R = 30 days (2 592 000 s), a protocol constant and not a setting: the pair rotates at an open, or at the daily step of a receiver that stays open, when it is at least R old and no retired pair is held; the signed bundle is kept in `prekeys.rotation.v1` and sent unchanged until the pair is wiped. Rules: section 2.6.1. |
| One-time prekey refill and custody ledger | One batch per open per intro node and one more every 24 hours while the receiver runs, the room under the held cap, no threshold; a custody ledger per node; keys an answer shows gone are stamped at that answer; every retired one-time key is wiped by the two rules of the retired pair, counted from its own stamp. Rules: section 2.6.1. |
