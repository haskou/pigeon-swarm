<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0014 — Transport of the identity records, the device bundles and the one-time prekeys

- Status: **Proposed** (2026-10-24, card PS-308). It moves to Accepted when the security lead approves the card. The
  rate-limit values of 2.7 are a **user decision** (2026-10-24); everything else, including the bounds in 2.7, the
  requester definition and the caps, is a decision of the technical director on PS-308, for the security lead to
  confirm or change.
- Date: 2026-10-24
- Author: TD-PS308 (technical-director) · Reviewer: security-lead (card PS-308)
- Spec: `docs/architecture/v1-design.md` §3.1 (identity records), §3.2 (devices, bundles), §4.3 (64 KiB control-plane
  cap), §4.4 (swarms), §4.5 (mailboxes, quotas, request limits), §4.7 (propagation between networks), §4.8 (what each
  actor can learn), §7.3 (attacks that must fail)
- Inputs: ADR 0011 §2.1, §2.6 (the records, the device bundle that the identity does not sign, devices keyed by key,
  S2, no pointer in the `IdentityDoc`), ADR 0012 §2.1 AG3 and AG6, §2.8 (dual signatures), ADR 0001 §2.3 [A4] (the
  registry of `pigeon.` strings), §2.9 (`AccountId`), the node request policy of PS-128 (`crates/node`), the mailbox
  protocol (`crates/proto/proto/mailbox.proto`), the record code of PS-020 (`crates/proto/src/identity_records/`,
  `crates/crypto/src/identity_records/`), the bundle code of PS-014 (`crates/crypto/src/prekeys.rs`, `bundle_wire.rs`)
- Versions: libsignal **v0.105.4**, commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d`; `prost` **0.14.4**
- Unblocks: PS-309 (implementation in `pigeon-proto` and `pigeon-node`), then PS-022 (create identity and publish
  prekeys)

## 1. Context

PS-020 made the three public records (`IdentityDoc`, `DeviceList`, `Profile`) and decided that the per-device bundle
is not signed by the identity (ADR 0011 §2.6). PS-014 made the bundle (signed prekey, Kyber prekey, one-time prekey).
Nothing says how any of it gets to a node, how another client gets it back, where it is stored, who may write it, or
what stops a stranger from draining the one-time prekeys of a victim. The only protocol is `/pigeon/mailbox/0`:
`Put`, `Get`, `Challenge` and `Register` of opaque blobs, keyed by random 256-bit mailbox ids that are not tied to an
identity (spec §4.5). PS-022 cannot publish an identity without it.

Facts this ADR builds on, each checked in the sources:

- A record is self-certifying. Its dual signature (`XEdDSA` and ML-DSA-65) is made by the identity, `AccountId` is the
  hash of the identity key, and the version rule refuses an equal or lower version (ADR 0011 §2.6). Who submits a
  record therefore adds nothing to its authenticity.
- The bundle is not identity-signed. Only the signed prekey and the Kyber prekey are signed (by libsignal's own
  messages, ADR 0011 §2.3 b). The registration id and the one-time prekeys are unsigned (ADR 0011 §2.6, last
  paragraph).
- A revoked device that holds the seed has the same identity key. A signed prekey and a Kyber prekey of a revoked
  holder of a device id still carry a valid identity signature. A bundle slot that is addressed only by (account,
  device id) is reused when the id is reused (ADR 0011 §2.6, "Devices keyed by key, ids reused").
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

A libp2p request-response protocol, one request and one response per stream, the same shape as `/pigeon/mailbox/0`
(ADR 0012 V10: the version is the protocol id, additive fields inside a version only, a floor in the client's
validated configuration, card PQ-4). Protobuf package `pigeon.directory.v0`, file `crates/proto/proto/directory.proto`
(written by PS-309; the sketch in 2.2 is the contract). It is a separate protocol, not new variants of the mailbox
messages, because the mailbox protocol's limits (`MAX_BLOB_BYTES` 256 KiB, `MAX_REQUEST_BYTES` above 64 KiB) are
knowingly above the control-plane cap (`crates/proto/src/limits.rs`), and this one must stay at or below it.

A node is a "prekey directory" (spec §4.1). It serves this protocol next to the mailbox one, behind the same
connection gate and the same per-connection request bucket (PS-128): every request on a stream of either protocol
spends one token of its connection, and a request over the rate is dropped unanswered. Configured peers (`--peer`)
keep the exemption of the user decision of 2026-10-23, **except from the one-time prekey limit of 2.7**, which has no
exemption.

Every message of the protocol obeys the canonical-form rule of ADR 0011 §2.6: it is accepted only if it re-encodes to
exactly the received bytes (no unknown field, no field out of order, no explicit default, no padded varint).

### 2.2 Messages

```proto
syntax = "proto3";
package pigeon.directory.v0;

// Closed list. A new kind is a new value (never reused), as in ADR 0011 §2.1.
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
  PublicPrekey kyber_prekey = 8;       // key 1569 (type byte 0x08), signature 64 by the identity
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
}
message ErrorResponse { ErrorCode code = 1; uint64 current = 2; }   // current only with STALE
```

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

The bundle is located from the `AccountId` and the device id, as ADR 0011 §2.6 and spec §3.1 say (no pointer field).
The device id is **not** the device key, because a client that wants to message a device id does not know its key
before it has read the `DeviceList`; the binding of the slot to the right key is done by the signature of 2.6, not by
the address.

- One prefix per object, not one prefix and a kind byte: the keys of different kinds can then never be confused, and a
  new object type is a new string (ADR 0012 AG2), as with the handle index keys (spec §3.6.4).
- The prefixes are **hash prefixes** in the ADR 0001 [A4] registry. They end in `-key` so that none is a prefix of a
  signing domain or of another string (`pigeon.profile-key.v1` against `pigeon.profile.v1`), and none is reused for a
  signature. Registered by addendum [A14] of ADR 0001 and in `crates/proto/src/signing_domains.rs` (2.12).
- The key does not include a network id: an `IdentityDoc` lists its networks in the clear, each network is its own
  swarm, and the key would only be different, not private, for anybody who knows the `AccountId`.
- In full-replication mode (spec §4.4) a node holds everything it can; in k-copies mode the key is the DHT position.
  The records and the static bundle are replicated by the rules of §4.4. The one-time prekey pool is not (2.6).

### 2.4 Who may write

A node answers every write by the first matching row. "Verified" means checked by `pigeon-crypto` (the node may depend
on it, ADR 0004), never by a hand-written check in the node.

| Record | Who may write | What the node checks |
|---|---|---|
| `IdentityDoc` | **Anyone who holds a valid record** (the identity made it; clients, other devices and bridge nodes relay it, spec §4.7). The signature is the authorization, not the submitter. | Canonical form and caps; `identity_public_key` canonical and `SHA-256("pigeon.account-id.v1" \|\| key)` equals `account_id` (ADR 0001 §2.9); both signatures under the record's own keys; the ML-DSA key equals the one in the stored document, if any (ADR 0012 §2.8, pinned); version rule (2.9). **A first document of an unknown account that a client submits on this protocol** is also subject to the node's admission policy: the owner allows new identities (`REGISTRATION_CLOSED` otherwise), the identity count is below `max_identities` (`QUOTA_EXCEEDED`), and the document lists the network this node serves (spec §4.2, §4.5). **That switch gates only identities that enter a network through this node** (spec §4.5). A record that was admitted at another node and reaches this one by replication (spec §4.4) or by a bridge (spec §4.7) is not refused by the switch or counted by `max_identities`; its intake is bounded by the per-network quota of §4.4, which the swarm card specifies (open point O6). An update of a known account is accepted whatever networks it lists, so that a leave is learned. |
| `DeviceList` | Anyone who holds a valid record (same reason). | The account has a stored `IdentityDoc` (`UNKNOWN_ACCOUNT` otherwise: publish the document first); both signatures verified with **that document's** keys, never with a key from an unsigned field (ADR 0011 §2.6, "Which keys verify"); version rule; **no revival** (below). |
| `Profile` | Anyone who holds a valid record. | As for `DeviceList`, without the revival rule. Image bytes are not parsed by the node; only the declared fields are checked (PS-299). |
| Device bundle (static part) | **The device authentication key that is the active holder of `device_id` in the node's view of the account's `DeviceList`** (`DEVICE_NOT_ACTIVE` otherwise). | `DeviceBundle.device_auth_public_key` is that key; its `XEdDSA` signature verifies over the rebuilt bytes (2.6); the bundle's identity key equals the stored `IdentityDoc`'s; both prekey signatures verify under that identity key; key forms and lengths; Kyber type byte `0x08` only (ADR 0012 V8); version rule. |
| One-time prekey batch | The same key. | Signature over the rebuilt, node-bound message (2.6); sequence rule; pool cap; key forms. |

**The node's view of the `DeviceList` is the join, not the latest list.** An owner device may publish a higher version
that did not see a revocation yet (ADR 0011 §2.6 point 4). The node would then authorize writes by a revoked key. So
the node keeps, per account, the join of every `DeviceList` it accepted (the entry-wise join of ADR 0011 §2.6 point
3, computed with the same `pigeon-crypto` code as the contacts' `VerifiedDeviceList::verify(…, Some(&known))`), and
**refuses a new list that lists as not revoked a key the join holds as revoked** (`CONFLICT`: the publisher fetches,
merges and publishes v+1). It serves the signed bytes of the highest accepted version, unchanged; the client joins on
its own side. A revoked key is therefore never an active writer on this node, in any order of arrival (spec §3.1,
§7.3 "resurrecting a revoked device through a merge").

**What authorization does not give.** A revoked device that still holds the seed can sign a `DeviceList` v+1 and so
re-authorize itself; revocation protects against lost devices that stay locked, not against a thief who has the seed
(PS-306 states it in the threat model; the remedy is a new account). The node cannot tell that device from the owner.

**Linking order (for PS-024).** A new device can write its bundle only after a `DeviceList` that lists its
authentication key is stored. Spec §3.2 step 4 ("the new device publishes its prekeys and the existing one signs the
`DeviceList` v+1") is therefore executed as: the existing device publishes the `DeviceList` v+1 first, then the new
device publishes its bundle. The temporary identity of linking steps 1 and 2 has no `DeviceList`; how the existing
device downloads that bundle is not decided here (open point O3).

### 2.5 Order of checks

Cheap before expensive, no signature work for what a counter refuses, and the same order on every node so the
answers do not depend on the implementation:

1. **Size**, while reading the stream: more than the cap of 2.8 for this message is refused before any decoding.
2. Decode and the canonical-form re-encode check; exact lengths and caps; key forms (ADR 0001 §2.9). **Every
   `device_id` field (`DeviceBundle`, `FetchBundleRequest`, `PublishPrekeysRequest`) outside 1 to 127 is refused
   (`INVALID`) here, as a `uint32`, before any conversion to `u8` for a swarm key or a signed message**, so a value
   such as 257 can never wrap to a valid id.
3. Admission and prerequisites (account known or admissible, `DeviceList` stored, writer active).
4. **Version or sequence against the floor, for the three public records**: before the signatures, because the
   ML-DSA-65 verification is the expensive step and the version is public.
5. Signatures, over bytes rebuilt from the decoded fields, never over received bytes (ADR 0011 §2.1). **A dual-signed
   record is verified with the `XEdDSA` signature first and the ML-DSA-65 signature only if that one passed**, so the
   expensive check is spent only on a record that already has a valid classical signature (both are still required,
   ADR 0012 §2.8). **For the bundle
   and the prekey batch this step comes before the floor check of step 4**, so a peer that cannot sign with the device
   key never learns a floor (2.9, 2.11); the `XEdDSA` check is cheap.
6. Store in one transaction that **re-reads the floor** it just compared against (a concurrent writer cannot slip
   an equal or lower version in between).

### 2.6 The device bundle and the one-time prekeys

The bundle is split in two, because its two halves have opposite properties.

**Static part** (`DeviceBundle`): registration id, identity key, the signed prekey, the Kyber prekey. It changes when
the prekeys rotate, it is public, and it can be replicated like a record. ADR 0011 §2.6 keeps the identity from
signing it, and that stays. This ADR adds a signature by the **device authentication key** (not the identity), with
the domain `pigeon.device-bundle.v1`, a device-auth-key domain of the ADR 0001 [A4] list:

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
binding of ADR 0011 §2.1 is in the bytes: `account_id`, `device_id`, `version`, and the key itself.

The node also deletes the bundle and the pool of a key as soon as an accepted `DeviceList` makes that key no longer
the active holder of its id, and never serves a bundle whose `device_auth_public_key` is not the active one.

**One-time prekeys** are unsigned (ADR 0011 §2.6 point 3) and have a different job: each must be handed out **at most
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

   The node peer id binds the batch to one node (as the mailbox proofs do, ADR 0001 [A4] rows for `pigeon.mailbox-get.v1`),
   so a batch cannot be replayed to another node. The `sequence` must be higher than the node's floor for that device.
   A request that repeats the floor with a byte-identical body is answered as applied without changing anything, so the
   device's own retry after a timeout cannot put a consumed key back; any other request at or below the floor is
   `STALE`. Ids already in the pool are not added twice.
4. **Random ids (requirement for PS-022 and the device code).** A device draws every one-time prekey id at random from
   the 24-bit range with the OS generator, as `generate_prekeys` does (`MAX_PREKEY_ID`), and never reuses an id it
   still holds or has served. Sequential ids would show a node how many keys the device has made and used, and let an
   id come back after it was served. The node ignores an id already in the pool (counted in `rejected`).
5. **A pool cap.** At most `max_one_time_prekeys_per_device` (2.7) per device. Keys that do not fit are not stored and
   counted in `rejected`; nothing is deleted to make room (spec §4.5). A batch of zero keys is valid and answers
   `stored`, which is how a device learns when to refill (it spends one sequence number).

**Without a one-time prekey.** A bundle served without one is a valid libsignal bundle (Context). The first message
then has one property less: without the one-time key the initial message can be replayed and is accepted (X3DH
§4.2), and its forward secrecy depends on how soon the signed prekey is rotated (X3DH §4.6, §4.7; PS-163). That is the cost the user accepted at the
limit (2.7).

Unsigned stays unsigned: a node that swaps a one-time prekey for its own makes the first message undeliverable (the
receiver does not hold the id) and learns nothing; that is the "withhold or swap" case of ADR 0011 §2.6 point 3, a
denial of service on first contact that the client answers by trying another node.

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
  about 23 KB (computed in `crates/proto/src/identity_records/limits.rs`). PS-309 adds a compile-time check that the
  largest of those plus the envelope fits in 65 520, as the existing checks do for 65 536.
- **One-time prekeys.** At most **100** per `PublishPrekeys` (`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`, a wire constant, checked
  after the size cap) and at most `max_one_time_prekeys_per_device` stored per device (2.7). A one-time prekey is 37
  bytes of content (`u32` id, 33-byte key). 100 is a round number of the order other prekey directories use for a
  batch; it is a decision, not a derived value.
- **Per account.** Worst case stored for one account, all structural caps at their maximum: the three records
  (about 110 KB), 127 bundles of about 2 KB, 127 pools of 100 keys of 37 bytes: **below 1 MiB**. The spec's "space
  limit per identity" (§4.5) needs no new number for this. `max_identities` bounds only the identities that enter
  through this node; the total a node holds, replicated and bridged records included, is bounded by the per-network
  quota of spec §4.4 (open point O6).

The constants live in one module of `pigeon-proto` (`directory::limits`) with the compile-time checks, like
`mailbox::limits`.

### 2.9 Replay and rollback: version floors

The ADR 0011 §2.6 version rule and ADR 0012 AG3 and AG6, made concrete for a node. **A floor is a stored number per
subject that only goes up.**

| Subject | Floor | A new write is accepted when |
|---|---|---|
| `IdentityDoc`, `DeviceList`, `Profile` of an account | the highest accepted `version` of that kind | `version` is above the floor, or equal to it with byte-identical content (idempotent: success, nothing changes). `u64::MAX` has no successor. An equal version with different bytes is `STALE`. |
| Device bundle | the highest accepted `DeviceBundle.version` of that (account, device id) | as above |
| One-time prekey batches | the highest accepted `sequence` of that (account, device id) **on this node** | strictly above, or equal with a byte-identical body (2.6 rule 3) |

- `STALE` carries `current` only for the public records (the version is public) and, for the bundle and the batch,
  only after the `XEdDSA` signature verified (2.5 step 5).
- A device that lost its counter (restored from a backup) learns the floor from `STALE` and continues above it.
- **Format ratchet (AG6).** With each floor the node keeps the record's signing-domain version. Today only `.v1`
  exists; when a `.v2` of a record is accepted for an account, `.v1` of that kind is refused afterwards. The rule and
  its tests belong to PQ-3 (PS-261); this ADR only requires that the stored floor row has room for it.
- **Client-side bundle floor (optional).** A client may keep the highest bundle `version` it saw per (account, device key)
  and refuse a lower one. v1 does not require it: a rolled-back bundle can make a first message undeliverable, not
  readable, and the device-key signature already ties the bundle to the active key (2.6).
- **What a floor does and does not protect.** It keeps an honest node from being rolled back by a replayed old record,
  by a bridge, or by an attacker who recorded traffic. It does not protect against a node that lies or that lost its
  database (a node with no floor accepts the first record it sees: the trust-on-first-use gap of AG6, written down).
  The client floors are the ones that count for a reader: the version rule of ADR 0011 §2.6 and the format ratchet of
  AG6, applied to what it fetched; a client that reaches only a stale node sees a stale list until it reaches a
  current one (spec §4.7 step 1 compares versions on every connect).
- **Replay of a signed request.** The records need no nonce: replaying a valid record that is at or below the floor
  does nothing. The bundle is version-bound. The batch is bound to the node, to the device and to a sequence, so a
  captured batch cannot be replayed to the same node (sequence), to another node (peer id) or for another device
  (account and device id are signed).

### 2.10 What a node stores, and for how long

| Item | Stored | Kept until |
|---|---|---|
| The latest accepted `IdentityDoc`, `DeviceList`, `Profile` of an account | the received bytes, unchanged | the node's owner removes the account or the network ends it; **no time-based expiry** (spec §4.5 states it for mailboxes; these records have no lifetime in §3.1). Nothing is deleted to make room: a new account that enters through this node is refused at `max_identities` (replicated and bridged accounts: O6) |
| The floors of each kind, and the join of the accepted `DeviceList`s (2.4) | numbers and a set of up to 1 024 entries, derived | as long as the account is kept (a floor that is dropped with the record is a rollback hole) |
| The latest `DeviceBundle` of each device id | the received bytes and the writer key | until an accepted `DeviceList` makes the writer key not the active one for that id (immediate purge), or the account is removed |
| The one-time prekey pool of each device id | id and key of each unserved key, in arrival order; the sequence floor; **the SHA-256 digest of the last accepted batch request body** (a local comparison value, never sent, so it needs no domain), which is what makes the byte-identical retry of 2.6 rule 3 answerable after the keys were served | until the key is handed out (deleted in the same transaction), or the writer key stops being active (purge) |
| Rate-limit buckets and windows | memory only | until full again or an hour old (2.7) |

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
  that account's device", at a known time. Signal's directory sees the same. v1 does not hide it (sealed sender,
  onion routing and OHTTP are "not protected in v1", spec §4.8). The client lessens it by fetching a bundle only to
  open a session and by caching records.
- **The request never names the requester.** There is no account, no device key and no signature on a fetch, so a
  node learns an IP and a `PeerId`, not an identity. The rate limit uses the prefix, which the node already holds as
  a connection fact; it stores nothing about the requester's identity.
- **The answer reveals no pool state.** An exhausted pool, a rate-limited requester, an unknown requester prefix and
  a device that never published a pool all give the same response shape: a bundle without a one-time prekey.
  `STALE` reveals a floor only to a peer that proved it holds the device key (2.5 step 5).
- **A node that publishes learns** the device's IP and the time of the publication (when a device was linked, when it
  refilled its prekeys), and, from the rate state, how many prekeys were handed out; it learns no key it can use.
- **Not learned:** content, any private key, the identity behind a mailbox (the mailbox ids are unrelated to the
  `AccountId`, and nothing in this protocol links the two).

Spec §4.5 carries a short statement of these points and the §4.8 table has a row for them (open point O5).

### 2.12 Strings registered by this ADR (ADR 0001 addendum [A14])

Four hash prefixes (2.3) and two device-auth-key signing domains (2.4 and 2.6). All six are **designed, not yet in
code**: `crates/proto/src/signing_domains.rs` lists them in `OTHER_PIGEON_STRINGS`, `DEVICE_AUTH_SIGNING_DOMAINS` and
`DESIGNED_NOT_YET_IN_CODE`, and the registry table of ADR 0001 has their rows with "not yet in code (PS-309)". PS-309
defines them in `pigeon-proto` next to the functions that build the keys and the signed messages and takes them off the
designed list.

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
signs nothing but registered domains (ADR 0001 [A4]). No new identity-key domain is registered: the identity key signs
no new message (ADR 0011 §2.1, §2.6).

### 2.13 Tests PS-309 must ship

Each rule above has a test that violates it (spec §7.3, handbook rule on guards):

- Message size: a request one byte over its cap is refused **before** decoding (a counting reader proves no byte
  beyond the cap is read); every cap of 2.8 has a limit-plus-one case; the compile-time checks fail on a planted bad
  constant.
- Canonical form: unknown field, field out of order, explicit default, padded varint.
- Swarm keys: a known-answer vector for each of the four keys (checked with `shasum -a 256`), and a test that two
  objects never share a key.
- Writers: a record with a bad classical signature, with a bad post-quantum signature, with the PQ key swapped, with an
  `account_id` that is not the key's hash, a `DeviceList` before the `IdentityDoc`, a bundle from a revoked key, from a
  standby key, from a key not in the list, and with the signature of another device or another account.
- Floors: lower, equal-with-different-bytes, equal-identical (idempotent), `u64::MAX`, a stale batch sequence, a replayed
  batch to another node (different peer id), the device's own retry after a consumed key, and the check order (a stale
  bundle with a bad signature does not reveal `current`).
- Revival: a `DeviceList` v6 that lists a key v4 revoked is `CONFLICT`, in both orders of arrival, and the write by that
  key is refused throughout; the control accepts the merge v7.
- One-time prekeys: two fetches never return the same key; consume-on-fetch is in one transaction (a failing store
  hands nothing out); a fetch from a connection with no IP source gets none; no pool, empty pool and rate-limited
  responses are byte-identical in shape; revocation purges the bundle and the pool.
- Rate limit (the user's values): the first 5 fetches of one requester for one device get a key, the 6th does not, one
  is regained after 360 s (injectable clock); a second requester is independent; with enough requesters (more than 13 at
  their own limits) the 201st fetch in an hour gets none and a requester over its own limit does not use up the target's budget; nothing is charged when the
  pool is empty; both limits and the pair checks of 2.7 are validated at start-up, with a zero and an out-of-range
  value refused; a configured peer is not exempt.
- Admission: new identities submitted by a client refused when not allowed and at `max_identities`; an update of a known account is accepted.
- Registry: the six strings are in the lists and the ADR 0001 table (the existing registry tests).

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
  messages with the device auth key; assemble a `PublicBundle` from a static part and an optional one-time prekey (the
  current `bundle_wire` layout requires one, and `generate_prekeys` makes one); the join of `DeviceList`s as persistent
  state (follow-ups F1, F2).

## 4. Alternatives rejected

- **New variants in the mailbox protocol.** The mailbox limits are above 64 KiB on purpose until PS-031 and share the
  mailbox request vocabulary and challenge machinery that fetches here do not need. A separate protocol id also lets a
  node floor each independently (ADR 0012 V10).
- **A challenge for every authenticated write** (as `Register` does). It adds a round trip and draws on the 16 open
  challenges per peer (spec §4.5), and it does not stop the device's own retry from re-adding a consumed prekey. A
  signed, node-bound sequence does both.
- **Requiring a listed device key to submit `IdentityDoc`, `DeviceList` and `Profile`.** It would stop bridge nodes and
  other relaying clients (spec §4.7), and adds nothing: the record's own signature already decides whether it is the
  owner's.
- **Replicating one-time prekeys.** Two nodes would hand out the same key and the second first-message fails (Context).
  A consume protocol between replicas is a distributed counter for a key that is worth little.
- **Identity-signing the bundle.** Rejected by ADR 0011 §2.6 (a 3.3 KB dual signature on every refill); this ADR signs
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
  ADR 0012 §2.2 gets rows for V6 (the two new device-auth domains), V7 (the four new hash prefixes) and V10 (the new
  protocol id); that file is not in this card's paths.
- **O3 (PS-024).** The bundle of the temporary identity of linking, before any `DeviceList` exists, and the order in
  2.4 ("Linking order").
- **O4 (PS-306).** The threat-model note about a revoked device that holds the seed (2.4).
- **O5 (done in the rework of this card).** Spec §3.1 and §3.2 point to this ADR for the swarm keys; §3.2 and §4.4 name
  the one-time prekey pool as the exception to replication; §4.8 has the rows for the directory fetches.
- **O6 (network-engineer, swarm card, M2).** Intake of records that arrive by replication (spec §4.4) or by a bridge
  (spec §4.7): the "allow new identities" switch and `max_identities` do not apply to them (2.4), so the swarm card
  specifies how the per-network quota of §4.4 bounds the identities and bytes a node accepts that way, and what a node
  does when the quota is full (reject, never evict, as §4.5 says).
- **Followups for the producer** (cards): F1, crypto-engineer, 3 points: `DeviceBundle` and batch message builders and
  verifiers, assembly of a `PublicBundle` with an optional one-time prekey, persistent join of `DeviceList`s for the
  node's view. F2, sdk-engineer: device-side counters, refill logic and random one-time prekey ids (2.6 rule 4) in the PS-022 flow (inside PS-022). F3,
  devops-engineer or qa-engineer: an e2e case for the attacks listed in the spec §7.3 amendment (inside PS-022's e2e).

## 6. Sources

- Spec `docs/architecture/v1-design.md` §3.1, §3.2, §4.3, §4.4, §4.5, §4.7, §4.8, §7.3.
- ADR 0011 §2.1, §2.3, §2.6; ADR 0012 AG2, AG3, AG6, §2.2 rows V5 to V10, §2.8; ADR 0001 §2.3 [A4], [A5], §2.9.
- libsignal `b2a5c30f3245c1bcad04b27b1e752a38321c793d`, read in the cargo volume `pigeon-cargo-git`:
  `rust/protocol/src/session.rs` lines 158 to 165 (receiver: `get_pre_key` for a named id; no id is allowed) and 241 to
  260 (sender: the one-time key is optional), `rust/protocol/src/storage/inmem.rs` lines 127 to 133 (`InvalidPreKeyId`),
  `rust/protocol/src/state/bundle.rs`.
- Code: `crates/proto/proto/identity.proto`, `crates/proto/proto/mailbox.proto`, `crates/proto/src/limits.rs`,
  `crates/proto/src/identity_records/limits.rs`, `crates/crypto/src/prekeys.rs`, `crates/crypto/src/bundle_wire.rs`
  (1 814-byte layout, one-time key required), `crates/node/src/node/request_policy.rs`, `crates/node/src/request_limiter.rs`.
- The Signal X3DH specification on a missing one-time prekey (replay of the initial message, dependence on the signed
  prekey): https://signal.org/docs/specifications/x3dh/ (sections 4.2, 4.6 and 4.7).
- User decision of 2026-10-24 on the one-time prekey rate limit (via the producer, card PS-308).

## 7. Compliance with the card

1. Wire messages, swarm keys with registered strings, writers, caps, version floors: 2.2, 2.3 and 2.12, 2.4, 2.8, 2.9.
2. Rate limit with the user's values in validated node configuration with bounds: 2.7.
3. Spec §1 row and §4.5/§7.3 amendments: the spec rows carry these values and point here.
