<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0014 — Transport of the identity records, the device bundles and the one-time prekeys

- Status: **Accepted** (card PS-308 Done, 2026-10-23). The rate-limit defaults of spec §4.9.7 are a **user decision**
  (2026-10-24); everything else is a decision of the technical director. The security lead confirmed the ranges of
  §4.9.7 and the requester definition (review SL-R-PS308, 2026-10-23) and the caps of §4.9.8 (SL-RULE-PS1023,
  2026-11-07).
- Date: 2026-10-24
- Author: TD-PS308 (technical-director) · Reviewer: security-lead
- Spec: `docs/architecture/v1-design.md` §4.9 (the values and rules of this ADR), §3.1 (identity records), §3.2
  (devices, bundles), §4.3 (control-plane cap), §4.4 (swarms), §4.5 (mailboxes, quotas, request limits), §4.7
  (propagation between networks), §4.8 (what each actor can learn), §7.3 (attacks that must fail)
- Inputs: spec §3.9.1, §3.10 (reasons: ADR 0011 §2.1, §2.6); spec §3.12.1 AG3 and AG6, §3.12.6; spec §3.13.7,
  §3.13.10; libsignal at the pin of spec §3.13.6
- Open points and follow-ups: section 5; residual risks: section 6

Amended 2026-10-24 by PS-310, PS-330, PS-318, PS-343, PS-369, PS-380, PS-353, PS-414, PS-485 and PS-486 (prekey-batch
check order; tombstones of stale and `CONFLICT` lists; kept floors; write path; `NETWORK_NOT_LISTED`; id range; mailbox key
no longer the device key).
Amended 2026-10-25 by PS-592 (O3 closed by ADR 0025).
Amended 2026-10-29 by PS-714, PS-727 and PS-745 (`STALE` floor from a verified list only; recovery after a publication that may have reached a node).
Amended 2026-10-30 by PS-327.
Amended 2026-11-05 by PS-738 (resend of a signed bundle and batch).
Amended 2026-11-07 by PS-1023 and PS-1053 (body states the decision in force; rulings of SL-RULE-PS1023).
Amended 2026-11-08 by PS-1099.
Amended 2026-11-09 by PS-597 (no pool state; custody of a bundle is public).
Amended 2026-11-11 by PS-962 (exit from a `STALE` answer to a resend).
Amended 2026-11-14 by PS-1098, PS-1097, PS-947 and PS-457 (exits of a stuck publication; residual rows R9 and R10; replay without a one-time prekey).
Amended 2026-11-15 by PS-1180 (`AccountId` over the key set; ML-DSA-87).
Amended 2026-11-16 by PS-1294 (values and rules moved to spec §4.9; this page keeps the reasons).

## 1. Context

The three public records (`IdentityDoc`, `DeviceList`, `Profile`) exist, and the per-device bundle (signed prekey, Kyber
prekey, one-time prekey) is not signed by the identity (spec §3.10.7). Nothing said how any of it gets to a node, how
another client gets it back, where it is stored, who may write it, or what stops a stranger from draining the one-time
prekeys of a victim. The mailbox protocol (`/pigeon/mailbox/1`) carries `Put`, `Get`, `Challenge` and `Register` of opaque
blobs, keyed by mailbox ids that are not tied to an identity (spec §4.5); no identity can be published on it.

Facts this ADR builds on, each checked in the sources:

- A record is self-certifying. Its dual signature (`XEdDSA` and ML-DSA-87) is made by the identity, `AccountId` commits to
  both identity keys (spec §3.13.7), and the version rule refuses an equal or lower version (spec §3.10.2). Who submits a
  record therefore adds nothing to its authenticity.
- The bundle is not identity-signed. Only the signed prekey and the Kyber prekey are signed (by libsignal's own
  messages, spec §3.9.3 (b)). The registration id and the one-time prekeys are unsigned (ADR 0011 §2.6, bundle list,
  point 3).
- A revoked device that holds the seed has the same identity key. A signed prekey and a Kyber prekey of a revoked holder
  of a device id still carry a valid identity signature. A bundle slot addressed only by (account, device id) is reused
  when the id is reused (spec §3.10.4).
- libsignal accepts a bundle without a one-time prekey: `process_prekey_bundle` (`rust/protocol/src/session.rs`) sets the
  one-time key only `if let Some(key) = bundle.pre_key_public()?`. The receiving side is not as forgiving: a first
  message that names a one-time prekey id the receiver no longer holds fails with `InvalidPreKeyId` (`session.rs` reads
  the named id from the store; `storage/inmem.rs` refuses a missing one). **So handing the same one-time prekey to two
  senders makes the second first-message undeliverable.**
- A node already has a request policy (PS-128): a token bucket per connection, the source prefix of a connection, the
  Noise-authenticated `PeerId`, and peers named by `--peer` that skip the rate (values: spec §4.5). The challenge store,
  `MailboxAuth` and `MailboxStore` are ports.
- The spec caps a control-plane message (§4.3) and the record code already enforces its record cap before the protobuf
  decoder runs (`crates/proto/src/identity_records/limits.rs`).

## 2. Decision

Each subsection 2.N states the decision and its reasons. Its values and rules are in spec §4.9.N (the same N).

### 2.1 One new protocol, `/pigeon/directory/0`

A libp2p request-response protocol, one request and one response per stream, the same shape as `/pigeon/mailbox/1`
(spec §3.12.2 V10: the version is the protocol id, additive fields inside a version only). It is a separate protocol,
not new variants of the mailbox messages, because the mailbox limits are knowingly above the control-plane cap, and this
protocol must stay at or below it; a separate id also lets a node floor each protocol on its own. A node serves it next
to the mailbox protocol, behind the same connection gate and the same per-connection request bucket. Configured peers
keep their exemption from the request rate, but not from the one-time prekey limit (2.7). Every message must re-encode
to exactly the received bytes (spec §3.10.1), so one message has one encoding.

### 2.2 Messages

Five requests (publish and fetch of a record, publish of a bundle, publish of a prekey batch, fetch of a bundle) and one
error reply. `RecordKind` is a closed list. `ErrorCode` is append-only: a new code is additive and stays inside
`/pigeon/directory/0` because it changes the meaning of no existing one (spec §3.12.1 AG2, §3.12.2 V10). A reader
refuses a code it does not know (`InvalidField(ErrorCode)`), as the `/pigeon/mailbox/1` reader does, so one response has
one encoding; node and client ship together (spec §3.8.4; §3.12.1, pre-release amendment: no dual accept). The client
takes such a response as no answer about the request, as it takes any response it cannot decode
(`TransportError::Request`), never as a refusal (spec §4.9.2).

There is no challenge round trip. Freshness comes from the versions and the batch sequence (2.9), which also cover the
case a challenge cannot: the device's own retry of a request that was already applied.

### 2.3 Swarm keys

Every key is SHA-256 of one registered hash prefix and fixed-length inputs, so there is no length prefix and one input
has one encoding. One prefix per object, not one prefix and a kind byte: keys of different kinds can never be confused,
and a new object type is a new string. The prefixes end in `-key`, so none is a prefix of a signing domain. The key
carries no network id: the `IdentityDoc` lists its networks in the clear, so the id would make the key different, not
private. A bundle is located by `AccountId` and device id, not by device key, which a client does not know before it has read the
`DeviceList`; the signature of 2.6 binds the slot to the right key. The one-time prekey pool is the exception to
replication (2.6).

### 2.4 Who may write

The signature is the authorization, not the submitter: the three records are written by **anyone who holds a valid one**
(clients, other devices and bridge nodes relay them, spec §4.7); requiring a listed device key would stop the relays and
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
the list first (spec §3.2 step 4).

### 2.5 Order of checks

Cheap before expensive, no signature work for what a counter refuses, and the same order on every node, so the answers do
not depend on the implementation. A dual-signed record is verified with `XEdDSA` first and ML-DSA-87 only if that passed.
For a bundle and a batch the signature comes before the floor, so a peer that cannot sign with the device key never
learns a floor. For a prekey batch the form check of the one-time keys (type byte and curve point) comes last, only for a
batch that will be stored: a full batch of point decompressions costs far more than the one `XEdDSA` verification and anyone can send
a batch. This is safe because the signed message and the stored digest hold each key as the received 33 bytes, so the
form check changes no signed byte; it is the order of the spec, so a wrong device, a bad signature and `STALE` each win
over a bad key and a peer that cannot sign learns nothing about its keys.

The write path decides outside the locks and stores in one transaction that re-reads the floor. The signature checks of the
three public records run on a snapshot, holding neither the store's mutex nor the write lock, so one publisher of
expensive records cannot starve the others; if the row changed in between, the node decides again on the row it read, so
an overtaken write cannot lower the floor. For a bundle and a batch the signature is checked before the lock and the keys
and the holder are re-checked inside it (races A and B: the account removed and created again, or the holder revoked and
replaced, between the lookup and the lock).

### 2.6 The device bundle and the one-time prekeys

The bundle is split in two, because its two halves have opposite properties. The **static part** is public and
replicable; this ADR adds a signature by the device authentication key (the identity does not sign it, spec §3.10.7).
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
persisted set of seen base keys (ADR 0011 §2.6, "Replay and delivery order"); forward secrecy then depends on how soon the
signed prekey is rotated. A node that swaps a one-time prekey for its own makes the first message undeliverable and learns
nothing (ADR 0011 §2.6, bundle list, point 3); the client tries another node.

### 2.7 One-time prekey rate limit (user decision 2026-10-24)

The defaults are the user's; the ranges are safety rails. A node hands out a one-time prekey, and spends the allowance,
only when every rule holds; otherwise it serves the bundle without one and answers success, indistinguishably from an
empty pool. Why no error: an error would let anyone measure the pool and the limit state with one request. Both limits
are checked before either is charged, so a requester over its own limit cannot burn the target's budget.

Why the requester is the **source prefix**, not the `PeerId`: a `PeerId` costs one key generation, so a limit on it would
be decoration against anybody who wants to drain a target. A connection with no IP source is given no prekey (fail
closed). Users behind one address, or one reverse proxy, share a bucket; the node does not read forwarded-address headers,
which a client could forge. Configured peers have no exemption. The state is in memory, bounded without a new knob (a
bucket exists only after it handed out a key and is dropped when full again).

### 2.8 Size caps

Every message stays at or below the control-plane cap, read with a hard stream limit before decoding, with a tighter cap
per message so one field cannot use the room of another. The batch cap is a decision, not a derived value. The worst case
for one account stays under the per-identity space limit of spec §4.5, so that limit needs no new number.

### 2.9 Replay and rollback: version floors

A floor is a stored number per subject that only goes up. A write is accepted above the floor, or equal to it with
byte-identical content (idempotent). `STALE` carries `current` only for the public records, and for a bundle and a batch
only after the `XEdDSA` signature verified. Why a device does not trust `current`: it is not signed, so a node could
report `u64::MAX - 1` and make the device sign a list at `u64::MAX`, which has no successor and locks the account out
of every later `DeviceList`. After `STALE` the device fetches the list the node serves, verifies it fully and signs again
above **that list's** version, and signs nothing when the node serves no verified list or the numbers do not agree.

A floor protects an honest node from a replayed old record, a bridge or a recorded-traffic attacker. It does not protect
against a node that lies or that lost its database (the trust-on-first-use gap of AG6); the floors that count for a
reader are the client's (spec §3.10.2, AG6). The exits from a publication that cannot go on (resend after a purge, a node
that never returns, a floor beyond the window) are rules of spec §4.9.9 for the same reason: a number a node reports is
not signed, so no single node can steer a device into dropping data.

### 2.10 What a node stores, and for how long

The latest accepted bytes of each record, the floors and the join, the latest bundle and pool of each device id, the floor
row of each key, the rate state (memory only) and the intro queue (spec §4.5.8). No time-based expiry, and nothing is
deleted to make room. The node never stores a private key, a password or a seed, nor a log of who fetched which account;
no `AccountId`, swarm key, prekey id or requester prefix reaches a log line at info level or above.

### 2.11 What a node learns from fetches (privacy)

The request carries the raw `account_id` (and the device id), so a serving node or a forwarding gateway learns **who looks
up whom**, and a bundle fetch is a stronger signal (this address is about to open a session with that device). v1 does
not hide it (spec §4.8). A fetch carries no account, device key or signature, so the node learns an IP and a `PeerId`, not
an identity. The answer reveals no pool state: an exhausted pool, a rate-limited requester, an unknown prefix and a device
that never published a pool give the same shape; that a node holds a bundle is not hidden (`NOT_FOUND`). The mailbox key
is not the device authentication key (user decision 2026-10-24, spec §4.5.1), so a node that holds a mailbox registration
and every public record still cannot tell which device or account the mailbox belongs to; what can link them is outside
the records (IP, timing, one connection), which is why a client never sends its own-mailbox and its directory requests on
one connection.

### 2.12 Strings

Four hash prefixes and two device-authentication-key signing domains are registered in spec §3.13.10 [A14] and listed in
spec §4.9.12. No identity-key domain is added: the identity key signs no new message (spec §3.9.1, §3.10.7).

## 3. Consequences

- A client can publish an identity (`IdentityDoc`, `DeviceList`, `DeviceBundle`, `PublishPrekeys`, in that order), and
  another client can start a session from `FetchRecord` and `FetchBundle`.
- The node holds two sorts of state with different rules: public, replicable, self-certifying records and static
  bundles, and a custodial, non-replicated pool of one-time prekeys. A swarm card that replicates "prekeys" must exclude
  the pool (O1).
- Revocation takes effect on a node at once for writes (the bundle and the pool are purged), but a client still has to
  fetch the new `DeviceList`; propagation with priority is spec §4.7 step 3.
- The device must persist two counters per node it publishes to (the bundle `version`, the batch `sequence`) and can
  recover them from `STALE`.
- An attacker who can reach a node can degrade first messages to the no-one-time-key form for any account, at the cost
  of one burst per source prefix: 20 prefixes empty the default pool, which is half of the target's hourly limit (spec
  §4.9.7). From then on every sender gets the bundle without the one-time key until the device refills. That is the
  accepted outcome of the user decision ("PQXDH still works"), not a defect. The device refills when a status query or a
  publish shows `stored` below its own threshold (a client value).
- `crates/crypto` offers the node and the client the builders and verifiers of the `DeviceBundle` and the batch with the
  device authentication key, the assembly of a `PublicBundle` from a static part and an optional one-time prekey, and the
  join of `DeviceList`s as persistent state.

## 4. Alternatives rejected

- **New variants in the mailbox protocol.** The mailbox limits are above the control-plane cap on purpose and the
  protocol shares a request vocabulary and challenge machinery that fetches here do not need. A separate protocol id also
  lets a node floor each independently (spec §3.12.2 V10).
- **A challenge for every authenticated write** (as `Register` does). It adds a round trip and draws on the open
  challenges per peer (spec §4.5), and it does not stop the device's own retry from re-adding a consumed prekey. A
  signed, node-bound sequence does both.
- **Requiring a listed device key to submit `IdentityDoc`, `DeviceList` and `Profile`.** It would stop bridge nodes and
  other relaying clients (spec §4.7), and adds nothing: the record's own signature already decides whether it is the
  owner's.
- **Replicating one-time prekeys.** Two nodes would hand out the same key and the second first-message fails (section
  1). A consume protocol between replicas is a distributed counter for a key that is worth little.
- **Identity-signing the bundle.** Rejected by ADR 0011 §2.6, bundle list (a 3.3 KB dual signature on every refill);
  this ADR signs only the static part, with the device key, 64 bytes.
- **Rate limit by `PeerId`.** Free to mint. By `PeerId` and prefix together would add a second table for no stronger
  bound than the prefix gives.
- **Telling the requester that the limit was hit.** An error would let anyone measure the pool and the limit state with
  one request, and the user decided on serving the bundle without a prekey.
- **Network id in the swarm key.** No gain for anyone who knows the `AccountId` (2.3).
- **One swarm key per account for all three records.** A fetch would return 100+ KB when a client wants a 2 KB
  `IdentityDoc`, and a single key could not hold three independent version floors.
- **Deleting the floors with the bundle and the pool of a purged key.** It would accept once an older public bundle of a
  key that goes standby and active again, a replay that gives the replayer a choice of rotated-out prekeys and undermines
  the rotation bound of PS-163. The kept row is the price of "a floor lives as long as the account" (spec §4.5).

## 5. Open points and follow-ups

- **O1 (network-engineer, swarm card, M2).** How a `FetchBundle` or a `PublishPrekeys` that reaches a non-custodial node
  gets to the custodian (it may route by swarm key alone, so that only the custodian learns the `account_id`, 2.11), and
  how a gateway forwards the client's prefix for the rate limit. The rules of 2.6 and 2.7 hold unchanged.
- **O2 (PQ-3, PS-261; PQ-4, PS-262).** The format ratchet and the `min_protocol_version` for `/pigeon/directory/0`.
  Spec §3.12.2 has the rows V6 (the two device-auth domains), V7 (the four hash prefixes) and V10 (the protocol id).
- **O3 (closed by ADR 0025).** The bundle of the temporary identity of linking, before any `DeviceList` exists, travels on
  `/pigeon/mailbox/1` (`PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking`), never on this protocol; its rules are
  in spec §3.8.2 to §3.8.5.
- **O6 (network-engineer, swarm card, M2).** Intake of records that arrive by replication (spec §4.4) or by a bridge
  (spec §4.7): the "allow new identities" switch and `max_identities` do not apply to them (spec §4.9.4), so the swarm
  card specifies how the per-network quota of §4.4 bounds the identities and bytes a node accepts that way, and what a
  node does when the quota is full (reject, never evict, as §4.5 says).
- **O7 (network-engineer, swarm card, M2).** Reconciliation of `DeviceList`s (spec §4.4, §4.7) must also offer a node's
  stored list to a peer that holds a higher version, or that answered `CONFLICT`, so the peer learns its tombstones; a
  "send only if mine is newer" rule would leave the peer without the revocation. The receiving node pays no signature
  work when nothing is new.
- **Caps (PS-404, network-engineer; done).** The caps of spec §4.9.8 are in `pigeon-proto` `directory::limits`
  (`pigeon-net` re-exports them). The record cap is one value, `MAX_RECORD_BYTES` = 65 520, defined in
  `crates/proto/src/identity_records/limits.rs` (PS-1412); the compile-time checks there hold the largest
  `IdentityDoc`, `DeviceList` and `Profile` the structural caps allow against it, `directory::limits` asserts that it is
  the 64 KiB message cap less the 16-byte envelope room, and a record in the old 65 521 to 65 536 gap is refused at
  decode. Every runtime check of the `record` field calls `fits_record_field` of `directory::limits`, which reads that
  one value (defense in depth, never a second cap). The
  directory libp2p codec is `pigeon_net::directory::codec::DirectoryCodec`.
- **F4 (crypto-engineer; done, PS-322 and PS-342).** `DeviceListJoin` learns the tombstones of a verified stale list, with
  an outcome that says "nothing new" before any signature is verified, and the order proptest over every received list
  whose signatures verify, whatever the node answers (accepted, `STALE` or `CONFLICT`).
- **F5 (closed by spec §3.10.4 point 6).** The same learning rule for contacts (code
  `VerifiedDeviceList::learn_from_stale`, `crates/crypto/tests/it/contact_stale_lists.rs`).
- **F6 (sdk-engineer, inside PS-024).** An owner device that gets `STALE` or `CONFLICT` for a `DeviceList`, or whose join
  holds a tombstone the latest list lacks, publishes the merge v+1. Since PS-1438 it signs only behind the gate of spec §3.2 (password or presence, enforced in the SDK operation), as every own DeviceList signature does.
- **F7 (node-engineer; closed by PS-372).** One floor row per (account, key), updated on every accepted write, deleted
  with the account, covered by `guard_table`; the purge deletes only the bundle bytes and the pool keys
  (`crates/node/src/records/device_floors.rs`; tests in `crates/node/src/records/bundle/floor_tests.rs`).

## 6. Residual risks

Each row states its bound; every row except R4 and R5, which the user signed, also names its pins and the card that closes it. R4 and R5 are signed by the user; R1 to R3 and R6 to R11 are signed by the security lead under the user's delegation of 2026-11-12; R1 and R2 also stand under the user rule of 2026-11-04 for their values.

| ID | Residual | Bound, status |
|---|---|---|
| R1 | A dropped publish is a dropped revocation: a node drops a publish unanswered when every verification permit and queue place is taken (R4), when its publish job class is full (R2), or when the share of the publish's source prefix is in flight (R5) (spec §4.5, "Verification limit"), or when the directory read budget or response budget has no room for it (spec, decision row "Directory byte budgets and the stream limit"; ADR 0021 §2.14), or when its connection is over its request rate (ADR 0014 section 2.1), so a revoked key stays active on that node until the list is sent again | The values stand under the user rule of 2026-11-04 (most security; values per the security-lead picks). **Bound in M1** (spec §3.2, "A revocation that no node confirmed"): the revoking list is kept before it leaves (D14), so the key is revoked on the revoking device from the keep, whatever the answer. A dropped publish is a request with no answer: it is followed by one fetch of the served list, which signs and sends nothing; when that list shows the key revoked the revocation is done, and otherwise the call ends as an error that says the list is kept and that no node confirmed it, and the CLI names the finishing operation (`publish-device-list`, the gated reconcile). A revocation that no node confirmed never counts as done; the next list a gated action of this device signs carries every kept tombstone; nothing is retried on a timer. A removed device does none of this for its own key (ADR 0027 section 2.4): the CLI names a revocation from another device of the account, or from a device recovered from the seed. At the node a dropped publish decides and stores nothing, and the same list sent again with a free place is taken. **What stays:** the revoked key stays active at that node from the drop until a sending finds a place, and an attacker keeps it there while, at each sending, it holds every verification permit and queue place of that node (ceil((L + Q) / share) source prefixes, 34 at the defaults on 8 cores (L 4, Q 64, share 2), 640 at the top values (L 256, Q 1024); one IPv6 /48 (256 /56) is enough at the defaults, three at the top, R4), the publish job class (128 prefixes, R2), or the share of the revoking device's own source prefix (one client behind the same IPv4 address or IPv6 /56, R5), or the directory read budget (at the defaults, eight source prefixes and 128 connections, all the established slots, holding 512 streams at the first byte of a largest-cap request: 8 x 16 x 4 x 65 536 B = 33 554 432 B, `RBd` exactly; threat model section 2.9 "Denial of service against a node: open residuals", item "Residual, read budget of the directory protocol held by eight source prefixes") or the directory response budget (at most 8 prefixes holding their eighth with stalled readers; the share of the revoking device's own prefix at the R5 cost), or the store of kept request buckets at its total, so that a new connection from a prefix with no kept bucket starts empty and its first request within 100 ms is dropped (spec §4.5, "Residual, kept request buckets", signed by the user 2026-11-04: 4096 source prefixes and 32768 handshakes a second at the defaults), or the kept bucket of the revoking device's own prefix (the R5 cost); a sending from another network escapes R5. A node the attacker makes unreachable keeps the key active there as well, with the client bound unchanged (the list is kept before it leaves): its handshake pool or its established slots (threat model section 2.9, "Handshake pool and established slots", signed by the user 2026-11-08, and "QUIC Initial flood" while a QUIC listener is on); open connections keep working. A contact that fetches from that node meanwhile meets R9. **Pins:** `a_lost_answer_that_no_served_list_confirms_is_an_error_with_the_list_kept`, `a_revocation_taken_by_the_node_whose_answer_was_lost_is_read_back_and_published` and `a_stale_answer_that_nothing_confirms_ends_with_the_list_kept` (`crates/sdk/src/own_list/tests/kept_result.rs`); `a_publish_over_a_full_queue_gets_no_answer_on_the_wire` (`crates/node/tests/integration/directory.rs`); `a_connection_started_empty_earns_at_the_configured_rate` (`crates/node/src/request_limiter/tests.rs`, the request-rate path); `a_revocation_refused_at_a_full_queue_is_taken_on_retry` (`crates/node/src/records/gate_tests/busy.rs`); `the_publish_over_the_share_is_dropped_unanswered_and_reaches_no_store` (`crates/node/tests/integration/directory_publish_share.rs`, the R5 path); `a_publish_job_over_the_bound_is_dropped_before_any_task_starts` and `a_publish_the_job_bound_refuses_gives_its_share_back` (`crates/node/src/node/directory_jobs/tests.rs`, the R2 path: the bound there is the slot check, which refuses the request on the loop before any task exists; no test asserts the unanswered end of that path on the wire, and the client bound does not rest on it, because a refusal answered after the keep also ends with the list kept, `a_refusal_after_the_keep_is_a_kept_list_whatever_the_code`, `kept_result.rs`); `a_kept_revocation_of_a_sibling_names_publish_device_list` and `a_kept_own_revocation_names_another_device_and_the_recovery` (`crates/cli/src/commands/tests/device_commands/kept_texts.rs`); `a_directory_request_over_the_read_budget_is_dropped_at_the_first_byte` (`crates/net/src/directory/tests/read_budget.rs`, the read-budget path); `a_directory_fetch_over_the_response_budget_spawns_nothing` and `a_stalled_directory_reader_keeps_the_response_reserve_until_the_write_ends` (`crates/node/src/node/directory_jobs/tests/budget_tests.rs`, the response-budget path). **Closed by** card PS-216 (M2.1: the connection caps per IPv6 /48 and /32 and per 6to4 address raise the prefix cost of R4; the share stays per prefix, so the node side stays bounded by cost) and card PS-925 (M2.6: a fetch from several nodes folds every answer, so a contact learns the revocation from any node that took it), both before Gate M2 (PS-038), which depends on them, and card PS-1088 (M5: the distributed DoS run measures the directory read budget held by eight source prefixes and 128 connections and decides with that measurement whether a per-prefix share of `RBd` narrows it; a bound worse than its row opens a fix card before Gate M5), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12; the read-budget clause, restated to the PS-1525 defaults, countersigned 2026-11-23 by the security lead (card PS-1576, a run that wrote none of it) under the same delegation |
| R2 | A publish can also be dropped at the bound of directory jobs with room in the queue, because a publish that waits for the write lock holds its job until it is stored | **Bound in M1:** the client bound of R1 holds for this path unchanged (the list is kept before it leaves, a publish with no answer is followed by one served-list fetch that signs nothing, a revocation no node confirmed never counts as done). At the node a publish takes a slot of the publish class after its share and before any task (`--max-directory-jobs`, J = 256 per class at the default, 2048 at the top; spec §4.5, "Verification limit"); one that finds the class full is dropped unanswered on the loop, decides and stores nothing, takes no thread and gives its share place back, and a fetch keeps its own class. **What stays:** the revoked key stays active at that node while an attacker, at each sending, holds every publish slot: ceil(J / share) source prefixes, 128 at the defaults (share 2) and 1024 at the top job bound with that share; one IPv6 /48 is enough at the defaults, four at the top (R4); a sending finds a slot only when one is free at its arrival; a sending from another network does not escape it. **Pins:** `a_publish_job_over_the_bound_is_dropped_before_any_task_starts`, `a_publish_the_job_bound_refuses_gives_its_share_back` and `a_fetch_is_served_while_publish_jobs_are_parked_on_real_blocking_threads` (`crates/node/src/node/directory_jobs/tests.rs`); `the_defaults_are_the_recorded_values` (`crates/node/src/config/verification_limits_tests.rs`, J = 256); the client pins of R1 (`kept_result.rs`, `kept_texts.rs`). **Closed by** card PS-216 (M2.1: the connection caps per IPv6 /48 and /32 and per 6to4 address raise the prefix cost of the job class as of R4) and card PS-925 (M2.6: a contact learns the revocation from any node that took it), both before Gate M2 (PS-038), which depends on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R3 | The re-decide of path 1 (spec §4.9.5) verifies under the write lock. It runs only for a write whose first decision already passed the signature checks and that was overtaken by another write of the same account, so it needs a valid signer of that account, and it costs one more verification per overtaken write | LOW, availability. **Bound:** one more dual verification per overtaken write, only for a writer that holds a valid signing key of that account, and each such write first spent a token of its connection's request bucket (spec §4.9.1); an overtaken write is decided again and is never stored below the floor. **Pins:** `an_overtaken_write_decides_again_without_waiting_for_a_permit` (`crates/node/src/records/gate_tests/lifetime.rs`), `a_device_list_overtaken_before_the_lock_is_stale_and_does_not_lower_the_floor` (`crates/node/src/records/overtaken_tests.rs`). **Closed by** card PS-1088 (M5: the distributed DoS run measures the directory write path against the node-guide host rules and opens a fix card for a bound worse than this row), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R4 | An attacker with many source prefixes has one share for each, so the global limit and the job bound are the protection against many prefixes: holding every permit and queue place takes ceil((L + Q) / share) prefixes (34 at the defaults on 8 cores, 640 at the top values), filling the publish job class takes 128, and one /48 holds 256 /56. R4 is permanent; PS-216 only raises its cost | Signed by the user, 2026-11-06 |
| R5 | Clients behind one prefix share one share | Signed by the user, 2026-11-06 |
| R6 | The busy wait holds the store's writer mutex: a write that needs the write lock waits for it up to the busy timeout of spec §4.9.5 behind a slow publisher on another handle or process, with its store's writer mutex held; writes are serialized by SQLite anyway, and reads do not use that mutex | LOW, availability. **Bound:** the wait ends at the busy timeout of spec §4.9.5 (5 s); a write gives its verification permit back before it goes for the write lock, so a slow publisher holds no permit or queue place of others, and the waiting write holds one publish job slot (R2). **Pins:** `a_bundle_gives_its_permit_back_before_the_write_lock` (`crates/node/src/records/gate_tests/lifetime.rs`), `a_fetch_is_served_while_publish_jobs_are_parked_on_real_blocking_threads` (`crates/node/src/node/directory_jobs/tests.rs`). **Closed by** card PS-1088 (M5, as R3), before Gate M5 (PS-065). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R7 | A peer that holds a genuine stale `DeviceList` whose tombstones this node has not learned can corrupt its ML-DSA signature and make the node spend one ML-DSA-87 verification per request until any valid copy arrives. An unauthenticated peer who fabricates a tombstone (a new tombstone and a forged signature) costs one `XEdDSA` verification per request, which fails before ML-DSA: the same cost as a forged higher-version list | LOW. Bounded by the per-connection bucket (spec §4.9.1); the order of cost a new identity's first document already has on an open node; no new knob. **Pins:** `a_bad_post_quantum_signature_costs_one_classical_and_one_post_quantum_check` (`crates/crypto/tests/work_count.rs`, the cost per request), `the_post_quantum_signature_is_checked_only_after_the_classical_one_passed` (`crates/crypto/src/dual_signature/tests.rs`, the fabricated tombstone costs one `XEdDSA` check), `a_connection_over_its_request_rate_is_not_served_and_others_are` (`crates/node/tests/integration/limits.rs`, the bucket). **Closed by** card PS-1088 (M5: the distributed DoS run measures the verification cost per source against the host rules), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R8 | The floor never moves past a `CONFLICT` list, so unlike a stale list its replay never becomes signature-free: a peer that holds a copy (lists are public) can make the node spend one dual verification per request | LOW. Bounded by the per-connection bucket; the order of cost of R7. **Pins:** `a_replay_of_a_refused_list_after_learning_is_a_plain_conflict_and_changes_nothing` (`crates/crypto/src/identity_records/device_join/conflict_tests.rs`), `a_conflict_list_takes_its_tombstones_and_nothing_else` (`crates/node/src/records/device_list/conflict_tests.rs`), `a_connection_over_its_request_rate_is_not_served_and_others_are` (`crates/node/tests/integration/limits.rs`). **Closed by** card PS-1088 (M5, as R7), before Gate M5 (PS-065). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R9 | **A stale contact list on the send path** (finding F3 of review SL-PS928, option B). A sender that asks one directory node (M1 asks the first intro node of the card that answers; no second node) can be served a `DeviceList` older than the contact's current one. The sender then seals for a key the current list revokes, and delivers it. The effect is confidentiality: the copy can be read by whoever holds that device's keys, and an inline grant hands that device this device's write key. **Receive side** (user decision 2026-11-14; R7 row of ADR 0002 §2.10): a message names its sender only when a list a node served in this open of the profile confirmed the device, so a restored profile shows no message of a removed device as the contact's at a node that serves the revoking list | **Bound at the defaults:** per send, at most one copy per device id that the stale list shows active (ids 1 to 127, so at most 127 copies); the product path (`Messenger::send` and `accept`) asks for the list once per send, and the profile path (`Profile::seal_for_device`, `seal_grant_only_for_device`, `accept_correspondent`) once per device address per profile open (spec §3.11.4, rule R4). Against a node that withholds the newer list or lies, the exposure is **unbounded in time**; against an honest stale node it lasts until that node stores the newer list: on the product path no send after the node serves it reaches the revoked key, on the profile path the same holds from the next open. The attacker needs the keys of a revoked device of the contact, and has to be, or to isolate the sender onto, the one directory node a send asks. On the receive side a node that withholds the revoking list, or an honest node that has not stored it, confirms the revoked device at the first fetch of the open, and its messages are then shown as the contact's (unbounded in number and time against a withholding node; against an honest node until the next product send or accept, or the next open on the profile path, after it stores the list). **Closed by** the second-source fetch of slice S6 of milestone M2 (PS-925, before Gate M2 (PS-038), which depends on it). **Pins:** `a_stale_node_lets_a_send_reach_a_revoked_key_until_it_serves_the_revoking_list` (`messenger` path), `a_direct_seal_learns_a_newer_list_only_at_the_next_open` (profile path), in `crates/sdk/src/profile/sessions/first_message/tests/sessions/first_send_after_open/stale_node_send.rs` and `first_send_after_open.rs`; receive side `a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_after_a_restore` (`first_send_after_open/receive_standing.rs`). Signed 2026-11-14 by the security lead under the user's delegation of 2026-11-12 |
| R10 | **Recovery from a stale node row** (host of PS-694). A device that recovers its account from a node that serves version `v_s` while the account's current list is `v_cur` takes the **lowest free device id of the list it fetched** and signs `v_s + 1` over it. The id can be taken in `v_cur` (a device added after `v_s`), so a current node answers `STALE`, `CONFLICT` or `DeviceIdTaken` and the recovered device stays unlisted there; the recovery ends after at most LV15 (spec §3.8.12) `STALE` rounds. The effect is availability for the recovered device, plus R9 for the contacts that reach only that node. **No revocation is undone where the newer list is held:** the join keeps tombstones, and a list of version at most `v_cur` is refused or is a fork that teaches nothing (the contact keeps the key revoked and its rows at 0) | **Bound at the defaults:** against a node that withholds the newer list, unbounded in time; against an honest node, until it serves a list above `v_s + 1` that carries the revocation. When `v_s + 1 == v_cur` the node refuses `v_cur` as `CONFLICT` and keeps serving `v_s + 1` until a device of the account signs the join above it (spec §4.9.9, "A device that lost its counter"; LV15). The own view of the recovered device catches up at its next own-list fetch from a node that holds the newer list; M1 has no product driver of the own-list recheck of spec §3.8.12, so that catch-up is event-driven. **Closed by** the card that makes a recovery fetch from more than one node (PS-694, slice M2.6; Gate M2 depends on it). **Pins:** `a_recovery_from_a_stale_node_takes_the_free_id_of_the_list_it_serves` (`crates/sdk/src/recovery/tests/stale_node.rs`; control: a current node leaves the next id), `a_list_signed_over_a_stale_node_does_not_undo_a_revocation_a_contact_holds` and `a_recovered_list_above_the_held_version_joins_and_keeps_the_revocation` (`first_send_after_open.rs`). Signed 2026-11-14 by the security lead under the user's delegation of 2026-11-12 |
| R11 | The cap of held one-time private keys equals the default batch, so after a move of a publication to another node (spec §4.9.9, "A publication kept for a node that never returns") a default batch keeps no room, and the new node gets a batch of no keys until the retired keys are wiped and a refill runs | LOW, availability. **Bound:** the new node still gets the bundle and the batch of no keys, so a first message there is a session start without a one-time prekey; the retired keys are wiped 30 days after the finish, and a refill has room from then on. **Pins:** `with_no_room_a_batch_of_no_keys_is_signed_and_the_bundle_still_is` (`crates/sdk/src/profile/pending_publication/exits/tests.rs`), `retired_keys_are_kept_until_30_days_after_the_finish_and_wiped_then` (`crates/sdk/src/profile/pending_publication/retired/tests.rs`), `a_publication_above_the_cap_of_held_prekeys_is_refused_with_the_cap_error` (`crates/sdk/src/identity/tests.rs`). **Closed by** card PS-452 (M2.8, refill at or below the threshold), before Gate M2 (PS-038), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |

## 7. Sources

- Spec `docs/architecture/v1-design.md` §4.9, §3.1, §3.2, §4.3, §4.4, §4.5, §4.7, §4.8, §7.3; §3.9.1, §3.9.3, §3.10
  (reasons: ADR 0011); §3.12.1 AG2, AG3, AG6, §3.12.2 rows V5 to V10, §3.12.6; §3.13.10, §3.13.7.
- libsignal at the pin of spec §3.13.6, read in the cargo volume `pigeon-cargo-git`: `rust/protocol/src/session.rs`
  (receiver: `get_pre_key` for a named id, no id is allowed; sender: the one-time key is optional),
  `rust/protocol/src/storage/inmem.rs` (`InvalidPreKeyId`), `rust/protocol/src/state/bundle.rs`.
- Code: `crates/proto/proto/identity.proto`, `crates/proto/proto/mailbox_v1.proto`, `crates/proto/src/limits.rs`,
  `crates/proto/src/identity_records/limits.rs`, `crates/crypto/src/identity_records/`, `crates/crypto/src/prekeys.rs`,
  `crates/crypto/src/bundle_wire.rs`, `crates/node/src/node/request_policy.rs`, `crates/node/src/request_limiter.rs`.
- The Signal X3DH specification on a missing one-time prekey (replay of the initial message, dependence on the signed
  prekey): https://signal.org/docs/specifications/x3dh/ (sections 4.2, 4.6 and 4.7).
- User decision of 2026-10-24 on the one-time prekey rate limit (via the producer, card PS-308).
