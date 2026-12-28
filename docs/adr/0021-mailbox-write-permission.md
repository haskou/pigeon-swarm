<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0021 — A mailbox key separate from the device key, and a cryptographic write permission

- Status: **Accepted (design)** (2026-11-07). Two decisions bind it (1.1). "Design" means the rules of section 2 are decided and built where the work has been done; the node side of both confirms is built; the replication and the open points O1 to O3 (section 8) are requirements on other work (2.11).
  The whole access-control scheme is a **custom construction (CW1)** built only from `XEdDSA` (libsignal) and SHA-256
  (RustCrypto `sha2`, ADR 0001 section 2.7.1 rule 9): changing a rule of it needs a new security review. This ADR invents
  none of the values of section 7: each of Q1 to Q15 is a recorded decision with its date; every other value is
  a design decision of this ADR, reviewed for security.
- Rules: the values, layouts, orders and limits of this decision are in section 2: the head rules in 2.0 and, in each of
  2.1 to 2.14, a block "values and rules" (2.1.1 to 2.14.1) after the reasons. This ADR also holds the context, the residuals,
  the decisions and the rejected alternatives. Its sections 2.1 to 2.14 are numbered as in the table below, which
  gives the block of each; the decision rows of the mailbox limits are in section 10.
- Spec: `docs/architecture/v1-design.md` §3.2 (device authentication key, linking), §3.8 (linking), §3.11 (first message,
  bound reply session), §4.8 (what each actor
  can learn), §7.3 (attacks that must fail), §9 (storage abuse). The values and rules of this ADR are
  in section 2 of this page.
- Inputs: ADR 0014 section 2.4 to section 2.11 (linking order, custody of one-time prekeys, their rate limit, what a node learns), ADR 0015
  §2.3 (the listen key: the same self-certifying pattern), ADR 0018 §3.1, §4.1 and §5 (client `PeerId`, one connection per
  node, linkage table, redemption binding), ADR 0013 §3.2 and §3.3 (hedged randomness), ADR 0001 section 2.3.1 (registry of
  `pigeon.` strings), ADR 0012 section 10.1 (AG rules) and §3.12.2 V10 (versions, protocol ids), `docs/security/threat-model.md` §2.1, §2.6, §2.9
- Non-goals: sealed sender (its own work, not built yet: designed in milestone M2.4 and built in milestone M2.8, before Gate M2); hiding the client's IP
  address (threat model section 2, not protected in v1); the replication of mailbox state between
  swarm nodes (the registration replication and the swarm work) and the temporary bundle of linking (the linking work, ADR 0014 O3), for which this ADR
  states only the requirements.

| ADR section | Reasons of | Values and rules in |
|---|---|---|
| 2.0 | the head rules of the node and its mailboxes | in 2.0 itself |
| 2.1 | keys and identifiers | 2.1.1 |
| 2.2 | who holds, sees or can decrypt each value | 2.2.1 |
| 2.3 | registration | 2.3.1 |
| 2.4 | reading; the purpose of every challenge | 2.4.1 |
| 2.5 | the write permission of a mailbox | 2.5.1 (grants), 2.5.2 (the `Put` checks) |
| 2.6 | revocation | 2.6.1 |
| 2.7 | the intro queue | 2.7.1 |
| 2.8 | replay window and confirm floor | 2.8.1 |
| 2.9, 2.10 | randomness, strings | 2.9.1 (cites of the two registries) |
| 2.11 | requirements on other work | none (status) |
| 2.12 | wire | 2.12.1 |
| 2.13 | two-connection rule | 2.13.1 |
| 2.14 | cost per write | 2.14.1 (byte cap, commit time), 2.14.2 (defaults sized for a 2 GiB host); cost analysis and measurements stay here |
| 2.16 | where a `Put` goes | 2.16.1 |

## 1. Context

### 1.1 The two decisions of 2026-10-24

1. **Option B.** Design a cryptographic write permission that the node checks before it stores a blob. v1
   must not ship "the mailbox id is the write capability".
2. **Q4, a separate mailbox key.** The mailbox key must not be the device authentication key that the public `DeviceList` lists. A
   node must not be able to link a mailbox to an account by itself.

The priority order for this design is security, then usability and speed, then maintainability. It must not need
a large redo when sealed sender lands in milestone M2.8.

### 1.2 The problems of the baseline this decision rejects

The baseline is a design in which the device authentication key registers and reads every mailbox and the mailbox id is
the only thing a writer needs (alternatives 1 and 2, section 5).

- **Read and register.** The key is in the public `DeviceList`, so a node that held the registration and the list would
  know the device and the account behind the mailbox and would recognise that device's reads across connections and IP
  changes (threat model section 2).
- **Write.** Anyone who knew a mailbox id could write to it, up to the quota. Section 2.0 says "writing requires a
  permission that is only given to contacts, inside an E2EE session", and a mailbox id is no such permission.
- **Challenges.** A challenge book that keys an open challenge by mailbox id and requesting `PeerId`, with no purpose,
  lets a nonce issued for one use be redeemed for another.
- **How a sender finds a mailbox.** A public contact card that carries the node address, the mailbox id and the bundle
  travels out of band; nothing else says how a stranger finds where to write.
- **What every blob shows.** The envelope header is in clear: version, the sender's identity key, a 32-byte claim of the sender's `pq_key_hash` (so a node learns the `AccountId` it names, which commits to both identity keys, ADR 0001 section 2.9.1) and the device id. Sealed
  sender (milestone M2.8) removes it. The padding is inside the encryption, so the stored blob is a little shorter than its
  bucket and its length also depends on the message type; an outer pad to the exact bucket is not built yet.
- **The pattern already chosen elsewhere.** ADR 0015 §2.3 gives signalling a fresh listen key that is no key of the
  identity and names `signal_id` as the hash of that key, so no node can link it to an account by looking at records.

### 1.3 The constraint that shapes the design

Whatever lets an arbitrary stranger reach a device from its `AccountId` also lets a node, acting as a stranger, link
that `AccountId` to the place it reaches. So no single place can be both reachable by strangers and unlinkable from
the account. The design therefore splits delivery in two:

- **Contact mailboxes**: where every accepted correspondent writes and where the device reads. Not reachable from the
  `AccountId`; named and keyed by values that appear in no public record.
- **The intro queue**: where a stranger's first messages go (and, as a fallback, a contact that lost its grant).
  Reachable from the `AccountId` and the device id by design, at the node that already holds the device's one-time
  prekeys and already learns, from each bundle fetch, who is about to contact that device (ADR 0014 section 2.11). It adds
  no new link, and it has a storage budget of its own so that it cannot take the contact mailboxes' space.

## 2. Decision

Each subsection 2.N gives the reasons of its topic, then, in a block "values and rules" (2.N.1), the values, layouts, orders
and limits. Section 2.0 holds the head rules of the node and of mailboxes; section 10 holds the decision rows of the mailbox
limits. The stated residuals of the node limits are in the threat model, section 2.9.

### 2.0 The node and its mailboxes: the head rules

These are the head rules of the node and of mailboxes. The values and rules of each topic are in the blocks 2.1.1 to 2.14.1 below, the decision rows of the limits in section 10, the stated residuals of the limits in the threat model, section 2.9, and what the operator sets in the [node guide](../guide/node.md).

- One process, one Docker image, one node. Unprivileged user, read-only file system except `/data`, all capabilities dropped.
- **The data directory is private to the node's user.** It is an operator rule: the node guide states it, with its three checks, in [The data directory](../guide/node.md#the-data-directory).
- Functions: gateway for clients, swarm member (if it offers quota), prekey directory, bridge between networks (if it is in several), administration and, optionally, serving the web client. **Not built yet:** the swarm member, the bridge between networks, administration and serving the web client (node guide, "Not implemented yet").
- Persistence in SQLite. It stores only encrypted data and signed public records.
- It never holds a user's plaintext, a user's private keys or passwords. Its own long-lived secrets (the per-network identity key, the node secret, the `pnet` key) are on disk only sealed under the operator key ([ADR 0031](0031-node-key-at-rest.md)), which it reads from an owner-only file outside the data directory, never from an environment variable, a flag value or a compose value. The identity key of each network is kept across restarts, one sealed file per network under the operator key, so the node's `PeerId` does not change ([ADR 0031](0031-node-key-at-rest.md), [node guide](../guide/node.md#the-node-key)). There is no IPFS and no OrbitDB.

- Each mailbox has its own **mailbox key**, a fresh random key pair that is not the device authentication key, is in no public record and is held only by the device that reads the mailbox (decided on 2026-10-24, Q4 (1.1, decision 2); reasons: sections 2.1 to 2.14). Its identifier is derived from the key, so only the key's holder can register it. A device has one mailbox per network. Neither the id nor the key names the device or the account (§4.8). Keys, identifiers and who holds which value: section 2.1.1 and section 2.2.1.
  - Reading requires signing a challenge; any node of the swarm can verify the signature (section 2.4.1).
  - **Challenge limits (decided on 2026-10-22):** a read challenge is valid for 30 s by default (at most 300 s); a node holds at most 65536 open challenges by default (at most 262144), and at most 16 per source prefix by default (`--max-challenges-per-prefix`, at least 1 and never above the total) and at most 16 per requesting peer by default (`--max-challenges-per-peer`, never above the total; a backstop). `Config::validate` refuses larger values at start-up. A challenge is counted under the source prefix of the connection that carried the request (the cut of the connection gate: IPv4 /32 and IPv6 /56 by default, no setting of its own; one shared key for a connection with no IP address, which is never exempt), in an ordered set per prefix and per peer, so issuing a challenge neither scans the open ones nor depends on how many others hold. At the per-prefix limit the node drops the oldest challenge of that prefix; at the total limit it drops the oldest challenge of the prefix that holds the most (fair share; among prefixes with the same count, the one whose oldest challenge is oldest), not the oldest overall. Redemption stays bound to the authenticated `PeerId`, never to the prefix ([ADR 0018 section 5](0018-client-peer-id.md#5-how-the-per-peerid-limits-change-when-peerids-are-free)). **The real bound** (`C` = open-challenge limit, `T` = time to live): a reader with one open challenge is displaced before `T` only when all `C` open challenges belong to different source prefixes and its own is the oldest. That takes `C - 1` challenges from `C - 1` distinct source prefixes, all arriving inside the reader's own window between getting its challenge and using it (using it removes it); the window is at most `T` and normally one round trip, so the flood needs at least `(C - 1) / window` distinct source prefixes per second (about 2184 per second even for a whole `T` of 30 s, with the defaults), however many `PeerId`s each prefix uses. Keyed by `PeerId`, `C - 1` distinct identities were enough, and an identity costs one key generation. The request rate per source prefix (below) bounds each prefix as well: a prefix with `k` connection slots is served at most `k x (burst + rate x t)` requests over `t` however often it reconnects. **The cost for a shared prefix:** the 16 open challenges of a prefix are shared by everyone behind it (one NAT, one VPN exit), so a co-tenant that asks often evicts the others' oldest challenges, who ask again; and a prefix is scarcer than a `PeerId` but not unforgeable (an IPv6 attacker holds many /56 prefixes, the residual of this section), so the count raises the price of a flood and does not forbid it. **Levels (decided on 2026-12-18; "IPv6 levels" above; the text above stays as signed).** A challenge of a native IPv6 source is also counted at its `/48` and its `/32`; an IPv4 or folded source and a connection with no IP address have the base level alone. The caps are those of the level rule with the open-challenge limit `C` as the total: **16 at the base prefix** (`--max-challenges-per-prefix`, `q`), **16 at the `/48`** (`q`) and **64 at the `/32`** (`min(4 x q, floor(C / 2))`, never below `q`) at the defaults, so no more than 16 open challenges come from one `/48` whatever the number of `/56` prefixes it rotates. The node keeps, per level, an ordered set of the open challenges of each group and, for each coarser level, an index of the groups of the next finer level ordered by count and then by oldest challenge, so a drop reads an index and never scans the open challenges. **The drop rule:** when a new challenge would put a level over its cap, the finest full level resolves first and drops one open challenge inside that full group and nowhere else: at the finest level of the source its own oldest, at a coarser level the oldest challenge of the child group that holds the most (the child is the next level with more bits, the `/56` inside the `/48` and the `/48` inside the `/32` at the default; among children with the same count, the one whose oldest challenge is oldest; with `--ipv6-prefix-bits` 40 the base `/40` holds `/48` children, with 64 the `/48` holds `/64` children, and the base comes before the `/48` when their bits are equal). One drop frees every level that counted the challenge, so the coarser levels are read again after it; a challenge is dropped, never refused, and the node total keeps its rule above. **Filling the book:** the `C - 1` challenges of the bound above, one per source prefix, come from at least `ceil((C - 1) / 16)` = 4096 `/48`s in at least `ceil((C - 1) / 64)` = 1024 `/32` allocations at the defaults (computed, not measured), where before one `/32` allocation held enough `/56` prefixes; one tunnel broker's `/32` holds at most 64 open challenges. **Displacing one reader, a bounded residual:** the drop is inside the full group and never a refusal, so a full group whose children all hold one challenge loses the oldest of them, and a reader that holds a single open challenge is displaced before `T` by **15 other base prefixes of its `/48`** or **63 other `/48`s of its `/32`**, each issuing inside the reader's window (the 16th and the 64th issue at the defaults; the reader of a `/48` is safe from 14 others and the reader of a `/32` from 62, because some attacker group then holds two and is the heaviest). Before the levels it took `C - 1` = 65535 other source prefixes. Computed from the defaults, not measured; pinned by `a_lone_reader_is_displaced_by_fifteen_other_base_prefixes_of_its_site_and_not_by_fourteen` and `a_lone_reader_is_displaced_by_63_other_sites_of_its_allocation_and_not_by_62` (`crates/node/src/challenge.rs`). Any cap per `/48` or `/32` that drops and never refuses has this cost, so it is stated, not closed: a provider that hands out free `/48`s from one `/32` can lock out the readers of that `/32`, and a shared `/48` pool the readers of that `/48`; the run that measures it is the distributed denial-of-service run work, before Gate M5 (threat-model section 2.9, "IPv6 grouping"). The 16 challenges of a `/48` are shared by every user of the site, the cost of "the cost for a shared prefix" above one level up, and a `/32` is shared by every site of the provider. Memory only: a restart clears every level.
  - **Writing requires a cryptographic write permission that every node checks before it stores a blob (decided on 2026-10-24; ADR 0021, Accepted (design), a custom construction under security review).** The rules are section 2.1.1 to section 2.14.1: registration (section 2.3.1), write grants and their store rules (section 2.5.1), the checks of every `Put` and replica treatment (section 2.5.2), blocking and rotation (section 2.6.1), the replay window and the confirm floor (section 2.8.1). A stranger's first message goes not to a mailbox but to the recipient device's intro queue (section 2.7.1): one blob per single-use ticket that only the custodian node issues, under its own limiter, with an intro storage budget separate from the mailbox quota, per-queue and per-prefix caps, a reserve for linking and a 30-day expiry, so it cannot take the contact mailboxes' space. Linking (F06) reaches the new device through a temporary intro queue opened by its temporary bundle (§3.8.5), so the QR and text code still hold no secret. The rule of no time-based expiry below covers contact delivery mailboxes only (decided on 2026-10-24). **The mailbox id is never a write capability.**
- Everything is padded to fixed sizes: 4, 16, 64 or 256 KiB. These buckets are sizes of the mailbox blob the node stores (ciphertext, framing and padding header included), so the largest plaintext of one message is 256 KiB minus the ciphertext overhead (`MAX_PLAINTEXT` = 256 KiB − overhead; the overhead value is fixed in `crates/crypto`).
- **The sender's records in the first message and the bound reply session (decided on 2026-10-24).** The rules are §3.11: the frame, the sizes and the bucket (§3.11.1), padding version 2 (§3.11.2), decrypt-then-bind (§3.11.3) and the bound reply session CB1 (§3.11.4). Named exceptions: the linking provisioning is always in the 256 KiB bucket (§3.8.7, LV8), and a seal-only first message carries no binding (§3.7.5).
- **Mailbox key linkage (decided on 2026-10-24, Q4 (1.1, decision 2); ADR 0021).** The mailbox key is not the device authentication key, so a node cannot link a mailbox to a device or an account from any key or record. A node does not refuse a revoked device's reads of its own mailboxes (it does not know whose they are); revocation still stops contacts from encrypting to that device, and the intro queue of a revoked key is purged. **An own-device revocation always makes every remaining device rotate the write keys of its own mailboxes (decided on 2026-10-30): section 2.6.1 holds the rule, the delay, the sibling grants and the pending mark; section 2.6 holds the reasons and the residuals.** The rotation is built (section 2.11). A client never sends its own-mailbox requests and account-named requests on the same connection (section 2.13.1). What still links a mailbox to its owner (IP and timing, contacts) is in §4.8.
- **Reading the own mailbox (decided on 2026-10-29).** A device that polls its mailbox waits at least **500 ms** between two reads; every SDK call that loops over reads for a caller-given interval (`Receiver::receive`, `Invitation::next_event`) refuses a shorter interval (zero included) with a typed error before it asks the node anything, and the interval is not configurable (section 10, decision log; `MIN_RECEIVE_POLL_INTERVAL` in `pigeon-sdk`). The floor binds every read alike, the reads of the fallback and the reads that a new-message notice triggers ([ADR 0036](0036-mailbox-new-message-notice.md)).
- **There is no time-based expiry.** A message leaves the delivery mailbox when all the recipient devices confirm that they received it, and then it moves to the encrypted history.
- **If there is no quota in the swarm, the write is rejected** with an explicit error and the client retries. Nothing is ever deleted silently. (The purge of a sealed account's rows is the account's own signed decision, not deletion to make room, so this rule holds: §3.7.4.)
  - **At quota (not built yet; rule (d) of [ADR 0033](0033-swarm-placement-capacity-and-loss.md) section 2.5, decided on 2026-12-10):** a node at its quota answers a write and an incoming replica with `QUOTA_EXCEEDED` (ADR 0014, error 7) and the hint to try other nodes, keeps serving reads, redirect markers and reconciliation, and evicts nothing.
  - **Redirect reserve:** 1 % of the quota, which writes cannot use, holds the redirect markers of about 64 bytes ("key `x` was refused here"); when it is full the node makes no marker and answers `QUOTA_EXCEEDED` without one.
  - **Warning thresholds:** 80, 90 and 95 % of the quota, shown in the administration UI and the node status file and carried as the coarse fill bucket of the node's capacity declaration.
- **Node owner configuration:**
  - quota per network (0 = it only acts as a gateway; **Not built yet:** the node has one total, `--max-total-bytes`, of which each private network takes 1/8, [ADR 0038 section 2.4](0038-client-access-to-the-networks-of-a-node.md#24-files-and-shares));
  - allow or not new identities through this node, both to create an identity and for an existing identity to enter one of its networks for the first time;
  - space limit per identity (**Not built yet**; a private network is bounded by the number of its accounts, [ADR 0039 section 2.4](0039-account-proof-on-a-private-connection.md#24-the-memory-bound));
  - request limits per device and per peer;
  - **connection and request limits (decided on 2026-10-23, 2026-11-22, 2026-12-10, 2026-12-12 and 2026-12-27):** at most 118 established incoming connections (the total of the node, of which each private network takes a part, see "Private networks" below; the notify stream adds one to `V`, and ten connections fewer keep the transport window term where it was, [ADR 0036](0036-mailbox-new-message-notice.md) section 3.4), 128 incoming TCP connections in their handshake (for each instance; 256 QUIC handshakes on the public instance, slots of their own, `--max-pending-quic-incoming`), 4 established connections per peer and 16 incoming connections per source prefix (IPv4 /32, IPv6 /56), of which at most 8 in their handshake (`--max-pending-per-prefix`); a native IPv6 source also counts per `/48` (16 incoming connections, of which 8 in their handshake: `--max-incoming-per-ipv6-48`, `--max-pending-per-ipv6-48`) and per `/32` (64, of which 32: `--max-incoming-per-ipv6-32`, `--max-pending-per-ipv6-32`, see "IPv6 levels" below); a connection may stay in its handshake for 5 s on TCP and on QUIC (`--handshake-timeout-secs`, one setting, 2 to 10); at most 256 QUIC attempts wait for the node to take them up (`--max-waiting-quic-incoming`); 15 established slots are held back for the `--peer` nodes (`--peer-reserved-slots`, 0 to 15, see "Handshake pool and reserve" below); each connection may send 10 mailbox requests per second with a burst of 20, and a request over the rate is dropped unanswered. `Config::validate` refuses a zero count, a per-peer or per-prefix share above the incoming total, a handshake timeout outside 2 to 10 s, a pending share of 0 or above the largest value that is at most the per-prefix share and has 8 times it below the handshake pool (15 at the defaults), a reserve at or above the per-prefix share, an IPv6 cap out of its order (in each stage the per-prefix share is at most the `/48` cap, which is at most the `/32` cap, which is at most the total, `--max-pending-incoming` for the handshake caps and `--max-incoming-connections` for the combined caps; each handshake cap is at most its combined cap; and 8 times the `/48` handshake cap is below the handshake pool, 15 at the defaults), QUIC handshake slots that are not above 8 times the `/48` handshake cap, are below the `/32` one or are above 4096, a cap of waiting QUIC attempts outside 1 to 4096, a kept-bucket total (`--max-parked-request-buckets`) below the incoming total or above 262144 (so `--max-incoming-connections` above 262144 has no valid configuration), a prefix length outside 1 to 32 (IPv4) or 1 to 128 (IPv6), and a private network whose listed peers leave too few handshake slots open ("Handshake slots for the listed peers of a private network" below). The connection gate is the first behaviour of the swarm, so a refused connection costs no stream, buffer or task; it acts after the transport accepted the connection, so it does not bound what a flood of QUIC handshakes from real addresses costs the processor; the firewall rule of the node guide does ([ADR 0003 section 3.3.1](0003-private-network-transport.md#331-denial-of-service-on-quic)). A connection limit that the owner can lower is refused at validation when it leaves no room for the member connections that a witness keeps to the other witnesses (§4.6.13, W-12).
    - **Handshake pool and reserve (decided on 2026-12-10, restated 2026-12-27):** the pool of this bullet is the one of TCP; QUIC has slots of its own ("QUIC handshakes" below). One timeout for TCP and QUIC, because both take the same handshake over the same links, so one setting bounds how long a silent connection holds a slot of either; the default of 5 s is the QUIC hold of the library and halves the TCP hold from 10 s, so holding the TCP pool takes 128 / 5 = 25.6 connections a second (it took 12.8). The ceiling of 10 s is the TCP hold before the setting existed: no value widens it. The floor of 2 s is the listener side of a handshake (multistream-select, TLS 1.3 and the `yamux` select, about 3 round trips, 1.43 s) over a satellite link of at least 0.477 s per round trip (4 x 35 786 km / c); below it that client fails even without loss. The pending share is 8 = 16 connections per prefix / 2 connections per client device at rest (section 2.13.1): 8 devices of one household with one handshake each in flight; filling the pool then takes 128 / 8 = 16 prefixes (8 before), and the rule "8 times the share below the pool" keeps any configuration from making the pool cheaper than that. The reserve R is `min(setting, distinct peer ids in --peer)`: a connection whose handshake authenticated a peer id of the `--peer` list is admitted while all established incoming connections are below `--max-incoming-connections`, any other peer only while the connections of other peers are below `--max-incoming-connections` less R, and the per-peer limit of 4 still applies; with no `--peer`, R = 0 and strangers keep all 118 slots. A reserve below the per-prefix share costs the strangers at most one prefix: ceil((118 - 15) / 16) = 7 prefixes still hold their slots. The reserve is an exemption for the operator's own list, like the request-rate exemption below, and is never counted in a bound (ADR 0018 section 3.2). It acts at the established stage only: a `--peer` node that dials in still needs a handshake slot, and the node's own redial of its `--peer` list is not counted by the pending pool.
    - **QUIC handshakes (decided on 2026-12-27):** a QUIC handshake takes one of 256 slots of its own (`--max-pending-quic-incoming`) and a share of its source counted apart from TCP, with the same numbers (8, 8 and 32 at the three levels). It takes no TCP slot and nothing of the combined share. An Initial of a source that has not shown that it receives at its address takes no slot and no share: the node answers it with a Retry packet ([ADR 0003 section 3.3.1](0003-private-network-transport.md#331-denial-of-service-on-quic), E2). Reason for the shares apart: they hold also if the transport checked no address; charged to the TCP share, 8 spoofed Initials every 5 s would then lock a chosen client out of TCP too. When the handshake is done, its slot and share are given back, the combined share of the source is checked and charged, and then the rules of the established slots apply. An address with an IP that is not TCP takes a QUIC slot, so an unknown form never takes a TCP one. 256 slots are above 8 times the shares and take 32 sources to fill, twice the number that TCP takes, and keeping the slots full takes 256 / 5 = 51.2 handshakes a second from real addresses (computed; pinned by `the_handshake_slot_time_is_five_seconds_on_every_transport`, `crates/node/src/node.rs`). At most 256 attempts wait for the node to take them up (`--max-waiting-quic-incoming`): above the burst of 100 that the firewall rule lets one source send at once. No larger number saves the slots from a flood of many real addresses: 4 096 slots free 819 a second. The ceiling of both is 4 096, the largest value considered. Rejected: a cap on handshakes before the node takes an attempt up. A refused attempt frees its place at once, so a count bounds no cost; it would need a rate limit with source shares inside the transport; address validation (Retry) does that job for spoofed addresses and the firewall rule for real ones.
    - **IPv6 levels (decided on 2026-12-12):** a native IPv6 source is counted at three levels, each with a handshake count for each transport and one combined count (TCP from its first packet, QUIC from the end of its handshake): the configured prefix (`/56`), its `/48` and its `/32`. The `/48` is one end-site assignment (RFC 6177, RIPE-690 section 4.2), so one site gets no more than one IPv4 address gets: 16 connections, of which 8 in their handshake, the numbers of the `/56` share. The `/32` is the smallest allocation to a provider (RIPE-738 section 5.1.2, ARIN NRPM 6.5.2), and one tunnel broker hands out every free `/48` it has from one `/32`: 4 times the `/48` caps, 64 connections of which 32 in their handshake. Two attacks pull against each other: a low `/32` cap lets one `/48` lock out every user of its `/32` (it takes `c32 / c48` distinct `/48`s), a high one lets one `/32` fill the pool (it takes `128 / c32` distinct `/32`s). At 64 it takes 4 `/48`s to lock out a `/32` and 2 `/32`s to fill the established slots; at 32 handshakes the same factor of 4 (computed). The two cut lengths are registry facts, not tunables (`IPV6_SITE_PREFIX_BITS` = 48 and `IPV6_ALLOCATION_PREFIX_BITS` = 32 in `crates/node/src/connection_gate/source_prefix.rs`); the operator tunes the counts. The four counts are flags (`--max-pending-per-ipv6-48`, `--max-incoming-per-ipv6-48`, `--max-pending-per-ipv6-32`, `--max-incoming-per-ipv6-32`) with the order rules of "connection and request limits" above. The rule "8 times the share below the pool" binds the `/48` handshake cap, because a `/48` is the unit made equal to one IPv4 address; it does not bind the `/32` handshake cap, which only adds a restriction (filling the pool still takes at least 9 distinct `/48`s whatever the `/32` cap). Ledger: each level keeps its own maps, because `2001:db8::/56` and `2001:db8::/48` mask to the same bits and one shared map would merge two levels; the maps use the default `SipHash` because the keys come from the remote party; every level and stage is checked before any count is charged, so a refusal charges nothing; a promotion to established and a close release every level and a zero entry is removed, so each map holds at most one entry per open connection. Memory only: a restart starts empty. Cost before a refusal: at most four more map reads per connection. At the defaults, `ceil(128 / 8) = 16` `/48`s in at least `ceil(128 / 32) = 4` `/32`s fill the handshake pool, and `ceil(103 / 16) = 7` `/48`s in at least `ceil(103 / 64) = 2` `/32`s hold the 103 established slots that the reserve leaves to strangers (computed; pinned by `the_ipv6_levels_at_the_defaults_take_16_48s_in_4_32s_and_7_48s_in_2_32s`, `crates/node/src/config/connection_defaults_tests.rs`, and `sixteen_ipv6_48s_in_four_32s_fill_the_handshake_pool_and_seven_in_two_32s_hold_the_stranger_slots_of_a_default_ledger`, `crates/node/tests/integration/half_open.rs`). Every other limiter keyed on the source prefix counts at the same levels through one implementation (`crates/node/src/connection_gate/source_levels.rs`): the /48 holds at most the base value `q`, the /32 at most `min(4 x q, floor(total / 2))` and never less than `q` (the total is the limiter's own total; when it has none, `4 x q` at most the greatest value of the base setting's range, so a burst or a rate never leaves its range), every level is checked before any is charged, and an IPv4 or folded source has one level; today the publish share, the response shares and the notify streams (sections 2.14 and 10 and [ADR 0014](0014-identity-record-transport.md) section 2.5.2).
    - **Private networks (decided on 2026-12-23):** each private network takes 16 of the 118 ([ADR 0031 section 11](0031-node-key-at-rest.md#11-decision-rows)), so the public instance has 102, 86 or 70 established slots with 1, 2 or 3 of them. One gate for each instance applies the limits of the node to its own part (`GateLimits::within`): no share of a peer or a source is above the part, and the combined cap of an IPv6 `/32` falls with it, `floor(64 x part / 118)` and never below the `/48` cap: 55, 46 or 37 on the public instance and 16 on a private one. Reason: a cap that stayed at 64 let one `/32` hold every slot that 70 slots less a reserve of 6 or more leave to strangers; scaled, it takes 2 `/32`s for every reserve. The cost is on the other side: `ceil(37 / 16) = 3` `/48`s lock out a `/32` of the public instance, not 4, from 2 private networks on. The handshake cap of a `/32` stays 32, and is never above the combined one. Strangers need `ceil(55 / 16) = 4` addresses to hold the public slots beside 3 private networks with the whole reserve in use, 5 with no `--peer` (computed; pinned by `the_public_limits_beside_private_networks_are_those_of_the_threat_model` and `one_ipv6_32_never_holds_the_stranger_slots_beside_three_networks_and_two_do`, `crates/node/src/config/private_networks/tests.rs`). The default of the notify streams is half of the public part: 51, 43 or 35. The handshake pool of 128 is one for each instance, not a part.
    - **Handshake slots for the listed peers of a private network (decided on 2026-12-27):** the listener of a private network keeps 2 of its TCP handshake slots for each distinct IP address in the `--private-peer` list, 16 at most; every other handshake is admitted only while fewer than `--max-pending-incoming` less those slots are in progress. Two is the smallest number that covers a dead handshake that waits for its timeout beside a live one, and two nodes behind one address; it is not measured, and a data plane that opens more connections to a peer at once would raise it. It is no setting: the list is the switch, and a free number could break the rule of 8 prefixes. The whole address is compared, and an IPv4-mapped address counts as its IPv4 address. The other forms that embed an IPv4 address do not: folding them is right for a limit, which it can only tighten, and wrong for a privilege, which a relay on the route would get. Only TCP takes a kept slot: a private network has no QUIC, and the gate takes the source of a QUIC connection as a claim until its handshake ends, whatever the transport checked. A kept slot asks and charges no share of a source prefix, because strangers in the prefix of a listed peer could use the share up: 8 silent connections from its `/56`, or 15 from two `/48`s of its `/32`. When the handshake is done, the shares are checked against the finished connections of the prefix, not against handshakes in progress, which prove nothing. A listed address that holds its two slots goes on as any other source. `Config::validate` refuses a configuration where 8 times `--max-pending-per-ipv6-48` is not below the slots that are left open, so at least 8 prefixes are needed to fill them at every setting. The open slots are 126 with one address and 112 with 8, so 16 or 14 addresses fill them (computed). A public instance keeps none. Rejected: a match by prefix, which gives the slots to other customers of a hoster; a shorter timeout, whose floor of 2 s only makes the flood 64 connections a second; closing the oldest silent handshake, which also closes an honest slow one.
    - **Streams per connection (decided on 2026-11-01 and 2026-11-22):** each connection holds at most `--max-streams-per-connection` request streams at once for each of the two request-response protocols, `/pigeon/mailbox/1` and `/pigeon/directory/0`, counted separately: default **4**, validated to 1 to 99 so that no value restores the default of 100 of the `libp2p-request-response` library (the library counts the streams of one protocol together, inbound and outbound, per connection; the node opens none, so the count is inbound streams). A stream over the cap is dropped by the library before it tells the node, so before a byte of its request is read; the library writes a `WARN` line for each one, and the node's log filter hides that line at any `RUST_LOG` (`docs/security/logging.md`). A client sends one request at a time on each of its connections (the SDK transport is serial), so 4 refuses no real client. **A request is read and decoded before the rate check:** the rate check runs on the decoded request in the node's event handler, so the request rate bounds what the node serves, not what it reads. What it reads is bounded by the codec of each protocol: for `/pigeon/mailbox/1`, `request_cap` (`crates/net/src/mailbox_v1/caps.rs`), which is `MAX_REQUEST_BYTES` for every kind except the three linking kinds, whose caps are lower; `MAX_REQUEST_BYTES` is the largest kind and equals `MAX_PUT_REQUEST_BYTES` today (a `Put` of about 256 KiB, not 64 KiB); for `/pigeon/directory/0`, `MAX_DIRECTORY_MESSAGE_BYTES` (64 KiB, `crates/proto/src/directory/limits.rs`). A larger kind added later moves these numbers: the constant names are the authority, not the figures. **The stream cap bounds concurrent streams, not memory:** a response of up to `MAX_RESPONSE_BYTES` (about 1 MiB, a `Get` response) is held for a slow reader until the request timeout (30 s by default), so what one connection can pin is its streams times these sizes. With 118 connections, 4 streams and about 1 MiB plus 66 KiB for the two protocols that is about 0.49 GiB, against about 12.3 GiB at the library default of 100 (computed); the in-flight byte budgets of the next bullet bound what the mailbox protocol holds, the directory protocol has two budgets of its own and the transport receive windows are bounded by the stream limit `V = 2 x` the cap `+ 5` (row "Directory byte budgets and the stream limit"); what is left of the transport term is a stated residual. Replica `Put`s between configured nodes (`--peer`) are exempt from the request rate but not from this cap or from the byte budgets: one over either is refused visibly (a stream failure or `INTERNAL`) and never acknowledged, and the sender repeats it (the registration replication work, milestone M2.5). A request dropped for its connection's rate and a response that cannot be sent because the requester went away are counted per protocol and written as one `WARN` line per protocol every 60 s, with the two counts and no peer or address, never one line per request: a peer can cause either as fast as the stream cap and its link allow. One function sends every answer and counts the failure (`DropSummary::send_answer`, `crates/node/src/node/drop_summary.rs`); a call to `request_response::Behaviour::send_response` anywhere else in `pigeon-node` is a `clippy::disallowed_methods` error, so the result of a send never reaches code that could log it. The per-request lines that remain are at `DEBUG`.
    - **Notify streams (decided on 2026-12-12; [ADR 0036](0036-mailbox-new-message-notice.md) rule 5):** a connection holds at most one notify stream (`/pigeon/mailbox-notify/1` or `/pigeon/intro-notify/1`), a mailbox or intro queue key at most one (a newer accepted stream replaces the older), a source prefix at most `max(1, floor(s / 2))` accepted streams for its connection share `s` (8 at the default of 16; a native IPv6 source also at most 8 at its /48 and at most `min(4 x 8, floor(c / 2))` = 29 at its /32 for the node cap `c` of 59, never fewer than 8) and the node at most `--max-notify-streams` (1 to `--max-incoming-connections`; unset, half of it: 59 at the default of 118; `Config::validate` refuses a value out of range). A stream that has not passed its subscribe waits at most `--challenge-ttl-secs`; it is dropped when the wait ends, and a stream the node refuses is closed after its status. The node counts the stream in `V` (the stream limit of a connection is `2 x` the stream cap `+ 4 + 1`), and the default of `--max-incoming-connections` is 118 so that `118 x 13 = 1 534` streams do not exceed the `128 x 12 = 1 536` of before.
    - **Byte budgets of `/pigeon/mailbox/1` (values in the decision row "Mailbox byte budgets"):** the streams cap bounds how many requests a connection holds, not how many bytes; the node adds a budget of bytes in flight for requests (`--mailbox-read-budget-mib`, reserved after the first byte of a request, before its body is read) and one for answers (`--mailbox-response-budget-mib`, reserved before the job is spawned, held until the answer is written), each with a validated range, and a share of an eighth of the response budget for each source prefix, which a native IPv6 source also holds at its /48 (the same share) and its /32 (at most four shares and at most half the budget, never below the share). A request that does not fit is answered `INTERNAL` and never acknowledged; no `--peer` is exempt. The bound is the sum of the terms of section 2.14. Stated residual: threat model section 2.9, "Stream count". The directory protocol has the same two budgets and the transport windows the stream limit, in the row "Directory byte budgets and the stream limit".
    - **Source prefix grouping (restated 2026-12-12):** the prefix is cut from the remote IP address the transport saw. An IPv6 source that embeds an IPv4 address is counted as that IPv4 address, cut at `--ipv4-prefix-bits`, and gets no `/48` or `/32` count of its own. The forms are IPv4-mapped `::ffff:0:0/96`, the low 32 bits; 6to4 `2002::/16` (RFC 3056), bits 16 to 47; Teredo `2001:0::/32` (RFC 4380), the client address, which is the low 32 bits inverted; and the NAT64 well-known prefix `64:ff9b::/96` (RFC 6052), the low 32 bits. For Teredo the server address, the flags and the port, and for 6to4 the bits after the IPv4 address, are ignored, so one IPv4 host has one key whatever encoding it uses. The local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215) and network-specific prefixes are not folded: where the IPv4 address sits in them depends on a prefix length the node cannot know, so they are grouped as native IPv6; an operator who translates IPv4 clients to an IPv6-only node uses the well-known prefix. The fold is one function (`embedded_ipv4` in `crates/node/src/connection_gate/source_prefix.rs`) that matches the bit layout only, with no IPv4 class test and no table, and every limit keyed by the source prefix (connections, request buckets, the `Register` rate, the challenge and publish shares) gets it: no limiter is a way around it. The address is never an identity, only a grouping key, no more trusted than a raw IPv4 source: a completed TCP accept or QUIC handshake shows that the peer receives the node's replies, which go through the relay or translator to the embedded IPv4 address, so a forged embedded address never gets past the accept. A spoofed QUIC Initial charges no share of any key, native or embedded: the node counts a source only after address validation (Retry). Without the fold, as one `/32`, a single attacker could lock out every Teredo user; folded, it has no more than its IPv4 address. An address with no IP component is refused (fail closed).
    - **Reconnecting does not bring back the burst:** when a connection closes, its request bucket is kept under its source prefix until it would be full again, and the next connection from that prefix takes the fullest kept bucket instead of a fresh one. A prefix with `k` slots is therefore served at most `k x (burst + rate x t)` requests over `t` (a probe that reconnects as fast as possible gets 6 requests in 2 s, against a bound of 7 for one slot). The kept buckets are bounded by the prefix share per prefix and by `--max-parked-request-buckets` over all prefixes (decided on 2026-11-04: default **65536**, not below `--max-incoming-connections`, at most **262144**, the ceiling of `--max-challenges`); a bucket that is full again is removed and does not count towards the total, and the store is indexed, so closing a connection never scans it. Past a bound the bucket that regains fullness first is dropped, and dropping is no reset: until the dropped bucket would have been full, and while the store is at its total, a prefix with no kept bucket opens with an empty bucket, so the bound `k x (burst + rate x t)` holds at any total. A request on a connection the node never saw open is refused. A connection the node dials starts with a full bucket. **IPv6 levels (decided on 2026-12-18):** a kept bucket of a native IPv6 source is also counted at its `/48` and its `/32`, by the level rule of "IPv6 levels" above: at most the prefix share `q` at the `/48` (16 at the defaults) and at most `min(4 x q, floor(total / 2))`, never below `q`, at the `/32` (64 at the defaults, total 65536). Past a cap of a level the bucket of that `/48` or `/32` that is full again first is dropped, and dropping is no reset for that `/48` or `/32`: until the dropped bucket would have been full, a connection from it with no kept bucket opens empty. The wait is kept for that `/48` or `/32` alone (a table of at most the total, memory only); a drop at the prefix share or at the total withholds the burst from every source, as before, and so does a drop at a `/48` or `/32` when that table is full. Each level holds at most as many buckets as the total. An IPv4 or folded source, and a connection with no IP, has the one level it had. What is left is the next bullet.
    - **Residuals of these limits.** The stated residuals of the connection and request limits are in the threat model, section 2.9: "Residual, kept request buckets", "Residual, `Register` prefix table at its cap" with its open-admission sub-bullet, "Residual, half-open and established connections" with its restatement of 2026-11-22, and "Residual, QUIC listener turned on by its owner". They are closed in these milestones: half-open and established connections in M2.1 for the TCP and established part (the handshake timeout, the pending share and the reserve of the bullet above, and the IPv6 `/48` and `/32` caps with the fold of 6to4, Teredo and NAT64 sources, built: 16 IPv4 addresses, or 16 `/48`s in at least 4 `/32`s, fill the handshake pool; 8 IPv4 addresses, or 8 `/48`s in at least 2 `/32`s, hold the established slots left for strangers (computed from the defaults); what is left is the many-address remainder of M5); the QUIC listener in M2.3a for the slots, the shares, the firewall rule and address validation (Retry) (built, "QUIC handshakes" above), and the distributed denial-of-service run of M5; the `Register` table and its open-admission sub-bullet in M2.1 and M5; the kept request buckets in M5 alone (it measures the handshake rate that holding the store takes); section 4 states the rest of the residuals of this ADR. Residual of the fold (relay): A host that receives the node's replies for a translation prefix (a 6to4 or Teredo relay, or a NAT64 translator, on the node's route to that prefix) can complete handshakes for any embedded IPv4 address. It is bounded only by the totals and the `--peer` reserve, the class of an on-path attacker. Without the fold it held as many `/56`s (6to4 and Teredo), so the fold does not widen it.
    - **Configured peers are exempt from the request rate (decided on 2026-10-23):** a request whose TLS-authenticated `PeerId` is in this node's `--peer` list is never dropped for its rate, so replica `Put`s between configured nodes are not lost; those peers stay bound by the connection limits (4 connections per peer). The exemption works only on the node that lists the sender: if A replicates to B, B must list A, otherwise B limits A's replicas like any other connection.
    - **Which key a limit uses (decided on 2026-10-30; [ADR 0018 section 3.2](0018-client-peer-id.md#32-a-per-peerid-limit-is-never-a-security-bound-section-5)):** a client `PeerId` is a fresh key per connection and costs one key generation (a client `PeerId` carries no proof of work, ADR 0018 section 11), so a limit that has to hold against an attacker is never keyed by `PeerId`. It is keyed by the source prefix (IPv4 /32, IPv6 /56), by the connection, or by a resource the attacker cannot mint (a mailbox id, a `signal_id`, a target device). A prefix is scarcer than a `PeerId`, not unforgeable: an IPv6 attacker holds many /56 prefixes (the residuals of the threat model, section 2.9), so a prefix limit raises the price of an attack and does not forbid it. A limit keyed by `PeerId` stays as a fairness backstop and is never counted in a bound: the 4 established connections per peer and the 16 open challenges per requesting peer above are of this kind. **Built:** the node counts at most **16 open challenges per source prefix** (`--max-challenges-per-prefix`; the same IPv4 /32 and IPv6 /56 as the connection limits, no prefix setting of its own) and evicts from the prefix that holds the most. A native IPv6 source is also counted at its `/48` (at most **16**) and its `/32` (at most **64**), and a full level drops one challenge inside itself ("Challenge limits" above, decided on 2026-12-18), so rotating the `/56` prefixes of one `/48` gives no fresh share: the allocations an attacker needs are counted in `/48`s and `/32`s, not `/56` prefixes. The two costs of that count: a prefix is not unforgeable, and a co-tenant of a shared prefix (one NAT, one VPN exit) can evict the others' challenges. **An authentication binding is not a limit and stays on the handshake-authenticated `PeerId`:** only the peer a challenge was issued to can redeem it (mailbox and signal listen); keyed by prefix, a thief behind the same NAT or VPN prefix could redeem or burn a leaked nonce. A client `PeerId` is never added to `--peer`, which names nodes, and a block that has to last is by source prefix with an expiry: a `PeerId` is only ever disconnected. The client swarm sends no stable tag of its own (`request_response` and the notify behaviour of ADR 0036 only; no Identify, no Kademlia, no ping): [ADR 0018 section 3.3](0018-client-peer-id.md#33-the-client-sends-no-stable-tag).

- **Identity records and prekeys (decided on 2026-10-24 for the limit; ADR 0014):** the node is also a prekey directory (section 2.0), on the protocol `/pigeon/directory/0`. Its values, rules, limits and decision rows are in [ADR 0014](0014-identity-record-transport.md), blocks 2.1.1 to 2.12.1 and section 8.

### 2.1 Keys and identifiers

A mailbox has its own random key pair, `MK`, and a write key pair, `WK`, and its id is the hash of `MK_public` (section 2.1.1).

- **One mailbox per (device, network).** No key and no id repeats across mailboxes, devices or networks, so no node can
  link two mailboxes by a key. Bridge nodes never copy mailboxes (not built yet).
- **The device authentication key is never a mailbox key.** It would put the mailbox key in the public `DeviceList`, which
  decision 2 of 1.1 forbids; it keeps its other jobs (bundles, prekey batches, the bound reply session, the intro-queue
  read).
- **Self-certifying id.** Because the id is the hash of the key, only the holder of `MK` can register that id. A party that
  learns a mailbox id (a contact, a node operator) cannot register it first elsewhere with its own key: squatting is
  closed by construction, with no first-writer rule to coordinate between nodes.
- **Logging.** A mailbox id, `MK_public`, `WK_public`, an intro queue key and a ticket are never logged at info level or
  above, because each would link a log line to a mailbox; private halves and grants are never logged at any level.

#### 2.1.1 Keys and identifiers (values and rules)

The whole access-control scheme is a **custom construction (CW1)** built only from `XEdDSA` (libsignal) and SHA-256 (RustCrypto `sha2`, §3.13.5 rule 9): a change of one of its rules needs a new security review.

| Item | What it is | Made by, from | Lifetime |
|---|---|---|---|
| **Mailbox key** `MK` | A libsignal `KeyPair` (`XEdDSA`), one per mailbox. Never the device authentication key, the identity key or any key in a record; never signed by, or derived from, any of them or the seed | The device, hedged randomness (section 2.9.1) | As long as the mailbox |
| **Mailbox id** | `SHA-256("pigeon.mailbox-id.v1" \|\| MK_public (33))`, 32 bytes, computed only from a validated canonical key (33 bytes, type byte `0x05`, canonical encoding; the canonical-form rule of the project) | Derived | As the key |
| **Write key** `WK` | A libsignal `KeyPair` (`XEdDSA`), one per mailbox and per registration version | The owner device, hedged randomness (section 2.9.1) | Until rotated (section 2.6.1) |
| **Registration record** | The binding of a mailbox id to its read key and its current write key, signed by `MK` (section 2.3.1) | The owner device | Replaced by a higher version |
| **Write grant** | The mailbox id, the network, the private write key and the registration version, sent inside an E2EE session (section 2.5.1) | The owner device | Until the next rotation |
| **Intro ticket** | A 32-byte single-use nonce with the purpose "intro ticket", issued only by `ReserveIntro` after the intro limiter (section 2.7.1) | The node that holds the device's intro queue, the challenge-nonce generator (ADR 0013 row 12) | The read-challenge time to live |

- **One mailbox per (device, network).** A device registers one mailbox in each network it is in, each with its own
  `MK` and `WK`. No key and no id repeats across mailboxes, devices or networks, so no node can link two mailboxes by a
  key. Bridge nodes never copy mailboxes (§4.7).
- **The device authentication key keeps its other jobs** (bundles, prekey batches, the bound reply session CB1 of §3.11.4, the intro-queue read of section 2.7.1) and is never a mailbox key: no mailbox is registered or read with it. The domains it signed for mailboxes
  (`pigeon.mailbox-get.v1`, `pigeon.mailbox-register.v1`) are retired (section 2.9.1).
- **Self-certifying id.** Because the id is the hash of the key, only the holder of `MK` can register that id. A party
  that learns a mailbox id (a contact, a node operator) cannot register it first elsewhere with its own key: squatting
  is closed by construction, with no first-writer rule to coordinate between nodes.
- **Logging.** A mailbox id, `MK_public`, `WK_public`, an intro queue key and a ticket are never written to a log line
  at info level or above (the rule ADR 0014 section 2.10 sets for account ids and swarm keys). Private halves and grants are
  never logged at any level.

### 2.2 Who holds, sees or can decrypt each value

The table of what each value's holder, reader and non-reader is is section 2.2.1.

- A sealed record opens only with the same root key, the same kind, and the mailbox id and public half it was sealed for,
  so a stored key cannot be moved to another mailbox or another kind (the associated data binds them).
- A key read from a grant holds any 32 bytes its granter chose. It is its own type (`ReceivedWriteKey`), with its own seal
  label and nonce domain and no conversion to or from `MailboxWriteKey` (decided on 2026-11-01), so a received key does not
  open as a `WK` nor a `WK` as a received key.
- `MailboxWriteKey` leaves the device only through the one function that puts it into a payload that the libsignal session
  encrypts; `MailboxKey` has no exit in clear.

#### 2.2.1 Who holds, sees or can decrypt each value; secret types and sealed storage (values and rules)

| Value | Secret held by | Seen in clear by | Never seen by |
|---|---|---|---|
| `MK` private half | The owning device only, inside SQLCipher (§3.4 invariant 2). Not sent at linking: a new device makes its own mailboxes | Nobody else | Nodes, contacts, the account's other devices |
| `MK` public half, mailbox id | — | Every node that holds the registration (the node it was registered at and the swarm replicas); the mailbox id also by every grantee and by every node a `Put` or `Get` passes through | Any public record; network observers (the transport is encrypted) |
| `WK` private half | The owner device and every grantee device (section 2.5.1), inside their SQLCipher; it travels only inside an E2EE session | Nobody else | Nodes |
| `WK` public half | — | Nodes that hold the registration | Any public record |
| Write proof (timestamp, signature) | — | Nodes that store the blob (it is stored with it) | Observers |
| Write grant | Inside the E2EE payload | The session peer only | Nodes, observers, the history, the UI, SDK events and the Node binding (section 2.5.1) |
| Intro ticket | Bearer, single use, bound to one connection | The issuing node and the requester | Other nodes |
| Intro blob | Content end to end encrypted | The custodian node: the target account and device (in the request), the size, the time, the requester's IP; in v1 also the sender in the clear envelope header | — |
| Device authentication key | Device | Everyone (public `DeviceList`) | — (it is no mailbox key) |

The secret types (`MailboxKey`, `MailboxWriteKey` in `pigeon-crypto`) follow §3.4: no `Serialize`, `Debug`
or `Display`, zeroized on drop, `trybuild` tests. `MailboxWriteKey` leaves the device only through an explicit function
that puts it into a payload that the libsignal session then encrypts (§1, "Secret exits"); `MailboxKey` has no
exit in clear. Both keys also leave their type sealed under the root key, for the SQLCipher store and for
nothing else: `wrap` and `open` in `crates/crypto/src/local_protection/mailbox_key_wrap.rs` (§3.13.10 [A23]). The record
is `version ‖ nonce (12) ‖ AES-256-GCM of the 32-byte scalar ‖ tag (16)` (61 bytes) under the root key, with AAD
`label ‖ version ‖ mailbox id (32) ‖ public half (33)`; the label is `pigeon.store.mailbox-key.v1` for `MK` and
`pigeon.store.mailbox-write-key.v1` for `WK`. A sealed record opens only with the same root key, the same kind, and the
mailbox id and public half it was sealed for; `open` then checks that the scalar has that public half. The nonce is
hedged (ADR 0013 row 28). A third kind is the `ReceivedWriteKey` of section 2.5.1 (§3.13.10 [A30], decided on 2026-11-01): the same layout and the same 61 bytes, in `WrappedReceivedWriteKey`
(`crates/crypto/src/local_protection/mailbox_key_wrap/received.rs`), under the label
`pigeon.store.received-write-key.v1` (AAD 100 bytes) and a nonce of its own domain (ADR 0013 row 30). A received key
does not open as a `WK`, nor a `WK` as a received key, under one root key, mailbox id and public half.

### 2.3 Registration

The registration is self-certifying, like the identity records of ADR 0014 section 2.4: whoever holds a valid one may submit it,
any node verifies it, and it can be replicated (section 2.3.1).

- **One answer for every refusal of the record itself.** A version at or below the floor, a tombstone, the held version
  with other bytes and a bad signature are all `DENIED`, so a prober that knows only `mailbox_public_key` cannot learn
  whether the node holds or held that mailbox. The distinct codes `REGISTRATION_CLOSED` and `QUOTA_EXCEEDED` come only
  after the signature check, so only a holder of a validly signed record can observe them.
- **The signature is checked outside the store mutex, and a refusal opens no write transaction.** The signature is the only
  slow step of a refusal (2.14), so a flood of forged records holds no lock that a `Put` or a `Get` needs.
- **`QUOTA_EXCEEDED` means retry later, never rotate.** A new mailbox key is a new id, so rotating the key is no way round the
  bound. The per-mailbox commit bucket bounds a mailbox; the per-prefix rate bounds a source, and a source can send from many
  prefixes.
- **A `Register` that gets no answer is sent again, byte for byte.** A node that drops a `Register` (its class is full, or
  the source prefix is over its rate) ends the stream with no answer, so a dropped request and a lost answer look alike to
  the owner. The owner signs the record once for a version and sends those same bytes again after 60 s, then after twice
  the wait each time, up to 16 min, the refill time of `MAILBOX_COMMIT_BURST` (the 60 s retry of the rotation).
  The node answers a repeat of the held record `Ok` and never charges it to the commit bucket of its mailbox, but the
  per-prefix rate counts it like every `Register`; a second signature is other bytes, `DENIED`, and would rotate the write
  key for nothing. Only a time-out or a failed request is retried: `DENIED` rotates once (above) and every other answer,
  `QUOTA_EXCEEDED` and `REGISTRATION_CLOSED` included, is reported. The `Register` of a rotation is retried after every
  end (section 2.3.1). A linking device stops the retry at its reply deadline (ADR 0025 2.8.4): one mailbox waits at
  most three times (60, 120 and 240 s) in one reply, so it sends a version at most four times.
- **Replays cannot hold back the newest version.** Anyone who holds signed older versions of a mailbox that sit above a
  lagging node's floor could spend every refill on one of them, and the owner's newest version, the one that revokes a
  write key (2.6), would wait behind them. The high-water mark makes the delay at most one refill plus the owner's retry,
  whatever number of versions the attacker holds. An entry is dropped only when its bucket is full again, never evicted: a
  drop would be a reset.
- **Every admitted `Register` is charged, a forged one included**, since the node cannot know the signature is bad without
  paying for the check. A `--peer` is not exempt (a `Register` is never replicated by this node), and no `PeerId` is kept
  (a client picks it for every connection). A request whose own effect may change a stored row is a write, so the job
  classes keep a flood of one kind from starving the others.
- **The two confirms are writes and share only part of the write class.** An accepted confirm is a real commit that
  deletes blobs, and nothing like the byte cap bounds it: only a holder of a mailbox key can send a `ConfirmMailbox` that
  commits, but that holder can send many. A confirm takes a share permit and then a write slot, both without waiting, so
  a flood of confirms leaves the rest of the write class to `Put` and the other writes. The share is in section 2.3.1.
- **The version floor outlives the registration.** Without a tombstone, a replayed older record would register the mailbox
  again with an older write key, for example the one rotated away from a blocked contact (a requirement on O3).
- **The owner spreads a new version only on its class U connections.** Submitting it to every node it reaches would let each
  of them see the owner's address register that mailbox.
- There is no node-bound challenge on `Register`: freshness comes from the version floor, and a replayed
  record only registers the same mailbox again, which replication does anyway. Nothing in the record names a device
  or an account.
- **The device remembers what each node accepted.** A fresh signature over a version the node already holds is other bytes,
  which the node refuses with `DENIED`; the owner would answer by rotating, which retires the write key and every grant held
  for it. The record is read strictly because reading a malformed one as "not registered" would send the same version again
  and end in a rotation.

#### 2.3.1 Registration (values and rules)

The registration record is self-certifying, like the identity records of ADR 0014 section 2.4: whoever holds a valid one may
submit it, any node verifies it, and it can be replicated. Signed by `MK` with `XEdDSA`:

```text
pigeon.mailbox-keys.v1 || mailbox_public_key (33) || u64 version (BE) || write_public_key (33)
```

96 signed bytes, every field fixed length, so one value has one encoding. On the wire the record is
`mailbox_public_key`, `version`, `write_public_key` and the 64-byte signature (138 bytes of content). A node accepts a
record when, in this order: the size cap; the canonical protobuf re-encoding; both keys canonical; the mailbox id
computed from `mailbox_public_key`; the signature under `mailbox_public_key` (canonical scalar, `s < L`, as in the bundle row of ADR 0014 section 2.4), checked **before the store mutex is taken and before the floor is read**; the version above the
node's floor for that id, or equal with identical bytes (idempotent); then, for a record of an id the node does not hold that arrives **without replica treatment** (section 2.5.2, "Replica
treatment"; this is what "client-submitted" means), the owner's admission policy, which in this order is: the mode
(`closed`, `token` or `open`, `--mailbox-admission`); on a `token` node, the admission token of the request (below); then
`max_mailboxes`; on an `open` node, the share of the source prefix (below). A record with replica treatment skips the admission switch and is bounded by the per-network quota of
§4.4 (as records are, ADR 0014 O6). Every refusal of the record itself (a version at or below the floor, a
tombstone, the held version with other bytes, a signature that does not verify) has the one answer `DENIED`, so a
prober that knows only `mailbox_public_key` cannot learn from the code whether the node holds or held that mailbox;
the distinct codes `REGISTRATION_CLOSED` and `QUOTA_EXCEEDED` come only after the signature check, so only a holder of a
validly signed record (the owner, or a node that holds the registration) can observe them. A refusal also costs what an accepted record costs (the equal-work paragraph of section 2.5.2).

- **An admission token lets one new mailbox in on a `token` node.** A `Register` carries `admission_token`, absent or exactly
  32 bytes (field 2 of `RegisterRequest`, in place on `/pigeon/mailbox/1`; any other length is `INVALID` before the
  signature is read). The token is 32 random bytes the owner issued with `pigeon-node admission-token issue`
  (`--ttl` from 1 hour to 30 days, 7 days by default; the draw is a row of ADR 0013), printed once. The node stores only
  `SHA-256(pigeon.admission-token.v1 || token)` and the millisecond the token expires at, in a table that has no
  other column, so no row names the mailbox that spent it. The node hashes the token first, in every mode, so a request
  costs the same hashed bytes whatever the mode (the equal-work paragraph of section 2.5.2). For an id the node does not
  hold, a `token` node checks after the signature and the floor and before `max_mailboxes`: the token is held and
  `expires_at_ms` is above the node's time, else `REGISTRATION_CLOSED`; absent, unknown, spent, expired and revoked
  tokens get that one answer, so a refusal tells nobody which of them it was. That check is a plain read and a refusal opens no
  write transaction. The token is spent in the transaction that inserts the registration: the `DELETE` of its row
  (`AND expires_at_ms > now`) must remove exactly one row, else the transaction is dropped and the answer is
  `REGISTRATION_CLOSED`. In a private network an id that is not held and brings no live token is `REGISTRATION_CLOSED` before
  the version floor is read, from the memory of the node ([ADR 0038 section
  2.2](0038-client-access-to-the-networks-of-a-node.md)). A node that holds `max_mailboxes` answers `QUOTA_EXCEEDED` and keeps the token. A new version of
  a mailbox the node holds needs no token. The owner keeps at most `max_mailboxes` unspent tokens, so they can all be
  spent. The subcommand `issue` reads the operator key and the node secret, so it takes the data-directory lock
  without waiting and refuses while a node or another command holds it. `list` and `revoke` read no key file: they take no
  lock and run beside a serving node, and the node reads the registry per request, so a `revoke` counts at once. No
  subcommand creates the registry; each opens the one a node made.
  **Residuals of the token**, each inherent. (R-T2, low) The owner who issued a token sees it spent with the `Register`
  that carries it, so the owner learns that the person it handed the token to owns that mailbox. Blinding would hide only
  which hand-over a spend came from among the owner's unspent tokens (at most `max_mailboxes`), and the spend comes close
  in time to the hand-over; it would also be a construction of its own, with no primitive fixed by an ADR. Blind tokens are
  not built. The node stores nothing that names the mailbox that spent a token. (R-T3, low) The node judges every token
  expiry by its own clock, and has no time source but its host clock, which every lifetime of the node relies on, so a
  floor kept for tokens alone would not close the class. Expired rows stay in the registry until the next `issue`. Whoever
  sets the node clock back (its host, or a spoofed time source) makes a token good again or longer, by at most the
  set-back, and admits nothing else: each token still admits one mailbox and `revoke` still ends it. (R-T4) Whoever holds a leaked
  unspent token takes that slot first. A token is a bearer secret, so this cannot be removed; the bound is one mailbox per
  token, the TTL and `revoke`.
- **The client keeps the token of an invitation in one record per network and issuer.** A public invitation carries one token
  and names the node that issued it (`pigeon-proto`, `invitation`); the SDK reads the invitation, converts the token once with
  `AdmissionToken::from_wire`, and keeps only the secret `AdmissionToken` from then on. The record is named
  `admission.token.v1.<network hex>.<issuer hex>` (the issuer is the lower-case hex of its 38-byte `PeerId`); a new
  invitation for the same network and issuer replaces it in the transaction that writes it. The value, at most 594 bytes:
  format byte `0x01` (1), `expires_at_ms` as `u64` BE (8), the token as the 64 lower-case hex digits of `to_printed()` (64),
  a count of 1 to 8 (1), then each address entry of the invitation whose `/p2p` `PeerId` is the issuer's, in the order of the
  invitation, behind a length byte of 1 to 64. The entries are not secret; they are kept so that a retry can reach the issuer
  without the invitation file. A read opens the exact length that the count and the length bytes give, into a zeroizing
  buffer, and refuses whole, with an error that carries no record name, value, network, node or token, any record that is not
  exactly this: another format byte, a missing or extra byte, a count or an entry length out of range, an entry that the
  invitation reader refuses (shape, canonical form, address class), entries that are not strictly ascending, an entry of
  another `PeerId` than the record name, a token that is not 64 lower-case hex digits. The write buffer is zeroizing too. The
  record lives in the `SQLCipher` database only and is not sealed under the root key (a single-use bearer value of at most
  30 days, one mailbox slot, R-T4 above); a reader of the unlocked database sees it until it is spent or expires.
  - **When it goes out.** The token goes in a `Register` only when the device holds no registered record of the mailbox for
    this node (not when the version is 1: a mailbox that rotated at another node and then moves to the issuer is above
    version 1 and still needs the token; and a rotation discards the registered records of its network, so a rotated version
    sent on the inbox path to an issuer that accepted an older version before the invitation may carry it too, which reaches
    only the issuer, over class U, admits nothing new, and is deleted with the token by its `OK`), on a class U connection
    (section 2.13.1) whose handshake proved the issuer's `PeerId` (never a configured or learned address text), and for a
    record whose network holds the token of that issuer. A replace, a repeat and the `Register` of a rotation run carry none.
    The record is read again for every send, so a connection swapped after a failure is judged by its own `PeerId`. At most
    one `Register` with a token is in flight.
  - **When it is deleted.** From its expiry on (`expires_at_ms` at or below the device clock), unused, when the SDK starts
    and before each use, together with every record that the read above would refuse (it can never be sent, and one damaged
    record must not stop the start or a registration); after the issuer answers `OK` or `REGISTRATION_CLOSED` to the `Register` that carried it (one
    answer for an unknown, spent, expired or revoked token); the answer of any other node, and `REGISTRATION_CLOSED` to a
    `Register` without the token, never touch it. It is kept after `QUOTA_EXCEEDED`, a transport failure or no answer,
    because the node spends a token only in the transaction that inserts the registration, so the same signed record is sent
    again with it while the record is held; if the lost first attempt was admitted, the node answers the repeat as the held
    version and spends nothing. A clock set back keeps a dead token longer on the device only; the node checks the expiry
    itself (R-T3).

- **A source prefix holds at most its share on an `open` node.** `S = min(max_mailboxes, max(8, floor(max_mailboxes / d)))`
  with `d` = `--mailbox-prefix-divisor` (64 by default, 2 to 1 024) and the source key of the `Register` rate of this
  section (requests with no address share one key). A prefix at its share gets `QUOTA_EXCEEDED` and another prefix still
  registers; a removal gives its place back to the prefix that took it. The count is in memory only, under the store
  mutex, and is charged after the commit returned `Ok`; after a restart a prefix may take `S - min(U, S - 8)` more
  mailboxes, where `U` is the number the node holds, so over `R` restarts a prefix holds at most `S + 8 R`. A `token`
  node applies no share.
  **Levels (decided on 2026-12-18; "IPv6 levels" in section 2.0).** A native IPv6 source also counts at its `/48` and at its
  `/32`: the `/48` holds at most `S` and its floor is `F = 8`, the `/32` at most `min(4 S, floor(max_mailboxes / 2))` (never
  below `S`) and its floor `min(4 F, that cap)`, so at the defaults (1 024 slots, `d` = 64) 16 and 8 at the base prefix
  and the `/48`, 64 and 32 at the `/32`. An IPv4 or folded source, and a request with no address, have the base level alone.
  Every level is checked before any is charged, and the place is charged at every level only after the commit returned
  `Ok`. After a restart each level gives `S_L - min(U, S_L - F_L)` (the one function of the intro shares,
  `allowance_at` in `crates/node/src/intro/unknown_share.rs`), so a source holds at most `S_L + R x F_L` slots at a level
  after `R` restarts. The tables are in memory only, and every table holds at most one entry per held mailbox; with a base prefix of `/48` or finer the `/48` and `/32` tables hold no more entries than the base table.
- **The signature is checked outside the store mutex, and a refusal opens no write transaction.** The signature is the
  only slow step of a refusal (section 2.14), so the node does it first, on a blocking thread, before the mutex that every
  store operation shares: a flood of forged records holds no lock a `Put` or a `Get` needs. The signature check
  returns a verified record (`VerifiedMailboxRegistration`, `pigeon-crypto`); the floor is checked on that value, so
  the signature is never checked twice on the `Register` path. Under the mutex the `SQLite` store reads the floor and
  decides on plain reads. Only an insert or a replace opens the write transaction (`BEGIN IMMEDIATE`); inside it the
  node reads the floor again and decides again on the same verified record, so a second handle on the database file
  that registered in between is seen. A refused, repeated, over-quota or over-bound record opens no write transaction. The mailbox
  id is hashed first on every path, so a forged record costs the same hashed bytes as an accepted one
  (`REGISTER_WORK`: 1 signature check, 53 hashed bytes; `crates/node/tests/integration/constant_work.rs`).
- **A `Register` that gets no answer is sent again, byte for byte.** A node that drops a `Register` (its class is full,
  or the source prefix is over its rate) ends the stream with no answer. The client signs the record once for a version
  and sends the same bytes again after 60 s, then after twice the wait each time, up to 16 min, the refill time of
  `MAILBOX_COMMIT_BURST` (section 2.3). A repeat of the held record is answered `Ok` and is never charged to the commit
  bucket of its mailbox, but the per-prefix rate counts it like every `Register`; a new signature would be other bytes,
  `DENIED`, and rotate the write key for nothing. Only a time-out or a failed request is retried; `DENIED` rotates once
  and every other answer is reported. The `Register` of a rotation is retried after every end (the next bullet). A
  linking device stops the retry at its reply deadline (LV10, 10 minutes after the acceptance).
- **`QUOTA_EXCEEDED` on `Register` has two causes, and both mean retry later, never rotate.** (1) The node holds
  `--max-mailboxes` and the record is for an id it does not hold; nothing is removed. (2) The record is a new version
  that would be stored (an insert or a replace) and its mailbox has used the accepted commits its bucket allows:
  `MAILBOX_COMMIT_BURST` = 16 at once after being idle, then one a minute (`MAILBOX_COMMITS_PER_HOUR` = 60), whatever
  the number of source prefixes the owner sends from (the per-prefix rate below bounds a
  source, not a mailbox). A client that gets `QUOTA_EXCEEDED` waits and retries later with its newest version; a new
  mailbox key is a new id, so rotating the key to get past the bound is no way round it. The `Register` of a rotation (a
  replace at a node that already holds the mailbox) is sent again after every end but an acceptance and the removal of
  this device: no connection to the node, no answer, `QUOTA_EXCEEDED`, any other answer, a second `DENIED` in one
  attempt, and a fault of the device's own store. The first wait is 60 s and it doubles up to 16 min. The retry has no
  cap, because that node may still accept the old write key. Every send of one version carries the same signed bytes,
  also after a connection that failed in between, and the versions made meanwhile coalesce into the newest one. An
  attempt makes no further key, except the one that follows a `DENIED` (at most one in each attempt). The owner cannot
  tell the two causes of `QUOTA_EXCEEDED` apart, so a rotation waits after both. The wait runs on the wall clock of
  the device, so the time a device sleeps counts: a reading earlier than the last failure restarts the wait from that
  reading, so each time the clock is set back delays the retry by at most one wait and one tick of the run. No
  connection is opened while a rotation waits. The waiting rotation is shown as a status (the network, the cause and
  the count of failed attempts, no key). A registration that is no rotation and gets `QUOTA_EXCEEDED` for an insert is
  reported and not retried on this schedule. The bucket is asked after
  admission and before the write transaction, for an insert or a replace only (a repeat, a floor refusal, `Closed` and
  `QUOTA_EXCEEDED` for the mailbox quota never consult it or its mark), so an empty bucket costs the signature check,
  the floor read and one in-memory lookup and opens no transaction. It is charged once, after the commit returned `Ok`
  (an insert included), on the decision made inside the write transaction, and never for a repeat, a refusal, a refusal
  found inside the transaction or a store error: an empty bucket changes no other answer (a replay of the held record
  is still answered as a repeat, an older version and a bad signature still `DENIED`), so a replayer of a victim's
  record learns nothing about its rotation rate. **Replays cannot hold back the newest version.** Anyone who holds signed older versions of a mailbox that sit above a lagging node's floor could spend
  every refill on one of them (each is a valid new version there), and the owner's newest version, the one that
  revokes a write key (section 2.6.1), would wait behind them. So each bucket entry keeps a high-water mark, the highest version
  the adapter refused as `CommitRate`. While it is set, a new version below it is refused as `CommitRate` even when a
  token is there, and nothing is charged; a version at or above it may commit, is charged and clears the mark. The
  mark goes with its entry (full again), and only the adapter sets it, under its lock (the store mutex), after a
  `CommitRate` decision, never inside the pure closure of `decide_verified`; the decision inside the write transaction
  reads the same state. An attacker therefore delays the newest version by at most the one refill it waits for plus
  the owner's retry, whatever number of versions it holds. The state is per store handle (the node opens one), a restart
  refills it, and an entry is dropped only when its bucket is full again, never evicted and not on a removal (a drop
  would be a reset): at most the ids committed in the last 16 min, plus the ids removed in that time
  (`crates/node/src/registry/rate/mailbox_commits.rs`, about 0.32 KiB an entry, computed for the Linux targets, the mark included: 8 of the 56 bytes of a bucket). The replication
  intake must reach the store through `decide_verified`, which asks for the bucket. The count of
  registered mailboxes behind cause (1) is kept in the store (`PRAGMA data_version`):
  a refusal for the quota reads the version and runs no scan; the count is read again only when another connection
  committed.
- **`Register` has a rate per source prefix and its own job slots.** The requests of a `Register` take a token bucket of
  their source prefix before a job slot: 64 at once after being idle (one linking device registers one mailbox in each of
  at most `MAX_NETWORKS` = 64 networks) and 60 an hour (`--register-burst-per-prefix`, `--registers-per-hour-per-prefix`,
  ranges 1 to 1 024 and 1 to 3 600). A native IPv6 source has the same bucket at its `/48` (64 at once and 60 an hour, the shape of the base) and at its `/32` (`min(4 x 64, 1 024)` = 256 at once and `min(4 x 60, 3 600)` = 240 an hour), the rule of "IPv6 levels" in section 2.0 with the largest value of each setting as the ceiling when there is no total (decided on 2026-12-18); every level is checked before any is charged, so a refused request takes from no level, and a request that every level admits takes one token at each. An IPv4 or folded source, or no source (one shared key), has the base bucket alone. Each table holds at most as many entries as the base table (`--max-parked-request-buckets`), and a new key of the `/48` or `/32` table at that bound is handled as a new base key at the cap: the entry that is full again is dropped first and the burst is withheld, so the key opens empty. A request over the rate is dropped unanswered, counted in the drop summary, with no
  slot, no thread and no signature check. Every admitted `Register` is charged, a forged one included, since the node
  cannot know the signature is bad without paying for the check; a `--peer` is not exempt (a `Register` is never
  replicated by this node), and no `PeerId` is kept (a client picks it for every connection). The handlers of the mailbox
  protocol run off the swarm loop on blocking threads, in three classes, each with its own bound
  (`--max-mailbox-register-jobs` 16, `--max-mailbox-write-jobs` 32, `--max-mailbox-read-jobs` 32): `Register`; writes
  (`Put`, `PutIntro`, `ReadIntro`, whose expiry deletes rows, the linking publishes, and `ConfirmMailbox` and
  `ConfirmIntro`, which delete blobs); reads (`Get`, `ReserveIntro`, `FetchLinkingBundle` and the challenges). A full
  class drops the request unanswered and a job that panics answers `INTERNAL`. **The two confirms share part of the
  write class:** together they hold at most `S = max(1, write / 2)` of the write slots (16 at the default;
  `CONFIRM_SHARE_DIVISOR` = 2 in `crates/node/src/node/mailbox_jobs.rs`, no flag). A confirm takes a share permit and
  then a write slot, both without waiting, and a confirm over the share is dropped unanswered like a request over a full
  class. At `write` = 1 the share is the whole class. The rule of the classes is that a request whose own effect may change a stored row is a write; `ReserveIntro` and `FetchLinkingBundle` run the due linking expiry first, which deletes only expired linking queues, once each, on the intro store's own connection (the step of the periodic sweep), and stay reads. The bounds, the
  bytes a slot holds and the thread sum are in the node guide and in section 2.0 (the decision row "Record-verification
  limit, its queue and the directory job bound" has the same shape for the directory).

- **The version floor outlives the registration.** If a registration is ever removed (garbage collection, O3), the
  node keeps a tombstone row (mailbox id, highest version), as ADR 0014 section 2.6 keeps floor rows after a purge. Without it, a replayed older record would register the mailbox again with an older write key,
  for example the one rotated away from a blocked contact. Requirement on O3.
- **The owner spreads a new version.** After a rotation the owner device submits version + 1 only on its class U
  connections (section 2.13.1), to the nodes it reads that mailbox from, and replication carries it to the other
  holders. Submitting it to every node it reaches would let each of them see the owner's address register that
  mailbox. The old write key stops working at once where the device reads, and elsewhere
  within the replication delay (section 4, "Rotation race").
- There is no node-bound challenge on `Register`: freshness comes from the version floor, and a replayed
  record only registers the same mailbox again, which replication does anyway. Nothing in the record names a device
  or an account.
- **The device remembers what each node accepted.** A registration is local to one node, and a fresh
  signature over a version the node already holds is other bytes, which the node refuses with `DENIED`; the owner would
  answer by rotating, which retires the write key and every grant held for it (section 2.6.1). A device therefore records, per
  network and node, the version the node accepted, and a start registers again only when that version is not the
  mailbox's current one. The node is named by the peer id that the handshake proved, not by its address, so another
  address of the same node registers nothing and rotates nothing; a connection that names no node is an error, never
  "not registered". The record is `mailbox.registered.v1.<network id, hex>.<peer id bytes, hex>` in the `pigeon-store`
  module `own_mailboxes`, with the value `format (1) = 1 | mailbox id (32) | version (8, BE) | address length (1) |
  address (1 to 255)`, no secret and not sealed: the address is the one the grants of this version name. At another
  address of that node the device connects first, so that the handshake proves the peer id, and then only the address is
  written again. The record is read strictly: another length, format byte or mailbox id is refused whole
  (`OwnMailboxMalformed`), never read as "not registered", because that reading would send the same version again and
  end in a rotation. The record is written after the node accepted the version. The transaction that moves the
  mailbox to the next version removes every record of its network, whatever its node part is, so the move and the removal
  are stored together or not at all.

### 2.4 Reading

The read is signed by `MK` under its own domain; any node that holds the registration verifies it, because the registration
carries `MK_public` (section 2.4.1).

**Every challenge has a purpose.** The proofs already differ by domain; the purpose tag closes the paths that verify no
signature. An intro ticket can never be had without passing the limiter, because a `Challenge` that names "intro ticket" is
refused, and a read nonce can never admit an intro write, nor the reverse.

#### 2.4.1 Reading; the purpose of every challenge (values and rules)

The reader asks the node for a challenge with
the purpose "mailbox read" and the mailbox id as subject, then signs with `MK`:

```text
pigeon.mailbox-read.v1 || u8 len(node_peer_id) || node_peer_id || mailbox_id (32) || nonce (32)
```

The proof is node-bound (the node's `PeerId`), the nonce is one-time, the challenge limits of section 2.0 apply and redemption is bound to the authenticated `PeerId` (ADR 0018 §5). Any node that holds the registration verifies
it, because the registration carries `MK_public`; that is how "any node of the swarm can verify the signature" (section 2.0) holds when the record is replicated. The read-and-confirm is signed by `MK` too (section 2.8.1).

**Every challenge has a purpose.** Each open entry of the node's challenge store carries one of five purposes, and a
redemption matches the purpose, the subject, the nonce and the authenticated `PeerId`, and the entry must not have
expired:

| Purpose | Subject | Issued by | Redeemed by |
|---|---|---|---|
| mailbox read | mailbox id | `Challenge` | `Get` only (the mailbox confirm carries no nonce: it is self-certifying, section 2.8.1) |
| intro read | intro queue key | `Challenge` | `ReadIntro`, intro confirm (for the temporary queue of device linking: `ConfirmLinkingIntro`, §3.8.5) |
| intro ticket | intro queue key | `ReserveIntro` only, after the intro limiter (section 2.7.1) | `PutIntro` only |
| linking close (§3.8.5) | intro queue key of (temporary id, 1) | `Challenge` | `CloseLinking` only |
| network access | `account_id` | `Challenge`, for any account | `ProveAccess` only ([ADR 0039 section 2.1](0039-account-proof-on-a-private-connection.md#21-the-proof)) |

A `Challenge` request names the purpose "mailbox read", "intro read", "linking close" or "network access"; one that names "intro ticket" is refused, so
an intro ticket can never be had without passing the limiter, and a read nonce can never admit an intro write (and the
reverse). The proofs already differ by domain; the purpose tag closes the paths that verify no signature.

### 2.5 The write permission of a mailbox

The grant, its carriers, the accept rules, the store rules and the checks of every `Put` are section 2.5.1 and section 2.5.2.

- **Grants go only to accepted correspondents.** A stranger whose first message was never answered never holds one. A
  received grant is an account-wide secret, so a device that joins an account holds it without any message from the owner and
  joining costs the correspondents nothing.
- **A grant is sent only on a bound and send-ready session** (provenance `0x02`). An honest stale device that a new responder
  bound from a stale attached list (a revoked device, for instance) would otherwise get the write key before R3 ran. So a
  grant reaches the device the `DeviceList` names and nobody else.
- **A grant that arrives on a `0x01` record is kept only after a receive-side R3**. A correspondent's
  newly linked device has no send-ready session with anyone, so every grant-only message of its fan-out opens on a
  `0x01` record: dropping those grants would make joining cost the correspondents intro writes, and keeping them on the
  attached list alone would let a revoked device that never learned its revocation plant a grant. The receiver checks
  locally first (another account, an accepted correspondent, a listed network, an own mailbox there), so a stranger
  causes no fetch; it holds the grant in memory only, fetches the sender DeviceList once per device address per open on
  its class N connection, and stores the grant only when that served list promoted the record to `0x02` and names the
  sender key active. A grant whose record is already at `0x02` at its turn (a reply of the user confirmed it, or the fetch
  for the grant of the same device in another network) needs no fetch. The assurance is the one R3 gives a send:
  a node that serves the list the sender holds still confirms (ADR 0014 section 2.9 row 1, closed in milestone M2.6b). The rule
  is section 2.5.1.
- **A received key is its own type** because it holds any 32 bytes its granter chose. It signs a `Put` through a sealed trait
  implemented only by the two key types, and the signer takes a domain of the write key by type and fields of a
  crate-private type, so no caller chooses what is signed past the domain.
- **Store rule 2.** A rotation keeps the mailbox and raises only the version (2.1, 2.6), so a different mailbox id is not a
  rotation, and a version number of one mailbox cannot order a different mailbox. v1 has no replacement of a mailbox: an
  account does not move. **Rule 4:** one version of one mailbox has one write key.
- **No delete and no recovery in v1.** The store has no API that deletes a received grant or resets its mailbox id,
except one: every grant a device key gave is deleted, in every network, in the transaction that commits the list that
revokes that key (ADR 0011 point 6.5). The module offers `store`, `store_in`, `load`, `held_version`
and `held`; that deletion is `revoked_keys::delete_rows_in`, which deletes the sessions and the outgoing copies of the
key too, and the store has no public call that deletes the grants of a key alone. A grantee whose sender registered a new mailbox for the
same network (for instance after losing the device) therefore cannot accept it, because rule 2 refuses it. A deliberate re-grant path (an explicit user action that discards the
held grant for a pair, with its own security review) is later work and is not part of v1; until then, rule 2 fails
closed, so a sender cannot move a correspondent's stored grant to another mailbox.
- **Binding assumption.** The sender, the network and the version of a received grant (and the version and network of an own
  mailbox) are bound by the record name only, not by the seal; the reason and the web store requirement (not built yet) are in the
  [threat model, section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database).
- **The order of the `Put` checks is cheap before expensive, and nothing is stored before the proof verified.** The replica
  flag, the size and the timestamp are refused before the registration is read. Steps 5 to 7 give the same answer and do the
  same work to everyone who does not hold the write key: an unknown id is verified against a stand-in write key whose private
  half was dropped at creation, so it costs the hash and the signature check of a bad proof for a registered mailbox. The
  answer does not tell a prober whether a mailbox exists or where its floor is. The timestamp answer reveals the node's clock
  and nothing about any mailbox, so it may carry the node's time for the client to correct its offset.
- **The replay checks come after the proof, and a confirmed digest is answered as applied, never `DENIED`.** A relay that
  replays a `Put` within `W` would otherwise learn that the reader confirmed it. The floor is not read for a confirmed
  digest, so a node clock that stepped back cannot turn that answer into `DENIED`. The authoritative check is in the
  transaction that inserts the blob, before the caps, so a set hit at the byte cap is answered as applied and never
  `QUOTA_EXCEEDED`.
- **The node checks the grantee's registration at its first `Put`.** The grantee holds no registration of the mailbox (no
  node serves one to a non-owner), so the session layer cannot check the grant against it; `DENIED` at the first `Put` sends
  the grantee to the intro path (2.7). `check_registration` stays for a caller that holds a registration.
- **Replica treatment is bound to an authenticated node and the flag.** A client cannot drop the lower timestamp bound, replay a
  proof it saw as a gateway, or register past a closed admission switch by setting the flag.
- **Registry lookup.** The decode of two curve points costs more than the signature check itself, so a prober could tell a
  registered mailbox from an unknown one by the time of a `Put` or a `Get`; a miss decodes a stand-in record to equalise it.
  **Caveats:** a count does not see the cost of one operation, so the difference measured (0.25 us in release, 0.9%) is not a gate:
  the rule is equal operation counts (decided on 2026-10-28), and 0.25 us lies under the
  jitter of a network round trip; the memory registry has no decode and is not measured; the equalised work is the decode, not
  the page cache: a hit reads a row that a miss does not, a few hundred nanoseconds on a warm index and not equalised. The index
  lookup of a miss on a cold page can take longer; a prober cannot choose which pages are cold.

#### 2.5.1 The write permission: holders, grants, accepting a grant, the store rules (values and rules)

**Who holds it.** The holders of the private write key: the owner device and the active devices of every grantee
account. The owner device grants to every active device of an **accepted correspondent**: an account the user (or
the bot's logic) chose to talk to, by starting the conversation, by replying to a message request, or by adding the
contact. A received grant is an **account-wide secret** of the grantee account (below, "Received grants are
account-wide"), so a device that joins that account holds it without any message from the owner. The owner's own
sibling devices get the owner's grant with the linking provisioning (section 2.7.1) and, once it exists, with own-device sync
(Phase 2). A stranger whose first message was never answered never holds it.
Who may hold it is not who is told of a change: section 2.15 names those. Somebody the user only added holds nothing
old and gets the grant with the first message.

**How a grantee gets it.** A **write grant** is a payload record (a new kind of the payload envelope seam, §8 seam
1): a version byte, `u8 len(network_id) || network_id`, the mailbox id (32), the private write key (32), the
registration version (u64) and `u8 len(node) || node`, the binary multiaddr of the node that holds the grantor's mailbox
(section 2.16.1), at most 585 bytes. The version byte is `1` (the first and only layout; a receiver refuses
any other value), the network id is 1 to 255 bytes (the length byte caps it at 255; an empty network id is
refused) and so is the node (an empty node is refused). It travels in two ways:

1. **Inside every message** the owner device sends on a session to that device, for the network of that session's
   mailbox; it is part of the payload and is padded with it to the bucket the message takes (§3.11.1): the 4 KiB
   bucket only for a short message on a two-way session, at least the 16 KiB bucket for a message that starts a
   session (12 263 bytes of frame without its payload, 1 044 bytes of payload room).
2. **As a grant-only control message** (a payload with only the grant record, padded to the 4 KiB bucket on a two-way
   session; a grant-only message that starts a session carries the sender records, so it travels in the 16 KiB bucket
   at least: 12 263 bytes of frame without its payload and 1 044 bytes of payload room for a grant of at most 585 bytes,
   §3.11.1, and in a larger bucket by the padding rule of §3.11.1 when the records need it, 64 KiB from about 27 device
   entries), sent by the owner device, and only to devices of
   accepted correspondents:
   - at each change of the grant (sections 2.6.1 and 2.15), to every active device, as its verified `DeviceList` stands
     then, of every accepted correspondent that section 2.15 names;
   - when this device learns that a correspondent is accepted (the user accepted here, or the linking provisioning
     or, from Phase 2, an own-device sync record says so), to every active device of that correspondent's verified
     `DeviceList` that holds no grant of the current version from this device. A newly linked device does this once
     for its own mailbox, through each correspondent device's intro queue (section 2.16.1, item 6: it is never `Put`); a grant it received at linking only decides which accounts it sends to,
     never which of their devices;
   - in answer to a message from an accepted correspondent's device that arrived through the intro queue (the
     correspondent had no valid grant, section 2.7.1, "A contact that lost its grant").

   A correspondent that gains a device needs **no** grant-only message from this device: the new device received the
   account's grants with the linking provisioning. A device that never sends a user message to a correspondent
   therefore still grants, and a grantee that was idle at a rotation still gets the new key (section 2.15 names the two
   exceptions). A device that sees a new
   active device in an accepted correspondent's `DeviceList` and holds no grant from it yet keeps its messages for that
   device in the outbox until its next read, as in section 2.6.1 ("In flight"), and uses the intro path only if no grant came.

**Who becomes an accepted correspondent.** The user makes an account one by an answer to its message request (`accept`), by
a first send, or by an add as a contact (by card, by username, or by account). All of them write the correspondent record
through one function (`crates/sdk/src/profile/directory/stored_contacts/accept.rs`), and one pure rule decides
(`pigeon_core::contacts::trust::accept_gate`):

| The account is a correspondent | Its trust record | Outcome |
|---|---|---|
| no | none, or not marked changed (verified or not) | accepted |
| no | marked changed, verified or not | refused: `SdkError::ChangedIdentityNotAccepted` |
| yes | any that can be read | stays accepted; the send gate decides each send (verified and marked: blocked; unverified and marked: the warning) |
| the correspondent record is damaged | any | the error of the damaged record |
| no | damaged | the error of the damaged record |

1. A mark that the profile already holds is refused before any node is asked. So is the acceptance of a request whose
   texts the chat history has no room for (`SdkError::HistoryWrite`; for a first send, the texts and the text of the send):
   the request stays as it was. A request with no text is accepted with a full history.
2. Otherwise the records are fetched, and what the contact rules kept of them, the contact and its mark, is committed first.
   An account that is marked now is refused, also when the served records themselves were refused, and before an account
   with no active device is reported.
3. The transaction that writes the correspondent record reads the mark again, over the contact as it was committed in step 2.
   A contact that changed in between accepts nobody (`ContactError::ContactChanged`); the user tries again. The same
   transaction moves the texts of the request into the chat history (section 2.7.1, "The texts of a request"), and it is the
   last one that decides: nothing after it takes the acceptance back, and the answer of the call says so (section 2.6.2,
   "What a send reports").

After a refusal only the contact and its mark may have changed: there is no correspondent record, no grant, no history row,
no queued or kept copy and no acknowledgement, and a waiting request still waits. The way out is the reconfirmation of the
safety number, which needs no accepted account. A front end that has only a card or an entry of a username lookup, and no
request to show, gets the held account from `Handle::held_account_of_claim`: the account comes from the stored contact,
never from the claim, and that it is held says neither that it is accepted nor that it is verified. An account with other keys has another `AccountId` (a person who starts again
from a new seed, for example), so it is neither marked nor refused. The records that linking carries are written by the new
device as they come; a contact marked changed is not among them (ADR 0025 section 9.7).

**Received grants are account-wide.** A grant received by one device belongs to the whole account: any active
device of the account may write with it. Two carriers move it between the account's own devices, both under the
rules below (stripped from the payload, stored in SQLCipher, never logged):

1. **The linking provisioning** (§3.2 step 2, which already carries the seed) carries every grant the existing
   device holds, its own and the received ones, each with its sender device address, network and registration
   version. About 378 grants at the longest network id and node (about 1 045 at a 32-byte network id and a 64-byte node) fit beside the seed and the typical records of §3.11.1 in one 256 KiB intro blob; an account with more sends the rest, after
   linking step 4, as ordinary own-device messages through the new device's intro queue (section 2.7.1), never into a mailbox of
   the new device, so that no node can tie that mailbox to the account (§3.8.11).
2. **Own-device sync** (Phase 2; **Not built yet**): a grant received later by one device is copied to the account's other active
   devices. Until then, every device of a grantee account receives a rotated grant directly (section 2.15 names the two
   exceptions), since grant-only messages go to every active device of the account (above).

A grant carried this way is accepted only from an own device: inside a provisioning that passed the linking checks of
§3.2, or on a bound session with a device that the account's verified `DeviceList` lists as active. The same rule
accepts the **sender's own grant** (the write key of the sending device's mailbox, rotated after an own-device revoke, section 2.6.1)
from that device, delivered through the receiving device's intro queue; store rules 1 to 5 below do not change. The
sender's own grant travels as a one-entry grant batch (§3.8.11) and is kept only when the entry names the sending device
(the own `AccountId` and the hash of the bound sender key), its network is listed by the own `IdentityDoc` and the
receiver has a mailbox there, a `DeviceList` a node served in this profile open was observed (otherwise one learning
fetch, at most once per open, §3.10.4 point 4), and, in the transaction that stores it, the sender key is the active
holder of its id in the held own list and not revoked in the observed set. A bound record (`0x01`) is enough: the holder
comes from the held own list, never from the list the message attached. No own-device record is ever promoted; an
own-device send on a record that is not `0x02` starts a new state from the sibling's verified bundle. Joining a
device therefore costs its correspondents no intro write and no grant-only message.
It costs the new device one grant-only message through the intro queue per correspondent device (for its own mailbox)
and the sessions it needs anyway to send; it never `Put`s these messages (section 2.16.1, item 6). The new device sends them
at once after activation; a node refusal or an unreachable correspondent leaves the rest pending in the fan-out records
of the activation (§3.8.10), resumed at the next open and, while the app is open, on the waits of section 2.15
(`rotation_retry.rs`, 60 s, doubling to 16 min).

**Rules for sending and accepting a grant.**

- A grant is sent only on a session that is **bound and send-ready**: provenance byte `0x02` (§3.11.4, R2),
  that is a session this device started from a verified bundle, or a bound session (CB1) whose peer device the `DeviceList` fetch of R3 (§3.11.4) confirmed. A bound session still at `0x01` sends no grant, a grant-only message included:
  an honest stale device that a new responder bound from a stale attached list (a revoked device, for instance)
  would otherwise get the write key before R3 ran. So a grant reaches the device the `DeviceList` names and nobody
  else.
- Except the sender's own grant, which the own-device rule above accepts from an own device on a bound session (`0x01`
  or `0x02`), a grant is accepted only from a message that passed decrypt-then-bind (§3.11.3) on such a session; its network must be
  one that the sender's verified `IdentityDoc` lists and that the receiver is in, and the sender must be another
  account. A message opened on a `0x01` record (a correspondent's newly linked device has no send-ready session with
  anyone, so its first messages open there) carries a grant that is kept only from an accepted correspondent, after a
  receive-side R3: the receiver checks locally, in this order, that the sender is another account, that it is an
  accepted correspondent, that the sender's verified `IdentityDoc` lists the network and that the receiver has a mailbox
  in it, so a stranger's message causes no fetch; it then holds the grant in memory only, for the work after that open (section 2.6.2), and fetches
  the sender account's `DeviceList` once on the directory connection of its inbox (class N, section 2.13.1), at most
  once per device address per profile open (in memory only; a fetch that fails counts, one that a call only stopped waiting
  for goes on). It stores the grant only when
  that served list confirmed the record by R3 (§3.11.4: the byte became `0x02` in the same transaction as the list
  update, and the joined list names the sender key as the active holder of its id). When there is a
  directory connection and the stored record is already at `0x02` at the turn of the grant, there is no fetch and no try is
  spent: the grant is judged on the contact held now as one that arrives on such a record, and is dropped when a check fails.
  In every other case (no directory connection, whatever the record is at; on a record at `0x01` the fetch of this address
  was already spent in this open, failed or did not confirm; no stored record) the grant is dropped, only what the answer taught is stored, and nothing is logged. A kept grant is stored per (sender device
  address, network) in SQLCipher and replaces a stored grant of a lower registration version; a lower version than the
  stored one is ignored.
- The grant record is taken out of the payload before the payload reaches the history, the UI, an SDK event or the
  Node binding; it is parsed straight into `ReceivedWriteKey` and never logged. A key read from a grant holds any 32
  bytes its granter chose, so it is its own type and never a `MailboxWriteKey`, with no conversion in either direction
  (decided on 2026-11-01). `WriteGrant::parse` and `parse_prefix` yield a `ReceivedWriteGrant`, which holds a
  `ReceivedWriteKey` and is built otherwise only from typed parts; `WriteGrant` is written from a `MailboxWriteKey` this
  device made and has no key getter. A received key is sealed only as its own kind (section 2.2.1), carried on to a linked device
  as the record it was read from (`ReceivedWriteGrant::append_to`, `ProvisioningPlaintext::append_received_grant`) and
  signs a `Put` through the sealed trait `PutSigner` of `crates/crypto/src/mailbox_write_proof.rs`, implemented only by
  the two key types; the signer takes a `SigningDomain<MailboxWriteKey>` and fields of a crate-private type, so no caller
  chooses what is signed past the domain `pigeon.mailbox-put.v1`. The registration check of a grant
  (`check_registration`) is on `ReceivedWriteGrant`. The stored grant record is format 2 (§3.12.2 V20).

**What the store enforces for a received grant.** The record is named by (sender device address, network), so there is
at most one grant per pair, and `crates/store/src/received_grants.rs` (`store`) decides as follows. The checks run in
this order:

1. No grant is held for the pair: the grant is stored.
2. A grant for **another mailbox id** than the held one, from the same sender and network, is refused
   (`ReceivedGrantMailboxChanged`) and nothing is written. A rotation keeps the mailbox and raises only the version
   (section 2.1.1, section 2.6.1), so a different id is not a rotation, and a version number of one mailbox cannot order a different
   mailbox. v1 has no replacement of a mailbox: this matches the decision that an account does not move.
3. A **lower** registration version than the held one is ignored (nothing is written).
4. The **same** version with the same write key (public half) and the same node address is ignored. With the same write
   key and another address of the same node (equal peer id) the address is replaced and nothing else: the last one
   received holds, and an old address that arrives late costs a delay and shows the mailbox to nobody, because the dial
   proves the peer id. The same version with another node or **another** write key is refused (`ReceivedGrantConflict`),
   because one version of one mailbox has one write key. The store parses no address: the SDK gives it the comparison
   (`same_node`), and an address that is not canonical is the same node as nothing.
5. A **higher** version replaces the held grant, by a compare-and-swap on the held bytes. If another handle wrote the
   record in between, the call fails (`ReceivedGrantChanged`) and the caller reads again.

A held record that is not exactly what the module writes is refused whole (`ReceivedGrantMalformed`) and is not
overwritten. These are the store's rules only: that the sender may grant (a bound, send-ready session of an accepted
correspondent, a network its `IdentityDoc` lists; for the sender's own grant, the own-device rule above) is checked by
the session layer before `store`. The grantee holds no
registration of the mailbox (no node serves one to a non-owner), so the node checks the registration at the grantee's
first `Put` (`DENIED` sends the grantee to the intro path, section 2.7.1); `check_registration` stays for a caller that holds
a registration.

**No delete and no recovery in v1.** The store has no API that deletes a received grant or resets its mailbox id,
except one: every grant a device key gave is deleted, in every network, in the transaction that commits the list that
revokes that key (§3.10.4 point 6.5). The module offers `store`, `store_in`, `load`, `held_version` and
`held`; that deletion is `revoked_keys::delete_rows_in`, which deletes the sessions and the outgoing copies of the key
too, and the store has no public call that deletes the grants of a key alone. A grantee whose sender registered a new mailbox for the
same network (for instance after losing the device) therefore cannot accept it, because rule 2 refuses it. A deliberate re-grant path (an explicit user action that discards the
held grant for a pair, with its own security review) is later work and is not part of v1; until then, rule 2 fails
closed, so a sender cannot move a correspondent's stored grant to another mailbox.

**Binding and storage assumption.** The sender, the network and the version of a received grant (and the version and
network of an own mailbox) are bound by the record name only, not by the seal. The reason and the web store requirement
(not built yet) are in the [threat model, section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database).

#### 2.5.2 What the node checks on every `Put`; replica treatment (values and rules)

**What the node checks on every `Put`.** The `Put` carries a timestamp and a signature by `WK`:

```text
pigeon.mailbox-put.v1 || mailbox_id (32) || u64 timestamp_ms (BE) || SHA-256(blob) (32)
```

93 signed bytes; `timestamp_ms` is milliseconds since the Unix epoch on the sender's clock; the digest is computed by
`pigeon-crypto` (only `crypto` names a hash, ADR 0004). The proof is not bound to a node, so the node that first takes
the blob and every replica verify the same proof. Order, cheap before expensive, and nothing stored before the proof
verified:

1. **Replica flag.** A request that carries the `replica` flag on a connection without replica treatment (below) is
   refused (`INVALID`) before anything else.
2. Size cap before decoding, and the blob size: exactly a padding bucket (4, 16, 64 or 256 KiB) once the outer pad of
   the outer pad to the bucket exists; until then the node checks the cap only, because `padding.rs` leaves the stored blob a
   little shorter than its bucket.
3. Canonical decode.
4. Timestamp bounds: refused when `timestamp_ms` is more than `W` in the future, and, without replica treatment, more
   than `W` in the past. `W` is the replay window, 300 s (decided on 2026-10-24, Q2). This answer reveals the node's clock and nothing
   about any mailbox, so it may carry the node's time for the client to correct its offset.
5. The registration of the mailbox id. An unknown id is answered exactly like a bad proof (`DENIED`).
6. The digest of the blob, then the `XEdDSA` signature under the **current** write key of the registration
   (canonical scalar). A superseded write key is refused (`DENIED`).
7. Only now, the replay checks (section 2.8.1), in this order: a digest in the mailbox's confirmed set, or of a blob the
   mailbox holds (the sender's own retry), is answered as applied and stores nothing, with or without replica
   treatment; then, without replica treatment only, a timestamp below the mailbox's confirm floor is `DENIED`. A
   confirmed digest is never `DENIED`, and the floor is not read for it. The authoritative check is in the transaction
   that inserts the blob (step 8), before the caps, so a set hit at the byte cap is answered as applied and never
   `QUOTA_EXCEEDED`.
8. The per-mailbox blob cap, the per-mailbox byte cap and the quota (section 2.0: explicit refusal, nothing deleted),
   then the store. All three are checked in the one transaction that inserts the blob, after the proof, and each
   answers `QUOTA_EXCEEDED`. The byte cap of a mailbox is `max_total_bytes / max(held, max_mailboxes, 1)` (section 2.14.1,
   "Mailbox byte cap"). The proof (timestamp and signature, 72 bytes) is stored with the blob, so a replica can verify
   it later.

Steps 5 to 7 give the same **answer** to everyone who does not hold the write key, so the answer does not tell a
prober whether a mailbox exists or where its floor is. They also do the same **work**: an unknown id is verified,
after the digest, against a stand-in write key whose private half was dropped at creation (as the read path does with
its stand-in mailbox key, section 2.4.1), so it costs the hash and the signature check of a bad proof for a registered mailbox.
The same holds for `Register` (section 2.3.1): a record refused for the version floor, a tombstone or the held version with
other bytes gets the signature check of an accepted one before it is refused, and a record with a bad signature gets
it before the floor is read, for a held and for an unknown id alike, so the response time does not tell whether the
node holds or held a mailbox. Tests: `crates/node/tests/integration/constant_work.rs` (operation counts of each refusal
against its reference, section 2.14).

Constant work is proved by equal operation counts, not by time (decided on 2026-10-28): the tests read `pigeon_crypto::work_count` and fail on any difference in the counted operations (signature checks, canonical key checks, hashed bytes), such as a skipped step or an extra pass. A count does not see a difference in the cost of one operation or in uncounted work; the measured figures are a record, not a gate (section 2.14).

**Registry lookup.** The `sqlite` registry reads the registration by primary key and, on a hit, decodes the stored record: two canonical public keys, the signature length and the check that the id is the hash of the mailbox key. A lookup that finds nothing decodes a stand-in record (made at open from fresh keys whose private halves are dropped at once, `store/sqlite/stand_in.rs`) and drops the result, so a hit and a miss do the same decode; the test `crates/node/tests/integration/registry_lookup_work.rs` asserts equal operation counts for both. The memory registry has no decode. What a count does not equalise (a row read that a miss does not make, a cold page) is a residual: section 2.5, "Registry lookup".

**Replica treatment.** A `Put` or a `Register` gets replica treatment (no lower timestamp bound, no confirm floor, no
admission switch, not forwarded again) only on a connection whose authenticated node `PeerId` is:

- in this node's configured peers (`--peer`, section 2.0); or
- in a private network, a member node on the node-to-node endpoint, which the membership gate already authenticates
  (§4.2; ADR 0018 O8 keeps clients off that endpoint); or
- in the public network, a peer that the swarm work admits as a holder of that mailbox's key. Until the swarm work
  defines that, the public network has only configured peers.

A request has replica treatment only when it sets the `replica` flag **and** arrives on such a connection; a `Put`
without the flag from such a peer follows the client rules. A client never gets it, whatever it sends: a client cannot drop the lower timestamp bound, replay a proof it saw
as a gateway, or register past a closed admission switch by setting the flag. Tests in §7.3.

**Size per write.** 8 bytes of timestamp and 64 of signature, about 76 bytes with protobuf framing, on every `Put`;
the same 72 bytes stored per blob, plus a 32-byte digest index entry while the blob is stored, and 40 bytes per entry
of the confirmed set once it is confirmed (section 2.8.1).

#### 2.5.3 Module notes: own mailboxes, received grants, correspondents, grant fan-out, the payload, the proofs and the wire forms

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. These notes are the module docs as of 2026-11-29 (the notes of the proofs and wire forms: as of 2026-11-30); where a note and the code or its module doc differ, the code, the numbered rules of this ADR and those of ADR 0011 apply.

**Module notes: `crates/core/src/payload.rs`.**

What a device-bound message carries: the payload envelope of
`pigeon_proto::payload_envelope` (seam 1 of the design that is not built yet, ADR 0012 row V21)
with a text entry, a write-grant entry (section 2.5, kind `0x0C`)
or both, or the one entry of the own-device grant batch (ADR 0025 section 9.11,
kind `0x0D`, `grant_batch`), written into a `SecretPayload` together with
its padding, and read back after the decryption.

**Reading.** `OpenedPayload::read` takes the unpadded payload (the
payload of the plain ratchet layout, or of the first-message frame) and
locates the envelope on that one slice, then reads every body from the same
slice: the text is copied into a wiped buffer and the grant body is parsed
with `WriteGrant::parse`, which takes exactly the body and refuses a byte
after the record. A payload that is not one canonical envelope, or whose
grant body is not one exact record, is refused whole with a typed error that
carries no byte of it. There is no fallback to a raw payload: a device-bound
conversation reads only envelopes (no account-only conversation reads a raw
payload).

Whether a grant that was read may be stored (the session is `0x02`, the
sender is active in the held `DeviceList`, the networks match) is the SDK's
decision; this module only reads the record.

**Size class.** The caller of every device-bound seal names the
`SizeClass` of the blob: the
padded size of a plain ratchet message is chosen here, at this one place,
from the class and the envelope length. A session-starting message keeps its
own floor (the 16 KiB bucket) whatever the class.

**Module notes: `crates/core/src/payload/grant_batch.rs`.**

The own-device grant batch: the body of the envelope entry of kind `0x0D`
(ADR 0025 section 9.11, "The batch" and "Kind"; row V21 of the wire-format table).
In v1 it is the only payload a device sends to another device of its own
account, and it carries write grants.

Layout, version 1, every number big-endian:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | `batch_version`, `BATCH_VERSION` |
| 1 | 2 | `grant_count`, at least 1 |
| 3 | ... | `grant_count` entries: `sender_account_id (32) \|\| sender_device_key_hash (32) \|\| write-grant record` |

**One encoding.** The body is exactly `3 + sum of entry lengths` bytes, and
the entries are strictly ascending by (account, key hash, network id), so no
value has two encodings and no (sender, network) repeats in one message.

**Reading.** `OwnGrantBatch::read` takes the body of the entry and refuses
the whole batch for any deviation, with a typed error that carries no byte.
Each grant goes through `WriteGrant::parse_prefix`, which yields a
`ReceivedWriteGrant`. Whether an entry may be kept (it names the sending
device, its network is listed, the sender holds the id) is the caller's
decision, not this module's.

**Module notes: `crates/store/src/correspondents.rs`.**

**Who writes.** Only a user action adds an account (a first message, a reply,
an accepted request, a contact add); no receive path writes here, so a message
that merely arrived never makes its sender a correspondent. Only the delete of a
contact removes an account, with the rest of that contact (ADR 0011 section
2.6.7, "The delete of a contact"), so no device linked later is sent a grant for
it; blocking is not this record (section 2.7, "A blocked contact gets no
answer").

**Record name and layout.**

```text
correspondent.v1.<account id, 64 lower-case hex digits>
  format (1) = 2                                                     1 byte
  way (1)          1 card, 2 username, 3 accepted request, 4 not known 1 byte
```

The name is computed from the typed `AccountId` and never parsed back. The
value is exactly these two bytes; anything else is refused whole
(`ContactError::CorrespondentMalformed`), never read as "not a
correspondent" and never written over, so damage fails closed (no grant is
sent) and stays visible. The way is what the user did when the account was
first accepted on this device; a later add does not change it. It is shown and
never read by an authorization rule. An account the linking carried is
`not known`, and so is one the user wrote to first. The add of a card and the
add of an entry of a username lookup name their way; the store alone gives the
other two, from the head of a message request that the accepting transaction
still finds, by presence. The name prefix is closed to the generic writers and
deleters of the store (ADR 0028 section 2.1, rule 1). The trust state is a record of its own (`trust`):
it is written for contacts that are not correspondents, and this record stays
the one authorization reads. It names an account, so it is not logged; it
holds no secret.

**The carried set.**

A linked device starts with the set the linking provisioning carries (ADR 0025
section 2.8.2), as account bytes. An `AccountId` has no constructor from
bytes (it is only the hash of a canonical identity key, ADR 0001 section 2.9),
so `add_carried_in` writes the same record from them. Bytes that are no real
account match nothing: `contains` is asked only with the id of a key a
message proved, and the name is the hex of the id, so no other account reads
such a record.

**Module notes: `crates/store/src/grant_fanout.rs`.**

The fan-out records of a device (ADR 0025 section 9.10, "The new device after the
reply"; section 4.5.5): which devices of an account it already sent the grant-only
message of its mailbox to, kept per account so that a restart resumes the fan-out
and repeats nothing.

**Record name and layout.**

```text
linking.fanout.v1.<account id, 64 lower-case hex digits>
  format (1) = 1                                                     1 byte
  account                                                           32 bytes
  done count                                  unsigned, big endian   2 bytes
  done entry, done count times:
    device key hash  SHA-256("pigeon.device-address.v1" || device key) 32 bytes
    network id length                                1 to 255        1 byte
    network id                                                   1..=255 bytes
```

The entries are strictly ascending by their encoded bytes (so none repeats),
the done count is at most `MAX_DONE_ENTRIES` (127 device ids times 64
networks, derived from the limits of an `IdentityDoc` and a `DeviceList`, not
chosen), and the account bytes equal the name: the name is computed from the
bytes and compared, never parsed back, so one record has one name. The record
holds no secret and is never logged.

**Who writes.**

The activation of a linked device creates the records (`add_pending_in`, once
per carried correspondent), and so does the device itself (`rearm_in`), for its
accepted correspondents that section 2.15 names and its own account, in the
transaction that makes a new write key and in the one that records another
address of the node.
The third writer is an answer to an intro message that did not go out
(`rearm_device_in`, section 2.7.1): it makes one device to be told again in one
network, and the other devices keep their entries; where no record is left, the
new one holds those others as done. It is the only one that a message of a peer
reaches: of an accepted correspondent, and once for each of its devices, network
and version of the own mailbox in an open. There are at most as many records as
accepted correspondents, and one of the own account. `rearm_in` drops the done entries of
the one network from a record that exists, so damage never stops a rotation: at
an arming a value that is no record is replaced by an empty one: the account is
to be told, so it holds nothing to protect. The accounts are read in the same
transaction, so a contact deleted before does not come back. After that the
fan-out only marks a device done (`mark_done`) or deletes the record when nothing
is left (`finish`); each mark keeps only the entries its caller still wants, so
the record never grows past the active devices of the correspondent times the own
networks. The record of the own account holds one entry for each other device of
the account and network, as the record of a contact does.

**Canonical read.**

A value that is not exactly the encoding of a record under its own name is
`ContactError::FanoutRecordMalformed`: every call but the arming refuses it
whole and neither overwrites nor deletes it, and `list` counts it as pending, so
damage fails closed and stays visible until the next arming.

**Module notes: `crates/store/src/own_mailboxes.rs`.**

The mailboxes this device registered: for each network its mailbox key `MK`,
its current registration version and the write key `WK` of each registration
version (sections 2.1, 2.2 and 2.6).

Both private keys are stored **only sealed** under the root key
(`WrappedMailboxKey`, `WrappedMailboxWriteKey`, section 2.2); in a
product build their scalar leaves its type only through those seals and, for
`WK`, through `WriteGrant::append_to` into a payload only a session encrypts
(section 2.5); tests also read both through `pigeon_crypto::canary_bytes`.
No secret is outside `SQLCipher`. The types here hold secrets, so they have no
`Debug`, `Clone` or `Serialize`, and no error of this module carries a key, a
mailbox id or a network id.

**Record names and layout.**

Big endian, lower-case hex; a name or a value that is not exactly what this
module writes is refused whole (`MailboxError::OwnMailboxMalformed`), so one
mailbox has one encoding.
```text
mailbox.own.v1.<network id, hex>                         one per (device, network)
  format (1) = 1 | MK_public (33) | registration_version (8) | sealed MK (61)      103 bytes
mailbox.rest.v1.<network id, hex>      the bytes of mailbox.own.v1 of a network whose use ended; never both for one network

mailbox.write-key.v1.<mailbox id, 64 hex>.<version, 16 hex>   one per (mailbox, version)
  format (1) = 1 | WK_public (33) | sealed WK (61)                                  95 bytes

mailbox.registered.v1.<network id, hex>.<peer id bytes, hex>
  format (1) = 1 | mailbox id (32) | registered_version (8)
    | address length (1) | address (1 to 255)                                43 to 297 bytes
```

- One mailbox per network (section 2.1), so the network names the
  record. The mailbox id is not stored: it is
  `SHA-256("pigeon.mailbox-id.v1" || MK_public)` of the validated canonical
  key, computed each time, so id and key cannot disagree.
- One write-key record per version; the 16-digit version sorts the names of a
  mailbox, and the record of `v` is deleted on its own in the transaction that
  writes `v + 1` (`advance_in`, `discard_superseded_write_key_in`).
- The registered record (`mark_registered`, `registered_version`, which
  refuses another length, format or mailbox) is the version the node with that
  peer id accepted, and the address the grants of the version name: one per
  (network, node), because a registration is local to one node (sections 2.3 and
  2.6); not secret, not sealed. A start registers again only when the version
  differs from the current one; `advance` removes the network's records in the
  transaction that moves the version, with no look at their node part, and the
  new one is recorded only after a node accepted it.
- The public halves sit in the clear beside the sealed keys because the seal
  binds each key to its mailbox id and public half (the AAD of
  `mailbox_key_wrap`): a sealed key moved to another mailbox or kind, or an
  edited public half, does not open. The version and the network are in the record name, not in the seal; the record tag of ADR 0002 section 2.12 binds name and value on every backend (ADR 0028 section 2.1), so without `Kd` a moved row fails its tag and an attacker can only roll the file back (accepted risk R7, bounded by the node's version floor). A holder of `Kd`, resident with the root key while unlocked, already holds `MK` and can sign any registration, so a seal binding would add nothing.

**Rules.**

- **Canonical form first.** A stored value is checked for the format byte,
  its exact length and the canonical form of its public keys before any
  key is opened; a sealed key then gets the version window and length check
  of `from_bytes`, and the tag check of `open`.
- **A registration version only goes up by one** (`advance_in`), and
  never to the current write key of the mailbox (older ones may have been
  discarded, so they are not compared).
- **Compare-and-swap.** The mailbox record is replaced only if it is still
  exactly the bytes the caller read (`OwnMailbox` keeps them), in one
  statement; a lost race is `MailboxError::OwnMailboxChanged` and nothing
  is written.
- **Atomic with other writes.** `create_in` and `advance_in` write
  through a `Transaction`, so the records of one step are stored together
  or not at all.

**Module notes: `crates/store/src/own_mailboxes/registered.rs`.**

The record of which registration version a node accepted for an own mailbox
(sections 2.3 and 2.6). Layout in `super`.

A registration is local to one node, so a mailbox read from two nodes has two
records. The record decides whether a start registers again: a fresh
signature over a version the node already holds is other bytes, which the
node refuses, and the owner would answer the refusal with a rotation that
retires the write key and every grant held for it (section 2.6).
A device must therefore neither send the same version twice nor read a
damaged record as "never registered": a record that is not exactly what
this module writes, or that names another mailbox than the one asked
about, is refused whole (`MailboxError::OwnMailboxMalformed`).

The record holds no secret (the mailbox id, a version and an address of the
node, all known to the node) and is not sealed. When the mailbox moves to a new
version, every record of its network is removed in the same transaction as the
move (`discard_stale_registrations_in`); the new version is recorded only after
a node accepted it (`mark_registered`). Another address of that node replaces the
address of the record (`move_registered_with`), with the writes of the caller in
the same transaction.

Every function here takes a mailbox that `super::load` returned. A value
built by `OwnMailbox::in_memory` was never stored, so no registration is
recorded, read or listed for it (`MailboxError::OwnMailboxNotStored`):
activation must not leave a registered record behind for a mailbox the
database does not hold.

**Module notes: `crates/store/src/received_grants.rs`.**

The write grants this account received: for each sender device and network,
the mailbox, the registration version, the node that holds the mailbox and the
sealed private write key (section 2.5, "Received grants are account-wide").

**Record name and layout.**

All integers big endian, all hex lower case. A name or value that is not
exactly what this module writes is refused whole
(`MailboxError::ReceivedGrantMalformed`).

```text
grant.v1.<sender device address, 129 chars>.<network id, hex>
  format (1) = 3 | mailbox_id (32) | registration_version (8)
    | WK_public (33) | sealed received key (61)
    | node length (1) | node (1 to 255, the grantor's mailbox node)          137 to 391 bytes

sender device address = <account id, 64 hex> "." <SHA-256 of the device key, 64 hex>
                        (ADR 0011 section 2.6, decision S2)
```

section 2.5 stores a grant "per (sender device address, network)", so
that pair is the name: one record, replaced in place; a lower registration
version than the stored one is ignored, a higher one replaces it. The seal binds
the sealed key to the record's mailbox id and `WK_public`, so a key moved to
another record, or an edited public half, does not open.

The sender and the network are in the record name, not in the seal; the record tag of ADR 0002 section 2.12 binds name and value on every backend (ADR 0028 section 2.1), so without `Kd` a record moved to another sender's or network's name fails its tag. A holder of `Kd` already holds `MK` and every received write key (accepted risk R7, as for the own mailboxes, `crate::own_mailboxes`).

**One mailbox per sender device and network.** A rotation keeps the mailbox and
only raises the version (sections 2.1 and 2.6), so a grant for another
mailbox id than the stored one is not a rotation and is refused
(`MailboxError::ReceivedGrantMailboxChanged`) instead of being ordered by a
version of a different mailbox.

**Cost before the comparison.** `store` reads and compares the held record
before any key work: a grant of a lower version, or for another mailbox,
costs no key derivation and no seal; one at the held version costs one
derivation of its public half and no seal; only a grant that is stored or
replaces the held one is sealed. A peer that sends the same grant again and
again makes this device do at most one derivation per message.

**Deletes.** A grant leaves only with the key of its sender (`revoked_keys::delete_rows_in`, the revocation of a
device, only when the names of the account show a grant of that key) or with the account of its sender
(`delete_account_in`, a range on `grant.v1.<account id>.` over every device and network, in the transaction that deletes
the contact; ADR 0011 section 2.6.7). Both are ranges on the primary key and check the tag of each row they remove. The
prefix `grant.v1.` is closed to the generic writers and deleters of the database (ADR 0028 section 2.1), because the
seal of the key covers neither the node nor the version of the record.

**Module notes: `crates/crypto/src/intro_confirm_proof.rs`.**

The proof of a `ConfirmIntro` (section 2.7): a device confirms
blobs of its own intro queue that it has processed, at one node.

The **device authentication key**, the active holder of `device_id` in the
node's join of the `DeviceList`s, signs with `XEdDSA` the domain
and the fields that `pigeon_proto::mailbox_v1::node_bound_confirm_fields` builds:

```text
pigeon.intro-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || n names (32 each)
```

The layout is the one of the linking confirm (`LinkingConfirmProof`,
ADR 0025 section 2.8.3) after the domain, so the domain is the only separator; the two differ at byte 7
(from 0), and the intro confirm differs from `pigeon.intro-read.v1` at
byte 13. The queue key is not a caller's value: it is derived here from
the account and the device (`crate::intro_queue_key`), on the signer's
side and the verifier's, so this proof confirms no other queue. The
nonce is the one of an `INTRO_READ` challenge of this node. Which key is
the active holder, the purpose and single use of the nonce, and the
deletion are the node's checks (section 2.11); this module is
the signature.
The temporary queue of a linking device is confirmed by
`ConfirmLinkingIntro`, so there is no variant for the temporary key here.

**Module notes: `crates/crypto/src/intro_read_proof.rs`.**

The read proof of an intro queue, `ReadIntro` (section 2.7).

The device reads its intro queue after a challenge with the purpose "intro
read" for the queue key, and proves it with an `XEdDSA` signature by its
**device authentication key**, the active holder of `device_id` in the
node's join of the `DeviceList`s (ADR 0014 section 2.4):

```text
pigeon.intro-read.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id || nonce (32)
```

The device key is the right key here because the queue is already named by
the account (section 2.7), and it lets the node refuse a revoked
key. For linking, the key is the temporary bundle's device key. Which key is
the active holder, the purpose of the challenge and the single use of the
nonce are the node's checks; this module is the signature.

**Module notes: `crates/crypto/src/mailbox_confirm_proof.rs`.**

The proof of a `ConfirmMailbox` (sections 2.8 and 2.11): the
reader of a mailbox confirms blobs it has processed, so the nodes of the
mailbox swarm may delete them.

The mailbox key `MK` signs, with `XEdDSA`, the domain and then the fields
that `pigeon_proto::mailbox_v1::mailbox_confirm_signed_fields` builds:

```text
pigeon.mailbox-confirm.v1 || mailbox_id (32) || u64 BE confirm_ts_ms || u8 n || n digests (32 each)
```

The confirm is self-certifying and not bound to a node (section 2.11): any
node that holds the registration verifies it with the `MK_public` the
registration carries, and the replicas apply the same confirm. It carries
no challenge nonce: a replay only repeats a confirm that was already
applied. The time window, the confirm floor and the deletion are the
node's (section 2.11); this module is the signature. The mailbox
id is derived from the key on both sides, so a proof cannot name another
mailbox, and a digest is the `SHA-256` of the blob, the digest the write
proof of its `Put` signs (`crate::mailbox_write_proof::BlobDigest`), so
the confirmed set matches the stored one.

The domain differs from `pigeon.mailbox-keys.v1` and
`pigeon.mailbox-read.v1` at byte 15 (from 0), so neither is a confirm.

**Module notes: `crates/crypto/src/mailbox_proof.rs`.**

What the mailbox proofs share (sections 2.4, 2.5, 2.7 and 2.8, ADR
0025 section 2.6.5): the typed error and the node-bound field layout of
the two read proofs, the two notify subscribes and the linking close proof.

The proofs themselves are `crate::mailbox_write_proof` (`Put`, signed by
the write key), `crate::mailbox_read_proof` (`Get`, signed by the
mailbox key), `crate::intro_read_proof` (`ReadIntro`, signed by the
device authentication key), and the two confirms,
`crate::mailbox_confirm_proof` (`ConfirmMailbox`, signed by the mailbox
key, not node-bound) and `crate::intro_confirm_proof` (`ConfirmIntro`,
signed by the device authentication key), whose signed bytes
`pigeon-proto` builds. The close proof of a device-linking invitation,
`crate::identity_records::linking_bundle::close_proof::LinkingCloseProof`
(`CloseLinking`, signed by the temporary device key), uses the same
node-bound layout. Each has a fixed layout of its own and none is
ever parsed back from received bytes: the verifier rebuilds the signed bytes
from the values it holds, so one value has one encoding.

**Module notes: `crates/crypto/src/mailbox_registration.rs`.**

The signed registration record of a mailbox (section 2.3).

The record binds a mailbox id to its current write key and is signed by the
mailbox key `MK` with `XEdDSA`:

```text
pigeon.mailbox-keys.v1 || mailbox_public_key (33) || u64 version (BE) || write_public_key (33)
```

96 signed bytes, every field of fixed length, so one value has one encoding.
On the wire the record is the three fields and the 64-byte signature (138
bytes of content). It is self-certifying: any node verifies it with the key
inside it, so a stranger cannot register an id whose key it does not hold.

This module is the cryptographic half of the node's accept rule: both keys
canonical (at parse), the version against the floor the verifier holds, then
the signature (canonical scalar, `s < L`). The size cap, the canonical
protobuf re-encoding and the admission policy belong to the wire layer
(`pigeon-proto`) and the node.

**Module notes: `crates/crypto/src/mailbox_write_proof.rs`.**

The write proof of a `Put` (section 2.5).

The write key `WK` signs, with `XEdDSA`:

```text
pigeon.mailbox-put.v1 || mailbox_id (32) || u64 timestamp_ms (BE) || SHA-256(blob) (32)
```

93 signed bytes, every field of fixed length. The proof is not bound to a
node, so the node that first takes the blob and every replica verify the same
proof. The timestamp is milliseconds since the Unix epoch on the sender's
clock; its bounds (300 s, replica treatment, the confirm floor) belong to the
node. This module is the cryptographic half of step 6 of the node's check
order: the digest of the blob and the signature under the **current** write
key of the registration (canonical scalar, `s < L`). The digest is computed
here, because only `pigeon-crypto` names a hash (ADR 0004).

Who signs is `PutSigner`, a sealed trait of the two write key types: the
key this device made and the key it read from a grant. The
trait is not an `XEdDSA` oracle: its signing method takes a domain whose type
is the one of the write key, and fields that only `MailboxWriteProof::sign` builds.

**Module notes: `crates/crypto/src/write_grant.rs`.**

The write grant: the private write key on its way to a grantee (section 2.5).

A grant is a payload record of eight fields in a fixed order:

```text
u8 version (1) || u8 len(network_id) || network_id || mailbox_id (32)
               || write_private_key (32) || u64 registration_version (BE)
               || u8 len(node) || node
```

at most 585 bytes (a network id and a node are each 1 to 255 bytes; the node is the binary multiaddr of the
grantor's mailbox node). It travels only inside
an end-to-end encrypted payload: `append_to` writes it into a
`SecretPayload`, which only a session can encrypt. There is no function
that returns the record bytes or the private key bytes, in a product build;
tests read the private key bytes of the key a grant carries through
`canary_bytes`, which exists only in a test build (unit tests and the
feature `test-support`).

**Two types, one record.** `WriteGrant` holds a key this device made
(`MailboxWriteKey`); it is written and never read. What a reader gets is a
`ReceivedWriteGrant`, holding a `ReceivedWriteKey`: any 32 bytes of the
record, with no conversion into a `MailboxWriteKey`, since a record proves
nothing about how its key was made. Both are secret types: zeroized on drop,
no `Debug`, `Display`, `Clone`, `Serialize` or bytes getter (compile-fail
tests in `tests/ui/fail/write_grant_*.rs` and
`tests/ui/fail/received_write_grant_*.rs`).

The receiver reads the record straight out of the decrypted payload with
`WriteGrant::parse_prefix` or `WriteGrant::parse`, which refuse every
second encoding of the fixed layout. That the sender was a bound,
send-ready session of an accepted correspondent, and that the network is
one the receiver is in, are the session layer's checks (section
2.5, "Rules for sending and accepting a grant"). The content of this file
is held by its reviewed digest in `tests/capability_files.txt`.

**Module notes: `crates/proto/src/mailbox_v1.rs`.**

Wire types of the mailbox protocol `/pigeon/mailbox/1` (§2.12;
ADR 0012 V10).

What it carries: the registration record of §2.3
(`RegistrationRecord`), the write proof of a `Put` (`WriteProof`, §2.5),
challenges with a purpose (`ChallengePurpose`, `ChallengeRequest`, §2.4), the intro
requests `ReserveIntro`, `PutIntro` and `ReadIntro` (§2.7) and the
timestamp refusal that names the node's time
(`Response::TimestampRefused`, §2.5 step 4).
ADR 0025 §2.5 adds the device-linking messages (`PublishLinkingBundle`,
`FetchLinkingBundle`, `CloseLinking`, and the `LinkingClose` challenge
purpose), additive inside version 1 (ADR 0012 V10). ADR 0025 §2.8.3 adds
the blob names of `ReadIntroResponse` (`IntroBlobName`) and
`ConfirmLinkingIntro`, which deletes named blobs of the temporary queue.
Sections 2.7, 2.8 and 2.11 add the two confirms of processed blobs,
`ConfirmMailbox` (by the mailbox key, with `MailboxBlobDigests`) and
`ConfirmIntro` (by the device key, with `IntroBlobNames`).

What this module guarantees, before any other code sees a message:

- **Size first.** `decode` refuses more than the overall cap, and after
  parsing more than the cap of the variant (`limits`), before it builds
  the typed value.
- **Exact lengths.** Ids, nonces, tickets, keys and signatures have fixed
  lengths, enforced by array types; keys also carry the `0x05` type byte.
- **Device id as received.** A `device_id` outside 1 to 127 is refused as
  the `uint32` it arrived as, before any narrowing to `u8`.
- **One value, one encoding.** A message is accepted only if it re-encodes
  to exactly the received bytes (unknown fields, written-out defaults and
  non-minimal varints are refused), so no hash or signature input is built
  from a non-canonical message.
- **No requestable intro ticket.** A `Challenge` for the intro ticket
  purpose does not decode (`MailboxV1Error::TicketPurposeNotRequestable`).

What it does not check (no cryptography here, ADR 0004): that keys are
canonical curve points, the signatures, the mailbox id derivation, the
replay window and the replica treatment. The signing bytes are built by
`pigeon-crypto`.

**Module notes: `crates/proto/src/mailbox_v1/confirm_statement.rs`.**

The bytes a key signs for a confirm, and that the node rebuilds to verify
it: the linking confirm of the temporary intro queue (ADR 0025 §2.8.3, "The
confirm"), the intro confirm of a device's intro queue (§2.7) and
the mailbox confirm (§2.8, §2.11).

The bytes never travel and are never parsed: the signer builds them from
the values it sends, the node from the values it holds (its own peer id,
the queue key it derives, the nonce it issued) and the list of the request.

**Linking and intro confirm (node-bound).** The node peer id is the only
field of a free length, so it has a one-byte length prefix, the layout of
the other node-bound proofs (`pigeon.intro-read.v1`,
`pigeon.linking-close.v1`). The names come last, after a one-byte count,
each exactly 32 bytes. The two layouts are the same after the domain, so
one builder, `node_bound_confirm_fields`, gives the fields of both, and the domain
that the signer and the verifier put in front is the only separator (`d` is its
length, 25 for `LINKING_CONFIRM_DOMAIN`, 23 for `INTRO_CONFIRM_DOMAIN`):

| Offset | Field | Bytes |
|---|---|---|
| 0 | domain | `d` |
| `d` | `p`, the length of the node peer id (1 to 255) | 1 |
| `d` + 1 | node peer id | `p` |
| `d` + 1 + `p` | intro queue key (linking: of (temporary account, device 1)) | 32 |
| `d` + 33 + `p` | nonce of the `INTRO_READ` challenge | 32 |
| `d` + 65 + `p` | `n`, the number of names (1 to 64) | 1 |
| `d` + 66 + `p` | the names, strictly ascending | 32 x `n` |

**Mailbox confirm (self-certifying).** No node peer id and no nonce: the
nodes of the mailbox swarm apply the same confirm (§2.11, "not
node-bound"), so every field has a fixed length or a count.
`mailbox_confirm_signed_fields` gives the fields after the domain:

| Offset | Field | Bytes |
|---|---|---|
| 0 | domain `MAILBOX_CONFIRM_DOMAIN` | 25 |
| 25 | mailbox id | 32 |
| 57 | confirm time, `u64` big-endian, ms since the Unix epoch | 8 |
| 65 | `n`, the number of digests (1 to 64) | 1 |
| 66 | the digests, strictly ascending | 32 x `n` |

One confirm has one encoding: every field but the peer id has a fixed
length, the peer id and the lists carry their counts, and the lists are in
the strict order `IntroBlobNames` and `MailboxBlobDigests` hold by
type. No cryptography here (ADR 0004): the signature is `pigeon-crypto`'s.

**Module notes: `crates/proto/src/payload_envelope.rs`.**

The versioned payload envelope (ADR 0012 row V21): the
bytes inside the session-authenticated plaintext that say what a message
carries. A message is a list of entries, each with its own kind, so one
message can carry text beside a write grant (§2.5, way 1).

Layout, version 1, every number big-endian, no protobuf and no varint:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | `ENVELOPE_VERSION` |
| 1 | 1 | entry kind, a `PayloadKind` |
| 2 | 4 | body length `n` (`u32`) |
| 6 | `n` | body |
| … | | the next entry: kind, length, body, up to the last byte |

One value has one encoding: at least one entry; the last body ends exactly
at the last byte; kinds strictly ascending, so there is at most one entry
per kind and one order; every body has at least one byte (a text or grant
body starts with a version or state byte of its own; the message id and the
acknowledgement bodies have one fixed length of 16 bytes, any other length
refused before the body is read, and no version byte: a new layout is a new
kind); lengths have a fixed width, so no padded form exists.

Nothing here is signed or hashed. The envelope sits inside the padded
Signal plaintext (the payload of the plain ratchet layout, ADR 0011 §2.6,
or of the first-message frame), so the session authenticates it.

**Kinds.**
Only the kinds in `PayloadKind` decode. `RESERVED_PAYLOAD_KINDS` lists
the values held for later kinds, so they are never reused; a reserved or
unassigned value is `PayloadEnvelopeError::UnknownKind`, and it is
refused before its length is read (ADR 0011 §2.2, kind-byte rule 2). `0x00` is never
a kind, so a zeroed buffer never parses. A reserved value that gets its
meaning leaves the list and joins `PayloadKind`, and keeps that one
meaning for good (row V21): `0x0D` did so for the own-device grant batch,
`0x0E` for the message id, `0x0F` for the delivery acknowledgement and `0x10`
for the sender time (section 2.6.2). `0x06` stays reserved for switchable read receipts; the
acknowledgement is never switchable, so it has its own kind.

**Text body (`text.rs`).**
The body of kind `0x01` is `TEXT_BODY_VERSION` (`0x01`), then UTF-8 text of
1 to `MAX_TEXT_BYTES` bytes (60 000; `MAX_TEXT_BODY_BYTES` is one more, the version byte). The limit
is one number for every kind of send, so a text that the app takes can always be sent, and the first
text to a person who does not know the sender can be kept. The envelope of the longest text, with
its message id, its sender time and the largest write grant, has 60 631 bytes. That is below the
room of a plain ratchet message (258 032), of a first message with both records at their cap
(126 930) and of a plain ratchet message in the 64 KiB bucket (62 448), with 1 817 bytes left there for a
later entry; and a request that holds no text yet keeps a text of up to 64 470 bytes. Compile-time
checks hold the limit to each of these. The reader has the same limit: a message with a longer text
is refused whole, a write grant beside it included, the session does not move, the blob is confirmed
as one that can never open, and nothing is acknowledged. A larger limit therefore needs readers that
take it before any sender uses it. The message id is its own entry of kind
`0x0E`, not part of the text body; a later text body (a reply reference) is a
new text version, not a new kind. `read_text_body` checks in this order: size
(`TextTooLarge`), version (`UnknownTextVersion`), empty (`EmptyText`), then one
strict `std::str::from_utf8` scan (`NotUtf8`), which refuses overlong forms,
surrogates, values above U+10FFFF and cut sequences. The bytes are the user's:
no normalization, no byte-order-mark strip, no trim, so one text has one body.
The rule lives once: the core reader (`OpenedPayload::read`, both carriers),
the core writer (`OutgoingPayload::envelope_length`, so every sender path) and
`OutgoingText::new` of the SDK call `read_text_body` or `text_body_length`.

**Network input.**
`EnvelopeLayout::locate` compares the length of the bytes with
`MAX_ENVELOPE_BYTES` before it reads any byte, then walks at most one
entry header per kind. It never allocates by an input length and never
reads a body: it returns ranges, and the plaintext stays in the caller's
buffer. This crate holds no body, so the sender side is a plan check
(`check_plan`) and a header builder (`entry_header`); the caller writes
the version byte, then each header and body into its own buffer.

The decoder is the authority: both carriers, the plain ratchet plaintext
after unpadding and the first-message frame payload, go through
`EnvelopeLayout::locate`.

### 2.6 Revocation of the permission

The events, the rotation, the pending mark and the delay are section 2.6.1.

**The stored schedule.** The pending mark is one record, `own.rotation_mark.v1`, replaced in place: per own mailbox, which keys a rotation has been done for and the rounds that wait, each with the time it was written,
its deadline and whether its rotation has started (sealed). It is written from the observed transition in the transaction
that commits it (ADR 0027 §2.8, point 1), by the compare of the keys and never of list versions; a draw that fails rolls that
transaction back. A sealed round never takes a key again, so a clock set back cannot reopen it, and a key is rotated for only
by a rotation that began after the device learned it. The clamp of a clock that was set back runs at a join that takes a key and
at every due call, so no round is ever appended before one written earlier and the record stays canonical. The code is `crates/core/src/rotation/rounds.rs` (the rules of the rounds),
`crates/store/src/rotation_mark.rs` (the record), `crates/core/src/rotation.rs` (the bounds of the delay, `RotationDelay::new`, and the arithmetic of one deadline) and `crates/sdk/src/profile/devices/rotation_schedule.rs` (the stored schedule, the hedged draw and the `Profile` calls); the
rotation itself (`crates/sdk/src/messenger/rotation_run.rs`) takes three calls from it: the rounds that are due, the
mailbox of a round (the new write key and the link of the round to version + 1 in one transaction, or the version a resumed
round linked already), and the completion of one.

**Why an own-device revoke rotates.** The revoked device holds more than its own mailbox. It may hold the write key of
each sibling's mailbox that the linking provisioning carried (it carries the existing device's own grant and every received grant,
2.5; from Phase 2, own-device sync carries later ones). It also holds every grant the account received (2.5, "Received grants
are account-wide"). Rotating the remaining devices' write keys is the one revocation step that the remaining devices can take
alone, with the blocking mechanics that already exist. It closes the revoked device's write path into the account's own
mailboxes at every node that holds version + 1. It cannot take back the grants the account *received* from
contacts: only each contact can rotate those (residuals below).

**No node-side refusal of a revoked device's reads.** A mailbox key is random, one per device and network, and only
the device that reads the mailbox holds it (2.1, 2.2; section 2.0), so the remaining devices can neither name nor remove
the revoked device's mailboxes, and re-registering their own mailboxes does not touch the revoked device's. Making the
node remove or refuse the revoked device's mailboxes needs a link from the mailbox to the device that the node can
check: a device field in the record (section 5, 1), or a secret shared by the account's devices (section 5, 12). Both
give the node what Q4 (1.1, decision 2) took away (section 3.1). The read model of 2.4 and 2.5 therefore stays as it is: **no
node-side refusal of a revoked device's reads** (section 5, 15).

**Why the rotation waits for a deadline and what it needs.**

- A device that learns a verified `DeviceList` of its own account, **or that signs one itself**, rotates. The signing device would
  otherwise never rotate, because its own revocation is no evidence when the list comes back (the keep compare-and-swap of ADR 0027
  §2.8, point 1).
- A further revocation learned before the deadline joins the same mark and does not draw a new delay: a new draw would let a
  stream of revocations postpone the rotation for ever.
- The deadline is clamped to the maximum of Q12 when the clock reads earlier than the time the deadline was written, so a clock
  set back cannot hold a rotation off. The clamp runs at a join that takes a key and at every due call.
- The delay is drawn by rejection sampling, with no modulo bias (ADR 0013).
- **The account's own remaining devices get the new key over the own-device channel** (Q13): the rotating device sends the grant
  of its own mailbox as an ordinary own-device message into the sibling's **intro queue**, never into the sibling's mailbox, so
  no node can tie that mailbox to the account (ADR 0025 section 9.11). A sibling that is `DENIED` asks through the rotating device's intro
  queue, as a contact that lost its grant does. Intro blobs are not replicated and expire after 30 days, so the fallback covers a
  grant that was lost with its node or expired unread. The fallback is not built yet (section 4, "A revoked own device").

**Why the delay, and what it does not hide.** The `DeviceList` that revokes is published, and fetched by the siblings,
  as account-named class N traffic (2.13). The registration is class U traffic that names no account. No key, record or
  connection links the two (2.13: never on one connection, and on different nodes when two are reachable, Q3); only
  timing could, because a node that holds both, or an observer of both, sees a registration of version + 1 right after a
  revocation. The random delay, or the next app open, spreads the registration away from the `DeviceList`. **It hides
  only that pairing.** The grant-only messages are class N intro writes (section 2.16.1, item 6: they are
  never `Put`) whose v1 envelope header names the sender's account and device in clear, and they go out as soon
  as the node accepted version + 1, so a node that holds the registration of mailbox M and sees the burst of those intro
  writes (or observers that compare them) pairs M with the account and the device by timing, whatever the delay: the
  delay moves both. Class N grant traffic also shares its class, and so may
  share nodes and the address, with the `DeviceList` traffic. Blocking a contact has the same property. It is a
  residual (item 5 below), **accepted on 2026-10-30 (Q14)** until the adapted sealed sender is built in milestone M2.8; this ADR adds no mechanism and no
  value to decouple the timing. The residual also holds for a network with one reachable node and for nodes that
  compare notes (section 4, first item).

**What stays after an own-device revoke (residuals, all accepted).**

1. **The revoked device still reads its own mailboxes**: the ciphertexts that contacts that had not yet learned
   the revocation encrypted to it (the F07 window). A locked device cannot sign the read; an unlocked one holds the seed
   anyway. This is what keeps unlinkability (section 3.1).
2. **The revoked device keeps the write grants the account received from contacts** until each contact rotates
   (a contact rotates for its own reasons: a block, a reset, its own device revoke). Until then it can write
   into the contacts' mailboxes with them (storage spam up to the per-mailbox blob and byte cap, section 4). Contacts that learned the
   revocation drop its sessions and refuse what it writes at the session layer (ADR 0011); a contact that has not
   learned it yet still accepts (the F07 window).
3. **A window between the revoke and the rotation**: until a remaining device has learned the list, waited out its deadline
   and a node holds version + 1, the revoked device can still write into that device's mailbox. A sibling device
   that stays closed for weeks rotates only when it opens. Messages written then are refused at the session layer,
   as in item 2.
4. **A stolen device that was unlocked, or whose password is known, holds the seed.** Revocation and rotation do not
   stop it (threat model §2.6): the only remedy is a new account (ADR 0001 section 2.5.2), with a new seed.
5. **The grant-only messages link the new registration to the account and the device** at a node that holds both, by
   timing, whatever the delay (above). **Accepted on 2026-10-30 (Q14) until the sealed sender is built:** the adapted sealed sender
   removes the clear header, and the condition is that the seam check (not built yet) confirms that the v1 envelope header can be
   replaced without a rewrite of the wire format. The sealed-sender work re-checks jitter on the grant fan-out. The
   registration alone names nothing. That work is the adapted sealed sender: its design is in milestone M2.4 and it is built in milestone M2.8, before Gate M2.
6. **The grant for a sibling travels through the sibling's intro queue** (Q13): intro blobs are not replicated and expire after
   30 days, so a sibling that stays closed longer, or whose custodian node is gone after it took the blob, misses the push and gets the key by the
   `DENIED` fallback (not built yet; section 4, "A revoked own device"). The intro writes are account-named by design (2.7) and link no mailbox.

Why there is still no node-side refusal and no rotation by a contact: revocation protects against a device that is gone
and still locked (`docs/security/threat-model.md` §2.6). A locked device cannot sign a read proof or a write proof (`MK`
and the write keys it holds are inside SQLCipher). An unlocked one holds the seed of its account and has full authority:
a revoked key never becomes active again (ADR 0011 point 1), so it has to sign a `DeviceList` v+1 that lists
a **new** key of its own, and the account's other devices see that (the own-device change notice of ADR 0027, decided on 2026-10-30). The new
device is then an active device that gets grants like any other. A blob in the revoked device's own mailbox was
encrypted to that device by a contact who had not yet learned the revocation, so refusing the read at the node would
only hide a ciphertext the device can decrypt, during a window that ends when contacts learn the revocation (F07). The
protection that matters is that contacts stop encrypting to a revoked device, and that the remaining devices rotate. Abandoned mailboxes (revoked
or lost devices) keep their blobs up to the per-mailbox blob and byte cap; garbage collection of mailboxes nobody reads is open point
O3.

**Why there is no grace period.** A grantee that writes with the old key after a rotation gets `DENIED` and follows section 2.6.1, "In flight". A grace period
would also serve the blocked contact and the revoked device.

#### 2.6.1 Revocation of the permission: blocking, own-device revoke, the rotation (values and rules)

| Event | What happens | Effect at the node |
|---|---|---|
| **Blocking a contact** | **Not built yet** (no client action blocks a contact or resets a mailbox, and no code makes a new write key for a block). The rotation that a block would run is the one of the own-device revoke below. A sender that is unwanted but not blocked stays on the intro path, where the client drops what it does not want (section 2.7.1). | — |
| **A grantee leaks the write key**, or the user asks to reset the mailbox | **Not built yet** (as blocking; closing work in section 4). As blocking (the client sees, in v1 from the clear header, writes from senders it never granted) | As blocking |
| **One of the account's own devices is revoked** (decided on 2026-10-30) | **Always a rotation, never conditional.** Every remaining device of the account, the one that signed the `DeviceList` included, rotates the write key of each of its own mailboxes (one per network), exactly as in blocking: one registration write per mailbox and one grant-only message per device of every accepted correspondent that section 2.15 names (section 2.5.1); the account's own remaining devices get the new key as a grant over the own-device session (Q13). It does not depend on a "stolen" mark or on any reason that was given. When it runs is set below ("When the rotation runs") | From the moment a node holds version + 1 of a mailbox, a `Put` signed with the write key that the revoked device holds is `DENIED` there. The revoked device gets no new grant (grants go only to active devices of a verified `DeviceList`). Its own mailboxes stay registered and readable (below). Its intro queue is purged and its intro reads are refused from the moment the node holds a list that revokes its key (ADR 0014 section 2.6) |
| **A contact is deleted** | The client removes the contact's records, sessions, queued copies and history and keeps a tombstone (ADR 0011 section 2.6.7); it never rotates a write key. **Residual:** the deleted contact keeps the write grant it already holds until the next rotation of the key, and the client keeps no record that says it still holds one | None. The contact can still `Put` into the mailbox, up to the per-mailbox blob and byte caps (sections 2.0 and 2.14.1); the client no longer treats the account as a contact: a message of the deleted account that starts a new session is handled like one of a stranger. A message on the session that the delete removed does not open and stores nothing; the sender seals its text again on a new session after the re-seal wait (2.6.2), and that copy makes a new request; and a re-add of the account must go forward from the tombstone (ADR 0011 section 2.6.7, "The re-add of a deleted account"). The remedy is blocking the account: its rotation (milestone M2.7) takes an account that is no contact any more, including one that holds only a tombstone, and re-grants the rest |
| **A correspondent's device is revoked** | **No automatic rotation.** The revoked device gets no later grant (grants go only to active devices of a verified `DeviceList`), so it is excluded at the next rotation. Received grants are account-wide (section 2.5.1): until then it keeps the ones it holds | None |

**A node does not refuse a revoked device's reads.** A mailbox key is random, one per device and network, and only the device that reads the mailbox holds it, so the remaining devices can neither name nor remove the revoked device's mailboxes. The read model of section 2.2.1 and section 2.4.1 has no node-side refusal of a revoked device's reads (reason: section 2.6; rejected alternatives 1, 12 and 15).

**When the rotation runs.** Each mailbox is rotated by the device that owns it. A device that learns a verified
`DeviceList` of its own account, of any version (a list refused for its version still teaches its revocations, §3.1),
**or that signs one itself** (the keep compare-and-swap of ADR 0027 §2.8, point 1: the signing device would otherwise never
rotate, because its own revocation is no evidence when the list comes back),
that revokes a key it has not yet rotated for writes a **pending mark** into its local store: the set of newly revoked
keys and a **deadline**, drawn from the hedged generator (ADR 0013) as a random delay, uniform over **1 h to 48 h** (decided on 2026-10-30, Q12), a validated client setting that holds the pair of bounds. The setting holds the pair (minimum, maximum) in whole seconds; validation refuses it unless 3 600 <= minimum, maximum <= 172 800 and maximum - minimum >= 3 600 (a user may narrow Q12, never widen or collapse it). A refused setting keeps the default and returns a typed error. A change applies to new draws only and never moves a stored deadline later. The clock-set-back clamp uses the maximum of the setting. The deadline is drawn separately for each mailbox, so the registrations of one device in several
networks are not simultaneous. The mark and its deadline are stored, so closing the app does not lose or reset them.

- The rotation runs at the first moment the app is open and the deadline has passed: after the delay while the app stays
  open, or at the next app open if the deadline passed while it was closed. It never runs before the deadline.
- A further revocation learned before the deadline joins the same mark and does not draw a new delay (a new draw
  would let a stream of revocations postpone the rotation for ever). One rotation covers every revocation pending at
  its deadline. The mark is cleared when a node accepted version + 1. In the transaction that makes the new key the device writes,
  for every correspondent that section 2.15 names and for its own account, that they are still to be told (section 2.15). Telling
  them is not part of the round: the old write key is dead at that node from the accepted registration, whoever has been told.
  A round that no node accepted is tried again on the schedule of section 2.3.1 (60 s, doubling
  up to 16 min, no cap) while the app stays open, and at once at the next open. The
  registration waits for each mailbox and holds the later rounds of that mailbox. **Bound.** While the app is open and the device is awake, the next attempt starts at most 16
  minutes and one tick of 10 seconds after the last one failed, later only by the call the account library is running at
  that moment; a clock set back restarts the wait. The old write key ends at the first attempt the node accepts. While
  the app is closed, the device sleeps or the node cannot be reached, the old write key stays valid, and no number of
  hours bounds that.
- The steps are those of blocking: the new write key, registration version + 1 to the class U nodes of the device (section 2.3.1),
  then a grant-only message (section 2.5.1) to every active device of every accepted correspondent that section 2.15 names **as its
  verified `DeviceList` stands then**, which excludes the revoked device of a correspondent's account.
- **The account's own remaining devices (decided on 2026-10-30, Q13).** Grant-only messages go to accepted
  correspondents, and the account's own devices are not among them, so a sibling gets the new key by the own-device
  channel of §3.8.11: the rotating device sends the grant of its own mailbox as the payload of an ordinary own-device
  session (option B3: provenance `0x02`, started from a verified bundle of a sibling that the verified `DeviceList` lists
  active) and writes it into the **sibling's intro queue** at one node, the class N node of the roles (option C4: `ReserveIntro` and `PutIntro`, padded to the intro
  bucket, section 2.7.1), never into the sibling's mailbox. The siblings are told by the run that tells the contacts (section 2.15), after version + 1 was accepted, with at most one blob per sibling and network in each run. A sibling that this node did not take the message for stays to be told and is asked again on the schedule of section 2.15. The sibling accepts it by the own-device accept rule of section 2.5.1 and stores it under store rules 1 to 5, which do not change. **Fallback (Not built yet; it comes with the first design that lets a device write into a sibling's mailbox, in the sibling-fallback work of milestone PV):** a sibling whose `Put` into the rotated
  mailbox is `DENIED` asks through the rotating device's intro queue, as a contact that lost its grant does (section 2.7.1), and gets the
  grant back through its own intro queue. Intro blobs are not replicated and expire after 30 days (section 2.7.1), so the fallback covers a
  grant that was lost with its node or expired unread. In v1 no device writes into a sibling's mailbox (§3.8.11, Kind), so the fallback and its 30-day expiry recovery are built with the first design that lets a device write into a sibling's mailbox. **This is a custom construction (CW1):** it needs a security review of
  the code.

**Rules of the pending mark.** Each of these needs a test (section 2.11).

- A device whose own key is revoked draws no mark and rotates nothing: it is not a remaining device.
- The set of revoked keys already rotated for is stored with the mark. A stale list that is replayed, or any list whose
  revoked keys are all in that set, draws no mark; the comparison is on the set of keys, never on the list version.
- A revocation learned before the deadline joins the mark; one learned after it starts a second round with its own draw,
  and the first round completes as it is. A key is marked rotated for only by a rotation that started after the device
  learned it.
- The stored deadline is kept with the time at which it was written. If the clock then reads earlier than that time, the
  deadline is clamped so that it is never later than now plus the 48 h maximum of Q12, so a clock set back cannot hold a rotation
  off.
- The delay is uniform over the range of Q12 (1 h to 48 h) in whole seconds, one draw per mailbox, taken from the hedged generator by rejection sampling, with no
  modulo bias (ADR 0013).

**Cost of a rotation**: one registration write per mailbox of the rotating device, submitted to its class U nodes
(replication does the rest), plus one grant-only message per device of every accepted correspondent that section 2.15 names: 4 KiB on a two-way session, and at least 16 KiB when it starts a session, because it then carries the sender records (§3.11.1: 12 263 bytes of frame without its payload and 1 044 bytes of payload room in the 16 KiB bucket, for a grant of at most 585 bytes; a larger bucket by the padding rule of §3.11.1 when the records need it, 64 KiB from about 27 device entries on). The registration record names
nothing, but each grant-only message is an intro write (section 2.16.1, item 6) with the clear v1 sender header (account and
device), sent at about the time of the registration (section 2.6, residual 5). The intro
route seals the message once, at the intro size (section 2.7.1): one ratchet step per device for each attempt that
seals for it, none for a device that cannot be sealed for, and none for a device whose message a node already took.
An own-device revoke costs this once per remaining device and network, however many revocations were pending.

**In flight.** A grantee that writes with the old key after a rotation gets `DENIED`, keeps the message in its outbox,
reads its own mailbox and its intro queue (where the grant-only message arrives, section 2.16.1) and retries; if no new grant arrives by its next read, it
sends the message through the intro path (section 2.7.1), which the owner answers with a grant (for an accepted correspondent; for a
sibling, through the intro queues, section 2.6.1). There is no grace period (reason: section 2.6).

#### 2.6.2 Durable outbox (sender side)

Every sealed copy is stored in the profile store, in the transaction that stores the session row it belongs to, and is sent
again until a node took it, it reached its age limit, or a drop ended it. A copy of a text that a node took then awaits the
end-to-end acknowledgement of the receiving device ("Acknowledgement" below). The rules are in `pigeon-core` (`outbox`,
`OutboxSettings`, the state table), the rows and their range drops in `pigeon-store` (`outbox`), the drain in `pigeon-sdk`
(`Messenger::resend_queued`; the commands `Handle::outbox_state` and `Handle::resend_queued`). What it closes is the SENDER
side: a copy that no node took (transport error, no node answered, node down, a crash between the commit and the `Put`, a
retryable refusal) is never lost silently, also after a restart. A text that cannot be sealed yet because no node gave the keys of
its contact is kept too, as a pending row ("Pending" below). What it cannot close is stated at the end of this section.

**Values.** All are fields of one validated type, `OutboxSettings`, built by a `new` that checks every range; `Default` gives the
defaults and no other constant holds a value. Tests inject the draw and never use zero jitter.

| Value | Default | Allowed | Reason |
|---|---|---|---|
| first delay | 30 s | 5 s to 10 min | fast enough for chat; the 5 s floor keeps any setting from hammering a node (nodes rate-limit per source prefix) |
| factor | 2 | integer 2 to 4 | integer, no float; doubling as the register retry |
| max delay | 16 min | first delay to 1 h | the commit-bucket refill (2.3) and the register retry cap |
| jitter | 50 % | 10 % to 50 % | each wait is uniform in `[d x (1 - j), d]`, so clients do not retry together after a node returns; the draw is `UniformUse::OutboxRetryJitter` of `pigeon-crypto` (ADR 0013 row 36), a wait under 5 s is raised to 5 s |
| queued copies per peer device address | 256 | 16 to 1024 | a busy day to one offline device; more is stale backlog |
| queued copies, pending texts and unsent texts per account | 512 | per-device cap to total / 2, at most 4096 | one contact, or the own account, never holds more than half of the outbox. The maximum follows the total: the sum of the open and the calls of a full profile at the range maximum took 1 017 ms with it at 8192 and the total at 16384, and 945 ms with the two at 4096 and 8192 (ADR 0028 section 2.10, "Lowered maximum") |
| queued copies, pending texts and unsent texts in total | 4096 | 2 x per-account cap to 8192 | bounds the open-time read and the name scans. The maximum was 16384 until the sum of the open and the calls of a full profile at the range maximum took 1 017 ms; at 8192 it took 945 ms (ADR 0028 section 2.10, "Lowered maximum") |
| bytes of queued copies, pending texts and unsent texts in total | 32 MiB | 16 x `MAX_QUEUED_VALUE_BYTES` = 4 203 776 to 32 MiB | the sum of the STORED value lengths (header plus blob) over the queued, pending and unsent ranges; accepted at stored + incoming = cap, refused at cap + 1. The maximum is the default: the open of a full profile reads every page, about 2.6 ms for each MiB, and took 1.93 s with this cap at 512 MiB; at 64 MiB the open plus the delivery of the worst page by row id plus a send took 1 029 ms (ADR 0028 section 2.10, "Lowered maximum") |
| terminal records in total | 4096 | 256 to 4096 | status only; the oldest finished is pruned first. The maximum is the default: the maximum was 16384 until the sum of the open and the calls of a full profile at the range maximum took 1 044 ms; it took 1 022 ms at 8192 and 1 017 ms at 4096, and 945 ms once the total and the per-account cap were lowered too (ADR 0028 section 2.10, "Lowered maximum") |
| terminal record retention | 7 days | 1 h to 30 days | status only; pruning loses no message |
| maximum age of a queued copy | 7 days | 1 h to 30 days | a message delivered a week late misleads, and a sealed copy should not sit at rest long; 30 days is the libsignal unacknowledged session age and the node's intro expiry |
| texts awaiting their acknowledgement per account | 4096 | per-account queued cap to awaiting total / 2 | the awaiting records are never pruned, so they need their own bound; one contact never holds more than half of it. The cap refuses a new text copy; a queued text copy that a node takes is never refused, so the records of one account reach at most this cap - 1 + the per-account queued cap (4607 by default) |
| texts awaiting their acknowledgement in total | 16384 | 2 x awaiting per-account cap to 16384 | bounds the name scans of the awaiting family; four times the queued total, because a text waits there for days while its receiver is offline. As above, the records reach at most this cap - 1 + the queued total (20479 by default, 24575 at the range maximum). The maximum was 65536 until the sum of the open and the calls of a full profile at the range maximum took 1 061 ms, then 32768 until the same sum took 1 095 ms with the message requests of the profile added (ADR 0028 section 2.10, "Cost of the whole open"); the awaiting per-account maximum is 8192, half of it |
| unsent texts | half of the per-account, the total and the byte cap (256, 2048, 16 MiB) | derived, not a setting | an unsent text has no age limit, so it never takes the half that the copies on their way need |
| queued copies an acknowledgement may join | total / 2 (2048) | derived, not a setting | an acknowledgement copy is queued only while the queued copies are fewer; a remote party decides when acknowledgements are due, so they never take the half of the outbox that stays for the user's own sends |
| wait before a re-seal | 72 h | 1 h to 7 days | how long a copy a node took waits for its acknowledgement before it is sealed again, and again before it fails after that seal; an offline receiver comes back inside three days far more often than not, and a wait above a week would outlast the age limit of the text. No relation to another value: the age limit ends the first round only |

`new` also refuses per-device above per-account, twice per-account above total, awaiting per-account below per-account,
twice awaiting per-account above awaiting total, and first delay above max delay. The wait before a re-seal is one validated field with its range and no relation; a value outside the range is refused at `new`. The byte floor is one range check, not a
second relation. `MAX_QUEUED_HEADER_BYTES` is 592 (format 1, id 16, sequence 8, enqueue time 8, route 1, length 1 and up to 255
bytes of network, length 1 and up to 255 bytes of custodian, attempt 1, history index 8, base key of the session state 33, blob length 4), `MAX_QUEUED_VALUE_BYTES` is 592 plus the largest blob.
Age is the injected wall clock minus the enqueue time; a copy enqueued after now plus the max delay (the clock moved back, the
age cannot be proven) ends as `Failed(Expired)`: fail closed, never kept forever.

**A full cap refuses the new copy** (`SdkError::OutboxFull`, which = device, account, total, bytes, awaiting-account,
awaiting-total or acknowledgement-share; the two awaiting caps refuse a new text only, never a control copy, a re-seal or the copy of the next route (a message
that continues takes the queued caps only: it holds its awaiting room already); the
acknowledgement share refuses an acknowledgement copy only, which is then dropped and owed, "What stays open" item 1, never a
send of the user), reported as a
`Delivery::Failed` for that device while the other devices of the send go on. A cheap check of the counts runs before the seal,
so no ratchet step, bundle fetch or network work is spent on a refusal; the authoritative check runs again inside the commit
transaction, and a refusal there rolls it back, so the ratchet does not move and no copy exists. Dropping the oldest copy is
refused by design: its ratchet step is committed, so it would be a silent loss, and a dead peer could make the client throw
away messages to everyone. A full outbox never blocks a drop.

**Rows** (`crates/store/src/outbox.rs`, `outbox/`). The name prefix `outbox.` is reserved: the generic writers of `Database` and
`Transaction` refuse it (as `session.v1.`), and only the outbox module writes it. Five families, so a count never reads a value:

| Record | Name and value |
|---|---|
| queued copy | `outbox.q.v1.<session address>.<sequence>.<kind>.<message id>`: the session address is `SessionRecordAddress::as_str()`; the sequence is 16 lower-case hex digits (a `u64`, so name order is number order); the kind is one lower-case letter that repeats the attempt of the value (`c` a control copy, `f` the first seal of a text, `r` a new seal), so the delivery state of a queued copy is read from its name and its value is not; the message id is 32 lower-case hex. Value, format `0x04` (no reader of an older format), no trailing byte: id (16), sequence (8, big endian), enqueue time (8, unix seconds), route byte, a one-byte length (1 to 255) and the id of the network of the send, for route `0x02` only a one-byte length (1 to 255) and the custodian, attempt (1), history index (8, big endian), for attempts `0x01` and `0x02` only the base key of the session state the blob was sealed on (33 bytes, canonical, `0x05` then 32), blob length (4, 1 to `MAX_BLOB_BYTES`), blob. Route `0x01`: a `Put` by the grant of that network. Route `0x02`: an intro blob; the custodian is the node peer id of the node the copy was sealed at, which is asked first. Any other route is malformed. Attempt `0x00`: a control copy (a grant-only answer, an acknowledgement), history index 0; `0x01`: the first seal of a text; `0x02`: a new seal of a text; for `0x01` and `0x02` the history index is the row of the text in the history of the conversation. Any other attempt, a control copy with an index or with a base key, and a text copy without a base key, is malformed. The base key is read from the session after the seal and stored in the commit of the seal; the copy of the next route stores the key of its own seal |
| unsent text | `outbox.u.v1.<account>.<sequence>.<row id>`: a text that no send took yet ("Unsent"). The sequence is assigned per account in the transaction of the store. Value, format `0x01`, no trailing byte: row id (16), sequence (8, big endian), time of the press (8, big endian, milliseconds), a one-byte length (1 to 255) and the network id, text length (4, big endian), text (1 to 60 000 bytes, UTF-8) |
| pending text | `outbox.p.v1.<session address>.<sequence>.<message id>`: the sequence is 16 lower-case hex digits, assigned in the transaction of the keep (1 plus the largest pending sequence of the address, 0 for none; `u64::MAX` is refused as `SequenceExhausted`). Value, format `0x01`, no trailing byte: id (16), sequence (8, big endian), enqueue time (8, unix seconds: the time of the history row of the text), history index (8, big endian), a one-byte length (1 to 255) and the network id of the send, 43 to 297 bytes. It holds no text and no blob: the text lives only in the history row (ADR 0028 section 2.10) and the row is read at the seal. The address is the one of the device the text is kept for, so a key that is revoked or a holder that changes takes its pending rows with it |
| awaiting record | `outbox.s.v1.<session address>.<message id>`: a copy of a text a node took, awaiting its acknowledgement. 77 to 331 bytes, format `0x04` (no reader of an older format), id (16), attempt (1: the round of the copy, `0x01` for the first seal, `0x02` for the one re-seal), sent time (8, unix seconds), due time (8, unix seconds), history index (8), base key of the session state of the copy (33, canonical), a one-byte length (1 to 255) and the id of the network of the send; never a blob. The due time of a first copy is its sent time plus the re-seal wait. The due time of a re-sealed copy is the later of that and two waits after the text was written. It is fixed when a node takes the copy: a later change of the setting does not move it. Only a new session state makes a copy of the first round due sooner ("Re-seal" below); the sent time stays. The base key moves here from the queued row and is never read again from the session. A read that gives out the base key or compares it checks its canonical form first; the move that makes copies due early compares the raw bytes with a canonical key, so only the same canonical bytes match. The reads that give out none (the delivery state of a copy by its message id, what is left of an account, the history retention, the drop of a deleted conversation) apply every other rule of the layout and check no key: the check is a curve operation of about 32 microseconds and one page reads the records of up to 6 350 copies. A resend checks the keys of the due copies only; a due record whose key is not canonical is deleted there, like every record that breaks the layout. Never pruned: it ends only by a move of the state table |
| terminal record | `outbox.t.v1.<session address>.<message id>`: exactly 27 bytes, format `0x01`, id (16), state, reason, finish time (8); never a blob. Closed pairs: Sent `0x02 0x00`; Failed `0x03` with Expired `0x01`, Unreachable `0x02`, Unacknowledged `0x04` or Unanswered `0x05` (reason `0x03` is retired: a record that carries it is malformed); Dropped `0x04` with Revoked `0x01`, AccountSealed `0x02`, DeviceNotActive `0x03`, ContactGone `0x04`, HistoryGone `0x05`, OwnDeviceRemovedUnsent `0x06`, OwnDeviceRemovedQueued `0x07`, NetworkEndedUnsent `0x08` or NetworkEndedQueued `0x09`; Acknowledged `0x05 0x00` |

The sequence is assigned only inside the seal transaction (1 plus the largest of the address, 0 for none; `u64::MAX` is refused as
`SequenceExhausted`, never wrapped), so sequence order is ratchet order. Names are computed from typed parts and compared, never
parsed into a send target; the one part read back is the account, strict lower hex. A row is read only after its name is
recomputed from its value, its format, id, route, lengths and states are checked, and a value above the maximum length is refused
before a field is parsed. A malformed row is never sent: the drain deletes it. The identity of a copy is (address, message id),
which exists at most once over every q name, the s name and the t name. `state_of_copy` (one id) and `states_of_copies` (the ids of a history page) read the state of a copy by the id alone, over the names of every address, so a copy whose holder changed still reads as what ended it. The byte cap is a sum of stored value lengths read inside the commit
transaction (`sum_value_lengths`, ADR 0028 section 2.1), never an in-memory tally. A copy type has no `Debug`, `Display` or
`Serialize`; errors carry no name, address or blob; nothing is logged.

**How the caps and the delivery states are read.** The counts and the byte sum of a send and the delivery states of a history
page read the names of the outbox ranges, the stored length of each value and, for copies that await their acknowledgement or
are finished, small records of at most 332 and 27 bytes; the state of a queued or pending copy comes from its name (the kind letter of a
queued name) and no value of a queued or pending copy is read, so their cost grows with the rows of the ranges (bounded by the
count caps) and with the copies a page names (up to 127 for each row), and not with the queued bytes. They are derived from the rows: no counter and no index is stored. The records table has no rowid, so the b-tree that
holds a row holds its whole value, and a comparison of a key with a row whose value has overflow pages loads that row with
them; a range whose end the statement checks against each row (`name < ?2`) therefore loads every large queued copy it
crosses. A range is read as one walk of the primary key from its lower bound (`SELECT name, length(value) FROM records WHERE
name >= ?1 ORDER BY name`; `length()` of a blob reads no content), stopped in code at the first name outside the range:
`names_with_prefix` and `sum_value_lengths` of ADR 0028 section 2.1, still a range on the key with no `LIKE` or `substr`. The
delivery states of a page are one batched read, `states_of_copies`: one walk of each family (pending, queued, awaiting,
finished) for every id of the call, then one range read for each account that has awaiting or finished records among the ids,
from the first name found to the last. The names of a family start with the account, so the range holds rows of that account only
and at most what the caps let it hold; reading the records one by one would cost one statement for each copy, and 50 messages to a contact of 127 devices
name 6 350. Each id has the answer `state_of_copy` gives for it alone: a malformed record is the error of that id only, and a range that
does not read (a row in it fails its tag) is the error of every id whose record is in it. Measured on 250 queued copies of 4 KiB and 250 of 256 KiB
(release, the ignored test in `crates/store/src/outbox/read_cost_tests.rs`): the names of the queued range took 193 ms
with the range end checked against each row and 0.37 ms walked, the byte sum 199 ms and 0.61 ms, and 50 delivery states
read one by one 9.85 s, against 36 ms in one batch (the 50 ids were the 4 KiB copies). The cost of a page, a send and the check of
a message copy on the full profiles, at the default caps and at the range maxima, is in the table of ADR 0028 section 2.10, "Cost
of the whole open", whose threshold decides the maxima, in its order. The table also times the page of 50 messages whose sends list 127 copies each that a node took; one call asks for at most 100 ids,
the width of a page. A stored counter and id index was the alternative; it adds state that every writer of the four
ranges must keep in step and a fail-closed rule for a missing or disagreeing record, for calls the walk already keeps within
the threshold at the default caps.

**State table** (`pigeon_core::outbox::state`; the store enforces the same moves). Sent means a node took the `Put` or the intro
blob. A copy is queued as a text copy or as a control copy (its attempt byte); a text copy a node took is Sent and awaits its
acknowledgement (`AwaitingAck`, the s record), a control copy a node took is Sent and finished (the t record), and so is a text
copy a node took once this device was removed from its account or the use of its network ended here. The client shows both as sent.

| From | To | Trigger |
|---|---|---|
| none | Queued | the seal commits, inside the seal transaction with the session row; fresh message id, put-if-absent |
| none | Pending | the keep, of a send or of `keep_text` ("Pending" below), only for an accepted correspondent: one p row per device, with a fresh message id each, in the transaction that writes the history row of the text |
| Pending | Queued | the seal of the device commits (`Sealed`): in the transaction that stores its session row, the p row is deleted and the q row of the copy is written under the same message id, history index and enqueue time (attempt `0x01`). The move changes no count: the awaiting caps are read from the names of their ranges ("How the caps and the delivery states are read" above), and the byte cap is checked as one value replaced by another |
| Pending | Failed(Expired) | the age limit (7 days by default) counted from the enqueue time, checked before the send gate and before any node is asked, so a gate that never opens cannot keep a row for ever; an enqueue time beyond now plus the max delay ends it the same way |
| Pending | Dropped(ContactGone, DeviceNotActive, HistoryGone, Revoked, AccountSealed) | the account has no stored contact (also in the transaction that deletes the contact); the device id has no active holder at the address of the row; the history row of the text is gone (a conversation delete, also in its own transaction); the key is revoked; the account is sealed |
| Pending | Dropped(OwnDeviceRemovedUnsent) | this device learned that its own account removed it ("Drops" below) |
| Pending | Dropped(NetworkEndedUnsent) | the use of the network of the text ended on this device ("The end of the use of a network" below) |
| Queued | Queued | a retryable outcome (transport error, no node answered, an intro node that gave no ticket or had no room (rule 9), `QUOTA_EXCEEDED`, a full mailbox; on a `Put` copy every error but `DeviceNotActive` and a refused grant (rule 11)); only the in-memory backoff of the address moves |
| Queued | Queued | no node of the target took the copy: the address waits, the row is unchanged |
| Queued (control copy) | Sent | a node took it: one transaction deletes the q row and writes the t record |
| Queued (text copy) | Sent, awaiting its acknowledgement | a node took it: one transaction deletes the q row and writes the s record with the sent time |
| Sent, awaiting its acknowledgement | Acknowledged | an acknowledgement of its id opened on a session of exactly its address: one transaction deletes the s record and writes the t record `0x05 0x00` |
| Sent, awaiting (first round) | Queued (re-sealed round) | the network of the copy is drained, the copy is due, by its wait or early ("Re-seal" below), with no acknowledgement, and the own mailbox was read to empty ("The inbox comes first" below) and every check of "Re-seal" below passed: one transaction deletes the s record and writes the q row of the new seal (attempt `0x02`, the same message id and history index) with its session row. Once per text: a copy of the re-sealed round has no such move |
| Sent, awaiting (re-sealed round) | Sent, awaiting (re-sealed round) | a node took the new seal: the q row becomes an s record of attempt `0x02` |
| Sent, awaiting (first round) | Failed(Expired) | the text is past the age limit when the wait passes and the own mailbox was read to empty; no node but the own mailbox node is asked |
| Sent, awaiting | Failed(Unacknowledged) or Failed(Unanswered) | the re-sealed round got no acknowledgement within the wait too and the own mailbox was read to empty, or the queued room was full at the commit of the new seal. Unanswered only when the sender holds no received write grant of any device of the account in any network; a read that fails leaves the copy awaiting |
| Sent, awaiting | Dropped(Revoked, AccountSealed, DeviceNotActive, ContactGone, HistoryGone) | the triggers of the Queued rows below, applied to the s records of the same range, the deletion of the contact (ContactGone, in the transaction of the delete: the s record goes and the t record `0x04 0x04` is written) and the deletion of the conversation (HistoryGone) |
| Queued (re-sealed round) | Acknowledged | an acknowledgement of its id opened on a session of exactly its address: a node took the first copy of the text, so the receiver can acknowledge it while the new seal waits. One transaction deletes the q row and writes the t record `0x05 0x00`, and no later resend sends the new seal (a `Put` already under way may still go out once; the receiver shows the text once). A queued control copy and a queued first copy refuse it: no node took them |
| Queued (control copy, first round) | Failed(Expired) | the age limit, or an enqueue time beyond now plus the max delay; checked for every copy of the account at the start of every resend, before any node is asked, under every address |
| Queued (re-sealed round) | Failed(Expired) | the same limit, and the own mailbox was read to empty ("The inbox comes first" below); no node but the own mailbox node is asked. Until then the copy stays queued and is not sent |
| Queued | Failed(Unreachable) | an intro copy that every intro node of the target refused for its size or at the put, with no grant of its address held; or a control copy that starts no session and that no node took, one of them for want of a ticket or of room or all of them for good, while such a grant is held (rule 10); or a queued `Put` control copy whose grant counts as none (rule 11). A refused ticket, a full queue, a node that does not answer and a refusal by only some of the nodes end nothing |
| Queued | Queued (next route) | the route of the send moved on (a `Put` copy the node refused with `DENIED` after the recovery, replaced by the intro copy; an intro copy replaced by the copy of the next intro node; a waiting intro text that starts no session, replaced by the copy for the mailbox of a held grant (rule 10)): the copy of the next route keeps the message id, the attempt, the history index, the enqueue time and the sequence, so the text keeps its turn before the later ones, and replaces the old q row in the transaction that stores its session row, so the message keeps one live copy and no state ends. When that transaction fails, the old copy stays live |
| Queued | Dropped(Revoked) | the revocation of the key is learned, in the transaction that deletes its session rows (2.6.1; own devices in the own-list path) |
| Queued | Dropped(DeviceNotActive) | the active holder of the device id is not this address, or the id has no holder |
| Queued | Dropped(AccountSealed) | `drop_queued_for_account` in the seal transaction (see "What stays open", item 2) |
| Queued | Dropped(ContactGone) | the account of a queued copy has no stored contact and is not the own account, or the contact was deleted (`drop_for_deleted_contact_in`, in the transaction of the delete) |
| Queued (text copy) | Dropped(HistoryGone) | the conversation was deleted (`delete_conversation`, in its transaction): a control copy holds no text and stays |
| Queued (control copy, first round) | Dropped(OwnDeviceRemovedQueued) | this device learned that its own account removed it ("Drops" below) |
| Queued (re-sealed round) | Sent, finished | the same: a node took the first copy of the text |
| Sent, awaiting its acknowledgement | Sent, finished | the same: one transaction deletes the s record and writes the t record `0x02 0x00` |
| Queued (control copy, first round) | Dropped(NetworkEndedQueued) | the use of the network of the copy ended on this device |
| Queued (re-sealed round) | Sent, finished | the same: a node took the first copy of the text |
| Sent, awaiting its acknowledgement | Sent, finished | the same: one transaction deletes the s record and writes the t record `0x02 0x00` |
| terminal | deleted | retention passed, or the terminal cap reached (oldest finish time first) |

Forward only: Pending moves to Queued or to one terminal state, and nothing moves to Pending but the keep. Queued moves to one terminal state, or a text copy to the awaiting state and from there to Acknowledged or to
one terminal state (a copy of the re-sealed round also from Queued to Acknowledged); no terminal state moves on, and the one move from an s record back to a q row is the re-seal, once per
text (`reseal_in`, never a retry). A
crash after the node took a copy and before the Sent commit sends it once more; the receiver drops the replay
(`DuplicatedMessage`). The delivery is at least once.

**Drain rules** (`crates/sdk/src/messenger/send/outbox.rs`).
1. Copies of one address go lowest sequence first, and a later copy is not sent while an earlier one of the address is queued,
   because a `SignalMessage` that reaches the receiver before the `PreKeySignalMessage` is a permanent drop. A new send behind any
   queued copy of the address in its network queues too, and reports the real reason of the state it meets. A queued copy of another
   network is passed over, by a send as by a drain, and holds nothing back ("The network of a copy" below).
   A copy that waits for the inbox is passed over: it is not sent until the mailbox was read to empty, so nothing waits behind it,
   as nothing waits behind a copy that ended. A send reads no mailbox, so it passes every queued copy of the re-sealed round over.
   A target that names other nodes than the row does not hold the address back (rule 6).
   Each look for the head of a queue reads the values of the copies it passes over, at most the queued bytes of the address (32 MiB
   in all).
2. The backoff is per address and network, and in memory: a failure in one network never delays, and so never shows in, another. At every open every address with queued copies is due, so a reopen after a kill sends
   the copy once. The count of failures starts again only when nothing is left to send to the address in that network. A node that
   takes some copies and refuses the next is at its limit, and each refused ticket shows an intro node the account and the device
   asked for, so copies that went out do not shorten the wait (16 min at most).
3. A drain send is a send: rule R4 of ADR 0011 applies. The first send per address after each open runs the R3 fetch, so a
   restored profile learns revocations and drops the copies of a revoked key before sending any.
4. The target is never read from the store. The drain takes the stored contact (the own list for own devices), the active holder
   of the device id and `SessionRecordAddress::of(holder)`, and sends only the q rows under exactly that address; one holder rule
   serves the drain and the drop of a changed holder. A new holder of a reused id has another key, so another address, and gets no
   old copy.
5. The send gate runs again before each send: a contact with a marked identity change keeps its copies queued until it is resolved
   or they expire.
6. A route-`0x02` copy is offered to the intro nodes of the target, the same bytes to each: first to the custodian named in its row
   when the target names it, then to the others in the order of the card, until one takes it. A node the target does not name is
   never asked. The bytes are bound to the device and its session, not to a node: the private prekeys are held by the device, and
   each attempt takes its own ticket at the node it asks. The drain never seals a queued route-`0x02` copy again for another node, so a
   changed card costs no ratchet step and no prekey. It seals a text that has a copy again in three cases only: for the mailbox of a
   grant (rule 10); for the intro queue when the grant of its `Put` copy is withheld or was refused, once for each intro node it asks
   (rule 11 and section 2.16.1, item 1); and the new seal of "Re-seal" below. A node that does not answer passes the copy to the next
   one; when none takes it the copy stays queued, the address waits once, and the age limit still counts from the first enqueue.
   Who learns what: a node that gives no ticket gets no byte, but it learns the account id and the device id asked for, the IP address
   of this device and the time of each attempt. All the nodes of the target can learn this, until the copy goes or ends (7 days at
   most). A node that takes the bytes can see a one-time prekey id that is not of its own pool. A copy that starts a session and
   whose `Put` was `DENIED` goes with the same bytes to the intro nodes, so the node of the mailbox and an intro node that compare
   them can link the mailbox id to the account and the device. Two nodes that both hold the bytes can tell
   that they are one message, which the sender and the session key in the clear header show as well; the receiver shows it once. A
   text queued behind an intro copy is sealed with the first node, in the same order, that gives a bundle. When the route of a send
   moves on, the next route seals a new copy that takes the place of the old one under the same id, in the transaction that stores
   it, never before. A route-`0x01` copy goes only to the node of the grant held for the address (section 2.16.1, item 1), read at
   every attempt: a copy whose address holds no grant (any longer) leaves it queued and sends nothing.
7. Retries go through the serial transport; no parallel burst.
8. The pending rows are settled before the queued copies of their address are sent ("Pending" below).
9. No ticket and no room end nothing. An intro node that gives no ticket, or has no room in the queue, leaves the copy queued, at
   the first send as in the drain. The node gives one `DENIED` for a spent limiter, a device it does not serve, an unknown account
   and a revoked key, so the sender cannot know that the refusal is for good: it shows the copy as waiting, as for a node that does
   not answer, and never says why. A send asks each intro node of the target once, in the order of the card; each further node gets a
   new seal under the same id, and the copy stays bound to the last node it was sealed for. A node that refuses the blob for good
   (its size, or the put) does not stop this either: the next node is asked. In a send as in the drain, a copy ends as refused only
   when every intro node of the target refused it for good; while one of them gave no ticket, had no room, did not answer or refused
   the fetch of the bundle, the copy waits. The run that makes a new seal ("Re-seal" below) then offers it once more to each node
   (rule 6), with the queue of the address. A refused
   `ReserveIntro` takes no ticket from any bucket (section 2.7.1); a full queue has spent one. The wait of rule 2 is the only
   pause: the longest one, 16 min, is shorter than the 30 min in which an empty bucket of a requester and a device fills again, so
   no ticket is lost by waiting. The age limit ends the copy.
10. A grant goes first. A queued route-`0x02` copy that starts a session is offered as a `Put` with the grant held for its address,
    in the network of the copy, before an intro node is asked, with the same bytes: a message that starts a session has one size and
    is read the same from the mailbox and from the intro queue. So a contact that answers gets the waiting texts at once, in order,
    and a full intro queue does not hold a conversation that a grant serves. A text sent behind such a copy is sealed for the `Put`.
    A grant that is withheld (section 2.16.1, item 1) counts as none. A `DENIED` that stays after the recovery sends the copy to the
    intro nodes (rule 6); any other failure leaves it queued. A copy that starts no session never goes this way, because its padding
    is the one of the intro queue and the receiver refuses it from the mailbox: it is offered to the intro nodes. When no node takes
    it, and one of them gave no ticket or had no room or all of them refused it for good, while a grant is held, a text is sealed once
    more, for the mailbox of that grant, under its id and in its place in the queue, and a control copy ends as
    `Failed(Unreachable)`. The text is a `Put` copy from then on: a later refusal of an intro node seals nothing again. When the
    nodes only did not answer, the copy waits.
11. A grant that a node refused with `DENIED` after the recovery of section 2.15, or whose address the dial filter of this device
    refuses, counts as no grant until its mailbox, its version or its node changes or the profile is opened again: a control copy
    ends, a text goes once through the intro queue under its id, and no copy waits behind it. The refusal is kept in memory only, the
    last one of each contact device and network, that is, by who gave the grant and never by the mailbox id. All the contacts of a
    device hold the same mailbox id, and nothing proves that a granted mailbox belongs to the sender: a contact could grant the
    mailbox of another one with a wrong key, and the good grant of that other contact would count as refused. After an open the grant
    is tried once more. In each open, and again for each changed grant, the text at the head costs at most four seals: one for the
    mailbox, and after the `DENIED` one for each intro node it asks (at most three). A text that starts a session costs no seal for
    the mailbox, because the same bytes go there. After the refusal the row is an intro copy, which is only offered.

**The network of a copy.** A message is sent in one network and never leaves it. The nodes of another network must not learn that
this device has a message for a contact, when it was sent or that it waits, so every live row names the network of its send (the q,
p, s and u rows, and the owed form of a seen message id for the text it acknowledges), and a drain is of one network. The drain, or a
send, in network B does this with what belongs to network A:

| Row of network A | In a drain or a send of network B |
|---|---|
| unsent text | nothing: `send_unsent` sends it in A, and refuses a receiver of another network |
| pending text | stays kept: no bundle is asked for and no seal is made, and it does not hold a text of B back. Its age limit and the loss of its history row end it |
| queued copy | passed over: it is not offered to a grant or to an intro node, it holds no copy of B back, and a new copy of B never takes its route. Its age limit ends it; one of the re-sealed round only with the empty read below |
| awaiting record | it is not sealed again, and its due time makes the drain read no mailbox. Its age limit and the end of its re-sealed round end it, by the empty reads already recorded |
| owed acknowledgement | stays owed: none is sealed or queued. The entry of a device that was replaced settles, with nothing sent |

The local ends of the state table that rest on the contact, the device, the history or the removal of this device apply in every
network. The re-seal and the copy of the next route stay in the network of the copy they replace: the store refuses a new seal that
names another one (`CopyInvalid`). `Messenger::send`, `send_unsent`, `accept` and `resend_queued` refuse a receiver that reads
another network than the one of the call (`SdkError::ReceiverOfAnotherNetwork`) before any node is asked: a read that such a call
makes of the own mailbox, or an acknowledgement it settles, would show the traffic of one network at a node of the other.

When network A is never drained again, its copies are counted in `to_send`, `awaiting_ack` and, past their limit with no empty
read, `waiting_for_inbox` of every resend. A copy that no node took ends at its age limit. A copy that a node took, or that was
sealed again, ends only once the mailbox of A was read to empty in the same process; when that mailbox is never read again it
keeps its state until the use of A ends on this device ("The end of the use of a network" below; pin of the state before that end:
`what_is_left_of_a_network_keeps_its_state_until_its_mailbox_is_read`). One thing stays shared between the networks: the session with a contact device is one
for all of them, so somebody who runs a node in both can link the two by the clear header of the blobs. Pins:
`crates/sdk/src/profile/sessions/first_message/tests/sessions/reseal/other_network.rs` and `other_network/`, and
`an_unsent_text_of_one_network_with_a_receiver_of_another_is_refused_with_no_request` (`.../sessions/unsent_sends/refused.rs`).

Pins of rules 6 and 9 to 11: `waiting_copy.rs`, `refused_ticket.rs` and `refused_grant.rs` in
`crates/sdk/src/profile/sessions/first_message/tests/sessions/`, and on real nodes `replaced_card.rs`, `refused_ticket.rs` and
`dead_grant.rs` in `crates/libp2p-client/tests/it/send/`.

**Drops.** A revocation drops every q row of the key under every device id (a range on `outbox.q.v1.<key prefix>`), inside the
transaction that stores the list and deletes the session rows, and in the sweep there, which runs before the first use of a
queued copy of that account in an open (ADR 0011 section 2.6 point 6.5). A drop by account is
`drop_queued_for_account(&Transaction, &AccountId)`, a range of `outbox.q.v1.<account hex>.`, which opens no transaction. The delete of a
contact is `drop_for_deleted_contact_in(&Transaction, ...)`: that drop with `ContactGone`, and the same range logic over
`outbox.s.v1.<account hex>.`, one t record per canonical s name. Every drop
and every finish takes the closed reason (the drop of a removed device takes none: its rows end each in its own way) and the
injected `now`, lists the q names, deletes the range, writes one t record per canonical name and prunes the terminal records
only above their cap; a malformed row is deleted with no t record. A drop removes the blob in the same transaction, so the
ciphertext of a revoked device is not kept at rest. The same drops end the awaiting records of
the same names (a revoked key, a sealed account, a holder that changed, a contact that is gone), and the deletion of a conversation
ends every text copy of the account, queued or awaiting, as `HistoryGone` in its own transaction, so a history index that restarts
at 0 is never read for a copy of the old conversation; a control copy holds no text and stays. Expiry is the same range logic over the account
range (`expire_account_in`), run before the contact is looked up, so the copies to a contact whose nodes are gone still end. It
ends the copies of every network, and deletes a row that is not canonical, which has no age and no network, with no t record. It
runs once more after the look at the own mailbox when a copy of the re-sealed round is queued.
The drop ranges above cover the p rows of their names too (`outbox.p.v1.`), and the deletion of a conversation ends them as
`HistoryGone`. A p row is not in the range of `expire_account_in`, which reads q only: it ages out by the verdict of the
Pending pass ("Pending" below). A device that learns that its own account removed it ends every pending row, queued copy and
awaiting record of the profile in the transaction that stores what it learned (`drop_every_copy_in`, the trigger
`OwnDeviceRemoved`; the history rows stay): none of them can be sent from a removed device.
An unsent text stays, because it is no copy; `send_unsent` refuses it there. The deletion of a conversation removes the unsent texts of its account.
Each copy ends as what this device knows of
it. A pending text ends as `Dropped(OwnDeviceRemovedUnsent)`: it was never sealed, so no node ever had it. A queued control copy or
first copy ends as `Dropped(OwnDeviceRemovedQueued)`: no node said that it took the copy, and one may have, because an answer can be
lost, or can come after the removal, when it moves nothing. A copy that a node took ends as `Sent`, and so does a queued copy of the
re-sealed round, whose first copy a node took: the text may still arrive, no acknowledgement is waited for, and one that comes later
changes nothing. `Revoked` is never written for this: it says that the key of the device a copy was for was revoked. A send that
is under way commits nothing after that: the keep reads the removal in its own transaction, and a seal takes the permit of the
device key, which refuses a removed device, right before it signs.

**The end of the use of a network.** `Handle::end_network` ends the use of one network on this device in one transaction and asks
no node. The mailbox record moves to `mailbox.rest.v1.<network id, hex>` with the same bytes; the write keys, the registered records
and the admission tokens of the network are deleted. Unsent texts of the network are deleted. A kept text ends as
`Dropped(NetworkEndedUnsent)`: no node ever had it. A queued control copy or first copy ends as `Dropped(NetworkEndedQueued)`: no
node said that it took the copy, and one may have. A copy that a node took, and a queued copy of the re-sealed round, end as `Sent`.
An owed acknowledgement is no longer owed, and its message id stays, so a text is not shown twice. No row of another network
changes, except that the cap of finished records applies as after every drop. Contacts, history, sessions, received grants and the
known nodes of the network stay. Work that began before the end is refused with `SdkError::NetworkNotInUse`: the transaction of each
write checks that the use it began with still lasts, and so does the step before each connection and each request. One that is on its
way when the use ends is not called back. While a revocation has not reached the network, the call is refused with
`SdkError::RevocationWaits`, unless the caller says to go on; the record of that revocation stays in both cases. A record of the
waiting networks that does not decode counts as a revocation that waits.

`Handle::use_network_again` takes the resting mailbox back at the next registration version with a new write key, and writes down
who is to be told, in one transaction. The mailbox keeps its key because a contact refuses a grant for another mailbox of the same
device and network (section 2.5.3, rule 2): with a new mailbox it would go on writing to the old one. `publish_inbox` refuses a
network whose use ended, so opening a program never undoes the end. Neither does `Profile::join_network`, nor an `IdentityDoc` in which
another device lists the network: both change the networks of the account, not their use on this device.

Nodes and contacts are not told. The account still lists the network, the node keeps the mailbox and its registration without a time
limit (section 8, O3), the prekey bundle stays served, a first message waits at most 30 days, and a username entry ends 90 days
after it was signed. The text of a contact for this device reads as sent there and ends as not acknowledged; the other devices of
the account receive it.

**Acknowledgement** (`crates/proto/src/payload_envelope.rs`, `crates/core/src/payload.rs`,
`crates/sdk/src/profile/sessions/delivery_ack.rs`, `crates/sdk/src/messenger/receiver/ack.rs`). It travels inside the session
encryption, in the payload envelope (ADR 0012 row V21):

| Entry | Kind | Body |
|---|---|---|
| message id | `0x0E` | exactly 16 bytes: the id of the copy (ADR 0013 row 35); every 16-byte value is canonical |
| delivery acknowledgement | `0x0F` | exactly 16 bytes: the id of the copy it acknowledges |
| sender time | `0x10` | exactly 8 bytes: the milliseconds since 1970 UTC at which the text was sent, a `u64` in big-endian; every 8-byte value is canonical here, and its range is a rule of `pigeon-core` |

Any other body length of these kinds is refused by the strict reader before the body is read
(`PayloadEnvelopeError::BodyLengthNotFixed`); a second sender time is `KindOutOfOrder`. The composition rule, read in
`pigeon_core::payload` beside the rule of kind `0x0D`: a payload carries a text if and only if it carries exactly one message id
(`TextWithoutMessageId`, `MessageIdWithoutText`) and exactly one sender time (`TextWithoutSenderTime`, `SenderTimeWithoutText`),
checked in that order; an acknowledgement goes alone or beside a text with its id and time, never beside a grant or the own-device
grant batch (`AckBesideControl`); a grant-only answer carries no id and no time. The sender checks the same rule on the plan of its
envelope (`OutgoingPayload::envelope_length`), so a payload the reader would refuse is never built. The time is the one `time_ms`
of the history row of the send: every copy of the send carries it (each device copy, the new seal of a copy, the copy of the next
route). The receiver never displays it and keeps it only in its seen message ids, for the eviction watermark ("Seen message ids
(receiver)" below). An acknowledgement-only payload is padded as every payload of its size
class. The id and time entries count in the room of a text: `MAX_TEXT_BYTES` is 60 000 (section
2.5.3, "Text body").

- **Acknowledged means stored.** An acknowledgement says that this device stored the text: its history row committed in the
  transaction that recorded its id, or it was stored with its message request and moved to the history when the user
  accepted. It does not say that the user read it or that the row still exists. A text handed out with no sender, a text the
  history refused and a text over the bound of its request are acknowledged by nobody; each blob of them is shown at most once,
  so a text may show twice (first copy and one new seal). An id is written only in the transaction that writes a text row.
  A text whose row the history refuses (the conversation is full, the
  profile is full, the history is damaged or the store cannot write it) is still handed out once, marked as not saved, with
  no acknowledgement and no record of its id: nothing is deleted to make room and nothing is kept at the node. The sender
  seals the copy again once after its wait; the new seal is a miss, so it is stored and acknowledged once there is room, and
  otherwise the text is shown a second time, stays unacknowledged and the copy ends as `Failed(Unacknowledged)` at its
  sender. The cost is stated: while the history stays full, a text may be shown twice. A text of an accepted correspondent
  whose device no list confirmed in this open waits at the node, unopened, while no node answers the fetch of that list, and
  is stored and acknowledged once a list confirms the device; when the wait ends without one (10 minutes by default) or a node
  answers with no usable list, the text is handed out once with no sender, no row, no id and no acknowledgement (ADR 0002
  section 2.10, R7). Pins: `a_text_of_a_sender_no_list_confirmed_in_this_open_has_no_row_no_id_and_no_acknowledgement`,
  `a_text_whose_list_is_not_served_twice_waits_and_is_stored_and_named_at_the_third_try`, against the real node
  `the_first_text_after_an_open_is_stored_and_acknowledged_once` and
  `a_text_whose_list_is_withheld_is_never_acknowledged_and_ends_as_failed`
  (`crates/libp2p-client/tests/it/send/list_hold.rs`); `a_text_received_at_a_bound_is_handed_out_once_not_stored_not_acknowledged_and_its_id_is_not_recorded`,
  `the_second_copy_of_a_lost_text_is_stored_and_acknowledged_once_there_is_room` and
  `a_crash_between_the_ratchet_step_and_the_history_row_acknowledges_nothing_and_the_second_copy_recovers_the_text`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/`, `history.rs` and `stored_ack.rs`), and
  `the_second_copy_of_a_text_the_full_history_refused_is_stored_and_acknowledged_once_there_is_room` against the real node
  (`crates/libp2p-client/tests/it/send/stored_ack.rs`).
- The receiver queues one acknowledgement-only copy for each text of an accepted correspondent's device it stores, after the receive commit and the receive-side R3 of that blob: sealed on the session
  stored for that device (never on a new state, no bundle is fetched), queued as a control copy in the commit of its session row, by a `Put` only, into the sender device's
  mailbox in the network the text came in. With no grant of that mailbox held, nothing is queued. Its first try waits the
  jittered first delay of the values above (`UniformUse::OutboxRetryJitter`, ADR 0013 row 36), so the moment a text is read is
  not the moment of the `Put`. A later copy to the same device (a reply, a grant-only answer) goes behind it in the queue of
  that device, so a held acknowledgement goes at once ahead of it: the sender learns only that the text was stored before
  that send, which the send itself already shows. (The acknowledgement goes to the node of the grant held: section 2.16.1, item 5.) It is queued only while the queued copies are fewer than half the total
  cap (the values above); otherwise it is owed, never dropped: the id is stored in the owed form and settles later
  ("Seen message ids (receiver)", below).
- A copy of a text whose id the receiver showed before (a re-seal, or the original arriving after it) is not shown. When it comes
  from an accepted correspondent's device and the id is stored in the shown form, the receiver queues one more
  acknowledgement-only copy for it, in the same way: the sender sealed again because no acknowledgement reached it, and without
  this one the re-seal would end as `Unacknowledged` though the text was delivered. That is one acknowledgement for each copy that
  decrypts, at most two for an id, because the session refuses to decrypt one ciphertext twice. An id stored in the owed form
  is acknowledged by nothing more than its settling.
- A message request (an intro message of a sender that is not an accepted correspondent) is acknowledged by nothing before the
  user accepts it: an automatic acknowledgement would tell an unknown sender that the address is live and when it was online.
  The id of its text is stored in the owed form in the transaction that stores the text with its request, the one of the ratchet
  step, so an acknowledgement at the acceptance always stands for a stored text. A text over the bound of its request is not
  stored and has no entry: that copy is never acknowledged.
- An acknowledgement read in a message of a contact's device ends only the copy of its id that awaits it, or that was sealed again
  and is still queued, under the session address of that device. An acknowledgement that is unknown, repeated, of another address,
  of a queued copy that no node took, of a finished copy, or that arrives after the copy failed changes nothing, and it is never shown or written to the history. A message of the own account
  that carries one is refused whole: the kind rule of the core inbox (ADR 0025 section 9.11, "Kind") allows a payload from the
  own account only as exactly one own-device grant batch, so a message with any other entry is refused with
  `PayloadEnvelopeError::OwnPayloadNotGrantBatch` before anything is stored, and no copy changes state. Pins:
  `a_first_message_of_a_sibling_that_carries_an_acknowledgement_is_refused_whole` and
  `an_established_message_of_a_sibling_that_carries_an_acknowledgement_is_refused_whole`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/own_acknowledgement.rs`).

**The work after an open (receiver)** (`crates/sdk/src/messenger/receiver/after_open.rs`, which holds the state table). A
message that was opened, and the day, set off work that asks a node: the list of the sender, the own list, the receive-side R3
of a grant, the answer to a first message, the acknowledgement, and the prekey step (ADR 0014 section 2.6.1). The program waits
for the inbox in short windows, and on a slow line no answer comes in one. So the work is kept in the receiver and goes on over
the calls:

- **Only the request goes on.** The work starts again from its first check at each call, so a removed device, a deleted
  contact and a changed trust are read again each time, and no permit is kept. A call that is dropped leaves the request that
  is out with the connection (section 2.14, "A read that outlives its call"), and the same request is not sent twice.
- **Order.** One work at a time asks. A list that a held message waits for comes first, then the own list, then what the opened
  messages owe, oldest first, then the prekey step. For one message: its grant, its answer, its acknowledgement. A message whose
  work began is not interrupted by the list of another one.
- **Limits.** A request has 30 s from its sending, a work 120 s from its first request. The prekey step has
  four requests at most (the bundle, the batch that was kept, a new one, and one more after a `STALE`), and one or two more after a
  lost connection (in a private network again for each connection that is lost between two calls); what does not fit in the 120 s is left to the next step. An answer that nobody took for 60 s is thrown
  away and asked for again. One that no work waits for any more is thrown away. The answer to a publication of the prekey step is
  kept until the 120 s of the step are over, for it says what became of those bytes; after that the next step sends the same bytes
  as a resend. When nobody looked for 60 s, because the computer slept for example, the time of
  the fetch of a list begins again, for its limit is meant for a node and not for a sleep. An opened message is handed out 2 s after its open at the latest, and the work goes on behind it. At
  most 64 messages wait with their work, one page of a read; with more, a grant and an answer are dropped and the
  acknowledgement stays owed. One round of the inbox gives the work 323 turns at most (a round that goes on over several calls gives them anew in each call), enough for all of that at one time; what is left
  waits as it is for the next round.
- **What is lost, and when.** No answer in its time: the list of a sender counts as a failed fetch (ADR 0002 section 2.10), the
  one try of the own list is spent, a grant is dropped, the acknowledgement stays owed, and the prekey step comes
  again after 1 hour. An answer that the node refused, or for which a request got no answer, is written down: the device is told
  by the fan-out (section 2.7.1). One that reaches the 120 s of its work is dropped as a grant is, with nothing written and its
  turn not spent. A receiver that is closed loses a grant and an answer that wait, and the next first message of that device
  brings another one; it loses no text, no acknowledgement and no key.
- **What must not happen twice.** An answer is sealed once and the same bytes are delivered until the node said that it stored
  them, because each seal moves the session on. The acknowledgement of a copy that was shown before is written as owed before
  anything is waited for, and the commit that queues it settles it.
- **The own list** is fetched once in an open for a message of a linked device that the held list does not name. Until that fetch
  has an end the message is refused for a local cause and stays at the node; only after it is the refusal final.
- **The secret.** A held grant carries a write key of another device. It waits in memory for its work for 120 s after its turn
  began at most, is never copied, logged or written before it is kept, and is wiped when it is dropped.

**Seen message ids (receiver)** (`crates/store/src/seen_messages.rs` and `seen_messages/`, the rules in
`crates/core/src/seen_messages.rs`, the receive path in `crates/sdk/src/profile/sessions/owed_acks.rs`, the expiry sweep state in `seen_sweep.rs`). A text is shown once, by
its message id (the `0x0E` entry above), whichever copy of it arrives first: the original after its re-seal, a re-seal after an
original the receiver already opened, or a message request read and not yet accepted that is sealed again.

- **Scope.** The key is the pair (the sender account of the bound record, the message id). The account is the account of the
  stored record the session is bound to, never the clear header (a text whose sender is not confirmed is keyed the same way), so
  the same id from another account never matches and no account can suppress an id of another. A payload with no text has no id
  and never enters the set.
- **Records.** The prefix `seen-message.` is reserved: the generic writers of the store refuse it and only this module writes it.
  Names are computed from values in fixed-width lower-case hex (`seen-message.v1.s.<account 64 hex>.<id 32 hex>` and `.o.` for the
  two forms, `seen-message.v1.n.<account 64 hex>` and `seen-message.v1.total`, and for the eviction watermark
  `seen-message.v1.w.<account 64 hex>`, `seen-message.v1.g` and `seen-message.v1.wn`); a name is read back only through a parse that
  recomputes the name from the account and id it carries and compares it with the stored one, so one record has one name. Values
  are exactly the sizes below; any other length, format byte or count is `SeenMessageMalformed`. The entries `s` and `o` carry
  the sender time of the copy, with format byte `0x02` for `s` and `0x03` for `o`; an entry of any other format is malformed: nothing
  reads it and nothing migrates it. The counts and the watermark records have format byte `0x01`.

  | Record | Value | Bytes |
  |---|---|---|
  | `s`, shown | format `0x02`, first-seen unix seconds `u64` big endian (the injected wall clock), sender time `u64` in unix milliseconds | 17 |
  | `o`, acknowledgement owed | format `0x03`, first-seen `u64`, sender time `u64`, key hash of the sender device (32), device id (1, 1 to 127), length (1, 1 to 255) and the id of the network the copy came in | 52 to 306 |
  | `n`, entries of one account | format, count `u16` big endian, 1 to 4 096 (0 is no record) | 3 |
  | `total`, entries of the set | format, count `u32` big endian, 1 to 65 536 (0 is no record) | 5 |
  | `w`, eviction watermark of one sender account | format, `M` `u64` in unix milliseconds, never 0 | 9 |
  | `g`, floor of the set | format, `G` `u64` in unix milliseconds, never 0 | 9 |
  | `wn`, watermarks held | format, count `u32` big endian, 1 to 65 536 (0 is no record) | 5 |

  An id has one record, in one form: an id found in both forms is `SeenMessageMalformed`. A reader never reads damage as "not
  seen": the transaction rolls back and the blob is kept and opens again once the row is repaired (a local cause, Retryable in the
  table of `refusal.rs`). A range read of the set deletes an entry that is not exactly what the module writes, and in the
  same transaction raises `G` to the repaired mark (the clock plus one hour), because the id that entry held may have been shown. A
  mark is never deleted or lowered for being damaged: the first transaction of a sweep rewrites a `g` or a `w` that does not read
  back as the repaired mark, before the expiry, so a damaged mark cannot stop it; a range read outside the sweep skips a damaged
  `w` and counts it in `wn`, and a row whose name is none that the module writes is deleted. What the lost record could have
  covered stays covered, at the cost of refusing the copies up to the repaired mark, visible at their senders; nothing is shown
  twice. A count that is missing or damaged is rebuilt from the rows in the same transaction; an insert trusts a count that reads
  back and the sweep checks it against the rows.
  The two forms exist so that settling owed acknowledgements reads only owed names and never the values of the whole set; the
  counts exist so that an insert reads two records and never counts a range.
- **Check order.** After the payload opened and before any write that shows it, in the transaction of the ratchet step (for a
  first message, the transaction that stores the contact, the spent one-time prekey, the seen base key and the session), in this
  order: (1) a sender time above the clock of the profile plus one hour is refused as `SenderTimeAhead`, reading nothing from the
  store; (2) two point reads (`s` and `o`), always both: a **hit** is a duplicate (below); (3) on a **miss**, two point reads (`w`
  of the sender account and `g`): a sender time at or below the larger of the two is refused as `AtOrBelowWatermark`; an absent
  record is no mark, so a sender time of 0 is admitted when no mark is held. The clock is the wall clock of the profile
  (`unix_millis`, the clock that stamps the history time); a clock before 1970 at the verdict is a local cause, so the
  transaction rolls back and the blob is kept. A damaged `w` or `g` is `SeenMessageMalformed` like a damaged entry. A **miss**
  that passes both checks goes on as a normal receive; the entry is added put-if-absent in the
  transaction of the history row, or in a transaction of its own for a payload that has no row (a message of a sender that is not
  confirmed), so every text that is stored or has no row has its id in the set, with one exception: when the history row does
  not commit after the ratchet step committed (the history refuses it as full or damaged, or the store cannot write: an I/O
  error, a full disk; or a clock before 1970 at the entry), the text is still shown, marked as not saved, with its id
  unrecorded (`IdState::Unrecorded`), and is not acknowledged, because withholding it would lose a text whose ratchet step is
  stored and an acknowledgement would tell the sender that a text arrived which the device does not hold. The sender gets no
  acknowledgement and seals the copy again once after its wait; that seal is a miss, so the text is stored and acknowledged
  once there is room, and otherwise it shows once more, at most one more display for each text (one re-seal for each text).
  A crash between the commit of the ratchet step and the history row is the same case: no id, no acknowledgement, and the
  second copy recovers the text. Pin: `a_text_whose_id_cannot_be_recorded_is_still_shown_and_acknowledged_by_nobody`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/seen_messages.rs`). That insert reads `w` and `g` again with
  the entry: a copy that a cap eviction of another receiver of the profile covered between the two transactions is a duplicate
  there, not shown and not acknowledged. **Every text that passes every receive check is first stored in the owed form `o`**, from
  the mailbox or from the intro queue, whether its sender is an accepted correspondent or not, and also when the accepted state of
  the sender cannot be read: acceptance, not the carrier, decides whether an acknowledgement is ever sent, and `s` would lose it.
  The entry turns into `s` only when its acknowledgement was queued (by the receive or by a settle) or when a settle found that
  the device that sent it was revoked or replaced. A **hit** is not shown: the
  transaction commits what the open itself wrote (the session row, and for a first message the contact records the message
  carried, the seen base key and the spent one-time prekey) and nothing else; no history row, grant or seen record is written. The
  commit is the point: left uncommitted, the used message key would stay derivable (forward secrecy), a one-time prekey would stay
  unspent, and the new state of a re-seal that the sender continues on would be lost; committed, a replay of the same blob is
  refused by the session. The blob is then confirmed as a PERMANENT refusal (`ReceiveError::AlreadyShown`), like any blob that can
  never open. **One exception, the first message of an account that has no request and no correspondent record** (a stranger
  whose request was evicted or deleted, or a new one): a hit, or a sender-time refusal, rolls back the whole commit of the step,
  so no request, session, base key list or contact is built from a text that was already shown, and the blob is confirmed as
  the same permanent refusal with no acknowledgement. A first message
  of such an account that carries no text (a grant-only message) is refused the same way, and nothing of it is stored
  (`ReceiveError::RequestWithoutText`, section 2.7). Two
  consequences are accepted. A text refused for a sender time ahead of the clock leaves nothing for such an account, so a node
  that kept the blob can deliver it again later, and it then shows once, for the first time. And a copy of such a message on a
  one-time prekey that is refused costs one open and one rebuild of the inbox at each delivery, because the refusal spends
  nothing; the cost is bounded by the intro queue and read-window limits, and the prekey stays held until it is used or wiped.
- **The sender-time refusals.** Both refusals are handled like a hit as far as the store goes: the transaction commits what the
  open itself wrote (the session row, and for a first message the contact records the message carried, the seen base key and the
  spent one-time prekey) and nothing else (no history row, grant or seen record), and the blob is confirmed as a PERMANENT
  refusal (`ReceiveError::SenderTimeAhead`, `ReceiveError::AtOrBelowWatermark`), so it leaves the mailbox and never wedges the
  read window of the intro queue (section 2.7.1). **They are never acknowledged**, unlike a hit: an acknowledgement says "shown on
  this device", and a refusal by the watermark cannot tell a replay of a copy that was shown from a late copy that never was;
  acknowledging the second would turn a visible failure into a silent loss. Unacknowledged, the sender seals the copy again
  once after its wait, the new seal carries the same id and the same time and is refused again, and the copy ends as
  `Failed(Unacknowledged)` at its sender, who sees it and sends the text again by hand (the new history time is above the
  watermark). A real replay needs no acknowledgement: its id was acknowledged when it was shown, or its entry left long ago.
  The reason of a refusal is the only thing reported: no account, id, time or text goes to a log or an error. For the first message
  of an account with no request, a refusal stores nothing at all (the exception of the hit above).
- **The eviction watermark.** A copy whose id left the set shows a second time unless the receiver remembers how new the entries
  it gave up were. Every copy of one message carries one sender time (the history time of the send), so the receiver keeps, for
  each sender account, the watermark `M`: the largest sender time of an entry that a cap gave up; and for the set the floor `G`:
  the largest sender time of an entry that expired or of a watermark that was folded. The threshold of an account is the larger
  of its `M` and `G`; a copy at or below it is refused (check order above). **Advance.** The eviction of a cap (the sender cap
  or the fair share of the total, an `s` or an `o`) raises `M` of the account to the sender time of the entry it gave up, when
  that is above the threshold, in the transaction of the eviction, so a miss always sees the raised mark. The expiry of an entry
  raises `G` in the transaction of its sweep chunk. Neither goes down and neither is ever 0. **Fold.** The sweep folds every `w`
  with `M` plus 90 days at or below `now` into `G` and deletes every `w` at or below `G`, in transactions of at most 100; the insert of
  watermark number 65 537 folds the 4 096 smallest (ties by name) into `G` in its own transaction, so at most 65 536 are held. No
  history delete, no removal of a contact and no revocation touches `w`, `g` or `wn`. **The ahead limit.** Nothing above the
  clock plus one hour enters the set, so a mark is at most the largest first-seen time of an entry plus one hour: a sender, or a
  stolen device of its account, cannot raise a mark beyond that, and can make only its own later texts at most an hour newer
  than its evicted ones refused, visible at the sender. One hour derives from the clocks: two honest devices that each write
  through the mailbox node of the receiver meet its write window of 300 seconds, so they differ by at most 600 seconds plus the skew
  of the node; one hour is the largest clock skew any rule of Pigeon accepts (the skew range of the directory), six times that sum.
  **The bound of the watermarks.** At most 65 536 watermarks are held, so a flood of message requests from more than 65 536 distinct
  sender accounts that each lose an entry to a cap within 90 days fills the set; each fold then raises `G` to the 4 096th smallest
  watermark, at most the clock plus one hour, and this receiver refuses every sender's texts up to that value and every delayed copy
  older than it, visible at the senders; nothing is shown twice. The bound is that cap and the one-hour limit; one account alone
  cannot affect another. A receiver clock set back refuses texts until it is fixed, and one that jumps forward expires entries and refuses the copies in
  flight, both visible at their senders; neither shows a text twice. What is not covered is the rollback of the whole profile to
  an older file (ADR 0002 R7).
- **Caps.** At most 4 096 entries for one sender account and 65 536 in all. The total is 2^16, at least the 64 839 rows that a full
  history of one-byte texts holds at its profile bound (ADR 0028 section 2.10), so a full history keeps every id it shows; the
  sender cap is the default `awaiting_per_account` of the outbox and a sixteenth of the total, and it covers a miss that would
  need more than 4 096 newer ids of one account between the first display and its re-seal (585 ids a day at the widest re-seal
  wait of 7 days, 1 365 a day at 72 hours). An insert at a cap is never refused: a refused blob would stay in the oldest read
  window of the intro queue and wedge every request behind it (section 2.7.1). At the sender cap the sender gives up its oldest shown
  entry, else its oldest owed one (first-seen, then name); at the total, the same order from the account that holds the most
  (a tie goes to the lowest account, so the choice reads no row of the tied accounts), so one account never loses an entry to an
  account that holds fewer. The
  cost of a range of at most 4 096 values is paid by the sender's own authenticated traffic. The set adds at most 65 536 entry
  rows to the record-set check of every open (ADR 0002 section 2.12), plus one count record for each sender that holds an entry and
  the total record. With the eviction watermark the set holds at most 65 536 entries, one `n` for each sender that holds an entry,
  at most 65 536 `w`, and `total`, `g` and `wn`. The watermarks are bounded by the same total, because a `w` stands for at least
  one entry that a cap gave up.
- **Expiry and sweep.** An entry expires 90 days after its first-seen time (a first-seen time after `now` is kept until a cap
  removes it). 90 days is at least the 67 days that a copy can stay on the way: the last `Put` of a copy comes at most 30 days
  (the age limit) plus 7 days (the longest re-seal wait) after its history time, and an unreplicated intro blob lives 30 days
  more; a test computes it from the maxima of the outbox settings. A sweep runs in the receive path once every receiver of the
  open profile has read its mailbox and its intro queue with nothing new left (a blob already waiting is read first), then once every 24 hours of
  an open profile; the state is in memory, so an open starts without a sweep, and a blob that waited while the receiver was
  closed is read before the sweep moves the floor. It lists the expired names in one transaction
  (reading at most as many values as the set may hold, about 0.23 s at the cap) and deletes them in transactions of at most
  100 entries that read each value again, so an entry that changed after the listing is never deleted by a stale verdict; each
  chunk raises `G` to the largest sender time it deleted, and the watermarks are folded and pruned after the entries ("The
  eviction watermark" above). A sweep that fails is logged without ids and runs again later.
- **Apart from the history.** The set is pruned on its own: no history delete (by the user, with the removal of a contact, or by
  the retention of the history) removes a seen id, a watermark or the floor, and the sweep never removes a history row (section
  2.10 of ADR 0028).
- **Owed acknowledgements.** Every text that is stored, or has no row, is first owed ("Check order"): its id is stored in the
  owed form `o` and nothing is dropped. A text whose history row did not commit is owed nothing: it has no entry. A text of an accepted correspondent is acknowledged by the receive itself when the acknowledgement can be queued at once;
  one that cannot (no grant of that device's mailbox held, the share of the queue full, no usable stored session, a seal or
  store error), and every text of an account that was not accepted when it was read (a message request, whose text is stored with
  the request), stays owed. The entry
  settles in the transaction that queues its acknowledgement
  (`o` becomes `s` with the same first-seen time, sender time included), so the mark leaves exactly when the copy is queued.
  Only an acknowledgement for the network that the entry names settles it. One for another network is not queued, and the entry
  stays owed in its own.
  Settling runs (a) in `Messenger::deliver` after the correspondent is added (an idempotent add), so on every send and accept to that
  contact, for the entries of that account; there is no hook in a contact add or in the public `add_correspondent`, which queue
  nothing by themselves and are settled by (b) or (c); (b) after the commit that stores a grant of that sender's device, and (c) at
  the first drain after an open and at each drain that ended a copy, each time for the entries of the network of the receiver that
  settles; the receive itself queues the acknowledgement of a text of an
  accepted correspondent when it can. A trigger reads the owed range of the one account it names, or of each accepted correspondent that
  holds a contact (the one listing of the correspondent records that the grants use, one contact row each): one listing and one
  owed range per accepted account, and neither the entries nor the contacts of strangers are read; an account whose state cannot be
  read is skipped and its entries stay owed. Per accepted account, in name order (a random id, so the order says
  nothing of the order in which texts were read). Under the route of the intro answer the sender's grant is not held at the
  acceptance, so (a) mostly finds the entries still owed and the send comes from (b), when the answer of the sender brings its
  grant; a grant of the sender stored while its account is not accepted sends nothing, and accepting one requester settles only
  its own entries. For each entry the stored contact's active holder of the device id must still hold the
  key hash the entry names, else the entry is settled with nothing sent (a revoked holder, or a new holder of a reused id, is never
  sent to); a grant of that device must be held and the queue must have room, else the entry stays owed; the first try waits the
  jittered first delay as every acknowledgement does; a settle seals only up to the room of the acknowledgements (a copy only while
  the queued total is below half the total cap, and within the per-device and per-account caps), the rest stays owed and a later
  drain sends it. An entry of an account that is not an accepted correspondent is never sent and ends with its expiry. A message
  request that was read and not accepted is therefore stored owed and acknowledged by nothing, so its re-sealed copy is a hit on
  `o`: not shown a second time, not acknowledged either, no entry added. Once the request is accepted and the grant of its
  sender is held, the settle sends one acknowledgement for each id, and a later copy that decrypts finds the entry in the shown
  form and gets the single re-acknowledgement of a duplicate, so at most two acknowledgements for an id. An acceptance made on
  another device of the account settles nothing on this one (section 4).

Pins: the store module in `crates/store/tests/it/seen_messages.rs` (`seen_messages/watermark.rs` for the marks) and its unit
tests; the verdict rules in `crates/core/src/seen_messages/watermark/tests.rs`; the receive path in
`crates/sdk/src/profile/sessions/first_message/tests/sessions/seen_messages.rs` (a hit commits the session step and writes nothing
else, the malformed row rolls the step back, the same id from two senders is shown for each, an owed entry settles once and not
again after a restart) and `.../sessions/watermark.rs` (both refusals on real profiles, the cap and the expiry, the clock); the sweep gate in `crates/sdk/src/messenger/receiver/tests/duplicate.rs`; and the real node in
`crates/libp2p-client/tests/it/send/seen_message.rs`.

**Re-seal** (`crates/core/src/outbox/reseal.rs` for the verdict, `crates/sdk/src/messenger/send/reseal.rs` for the pass,
`crates/store/src/outbox/` for the rows). Sending the same sealed bytes again cannot recover a message the receiver lost after a
node took it: its ratchet already moved, so the copy is a replay (`DuplicatedMessage`, permanent). A copy that a node took and that
no acknowledgement answered by its due time ("Rows" above; `OutboxSettings::is_reseal_due` decides it everywhere) is therefore sealed once more, as a new copy of the same message:
the same message id and history index, a new ratchet step, a new blob, and a new route (a `Put` where a grant is held, else
the intro queue of any node of the card). The session is never the state the first copy was sealed on. When that state is
still the current one, its silence may mean that the receiver no longer holds it (it deleted the contact or the request, or
evicted the request), so the re-seal starts a new state from a verified bundle (rule R4 of ADR 0011) in the same record, and
the old state stays archived. When another state is current, the re-seal uses that one. So one device address gets at most
one stored new state for each re-seal wait, however many texts wait; only a late message that makes the silent state current
again adds one. The network of a re-seal is the network of the copy: only the drain
of that network seals it, by `Put` when the sender holds a grant of that device's mailbox there, else by the intro queue. A
grant held in another network is never used; pinned by `a_new_seal_goes_out_only_in_the_drain_of_the_network_of_its_copy`. The plaintext is read from the history row of the
text (ADR 0028 section 2.10) at the moment of the seal and dropped with the copy: the outbox keeps sealed bytes only and no second
plaintext exists. The checks run in this order, the first that fires decides, and nothing is sealed before every one has passed:

1. The copy is not due: nothing happens, and only the awaiting record is read.
2. The account is no contact any more, or the device id has no active holder, or another key holds it than the one the copy was
   sent to: the copy is dropped (`ContactGone`, `DeviceNotActive`). A copy never goes to a new holder of a device id.
3. The history row of the text is gone: the copy is dropped (`HistoryGone`), nothing is sent.
4. First round only: the text is past the age limit: `Failed(Expired)`. This runs before the send gate and before any node but the
   own mailbox node is asked, so a gate that never opens and a contact whose nodes are gone still end it.
5. The send gate is closed (a verified contact whose identity changed): the copy stays awaiting; step 4 ends it later.
6. The list of the contact is fetched as in a send (rule R4 of ADR 0011): a key it revoked or a holder it changed drops the copy
   before anything is sealed. One fetch serves every copy of the pass.
7. The queued caps, one copy at a time (the caps of any copy, not the awaiting caps or the acknowledgement share): a full queue fails
   the copy (`Failed(Unacknowledged)` or `Failed(Unanswered)`, below), so a burst of due copies takes at most the room the queue has
   and fetches at most one bundle per address. The authoritative check runs again in the commit of the new seal; a refusal there
   rolls the seal back, so the ratchet does not move, and ends the copy the same way.

A copy that is due early (below) never ends as failed for that: until its own wait has passed, step 4 leaves it awaiting, and so does
a full queue in step 7, which then ends the new seals of the device for this pass.

Steps 4 to 7 and the end of a re-sealed round rest on the missing acknowledgement, so they wait for the own mailbox ("The inbox
comes first" below); the drops of steps 2 and 3 do not.

The copy then takes the route of a fresh send of the device. A failure of any step before the commit leaves the copy awaiting
for the next resend, and the address waits. The copies of the address that are already queued are still sent in the same
pass, and the wait keeps its count of failures.

The due copies of a device are sealed in the order the texts were written. A new seal that fails before its commit ends the
new seals of that device for this pass, so the new seals of a pass ask each node of the card for at most one bundle for each
device; a lost compare-and-swap asks again, at most three times. A kept text that moves in the same pass, on a state that is
stale after 30 days, asks once more. When no valid bundle is served, nothing is sealed and the copies stay awaiting. A text
that goes by `Put` asks for the bundle at the node that answered the list of the contact in this pass, as a fresh send does.
Every text fits a message that starts a session (section 2.5.3, "Text body"), so no new seal is refused for its length. A
new seal that the byte cap of the outbox refuses ends its copy as failed and ends the new seals of that device for this
pass, and the address waits as after any new seal that failed: the bundle was fetched before the commit.

A copy of the first round is due before its wait has passed in two cases. The device of the contact started a new session state
with this device: it may have removed the session it had, or never had it, for example when both sides write first at the same
moment. Or this device started a new state because another copy sealed on the same state stayed silent. The transaction that stores
the new state makes the copies of that device address due: all of them, in every network, in the first case; in the second those of
the network of the silent copy that were sealed on the silent state, so a silence in one network causes no traffic in another. The own mailboxes are still read to empty first, a copy is still sealed again only once, a copy with no room in the queue
stays awaiting, and no copy ends as failed for a missing acknowledgement before two waits after the text was written. A copy that no
node had taken at that moment keeps its own wait. In the first case the random delay of the acknowledgement holds these copies only
when an acknowledgement was queued before them: a new state that carries no text, or whose acknowledgement is still owed, sets no
delay, so the copies go at the next resend and that contact and its node see, once for each waiting text, when this device was online.
Pins: `crates/store/src/outbox/awaiting_rows/tests.rs` for the move of the rows,
`crates/sdk/src/profile/sessions/first_message/tests/sessions/reseal/new_state/due_early.rs` and `.../new_state/receiver/early.rs`
for the events and for both sides.

**Cost.** A device that is away can lose its one-time prekeys to its own contacts: each contact device that keeps writing
takes at most one for each re-seal wait, and new sessions then rest on the static prekeys until the first answer or the
refill. Until that answer a short text takes the 16 KiB bucket in place of the 4 KiB one, because it carries the records.

A copy of the re-sealed round has no later move than its failure: when its wait passes with no acknowledgement it ends as
`Failed(Unacknowledged)` or `Failed(Unanswered)`, which the user sees and can resend by hand; one re-seal is the least that closes the
loss, and each more would add one more blob to a mailbox that may be offline (its cap is 10 000). The reason is picked by one names-only
read of the received write grants (`holds_any_of_account`, the range `grant.v1.<account hex>.`, which opens no key): `Unanswered` only
when the sender holds no received grant of any device of the account in any network, because a device grants only an accepted
correspondent, and `Unacknowledged` otherwise. A name in that range that is not a grant, and any failure of the read, leave the copy
awaiting and the pass reports it as undecided: an error is never read as "no grant". A failing read does not hold a copy for ever:
once the text is older than its age limit plus the re-seal wait (`OutboxSettings::is_past_lifetime`) the copy ends as
`Failed(Unacknowledged)` without the read, the label that claims nothing about the receiver.

**The inbox comes first.** (`crates/core/src/outbox/inbox_read.rs` for the rule, `crates/sdk/src/messenger/send/inbox_first.rs` and
`crates/sdk/src/messenger/receiver/look.rs` for the look.) A copy a node took is sealed again, or ended because nothing acknowledged
it, only after the own mailbox of its network was read to empty. When a copy is due, the drain fetches the own mailbox once and opens
nothing. The mailbox is empty when the answer is not full and the receiver has already handled every blob in it. No other mailbox
counts: a `Put` copy arrives in the mailbox of its network, an intro copy goes out on a connection that names the network of its send
and lies in the intro queue that the node keeps for that network (ADR 0038 sections 2.1 and 2.2), its receiver reads that queue in the same
network, and the acknowledgement of a text goes out in the network it came in. The mailbox of the drained network is read at that
moment for its own copies. For a copy of another network, the mailbox of that network needs an empty read that began after the copy
became due and is not older than the longest delay, and a drain never makes that read: it uses what the receiver of that network
recorded. So a drain ends a copy of another network with no request, once the mailbox of the copy was read. Without the proof the copy
stays sent, and the report counts it (`waiting_for_inbox`). A profile with mailboxes in two networks ends its copies with the command
line too, which reads one network in each process. The proof lives in memory. There is no time limit: the awaiting caps bound the room, a full
room refuses a new text and removes nothing, and a copy that can no longer be sealed again does not hold the history retention (ADR
0028 section 2.10). A copy that no node took in any round is not held back.

A copy of the re-sealed round that is still queued follows the same rule, because a node took the first copy of the text: it is
sent, and it ends as `Failed(Expired)` at its age limit, only with that proof. So a custodian that refuses it for good ends it only
after the own mailbox of its network was read to empty; an acknowledgement that lands between that read and the refusal, a window of one drain,
comes too late, as for an awaiting copy. For a mailbox that is not the one of the drained network the empty read must not be older than the
longest delay nor have begun before the text was written, and at the age limit it must have begun at or after that limit. The new
seal itself needed a read that began since its first copy was due, by its wait or early. Without the proof it keeps
its state, the report counts it in `waiting_for_inbox`, and it is not sent. The other copies of the contact go out past it, and
when every queued copy of the contact waits this way, no node of the contact is asked. It keeps its place under the queued caps,
and from its age limit on it holds no row of the history retention. Pins:
`only_a_copy_of_the_re_sealed_round_waits_for_the_inbox_before_and_at_its_age_limit`
(`crates/core/src/outbox/inbox_read/tests.rs`) and
`crates/sdk/src/profile/sessions/first_message/tests/sessions/reseal/queued_again.rs`.

A caller that finds copies waiting reads the inboxes until they give nothing and resends once at once; if copies
still wait, or an inbox cannot be read, it waits as after a failed send, because a node or a contact can keep a mailbox from running
empty. The rule reads each history row once for all the devices of the contact, and never keeps the text for it, so a round in which
every copy waits costs at most one read of the conversation. A copy that is sealed again has its text read once more. Pin:
`copies_that_wait_for_the_inbox_cost_one_read_of_each_row_whatever_the_devices`.

The look is made at that moment and an earlier poll does not replace it, because an acknowledgement can land after any poll, for
example while the device slept. The time it began is not compared for the drained mailbox: an answer that came before a suspend of the
device and is used after it counts as fresh, a window of one request. It hands out no message, so a caller that never reads the inbox (the `resend` of the command line)
loses none: it tells the user to read the inbox first. A read that answers with new blobs takes away the proof that an earlier empty
read of the same mailbox gave. An acknowledgement goes by `Put` only, so the intro queue is not asked and its failure holds nothing.
A drain with no due copy and no queued copy of the re-sealed round reads no mailbox. Pins: `crates/core/src/outbox/inbox_read/tests.rs` for the rule,
`crates/sdk/src/messenger/receiver/tests/look.rs` for the look,
`crates/sdk/src/profile/sessions/first_message/tests/sessions/reseal/inbox_first.rs` for the drain, and on a real node
`a_sender_closed_past_the_age_limit_reads_its_acknowledgement_and_the_message_is_acknowledged`
(`crates/libp2p-client/tests/it/send/inbox_first.rs`).

The history row of a text is written in the commit transaction of the first copy of the send, with the session row and the q row, and
every later copy of the send (another device, the next route) carries its index. A write error there fails the whole send with
`SdkError::HistoryWrite` before any other device is routed: no copy of that send is queued for any device, no ratchet moves and no
history row exists, so the caller keeps the text and retries. A later copy of the send finds the row by its index and commits only
while the pointer of that row (below, "The id of a sent message") still lists the send there: a conversation delete (`Profile::delete_history`) that replaced the row
in between refuses the commit of that copy the same way (`HistoryWriteError::Damaged`); the earlier copy of the send is committed
(the delete ends it as `HistoryGone`), so that is a report and not an error: see "What a send reports".
A re-seal reads the row by the index of its awaiting record.

**What a send reports** (`crates/sdk/src/messenger/send.rs` and `send/report.rs`). A send answers with an error only when nothing was
committed, and with a report (`SendReport`) as soon as one copy is. A contact whose stored list has no active device (every device
revoked, or the list fetched at the start of the send revoked the last one) is `SdkError::NoActiveDevice`, decided after the fetched
list is kept, so the revocation is learned, and before any row is written: no history row, no copy, no kept text, no session. An
error of the history write of the first copy is `SdkError::HistoryWrite` with nothing committed. A send in which every device failed
before a copy was committed (a cap of the outbox, no grant or bundle usable, a transport failure with the send gate closed) is the
error of its first failed device in device-id order; it holds no row and no copy. The outcome of a device says what its copy
came to, never only what a node answered: a copy that is still queued is `Delivery::Queued`; `Delivery::Unreachable` is a copy that
ended because every intro node of the target refused it for good (rule 9); and `Delivery::Failed` with its cause is a device for which no copy was ever committed, also when the
node refused the fetch of its bundle, or whose committed copy ended in the same send for another reason: its age limit
(`SdkError::CopyExpired`) or its device, which is no longer active. So a text whose bundle the node does not hold is kept ("Pending" below) or is the error of the
send, and never a report with nothing in the profile. A refusal of a later copy after the first one is
committed leaves the report: the devices committed before it keep their route, the device whose copy was refused and every
device after it are `Delivery::Failed(SdkError::HistoryWrite(_))`, none of them is routed or queued. The conversation delete that
replaced the row ended the committed copies as `HistoryGone` (a copy a node took stays taken); the failed devices have no row, so
nothing resends or duplicates anything. The report is never empty, so `SendReport::taken_for_every_device` is false for an empty
report. The name says what the report knows: a node took the copy of every device. Only an acknowledged state
(`DeliveryState::Acknowledged`) means that the device has the message. The accepted-correspondent record of the contact is written
before the first copy is sealed, because the grant decision reads it, and it is the act of writing to the account, written once; it
stays on every error after it (the message-request head it removed is not restored). When that record ended an open message
request, a send that committed no copy says both facts in one error, `SdkError::RequestAcceptedNotSent`: the account is accepted,
the text of the send is nowhere, with the reason and the number of texts of the request that were deleted. An accept
(`Messenger::accept`) answers with an `AcceptReport` once the account is accepted: the number of deleted texts, and the reply or the
reason why it was not made. The reply was not made when no node took a copy of it and none is queued, whatever each device
reports; a reply with a queued copy is never told as not made. So an error of an accept means that nobody was accepted. A front
end reads the answer of a send so: an error is
a send that may be tried again, a report is a message that is in the profile and is never sent again by hand.

**What is left** (`crates/core/src/outbox/left.rs` for the rule, `crates/store/src/outbox/account_left.rs` for the rows,
`crates/sdk/src/messenger/send/outbox.rs` for the wiring). The `ResendReport` of `Messenger::resend_queued` carries, besides the counts
of its run, what is left for the account after the run, read from the stored rows and not from the run: `to_send` (the queued copies and
the kept texts), `awaiting_ack` (the copies a node took that no device acknowledged yet) and `next_attempt` (the earliest time at which a
run tries anything again). The time of a copy to send is the wait of its address (`OutboxPacing`, in memory); the time of a copy that
awaits its acknowledgement is the later of its re-seal due time (`OutboxSettings::reseal_due_ms`, the stored due time) and
the wait of its address. The counts of the run are zero while an address waits, so a caller never reads "nothing left" from them: it reads
`ResendReport::nothing_left`. After a reopen the rows give the same counts; the wait of an address is in memory, so every address is due
and `next_attempt` of the copies to send is the time of the call. A copy of an ended send is in neither number. A time that
is not after the call means that the wait of the address is over, not that a resend moves the copy: a kept text or a queued copy held
by a closed send gate, and a copy or kept text of another network, are due at once and stay until the identity is
reconfirmed or a resend runs on that network, so `to_send` stays above zero. The count of the copies to send of an address does not
tell the networks apart, so their time is the first wait to end among the networks in which the address waits. A copy that is due early ("Re-seal") and whose text is
past its age limit is due at once too and stays awaiting until its own wait has passed.

**The id of a sent message and the contacts that still have something to send** (`crates/core/src/history/row_id.rs`,
`crates/store/src/history/` for the id and its pointer, `crates/sdk/src/messenger/send/rows.rs` and `crates/sdk/src/handle/outbox/to_send.rs`
for the calls). Every message of the history, sent or received, carries one lasting id, `RowId`: 16 random bytes from `pigeon-crypto`
(ADR 0013, row 46), stored in the row (ADR 0028 section 2.10) and never derived from anything. It is local only: it is never sent, never
sealed, never put in a blob, a copy record or a record of a node, and it equals neither a message id of a copy nor the index of the row,
so no peer and no node can learn it or match it with a copy. A send names it: `SendReport::history_row` is the id of the row the send
stored its text in (none for a send that holds no text), and a history page gives the same id for each of its rows, also after a reopen
and whatever the page read did in between. Two sends of one text have two ids. The id is the way to read the delivery of a message
that an earlier run sent, because the id of a copy lives in the outbox and a front end holds only the row.

The delivery of the rows of a page is read by id (`Messenger::delivery_of_rows`, `Handle::delivery_of_rows`): at most 100 ids per call,
the width of a page, so no call is larger than the page that gave the ids. For each id the answer is `RowDelivery::Unknown` (no sent row
has this id, or the row that the id names is not the row it was written for) or `RowDelivery::Copies`: the number of devices the send reaches (`devices`, the `D` of the pointer record, 1 to 127) and one entry per
device a copy was committed for, in ascending device order, each with the state of its copy (the states of the table above) or
`CopyOfRow::Gone`: the copy is in no row of the outbox any more because its finished record was pruned (`prune_terminal_in`). A pruned
copy is never shown as waiting. A device that could not be sealed has no entry, so fewer entries than `devices` says that a device of
the send has no copy, and the message is delivered only when every entry is and there are `devices` of them. The answer is derived from the rows: a pointer record `history.v1.i.<id>` (ADR 0028 section 2.10)
lists the devices of the send with the id of the copy of each, written in the transaction of the first copy and extended by the later fresh
copies of the same send (a re-route or a re-seal adds none: the copy it replaces keeps its entry, and the id of a copy is found by the walk
`states_of_copies` already does, one walk of the outbox for the whole call). The pointer is checked against the row it names (the
second barrier): a pointer whose row is missing, is a received row or holds another id answers `Unknown`, so a conversation delete followed
by a new message at index 0 never makes the old id answer for the new row; a delete and the retention prune remove the pointers of
the rows they remove in the same transaction. A damaged pointer is the error of its id alone.

The contacts that still have something to send are listed by the handle (`Handle::contacts_to_send`): the stored contacts that have a
queued copy, a kept text or a copy awaiting its acknowledgement (the three kinds of `ToSendKinds`), ascending by account bytes, a page at a
time with a revision-checked cursor like the other lists. The list is read from the names of the outbox and one contact row of each account
that holds a name, so no outbox value is read and no node is asked; an account with outbox rows and no stored contact is not listed (its
copies are dropped as `ContactGone` at the next resend). The list is a question of the owner of the profile and
leaves the device in no form.

**Unsent.** A front end stores the text of a message at the press of Send (`Handle::store_unsent`), before it waits for
anything. The row (`outbox.u.v1.`) holds the text, the network, the time of the press and the id that the history row
will have. It is no copy: it has no message id, no device and no delivery state, no pass reads it, it does not expire,
and nothing is sealed or signed for it. It is stored only for an accepted correspondent (section 2.5): any other account
can become a message request, and the eviction of a request, which strangers can cause, removes every record of its
account. `Handle::send_unsent` sends it with every check of a send, or `Handle::keep_text` moves it to the pending rows,
and the transaction that writes the history row deletes it, so a row that is there proves that nothing of the message was handed to a node. It ends only by that
transaction, by a deletion or a replacement that the user asks for, by the deletion of its conversation or contact, or by the end of the use of its network on this device.
It counts in the caps of the outbox: one row for its account and in total, and its stored length in bytes, which is less
than the padded copy it becomes. Because it never ends by itself, unsent texts take at most half of the per-account, the
total and the byte cap; the other half holds copies that end within the age limit, so an acknowledgement or a kept text
finds room again; a new seal that meets a full outbox ends its copy as failed (the state table above), and unsent texts
alone never fill it. The room of the history is checked at the send, not at the store. A row that does not read back is
counted and shown as such, never deleted by a read.

**Pending** (`crates/core/src/outbox/pending.rs` for the verdict, `crates/store/src/outbox/pending.rs` and `keep.rs` for the rows,
`crates/sdk/src/messenger/send/pending.rs` for the keep and the drain, `crates/sdk/src/profile/sessions/device_send/queue/pending.rs`
for the transaction). A text of a stored contact whose send fails before any seal, because the list or the bundle cannot be fetched
(`SdkError::Transport`) or a bound session cannot be confirmed (`SdkError::SessionNotConfirmed`, rule R3 of ADR 0011), is kept
instead of failing: one transaction on the contact it was decided on writes the history row of the text (or checks the row an
earlier copy of the send wrote) and one p row per active device, each with its own message id, under the caps of the outbox
(a p row counts as the queued copy it becomes) or none. A send reports each kept device as `Delivery::Queued`, names the id in
`SendReport::copies`, and `Messenger::outbox_state` reads it as `DeliveryState::Pending`; no node took the message for every device.
Only a text for an accepted correspondent (section 2.5) is kept; the transaction of the keep reads that. For any other account, one with an open message request or a
contact that was only looked up, the send returns the error and writes nothing: a kept text is sealed later with no report, so it
would be sent before the checks that accept the account ran, and a flood of requests from strangers could push the request and
the text out. Nothing is kept for a message that is not a text (a grant-only answer, an acknowledgement), for a contact the profile does not
hold, for an error of any other kind, for a device that already has a copy of the send, or when the send gate is not open: a
contact whose identity is marked changed, verified or not, gets nothing kept, because a text kept now is sealed later with no
report and must not carry a warning the user never saw. A failure before any device is routed keeps the text for every active device; a failure of the route of one device keeps it for that
device alone. The text written to the history row is bounded as for any send (ADR 0028 section 2.10); a second
device kept for the same text adds no row and no charge.

A text can also be kept with no send. `Handle::keep_text` moves an unsent text ("Unsent" above) to the pending rows while no
inbox of its network is open in this run, for example because the own node was never reached since the start. It asks no node,
seals nothing and signs nothing. It is refused while a receiver of the network is live, because a send then checks more: the list
just served and the warning of a changed identity. The transaction is the one of a send that keeps its text
(`Profile::keep_pending`), and it is the one place that says what may be kept: a stored contact that is an accepted
correspondent, with an active device in the held list, an open send gate, a device that was not removed, and room in the history
and in the outbox. What refuses is named to the caller, and then the unsent text stays as it was. A text is kept only for a
network in which this device has an inbox: a node accepted its mailbox, or the mailbox is past its first registration version (a
rotation deletes the records of the old version before any node is asked, so the records alone would refuse a device that rotated
offline). The held list, the mark of a changed identity and the standing of this device may be old at that moment, so none of them
is trusted for the seal: the drain refuses a removed device, fetches the list, and reads the gate again in the transaction of the
seal. A text that waited past the age limit ends as `Failed(Expired)` at the first drain, also when no node was ever asked for it,
and so does a text written with a clock that was behind by that much. Until that drain it reads as pending.

The drain settles the pending rows of the contact before it sends any queued copy, in this order. (1) Own removal: a profile that
learnt of its own removal ends every row as what this device knows of it ("Drops" above) and fails the call. (2) The account has no
stored contact: the rows end as `ContactGone`. (3) The p and s rows of an address that is not the active holder of its device id end
as `DeviceNotActive` (a device removed or re-keyed since the send gets no copy). (4) The verdict of
`pigeon_core::outbox::pending::verdict` for each row: `HistoryGone` when the history row is not a sent text, `Expire` past the age
limit, `Stay` while the send gate is closed, else `Move`. (5) For each device, the re-seal of its awaiting records, then the move of
its pending rows, then the queued copies. A pending row moves as a send: the R3 fetch proves the card is of the account, the route
is a `Put` where a grant is held, else the intro queue (the rule of 2.7), the seal reads the text from the history row, and the same
transaction that stores the session row turns the p row into the q row. A failure of the seal leaves the row pending and the address
waits (the backoff of the address); a refusal that cannot succeed later ends nothing before the age limit does. Order: texts of one
send and of earlier sends go in the order they were kept: a new text for a contact that has a pending row is kept behind it, and a
drain moves the pending rows first, so a text never overtakes an earlier one, with two exceptions: the order does not cover control
copies, and a new text for a contact whose send gate warns (an identity change is marked, verified or not) is not kept and goes with
its warning while the earlier row stays kept. The commit of the move reads the send gate again, so a mark stored after the drain
read it stops the seal and the row stays kept. A device added to the contact after the keep gets no copy of the text.

**What stays open.**
1. A text a node took is recovered when the receiver lost it, never answered, or no longer holds the session it was sealed
   on: the re-seal above seals it again once, on another session state, and, when nothing answers that either, the copy fails
   and the user sends it by hand. A recovered text stands after the texts the receiver already has and shows the time it
   arrived. A text that a message request has no more room for is not kept: the request says so, and the copy fails at its
   sender. A text whose id could not be recorded ("Check order") can come back once after a delete. The receiver shows a text
   once, by its message id, and owes an acknowledgement it could not queue ("Seen message ids (receiver)" above), so a
   re-sealed copy of a text of an accepted correspondent is acknowledged and ends as acknowledged. A message request is
   acknowledged once the user accepts it and the grant of its sender arrives, so its copy ends as acknowledged and not as
   failed. The move of an acknowledgement is its own transaction after
   the ratchet commit of the blob that carried it: a store fault or a crash between the two loses the move, the blob is not
   opened again, and the copy stays awaiting until its wait passes. The re-seal then recovers it (the receiver acknowledges the
   new seal under the same id), and the failed move is logged without an id or an address. Pin:
   `an_acknowledgement_whose_move_cannot_be_written_leaves_the_copy_awaiting`
   (`crates/sdk/src/profile/sessions/first_message/tests/sessions/delivery_ack.rs`).
2. The drop on an account seal exists as a function and a transaction test only (`cfg(test)`) until the seal path of milestone M2.9; the
   copies to the contacts of a sealed own account stop only when that work makes the drain refuse to run. `Dropped(ContactGone)` fires for every queued copy
   and every copy awaiting its acknowledgement of a contact that is deleted, in the transaction of the delete, and for a queued copy whose
   contact record is found missing at the resend.
3. **What an empty mailbox does not prove, and what keeps it from being empty** ("The inbox comes first" above). **Class:**
   delivery-state integrity and availability, no secrecy effect: a text never reads as delivered without its acknowledgement. The test
   names without a path are in `crates/sdk/src/profile/sessions/first_message/tests/sessions/reseal/inbox_first.rs`.

   | Residual | Effect | Bound today | Closed in | Pin |
   | --- | --- | --- | --- | --- |
   | The node of the own mailbox hides an acknowledgement | A text that the contact read is sealed again once and ends as not acknowledged | One new seal for each text, which the receiver shows once; the node can already withhold every message | Milestone M2.5b: before a text ends for lack of an acknowledgement, the mailbox is also read at a second node of the swarm | `after_an_empty_read_the_copy_ends_as_before` |
   | The own mailbox moved to another node | An acknowledgement put at the old node is never read, with the same effect ("Residual: a node move", section 2.16.1) | Only after a change of the mailbox node, and only for contacts that hold the old grant | Milestone M2.5: the replication of registrations and of message blobs between the nodes of a swarm | `a_put_to_an_old_node_that_still_holds_the_version_is_taken_and_nothing_reaches_the_new_node` (`.../sessions/synthesized_target.rs`) |
   | A contact that holds a grant, or the node, keeps the own mailbox from running empty | The due copies to every contact keep their state, not only the ones to that contact; with the awaiting room or the queued room full new texts are refused | The awaiting caps, 4 096 copies for each account and 16 384 in all, and the queued caps for the copies sealed again that are queued; deleting a contact or its conversation frees its copies | For a contact, milestone M2.7: blocking a contact rotates the write key, and the blocked contact writes no more. A node can always refuse a read | `a_full_page_is_no_empty_read`, `a_full_awaiting_room_refuses_a_new_text_and_keeps_every_copy` |
4. **A contact is not told that a device ended the use of a network.** Availability only: its text for that device ends as not
   acknowledged. Bound: the caps of the mailbox at the node and one new seal for each text. The node frees the mailbox in
   milestone M2.7 (section 8, O3); contacts learn it in milestone M3, when an account leaves a network and its new `IdentityDoc`
   no longer lists it.

**Code anchors.** `crates/core/src/outbox.rs` (`outbox/attempt.rs`, `outbox/settings.rs`, `outbox/state.rs`, `outbox/timing.rs`),
`outbox/reseal.rs` (the verdict of the re-seal and the checks it shares with the pending verdict), `outbox/pending.rs` (the verdict on a kept text), `crates/core/src/time.rs` (seconds and milliseconds),
`crates/store/src/outbox.rs` (`address_rows.rs`, `awaiting.rs`, `awaiting_rows.rs`, `by_id.rs`, `contact_gone.rs`, `continuation.rs`, `copy.rs`, `drops.rs`, `ending.rs`, `held.rs`, `keep.rs`, `pending.rs`, `pruning.rs`, `queue.rs`, `room.rs`, `names.rs`, `terminal.rs`),
`crates/store/src/received_grants/records.rs` (`holds_any_of_account`),
`crates/sdk/src/profile/sessions/device_send/queue.rs` (`queue/copy.rs`, `queue/reseal.rs`), `crates/sdk/src/profile/sessions/device_send/grant_only.rs`, `crates/sdk/src/profile/directory/queue_drop.rs`, `crates/sdk/src/messenger/send/outbox.rs` (`answers.rs`, `behind.rs`, `copies.rs`, `fanout.rs`, `pending.rs`, `report.rs`, `reseal.rs`, `routes.rs`), `crates/sdk/src/messenger/pacing.rs`,
`crates/crypto/src/random/message_id.rs` (ADR 0013 row 35). Pins: `crates/store/tests/it/outbox/` (`awaiting.rs`, `call_cost.rs`, `caps.rs`, `drops.rs`, `expiry.rs`,
`forward_only.rs`, `pruning.rs`, `reserved_names.rs`, `reseal.rs`, `state_of_copy.rs`), `crates/sdk/src/profile/sessions/first_message/tests/sessions/outbox_paths.rs`, `.../sessions/reseal.rs`, `crates/libp2p-client/tests/it/send/reseal.rs`
(`an_over_age_copy_ends_as_expired_though_no_node_answers_the_list`,
`a_put_copy_sealed_for_another_network_is_not_sent_by_this_one_and_waits_for_nothing`),
`crates/libp2p-client/tests/it/revocation/queued_copies.rs`; the acknowledgement:
`crates/sdk/src/profile/sessions/first_message/tests/sessions/delivery_ack.rs`.

#### 2.6.3 Module notes: the rotation schedule

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. These notes are the module docs as of 2026-11-29; where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/store/src/rotation_mark.rs`.**

Calls: `read_in` gives the rules the record as the transaction sees it;
`apply_in` applies the `RoundVerdict` of `join`, `due`, `link` or `complete`
(`crates/core/src/rotation/rounds.rs`): it requires the stored bytes to be the
bytes the verdict was decided from (else `RotationMarkChanged`, nothing is
written), replaces only the schedules of the verdict's subjects and writes by
compare-and-swap. It is the only writer of the record and it takes no network.
`unfinished` only reads. One record, `own.rotation_mark.v1`, replaced in
place: `record.rs` holds its bytes and what `load` refuses.

**Module notes: `crates/core/src/rotation/rounds.rs`.**

The rules of the rounds of one mailbox, on values only (section 2.6,
"When the rotation runs"; section 2.6.1, "Rules of the pending mark").
Reading and writing the record is `crates/store/src/rotation_mark.rs`; the draw
of a deadline and the clock belong to the caller.

- Join: a key joins the last round only while it is unsealed and its deadline
  is later than `now`; otherwise that round is sealed and a new one appended;
  `written_at` never goes down.
- Seal: the start of a rotation; a sealed round never takes a key again, so a
  clock set back cannot reopen it and a key is rotated for only after it was
  learned.
- Clamp: a round written after `now` has a deadline of at most `now` plus the
  setting maximum. The clamp of the due call covers every mailbox of the
  record, also one that no longer holds an own mailbox, and that mailbox is a
  subject of the verdict.
- Link: the version the new write key reached (at least 2), written once, in
  the transaction that made the key, so a restart never makes a second key.
- Complete: the keys of one sealed round become rotated-for and the round goes
  with its link.

A `DueRound` is made only by `due` and carries no record bytes: `link` reads it
and `complete` consumes it, each deciding against the record read in its own
transaction, so a handle whose seal was not applied is refused
(`RotationRoundUnknown`). `MailboxSchedule::from_parts` is the one home of the
invariants of a schedule (listed under `record.rs` below).

**Module notes: `crates/store/src/rotation_mark/record.rs`.**

The stored form of the rotation schedule: the strict codec of the record
`own.rotation_mark.v1` (section 2.6, "When the rotation runs"; ADR 0027 section
2.8) over the schedule types of `crates/core/src/rotation/rounds.rs`.

All integers are big endian:

```text
format (1) = 1 | mailbox_count (1)   1..=MAX_NETWORKS
per mailbox, network ids strictly ascending in byte order:
  net_len (1) 1..=MAX_NETWORK_ID_BYTES | net id
  | rotated_count (2) | rotated_count * key (33)
  | round_count (2)
  | per round: written_at (8) | deadline (8) | sealed (1)
      | linked (1) 0 or 1 | when linked: rotated_version (8)
      | key_count (2) >= 1 | key_count * key (33)
```

**The round link** (`rotated_version`, section 2.6.1 and row W5 of
ADR 0025 Appendix A): once the rotation of a sealed round made its new write key,
the round names the registration version that key reached, so a restart
resumes the round at that version and never makes a second key for it. It is
written once. `linked` is 0 or 1; a round is linked only when it is sealed;
the version is at least 2 (the first registration is version 1, a rotation
reaches a later one).

The decoder refuses everything the encoder would not have written, so one
schedule has one encoding. The codec itself checks the exact length; every
count against its cap before the bytes it counts are read; each key canonical
(`DeviceAuthPublicKey::from_serialized`) and strictly ascending inside
its set; `sealed` 0 or 1; `linked` 0 or 1, a version only after 1. It builds
each schedule through `MailboxSchedule::from_parts` (`crates/core/src/rotation/rounds.rs`),
which holds the invariants: the rotated-for set and all rounds of a mailbox
pairwise disjoint; at most `MAX_DEVICE_ENTRIES` keys in a mailbox (a
`DeviceList` names no more, ADR 0014 section 2.4); a round holds a key and
`written_at < deadline`; only the last round of a mailbox unsealed; a link only
on a sealed round and never below 2; rounds in the order they were written
(`written_at` never goes down); no mailbox without a round and
without a rotated-for key. The only caps are `MAX_DEVICE_ENTRIES` and
`MAX_NETWORKS`, so a record is at most about 3.5 MiB, and that is checked
before it is read. Every value is public data.

### 2.7 A stranger's first message: the intro queue

The queue, its storage, the ticket, the limiter, the three requests, the padding and the linking path are section 2.7.1.

- **Account-linked by design.** No single place can be both reachable by strangers and unlinkable from the account (1.3), so the
  queue sits at the node that already holds the device's one-time prekeys and already learns, from each bundle fetch, who is about
  to contact that device (ADR 0014 section 2.11). It adds no new link. It is never replicated, like the pool, so that a ticket, which exists
  only at the node that issued it, can be checked.
- **No acknowledgement of a message request before it is accepted.** A text that arrives in the intro queue from a sender that is
  not an accepted correspondent is acknowledged by nothing while the user has not accepted the request (section 2.6.2,
  "Acknowledgement"): an automatic acknowledgement would tell an unknown sender that the address is live and when its device was
  online. A declined, unanswered or blocked request gets nothing back. The text is stored with its request and its id is owed, and at the acceptance, once the
  grant of the sender arrives through the intro answer, the settle sends one acknowledgement for each id (section 2.6.2, "Owed
  acknowledgements"; built, pinned by the tests of `request_ack.rs` in `crates/sdk/src/profile/sessions/first_message/tests/sessions/`
  and `crates/libp2p-client/tests/it/send/`).
- **A budget of its own.** Intro blobs are counted against an intro storage budget per network, never drawn from the mailbox
  quota, so a flood of intro writes can fill only the intro budget and never refuses a contact's `Put` for lack of space.
- **The 1 MiB floor of a queue** is four largest blobs: below a 64 MiB budget `budget / 64` would be smaller, and the per-prefix
  sub-cap could not admit one largest blob.
- **The per-prefix sub-cap of a queue** means one prefix cannot fill a queue; without a restart, filling it takes at least `d` prefixes.
- **The per-prefix share is released only on confirm or expiry, never on read.** A read does not delete the blob (section 2.0), so a
  prefix that wrote into a queue of its own and read it without confirming would otherwise refill its share without limit. Without the
  share one prefix could fill the budget by itself through queues of devices of its own that never read; the per-queue cap alone
  bounds one queue, not the number of queues. The link from a prefix to its blobs is kept in memory only, so a stolen disk shows no
  blob-to-source link (ADR 0014 section 2.7).
- **The unknown-source share.** The node never writes a prefix to disk, so after a restart it holds blobs whose writer it cannot name;
  their bytes scale every allowance down, never below one largest blob (256 KiB), so strangers are not locked out for the life of
  the restored blobs. Temporary linking queues are not restored (their bundles are memory only).
- **The linking reserve** is drawn on only by temporary linking queues, and they draw on nothing else, so strangers' queues can never
  consume it and linking can never consume the rest. Each live temporary queue earmarks 256 KiB of it, so a temporary queue is always
  sure of its one provisioning blob, whatever four prefixes at their share wrote into queues of their own, and a queue the reserve
  cannot hold is refused when it is published, not at `PutIntro` after the user typed the password.
- **The validation floor** (a budget of at least 64 x 256 KiB, a reserve of at least 4 x 256 KiB) makes the per-prefix share admit one
  blob of the largest bucket and a few provisioning blobs fit. A default derived from a network quota under 256 MiB falls under the floor:
  the operator sets the budget explicitly or the node refuses to start.
- **Expiry.** An unread intro blob expires after the time that libsignal gives an unanswered session start
  (`MAX_UNACKNOWLEDGED_SESSION_AGE`, ADR 0011 section 2.6.3): a session start left unanswered that long is unusable anyway. It applies to intro
  queues only: the section 2.0 rule of no time-based expiry covers delivery mailboxes only (decided on 2026-10-24).
- **Journal residue.** The rollback journal of `intro.db` is not zeroed, so its pre-images can keep old ciphertext in freed filesystem
  blocks until they are reused; the blobs are sender-sealed ciphertext in plain `SQLite`, the same posture as the mailbox store, and
  at-rest protection is the host's disk encryption (section 2.7.1; `docs/guide/node.md` says the same).
- **The ticket is a node-issued, single-use entry of the challenge store.** `ReserveIntro` answers a ticket or `DENIED` for every
  refusal, so it reveals no more than the one-time prekey answer of ADR 0014 section 2.11, except that a requester can tell, from its own
  request count and the tickets it had before, that it, or the target's budget, is over a limit. Whether this node holds a device's
  bundle is public anyway, through `FetchBundle` (`NOT_FOUND`).
- **A queue with no owner key is verified against a stand-in key** whose private half was dropped when the intro service was built
  (the pattern of the stand-in keys of 2.4 and 2.5), so the answer and the work do not tell a custodian from a node that is not one.
  The device key is the right key for `ReadIntro`: the queue is already named by the account, so using it links nothing new, and it
  lets the node refuse a revoked key and purge its queue (2.6).
- **The intro confirm follows the same pattern, and only a custodian's join owns a queue for it.** The owner is the custodian
  key of the node's join only: a temporary linking queue is confirmed by `ConfirmLinkingIntro`, so a queue without a custodian
  key is verified against the stand-in key and gets the same `DENIED` as a bad proof. The nonce is spent first, the verify
  runs with the intro lock released, and the owner is read again after the verify and before the delete, so a key revoked in
  between deletes nothing. Only the named blobs of the oldest read window (the one `ReadIntro` answers with) are deleted: a device
  names only blobs a read returned, and those stay in the oldest window until they are deleted. A confirm that names nothing held writes nothing. The order is
  section 2.7.1.
- **Every message through an intro queue is padded to at least the 16 KiB bucket**, so the custodian cannot tell a stranger's first
  message from a known correspondent's fallback by its size.
- **After the first message** the recipient decrypts, verifies the records and shows a message request. The profile holds at
  most `REQUEST_CAP` requests (a contact written by a first message of an account that is no correspondent): at the cap
  the commit of a new request evicts the one first seen longest ago, with everything kept for the request, its texts included, and never refuses
  the new one, so a flood of strangers costs unread requests and never locks a new stranger out. The user can delete one
  request, or many that the list named: the same removal body as the eviction, a local change with no network request that is not
  synchronised to the linked devices of the account. A text already shown builds no request again when it arrives again
  (the seen message ids stay), and a fresh text of the same sender on a new session is a new request. One request holds at most
  262 144 bytes of session rows and 64 live base keys, each refused for good above (ADR 0014 section 2.6.2). The node cannot enforce a
  block on the intro path without learning the sender, which sealed sender will hide; the client drops what it does not want
  (residual: section 4). A recipient with no send-ready session with the sender opens the first message on a `0x01` record,
  so it strips the sender's grant and stores nothing (section 2.5.1 accepts a grant only from a `0x02` record); its reply goes
  through the intro path or waits for the grant the sender sends once the session is send-ready.
- **A temporary intro queue for linking** lets the QR and text code hold no secret.

**Why this is the stranger's permission.** Anybody who knows an `AccountId` can be a stranger, so a stranger's
permission cannot rest on a secret it lacks; it rests on a scarce, rate-limited issuance that is checked before any
byte is stored and that is spent by one write. It is not "the id is the capability": knowing the account and device
gives a ticket only within the limits, and a ticket admits one blob into the intro queue, never into a contact mailbox.

**What the limiter delivers (the seal-only broadcast).** One requester
can need many tickets at once. The seal-only first message of the design that is not built yet goes to every active device of every
contact, and it goes through the intro queue wherever the contact's write grant does not work (the contact rotated the
write key away, or the device never gave the sender one). Nothing in this section changes for it: to the node it is a
stranger's first message (the blob is opaque and no signature is verified, so the node cannot tell it from another),
it takes a ticket from the same three buckets and it counts against the same prefix share. A contact device whose
grant works is written with `Put` and takes no ticket, so the table below counts only the devices that fall back.
Two limits apply to one source prefix at one custodian node, and they are separate:

1. **Tickets (the third bucket, Q7; values in section 2.7.1).** A token bucket with capacity `B` = 20 that refills at `R` = 100 per 3 600 s, one
   ticket per 36 s. From a full bucket, the most tickets issued in an interval of length `T` seconds is
   `B + floor(R x T / 3 600)`, so at most 20 + 100 = **120** in the first hour (the 120th at the last second of it).
   `n` fallback sends need `max(0, n - B) x 36` seconds. A ticket is charged when `ReserveIntro` issues it: one that
   `PutIntro` does not spend within its 30 s, or that `PutIntro` refuses, is lost.
2. **The prefix share (Q11).** At most `max(budget / 64, 256 KiB)` bytes of unconfirmed intro blobs over all queues at
   the node, with `budget` = quota / 16 by default, so quota / 1 024. A seal-only blob is padded to the 16 KiB bucket
   (section 2.7.1, "Padding of intro blobs"), so the share holds `quota / 16 MiB` of them (64 at the 1 GiB quota of the example above; 16 at
   the 256 KiB floor). A blob counts until its recipient reads and confirms it, or 30 days pass. A `PutIntro` over the
   share is refused with the explicit "full" error and the ticket is spent.

The delivered count in the first hour at one node is `min(n, 120, share - blobs already confirmed)`. The table assumes
one sending device, one source prefix, one custodian node for all `n` devices (the worst case: a one-node private
network), every device through the fallback, full buckets at the start, the sender using each ticket as soon as it
exists, and the node defaults (Q1, Q7, Q11). "Share binds" is the case of a 1 GiB node whose recipients confirm nothing
during the hour; "share free" is a larger quota or recipients that confirm as they come online.

| Contact devices `n` | Delivered in hour 1, share free: `min(n, 120)` | Delivered in hour 1, share binds (1 GiB node): `min(n, 120, 64)` | Waiting after hour 1 (share free / share binds) | Time for all `n`, share free: `max(0, n - 20) x 36 s` |
|---|---|---|---|---|
| 20 | 20 | 20 | 0 / 0 | 0 s (the burst) |
| 100 | 100 | 64 | 0 / 36 | 80 x 36 s = 2 880 s = 48 min |
| 500 | 120 | 64 | 380 / 436 | 480 x 36 s = 17 280 s = 4 h 48 min |

**After a restart.** The table holds for a node whose intro queues hold nothing from
before its last start. With `U` of 768 KiB or more restored (2.7, "After a restart"), the share of every prefix is 256 KiB
whatever the quota: a sender that falls back to the intro queue delivers 16 seal-only blobs of 16 KiB per custodian
node, not 64, until the restored blobs are confirmed or expire, up to 30 days. This tightens a legitimate broadcaster
and an attacker alike, and the retry pacing of the design that is not built yet (a full queue backs off 5 min doubling to 30 min)
already covers it. The table states the default node in steady state.

With `m` custodian nodes holding `n_1 ... n_m` of the devices, the buckets are per node and in memory, so the total is
the sum of `min(n_j, 120, share_j)`; the table does not rely on that spread. Users behind one address, a shared
proxy or carrier-grade NAT share one bucket with everyone else there (ADR 0014 section 2.7, "Requester"), so the table is a
ceiling. A refusal of `ReserveIntro` is the one `DENIED` answer for every reason (above), so the answer does not tell a
full bucket from a device the node does not serve; "Intro fallback pacing" of the design that is not built yet states what the sender does with that.

**Nothing here asks the node to treat a seal-only blob differently:**
a node that could tell it apart would give every stranger the same exemption, and a node cannot (the blob is opaque).
A change of these values for the broadcast needs a new decision; the options and their risk are in ADR 0022 §2.4 (the intro fallback bullet).

**Residuals of the linking path.**

Residual: the step-3 reply. The provisioning carries the existing device's write grant and every grant the account received
(2.5, "Received grants are account-wide"; section 2.7.1), so the new device writes its answers of linking step 3 to the
existing device's mailbox, as an own device, and writes to every correspondent with a normal `Put` to the node its grant
names, through the intro queue until then (section 2.16.1). The node that stores the
existing device's mailbox learns from the clear header that the temporary identity wrote there, when, and from which address
(ADR 0025 section 9.9; ADR 0025 §2.8.4 keeps this path for the one step-3 reply). The header names the temporary identity, not the
account, so this is not the link that ADR 0025 rejected as C3 (a write into the new device's mailbox).

Residual: anyone who sees the QR can also write into the temporary queue for its 2 minutes, within the limiter; the
new device accepts only a provisioning that passes the linking checks (ADR 0025 section 10), so spam can only delay linking,
and the user starts again with a new QR. An attacker that publishes temporary bundles of its own and fills their
queues can hold the linking reserve of one node for as long as it keeps publishing and writing (each queue dies with
its bundle). Four source prefixes at their share of 1/64 hold all of a default reserve (1/16 of the budget) that is
not earmarked: an invitation the node already admitted keeps its 256 KiB, and the next invitation is refused at publish
(`QUOTA_EXCEEDED`) before the user types anything (ADR 0025 R8, ADR 0025 section 9.5). The intro limiter bounds their rate, the linking work allows at most 2 live temporary bundles per source prefix per node and
rate-limits the publication of temporary bundles per requester prefix (ADR 0025 section 9.5, ADR 0025 section 9.12), and the user can show a QR for
another node.

#### 2.7.1 A stranger's first message: the intro queue (values and rules)

The intro read and confirm proofs and the sizes of the first message change with the hybrid device proof decided in [ADR 0032](0032-device-auth-pq-signature.md) (milestones M2.6a and M2.6b), not built; the values below are those of today.

**Where.** Each device has one intro queue per custodian node: a node that holds the device's one-time prekey pool,
that is, a node to which the active device key has published a prekey batch (ADR 0014 section 2.6 rule 1). Its key is
`SHA-256("pigeon.intro-queue-key.v1" || account_id (32) || u8 device_id)`. The queue is account-linked by design
(section 1.3) and is never replicated, like the pool: a ticket exists only at the node that issued it, so a replica could not
check it. How a stranger reaches a custodian node is ADR 0014 open point O1 (the swarm work); the queue follows the
pool.

**Storage of its own.** Intro blobs are counted against an **intro storage budget** per network, separate from the
mailbox quota and never drawn from it: a validated, configurable node setting, default one sixteenth of the network
quota (decided on 2026-10-24, Q6). Inside it:

- **Per queue.** Each intro queue holds at most `max_blobs_per_mailbox` blobs (Q4) and at most
  `max(budget / 64, 1 MiB)` in bytes (with a 1 GiB quota: 1 MiB, that is 64 first messages of 16 KiB or 4 of 256 KiB).
  The 1 MiB floor is four largest blobs (decided on 2026-10-31): below a 64 MiB budget
  `budget / 64` would be smaller, and the sub-cap below could not admit one largest blob.
- **Per source prefix and queue (decided on 2026-10-30).** One source prefix may hold
  at most `1 / d` of the queue's byte cap and `max_blobs_per_mailbox / d` blobs (rounded down) of that one queue, not
  yet confirmed. `d` is `--intro-prefix-queue-divisor`, 4 by default (a validated node setting, at least 2). One
  prefix therefore cannot fill a queue: without a restart, filling it takes at least `d` prefixes, whatever the quota
  (after `R` restarts a prefix holds at most its sub-cap plus `R x 256 KiB` of one queue, "After a restart" below and
  section 4). Setting validation
  refuses a `d` under 2, a `d` that leaves the prefix less than 256 KiB of the queue's byte cap (1 MiB / 4 at the
  default) and a `max_blobs_per_mailbox` below `d`. Like the share below, the sub-cap is released only on confirm or
  expiry, never on read, and it counts the linking queues too. The sub-cap is per (prefix, queue); the share below
  still bounds the sum over all queues.
- **Per source prefix (decided on 2026-10-24, Q11).** One source prefix (ADR 0014 section 2.7, "Requester") may hold at
  most 1/64 of the intro budget at once, in bytes of intro blobs that it wrote and that are not yet confirmed, over every queue of the node,
  temporary linking queues included. The bytes are released only when the blob is confirmed or expires, never when it is read: a read does not delete the blob (section 2.0), so a prefix that wrote into a queue of its own and read it without confirming would otherwise refill its share without limit. Without this
  cap one prefix could fill the budget by itself through queues of devices of its own that never read (the per-queue
  cap alone bounds one queue, not the number of queues). The node keeps the link from a prefix to its blobs **in
  memory only**, in a table of prefix to bytes and of blob to prefix and size; if an implementation prefers a
  persisted form it may store only a temporary node-local tag (a keyed hash under a random key that lives in memory
  and is dropped at restart), never the prefix on disk, so a stolen disk shows no blob-to-source link (ADR 0014 section 2.7).
  A prefix that is at its cap is refused with the explicit "full" error of `PutIntro` (below) and nothing is deleted.
- **After a restart: the unknown-source share (decided on 2026-10-30 and 2026-10-31).** The node never writes a prefix to disk, so after a restart it holds blobs whose writer it cannot name. The
  queue and slice totals are restored from the stored blobs, and the bytes of those blobs count as one
  **unknown-source share** `U`, which scales every allowance down: an allowance `cap` becomes
  `cap - min(U, cap - 256 KiB)`. It is applied to the share of a prefix over all queues (with the `U` of the whole node)
  and to its sub-cap in one queue (with the `U` of that queue), for both slices of the budget. An allowance never falls
  below one largest blob (256 KiB), so strangers are not locked out for the life of the restored blobs. `U` shrinks again
  as its blobs are confirmed, expire (at most 30 days) or are deleted with a key change; it is memory only and
  names no prefix. Temporary linking queues are not restored (their bundles are memory only), so only strangers' blobs
  make `U`. **Bound:** across `R` restarts within 30 days a prefix holds at most its cap plus `R x 256 KiB`
  node-wide, and at most its sub-cap plus `R x 256 KiB` in one queue (section 4 states what these allow).
  An allowance is `max(cap - U, 256 KiB)`, so once `U` is 768 KiB or more every prefix share of a 1 MiB cap is 256 KiB
  for as long as `U` lasts, which is up to 30 days (section 2.7, "What the limiter delivers", counts what this means for a broadcast).
- **Linking reserve.** A slice of the budget, default 1/16 of it (decided on 2026-10-24, Q10; a validated,
  configurable node setting), is reserved for temporary linking queues (below): only their blobs draw on it, and they draw on nothing else, so strangers'
  queues can never consume it and linking can never consume the rest. With a 1 GiB quota the budget is 64 MiB and
  the reserve 4 MiB: sixteen provisioning blobs of 256 KiB (the validation floor below, 1 MiB, holds four). The per-prefix cap above applies to blobs in the reserve too (one prefix counts once
  over both slices); section 4 counts the source prefixes that fill the rest of the budget and the reserve.
  **Each live temporary queue earmarks 256 KiB of the reserve** (§3.8.5, steps 11 and 13): the
  node counts a queue for the larger of its stored bytes and 256 KiB, and the reserve admits a write of another queue, or
  a new temporary queue, only while the sum of those counts stays inside it. A temporary queue is therefore always
  sure of its one provisioning blob, whatever four prefixes at their share wrote into queues of their own, and a
  temporary queue the reserve cannot hold (256 KiB not free) is refused when it is published, not at `PutIntro` after
  the user typed the password. The earmark is memory only and ends with the queue (section 2.7.1, "Linking a device").
- **Levels of the source (decided on 2026-12-18; "IPv6 levels" in section 2.0).** A native IPv6 source is counted at its
  base prefix, its `/48` and its `/32`, in the share over all queues, in the sub-cap of one queue and in the linking
  reserve; an IPv4 or folded source, and a connection with no address, have the base level alone. The `/48` holds the base
  value and the `/32` `min(4 x base value, floor(total / 2))`, never below the base value, with the total the budget for the
  share, the cap of the queue for the sub-cap (bytes and blobs) and the reserve for the linking share. At the defaults
  (budget 64 MiB, reserve 4 MiB, divisor 4, 10 000 blobs): the share is `budget / 64` = 1 MiB at the base prefix and the
  `/48` and `budget / 16` = 4 MiB at the `/32`; the sub-cap is 1/4 of the queue (256 KiB, 2 500 blobs) at the base prefix
  and the `/48` and 1/2 (512 KiB, 5 000 blobs) at the `/32`; a source holds at most its share of the linking reserve
  (1 MiB at the `/48`) and a `/32` at most half of it (2 MiB). Every level is checked before any is charged, a refused
  write charges none, a release gives back every level, and the tables are in memory only. After a restart each level
  of the share and of the byte sub-cap gives `cap_L - min(U, cap_L - floor_L)` with `floor_L = min(m x 256 KiB, cap_L)`,
  `m` = 1 at the base prefix and the `/48` and 4 at the `/32`, `U` the unknown-source bytes of the node (of the queue
  for the sub-cap); the blob sub-cap has no `U` term, and the linking reserve has none because no linking blob is
  restored. **Bound:** after `R` restarts a source holds at most `cap_L + R x floor_L` at a level. Every table holds at most one entry per live blob, bundle or mailbox (with a base prefix of `/48` or finer the `/48` and `/32` tables hold no more entries than the base table), and a source over its cap at any level is refused as a new base prefix at its cap is.
- **Validation floor.** Setting validation refuses an intro budget below 64 x 256 KiB (16 MiB), so that the per-prefix
  share, `budget / 64`, always admits one blob of the largest bucket (and the per-queue cap, `max(budget / 64, 1 MiB)`,
  four of them, so that the sub-cap `1 / d` admits one at the default `d` of 4); and a linking
  reserve below 4 x 256 KiB (1 MiB, which is 1/16 of that minimum budget), so that a few provisioning blobs fit. The
  default derived from a network quota under 256 MiB falls under the floor: the operator sets the budget explicitly
  or the node refuses to start. Each private network has 1/8 of the budget as a budget of its own with the same floor, so a
  node with one takes at least 128 MiB by default ([ADR 0038 section 2.4](0038-client-access-to-the-networks-of-a-node.md)).
- **Expiry.** An unread intro blob expires 30 days after the node stored it (decided on 2026-10-24, Q9) and is
  deleted with its index entry. The value matches libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE` (30 days, §3.11.4): a session start left
  unanswered for 30 days is unusable anyway. This applies to intro queues only. Contact delivery mailboxes keep "no
  time-based expiry for messages": that section 2.0 rule covers delivery mailboxes only (decided on 2026-10-24),
  and an intro queue is not one.

**Journal residue.** Intro storage uses `secure_delete`, so the freed page content of a deleted or expired blob is
zeroed in `intro.db`. The rollback journal is not zeroed: SQLite unlinks it after a commit, so its pre-images can keep
old ciphertext in freed filesystem blocks until those blocks are reused. The blobs are sender-sealed ciphertext in
plain SQLite, the same posture as the mailbox store, and at-rest protection is the host's disk encryption (the node
adds no layer of its own; the guide, `docs/guide/node.md`, says the same).
The mailbox database `mailboxes.db` has the same four settings (`secure_delete`, rollback journal, `synchronous = FULL`,
`temp_store = MEMORY`), applied and read back at open by one shared function, so a deleted mailbox blob is not left in a free page
or a write-ahead log either.

When the budget, the reserve, the queue, the source prefix's part of the queue or the source prefix's share is full,
`PutIntro` is refused with an explicit error and nothing is deleted early (section 2.0). A flood of intro writes can
therefore fill only the intro budget, and only from at least 60 source prefixes (without a restart, section 4), for at
most 30 days per blob unless the attacker keeps writing; it never refuses a contact's `Put` for lack of space, and strangers' queues never
take the space of a linking provisioning.

**Permission: a node-issued, single-use ticket.**

1. `ReserveIntro(account_id, device_id)` on the custodian. The node issues a ticket only when the **intro limiter**
   allows it. Three buckets are checked before any is charged: per requester per target device; per target device over
   all requesters; and per requester over all target devices. The first two are 10 per hour with a burst of 5, and
   200 per hour (decided on 2026-10-24, Q1), in buckets of their own; the third is 100 per hour with a burst of 20
   (decided on 2026-10-24, Q7), a validated node setting. The requester is the source
   prefix of the connection (ADR 0014 section 2.7, "Requester"), never the `PeerId`. A native IPv6 requester has the first and the third bucket at three levels (decided on 2026-12-18; the rule of "IPv6 levels" in section 2.0, with the largest value of each setting as the ceiling because the buckets have no total): at its base prefix and at its `/48` with the values above, and at its `/32` with `min(4 x burst, ceiling)` and `min(4 x rate, ceiling)`: 20 at once and 40 an hour for the requester and target device (ceilings 20 and 60), 80 at once and 400 an hour over all targets (ceilings 100 and 1 000). Every bucket of every level is checked before any is charged, a refusal charges none, a bucket that is full again is dropped at its own level, and a restart starts every level full with an empty table. The per-target-device window of 200 is not keyed by source. An IPv4 or folded requester has the base buckets alone. The ticket is an entry of the challenge
   store with the purpose "intro ticket" (section 2.4.1): 32 bytes from the challenge-nonce generator (ADR 0013 row 12), bound to
   the requester's authenticated `PeerId` (ADR 0018 §5), to the intro queue key, valid for the read-challenge time to
   live (default 30 s, section 2.0) and counted in the store's limits. When the limiter refuses, when this node is not a
   custodian of that device, when the device or account is unknown and when the key is revoked, the answer is the same:
   no ticket, same shape. It reveals no more than the one-time prekey answer of ADR 0014 section 2.11, except that a requester
   can tell, from its own request count and the tickets it had before, that it, or the target's budget, is over a limit.
   The two texts agree on what "no pool state" means: it is the one-time prekey count and the requester's rate state.
   Whether this node holds a device's bundle is public anyway, through `FetchBundle` (`NOT_FOUND`, ADR 0014 section 2.11), so a
   ticket or `DENIED` shows a prober no more than that, at the request rate and with refusals uncharged (section 4, "Key custody", states the rate).
2. `PutIntro(account_id, device_id, ticket, blob)` on the same connection. The node checks: the replica flag is absent
   (an intro write never has replica treatment); size cap; canonical decode; the blob at least the 16 KiB bucket (exactly
   16, 64 or 256 KiB once the outer pad to the bucket exists; until then, longer than the 4 KiB bucket); the ticket:
   an entry with the purpose "intro ticket", the same `PeerId`, the same queue key, not expired; it consumes the ticket,
   checks that the device's active key is still the one that made this node a custodian, applies in this order the queue
   caps (blobs and bytes), the source prefix's part of this queue (`1 / d` of the queue caps, with the unknown-source
   share of a restart taken off), the source prefix's share (1/64 of the intro budget, over all queues, with the
   unknown-source share taken off) and the intro budget (for a temporary linking queue, the linking reserve), and
   stores. The order is the one of `Ledger::admit` (`crates/node/src/intro/ledger.rs`). No signature is verified: the ticket is a lookup.
3. `ReadIntro(account_id, device_id, auth_proof, challenge_nonce)` by the device, after a challenge with the purpose
   "intro read" for the queue key, with an `XEdDSA` proof by the **device authentication key** that is the active
   holder of `device_id` in the node's join of the `DeviceList`s (ADR 0014 section 2.4):

   ```text
   pigeon.intro-read.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id || nonce (32)
   ```

   The device key is the right key here because the queue is already named by the account: using it links nothing
   new, and it lets the node refuse a revoked key and purge its queue (section 2.6.1).

   **The intro confirm.** After a read, the device confirms the blobs it has processed with `ConfirmIntro(account_id,
   device_id, names, auth_proof, challenge_nonce)`: 1 to 64 names (the `SHA-256` of each blob, the names of the
   `ReadIntro` answer), strictly ascending, under the nonce of an "intro read" challenge of this node and a proof by the
   same device authentication key:

   ```text
   pigeon.intro-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || n names (32 each)
   ```

   The queue key is derived from `account_id` and `device_id` on both sides. The layout is the one of the linking
   confirm (§3.8.5, `ConfirmLinkingIntro`) under its own domain, so the domain is the only separator. The encoded request is at most
   3 004 bytes (section 2.12.1). The node side, in this order: the nonce is spent first, whatever the rest answers; the owner is
   the custodian key of the node's join of the `DeviceList`s only (a temporary linking queue is confirmed by
   `ConfirmLinkingIntro`, §3.8.5), so a queue without one is verified against the stand-in key of the next paragraph and
   gets the same `DENIED`; the proof is verified with the intro state lock released; the owner is read again under the
   lock after the verify and before the delete; only the named blobs of the oldest read window (the one `ReadIntro`
   answers with) are deleted, and their writers' shares are released. A confirm naming nothing held writes nothing, and a
   refused confirm deletes nothing.

   **A queue with no owner key.** A `ReadIntro` on a queue that has no linking binding and no custodian key
   (an unknown account, a listed account whose prekeys this node does not hold, a revoked key, a lookup that failed) is
   verified against a **stand-in key** whose private half was dropped when the intro service was built (the pattern of the stand-in write key of section 2.5.1
   and of the stand-in mailbox key of section 2.4.1). It costs the same signature check as a bad proof on a queue that has an
   owner, and it answers the same `DENIED`, so the answer and the work do not tell a custodian from a node that is not
   one (equal operation counts at a join of 4 entries and a warm key cache; residual: section 2.14). The challenge is spent first in both cases, the verify runs outside the intro state lock, and the owner key is
   read again under the lock after it (no change between the two reads). Code: `ReadIntro` in
   `crates/node/src/intro/service/data_path.rs`; the equal work of the four cases (custodian, listed account without
   prekeys, unknown account, linking queue) is the gate of section 2.14, test `a_read_intro_with_a_bad_proof_does_the_same_work_for_every_queue_owner`
   (`crates/node/tests/integration/constant_work.rs`).

**What `ReadIntro` answers.** At most 64 blobs and 1 MiB, oldest first, each named by the `SHA-256` of its bytes (32 bytes); the device then confirms the names it has processed (`ConfirmIntro`, above).

**`ReserveIntro` order.** The custodian lookup comes first, under the intro state lock as for `ReadIntro` (a lookup before the lock would leave a revocation window up to the ticket), then the limiter, then the ticket, then the charge; both answers are known before either refuses. A refusal for any reason therefore pays the lookup that an accepted request pays, so the response time does not tell an exhausted bucket from a device this node does not serve. A ticket is issued only after the limiter said yes, the limiter is charged only after a ticket was issued, and every refusal is the one `DENIED`. A ticket is charged when `ReserveIntro` issues it: one that `PutIntro` does not spend within its time to live, or that `PutIntro` refuses, is lost. The lookup of a refusal reads on reader connections and never waits on the writer. The equal work is proved by operation counts (`crates/node/tests/integration/constant_work.rs`; figures: section 2.14).

**Padding of intro blobs.** A first message is at least the 16 KiB bucket (section 2.0). Every other message sent
through an intro queue (a contact that lost its grant, the linking provisioning below) is padded to at least the 16
KiB bucket too, so the custodian cannot tell a stranger's first message from a known correspondent's fallback by its
size.

**After the first message.** The recipient decrypts, verifies the records (decrypt-then-bind, §3.11.3) and
shows a message request. The request is a contact with a head record (when it was first seen) and a list of
its base keys; the profile keeps at most `REQUEST_CAP` of them and evicts the oldest at the cap, in the transaction that
stores the new one, so what a stranger can make the profile hold is bounded and the oldest unread request is the
one that goes (a request survives at least `REQUEST_CAP` minus one strangers who arrive after it, 63 with the cap of 64). An evicted or deleted account that writes again with a text this device has not shown is a new
request, and one that writes again with a text it has shown is refused as a duplicate with nothing stored.
Every removal of an account (the delete of a contact, an eviction and the delete of a request) settles the acknowledgements
owed to that account in the same transaction, so the texts of a deleted request are never acknowledged afterwards.
Four limits are stated. (1) A later message of the session that the delete removed depends on that session: a ratchet message
finds no contact and is refused with nothing stored; a text that starts the session again on a one-time prekey fails on
the spent prekey and stores nothing; and a text that starts the session again on the last-resort prekey (the sender sends
it until it has had a reply) opens as a fresh text and makes a new request, unless its id was shown. No acknowledgement
answers a text that is refused this way, so its sender seals it again on a new session state after the re-seal wait (2.6.2),
and it then makes a new request, within the bound of the texts of a request. (2) If the user adds the
person again after a delete, the acceptance sends no acknowledgement for the deleted texts, but the one new seal of a deleted
text, which opens on a new session state, gets the one acknowledgement that a text already shown
gets from an accepted account, and shows nothing. (3) A first message that carries no text is refused for an
account with no request and no correspondent record, and nothing of it is stored (`ReceiveError::RequestWithoutText`, a
permanent refusal); as for every refused message, a revocation or an identity change that its records prove is still kept
(ADR 0011 section 2.6): it makes no empty request, brings none back after a delete and evicts none at the cap. (4) A first message whose text was never shown can build the request again. If the user accepts, the device sends a grant-only message to every active device of the
sender (section 2.5.1) and the sender becomes a correspondent who writes to the contact mailbox; a reply on the bound session
carries the grant as well. The sender's own first message carries the sender's grant, since the sender chose the
recipient. A recipient that holds no send-ready session with the sender opens that message on a `0x01` record. From a
stranger it strips that grant, stores nothing and fetches nothing, so its reply goes through the intro path or waits for
the next grant the sender sends once the session is send-ready. From a device of an accepted correspondent (a newly
linked device of that account, for instance) it keeps the grant only after the one receive-side R3 fetch of section 2.5.1
confirmed the record, and strips it otherwise. Until the recipient accepts, every further message from the stranger
needs a new ticket. A blocked or unaccepted sender stays on the intro path, bounded by the limiter; the client drops
what it does not want (by the clear sender header in v1, after decryption once sealed sender exists). The node cannot
enforce a block on the intro path without learning the sender, which sealed sender will hide; this residual is stated in
section 4. A message from a device of the recipient's own account is never a message request: in v1 it is an
own-device grant batch, which the device accepts or drops by the rules of §3.8.11.

**The texts of a request.** What a stranger wrote is stored with the request, in the encrypted profile, until the user accepts or
deletes the request (`crates/store/src/message_requests/texts.rs`; the rows are in ADR 0028 section 2.10, "The texts of a message
request"). The receive hands out no text: `InboxOutcome::MessageRequest` names the account, and `message_request_texts` reads the
texts of one request in one answer, oldest first.

- **Stored.** The text, its owed id and the ratchet step are one transaction. A crash before it leaves nothing and the blob opens
  again; a crash after it leaves the text in the request, and the blob is refused as a replay and confirmed.
- **Bound.** The texts of one request are charged at most `REQUEST_TEXT_BYTES` (65 536 bytes: the stored value and 1 024 bytes for each),
  so at most 61 texts, and 4 MiB in the 64 requests. A request that holds no text yet always has room for one, because a text is at most 60 000 bytes. A text that does not fit is not kept and the older ones stay: the session
  step commits, the head says that a text was not kept, the blob is confirmed, and the id is not recorded, so the one new seal of
  the sender is judged again and is stored when the user accepted by then.
- **What may be shown beside a text.** The account, that the sender is not confirmed, the trust state, a held profile as the
  sender's own claim, the local time of the receive and that a text was not kept. The text is bound to a device of a list that the
  account signed; that the device is still listed today is not proved before the acceptance.
- **Accepted.** An answer to the request, a first send and both adds move the texts into the chat history once and in order, in the
  transaction that writes the correspondent record; the reply of the user comes after them. Only a text of a device that the list
  served for that acceptance names as active, under the key the text came with, is moved. The text of any other device is deleted,
  is never acknowledged, and is counted in the answer: a removed device may be in the hands of a thief, whose text must not enter
  the chat as the contact's. The store refuses to write a correspondent record while a text of the request is left, so no path
  accepts an account and forgets its texts.
- **Removed.** The delete of one request or of many, an eviction and the delete of a contact remove the texts by name, in the one
  removal body, so a damaged text never blocks the delete. The delete of many takes the requests the user confirmed, each named by its
  account and the time it was first seen, and no other: a request that arrived later stays, also one of the same account in the place of
  a named one. A text that a named request got after the user saw the list goes with it (ADR 0028 section 2.9). A request with a damaged head is deleted as a contact is, with a
  tombstone, and a damaged list of base keys does not stop the user's delete (ADR 0011 section 2.6.7). An acceptance asks for the head by name only, so sound texts are not lost with it.
- **Each device of its own.** The texts are not in the provisioning of a linking and are not synchronised: a request accepted or
  deleted on one device stays on the others.

**Refusing strangers.** A setting of the profile, off by default, refuses the first messages of strangers. A stranger is an
account with no correspondent record and no contact row on this device that is not the own account
(`pigeon_core::message_requests::is_stranger`): a person the user added, an account that was only looked up or that a linking
carried here, and an open request are not strangers; a deleted contact, a deleted request and an evicted one are. A record that
does not read back keeps its error and is never read as a stranger. The check is one gate for both queues, after the clear
header names the sender and before anything is decrypted, so a refused message spends no one-time prekey and leaves no row. The
transaction that would store a new request reads the setting again, so a setting turned on during an open rolls that open back
whole. A refusal is permanent: the message is confirmed in the round that read it, so refused messages hold back nothing behind
them. The record is `message-request.v1.refuse-strangers`: exactly one byte `0x01` while the setting is on, no record while it
is off. Any other value is on for a receive and a typed error for the call that reads the setting; the next set replaces it. What
the setting does not cover: section 4, "Refusing strangers".

**A contact that lost its grant.** A correspondent's device with no valid grant (never received one, or `DENIED`
after a rotation and no new grant by its next read) sends through the intro queue with a ticket, padded as above. The
owner device answers a message that passes decrypt-then-bind from an accepted correspondent's device with a grant-only
message (section 2.5.1), sent through that device's intro queue at the node the message came through and never `Put`,
even when the owner holds a grant for that device (section 2.16.1, item 6). A blocked contact gets no answer. The owner device answers at most once per sender device, network and own registration version in one profile open, in memory only, and marks that answer once a node stored its blob or the device is written down for the fan-out (bound B1). When that node does not take the answer, the device is written down as still to be told, and the fan-out (section 2.15) tells it at the nodes of its contact. This is not at once. The copies for the contact in that network that no node took go first, the acknowledgement of its message among them (15 s to 30 s), and the run that finds one waits 60 s for the next. A network that already waits because somebody else is still to be told keeps its wait, 16 min at most. A copy of that network that no node takes holds the message back until its age limit (7 days by default); a copy of another network does not. Until then the texts of the contact arrive through the intro queue. The device is written down in the same way for an answer that could not be sealed and for one whose node did not answer a request in its time. A device whose account was deleted, is marked changed or no longer lists it is not written down. Only when neither happened is the device answered again at its next intro message. Every answer is itself an intro message (section 2.16), so the answer of one device is a message from the other's intro queue: within one open B1 ends that exchange. Across opens it ends at the answer token: a grant-only control message whose grant the owner already holds at that registration version or a higher one brought nothing new and gets no answer (`IntroAnswer::minted`, read from the public header of the held grant before the gate stores the new one), so each device answers a given version of the other device's grant at most once. A message with text, and a control message whose grant the owner does not hold yet or holds at a lower version, are answered: that is the heal of a lost or stale grant. Only two devices that each refuse the other's grant (so neither is ever stored) still answer each other once per open each, as before 2.16.

**Linking a device (flow F06).** The temporary bundle's publication also opens a **temporary intro queue** at the node of the QR (§3.8.5), keyed by the same rule from the temporary id and device id and bound to the device authentication key that the temporary bundle carries (in place of a `DeviceList` join). The node accepts the temporary bundle, and with it the binding, only under the identity key whose hash is the temporary id, so nobody can open or bind a temporary queue for a temporary id whose key it does not hold. The queue lives as long as the temporary bundle (§3.8.12, LV1) and is deleted with it; its blobs draw on the linking reserve only, with the per-queue caps. After scan, check, confirm and the password or presence gate the existing device takes a ticket with `ReserveIntro` under the same limiter and purpose rules and puts the provisioning (§3.8.7) with `PutIntro`; the node address and the temporary id are public in the code and nothing secret is added. The provisioning carries the existing device's write grant and every grant the account received (section 2.5.1, "Received grants are account-wide"), so the new device writes its answers of linking step 3 to the existing device's mailbox as an own device and writes to every correspondent with a normal `Put` to the node the carried grant names (section 2.16.1), through the intro queue until then. The new device reads the temporary queue with `ReadIntro`, proven by the temporary bundle's device key, and accepts only a provisioning that passes the linking checks (§3.2). The publication limits (per requester prefix, live bundles per prefix and per node) are in §3.8.5 and §3.8.12. The earmark of the reserve is counted from two in-memory totals (the stored bytes of the reserve and the unused part of the earmarks, kept as one running sum), so it adds no walk over the queues and no store read to a `PutIntro` into a temporary queue; a publish that the reserve cannot hold is refused with the same one in-memory lookup as the global cap, before any signature (§3.8.5).

### 2.8 Replay window and confirm floor

The rules are section 2.8.1.

- **The floor is set so that no fresh client write is ever below it.** A confirm is refused beyond the replay window in the node's
  future, and the floor moves to `confirm_ts - 2 W`, so the floor is at most the node's time at the confirm minus `W`, whatever the
  clocks of the reader and the node. The floor applies to a `Put` without replica treatment only, so replication lag loses nothing: an
  unconfirmed blob that reaches a node late is stored.
- **A replayed confirm is idempotent and forces no commit.** The floor only rises and an entry already in the confirmed set is
  never refreshed. The retention is keyed on the signed `confirm_ts`, not on the node's clock at the apply, so a confirm replayed
  after its entries were pruned inserts nothing and cannot refill the cap to evict newer entries. A confirm that changes nothing is
  decided by reads before any transaction (2.14).
- **The eviction watermark tells an evicted confirm from a new one.** Without it, a replay of an evicted confirm would refill the
  set and push other entries out, whether other entries share its time or it was an older late confirm that entered while the set
  had room. A confirm at or below the watermark inserts no entry, the same early drop the cap already causes; its deletes and its
  floor still apply.
- **The confirmed set is capped per mailbox**, oldest entry first, and its bytes count inside the mailbox's byte cap and the
  per-network quota, so a reader that confirms many blobs fast cannot grow node state without bound. An entry dropped before the
  retention ends only reopens the late-duplicate case for that blob (section 4, "Late duplicates"). A confirm is never refused for
  room: it must be able to delete.
- **The confirm window has no lower bound, and its refusals look alike.** A confirm in the node's future is refused with
  `TIMESTAMP_REFUSED` for a held and for an unknown mailbox alike; a replica's late confirm still applies. An id with no
  registration is verified against a stand-in `MK`, as 2.4 and 2.5 do for reads and writes, so every refusal costs one signature
  check and is the same `DENIED`, and nothing is written or deleted before the verify passes.
- **Expired entries are pruned only by the next confirm of that mailbox that changes something**, so a replay stays a read. An
  idle or a tombstoned mailbox keeps its expired entries until then (section 4, "Abandoned mailboxes").
- **Timestamps beyond `now + W` are refused everywhere**, so a writer cannot place a blob above every future floor.
- Intro tickets are single use, and registration records are version-bound with a floor that outlives the registration (2.3), so
  neither has a replay to bound.

#### 2.8.1 Replay window, confirm floor and confirmed set (values and rules)

- **At the edge.** A `Put` without replica treatment must carry a timestamp within `W` of the node's clock (section 2.5.1
  step 4). A proof is therefore usable from a client connection only for `W` after it was made; only the nodes that saw
  it could replay it (the transport is encrypted), and they meet the checks below.
- **Duplicates.** A node refuses to store a second blob with the same digest in the same mailbox while the first is
  stored, or while the digest is in the confirmed set; both are answered as applied (section 2.5.2 step 7).
- **Confirm time and floor .** The confirm, `ConfirmMailbox(mailbox_id, confirm_ts, digests,
  signature)`, signed by `MK`, carries `confirm_ts`, the reading device's clock in milliseconds, inside the signed
  bytes, with 1 to 64 blob digests (the `SHA-256` of each blob, the digest its write proof signs, section 2.5.1), strictly
  ascending:

  ```text
  pigeon.mailbox-confirm.v1 || mailbox_id (32) || u64 BE confirm_ts || u8 n || n digests (32 each)
  ```

  It is self-certifying and carries no node peer id and no nonce, so the replicas apply the same confirm; the
  encoded request is at most 2 960 bytes (section 2.12.1). A replay is seen only by nodes (the transport is encrypted) and is
  idempotent: the floor only rises and a digest already in the confirmed set stays there, so it needs no residual row. A node refuses a confirm with `confirm_ts` more than `W` in
  its future, with `TIMESTAMP_REFUSED` and its own time, for a held and an unknown mailbox alike; there is no lower
  bound, so a replica's late confirm still applies. The node verifies the signature against the `MK` of the
  registration, or against a stand-in mailbox key when the id has none (an unknown or tombstoned id), so every refusal
  costs one signature check and is the same `DENIED` (section 2.5.2, equal work); nothing is written or deleted before the
  verify passes. Each accepted confirm moves the mailbox's floor to `max(floor, confirm_ts - 2 W)`. Since
  `confirm_ts <= confirm_node_time + W`, the floor is at most `confirm_node_time - W`, and every later `Put` without
  replica treatment carries a timestamp of at least `now - W >= confirm_node_time - W`: **no fresh client write is ever
  below the floor**, whatever the clocks of the reader and the node. The floor applies to `Put`s without replica
  treatment only.
- **Applying a confirm.** One transaction under the store lock raises the floor (it never moves down), deletes the
  named blobs of this mailbox only, prunes the expired entries, inserts the new digests and evicts; the byte counters
  move after its commit, so a failure changes nothing. A confirm that changes nothing (no higher floor, no named blob
  held, no entry to insert or evict: a replay, also after a prune or an eviction) is decided by reads before any
  transaction and opens none, so a node replaying a confirm forces no commit. The reads hold the store mutex for
  `2n + 1` primary-key reads (the row of the floor and the eviction watermark, and per named digest the blob and the
  set entry; `n <= 64`) in every shape, and read no count over the set. A digest is a new entry only when its confirm
  is kept, its `confirm_ts` is above the mailbox's **eviction watermark** and the digest is not in the set; a new
  entry is always a change. When the set is over its limits and the confirm changes nothing, pruning and evicting wait
  for the next confirm that changes something (this happens only after a restart with lower limits, and `Put` is
  refused meanwhile). A confirm is never refused for room: it must be able to delete. The answer is the empty
  `ConfirmMailbox` whether or not a named blob was held (section 2.12.1).
- **Confirmed set.** A node keeps the digest of each confirmed blob for `max(3 W, H)` after the confirm's signed
  `confirm_ts`, the **repair horizon** `H` being 7 days (decided on 2026-10-24, Q8, until the swarm work fixes its
  repair period; `CONFIRM_REPAIR_HORIZON_MS` in `crates/node/src/mailbox_v1/replay.rs`, a constant, not a setting). A
  digest the node never stored is kept too, and an entry already there is never refreshed. An entry already past the
  retention when the confirm arrives is not inserted (the delete and the floor still apply), and an entry past it
  counts as absent before it is pruned. A `Put` whose digest is in the set is answered as applied and stores nothing,
  with or without replica treatment (section 2.5.2 step 7). So a confirmed blob cannot be stored again from a client
  connection at all (the window and then the floor refuse a client replay after `W`), nor by replication within the
  retention. A reader whose clock is behind by about `H` loses its own late-duplicate protection (section 4,
  "A reader clock behind by about `H`").
- **Cap of the confirmed set.** Per mailbox the set holds at most `max_blobs_per_mailbox` entries, and its bytes (40
  per entry, `CONFIRMED_ENTRY_BYTES` in the same file: the 32-byte digest and the 8-byte `confirm_ts`) count inside the
  mailbox's byte cap and the per-network quota (§4.4) with its blobs. A confirm evicts the oldest entries first, by
  `(confirm_ts, insertion order)`, until both hold, and raises the mailbox's eviction watermark (`evicted_up_to_ms`, 8
  bytes, kept with the floor) to the newest `confirm_ts` among the entries it deleted, its own new entries included;
  the watermark never goes down. A confirm whose `confirm_ts` is at or below it inserts no entry (its deletes and its
  floor still apply). A mailbox over its cap with blobs alone keeps no entry. The counts read when the store opens use
  the same formula, so a node restarts after any confirm. An entry dropped before the retention ends only reopens the
  late-duplicate case below for that blob (client writes are refused by the floor once it has passed the blob's
  timestamp).
- **Late replicas.** A replica `Put` is never refused by the floor: an unconfirmed blob that reaches a node late (a
  partition, a repair after an outage) is stored, so replication lag loses nothing. A confirmed blob that reaches a node
  by replication more than `max(3 W, H)` after its confirm is stored again; the reading device sees a duplicate (libsignal
  refuses a used message key and the client drops a digest it already processed), confirms it again, and the per-
  mailbox cap bounds the cost. Senders keep their rule: a message without an encrypted acknowledgement is sealed again once
  (2.6.2, "Re-seal"), under the same message id. **Pins:** an original and its re-sealed copy both reach the reading device,
  which shows the text once, by its message id (2.6.2, "Seen message ids (receiver)"), and acknowledges each copy under the one id,
  so the sender's copy ends as acknowledged once:
  `the_original_and_the_new_seal_both_reach_bob_and_their_acknowledgements_end_the_one_copy`; the original that arrives after its
  re-sealed copy is not shown again and is confirmed: `an_original_that_arrives_after_its_new_seal_is_not_shown_again_and_is_confirmed`;
  the re-sealed copy of a message request that was read and not accepted is not shown again:
  `the_new_seal_of_a_message_request_that_was_read_and_not_accepted_is_not_shown_again`; and the re-sealed copy of a text of an
  accepted correspondent is acknowledged, so the copy ends as acknowledged and not as unacknowledged:
  `the_new_seal_of_a_text_of_an_accepted_correspondent_is_acknowledged_and_the_copy_ends_acknowledged`
  (`crates/libp2p-client/tests/it/send/reseal.rs` and `seen_message.rs`, real nodes)
  (`crates/libp2p-client/tests/it/send/reseal.rs`). Showing the text once is the receiver's rule on the message id.
- **Future timestamps.** Refused beyond `now + W` everywhere, so a writer cannot place a blob above every future floor.
- **Bounds.** The floor and the eviction watermark are 16 bytes per mailbox; the confirmed set holds 40 bytes per blob
  confirmed in the last `max(3 W, H)`, at most `max_blobs_per_mailbox` entries per mailbox (about 400 KB at 10 000),
  within the mailbox's byte cap. An expired entry is pruned only by the next confirm of that mailbox that changes
  something; until then it counts in the mailbox's byte cap and in the node total, so an idle or a tombstoned mailbox
  keeps its expired entries (as an abandoned mailbox keeps its blobs, section 4).
- **Intro tickets** are single use and live for the challenge time to live; there is nothing to replay.
- **Registration records** are version-bound with a floor that outlives the registration (section 2.3.1).

### 2.9 Randomness

`MK` and `WK` are hedged draws of the ADR 0013 §3.3 inventory (rows 26 and 27: an OS-only key, a stand-in or a key read from a grant
is never a `MailboxKey` or a `MailboxWriteKey`). The mailbox id is derived, not drawn, and the intro ticket is a challenge nonce
(section 2.9.1).

#### 2.9.1 Randomness and the strings of the registry (values and rules)

The random values of this construction are rows of the inventory of ADR 0013 section 3.3 and are not copied here: the mailbox key `MK` (row 26), the write key `WK` (row 27), the rotation delay (row 32), the own-list re-check interval (row 33) and the own-list re-check node pick (row 34).

The mailbox id is not drawn, it is derived from `MK_public` (ADR 0013 row 10, `pigeon.random.mailbox-id.v1`, is
withdrawn). The intro ticket uses row 12 (the challenge nonce) unchanged. The `Put` timestamp and `confirm_ts` are
read from the clock port, not drawn.

The strings of this construction are held by the registry of `pigeon.` strings (ADR 0001 section 2.3; the signing domains are in
`crates/proto/src/signing_domains/registry.rs`) and, for the HKDF infos, by ADR 0013.

The strings of this construction are rows of that registry and are not copied here: `pigeon.mailbox-id.v1`, `pigeon.admission-token.v1` (a hash prefix, not a signed domain), `pigeon.intro-queue-key.v1`, `pigeon.mailbox-keys.v1`, `pigeon.mailbox-read.v1`, `pigeon.mailbox-put.v1`, `pigeon.intro-read.v1`, `pigeon.mailbox-confirm.v1`, `pigeon.intro-confirm.v1`, `pigeon.random.mailbox-key.v1`, `pigeon.random.mailbox-write-key.v1`, `pigeon.random.rotation-delay.v1`, `pigeon.random.recheck-interval.v1`, `pigeon.random.recheck-node.v1`, `pigeon.store.received-write-key.v1`, `pigeon.random.received-write-key-nonce.v1`, the retired `pigeon.mailbox-get.v1` and `pigeon.mailbox-register.v1` (they stay registered, old signatures exist, and are never signed again) and the withdrawn `pigeon.random.mailbox-id.v1` (it stays registered so no other work takes it).

The two confirm domains (by `MK`, and by the device key for intro blobs) are registered (ADR 0001 section 2.3 [A32]). The grant
record and the challenge purposes are not signed strings and need no registry row. The grant record has no string at
all, only its version byte, which is `1`, and its network id, which is 1 to 255 bytes with the empty id refused (section 2.5.1);
`crates/crypto/src/write_grant.rs` (`WRITE_GRANT_VERSION`, `WriteGrantError::EmptyNetworkId`) holds both.
The local record name of a stored grant (`grant.v1.<sender device address>.<network id>`) is a store key, not a signed or
hashed string, and needs no registry row either; the rules the store applies to it are in section 2.5.1, "What the store enforces
for a received grant".

Checked for the registry rules (ADR 0001 section 2.3): the six signing domains of this construction (the four above and the two
confirms) are prefix-free against each other and
against every registered or proposed domain (`pigeon.mailbox-get.v1`, `pigeon.mailbox-register.v1`,
`pigeon.device-bundle.v1`, `pigeon.prekey-batch.v1`, `pigeon.handle-entry.v1`, the live `pigeon.identity-doc.v2`,
`pigeon.device-list.v2` and `pigeon.profile.v2` (their `.v1` names are retired and still registered, and stay in this
check; each differs from its `.v2` name at the last byte), `pigeon.governance-op.v1`, `pigeon.mls-binding.v1`,
`pigeon.rendezvous-envelope.v1`, and the proposed `pigeon.session-binding.v1` and `pigeon.signal-listen.v1`); every
string is distinct from every other; all start with `p` (`0x70`), never a libsignal key-type byte. The two new key
kinds get their own lists (`MAILBOX_KEY_SIGNING_DOMAINS`, `MAILBOX_WRITE_KEY_SIGNING_DOMAINS`) with the rules of the
device auth key (each key signs only its registered domains; prefix-free against every other list), as [A19] did for
the node network key. The mailbox confirm
differs from `pigeon.mailbox-keys.v1` and `pigeon.mailbox-read.v1` at byte 15 (from 0); the intro confirm differs from
`pigeon.intro-read.v1` at byte 13 and from `pigeon.linking-confirm.v1` at byte 7.

### 2.10 Strings for the registry

The strings, their lengths and the prefix-free check are section 2.9.1. The two confirm domains are registered (ADR 0001 section 2.3.1 [A32]); the grant
record and the challenge purposes are not signed strings and need no registry row. ADR 0012 section 10.2 rows V6, V7 and V10 hold the new domains, the
two hash prefixes and the protocol id of section 2.12.1.

### 2.11 Requirements this ADR places on other work

Status of what other work builds; the rules themselves are in the spec.

- **Read and confirm. Built.** The node answers `ConfirmMailbox` with the registration lookup, the time window, one
  verify (the stand-in `MK` for an id without a registration), the floor, the confirmed set and the deletion (section 2.8.1),
  persisted in the mailbox store, and `ConfirmIntro` with the nonce, the custodian key of its join only, the verify with the
  intro lock released, the delete of the named blobs of the oldest read window and the release of their writers' shares
  (section 2.7.1). Both confirms share the write class within their own share (section 2.3.1). Both domains are registered and both
  wire requests exist (section 2.12.1).
- **Replication of registrations.** Replicates the registration record with its version floor on connections with replica
  treatment (section 2.5.2). A conflicting key for one id cannot exist (2.1); the conflict to handle is between versions (higher wins).
  The replication intake must reach the store through `decide_verified`, which asks for the commit bucket (section 2.3.1).
- **The swarm work.** Defines which public-network peers get replica treatment for a mailbox key; replicates blobs with their stored
  proofs; a replica applies section 2.5.2 without the lower timestamp bound and without the floor, with the confirmed set and the repair
  horizon of section 2.8.1. A blob signed by a write key that the replica already knows as superseded is refused there and stays on the nodes
  that took it before the rotation (section 4, "Rotation race").
- **Linking and ADR 0014 O3.** The publication of the temporary bundle opens the temporary intro queue (ADR 0025 section 9.5); the
  provisioning carries every grant (section 2.5.1).
- **The rotation after an own-device revoke (sdk and core, decided on 2026-10-30).** Implements section 2.6.1; the rotation and the grants to siblings are built. The delay draw is a new use of randomness: the change registers it in ADR 0013 (and its info string in ADR 0001 section 2.3.1 if it derives one) in the same change.
  **Tests that must fail:** a rotation before the deadline; a second
  delay draw; a grant to the revoked device; the registration and the `DeviceList` fetch on one connection; a lost mark
  after a restart; a device whose own key is revoked drawing a mark; a replayed stale list drawing a mark again (set
  compare, not version); the signing device of a revoking list drawing no mark; a revocation learned before the deadline
  not joining the mark, one learned after it not starting a second round with its own draw, or a key marked rotated for
  by a rotation that began before it was learned; a clock set back that holds the deadline later than now plus 48 h; a
  delay draw with modulo bias. For the siblings (Q13): a grant to a sibling that the verified `DeviceList` does not list
  active; a sibling grant written into a mailbox instead of the intro queue; a sibling grant accepted from a device that
  is not an own device or from a session below provenance `0x02`; the `DENIED` fallback not answered. It adds no
  grant-timing decoupling (Q14, accepted until the sealed sender is built in milestone M2.8).
  **Built: the stored schedule.** Its tests, by name (store: `crates/store/src/rotation_mark/tests/`;
  sdk: `crates/sdk/src/profile/devices/own_observation/tests/rotation.rs` and `crates/sdk/src/profile/devices/rotation_schedule/tests.rs`; core: `crates/core/src/rotation/tests.rs` and `crates/core/src/rotation/rounds/tests.rs`):
  a lost mark after a restart, `a_joined_revocation_is_stored_with_a_deadline_per_mailbox_and_survives_a_restart` and
  `the_rounds_that_are_due_come_back_until_they_complete_and_survive_a_restart`; a device whose own key is revoked drawing a
  mark, `a_revocation_of_the_own_key_draws_no_mark`;
  the signing device of a revoking list drawing no mark,
  `a_revocation_this_device_keeps_starts_the_rotation_in_the_keep_transaction`; a replayed stale list drawing a mark again (set
  compare, not version), `a_replayed_list_draws_no_mark`, `a_list_older_than_the_kept_one_still_marks_a_new_revocation` and
  `keys_the_mailbox_knows_give_no_verdict_and_no_draw` (core); a second delay draw,
  `a_revocation_learned_before_the_deadline_joins_the_round_with_no_new_draw`; a revocation learned after the deadline not
  starting a second round with its own draw, `a_revocation_learned_after_the_deadline_starts_a_second_round_with_its_own_draw`;
  a key marked rotated for by a rotation that began before it was learned, `a_key_learned_after_the_seal_never_joins_the_sealed_round`
  and `completing_the_first_round_leaves_the_second_pending`; a clock set back that holds the deadline later than now plus the
  maximum, `a_clock_set_back_cannot_hold_the_rotation_off` and
  `the_clamp_uses_the_maximum_of_the_setting`, a join after a clock set back below a sealed round
  (`a_join_after_a_clock_set_back_below_a_sealed_round_clamps_it_and_stays_lawful`,
  `a_join_after_a_clock_set_back_clamps_an_open_round_and_joins_it`) and the property
  `every_sequence_of_joins_dues_and_completions_leaves_a_record_that_decodes`; one draw per mailbox,
  `one_draw_per_mailbox_over_the_range_of_the_setting_so_the_networks_are_not_simultaneous`; a failing generator,
  `a_failing_draw_leaves_neither_the_observed_set_nor_the_mark`; the setting of Q12, `a_minimum_below_one_hour_is_refused`,
  `a_maximum_above_forty_eight_hours_is_refused`, `a_gap_below_one_hour_is_refused`,
  `a_minimum_equal_to_the_maximum_or_above_it_is_refused` and
  `a_changed_setting_applies_to_new_draws_only_and_never_moves_a_stored_deadline`; the post-quantum signature,
  `a_list_that_revokes_a_key_and_fails_the_post_quantum_signature_writes_no_mark`; more own mailboxes than networks,
  `more_mailboxes_than_networks_an_identity_lists_are_refused` and
  `a_record_that_would_hold_more_schedules_than_networks_an_identity_lists_is_refused` (core), the store's error for it,
  `every_refusal_of_the_rules_is_the_error_the_record_names`, and the sdk rollback of the observation on a refusal, shown
  for a clock before 1970,
  `a_clock_before_1970_rolls_back_a_revoking_observation_and_never_reads_as_zero`; the caps of the stored record,
  each at the cap and one over it with every payload complete (store `tests/decode.rs`:
  `a_record_of_the_most_mailboxes_decodes_and_is_encoded_to_the_same_bytes`,
  `a_record_of_one_mailbox_over_the_cap_is_refused_with_every_mailbox_complete`,
  `a_rotated_for_set_of_the_most_keys_decodes`, `a_rotated_for_set_of_one_key_over_the_cap_is_refused_with_every_key_present`,
  `a_rotated_for_set_that_leaves_room_for_one_key_takes_a_round_of_one_key`,
  `a_round_count_over_the_room_is_refused_with_every_round_complete`,
  `a_round_that_takes_the_mailbox_over_the_cap_of_keys_is_refused_with_every_key_present`,
  `a_network_id_of_the_most_bytes_decodes`); the product delay draw not a constant,
  `the_hedged_draw_of_the_product_is_not_a_constant`; a recovery baseline,
  `a_recovery_writes_its_anchor_and_observed_set_from_the_kept_list_and_joins_no_rotation` and
  `a_recovery_with_an_anchor_already_held_writes_nothing_and_returns_none`. The rotation before the
  deadline is in the rotation tests below; the delay draw with modulo bias stays with the bounded draw.
  **Built: the rotation.** Its tests, by name (sdk: `crates/sdk/src/messenger/rotation_run/tests/` and
  `crates/sdk/src/messenger/send/fanout/tests/`; store:
  `crates/store/src/rotation_mark/tests/decode.rs` and `stored.rs`; core: `crates/core/src/rotation/rounds/tests/`; real node: `crates/libp2p-client/tests/it/rotation_run.rs`): a rotation
  before the deadline, `a_round_before_its_deadline_is_not_rotated`, with
  `a_round_whose_deadline_passed_while_the_app_was_closed_is_rotated_at_the_next_open`,
  `a_round_whose_deadline_passes_while_the_app_stays_open_is_rotated_by_the_next_run` and the driver tests of `driver.rs`; a grant
  to the revoked device, `a_device_the_held_list_revokes_gets_no_message_even_when_a_node_serves_the_older_list` and
  `no_message_goes_to_a_device_of_this_account`; the registration and the `DeviceList` fetch on one connection,
  `the_registration_goes_to_the_class_u_node_and_no_device_list_request_goes_there` and
  `with_one_reachable_node_the_registration_still_travels_on_a_class_u_connection`; version + 1 with a new write key,
  `the_rotation_registers_version_plus_one_with_a_new_write_key` and
  `a_second_round_registers_the_next_version_with_a_new_key_and_its_grant_carries_it`; the resume without a second version,
  `a_class_u_node_that_cannot_be_reached_leaves_the_round_pending_and_the_next_run_registers_one_version`,
  `a_restart_between_the_registration_and_the_messages_tells_the_contact_with_no_second_version` and
  `the_round_names_the_version_it_made_and_the_name_survives_a_restart`; the stored link of a round, its codec and its
  transaction (`a_linked_round_decodes_to_its_version_and_is_encoded_to_the_same_bytes`,
  `a_presence_byte_other_than_0_or_1_is_refused`, and, in core, `a_link_is_lawful_only_on_a_sealed_round_at_the_least_version_or_later` and `a_version_below_the_least_is_not_a_link`,
  `a_link_is_stored_with_the_round_and_comes_back_with_the_next_due_call` (core), `a_link_and_a_failing_step_in_one_transaction_store_neither` (store), `a_second_link_of_the_same_round_is_refused_and_the_first_stays` (core)); the recipients and the floor of the session
  (`each_active_device_of_each_accepted_correspondent_gets_one_grant_only_message`,
  `a_contact_that_is_not_an_accepted_correspondent_gets_no_message`,
  `a_grant_only_message_opens_on_a_post_quantum_session_that_meets_the_floor`,
  `a_device_that_cannot_be_sealed_for_is_passed_over_and_stays_to_be_told`); who is told, the tests of `who.rs`, and in what order
  and how often, the tests of `turns.rs`; the sizes of section 2.5.1,
  `a_grant_of_the_longest_network_id_still_travels_in_the_16_kib_bucket` and
  `records_that_need_the_64_kib_bucket_are_sent_and_the_round_completes`; a removed device,
  `a_removed_device_sends_nothing_and_asks_no_node` and `a_device_removed_after_its_registration_tells_nobody`;
  one run per network, `a_run_over_the_nodes_of_one_network_leaves_the_round_of_another_network_due_and_registers_nothing_for_it`;
  the grant gate before any request,
  `a_correspondent_whose_identity_doc_does_not_list_the_network_is_asked_nothing_and_gets_no_message`; damaged local records,
  `a_correspondent_whose_stored_records_cannot_be_read_is_passed_over_and_the_round_completes`;
  and at a real node,
  `a_due_rotation_registers_the_next_version_at_a_real_node_and_the_correspondent_keeps_its_grant`, with `receive` of the CLI
  (`crates/cli/src/commands/tests/real_node.rs`) `a_round_due_at_the_open_is_rotated_by_receive_before_it_waits` and
  `a_round_whose_deadline_passes_while_receive_waits_is_rotated_by_its_next_tick`.
  **Built: the grants to siblings.** The step is `crates/sdk/src/profile/sibling_grant_send.rs` (one own-list fetch,
  then per sibling the seal of `crates/sdk/src/profile/sessions/device_send/own_account.rs` and the intro write); the fan-out
  run of section 2.15 calls it for the record of the own account. Its tests, by name (sdk: `crates/sdk/src/profile/sibling_grant_send/tests/` and
  `crates/sdk/src/messenger/rotation_run/tests/siblings.rs`; real node:
  `crates/libp2p-client/tests/it/sibling_rotation.rs`): a grant to a sibling that the verified `DeviceList` does not list active,
  `a_sibling_the_served_list_revokes_gets_no_blob_and_the_active_one_does`,
  `a_sibling_the_observed_set_revokes_gets_no_blob_when_a_stale_node_lists_it_active`,
  `a_sibling_the_kept_list_revokes_gets_no_blob_when_a_stale_node_lists_it_active` and
  `a_standby_key_of_a_sibling_id_gets_nothing_and_the_active_holder_gets_the_blob`; a sibling grant written into a mailbox
  instead of the intro queue, `the_step_never_puts_into_a_mailbox_and_opens_no_class_u_connection` and, at a real node,
  `a_due_rotation_leaves_the_grant_of_the_next_version_in_the_intro_queue_of_a_linked_sibling`; a session below the floor or
  to another account, `a_sibling_bundle_below_the_session_floor_gets_no_blob_and_the_other_sibling_does` and
  `a_sibling_bundle_of_another_account_gets_no_blob_and_the_other_sibling_does`; the step before the registration or the
  queueing, `the_sibling_step_starts_after_version_plus_one_was_accepted` and
  `the_sibling_step_starts_after_the_grant_only_messages_of_the_correspondents_are_queued`; a message to the own account by
  the contact paths, `a_grant_only_message_to_the_own_account_is_refused_before_any_directory_request`. The acceptance on the
  sibling is the own-device grant receive; the `DENIED` fallback is not built yet.
- **Node intro work (`ReserveIntro`, `PutIntro`, `ReadIntro`, intro confirm).** Implements section 2.7.1. **Tests that must fail the write (threat model section 2.15):** a queue over its byte cap; one prefix over
  its sub-cap of a queue, so that it cannot fill the queue; a prefix over
  its share through many queues; a restart that gives a prefix more than its cap plus 256 KiB; the share counted across the linking reserve and the normal slice; the earmark of the linking
  reserve (a queue is counted for the larger of its stored bytes and 256 KiB; four prefixes at their share cannot take the earmark of
  an admitted temporary queue; an invitation is refused when 256 KiB is not free; a close and the end of a grace give the earmark back); a share released
  by confirm and by expiry (and a write accepted again), and after a read without a confirm the share stays held and a write over the share is refused; no prefix in any file of the node's data directory
  after a run of intro writes (scan); the reserve refused to strangers' queues and the rest refused to linking
  queues; a budget below 64 x 256 KiB and a reserve below 4 x 256 KiB refused by setting validation; a budget full at
  its limit leaves a contact `Put` unaffected.
- **Own-device sync (Phase 2).** Copies a grant received by one device to the account's other active devices, under the accept,
  strip, SQLCipher and no-logging rules of section 2.5.1.
- **O3 (garbage collection).** Keeps the version tombstone of a removed registration (section 2.3.1).
- **The quota-full work.** It builds the write checks of section 2.5.2 and section 2.7.1, and the outer pad to the exact bucket that makes the
  bucket checks exact.
- **The data-plane work.** Blobs above 64 KiB move to the data plane with it, intro blobs included.

### 2.12 Wire

The protocol, its requests, the confirm caps and the schema rule are section 2.12.1. The intro requests ride on the mailbox protocol, not
on `/pigeon/directory/0`, because a first message above the 16 KiB bucket does not fit the directory's 64 KiB message cap (section 5,
8).
The mailbox database has one schema, and a database of any other schema number is refused, not stepped (section 2.12.1).

#### 2.12.1 Wire (values and rules)

- **Protocol.** The mailbox protocol is `/pigeon/mailbox/1` (package `pigeon.mailbox.v1`, file `crates/proto/proto/mailbox_v1.proto`; §3.12.2 V10: a new package version and protocol id for any change of meaning). It keeps one request and one response per stream and the limits of `pigeon-proto`. It carries `Register`, `Get`, `Put`, `ReserveIntro`, `PutIntro` and `ReadIntro`; `ChallengeRequest` takes a purpose ("mailbox read", "intro read" or "linking close"; "intro ticket" is refused, section 2.4.1) and a 32-byte subject (a mailbox id or an intro queue key); a timestamp refusal carries the node's time. It also carries the two confirms: `ConfirmMailbox` (request field
  12, response field 14; at most 2 960 bytes: mailbox id, 64 digests, signature and framing) and `ConfirmIntro`
  (request field 13, response field 15; at most 3 004 bytes: account id, device id, 64 names, proof, nonce and
  framing), both caps applied from the first byte before protobuf reads anything; both answers are empty and say
  nothing about whether a named blob was stored. The intro requests ride on the mailbox protocol, not on
  `/pigeon/directory/0`, because a first message above the 16 KiB bucket (64 or 256 KiB, section 2.0) does not fit the
  directory's 64 KiB message cap.
- **Schema, contact card, device key.** The node's mailbox database has one schema, number 5 (the registry tables with the admission tokens, the blob tables and the confirm tables), created directly in a new file, and a database of any other number is refused at start and left as it is (`crates/node/src/store/sqlite/registry_schema.rs`; operator view: [`docs/guide/node.md`](../guide/node.md)). The contact card carries the `AccountId` (and node addresses), not a mailbox id: the first message goes through the intro path (section 2.7.1). A device registers only a fresh mailbox key, never the device key; the two retired signing domains stay registered and are never signed again (§3.13.10 [A21]).
- **Contact card, bytes and text.** The card is one byte string, `0x02 | account id (32) | count (1, 1 to 4) | count x (length (u16 big-endian, 1 to 255) | multiaddr)`. Each multiaddr is in binary form, re-encodes to the same bytes and ends in `/p2p/<peer id>`; a peer id appears once and nothing follows the last address. The cap is 1 062 bytes (`MAX_CARD_BYTES` = 34 + 4 x (2 + 255)), checked before the version is read. The text form is what a person pastes or a QR code holds (`crates/sdk/src/contact_card/text.rs`):
  1. Alphabet: Crockford base32 of the card bytes through the one shared codec (`pigeon_proto::crockford`, [ADR 0025](0025-device-linking-bundle.md) section 9.3): big-endian bit string, 5 bits per symbol, `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, the last symbol padded with zero bits.
  2. No checksum: a corrupt text ends in a refusal (length, padding, the canonical address checks of the card) or in a claim that the directory does not prove; a checksum would be no defence against a substituter.
  3. Prefix: `PIGEON://CARD/`, a sibling of `PIGEON://INVITE/`. It carries no version; the version is byte 0 of the card.
  4. One canonical text per card: `PIGEON://CARD/` followed by the symbols, upper case, no separators. The reader accepts that text only: the prefix byte for byte (no case folding), upper-case symbols only, no whitespace inside or before the text. Of the framing only one trailing LF or CRLF is dropped. A symbol count that is not the canonical one and a padding bit that is not zero are refused, then the card bytes are checked as a card.
  5. Lengths, derived from the card cap: 1 700 symbols (`ceil(8 x 1 062 / 5)`), at most 1 714 bytes of text, and 1 716 bytes of raw input (text and CRLF), checked on the byte length of the input before anything else is read.
  6. Order of the reader: raw length, trailing LF or CRLF, prefix, symbol alphabet, symbol count and padding, card checks. Every refusal is a fixed text that holds no byte, character, index or length of the input; a pasted invitation meets the prefix refusal and none of its token is echoed.

### 2.13 Connections: the two-connection rule (amends ADR 0018 §3.1 item 2)

ADR 0018 §3.1 item 2 made one connection per node carry every protocol, and §4.2 showed that a connection links all
its requests. With the device key out of the mailbox, the connection would become the strongest link left. So:

The rule, the two classes, the default of Q3 and the number of connections are section 2.13.1. A device at rest keeps two connections to a
node instead of one, and more for as long as it does something. Each counts towards the per-prefix share of 16 (section 2.0), so a
household of many devices behind one IPv4 address uses at least twice the slots it used before (Q5, section 4).

#### 2.13.1 Connections: the two-connection rule (values and rules)

The rule amends ADR 0018 §3.1 item 2 (one connection per node carried every protocol): with the device key out of the mailbox, a connection would be the strongest link left (ADR 0018 §4.2).

- **Class U (own, unnamed):** requests that prove possession of a key only this device holds and that name no account:
  `Register`, `Challenge` with the purpose "mailbox read", `Get` and confirm of the device's **own** mailboxes, and
  signal `Listen` (ADR 0015 §2.3). A connection of this class may first send `OpenNetwork`, which names a network and no
  account ([ADR 0038 section 2.1](0038-client-access-to-the-networks-of-a-node.md)).
- **Class N (named or outbound):** everything else: directory requests, `ReserveIntro`, `PutIntro`, `Challenge` with
  the purpose "intro read" (its subject is derived from the account), `ReadIntro` and intro confirm, `Put` into other
  mailboxes (in v1 the clear envelope header names the sender), signal `Send`; and the linking requests of
  §3.8.4: `PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking` and `Challenge` with the purpose "linking close";
  and `ProveAccess` with its `Challenge` of the purpose "network access", which name the account ([ADR 0039](0039-account-proof-on-a-private-connection.md)).
- **Rule.** A client never sends class U and class N requests on the same connection. Each connection has its own
  fresh `PeerId` (ADR 0018 option A). A client that holds mailboxes in several networks uses separate connections per
  network anyway (each network is its own libp2p instance, §4.2).
- **Default (decided on 2026-10-24, Q3).** When at least two nodes of the network are reachable, the client sends
  class U and class N to different nodes, so that no single node sees both from one address; it uses one node for both
  only when one node is reachable. A `Put` into another mailbox is class N, so it never goes to the own class U node
  while the classes are split: a grant that names that node is not used for a `Put` (2.16.1, item 1). The re-check of
  the own `DeviceList` (ADR 0027 section 10) picks its node among the others in the same way.
- **One connection, one purpose.** Class N is not one shared connection. Whatever travels on one connection is linked with certainty
  (ADR 0018 section 4.2), so a command opens its own connections and drops them when it ends, and a `Put` has a connection that
  carries nothing else: on the connection that just served the records of a contact it would show the mailbox beside the
  account (section 2.16). A search by username, the reads about a contact, a first message and the re-check of the own list
  (ADR 0027 section 10) never travel on the connections of the inbox. Two things do: the answer to the intro message of an
  accepted correspondent (section 2.16.1, item 6) and the list a received message waits for.
- **Cost.** Connections of one device to one node, for each network:
  - **at rest 2**: the own mailbox (class U) and the intro queue (class N), each kept open by its notify stream;
  - **3 while the inbox uses its directory connection**, which closes 60 s after its last request, or after the proof deadline of the
    node (5 s by default) when it carried none;
  - **at most 7 held**: these 3, at most 2 of the one running command (class N; a rotation registers on a class U
    connection of its own), 1 of the re-check of the own list, which runs beside a command, and 1 of a linking offer that waits for its
    user. A connection that is ending is seen by the node for one more moment.
  Each counts towards the per-prefix share of 16 (section 2.0). Behind one IPv4 address the share holds 8 devices at rest, or
  6 at rest of which one sends, or 2 devices that hold 7 each. A dial above the share is refused, and the command ends with a
  typed transport error and can be repeated (Q5).

### 2.14 Cost per write on the node

The byte cap of a mailbox, the commit time `t_c` and the bound on forced commits are section 2.14.1. This section is the cost analysis that
shows the order of checks in section 2.3.1, section 2.5.2 and section 2.7.1 is affordable, and the measurements behind it. The gate is equal operation
counts, not time (decided on 2026-10-28); the figures are records.

**Equal work, measured.** Real crypto, median of 201 interleaved runs: `Register` takes about 262 to 266 us in every case (accepted,
floor, tombstone, held version with other bytes). `Put` with a 64 KiB blob takes about 570 to 650 us and with a 64 byte
blob about 205 to 245 us, and an unknown mailbox takes the same as the registered reference in both. The big blob proves
the hash is done, the tiny blob that the signature check is done. Registry lookup (real crypto, median of 401 interleaved runs, 300 other registrations in the table): debug 199 us (one signature check), 411 us (hit), 408 us (miss), difference 3 us (1.5%); release 27 us, 59.1 us, 58.9 us, difference 0.25 us (0.9%).

Symbols: `B` the blob size (up to 4 096, 16 384, 65 536 or 262 144 bytes); `t_dec(B)` the bounded read and protobuf
decode (`t_dec(cap)` for a confirm: its request at the cap of section 2.12.1); `t_reg` one registration lookup; `t_sha(B)` SHA-256 over the blob; `t_xv` one `XEdDSA` verification
(libsignal); `t_dup` one digest-set lookup; `t_q` the quota check (the blob count, the byte cap of the mailbox and the node total for a
contact `Put`; the intro budget for intro writes); `t_w(n)` one
transactional write of `n` bytes; `t_tk` one ticket lookup and removal in the challenge store; `t_pq` the queue caps, the source prefix's part of the queue and the source prefix share (a few
in-memory lookups, 2.7); `t_rl` the three intro buckets; `t_cust` one custodian lookup (the read of one pool row, the decode of the stored join, or of the stand-in join of 4 devices when there is none, and the look-up of the device in it; made under the intro state lock).

| Operation | Accepted | Refused at the cheapest point |
|---|---|---|
| Contact `Put` (edge or replica) | `t_dec(B) + t_reg + t_sha(B) + t_xv + t_dup + t_q + t_w(B + 72 + 32)` | replica flag without treatment, size: the bounded read only; timestamp: `t_dec(B)`; unknown id: `t_dec(B) + t_reg`; bad or superseded key: `t_dec(B) + t_reg + t_sha(B) + t_xv` |
| `ReserveIntro` | `t_dec + t_cust + t_rl + t_tk` (insert, one nonce draw) | every refusal (over a limit, not a custodian, unknown or revoked device, a linking queue over a limit): `t_dec + t_cust + t_rl`. A challenge store that cannot insert (limits of zero, an expiry that does not fit, a random source that fails) costs the accepted work without the insert: node-wide, so it tells nothing about one device. The order is the custodian lookup, the limiter, the ticket, the charge; both answers are read before either refuses |
| `PutIntro` | `t_dec(B) + t_tk + t_pq + t_q + t_w(B)` (no signature) | bad ticket or wrong purpose: `t_dec(B) + t_tk`; queue cap, source prefix part of the queue or source prefix share: `t_dec(B) + t_tk + t_pq` |
| Registration | `t_dec + 2 x key form + SHA-256(33) + t_xv` outside the store mutex, then `t_w(138)` under it (an insert or a replace only; `t_w` is bound by the fsync of the commit, `synchronous=FULL`) | size, protobuf or a key not canonical: before the signature (`t_dec`, at most `2 x key form`); a bad signature: `t_dec + 2 x key form + SHA-256(33) + t_xv`, no lock, no floor read, no transaction; a version at or below the floor, a tombstone, the held version with other bytes, a repeat and `REGISTRATION_CLOSED`: that plus one primary-key read of the floor under the mutex and no write transaction; `QUOTA_EXCEEDED`: the accepted work without the write, that is that plus one primary-key read of the floor under the mutex and, for the mailbox quota, one `PRAGMA data_version` read and the kept count (no scan under the store mutex: the count is kept), or, for the per-mailbox commit bound, one in-memory lookup; no scan and no write transaction (2.3, 2.5 equal work). In a private network an id that is not held and brings no live token costs what a bad signature costs and two in-memory lookups, with no read and no store mutex. A request over the rate of its source prefix costs `t_dec` and one in-memory lookup on the swarm loop and nothing else |
| Read (`Get`, `ReadIntro`) | one `t_xv` per read plus the challenge | `ReadIntro` on a queue with no linking binding and no custodian key is verified against a stand-in key whose private half was dropped (2.7), so it costs the same signature check and answers the same `DENIED` as a bad proof on a queue with an owner. `ReadIntro` with a bad proof costs the same for a custodian queue, an account the node lists without holding its prekeys, an unknown account and a linking queue: a miss reads one pool row and decodes a stand-in join of 4 devices (`StandInDeviceJoin`), and a linking queue makes the same lookup; the four medians are within 0.5 to 1.1 us of each other in release (127 to 128 us, one signature check 24 us) and within 3.3 us in debug (956 us, signature check 183 us). **The gate is equal operation counts, not a time bound (decided on 2026-10-28):** the four cases do the same signature checks, canonical key checks and hashed bytes, read from `pigeon_crypto::work_count`, and `crates/node/tests/integration/constant_work.rs` fails on any difference of one count (it sees a missing or an extra signature check, key check or hashed byte, however small its time; it does not see a difference in the cost of one operation or in uncounted work). The equality holds under these conditions: (a) a join of `StandInDeviceJoin::TYPICAL_DEVICE_COUNT` = 4 entries, the size of the stand-in; at another size the decode costs one canonical key check per entry and the counts differ, which is the residual (about 24.5 us per device per bad-proof `ReadIntro` in release, one lookup: a bad proof is refused before the second one; measured with real joins, a hit costs 54 us at 1 device, 79 us at 2 and 127 us at 4, so an account with 1 or 2 devices is 73 or 49 us cheaper than the 127 us miss); (b) a warm identity-key cache: a lookup of a stored account whose keys are not in the cache runs `VerifiedIdentityDoc::verify`, for a custodian or a listed account only, and counts more. The cache is cold in two cases: after a restart, and at run time when `remember()` (`crates/node/src/records/identity_doc/sqlite.rs`) clears it on reaching `KEY_CACHE_ENTRIES` = 4096, so a prober can flush it by cycling 4 096 stored accounts. This residual is accepted because the fact it shows, that the node stores the account, is already public through `FetchRecord` (ADR 0014); (c) the work that is not counted: the database row reads (a custodian queue reads the `device_lists` row and the pool row; an unknown account and a linking queue read the `IdentityDoc` row, a miss, and 2 pool rows), the copy and `peek` of the `StandInListRecord`, and the cost of each operation, which stay an on-demand measurement for a human and not an assertion. A gap of 12.7 to 13.7 us in debug has no root cause found and is not attributed to the cache or the heap layout; (d) a linking queue makes the same custodian lookup and drops its answer (`queue_owner` in `intro/service.rs`), so its map hit adds no residual. This is accepted: join presence is already public through `FetchRecord(DeviceList)`, and the lookup still cannot tell a custodian from a listed account without prekeys (`crates/node/tests/integration/constant_work.rs`) |
| `ConfirmMailbox` | `t_dec(cap) + t_reg + t_xv`, then under the store mutex `2n + 1` primary-key reads (the floor, and per named digest the blob and the set entry; `n` at most the digest cap of section 2.8.1), and no count over the set, and, only when the confirm changes something, `t_w` of the floor row, the deleted blobs and the new entries in one transaction | `confirm_ts` too far ahead: `t_dec + t_reg` (`TIMESTAMP_REFUSED`, no verify); a bad signature, another key, an unknown or a tombstoned id: `t_dec + t_reg + t_xv` against the registered or the stand-in `MK`, the same `DENIED`, no write transaction, the mutex only for the registry lookup (one primary-key read) before the verify; a replay: the accepted cost without the transaction (it forces no commit), that is the `2n + 1` reads under the mutex in every shape, also after a prune or an eviction |
| `ConfirmIntro` | `t_dec(cap) + t_tk + t_cust + t_xv`, then the read of the oldest window and, only when a named blob is held, one delete on the intro store's connection | spent, foreign or wrong-purpose nonce: `t_dec + t_tk`, before any signature; no custodian key (a linking queue, an unknown account, a listed device without prekeys, a revoked key) or a bad proof: `t_dec + t_tk + t_cust + t_xv` against the custodian or the stand-in key, the same `DENIED`; nothing named held: no write |

**`ReserveIntro` equal work.** `IntroService::reserve` (`crates/node/src/intro/service/reserve.rs`) makes the custodian lookup first, under the intro state lock as `ReadIntro` does (a lookup before the lock would leave a revocation window up to the ticket), then reads the limiter, and refuses only after both answers are known; so a limiter refusal, the refusal for a device the node holds no prekeys for and the refusal for an unknown account all pay `t_cust`, which an accepted request pays too. The invariants stay: a ticket is issued only after the limiter said yes, the limiter is charged only after a ticket was issued, and every refusal is the same `DENIED`. The lookup of a refusal reads reader connections only and never waits on the writer, and an unserved device already paid it on every request without charging a bucket, so the per-request ceiling (request rate times one lookup) does not change. The gate is equal operation counts, as for `ReadIntro`: `crates/node/tests/integration/constant_work.rs` pins a ticket on a custodian queue at 0 signature checks, 4 canonical key checks and 58 hashed bytes (the queue key: 25 + 32 + 1), and requires the refusal over the burst of the queue, the refusal over the burst of the source prefix (for a custodian queue, an unserved device, an unknown account and a linking queue), the refusal for a listed device without prekeys and the refusal for an unknown account to equal it, and a ticket on a linking queue too. The limiter, the nonce draw and the charge are in-memory work and are not counted. Condition (a) of the `ReadIntro` row (a join of 4 entries) applies to this row too: for a custodian whose join has another size the lookup of its queue costs one canonical key check per entry more or less than the lookup of an account without a join, with the same accepted residual (join presence is public through `FetchRecord(DeviceList)`); conditions (b) and (d) do not enter (the lookup reads no identity key), and the uncounted row reads of condition (c) stay uncounted.

Compared with a `Put` that checks no permission (`t_dec(B) + t_q + t_w(B)`), an accepted write adds one SHA-256 over the blob and one `XEdDSA`
verification; a refused write without the key costs at most the same and **stores nothing**. Worst case per connection: the request rate (10 per second) times the most expensive refusal, so per node
`118 x 10 x (t_dec(262 144) + t_sha(262 144) + t_xv)` per second at the connection limits.

**Measured.** `crates/node/tests/integration/write_cost.rs` (release build, run on demand with
`./dev bash tools/dev/product-artifact-check.sh wrap cargo test --release -p pigeon-node --test integration -- write_cost:: --ignored --nocapture`) times each symbol on the largest blob,
as the median of 200 runs (1 000 for `t_xv`); three runs agreed within 1 %. The machine is the project's `./dev` container
(Linux `aarch64`, 6 CPUs, on a macOS host); the repository has no separate CI machine, so repeat the command on the machine
whose figures you need.

| Symbol | What was timed | Median |
|---|---|---|
| `t_dec(262 144)` | `Request::decode` of a `Put` with a 256 KiB blob (size cap, protobuf, canonical re-encode) | 111 to 117 us |
| `t_sha(262 144)` | `BlobDigest::of` over 256 KiB | 121 us |
| `t_sha(4 096)` | the same over 4 KiB | 2.0 us |
| `t_xv` | `MailboxWriteProof::verify` (`XEdDSA`, canonical scalar) | 89 us |
| `t_reg` | `registration` lookup in the in-memory registry; the node's `SQLite` lookup is one primary-key read and is not part of the figure | 42 to 83 ns |
| `t_q` blob count of a mailbox | `SELECT COUNT(*) FROM blobs WHERE mailbox_id = ?`, served by the index alone; 10 000 blobs of 262 144 bytes in one mailbox, median of 50, release | 105 us |
| `t_q` byte sum of a mailbox (not taken) | `SELECT SUM(len) FROM blobs WHERE mailbox_id = ?`, one table row per blob because no index covers `len`; same data | 4.34 ms (first run 24.1 ms) |

A `Put` for a registered mailbox with a bad signature, through `WriteService::put` (registry lookup, hash and verification,
without the decode): 159 us. The worst case of the formula at the defaults of 118 connections and 10 requests per second is
`118 x 10 x (t_dec + t_sha + t_xv)` = `1 180 x 322 us` = **0.38 CPU-seconds per second** (computed from the measured symbols), which is about 6 percent of the six CPUs of the measuring machine and is bounded by the request rate and by the connection limits. The rate check comes
after the bounded read and the decode, so an over-rate request still costs `t_dec` and is dropped before the registry
lookup, the hash and the verification; the decode is paid for every request that reaches the node. The bound therefore
also needs bandwidth: 1 180 requests per second of 256 KiB are about 2.5 Gbit/s of incoming traffic, which is what reaching 0.38 CPU-seconds per second takes. With 4 KiB blobs (the smallest bucket) the same request count costs about
1 180 x 93 us = 0.11 CPU-seconds per second (`t_dec` + `t_sha(4 096)` + `t_xv`), the realistic worst case and the same
order as the one `t_xv` per `Get` that the node already accepts. An
unknown id and a refusal before the registration cost only the decode.

**Memory bound of `/pigeon/mailbox/1`.** The CPU bound above says how fast a node can be made to work; this one says how much
memory a request holds while it is read, worked and answered. Two ledgers of bytes in flight (section 2.0 and section 10, row "Mailbox byte
budgets") bound what the protocol itself holds, whatever the number of connections. A request reserves `request_cap(first byte)`
from the read budget `RB` after its first byte and before any other byte is read, and keeps it until the node drops the request
(when its job ends, or when the node drops it without serving it) or libp2p drops the read (a timeout, a reset, a closed
connection); an answer reserves its largest size from the response budget `SB` and from the share of the source prefix on the
loop, after the class slot and before the job is spawned, and keeps it until the write ends. Both are released by `Drop` alone,
so every end of a request releases (answered, refused, dropped over the rate or a full class, reset, timed out, connection
closed). A request that does not fit is answered `INTERNAL` after one byte, one atomic operation and 56 bytes of answer; nothing
is decoded, stored or spawned.

| Term | At the defaults |
|---|---|
| `RB`: bytes read of requests, never more than their reserve; the read buffer grows by doubling, so the memory behind a reserve is at most twice the reserve | 128 MiB of reserve (`--mailbox-read-budget-mib`), up to 256 MiB of memory |
| `SB`: answers in flight, `MAX_RESPONSE_BYTES` (1 MiB + 4 KiB) for a `Get` or a `ReadIntro`, `MAX_SMALL_RESPONSE_BYTES` (56) for the small kinds, so the answers of the `jobs` (16 + 32 + 32 slots) are inside it. `MailboxV1Codec::write_response` drops the `Response` once it is encoded and before the first byte is written, so a reader that does not read leaves the node holding the encoded bytes only, which are what the reserve counted: `SB` is held once, not twice | 128 MiB (`--mailbox-response-budget-mib`) |
| inline refusals: `connections x stream cap x MAX_SMALL_RESPONSE_BYTES`, answers that hold no reserve | 118 x 4 x 56 B = 25.8 KiB (computed) |
| decode and encode copies: a request being decoded exists twice, once in the read buffer (inside `RB`) and once decoded, and an answer being encoded exists twice until the `Response` is dropped; neither awaits, so at most one of each per runtime worker, `W x MAX_REQUEST_BYTES` | 256 KiB per worker, 16 MiB at 64 workers |
| `RBd`: bytes read of `/pigeon/directory/0` requests, the same ledger type and rules as `RB` (`pigeon_net::budget`): `request_cap(first byte)` reserved after the first byte, held until the node drops the request | 32 MiB of reserve (`--directory-read-budget-mib`, 1 to 1024; 512 x `MAX_DIRECTORY_MESSAGE_BYTES`, 512 is the 512 directory streams of 128 connections at 4 streams; the 118 connections of the defaults hold at most 472), up to 64 MiB of memory |
| `SBd`: directory answers in flight, reserved on the loop after the job slot and before the spawn: `MAX_DIRECTORY_MESSAGE_BYTES` (64 KiB) for a record fetch, `MAX_FETCH_BUNDLE_RESPONSE_BYTES` for a bundle fetch, `MAX_SMALL_RESPONSE_BYTES` for the publishes; held until the write ends, one share of an eighth per source prefix (never under one 64 KiB answer) that a native IPv6 source also holds at its /48 (the same share, 4 MiB at the default) and its /32 (`min(4 x share, floor(budget / 2))`, never below the share, 16 MiB at the default), one shared bucket for callers without a prefix | 32 MiB (`--directory-response-budget-mib`, 1 to 1024) |
| transport windows: yamux 0.14.1 credits `DEFAULT_CREDIT` (256 KiB, `W`) to every inbound stream it accepts before libp2p has negotiated a protocol on it, so the streams that are negotiating, queued or of another protocol count. The node sets `V = 2 x --max-streams-per-connection + 5` as the yamux stream limit (`set_max_num_streams`; `transport_stream_limit` and `yamux_config` of `pigeon_net::transport`, the one builder that the node and the `yamux_frames` fuzz target use): the two request-response protocols at their cap and the four streams of `identify` (its request and its push, in each direction; the node opens no request stream, its bulk streams use the places of the request streams, and it serves no `ping`) and the one notify stream ([ADR 0036](0036-mailbox-new-message-notice.md) rule 5). yamux refuses stream `V + 1` and answers with a go-away: an honest peer closes the connection, and a peer that ignores the go-away keeps at most `V` streams (`fuzz/tests/yamux_frames.rs`). The library also stops negotiating more than `V` inbound streams at once (`with_max_negotiating_inbound_streams(V)`, whose default of 128 is under `V` at the largest cap of 99). `ping` is not served: its inbound stream would live for the whole connection and keep its credit when the peer withholds window. The vendored yamux (`vendor/yamux`, `PIGEON-PATCH.md`) coalesces the bodies of small frames and sets the connection window to `V x W`, so a stream holds at most `H = 3W + 14 880 B` (801 312 B, `f = H / W` about 3.06) whatever the frame size; without it 1-byte frames held about 64 `W` per stream. Held only while the node's write on that stream is blocked, because the peer lets its send credit run out and does not read: three hold classes, below the table | **Computed** at the defaults (`V` = 13, 118 connections, 16 per source prefix): `V x H` per connection: 13 x 801 312 B = 10 417 056 B = 9.93 MiB (3.25 MiB at `f = 1`); 203 x 801 312 B = 155 MiB at the largest cap. 118 connections at the default: 118 x 13 x 801 312 B = **1 229 212 608 B = 1.14 GiB** (383.5 MiB at `f = 1`); 16 connections of one source prefix 159 MiB (52 MiB at `f = 1`). The ceiling grows linearly with `--max-streams-per-connection` and `--max-incoming-connections` |
| frame body: the vendored yamux reads the body of a data frame into one buffer of the length its header claims, up to `MAX_FRAME_BODY_LEN` (1 MiB, `src/frame/io.rs`; a longer claim is refused at the header), and checks the window of the stream only once the body is complete, so a peer that sends the header of a 1 MiB frame and then its body slowly holds that buffer outside `H`. A connection reads one frame at a time; a QUIC connection has no yamux buffer | **Computed**: `connections x 1 MiB` = 118 x 1 048 576 B = 123 731 968 B = **118 MiB** at the defaults, 1 MiB per connection beside its 9.93 MiB of windows |
| QUIC (off by default): `max_concurrent_stream_limit = V`, `max_stream_data = W`, `max_connection_data = V x W` (`TransportWindows::quic` of `pigeon_net::transport`; `libp2p-quic` 0.14.0 `config.rs` maps them to `stream_receive_window` and `receive_window`, disables uni streams, `max_concurrent_uni_streams(0)`, and datagrams, `datagram_receive_buffer_size(None)`). Per stream the bound is derived from `quinn-proto` 0.11.19 `connection/assembler.rs`, see "QUIC bound" below: `H_q <= 2.5 W + chunk metadata` = 917 632 B (computed) | buffered bytes `V x W` per connection (flow control): 3.25 MiB at the default; memory `V x H_q` per connection: 13 x 917 632 B = 11 929 216 B = 11.4 MiB at the default (9.93 MiB with `H` for yamux); 118 connections: 1 407 647 488 B = **1.31 GiB** (computed) |

`2 x RB + SB` is 384 MiB and `2 x RBd + SBd` is 96 MiB: that is what the four ledgers bound (480 MiB together).

**Private networks add two terms to the sum: the page caches of their stores and their members in memory.** `--max-incoming-connections` is the total of the node, and each private network
takes a fixed part of it (16 by default, the dials to its own peers included). With 3 private networks the public instance
admits 70 connections and the networks hold 3 x 16 = 48, 118 in all, so the transport windows stay at 118 x 13 x 801 312 B =
1 229 212 608 B and the frame bodies at 118 MiB. Clients reach every network through the one client endpoint, whose requests draw
on the same four ledgers, so those stay one set for the node. Each private network, and the empty set beside them, has stores of its
own ([ADR 0038 section 2.4](0038-client-access-to-the-networks-of-a-node.md)): 12 SQLite connections, a writer and a
reader for each of the 5 stores of the directory, 1
to the mailboxes and 1 to the intro queues, each with a page cache of at most 2 100 KiB (the SQLite default of 2 000 KiB of pages, and what
it keeps beside them). With 3 private networks that is 4 x 12 x 2 100 KiB = 98.4 MiB. Each private network keeps its members in memory, at most 11.66 MiB
([ADR 0039 section 2.4](0039-account-proof-on-a-private-connection.md#24-the-memory-bound)), 35.0 MiB for 3. So the sum is
1 786.3 + 98.4 + 35.0 = 1 919.7 MiB = **1.87 GiB**, 1 983.7 MiB = 1.94 GiB with
the 64 MiB baseline, under 2 GiB (computed). A 2 GiB host then has about 64 MiB for what is outside the sum, and about 12 MiB with
a QUIC listener on: too little, because the defaults are sized for a node with no private network. A node with private
networks needs 2.25 GiB for up to 3 of them and 37 MiB more for each further one, or a lower `--max-incoming-connections`: by
6 for the first network and by 4 for each further one (118 to 104 with 3), and by 17 in all with QUIC on and 3 networks (118
to 101). That keeps about 198 MiB for what is outside the sum (computed: 24.6 MiB of page caches for a set of stores, 11.66 MiB
of members, 10.93 MiB for a TCP connection and 11.4 MiB for a QUIC one). With 3 networks at 104 connections strangers have 41
slots of the public instance and not 55. **Measured** (2026-12-25, release, `memory_rss::page_caches`): 48 connections with a full cache hold 100 772 KiB,
2 099 KiB each. Each private network also keeps its registrations and the hashes of its admission tokens in memory
([ADR 0038 section 2.2](0038-client-access-to-the-networks-of-a-node.md)): at most 512 bytes for each mailbox and 64 for each token, so
(512 + 64) x its share of the stored bytes / 1 MiB, which is 72 KiB for each network at the defaults and 72 MiB at a share of
128 GiB (computed; `an_entry_of_the_table_stays_under_its_bound` holds the sizes). And it has one more connection to its
directory, for the look for changed members (ADR 0039 section 2.3), which keeps no page: the 100 KiB that a connection holds
beside its pages, for each private network (computed). These are outside the sum. What grows with the networks is outside the sum, as it is for the
public instance: each instance has its own pool of 128 connections in their handshake, 4 x 128 = 512 at 3 networks, which the
measurement below does not fill. **Measured** (2026-12-23, release,
loopback, Linux on x86-64, `memory_rss::private_networks`): a node with 3 private networks and 118 connections open (70 public,
16 on each network), 9 streams on each connection and the 256 KiB credit of all 1 062 streams spent in bulk writes, 265 MiB
sent, peaks at 306 MiB (`VmHWM`; 26 MiB before the first connection, 31 MiB with the connections open). Bulk writes are the
light case: a stream of one-byte frames can hold 3 credits, which this run does not send. A private instance has the same
`TransportWindows` as the public one, so its connections cost what `memory_rss::transport`
(`rss_of_one_byte_frames_at_the_stream_limit_stays_under_the_transport_term`) measures for each connection, and the sum above
stays the computed bound.

**A node that stores large objects adds one term: what it holds while it serves them** ([ADR 0009 section
2.10](0009-data-plane.md#210-objects-of-a-node)). Without `--data-plane-store-cap` the term is 0. Each bulk stream that is answered holds one piece of
a block, 64 KiB, and one proof, at most 1 536 B: 512 streams x 67 072 B = 34 340 864 B = 32.75 MiB at the defaults, and 40 streams =
2 682 880 B = 2.56 MiB more for each private network (`the_worst_case_is_the_sum_of_the_guide`,
`crates/node/src/config/data_plane/tests.rs`). The 16 reads of the disk hold 64 KiB each, 1 MiB for the node. So the sum is
1 786.3 + 33.75 = 1 820.1 MiB = **1.78 GiB**, 1 884.1 MiB = 1.84 GiB with the 64 MiB baseline, and a 2 GiB host with QUIC off has about
164 MiB for what is outside the sum, about 112 MiB with a QUIC listener on. With 3 private networks it is
1 919.7 + 33.75 + 7.7 = 1 961.1 MiB = **1.92 GiB**, 2 025.1 MiB = 1.98 GiB with the baseline, which leaves about 23 MiB; 2.25 GiB still
hold it, with 40 MiB more and not 37 for each further network. On a 2 GiB host `--max-incoming-connections` is 4 lower than the limits
above to keep the 198 MiB, with up to 3 private networks (computed, not measured). The buckets that count the served bytes, at most 4 096 entries in
each table, are bounded tables outside the sum. Serving uses 16 of the blocking threads, and 2 more are kept for the node's own work with
objects.

**A pull adds 12 MiB while it runs** (computed, not measured). One pull runs at a time in the whole node, and a download has at most 12
streams to all nodes together ([ADR 0009 section 2.9](0009-data-plane.md#29-the-block-protocol-request-answer-and-download)). Each stream
holds at most one block, also while the disk takes it, and a block has at most 1 MiB: 12 x 1 048 576 B = 12 582 912 B = **12 MiB**, 3 MiB
with blocks of 256 KiB. The proofs of these blocks, at most 1 536 B each, are 18 KiB. The check of what is on the disk already holds one
block and is over before the first stream opens. So a node that stores objects has 1 820.1 + 12 = 1 832.1 MiB = 1.79 GiB, 1 896.1 MiB = 1.85 GiB
with the baseline, and a 2 GiB host with QUIC off has about 152 MiB for what is outside the sum, about 100 MiB with a QUIC listener on. With 3
private networks it is 1 961.1 + 12 = 1 973.1 MiB = 1.93 GiB, 2 037.1 MiB = 1.99 GiB with the baseline, which leaves about 11 MiB. A limit
of 5 connections less, and not 4, keeps the 198 MiB (45.8 MiB, or 53.4 MiB with 3 private networks, against 5 x 10.93 = 54.7 MiB). The connections that a pull dials, at most 8, are outside
the sum, like those that the node dials to its `--peer` nodes: each can hold 10.93 MiB over TCP, 87.4 MiB for 8, and 11.4 MiB over QUIC.

**The response share per source prefix.** The share of an eighth of `SB` and of `SBd` is counted at every level of the source: a native IPv6 source counts at its base prefix (`--ipv6-prefix-bits`, /56 by default), its /48 and its /32; an IPv4 source and an IPv6 source that embeds one (section 2.0, "Source prefix grouping") count at its base prefix only. The /48 holds at most the share, and the /32 at most `min(4 x share, floor(budget / 2))` and never less than the share: at the defaults 16 MiB and 64 MiB of `SB` (128 MiB), 4 MiB and 16 MiB of `SBd` (32 MiB). Every level is checked before any is charged, a refused reserve charges none, and a reserve gives back every level it charged when its answer is dropped. A source that rotates through the base prefixes of one /48 therefore holds the share of that /48 and no more: to hold the whole of either budget with stalled readers an attacker needs 8 /48s in at least 2 /32s (computed: 7 x 16 = 112 MiB and one /32 of 64 MiB are below 128 MiB; 7 x 4 = 28 MiB and one /32 of 16 MiB are below 32 MiB). A caller with no source prefix has one bucket at the base level only.

**The terms above fit a 2 GiB host with QUIC off (decision of 2026-11-22; computed).** The defaults are sized so
that the sum of the terms above, for a node with no private network, stays under 2 GiB: the four ledgers 480 MiB, the decode and encode copies 16 MiB (64 workers), the inline
refusals 26 KiB, the transport windows 1 229 212 608 B = 1 172.3 MiB (118 x 13 x 801 312 B) and the frame bodies 118 MiB (118 x 1 MiB). The sum is 1 786.3 MiB = **1.74 GiB**;
with the 64 MiB baseline that the measurement tests add for the runtime, the database and the code it is 1 850.3 MiB = **1.81 GiB**,
under 2 048 MiB. With a QUIC listener on (off by default) the window term is 1.31 GiB (1 342 MiB) and the sum is 1 838 MiB = 1.80 GiB
(1.86 GiB with the baseline), still under 2 GiB; the connection limit counts TCP and QUIC connections together, so the two window terms
do not add, and a QUIC connection (11.4 MiB) holds more than a TCP one with its frame body (9.93 + 1 MiB), so the frame-body term does not add either. Not in the sum: the memory of the system itself, the 128 connections in their handshake, the connections the public instance dials to
its `--peer` nodes (9.93 MiB of windows and 1 MiB of frame body each, outside the incoming limit), the certificate of the peer that the TLS
state of each connection keeps, at most 64 KiB (118 x 64 KiB = 7.4 MiB, computed; no session is kept after the connection, ADR 0004 section 6), and the node's bounded tables (read challenges, kept request
buckets, caches), which no test measures at their full fill. A 2 GiB host with QUIC off leaves about 198 MiB for them: that is the host the
defaults are sized for (not measured; the distributed DoS run measures it). With QUIC on a 2 GiB host leaves about 145 MiB, too little. A host with less
memory, or with QUIC on at 2 GiB, lowers `--max-incoming-connections` and `--max-streams-per-connection` (the guide gives a line for the
memory a host needs). The test
`the_transport_window_term_at_the_defaults_is_1_230_815_232_bytes` (`crates/node/src/config/connection_defaults_tests.rs`) binds the
window figure to the defaults, `the_frame_body_term_at_the_defaults_is_134_217_728_bytes` the frame-body figure, and
`a_frame_body_over_one_mebibyte_ends_the_connection_at_its_header` (`fuzz/tests/yamux_frames.rs`) the 1 MiB of the vendored yamux. A directory request or answer that does not fit
is dropped unanswered at the first byte (never answered `INTERNAL`: the directory answers `INTERNAL` only for a fault of the
node, never for a request), counted in the 60 s summary line of the
protocol (`over_budget`), and the SDK reports a typed transport error and never retries on its own.

**The transport term is the largest term, and it is a stated residual.** The budgets bound what the
two protocols hold; the receive windows of streams whose node-side write is blocked are held beside them. With the stream limit and
the vendored yamux the term is `connections x V x H`, derived from the source above: 1.14 GiB at 118 connections and `V` = 13 at the defaults, 383.5 MiB if every stream held only its credit (computed). The defaults keep the terms above under
2 GiB with QUIC off (above); the term is still linear in both limits, so an owner of a host under 2 GiB lowers `--max-incoming-connections` and
`--max-streams-per-connection`. The threat model, section 2.9, "Transport receive windows", carries the residual with its numbers;
it is closed by the distributed DoS run of milestone M5.

*The three hold classes.* A stream's bytes stay in the receive window while the node does not read it. The node stops reading a
stream whose write is blocked: the peer floods `ls` or `na` during the negotiation, or sends on after the node answered, so that
the node's send credit on the stream is zero, and does not read the answer. Three writes can block, each with its own limit:

| Class | Write that blocks | Limit and source | Streams per connection |
|---|---|---|---|
| (a) negotiation | the `multistream-select` listener's reply (`ls`, `na`, the protocol echo) | 10 s, the negotiation timeout (`SubstreamProtocol::new`, `libp2p-swarm` 0.48.0 `handler.rs`) | up to `V` (13) |
| (b) inbound `identify` reply | `send_identify` of an inbound `identify` stream | 60 s, `STREAM_TIMEOUT` in `libp2p-identify` 0.48.0 `handler.rs` | at most 10, `MAX_CONCURRENT_STREAMS_PER_CONNECTION` (the library drops the 11th) |
| (c) a request answered before it ends | the answer of a request stream whose request the codec did not read to its end: a directory request whose first byte starts no request (`Unreadable`, answered `INVALID` by a `Publish` job), a mailbox request over `RB` (`INTERNAL`) | the request timeout, 30 s by default (`--request-timeout-secs`, validated 1 to 120 at start: the hold is the value set, at most 120 s) | up to `V - 10` (3) at the default |

The ceiling `V x H` does not change: every stream of every connection can be held at once. What changes is the price, because
a held stream is replaced as soon as it ends and the classes hold from 10 s to the request timeout. Figures, all **computed** from
the table and from `H` (an upper bound of what a stream holds), counting the attacker's cost as the credit `W` = 262 144 B it
must send for each stream it holds, not the wire bytes of the frame headers:

- Ceiling: 118 x 13 x 801 312 B = 1 229 212 608 B = 1.14 GiB.
- Bytes held per byte per second sent, for a stream held `T` seconds and replaced: `T x f` with `f` = 3.06: 60 x 3.06 = 183.6,
  **about 184** for class (b) (class (a), held 10 s, gives about 31); class (c) at 30 s,
  91.8, about 92.
- The rate that holds the ceiling, per connection 10 streams of class (b) and 3 of class (c) at the defaults:
  `10 x W / 60 s + 3 x W / 30 s` = 43 691 + 26 214 = 69 905 B/s; at 118 connections 8 248 798 B/s, **about 8.2 MB/s (66 Mbit/s)**. Averaged over that mix, the ceiling is 1 229 212 608 / 8 248 798 = 149.0 bytes held per byte per second sent.
  With class (a) alone, replaced every 10 s, the ceiling needs 118 x 13 x `W` / 10 s = 40.2 MB/s (322 Mbit/s), so (b) and (c)
  are the cheap classes. A longer `--request-timeout-secs` (at most 120) lowers the rate for class (c) in proportion.
- What one 1 Gbit/s host (125 MB/s) reaches: the whole ceiling, 1.14 GiB, because the rate that holds it is 8.2 MB/s. That ceiling is inside the 1.81 GiB sum above; that ceiling does not scale with the bandwidth of the
  attacker.

Per peer a client reaches `4 connections x 4 streams x 262 312 B` = 4 196 992 B, about 4 MiB of `RB`; per
source prefix `16 connections x 4 streams x 262 312 B = 16 787 968 B`, which is less than `RB` (134 217 728 B); seven prefixes reach 117 515 776 B, which is less, and all 118 established connections (seven full prefixes and one of 6) reach 123 811 264 B, which is less as well (computed): at the defaults the established slots cannot hold `RB`. 128 connections would reach 134 303 744 B, which is not less, so an operator who raises `--max-incoming-connections` to 128 or lowers `--mailbox-read-budget-mib` gets the residual back, and for that operator the established slots take 8 IPv4 addresses (the threat model, section 2.9, "Residual, half-open and established connections"): holding `RB` is no cheaper than holding every established slot, which refuses every new incoming connection at the same price (the handshake pool takes 16). With a reserve for `--peer` nodes (R of 1 or more) the strangers hold at most 117 connections at the defaults, which reach at most 122 762 016 B, below `RB` (computed). The per-prefix share of the response budget (an eighth of `SB`) applies to `SB` only: the read codec
has no peer and no address, so `RB` has no per-prefix share, and `RBd` has none either. Eight source prefixes at the stream cap
therefore fill `RB`: the stated residual of the threat model, section 2.9, "Stream count", whose numbers (connections, peer
ids, streams, duration) are there. The same holds for `RBd`, next.

*QUIC bound (off by default).* QUIC holds a stream's bytes in the `quinn-proto` 0.11.19 assembler (`connection/assembler.rs`),
not in yamux chunks. Its rules, read from the source: the unread bytes of a stream are at most its receive window, `W`
(`stream_receive_window`); after each inserted frame the assembler defragments when `over_allocation > max(32 768, buffered x 3
/ 2)` or when it holds more than `COMPACT_THRESHOLD` = 2 048 chunks (`2 x MAX_CHUNKS`, `MAX_CHUNKS` = 1 024) and rejects the
frame if the count is still over `MAX_CHUNKS` after that. So memory behind a stream is at most the buffered bytes plus the
over-allocation: `W + 1.5 W` = 2.5 W = 655 360 B at `W` = 256 KiB (the 32 KiB floor is under 1.5 W), plus the chunk metadata: at
most 2 049 `Buffer` entries of 56 B (`u64`, `Bytes`, `usize`, `bool`, padded; computed from the field layout) in a vector of at
most twice that capacity, 229 488 B, and 16 B of allocator header for each of 2 049 allocations, 32 784 B. Total `H_q <= 917 632 B`
(computed), about 3.5 `W`, against `H` = 801 312 B of yamux (3.06 `W`): the same order, 1.15 times `H`. Per connection the buffered
bytes are at most `V x W` (`receive_window = max_connection_data`), the memory at most `V x H_q`; at 118 connections 118 x 13 x 917 632 B = 1 407 647 488 B = 1.31 GiB (computed), against 1.14 GiB for TCP. The hold classes above apply to QUIC streams as to TCP ones: a blocked write belongs to the stream, not to the transport. QUIC stays off by default until the M5 distributed DoS run ([ADR 0003 section 6.1](0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)): this bound is derived, the run measures it.

*A client connection that is lost.* A connection opens its network before its first request, and what a lost one does depends on
what it said there ([ADR 0038 section 2.1](0038-client-access-to-the-networks-of-a-node.md),
[ADR 0039 section 2.1](0039-account-proof-on-a-private-connection.md)). Every new connection has a new `PeerId`.

| Connection | After a loss | A request that was out |
|---|---|---|
| public network, class U or N | the next request dials again | ends as lost; a `FetchRecord` that a dropped call left out is asked anew, once |
| private network, class U, and a linking connection there | the next request dials again and opens the network first | the same |
| private network, class N | nothing dials again: the connection proved the account, it keeps no way to the device key, and every later request on it fails | ends as lost on that connection. The holder asks a read anew on the next one; a batch of one-time prekeys goes out there only marked as sent before |

In the last row the holder opens another connection, which opens the network and makes a proof of its own. The receiver does so for
its intro queue before the next read, and for its directory connection when work asks for it, never while it is idle. A removed
device opens none. A dial that a window of `receive` cuts goes on in the next window. A connection whose network or proof gets no
answer in 30 s (`OPERATION_TIMEOUT`), or another answer than the expected one, is closed with nothing more sent on it, and no
request goes to another network in its place.

*The client connection.* The client serves no protocol, listens nowhere and opens requests one at a time, so its stream limit
is its own request streams, its notify stream and the streams the node opens to it, and it replaces the `yamux` default of 512 streams and the QUIC
default of 256. `Vc` = `Oc` + `Ic` + `Nc` = 2 + 0 + 1 = **3**, written as a constant (`CLIENT_STREAM_LIMIT` in `pigeon_net::transport`):
- `Oc` = 2, the request streams: the read that is held (see "A read that outlives its call" below), and one other request or the
  rest of a dropped one. One swarm holds one connection to one node and the owner thread of the SDK runs one command at a time,
  so beside the held read at most one request is waited for. The caller of a request can stop waiting before its stream ends:
  the request times out (30 s, `OPERATION_TIMEOUT`), or its command is dropped because the caller left or the handle closes (a
  close drops the connection as well). On a connection that stays, the stream of such a request remains until `libp2p` ends it, at
  most 10 s of negotiation (`SubstreamProtocol`, `libp2p-request-response` 0.30 `handler.rs`) plus 30 s of I/O, 40 s from the send.
  So a read that timed out can linger 10 s beside the next one; a request of a command in those 10 s finds no room, `yamux` ends
  the connection on the side of the client (`poll_new_outbound`, `TooManyStreams`), the request fails at once with
  `ConnectionClosed`, and the next one dials again (a connection that proved an account does not: the table above). A window of `receive` that ends does not add a stream: the app receives in
  windows of 2 s, and a node that answers nothing holds one request stream and the notify stream however many windows pass. Test:
  `a_silent_node_holds_one_request_over_many_windows_and_the_connection_stays`
  (`crates/libp2p-client/tests/it/handle/silent_node.rs`).
- `Nc` = 1, the notify stream ([ADR 0036](0036-mailbox-new-message-notice.md)): the client opens it on the connection of its reads
  and at most one is open per connection (the connection refuses a second subscribe while one is up, and the node refuses a second
  stream of the same connection), so it is one more outbound stream beside the requests, held for the life of the connection
  rather than for 40 s. It is `NOTIFY_STREAMS` in `pigeon_net::transport`; a second client-opened protocol raises `Nc` in the same change.
- `Ic` = 0, the streams the node opens. The behaviours of the node that open a stream to a peer are `identify` and the bulk streams, and a bulk stream is opened only on a connection of the node class ([ADR 0040](0040-member-node-forwarding.md)) (the mailbox
  and directory protocols never send a request, the connection gate none): `libp2p-identify` 0.48 would ask at connect and every
  five minutes, but the connection gate of the node drops every outbound request on a client-class connection (ADR 0034 section 2.4,
  class table), and a client runs no `identify` and opens no stream of that kind, so the four streams of `IDENTIFY_STREAMS` are
  all on the side of the node. An instance whose node opens streams to a client restates `Ic` and `Vc` in the same change (a private instance is no such
  case: it opens the streams of `identify` and of the forwarding between members, and no client is a member of a private network), as does any behaviour of the node that opens streams to clients.
- `yamux` counts both directions in one table (`vendor/yamux` `connection.rs`: `poll_new_outbound` and the `SYN` branches), so
  stream `Vc + 1` is refused at its 12-byte header with a go-away, before a stream exists (an honest peer closes the connection, one
  that ignores it keeps `Vc` streams, as on the node), and a body claim over 1 MiB is refused at its header as on the node. `set_max_num_streams(3)` sets the connection window to 3 x `W` = **786 432 B** (rule Y-W) and the stream
  window stays `W` = 256 KiB. QUIC (`TransportWindows::CLIENT.quic`): `max_concurrent_stream_limit` = `Ic` = 0 (`libp2p-quic` 0.14
  maps it to the bidirectional streams the peer opens and disables the unidirectional ones), `max_stream_data` = `W`,
  `max_connection_data` = `Vc` x `W` = 786 432 B. The first stream of the node is blocked by the stream credit, and the streams of
  the client are its requests, at most `Oc`, and its notify stream, `Nc`, so the total is at most `Vc` on both transports. Neither `with_max_negotiating_inbound_streams` nor any other limit is
  set: `Vc` on `yamux` and `Ic` on QUIC bound the streams in negotiation.

*A read that outlives its call.* A read of the own mailbox or of the own intro queue is two requests: one asks for the number of
the node, and one is signed over it. The program waits for the inbox in short windows, and on a slow line neither read fits in
one. A window that ends, or a command of the person that takes its turn, therefore drops the wait and not the read: the request
that is out stays with the connection, and the next poll goes on with it (`OwnMailboxNode::fetch_on`,
`IntroNode::read_own_intro_on`; `crates/libp2p-client/src/libp2p_node/held.rs`). The limits:

| Limit | Value | Why |
| --- | --- | --- |
| One request | 30 s from its sending (`OPERATION_TIMEOUT`) | It counts from the sending and not from the call that waits, so a node that answers nothing gets one request at a time and not one in each window. An answer that came in time is used also when it is taken later. `libp2p` ends a request sooner, after 10 s, when the node does not even agree on the protocol of the stream; that is a timeout too, not a lost connection |
| One read | 60 s from its first request (`READ_LIMIT`) | Two requests of 30 s. A number is signed over inside its 30 s only. A read that is older is not used |
| Asked anew | once for a read, inside the same 60 s | A held request can meet a connection that was lost while nobody waited. The 60 s do not start again, else a node that answers the number late and then closes the connection would hold the mailbox for 120 s. A call that has signed its proof has no second one, so it returns the error. A read that times out at its 60 s counts as no answer, since the first read that got none, and not as a failure (`reads.rs`), because its second try may have had less than 30 s; a failure from before stays. A node that is gone fails the next read that a program waits for. A node that gives the number and then loses the connection before each page can end every read this way: it is not told as failed, and only the time since the first of those reads tells it. It hides no more than a node that answers with an empty page |
| Reads out | one for each source | The same source is never asked twice at a time |
| The turn of the queue | at most 60 s after the mailbox was asked, and after at most 8 messages in a row of the mailbox (`MESSAGES_IN_A_ROW`), 64 while the last read of the queue failed (`AFTER_A_FAILED_READ`) | A mailbox that always has more would hide the first messages of new contacts. It costs one read of the queue for each 8 messages of a burst. The queue of split roles is at the node of another operator: one that answers nothing takes 30 to 60 s for each turn, so it gets one in a page of messages until it answers |
| The mailbox while the queue is read | read again at a notice of its stream, 500 ms after the last round at the earliest; with that stream not up, 10 s after its last outcome or after the start of the read of the queue, whichever is later (`WITHOUT_A_STREAM`) | The wait for the queue ends there and the held read of it goes on, with the time it was first asked at. So a queue that answers nothing holds back a message of the mailbox only in the case of the next row. The first round of every open runs before the stream is up |
| The queue while the mailbox has news | waited for alone, and read first, after a read for news that took over 15 s (`SLOW_NEWS`), and when a read of it got no end in its 60 s; it is alone for the read that is out, 45 s more at most, and for one new read of 60 s, so 105 s at most in a program that waits without a pause. It is 130 s when a read of the mailbox takes over 45 s, because the one that is out is asked anew after the turn, and 60 s more, once, when the program drops a call of over 30 s before its time is over: the late read of the queue is asked anew then too. In a program that pauses for more than 60 s, a new read that gets no end either counts as a failed turn, and the mailbox is read in the third call at the latest; with shorter pauses it is 105 s and three calls | The number of the queue is signed only inside its 30 s and only while the queue is waited for. A slow mailbox that always has news would keep the first messages of new contacts away without an end, and the end of the round too: the wipe, the prekey step and the sweep. 15 s are half of the life of a number |
| Memory | one page for each source: 1 052 672 B, 2 105 344 B for a receiver, 134 742 016 B (128.5 MiB) for 64 receivers (computed) | A page that came while nobody waited is kept until the next poll of its source |

*Which source is waited for.* One source is waited for at a time, and the read of the other one stays out. Everything that
changes the order, with what ends it (`crates/sdk/src/messenger/receiver/round.rs`):

| State | Waited for | What ends the wait | Set by | Cleared by | Bound |
| --- | --- | --- | --- | --- | --- |
| At rest | the mailbox, then the queue | the end of the read; for the queue also news of the mailbox | the end of every other state | | 60 s for each read |
| The mailbox has news | the mailbox, then the queue | as at rest | a notice, or 10 s without a stream, in the wait for the queue | the end of the round, or a turn of the queue | 60 s; the queue is asked for after three reads of the mailbox at the latest, 180 s, and six calls more in a program that pauses (one that ends a round in which the queue came first, one of the next round, one for news) |
| Messages in a row | the queue, then the mailbox | as at rest | 8 messages of the mailbox, 64 after a failed read of the queue | the end of a read of the queue; a failed turn of it | 60 s, then a turn |
| The turn of the queue | the queue alone | the end of its read, and no news | a read of the mailbox for news that took over 15 s, in a round in which the queue has not ended; a read of the queue that got no end in its 60 s; a failed turn of the mailbox | the end of a read of the queue; a failed turn; nothing else: a read of the other source that gets to its 60 s meanwhile is forgotten | 105 s, 60 s more after a dropped call as above, or two calls of a program that pauses |
| The turn of the mailbox | the mailbox, then the queue | the end of its read | a read of the mailbox that got no end in its 60 s; a failed turn of the queue | the end of a read of the mailbox; a failed turn; nothing else: a read of the other source that gets to its 60 s meanwhile is forgotten | 60 s, or two calls |

A read gets no end when the calls that wait for it stop before one, and a program that pauses for more than 60 s leaves such
a read at each call. A turn is one new read, asked for first in a call. One that was asked for later in a call, after another
read, is asked anew at the start of the next call when it is over 30 s old then, for its number cannot be signed any more, or
over 60 s when that call waited for it for 30 s. When the read of a turn gets no end, the turn has failed: the round notes
the source as failed and gives the turn to the other one, so it reaches its end, and the prekey step and the wipe do not wait
for a source that gives no answer at all. With one source silent the other one is read in the third call at the latest, in
both directions. A program that pauses for more than 60 s gets an answer only from a source whose read fits in one of its
calls. When each of the two reads fits in a call and both together do not, both sources are read in turn, but no round ends,
because no outcome is used after 60 s. The same can happen, also without a pause, when the node of one source gives a number
just in time and never a page, so that each of its reads lasts almost 60 s. The prekey step and the prune do not wait for
that without an end: when the calls of one hour ended no round, the next call does them before its reads. The hour counts
from the first call after the last end, so a program that was away for a day after the end of a round reads first, as always. One that was away in the middle of a round makes the step first; a rotation that waits for the wipe of that round then comes with the next step, a day later.

The held read is dropped with its receiver, at a close, by a read for another mailbox, and by a read that a command makes for
itself (`fetch`, `read_own_intro`): such a read is always asked for after the command began, because a held answer is no proof
that no acknowledgement waits and no source for a new grant. It holds the public names of the thing, the number of the node or
its answer, and no key: the call that signs brings the key. A confirm goes on over windows in the same way, for the same list of
blobs only; it has a place of its own, so it never drops a held read. The confirm of the mailbox is one request, held under the
mailbox and the digests and not under the time that it was signed at. A node that refuses that time ends it, and the corrected
confirm is a new request.

*The place beside the held read.* The confirm of the queue and the delivery of an answer to a first message
(`IntroNode::send_intro_on`) share that one place, so the connection of the intro queue has three streams at most: the held read,
one of the two, and the notify stream. The one that is out keeps the place: while an answer is on its way no confirm is
sent and its names stay due for a later round, also when the program asks for the confirm (`confirm_delivered`, which returns and
waits for nothing); while a confirm is out the answer waits. The directory connection of a receiver has a place for one held
request (`DirectoryNode::request_on`), which another request replaces, and no notify stream. A held fetch of a record whose
connection was lost is asked anew once. The node closes a connection that opens no stream for some time, and a directory
connection may have been idle since the unlock, so this also holds in the call that sent the request. Any other request returns
its error: the node may have stored a publication whose answer was lost, and only the publisher can send the same bytes again as
a resend ([ADR 0014](0014-identity-record-transport.md) section 2.6.1).

A full page of 1 MiB needs 1 052 672 B in 30 s, 0.28 Mbit/s on a line with no delay. The first byte comes after two round trips
and the stream window of 256 KiB makes a page wait for credit up to four times more, so a round trip of 1.5 s raises that to
0.31 to 0.40 Mbit/s (computed). What happens below it is a residual of the threat model, section 2.9.

Memory a node the client dialed can make it hold (the threat model, section 2.9, "Residual, transport receive windows of the client
connection"): per TCP connection `Vc` x `H` + 1 MiB of frame body = 2 403 936 + 1 048 576 = **3 452 512 B** (3.29 MiB), against
512 x `H` + 1 MiB = 411 320 320 B (392.3 MiB) at the library default of 512 streams; per QUIC connection `Vc` x `H_q` = **2 752 896 B** (2.63 MiB), against 256
streams and 15 MB at the QUIC default. A stream is held for the life of the connection, polled or not (`libp2p` drives each connection in a task of its own): 10 s for the streams the node opens (class (a), the
client answers `na`), 40 s for a request, and for the notify stream until it ends (a node that stops answering is dropped after 60 s, [ADR 0036](0036-mailbox-new-message-notice.md) rule 4). The term is linear in the connections a client holds: a `Receiver` holds three (the
class U mailbox, the intro queue, the class N directory node), the handle holds at most `MAX_NETWORKS` = 64 of them, and the one
running command adds at most three live connections (`messenger/contact_add.rs` asks the intro nodes of a card at the same time, and a
card names at most `MAX_CARD_NODES` = 4 nodes, the first of which holds the mailbox and is not asked when there are more; every other command adds
at most two, a directory connection kept open while a class N connection is opened, in
`profile/sibling_grant_send.rs` and `messenger/send/fanout.rs`), and the re-check of the own list one for each network, side by side
and at most `MAX_NETWORKS` at once (`RecheckSchedule::take_due`, ADR 0027 section 10), and a linking offer that waits for its user one
(one offer at a time), so 64 x 3 + 3 + 64 + 1 = 260 connections,
260 x 3 452 512 B = 897 653 120 B (856.1 MiB) on TCP and 715 752 960 B (682.6 MiB) on QUIC (computed). Not in the term: the
certificate of the node that the TLS state of a connection keeps, at most 64 KiB (260 x 65 536 B = 17 039 360 B = 16.25 MiB); with it
the sums are 914 692 480 B (872.3 MiB) on TCP and 732 792 320 B (698.8 MiB) on QUIC (computed).
The connections of the own nodes reach that ceiling only when the user's own nodes are hostile; contact nodes are per command. A node that holds all `Vc` streams starves the client's request
(`TooManyStreams`, returned as a typed `TransportError`, never retried by the SDK): availability against a node the client chose,
which can refuse the request anyway. **Rule:** every transport the client builds, the relay circuit (M2.8) and the web transports
(M4) included, takes `TransportWindows::CLIENT`; `crates/libp2p-client` builds `yamux` and QUIC from it and no `yamux::Config::default`
is left in the client. The tests: `the_client_yamux_configuration_holds_three_streams_and_768_kibibytes` and
`the_client_quic_configuration_holds_no_inbound_stream_and_768_kibibytes` (`crates/net/src/transport.rs`), and
`a_client_connection_accepts_three_node_streams_and_refuses_a_fourth` and
`a_client_opens_two_requests_and_the_notify_stream_and_a_node_stream_is_refused` (`fuzz/tests/yamux_frames.rs`).

**Residual, read budget held by eight source prefixes: the directory ledger.** `RBd` has no per-prefix share either (the codec has
no peer and no address). One source prefix reaches 16 connections x 4 streams x 65 536 B
(`MAX_DIRECTORY_MESSAGE_BYTES`) = 4 194 304 B = 4 MiB, an eighth of `RBd`; eight prefixes reach 8 x 16 x 4 x 65 536 B = 33 554 432 B
= 32 MiB = `RBd` exactly at 128 connections and 512 streams, and all 118 established connections of the defaults hold 472 streams, 30 932 992 B = 29.5 MiB, below `RBd` (computed). So the exploit below needs an operator who raised `--max-incoming-connections` or lowered `--directory-read-budget-mib`; for that operator eight IPv4 addresses hold all the established slots, which refuses every new incoming connection at the same price (the handshake pool takes 16), so the read budget is held at no lower price than that refusal; with a reserve for `--peer` nodes (R of 1 or more) the strangers' at most 117 connections reach at most 30 670 848 B at the defaults, below `RBd` (computed). Exploit: eight prefixes open their directory streams (512 at 128 connections), send the
first byte of a request that names the largest cap and stop; every stream holds a full reserve until the request timeout ends it
(30 s by default, at most 120 s) and is opened again, so while the attacker keeps the eight prefixes at the cap every other directory request on
that node, a fetch of a record or a bundle included, is dropped unanswered after its first byte (`over_budget` in the 60 s
summary). The effect is availability only: no request is stored in part, the memory stays inside the bound, and the SDK returns
a typed transport error to its caller and never sends the request again on its own. The cost of the attacker is eight prefixes and every established connection. The closer is the distributed DoS run of M5, which measures it; a per-prefix share of `RBd` would
narrow it and is decided with that run. The test that pins the drop is
`a_directory_request_over_the_read_budget_is_dropped_at_the_first_byte` (`crates/net/src/directory/tests/read_budget.rs`).

*Behaviour of a refused `Put` above the stream window.* The node refuses at the first byte, answers `INTERNAL` and drops the
stream without reading the body. A client that is still within its 256 KiB of credit sees the refusal at once. A client whose
`Put` is larger than the window, with the credit already spent, gets no reset from yamux 0.14 for a stream the node dropped after
the end of its answer, so it learns the refusal when its own request timeout ends the stream; the request is never stored and
the budget is already whole. This is part of the effect of the Q4 residual, not a second residual: it happens only while `RB` is
full, when every request fails anyway, and a reset would drop the typed answer or tie the codec to the yamux window.
`crates/node/tests/integration/memory_budget.rs` pins both cases
(`a_full_size_put_over_the_budget_is_never_stored_and_ends_at_the_clients_timeout`).

*Measured.* Four ignored tests, run on demand in release with
`./dev bash tools/dev/product-artifact-check.sh wrap cargo nextest run --locked --release -p pigeon-node --test integration --run-ignored only --success-output immediate --test-threads 1 -E 'test(/^memory_rss::[a-z_]+::rss_/)'`
(one at a time, so that the node processes do not share the machine); each reads the peak `VmHWM` of the
node process from `/proc/<pid>/status` and fails with a clear message where that file has no such line. The figures below are
all from one run on 2026-12-23, over TCP with TLS, on a Ryzen 7 7800X3D with 32 GB, Linux, Docker, while other builds ran on the
machine (4 run, 4 passed, 45.6 s). A run of the same day on the same code of the node gave 201 MiB for the Put side, 111 % for the `Get` side and 86 MiB for the
directory side, so read the figures to about a tenth.

*The Put, `Get` and directory tests start the node with 512 connections and 16 streams per protocol by
flag (`stress_flags` in `crates/node/tests/integration/memory_rss/mod.rs`): at the defaults (118 connections, 4 streams) the streams are about as many as the budgets admit, so the budgets would not be what those tests exercise. The same flags let one
address hold 64 handshakes at once, a whole wave of clients. The transport test
starts it at the same stream cap, so its `V - 4` is 33 streams, and with `--proof-deadline-secs 30`: its streams only negotiate, and at the
default the node closes a connection that has opened no request stream after 5 s ([ADR 0034 section 2.4](0034-node-peerid-proof-of-work.md#24-d-where-the-proof-travels-and-when-a-peer-checks-it)).*

- Put side, `rss_stays_under_the_stated_bound_at_512_connections`: 512 connections, each with 16 stalled full-size `Put` streams
  (the stream cap), and a second group that sends bytes past the cap and closes. It asserts against the terms this pattern
  exercises, `2 x RB` + inline refusals + decode copies + a 64 MiB baseline, about 336 MiB, plus a wave term for the yamux windows
  of the refused streams in flight (the node drops a refused stream after its first byte, so the windows of the 8 064 streams
  are not held together, but one wave of 64 connections x 16 streams x 256 KiB is: 256 MiB), about 592 MiB in all. Not in it:
  `SB` (no answer is built) and the directory term (no directory stream is opened). The same pattern with no read budget would
  hold 512 x 16 x 262 143 B, about **2 GiB**, which is the figure the bound sits below, so a node without the budget fails the
  test. Peak `VmHWM`: **192 MiB** (201 732 096 B, from 15 921 152 B at start) against the
  592 MiB bound (621 226 496 B), and against about 2 049 MiB with no budget (8.2 s).
- `Get` side, `rss_per_reserved_answer_byte_with_stalled_readers`: seven clients on one address, each with 16 signed `Get`
  streams for a mailbox of 1 MiB of blobs that never read their answer (the node's write stalls on the transport window), at
  `--request-burst 32` (16 challenges and 16 `Get`s on one connection are 32 requests, over the default burst of 20) and
  `--mailbox-response-budget-mib 1024` so that the share of one source prefix (128 MiB) holds the 112 answers: 112 x 1 MiB + 4 KiB
  of reserve. It asserts that the growth of the peak is at least half and under 3/2 of the reserve (a factor of 2 would mean the answer is
  held twice) and prints the percentage, the
  RSS-per-reserved-byte factor of `SB` at one prefix share. Factor: peak 137 629 696 B from 19 537 920 B, a growth of **112 MiB**
  for a 112 MiB reserve (112 answers of 1 052 672 B), **100 %** of the reserve (1.002), under the 3/2 the test asserts (30.2 s).
- Directory side, `rss_of_stalled_directory_streams_stays_under_the_directory_budgets`: the Put-side pattern on
  `/pigeon/directory/0` with the request of the largest cap (`MAX_DIRECTORY_MESSAGE_BYTES`): 512 connections of 16 stalled streams
  that stop one byte short of the cap, and eight connections that send past it. Asserted against `2 x RBd` + inline refusals + decode
  copies + the wave term + the 64 MiB baseline, which sits below what the pattern holds with no budget (512 x 16 x 65 535 B,
  512 MiB). Peak `VmHWM`: **82 MiB** (86 126 592 B, from 15 880 192 B at start) against the 388 MiB bound (407 306 240 B), and
  against 511 MiB of requests with no budget (1.7 s).
- Transport term, `rss_of_one_byte_frames_at_the_stream_limit_stays_under_the_transport_term`: one connection of `V - 4` = 33
  streams (the other four are the streams of `identify`) that negotiate and write one-byte frames, each until its credit is spent, to a node whose `ls`
  answers they never read, so the node stops reading and the frames wait in the receive windows. It prints `f`, the growth of
  the peak per byte of credit, and asserts growth under `33 x H` + a 16 MiB margin, and that the clients wrote at least the credit
  of every stream (the windows were full). Figures: peak 26 599 424 B from 15 876 096 B, a growth of **10 MiB** for 33 streams that sent
  8 MiB (the shortest 262 144 B), every credit spent after 4.40 s, against a credit of 8 MiB: **f = 1.24**, under the bound of
  the pattern, 41 MiB (`33 x H` + 16 MiB) (5.4 s).

**Register, contact `Put` and `Get` under load (rows, not gates).** `crates/node/tests/integration/write_cost.rs` (the ignored tests
`the_cost_of_a_register_is_reported_...`, `the_cost_of_a_contact_put_and_get_is_reported_...` and
`the_cost_of_a_reserve_intro_refusal_is_reported_...`, run on demand with `--ignored --nocapture`) times them; no test asserts a time. Machine:
the build container of `./dev` (Linux `aarch64`, the Docker VM at 5 CPUs, overlay file system, `SQLite` rollback journal, `synchronous=FULL`),
release build, a macOS host that is not otherwise idle; the VM had 6 CPUs for the table above, so the figures of the two tables are not
comparable. Medians of 300 runs for the `Register` rows, of 100 for the contact rows and of 1 000 for `t_cust`; three runs each.
The conservative `t_c` of section 2.14.1 (1.77 ms) is the accepted-`Register` commit time measured when every `Register` held the store
mutex across its signature check (1.774, 1.769, 1.777 and 2.352 ms in four runs).

| Row | Three runs |
|---|---|
| Accepted `Register`, new mailbox, `SQLite` | 1.012, 0.959, 0.937 ms |
| Accepted `Register`, higher version (replace), `SQLite` | 0.996, 0.937, 0.898 ms |
| Accepted `Register`, in-memory registry (no commit) | 28.0, 24.7, 25.3 us |
| Bad signature, `SQLite` | 33.3, 29.9, 29.9 us |
| Refused for the version floor (the held version with other bytes), `SQLite` | 85.6, 78.1, 77.9 us |
| Accepted contact `Put` commit, 4 KiB blob | 970.5, 939.7, 928.3 us |
| Accepted contact `Put` commit, 256 KiB blob | 1.391, 1.317, 1.237 ms |
| `Put` 4 KiB, store idle / while 16 `Register` slots commit accepted replaces | 977.7 us / 17.12 ms; 938.1 us / 17.01 ms; 977.9 us / 17.24 ms |
| `Get` (store read), store idle / while 16 `Register` slots commit accepted replaces | 232.5 us / 16.87 ms; 217.3 us / 16.13 ms; 222.1 us / 16.28 ms |
| Replaces committed while measuring (the saturation) | 3 232, 3 230, 3 101 |
| `ReserveIntro` refused for a device the node does not serve (`t_cust`) | 33.2, 30.2, 29.5 us |

A bad signature costs the signature check alone, outside the mutex, and a refusal that must read the floor adds one plain read under it.
An accepted `Register` is the signature check outside the mutex (about 25 us, the in-memory row) plus `t_w(138)` under it, the commit of about
0.9 ms that is bound by the fsync (the contact `Put` commit has the same cost, 0.93 to 0.97 ms at 4 KiB). **Contention is a count, not a
wait bound:** every store operation takes the one store mutex, so at most `--max-mailbox-register-jobs` (16 by default) `Register` commits
and up to `--max-mailbox-write-jobs` (32 by default) contact `Put` commits, which take the same mutex and an immediate transaction, queue on
one acquisition, and a `Put` or a `Get` that arrives while every `Register` slot is committing waits for the commits ahead of it: 17 ms against
1 ms idle for a `Put`, and 16 to 17 ms against 0.2 ms for a `Get`, which is about 16 commits (measured with the `Register` class alone
saturated; with the write class saturated by contact `Put` commits the count rises by up to 32 more, still a count and not a wait bound). Of those write commits, the accepted confirms hold at
most the confirm share of section 2.3.1: only a holder of a mailbox's `MK` can send one that commits and nothing like the byte
cap bounds them, so the rest of the write slots stay for `Put`; a forged or replayed confirm forces no commit. A forged confirm
holds the store mutex for one registry read before its verify. A replay holds it for the `2n + 1` primary-key reads of the table
above in every shape, after a prune or an eviction too, and reads no count over the mailbox's set (the eviction watermark, 2.8,
tells an evicted confirm from a new one). A node that holds one accepted confirm can replay it without the `MK`, so the mutex
time of those reads, not a commit, is what it can force. The confirm rows of the table above are not measured yet; the gate is
the equal operation count of `constant_work.rs`. This is
the price of the saturation by accepted work and the reason the number of `Register` slots is a flag and not a constant; a forged record does not
add to it (it holds no lock, and a read of a refusal holds it for one plain read). The saturation test (`measure_contact_costs_under_register_saturation`)
takes a fresh mailbox after 15 commits (one insert and 14 replaces), so one mailbox never meets its bound: about 1 commit in 15 of the saturation
is an insert.

**The registered-mailbox count and the refusal for the quota** (measured once; release build, on the machine above, medians of 50 runs, the
registrations filled once per size; the refusal itself stays covered by `a_quota_refusal_on_a_filled_registry_answers_quota_exceeded`). The whole `Register` refused for the quota, with the signature check, the quota test from the kept count
and no scan, is 91.3 us at `N` = 1 024 registered mailboxes and 84.3 us at `N` = 65 536, the same at both sizes within the noise of one run.
A `COUNT(*)` scan would grow with `N` (4.75 us at `N` = 1 024 and 2.405 ms at `N` = 65 536, about 500 times for 64 times the rows) and would be paid
under the store mutex by every quota refusal; that is why the count is kept.

*Option taken for the byte sum.* A sum of the stored lengths of one mailbox is not served by an index (`blobs_by_mailbox`
holds `(mailbox_id, seq)` and `blobs_by_mailbox_digest` holds `(mailbox_id, digest)`; neither holds `len`), while the blob
count is read from the index alone. Measured in release on the `./dev` container with 10 000 blobs of 262 144 bytes in one
mailbox (measured once; median of
50): `SELECT COUNT(*) ... WHERE mailbox_id` 105 us, `SELECT SUM(len) ... WHERE mailbox_id` 4.34 ms (the first run
24.1 ms), 41 times the count, past the limit of twice the count that was set. So the node does not run
the sum on a `Put`: it keeps the bytes of each mailbox in memory beside `total_bytes`, read and changed only under the
same mutex that `put` holds across its `Immediate` transaction and only after the transaction committed (a write that
failed or rolled back counts nothing), rebuilt when the store opens by one grouped query over the stored lengths (so a
restart keeps the cap), and holding at most the mailboxes that hold blobs, which are registered ones.
`t_q` of a contact `Put` is therefore the count query and two in-memory lookups.

#### 2.14.1 Caps on the node: the byte cap of a mailbox, the commit time (values and rules)

**Mailbox byte cap.** One mailbox may hold at most `max_total_bytes / max(held, max_mailboxes, 1)` bytes, where `held`
is the number of registered mailboxes when the node starts and `max_mailboxes` counts only when the node admits new mailboxes
(`--mailbox-admission token` or `open`; closed admission, the default, never adds a mailbox, so the divisor stays the held count).
The node computes it once, in `SqliteMailboxStore::open`, with one pure function (`mailbox_byte_cap`,
`crates/node/src/store/mailbox_cap.rs`), and refuses to start when the result is below 1 MiB (`MIN_MAILBOX_BYTES`,
section 2.0): at the floor a 1 GiB node holds at most 1 024 mailboxes. The refusal names its fix: raise `--max-total-bytes`
(the least value is in the message), and, when `--max-mailboxes` is what leaves too little, lower it (the most value
is in the message too). A node that holds more mailboxes than `--max-mailboxes` after the owner lowered it divides by
the held count, so the caps never add up to more than the total. A mailbox can hold more than its share when an earlier
start gave it a larger one (more `--max-mailboxes`, less `--max-total-bytes`, admission opened); its blobs stay, since
the node deletes none, and its excess is part of the start: at open the node sums `max(0, stored - cap)` over the
mailboxes that hold blobs (the same grouped query that restores the byte map) and refuses to start when that sum is
more than `max_total_bytes - divisor x cap` (the remainder of the division, less than `divisor`), because otherwise one
mailbox over its share and `divisor - 1` mailboxes that fill theirs would pass the total and a mailbox below its share
would be refused (the crowd-out the cap exists to stop). The refusal names `--max-total-bytes` of `divisor x
max(1 MiB, largest stored)`, at which every share covers every mailbox, so the excess is zero, and every larger total
starts too; it names `--max-mailboxes` only when the held mailboxes alone pass at this total, at the most
`max_total_bytes / max(1 MiB, largest stored)` (`mailbox_byte_cap_over`, same file; pinned by
`the_total_that_a_stored_bytes_refusal_asks_for_starts_and_so_does_every_larger_one`). The check runs for a contact `Put` only, after the proof, in the same
`Immediate` transaction as the blob count; it answers `QUOTA_EXCEEDED`, and an exact copy of a blob the mailbox already
holds is still answered as stored (section 2.5.2 step 7). Nothing releases the bytes of a mailbox today: the node has no expiry
of mailbox blobs and deletes none (`crates/node/src/store.rs`). The intro queues are outside it: their blobs live in
their own database and budget (section 2.7.1, "Storage of its own"), `max_total_bytes` does not cover them, and their bytes
count neither against the node total nor against the cap of a mailbox
(`intro_bytes_do_not_count_against_the_mailbox_byte_cap`, `crates/node/tests/integration/intro_storage.rs`). The disk
bound of the blobs is therefore `max_total_bytes` plus the intro budget (17/16 of `max_total_bytes` at the defaults),
without the database overhead of rows, indexes and the 72-byte proofs.

**The commit time `t_c` of an accepted `Register`** is taken as **1.77 ms**, the conservative figure; with the signature check outside the store mutex it is measured at 0.94 to 1.01 ms. Machine: the `./dev` build container (Linux `aarch64`, Docker VM with 5 CPUs, overlay file system, `SQLite` rollback journal, `synchronous=FULL`), release build, on a macOS host that is not otherwise idle (measurements: section 2.14). The `Register` class serves at most `1 / t_c` commits a second, about 565.

**Who can force a commit.** With closed admission (the default) an unauthenticated source can force none (a new
mailbox is refused `REGISTRATION_CLOSED` after the signature, and a refusal opens no transaction); a `token` node
forces one only for a holder of an unspent token. With open admission an unauthenticated
source can force an insert for each mailbox up to `max_mailboxes`. An authenticated owner can force a replace each
time it sends a higher version, bounded by the rate of its source prefix (60 an hour after a burst of 64) and, per
mailbox, by its commit bucket (section 2.3.1): an authenticated `Replace` is accepted until the mailbox has used 16
commits at once, then at one a minute (60 an hour), from however many prefixes it is sent. With open admission, `N`
attacker-held mailboxes behind `P` source prefixes force at most `min(N x 60, P x 60)` commits an hour sustained and
at most `min(N x 16, P x 64)` in one burst window; at the defaults (1 GiB, so `N` is at most 1 024) that is 17 commits
a second, about 3 percent of the about 565 a second the class serves at `t_c` = 1.77 ms, and a burst window of about 29 s, refilled in
16 min (the threat model, section 2.9, the open-admission sub-bullet of the `Register` residual).

Only a holder of a mailbox's `MK` can send a `ConfirmMailbox` that commits, and nothing like the byte cap bounds it. So
the confirm share of section 2.3.1 keeps confirms alone from holding more than `S` write slots,
and `write - S` slots stay for `Put`. A forged or replayed confirm forces no commit: a forged one holds the store mutex
for one registry read before its verify, and a replay holds it for the `2n + 1` primary-key reads of section 2.8.1.

The `QUOTA_EXCEEDED` refusal costs the accepted work without the write and no scan, and is charged to the same prefix rate. Peers in the node's `--peer` list are exempt from the request rate of a `Put` (they are trusted by configuration), so their writes are bounded only by the connection limits; they are not exempt from the rate of a `Register`.

#### 2.14.2 Decision row: defaults sized so the admitted worst case fits a 2 GiB host

| Topic | Decision |
|---|---|
| Node: defaults sized so the admitted worst case fits a 2 GiB host (decided on 2026-11-22) | `--max-streams-per-connection` defaults to **4** (`V` = 13; range 1 to 99), `--max-incoming-connections` to **118**, and `--request-timeout-secs` is validated to **1 to 120** (121 stops the node at start, naming the flag; default 30). Reason: at 512 connections and `V` = 36 the transport window term alone would be 13.8 GiB, which fits no real host (about 5 source prefixes held 2 GiB), and each memory kill is a restart that gives every source prefix 256 KiB more intro allowance; the SDK sends one request at a time per connection, so 16 streams buy nothing in M1. **Computed** at the new defaults: window term 118 x 13 x 801 312 B = 1 229 212 608 B (9.93 MiB per connection, 159 MiB per source prefix, QUIC 1.31 GiB; the 128 x 12 of the first defaults, and `V` = 13 with 118 since the notify stream of ADR 0036); the terms of section 2.14 sum to 1.74 GiB (1.81 GiB with the 64 MiB baseline, 1.86 GiB with QUIC on), under 2 GiB, with the system, the handshake connections, the dialed `--peer` connections and the bounded tables outside the sum (the target is a 2 GiB host with QUIC off; QUIC on at 2 GiB is too little); the mailbox and directory read budgets are not reached by the 118 established slots (all of them hold 123 811 264 B of the 134 217 728 B read budget), and the established slots need 8 IPv4 addresses (7 with 15 or more `--peer` nodes listed) and the handshake pool 16 (8 handshakes per source prefix; threat model section 2.9). The residual is stated in the threat model, section 2.9 ("Residual, half-open and established connections"). The guide says the memory a node needs |

### 2.15 Module notes: `crates/sdk`

Reasoning that the module docs of `crates/sdk` anchor here; what the sections above already state stays there. These notes are the module docs as of 2026-11-29; where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**`crates/sdk/src/messenger/rotation_run.rs` (the rotation run).**

Why a run is for one network: the registration of a mailbox goes to a node of its network and no node learns a mailbox
or a grantee of another network (section 2.6.1 draws a deadline per mailbox so that the rotations of two networks
are not linked); a round of another network stays due and untouched. Step 1 (W5) moves the mailbox to version + 1 with
a new write key and links the round to it in one transaction (`Profile::round_mailbox`); a round linked by an earlier
run makes no second key, the stored version decides. Step 2 registers on a class U connection of its own that carries
nothing else (`RotationRegisterRetry`, over `registration::ensure_registered_with`: a version the node accepted is not
sent again, a `DENIED` rotates once more); an unreachable node, a refusal, `QUOTA_EXCEEDED` or `REGISTRATION_CLOSED`
leave the round `PendingStep::Registration` and the later rounds of that mailbox wait with it. `pacing` decides the
retry: every round that does not complete waits 60 s, doubling up to 16 min, and is shown by
`Messenger::rotation_status`; nothing waits for the next open, and no tick asks a node while a round waits. The round
is complete with the accepted registration. Who is told of the new key was written down with it, and the fan-out run
below tells them: `Messenger::run_due_rotations` makes one at its end.

 **`crates/sdk/src/messenger/send.rs` (the routes of a send).**

The first node of a card is the node of the mailbox the device registered; the nodes after it are the intro nodes,
where the device holds its bundle and one-time prekeys and reads its intro queue. With two or more nodes the
directory, the bundle and the intro go to those only; a card of one node uses it for all. Step 1 proves the claimed
account (`resolve_claimed_account`): the two keys of the `IdentityDoc` that the first intro node that answers serves
must name it; a node that connects and then fails does not end the send, and a node that serves another account's
document gets nothing sent. The recipient becomes an accepted correspondent before anything is sealed (the inline
grant of a first send goes only to one). A grant of a revoked earlier holder of the same device id is never found: the
lookup is by the key of the active holder. A send names its recipient with a `MessagingTarget`: a card the recipient
issued, or the target this device made of a contact it holds (section 2.16.1); a `ContactCard` passed to the send family
stands for the first kind. For both kinds a held grant is written with `Put` on a class N connection to the node the
grant names (section 2.16.1, item 1), signed with the write key of the grant; no target names a `Put` node, so the route,
the resend of a `Put` copy and the acknowledgement read the node from the grant at every attempt. Only `DENIED`, the one answer of a node for a stale grant or a mailbox it does
not hold (section 2.3), starts the recovery: one read of the own mailbox through the receiver given to the send
(linking state first, cursor kept, the intake of section 2.5 stores a grant the contact wrote there after it rotated),
then one more `Put` if the grant held for the device changed, then the intro queue; the refusal is remembered in memory for this
open (section 2.6.2, rule 11). That recovery is one function
(`answers.rs`, `Messenger::put_with_recovery`) that the route and the resend of a `Put` copy call; the fan-out and
the intro answer never `Put` (section 2.16.1, item 6). The answer of an intro queue is read in one place too (`IntroQueueAnswer`): `BlobSizeRefused` and
`PutRefused` are a refusal for good, `TicketRefused` and `QueueFull` say "not now", a transport failure refuses nothing.
What "not now" means is the caller's: a send and its resend keep the copy queued; the fan-out queues no
copy and leaves the device pending, as after a refusal. Any other refusal or
failure is a typed, retryable `Delivery::Failed` and takes no ticket (the pacing is the outbox's). A device without a
grant gets an intro blob padded to the 16 KiB bucket at least (section 2.7.1, "Padding of intro blobs"), left in
its intro queue through the intro nodes one at a time in card order, at most one `send_intro` per node and device in
one send, stopping at the first node that accepts it; the session is started with the bundle that the node it is then
sent to serves, fetched just before the blob. When no node took it and its copy is still queued, the
device is `Queued`; when a node refused the copy for good and it ended, the device is `DeviceUnreachable`; when no copy
was ever committed, because no node answered or served a bundle, it is a retryable `Failed`; the other devices are still sent. A removed device sends
nothing.

The list fetch of step 1 happens on every send, so it is also the fetch that the first send to a device after a
profile open owes (ADR 0011 section 2.6.3, R4): the profile is told which devices it covered and the seal of each device
asks no second time (`Profile::fetch_and_accept_contact`); a send never makes fewer list fetches than the profile
alone would. `Messenger::confirm_senders` is step 1 alone, for a program that receives from a contact it has not sent
to in this open. A contact that was held when a send, a resend or a confirmation of senders began and is gone when its records arrive was deleted meanwhile: the call ends with `SdkError::ProfileNotAContact` and the contact is not written back, and the seal of each device does the same. An account that was never held is added. A recipient that is no accepted correspondent yet and is marked changed is refused before step 1, or after it
when another handle stored the mark in between, with `SdkError::ChangedIdentityNotAccepted` (section 2.5, "Who becomes an accepted
correspondent"). For an accepted correspondent the identity-change gate (`pigeon_core::contacts::trust::send_gate`) is read
after step 1: a verified contact marked changed is refused with `SdkError::VerifiedIdentityChanged` and nothing is
sealed; an unverified one is sent to and `SendReport::identity_changed` carries the warning. Step 1 marks nothing: a
document with another post-quantum key names another account and is refused before the contact rules. They mark a change
from the records that a first message carries and from the fetch that starts a session with a device. When the records of
step 1 are refused, the mark is read again, because another handle may have stored one: the send returns the refusal of
the acceptance for an account that is not accepted, the block for a verified correspondent, or the refusal of the records for an unverified one, whose
warning the caller reads from `Profile::contact_trust`. The seal of each device checks the gate again.

**`crates/sdk/src/messenger/send/fanout.rs` (the fan-out run).**

The run is `Messenger::fan_out_grants`, over the fan-out records (`pigeon_store::grant_fanout`), which this module only
reads and marks. Three causes leave them: a device linked to an account holds the write grants of the correspondents'
devices that the provisioning carried, and has made mailboxes of its own that no correspondent can write to yet; and
every change of the grant, by a new write key (a round, or a `DENIED` that forced one) or by another address of the
node, leaves the contacts and the other devices of the account with an old one; and an answer to an intro message that did not
go out (section 2.7.1) leaves the one device that asked for the grant.

Who is told of a change is decided once, in the transaction that changes the grant: every accepted correspondent of whom this device
has a session row or a held write grant, of any device, or whose stored `DeviceList` names a revoked key or has a floor
above 0. The list is asked because learning a revocation deletes the session rows and the grants of that device, while a
device that it linked may hold the grant of this one. Every active device of such an account is told, also one whose own
grant this device does not hold. Somebody the user only added is not told and no node is asked about them, unless their
list shows a removed device. A carried account that is no contact yet is told only when a grant of it is held. The run
does not decide again. Two exceptions may hold the old grant and are not told, because nothing here shows it: a contact
that was deleted and added again with no message since, and a contact in a profile file put back from a copy older than
the first message to it. The next message of this device starts a new session with them and carries the grant.
A device that is written down for its answer while a run is at its account ends that run at its next mark, because the
record is no longer the one it read; the next run, after the wait, reads it again and repeats at most one message.
A contact at another node that never wrote back on the session keeps a grant only when its own node serves the
`DeviceList` of this account, and nodes do not copy records to each other yet (closed in milestone M2.5b). Until then it
drops the grant, while this device counts it as told, because a node took the message. A contact at another node for
which this device keeps no node (an accepted message request) is looked for at the own directory node only, so it learns
the new grant from the next text of this device (closed in milestone M2.6b). A refused
reservation costs no ticket; a blob refused after its ticket costs one. A device that is refused is asked once for each
wait and once more for each silent node of its contact (at most 3). A node that took nothing for three accounts one after
another is not asked again before the wait is over, and the next run goes on after them.

An account that still has a record is told again at the next change, whatever of it is held then. A grant name that does
not read counts as a held grant. A correspondent whose records do not read is passed over at the change, and a count of
those is logged. The run goes per fan-out
record in ascending order of the account, from the first one that had no turn on, per device in ascending order of device id. An account that still has unsent
copies in the outbox waits for a later run: those copies carry the older grant, and the last one received holds. The
`DeviceList` of a held contact is fetched first (`Profile::fetch_contact_list`), which looks for the contact
again after the fetch, so one that was deleted meanwhile stays deleted. First sight of a carried account that is no
contact yet: the `IdentityDoc` must name exactly the carried account before any signature is checked, then the
`DeviceList` follows and the contact rules store both as an unverified contact; no trust comes from the existing device,
and the correspondent record the carrier wrote is the authority to send. A node that does not serve the list, or serves
one that the contact rules refuse, is passed over; with no list learned in this run nobody of the account is told, and
the fan-out record stays pending, as after a refused record of a carried account. The run then
goes on with the next account. A device already recorded done is skipped. The seal is `Profile::seal_grant_only_for_device`
(the send gate, rule R4 and the session floor of ADR 0012 section 10.5 apply as to any message). The blob is sealed at
the intro size and left in the device's intro queue at the nodes that a send to the held contact uses
(`Messenger::target_of_contact`, item 4 of section 2.16.1; the class N node of the roles for an account that is no
contact yet); it is never `Put` (section 2.16.1, item 6). The device is recorded done only after a node stored the
blob, and only when the version of the own mailbox and the node its grant names are still those read before the seal;
else the run stops, and the next one tells of the new grant. A crash between the answer and the mark repeats one message
on the session the first one started (no second one-time prekey). Each other device of the account gets the message of
section 2.6.1, "The account's own remaining devices", at the class N node of the roles, and is recorded done alone, so a device that is refused
never makes the others get theirs again. The record of an account is deleted when no device of the list learned in this
run has a message left to send (`Profile::fanout_outstanding`, `Profile::siblings_are_told`), when the contact lists no
network of an own mailbox, or when a carried account of which no grant is held was stored as a contact; a contact deleted during a run has no record any more and
is passed over. `Messenger::publish_inbox` makes a run and waits for it, the next open resumes, and
`Messenger::run_due_rotations` makes one at its end. One run at a time.

A run ends at the first node that does not answer, so the open waits for one such node at most. The next tick goes on
with the account the run ended at. When every account had its turn and somebody is left, the network waits: 60 s, doubling to 16 min
(`retry::RetrySchedule::PRODUCTION`), in memory. A silent node is not asked again before that wait is over, also when
another node of the same contact refused. The wait and what is known of the nodes belong to one grant: a further change
of the grant is told at once. An open of the inbox while the network waits starts no run. A device that a node refused
stays pending, because a node gives one answer for a device it does not serve and for a source prefix with no ticket
left (section 2.7): with 20 tickets at once every contact after the first 20 would otherwise not be told. From the first
run that left somebody without a turn until everybody had one, `Messenger::rotation_status` shows one entry for the
network with the cause `RotationRetryCause::GrantMessages`; a failure of the profile during the run has this cause too.

**`crates/sdk/src/registration/rotation_retry.rs` (the retry of a rotation `Register`).**

The wait of a mailbox is 60 s after the first failure and doubles to 16 min (`retry::RetrySchedule::PRODUCTION`). It
runs on the wall clock of the device, so a clock set back would stretch it; a reading before the last failure restarts
the wait from that reading (section 2.3.1), and the send is at most one wait plus one tick of the run late. The
retry never gives up: while it waits, the old write key may still be valid at the node. The versions that a rotation
made while the retry waited coalesce into the one `Register` of the newest local version. A version that was signed
and failed is sent again as the same bytes, whatever the failure was: a second signature is other bytes, which a node
that kept the first answers `DENIED`. For a `RegisterKind::Replace` every failure is retried with the same bytes and
never makes a key; a `DENIED` takes the rotate-once path of `ensure_registered_with` as every `Register` does (row W5),
and a second `DENIED` waits like the others. A failure without a send (no connection) keeps the bytes signed before. For
an insert only a time-out or an ended stream is retried; every other answer is returned as an error with no wait and no
status. The state holds no secret: the public `MailboxRegistration` of the last failed version (public keys, version,
signature), the cause, a count and two times; the status shows the network, the cause and the count.

**`crates/sdk/src/messenger/contact_add.rs` (adding a contact from a card).**

The add asks at most four of the intro nodes of the card that answer. Per node, the two keys of the `IdentityDoc` it
serves must name the claimed account: the `AccountId` of both keys, one SHA-256 of the post-quantum key and one of the
86-byte input, before any signature (ADR 0001 section 2.9.1). A node that serves another account's document, a record
that does not decode or a node that does not answer is one refused answer, and the add goes on with the others; the
list of the own account is never read as a contact's. The answers go to the contact rules together
(`Profile::add_contact_from_answers`, ADR 0011 section 2.6, merge list, point 6.1): the full verification of both
records, signatures included, and a revocation that only one node serves is kept. The contact and the correspondent
record are stored in one transaction, and only when the fold reports no refusal (an equivocation, or a refused
`IdentityDoc` beside a list that taught); an answer refused outright beside an accepted one is one refused answer and
does not stop the add. Only after that commit is the safety number computed, from the verified keys of the stored
contact and the own keys of the seed (both `AccountId`s), never from a byte of the card. It costs about a million
bytes of SHA-512, so it is computed on this user action only, never per received record. A contact the profile already
holds keeps the trust state it has (verified, marked changed): the add reports it and never writes it. The add fetches
no bundle (no one-time prekey is spent), puts nothing, reserves no intro ticket and sends no grant (the grant goes
with the next send). A removed device connects to no node.

**`crates/sdk/src/registration.rs` (the registration and its resends).**

The device records the version the node accepted, and a start that finds the current version recorded sends nothing.
What happens between two sends of the one record is the `Resend` of the caller: the inbox
(`RotationRegisterRetry::ensure_registered`) gives up at the first failure, the linking reply retries a record that
got no answer (`pigeon_new_device::machine::register_reply_mailboxes`), and the rotation retries one that got no
answer or a `QUOTA_EXCEEDED` over many calls (`RotationRegisterRetry`). The per-prefix rate counts an identical resend
like every `Register`.

 **`crates/sdk/src/messenger.rs` (the messenger).**

`serde` is no normal dependency of the `sdk`, so no product code can implement `Serialize` for the `Messenger` or the
`Receiver`. By role, the node of the own mailbox is the class U node of `NodeRoles` and the first node of the card;
the intro node is its class N node, where the device holds its bundle and one-time prekeys and reads its intro queue.

**`crates/sdk/src/profile/devices/grants/gate.rs` (the grant gate of the profile).**

The gate loads the facts of a write grant (a received message, a sibling's batch or an outgoing grant), asks the verdict
of `pigeon_core::grants::gate` (`gate` for the received rows, `send_refusal` for W10, the checks in the fixed order that
module names) and acts on it: a drop stores nothing and logs nothing, and a load that fails reads as a drop (the receive
rows) or propagates (W10). The listed-network check is the one function `network_listed`, which every path calls, the
gate and the linking carriers alike. Rows of ADR 0025 Appendix A and where each runs:

| Row | Path | Function |
|---|---|---|
| G1, G2 | a grant in a message opened on a session record | `Profile::receive_grant`, which runs `keep_received_grant` or `hold_bound_record_grant` by the provenance of the record |
| G3, G4 | the receive-side R3 of a held grant | `device_send/grant_confirm.rs` keeps it with `Profile::keep_grant`, or, with no fetch, with `Profile::keep_held_on_send_ready` (the checks of G1 on the contact held now) when the record is already at `0x02` at its turn |
| G5 | a sibling device's one-entry batch | `Profile::hold_own_grant` |
| G6, G7 | the keep of a sibling's grant | `Profile::keep_own_grant` |
| W10 | a grant this device offers | `Profile::seal_refusal`; before any request for the peer, `held_contact_grant_refusal` asks it on the contact the profile holds |
| W10 | the answer to an accepted correspondent's intro message | `Profile::intro_answer_refusal` (`gate/answer.rs`); bound B1 and the answer in `sessions/intro_answer.rs` |

The rows outside the gate, each with its own store step:

| Row | Path | Where |
|---|---|---|
| G8 | the linking carriers: the provisioning on the new device at activation, the A8 grants of the reply on the existing device | the new device checks the networks with `network_listed` in `new_device_draft/carried.rs::check_networks` (the whole set is refused when one grant is unlisted) and stores in `carried.rs::store`; the existing device checks them in A8 (`linking/existing_side/existing/accept.rs`) and stores in `Profile::store_linked_device_grants` (`devices/grants/linked.rs`); the new device's N2 (`linking/new_device_side/receive.rs`) and the grant plan (`linking/wire/grants.rs::plan_grants`) call `network_listed` too. These stores are not behind the gate and have no own-mailbox half: the carrier is the user's own linking |
| G9 | an overflow batch of a linking | not built (milestone M4); when it lands it calls `network_listed` and goes through the gate or is named here |
| G10 | the store every kept grant reaches | `pigeon_store::received_grants::store` and `store_in`: the one implementation of the store rules |

What each gate row loads. G1, G2: the accepted correspondent and the networks the own mailboxes hold; the sender's
networks and the holder of its id in the list held before the message come in `GrantSource`; G2 holds the grant in
memory (`HeldGrant`) until the receive-side R3 keeps it (G3), so a stranger causes no fetch. G5: the batch is counted
once and its one entry is judged against the own `IdentityDoc` of the kept records; the grant is held (`HeldOwnGrant`).
G6, G7: the keep reads the holder of the sender's id (`Profile::own_holder`) inside the transaction that stores the
grant, so a revocation committed since is seen by the write; the record the message came on is never promoted. W10: the
correspondent, the own mailboxes and the held contact; a grant-only message that fails seals nothing. The store's own
rules (one grant per sender device and network, the mailbox id fixed, a lower version ignored; row G10) judge every grant
that passes.

### 2.16 Where a `Put` goes: only the node the grant names

**Why.** A `Put` carries the mailbox id and a write proof (2.5.2), and a node answers `DENIED` only after it holds the
id. The mailbox id must therefore go only to a node that the grantor itself named, never to a node the caller chose: a
`ContactCard` is an unsigned claim, and the directory node of the caller, which served the contact's `IdentityDoc` on a
class N connection in the same send, would otherwise learn the mailbox id beside the account whose records it just
served, the link of mailbox and account that 2.13 forbids. The one authenticated claim of the node of a device's
mailbox is the grant that device sealed: it carries the node of the mailbox (2.5.1), inside the end-to-end encrypted
payload, so a `Put` goes where the grantor said and no card, target or caller chooses the node.

#### 2.16.1 Where a `Put` goes (values and rules)

1. **The rule.** A `Put` into another device's mailbox goes only to the node of the grant held for that device in that
   network (`ReceivedGrant::node`). `Messenger::put` takes the grant and the blob and derives the address from the
   grant; no other argument names a node, so no caller can pass one. With no grant held the route is the intro queue
   of the device, at the intro node of the target (2.7.1). A `Put` is class N traffic with the clear sender header
   (2.13), so it is withheld when the classes are split (2.13.1, Q3) and the node of the grant is the own class U node
   (the same address or the same peer id). Where the route is chosen, a withheld grant counts as no grant: a new send
   takes the intro queue, no acknowledgement is queued for it (the acknowledgement stays owed, as with no grant), and a
   send behind a copy that waits takes the intro queue too. A copy that was queued before the grant came to name the
   own class U node is settled when the queue is sent: a control copy (an acknowledgement) ends as
   `Failed(Unreachable)`, also before the room check of a send, and a text copy goes once through the intro queue, read
   from its history row and sealed again under the same message id, so no copy holds the queue of the device. The `Put`
   that follows a `DENIED` recovery is withheld the same way. One function of the messenger decides it for all of
   these, and for a grant that was refused in this open (section 2.6.2, rule 11).
2. **The grant names the node.** One function (`mailbox_node`) names the node of every grant the device seals: the node
   of this run that reads the mailbox (`NodeRoles::own`, the class U node, 2.13), when the registration record of that
   node (named by its peer id, 2.3) holds the current registration version and its address is canonical (item 3). The rotation grants, the grants
   a contact gets with a text or a grant-only message, the grants of the linking bundle and the registration of a new
   device's mailboxes all call it. A mailbox with no such node has nothing to grant: the send gate refuses the
   grant with its own reason (`NoMailboxNode`, row W10), and the linking bundle is not sent. A second node that holds
   the same version (a registration is local to one node, 2.3) does not change the answer: only the node of this run
   counts. A grant names the node the mailbox was registered at when it was sealed.

   **Residual: a node move.** The registration is local to one node and is not replicated, so when `NodeRoles::own`
   changes, the old node keeps the version and the write key, and the contacts that hold the old grant still name it.
   It applies only after a change of `NodeRoles::own`, and only to contacts that hold the old grant. Today a `Put` to
   the old node, if it is alive, is taken and nobody reads it (`NodeAccepted`, `Delivery::Put`; the device reads only
   its current node); if it is dead, the copy stays queued until its age limit (`max_age`, 2.6.2) and the intro queue
   is not tried. Neither answer is `DENIED`, so the recovery of 2.15 does not start. An acknowledgement that goes to the
   old node is lost the same way, so a text that the contact read ends as not acknowledged (2.6.2, "What stays open",
   item 3). A grant for the new node changes nothing: the move does not raise the registration version, so a contact
   that holds the old grant refuses the new one (`ReceivedGrantConflict`, item 3), keeps the old one and goes on writing
   to the old node. Each such text ends as failed at its sender, and the sender sees it (2.6.2): `Failed(Expired)` at
   the age limit (7 days by default) when no node took it; when the old node took it, `Failed(Unacknowledged)` once the
   re-seal wait (72 h by default) passed twice, or `Failed(Expired)` when the first wait ends after the age limit. As
   for every copy a node took, that end waits until the sender read its own mailbox to empty. The closer is milestone
   M2.6b, before Gate M2: the first registration at another node goes out with a new version, which the contacts are
   told, and a `Put` whose grant node is gone goes to another holder of the mailbox, on the replication of
   registrations and of message blobs of milestone M2.5. **Pin (today's
   behaviour):** `a_put_to_an_old_node_that_still_holds_the_version_is_taken_and_nothing_reaches_the_new_node`
   (`crates/sdk/src/profile/sessions/first_message/tests/sessions/synthesized_target.rs`).
   Another address of the same node is not a move: the registration stays, and the grant takes the new address (2.3).
3. **Canonical form of the node.** The field is 1 to 255 bytes (`MAX_GRANT_NODE_LEN`), checked against the length of
   the record before the node is read (2.5.3). The crypto layer checks only the length; one check in the SDK
   (`linking_code::canonical_address`) decides that the bytes are a node address: they parse, re-encode to exactly the
   same bytes and end in `/p2p/<peer id>`. It runs where a grant is sealed, at the receipt gate before the store, on the
   carry of a sibling's grant, and on load before every `Put`. A received grant whose node fails it is dropped: the held
   grant is unchanged, no answer (row W10) is minted for it, the error is typed (`MailboxError::ReceivedGrantMalformed`),
   and nothing is logged. A carried grant (the linking provisioning, sent by a device of the same account) that fails it
   refuses the whole activation with the same typed error and stores nothing. A grant of the same network,
   mailbox and version as the held one that names another node (another peer id) or carries another key is refused the
   same way (`ReceivedGrantConflict`); another address of the same node replaces the held address (2.5.1, rule 4); a higher version replaces the held grant and
   names its node; a lower version is ignored. The stored record carries the node (format 3); an older format is
   refused.
4. **The messaging target.** The send family (`Messenger::send`, `accept`, `resend_queued`, `confirm_senders`,
   `fetch_contact_profile`, and the same calls of the `Handle`) names its recipient with a `MessagingTarget`, of one of
   three kinds (`TargetProvenance`): `PeerIssued`, a card the recipient issued (a `ContactCard` passed to these calls is
   this kind), and the two that this device makes of a contact it holds: `KeptNodes`, at the nodes kept with the contact
   (below), and `Synthesized`, at the directory node of this device.
   `Messenger::target_of_contact(account, roles)` (and `Handle::target_of_contact`) is the one maker of these two
   kinds: it reads the store only and dials nothing, refuses an account this profile holds no contact for with
   `SdkError::ProfileNotAContact` and takes the account from the stored contact (never from the argument). A contact with
   kept nodes gets a target that names those nodes only, in the order of the card; every other contact gets one that names
   `roles.named()` only. A target never names both: a node that is not the custodian of the contact's devices could only
   refuse the intro blob. While the classes are split (2.13), a kept node that is the own class U
   node (the same address or the same peer id) is left out, and when none is left the target names `roles.named()`. A
   target has no `encode` and lends no card. A target this device makes has no public
   constructor; a card converts only to `PeerIssued` (`From<ContactCard>`). The `Debug` of a target prints its provenance
   only. The trait the calls take (`AsMessagingTarget`) is sealed, so no other type stands for a target. The kind of a
   target does not choose a `Put` node: every kind names intro nodes only (`CardNodes`), the first node of a card being
   the one that holds the mailbox and an intro node only when it is the only one.

   **The kept nodes of a contact.** An add by card (`Messenger::add_contact`) stores the intro nodes of the card that
   served the records that the contact holds after the add, the `IdentityDoc` and the `DeviceList` byte for byte, at most
   three (`MAX_KEPT_NODES`: a card names four nodes, and the first one of a card with two or more holds the mailbox and is
   no intro node). They are stored in the transaction that makes the contact an accepted
   correspondent (section 2.5), so a refused acceptance stores none; the row is in ADR 0011 section 2.6.7. A node that did not answer is not
   stored, so a card cannot make the device dial a host that has nothing to do with the account for ever, and neither is
   one whose records were refused or are older than the ones another node of the card served. To serve the right records
   is no proof that the node belongs to the contact, because they are public.

   | Event | Kept nodes after it | Node asked by a send to `target_of_contact` |
   |---|---|---|
   | add by card | the intro nodes of the card that served the records that the contact holds after the add | the kept nodes, in card order |
   | add by username | none; a stored row is deleted, because the last add of the user decides, and the add reports `Removed` | the own directory node |
   | request accepted, device linked, fan-out of a linked device, `send` or `accept` with a card | unchanged | the kept nodes, if any, else the own directory node |
   | a write grant of the contact is received, or a newer one names another node | unchanged | the kept nodes for the records; the `Put` goes to the node of the grant (item 1) |
   | the same card, or another card of the same account, is added | replaced whole by the nodes that served those records now, never merged | the new kept nodes |
   | an add is refused, no node answers, or no node served the records that the contact holds after the add (an older list that only taught a revocation) | unchanged | as before |
   | the contact or its message request is removed | none, in the same transaction | no target; added again, the contact starts new |

   A grant does not replace them: every send first fetches the `IdentityDoc` and the `DeviceList` of the contact at a node
   of the target, also while a grant is held, and the node of the grant is never asked for them, because it would see
   the mailbox id and the account together (2.13). `AddedContact::kept_nodes` tells the caller what an add did to them
   (`None`, `Stored`, `Unchanged`, `Replaced`, `Removed`), so a second card never moves them unseen and an add by username never
   deletes them unseen; an add by username of a contact with no kept node says `None`. A contact
   that the profile held before with no kept nodes (added by its username, or a request) moves from the own directory node
   to the nodes of the card, and `Stored` is what says so. A row that does not read back is
   `ContactError::KeptNodesMalformed`: no target is made, with no silent fall to the own directory node, and the next add
   or the delete of the contact replaces or removes the row without reading it. The kept nodes change no key, trust state,
   device list or correspondent, are never a `Put` node or a node of this device, and appear in no log line and no error.
   They are stored as addresses only: each dial passes the dial filter as one of an address that someone else wrote,
   unless the person typed that address on this device. An address that the filter refuses and that names the one node
   the person typed is dialled at the typed address, by the add, a send, a `Put` with a grant and a kept node alike; the row
   keeps the address of the card, the own node sees the lookup of that contact, and split roles and two public
   spellings of one node are not covered. A kept node that later answers with records the client refuses makes
   each send, resend and confirm of the contact fail with an error: the text is not kept and no other node is asked, until
   the user adds the contact again.
   They are not sent to a linked device, which asks its own directory node until the card is added there, and they are not
   recovered from the seed.
5. **Acknowledgements and queued `Put` copies.** The acknowledgement of a text received from the contact is a control
   copy queued for the mailbox of the grant held, a `Put` only (2.6.2). It goes to the node of that grant through any
   target, and so does a queued `Put` copy of a text; both move when the grant held names another node, because the node
   is read from the grant at every attempt, not from the copy. A held contact is therefore not throttled by the intro
   limits of 2.7.1: a send to it is a `Put` while a grant is held, and the intro queue is used only without a grant and
   to recover from `DENIED`.
6. **The fan-out and the intro answer use the intro queue.** The fan-out of a device (2.15) seals each
   grant-only message at the intro size and leaves it in the intro queue of the contact's device, at the nodes of item 4;
   section 2.15 decides which accounts are told of a change, never which of their active devices; an answer that did not
   go out leaves one device to be told (section 2.7.1). It delivers through
   `Messenger::deliver_grant_by_intro`, which takes intro nodes only and has no `Put` arm; the intro route seals each
   message once at the intro size, and passes over a device that cannot be sealed for. A rotation sends nothing itself.
   The answer to an accepted correspondent's intro message
   (row W10, bound B1) is an intro blob on the receiver's class N connection, never a `Put`, even with a grant held for
   the sender; one that does not go out is left to the fan-out. A grant-only control message whose grant the receiver already holds at that version gets no answer, so
   two accepted correspondents do not answer each other's answers across opens (2.7.1).

## 3. What each actor learns, before and after

"Before" is the baseline that this decision rejects (1.2): mailbox key = device authentication key, no write check.
"After" is this ADR, in v1, with the clear envelope header that sealed sender (milestone M2.8) removes.

| Actor | Before | After |
|---|---|---|
| **Gateway node** (serves the client's connections) | IP, mailboxes requested, times, padded sizes; for a mailbox whose registration it holds: the device and the account behind it (the key is in the public `DeviceList`), and that device's reads across connections and IP changes; for every blob the sender's account and device (clear header) | IP, mailbox ids, times, padded sizes; for a mailbox it holds: two random public keys that appear in no record, so **not** the device or the account. Reads of one mailbox are linked to each other (it is the same mailbox), not to a device. It can still link a mailbox to an account by the **IP and timing** of class N traffic from the same address (not protected in v1, threat model section 2), and by the clear sender header of the blobs the device writes (class N). Two connections never carry U and N together (2.13) |
| **Swarm node** (holds replicas) | That a mailbox exists, its padded volume, the sender of every blob (clear header); the recipient device and account once it holds the key | That a mailbox exists, its volume, its two random public keys, the sender of every blob (clear header, v1); **not** the recipient device or account. It verifies writes and reads with the keys of the replicated record |
| **Custodian node** (holds the pool and the intro queue) | The bundle fetches: who (IP) is about to contact which device (ADR 0014 section 2.11) | The same, plus the intro writes to that device (size, time, requester IP; v1 also the sender from the clear header) and the device's intro reads. The intro queue is account-linked by design and adds no link to any contact mailbox |
| **Network observer** | IPs, timing, padded sizes | The same; the write proof is inside the encrypted transport and of fixed size. A client shows two connections to one node at rest instead of one, and more while it does something (2.13.1), so the number and the times of the connections tell that a command runs, as the traffic itself does |
| **Contact** (an accepted correspondent's device, holds a grant) | Writes to the mailbox id; nothing stops anyone else from writing there too | Holds the write key of each mailbox of the owner's devices in that network and the mailbox id, so it knows which mailbox is whose (inherent: it writes there). It can leak the key (spam until the owner rotates) and can tell a node which mailbox is the owner's (collusion; out of the node's reach "by itself"). Without a valid grant it falls back to the intro path and is answered with a grant (2.7) |
| **Stranger** (knows the `AccountId`) | If it learns a mailbox id (from a contact card, from a node), writes without limit up to the quota | Cannot write to any contact mailbox. Reaches each device only through the intro queue at a custodian, one blob per single-use ticket, within the intro limits (Q1, Q7) and the intro budget (Q6) |
| **Blocked contact** | Keeps writing to the mailbox for ever; the client drops its messages | `DENIED` at every node that holds the rotated registration; only the intro path is left, rate-limited, and the client drops what arrives there. From many source prefixes it can use up the target's intro budget (section 4), not the contact mailboxes' space |
| **Revoked device** (own or a correspondent's) | Holds the device key that registers and reads; the node could refuse its reads once it holds the revoking list (never specified, threat model §2.6) | Reads only its own mailboxes (blobs encrypted to itself by contacts that had not learned the revocation); its intro reads are refused and its queue purged once the node holds the revoking list; it gets no new grant (2.6). **Own device:** every remaining device of the account rotates its write key after a random delay or at its next open, so the write keys the revoked device holds for those mailboxes stop working at each node that holds version + 1; the clear sender header of the grant-only messages still links the new registration to the account by timing until the sealed sender of milestone M2.8 (accepted, Q14). **Both kinds:** the write keys it holds for contacts' mailboxes stay valid until each contact rotates |

### 3.1 Stable-key linkage across mailboxes and IP changes (supersedes the ADR 0018 §4.1 note)

| Two events … | Before | After |
|---|---|---|
| Reads of one mailbox, before and after the client's IP changed | Linked, and tied to the device and account | Linked to each other (same mailbox id), tied to no device or account |
| Reads of two mailboxes of one device (two networks) | Linked by the shared device key at a node that serves both | Not linked by any key (separate `MK` per network); a node in both networks still sees the IP (threat model section 3.1 accepts that whoever shares two networks correlates them) |
| A mailbox and the account, at a node that holds the registration and the `DeviceList` | Linked by the key | **Not linked by any key or record.** Linked only by IP and timing of class N traffic from the same address, or by a request on the same connection (forbidden for an honest client, 2.13) |
| A mailbox and the device's intro queue | Linked by the device key | Not linked by any key; IP and timing as above |
| Two connections to one node of one run | IP and timing (ADR 0018 option A) | Unchanged |
| The `DeviceList` that revokes an own device, and the registration of version + 1 that follows it | Not applicable | Not linked by any key, record or connection (the list is class N, the registration class U, 2.13); linked only by timing, which the random delay or the next app open of 2.6 spreads. The grant-only messages of the same rotation are class N intro writes (2.16) with the clear sender header and leave with the registration, so a node that holds the registration and sees them pairs the mailbox with the account and device by timing, delay or not (2.6; accepted until the sealed sender of milestone M2.8, Q14) |

## 4. Consequences

Positive:
- Both decisions of 1.1 hold: the mailbox key is in no record and is not the device key, and every stored blob passed a
  cryptographic permission check, or a single-use ticket from a rate-limited issuer, before it was stored.
- Squatting a mailbox id is impossible by construction, without coordination between nodes.
- Stranger traffic cannot write into contact mailboxes, and its storage is a separate budget: a flood of intro writes
  cannot make a contact's `Put` fail for lack of space.
- **Sealed sender needs no redo of this design (milestone M2.8).** The write proof and the intro ticket name no sender, so sealed sender
  removes the clear envelope header and nothing here changes. Per-contact mailboxes or periodic mailbox rotation, if a
  later phase wants them, are new grants of the same kind (a new mailbox id and write key), not a new protocol.
  Own-device sync only copies received grants, which are already account-wide secrets that the linking provisioning
  carries in v1 (2.5); it adds a carrier, not a protocol. A device that joins an account costs its correspondents
  nothing.
- The node's work for an unauthorised write drops from storing up to 256 KiB to a hash and a signature check.

Negative / accepted. A residual stays here only while its bound holds: a bound that is stated in numbers names the test
that pins it (decided on 2026-10-30); a design cost with no resource bound (what a node learns, what
the client drops) names the decision that accepted it; a bound that the code does not build yet is marked as a
requirement of the work that builds it. A queue filled by one prefix and a limiter that starts again at zero after a restart are
closed in code (2.7, per (prefix, queue) sub-cap and unknown-source share); only what is left of them is stated below.
- **IP and timing still link** a mailbox to its owner's account at a node that also sees the owner's class N traffic
  from the same address; v1 does not hide the IP (threat model section 2). The two-connection rule removes the certain link on one
  connection, and separate nodes per class (Q3) remove it at one node when two nodes are reachable; nodes that compare
  notes, or a network with one reachable node, still link by IP and timing. **Closed in milestone M2.8, before Gate M2:**
  mailbox reads and class N writes go through a relay hop, so the serving node sees the relay address and not the reader's
  (decided on 2026-11-08); a relay and a node that collude are a global observer, out of scope
  by threat model section 2. **Pins** (the two-connection rule this bound rests on):
  `registering_and_reading_use_class_u_and_the_intro_queue_class_n_never_the_same_connection` (`crates/sdk/tests/it/messenger.rs`),
  `two_connections_to_one_node_have_two_client_peer_ids_and_the_same_node_peer_id` (`crates/libp2p-client/tests/node_wire.rs`). Accepted 2026-11-22.
- **The clear sender header** (v1) lets a node that holds several mailboxes guess owners by who writes where and
  when (traffic analysis); sealed sender removes it. **Closed in milestone M2.8** (the design is in milestone M2.4), before Gate M2; Q14 (7) and the clear-header link of 2.6 end with it.
  **Bound:** the header names the sender's identity key and device id and nothing of the content. **Pins:**
  `the_header_is_67_bytes_at_fixed_offsets` and `an_envelope_survives_encoding` (`crates/core/src/envelope/tests.rs`). Accepted 2026-11-22.
- **Blocking is not enforced on the intro path** by the node; the client drops. A blocked sender can also make a new
  identity. The intro limits bound both: a burst of 5 tickets per requester prefix and target, and 200 an hour per
  target over all requesters. **Pins:** `a_requester_gets_a_burst_of_five_for_one_target_and_no_sixth` and
  `a_target_takes_200_tickets_an_hour_over_all_requesters` (`crates/node/src/intro/limiter_tests.rs`). **Closed in milestone M2.7** (blocking a contact, its rotation and the client drop), before Gate M2. Accepted 2026-11-22.
- **Intro denial of service: the target's ticket limit.** An attacker with many source prefixes can use up a target
  device's per-target intro limit, so that real strangers, and contacts that lost their grant, cannot reach that device
  through that node for up to an hour. Cost: a burst of 5 per prefix and target, so 40 prefixes drain the 200 per hour in
  one go, and 20 prefixes keep it drained at 10 per hour each. Pinned by
  `a_requester_gets_a_burst_of_five_for_one_target_and_no_sixth` and `a_target_takes_200_tickets_an_hour_over_all_requesters`
  (`crates/node/src/intro/limiter_tests.rs`). The same class of residual as the one-time prekey limit (ADR 0014 section 2.7). **Closed in two steps (decided on 2026-11-08):** milestone M2.1 (before Gate M2) counts a source by its
  `/48`, `/32` and 6to4 group as well as its `/56` in the intro and `Register` limiters, so the attack needs whole
  allocations, not prefixes; the remainder from many allocations is measured in milestone M5 (the distributed DoS run, before Gate M5) against the node-guide host rules (its per-source rate rules), and a bound worse than this row gets its own fix before Gate M5.
  **Restated, built 2026-12-18 (the text above stays as signed):** the `/48` bucket of a requester and target is the base shape (5 at once, 10 an hour) and the `/32` bucket 20 at once and 40 an hour (section 2.7.1), so the 40 prefixes that drained 200 an hour in one go are one `/48` (5), and the 200 are drained at once only by 10 distinct `/32` allocations (200 / 20), at least 40 `/48`s in all; they are kept drained by 5 allocations at 40 an hour each (200 / 40), where 20 prefixes did at 10 an hour. The per-source bucket over all targets (20 at once at a `/48`, 80 at a `/32`) bounds the same sources across targets. Computed from the defaults, not measured on a node; pinned by `forty_base_prefixes_of_one_site_get_one_site_share_of_tickets_for_a_target` and `forty_sites_of_one_allocation_get_min_four_times_the_burst_and_the_range_for_a_target` (`crates/node/src/intro/limiter_tests.rs`). What is left is the many-allocation remainder of milestone M5.
- **Intro denial of service: filling the intro budget.** An attacker with many source prefixes can fill the node's intro
  storage budget by writing into queues of devices of its own that never read. At the defaults with a 1 GiB quota
  (budget 64 MiB, strangers' slice 60 MiB) one prefix holds at most 1 MiB over all queues and at most 256 KiB of any one
  queue (2.7, Q11 and the sub-cap), so a prefix needs 4 queues of its own to reach its share, and a fill needs **at
  least 60 source prefixes** (the linking reserve is excluded) with 4 tickets each. Keeping it full needs steady writing,
  because each blob stays at most 30 days (2.7, "Expiry"). While the budget is full no stranger reaches any device
  through that node; linking is not affected (its reserve), and the owner can raise the budget. Contacts that hold a
  valid grant are not affected in storage: their `Put`s draw on the mailbox quota, which intro writes never touch; they
  still share the node-wide connection limits with everyone (threat model §2.9). Pinned by
  `a_prefix_over_its_share_through_many_queues_is_refused` and `one_prefix_cannot_fill_an_intro_queue_but_four_prefixes_do`
  (`crates/node/tests/integration/intro_storage.rs`; unit tests `one_prefix_cannot_fill_a_queue` and
  `a_prefix_over_its_share_through_many_queues_is_refused`, `crates/node/src/intro/`),
  `a_blob_is_still_there_just_before_the_30_days_and_gone_just_after` (expiry) and
  `a_full_intro_budget_leaves_a_contact_put_unaffected`. The linking reserve fills after 4 prefixes
  (`the_linking_reserve_fills_after_four_prefixes_and_then_refuses`); the invitation the node already admitted keeps
  its 256 KiB (ADR 0025 R8, `four_prefixes_filling_their_share_cannot_take_the_earmark_of_an_admitted_invitation`).
  **Closed in two steps (decided on 2026-11-08):** milestone M2.1 applies the `/48`, `/32` and
  6to4 grouping to the share per source, so the fill needs whole allocations; the remainder is measured in milestone M5 (the distributed DoS run), as for the ticket limit above.
  **Restated, built 2026-12-18 (the text above stays as signed):** a `/48` holds the 1 MiB of the share over all queues
  and 256 KiB of any one queue, and a `/32` 4 MiB (`budget / 16`) and 512 KiB of one queue, so the 60 prefixes of one
  `/48` count once: a fill of the 60 MiB needs at least **60 distinct `/48`s in at least 15 distinct `/32`s** (60 MiB / 4 MiB),
  where 60 `/56` of one `/48` took 60 MiB before. The linking reserve fills after four `/48`s in two `/32`s (a `/32`
  holds at most half of it). Computed from the defaults, not measured on a node; pinned by
  `forty_base_prefixes_of_one_site_drain_one_site_share_and_another_site_is_served`,
  `forty_sites_of_one_allocation_drain_one_allocation_share_and_another_is_served` and
  `the_linking_reserve_fills_after_four_sites_in_two_allocations_and_not_before` (`crates/node/src/intro/ledger_tests.rs`,
  `crates/node/tests/integration/intro_storage.rs`). What is left is the many-allocation remainder of milestone M5.
- **Intro denial of service: a restart gives each prefix 256 KiB more (decided on 2026-10-31).** The prefix of a blob lives in memory only, so a restart cannot say who wrote the blobs it
  restored (2.7, "After a restart"). The bytes become the unknown-source share `U` and every allowance becomes
  `cap - min(U, cap - 256 KiB)`, never below 256 KiB. What a prefix can hold therefore grows by at most 256 KiB per
  restart: **at most `cap + R x 256 KiB` over all queues** (1 MiB + R x 256 KiB at the defaults; pinned for R = 0 to 3
  by `a_prefix_holds_at_most_the_cap_plus_256_kib_after_each_restart` and for R = 0 to 6 by
  `a_prefix_holds_at_most_the_cap_plus_256_kib_per_restart`) and, in one queue, **at most its sub-cap plus `R x 256 KiB`** in bytes and **`(R + 1) x max_blobs / d`** in blobs (see
  "Per queue" below). The count of prefixes for a fill follows from the first bound: with `R` restarts within the 30
  days, at least `ceil(60 MiB / (1 MiB + R x 256 KiB))` prefixes, that is 60, 48, 40 and 30 for R = 0, 1, 2 and 4, and 8
  for a restart a day (R = 30). The same restored bytes lower the allowance of every other prefix to 256 KiB for as
  long as `U` lasts, so a restart also makes the fill harder for a prefix that has written nothing.
  **Per queue (a stated residual: decided on 2026-11-01).** The per-queue half of the scaling does nothing at the defaults: the sub-cap
  is 256 KiB, which is also the floor of every allowance, so `scaled_allowance(256 KiB, U)` is 256 KiB for any `U`
  (the allowance table row of `an_allowance_is_the_cap_minus_the_unknown_bytes_down_to_one_largest_blob`,
  `crates/node/src/intro/unknown_share_tests.rs`, pins that).
  After a restart the table of (prefix, queue) is empty, so each restart gives a prefix a fresh 256 KiB in every queue:
  after `d - 1` restarts (3 at the default) one prefix can hold a whole 1 MiB queue by itself, where without a restart
  it needs 4 prefixes. The blob sub-cap `max_blobs / d` has no `U` term at all, so after `R` restarts a prefix may hold
  `(R + 1) x max_blobs / d` blobs of one queue; at the default `max_blobs` of 10 000 the bytes bind first, but an
  operator who sets a small `max_blobs` sees the queue filled by count after `d - 1` restarts. Stay inside the node-wide
  bound above: the prefix still holds at most `cap + R x 256 KiB` over all queues. **Impact:** the strangers' path to
  that one target device through that node is refused until the target's reader confirms the blobs or 30 days pass; four
  prefixes do the same with no restart. **Precondition:** the restarts come from the operator or from a fault (the guide
  names no restart policy), never from the attacker: a crash that a remote peer could trigger would make `R` attacker
  input, and no such crash is known. **No proportional fix exists:** a floor of zero after a restart would let one
  blob and one restart lock a queue against every stranger for up to 30 days (the same harm, cheaper), and a persisted
  source tag would give a stolen disk the blob-to-source link (ADR 0014 section 2.7). **Pinned by**
  `at_the_default_divisor_one_prefix_fills_one_queue_in_three_restarts` (one prefix, one queue, `R` = 0 to 3 at the
  default divisor: the bytes held are `min(1 MiB, (R + 1) x 256 KiB)` and the next byte is refused),
  `after_three_restarts_the_queue_a_prefix_filled_refuses_every_other_prefix_too` and
  `at_the_least_max_blobs_one_prefix_fills_one_queue_by_count_in_three_restarts` (the blob count, `(R + 1) x max_blobs / 4`)
  (`crates/node/src/intro/ledger_restart_tests.rs`), and `at_the_default_divisor_one_prefix_fills_one_queue_over_three_real_restarts`
  (`crates/node/tests/integration/intro_storage.rs`, real restarts of the store).
  **Restated, built 2026-12-18 (the text above stays as signed):** each level has its own floor, so a restart gives a
  `/48` at most 256 KiB more over all queues (`1 MiB + R x 256 KiB`) and a `/32` at most 1 MiB more (`4 MiB + R x 1 MiB`,
  the floor of the `/32` is four largest blobs). A fill of the 60 MiB therefore takes at least `ceil(60 MiB / (4 MiB + R x 1 MiB))`
  distinct `/32`s and at least `ceil(60 MiB / (1 MiB + R x 256 KiB))` distinct `/48`s: 15 and 60, 12 and 48, 10 and 40,
  8 and 30 for `R` = 0, 1, 2, 4, and 2 and 8 for a restart a day (`R` = 30). The per-queue half does nothing at the defaults
  at any level (the sub-cap of 256 KiB at a `/48` and of 512 KiB at a `/32` is its own floor), so after `d - 1` restarts a `/48` can hold a whole queue as one base prefix could. A `/32` holds half a queue and gains its 512 KiB floor of it per restart, so after one restart one `/32` (two `/48`s) can hold a whole queue. Pinned by `a_restart_scales_the_site_share_down_by_the_unknown_share_to_one_largest_blob`,
  `a_restart_scales_the_allocation_share_down_by_the_unknown_share_to_four_largest_blobs`,
  `a_site_holds_at_most_its_share_plus_one_floor_per_restart` and
  `an_allocation_holds_at_most_its_share_plus_four_floors_per_restart`
  (`crates/node/src/intro/ledger_restart_tests.rs`).
  A kill for memory is a
  crash for the precondition above. At the defaults the terms of 2.14 fit a 2 GiB host with QUIC off (2.14, "The terms
  above fit a 2 GiB host with QUIC off"), so the precondition holds on a host sized that way; a smaller host lowers
  `--max-incoming-connections` (threat model 2.9, "Intro queue flood").
- **A grantee that spams cannot be singled out.** All grantees of a mailbox share one write key, so garbage written by
  one of them with a forged clear header (and, under sealed sender, any garbage) cannot be attributed; a rotation gives
  the new key to every remaining grantee, the spammer included unless the owner identifies it. Bound: the per-mailbox
  blob cap and byte cap, pinned by `a_full_mailbox_tells_its_writer_and_nobody_else_and_deletes_nothing`
  (`crates/node/tests/integration/mailbox_v1_put.rs`). The receiver closes the cap share of the garbage: it
  confirms and so deletes a blob that can never open in the round it classes it, and one that opened only after the caller
  took the outcome, so garbage does not keep its share of the blob and byte cap of the mailbox. Pinned by
  `a_garbage_blob_from_a_grantee_is_confirmed_and_deleted` and `a_first_page_of_64_never_opening_blobs_is_confirmed_and_the_65th_is_read_on_the_next_poll`
  (`crates/libp2p-client/tests/node_wire/receiver/`), `a_garbage_intro_blob_is_confirmed_and_deleted_by_the_device_key_confirm`
  (the intro queue) and `every_receive_refusal_has_the_class_of_the_holder_table`
  (`crates/sdk/src/messenger/receiver/tests/refusal.rs`). That no one
  can attribute the garbage is a consequence of the design: the alternative, one write key per grantee, would give
  nodes a stable pseudonym per sender (section 5). **Closed in milestone M2.7** (blocking a contact rotates the write key and re-grants the rest, so an identified spammer loses the key), before Gate M2. Accepted 2026-11-22.
- **No automatic resend after the node took the blob (built, milestone M2.0a).**
  The receiver treats a refusal that a peer can
  cause and that cannot be told apart from a lost or forged message (the ambiguous variants of the table, for example a
  ratchet message that does not decrypt) as PERMANENT: it confirms and deletes the blob. The same holds for the F2 bound:
  the receiver confirms a blob only after the caller has the text, but the ratchet state is committed when the blob
  opens, so a crash between that commit and the caller showing the text loses the message: the blob is still on the node,
  and the next read of it is a replay of a committed state, which is PERMANENT and is confirmed and deleted.
  **Built (2.6.2):** the durable outbox keeps every sealed copy in the profile store, in the transaction
  that stores the session row it belongs to, and sends a copy again (also after a restart) until a node took it, it
  reached its age limit of 7 days (checked at every resend, also for a contact whose nodes no longer answer), or a revocation
  dropped it. A copy that sealed and that no node took is never lost silently. A copy that a node took waits for the
  end-to-end acknowledgement of the receiving device; when none arrives within the re-seal wait (72 hours by default) the sender
  seals the text again once, from its history row, under the same message id, and when that gets no acknowledgement either the
  copy ends as failed (`Unacknowledged` when the sender holds a write grant of the account, else `Unanswered`), which the user sees
  and can resend by hand. The drop on an account seal exists as a test-only function until the seal path of milestone M2.9. The delete of a
  contact ends every queued copy and every copy awaiting its acknowledgement of the account as `Dropped(ContactGone)`, in the
  transaction of the delete. **A message that is not sealed yet** (a first send whose bundle fetch fails because no node answers, or a
  send to a record that is not confirmed whose confirmation fails) is kept as a pending row and sealed once its keys arrive
  (milestone M2.0a, "Pending" in 2.6.2): it ends as `Failed(Expired)` at the age limit when no node ever serves them. Pins:
  `a_text_sent_while_no_node_answers_is_kept_and_sealed_once_a_node_does`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/pending.rs`) and
  `a_first_text_kept_while_no_node_of_the_card_answers_is_sealed_and_read_once_when_one_does`
  (`crates/libp2p-client/tests/it/send/pending.rs`, real node). **Pins:**
  `a_copy_a_node_took_and_the_receiver_lost_reaches_it_once_through_a_new_seal`,
  `a_copy_that_nothing_acknowledges_in_two_waits_ends_as_unacknowledged_and_is_never_sent_again` and
  `a_copy_to_an_account_that_never_answered_ends_as_unanswered`
  (`crates/libp2p-client/tests/it/send/reseal.rs`, real nodes),
  `every_receive_refusal_has_the_class_of_the_holder_table` (`crates/sdk/src/messenger/receiver/tests/refusal.rs`),
  `a_delivered_blob_read_again_after_a_restart_is_confirmed_and_shows_nothing`
  (`crates/sdk/src/messenger/receiver/tests/restart.rs`) and, for the sender side,
  `a_copy_that_no_node_took_is_sent_once_after_a_restart` (`crates/libp2p-client/tests/it/revocation/queued_copies.rs`) and
  `a_queued_intro_copy_is_sent_by_the_resend_once_and_ends_as_sent`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/outbox_resend.rs`).
- **Rotation race.** A blob signed by a write key that a replica already knows as superseded is refused there and is
  kept only by the nodes that took it before the rotation; the sender's encrypted acknowledgements detect a loss, and the sender
  seals the text again once after the wait (2.6.2, "Re-seal"). **Pin of the recovery:**
  `a_copy_a_node_took_and_the_receiver_lost_reaches_it_once_through_a_new_seal`
  (`crates/libp2p-client/tests/it/send/reseal.rs`).
  A rotation past `MAILBOX_COMMIT_BURST` (16) accepted commits of one mailbox within its refill time (16 min, one
  commit a minute) waits one refill (60 s) plus the owner's retry: the node answers `QUOTA_EXCEEDED` (2.3), the owner
  waits and retries later with its newest version (the 60 s retry, doubling up to 16 min, of the rotation retry, which the contact-blocking work reuses;
  it never gives up while that node may still accept the old write key and never rotates again), and the versions in
  between coalesce into that one commit. Replays of older signed versions cannot lengthen the wait: the mark of the
  bucket refuses them without a charge (2.3), so the newest version meets the next token. **Bound in M1:** a mailbox
  lives on one node (no replication is built), and that node refuses a `Put` under a superseded write key and stores the
  new one; a rotation waits at most one refill plus the owner's retry, which doubles up to 16 min. **Pins:**
  `a_write_key_replaced_by_a_rotation_is_denied_and_the_new_one_is_stored` (`crates/node/src/mailbox_v1/tests/write.rs`),
  `a_commit_rate_refusal_answers_quota_exceeded` (`crates/node/src/registration/tests.rs`),
  `a_refusal_below_the_mark_charges_nothing_and_a_version_at_the_mark_commits`
  (`crates/node/src/registry/rate/mailbox_commits/tests.rs`), `the_wait_after_a_quota_exceeded_doubles_to_the_cap_of_16_minutes`
  (`crates/sdk/src/registration/rotation_retry/tests/schedule.rs`). **Closed in milestone M2.5b** (replica semantics only from swarm members, the replicated case), before Gate M2. Accepted 2026-11-22.
- **A revoked own device (decided on 2026-10-30, 2.6).** It still reads its own mailboxes, whose ciphertexts were
  encrypted to it before contacts learned the revocation; it keeps the write grants the account received from contacts
  until each contact rotates (storage spam up to the per-mailbox blob and byte cap; the session layer of contacts that learned the
  revocation refuses what it writes); a remaining device that stays closed rotates only when it opens; the grant-only messages carry the clear sender header
  and leave with the registration, so the delay does not unlink the new registration from the account and device (accepted until the sealed sender of milestone M2.8, Q14); the
  grant for a sibling travels through its intro queue, which is not replicated and expires after 30 days. The `DENIED`
  fallback that covers this gap (Q13; row G14 of ADR 0025, section 2.6.1, "Fallback") is **not built yet**: it is built with
  the first design that lets a device write into a sibling's mailbox. What holds today: no device writes into a sibling's mailbox (ADR 0025 section 9.11, "Kind"), so no sibling `Put`
  into a rotated mailbox is `DENIED` and the missing fallback blocks no traffic; a sibling that no node
  took the message for is asked for again on the schedule of section 2.15; a sibling that stays closed
  past 30 days, or whose custodian node is gone after it took the message, has no recovery path yet; and a thief who
  holds the seed unlocked is stopped only by a new account (ADR 0001 section 2.5.2, threat model §2.6).
- **Late duplicates.** A confirmed blob that reaches a node by replication more than `max(3 W, H)` after its confirm is
  stored again and read as a duplicate (2.8); bounded by the per-mailbox blob and byte cap. The node side is built: the set keeps each digest from the signed `confirm_ts`, within the mailbox's byte cap, pinned by
  `a_mailbox_that_confirms_and_refills_stops_at_its_own_byte_cap_while_another_still_accepts` and
  `a_put_after_the_horizon_of_a_confirmed_digest_is_stored_again` (`crates/node/src/store/sqlite/confirm/tests.rs`,
  `crates/node/src/mailbox_v1/tests/write.rs`). The replication that brings a late blob belongs to the replication work and the swarm
  work (2.11), which carry the test of the replicated case. **Closed in milestone M2.5b** (replica semantics and the replicated intake bound), before Gate M2. Accepted 2026-11-22.
- **A copy released after its id left the set (closed).** A node that withholds one ciphertext of a message, or its
  acknowledgement so that the sender seals again, and releases the other after the entry left the seen set (90 days, or the
  eviction of a cap), cannot make the text show a second time: the copy carries the sender time of the message, and a sender
  time at or below the eviction watermark of its sender or the floor is refused (2.6.2, "Seen message ids (receiver)"): not
  shown, confirmed as a permanent refusal, never acknowledged. A late copy that was never shown is refused the same way and ends
  as `Failed(Unacknowledged)` at its sender, who sees it. Pinned by
  `a_copy_re_delivered_after_the_cap_gave_its_entry_up_is_refused` and
  `a_copy_re_delivered_after_the_ninety_day_expiry_is_refused_and_a_newer_one_is_shown`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/watermark.rs`). The residual is the rollback of the whole profile
  to an older file, which loses the marks with the rest (ADR 0002 R7, accepted).
- **A contact or its stolen device sets a future or past sender time (closed).** A sender time above the clock of the receiver
  plus one hour is refused before any store read, so no mark rises beyond the largest first-seen time of an entry plus one hour
  and a stolen device can make only its own account's next texts, at most an hour newer than its evicted ones, refused at this
  receiver, visible at the sender. A past time (a sender clock at 1970) refuses only the texts of its own account once a mark
  is set. Pinned by `a_sender_time_of_now_plus_one_hour_is_admitted_and_one_millisecond_more_is_ahead`
  (`crates/core/src/seen_messages/watermark/tests.rs`), `a_sender_time_ahead_is_refused_before_the_seen_ids_are_read` and
  `a_future_dated_copy_leaves_no_mark_and_the_floor_never_passes_now_plus_one_hour` (`crates/sdk/src/profile/sessions/first_message/tests/sessions/watermark.rs`).
- **A request accepted on another device of the account (stated residual).** The acknowledgement of a message request is sent by
  the device that read it, after that device accepted the sender and holds its grant. An acceptance made on another device of
  the account settles nothing on this one until the accepted correspondents are synchronised between the devices, so the
  sender may show `Failed(Unanswered)` after two waits, which hides no loss and offers a resend by hand. **Closing work:** the
  sync of accepted correspondents between the devices of an account, **closed in milestone M2.10**, before Gate M2.
- **Refusing strangers: what the setting does not cover (stated limits).** The setting (section 2.7.1, "Refusing strangers")
  drops the first message of a stranger on this device.
  - It applies to this device only. No linking carries it, a linked device starts with it off, and a person accepted on another
    device of the account is a stranger here until the accepted correspondents are synchronised (the row above).
  - A node still stores the messages until the device reads its queue. The setting saves no space at a node, and a sender with
    many source prefixes can still use up the hourly tickets of a device, so an honest stranger, or a contact that lost its
    grant, waits meanwhile.
  - Requests that are already open stay, and their next messages arrive, until the user accepts or deletes them.
  - A refused message leaves no trace on the device. A node that keeps a copy can deliver it again, and once the setting is off
    that copy may become a request. A profile restored from an older file has the setting of that file.
  - It refuses every stranger and no single person: the block of one account is a separate action, not built yet
    (section 2.6.1).
  - The sender is told nothing by the state of its message: a refused, a deleted and an unread one show the same. A sender that
    empties the prekey pool of the device can see from the bundles it fetches whether keys come back, that is whether messages
    are being opened; it cannot tell a refused message from an unread one. The **node** of the intro queue can tell a refused
    message from an opened one, by the time of the confirm and by the one-time prekey that is not refilled, and in v1 the clear
    header names the sender to it. **Bound:** the node learns that this device refused one message of one account, and no
    content. **Closed in milestone M2.8:** the sealed sender hides who wrote, and the confirm time and the prekey refill become
    the same for a refused and an opened message.
  - **Pins:** `a_stranger_is_refused_with_no_row_and_no_prekey_and_its_message_opens_once_the_setting_is_off` and
    `a_setting_turned_on_while_a_message_is_opened_rolls_the_commit_back_whole`
    (`crates/sdk/src/profile/sessions/first_message/tests/sessions/message_requests/strangers.rs`),
    `a_full_page_of_refused_messages_is_confirmed_in_its_round_and_the_next_message_opens`
    (`crates/sdk/src/messenger/receiver/tests/intro_answer/strangers.rs`) and
    `the_sender_sees_the_same_state_for_a_refused_a_deleted_and_an_unread_message`
    (`crates/libp2p-client/tests/it/handle/strangers.rs`, a real node).
- **A reader clock behind by about `H` (low).** The set's retention is keyed on the signed `confirm_ts`, so a reader whose
  clock is behind by about `H` confirms entries that are already expired: the blobs are deleted and the floor still rises,
  but no entry is kept, and that reader loses its own late-duplicate protection. The harm is duplicates to that reader only,
  which the client drops (libsignal refuses a used message key). Pinned by
  `a_reader_clock_behind_by_more_than_h_stores_no_set_rows_and_still_deletes_the_blobs`
  (`crates/node/src/store/sqlite/confirm/tests.rs`). Closed in milestone M5 (a row of the hardening list), before Gate M5. Accepted 2026-11-22.
- **No network binding.** Neither the registration record nor the write proof names a network, so a node that is in
  two networks could copy a registration and its blobs from one into the other. It gains no read or write power; it is
  storage abuse, bounded by the target network's quota (pinned for the quota by `sqlite_store_quota`,
  `crates/node/src/store/sqlite/blobs.rs`; the cross-network copy needs replication, which is not built). A client
  reads no record of another network for this one (`a_record_of_another_network_is_not_read_for_this_one`,
  `crates/sdk/src/profile/vault/tests.rs`). **Closed in milestone M2.5b** (replicated intake only from swarm members of the network, bounded), before Gate M2. Accepted 2026-11-22.
- **A write key is shared by all grantees of a mailbox**, so removing one grantee means rotating for all (2.6).
  **Bound:** after a rotation the node refuses the old key and the client drops it from its store. **Pins:**
  `a_write_key_replaced_by_a_rotation_is_denied_and_the_new_key_is_stored` (`crates/node/tests/integration/mailbox_v1_put.rs`),
  `a_rotation_drops_the_superseded_write_key_from_the_store` (`crates/sdk/src/profile/vault/tests.rs`). **Closed in milestone M2.7** (blocking rotates and re-grants every other grantee), before Gate M2. Accepted 2026-11-22.
- **Several connections per node per device** (2.13.1, Q5): devices behind one address share the 16 connections of a source prefix.
  **Bound:** for each network a device holds 2 connections to a node at rest, 3 while its inbox uses the directory and at most 7, each
  with its own client peer id, inside the per-prefix connection limits of section 2.0, which refuse what is above them; the effect is
  availability only. **Pins:** `a_profile_at_rest_keeps_two_connections_to_its_node` and
  `a_profile_holds_three_connections_to_a_node_and_a_command_at_most_two_more` (`crates/libp2p-client/tests/it/connections_per_node.rs`),
  `registering_and_reading_use_class_u_and_the_intro_queue_class_n_never_the_same_connection` (`crates/sdk/tests/it/messenger.rs`),
  `two_connections_to_one_node_have_two_client_peer_ids_and_the_same_node_peer_id` (`crates/libp2p-client/tests/node_wire.rs`).
  **Closed in milestone M2.8** (the relay hop decides the key and the share of a relayed connection), before Gate M2. Accepted
  2026-11-22, restated 2026-12-24: the bound of two was the number at rest.
- **What one class N connection still links** (2.13.1). The directory connection of the inbox names the own account and the contacts
  whose lists it fetches; the intro connection names the own account and the contacts it answers; one step of a rotation reads the lists of
  all grantees on one connection. **Bound:** contacts of this device only, no mailbox id, and nothing that the address, the
  timing and the clear sender header do not already show in v1. **Pin:**
  `a_put_a_search_and_a_recheck_each_have_a_connection_of_their_own` (`crates/libp2p-client/tests/it/connections_per_node.rs`).
  **Closed in milestone M2.8**, before Gate M2: with the relay hop and the sealed sender the address and the header are
  gone, and these three are split or restated there. Accepted 2026-12-24.
- **Intro custody follows the pool**: if the custodian node is gone, unread intro blobs are lost with it, as its
  one-time prekeys are. **Bound:** only the unread blobs of that one custodian are lost; a ticket of an ended custody
  is refused and spent. **Built for the sender side:** an intro copy is sealed with the bundle of one custodian (2.7.1), and
  the outbox queues it with that custodian; while it waits it is offered with the same bytes to every intro node of the target,
  that custodian first (2.6.2, rule 6). When a custodian does not take the blob in a send, the send seals the message for the next
  one under the same id. The copy ends as failed only when every intro node of the target refused it for good (2.6.2, rule 9). The
  sender keeps its copy until the custodian took it. An intro blob the custodian took and then lost with its custody is
  recovered by the re-seal (2.6.2): when no acknowledgement answers within the wait, the text is sealed again once for the
  intro queue of a node of the contact's current card. The re-seal fetches the list of the contact again as in a
  send (rule R4 of ADR 0011) and starts a new session state from the bundle of the node it asks, unless another state than that
  of the silent copy is current. In that second case the new seal opens through any custodian
  because the receiving device keeps the private prekeys of a bundle for at least 30 days after they left the pool
  (`RETIRED_STATIC_PREKEY_GRACE`, section 2.6.1 of ADR 0014), and a first-round re-seal happens only while the text is younger than
  its age limit, at most 30 days (`LONGEST_AGE`); a compile-time check and
  `the_longest_age_limit_is_inside_the_grace_of_a_retired_prekey` (`crates/core/src/outbox/settings/tests.rs`) pin that relation.
  **Pins:**
  `an_intro_copy_its_custodian_took_and_lost_is_sealed_again_and_read_once`
  (`crates/libp2p-client/tests/it/send/reseal.rs`, real nodes) and
  `an_intro_copy_is_sealed_again_for_the_custodian_the_card_names_now`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/reseal.rs`, the node double),
  `a_put_after_the_custody_ended_is_denied_and_spends_the_ticket` (`crates/node/tests/integration/intro_tickets.rs`),
  `a_waiting_intro_copy_goes_to_the_node_of_the_new_card_before_later_texts`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/waiting_copy.rs`).
  **Closed in milestone M2.0a** (the Phase 2 delivery receipts and the re-seal from the kept plaintext), before Gate M2. Accepted 2026-11-22.
- **Unread intro blobs expire after 30 days** (2.7): a message request, or a lost-grant fallback, that its device
  leaves unread that long is gone; its session start would be unusable by then anyway (libsignal). The sender keeps its
  own copy only up to its age limit (2.6), so a message that the node took and its device never read ends as `Sent`
  for the sender, and only the delivery receipt of milestone M2.0a shows it was lost. Contact mailboxes keep no time-based expiry. **Pins:**
  `a_blob_is_still_there_just_before_the_30_days_and_gone_just_after` (`crates/node/tests/integration/intro_storage.rs`),
  `the_expiry_is_between_one_and_thirty_days` (`crates/node/src/intro/limits_tests.rs`). **Closed in milestone M2.0a**, as above, before Gate M2. Accepted 2026-11-22.
- **Put target and intro custody with two nodes (a stated residual; closed in milestone M2.6b; accepted 2026-11-14).** A contact card names the nodes of a device by role: the **first**
  node is the node of its own mailbox (class U), the node the grants of the device name and the only one a sender
  `Put`s to (2.16.1); the fan-out and the intro answer go to the intro queue; the
  nodes **after it** are the intro nodes (class N), where the device holds its bundle and its accepted batch of one-time
  prekeys and reads its intro queue (2.13). A card of one node names it once and it does all three. With two or more
  nodes a sender asks the directory, the bundle and the intro of the nodes after the first only: the directory is the
  first of them that answers, a first message fetches its bundle at the node it sends the intro to, and a node that
  does not serve the device refuses the ticket (2.7). `receive` writes a card only when its intro node serves the
  intro queue of the device (a read of it that removes nothing and spends no one-time prekey). A mailbox registered elsewhere than the first node answers `DENIED` to a
  `Put`; the sender then reads its own mailbox once for a newer grant and retries once, and otherwise falls back to the
  intro queue; a refusal that is not `DENIED` is a retryable failure and takes no ticket. A sender keeps its own
  mailbox off the nodes of the card it writes to when another node is reachable (section 2.13.1). Swarm placement of the
  mailbox (the swarm placement work) replaces these rules. **Effect:** availability only. A text for a device that no card node
  takes a first message for waits in the outbox, is reported as `Queued` and ends as `Failed(Expired)` at the age limit
  (section 2.6.2, rule 9), and the other devices of the account are still sent; no message, key or account is exposed by the rules. **Bound:** at most 4 card nodes (card v2); at most 1
  `send_intro` per intro node per device per send; at most 1 own-mailbox read and 1 `Put` retry per device for each
  `DENIED`. **Pinned by:** `a_text_for_a_device_no_card_node_serves_waits_and_the_others_are_sent`
  (`crates/libp2p-client/tests/it/linked_correspondents.rs`),
  `a_denied_put_reads_the_own_mailbox_on_a_class_u_connection_then_falls_back_to_intro`,
  `a_denied_put_whose_own_mailbox_read_brings_a_new_grant_is_retried_by_put` and
  `a_split_card_takes_the_intro_at_the_intro_node_and_the_reply_by_put_at_the_mailbox_node`
  (`crates/libp2p-client/tests/it/send/nodes.rs`). The `Put` rule of 2.16.1 is pinned by
  `a_synthesized_target_puts_at_the_node_the_held_grant_names`,
  `a_send_behind_a_queued_put_copy_through_a_synthesized_target_puts_after_it`,
  `a_resend_through_a_synthesized_target_puts_the_copy_at_the_node_of_the_grant` and
  `a_queued_acknowledgement_moves_with_the_node_of_a_newer_grant`
  (`crates/sdk/src/profile/sessions/first_message/tests/sessions/synthesized_target.rs`),
  `every_carried_correspondent_device_gets_exactly_one_grant_only_intro_and_no_put`
  (`crates/sdk/src/messenger/send/fanout/tests/happy.rs`),
  `a_put_that_a_node_would_answer_is_never_asked_for`
  (`crates/sdk/src/messenger/rotation_run/tests/sealing.rs`) and the counts of
  `crates/sdk/src/messenger/receiver/tests/intro_answer_counter.rs`.
- **The type of an intro blob (a stated residual; closed in milestone M2.8; accepted 2026-11-14).** The type tag
  of the ciphertext (3 for a first message, 2 for a ratchet message) sits in clear right after the envelope header, so
  the custodian of an intro queue reads the type of every blob without any size. A fallback ratchet message sent to the
  intro queue is padded to the 16 KiB bucket like a first message (section 2.7.1) and is shorter than one by a gap that
  `the_intro_custodian_reads_the_message_type_in_clear_so_the_fallback_size_gap_adds_nothing` (`crates/core/tests/it/grant_payload.rs`,
  real libsignal, with and without a one-time prekey) prints and bounds below the headroom of the bucket
  (`BUCKET_BYTES[1] - SESSION_START_PADDED_BYTES`, 3072 bytes). Measured gap: 1664 bytes with a
  one-time prekey and 1658 bytes without (first message 15118 and 15112 bytes, fallback 13454 bytes). The size gap therefore adds nothing to what the tag gives, and the
  marginal effect is nil until the adapted sealed sender work hides the type.
- **Abandoned mailboxes** (a lost device) keep their blobs up to the per-mailbox blob and byte cap (O3, owned by milestone M2.7).
  **Pins:** `a_full_mailbox_tells_its_writer_and_nobody_else_and_deletes_nothing` (`crates/node/tests/integration/mailbox_v1_put.rs`),
  `a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed` (`crates/node/src/registration/tests.rs`). **Closed in milestone M2.7**, before Gate M2. Accepted 2026-11-22.
- **Mailbox records bind their version, network and sender by record name only (native store).** The seal binds each
  private key to its mailbox id and public half, not to the registration version, the network or the sender, which sit
  in the record name (the "Binding assumption" of 2.5; threat model §2.2). **Bound on the native `SQLCipher` store:** an
  attacker with the database key already holds every key this would protect; one without it cannot read or write a
  page; a record moved to another mailbox, a swapped mailbox id or an edited version does not open as a key.
  **Pins:** `a_write_key_record_moved_to_another_mailbox_does_not_open` and
  `a_version_edited_in_the_mailbox_record_finds_no_write_key_and_is_malformed`
  (`crates/store/tests/it/own_mailboxes/tampered_records.rs`), `a_swapped_mailbox_id_does_not_open`
  (`crates/store/tests/it/received_grants/tampered_records.rs`), `the_database_file_does_not_open_without_its_key`
  (`crates/store/tests/it/database/sqlcipher.rs`), and for the write side (a page copied over another or an edited byte
  fails the read under the right key) `a_page_copied_over_another_page_or_one_flipped_byte_fails_the_read_with_the_right_key`
  (`crates/store/tests/it/database/sqlcipher.rs`, added in milestone M1.5). **Closed** for the native store in milestone M1.5, before Gate M1. The web store is a second backend behind the record trait (page-encrypted SQLite in the `SQLCipher` scheme): the record tags above the trait bind the name and the value for every backend ([ADR 0028 section 2.1](0028-where-rules-and-ports-live.md#21-the-store-port-the-trait-is-the-record-key-value-the-tags-are-above-it)), and the web store ships with a restatement of this row for it ([ADR 0028 section 3](0028-where-rules-and-ports-live.md#3-consequences), residual 6), in milestone M4, before Gate M4. Accepted 2026-11-22.
- **Mailbox slots (a stated residual; accepted 2026-11-12;
  decided on 2026-11-03 for the byte cap, follow-up of the
  security review of the M1 network surface).** The byte cap of 2.14 stops one writer from filling the node, and it
  does so by dividing `max_total_bytes` into a fixed number of shares: at the floor of 1 MiB a 1 GiB node holds at
  most 1 024 mailboxes (revisited in M2, section 10, row "Mailbox byte share"), and a node that holds or admits more than `max_total_bytes / 1 MiB`
  mailboxes does not start.
  **Impact:** on a node whose owner opted in with `--mailbox-admission open`, a source that registers mailboxes faster than
  the owner's users can take the slots; from then on a new user's `Register` answers `QUOTA_EXCEEDED` until the owner
  raises `--max-mailboxes` (and `--max-total-bytes` with it), and nothing is removed. On an open node one source prefix
  holds at most 16 of the 1 024 slots (its share, 2.3.1), and the `Register` limiter gives it 60 an hour after a burst of 64
  (`--register-burst-per-prefix` and `--registers-per-hour-per-prefix`; 2.3); a connection is not a separate figure,
  since the limiter is per prefix. With the burst alone, 64 source prefixes (1 024 / 16) take all 1 024 slots at once, in
  seconds: 64 IPv4 addresses at the default `/32`, or 64 of the 256 `/56` prefixes of one IPv6 `/48` (computed, not
  measured on a node). The case of the 64 `/56` keys of one `/48` is closed by the `/48` and `/32` grouping of every
  source-prefix limiter, in milestone M2.1. **Precondition:** the owner turned open admission
  on; a node with closed admission, the default, never adds a mailbox. **Closed in milestone M2.1 on a node that admits by token** (only a holder of a token the owner issued takes a slot: at most `max_mailboxes` unspent tokens, one mailbox each) **and narrowed on an open node** (one source prefix holds at most `S = min(max_mailboxes, max(8, floor(max_mailboxes / d)))` slots, 16 at the defaults, so a fill needs 64 prefixes, and `S + 8 R` after `R` restarts; 2.3.1), before Gate M2. What many prefixes still take is the inherent class of a node with no identity at the door: the reclaim of idle slots by the rule of O3 (milestone M2.7) and the distributed run (milestone M5) close it, each before its gate. The residuals of the token are in 2.3.1. **Pinned by**
  `a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed` (`crates/node/src/registration/tests.rs`) and
  `a_store_opens_at_one_mib_per_mailbox_and_is_refused_one_byte_below`
  (`crates/node/tests/integration/registration.rs`). **Limit of the sums:** the totals are kept in memory, so a second
  process that writes the same database file is not seen until the node restarts (the same limit `total_bytes` has).
- **Mailbox slots per level of the source (restated, built 2026-12-18; the text above stays as signed).** A native IPv6 source also counts at its `/48` (16
  slots, the share of a `/56`) and at its `/32` (64), so the 64 `/56` of one `/48` take 16 slots together and one `/32`
  takes 64: taking all 1 024 slots at once needs at least **64 distinct `/48`s in at least 16 distinct `/32`s** (1 024 / 64),
  or 64 IPv4 addresses at the default `/32`. After `R` restarts a `/48` holds at most `16 + 8 R` and a `/32` `64 + 32 R`
  slots (computed from the defaults, not measured on a node). Pinned by
  `forty_base_prefixes_of_one_site_take_the_site_share_once_and_another_site_is_served` and
  `forty_sites_of_one_allocation_take_the_allocation_share_once_and_another_is_served`
  (`crates/node/src/registry/prefix_share/tests.rs`), `after_a_restart_a_site_registers_its_share_less_what_was_held_down_to_eight`
  and `after_a_restart_an_allocation_registers_its_share_less_what_was_held_down_to_thirty_two`
  (`crates/node/src/registration/tests.rs`).
- **Key custody (a stated residual; accepted 2026-11-11).** `ReserveIntro` answers a ticket or `DENIED`, and the
  answer shape tells a requester whether this node is a custodian of a device (2.7, `FetchBundle` answers `NOT_FOUND`
  for a device the node does not hold in any case, ADR 0014 section 2.11, so this is not a fact the node can hide). The
  timing gap that carried the same fact was closed in 2.14 (every refusal pays `t_cust`). **Bound:** a refusal is not
  charged to any bucket, so a prober learns custody at the request rate: per connection 10 a second after a burst of 20,
  per source prefix 160 a second, per node 1 180 a second (the defaults), each probe one custodian lookup `t_cust` under
  the intro state lock, measured at 30 to 33 us in release (2.14), a CPU ceiling of `1 180 x t_cust`, about 0.04
  CPU-seconds per second (computed). Nothing is stored for a refused probe. **Closed in milestone M2.6b**, before Gate M2.
  **Pinned by** `a_prober_from_one_prefix_learns_custody_at_the_request_rate_and_nothing_else_is_charged`
  (`crates/node/tests/integration/intro_node.rs`): more than 20 refused `ReserveIntro` from one prefix are all `DENIED`,
  a custodian `ReserveIntro` from the same prefix still gets a ticket, and `FetchBundle` for the unserved device is
  `NOT_FOUND`. A guide test (`crates/node/src/guide_tests.rs`, the custody figures) derives the
  figures of the bound from the defaults.

## 5. Alternatives rejected

1. **Keep the device key as the mailbox key (Q4 (1.1, decision 2) option a).** Rejected. Its one benefit, a node
   refusing a revoked device's reads, protects nothing in the threat model (2.6).
2. **A fresh mailbox key and no write permission (Q4 option b alone).** Leaves "the id is the capability", rejected
   (option B (1.1, decision 1)).
3. **A bearer token (a hash stored at the node, the token in each `Put`, as Signal's unidentified-access key).** Every
   node that sees a `Put` learns the token and can then write to the mailbox through every other node. A signature
   key gives nodes nothing they can write with.
4. **A symmetric MAC key per mailbox.** The node needs the key to verify, so it can forge writes at replicas; same
   flaw as 3.
5. **One write key per grantee.** Blocking becomes one removal, but each write names a stable per-sender pseudonym, so
   a node can count a device's correspondents and follow each one's writes over time, which undoes part of sealed
   sender (milestone M2.8); the registration grows with the contact list.
6. **One mailbox per contact.** Unlinkable writers and exact revocation, but a device polls one mailbox per contact:
   with the request rate of 10 per second per connection, 300 contacts take a minute per poll. A later phase can do it
   with grants (section 4).
7. **Anonymous credentials (libsignal `zkgroup`, group send endorsements).** Not fixed by any ADR, and they need an
   issuer holding secret parameters, which a decentralised network of nodes does not have.
8. **The intro queue on `/pigeon/directory/0`.** The 64 KiB message cap does not fit a first message in the 64 or
   256 KiB bucket (2.12).
9. **The one-time prekey as the stranger's permission** (a first message admitted only with a prekey the node handed
   out). At the prekey limit, or with an empty pool, the stranger could not deliver at all; the decision is that
   PQXDH still works there (section 2.0). The intro ticket has its own limiter.
10. **A pointer to the intro queue or the mailbox in a public record.** It would give every reader the link this ADR
    removes, and ADR 0011 section 2.6 keeps pointers out of the `IdentityDoc`.
11. **Proof of work for strangers.** Unmeasurable cost on phones and in the browser, and it does not bound an attacker
    with hardware; the source-prefix limiter matches the one-time prekey limit.
12. **A node-side refusal of a revoked device's own mailboxes through a shared "close" key.** A new secret shared
    among the account's devices and a sync channel v1 does not have, for no protection in the threat model (2.6).
13. **Intro tickets as plain challenge nonces.** Without a purpose tag any read challenge for the public queue key
    would admit an intro write and skip the limiter (2.4).
14. **A write secret in the linking QR or text code.** It would change the decision of 2026-10-23 that the code
    holds no secret; the temporary intro queue needs none (2.7).
15. **The remaining devices re-register under new mailbox keys and the old registrations are
    removed (so a revoked device loses mailbox reads).** Infeasible: a mailbox key is random, per device, and held only
    by the device that reads, so the other devices cannot name the revoked device's mailboxes, and re-registering their
    own does not reach them. A node-side removal needs a device link in the record or a shared secret (alternatives 1
    and 12), which breaks Q4 (1.1, decision 2) (decided on 2026-10-30).
16. **Rotate the write keys only when the user marks a revoked device as stolen.** A mark is a choice the user may not
    make or may make late, and the revocation is the signal the remaining devices can already see; a rotation
    costs one registration and one grant-only message per device of each grantee (4 KiB on a two-way session, at
    least 16 KiB when it starts one, section 2.6.1; 2.6), so it always runs (decided on 2026-10-30).

## 6. Review checklist for the custom construction (CW1)

- **DoS cost before rejection.** 2.5 order: no signature before the replica-flag, size, timestamp and registration
  checks; intro writes verify nothing and are bounded by single-use tickets from a three-bucket limiter and by a
  separate storage budget; registration verifies one signature before the store mutex and the floor (2.3).
- **Canonical form.** Mailbox key before hashing; the record, the write proof, the read proofs: fixed-length fields;
  `s < L` on every `XEdDSA` signature verified by a node. The node of a grant: a length byte of 1 to 255 read before
  the bytes, then one check of the SDK that the bytes are a canonical node address, before the store and before every
  `Put` (2.16.1, item 3).
- **Bypass paths.** A `Put` goes only to the node of the grant held (2.16.1, item 1): no card, target or argument
  names it, and the grant that names it is sealed by the grantor. `Put` is the only way into a contact
  mailbox, `PutIntro` the only way into an intro queue; only `ReserveIntro` makes an intro ticket (purpose tag);
  replica treatment only for authenticated swarm nodes; bridges never copy mailboxes or intro queues.
- **Bootstrap and stale state.** A contact with no grant held is reached through the intro queue. A grant that names
  a node that is alive but no longer read is taken and unread, and one that names a dead node leaves the copy queued
  until its age limit (2.16.1, item 2, a stated residual with its closer); a grant that names the own class U node of
  split roles is no grant for a `Put` (2.16.1, item 1); a device with no node of this run that holds
  its current version grants nothing (`NoMailboxNode`) and carries nothing in a linking bundle.
- **Revocation and expiry.** A lower version is ignored, the same version with another node or key is a conflict, a
  higher version replaces the held grant and its node (2.16.1, item 3); a node that no longer holds the mailbox
  answers `DENIED` and the recovery of 2.15 reads the own mailbox for a newer grant; a node that holds it unread
  does not, until the replication of registrations between swarm nodes.
- **Revocation timing.** A block takes effect at a node when it holds the new version; a revoked intro reader when the
  node holds the revoking list (ADR 0014 section 2.4 window). After an own-device revoke, a remaining device's write key is
  replaced when it has learned the list, its random deadline has passed and a node holds version + 1 (2.6).
- **Replay.** Edge window, confirm floor on client writes only, confirmed set over `max(3 W, H)`, version floors that
  outlive registrations, single-use tickets.
- **Secrets.** `MK` never leaves the device; `WK` leaves only inside an E2EE payload and is stripped before anything
  above the core sees the payload; nothing of either is logged; the intro ticket is a bearer value held in memory and
  never logged.
- **Linkage.** No key or id repeats across mailboxes; nothing in a record names the device; the two-connection rule.

## 7. Open values and questions

Questions Q1 to Q15 are decided; Q12 to Q14 on 2026-10-30. The value of each decision is in the section named; this table holds the date of each decision and why.

| # | Question | Decision and why |
|---|---|---|
| Q1 | The intro limiter per requester prefix per target device and per target device over all requesters | **Decided 2026-10-24.** Section 2.7.1. The buckets are separate from the one-time prekey limiter (the same values, reused). At the limit a stranger cannot deliver through that node, where the prekey limit only degrades. It caps **bots** (flow F23): a bot device receives a bounded number of first contacts an hour at each custodian node, so a public bot needs more custodian nodes |
| Q2 | The replay window `W` | **Decided 2026-10-24.** Section 2.5.2. The upper bound of a read challenge's validity (section 10, read challenge limits); a validated node setting |
| Q3 | Should a client send class U and class N to different nodes when the network has two reachable nodes (2.13)? | **Decided 2026-10-24: yes.** Section 2.13.1. To the same node only when one is reachable |
| Q4 | The intro queue cap per device | **Decided 2026-10-24:** the node's existing `max_blobs_per_mailbox`, inside the intro storage budget of Q6 (no new setting). **Decided 2026-12-13:** a device-side setting, off by default, refuses the first messages of strangers (section 2.7.1, "Refusing strangers"; its limits: section 4). The byte cap per queue, its floor and the part of a queue that one source prefix may hold were decided on 2026-10-30 and 2026-10-31; values in section 2.7.1 |
| Q5 | The per-prefix connection share with several connections per device | **Decided 2026-10-24:** no change in v1; recorded as a residual for households and offices behind one address (section 4). **Decided 2026-12-24:** the share stays 16 with the counted numbers of section 2.13.1 (2 at rest, at most 7). One shared class N connection was refused: it would link the searches, the contacts and the `Put`s of a device with certainty. A larger share was refused: at 32 strangers would need 4 addresses instead of 7 to hold the slots |
| Q6 | The intro storage budget per network | **Decided 2026-10-24:** a validated, configurable node setting, a fraction of the network quota by default (with a 1 GiB quota: 4 096 first messages of 16 KiB or 256 of 256 KiB); section 2.7.1 |
| Q7 | The per-requester limit over all target devices | **Decided 2026-10-24.** Section 2.7.1, a validated node setting. Bots that open many conversations (F23) are the users this limits |
| Q8 | The repair horizon `H` of the confirmed set | **Decided 2026-10-24:** section 2.8.1, until the swarm work fixes its repair period, which should replace it; the cost is about 40 bytes per blob confirmed in that time, capped per mailbox |
| Q9 | Do unread intro blobs expire? | **Decided 2026-10-24:** yes, aligned with libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE`; section 2.7.1. Contact delivery mailboxes keep no time-based expiry: the section 2.0 rule covers delivery mailboxes only (decided on 2026-10-24) |
| Q10 | The linking reserve inside the intro budget | **Decided 2026-10-24:** a fraction of the intro budget, a validated, configurable node setting, with a floor, and a limit of live temporary bundles per source prefix per node (section 2.7.1, §3.8.12). Temporary queues live minutes, so concurrent linkings at one node are few; an attacker who wants to hold the reserve must keep publishing temporary bundles from at least 4 source prefixes and writing within the limiter |
| Q11 | A cap per source prefix inside the intro budget | **Decided 2026-10-24 (option a):** section 2.7.1. Released only on confirm or expiry, never on read; the prefix link is kept in memory only, never the prefix on disk; the cap also covers temporary linking queues. A fill of the budget then needs at least 60 source prefixes. A restart does not zero the accounting: the restored bytes are one unknown-source share that scales every allowance down (section 2.7.1) |
| Q12 | The bounds of the random delay before a remaining device rotates its mailbox write keys after an own-device revoke | **Decided 2026-10-30.** Section 2.6.1; one draw per mailbox, a validated client setting that holds the pair of bounds. The long maximum spreads the registration far from the `DeviceList` publish (2.6) and lengthens the window in which the revoked device can still write into the remaining mailboxes (2.6, residual 3) |
| Q13 | How the remaining devices of the account learn each other's rotated write keys | **Decided 2026-10-30:** the rotating device sends the grant of its own mailbox over the ordinary own-device session (ADR 0025 option B3, provenance `0x02`, sibling active in the verified `DeviceList`), written into the sibling's intro queue (option C4). Fallback: a sibling that is `DENIED` asks through the owner's intro queue and gets the grant back through its own queue. Residuals: intro blobs are not replicated and expire, so the fallback covers those cases. The fallback is not built yet; it is built with the first design that lets a device write into a sibling's mailbox (section 2.6.1, "Fallback"). A custom construction (CW1): it needs a security review with the fallback code |
| Q14 | Decoupling the timing of the grant-only messages from the registration of version + 1, which the clear sender header ties to the account and device (intro writes, section 2.16: the pairing is seen by the custodian of each correspondent device) | **Decided 2026-10-30:** accepted as a residual until the adapted sealed sender removes the header, on the condition that the seam check (not built yet) confirms that the header can be replaced without a rewrite of the wire format. The sealed-sender work re-checks jitter on the grant fan-out. No mechanism and no value are added in v1. Blocking a contact has the same property today. The adapted sealed sender is designed in milestone M2.4 and built in milestone M2.8, before Gate M2 |
| Q15 | What the receiver does with a blob it cannot open: delete it or keep it | **Decided 2026-11-15.** The RULE: a refusal is PERMANENT when the blob can never open (decided by the blob bytes or by forward-only state): confirm and delete it in the round it is classed. It is RETRYABLE when the cause is local (contention, database or I/O fault, own keys, clock): keep the blob and reopen it on every poll. An ambiguous refusal that a peer can cause is PERMANENT, so a peer cannot pin a blob in the mailbox. Residual: no automatic resend of a copy that a node took (section 4; the sender side is built, the rest is closed in milestone M2.0a) |

## 8. Open points

O1 to O3 are owned by other work.

| # | Open point | Owner |
|---|---|---|
| O1 | How a stranger reaches a custodian node (ADR 0014 O1) | the swarm work |
| O2 | Replication of blobs with their proofs, of the confirm floor and of the confirmed set; replica treatment in the public network (2.5, 2.11) | the swarm work |
| O3 | Garbage collection of mailboxes nobody reads (section 2.0 has no time-based expiry for messages), keeping the version tombstone of 2.3. The work of milestone M2.7 (before Gate M2) owns it: a node cannot tell an abandoned mailbox from a quiet one, so it reclaims a mailbox slot or a byte share only by a rule whose value is decided first, and that work does not start until the value exists; until then the row "Mailbox slots" of section 4 is the stated residual | milestone M2.7, with that value |

## 9. Sources

- Spec `docs/architecture/v1-design.md` §0, §3.1, §3.2, §3.4, §3.8, §3.11, §4.5, §4.7, §4.8, §7.3, §9.
- ADR 0001 section 2.3.1, [A19]; ADR 0004; ADR 0012 section 10.1, ADR 0012 section 10.2 V10; ADR 0013 §3.2, §3.3; ADR 0014 section 2.4 to section 2.11, O3; ADR 0015 §2.3;
  ADR 0018 §3.1, §4, §5, O8; `docs/security/threat-model.md` §2.1, §2.6, §2.9.
- libsignal `MAX_UNACKNOWLEDGED_SESSION_AGE` (30 days), for the intro expiry (Q9).
- Signal's sealed sender and unidentified-access key, for the bearer-token alternative: https://signal.org/blog/sealed-sender/

## 10. Decision rows of the mailbox limits

These rows are the decision log of the node and mailbox limits, with the values each one fixes. The head rules are in 2.0, the blocks "values and rules" in 2.1.1 to 2.14.1, and the row "Node: defaults sized so the admitted worst case fits a 2 GiB host" in 2.14.2.

| Topic | Decision |
|---|---|
| Mailbox padding buckets (amendment 2026-10-22) | The 4, 16, 64 and 256 KiB buckets are sizes of the stored mailbox blob, so the largest plaintext of one message is 256 KiB minus the ciphertext overhead (section 2.0) |
| Read challenge limits (decided on 2026-10-22) | Challenge time to live: default 30 s, at most 300 s. Open challenges over all peers: default 65536, at most 262144. Open challenges per source prefix: default 16, at least 1 and never above the total (`--max-challenges-per-prefix`; the bound of the fair share, section 2.0). Open challenges per peer: default 16, never above the total (a backstop). A native IPv6 source is also counted at its `/48` (at most 16, the value of the prefix cap) and its `/32` (at most `min(4 x 16, floor(65536 / 2))` = 64, never below the prefix cap), and a full level drops one open challenge inside itself, the oldest of its heaviest child group (section 2.0, decided on 2026-12-18); the total keeps its rule. The node refuses to start with values above the caps (section 2.0) |
| Node connection and request limits (decided on 2026-10-23, 2026-12-10, 2026-12-12 and 2026-12-27) | Defaults, all configurable and validated at start-up (section 2.0): at most 118 established incoming connections over all sources (row "Node: defaults sized so the admitted worst case fits a 2 GiB host"); at most 128 incoming TCP connections (on a private network 2 of the 128 are kept for each address in its `--private-peer` list) and 256 incoming QUIC connections still in their handshake, for each of the two at most 8 per source prefix, each held at most 5 s (`--handshake-timeout-secs`, one value for TCP and QUIC, 2 to 10); at most 256 QUIC attempts that wait to be taken up; at most 4 established connections per peer, in both directions; at most 16 incoming connections per source prefix (TCP from its first packet, QUIC from the end of its handshake), where the prefix is the IPv4 /32 (exact address) or the IPv6 /56, and a native IPv6 source also counts per /48 (at most 16 incoming connections, 8 in their handshake) and per /32 (at most 64, 32 in their handshake; section 2.0, "IPv6 levels"), while a source that embeds an IPv4 address (IPv4-mapped, 6to4, Teredo, the well-known NAT64 prefix) counts as that IPv4 address; 15 established slots held back for the `--peer` nodes (`--peer-reserved-slots`, 0 to 15, effective reserve `min(setting, distinct peer ids in --peer)`, decided on 2026-12-10); at most 10 mailbox requests per second per connection with a burst of 20. A request over the rate is dropped unanswered (an explicit `RATE_LIMITED` error code is a follow-up). There is no separate per-address request bucket: the per-prefix connection limit times the per-connection rate bounds it (16 x 10 = 160 requests per second per prefix), and that bound holds across reconnects because a closed connection's bucket is kept under its prefix until full again (section 2.0). The configurations that the node refuses to start with are listed in section 2.0, "connection and request limits", and nowhere else. These limits act after the transport accepted the connection: what a flood of QUIC handshakes from real addresses costs the processor is bounded by the firewall rule of the node guide, not here ([ADR 0003 section 3.3.1](0003-private-network-transport.md#331-denial-of-service-on-quic)) |
| Configured peers are exempt from the request rate (decided on 2026-10-23) | A request whose TLS-authenticated `PeerId` is in the receiving node's `--peer` list skips the per-connection request rate, so replica `Put`s between configured nodes (A replicates to B) are not lost; such peers stay bound by the connection limits. The exemption works only on the node that lists the sender: B must list A (section 2.0) |
| A mailbox key apart from the device key, and a cryptographic write permission (decided on 2026-10-24: Q4 (1.1, decision 2) and option B (1.1, decision 1); ADR 0021, Accepted (design)) | **Decisions:** (1) the mailbox key must not be the device authentication key listed in the public `DeviceList`, and a node must not be able to link a mailbox to an account by itself; (2) a node checks a cryptographic write permission before it stores a blob, and v1 does not ship "the mailbox id is the write capability". The order for this design is security, then usability and speed, then maintainability, with no Phase 2 redo. **Design (a custom construction, flagged for security review):** each mailbox has a random mailbox key in no record, one mailbox per device and network, and its id is the hash of that key (squatting impossible); a write key, registered with it in a record signed by the mailbox key and given only inside E2EE sessions to accepted correspondents, signs every `Put` (timestamp and blob digest), which any swarm node verifies; blocking rotates the write key (blocking a contact is **Not built yet**, section 2.6.1); a stranger's first message goes to the device's intro queue at a node holding its one-time prekeys, one blob per single-use ticket issued under a rate limit; a client keeps its own-mailbox requests and its account-named requests on separate connections. This supersedes the row above (section 2.0, §4.8, §7.3, §9). **Further decisions (2026-10-24, section 7):** Q1 the intro limiter is 10 per hour with a burst of 5 per requester per target device and 200 per hour per target device, in buckets separate from the one-time prekey limiter (the same values reused; it caps the first contacts a bot of flow F23 receives at each custodian node); Q2 the replay window `W` is 300 s; Q3 by default the client sends own-mailbox requests and account-named requests to different nodes when two are reachable, to the same node only when one is reachable. **Decisions within existing values:** Q4 the intro queue cap is the existing `max_blobs_per_mailbox`; Q5 no change to the per-prefix connection share of 16, kept as a residual. **Decisions after the second security review (2026-10-24, section 7):** Q6 the intro storage budget is a validated, configurable node setting, default one sixteenth of the network quota; Q7 the per-requester intro limit over all targets is 100 per hour with a burst of 20; Q8 the repair horizon of confirmed digests is 7 days; Q9 unread intro blobs expire after 30 days (libsignal's unacknowledged-session age). **Decision:** the section 2.0 rule of no time-based expiry covers contact delivery mailboxes only, not intro queues. **Decisions on the third security review (2026-10-24, section 7):** Q10 the linking reserve is 1/16 of the intro budget, a validated, configurable node setting, and linking allows at most 2 live temporary bundles per source prefix per node; Q11 each source prefix may hold at most 1/64 of the intro budget at once (bytes of intro blobs it wrote that are not yet confirmed, released only on confirm or expiry, never on read; the node keeps the prefix link in memory only, never the prefix on disk; the cap covers temporary linking queues too), and setting validation refuses an intro budget below 64 x 256 KiB or a linking reserve below 4 x 256 KiB |
| Receive poll interval floor: 500 ms (decided on 2026-10-29) | A client or bot that reads its own mailbox by polling waits at least **500 ms** between two reads (section 2.0). The floor is a protocol value, not a setting: no caller, configuration file or command-line flag lowers it, and every SDK poll loop refuses a shorter interval with a typed error before it reads anything (`MIN_RECEIVE_POLL_INTERVAL`) |
| Residuals become code fixes; intro sub-cap (decided on 2026-10-30) | A residual risk stays documented only when its bound holds and a test pins it. The two intro-queue residuals of this ADR become code: a per-(source prefix, intro queue) sub-cap, **default 1/4 of the queue cap**, a validated node setting, so that without a restart one prefix cannot fill a queue; after d-1 restarts within 30 days it can (section 4 residual); and after a restart, held intro bytes whose source is not known count as one unknown-source share and the new per-prefix allowances scale down by it, with no prefix written to disk (section 2.7.1, Q11). **Values fixed in the code (decided on 2026-10-31):** the intro queue byte cap is `max(budget / 64, 1 MiB)`, so that the sub-cap of 1/4 admits one largest blob (256 KiB) at the smallest budget; the unknown-share scaling is `cap - min(U, cap - 256 KiB)`, an allowance never below 256 KiB, so a prefix holds at most its cap plus 256 KiB per restart. **Levels (decided on 2026-12-18):** the same rule at every level of a native IPv6 source, `cap_L - min(U, cap_L - floor_L)` with `floor_L = min(m x 256 KiB, cap_L)` and `m` = 1 at the base prefix and the `/48` and 4 at the `/32` (section 2.7.1, "Levels of the source"); a source holds at most `cap_L + R x floor_L` at a level after `R` restarts |
| Mailbox byte share, QUIC off in M1 (decided on 2026-11-03) | Each mailbox holds at most `max_total_bytes / max(held, max_mailboxes)`, with a start refused below 1 MiB per mailbox, so one writer cannot fill a node; at the floor 1 GiB holds at most 1024 mailboxes, revisited in M2. `pigeon-node` listens on QUIC only if its owner asks; the default stays off until the M5 distributed DoS run passes its row bound (row "QUIC stays off by default until the M5 distributed DoS run", 2026-11-08). |
| First send after a profile open (decided on 2026-11-03) | A restored profile puts back session rows and an older device list, so a stored provenance byte cannot prove a device is still active. This changes rule R4 of §3.11.4: the first send per device after each profile open runs the R3 fetch whatever the provenance byte says, and no answer keeps the message queued. Cost: one list fetch per device per run, and an offline first send waits. It is built (milestone M1.3) and corrects the harm sentence of ADR 0002 2.10 R7 and the threat model |
| Receive side of the first send after a profile open (decided on 2026-11-14) | A restored profile puts back the session row and the older list of a contact device that was revoked since, so a thief who holds that device could have its messages shown as the contact's. A received message names its sender only when a `DeviceList` a node served in this open of the profile confirmed the device as the active holder of its id (§3.11.4, R4); the list of an accepted contact is fetched on receive, the message waits for it at the node, and only then it is handed out with no sender ([ADR 0002 §2.10](0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks), "Receive side"). The check is per open, not per detected restore, because M1 cannot detect a restore (ADR 0002 §2.3). Cost: one fetch of the list for a contact whose message comes before this open fetched it, and the wait of that section when no node answers. What stays is a node that withholds the revoking list (§4.9.9, row 1, closed in milestone M2); milestone M3 adds a fetch of every contact list after a detected restore |
| Parked request buckets: their own total, and a dropped bucket is no reset (residual accepted 2026-11-04) | The total of request buckets kept for closed connections is its own setting, `--max-parked-request-buckets`: default **65536**, not below `--max-incoming-connections`, at most **262144** (the ceiling of `--max-challenges`). It was the incoming total (512), and 33 source prefixes were enough to push a bucket out and reopen with a fresh burst of 20. The store is indexed (no scan on a close), buckets that are full again do not count, and dropping a bucket is no reset: a prefix with no kept bucket opens with an empty bucket, earning at the request rate, while the store is at its total or until a dropped bucket would have been full, so the bound `k x (burst + rate x t)` holds at any total. The linking publish buckets stay bounded by `--max-incoming-connections` (§3.8.5, limits: at the bound a new source prefix is refused, no bucket is evicted). Accepted residual: an attacker who holds the store at its total makes new source prefixes start without a burst, verbatim in the threat model, section 2.9 ("Residual, kept request buckets") and pinned by `a_connection_started_empty_earns_at_the_configured_rate`. A native IPv6 source's bucket is also counted at its `/48` (at most the prefix share, 16) and its `/32` (at most `min(4 x share, floor(total / 2))` = 64, never below the share), each level holding at most the total, with the wait of a drop at one of them kept for that `/48` or `/32` alone (section 2.0, decided on 2026-12-18); an IPv4 source has the one level. Defaults are the values decided on 2026-11-04 |
| Mailbox request jobs and the `Register` rate: values (chosen on 2026-11-04 and 2026-11-08) | The handlers of the mailbox protocol leave the swarm loop, as the directory jobs do, in three classes with their own bounds: `Register` default **16**, range 1 to 256 (`--max-mailbox-register-jobs`); writes (`Put`, `PutIntro`, `ReadIntro`, the linking publishes) default **32**, range 1 to 512 (`--max-mailbox-write-jobs`); the two confirms are writes and hold at most half the write slots, at least 1 (section 2.3.1); reads (`Get`, `ReserveIntro`, `FetchLinkingBundle`, the challenges) default **32**, range 1 to 512 (`--max-mailbox-read-jobs`); zero refuses to start. A slot is taken on the loop before the task; a full class drops the request unanswered, with no error log (one counted line a minute). A slot holds at most the largest request plus answer of its class, computed from the protocol limits: under 1 KiB for `Register`, about 1 MiB for a write or a read (the answer of `ReadIntro` or `Get`), so about **64 MiB** in flight at the defaults and about **1 GiB** at the ceilings (the byte budgets of requests and answers are the next row). Blocking threads: `2 x directory jobs + 1` plus the three mailbox bounds, **593** at the defaults (`2 x 256 + 16 + 32 + 32 + 1`). `Register` is checked before its job slot against a token bucket per source prefix: burst **64** (`MAX_NETWORKS`: one linking device registers one mailbox in each network at once), range 1 to 1024 (`--register-burst-per-prefix`), **60 an hour**, range 1 to 3600 (`--registers-per-hour-per-prefix`); zero refuses to start. Every admitted `Register` is charged, a forged one included; no `--peer` and no `None` source is exempt (`None` is one shared key); the key is the source prefix, never the `PeerId`; a native IPv6 source also has the bucket at its `/48` (burst 64, 60 an hour) and its `/32` (256 and 240 an hour), every level checked before any is charged, each table at most the size of the base table (section 2.3.1, decided on 2026-12-18). The signature is verified before the store mutex, and a refusal opens no write transaction (section 2.3.1). One source prefix fills 1 024 mailbox slots in about 16 h; 16 source prefixes take them all with the burst alone. Stated residual (accepted 2026-11-11; its open-admission sub-bullet accepted 2026-11-12): the "Register prefix table" bullet of the threat model, section 2.9. Not measured on a node: the figures of section 2.14 are rows, not gates |
| Mailbox byte budgets: values (chosen on 2026-11-04 and 2026-11-11) | Two budgets of bytes in flight bound the memory the requests of `/pigeon/mailbox/1` and their answers hold, whatever the number of connections. The **read budget** is reserved after the first byte of a request and before any other byte is read, for the cap that first byte names (`MAX_REQUEST_BYTES` for a `Put` or a `PutIntro`, the small exact cap of a linking request or a confirm), and held until the request is dropped: default **128 MiB**, range 1 to 1024 (`--mailbox-read-budget-mib`; 512 x `MAX_REQUEST_BYTES` is 128.08 MiB, so 511 full-size requests fit, more than the 472 mailbox streams of the 118 connections x 4 of the defaults). The **response budget** is reserved on the loop after the class slot and before the job is spawned, for the largest answer of the kind of request (`MAX_RESPONSE_BYTES` for a `Get` or a `ReadIntro`, the cap of the linking bundle for a fetch, `MAX_SMALL_RESPONSE_BYTES` for the rest), and held until the write of the answer ends: default **128 MiB**, range 2 to 1024 (`--mailbox-response-budget-mib`; the least holds one `MAX_RESPONSE_BYTES`, a little over 1 MiB). One source prefix holds at most **an eighth** of the response budget, never less than one `MAX_RESPONSE_BYTES` and never more than the budget (16 MiB at the default); a native IPv6 source holds the same share at its /48 and at most `min(4 x share, floor(budget / 2))`, never below the share, at its /32 (16 MiB and 64 MiB at the default), every level checked before any is charged, an IPv4 source or one that embeds an IPv4 address only its base prefix; a caller with no source prefix has one bucket shared by all of them. Zero or a value out of range refuses to start and names the flag. A request that does not fit a budget is answered `INTERNAL` (no wire change): the SDK returns it to its caller as `TransportError::Rejected(INTERNAL)` and never sends the request again on its own (the caller decides when to retry), where `INVALID` would be a permanent refusal that a peer filling the budget could force. It costs one byte, one atomic operation and the answer, is counted in the one summary line a minute (`over_budget`) and writes no line of its own. No `--peer` is exempt: section 2.0 exempts a `--peer` from the request rate, not from the stream cap or a budget, and a request over either is refused visibly and never acknowledged (the retry of a replica `Put` is the sender's, M2.5). Release is the drop of the reserve, so every end of a request or an answer (answered, refused, dropped over the rate or a full class, reset, timed out, connection closed) returns it. The memory bound with its terms and its measurement is section 2.14. Stated residual, in numbers in the threat model, section 2.9, "Stream count" (accepted 2026-11-14): the read budget has no per-prefix share, one source prefix reaches 16 787 968 B of it (16 connections x 4 streams x 262 312 B) and all 118 established connections of the defaults reach 123 811 264 B, below the budget, so at the defaults the established slots cannot exhaust it (computed). With the connection limit raised to 128, eight reach 134 303 744 B, and eight source prefixes (128 connections, all the established slots, 32 peer ids, 512 streams; the same 8 IPv4 addresses as the signed handshake-pool figure; two prefixes and 32 connections at the former 16 streams, narrowed on 2026-11-22) that send one byte on each `Put` stream hold a full reserve each for the node request timeout (30 s by default, at most 120 s) and, while they keep it up, every other request is answered `INTERNAL` (availability only; admitted requests keep their reserve until their job ends, at most 80 x `MAX_REQUEST_BYTES`, and the peer cannot renew it; closed for the two-prefix case in milestone M5, the distributed denial of service run); a refused `Put` above the 256 KiB window of a stream is learned by the client when its own request timeout ends it. The directory protocol and the transport windows have their own values, in the row "Directory byte budgets and the stream limit" below |
| Intro residuals accepted and ADR 0021 Accepted (design) (decided on 2026-11-01 and 2026-11-07) | **2026-11-01:** the fill of one intro queue by one prefix across node restarts stays a stated residual of section 4, pinned by tests (the four tests of the intro queue fill) instead of closed in code. **2026-11-07:** the ADR 0025 R2 row was accepted (linking denial of service by a code observer, pinned by the intro queue fill tests and the tests R2 names); ADR 0021 becomes Accepted (design) now that its section 4 rows and R2 are accepted; and the decision row above ("Residuals become code fixes") reads: so that without a restart one prefix cannot fill a queue; after d-1 restarts within 30 days it can (section 4 residual) |
| Node: stream cap per connection, aggregated drop logs and the half-open residual (decided on 2026-11-01 and 2026-11-22; residual accepted 2026-11-08) | Each connection holds at most 4 request streams per protocol (`/pigeon/mailbox/1` and `/pigeon/directory/0` each), validated to 1 to 99, so the library default of 100 cannot be restored; requests are decoded before the rate check, and the cap bounds concurrent streams, not memory. Dropped requests and answers lost to a requester that went away are written as one `WARN` summary line per protocol every 60 s. The residual for the shared handshake and established slots is in the threat model, section 2.9 ("Residual, half-open and established connections") |
