<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0015 — Call-signal path: a live, non-stored message path in `crates/net`

- Status: **Proposed** (2026-10-24, card PS-315). A design note for seam 4 of spec §8. It decides nothing for the
  user: **every protocol id, field, number and name below is "proposed, needs decision"**, for the technical director
  and the security lead to confirm or change. No code follows from it until the call ADR exists.
- Date: 2026-10-24
- Author: NE-PS315 (network-engineer) · Reviewer: technical-director; the security lead is asked about the listen key
  and its signing domain (2.3) and open point O3
- Spec: `docs/architecture/v1-design.md` §1 (calls are relay-only by default, 2026-10-24), §3.1 (no presence in v1),
  §4.3 (64 KiB control-plane cap, "the circuit relay only carries signalling"), §4.4 (swarms), §4.5 (mailboxes,
  request limits), §4.8 (what each actor can learn), §8 (Phase 4 "Encrypted 1:1 calls"; seam 4 "Call signalling path")
- Inputs: ADR 0009 §2.1 and §2.2 (the transports and the gate), ADR 0014 §2.1, §2.3, §2.7, §2.11 (a second protocol
  next to the mailbox one, swarm keys, rate limits, what a serving node learns), ADR 0001 §2.3 [A4] (registry of
  `pigeon.` strings), `crates/proto/proto/mailbox.proto`, `crates/proto/src/limits.rs`
- Non-goals: the WebRTC stack, SFrame, the key exchange of the call and the media relay (the calls spike of spec §8
  and the call ADR); any code; any value taken as decided.

## 1. Context, and why a new ADR

Seam 4 of spec §8 says the live, non-stored, short-lived message path in `crates/net` is designed so that a call
signal never needs an `AccountId` outside the encrypted payload. A call signal is the small message that starts,
answers, updates and ends a call (offer, answer, candidates, hang-up). Its content is chosen by the call ADR; this
note fixes only how it travels.

It is a new ADR and not a section of ADR 0009. ADR 0009 is the **bulk data plane** and is Accepted; a call signal is a
control-plane protocol with its own node state and its own privacy row. ADR 0014 set the precedent: one ADR per
protocol, next to `/pigeon/mailbox/0`. ADR 0009 needs no amendment (its transports and the gate of ADR 0003 are
reused as they are).

Facts this note builds on:

- The mailbox protocol stores opaque padded blobs under random 256-bit ids and **nothing is deleted by time** (spec
  §4.5). That is wrong for a ringing call: a stored invitation would ring days later.
- The mailbox registration key is a device authentication key, and that key is listed in the public `DeviceList`
  (spec §3.2). A node that holds a registration and the account's `DeviceList` can therefore match the mailbox id to
  the `AccountId`. This note does **not** build on that key (2.3).
- A node already has a connection gate, a per-connection request bucket (10 per second, burst 20), a source prefix
  (IPv4 /32, IPv6 /56) and a challenge store (spec §4.5, connection and request limits). A new protocol sits behind
  all of them (ADR 0014 §2.1).
- Every message from the network is size-limited before parsing; the control plane is at most 64 KiB (spec §4.3).

## 2. Design (all proposed, needs decision)

### 2.1 Protocol id and shape

A libp2p request-response protocol, **`/pigeon/signal/0`** (proposed, needs decision), same codec shape as
`/pigeon/mailbox/0` and `/pigeon/directory/0`: one request and one response per stream, protobuf package
`pigeon.signal.v0`, canonical form required (ADR 0011 §2.6), behind the same gate. Three requests:

| Request | From | Does | Answer |
|---|---|---|---|
| `Send { signal_id, payload }` | any client | Hands `payload` to the device that is waiting on `signal_id` on this node, if one is | **Always the same empty `Accepted`**, whether it was handed over, nobody waits, or a signal limit dropped it (2.6) |
| `Challenge { signal_id }` | the recipient device | Asks for a one-time nonce, from the node's existing challenge store with its existing limits (spec §4.5) | `Nonce`, for any `signal_id`, known or not |
| `Listen { listen_public_key, auth_proof, challenge_nonce }` | the recipient device | A long poll: the node holds the request until a signal arrives or the poll time ends | `Signals { payload* }`; an empty list is the normal end of a poll |

The always-`Accepted` answer is deliberate: otherwise anyone who can send could ask "is this device online", which is
a presence indicator, and spec §3.1 excludes presence from v1. The sender learns that the call is ringing only from an
encrypted acknowledgement that comes back inside the payload (2.7). **Timing is not hidden:** `Accepted` is written
before, and independently of, the handover, but the node makes no constant-time claim, and the poll of the listener
ends at once after a `Send`. Whoever sees the listener's connection (the node, or a network observer of that
connection) can see that a signal arrived; whoever also sees the sender's connection can match the two by time.

### 2.2 Where it runs, and where it does not

- It is a control-plane message of at most 64 KiB (spec §4.3), over the same transports as the mailbox protocol
  (QUIC, or TCP with `pnet`, Noise and Yamux; WebRTC-direct from a browser), inside the gated swarm (ADR 0009 §2.2).
  The client opens the connection to the node, so a client behind a NAT needs no inbound port: the held `Listen` is
  an outbound request.
- **No bulk data, no media.** The media of a call never touches this path (it goes through the media relay of the
  call ADR). The signal is a few KiB.
- The node never initiates a `Send` to another node: **no node-to-node forwarding, no gossip, no replication**
  (there is no `replica` flag as in `PutRequest`). The sender's client sends to the nodes of 2.3 itself. If a client
  reaches a node only through a circuit relay, the relay carries this small ciphertext, which spec §4.3 allows
  ("only signalling"), never anything bulk.

### 2.3 Addressing and the listen key: the node sees a random id, never an `AccountId`

- **The listen key.** For signalling, a recipient device makes a **fresh key pair that is not any key of its identity**
  (not the identity key, not the device authentication key, nothing in a public record). `signal_id` is
  `SHA-256("pigeon.signal-id.v1" || listen_public_key)`, 32 bytes (proposed prefix; the same self-certifying pattern as
  `AccountId`, ADR 0001 §2.9). `signal_id` and the key are random to everyone who does not hold them, so **no node can
  link a `signal_id` to a mailbox id, a `DeviceList` or an `AccountId`** by looking at records.
- **No registration.** The node stores nothing for a listen key. `Listen` carries the public key; the node checks that
  its hash is the `signal_id` of the challenge it issued and that the proof verifies. So the placement of 2.3 below
  does not depend on where any mailbox is registered.
- **Who may listen.** `Listen` carries an `XEdDSA` proof by the listen key over the challenge nonce, the node's
  `PeerId` and the `signal_id`, under a **new signing domain `pigeon.signal-listen.v1`** (proposed; to be added to the
  registry of ADR 0001 §2.3 [A4]). It is a custom construction, so the security lead reviews it (O3). Without the proof
  a stranger who learned a `signal_id` could take another device's signals.
- **How a sender learns `signal_id`:** the recipient gives it to a contact inside the E2EE session, with the
  device it belongs to. It can be rotated, because it is only a hash of a key the device chose. The spec has no
  conversation design yet for this (O1).
- **Which nodes.** The nodes of a `signal_id` are the `signal_nodes` nodes (proposed default 3) that are closest to
  `SHA-256("pigeon.signal-key.v1" || signal_id)` (proposed prefix, in the style of ADR 0014 §2.3) among the nodes that
  offer the signal service. The recipient listens on **one** of them, chosen at random and rotated; the sender sends
  to **all** of them in parallel. So the redundancy is paid by the caller, only during a call. Two views of the node
  set can differ during churn; then a signal is missed and 2.7 applies.
  - *Private network:* the member list is exact (spec §4.4) and the closest nodes are computed locally; there is no
    lookup. Which members offer the service is in their rendezvous record or a governed capability (O6).
  - *Public network:* the closest nodes come from a Kademlia lookup of the key, and **the nodes on the lookup path see
    the derived key** and the IP that asks. They cannot invert it to `signal_id`, but a stable key lets them tell that
    the sender's and the recipient's lookups are about the same id. No field of the public rendezvous
    record names the service yet (O6).
- No `AccountId`, no `device_id`, no mailbox id and no sender field appear in any request. The sender is not named
  anywhere outside the encrypted payload; the node sees only the connection (2.5).

### 2.4 The payload

- `payload` is the signal inside the E2EE session of the two accounts (libsignal for 1:1, as spec §8 Phase 4 says;
  the call ADR may add its own inner fields). It is an opaque byte string to the node. The call identifier, the
  sender's account, the signal type and a freshness time stamp are all **inside** it.
- It is padded to the existing mailbox buckets of spec §4.5, limited to **4 KiB or 16 KiB** (proposed; 64 KiB and 256
  KiB are not allowed), so ring, candidate and hang-up are not told apart by size. `crates/proto` checks the encoded
  request size before parsing and the bucket after it, as the mailbox codec does (a new constant next to
  `MAX_BLOB_BYTES`, never a literal in the node).
- The recipient accepts a signal only if it decrypts under an existing session with a contact that the client allows
  to call it. Anything else is dropped silently by the client: a stranger cannot ring a phone, and a replayed or old
  signal fails the ratchet or the inner time stamp (the freshness window is the call ADR's number).

### 2.5 What a node sees

The node that gets a `Send` sees: the random `signal_id`, the padded size bucket, the time, the sender's IP address
and the Noise `PeerId` of the connection. The node that holds a `Listen` sees: the `signal_id` and the listen public
key, the listener's IP and `PeerId`, and that it polls (so that this device is online *at this IP*). It does **not**
see, in any record or request: an `AccountId`, a sender or recipient account, a mailbox id (except by matching IP and
`PeerId` with mailbox reads on the same node, below), the content, the call type, the media relay or the
codec choice. It also does not know that "a call" exists: it holds one in-memory waiting poll per listener and
nothing that groups signals into a call.

What it can still do by network-level means: the listener's IP and `PeerId` are the same as when that device reads its
mailbox on the same node, so a node that serves both can match the two by connection, not by any record. That is the
IP-level linking every gateway already has (spec §4.8, gateway row), not a new link in the records. Since the mailbox
key is a device authentication key listed in the public `DeviceList` (spec §3.2), this match can reach the account
through that key, so the account is inferable at network level even though no record links it.

### 2.6 TTL, no storage, limits

- **No storage of a signal.** A signal exists in the node only in memory, between reading the `Send` and handing it to
  the waiting poll in the same event-loop step. **A signal with no waiting poll is dropped at once**: no queue, no
  retry, no write to the store, no replication. Hold time at the node: zero (proposed).
- **What a node does keep.** At most one waiting poll per `signal_id` (a new `Listen` for the same id answers the
  older one empty and replaces it), in memory only, gone at restart. A poll ends after `signal_poll_seconds`
  (proposed default 25). The challenge is spent when the `Listen` starts, so the challenge validity of spec §4.5 does
  not bound the poll. Nothing is written to disk, nothing is replicated, nothing is shared with other nodes:
  **there is no network-wide call state, and no per-call state on any node.**
- **Cost of a poll.** Each poll is two requests, `Challenge` and `Listen`, so two tokens of the connection's bucket
  (10 per second, burst 20) about every 25 s per device.
- **Limits, in the style of the connection and request limits of spec §4.5 and of ADR 0014 §2.7** (all in the node's
  validated configuration; the node refuses to start with a zero or out-of-range value; values proposed, needs
  decision):

| Setting | Proposed default | What it bounds |
|---|---|---|
| `signal_service` | owner's choice, no default proposed | Whether the node offers the service at all; a gateway-only node may leave it off |
| `signal_nodes` | 3 | How many nodes carry a `signal_id` (2.3) |
| `signal_poll_seconds` | 25 | Length of a `Listen` |
| `max_signal_listeners` | to be set from a memory estimate (one entry is a 32-byte id, a 33-byte key and a stream handle) | Waiting polls on the node; at the limit a new `Listen` is refused with an explicit error (the "nothing is silently evicted" rule of spec §4.5) |
| `signal_send_per_id_per_minute`, `signal_send_burst` | to be set | `Send`s to one `signal_id`, so a stranger cannot flood a ring; over the limit the signal is dropped and the answer stays `Accepted` |
| `signal_send_per_prefix_per_minute` | to be set | `Send`s from one source prefix (IPv4 /32, IPv6 /56 as in the connection limits) over all ids |
| `max_signal_bytes` | 16 KiB | The largest `Send` payload (2.4) |

  On top of these, every request spends one token of its connection's bucket and is dropped unanswered over the rate,
  as for every other protocol (ADR 0014 §2.1). Configured peers (`--peer`) have no exemption from the per-id and
  per-prefix limits.

### 2.7 When the recipient is offline

The node never says whether the signal was delivered (2.1), and the recipient might be off, asleep, listening on a
node the sender did not try (2.3), or between two polls. The client therefore works from the encrypted
acknowledgement:

1. The sender sends the first signal (the ring) to the `signal_nodes` and waits for the recipient's encrypted
   "ringing" acknowledgement, which comes back the same way (a `Send` to the sender's own `signal_id`). It resends the
   ring while it waits; both the resend interval and the wait are the call ADR's numbers.
2. **If no acknowledgement arrives, the sender falls back to one stored message** of the same payload kind through
   the ordinary mailbox protocol (`Put`, padded, E2EE, spec §4.5): a missed-call invitation with a validity time
   inside the payload. The recipient shows it as a **missed call** (spec §8 Phase 4 lists call history and missed-call
   entries) and never rings from it once the validity has passed. It is sent once per call attempt, not per resend.
   This is the one place where something about a call attempt is stored: an encrypted mailbox blob of the usual
   padded size, which the mailbox nodes cannot tell from any other message, and which stays until the recipient's
   devices confirm it (no time-based expiry, spec §4.5).
3. The two copies share a call identifier inside the payload, so a recipient that gets both shows one call.

Only the ring needs this fallback. A hang-up or a candidate that does not arrive is covered by the call's own timeouts
(the call ADR).

## 3. What the threat model gains and loses

Gains, against the obvious alternative of sending every signal through the mailbox:

- The live signal is not stored on any node. The only stored trace of a call attempt is the encrypted missed-call
  message of 2.7, and only when the live path got no answer.
- No `AccountId` outside the payload, and no record-level link from `signal_id` to an account, a device or a mailbox
  (2.3); a node cannot tell which two accounts a signal connects.
- No network-wide state: no call table, no lookup of "who is in a call", nothing to subpoena or leak from a database.
- No presence oracle: the answer to a `Send` is the same whether anyone listens.

Costs, to record:

- **The protocol id tells a node that this is a call attempt**, which a mailbox `Put` does not. A node sees "a call
  signal from this IP to this `signal_id` at this time", and the number and spacing of signals shows roughly how long
  a call lasted. Nothing in v1 hides this.
- The `signal_nodes` (3 by default) all see a ring, even though only one of them may hold the poll. In the public
  network the nodes on the lookup path of 2.3 see the derived key.
- Timing: a listener's connection shows the poll ending when a signal arrives, and the sender's and the listener's
  connections can be matched by time by anyone who sees both (2.1).
- IP-level linking of the listener's signal poll to its other traffic on the same node (2.5). How strong this link is
  depends on open point O4: a client `PeerId` that is stable across connections makes the match certain, a fresh one
  per connection leaves only the IP.
- A new flood surface: rings to a known `signal_id` from many prefixes. The client drops what is not from a contact;
  what remains is node bandwidth, bounded by 2.6.
- Missed signals while a poll is being renewed (two requests every 25 s) and when two views of the node set differ,
  covered by resends and by 2.7, not by the node.

**Proposed new row for spec §4.8** (needs decision; not edited here):

| Actor | Can learn | Cannot learn |
|---|---|---|
| Node that carries a call signal (`/pigeon/signal/0`, ADR 0015) | That a call attempt, not a message, was sent to a random `signal_id` (the protocol id says so), when, from which IP, in a 4 or 16 KiB bucket; for a listener, its IP, its listen public key and that it is online at that IP; roughly how long the signalling lasted; by connection timing, which sender and listener connections belong together. In the public network, a node on the lookup path sees the derived key | Which accounts call each other, which account or mailbox a `signal_id` belongs to (it is a hash of a key that is in no record), except by matching IP and `PeerId` with mailbox reads on the same node, which can reach the account through the `DeviceList` key, the content, whether the signal was delivered. Nothing of the live signal is stored; only the encrypted missed-call message of 2.7 is, in a mailbox, and it looks like any other message |

## 4. Open points and follow-ups

| # | Point | Owner |
|---|---|---|
| O1 | How a contact gets a device's `signal_id` over the E2EE session, how it is rotated, and the rule for who may send: Phase 2 conversation design, not in the spec | technical-director, with the Phase 2 conversation work |
| O2 | A held stream instead of a long poll closes the renewal gap but needs a streaming handler, not the request-response shape; this note proposes the long poll and keeps the stream as the upgrade | network-engineer, after the calls spike |
| O3 | The listen key construction (hash of a fresh public key as the id, `XEdDSA` proof under `pigeon.signal-listen.v1`, no registration) is a custom construction; the security lead reviews it and the registry entry | security-lead |
| O4 | The client's own `PeerId` towards nodes must not be derived from the `AccountId` or be stable across accounts, or "no `AccountId` outside the payload" fails at the transport; the spec does not say what the client's `PeerId` is | technical-director |
| O5 | All numbers and names marked proposed above; the freshness window, resend interval and ring timeout are the call ADR's, from the calls spike | technical-director, security-lead |
| O6 | Service discovery: how a client knows which nodes offer the signal service. A private network can carry it in the rendezvous record's capabilities (ADR 0010 §2.3); the public network has no field for it and the Kademlia routing table does not say. Until decided, the public network cannot compute the `signal_nodes` | network-engineer, with ADR 0010's owner |

If accepted, the implementation is a separate card after the call ADR: `pigeon-proto` message types and limits,
`pigeon-node` handler and configuration, with the usual negative controls (a stranger's `Listen` is refused, a
`Listen` whose key does not hash to the `signal_id` is refused, an oversize `Send` is refused before parsing, a
`Send` with no listener leaves nothing in the store).

## 5. Alternatives rejected

1. **A signal as an ordinary mailbox message.** Stored, with no time expiry (spec §4.5), so a ring can arrive late,
   and it would leave a durable record of the call attempt. Kept only as the fallback of 2.7.
2. **`signal_id` = the mailbox id, `Listen` under the mailbox key.** Needs no new id, but the mailbox key is the
   device authentication key of the public `DeviceList`, so a node that holds the registration could link "this
   account is online and being called now". Replaced by the listen key of 2.3.
3. **Node-to-node forwarding of a signal to the node where the recipient is connected.** Needs a node-to-node
   protocol and a map of who is connected where: network-wide state, which seam 4 rules out.
4. **The `AccountId` as the address of a signal.** Gives every node on the path the pair of accounts; seam 4 forbids it.
5. **An answer that says "delivered" or "nobody listens".** A presence oracle for anyone who can send (2.1).
6. **Signalling over the data plane.** A stream per signal on the bulk protocol adds set-up cost to a latency-bound
   message; the data plane is for bulk (ADR 0009).

## 6. Sources

- Spec §1 (2026-10-24 rows), §3.1, §3.2, §4.3, §4.4, §4.5, §4.8, §8 (seam 4).
- ADR 0001 §2.3 [A4], §2.9; ADR 0009 §2.1, §2.2; ADR 0010 §2.3; ADR 0011 §2.6; ADR 0014 §2.1, §2.3, §2.7, §2.11.
- `crates/proto/proto/mailbox.proto`, `crates/proto/src/limits.rs`, `crates/proto/src/mailbox.rs` (`PROTOCOL_NAME`).

## 7. Compliance with the card

- Criterion 1: a live, non-stored, short-lived client-node path inside an E2EE payload (2.1 to 2.4, 2.6); no
  `AccountId` outside the payload and no record-level link from `signal_id` to an account (2.3, 2.5); the only
  stored trace is the encrypted missed-call message of 2.7; no network-wide call state (2.2, 2.6); no feature code
  (this file only). Remaining linkage is network-level and listed in section 3.

## 8. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-24 | PS-315 | ADR written; status Proposed |
| 2026-10-24 | PS-315 (rework) | `signal_id` is now the hash of a fresh listen key, not the mailbox id (2.3, 5.2); one placement, no registration; discovery gap O6; fallback, timing and poll-cost wording corrected; card ids removed from prose |
