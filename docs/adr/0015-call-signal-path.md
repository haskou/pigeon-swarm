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
- A mailbox is registered and read with a mailbox key: a fresh random key per mailbox that is not the device
  authentication key and is in no public record (spec §4.5, ADR 0021 §2.1), so a node cannot match a mailbox id to a
  device or an `AccountId` by any key. This note does not build on the mailbox key either: the listen key of 2.3 is
  just as unlinked, and it is kept apart from the mailbox so that a call signal never touches mailbox state.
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
  - *Private network:* the member list is exact (spec §4.4), so there is no lookup, but a client does not hold it and
    cannot read the sealed records: the client's member gateway computes the closest serving nodes and returns their
    client endpoints (2.8.3). Which members offer the service is in their rendezvous record (2.8.3).
  - *Public network:* the closest nodes come from a Kademlia lookup of the key, and **the nodes on the lookup path see
    the derived key** and the IP that asks. They cannot invert it to `signal_id`, but a stable key lets them tell that
    the sender's and the recipient's lookups are about the same id. A client runs no Kademlia and no Identify
    (ADR 0018 §1.1), so the lookup runs in the client's gateway and the path sees the gateway's IP, not the client's
    (2.8.4). No field of the public rendezvous record names the service; a node's Identify protocol list does, read by
    the gateway (2.8.4).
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
IP-level linking every gateway already has (spec §4.8, gateway row), not a new link in the records. The mailbox key
is random and in no record (ADR 0021), so the match cannot reach the account through a key; it reaches it only by IP
and timing, which is also what links a mailbox to its owner. A client therefore keeps `Listen` (class U, ADR 0021
§2.13) off the connections that carry named requests.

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

### 2.8 Finding signal nodes (answers O6; all proposed, needs decision)

This is a section of this ADR and not a new ADR: the question is the address half of 2.3 ("closest among the nodes that
offer the service"), it changes nothing in the other ADRs except one field proposed for ADR 0010 (2.8.3), and the
reviewers are the same.

**2.8.1 "Offers the service".** A node offers the signal service when it registers `/pigeon/signal/0` as an inbound
protocol, which it does only if `signal_service` is on (2.6). A node with it off does not register the protocol, so a
stream to it fails at protocol negotiation at once (no timeout), and its Identify list omits it (read in
`libp2p-request-response` 0.30.0 `handler.rs`, where `listen_protocol` offers only the inbound protocols, and in
`libp2p-identify` 0.48.0 `handler.rs`, where the advertised list is the swarm's supported protocols; read, not run).
A claim is a hint. The only proof is that `Send` is answered, and `Accepted` is the same whether anybody listens (2.1),
so **a claim can never be checked from outside**. The design therefore does not rely on claims being true (2.8.5).

**2.8.2 The rule, the same in both kinds of network.**

1. Take the candidate list: the nodes ordered by distance to `SHA-256("pigeon.signal-key.v1" || signal_id)` (2.3) that
   the client knows: in both kinds of network the serving nodes the client's gateway returns for the key (2.8.3 private, 2.8.4 public);
   in the public network they come from the gateway's Kademlia lookup (its size is a `crates/net` setting, 20 in the
   libp2p default, not re-checked here).
2. Drop a node **only on an explicit "service absent"** (for a client: the gateway's answer omits it, 2.8.3 and 2.8.4; the gateway decides from the node's record in a private network and from its Identify list in the public one): its record or its Identify list does not carry the protocol,
   or protocol negotiation with it says the protocol is not supported. **A dial failure or a timeout drops nothing**:
   it is local to this client (its NAT, its route), so the other side can not know it, and a node dropped for it would
   be exactly the node the other side still uses. A node whose claim is not known yet stays in the list. The client
   learns claims lazily, one connection at a time, walking down the list until it has enough nodes (the gateway returns
   up to 8, the client connects to a few); a node found absent when connecting is skipped and the walk goes on. In the
   public network the same lazy walk happens one step earlier, inside the gateway, over the lookup's 20 (2.8.4).
3. The **recipient** takes the first `signal_nodes` (3) of what is left and listens on one of them, drawn at random at
   every poll (the poll cost of 2.6 is unchanged). The **sender** sends to the first `signal_nodes + signal_slack`
   (proposed `signal_slack` = 2, so 5), in parallel.
4. If the list holds fewer nodes than that, use all of them; if it holds none, there is no live path and 2.7 step 2
   (the stored missed-call message) applies at once, without waiting for an acknowledgement.

*The two lists differ, and the direction matters.* They differ by churn (a node joined or left), by a node that
switched `signal_service`, by a lookup that returned a slightly different set, and by what each client has learned
so far. A ring is delivered when the node the recipient listens on is in the set the sender sends to:

| Case | Example | Effect | What covers it |
|---|---|---|---|
| Sender-extra: the sender keeps a node the recipient dropped | The recipient already learned the node is absent; the sender has not | The sender sends to a node nobody listens on; no loss | `signal_slack`: the sender's first `3 + signal_slack` still contain the recipient's 3 while the lists differ by at most `signal_slack` such nodes in that range |
| Recipient-extra, node explicitly absent | The recipient has not yet learned that the node is absent; the sender has | The recipient's first `Listen` there fails at negotiation at once; it learns, draws again in the same round | Nothing is lost; one extra round trip. (Not a case if the recipient never tried that node) |
| Recipient-extra, node the sender can not use | The node is unreachable from the sender only (its route or NAT), or it switched the service on after the sender last read its list | The recipient listens there with probability 1/3 per poll per such node and the sender never sends to it: **the ring is missed for that poll, at any `signal_slack`** | The recipient's draw at every poll (the next poll is 2/3 elsewhere); a resend that comes after the next poll has started (2.8.5); the stored missed-call message of 2.7 |
| Both | Some of each | The loss per poll is the number of recipient-extra nodes among the recipient's first 3, divided by 3 | The same three |

So the slack covers one direction only; the other one is bounded (1/3 per poll per node) and handled by the recipient
and by 2.7, not by the sender. The price of the slack: **5 nodes see a ring instead of 3** (the cost list of section 3
grows accordingly). `signal_slack` = 0 gives up the cover for the sender-extra case; it fits only a private network
where the governance policy requires every member to serve and the member list is fresh (2.8.3). It never helps the
recipient-extra case. All of this is a decision, not a measurement.

*Enough serving nodes in the public candidate list.* If a fraction `f` of the 20 candidates serve **and list a client
endpoint** (the gateway returns only those, 2.8.4), the chance that
fewer than 3 serve is 9.1e-2 at f = 0.25, 2.0e-4 at 0.5 and 1.6e-9 at 0.75; fewer than 5 (what the sender wants):
4.1e-1, 5.9e-3 and 3.9e-7 (binomial, computed with independent nodes, not measured; the real fraction is unknown
until nodes ship). So the public option below needs the service, and a client endpoint, to be on in **most** nodes.

**2.8.3 Private network: capabilities in the rendezvous record, read by the gateway (ADR 0010 §2.3.1, §2.3.2).**

- The signed envelope `{peer_id, addresses, capabilities, issued_at, ttl}` carries `capabilities` and, since ADR 0010
  §2.3.1, `client_addresses`. **Proposed there, needs decision:** `capabilities` is a list of **libp2p protocol id
  strings the node serves** (at most 16 entries of at most 64 bytes, strictly ascending), checked by the inner-envelope
  checks of blocker R4 before any use. A node with the service on lists `"/pigeon/signal/0"`. The protocol id and not a
  second token means one registry (ADR 0001 §2.3 [A4] style) and the same string in the record and in Identify.
- The envelope is signed by the node's key and sealed with the network key, so a non-member can neither read nor forge
  it. A member cannot forge another member's capabilities; an insider can overwrite a slot (ADR 0010 O3), which can
  hide or inject a claim for a whole record but is the same failure as a liar (2.8.5).
- **A client cannot read the slots.** A client is not a member and never holds the `pnet` key (ADR 0003 §3.1, §3.7), and
  the record is sealed under a key derived from it, so the client cannot open it. (The first version of this section
  said the client reads the K slots; that was wrong.) **Proposed, needs user decision (ADR 0010 §2.3.2):** the client's
  **member gateway**, which reads the slots as a member, answers one request of the client protocol: for the derived key
  of 2.3, it returns at most 8 `client_addresses` entries of the nearest records whose `capabilities` list
  `/pigeon/signal/0` and whose `client_addresses` is not empty. The gateway does the filtering and the ordering of 2.3,
  so sender and recipient get the same nearest nodes while their gateways have the same view of the members. The cost
  is one request to the gateway per `signal_id` (cached by the client until it rotates or a node fails), not a lookup in
  the DHT.
- *What this exposes, and what it trusts.* The client learns the client endpoint of a few members, and that those IPs are
  in this network; anybody the gateway answers learns the same (**needs user decision**, ADR 0010 §2.3.2). The client
  cannot check the answer. A lying gateway can **deny**: return no nodes or dead nodes, so this client's calls stop; that
  is no new power, since it already sees the client's IP and mailbox traffic and could drop all of it (the case "all
  three nodes lying" of 2.8.5, covered by the missed-call message of 2.7 only if that message goes through another
  gateway). It can also **observe, which is new power**: it chooses which nodes get the client's `Listen` and `Send`, so
  it can return itself or colluding members (any member can be one) for a chosen `signal_id`, and those nodes see
  `signal_id`, IP, `PeerId` and timing (2.5), and with both parties behind gateways of one attacker the call pattern.
  Today the gateway sees only the derived key. 2.8.5 holds for a lying gateway only as far as the gateway is honest
  (see there). The client re-applies the shape rule and address class of ADR 0010 §2.3.1 to each returned entry, refuses
  more than 8 and any `/p2p` id that is not Ed25519 identity form; a lying gateway can still point it at private or LAN
  addresses (at most 8 dials, ADR 0010 §2.3.2). **Two gateways:** the client cannot verify the distance order, so the
  union of two answers is used only for the sender's fan-out and for the missed-call path; the recipient listens only on
  nodes that both gateways returned, or, if there are none, on the order of one gateway it has chosen to trust, knowing
  that a liar can put its own nodes first. The gateway also orders only what it can read of the slots (ADR 0010 O1, O3). Identify is not used by
  the client (its swarm runs none, ADR 0018 §1.1): an absent service shows at protocol negotiation, which is the explicit
  "service absent" of 2.8.2 step 2.
- *The client never uses its gateway as a signal node (proposed).* One connection per node (ADR 0018 §3.1 item 2)
  would put `Send` and `Listen` on the gateway connection, and the gateway would read `signal_id`. The gateway leaves
  itself out of its answer, and the client drops any entry whose `/p2p` is the gateway's `PeerId`; 8 entries are
  returned for 5 needed, so this costs no candidate. The price and the residual are in 2.8.4.
- *Reachability (O7, answered by ADR 0010 §2.3.1).* A client reaches only nodes with a client-facing listener (QUIC or
  WebRTC-direct). `client_addresses` lists them, and a node with the service on but an empty `client_addresses` is not
  returned. The client connects to the returned addresses with a fresh key for each connection (ADR 0018).
- *Alternative if the user refuses the exposure:* the gateway sends the `Send` and `Listen` to the nearest nodes itself
  and the client keeps one connection. That amends 2.2 ("no node-to-node forwarding") and alternative 5.3, and the
  per-prefix limits of 2.6 (all clients of a gateway share one source prefix); not proposed here, a separate card
  (ADR 0010 §2.3.2, item 3).
- *Optional policy:* a private network's governance policy (spec §4.6) could require every member to serve the
  signal (then the capability is a promise of the policy, and `signal_slack` can be 0 in practice). That edits the
  governance policy; proposed as an option only.

**2.8.4 Public network: the gateway resolves, as in a private one (corrected by the card for O6; proposed, needs decision).**
Two questions, kept apart: *who* runs the lookup and reads the serving flag for a client, and *which* mechanism marks a
node as serving. The first version of this section had the client connect to the lookup's candidates and read Identify;
that is not possible, because the client swarm runs `request_response` only: no Kademlia and no Identify, and ADR 0018
§3.3 requires an amendment for any other behaviour. Nor can a client hold a routing table.

*Who resolves for a client.*

| | 1. The gateway resolves (recommended) | 2. The client runs a short Kademlia client query | 3. The gateway forwards the signals |
|---|---|---|---|
| How | The public node the client is connected to answers one client-protocol request, **the same request as 2.8.3**: given the derived key of 2.3 it runs the Kademlia lookup, walks down the result in order, reads each candidate's Identify list, and returns at most 8 client endpoints of the nearest nodes that list `/pigeon/signal/0` | The client adds Kademlia in client mode to its swarm for the length of the query, follows the nodes the query names, then connects to the candidates. Identify is not needed: absence shows at protocol negotiation (2.8.2 step 2) | The client sends `Send` and `Listen` to its gateway, which sends them on (ADR 0010 §2.3.2 item 3) |
| Who learns the derived key | The gateway; the path nodes see the **gateway's** IP and `PeerId`, not the client's, and one gateway serves many clients | Every node the query contacts (a lookup contacts many, not one), each with the client's IP | The gateway learns `signal_id` itself |
| Lying party | The gateway can **deny** (empty or dead list) or **observe** (return itself or colluding nodes, which then see `signal_id`, IP and timing, 2.5). It needs no membership here, only nodes with a proof-of-work `PeerId` (spec §4.4), so observing is as cheap as in a private network. The client cannot check the order | No single party: a node on the path can mislead the lookup (the usual Kademlia eclipse), and the attacker must be on the path, not be the one gateway | Drop, delay, read every signal's metadata |
| Cost | One request per derived key, cached by the gateway and by the client. The gateway pays one lookup and up to 20 candidate connections per uncached key (abuse bound below). **Latency of an uncached first resolve:** the sender waits for it before the first `Send`. Spike S8 measured, on Amino with 7 bootstrap entries, a read up to its first result at p95 6.2 s (alpha 3) and a full DHT walk at p95 16.7 to 22.4 s, the walk's floor being the 10 s connection timeout on unreachable servers. A resolve needs the closest set, so it is nearer to the walk than to the read; the gateway answers as soon as it has 8 positives, but our own network was not measured. The calls spike (O2) measures it. The recipient asks at start-up, off the call path, and the cache hides the cost afterwards | Several sequential rounds, each with a new connection, before the first `Listen` (rounds and handshakes not measured; the calls spike, O2, should). A browser dials only WebRTC-direct (spec §4.3, client to gateway), so its lookup works only through contacts that listen on it | One connection per client; all clients of a gateway share one source prefix (2.6) |
| Fits "the 3 closest" | Yes, the DHT's own order, as far as the gateway's lookup converges. Two clients behind different gateways get the same nodes while their lookups agree | Yes, the same | Yes, the gateway computes it |
| Amends | No ADR: one request type in the client protocol, the card of 2.8.7; ADR 0010 §2.3.2's request is extended to this network | ADR 0018 §3.3 (the behaviour set) and its one-key-per-connection rule (§3.1): a Kademlia query dials many peers from one swarm, so either every hop shares one key (they link) or the behaviour does not fit | 2.2 and 5.3, and the per-prefix limits of 2.6 |

**Recommended (proposed, needs decision): 1.** It keeps the client swarm as ADR 0018 §3.3 fixes it, uses the same
request as the private network (one client implementation, one thing to test), and reveals the derived key to one party
that already knows the client's IP, where option 2 shows the key and the IP to every path node. Option 2's real gain is
that no single gateway can place observers; it costs a new behaviour, one handshake per hop and, in a browser, a
lookup that only works through WebRTC-direct contacts. It is the answer to a lying gateway only if the user later wants
that, as an opt-in client setting (a separate card, not proposed here). Option 3 stays the fallback of ADR 0010
§2.3.2 for both networks.

*What the gateway does (proposed).* It runs the lookup for the derived key (result size a `crates/net` setting, 20 in
the libp2p default). It walks down the result in order, reads the Identify list of each candidate it is connected to
(it connects when it is not), and stops at 8 positives or when the 20 are used. It returns a node only if its list
carries `/pigeon/signal/0` and its listen addresses hold a client endpoint; the **lazy "unknown stays" rule of 2.8.2
step 2 therefore applies inside the gateway**, and the client sees only positives (it still drops a node that refuses
the protocol at negotiation). Entries are in the product shape of ADR 0010 §2.3.1 (QUIC-v1, or WebRTC-direct with one
`certhash`, `/p2p` in Ed25519 identity form, canonical bytes, no `/p2p-circuit`, no TCP), taken from the node's
self-reported Identify addresses, which the gateway filters and never rewrites; it returns nothing else about the node.
The answer is cached by derived key for a proposed 300 s (a validated setting with a range check), and a pushed Identify
change (detail (b) below) drops the entry early. A browser needs entries it can dial: the request names the transport
kinds wanted (the request card defines the field; the same need exists in 2.8.3).

*What the gateway learns (proposed).* For each query: the derived key, the time and the client's IP and `PeerId`
(which it already knows); not `signal_id` **as long as it is not itself a signal node of this client (next bullet)**.
**The derived key is stable for a `signal_id` until that id rotates (2.3), so the gateway links every ask for it.**
A recipient re-asks about every cache lifetime while it listens (300 s proposed), a caller asks when it calls, from
whatever IP it has then. Over time a gateway that sees one key therefore learns the **online periods** of the
recipient, the **frequency of calls** to that one pseudonymous target, and it links a caller across IP changes by the
key. It can not tell a listener starting from a call by one query, but it can by the pattern, and it can not name the
contacts. **The only mitigation is the rotation of `signal_id`** (2.3; its period is the call ADR's, O1): a rotated id
is a new key and the history starts again. Asking a second gateway does not hide the key: it **spreads the key to more
parties**, each of which sees a part of the pattern (hence one gateway by default, below). If one gateway serves both
parties, it sees the same key from two IPs and links them as contacts (the call pattern, the same exposure as in 2.8.3).
It does not see the later `Send` or `Listen`, which go to the signal nodes over other connections with a fresh key
(ADR 0018).

*The client never uses its gateway as a signal node (proposed).* ADR 0018 §3.1 item 2 allows one connection per node,
shared by all protocols. A public gateway is a DHT server and can be among the closest nodes for the key, or can return
itself (observe). If the client used it as a signal node, `Send` and `Listen` would run on the gateway connection, the
gateway would read `signal_id`, tie it to the derived key and to the client's `PeerId` and mailbox traffic. So the
gateway leaves itself out of its own answer, and the client refuses and drops any returned entry whose `/p2p` is the
gateway's `PeerId`, and takes the next one (up to 8 are returned for 5 needed, so one fewer costs nothing). The same
rule holds in a private network (2.8.3). The price is the recipient-extra case of 2.8.2: if the sender's gateway is
among the recipient's first 3, the recipient listens on a node the sender never uses; the loss is bounded at 1/3 per poll
and happens only when a gateway is among a key's closest 3 (rare in a network with many gateways); the covers listed
in 2.8.2 apply. **Residual:** a
gateway can still return other identities that it controls (observe, below); the rule closes the connection reuse, not
collusion.

*What the client checks, and what a liar can do.* The client applies the checks of 2.8.3 to the answer (shape, address
class, at most 8 entries, Ed25519 `/p2p` identity, no two entries with one `PeerId`) and treats it as untrusted. In the
public network the client and the gateway also **accept only globally routable addresses** in a returned entry
(proposed; the list is under "What the gateway dials"): ADR 0010 §2.3.1 allows private ranges because a private
network can be LAN-only, and a public node has no reason to list them, so the LAN-dial residual of 2.8.3 does not apply
here. Deny and observe are as in 2.8.3 and the table. Two differences from
the private case help: a second gateway is cheap (any public node is a candidate, spec §4.3.1), and an **empty or dead
answer is not final**: the client asks one more gateway before 2.7 step 2. The two-gateway rule of 2.8.3 applies as
written (union for the sender's fan-out, intersection for the recipient). Proposed default: one gateway; a second
only after an empty or dead answer, or as a client setting, because each extra gateway also learns the key.

*What the gateway dials (proposed).* The client chooses the key, so it can pick one near a victim's node id, and the
candidate addresses come from the DHT and from Identify, which nodes with proof-of-work `PeerId`s control. The gateway
would then dial where an attacker points it. So `crates/net` applies an address filter **before every dial of the
gateway**, the lookup's and the candidates' alike. In the public network it dials only globally routable addresses:
it refuses the class of ADR 0010 §2.3.1 (port 0, unspecified, loopback, multicast, IPv4 broadcast, link-local,
IPv4-mapped IPv6) and, in addition, RFC 1918, ULA, CGNAT `100.64.0.0/10`, the documentation ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), 6to4 (`2002::/16`) and Teredo (`2001::/32`), and in general any
range the IANA special-purpose registries do not mark globally reachable (a list of ranges in code, with a negative
test per range and a planted-bad control). The same filter decides which Identify addresses may be returned. Dials are
bounded **per target**: at most one attempt per candidate per resolve, and at most `resolve_dials_per_target_per_hour`
attempts at one node and `resolve_dials_per_prefix_per_hour` at one prefix (IPv4 /24, IPv6 /48; to be set) over all
resolves, so a chosen key can not turn the gateway into a flood at a victim.

*What it costs the gateway, and why there is no enumeration concern (proposed).* In the public network serving nodes
are public already (spec §9, ADR 0010 §2.2), so the answer exposes nothing new, and the admitted-account binding and the
disclosure budget of ADR 0010 §2.3.2 (a), (b) are not needed. What remains is **amplification**: a client chooses the
key freely, so each request can cost a fresh lookup and up to 20 connections and a cache does not help. Limits in the
style of 2.6 (validated configuration; the node refuses to start with a zero or out-of-range value; values proposed,
needs decision):

| Setting | Proposed default | What it bounds |
|---|---|---|
| `resolve_keys_per_connection_per_day` | to be set | Distinct derived keys one connection may ask. **Fairness only:** a fresh connection and `PeerId` cost nothing (ADR 0018 §3.2), so it does not stop an attacker |
| `resolve_keys_per_prefix_per_day` | to be set | Distinct derived keys from one source prefix (IPv4 /32, IPv6 /56). **The real bound.** Residual (ADR 0018 §3.2): an IPv6 attacker holds many /56 and an IPv4 one many addresses, so the bound is on the attacker's prefixes, not zero |
| `max_concurrent_resolves` | to be set from a connection and socket estimate (a resolve holds up to 20 connections) | Resolves in flight on the node; at the limit the answer is an explicit "busy" (a client treats it as "try another gateway", never as "no nodes"). One resolve in flight per connection |
| `resolve_dials_per_target_per_hour` | to be set | Dial attempts by resolves at one node (by `PeerId` and by address), over all resolves, so a chosen key can not flood a victim |
| `resolve_dials_per_prefix_per_hour` | to be set | Dial attempts by resolves at one prefix (IPv4 /24, IPv6 /48) over all resolves and targets |
| `resolve_cache_seconds` | 300 | How long an answer is kept by derived key; a pushed Identify change drops it early (detail (b)) |
| `resolve_cache_entries` | to be set from a memory estimate (one entry is a 32-byte key and at most 8 entries of at most 128 bytes, about 1.1 KiB) | Answers kept. At the limit the least recently used entry is evicted **and counted**, with a rate-limited log line when the eviction rate passes a to-be-set threshold, so a flood of distinct keys shows up and never evicts silently |
| `resolve_timeout_seconds` | to be set from the calls spike (S8 above) | A resolve that has not found 8 positives by then answers with what it has |

A cached key costs nothing. **Within these caps the gateway is a free lookup proxy for an attacker:** the lookups it
runs for him reach the DHT from the gateway's IP and not from his, so the path nodes can not attribute them; the caps
bound how many, per prefix, and are the only protection against the use.

*Which mechanism marks a node as serving.* Now read by the gateway, not by the client:

| | A. Identify protocol list (recommended) | B. DHT provider record | C. Mandatory for all |
|---|---|---|---|
| How the gateway learns | Reads each candidate's protocol list in Identify, in lookup order, lazily (above) | `GET_PROVIDERS` on a well-known key, e.g. SHA-256 multihash of `pigeon.signal-providers.v1` (proposed) | No discovery; every node of the candidate list is assumed to serve |
| Extra cost | None for the node: Identify runs on every connection; the list is bounded by the library at 4096 bytes per message (`libp2p-identify` 0.48.0 `protocol.rs`, `MAX_MESSAGE_SIZE_BYTES`). The gateway's extra connections are bounded above | One DHT lookup per refresh; every serving node republishes within the record validity (ADR 0010 uses 48 h); Amino drops non-public addresses (S8-4), irrelevant for our own DHT | None |
| Spam | A node can claim without serving: same as a liar (2.8.5) | Provider records are unsigned and unauthenticated (S8-3): anyone adds junk providers, so the list must be capped and probed (ADR 0010 §2.2, O4) | None |
| Agreement on "closest" | Good: the ordered candidates are the DHT's own, the serving flag is a filter | **Bad:** a provider list is a flat sample, not ordered by the signal key, and different servers return different subsets, so two clients can not agree on "the 3 closest serving"; it needs the per-key lookup of A anyway | Same as the DHT's own |
| Node that does not want it | Turns `signal_service` off: removed from the list by the filter, no harm | Does not publish | **Has no way out**: it is a dead node in someone's closest 3, unnoticed until the dial fails (it fails fast, 2.8.1) |
| Intent leak | None beyond the lookup of 2.3 | The lookup of the well-known key says "this gateway IP looks for signal nodes"; harmless on a timer at start-up and cached, a call-time marker if done on demand | None |

*Recommended (proposed, needs decision): A, with the service on by default in the node's validated configuration
and a version floor: from the node release that ships `/pigeon/signal/0`, a node that is a DHT server turns it on
unless its owner sets `signal_service` off.* C's good part (a high `f`) comes from the default, and its bad part (no
way out) is replaced by the Identify filter. B is rejected: it can not give an ordered, shared serving set, which is the
point of this section, and it adds a publish load and a spam list for the same information Identify already carries
for free.

Two details of A. (a) A client runs no Identify (ADR 0018 §3.3), so it publishes no protocol list at all and a node
can not tell from Identify that this IP is about to make calls; the signal client side is outbound only. (b) A node's
list changes when the owner flips `signal_service`; libp2p pushes the change (`ProtocolsChange` in `libp2p-identify`
`handler.rs`), so the gateway's long-lived connection learns it, and a stale cached claim is at worst one more miss,
which the cases of 2.8.2 cover. All of this is read, not run; nothing in it is measured.

**2.8.5 A node that claims the service and drops signals.** From outside it can not be told from an honest node (2.8.1).
Check, for one liar among the 3 closest and a sender that sends to all of them (2.8.2): the **sender's** side is not
hurt, because the ring reaches the honest two. The **recipient's** side is: it listens on one node chosen at random, so
with probability 1/3 per poll it listens on the liar (it may accept the `Listen` and hold it, or answer empty), and the
ring is lost for that poll. So "one liar degrades but does not block" holds **only with two conditions**: the recipient
draws a new node at every poll (so the next poll has 2/3 to be honest), and a resend comes **after the recipient's next
poll has started** (a resend inside the same poll meets the same listener). The sender can not see when a poll starts,
so its resend interval must be at least one poll (25 s default, 2.6) plus the renewal time of the two requests, and the
ring must stay valid long enough to allow a second chance; both numbers are the call ADR's, and a ring timeout shorter
than that gives one chance only. With m liars among the 3, the loss
per poll is m/3. Options, to decide: (i) accept it and let 2.7 step 2 cover the miss (a missed-call message, not a lost
call); (ii) listen on 2 of the 3 nodes (`signal_listen_nodes` = 2, proposed default 1), which makes one liar harmless
and doubles the poll cost of 2.6 (4 tokens per 25 s). All three nodes lying, or a node that denies a service it has,
is the same as having no service: 2.7. An attacker can not place nodes next to a given `signal_id` ahead of time, because
the key is derived from a hash of a fresh public key that only the contacts know (2.3) **as far as the client's gateway is honest**: in either kind of network the gateway (2.8.3, 2.8.4) chooses the nodes the client talks to and can return nodes it controls once it knows the derived key, so against a lying gateway this protection does not hold; the public network's PeerId
proof of work (spec §4.4) bounds mass Sybils, and in a private network the membership certificates do.

**2.8.6 Privacy of asking.** In both networks the client asks its gateway, which therefore learns the derived key of 2.3
(not `signal_id`) and already knows the client's IP. Private: the record stays unreadable to non-members and only the
returned `client_addresses` leave the gateway (2.8.3). Public, option A: the lookup of 2.3 runs in the gateway, so the
nodes on its path see the derived key and the **gateway's** IP, not the client's; Identify is exchanged on the gateway's
connections, and the client's connections to the returned nodes carry no Identify (ADR 0018 §3.3). The new fact is the
request itself (what the gateway learns, 2.8.4): because the derived key is stable until `signal_id` rotates, the
gateway sees the recipient's online periods, the call frequency to one pseudonymous target and links a caller across IP
changes, and rotation is the only mitigation; a second gateway spreads the key to more parties. The client also never
takes its gateway as a signal node, so the gateway does not learn `signal_id` (2.8.4). Option B would add a well-known-key lookup (table in 2.8.4). In both
networks the **claims themselves are not secret**: any public node tells the world it serves, and any member tells the
other members, which is fine since nodes are public by definition in the public network (spec §9, ADR 0010 §2.2) and
members see each other in a private one.

**2.8.7 What this needs outside this file (proposed, not done here).** (1) ADR 0010 §2.3.1 defines `capabilities` and `client_addresses` (O7) and §2.3.2 the gateway request (O6); a spec §4.8 sentence
for the gateway row is proposed there, and the request itself is a card of the client protocol. (2) Spec §4.8 or the node configuration reference: `signal_slack`,
`signal_listen_nodes`, the lookup result size, all in the validated configuration with a range check like the other
limits (2.6). (3) The release that ships the protocol sets the default-on and version floor of 2.8.4. (3a) The client-protocol request of 2.8.3 is one request for both networks and carries the wanted transport kinds; ADR 0010 §2.3.2's "Same question in the public network" bullet still says the public case is out of that card, and should point to 2.8.4; the gateway settings of 2.8.4 (cache time, resolve caps) go in the same configuration reference as `signal_slack`. (4) The calls
spike (O2) measures the real serving fraction and the miss rate with liars on a local network of containers; no figure
in this section is measured.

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
- The `signal_nodes` (3 by default; 3 plus `signal_slack`, so 5, for the sender of 2.8.2) all see a ring, even though only one of them may hold the poll. In the public
  network the nodes on the gateway's lookup path of 2.3 see the derived key and the gateway's IP.
- The client's gateway sees the derived key of every signal-node query, in both kinds of network (2.8.3, 2.8.4). The
  key is stable until `signal_id` rotates, so over time the gateway learns the recipient's online periods and the call
  frequency to one pseudonymous target, and links a caller across IP changes; rotation (2.3) is the only mitigation,
  and a second gateway spreads the key to more parties. In a
  private network the client also learns the client endpoints of a few members (needs user decision); in the public
  network the endpoints are public already.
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
| O6 | Service discovery: how a client knows which nodes offer the signal service. **Proposed answer in 2.8**: in both kinds of network the client's gateway resolves, because the client swarm runs no Kademlia and no Identify (ADR 0018 §1.1). Private: capabilities in the rendezvous record, read by the member gateway (2.8.3, ADR 0010 §2.3.2; the exposure of members' client endpoints needs user decision). Public: the gateway runs the lookup and the Identify filter and returns up to 8 client endpoints (2.8.4; a client-side Kademlia query was compared and is not recommended); in both, a filter with `signal_slack`. What the gateway learns: the derived key per query, not `signal_id`; a lying gateway can deny or place observers. The values (cache time, resolve caps, default-on) are proposed. **Remaining:** the user decision on the private exposure, and the client-protocol request card | technical-director, with ADR 0010's owner; the user |
| O7 | A client reaches only nodes with a client-facing listener (ADR 0003 §3.1). **Proposed answer: the separate field `client_addresses`, ADR 0010 §2.3.1** (values proposed, to be fixed with the envelope caps of ADR 0010 §2.3.1) | technical-director, with ADR 0010's owner |

If accepted, the implementation is a separate card after the call ADR: `pigeon-proto` message types and limits,
`pigeon-node` handler and configuration, with the usual negative controls (a stranger's `Listen` is refused, a
`Listen` whose key does not hash to the `signal_id` is refused, an oversize `Send` is refused before parsing, a
`Send` with no listener leaves nothing in the store).

## 5. Alternatives rejected

1. **A signal as an ordinary mailbox message.** Stored, with no time expiry (spec §4.5), so a ring can arrive late,
   and it would leave a durable record of the call attempt. Kept only as the fallback of 2.7.
2. **`signal_id` = the mailbox id, `Listen` under the mailbox key.** Needs no new id, but it would tie a ringing call
   to a stored mailbox and its registration at the node (the mailbox key is random since ADR 0021, so the link is to
   the mailbox, not to a key of the `DeviceList`), and it would couple signalling to mailbox state, quota and
   write-permission records. Replaced by the listen key of 2.3.
3. **Node-to-node forwarding of a signal to the node where the recipient is connected.** Needs a node-to-node
   protocol and a map of who is connected where: network-wide state, which seam 4 rules out.
4. **The `AccountId` as the address of a signal.** Gives every node on the path the pair of accounts; seam 4 forbids it.
5. **An answer that says "delivered" or "nobody listens".** A presence oracle for anyone who can send (2.1).
6. **Signalling over the data plane.** A stream per signal on the bulk protocol adds set-up cost to a latency-bound
   message; the data plane is for bulk (ADR 0009).

## 6. Sources

- Spec §1 (2026-10-24 rows), §3.1, §3.2, §4.3, §4.4, §4.5, §4.8, §8 (seam 4).
- ADR 0001 §2.3 [A4], §2.9; ADR 0009 §2.1, §2.2; ADR 0003 §3.1, F8; ADR 0010 §2.2, §2.3; ADR 0011 §2.6; ADR 0014 §2.1, §2.3, §2.7, §2.11.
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
| 2026-10-24 | PS-345 | New 2.8 "Finding signal nodes" (private: `capabilities` in the rendezvous record; public: Identify protocol list, provider record and mandatory service compared; selection rule with slack; liars; privacy); O6 now points to it; O7 added; proposed, needs decision |
| 2026-10-24 | PS-345 (rework) | 2.8.2: a node is dropped only on an explicit "absent", never on a dial failure; table of the sender-extra, recipient-extra and both cases with the 1/3-per-poll bound for the case slack can not cover; 2.8.4: claims are learned lazily from a few candidates; 2.8.5: the resend must follow the recipient's next poll start |
| 2026-10-24 | PS-359 | 2.8.3 corrected: a client never holds the `pnet` key and cannot read the sealed record; the member gateway returns the nearest serving nodes' `client_addresses` (proposed, ADR 0010 §2.3.2; the exposure needs user decision), with the alternative of forwarding through the gateway; 2.3, 2.8.2 step 1, 2.8.6, 2.8.7 and section 3 follow; 2.8.2 binomial for fewer than 5 serving nodes corrected to 4.1e-1 (0.4148); O6 and O7 updated, public-network follow-up added |
| 2026-10-24 | PS-359 (rework) | 2.8.3: a lying gateway can observe as well as deny (new power, not only denial); client-side checks and the LAN residual; the two-gateway union defined; 2.8.5 holds for a lying gateway only as far as the gateway is honest; 2.8.2 step 2 and 2.8.4 point to the gateway and to the O6 follow-up (PS-361) |
| 2026-10-24 | PS-361 | 2.8.4 corrected: the client swarm runs no Kademlia and no Identify (ADR 0018 §1.1), so the gateway resolves signal nodes in the public network too (same request as 2.8.3), with a table against a client-side Kademlia query (not recommended) and the forwarding fallback; what the gateway learns, what a lying gateway can do, amplification bounds instead of the enumeration budget, private ranges refused in the public network; the A/B/C table now describes what the gateway reads; 2.3, 2.8.2, 2.8.5, 2.8.6, 2.8.7, section 3 and O6 follow; values proposed |
| 2026-10-24 | PS-361 (rework) | 2.8.4: the derived key is stable per `signal_id`, so the gateway links asks over time (rotation is the only mitigation; a second gateway spreads the key); the client never uses its gateway as a signal node (also 2.8.3); address filter before every gateway dial (globally routable only, CGNAT, documentation, 6to4, Teredo added) with per-target bounds; amplification limits table (values to be set), per-connection counters are fairness only, cache cap with counted eviction, the gateway as a lookup proxy; S8 latency under Cost; 2.8.6 and section 3 follow |
| 2026-10-24 | PS-507 | Aligned with ADR 0021: the mailbox key is a random key per mailbox, no longer the device authentication key (Context, 2.5 network-level note, alternative 2 of section 5); the `Listen` request is class U (ADR 0021 §2.13). The design of the listen key is unchanged |
