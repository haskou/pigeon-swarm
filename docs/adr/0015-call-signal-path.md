<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0015 — Call-signal path: a live, non-stored message path in `crates/net`

- Status: **Proposed**. A design note for the live call-signal path of the calls work, which is planned after v1
  (section 1 states the one rule it follows). It decides nothing: **every protocol id, field, number and name below is
  "proposed, needs decision"**. No code follows from it until the call ADR exists.
- Open for security review: the listen key and its signing domain (2.3) and open point O3
- Builds on: v1 has no presence (online status) feature, a project decision whose text is not published yet;
  ADR 0009 section 2.7 (control-plane cap); the rule that a circuit relay carries only signalling is not built yet and
  its design is not published yet;
  ADR 0021 section 2.0 (mailboxes, request limits, challenges) and section 2.13.1 (connection classes); threat model
  section 2 (what each actor can learn)
- Inputs: ADR 0009 §2.1 and §2.2 (the transports and the gate), ADR 0014 section 2.1, ADR 0014 section 2.7, ADR 0014 section 2.11 (a second protocol
  next to the mailbox one, swarm keys, rate limits, what a serving node learns), ADR 0001 section 2.3.1 (registry of
  `pigeon.` strings), `crates/proto/proto/mailbox_v1.proto`, `crates/proto/src/limits.rs`
- Non-goals: the WebRTC stack, SFrame, the key exchange of the call and the media relay (the calls spike, planned
  after v1, and the call ADR); any code; any value taken as decided.
- Where the values are: **the values of this page are proposals and are not decided anywhere.** Values already decided are cited, not copied: ADR 0009 section 2.7 (control-plane cap), ADR 0021 section 2.0 (request limits, source prefix, padding buckets, challenge validity), ADR 0021 section 2.13.1 (`Listen` is class U),
  ADR 0010 sections 2.3 and 2.3.1 (the fields `capabilities` and `client_addresses`; their rules and caps are decided
  but not published yet, and not built yet).

## 1. Context

The calls work has one rule for this path, called seam 4 in its phase plan (not published yet): the live, non-stored,
short-lived message path in `crates/net` is designed so that a call signal never needs an `AccountId` outside the
encrypted payload. A call signal is the small message that starts,
answers, updates and ends a call (offer, answer, candidates, hang-up). Its content is chosen by the call ADR; this
note fixes only how it travels.

It is a new ADR and not a section of ADR 0009. ADR 0009 is the **bulk data plane** and is Accepted; a call signal is a
control-plane protocol with its own node state and its own privacy row. ADR 0014 set the precedent: one ADR per
protocol, next to `/pigeon/mailbox/1`. ADR 0009 needs no amendment: its transports and the gate of ADR 0003 are reused
as they are.

Facts this note builds on:

- The mailbox protocol stores opaque padded blobs under random 256-bit ids and **nothing is deleted by time** (ADR 0021 section 2.0). That is wrong for a ringing call: a stored invitation would ring days later.
- A mailbox is registered and read with a fresh random key per mailbox that is not the device authentication key and is
  in no public record (ADR 0021 section 2.0, ADR 0021 section 2.1.1), so a node cannot match a mailbox id to a device or an `AccountId` by any key.
  This note does not build on the mailbox key: the listen key of 2.3 is just as unlinked, and it is kept apart so that a
  call signal never touches mailbox state.
- A node already has a connection gate, a per-connection request bucket, a source prefix and a challenge store (ADR 0021 section 2.0, connection and request limits). A new protocol sits behind all of them (ADR 0014 section 2.1).
- Every message from the network is size-limited before parsing; the control plane has a cap (ADR 0009 section 2.7).

## 2. Decision

### 2.1 Protocol id and shape

A libp2p request-response protocol, **`/pigeon/signal/0`**, same codec shape as `/pigeon/mailbox/1` and
`/pigeon/directory/0`: one request and one response per stream, protobuf package `pigeon.signal.v0`, canonical form
required (ADR 0011), behind the same gate. Three requests:

| Request | From | Does | Answer |
|---|---|---|---|
| `Send { signal_id, payload }` | any client | Hands `payload` to the device that waits on `signal_id` on this node, if one does | **Always the same empty `Accepted`**: handed over, nobody waits, or a signal limit dropped it (2.6) |
| `Challenge { signal_id }` | the recipient device | Asks for a one-time nonce from the node's existing challenge store and limits (ADR 0021 section 2.0) | `Nonce`, for any `signal_id`, known or not |
| `Listen { listen_public_key, auth_proof, challenge_nonce }` | the recipient device | A long poll: the node holds the request until a signal arrives or the poll time ends | `Signals { payload* }`; an empty list is the normal end of a poll |

The answer is always `Accepted` because otherwise anyone who can send could ask "is this device online". That is a
presence indicator, and a project decision excludes presence from v1. The sender learns that the call is ringing only from an
encrypted acknowledgement inside the payload (2.7). **Timing is not hidden:** `Accepted` is written before, and
independently of, the handover, but the node makes no constant-time claim, and the listener's poll ends at once after a
`Send`. Whoever sees the listener's connection (the node, or a network observer of it) can see that a signal arrived;
whoever also sees the sender's connection can match the two by time.

### 2.2 Where it runs, and where it does not

- It is a control-plane message under the cap of ADR 0009 section 2.7, over the same transports as the mailbox protocol (QUIC, or
  TCP with `pnet`, Noise and Yamux; WebRTC-direct from a browser), inside the gated swarm (ADR 0009 §2.2). The client
  opens the connection, so a client behind a NAT needs no inbound port: the held `Listen` is an outbound request.
- **No bulk data, no media.** The media of a call goes through the media relay of the call ADR. The signal is a few KiB.
- The node never initiates a `Send` to another node: **no node-to-node forwarding, no gossip, no replication** (there is
  no `replica` flag as in `PutRequest`). The sender's client sends to the nodes of 2.3 itself. Through a circuit relay
  the relay carries only this small ciphertext, which is allowed (not built yet).

### 2.3 Addressing and the listen key: the node sees a random id, never an `AccountId`

- **The listen key.** For signalling, a recipient device makes a **fresh key pair that is not any key of its identity**
  (not the identity key, not the device authentication key, nothing in a public record). `signal_id` is
  `SHA-256("pigeon.signal-id.v1" || listen_public_key)`, 32 bytes (the same self-certifying pattern as `AccountId`, ADR 0001 section 2.9.1). `signal_id` and the key are random to everyone who does not hold them, so **no node can link a `signal_id`
  to a mailbox id, a `DeviceList` or an `AccountId`** by looking at records.
- **No registration.** The node stores nothing for a listen key. `Listen` carries the public key; the node checks that
  its hash is the `signal_id` of the challenge it issued and that the proof verifies.
- **Who may listen.** `Listen` carries an `XEdDSA` proof by the listen key over the challenge nonce, the node's `PeerId`
  and the `signal_id`, under a **new signing domain `pigeon.signal-listen.v1`** (to be added to the registry of ADR 0001 section 2.3.1). It is a custom construction, so it needs a security review (O3). Without the proof a stranger who learned
  a `signal_id` could take another device's signals.
- **How a sender learns `signal_id`:** the recipient gives it to a contact inside the E2EE session, with the device it
  belongs to. It can be rotated, because it is only a hash of a key the device chose. No published design covers this
  yet (O1).
- **Which nodes.** The nodes of a `signal_id` are the `signal_nodes` nodes (default 3) closest to
  `SHA-256("pigeon.signal-key.v1" || signal_id)` (the same pattern as the swarm keys of ADR 0014 section 2.3.1) among
  the nodes that offer the service. The recipient listens on **one** of them, chosen at random and rotated; the sender
  sends to the first `signal_nodes + signal_slack` nodes of the candidate list (5 by default, 2.8.2), in parallel. The caller pays the redundancy, only during a call. Two views of the node set can differ during churn; then
  a signal is missed and 2.7 applies.
  - *Private network:* the member list is exact (not built yet), so there is no lookup, but a client does not hold it and
    cannot read the sealed records: the client's member gateway computes the closest serving nodes and returns their
    client endpoints (2.8.3).
  - *Public network:* the closest nodes come from a Kademlia lookup of the key, and **the nodes on the lookup path see
    the derived key** and the IP that asks. They cannot invert it to `signal_id`, but a stable key lets them tell that
    the sender's and the recipient's lookups are about the same id. A client runs no Kademlia and no Identify (ADR 0018
    §1.1), so the lookup runs in the client's gateway and the path sees the gateway's IP (2.8.4).
- No `AccountId`, no `device_id`, no mailbox id and no sender field appear in any request. The sender is not named
  anywhere outside the encrypted payload; the node sees only the connection (2.5).

### 2.4 The payload

- `payload` is the signal inside the E2EE session of the two accounts (libsignal for 1:1; the
  call ADR may add inner fields). It is an opaque byte string to the node. The call identifier, the sender's account,
  the signal type and a freshness time stamp are all **inside** it.
- It is padded to the mailbox buckets of ADR 0021 section 2.0 and limited to the **4 KiB or 16 KiB** bucket (the two larger
  buckets are not allowed), so ring, candidate and hang-up are not told apart by size. `crates/proto` checks the encoded
  request size before parsing and the bucket after it, as the mailbox codec does (a new constant next to
  `MAX_BLOB_BYTES`, never a literal in the node).
- The recipient accepts a signal only if it decrypts under an existing session with a contact that the client allows to
  call it. Anything else is dropped silently by the client: a stranger cannot ring a phone, and a replayed or old signal
  fails the ratchet or the inner time stamp (the freshness window is the call ADR's number). The path never creates a
  session (ADR 0011 section 2.6.5).

### 2.5 What a node sees

The node that gets a `Send` sees: the random `signal_id`, the padded size bucket, the time, the sender's IP address and
the Noise `PeerId` of the connection. The node that holds a `Listen` sees: the `signal_id` and the listen public key, the
listener's IP and `PeerId`, and that it polls (so this device is online *at this IP*). It does **not** see, in any
record or request: an `AccountId`, a sender or recipient account, a mailbox id (except by matching IP and `PeerId` with
mailbox reads on the same node, below), the content, the call type, the media relay or the codec choice. It does not
know that "a call" exists: it holds one in-memory waiting poll per listener and nothing that groups signals into a call.

What it can still do by network-level means: the listener's IP and `PeerId` are the same as when that device reads its
mailbox on the same node, so a node that serves both can match the two by connection, not by any record. That is the
IP-level linking every gateway already has (threat model section 2, gateway row), not a new link in the records. The mailbox key is
random and in no record (ADR 0021), so the match reaches the account only by IP and timing, which is also what links a
mailbox to its owner. A client therefore keeps `Listen` (class U, ADR 0021 section 2.13.1) off the connections that carry named
requests.

### 2.6 TTL, no storage, limits

- **No storage of a signal.** A signal exists in the node only in memory, between reading the `Send` and handing it to
  the waiting poll in the same event-loop step. **A signal with no waiting poll is dropped at once**: no queue, no
  retry, no write to the store, no replication. Hold time at the node: zero.
- **What a node does keep.** At most one waiting poll per `signal_id` (a new `Listen` for the same id answers the older
  one empty and replaces it), in memory only, gone at restart. A poll ends after `signal_poll_seconds` (default 25). The
  challenge is spent when the `Listen` starts, so the challenge validity of ADR 0021 section 2.0 does not bound the poll. Nothing
  is written to disk, replicated or shared with other nodes: **there is no network-wide call state, and no per-call
  state on any node.**
- **Cost of a poll.** Each poll is two requests, `Challenge` and `Listen`: two tokens of the connection's request bucket
  (ADR 0021 section 2.0) about every 25 s per device.
- **Limits**, in the style of ADR 0021 section 2.0 and ADR 0014 section 2.7, all in the node's validated configuration (the node refuses to start
  with a zero or out-of-range value, except where a row allows zero):

| Setting | Proposed default | What it bounds |
|---|---|---|
| `signal_service` | owner's choice, none proposed | Whether the node offers the service at all; a gateway-only node may leave it off |
| `signal_nodes` | 3 | How many nodes carry a `signal_id` (2.3) |
| `signal_slack` | 2 | How many nodes beyond `signal_nodes` the sender sends to (2.8.2); zero is allowed, only in a private network whose governance policy requires every member to serve and whose member list is fresh (2.8.2, 2.8.3) |
| `signal_listen_nodes` | 1 | How many of the `signal_nodes` the recipient listens on at once (2.8.5, option (ii)) |
| `signal_poll_seconds` | 25 | Length of a `Listen` |
| `max_signal_listeners` | to be set from a memory estimate (one entry is a 32-byte id, a 33-byte key and a stream handle) | Waiting polls on the node; at the limit a new `Listen` is refused with an explicit error (the "nothing is silently evicted" rule of ADR 0021 section 2.0) |
| `signal_send_per_id_per_minute`, `signal_send_burst` | to be set | `Send`s to one `signal_id`, so a stranger cannot flood a ring; over the limit the signal is dropped and the answer stays `Accepted` |
| `signal_send_per_prefix_per_minute` | to be set | `Send`s from one source prefix (as in the connection limits of ADR 0021 section 2.0) over all ids |
| `max_signal_bytes` | 16 KiB | The largest `Send` payload (2.4) |

  On top of these, every request spends one token of its connection's bucket and is dropped unanswered over the rate, as
  for every other protocol (ADR 0014 section 2.1). Configured peers (`--peer`) have no exemption from the per-id and per-prefix
  limits.

### 2.7 When the recipient is offline

The node never says whether the signal was delivered (2.1), and the recipient might be off, asleep, listening on a node
the sender did not try (2.3), or between two polls. The client therefore works from the encrypted acknowledgement:

1. The sender sends the ring to the `signal_nodes + signal_slack` nodes of 2.8.2 and waits for the recipient's encrypted "ringing" acknowledgement,
   which comes back the same way (a `Send` to the sender's own `signal_id`). It resends the ring while it waits; the
   resend interval and the wait are the call ADR's numbers.
2. **If no acknowledgement arrives, the sender falls back to one stored message** of the same payload kind through the
   ordinary mailbox protocol (`Put`, padded, E2EE, ADR 0021 section 2.0): a missed-call invitation with a validity time inside the
   payload. The recipient shows it as a **missed call** and never rings from it once the validity has
   passed. It is sent once per call attempt, not per resend. This is the one place where something about a call attempt
   is stored: an encrypted mailbox blob of the usual padded size, which the mailbox nodes cannot tell from any other
   message, and which stays until the recipient's devices confirm it (no time-based expiry, ADR 0021 section 2.0).
3. The two copies share a call identifier inside the payload, so a recipient that gets both shows one call.

Only the ring needs this fallback. A hang-up or a candidate that does not arrive is covered by the call's own timeouts
(the call ADR).

### 2.8 Finding signal nodes (answers O6)

This is the address half of 2.3 ("closest among the nodes that offer the service"). It stays in this ADR because it
changes no other ADR except one field of ADR 0010 (2.8.3) and the reviewers are the same.

**2.8.1 "Offers the service".** A node offers the service when it registers `/pigeon/signal/0` as an inbound protocol,
which it does only if `signal_service` is on (2.6). A node with it off does not register the protocol, so a stream to it
fails at protocol negotiation at once (no timeout), and its Identify list omits it (read, not run, in
`libp2p-request-response` 0.30.0 `handler.rs` and `libp2p-identify` 0.48.0 `handler.rs`). A claim is a hint. The only
proof is that `Send` is answered, and `Accepted` is the same whether anybody listens (2.1), so **a claim can never be
checked from outside**. The design does not rely on claims being true (2.8.5).

**2.8.2 The rule, the same in both kinds of network.**

1. Take the candidate list: the serving nodes the client's gateway returns for the key of 2.3 (2.8.3, 2.8.4), ordered by
   distance. In the public network they come from the gateway's Kademlia lookup (result size a `crates/net` setting, 20
   in the libp2p default).
2. Drop a node **only on an explicit "service absent"**: its record or Identify list does not carry the protocol (for a
   client, the gateway's answer omits it), or protocol negotiation says it is not supported. **A dial failure or a
   timeout drops nothing**: it is local to this client (its NAT, its route), so the other side cannot know it, and a node
   dropped for it would be exactly the node the other side still uses. A node whose claim is not known yet stays in the
   list. Claims are learned lazily, one connection at a time, walking down the list until there are enough nodes (the
   gateway returns up to 8, the client connects to a few). In the public network the same lazy walk runs one step
   earlier, inside the gateway, over the lookup's 20.
3. The **recipient** takes the first `signal_nodes` (3) of what is left and listens on one, drawn at random at every
   poll. The **sender** sends to the first `signal_nodes + signal_slack` (`signal_slack` = 2, so 5), in parallel.
4. If the list holds fewer nodes, use all of them; if it holds none, there is no live path and 2.7 step 2 applies at
   once, without waiting for an acknowledgement.

The two lists differ by churn, by a node that switched `signal_service`, by a lookup that returned a slightly different
set, and by what each client has learned so far. A ring is delivered when the node the recipient listens on is in the
set the sender sends to. The direction of the difference matters:

| Case | Effect | What covers it |
|---|---|---|
| Sender-extra: the sender keeps a node the recipient dropped | The sender sends to a node nobody listens on; no loss | `signal_slack`: the sender's first `3 + signal_slack` still contain the recipient's 3 while the lists differ by at most `signal_slack` such nodes in that range |
| Recipient-extra, node explicitly absent | The recipient's first `Listen` there fails at negotiation at once; it learns and draws again in the same round | Nothing is lost; one extra round trip |
| Recipient-extra, node the sender cannot use (unreachable from the sender only, or it switched the service on after the sender last read its list) | The recipient listens there with probability 1/3 per poll per such node and the sender never sends to it: **the ring is missed for that poll, at any `signal_slack`** | The recipient's draw at every poll (the next poll is 2/3 elsewhere); a resend after the next poll has started (2.8.5); the missed-call message of 2.7 |

With both kinds present, the loss per poll is the number of recipient-extra nodes among the recipient's first 3, divided
by 3. The slack covers one direction only; the other is bounded and handled by the recipient and by 2.7. The price of
the slack: **5 nodes see a ring instead of 3**. `signal_slack` = 0 gives up the cover for the sender-extra case; it fits
only a private network whose governance policy requires every member to serve and whose member list is fresh (2.8.3).

*Enough serving nodes in the public candidate list.* If a fraction `f` of the 20 candidates serve **and list a client
endpoint**, the chance that fewer than 3 serve is 9.1e-2 at f = 0.25, 2.0e-4 at 0.5 and 1.6e-9 at 0.75; fewer than 5
(what the sender wants): 4.1e-1, 5.9e-3 and 3.9e-7 (binomial, independent nodes, computed, not measured; the real
fraction is unknown until nodes ship). The public option needs the service and a client endpoint on in **most** nodes.

**2.8.3 Private network: capabilities in the rendezvous record, read by the gateway (not built yet, ADR 0010 §2.3.2).**

- The signed envelope of ADR 0010 section 2.3, `{node_key, issued_at, ttl, addresses, capabilities, client_addresses}`,
  carries `capabilities` and `client_addresses` (decided, not built yet, with their caps). A node with the service on lists `"/pigeon/signal/0"`. The protocol id and
  not a second token means one registry (ADR 0001 section 2.3.1 style) and the same string in the record and in Identify.
- The envelope is signed by the node's key and sealed with the network key, so a non-member can neither read nor forge
  it. A member cannot forge another member's capabilities; an insider can overwrite a slot (ADR 0010 O3), which can hide
  or inject a claim for a whole record but is the same failure as a liar (2.8.5).
- **A client cannot read the slots.** It is not a member and never holds the `pnet` key (not built yet), and the
  record is sealed under a key derived from it. **Proposed, needs a decision (ADR 0010 §2.3.2):** the client's
  **member gateway**, which reads the slots as a member, answers one client-protocol request: for the derived key of
  2.3, it returns at most 8 `client_addresses` entries of the nearest records whose `capabilities` list
  `/pigeon/signal/0` and whose `client_addresses` is not empty. The gateway does the filtering and the ordering of 2.3,
  so sender and recipient get the same nearest nodes while their gateways have the same view of the members. The cost is
  one request per `signal_id`, cached by the client until it rotates or a node fails, not a DHT lookup.
- *What this exposes, and what it trusts.* The client learns the client endpoint of a few members, and that those IPs
  are in this network; anybody the gateway answers learns the same (**needs a decision**, ADR 0010 §2.3.2). The
  client cannot check the answer. A lying gateway can **deny** (no nodes or dead nodes, so this client's calls stop):
  no new power, since it already sees the client's IP and mailbox traffic and could drop all of it (the case "all three
  nodes lying" of 2.8.5, covered by the missed-call message of 2.7 only if that message goes through another gateway). It can also
  **observe, which is new power**: it chooses which nodes get the client's `Listen` and `Send`, so it can return itself
  or colluding members (any member can be one) for a chosen `signal_id`, and those nodes see `signal_id`, IP, `PeerId` and timing (2.5); with
  both parties behind gateways of one attacker, the call pattern. Today the gateway sees only the derived key. 2.8.5
  holds against a lying gateway only as far as the gateway is honest.
- The client re-applies the shape rule and the refused address classes of a rendezvous entry (ADR 0010 section 2.3.2;
  the full rule is not published yet) to each returned entry, refuses more than 8
  and any `/p2p` id that is not Ed25519 identity form; a lying gateway can still point it at private or LAN addresses (at
  most 8 dials, ADR 0010 §2.3.2).
- **Two gateways.** The client cannot verify the distance order, so the union of two answers is used only for the
  sender's fan-out and for the missed-call path; the recipient listens only on nodes that both gateways returned, or, if
  there are none, on the order of one gateway it has chosen to trust, knowing that a liar can put its own nodes first.
  The gateway orders only what it can read of the slots (ADR 0010 O1, O3). The client runs no Identify (ADR 0018 §1.1):
  an absent service shows at protocol negotiation, the explicit "service absent" of 2.8.2 step 2.
- *The client never uses its gateway as a signal node.* The client keeps at most two connections to a node, class U
  (which carries `Listen`) and class N (which carries `Send`) (ADR 0021 section 2.13.1, which amends ADR 0018 §3.1
  item 2), so whichever of them carried a `Listen` or a `Send` to the gateway would let it read `signal_id`. The gateway leaves itself out of its
  answer, and the client drops any entry whose `/p2p` is the gateway's `PeerId`; 8 entries are returned for 5 needed, so
  this costs no candidate. The residual is in 2.8.4.
- *Reachability (O7, answered by ADR 0010 §2.3.1).* A client reaches only nodes with a client-facing listener (QUIC or
  WebRTC-direct). A node with the service on but an empty `client_addresses` is not returned. The client connects to the
  returned addresses with a fresh key for each connection (ADR 0018).
- *If the exposure is refused:* the gateway sends the `Send` and `Listen` to the nearest nodes itself and the
  client keeps one connection. That amends 2.2 ("no node-to-node forwarding"), alternative 5.3 and the per-prefix limits
  of 2.6 (all clients of a gateway share one source prefix). Not proposed here; a separate change (ADR 0010 §2.3.2, item 3).
- *Optional policy:* a private network's governance policy (not built yet) could require every member to serve the signal
  (then the capability is a promise of the policy, and `signal_slack` can be 0 in practice). An option only.

**2.8.4 Public network: the gateway resolves, as in a private one (proposed, needs decision).** A client cannot run the
lookup or read Identify: its swarm runs `request_response` only, and ADR 0018 §3.3 requires an amendment for any other
behaviour. It cannot hold a routing table either. So the public node the client is connected to answers **the same
request as 2.8.3**: given the derived key it runs the lookup, walks down the result in order, reads each candidate's
Identify list, and returns at most 8 client endpoints of the nearest nodes that list `/pigeon/signal/0`. Reasons: the
client swarm stays as ADR 0018 §3.3 fixes it, there is one client implementation for both networks, and the derived key
goes to one party that already knows the client's IP. The options rejected (5.7, 5.8) and the cost follow.

*Cost.* One request per derived key, cached by the gateway and by the client; the gateway pays one lookup and up to 20
candidate connections per uncached key. **Latency of an uncached first resolve:** the sender waits for it before the
first `Send`. Spike S8 measured, on Amino with 7 bootstrap entries, a read up to its first result at p95 6.2 s (alpha 3)
and a full DHT walk at p95 16.7 to 22.4 s, the walk's floor being the 10 s connection timeout on unreachable servers. A
resolve needs the closest set, so it is nearer to the walk than to the read; our own network was not measured (the calls
spike, O2, measures it). The recipient asks at start-up, off the call path, and the cache hides the cost afterwards. Two
clients behind different gateways get the same nodes while their lookups agree.

*What the gateway does.* It walks down the lookup result in order, reads the Identify list of each candidate (it connects
when it is not connected), and stops at 8 positives or when the 20 are used. It returns a node only if its list carries
`/pigeon/signal/0` and its listen addresses hold a client endpoint; the **lazy "unknown stays" rule of 2.8.2 step 2
therefore applies inside the gateway**, and the client sees only positives (it still drops a node that refuses the
protocol at negotiation). Entries are in the product shape of a rendezvous address entry (ADR 0010 section 2.3.2; the full rule is not
published yet), taken from the node's self-reported
Identify addresses, which the gateway filters and never rewrites; it returns nothing else about the node. The answer is
cached by derived key for `resolve_cache_seconds` (300), and a pushed Identify change drops the entry early (detail (b)
below). A browser needs entries it can dial: the request names the transport kinds wanted (the request design defines the
field; the same need exists in 2.8.3).

*What the gateway learns.* For each query: the derived key, the time and the client's IP and `PeerId` (which it already
knows); not `signal_id`, **as long as it is not itself a signal node of this client (below)**. **The derived key is
stable for a `signal_id` until that id rotates (2.3), so the gateway links every ask for it.** A recipient re-asks about
every cache lifetime while it listens, a caller asks when it calls, from whatever IP it has then. Over time a gateway
that sees one key learns the **online periods** of the recipient and the **frequency of calls** to that one pseudonymous
target, and links a caller across IP changes by the key. It cannot tell a listener starting from a call by one query,
but it can by the pattern, and it cannot name the contacts. **The only mitigation is the rotation of `signal_id`** (2.3;
its period is the call ADR's, O1). Asking a second gateway does not hide the key: it **spreads the key to more
parties**, each of which sees a part of the pattern (hence one gateway by default, below). If one gateway serves both
parties, it sees the same key from two IPs and links them as contacts. It does not see the later `Send` or `Listen`,
which go to the signal nodes over other connections with a fresh key (ADR 0018). The nodes on the lookup path see the
derived key and the gateway's IP, not the client's.

*The client never uses its gateway as a signal node.* A client keeps at most two connections to a node, class U for
`Listen` and class N for `Send` (ADR 0021 section 2.13.1, which amends ADR 0018 §3.1 item 2). A public gateway is a DHT server and can be among the closest nodes for the key, or return itself. If the
client used it as a signal node, `Send` or `Listen` would run on a connection to the gateway, and the gateway would read
`signal_id` and tie it to the derived key, the client's `PeerId` and its mailbox traffic. So the gateway leaves itself
out of its answer, and the client drops any returned entry whose `/p2p` is the gateway's `PeerId` and takes the next one.
The same rule holds in a private network (2.8.3). The price is the recipient-extra case of 2.8.2: if the sender's gateway
is among the recipient's first 3, the recipient listens on a node the sender never uses; the loss is bounded at 1/3 per
poll and happens only when a gateway is among a key's closest 3 (rare in a network with many gateways). **Residual:** a
gateway can still return other identities that it controls (observe); the rule closes the connection reuse, not
collusion.

*What the client checks, and what a liar can do.* The client applies the checks of 2.8.3 (shape, address class, at most
8 entries, Ed25519 `/p2p` identity, no two entries with one `PeerId`) and treats the answer as untrusted. In the public
network it also **accepts only globally routable addresses** in a returned entry (list below): the address rule of a private network (not
published yet) allows private ranges because a private network can be LAN-only, and a public node has no reason to list them, so the LAN-dial
residual of 2.8.3 does not apply here. A lying gateway can **deny** or **observe** as in 2.8.3; it needs no membership
here, only nodes with a proof-of-work `PeerId` (not built yet), so observing is as cheap as in a private network. Two things
help: a second gateway is cheap (any public node is a candidate, not built yet), and an **empty or dead answer is not
final**: the client asks one more gateway before 2.7 step 2. The two-gateway rule of 2.8.3 applies as written. Default:
one gateway; a second only after an empty or dead answer, or as a client setting.

*What the gateway dials.* The client chooses the key, so it can pick one near a victim's node id, and the candidate
addresses come from the DHT and from Identify, which nodes with proof-of-work `PeerId`s control. The gateway would then
dial where an attacker points it. So `crates/net` applies an address filter **before every dial of the gateway**, the
lookup's and the candidates' alike. In the public network it dials only globally routable addresses: it refuses the
address classes that every rendezvous entry refuses (port 0, unspecified, loopback, multicast, IPv4 broadcast, link-local, IPv4-mapped IPv6) and, in
addition, RFC 1918, ULA, CGNAT `100.64.0.0/10`, the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`), 6to4 (`2002::/16`) and Teredo (`2001::/32`), and in general any range the IANA
special-purpose registries do not mark globally reachable (a list of ranges in code, with a negative test per range and
a planted-bad control). The same filter decides which Identify addresses may be returned. Dials are bounded **per
target**: at most one attempt per candidate per resolve, and the two `resolve_dials_*` limits below over all resolves.

*What it costs the gateway, and why there is no enumeration concern.* In the public network serving nodes are public
already (threat model section 3.1, ADR 0010 §2.2), so the answer exposes nothing new, and the admitted-account binding and the disclosure
budget of ADR 0010 §2.3.2 (a), (b) are not needed. What remains is **amplification**: a client chooses the key freely,
so each request can cost a fresh lookup and up to 20 connections, and a cache does not help. Limits in the style of 2.6
(validated configuration; the node refuses to start with a zero or out-of-range value):

| Setting | Proposed default | What it bounds |
|---|---|---|
| `resolve_keys_per_connection_per_day` | to be set | Distinct derived keys one connection may ask. **Fairness only:** a fresh connection and `PeerId` cost nothing (ADR 0018 §3.2), so it does not stop an attacker |
| `resolve_keys_per_prefix_per_day` | to be set | Distinct derived keys from one source prefix (ADR 0021 section 2.0). **The real bound.** Residual (ADR 0018 §3.2): an IPv6 attacker holds many /56 and an IPv4 one many addresses, so the bound is on the attacker's prefixes, not zero |
| `max_concurrent_resolves` | to be set from a connection and socket estimate (a resolve holds up to 20 connections) | Resolves in flight; at the limit the answer is an explicit "busy" (a client treats it as "try another gateway", never as "no nodes"). One resolve in flight per connection |
| `resolve_dials_per_target_per_hour` | to be set | Dial attempts by resolves at one node (by `PeerId` and by address), over all resolves, so a chosen key cannot flood a victim |
| `resolve_dials_per_prefix_per_hour` | to be set | Dial attempts by resolves at one prefix (IPv4 /24, IPv6 /48) over all resolves and targets |
| `resolve_cache_seconds` | 300 | How long an answer is kept by derived key |
| `resolve_cache_entries` | to be set from a memory estimate (one entry is a 32-byte key and at most 8 entries of at most 128 bytes, about 1.1 KiB) | Answers kept. At the limit the least recently used entry is evicted **and counted**, with a rate-limited log line when the eviction rate passes a to-be-set threshold, so a flood of distinct keys shows up and never evicts silently |
| `resolve_timeout_seconds` | to be set from the calls spike (S8 above) | A resolve that has not found 8 positives by then answers with what it has |

A cached key costs nothing. **Within these caps the gateway is a free lookup proxy for an attacker:** the lookups it runs
for him reach the DHT from the gateway's IP and not from his, so the path nodes cannot attribute them; the caps bound
how many, per prefix, and are the only protection against the use.

*Which mechanism marks a node as serving.* **Recommended: the Identify protocol list (A)**, read lazily by the gateway in
lookup order, with the service on by default in the node's validated configuration and a version floor: from the node
release that ships `/pigeon/signal/0`, a node that is a DHT server turns it on unless its owner sets `signal_service`
off. It costs the node nothing (Identify runs on every connection; the library bounds the list at 4096 bytes per
message, `libp2p-identify` 0.48.0 `protocol.rs`, `MAX_MESSAGE_SIZE_BYTES`), the candidates are the DHT's own order with
the serving flag as a filter, a node that does not want the service turns it off and leaves the list with no harm, and
it leaks no intent beyond the lookup of 2.3. Its weakness is the liar of 2.8.5. B and C are rejected (5.9, 5.10).

Two details of A. (a) A client runs no Identify (ADR 0018 §3.3), so it publishes no protocol list and a node cannot
tell from Identify that this IP is about to make calls; the signal client side is outbound only. (b) A node's list
changes when the owner flips `signal_service`; libp2p pushes the change (`ProtocolsChange` in `libp2p-identify`
`handler.rs`), so the gateway's long-lived connection learns it, and a stale cached claim is at worst one more miss,
which the cases of 2.8.2 cover. All of this is read, not run; nothing in it is measured.

**2.8.5 A node that claims the service and drops signals.** From outside it cannot be told from an honest node (2.8.1).
For one liar among the 3 closest and a sender that sends to all of them (2.8.2): the **sender's** side is not hurt,
because the ring reaches the honest two. The **recipient's** side is: it listens on one node chosen at random, so with
probability 1/3 per poll it listens on the liar (it may accept the `Listen` and hold it, or answer empty), and the ring
is lost for that poll. So "one liar degrades but does not block" holds **only with two conditions**: the recipient draws
a new node at every poll (so the next poll has 2/3 to be honest), and a resend comes **after the recipient's next poll
has started** (a resend inside the same poll meets the same listener). The sender cannot see when a poll starts, so its
resend interval must be at least one poll (25 s default, 2.6) plus the renewal time of the two requests, and the ring
must stay valid long enough to allow a second chance; both numbers are the call ADR's, and a ring timeout shorter than
that gives one chance only. With m liars among the 3, the loss per poll is m/3. Options, to decide: (i) accept it and let
2.7 step 2 cover the miss (a missed-call message, not a lost call); (ii) listen on 2 of the 3 nodes
(`signal_listen_nodes` = 2, default 1), which makes one liar harmless and doubles the poll cost of 2.6 (4 tokens per
25 s). All three nodes lying, or a node that denies a service it has, is the same as having no service: 2.7. An attacker
cannot place nodes next to a given `signal_id` ahead of time, because the key is derived from a hash of a fresh public
key that only the contacts know (2.3), **as far as the client's gateway is honest**: in either kind of network the
gateway chooses the nodes the client talks to and can return nodes it controls once it knows the derived key, so against
a lying gateway this protection does not hold. The public network's `PeerId` proof of work (not built yet) bounds mass
Sybils, and in a private network the membership certificates do.

**2.8.6 Claims are not secret.** Any public node tells the world it serves, and any member tells the other members,
which is fine since nodes are public by definition in the public network (threat model section 3.1, ADR 0010 §2.2) and members see each
other in a private one. What the gateway learns by being asked is in 2.8.4.

**2.8.7 What this needs outside this file (proposed, not done here).**

1. ADR 0010 sections 2.3 and 2.3.1 decide `capabilities` and `client_addresses` (O7); their values and caps are not
   built yet. ADR 0010 §2.3.2 holds the gateway request (O6); a
   threat model section 2 sentence for the gateway row is proposed, and the request itself belongs to the client protocol. It is
   one request for both networks and carries the wanted transport kinds; ADR 0010 §2.3.2's "Same question in the public
   network" bullet should point to 2.8.4.
2. `signal_slack`, `signal_listen_nodes`, the lookup result size and the gateway settings of 2.8.4 go in the node
   configuration reference, in the validated configuration with a range check like the other limits (2.6).
3. The release that ships the protocol sets the default-on and the version floor of 2.8.4.
4. The calls spike (O2) measures the real serving fraction and the miss rate with liars on a local network of
   containers; no figure in this section is measured.

## 3. Consequences: what the threat model gains and loses

Gains, against the obvious alternative of sending every signal through the mailbox:

- The live signal is not stored on any node. The only stored trace of a call attempt is the encrypted missed-call
  message of 2.7, and only when the live path got no answer.
- No `AccountId` outside the payload, and no record-level link from `signal_id` to an account, a device or a mailbox
  (2.3); a node cannot tell which two accounts a signal connects.
- No network-wide state: no call table, nothing to subpoena or leak from a database.
- No presence oracle: the answer to a `Send` is the same whether anyone listens.

Costs, to record:

- **The protocol id tells a node that this is a call attempt**, which a mailbox `Put` does not. A node sees "a call
  signal from this IP to this `signal_id` at this time", and the number and spacing of signals shows roughly how long a
  call lasted. Nothing in v1 hides this.
- The `signal_nodes` (3 by default; 3 plus `signal_slack`, so 5, for the sender of 2.8.2) all see a ring, even though
  only one of them may hold the poll. In the public
  network the nodes on the gateway's lookup path of 2.3 see the derived key and the gateway's IP.
- The client's gateway sees the derived key of every signal-node query, in both kinds of network, and learns the
  recipient's online periods and call frequency (2.8.4). The key is stable until `signal_id` rotates; rotation (2.3) is
  the only mitigation, and a second gateway spreads the key to more parties. In a private network the client also learns the client endpoints
  of a few members (needs a decision); in the public network they are public already.
- Timing: the sender's and the listener's connections can be matched by time by anyone who sees both (2.1).
- IP-level linking of the listener's signal poll to its other traffic on the same node (2.5). How strong it is depends on
  open point O4: a client `PeerId` that is stable across connections makes the match certain, a fresh one per connection
  leaves only the IP.
- A new flood surface: rings to a known `signal_id` from many prefixes. The client drops what is not from a contact;
  what remains is node bandwidth, bounded by 2.6.
- Missed signals while a poll is being renewed (two requests every 25 s) and when two views of the node set differ,
  covered by resends and by 2.7, not by the node.

**Proposed new row for threat model section 2** (needs decision; not edited here):

| Actor | Can learn | Cannot learn |
|---|---|---|
| Node that carries a call signal (`/pigeon/signal/0`, ADR 0015) | That a call attempt, not a message, was sent to a random `signal_id` (the protocol id says so), when, from which IP, in a 4 or 16 KiB bucket; for a listener, its IP, its listen public key and that it is online at that IP; roughly how long the signalling lasted; by connection timing, which sender and listener connections belong together. In the public network, a node on the lookup path sees the derived key | Which accounts call each other, which account or mailbox a `signal_id` belongs to (it is a hash of a key that is in no record), except by matching IP and `PeerId` with mailbox reads on the same node, which can reach the account through the `DeviceList` key, the content, whether the signal was delivered. Nothing of the live signal is stored; only the encrypted missed-call message of 2.7 is, in a mailbox, and it looks like any other message |

## 4. Open points and follow-ups

| # | Point | Settled by |
|---|---|---|
| O1 | How a contact gets a device's `signal_id` over the E2EE session, how it is rotated, and the rule for who may send: the conversation design, not published yet | the conversation design |
| O2 | A held stream instead of a long poll closes the renewal gap but needs a streaming handler, not the request-response shape; this note proposes the long poll and keeps the stream as the upgrade | the calls spike |
| O3 | The listen key construction (hash of a fresh public key as the id, `XEdDSA` proof under `pigeon.signal-listen.v1`, no registration) is a custom construction; it and its registry entry need a security review | a security review of the construction |
| O4 | The client's own `PeerId` towards nodes must not be derived from the `AccountId` or be stable across accounts, or "no `AccountId` outside the payload" fails at the transport; ADR 0018 option A, a fresh random key per connection, was decided on 2026-10-30 and is built (`crates/libp2p-client/src/transport.rs`); the rest of ADR 0018 is not accepted yet | ADR 0018 section 11 (decided, built); closed by reference when ADR 0018 is accepted (its O6) |
| O5 | All numbers and names of this page; the freshness window, resend interval and ring timeout are the call ADR's, from the calls spike | the call ADR, from the calls spike |
| O6 | Service discovery: how a client knows which nodes offer the signal service. **Proposed answer in 2.8**: in both kinds of network the client's gateway resolves, because the client swarm runs no Kademlia and no Identify (ADR 0018 §1.1); in both, a filter with `signal_slack`. The gateway learns the derived key per query, not `signal_id`; a lying gateway can deny or place observers. **Remaining:** the decision on the private exposure, and the client-protocol request | the decision of ADR 0010 §2.3.2 and the client-protocol request |
| O7 | A client reaches only nodes with a client-facing listener (not built yet). Answered: the separate field `client_addresses` (not built yet, ADR 0010 §2.3.1) | ADR 0010 §2.3.1 |

If accepted, the implementation is a separate change after the call ADR: `pigeon-proto` message types and limits,
`pigeon-node` handler and configuration, with the usual negative controls (a stranger's `Listen` is refused, a `Listen`
whose key does not hash to the `signal_id` is refused, an oversize `Send` is refused before parsing, a `Send` with no
listener leaves nothing in the store).

## 5. Alternatives rejected

1. **A signal as an ordinary mailbox message.** Stored, with no time expiry (ADR 0021 section 2.0), so a ring can arrive late, and
   it would leave a durable record of the call attempt. Kept only as the fallback of 2.7.
2. **`signal_id` = the mailbox id, `Listen` under the mailbox key.** Needs no new id, but it would tie a ringing call to
   a stored mailbox and its registration at the node (the mailbox key is random since ADR 0021, so the link is to the
   mailbox, not to a key of the `DeviceList`), and it would couple signalling to mailbox state, quota and
   write-permission records. Replaced by the listen key of 2.3.
3. **Node-to-node forwarding of a signal to the node where the recipient is connected.** Needs a node-to-node protocol
   and a map of who is connected where: network-wide state, which seam 4 rules out.
4. **The `AccountId` as the address of a signal.** Gives every node on the path the pair of accounts; seam 4 forbids it.
5. **An answer that says "delivered" or "nobody listens".** A presence oracle for anyone who can send (2.1).
6. **Signalling over the data plane.** A stream per signal on the bulk protocol adds set-up cost to a latency-bound
   message; the data plane is for bulk (ADR 0009).

7. **The client runs a short Kademlia client query (public network, 2.8.4).** The client adds Kademlia in client mode
   to its swarm for the query, follows the nodes the query names, then connects to the candidates; Identify is not needed
   (absence shows at negotiation). Its real gain is that no single gateway can place observers; but there is no single party to trust either: a node on
   the path can mislead the lookup (the usual Kademlia eclipse), and the attacker must be on the path, not be the one
   gateway. It costs: every node the
   query contacts sees the derived key and the client's IP; several sequential rounds, each with a new connection, before
   the first `Listen` (not measured); in a browser a lookup that works only through WebRTC-direct contacts (not built yet);
   and an amendment of ADR 0018 §3.3 (the behaviour set) and of its one-key-per-connection rule (its §3.1), since a query
   dials many peers from one swarm: either every hop shares one key (they link) or the behaviour does not fit. It is the
   answer to a lying gateway only if it is wanted later, as an opt-in client setting (a separate change).
8. **The gateway forwards the signals (both networks).** The gateway learns `signal_id` itself and can drop, delay and
   read every signal's metadata; all clients of a gateway share one source prefix (2.6); it amends 2.2 and 5.3. It stays
   the fallback of ADR 0010 §2.3.2 for both networks.
9. **A DHT provider record as the serving mark.** `GET_PROVIDERS` on a well-known key, e.g. the SHA-256 multihash of
   `pigeon.signal-providers.v1`. Provider records are unsigned and unauthenticated (S8-3): anyone adds junk providers, so
   the list must be capped and probed (ADR 0010 §2.2, O4). A provider list is a flat sample, not ordered by the signal
   key, and different servers return different subsets, so two clients cannot agree on "the 3 closest serving"; it needs
   the per-key lookup of A anyway. It adds a publish load (every serving node republishes within the record validity; ADR
   0010 uses 48 h; Amino drops non-public addresses, S8-4, irrelevant for our own DHT) and a lookup of the well-known
   key that says "this gateway IP looks for signal nodes".
10. **The service mandatory for all nodes.** No discovery; every candidate is assumed to serve. A node that does not
    want it has no way out: it is a dead node in someone's closest 3, unnoticed until the dial fails (it fails fast, 2.8.1).
    Its good part, a high serving fraction, comes from the default-on of 2.8.4, and its bad part is replaced by the
    Identify filter.

## 6. Sources

- The project decisions on calls and on no presence in v1, and the phase plan of the calls work (seam 4); none of them
  is published yet. ADR 0009 section 2.7; ADR 0021 section 2.0 and section 2.13.1; ADR 0025 section 10 (devices);
  threat model section 2.
- ADR 0001 section 2.3.1, ADR 0001 section 2.9.1; ADR 0009 §2.1, §2.2; ADR 0003 F8; ADR 0010 §2.2, §2.3; ADR 0011 §2.6; ADR 0014 section 2.1, ADR 0014 section 2.7, ADR 0014 section 2.11.
- `crates/proto/proto/mailbox_v1.proto`, `crates/proto/src/limits.rs`, `crates/proto/src/mailbox_v1.rs`
  (`PROTOCOL_NAME`).
