<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0018 — The client's `PeerId` towards nodes: a fresh random key per connection

- Status: **Proposed** (2026-10-24). A design note. The user has decided nothing about this yet:
  **the recommendation in section 3 and every value in it is "proposed, needs user decision"**. Section 4 (what each
  choice lets a node link) is analysis and needs no decision. No code follows from it except the follow-ups of
  section 8.
- Date: 2026-10-24
- Author: TD-PS344 (technical-director) · Reviewer: security-lead (custom construction in option C; the rule that a
  `PeerId` is never a security bound, 5)
- Spec: `docs/architecture/v1-design.md` §3.2 (device authentication key), §4.2 (a private network uses its own
  `PeerId` so the same node cannot be correlated across networks), §4.3 (client to gateway node; the client never
  holds the `pnet` key), §4.4 (Sybil defences), §4.5 (mailboxes; connection and request limits), §4.8 (what each
  actor can learn)
- Inputs: ADR 0015 §2.5, §3 and open point O4 (the question this card answers), ADR 0009 §2.2 (client to node over
  QUIC, WebRTC-direct from a browser) and §1.2 (set-up cost), ADR 0003 §3.7 (the client endpoint; "which identity the
  client endpoint shows" was left open), ADR 0010 (rendezvous: the client reads, it does not publish a `PeerId`),
  ADR 0014 §2.11 (what a serving node learns from fetches), ADR 0013 row 18 (libp2p draws its own keys), ADR 0001
  §2.3 [A4] (registry of `pigeon.` strings)
- Non-goals: any code; hiding the client's IP address (onion routing and OHTTP are "not protected in v1", spec §4.8);
  the node's own `PeerId` (stable by design, spec §4.2); a spec edit (the sentence proposed in section 7 is for the
  producer).

## 1. Context

Every libp2p connection is authenticated with a key pair on each side, and the `PeerId` is the hash of the public
key. The client authenticates the node by the `PeerId` in the address it dials (`pigeon://<peer-id>@host:port`,
spec §4.3). The spec says nothing about the **client's own** `PeerId`. The node sees it on every connection (it is
sent inside the encrypted part of the handshake, so a passive observer of the wire does not see it: TLS 1.3 sends the
client certificate under the handshake keys, RFC 8446 §2 and §4.4; Noise XX sends the identity payload in its third
message; the node is the only party that reads it, because the client has already authenticated the node by its
expected `PeerId`).

The client endpoint admits any `PeerId`. A client is not a network member and never holds the `pnet` key (ADR 0003
§3.1, row "Client to gateway node: not a network member; never pnet"; spec §4.3), so the membership gate of spec §4.2
("the node rejects the connection … if the `PeerId` of the other end does not have a valid membership certificate")
applies to node-to-node connections only and never refuses a fresh client `PeerId`.

ADR 0015 §3 and O4 spotted why this matters: a call-signal design that keeps every `AccountId` out of the node's
sight fails at the transport if the client's `PeerId` is a stable value, because the node holds that `PeerId` next to
mailbox reads, signal listens and directory fetches.

### 1.1 What the code does today

- `crates/sdk/src/libp2p_node.rs`, `build_swarm`: `SwarmBuilder::with_new_identity()`. Each `Libp2pNode::connect`
  builds one swarm with **a fresh in-memory Ed25519 key pair and one connection to one node**; the doc comment of
  the module says so ("a fresh in-memory identity"). The key is never written anywhere and is dropped with the
  swarm. `PeerId::random()` appears only in tests.
- `crates/net` is an empty skeleton; `crates/core`, `crates/cli` and the apps build no libp2p identity. No other
  crate calls `SwarmBuilder`, `Keypair::generate` or an `ed25519_from_bytes` (grep over `crates/`, `apps/`, 2026-10-24).
- The client swarm has one behaviour, `request_response` (outbound only). It runs no Identify, no Kademlia server
  and no ping, so it sends no agent string, no listen address and no signed peer record (relevant to 3.3).
- The node side keys four things by `PeerId`: at most 4 established connections per peer
  (`connection_gate/ledger.rs`), at most 16 open challenges per requesting peer with fair-share eviction
  (`challenge.rs`, spec §4.5), the configured-peer exemption from the request rate (spec §4.5, `--peer`), and, as an
  **authentication binding and not a limit**, the redemption of a challenge: only the peer a challenge was issued to
  can redeem it, compared with the handshake-authenticated remote peer (`challenge.rs` module doc "Bound to the
  requesting peer"; `challenge_auth.rs`, `remote_peer`). The signal-listen challenge of ADR 0015 §2.3 uses the same
  challenge store and the same binding. The
  request rate, the prefix limit, the one-time-prekey limit and the proposed signal limits are keyed by connection or
  by source prefix (IPv4 /32, IPv6 /56), not by `PeerId`.
- The randomness of the key comes from inside libp2p (`StdRng` seeded from `ThreadRng`, ADR 0013 row 18, unhedged).
  For a key that only has to be unique and that protects nothing, that is enough; a repeated value would at worst
  make two clients share a `PeerId`, which none of the options below depends on for security.

## 2. The options

| | Option | Key | Lifetime of the `PeerId` |
|---|---|---|---|
| A | **Fresh per connection** (today) | random, in memory | one connection |
| B | **Per session** | random, in memory, one per process | the life of the process (a tab, a CLI run) |
| C | **Per node** | derived: `HKDF(device_secret, "pigeon.client-peer-key.v1" \|\| node_peer_id)`, a new secret held by the device | stable at one node, different at every other |
| D | **Stable per device** | random, generated once, stored in the device keystore | until the device is reset |

For every option the key is **never derived from the `AccountId`, the identity key, the seed or the device
authentication key**. A key derived from any of them would put a function of the account into every handshake, which
is exactly what ADR 0015 O4 forbids; and a key derived from the seed would be the same on every device of the
account. In C the device secret must be a new random secret local to the device, not part of the seed's tree.

## 3. Decision (proposed, needs user decision)

### 3.1 Proposed: option A, a fresh random key per connection

**Proposed, needs user decision.**

1. The client generates a new Ed25519 key pair for every connection to a node, from the library's generator, keeps
   it in memory and drops it with the connection. It is never stored, never derived, never reused for a second node
   or a second account, and never a function of any key in a public record.
2. One connection per node, shared by every protocol the client speaks to that node (mailbox, directory, signal).
   Section 4.2 says what that means for linking. **Amended by ADR 0021 §2.13 (Accepted (design); written 2026-10-24): at most two
   connections per node, never mixed.** Class U carries only the requests for the device's own mailboxes (`Register`,
   `Challenge`, `Get`, confirm) and signal `Listen`, which prove possession of a key only this device holds and name no
   account; class N carries everything else (directory requests, the intro requests, `Put` into other mailboxes,
   signal `Send`). Each is one connection with its own fresh key, under item 1 and item 4.
3. A reconnect is a new `PeerId`. Nothing in v1 needs the node to recognise a returning client (4.3).
4. **The invariant that makes item 1 true:** one swarm per connection, and no redial inside the same swarm.
   `Libp2pNode` owns one swarm with one connection and never redials; when the connection closes (for example after
   the 60 s idle timeout) the next request builds a new `Libp2pNode`, so a new key. Code that redialled inside one
   swarm would silently turn A into B.

Why A and not another: the `PeerId` adds to what a node already knows from the IP address exactly two things, the
ability to follow a device **across an IP change** and the ability to **join colluding nodes**. A gives neither. B
gives both for the life of a process. C gives the first at every node and the second not at all, for a custom
construction and a new secret. D gives both for ever. No requirement of the spec asks for continuity: the mailbox
challenge is bound to the authenticated `PeerId` of the requester (a single connection under A) and lives 30 s, a
signal poll renews its challenge every poll, and a reconnect costs one round trip more in every option (4.3). So the continuity that B, C and D keep is a pure privacy cost.

### 3.2 Proposed: a per-`PeerId` limit is never a security bound (section 5)

**Proposed, needs user decision.** Because a `PeerId` is free for any client, any limit that has to hold against an
attacker is keyed by the source prefix, by the connection, or by a resource the attacker cannot mint (a mailbox id,
a `signal_id`, a target device). Source prefixes are **scarcer than a `PeerId`, not unforgeable**: an IPv6 attacker
holds many /56 prefixes (the residual already stated in spec §4.5), so a prefix limit raises the price of an attack and
does not forbid it. Limits keyed by `PeerId` stay as fairness backstops and are never counted in a bound.

This rule covers **scarcity limits** (how much one requester may take). It does not cover **authentication bindings**
(who may redeem a challenge): those stay on the handshake-authenticated `PeerId`, which is sound with free `PeerId`s
because an attacker can choose his own key but not the victim's (5).

### 3.3 Proposed: the client sends no stable tag

**Proposed, needs user decision.** A fresh `PeerId` is worth nothing if another field repeats. The client swarm runs
`request_response` only; it does not run Identify (agent string, listen addresses, signed peer record), Kademlia in
server mode or any other behaviour that announces something stable. Any future behaviour on the client swarm needs
this ADR amended.

### 3.4 Open question for the user

**Q1 (proof of work).** Spec §4.4 says that, in the public network, "the `PeerId` must include a proof of work". This
ADR reads it as a rule for nodes that join the DHT (the Sybil defence of the routing table), not for a client that
only dials a gateway. If the user wants gateways to ask a client `PeerId` for a proof of work too, A costs one proof
per connection and B costs one per process, and the recommendation moves to B (with the linking of B, section 4).
Nothing in the spec says so today; the reading above is the one this ADR assumes.

## 4. What a node can link, option by option

"Linked" means the node (or, for the last rows, nodes that share what they see) can put two events in one bucket
**using the `PeerId`**. The IP address, its source prefix and the timing of requests link events in every option;
that is the gateway row of spec §4.8 and v1 does not hide it. A shared address (a carrier-grade NAT, a company, a
VPN) weakens the IP link; a lone residential address makes it strong. The `PeerId` is therefore the decisive link
only when the IP changes or is shared, and when nodes collude.

### 4.1 Linkage table

| Two events … | A fresh per connection | B per session | C per node | D stable per device |
|---|---|---|---|---|
| on the same connection (a `Get`, a signal `Listen` and a directory fetch multiplexed) | linked | linked | linked | linked |
| at one node, on a later connection of the same run (idle close after 60 s, network change, node restart) | IP and timing only | **linked** | **linked** | **linked** |
| at one node, after the client's IP changed (Wi-Fi to mobile, VPN on or off) | not linked by the `PeerId`; reads of one mailbox are linked to each other by its id (it is the same mailbox), and, since ADR 0021, to no device or account (see below) | **linked** | **linked** | **linked** |
| at one node, in a later run (app restart, another day) | not linked | not linked | **linked** | **linked** |
| at two nodes that compare notes (colluding, or one operator running both) | IP only | **linked** while the process lives | IP only | **linked** |
| at nodes of two different networks (the identity is in both, spec §4.4) | IP only | **linked** | IP only | **linked**; spec §4.2 gives every private network its own node `PeerId` so the same node cannot be correlated, and D hands them one client `PeerId` |
| from two accounts hosted by one process (a bot runner, the CLI) | not linked | **linked** | not linked if the device secret is per account | **linked** unless one key per account |
| from two devices of one account | not linked | not linked | not linked | not linked (the key is device-local) |

The "not linked" cells count only what the `PeerId` links. They do not count the mailbox key. Until ADR 0021 a mailbox was registered and read with the device authentication key, which the public `DeviceList` lists, so a node that held the registration recognised that device's reads on any connection and after any IP change, and knew the account behind it, in every option (spec §4.8 as corrected by PS-477 and PS-485). **ADR 0021 changes this (user decision 2026-10-24, the answer to Q4 of ADR 0011 §2.6.2):** each mailbox has its own random mailbox key, in no record, and one per network, so reads of one mailbox are linked to each other by the mailbox itself and to no device or account, and two mailboxes of one device share no key. What remains is the IP and timing of the device's other traffic from the same address (the gateway row of spec §4.8) and the connection, which is why ADR 0021 §2.13 keeps a device's own-mailbox requests on a connection of their own (item 2 of 3.1, amended). The full before and after table is ADR 0021 §3.1.

A, B and D never carry the account. C does not either, as long as its secret is not derived from the seed or any
account key (section 2). None of the four puts an `AccountId` in the handshake.

### 4.2 By kind of traffic

The first row of 4.1 is the one that surprises: **the connection itself links everything on it, whatever the
`PeerId`.** With one connection per node (3.1 item 2), a node that serves the client's mailbox reads, signal polls
and directory fetches on that connection sees all three together in every option. The `PeerId` choice changes only
what happens between connections.

| Traffic | What a node learns in every option | What a stable `PeerId` (B, C, D) adds |
|---|---|---|
| **Mailbox reads** (`Get`, spec §4.5) | The mailbox id, the time, the padded sizes, the IP. Before ADR 0021 the mailbox key was the device authentication key (spec §3.2), so a node that holds the account's `DeviceList` could match the key to the account (ADR 0015 §2.5); since ADR 0021 the mailbox key is random and in no record, and the reads travel on a connection that carries nothing account-named (ADR 0021 §2.13). The `PeerId` is not what links here | A `PeerId` to mailbox-ids map: the mailbox ids are random on purpose (spec §4.5), and a stable `PeerId` joins all the ones a device reads, with no need for the key, after an IP change |
| **Signal listens** (`/pigeon/signal/0`, ADR 0015) | The `signal_id` and listen key, the IP, that this device is online now. A `Send` shows the sender's IP and the time | The match of ADR 0015 §2.5 and O4: "the listener's IP and `PeerId` are the same as when that device reads its mailbox on the same node". With a stable `PeerId` the match is certain; with A it needs the IP |
| **Directory fetches** (`/pigeon/directory/0`, ADR 0014 §2.11) | The raw `account_id` asked for, the time, the IP: who looks up whom. A bundle fetch says this address is about to open a session | A `PeerId` to looked-up-accounts history, kept across IP changes and sessions, and joined to the mailbox reads of the same device. D turns the node's logs of fetches into a per-device address book |

### 4.3 Reconnect cost and rate limits, option by option

- **Handshake.** `libp2p-quic` 0.14.0 and `libp2p-tls` 0.7.0 set no 0-RTT or early-data option (grep for `0rtt`,
  `early_data`, `resumption` and `session_ticket` over both source trees found nothing, so the rustls defaults apply:
  early data off, a client session store on, tickets issued). A reconnect therefore costs a 1-RTT handshake in every
  option: about 55 ms to connected at 50 ms RTT (ADR 0009 §1.2). Ticket resumption could only work inside one swarm,
  which means with the same key and so no new link, and each connect builds a new swarm and a new store. A new key pair costs one
  Ed25519 key generation (not measured here; small next to the handshake signatures). A does not make a reconnect
  dearer than B, C or D. A browser over WebRTC-direct does one handshake per dial in every option.
- **Per-peer connection cap (4).** With A the cap never fires, because each connection has its own `PeerId`; with
  B, C and D it caps one device at 4 connections to a node, which no honest client reaches (one connection per node).
- **Challenges (16 per peer, fair share; redemption).** A challenge is bound to the authenticated `PeerId` that
  asked for it. Under A that `PeerId` is one connection, which is what the 30 s validity already assumes. Under B, C
  and D a reconnecting client keeps its share, which only matters to the fairness of honest clients.
- **Bans.** A node that wants to cut an abuser off can disconnect on any option. A ban that survives a reconnect
  works by `PeerId` only in B (inside the run), C and D, and by source prefix in all four. A client that is meant to
  be banned only by `PeerId` is not banned: it makes a new key (5).
- **Configured peers.** The exemption is for node `PeerId`s, which are stable and listed in `--peer`. A client
  `PeerId` is 256 bits of hash and cannot be a listed node; no option changes that.

### 4.4 Option C, the derived key, in detail

C is the only option that keeps a node's view of a client stable at that node without giving colluding nodes a
join. It needs: a new random secret held by the device (a new item for the keystore of spec §3.3); an HKDF label `pigeon.client-peer-key.v1` plus the node's `PeerId`, which would have to
be registered in the ADR 0001 §2.3 [A4] table before it is written in code; and a deterministic Ed25519 key from
HKDF output, which is a custom construction. Security-lead reviews it before any code (the agility rules of ADR 0012 apply to the
versioned label). Its benefit is a node-side continuity that nothing in the spec asks for
(4.3), and it leaves two doors open: the node learns that a returning client is the same one at every visit, and a
leak of the device secret reveals the `PeerId` the client has at every node it ever visited. It is not recommended.

## 5. How the per-`PeerId` limits change when `PeerId`s are free

Today four things are keyed by `PeerId` (1.1): three limits and one authentication binding. Spec §4.5 already argues the real bound for challenges on the source
prefix ("the connection limits do not bound that rate … what bounds it is the request rate per source prefix"). This
ADR turns that argument into a rule.

| Limit | Keyed by | Under free `PeerId`s | Proposed change (needs user decision) |
|---|---|---|---|
| 4 established connections per peer | `PeerId` | An attacker mints a `PeerId` per connection and the cap does nothing. The real bound is 16 per source prefix and 512 in total | Keep as a backstop and document it as such; no bound may count on it |
| 16 open challenges per requesting peer, fair-share eviction | `PeerId` | Each connection is a new "peer", so per-peer fairness protects an attacker's connections as much as an honest one's. The bound of spec §4.5 already assumes `C - 1` distinct identities and is carried by the prefix request rate | Count open challenges **per source prefix** (same IPv4 /32 and IPv6 /56 as the connection limits) and evict from the prefix that holds the most. A prefix with `k` slots and 16 per peer could hold `16 k` today; keyed by prefix it holds at most the prefix share. The value is a user decision; the ADR proposes the connection limit's 16 per prefix. **Two costs:** a prefix is not unforgeable (3.2), and a co-tenant of a shared prefix (one NAT, one VPN exit) can now evict the others' challenges, where today it evicts only its own. **Only the count and the eviction move; the redemption binding below does not** |
| Redemption of a challenge (mailbox and signal listen) | handshake-authenticated `PeerId` | Sound with free `PeerId`s: it is authentication, and an attacker can pick his own key but not the victim's | **Unchanged.** It stays on the `PeerId`, never on the prefix: keyed by prefix, a thief behind the same NAT or VPN prefix could redeem or burn a leaked nonce. Rule 3.2 does not apply to it. O5 must keep it |
| Configured-peer exemption from the request rate | node `PeerId` in `--peer` | Unchanged: it names nodes, whose `PeerId` is stable and authenticated | None. A client `PeerId` must never be added to `--peer` |
| Request rate | connection, banked under the source prefix | Already free of `PeerId` | None |
| One-time-prekey limit, proposed signal limits | source prefix, target device, `signal_id` | Already free of `PeerId` | None |
| Bans and abuse blocks | not defined yet | A `PeerId` ban does not survive a reconnect under A | Any block that has to last is by source prefix with an expiry; a `PeerId` is only ever disconnected |

The cost of prefix keying is the shared address: a company or carrier-grade NAT shares one prefix, so its users share
the prefix limits. That cost already exists for the connection limits and the prekey limit (spec §4.5); keying more
limits by prefix does not create it, and the node's reverse-proxy case is already noted there.

## 6. Consequences

Positive:
- A node cannot follow a device across an IP change, join two nodes' logs, or tie a signal listen, a mailbox read and a
  directory fetch together by `PeerId`; only the connection, the IP and the timing remain.
- No new key, no new secret, no new registered string, no custom construction: the code already does this
  (`with_new_identity`), so the cost of adopting A is a rule, a test and a spec sentence.
- It meets the rule of ADR 0015 O4 ("not derived from the `AccountId`, not stable across accounts").
- The node's abuse defences become honest: they no longer pretend that a `PeerId` is a scarce thing.

Negative / accepted:
- **The IP address still links everything** (spec §4.8). A does not hide a lone residential IP; it only removes the
  link that outlives the IP. Reducing the IP link is onion routing or OHTTP, which v1 does not do.
- **One connection per node still links the three kinds of traffic at that node.** Using one connection per kind of
  traffic would split them for a node that cannot match IPs, at the price of more connections: each takes one of
  the 16 per-prefix slots, and a household or office behind one address of several devices would use up the slots
  with three kinds each. This ADR does not propose it for v1; a client can also send directory fetches to a node that
  is not its gateway, which needs no new rule. It stays an upgrade path. **ADR 0021 §2.13 takes a first step (Accepted (design);
  written 2026-10-24):** two classes, own-mailbox requests and signal listens apart from everything account-named, at the cost
  of a second connection per node per device.
- **A node cannot recognise a returning client**, so it cannot give one a standing allowance; fair treatment of honest
  clients rests on prefixes.
- **Q1:** if gateways ask a client `PeerId` for a proof of work, A is dearer (3.4).
- The client's `PeerId` and its randomness come from inside libp2p (ADR 0013 row 18). A weak generator would repeat
  `PeerId`s, which only shares a per-peer budget; it does not break authentication of the node.

## 7. Proposed spec text (for the producer; not edited here)

Proposed sentence for spec §4.3, under "Node address and authentication", and a new row of the §4.8 table.

> **The client's own `PeerId` (proposed, needs user decision, ADR 0018).** The client dials a node with a fresh
> random key pair for every connection; the key lives in memory only and is never stored, derived from any key of the
> account, or reused for another node or account. Limits meant to hold against an attacker are keyed by source prefix,
> never by `PeerId`.

| Actor | Can learn | Cannot learn |
|---|---|---|
| Node that serves a client connection (any protocol) | The IP, the time, and a `PeerId` that exists for that connection only. Everything on one connection is linked by the connection (mailbox reads, signal listens and directory fetches to that node). With the IP unchanged, successive connections are linked by IP and timing | A `PeerId` that follows the device across an IP change, across nodes or across networks; the account behind a `PeerId` |

## 8. Open points and follow-ups

| # | Point | Owner |
|---|---|---|
| O1 | The user decides section 3: A, with the rule 3.2 and 3.3; Q1 on proof of work | producer, with the user |
| O2 | Test in `crates/sdk`: two `connect`s to one node present two different client `PeerId`s, the node sees no `PeerId` of a previous connection, and a request after an idle close of the connection builds a new `Libp2pNode` with a new `PeerId` instead of redialling in the old swarm (3.1 item 4) (1 point) | sdk-engineer |
| O3 | Guard with a negative control in `tools/guards`: no `with_existing_identity`, `ed25519_from_bytes`, `Keypair::from_protobuf_encoding` or file/keystore write of a libp2p key in `sdk`, `cli`, `sdk-node` and `apps/client` (1 point) | technical-director |
| O4 | Test: the client swarm's behaviour set is `request_response` only (no Identify, no Kademlia server), so 3.3 cannot regress silently (1 point) | sdk-engineer |
| O5 | Challenge fair share keyed by source prefix instead of `PeerId` (section 5), with a test where one prefix with many `PeerId`s cannot hold more than its share, and a test that a thief on the same prefix still cannot redeem another peer's challenge: the redemption binding stays on the `PeerId` (2 points) | node-engineer |
| O6 | Fold the rule into ADR 0015: close O4 by reference to this ADR once the user decides | network-engineer |
| O7 | Confirm in the browser end-to-end test of the WebRTC-direct transport that the page presents a fresh `PeerId` per dial over WebRTC-direct and that the page does not persist the key (IndexedDB) | client-engineer |
| O8 | Node test: a connection from a `PeerId` that is in no membership log is accepted on the client endpoint of a private-network node and refused on the node-to-node endpoint, so the gate of spec §4.2 cannot spread to clients by accident (1 point) | node-engineer |

## 9. Alternatives rejected

1. **B, per session.** Joins colluding nodes and every network the process reaches, and two accounts hosted by one
   process (a bot runner). The reconnect saving it buys does not exist (4.3).
2. **C, per node.** A custom construction and a new secret for a continuity nothing asks for (4.4).
3. **D, stable per device.** The strongest identifier on the wire. A single slip (one fetch of the device's own
   `DeviceList`, one mailbox key) labels the device at that node for good. It also undoes spec §4.2 for clients: the
   node-side `PeerId`s are separated per network precisely so a node cannot be correlated across networks.
4. **A key derived from the `AccountId` or the seed.** Forbidden by ADR 0015 O4; it would put a function of the
   account in every handshake, and with the seed it would be shared by all of the account's devices.
5. **One fresh key per request.** libp2p authenticates a connection, not a request; it would mean one connection per
   request and the prefix slots of section 5 gone in a second.

## 10. Sources

- Spec §3.2, §4.2, §4.3, §4.4, §4.5, §4.8. ADR 0001 §2.3 [A4]; ADR 0003 §3.7; ADR 0009 §1.2 and §2.2; ADR 0010; ADR 0013
  row 18; ADR 0014 §2.11; ADR 0015 §2.5, §3, O4.
- Code read: `crates/sdk/src/libp2p_node.rs` (`build_swarm`, module doc), `crates/node/src/connection_gate/ledger.rs`
  (`max_established_per_peer`), `crates/node/src/challenge.rs` (`max_per_peer`), `crates/net/src/lib.rs` (skeleton).
- `libp2p-quic` 0.14.0 and `libp2p-tls` 0.7.0 sources (cargo registry volume): no 0-RTT, early-data, resumption or
  ticket setting; `libp2p-tls` verifies the client certificate with `with_client_cert_verifier` (`src/lib.rs`).
- RFC 8446 (TLS 1.3) §2 and §4.4: the client `Certificate` is sent encrypted under the handshake keys.
  https://www.rfc-editor.org/rfc/rfc8446
- libp2p Noise specification (identity payload inside the encrypted handshake messages):
  https://github.com/libp2p/specs/blob/master/noise/README.md

## 11. Compliance with the card

- Criterion 1: the decision between per connection, per session, per node and stable (sections 2, 3), never derived from
  the `AccountId` (section 2); what each lets a node link for mailbox reads, signal listens and directory fetches
  (4.1, 4.2); proposed values and the recommendation marked "proposed, needs user decision" (section 3, 5, 7); the
  derived option flagged for security-lead review (4.4); how per-`PeerId` limits change (section 5).

## 12. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-24 | PS-344 | ADR written; status Proposed |
| 2026-10-24 | PS-344 (rework) | Challenge redemption binding kept on the `PeerId` (1.1, 3.2, 5, O5); client endpoint admits any `PeerId` (1, O8); 1-RTT wording and rustls defaults (4.3); prefixes scarcer, not unforgeable (3.2, 5); one-swarm-per-connection invariant (3.1, O2); label and card-id hygiene |
| 2026-10-24 | PS-485 | **4.1 note on the mailbox key (documentation, no decision changed; technical-director).** The "not linked" cells of 4.1, in particular "after the client's IP changed" for option A, counted only the `PeerId`. The stable mailbox key (the device authentication key, listed in the public `DeviceList`, spec §3.2) links a device's mailbox reads and names its account at the node that holds the registration, in every option (spec §4.8 as corrected by PS-477). The cell and a note under the table now say so. Already noted in ADR 0011 §2.6 ("follow-up"). |
| 2026-10-24 | PS-486 | **The mailbox key leaves the device key; two connection classes (proposal, technical-director, on the user decisions of 2026-10-24; ADR 0021, Proposed).** 3.1 item 2: at most two connections per node, class U (own-mailbox requests, signal listens) never mixed with class N (everything account-named or outbound), ADR 0021 §2.13. 4.1: the IP-change cell and the note under the table now say that a mailbox's reads are linked to each other and to no device or account, since the mailbox key is random and in no record; the PS-485 note is superseded. 4.2 mailbox-reads row and 6 (one connection per kind) updated to match. Option A and every other recommendation of section 3 are unchanged and still need the user |
| 2026-11-07 | PS-516 | Status wording only: the two mentions of ADR 0021 section 2.13 (3.1 item 2 and the upgrade-path paragraph) said "proposed"; ADR 0021 is Accepted (design). No rule, value or decision of this ADR changes; the 2026-10-24 row above stays as history |
