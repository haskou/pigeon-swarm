<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0018 — The client's `PeerId` towards nodes: a fresh random key per connection

- Status: **Accepted** (2026-12-10; proposed 2026-10-24). Decided on 2026-10-30 (section 11):
  - option A, a fresh random key per connection (built: `crates/libp2p-client/src/transport.rs`);
  - no proof of work for client `PeerId`s (Q1, answered; this supersedes decision (11) of 2026-10-24, which asked a
    proof of work for every `PeerId`, clients included);
  - at most 16 open challenges per source prefix (built: `--max-challenges-per-prefix`, `crates/node/src/challenge.rs`).

  Accepted on 2026-12-10 with rules 3.2 and 3.3 and every row of section 5 as written. Decision source: the choices
  of 2026-10-30 (section 11); rules 3.2 and 3.3 stand as written (2026-11-18; open point O1, closed). Section 4 (what each choice lets a node link) is analysis and needs no decision.
  What is built is in section 1.1, section 8 and section 11; open in section 8 are row O7 and the half of row O8 that
  needs a membership log.
- Date: 2026-10-24
- Where the values are: **the values of this page are in this ADR.** The decided values are listed in the status and in
  section 11. The rules of 3.1 to 3.3 are repeated where the node and the threat model state them (section 7). The rules this note relies on are cited in the next line.
- Rules this note relies on: the device authentication key (ADR 0025 section 10); the client never holds the `pnet`
  key ([ADR 0003 section 3.1](0003-private-network-transport.md#31-transport-matrix)) and the client-to-node transport
  (ADR 0009 section 2.2); mailboxes, connection and request limits (ADR 0021 section 2.0, [threat model section
  2.9](../security/threat-model.md#29-denial-of-service-against-a-node-open-residuals)); what each actor can learn ([threat model
  section 2](../security/threat-model.md#2-attacker-classes))
- Inputs: ADR 0015 §2.5, §3 and open point O4 (the question this ADR answers), ADR 0009 §2.2 (client to node over
  QUIC, WebRTC-direct from a browser) and §1.2 (set-up cost), the design of the client endpoint (not published yet;
  "which identity the client endpoint shows" is left open there), ADR 0010 (rendezvous: the client reads, it does not
  publish a `PeerId`), ADR 0014 section 2.11 (what a serving node learns from fetches), ADR 0013 row 18 (libp2p draws
  its own keys), ADR 0001 section 2.3.1 (registry of `pigeon.` strings)
- Non-goals: any code; hiding the client's IP address (onion routing and OHTTP are "not protected in v1", threat model section 2);
  the node's own `PeerId` (stable: the node keeps its key sealed across restarts, [ADR 0031](0031-node-key-at-rest.md)).

Amended 2026-10-24: written; reworked with the challenge redemption binding, the client endpoint that admits any `PeerId`, and the one-swarm-per-connection invariant.
Amended 2026-10-24: 3.1 item 2 and 4.1: two connection classes, ADR 0021 section 2.13.1.
Amended 2026-11-07: status wording of ADR 0021 section 2.13.1.
Amended 2026-11-16: standard form; the code references of 1.1 follow the code; open point O9.
Amended 2026-11-23: section 11: the decision "No proof of work for client `PeerId`s".
Amended 2026-12-05: the status says what is decided (section 11) and what is built; open point O1 follows it; open point O9 is closed (the status and section 11 now agree); no value changed.
Amended 2026-12-10: Q1 supersedes decision (11) of 2026-10-24 (a proof of work for every `PeerId`, clients included); the status says which rules are still proposed; the challenge row of section 5 states what the node counts today and names its closer (open point O5, milestone M2.1); no value changed.
Amended 2026-12-10: Accepted; rules 3.2 and 3.3 and the rows of section 5 are no longer proposed; open points O1 and O9 are closed; the text of section 7 is applied (the node paragraph of the networks design, one row of the threat model section 2 claim table, the limit-keying rule of ADR 0021 section 2.0); no value changed.
Amended 2026-12-24: 3.1 item 2, 4.3 and section 6: the number of connections is that of ADR 0021 section 2.13.1.
Amended 2026-12-25: 1.1, 3.3 and O4: the client swarm also holds the notify behaviour of ADR 0036, and 3.3 says what it
shows a node; 1.1: the test responder draws its key too; 3.1 item 4: a connection replaces its swarm, as the code does;
the status and section 8: rows O2, O3, O4 and O8 say what is built and by what it is held; no value changed.

## 1. Context

Every libp2p connection is authenticated with a key pair on each side, and the `PeerId` is the hash of the public
key. The client authenticates the node by the `PeerId` in the address it dials (`pigeon://<peer-id>@host:port`, not built yet). This ADR fixes the **client's own** `PeerId`. The node sees it on every connection (it is
sent inside the encrypted part of the handshake, so a passive observer of the wire does not see it: TLS 1.3 sends the
client certificate under the handshake keys, over TCP and QUIC, RFC 8446 §2 and §4.4; the party that
reads it is whoever answers at the address). Over TCP the client finishes the TLS handshake and sends its certificate before the
swarm compares the `PeerId` of the other end with the expected one, so someone on the path who answers with a key of
its own reads the client's `PeerId` and gets no further. Over QUIC a dial of an address with `/p2p` compares them
in the handshake, before that certificate is sent (`vendor/libp2p-quic/PIGEON-PATCH.md`, change Q-P). For a client that shows nothing: the key is fresh for each
connection (section 1.1). A node that dials shows its stable `PeerId` ([ADR 0003](0003-private-network-transport.md), F11).

The client endpoint admits any `PeerId`. A client is not a network member and never holds the `pnet` key, so the
membership gate of private networks ([ADR 0003 section 3.3](0003-private-network-transport.md#33-membership-gate-custom-construction-for-security-review);
its certificate half is not built yet, planned for milestone M3) applies to node-to-node connections only: a node rejects the connection if the
`PeerId` of the other end does not have a valid membership certificate, and that never refuses a fresh client `PeerId`.

ADR 0015 §3 and O4 spotted why this matters: a call-signal design that keeps every `AccountId` out of the node's
sight fails at the transport if the client's `PeerId` is a stable value, because the node holds that `PeerId` next to
mailbox reads, signal listens and directory fetches.

### 1.1 What the code does today

- `crates/libp2p-client/src/transport.rs`, `build_swarm`: `SwarmBuilder::with_new_identity()`. Each `Connection` (and each
  `Libp2pNode` in `crates/libp2p-client/src/libp2p_node.rs`, which uses it) owns **one swarm with a fresh in-memory Ed25519 key
  pair and one connection to one node**; the doc comment of both modules says so ("a fresh in-memory identity"). The
  key is never written anywhere and is dropped with the swarm.
- No other client-side crate builds a libp2p identity: `crates/net` holds the codecs and the protocol types,
  `crates/core`, `crates/cli` and the apps build none, and `crates/node` builds the node's own key. No
  swarm in `crates/libp2p-client` has a fixed key, the test peers that play a node included.
- The client swarm has two behaviours and no more: `request_response` (outbound only) and the notify behaviour of
  [ADR 0036](0036-mailbox-new-message-notice.md), which opens a stream only when asked and serves none. It runs no Identify, no
  Kademlia and no ping, so it sends no agent string, no listen address and no signed peer record (relevant to 3.3).
- The node side keys four things by `PeerId`: at most 4 established connections per peer
  (`connection_gate/ledger.rs`), at most 16 open challenges per requesting peer as a backstop
  (`challenge.rs`, ADR 0021 section 2.0; the fair share counts per source prefix, section 5), the configured-peer exemption from the request rate (ADR 0021 section 2.0, `--peer`), and, as an
  **authentication binding and not a limit**, the redemption of a challenge: only the peer a challenge was issued to
  can redeem it, compared with the handshake-authenticated remote peer (`challenge.rs` module doc "Bound to the
  requesting peer"; `auth.rs`, `remote_peer`). The signal-listen challenge of ADR 0015 §2.3 uses the same
  challenge store and the same binding. The request rate, the prefix limit, the one-time-prekey limit and the
  proposed signal limits are keyed by connection or by source prefix (IPv4 /32, IPv6 /56), not by `PeerId`.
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

## 3. Decision

Decided on 2026-10-30: 3.1 (option A), the answer of 3.4 (Q1) and the count of 16 open challenges per source prefix
(section 11). Rules 3.2 and 3.3 are accepted with the ADR (2026-12-10).

### 3.1 Option A, a fresh random key per connection

**Decided on 2026-10-30 (section 11).**

1. The client generates a new Ed25519 key pair for every connection to a node, from the library's generator, keeps
   it in memory and drops it with the connection. It is never stored, never derived, never reused for a second node
   or a second account, and never a function of any key in a public record.
2. One connection per node, shared by every protocol the client speaks to that node (mailbox, directory, signal).
   Section 4.2 says what that means for linking. **Amended by ADR 0021 section 2.13.1 (Accepted (design)): two classes of
   connections, never mixed, and a connection for each purpose inside class N.** Class U carries only the requests for the device's own mailboxes (`Register`,
   `Challenge`, `Get`, confirm) and signal `Listen`, which prove possession of a key only this device holds and name no
   account; class N carries everything else (directory requests, the intro requests, `Put` into other mailboxes,
   signal `Send`). Each connection has its own fresh key, under item 1 and item 4; how many a device holds is ADR 0021 section 2.13.1.
3. A reconnect is a new `PeerId`. Nothing in v1 needs the node to recognise a returning client (4.3).
4. **The invariant that makes item 1 true:** one swarm per connection, and no redial inside the same swarm.
   A `Connection` holds one swarm with one connection, and that swarm dials once; when the connection closes (for
   example after the 60 s idle timeout) the next request replaces the swarm with a new one, so with a new key. Code that
   redialled inside one swarm would silently turn A into B.

Why A and not another: the `PeerId` adds to what a node already knows from the IP address exactly two things, the
ability to follow a device **across an IP change** and the ability to **join colluding nodes**. A gives neither. B
gives both for the life of a process. C gives the first at every node and the second not at all, for a custom
construction and a new secret. D gives both for ever. No requirement asks for continuity: the mailbox
challenge is bound to the authenticated `PeerId` of the requester (a single connection under A) and lives 30 s, a
signal poll renews its challenge every poll, and a reconnect costs one round trip more in every option (4.3). So the continuity that B, C and D keep is a pure privacy cost.

### 3.2 A per-`PeerId` limit is never a security bound (section 5)

**Accepted on 2026-12-10. Decided on 2026-10-30: at most 16 open challenges per source prefix (section 11; built).** Because a `PeerId` is free for any client, any limit that has to hold against an
attacker is keyed by the source prefix, by the connection, or by a resource the attacker cannot mint (a mailbox id,
a `signal_id`, a target device). Source prefixes are **scarcer than a `PeerId`, not unforgeable**: an IPv6 attacker
holds many /56 prefixes (the residual already stated in ADR 0021 section 2.0), so a prefix limit raises the price of an attack and
does not forbid it. Limits keyed by `PeerId` stay as fairness backstops and are never counted in a bound.

This rule covers **scarcity limits** (how much one requester may take). It does not cover **authentication bindings**
(who may redeem a challenge): those stay on the handshake-authenticated `PeerId`, which is sound with free `PeerId`s
because an attacker can choose his own key but not the victim's (5).

### 3.3 The client sends no stable tag

**Accepted on 2026-12-10.** A fresh `PeerId` is worth nothing if the swarm sends another field that repeats. This rule
is about what a connection shows by itself; a request names what it asks for, and sections 4.1 and 4.2 and [ADR 0021
section 3.1](0021-mailbox-write-permission.md) say what those names link. The client swarm runs two behaviours and no
more: `request_response` (outbound only) and the notify behaviour of [ADR 0036](0036-mailbox-new-message-notice.md),
which opens a stream only when asked and serves none. It does not run Identify (agent string, listen addresses, signed
peer record), Kademlia, ping or any other behaviour that announces something stable. Any further behaviour on the client
swarm needs this ADR amended.

The notify behaviour adds no tag of its own. Until the client asks for a stream it sends nothing. On a stream the node
sees the protocol name, which is the same for every client; the subscribe, which is the mailbox id, or the account id
and the device id, with a signature over the nonce that the node drew for this stream; and one constant byte in answer
to each frame of the node. Those ids are stable: they repeat from one connection to the next, and a node links the
connections that name the same one. The reads on the same connection name the same ids (ADR 0036 section 2.2, rule 1),
so the stream links no two connections that the reads do not link already. What it adds is time: how long the client
stays online and how fast it answers a notice (ADR 0036 section 2.5).

### 3.4 Open question: proof of work

**Q1 (proof of work). Answered on 2026-10-30: no proof of work for client `PeerId`s (section 11), which supersedes decision (11) of 2026-10-24 (a proof of work for every `PeerId`, clients included).** The proof of work
of the public network is a rule for nodes that join the DHT (the Sybil defence of the routing table), not for a client
that only dials a gateway; node `PeerId`s keep it (built, [ADR 0034](0034-node-peerid-proof-of-work.md)). Had gateways asked a client `PeerId` for a proof of
work too, A would cost one proof per connection and B one per process, and the recommendation would have moved to B (with
the linking of B, section 4).

## 4. What a node can link, option by option

"Linked" means the node (or, for the last rows, nodes that share what they see) can put two events in one bucket
**using the `PeerId`**. The IP address, its source prefix and the timing of requests link events in every option;
that is the gateway row of threat model section 2 and v1 does not hide it. A shared address (a carrier-grade NAT, a company, a
VPN) weakens the IP link; a lone residential address makes it strong. The `PeerId` is therefore the decisive link
only when the IP changes or is shared, and when nodes collude.

### 4.1 Linkage table

| Two events … | A fresh per connection | B per session | C per node | D stable per device |
|---|---|---|---|---|
| on the same connection (a `Get`, a signal `Listen` and a directory fetch multiplexed) | linked | linked | linked | linked |
| at one node, on a later connection of the same run (idle close after 60 s, network change, node restart) | IP and timing only | **linked** | **linked** | **linked** |
| at one node, after the client's IP changed (Wi-Fi to mobile, VPN on or off) | not linked by the `PeerId`; reads of one mailbox are linked to each other by its id (it is the same mailbox), and to no device or account (see below) | **linked** | **linked** | **linked** |
| at one node, in a later run (app restart, another day) | not linked | not linked | **linked** | **linked** |
| at two nodes that compare notes (colluding, or one operator running both) | IP only | **linked** while the process lives | IP only | **linked** |
| at nodes of two different networks (the identity is in both; in a private network a client names it with the proof of a member account, [ADR 0039](0039-account-proof-on-a-private-connection.md)) | IP only | **linked** | IP only | **linked**; [ADR 0003 section 3.1](0003-private-network-transport.md#31-transport-matrix) gives every private network its own node `PeerId` so the same node cannot be correlated, and D hands them one client `PeerId` |
| from two accounts hosted by one process (a bot runner, the CLI) | not linked | **linked** | not linked if the device secret is per account | **linked** unless one key per account |
| from two devices of one account | not linked | not linked | not linked | not linked (the key is device-local) |

The "not linked" cells count only what the `PeerId` links. They do not count the mailbox key. Each mailbox has its own random mailbox key (ADR 0021; decided on 2026-10-24), in no record, and one per network, so reads of one mailbox are linked to each other by the mailbox itself and to no device or account, and two mailboxes of one device share no key. What remains is the IP and timing of the device's other traffic from the same address (the gateway row of threat model section 2) and the connection, which is why ADR 0021 section 2.13.1 keeps a device's own-mailbox requests on a connection of their own (item 2 of 3.1, amended). The full table is ADR 0021 §3.1.

A, B and D never carry the account. C does not either, as long as its secret is not derived from the seed or any
account key (section 2). None of the four puts an `AccountId` in the handshake.

### 4.2 By kind of traffic

The first row of 4.1 is the one that surprises: **the connection itself links everything on it, whatever the
`PeerId`.** With one connection per node (3.1 item 2), a node that serves the client's mailbox reads, signal polls
and directory fetches on that connection sees all three together in every option. The `PeerId` choice changes only
what happens between connections.

| Traffic | What a node learns in every option | What a stable `PeerId` (B, C, D) adds |
|---|---|---|
| **Mailbox reads** (`Get`, ADR 0021 section 2.0) | The mailbox id, the time, the padded sizes, the IP. The mailbox key is random and in no record (ADR 0021), and the reads travel on a connection that carries nothing account-named (ADR 0021 section 2.13.1). The `PeerId` is not what links here | A `PeerId` to mailbox-ids map: the mailbox ids are random on purpose (ADR 0021 section 2.0), and a stable `PeerId` joins all the ones a device reads, with no need for the key, after an IP change |
| **Signal listens** (`/pigeon/signal/0`, ADR 0015) | The `signal_id` and listen key, the IP, that this device is online now. A `Send` shows the sender's IP and the time | The match of ADR 0015 §2.5 and O4: "the listener's IP and `PeerId` are the same as when that device reads its mailbox on the same node". With a stable `PeerId` the match is certain; with A it needs the IP |
| **Directory fetches** (`/pigeon/directory/0`, ADR 0014 section 2.11) | The raw `account_id` asked for, the time, the IP: who looks up whom. A bundle fetch says this address is about to open a session | A `PeerId` to looked-up-accounts history, kept across IP changes and sessions, and joined to the mailbox reads of the same device. D turns the node's logs of fetches into a per-device address book |

### 4.3 Reconnect cost and rate limits, option by option

- **Handshake.** `libp2p-quic` 0.14.0 and `libp2p-tls` 0.7.0 set no 0-RTT or early-data option, so the
  rustls default applies: early data off (section 10). The copy of `libp2p-tls` that Pigeon builds turns session
  resumption off for TCP and QUIC: no client session store, no tickets ([ADR 0004 section 6](0004-crate-graph.md#6-cryptographic-toolkits-below-other-crates)). A reconnect
  therefore costs a 1-RTT handshake in every option: about 55 ms to connected at 50 ms RTT (ADR 0009 §1.2). Ticket
  resumption could only work inside one swarm, which means with the same key and so no new link, and each connect
  builds a new swarm and a new store. A new key pair costs one
  Ed25519 key generation (not measured here; small next to the handshake signatures). A does not make a reconnect
  dearer than B, C or D. A browser over WebRTC-direct does one handshake per dial in every option.
- **Per-peer connection cap (4).** With A the cap never fires, because each connection has its own `PeerId`; with
  B, C and D it would cap one device at 4 connections to a node, which an honest client passes (at most 7, ADR 0021 section 2.13.1).
- **Challenges (16 per prefix and per peer; redemption).** A challenge is bound to the authenticated `PeerId` that
  asked for it. Under A that `PeerId` is one connection, which is what the 30 s validity already assumes. Under B, C
  and D a reconnecting client keeps its share, which only matters to the fairness of honest clients.
- **Bans.** A node that wants to cut an abuser off can disconnect on any option. A ban that survives a reconnect
  works by `PeerId` only in B (inside the run), C and D, and by source prefix in all four. A client that is meant to
  be banned only by `PeerId` is not banned: it makes a new key (5).
- **Configured peers.** The exemption is for node `PeerId`s, which are stable and listed in `--peer`. A client
  `PeerId` is 256 bits of hash and cannot be a listed node; no option changes that.

### 4.4 Option C, the derived key, in detail

C is the only option that keeps a node's view of a client stable at that node without giving colluding nodes a
join. It needs: a new random secret held by the device (a new item for the keystore of ADR 0002 section 2.1.1); an HKDF label `pigeon.client-peer-key.v1` plus the node's `PeerId`, which would have to
be registered in the ADR 0001 section 2.3.1 table before it is written in code; and a deterministic Ed25519 key from
HKDF output, which is a custom construction. It needs a security review before any code (the agility rules of ADR 0012 section 10.1 apply to the
versioned label). Its benefit is a node-side continuity that nothing asks for
(4.3), and it leaves two doors open: the node learns that a returning client is the same one at every visit, and a
leak of the device secret reveals the `PeerId` the client has at every node it ever visited. It is not recommended.

## 5. How the per-`PeerId` limits change when `PeerId`s are free

Today four things are keyed by `PeerId` (1.1): three limits and one authentication binding. ADR 0021 section 2.0 already argues the real bound for challenges on the source
prefix ("the connection limits do not bound that rate … what bounds it is the request rate per source prefix"). This
ADR turns that argument into a rule.

| Limit | Keyed by | Under free `PeerId`s | Change (the challenge row is built; the others are accepted) |
|---|---|---|---|
| 4 established connections per peer | `PeerId` | An attacker mints a `PeerId` per connection and the cap does nothing. The real bound is 16 per source prefix and 128 in total (the defaults of ADR 0021 section 10, row "Node connection and request limits", and section 2.14.2) | Keep as a backstop and document it as such; no bound may count on it |
| 16 open challenges per source prefix, fair-share eviction by prefix (was per requesting peer) | source prefix | Each connection is a new "peer", so per-peer fairness protected an attacker's connections as much as an honest one's; keyed by prefix, many `PeerId`s of one prefix share one count. The bound of ADR 0021 section 2.0 now needs `C - 1` distinct prefixes, not identities | **Built (open point O5):** open challenges are counted **per source prefix** (same IPv4 /32 and IPv6 /56 as the connection limits, `--max-challenges-per-prefix`, default 16, range 1 to `--max-challenges`; one shared key for a connection with no IP address) and the total limit evicts from the prefix that holds the most. The per-peer limit (`--max-challenges-per-peer`) stays as a backstop that no bound counts. **Two costs:** a prefix is not unforgeable (3.2), and a co-tenant of a shared prefix (one NAT, one VPN exit) can now evict the others' challenges, where before it evicted only its own. **Only the count and the eviction moved; the redemption binding below did not** |
| Redemption of a challenge (mailbox and signal listen) | handshake-authenticated `PeerId` | Sound with free `PeerId`s: it is authentication, and an attacker can pick his own key but not the victim's | **Unchanged.** It stays on the `PeerId`, never on the prefix: keyed by prefix, a thief behind the same NAT or VPN prefix could redeem or burn a leaked nonce. Rule 3.2 does not apply to it. O5 must keep it |
| Configured-peer exemption from the request rate | node `PeerId` in `--peer` | Unchanged: it names nodes, whose `PeerId` is stable and authenticated | None. A client `PeerId` must never be added to `--peer` |
| Request rate | connection, banked under the source prefix | Already free of `PeerId` | None |
| One-time-prekey limit, proposed signal limits | source prefix, target device, `signal_id` | Already free of `PeerId` | None |
| Bans and abuse blocks | not defined yet | A `PeerId` ban does not survive a reconnect under A | Any block that has to last is by source prefix with an expiry; a `PeerId` is only ever disconnected |

The cost of prefix keying is the shared address: a company or carrier-grade NAT shares one prefix, so its users share
the prefix limits. That cost already exists for the connection limits and the prekey limit (ADR 0021 section 2.0); keying more
limits by prefix does not create it, and the node's reverse-proxy case is already noted there.

## 6. Consequences

Positive:
- A node cannot follow a device across an IP change, join two nodes' logs, or tie a signal listen, a mailbox read and a
  directory fetch together by `PeerId`; only the connection, the IP and the timing remain.
- No new key, no new secret, no new registered string, no custom construction: the code already does this
  (`with_new_identity`), so the cost of adopting A is a rule and a test.
- It meets the rule of ADR 0015 O4 ("not derived from the `AccountId`, not stable across accounts").
- The node's abuse defences become honest: they no longer pretend that a `PeerId` is a scarce thing.

Negative / accepted:
- **The IP address still links everything** (threat model section 2). A does not hide a lone residential IP; it only removes the
  link that outlives the IP. Reducing the IP link is onion routing or OHTTP, which v1 does not do.
- **One connection per node still links the three kinds of traffic at that node.** Using one connection per kind of
  traffic would split them for a node that cannot match IPs, at the price of more connections: each takes one of
  the 16 per-prefix slots, and a household or office behind one address of several devices would use up the slots
  with three kinds each. This ADR does not propose it for v1; a client can also send directory fetches to a node that
  is not its gateway, which needs no new rule. It stays an upgrade path. **ADR 0021 section 2.13.1 takes a first step (Accepted (design)):** two classes, own-mailbox requests and signal listens apart from everything account-named, and inside the second class a
  connection for each purpose, at the cost of two connections per node per device at rest and at most seven.
- **A node cannot recognise a returning client**, so it cannot give one a standing allowance; fair treatment of honest
  clients rests on prefixes.
- **Q1** is answered (2026-10-30): no proof of work for client `PeerId`s, so A costs nothing extra (3.4).
- The client's `PeerId` and its randomness come from inside libp2p (ADR 0013 row 18). A weak generator would repeat
  `PeerId`s, which only shares a per-peer budget; it does not break authentication of the node.

## 7. Where the rules are repeated

The paragraph below is the text of the node address and authentication paragraph of the networks design (the
description of the client endpoint, not published yet); the row after it is the row of the table of what each actor can
learn in [threat model section 2](../security/threat-model.md#21-network-and-node-attackers). Rules 3.2 and 3.3 and the
limits of section 5 are repeated in [ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules),
where the per-prefix limits live. This ADR keeps the rules and the values; those places repeat them.

> **The client's own `PeerId` (ADR 0018; option A decided on 2026-10-30).** The client dials a node with a fresh
> random key pair for every connection; the key lives in memory only and is never stored, derived from any key of the
> account, or reused for another node or account. Limits meant to hold against an attacker are keyed by source prefix,
> never by `PeerId`.

| Actor | Can learn | Cannot learn |
|---|---|---|
| Node that serves a client connection (any protocol) | The IP, the time, and a `PeerId` that exists for that connection only. Everything on one connection is linked by the connection (mailbox reads, signal listens and directory fetches to that node). With the IP unchanged, successive connections are linked by IP and timing | A `PeerId` that follows the device across an IP change, across nodes or across networks; the account behind a `PeerId` |

## 8. Open points and follow-ups

| # | Point |
|---|---|
| O1 | **Closed (2026-12-10).** A, Q1 and the count of 16 open challenges per source prefix are decided (2026-10-30) and the count is built (O5). Rules 3.2 and 3.3 stand as written (2026-11-18) and are accepted with this ADR |
| O2 | **Closed (2026-12-25).** `two_connections_and_the_one_after_an_idle_close_present_three_peer_ids` (`crates/libp2p-client/tests/it/client_presence.rs`) reads the `PeerId`s at the node's end: two connections to one node present two different ones, and a request after the node closed the idle connection arrives on a new connection with a third one, because the client builds a new swarm with a new key instead of redialling in the old one (3.1 item 4). |
| O3 | **Closed (2026-12-25).** Rows of the `clippy.toml` of `crates/libp2p-client`, `crates/sdk`, `crates/cli` and `apps/client` hold it, not a check of `tools/guards`. They ban every function of `libp2p-identity` that builds a key from bytes or protobuf (`ed25519_from_bytes`, `from_protobuf_encoding`, `try_from_bytes`), every one that hands private bytes out (`to_protobuf_encoding`, `try_into_ed25519`, `derive_secret`, `to_bytes`, `secret`) and the two inner key types, whose conversions do the same; with no private bytes, no key can reach a file or a keystore. `SwarmBuilder::with_existing_identity` is banned where `libp2p` is in the closure, which leaves out `crates/sdk`. The lints are `forbid`, so there is no exception, tests included. `crates/sdk-node` has no dependency and therefore no row; the test of the bans fails when it gets one. The negative control is `crates/libp2p-client/tests/client_key_bans.rs`. |
| O4 | **Closed (2026-12-25).** `crates/libp2p-client/tests/it/client_presence.rs` holds 3.3 from the node's end of the connection: `a_client_that_asks_the_directory_opens_that_stream_only_and_serves_nothing` and `a_client_that_waits_for_its_mailbox_opens_that_stream_only_and_serves_nothing` see the one stream that the client was asked to open and no Identify, Kademlia or ping stream, and the client refuses each of those protocols and both notify protocols when the node proposes them. The negative control `a_raw_peer_sees_the_streams_and_the_service_of_a_client_that_announces_itself` shows that the same peer sees Identify and ping where a client runs them. |
| O5 | **Closed (2026-12-11).** Challenge fair share keyed by source prefix instead of `PeerId` (section 5): the unit test `many_peer_ids_on_one_prefix_hit_the_prefix_limit_and_lose_the_oldest_of_the_prefix` (`crates/node/src/challenge.rs`) shows that one prefix with many `PeerId`s cannot hold more than its share, and `a_nonce_issued_to_one_peer_cannot_be_redeemed_by_another_peer_of_the_same_prefix` that a thief on the same prefix still cannot redeem another peer's challenge: the redemption binding stays on the `PeerId`. |
| O6 | **Closed (2026-12-10).** ADR 0015 O4 is closed by reference to section 11 of this ADR, which is accepted. |
| O7 | Confirm in the browser end-to-end test of the WebRTC-direct transport that the page presents a fresh `PeerId` per dial over WebRTC-direct and that the page does not persist the key (IndexedDB). Planned with the web client (milestone M4). |
| O8 | **The half without a membership log is built (2026-12-25):** `a_client_without_the_network_key_is_served_and_the_private_listener_refuses_it` (`crates/node/tests/integration/private_network_process.rs`) shows one client, with no `pnet` key, served on the client endpoint of a node and refused on the listener of its private network, and `the_private_behaviour_denies_on_quic_a_peer_that_it_admits_on_tcp` (`private_network_gate.rs`, same folder) that a private instance denies a connection that is not TCP. Open: a connection from a `PeerId` that is in no membership log is accepted on the client endpoint and refused on the node-to-node endpoint. It comes with the certificate half of the membership gate (milestone M3). |

## 9. Alternatives rejected

1. **B, per session.** Joins colluding nodes and every network the process reaches, and two accounts hosted by one
   process (a bot runner). The reconnect saving it buys does not exist (4.3).
2. **C, per node.** A custom construction and a new secret for a continuity nothing asks for (4.4).
3. **D, stable per device.** The strongest identifier on the wire. A single slip (one fetch of the device's own
   `DeviceList`, one mailbox key) labels the device at that node for good. It also undoes the per-network separation
   of node `PeerId`s ([ADR 0003 section 3.1](0003-private-network-transport.md#31-transport-matrix)), which exists so a
   node cannot be correlated across networks.
4. **A key derived from the `AccountId` or the seed.** Forbidden by ADR 0015 O4; it would put a function of the
   account in every handshake, and with the seed it would be shared by all of the account's devices.
5. **One fresh key per request.** libp2p authenticates a connection, not a request; it would mean one connection per
   request and the prefix slots of section 5 gone in a second.

## 10. Sources

- ADR 0025 section 10, ADR 0021 section 2.0, threat model section 2, ADR 0003 (private networks), ADR 0001 section 2.3.1; ADR 0009 §1.2 and §2.2 (the browser transport is not built yet); ADR 0010; ADR 0013
  row 18; ADR 0014 section 2.11; ADR 0015 §2.5, §3, O4.
- Code read: `crates/libp2p-client/src/transport.rs` (`build_swarm`, module doc), `crates/libp2p-client/src/libp2p_node.rs` (module doc),
  `crates/node/src/connection_gate/ledger.rs` (`max_established_per_peer`), `crates/node/src/challenge.rs`
  (`max_per_peer`), `crates/node/src/auth.rs` (`remote_peer`).
- `libp2p-quic` 0.14.0 and `libp2p-tls` 0.7.0 sources (cargo registry volume): no 0-RTT, early-data, resumption or
  ticket setting (a search for `0rtt`, `early_data`, `resumption` and `session_ticket` over both source trees finds
  nothing); `libp2p-tls` verifies the client certificate with `with_client_cert_verifier` (`src/lib.rs`).
- RFC 8446 (TLS 1.3) §2 and §4.4: the client `Certificate` is sent encrypted under the handshake keys.
  https://www.rfc-editor.org/rfc/rfc8446
- libp2p TLS specification (the identity key and its signature in an extension of the certificate):
  https://github.com/libp2p/specs/blob/master/tls/tls.md

## 11. The decided row of the spec: no proof of work for client `PeerId`s

The decision "No proof of work for client `PeerId`s", decided on 2026-10-30. The ADR is accepted (2026-12-10). What is built: the client keeps a fresh key per connection (1.1,
`crates/libp2p-client/src/transport.rs`), and the connection limits and the open challenges of a node count per source prefix
(`crates/node/src/connection_gate/source_prefix.rs`, `crates/node/src/challenge.rs`).

> A client `PeerId` carries no proof of work: the client keeps a fresh key per connection (ADR 0018 option A), and the
> limits that apply to clients are keyed by source prefix, among them at most **16 open challenges per source prefix**
> (the proposal of section 5, now decided), built as `--max-challenges-per-prefix`, default 16, range 1 to `--max-challenges`, counted under
> the prefix cut of the connection limits (IPv4 /32, IPv6 /56), with the oldest challenge of the prefix that holds the most
> dropped at the total limit; a shared prefix (one NAT, one VPN exit) shares its 16, and a prefix is not unforgeable. Node `PeerId`s keep the proof of work of the public network (built as `pigeon_crypto::node_pow` in `crates/crypto`, ground
> at the first start of a key, and again for the same key only when the stored proof is missing or below the difficulty, [node guide](../guide/node.md#the-node-key)); its difficulty is fixed by
> [ADR 0034](0034-node-peerid-proof-of-work.md).
