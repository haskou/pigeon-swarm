<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0040 — Member-node forwarding: two nodes that cannot reach each other move bulk data through a third node of the same network, inside a channel that the third node cannot open

- Status: **Accepted** (2026-12-27). Built, on the public network and on each private one: the forwarder, which is off by
  default, and both ends. A node that pulls an object ([ADR 0009](0009-data-plane.md) section 2.10) goes through a
  forwarder when no direct connection leads to a node of the order, and a node with objects serves them on the paths that
  come over its links. Section 10 says what is where, and what is not built.
- Custom construction: **yes, for external review.** The joined pair of streams, the 40-byte frame that opens it, the
  opening frame inside the end-to-end channel, and the use of the libp2p TLS handshake on a path that is no libp2p
  connection. No cryptography is added: the handshake is the one of every connection between nodes.
- Spec: section 4.3 (data plane: "If two nodes cannot reach each other directly, the data goes through another node of
  the same network that is reachable from the Internet. Never through the circuit relay or third-party servers") and
  section 4.2 ("The data of a private network only passes through nodes of that network").
- Related: [ADR 0003](0003-private-network-transport.md) (transports, `pnet`, membership gate),
  [ADR 0009](0009-data-plane.md) (data plane), [ADR 0012](0012-crypto-agility-and-pq-roadmap.md) (AG1, AG5, R5, V24),
  [ADR 0021 §2.14](0021-mailbox-write-permission.md#214-cost-per-write-on-the-node) (memory of a connection),
  [ADR 0033](0033-swarm-placement-capacity-and-loss.md) (placement, `ObjectUnavailable`),
  [ADR 0034](0034-node-peerid-proof-of-work.md) (node proof, connection classes), threat model sections 2.1, 2.9
  and 2.12.
- Not designed here: the block protocol itself, the circuit relay, DCUtR and AutoNAT, the gateway fetch of
  [ADR 0014](0014-identity-record-transport.md), and the relay hop that hides the address of a reader.
- Date: 2026-12-27

## 1. Context

Bulk data moves over direct connections between nodes. Two nodes behind home routers often cannot open one, even with
hole punching (DCUtR). The circuit relay could carry the bytes, but it is for signalling only: bulk data through it is
what made the old system slow, and its operator can be anybody. So a third node of the same network, one that both can
reach, passes the bytes on.

Words used below:

| Word | Meaning |
|---|---|
| requester | the node that wants data and opens the path |
| target | the node that holds the data |
| forwarder | the node in the middle |
| hop | one of the two direct connections: requester to forwarder, forwarder to target |
| forwarded path | one stream on each hop, joined at the forwarder, with one end-to-end channel inside |
| inner channel | the TLS session between requester and target that runs inside the forwarded path |
| inner protocol | the one data-plane protocol that the inner channel carries |

What the code has today, and what each rule below can hold on to:

| Fact | Where |
|---|---|
| The TLS upgrade takes any byte stream, not only a socket, and returns the `PeerId` that the certificate proves. It offers X25519MLKEM768 only, writes no key log and keeps no ticket. It takes no expected `PeerId`, so the caller compares. | `vendor/libp2p-tls/src/upgrade.rs`, `vendor/libp2p-tls/PIGEON-PATCH.md` |
| `yamux` counts the streams of both directions together and ends the connection at one stream too many. A stream gets a window of 256 KiB; the most it can make a node hold is `H` = 801 312 bytes. | `crates/net/src/transport.rs`, ADR 0021 §2.14 |
| Connections are limited in total, per peer and per source prefix (IPv4 /32, IPv6 /56, /48 and /32). | `crates/node/src/connection_gate/` |
| A dial to a private, loopback or link-local address is refused on the public instance. | `check_dial`, `crates/net/src/dial_filter.rs` |
| A node of the public network proves 28 bits of work with 9 bytes; a check costs about 4.2 µs. | `pigeon_crypto::node_pow`, ADR 0034 |
| Each private network has a swarm, a key and a port of its own, and a gate that denies every connection it does not name. | `crates/node/src/private_network/` |
| The node opens a data-plane stream as a forwarder, and for a pull that its owner ordered ([ADR 0009](0009-data-plane.md) section 2.10), there over a direct connection or on a forwarded path. No AutoNAT runs. The circuit relay is built and off by default, a node that nobody can reach asks up to 3 for a place, and two nodes that meet through a relay try to connect directly (DCUtR, built). | `crates/node/src/node/swarm.rs`, `crates/node/src/punch.rs`, `crates/node/src/forwarding/`, `crates/node/src/objects/` |

## 2. Decision

The requester opens a stream to the forwarder and names the target. The forwarder opens a stream to the target on a
connection that the target already holds, joins the two streams and copies bytes. Inside, requester and target run the
libp2p TLS handshake with each other, prove who they are, and speak one data-plane protocol.

```text
requester ===== hop 1: TLS ===== forwarder ===== hop 2: TLS ===== target
    |------------- inner channel: TLS, X25519MLKEM768 -------------|
    |                    one inner protocol                        |
```

A forwarded path is **not** a libp2p connection. The swarm never sees it: no multistream-select, no `yamux`, no
`identify` runs in it, and no other protocol can be opened on it. So the rule that the circuit relay carries signalling
only, and the rule that no bulk stream opens on a `/p2p-circuit` connection, stay as they are. A forwarded path runs
only over direct connections, and its bytes count in counters of their own.

### 2.1 (a) When a node falls back, and to which forwarder

**When.** The requester tries the direct way first: one round of dials to the direct addresses of the target, 5 s, then
one round of DCUtR, 10 s. These are one and two times the handshake timeout of the node. It falls back as soon as both
have failed. A target that gives no direct address skips the first part. A private instance has no DCUtR, so it falls
back after 5 s. The result is kept for 10 minutes, so the next ranges do not wait again; then the direct way is tried
again beside the running paths. A direct connection to the target clears the result at once. At most 256 results are
kept, and the oldest leaves first. The round of DCUtR has a result of its own for each relayed connection, and a
requester waits for that result or for the 10 s, whichever comes first.

**Who.** The target chooses its forwarders, and the requester uses one of them:

- *Public network.* A node that nobody can reach publishes circuit addresses,
  `<address of a relay>/p2p/<relay>/p2p-circuit/p2p/<target>`, in its signed addresses. The node named there as relay is
  the candidate, and the requester has usually dialed it already for DCUtR. Nothing new is looked up or announced.
- *Private network.* It has no circuit relay. The candidates are the members to which the requester holds a connection.

The requester takes at most 3 candidates on the public network and at most 8 on a private one, the most peers that a
private network lists, in random order. It skips one whose address is not an IP address with `/tcp/<port>` or
`/udp/<port>/quic-v1`, one that `check_dial` refuses, and a second one in the same IPv4 /16 or IPv6 /32, where an IPv4
address behind NAT64 counts as that IPv4 address. Each dial is pinned to the `PeerId` of the relay in the circuit address. Each try, from its dial
to the opening frame of section 2.4, has 10 s. So at the default handshake timeout a requester has an open path, or
knows that there is none, at the latest 45 s after it began on the public network (15 + 3 × 10) and 85 s on a private
one (5 + 8 × 10), when no forwarder stalls a path that it opened. The timeout of a range in the block protocol starts
when a path or a connection is open. A hostile forwarder can let a path open and then stall it, so each one can cost its
10 s and one range timeout more.

**The links of a target.** A target takes paths only over its *links*. A link is one connection, not a
`PeerId`: a path that arrives on another connection of the same peer is refused.

- *Public network.* A link is the connection on which the target holds a live relay reservation. A node that nobody can
  reach has up to 3 of them, in different IPv4 /16 or IPv6 /32 groups. The relay work decides when a node asks for a
  reservation. The reservation keeps the connection open at both ends, and the reservation cap of the relay bounds how
  many there are, so forwarding has no rule of its own for either. It also means that a node forwards on the public
  network only when its relay server is on.
- *Private network.* A link is a connection that the target dialed to a peer that its owner listed. Both ends leave it
  out of the idle timeout, at most 8 for each network. The forwarder cannot see who listed it. It gives these places
  first to the peers that it lists itself and the rest to other nodes that dialed it, in the order in which they came.
  So nodes that hold the network key can take the rest, and the link of an honest target that the forwarder does not
  list then closes when it is idle, until the target dials again. This is open until the membership gate (milestone M3),
  so two nodes that need the link list each other.

The target asks each link once with a request that names itself: one that does not forward answers "forwarding off", and
any other code of section 2.4 means that it does. A forwarder with room answers "not allowed", a full one "busy" before
it reads the name. It prefers relays that forward.

A node that only has IPv6 cannot reach one that only listens on IPv4, which is the default. It takes another holder: an
address family is no reason to keep links, or nearly every node would take paths from strangers.

**What a Sybil forwarder can steer.** An attacker has to be picked by the target first. On the public network a node
that everybody can reach has no link and takes no path at all. On a private network every node that lists peers has
links, reachable or not, because it dials them all and nothing there tells it whether others can reach it; rows 18, 19
and 22 of section 3 bound what comes over them. A forwarder that was picked can refuse, stop, slow down and watch. It
cannot read, change or make up a byte, and it cannot choose another target. If all 3 forwarders of a target are hostile,
nobody gets data from that target; the object then comes from another holder, or not at all (section 2.9).

### 2.2 (b) Who may forward

- **Only a node of the same libp2p instance.** Requester, forwarder and target are three peers of one swarm. The
  forwarder looks for the target in the connection table of the swarm in which the request arrived, and in no other.
- **Public network:** requester, forwarder and target are of the node class of ADR 0034. A client is never requester,
  forwarder or target; its connection does not offer the protocol.
- **Private network:** with the membership gate (milestone M3), requester, forwarder and target must all be in `M(net)`.
  Before that, nothing in the code refuses it: a node that has a sealed file of the network key, and the switch on,
  would forward for everybody who holds the key. What bounds it is that nothing shipped makes such a file
  ([ADR 0031 §5.8](0031-node-key-at-rest.md#58-the-pnet-key-in-the-harness-and-the-container)). Only the end-to-end
  tests put one in place, with a test key, and they run the release build. So the work that first gives an operator a
  key file comes after the membership gate, or it keeps forwarding refused on private networks.
- **The operator decides.** `--member-forwarding <BOOL>` (`PIGEON_MEMBER_FORWARDING`) turns the forwarder role on.
  Using a forwarder, and being reached through one, need no switch.

**The default is off**, for the reason that keeps QUIC off: nobody has measured what a distributed attack costs a node
that offers this. The cost of that default is real. Until enough operators turn it on, two nodes behind
routers that DCUtR cannot connect get no data from each other, and the user sees `ObjectUnavailable`. The distributed
denial-of-service run of milestone M5 is the earliest point to change the default.

### 2.3 (c) The construction

1. Requester and forwarder have a direct connection. The requester opens a stream with the protocol
   `/pigeon/member-forwarding/1` and sends a *request* frame.
2. The forwarder checks it (section 2.6), opens a stream with the same protocol to the target and sends a *delivery*
   frame. The target checks it and answers. The forwarder answers the requester.
3. From then on the forwarder copies bytes in both directions, in order, and understands none of them.
4. Requester (TLS client) and target (TLS server) run the libp2p TLS handshake on the joined stream, each with the node
   key of this instance. It is the same configuration as on a TCP connection.
5. **The requester compares the proven `PeerId` with the target it asked for** and closes the path if they differ,
   before it sends one byte more. The target compares the proven `PeerId` with the requester that the delivery frame
   named, and closes if they differ. Both also check the proven key for its canonical form and small order, with the
   checks of [ADR 0034 §2.4](0034-node-peerid-proof-of-work.md#24-d-where-the-proof-travels-and-when-a-peer-checks-it),
   on private networks too: for a key of small order the handshake proves nothing.
6. Both send the opening frame of section 2.4. The requester sends no byte of the inner protocol before it has checked
   the frame of the target. Then the inner protocol runs, with one request after the other on the same path, so a
   transfer pays for the handshake once per path and not once per range.

The forwarder can cut the stream at any point. TLS shows it: a stream that ends without the closing alert is an error,
and what came before counts only as far as the block protocol has verified it.

The TLS configuration is made in the function that builds the swarm, from the same borrow of the node key that the
transport gets. It keeps a certificate and its short-lived key, not the node key, so
[ADR 0031 §5.5](0031-node-key-at-rest.md#55-the-libp2p-boundary) stands: there is no second copy of the seed.

### 2.4 (d) The wire format

Protocol id: `/pigeon/member-forwarding/1`. A change of meaning is a new id (ADR 0012, row V24).

**The frame that opens each hop**, exactly 40 bytes, for both kinds:

| Offset | Length | Field | Rule |
|---|---|---|---|
| 0 | 1 | kind | `0x01` request (to the forwarder), `0x02` delivery (to the target) |
| 1 | 1 | inner protocol | a value of the closed list of section 2.12; `0x01` is the block protocol, everything else is refused |
| 2 | 38 | `PeerId` | in a request the target, in a delivery the requester. The identity multihash of an Ed25519 key: `00 24 08 01 12 20`, then 32 bytes. Decoded and encoded again it must give the same bytes |

The length is fixed, so the reader takes 40 bytes and never a length from the peer. It gives up after 5 s,
the handshake timeout. A request that carries an address does not exist: there is no field for one.

**The answer**, one byte. The target answers the forwarder with `0x00` or `0x06` only.

| Code | Name | Meaning |
|---|---|---|
| `0x00` | ok | the next byte belongs to the inner channel |
| `0x01` | forwarding off | the operator switch is off |
| `0x02` | malformed | wrong kind, or a `PeerId` that is not canonical |
| `0x03` | protocol not allowed | the inner protocol is not in the closed list |
| `0x04` | busy | a limit of the forwarder that concerns the requester or the forwarder as a whole |
| `0x05` | not allowed | the target is the requester or the forwarder |
| `0x06` | target unavailable | the target is unknown, not connected, does not take paths from this forwarder, is at a limit, or refused |

The last code covers every reason that concerns the target, so a refusal does not say which one it was. **A success
does say something:** the target is online and linked to this forwarder. The target publishes that link itself in its
circuit addresses, so on the public network this is no news. The time of the answer can tell a target that refused from
one that is not connected.

**The opening frame inside the inner channel**, first the requester, then the target:

| Offset | Length | Field | Rule |
|---|---|---|---|
| 0 | 1 | version | `0x01`, any other value closes the path |
| 1 | 1 | inner protocol (requester), status (target) | must equal the one of the delivery frame; status `0x00` is ok, any other value closes the path |
| 2 | 9 | node proof | public network only: the proof of ADR 0034 for the key that the TLS handshake proved. A private instance sends 2 bytes |

The kind of instance fixes the length, not the frame. The target sends its frame only after the proof of the requester
is good, as on a connection. This frame has three jobs. It keeps the version and the protocol inside authenticated
bytes (AG1, AG5), so the forwarder cannot swap them. It gives each end the proof of work of the other without trust in
the forwarder. And it separates a forwarded path from a connection: the TLS handshake of the two is the same, so a
hostile forwarder could try to join a forwarded path at one end with an ordinary listener or dialer at the other. An
ordinary connection starts with the header of multistream-select, whose first byte is `0x13`; here it is `0x01`. Each
side refuses the first byte of the other. This is read from the two formats and tested in both
directions.

### 2.5 (e) What the forwarder may do with a request

- It opens **one stream on a connection that is already there**. It never dials for a request, so a request cannot make
  it look up a peer or send a packet to an address that somebody chose. This is stricter than allowing a dial to
  addresses from `identify`.
- That connection is **a link of the target** (section 2.1): direct and in the same swarm; on the public network of the
  node class and with a live reservation, on a private one dialed by the target. Forwarder and target each check it on
  their own side. Another connection of the same peer does not count, and neither does a dial that the target made for
  another reason.
- The request arrived on a direct connection. On a `/p2p-circuit` connection the protocol is not offered.
- It never joins two instances (section 2.2). A node in two networks gives no path from one to the other.

This is what lets a node decide who may bring it strangers. Without it, any node that connects to a target, or that gets
the target to connect once, could deliver paths to it.

### 2.6 (f) Limits

**A path counts from the moment its stream is negotiated until it ends**, at the forwarder and at the target. So a
stream that never sends its 40 bytes takes a place of forwarding and not one of the block protocol.

The forwarder checks in this order: the switch; the paths of the source prefix and in all; the request rate; the daily
bytes; then it reads the 40 bytes and checks their form; the inner protocol is in the closed list; the target is neither
end of hop 1; the link to the target; the paths of the target, and those of this source prefix to it. Only then does it
open the second stream. The target checks, before it answers and so before any handshake: this connection is one of its
links, and if not it refuses without reading; the paths of this link; the delivery rate of the link; then it reads the
40 bytes and checks their form; the inner protocol; the paths that the named requester already holds; the place kept for
listed peers.

The name in a delivery frame is a claim of the forwarder. The target uses it only to refuse early: a requester fills its
own share only with paths whose handshake proved its `PeerId`, and the target checks the share once more at that moment.
So a hostile forwarder cannot use up the share of an honest requester by naming it.

One path of each link is kept for the peers that the operator lists (`--peer`, `--private-peer`), as connection slots
are kept for them today. Before the handshake the named `PeerId` decides, after it the proven one.

Section 3 has every limit with its number. Five rules hold them together:

- **Streams.** A forwarded path is one bulk stream on each hop. It counts in the number of bulk streams that a
  connection may hold and in the cap on pending bulk streams of the node, both of which the bulk-stream work sets. On
  the public network forwarding holds at most 16 + 12 = 28 places of that cap (rows 8 and 19), and the cap has to be
  sized with that. Forwarding adds nothing to the stream limit of a connection (13 today): each further stream on every
  one of 118 connections would cost up to 118 × 801 312 bytes = 90 MiB in the worst case of threat model section 2.9.
  When a hop has no stream left, the answer is "busy" for hop 1 and "target unavailable" for hop 2. The forwarder never
  opens a stream over the limit, because that would end the connection.
- **Memory.** The forwarder keeps one buffer of 64 KiB per direction and reads from one hop only what the other has room
  for, so a slow reader slows the sender down. The buffers are the only new memory at the forwarder. The windows of the
  two streams, at most 2 × 801 312 bytes, belong to the bulk streams and are counted there. With them a path costs the
  forwarder at most 1 733 696 bytes, 1.65 MiB.
- **Source prefixes.** At the forwarder the requester has a real address, and its prefix counts, by the levels that the
  node has already: IPv4 /32 or IPv6 /56, the same cap for a /48, and four times the cap, at most half of the total, for
  an IPv6 /32. The target sees only the address of the forwarder, so it charges no source prefix. It counts by link and
  by proven `PeerId`.
- **Tables.** What the node keeps for each prefix is bounded. The request rate uses the store of kept buckets and its
  rule that a dropped entry is no reset (threat model section 2.9). The daily bytes have at most 4 096 entries, and the
  one that has used the fewest bytes leaves first, which gives back at most 10 GiB / 4 096 = 2.5 MiB.
- **Connections.** A forwarded path is not a connection: it takes no slot of the connection limits. The two hops did.

What the block protocol grants to a peer is charged to the requester that the inner channel proves, never to the
forwarder.

### 2.7 (g) Loops

One hop only. The closed list of inner protocols does not contain forwarding, and a path is not a connection on which it
could be offered, so nobody can ask for a second hop inside a path. Two hostile or confused forwarders cannot chain
either: the second one would name the first one as requester, and the target would find another `PeerId` in the
handshake and close. A request that names the requester or the forwarder as target is refused.

### 2.8 (h) Post-quantum status

| Part | Key exchange | Authentication |
|---|---|---|
| Hop over TCP | X25519MLKEM768 only | classical (ADR 0012 R5) |
| Hop over QUIC, where it is on | X25519MLKEM768 only | classical |
| Inner channel | X25519MLKEM768 only, the same configuration; no other group and no Noise is accepted | classical |

A recording of either hop, also one made by the forwarder, stays closed to a later quantum computer. Classical
authentication is residual R5 of ADR 0012 with its closers: the ML-DSA-87 node key for private networks (milestone M3),
the crypto-agility review for the rest (before Gate M5). The inner channel uses the TLS configuration of the
connections, so it gets the first of these by the same change.

**No `pnet` inside.** On a private network both hops run under `pnet`. The inner channel does not add a third layer. It
would prove that the requester holds the network key, but the forwarder holds that key as well and can lend it to
anybody. So it stops no attacker, costs one more encryption of every byte and needs a second place that keeps the key.
The consequence: the target trusts the forwarder that the requester holds the network key. The membership gate
(milestone M3), which looks at the proven `PeerId` of the requester, ends that trust.

### 2.9 (i) Failure

**The normal end of a path is no failure.** A path ends after 64 MiB or 10 minutes, and a transfer may need several. A
path that delivered at least one whole range, or everything that was still missing, did its work, and the requester asks
the same forwarder for the next one, inside the request rate of section 3.

A try fails when the forwarder refuses, when it times out, when the inner handshake fails, or when the path ends with
less than that. The requester then drops this forwarder for this object, and the missing ranges go to another holder or
to the next forwarder, inside the retry limit of the block protocol. A block that fails verification is the fault of the
target, because the forwarder cannot change a byte inside TLS without breaking the session: the requester drops the
target for this object. When nobody is left, the result is the typed `ObjectUnavailable` of
[ADR 0033 §2.6](0033-swarm-placement-capacity-and-loss.md#26-rule-e-loss-handling-and-objectunavailable).

There is no fallback to the circuit relay, and every wait has a limit, so no request hangs. A path closes when either
hop closes, when it is idle, when it is too old, when it has moved its bytes or when the daily bytes run out. The
forwarder sees that a hop closed when it reads from it or writes to it. While the other hop takes nothing it does
neither, and then the idle time ends the path. Idle means
something else at each place: at the forwarder, no byte for 30 s; at the target, no finished block for 30 s, or no
finished answer of a reconciliation. The requester does not wait for either: it ends a silent path at the timeout of the
range that it asked for, and that is a failed try unless the path had done its work.

### 2.10 (j) The gates at each end

A forwarded path does not pass the connection gates by itself, because the swarm sees no new connection. So each end
asks its gate explicitly, through an entry point for forwarded paths that takes the peer at the other end and the
forwarder:

| Instance | Requester asks before its request and after the handshake | Target asks at the delivery and after the handshake |
|---|---|---|
| Public network | forwarder of the node class; target proven, with a good node proof | the same for the forwarder and the requester |
| Private network, deny gate | only that hop 1 passed the gate, which means the network key and a plain TCP address. The deny gate knows no members, so it cannot judge the target (section 2.2) | the same for hop 2 and the requester |
| Private network, membership gate (M3) | forwarder and target in `M(net)` | forwarder and requester in `M(net)` |

No byte of the inner protocol is handled before both answers are yes. The check that the forwarder makes comes on top
and replaces neither. The address rules of the gate do not change: a forwarded path has no address, and a `/p2p-circuit`
address is still refused first. With the membership gate, each end checks its open paths again when the generation of
the governance log changes and when the earliest certificate expires, and closes those in which one of the three is no
longer a member. The forwarder does the same for the paths it carries.

### 2.11 (k) Counters

Two lines in the node status, both a decimal number:

- `forwarded_bytes`: the bytes that this node copied for others. A byte counts once, when it is written to the second
  hop, for both directions together. It counts what the forwarder carries, so TLS records and handshakes are in it.
- `forwarding_refused`: the requests that this node refused because the switch is off.

They are apart from the counters of the circuit relay, so a test can show that a file went through a member and not
through a relay. The status file has about 170 bytes today and may have 1 024; the two lines need at most 77 more, with
20 digits each. They hold no `PeerId` and no address.

### 2.12 (l) Which protocols are forwarded

| Data-plane protocol | Forwarded | The work that wires it, or the reason |
|---|---|---|
| Block protocol (ranges of an object) | **yes**, `0x01` | The build work of member-node forwarding, milestone M2.3. This is the traffic that forwarding exists for. |
| Reconciliation of a swarm (which objects do I lack?) | **yes**, a new value of the list when it is built | The reconciliation work, milestone M2.5. Without it a node behind a router never learns what it lacks, and the block protocol has nothing to ask for. It moves little data. |
| Replication of mailbox registrations and write keys | **no** | The operator lists the nodes of such a pair with their addresses, and one of the two has to be reachable for clients anyway. A pair that cannot connect catches up through reconciliation, so a rotated write key reaches the second node later. |
| Placement: sending a replica to its holders | **no** | A replica behind a forwarder is lost with the forwarder, so two copies would share one failure. Placement picks nodes that can be reached directly. |
| Storage challenge of ADR 0033 | **no** | The answer has a deadline that tells a local disk from a remote copy. A second hop would blur it. |
| Mailbox, directory, notices | **no** | They are for clients, and a client is never an end of a path. |

## 3. Values

*Derived* means computed from another value: no bound and no option of its own. `HT` is the handshake timeout of the
node, `--handshake-timeout-secs`, 5 s, from 2 to 10. *By levels* is the rule for source prefixes of section 2.6. A
default and its bounds hold for each instance. "Attacker" says what somebody gains at the default. There is no row 20.

| # | Limit | Default | Bounds | Where it comes from | Attacker, at this value |
|---|---|---|---|---|---|
| **Fallback, at the requester** | | | | | |
| 1 | Direct dial round before the fallback | 5 s | derived, `HT` | one handshake | a target can make a requester wait this long once per 10 min |
| 2 | DCUtR round | 10 s | derived, 2 × `HT` | one handshake for each side | the same, 10 s |
| 3 | Time for which "not directly reachable" is kept | 10 min, 256 entries | 1 to 60 min | equal to the life of a path (row 12) | after a short outage a pair stays on a forwarder for 10 min, or until a direct connection |
| 4 | Forwarders tried per target | 3 public, 8 private | none | row 5; the most peers of a private network | 3 dials to addresses that a target chose, each filtered by `check_dial` and pinned to a `PeerId` |
| 5 | Links of a target | 3; on a private network the listed peers, at most 8 | 1 to 8 | one may fail and one may be hostile | who is picked 3 times cuts the node off |
| 6 | Time for one try | 10 s | derived, 2 × `HT` | rows 7 and 21 | 3 hostile forwarders that stall after the opening frames delay an answer by 30 s and three range timeouts |
| 26 | Own paths at once | 12, at most 2 per target and one per forwarder | none | the same memory as row 19, 2.44 MiB | none |
| **At the forwarder** | | | | | |
| 7 | Time to read the 40 bytes, and for the target to answer | 5 s | derived, `HT` | one handshake | one place of row 9 for 5 s |
| 8 | Paths in all | 16 public, 4 for each private network | 1 to 128 | memory: 16 × 128 KiB of buffers = 2 MiB, and 0.5 MiB for each private network | 8 IPv4 addresses and 4 targets of his own fill the public 16 with almost no traffic |
| 9 | Paths per source prefix, by levels | 2 public, 1 private; for an IPv6 /32 it is 8 and 2 | derived, row 8 / 8, at least 1 | the share that a prefix has of the connections. A `PeerId` is cheap, so it has no limit here | an eighth of the forwarder |
| 10 | Paths per target | 4 | 1 to 32, never more than the bulk streams of one connection | 4 streams per peer, as in the measurements behind ADR 0009 | see row 24 |
| 24 | Paths per source prefix and target, by levels | 1; for an IPv6 /32 it is 2 | 1 to 8 | two paths to one target go through two forwarders | a quarter of a link |
| 11 | Bytes per path, both directions | 64 MiB | 8 MiB to 1 GiB, at most row 15 / 8 | 15 ranges of 4 MiB and the overhead of TLS. In a path of 4 MiB a full range would never fit | none; a longer transfer opens a new path |
| 12 | Life of a path | 10 min | 1 to 60 min | 64 MiB in 600 s need 0.89 Mbit/s, a slow home upload | holds a path for 10 min |
| 13 | Idle time of a path (at the target: no finished block) | 30 s | 10 to 120 s | the request timeout of the node | with a target of his own, one byte every 30 s. With an honest target, one block every 30 s: 70 kbit/s with blocks of 256 KiB and 17.5 kbit/s with blocks of 64 KiB, and an object that the target has |
| 14 | Buffer per direction | 64 KiB | constant | four TLS records; the window of a hop already holds 256 KiB | in row 8 |
| 15 | Bytes per 24 h, a bucket that refills steadily | 10 GiB in all, an eighth of it (1.25 GiB) per source prefix, by levels | 1 GiB to 1 TiB; the share is derived | 10 GiB a day is 0.99 Mbit/s in and the same out, on average | 8 prefixes use up the day; it costs them 10 GiB of traffic |
| 16 | Requests per source prefix, by levels | burst 8, then 6 a minute | burst 1 to 64, 1 to 60 a minute | 60 in 10 min, where a path of row 12 needs one | 6 lookups a minute in a table in memory |
| **At the target** | | | | | |
| 17 | Paths per proven requester | 2 | 1 to 8 | row 26 | a sixth of the paths of a node |
| 18 | Paths per link | 4 | 1 to 32 | row 10 seen from the other side | a hostile forwarder holds its own link and no other |
| 25 | Paths of each link kept for listed peers | 1 | derived; 0 when the list is empty or row 18 is 1 | the slots that the node keeps for `--peer` | strangers get 3 of 4 |
| 19 | Paths in all | 12 public, up to 32 private | derived, row 18 × links | a smaller number would let one link starve the others. Memory of a TLS session: 64 KiB to send, 16 KiB received, a message of 64 KiB and a certificate of 64 KiB = 208 KiB; 12 × 208 KiB = 2.44 MiB, 32 × 208 KiB = 6.5 MiB | residual F2 |
| 21 | Time for the inner handshake and the opening frame | 5 s | derived, `HT` | one handshake | one place of row 18 for 5 s |
| 22 | Deliveries per link | burst 64, then 60 a minute | burst 8 to 256, 6 to 600 a minute | ten times row 16, so ten source prefixes are needed to empty it | 3 links: 3 TLS handshakes a second. One costs as much as on a TCP connection, for which the node has no rate at all (threat model 2.9) |
| **Switch** | | | | | |
| 23 | `--member-forwarding` | off | on, off | section 2.2 | with `on`: rows 8 and 15 |

The operator gets options for rows 8, 15 and 23. The other rows with bounds are fields of one validated type.

**The daily bytes** are charged while they are copied, and a path closes when they reach zero. A check at the start only
would let 16 paths pass the limit by 1 GiB. They are a bucket, in all and for each source prefix: it starts full, holds
the bytes of one day and refills at that amount per 24 h, all the time and not at a fixed hour. So the long-term average
is 10 GiB a day, and the most in any 24 h is a full bucket and what refills meanwhile, 20 GiB. A window that starts
again at a fixed hour has the same worst day, but lets those 20 GiB pass within minutes around the hour. The buckets
live in memory, so a restart fills them again. Each instance has its own, because a shared budget would let one network
see the use of another. The node guide names the sum over all instances.

**Memory in all**, without the windows of the streams: 2 + 2.44 + 2.44 = 6.9 MiB for the public instance and at most
0.5 + 6.5 + 2.44 = 9.4 MiB for each private network.

**How fast is it?** A stream moves at most its window in one round trip, so a path is limited by the
slower hop: at 50 ms, 256 KiB / 0.05 s = 5 MiB/s, about 42 Mbit/s. A requester gets one path to a target through each
forwarder and at most two in all, so twice that needs two forwarders. The work of the
processors is not the limit. Measured on 2026-12-28 on one Ryzen 7 7800X3D, optimized build, TCP over loopback, all
nodes in one process: 1 GiB moved in 5 rounds at 594 to 678 MiB/s through a forwarder and at 806 to 1765 MiB/s directly,
and one inner handshake took 0.82 ms for both ends together (median of 500). Each hop was a TLS connection without
`yamux` and without network delay, so this is what the encryption and the copying cost and not the speed between two
homes, which is not measured.

## 4. Security

### 4.1 Checklist

| Question | Answer |
|---|---|
| Cost before rejection, forwarder | A stream, table lookups and, when no limit refuses first, 40 bytes; no signature check, no dial, no disk. The source prefix must have a connection first, with its limits, and on the public network a node proof. A stream that sends nothing takes a place of forwarding, not of the block protocol. Rows 7, 8, 9 and 16. |
| Cost before rejection, target | A stream, 40 bytes and lookups for what a limit refuses. What passes costs one TLS handshake, then about 4.2 µs for the node proof. Rows 18, 21 and 22 bound it for each link, and only a forwarder that the target picked can cause it. |
| Bypass through another transport | None by construction: a path runs inside streams of existing connections, whatever carries them, and the inner channel is the same over TCP and QUIC. |
| Bypass through the circuit relay | The protocol is not offered on a `/p2p-circuit` connection, in or out, at any of the three nodes. If a path fails, nothing falls back to the relay. |
| Bypass on the outbound side | The requester asks its gate about the forwarder before the request and about the target after the handshake (section 2.10). It compares the proven `PeerId` itself, because the TLS configuration does not. |
| A node in two networks | The forwarder looks up the target only in the swarm of the request. Limits and budgets are per instance. |
| Revocation and expiry | Membership gate: each of the three nodes closes its paths at a new generation and when the earliest certificate expires. A path lives 10 min by default and 60 min at most. Before the gate exists, a removed node leaves a private network only with a new network key, and nothing in the code refuses forwarding there; what bounds it is that nothing shipped makes a key file (section 2.2). |
| Bootstrap and stale state | A forwarder with an old governance log may accept a node that was removed: the target refuses it with its own log. It may refuse a new member: that member takes another forwarder. A target with an old log accepts what it would accept on a direct connection; forwarding adds nothing. The kept result of row 3 can only cost speed. Nothing is stored on disk. |
| Secrets in environment, disk, logs | The path uses the node key through the TLS configuration of the swarm and makes no copy. Forwarded bytes are never written to disk. Counters hold numbers only. A log line names no `PeerId` of a path above the debug level. No environment variable changes the inner channel; the key log is removed from the TLS copy. |
| Canonical form | Fixed lengths, closed lists of values and one encoding of a `PeerId`. Both ends check the proven key for canonical form and small order, on every network. Nothing of the frames is signed or hashed. |
| Version and downgrade | The protocol id is negotiated inside hop 1 and hop 2, and the version of the path is checked again inside the inner channel (AG1, AG5). There is one version and one TLS group. |
| Replay | Every path has a fresh TLS handshake, with no ticket and no early data. A recorded frame opens at most a path in which the handshake fails. |
| Reflection and amplification | A request of 40 bytes makes the forwarder send 40 bytes to a node that dialed it. Copied bytes go out once for each byte in. |
| Forced fallback | Whoever blocks the direct way between two nodes pushes them to a forwarder. He gains what section 4.2 lists for a forwarder, and only if the target picked him as one. |

### 4.2 What each one learns

The forwarder learns both `PeerId`s, both addresses, the inner protocol, and the time, size and direction of the
traffic; from the sizes it may guess the size of the object. This is what a forwarder sees by design: who talks to whom,
as ids of nodes and not of accounts. It learns no key hash, no content and no account. The
target learns the `PeerId` of the requester but not its address. The requester learns that the target is linked to this
forwarder. Threat model section 2.1 has the row.

### 4.3 Residuals

**F1. The forwarding of a node can be filled.**
- *Attacker:* somebody with 8 IPv4 addresses (or 8 IPv6 /48s in 2 /32s) and 4 nodes of his own fills the 16 public paths
  of a forwarder and keeps them with one byte every 30 s. The same 8 addresses can do it at every forwarder at once, so
  another forwarder is no way out. With 8 prefixes he also uses up the 10 GiB of a day.
- *Bound today:* the switch is off by default. The damage stays in forwarding: 2 MiB of buffers, at most 28 places among
  the pending bulk streams, 10 GiB in and out a day on average and 20 GiB in the worst 24 h. The same 8 addresses can hold all 118 connection slots of a node today (threat model section 2.9), so this
  adds no cheaper attack. Availability only.
- *Closes it:* the distributed denial-of-service run of milestone M5, which measures it before the default can change.
  No work closes the general case: addresses are cheap.

**F2. The forwarded paths of a target can be taken.**
- *Attacker:* on the public network, 3 IPv4 addresses (or 3 IPv6 /48s in 2 /32s) and 5 `PeerId`s with a valid proof (95
  s of one core, or 60 ms of an RTX 4090) take the 9 paths that are open to strangers. When the node lists no peer, 4
  addresses and 6 `PeerId`s take all 12. Without a finished handshake it takes more addresses and fewer `PeerId`s: a
  path that stalls holds its place for 5 s, one address may open 6 a minute at a forwarder and so holds a place half of
  the time, so 6 addresses hold the 9 paths, with 2 `PeerId`s for their connections. On a private network a target with
  8 links has 24 paths for strangers, reachable or not: 3 addresses and 12 `PeerId`s take them, and no node proof is
  asked there. The nodes that need a forwarder then get nothing from it.
- *Bound today:* a target keeps one path of each link for the listed peers, and a path ends after
  10 minutes. Requesters that reach the target directly are not affected, and other holders have the object. Availability
  only.
- *Closes it:* placement (milestone M2.5), which never picks a holder that it cannot reach directly, so no object
  depends on such a node. On a private network the membership gate (milestone M3), because only members can ask. On the
  public network the distributed denial-of-service run of milestone M5, which measures it.

**F3. Hostile forwarders cut a node off.**
- *Attacker:* whoever runs the 3 forwarders that a target picked drops its traffic.
- *Bound today:* the target picks them itself, in different address groups; every refusal ends in another holder or in
  `ObjectUnavailable`.
- *Closes it:* placement (milestone M2.5), as in F2. On a private network also the membership gate (milestone M3): the
  forwarders are members.

**F4. On a private network the target trusts the forwarder for the network key.**
- *Attacker:* a node that holds the network key forwards for one that does not.
- *Bound today:* nothing shipped makes a key file, so no operator can run a private instance (section 2.2). Nothing in
  the code refuses it. Who holds the key can pass it on in any case.
- *Closes it:* the membership gate (milestone M3), which judges the proven `PeerId` of the requester at the target. The
  work that first gives an operator a key file comes after it, or keeps forwarding refused on private networks.

**F5. Transport authentication is classical.** As R5 of ADR 0012, with its bound and its closers (section 2.8).

## 5. Consequences

What it gives: two nodes that cannot connect still exchange objects, the node in the middle learns no content, and the
serving node still knows whom it serves.

What it costs, said plainly:

- Every byte crosses the link of the forwarder twice, in and out, and is encrypted twice. It is the most expensive way
  to move a block, so it is the last one.
- A new path takes the round trips of two requests and one TLS handshake across both hops before the first block.
- The forwarder gives bandwidth and gets nothing back.
- With the switch off by default, the gap it closes stays open where nobody turns it on.
- Twenty-four limits and a switch for one feature. Many are derived or repeat a value that the node has already, and the
  operator sees three.
- A requester gets one path to a target through one forwarder. A faster transfer needs a second forwarder.

What the build work has to respect:

- Frames, limits, the joiner and the TLS step live in `crates/net`; the lookup in the connection table, the switch, the
  gate entry points and the status lines live in `crates/node` (ADR 0004). No new dependency.
- The bulk-stream work decides how many bulk streams a connection holds. It needs room for at least 4 on a hop, and its
  cap on pending streams needs room for the 28 of section 2.6. The windows of forwarded paths are in its memory sum.
- The block protocol sends several requests on one path and takes 64 MiB as the end of a path, not of a transfer
  (section 2.9): a file of 100 MiB with one forwarder needs two paths, one after the other.
- The relay work keeps its rules. It decides when a node asks for a reservation, and the node prefers relays that
  forward.
- The work that first gives an operator a file with a network key comes after the membership gate, or keeps forwarding
  refused on private networks.
- Before a private instance speaks the first protocol besides `identify`, its listener keeps handshake slots for listed
  peers (threat model section 2.9). Forwarding there comes after that.
- Tests that are needed: a forwarder that swaps the protocol, the requester or the target; one that joins a path to an
  ordinary listener and to an ordinary dialer; one that cuts the stream; a target in another instance of the forwarder;
  each limit at its value and one above; a stream that never sends its 40 bytes; a delivery on a connection that is no
  link; a transfer over several paths of one forwarder; a slow reader that holds the memory of row 8; and no byte on the
  relay counter.

## 6. Alternatives rejected

| Alternative | Why not |
|---|---|
| **Store-and-forward proxy:** the forwarder fetches the object and serves it | The serving node would see and charge the forwarder and not the requester, so its limits for each peer and its gate would judge the wrong node. The forwarder would keep objects on disk that no placement counts. It is simpler and it caches, but it gives up the end-to-end identity that the gates need. |
| **Circuit relay v2 with larger limits** | Relays do not have to be members, so data of a private network would leave it. The rule "signalling only" would become a matter of configuration, and a relayed connection would carry every protocol, not one. The circuit limits would have to grow from signalling to bulk for everybody. |
| **A stream splice with no channel inside** | The simplest of all: two joined streams. The forwarder could read, change and invent every byte, and the target would have only its word for who asks. Hashes protect the blocks, but not the request, the refusals or the identity. |
| **A whole libp2p connection inside the path** | It would reuse the swarm, the gates and `identify`. It also needs a transport of our own, a second `yamux` with its windows (up to 13 × `H` = 9.9 MiB for each path), and an address form that every gate has to know. It opens every protocol on the path, which the closed list avoids. |
| **A forwarder that dials the target** | A stranger could make a node dial. Whom the forwarder can dial, the requester can mostly dial as well, so there is little to gain. |
| **`pnet` inside the inner channel** | Section 2.8: it stops nobody and costs a layer. |
| **An own TLS protocol name (ALPN) for the inner channel** | It would tell a forwarded path from a connection inside the handshake. The first byte of the opening frame does that already, right after it (section 2.4), and the name would need a change of our copy of `libp2p-tls`. |
| **The forwarder in the opening frame** | It would let the target check the way of a path. The comparison of the requester (section 2.3, step 5) already refuses a chain, so the field would check nothing new. |

## 7. Open points

1. How many bulk streams a connection holds, and what that does to the memory of a node: the bulk-stream work, before
   the build of this ADR.
2. The speed of a path between two real networks is not measured. What a path costs the processors is (section 3).
3. The default of the switch: not before the distributed denial-of-service run of milestone M5.

## 8. Sources

- Code, at the time of writing: `crates/net/src/transport.rs`, `crates/net/src/dial_filter.rs`,
  `crates/net/src/budget.rs`, `crates/node/src/node/swarm.rs`, `crates/node/src/connection_gate/`,
  `crates/node/src/private_network/`, `crates/node/src/status.rs`, `vendor/libp2p-tls/`.
- The names of the switch and of the two counters: `e2e/flows/f25_large_file/run.sh`, the end-to-end flow that tests
  forwarding.
- Ranges of 4 MiB and 4 streams for each peer: the configuration measured for [ADR 0009](0009-data-plane.md), which
  that ADR names and does not decide.
- `H`: ADR 0021 section 2.14. The cost of a node proof: ADR 0034 section 4.1.
- The levels of a source prefix: `LevelCaps`, `crates/node/src/connection_gate/source_levels.rs`.
- The connection of a relay reservation stays open at both ends: read in the handlers of the relay server and the relay
  client in the `rust-libp2p` repository (`protocols/relay/src`, branch `master`, 2026-12-27). The relay work checks it
  again in the release that it pins.
- Every value of the table in section 3 is computed or decided, none is measured. The speed and the cost of a handshake
  below it are measured, with a program that is not kept.

## 9. Decision rows

| Topic | Decision |
|---|---|
| Member-node forwarding (decided on 2026-12-27) | Two nodes of one network that cannot reach each other move bulk data through a third node of the same libp2p instance: `/pigeon/member-forwarding/1`, one stream on each hop joined at the forwarder, and inside it the libp2p TLS of every node connection from end to end, with no `pnet` inside (sections 2.3, 2.4, 2.8). A target takes paths only over its links and the forwarder never dials (sections 2.1, 2.5). One hop, never through the circuit relay (sections 2.7, 2.9). The block protocol and the reconciliation of a swarm are forwarded, nothing else (section 2.12). The values are those of section 3 |
| `--member-forwarding` (decided on 2026-12-27) | Off by default. The distributed denial-of-service run of milestone M5 is the earliest point to change it (section 2.2) |

## 10. As built

| Part | Where |
|---|---|
| The three frames and the answer codes (section 2.4) | `crates/proto/src/member_forwarding.rs`, with their bytes written out in `member_forwarding/tests.rs` |
| Every value of section 3, checked as one type | `crates/net/src/forwarding/limits.rs`; the three options in `crates/node/src/config/member_forwarding.rs` |
| The hops and the joiner | `crates/net/src/forwarding/hop.rs`, `join.rs` |
| The inner channel: the TLS of the connections, the comparison of the proven `PeerId`, the opening frames (section 2.3) | `crates/net/src/forwarding/inner.rs` |
| The requester: what it keeps and which forwarders it takes (section 2.1), and a target behind its forwarders as one source of a download (section 2.9) | `crates/net/src/forwarding/requester.rs`, `path.rs` |
| The forwarder: its checks, its links, the bytes of the day, its loop | `crates/node/src/forwarding/admission.rs`, `links.rs`, `carrier.rs`; `crates/node/src/daily_bytes.rs` |
| The target: its links, its paths, the rate of deliveries (section 2.6) | `crates/node/src/forwarding/target.rs`; the task of a path, which serves the block protocol there, `arrivals.rs` |
| When a pull goes through a forwarder, and through which (section 2.1) | `crates/node/src/objects/behind.rs`; its dials and streams, `objects/links.rs`; its round of DCUtR, `crates/node/src/relay/circuit_dials.rs` |
| The gate of an end (section 2.10) | `crates/node/src/forwarding/ends.rs` |
| The forwarder, the target, the pulls and the served objects of one instance, wired once for the public network and a private one | `crates/node/src/data_plane.rs` |

How the text above is read where it leaves a choice:

- **One source for each target.** All forwarders of a target are one source of a download, with at most two streams. A
  forwarder that failed is not asked again for the same object. When every place is taken the source says so and is asked
  later; when no forwarder is left the target is out for the object.
- **A whole range** counts when its last block is verified. A path on which nothing was asked is no failed try: nothing
  was missing for it. A manifest that came counts too: a forwarder that brought it is put out at its first path for
  blocks on which no whole range came.
- **The time of the inner handshake** covers the opening frames. It runs inside the time of a try (row 6).
- **On a private network** an opening frame with a node proof is refused, and any key that proves something is taken: the
  gate there judges the connection of the hop (section 2.10).
- **The links of a private target** are the connections that the instance dialed. It keeps them open at its end with the
  switch in either position; the other end keeps them only when it forwards. The links of a public target need the
  reservations of a node at relays.

- **Hole punching** counts as failed at once where a node does not do it, as on a private network (row 2). A pull asks for
  one round, through the first named relay that it can connect to. The ten minutes between two circuits to one peer hold
  for it too, and inside them the round counts as failed at once. The bytes of the round are the only ones of a pull
  that go through a relay.
- **Which addresses.** The circuit addresses of a target are those that the owner gives with the order of the pull. No node
  looks up the signed addresses of another one for it.
- **The random order** is the order of one fresh nonce for each candidate, from the nonce source of the node (ADR 0013).
  Without a nonce no forwarder is asked.
- **One queue for both hops.** The swarm says on which connection a stream opened, not for which request. So the first hop
  of the own paths of a node and the second hop of the paths of others are asked for in one queue.
- **A request on a link.** The connection of a link can also carry requests to this node as a forwarder. The target reads
  the frame, gives its place back and hands the request to the forwarder.
- **A relayed connection** never carries a stream of a path, so a source behind one has no stream to give and must not be
  offered to a download.

Not built: the question of a target to its links whether they forward, and that it prefers relays that do (section 2.1). A
target behind relays that do not forward is reached only by hole punching. Nor is the direct way tried again beside
running paths: a pull asks for its ways once for the manifest and once for the blocks, and keeps a way through a
forwarder until that part ends.
