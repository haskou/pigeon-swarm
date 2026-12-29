<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0009 — Data plane: our own block protocol over rust-libp2p streams

- Status: **Accepted** (spike S7 verdict PASS WITH CONDITIONS). It applies the S7 fail path of ADR 0003 section 3.6 to
  private networks (section 2.4) and so amends ADR 0003. The performance shortfall of TCP under loss (section 3) is a
  known gap, not a pass. As decided on 2026-10-23 (ADR 0003 section 6): QUIC on a private network is optional per
  network, off by default, and turning it on shows a warning of what it reveals; the default "off" stands (2.4).
- Amended 2026-12-10: the block protocol also carries the holder probe `Have` and the 69-byte capacity challenge
  request with its 32-byte answer, each as a request kind of its own; their rules are sections 2.1 and 2.4 of
  [ADR 0033](0033-swarm-placement-capacity-and-loss.md) (Accepted, not built).
- Spec: the block protocol and the download from several nodes at once are section 2.9. The conditions are in section
  2.5, the E1 host rule and the other DoS limits in ADR 0003 section 3.3.1, and the QUIC switch and its default in ADR
  0003 section 3.6.
- Inputs: spike S7 report (not in the public tree; its section 5 is the proposal this ADR adopts), the membership gate
  (ADR 0003 section 3.3, not built yet), ADR 0003 section 3.3.1 (the residual), ADR 0003 section 3.6, spike S3 report
- Evidence: spike code `spikes/s7/` (throwaway, not in the public tree, never imported by a product crate), raw results
  `spikes/s7/results/`; reproduce command and cold time in section 6

## 1. Context

The design splits traffic into a control plane (libp2p) and a data plane for bulk data: files, history and
replication between the nodes of a swarm. It lists three candidates and leaves the choice to S7: a custom
protocol over rust-libp2p streams, iroh-blobs, and direct HTTP/3 (quinn). The S7 criterion is: a 1 GB
file, at least 80% of iperf3 on a LAN; with 50 ms and 1% loss, at least 2x the current UI on the same link and
no stalls; the simplest candidate that passes wins; if none passes, the data plane design is revised before
continuing. ADR 0003 added what S7 must measure for private networks, which cannot use QUIC with `pnet` (the
measurements M1 to M6 of the S7 report), and the decision rule: TCP+pnet must meet the full thresholds because it is
the recommended default of private networks (ADR 0003 section 3.6).

### 1.1 Definitions

This ADR fixes these values:

- **The baseline of the 2x criterion** is one iperf3 TCP stream on the same link. It measured 3.2 Mbit/s at 50 ms RTT and
  1% loss (3.1 to 3.8 over 3 runs).
- **"LAN"** is a 1 Gbit link. A 10 Gbit link is a stress result, never the verdict.
- **"A stall"** is a gap of 5 s or more in a transfer.
- **The libp2p-quic change** is a vendored, pinned patch plus an upstream pull request, not a maintained fork
  (section 4, item 5).

### 1.2 Results (S7; 3 runs unless stated; Docker VM with 4 vCPUs, so CPU-bound numbers are lower bounds)

| Question | Result |
|---|---|
| 80% of iperf3 on a 1 Gbit LAN (iperf3 960 Mbit/s) | Our protocol on QUIC 952 Mbit/s (99%), with and without the gate. HTTP/3 and iroh-blobs 99%. **TCP+pnet+Noise+Yamux 958 Mbit/s (99.8%).** On a 10 Gbit link none reaches 80% in this VM (libp2p QUIC 46 to 48%, TCP+pnet 37%); not used for the verdict |
| 50 ms RTT and 1% loss, complete 1 GiB transfers | libp2p QUIC 6.6 Mbit/s public and 6.5 gated (**2.0 to 2.1x** the 3.2 baseline); HTTP/3 6.5 (2.0x); iroh-blobs 5.0 (1.6x); **TCP+pnet 3.6 (1.1x)**. 60 s windows: QUIC 2.2 to 2.6x, TCP+pnet 1.2x |
| Same link with BBR instead of Cubic (spike-only patch) | libp2p QUIC **462 to 466 Mbit/s** (452 to 531), 1 GiB in 16 to 19 s; with 3 replicas 947 Mbit/s. quinn+h3 699 to 747. Price on a clean link: 932 to 939 Mbit/s at 1 Gbit (98%) |
| Stalls (gap of 5 s or more) | None. Longest gaps: 0.1 to 0.4 s in 60 s windows, 0.14 to 1.9 s in complete transfers |
| 3 replicas under loss | QUIC 23.0 Mbit/s, TCP+pnet 11.1: replicas scale about 3x for every option |
| Connection set-up at 50 ms RTT | QUIC about 55 ms to connected, 157 ms to first byte; TCP+pnet 271 ms and 429 ms (about 5 round trips) |
| Gateability (the conditions of ADR 0003 section 3.5, not built yet) | All four candidates pass; a removed member loses its connection in 1 to 5 ms |
| Cost of rejecting non-members under flood (S7-M4) | **Not bounded** on libp2p-quic 0.14.0 as released: spoofed Initials at 10 000 per second cut a running transfer from 947 to 267 to 815 Mbit/s over three passes and 13 of 36 member connects time out. With Retry (spike patch) the transfer stays at 942 to 949 Mbit/s up to 40 000 spoofed Initials per second at 0.03 to 0.25 cores, but member connects then fail 6 of 36 even without a flood (cause and fix: section 2.5, row c). TCP+pnet showed no cost in the narrow cases tested (not shown bounded) |
| One node, 1 versus 3 private networks (S7-M6) | An idle extra network costs under 0.1 MiB; a transferring one about 15 MiB (QUIC) or 2 MiB (TCP+pnet); CPU per GiB does not grow. Nothing argues against one swarm per network |

The public-network pass of the 2x criterion is **marginal**: with a baseline of 3.8 Mbit/s (the top of the iperf3
spread) Cubic QUIC would be 1.7x and only BBR would pass.

## 2. Decision

### 2.1 The protocol

The winner is **our own block protocol on a libp2p stream** (the first candidate of section 1). The verification
of each block, the manifest, the request and answer and the download from several nodes (section 2.9) are built, and
a node stores objects, serves them to other nodes and pulls one when its owner orders it (section 2.10). No client asks
for an object yet.

- It is an application protocol on a libp2p stream. Parallel download takes ranges from a shared queue over **one
  connection per replica** with several streams each. The range size and the number of streams are in
  section 2.9; the block size has a fixed range (below).
- It runs on whatever transport the network has (built for TCP, with and without `pnet`): QUIC where the node's QUIC listener is on, and
  TCP with TLS and Yamux otherwise, which is the default `--listen` until the distributed DoS run of
  milestone M5 ([decision row](0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)); in private networks by default, TCP with `pnet`, TLS and Yamux. One stack, one
  node identity, and the membership gate (ADR 0003 section 3.3) covers it by construction because it runs inside the gated swarm.
- The same protocol carries the mailbox blobs above 64 KiB (section 2.7).

**Blocks, proofs and the manifest.** An object is stored and served as ciphertext, and everything here is computed
over those bytes, never over the plaintext.

- *Blocks.* An object is cut at fixed offsets from byte 0. The block size is a power of two from 64 KiB to 1 MiB,
  fixed when the object is made. Every block has exactly that size except the last, which holds the rest and is never
  empty.
- *Tree.* The tree root is the plain BLAKE3-256 hash of the whole object. BLAKE3 hashes 1 KiB chunks in a binary tree,
  so a block whose size is a power of two is a complete part of that tree, and its hash can be checked alone.
- *Proof.* Each block travels with its own proof in front of it: the hashes of the neighbours on the way from the
  block to the root, 32 bytes each, lowest first. The reader knows from the manifest and the block number how many
  hashes there must be and on which side each one stands, so the proof carries neither. A block has at most 48 hashes
  (1 536 bytes), and a range has at most that number for each of its blocks. A 100 GiB object with 256 KiB blocks has
  19 hashes (608 bytes) a block, 0.23 % of the traffic.
- *Order of the checks.* The reader checks the length of the proof and of the block, then hashes the block once. A
  block that is corrupt, out of place, too long, too short or extra is refused when it arrives, and nothing more of
  that range is accepted. Blocks are independent of each other, so ranges can come from several nodes at once and a
  download can start again at any block.
- *Making.* Whoever makes an object computes its manifest from the hashes of its blocks, 32 bytes a block, and makes
  every proof from them, after they gave the tree root of the manifest again. A node that stores an object keeps the
  proof of each block beside it (section 2.10).
- *Manifest.* 42 bytes: version (1 byte, `0x01`), the base-2 logarithm of the block size (1 byte, 16 to 20), the
  length of the object (8 bytes, big-endian, not 0) and the tree root (32 bytes). The number of blocks is computed and
  not carried. Each manifest has one encoding.
- *Object root.* `BLAKE3-256("pigeon.object-manifest.v1" || manifest)`. This one value names the object. It reaches
  the reader inside an end-to-end encrypted message, which is what authenticates it; the manifest has no signature,
  because a signature would prove to third parties who sent the content. The reader refuses a manifest longer than 64
  bytes, then compares the root, and only then reads the fields.
- *What it does not give.* Whoever knows the object root can fetch the ciphertext. A node can withhold a block, but it
  cannot change one.
- *Library.* The `blake3` crate, pinned to 1.8.9 with no optional feature. Its `hazmat` module hashes a part of the
  tree and joins two parts; choosing the neighbours is our own code, tested against the official BLAKE3 vectors.
  `bao-tree` 0.17.0 offers the same tree with seven more packages, an interface built on reading streams and recent
  fixes in its decoder; `bao` 0.13.1 checks only 1 KiB pieces.

### 2.2 Transport per network

The transport of each network (public, private by default, private with QUIC on by the network's policy, client to
gateway node) is the transport matrix of ADR 0003 section 3.1 (not built yet). In short: the public network and
the native client use QUIC where the node's QUIC listener is on, and TCP + TLS + Yamux otherwise, which is the
default `--listen` until the distributed DoS run of milestone M5 ([decision row](0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)); a
private network uses TCP + `pnet` + TLS + Yamux, and QUIC only by the network's policy, an opt-in accepted on
2026-10-23 (ADR 0003 section 6, question 1); a browser client reaches its gateway node by WebRTC-direct (not built yet, ADR 0005).

S7 measured the public pass on QUIC only. The default public surface (TCP, TLS 1.3 with X25519MLKEM768 only and Yamux, no
`pnet`) and the default of private networks (the same behind `pnet`) were measured on 2026-12-29 at 50 ms RTT and 1% loss,
from a node with its default connection and stream limits, in windows of 60 s. The baseline of section 1.1, measured again in the same run, was
3.9 Mbit/s (median of 20):

| Connections to one node | Public TCP | TCP + `pnet` | iperf3 with as many streams |
|---|---|---|---|
| 1 | 3.8 Mbit/s (0.98x) | 3.8 Mbit/s (0.98x) | 3.9 Mbit/s |
| 2 | 8.2 Mbit/s (2.1x) | 7.8 Mbit/s (2.0x) | not measured |
| 3 | 11.6 Mbit/s (3.0x) | 12.0 Mbit/s (3.1x) | not measured |
| 4 | 15.0 Mbit/s (3.9x) | 15.0 Mbit/s (3.9x) | 15.8 Mbit/s (4.1x) |

One connection has the speed of one TCP stream and misses the 2x criterion of section 1. **Two connections are on the line of
the criterion, not above it:** about twice, 1.85 to 2.1 times according to how it is counted. Without the first 10 seconds of a
transfer it is 2.0x and 1.95x, and a complete object of 1 GiB took 20 minutes, 1.9x. The table has four streams on each of
the two connections; with four over both together, as a download spreads them, a second run gave 7.7 Mbit/s, 1.85x and 1.86x of its
own baseline of 4.1 (16 windows each). Three connections pass by each count. Complete transfers had no gap above 0.2 s.

**A download uses one connection to a node** (decided on 2026-12-29), so a pull from one node misses the 2x criterion:
0.98x, about 40 minutes for 1 GiB on such a line (computed). A second connection to the same node would not pass it
for sure, 1.85x with the four streams of a download, and it would take a second one of the incoming places of the
serving node: a private network has 16, and 8 nodes with two each would fill them. More speed on a lossy line comes
from several nodes that hold the object: a pull asks all of them at once, each over a connection of its own (section
2.9). S7 measured 11.1 Mbit/s from three nodes on TCP with `pnet` and Noise, 3.5x its baseline of 3.2. With TLS it is
not measured yet; the benchmark of milestone M2.4 does that.

### 2.3 Candidates not adopted

- **HTTP/3 (quinn + h3)** performs the same as our protocol on QUIC but is a second stack with a hand-made binding
  of the node certificate to the node key (a custom construction) and cannot run on TCP+pnet.
- **iroh-blobs** is the slowest under loss (1.6 to 1.8x), is a third stack, cannot run on TCP+pnet, and its QUIC
  (noq 1.4.0) closes connections at high rates with "too many gaps in stream buffer" (a fixed assembler limit of
  1 024 chunks; its BBRv3 run failed in every run).
- Both pass the gate tests (S7-M5), so they stay available if the libp2p path fails later.

### 2.4 ADR 0003's fail path applied to private networks

ADR 0003 section 3.6 says the default of "QUIC on the network" becomes **on** only if TCP+pnet misses the S7 thresholds
**and** the cost of rejecting non-members on QUIC is bounded; if TCP+pnet misses and that cost is not bounded, the
S7 fail path applies. S7: TCP+pnet misses the loss threshold (1.1x) and S7-M4 is not bounded on libp2p-quic 0.14.0
as released. Therefore **the default stays QUIC off** (the outcome of the decision rule; decided 2026-10-23, ADR 0003 section 6, question 2), and the private-network data-plane design is revised as
follows. The choice of winner does not change.

1. Use several TCP+pnet connections for bulk data, one to each node that holds the object (built, section 2.9). Under
   loss the throughput grows with their number: S7 measured 3.5x the baseline from three nodes, and several
   connections to one node scale the same way (section 2.2: 2.0x with 2, 3.1x with 3, 3.9x with 4). A download uses
   one connection to a node, so **from one node the 2x criterion is missed** (0.98x). That is a known gap in speed,
   not a pass.
2. Enable QUIC per network by policy, as ADR 0003 section 3.6 already allows (accepted 2026-10-23, ADR 0003 section 6,
   question 1). The switch is **not offered in the UI, CLI or SDK until the precondition of ADR 0003 section 3.6 is met**:
   conditions 2.5 b, c and f: the vendored patch built, the Retry connect failures closed, and E1 on Initials built (all three hold: the patch and E1 are built, E1 for senders on other machines, the node runs with Retry on, and the run in row c shows the failures closed).
3. Revisit the default after the upstream pull request (2.5 b; the run with Retry on is in 2.5 c), through a new
   decision row of ADR 0003. Until then the default is off (decided 2026-10-23, with ADR 0003 section 6, question 3).

### 2.5 Required work, in order (the conditions of the S7 verdict)

Each row is a condition of the configuration S7 measured, with the finding behind it and what must be built. Rows a, b, c and f
are built, d and e are measured: the patch is in the product, its pull request is prepared, not sent, and the node sets `max_incoming` and turns
Retry on.

| # | Finding | Condition |
|---|---|---|
| a | `libp2p-stream 0.5.0-alpha` drops inbound streams when its accept channel is full (`mpsc::channel(0)`, capacity 1; "Channel is full, dropping inbound stream"; 0 to 8 of 256 requests per GiB in S7) | The product uses its own `ConnectionHandler` for the stream protocol, with a bounded queue and backpressure, and a test that floods inbound streams and loses none. Built: section 2.8. The node uses it to serve and pull objects (section 2.10) and to forward for other nodes ([ADR 0040](0040-member-node-forwarding.md)) |
| b | libp2p-quic: Cubic is the released default and collapses on every loss event | A vendored, pinned patch of libp2p-quic (a selectable congestion controller such as BBR, Retry or an incoming-connection filter, `max_incoming`, the expected PeerId of a dial) with its own tests, and an upstream pull request prepared. Built; the node keeps Cubic |
| c | 6 of 36 member connects fail while a transfer keeps the server's send buffer full. Cause: `quinn` offers a Retry to the socket once and drops it when the buffer is full, while the transfer waits for room and fills it again | Built, and Retry is on: the listener keeps up to 160 refused Retry packets and sends one before each send of a connection and up to 20 in each of its own polls (`vendor/libp2p-quic/PIGEON-PATCH.md`, change Q-R). Measured with the hybrid key exchange beside a transfer between containers of one host, on a link shaped to 1 Gbit/s: 0 of 36 QUIC connects failed without a flood, and 0 of 36 under 10 000 spoofed Initials a second, with the transfer at 943 and 944 Mbit/s. On the same rig with Retry on and without the fix, 8 of 12 failed with no flood. At 40 000 a second, recorded in one run and not a bound, 0 of 36 failed and the transfer ran at 927 Mbit/s |
| d | Not tested in S7; measured on 2026-12-26 on the listener of a private network: the threat model, section 2.9, has the figures | Test TCP+pnet for a cap on pending connections, held-open connections, a stall after the `pnet` nonce and many sources |
| e | S7 did not measure several connections per peer (2.4, item 1), and its CPU-bound cases come from a shared 4-vCPU VM (3) | Measure several TCP+pnet connections per peer under loss, and re-measure the CPU-bound cases on hardware without foreign load. Measured on 2026-12-29: against the 2x criterion, 2 connections give 2.0x with `pnet` and 2.1x without (1.85 to 2.1 times by the ways to count of 2.2), 3 give 3.1x and 3.0x, 4 give 3.9x (2.2). A download uses one connection to a node, which gives 0.98x (2.4, item 1). The CPU-bound cases are in section 3 |
| f | A per-packet limit would meet a member's own 90 000 packets per second at 1 Gbit, so E1 matches Initials only | Built: the E1 host rule in the [node guide](../guide/node.md#quic-listener), matching Initials only and with a limit for each source, with its positive and negative controls in `e2e/harness/quic_filter.sh`; the listener does not ask the kernel to merge packets, so the rule sees each one from another machine, and a sender on the same machine passes it (ADR 0003 section 3.3.1, E1); `max_incoming` and the QUIC handshake slots at 256 each, measured at that point (the threat model, section 2.9, "Residual, QUIC listener turned on by its owner", has the figures) |

### 2.6 Constraints for the implementation

- The gate used in S7 is the allow-list behaviour (`libp2p-allow-block-list`), not the membership gate of ADR 0003
  section 3.3 (no governance log, canonical-form checks or generation counters); its decision cost was 19 to 25 ns,
  independent of the set size. The real gate is that membership gate (not built yet).
- The number of streams (section 2.8) and what a node asks for (section 2.9) are configuration values; the most bytes
  of a range are part of the protocol.
- Docker's `--internal` networks drop packets whose source address is outside the subnet. A spoofed-flood lab on such
  a network needs the spoof space inside the subnet (S7 used 100.64.0.0/10 plus a static route).

### 2.7 The control-plane message cap and the mailbox blob exception (built)

These bullets state the built cap and its mailbox blob exception; checked in the code (`crates/proto/src/limits.rs`, `crates/proto/src/directory/limits.rs`).

- Requests and small messages on the control plane are at most 64 KiB per message (`MAX_DIRECTORY_MESSAGE_BYTES`,
  `crates/proto/src/directory/limits.rs`).
- One exception holds until the mailbox blobs above 64 KiB move to the data plane (M2.7): `/pigeon/mailbox/1` carries a `Put` or `PutIntro` blob of up to
  256 KiB (`MAX_BLOB_BYTES`, the largest padding bucket of ADR 0021) and answers a `Get` or a `ReadIntro` with up to
  `MAX_RESPONSE_BYTES` (about 1 MiB: `MAX_GET_RESPONSE_BLOB_BYTES` plus 4 KiB of framing), both above the 64 KiB cap,
  bounded by the read and response byte budgets of the mailbox byte budgets (ADR 0021, `docs/guide/node.md`) and by the
  hard limit read before any decoding. That move closes the exception.

### 2.8 Bulk streams: how many, and what a full node does

Bulk data runs on streams of its own, beside the request protocols, and one connection handler of ours counts
them.

| Limit | Default | Range |
|---|---|---|
| Bulk streams that one connection holds, in each direction | 4, or `--max-streams-per-connection` if that is lower | 1 to 99, never above `--max-streams-per-connection` |
| Bulk streams that one network of the node has accepted | the limit above x (the incoming connections of that network + 10), 512 on a node with the default settings and no private network | at least the limit of one connection, at most 65 536 |
| Time without progress after which a stream is closed | 30 s | 10 to 120 s |

A stream counts from the moment the node accepts it until it ends. Progress is the first whole request of a
stream and then finished blocks, counted in steps of at least 64 KiB, so a peer that wants to hold a stream has
to move at least that much every 30 seconds.

**When the node is full,** a new stream is not refused. It waits, and the node reads nothing from it, so the
sender can send at most 256 KiB before it has to stop. When a place is free, the next stream in line is
served. A connection has at most as many turns in that line as it may hold streams, so one with many waiting
streams does not hold up the others. A stream that waits for 30 seconds is closed without an answer, and the
requester asks another node. On both transports a stream that the node closes can look like a normal end to
the requester, also in the middle of an answer, so a bulk protocol has to state the length of an answer and
the requester has to check it. A protocol whose first answer can say that the node is busy does not wait: the
member-node forwarding ([ADR 0040](0040-member-node-forwarding.md)) gets such a stream at once, without a place, and
refuses it.

**A sender keeps to the same limit.** `yamux` cannot tell a peer to wait with a new stream: one stream too
many ends the whole connection. So a node opens at most four bulk streams on a connection and refuses a fifth
itself, before anything is sent. A stream that it gave up without an answer keeps its place for 30 seconds,
because the other end may still hold it.

**Memory.** Bulk streams do not raise the number of streams that a connection may have (13 with the default
settings). Between two nodes they use the places that clients use for their requests. The most memory that
streams can take therefore stays the same (threat model, section 2.9).

**Never through a relay.** On a connection that runs through a circuit relay the node neither offers nor opens
a bulk stream, whichever side dialed. A node that holds a relay reservation on a connection keeps 2 of its
outbound bulk places on it for the relay, and 1 for each circuit that it dials over it. Two nodes that meet through a
relay use it to agree on a direct connection. When that one is open and both proved themselves on it, the relayed
connection ends, and bulk streams run on the direct one like on any other.

**Limits of this design.** One peer can fill its own connection and slow only itself. An attacker who holds
all connections of a node can hold all bulk streams too; that costs no more than it does without them.

### 2.9 The block protocol: request, answer and download

The protocol is `/pigeon/blocks/1`, on a bulk stream (section 2.8, which also gives the number of streams). A
stream carries one request after the other.

| Request | Bytes |
|---|---|
| Manifest of an object | `0x01`, object root (32) |
| Range of blocks | `0x02`, object root (32), first block (8, big-endian), number of blocks (1) |

A range has 1 to 64 blocks and at most 4 MiB. This is the same at every node, so no request fails because of a
setting of the other side. A reader knows the length of a request from its first byte.

An answer starts with a code. For a manifest, `0x00` is followed by one length byte (1 to 64) and the manifest.
For a range, every block comes as `0x00`, its proof, the block. No answer carries a block number, the length of a
block or an end mark: the reader takes them from the manifest it has checked. Any other code ends the answer, also
in the middle of a range.

| Code | Meaning |
|---|---|
| `0x00` | a manifest or a block follows |
| `0x01` | busy: a limit of the node, another node may serve now |
| `0x02` | the request is not understood; the stream ends |
| `0x03` | the node does not serve this object. It does not say why |
| `0x04` | the range is empty, too long or outside the object |

A stream that ends before the first byte of an answer also means busy.

**The serving node** checks the form of a request, then its limits, then looks the object up. It copies a block
through a buffer of 64 KiB and never holds a whole one, and it hashes nothing. A stream keeps its place only
while blocks move: at least 64 KiB in 30 seconds. The first whole request of a stream counts once, also when it
is refused; after it only finished blocks count.

**The asking node** checks each block before it keeps it or reads the next one. One wrong block, or a code that
does not fit the request, and that node is left out for this object.

**Several nodes at once.** The ranges of an object lie in one queue, and every free stream takes the next one, so a
fast node serves more. A node starts with one stream and gets up to four after its first whole range. What a node
did not deliver goes back to the front of the queue, without the blocks that were good. A node that is busy or
silent pauses for 10 seconds and is left out after three failed tries in a row. Streams to one node that were
ordered side by side and fail one after the other are one failed try, because one outage ends them all. A stream
that ends or falls silent after at least one whole range is no failed try, unless the node says that it is busy:
that is the normal end of a path (ADR 0040 section 2.9).

At the end of a download, a range that runs for more than 30 seconds and has given at least one block moves to a
node that has nothing to do. That needs a node that is free, not in a pause and without a failed try. When there is
none, or while a range still waits in the queue, a node that gives each block just under every 30 seconds keeps its
range for up to 8 minutes (16 blocks; 128 minutes at the highest settings). A stream that does not open holds back a
piece at the end of a download in the same way, for as long as its way to the node lets it wait, and at most 120
seconds (the time to give up); then it is a failed try. This costs time and nothing else.

| Limit | Default | Range |
|---|---|---|
| Blocks that a node asks for at once | 16 | 1 to 64, at most 4 MiB |
| Connections to one node | 1 | 1 to 2 |
| Streams of one download | 12 | 1 to 64 |
| Wait for the first byte of an answer | 10 s | 5 to 30 s |
| Wait for each block | 30 s | 10 to 120 s |
| Failed tries in a row | 3 | 1 to 10 |
| Pause after a failed try | 10 s | 1 to 60 s |
| Time without any block after which a download gives up | 120 s | 100 to 600 s, above the wait for each block |

A download ends with all blocks or with the typed error `ObjectUnavailable`, which names the object and the number of
nodes asked. It gives up when no node is left, or when no block came for 120 seconds and every node had a try. A try
that this node refused itself, because its own places were taken, counts for that but not as a node asked, so a
download whose places stay full ends with 0 nodes asked. The time that the receiver of the blocks takes to keep one
is not the time of a node and does not count towards the 120 seconds, so nothing ends a receiver that never answers.
A download has no time limit in all: whoever wants one drops it.

The blocks received so far stay valid, and a later download asks only for the others. One download holds at most one
block for each stream: 3 MiB with blocks of 256 KiB, 12 MiB with blocks of 1 MiB.

**What a node learns.** Who asks, for which object, which blocks and when. It does not learn the content. A node
that does not hold the object learns its root and could fetch the ciphertext elsewhere, so a reader asks the nodes
that should hold it, and not everybody.

**Limits of this design.** The numbers without a measurement behind them are the tries, the pause and the time to
give up. A line that moves less than one block in 30 seconds cannot download; with blocks of 256 KiB that is 70 kbit/s.

### 2.10 Objects of a node

A node stores an object only when its owner says so, with a command on the machine of the node: an import of a file, or
an order to pull the object from other nodes. Nothing that arrives from a network creates one or starts a pull.

| Setting | Default | Range |
|---|---|---|
| `--data-plane-store-cap`: the most stored bytes of all networks of the node together | none; without it the node stores nothing | 1 MiB to 2^60 bytes |
| `--data-plane-block-kib`: the block size of an object that this node makes | 256 KiB | 64, 128, 256, 512 or 1024 KiB |
| `--data-plane-serve-gib-per-day`: the most bytes of blocks that each network of the node serves in 24 hours | 64 GiB | 1 to 131 072 GiB |

A value outside its range stops the node at the start. The upper end of the cap keeps every sum inside the signed 64
bits of SQLite.

**On the disk.** An object belongs to one network of the node. `objects.db` in the data directory has one row for each
object: a number that no other row gets, network, object root, state, manifest, stored bytes, and for a pull the addresses
to ask or the reason why it failed. The bytes are in `objects/<network>/<root>.blocks`, the
ciphertext as it is, and `objects/<network>/<root>.proofs`, where `<network>` is `public` or the instance name of a
private network. Folders are `0700` and files `0600`, and no link is followed in the place of the database or of a
folder. No name comes from a peer or from the name of the file that the owner stored. `objects.db` has the storage
policy of the mailboxes: a deleted row does not stay readable in the file.

**Proofs are kept, not computed again.** The proofs file has one slot for each block, of 32 bytes for each level of the
tree: 32 x ceil(log2(blocks)). A shorter proof stands at the start of its slot, and zeros fill the rest. So a node that
serves a block needs one short read, and never the tree of a large object in its memory (64 bytes a block, 26 MB for
100 GiB). A reader checks a kept proof like any other.

**What counts.** Stored bytes = length + blocks x slot, computed with checked arithmetic; an object whose count does not
fit 64 bits is refused. One transaction adds up all rows, compares the sum with the cap and writes the row with the
whole count, before the first block is read. A cap below what is stored removes nothing and takes nothing new.

| State | What happens | Next |
|---|---|---|
| none | an import fits under the cap | importing, all its bytes count |
| importing | both files are whole and synced, have their names, and the folder is synced | held |
| importing | an error; or the process died, which the next import finds | no row, no file |
| none, failed | the owner orders a pull, and fewer than 16 orders wait | ordered |
| ordered | the node has the manifest, and the object fits under the cap | pulling, all its bytes count, both files are there |
| ordered, pulling | no node gives the manifest, the object does not fit, or the files of a new pull cannot be made | failed, no bytes, no file; a file that cannot be deleted keeps the bytes that it counted |
| pulling | the nodes give only a part or no block, or the disk fails | failed, the files stay and all bytes of the object count |
| pulling | every block is checked, and both files, their names and the folder are synced | held |
| ordered, pulling, failed | an import holds the same object | held, with the files of the import |
| ordered, pulling, failed, held | the owner removes the object | no row, no file |

**Import.** `pigeon-node object import` works in a process of its own, with or without a running node. It opens no key
file. One import runs at a time, under a lock file beside `objects.db`. The holder of the lock first removes the files
and the row that a killed import left, in this order, so that a full disk has room again for the change of the row. It
copies exactly the length that the file had when it was opened: a file that
turns out shorter or longer is refused, and so is a pipe, a device, a folder or a link. The import first writes files
with names that no object has. The row names the object root before the files get their final names. An object that the
network holds already is not stored twice.

**Pull.** `pigeon-node object pull` writes an order into `objects.db` and waits for its end; the running node does the
work. Without a cap, or when no node runs on the data directory, it is refused. The node looks for an order every second
and makes one pull at a time, over all its networks, so the reads and the writes of a pull never compete with those of
another one. A pull goes through these steps:

1. the manifest, from the row, or from the nodes, which are all asked at the same time and dialed for it. Each has its own
   tries and pauses, with the values of a download (section 2.9), and is asked as soon as it is connected. The first manifest
   that fits the root wins, and the streams to the other nodes are dropped. After 120 seconds without one the pull ends;
2. in one transaction: the cap, the row with all bytes, and both files with their whole length;
3. every block that the files have already is read and checked with its proof, so a pull that was cut off asks only for
   the others;
4. the nodes give the missing blocks (section 2.9). One to which no direct connection leads now is dialed, again if its
   connection closed during step 3, and the others do not wait for that dial. When the dial fails, or the order has
   only an address behind a relay, the blocks come through a forwarder ([ADR 0040](0040-member-node-forwarding.md)
   section 2.1), and a node with a direct connection is asked over that one alone. Each block is checked, then written, and
   its proof after it. The two are written without a sync: after a power cut the check of step 3 finds what is wrong;
5. both files, their names and the folder are synced, and the row says held.

A pull that a stop of the node cut off goes on at the next start, without a new order and before the orders that wait. A
pull names its row by the number, so an order that was removed and given again is another one. While a pull runs, the node
looks at its row twice a second and stops when it is gone. When the database takes no change, for example on a full disk,
the pull tries it again at each look and holds back the orders behind it until then.

| Limit of the pulls of a node | Value |
|---|---|
| Pulls at once | 1 |
| Orders that wait | 16 |
| Addresses in an order | 1 to 8, each with its `PeerId`. On the public network one may lead through a circuit relay, when it names the relay at an IP address with `/tcp` or `/udp` and `/quic-v1`: that relay is then a candidate as forwarder. On a private network none may |
| Nodes of a private network | only those of `--private-peer`; the command and the node both check it |

A connection carries a pull only when it is direct and the other end offers the block protocol, or, to a forwarder, the
forwarding. On the public network it
does so once it has checked the proof of work of this node, which it says in its answer (ADR 0034 section 2.4). A
connection through a circuit relay never carries a block or a manifest, also when there is no other: two nodes only try to
connect directly over it. An order of a network that the node does
not run ends as failed with 0 nodes asked.

**Files without a row.** At the start, before it listens, the node deletes every file that is named like one of an
object and has no row, and a database it cannot use stops the start. The sweep and a removal delete each file inside a
write transaction that saw no row for it, and a pull makes its files inside the one that writes its row, so a removal comes
before both or after both. An import that names the same object at that moment has its row first and
keeps its files, or waits and gives its files their names afterwards.

**Serving.** A node with a store cap offers `/pigeon/blocks/1` on every direct connection of the node class, whichever
side dialed. On a private network that is every connection, because each one has passed the network key. A client connection and a
connection through a circuit relay do not get the protocol, and without a cap nobody does. A node that reaches this one only
through a forwarder gets the same answers on its path.

| Limit on what one network of the node serves | Value |
|---|---|
| Bytes of blocks in 24 hours | the setting above |
| The share of one `PeerId`, of one source prefix and of all forwarded paths together | an eighth of these bytes each; the /48 of an IPv6 source has an eighth too, and its /32 has half of them (ADR 0021 section 2.0) |
| Kept for the peers that the owner lists | an eighth of these bytes; nothing when he lists nobody |
| The least that a request costs a share | 64 KiB |
| Answers in progress for one `PeerId`, over all its connections | 8 |
| Reads of the disk at once, for all networks of the node together | 16, of at most 64 KiB each |

Each number of bytes is a bucket. It is full when the node starts and refills evenly in 24 hours, so the worst 24 hours
give twice the number. A table of buckets has at most 4 096 entries; the one that has used the fewest bytes leaves first.

A peer on a connection of its own pays from the share of its `PeerId` and from that of its source prefix; when the node dialed
it, the source is the address that was dialed. A peer behind a forwarder pays from the share of its proven `PeerId` and from
the one that all forwarded paths have together; the forwarder pays nothing. A listed peer pays from no share, so only the
answers in progress and the end of the 24 hours limit it. On the public network a listed peer is a `--peer` on a connection of the
node class, on a private one it is a `--private-peer`. A listed peer behind a forwarder counts like any other.

The node goes through a request in this order:

1. the form of the request: `0x02` or `0x04`;
2. the answers in progress of the peer: `0x01`;
3. 64 KiB, which both shares must have and which are taken from them now, and which the bytes of the network must have
   beside the part that is kept: `0x01`;
4. the object, by network and root: `0x03`;
5. the range, against the manifest: `0x04`;
6. before each block is read, its whole length from the bytes of the network, and from the shares what the 64 KiB have not
   paid yet: `0x01`, and the answer ends in front of that block.

A refusal over a limit takes nothing from any bucket. A request that ends with `0x03` has paid its 64 KiB, so a peer cannot try roots
for free. What was paid stays paid, also when the peer hangs up or the read of the block fails. An unknown root, an object
of another network, one that is not whole yet, one that was removed and one with a file that is missing or has another
length all give `0x03`, and so does a database or a disk that fails. The code says nothing more; the time until
the answer can tell an unknown root from an object with such a file. Bytes that changed in a file of the right length are
served, because the node hashes nothing; the check of the reader refuses them.

A stored file is opened again for each read and closed after it, so no file stays open while a peer is slow. It must be a
regular file, not behind a link, of exactly the length that follows from the manifest. An error after the code `0x00` ends the
stream. Each network of the node writes at most one line a minute, with the count of the requests and blocks that it refused
over a limit. No line about an object names a peer or a root.

**Limits of this design.**

- Whoever knows an object root and holds a node identity with a valid proof of work can fetch the ciphertext. On a private
  network that is everybody with the network key, also a member who was removed, until the membership gate of ADR 0003
  section 3.3 is built.
- Somebody with 8 source prefixes can use up the bytes of a day (threat model, section 2.9).
- Whoever can write to the folder of the source file can put a pipe under its name between the check and the open. The
  command then waits until the owner ends it. It holds no lock and has stored nothing. Another file, or a link to one,
  that was put there is refused, because the open file must be the one that was checked.
- Nothing tells an import that the file was changed without a change of its length. The object is then the bytes that
  were read.
- A pull asks one holder for at most the share that this holder gives one `PeerId` (an eighth of its bytes, 8 GiB at the
  default). A larger object needs several holders, a holder that lists this node, or the same order again later.
- A pull tells every node of its order that it reaches the root of the object, all of them at once, also a node that does not
  hold it and one whose answer it does not need any more (section 2.9).
- A removed object is unlinked and not overwritten (threat model, section 2.8).

## 3. Consequences

Positive:
- One stack, one node identity, one gate; the same code on QUIC and on TCP+pnet.
- The 80%-of-iperf3 criterion holds on 1 Gbit for every option (the options cannot be told apart there).
- Parallel download from replicas triples throughput under loss for either transport.

Negative / accepted:
- **A pull from one node over TCP misses the loss criterion**, with and without `pnet`: 0.98x the single-TCP-stream
  baseline against the required 2x (3.8 Mbit/s, about 40 minutes for 1 GiB under 1% loss). For private networks this
  is the price of the stealth default of ADR 0003. It is a known gap, not a pass. A pull from several nodes is faster:
  11.1 Mbit/s from three in S7.
- The public-network pass on QUIC is marginal (2.0 to 2.1x with Cubic) and depends on the baseline of 1.1; BBR through the
  vendored patch is what gives a margin. **Which congestion controller is the default of the product is not decided
  here**: the vendored patch makes it selectable (built; the node keeps the default, Cubic) and the choice is made with its measurements.
- A vendored patch of libp2p-quic is a maintenance burden until an upstream release carries the hooks.
- Our own `ConnectionHandler` is code we own (2.5 a).
- The reject cost on QUIC is bounded for spoofed sources by Retry and for each real source on another machine by E1; against many real sources it is not bounded.
- The QUIC listener does not let the kernel merge the packets it receives (2.5 f), which costs speed over a fast link:
  on uploads to a node, and on what a node with a QUIC listener downloads, because it dials from the port of that
  listener. Measured on 2026-12-28 with a test server that has the transport of the node, on one machine, between
  containers, the median of 3 passes of 20 s: on a link shaped to 1 Gbit/s 950 Mbit/s before and after, with 0.22 and
  0.26 processor cores of the server; with no link limit 3929 Mbit/s before and 3225 after, 18% less, with 0.9 cores
  each.
- TCP+pnet needs about 5 round trips to be usable (271 ms at 50 ms RTT against 55 ms for QUIC).
- The CPU-bound results of section 1.2 come from a shared 4-vCPU aarch64 VM. Measured again on 2026-12-29 on one x86-64 machine
  without other load (8 cores, client and server on 4 each), on a 10 Gbit link between containers where iperf3 reaches 9.6 Gbit/s:
  one TCP connection of the product gives 3.1 Gbit/s with `pnet` (32%) and 6.2 without (65%), each with about one core busy; two give 5.9 and
  9.5. The programs of S7 give there 5.0 Gbit/s on QUIC (52 to 53%, S7: 46 to 48%). Under 10 000 QUIC Initials a second without Retry the
  transfer of S7 keeps 775 to 777 Mbit/s of 947 and 6 of 36 connects fail, against 286 to 676 Mbit/s with seconds at 0 in S7: less bad on
  this machine, still not bounded.
- A running transfer keeps 95% of a 1 Gbit link while the TCP floods of section 2.5 row d hold 126 to 128 of the 128
  handshake slots of a private network, and 93.9% under 5 000 connections a second that close at once and hold none
  (measured on 2026-12-29 from a node with its default connection gate; the first with 1 to 4 connections, the second
  with 1).

## 4. Alternatives rejected

1. **HTTP/3 (quinn + h3) as the data plane.** Second stack, hand-made key binding, no TCP+pnet (2.3).
2. **iroh-blobs with relays on our nodes.** Third stack, slowest under loss, noq assembler limit, no TCP+pnet (2.3).
3. **QUIC on by default in private networks now.** The reject cost is not bounded (S7-M4) and the leaks of ADR 0003
   option 2 would apply to every network; ADR 0003 section 3.6 forbids it.
4. **Keep `libp2p-stream` as it is.** It drops inbound streams under a burst (2.5 a).
5. **Fork libp2p-quic.** Same maintenance cost as ADR 0003 section 5, item 2; a vendored patch plus an upstream pull
   request gives the same result and a way out.
6. **Take the 10 Gbit result as the verdict.** No value names a 10 Gbit LAN; LAN is defined as 1 Gbit (1.1).
7. **A different "current UI" baseline.** The baseline is one iperf3 TCP stream (1.1). Context only, from S7: a baseline of
   3.8 Mbit/s loses the Cubic public pass; four TCP streams (15.1) would leave only BBR passing; a stall of 1 s
   would have counted one gated QUIC run (1.7 s) and one TCP+pnet run (1.9 s).

## 5. References

- S7 report (not in the public tree): verdict, sections 1 to 3 (results), 4 (findings), 5 (the decision text), 6, 7.
- The membership gate (ADR 0003 section 3.3, not built yet), ADR 0003 section 3.3.1 (E1 to E3), ADR 0003 section 3.6; ADR 0003 (reasons); spike S3 report.
- libp2p-stream 0.5.0-alpha `src/shared.rs`; libp2p-quic 0.14.0 `config.rs`, `transport.rs`; noq-proto 1.4.0
  `connection/streams/recv.rs`, `connection/assembler.rs`; iroh 1.4.1 examples `incoming-filter.rs`, `auth-hook.rs`.
- RFC 9000 §8.1 (address validation, Retry): https://www.rfc-editor.org/rfc/rfc9000#section-8.1

## 6. Reproduce

`spikes/s7/run.sh <output-dir> [group ...]` (default groups `baseline m1-lan m1-lan10 m1-lossy m2 m3 m4 m4-retry m5
m6 cc cpu`, about 2 hours; extra groups `m1-raw` and `lossy-full`, which runs complete 1 GiB loss transfers of
12 to 50 minutes). Only Docker, bash and python3 are needed. It builds the four crates in the pinned Rust image
(`sha256:48b7f435…50af5b8`) and a runtime image pinned by digest (`debian@sha256:7ff6ba31…`), creates a Docker
`--internal` network and six containers named with `S7_PREFIX` (set it to your own prefix on a shared Docker host),
and removes everything at the end. Cold build with empty volumes: 353 s (266 s in the independent run). Warm
rebuild of one crate: 15 to 60 s. The raw results of the report are in `spikes/s7/results/main` and the three
`main-m4*`, `main-full*` directories.
