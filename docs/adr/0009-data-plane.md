<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0009 — Data plane: our own block protocol over rust-libp2p streams

- Status: **Accepted** (spike S7 verdict PASS WITH CONDITIONS). It applies the S7 fail path of ADR 0003 section 3.6 to
  private networks (section 2.4) and so amends ADR 0003. The private-network performance shortfall of section 3 is a
  known gap, not a pass. As decided on 2026-10-23 (ADR 0003 section 6): QUIC on a private network is optional per
  network, off by default, and turning it on shows a warning of what it reveals; the default "off" stands (2.4).
- Amended 2026-12-10: the block protocol also carries the holder probe `Have` and the 69-byte capacity challenge
  request with its 32-byte answer; their rules are sections 2.1 and 2.4 of
  [ADR 0033](0033-swarm-placement-capacity-and-loss.md) (Accepted, not built).
- Spec: the block-protocol configuration is not built yet and its design is not published yet. The conditions are in
  section 2.5, the E1 host rule and the other DoS limits in ADR 0003 section 3.3.1, and the QUIC switch and its default in
  ADR 0003 section 3.6.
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
| Cost of rejecting non-members under flood (S7-M4) | **Not bounded** on libp2p-quic 0.14.0 as released: spoofed Initials at 10 000 per second cut a running transfer from 947 to 267 to 815 Mbit/s over three passes and 13 of 36 member connects time out. With Retry (spike patch) the transfer stays at 942 to 949 Mbit/s up to 40 000 spoofed Initials per second at 0.03 to 0.25 cores, but member connects then fail 6 of 36 even without a flood (open defect, cause not found). TCP+pnet showed no cost in the narrow cases tested (not shown bounded) |
| One node, 1 versus 3 private networks (S7-M6) | An idle extra network costs under 0.1 MiB; a transferring one about 15 MiB (QUIC) or 2 MiB (TCP+pnet); CPU per GiB does not grow. Nothing argues against one swarm per network |

The public-network pass of the 2x criterion is **marginal**: with a baseline of 3.8 Mbit/s (the top of the iperf3
spread) Cubic QUIC would be 1.7x and only BBR would pass.

## 2. Decision

### 2.1 The protocol

The winner is **our own block protocol on a libp2p stream** (the first candidate of section 1). Not built yet. The design
of its request, response and verification of each block, and of the configuration S7 measured, is not published yet; the
work is planned for milestone M2.

- It is an application protocol on a libp2p stream. Parallel download takes ranges from a shared queue over **one
  connection per replica** with several streams each. The block size, the range size and the number of streams are
  the configuration S7 measured, **not** decided values (not built yet).
- It runs on whatever transport the network has (not built yet): QUIC where the node's QUIC listener is on, and
  TCP with TLS and Yamux otherwise, which is the default `--listen` until the distributed DoS run of
  milestone M5 ([decision row](0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)); in private networks by default, TCP with `pnet`, TLS and Yamux. One stack, one
  node identity, and the membership gate (ADR 0003 section 3.3) covers it by construction because it runs inside the gated swarm.
- The same protocol carries the mailbox blobs above 64 KiB (section 2.7).

### 2.2 Transport per network

The transport of each network (public, private by default, private with QUIC on by the network's policy, client to
gateway node) is the transport matrix of ADR 0003 section 3.1 (not built yet). In short: the public network and
the native client use QUIC where the node's QUIC listener is on, and TCP + TLS + Yamux otherwise, which is the
default `--listen` until the distributed DoS run of milestone M5 ([decision row](0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)); a
private network uses TCP + `pnet` + TLS + Yamux, and QUIC only by the network's policy, an opt-in accepted on
2026-10-23 (ADR 0003 section 6, question 1); a browser client reaches its gateway node by WebRTC-direct (not built yet, ADR 0005).

S7 measured the public pass on QUIC only. The default public surface (libp2p TCP + Yamux, no `pnet`; S7 ran it with
Noise, before TCP moved to TLS) measured 3.7 Mbit/s, 1.2x the baseline, in the 60 s windows, with no complete 1 GiB run, which is below the 2x
criterion of section 1 (S7 report 2.2). It is a known gap, to be measured with 2 to 4 connections per peer in milestone M2.3b; if it still misses 2x, a decision row of ADR 0003 or ADR 0009 settles it before Gate M2.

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

1. Allow several TCP+pnet connections per peer for bulk data. This is expected to multiply throughput under loss
   by the number of connections (iperf3 with 4 streams gives 15.1 Mbit/s against 3.2) but is **not measured**:
   a measurement of it is needed (not built yet).
2. Enable QUIC per network by policy, as ADR 0003 section 3.6 already allows (accepted 2026-10-23, ADR 0003 section 6,
   question 1). The switch is **not offered in the UI, CLI or SDK until the precondition of ADR 0003 section 3.6 is met**:
   conditions 2.5 b, c and f: the vendored patch built, the Retry connect failures closed, and E1 on Initials built (the patch is built, the other two are open).
3. Revisit the default after the upstream pull request and the Retry defect (2.5 b and c), through a new
   decision row of ADR 0003. Until then the default is off (decided 2026-10-23, with ADR 0003 section 6, question 3).

### 2.5 Required work, in order (the conditions of the S7 verdict)

Each row is a condition of the configuration S7 measured, with the finding behind it and what must be built. Row b is built: the
patch is in the product with its settings off, and its pull request is prepared, not sent.

| # | Finding | Condition |
|---|---|---|
| a | `libp2p-stream 0.5.0-alpha` drops inbound streams when its accept channel is full (`mpsc::channel(0)`, capacity 1; "Channel is full, dropping inbound stream"; 0 to 8 of 256 requests per GiB in S7) | The product uses its own `ConnectionHandler` for the stream protocol, with a bounded queue and backpressure, and a test that floods inbound streams and loses none |
| b | libp2p-quic: Cubic is the released default and collapses on every loss event | A vendored, pinned patch of libp2p-quic (a selectable congestion controller such as BBR, Retry or an incoming-connection filter, `max_incoming`, the expected PeerId of a dial) with its own tests, and an upstream pull request prepared |
| c | 6 of 36 member connects fail while a transfer keeps the server's egress queue full (hypothesis: a Retry or the retried Initial dropped by the full queue) | Find the cause of the Retry connect failures. Retry is not relied on until it is solved or shown to be a lab artefact |
| d | Not tested in S7; measured on 2026-12-26 on the listener of a private network: the threat model, section 2.9, has the figures | Test TCP+pnet for a cap on pending connections, held-open connections, a stall after the `pnet` nonce and many sources |
| e | Not measured (2.4, item 1); the CPU-bound cases come from a shared 4-vCPU VM (3) | Measure several TCP+pnet connections per peer under loss, and re-measure the CPU-bound cases on hardware without foreign load |
| f | A per-packet limit would meet a member's own 90 000 packets per second at 1 Gbit, so E1 matches Initials only; the values S7 proposes are not built yet | Document the E1 host rule in the node image, matching Initials only, with a positive and a negative control; sweep `max_incoming` and the pending-connection cap after the pull request |

### 2.6 Constraints for the implementation

- The gate used in S7 is the allow-list behaviour (`libp2p-allow-block-list`), not the membership gate of ADR 0003
  section 3.3 (no governance log, canonical-form checks or generation counters); its decision cost was 19 to 25 ns,
  independent of the set size. The real gate is that membership gate (not built yet).
- Block and range sizes, queue depths and stream counts are configuration values, never constants (not built yet).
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

## 3. Consequences

Positive:
- One stack, one node identity, one gate; the same code on QUIC and on TCP+pnet.
- The 80%-of-iperf3 criterion holds on 1 Gbit for every option (the options cannot be told apart there).
- Parallel download from replicas triples throughput under loss for either transport.

Negative / accepted:
- **Private networks by default miss the loss criterion**: TCP+pnet is 1.1x the single-TCP-stream baseline against
  the required 2x (3.6 Mbit/s per connection, 11.1 with 3 replicas). This is the price of the stealth default of
  ADR 0003. Until several connections per peer are measured (2.4 item 1), F25-class transfers on a private network under 1% loss are slow
  (1 GiB in about 40 minutes on one connection). It is a known gap against the S7 criterion of section 1.
- The public-network pass is marginal (2.0 to 2.1x with Cubic) and depends on the baseline of 1.1; BBR through the
  vendored patch is what gives a margin. **Which congestion controller is the default of the product is not decided
  here**: the vendored patch makes it selectable (not built yet) and the choice is made with its measurements.
- A vendored patch of libp2p-quic is a maintenance burden until an upstream release carries the hooks.
- Our own `ConnectionHandler` is code we own (not built yet; 2.5 a).
- The reject cost on QUIC is unbounded without E1 and Retry; E1 does not help against many or spoofed sources.
- TCP+pnet needs about 5 round trips to be usable (271 ms at 50 ms RTT against 55 ms for QUIC).
- CPU-bound results come from a shared 4-vCPU aarch64 VM; x86-64 servers would shift them.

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
