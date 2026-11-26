<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0009 — Data plane: our own block protocol over rust-libp2p streams

- Status: **Accepted** (2026-10-23) (spike S7 verdict PASS WITH CONDITIONS and the decisions of the project owner of
  2026-10-23). It applies the S7 fail path of ADR 0003 §3.6 and spec §4.2.7 to private networks (section 2.4) and so amends
  ADR 0003. The private-network performance shortfall of section 3 is a known gap, not a pass.
  The project owner signed off on 2026-10-23 (ADR 0003 §6): QUIC on a private network is optional per
  network, off by default, and turning it on shows a warning of what it reveals; the default "off" is confirmed (2.4).
- Date: 2026-10-23
- Spec: `docs/architecture/v1-design.md` §4.3.2 (the configuration, the conditions of 2.5 and the E1 values), §4.2.1 and §4.3
  (the transports), §4.2.7 (the QUIC switch and its default), §1 (decision-log row "S7 definitions"), §7.1 point 7, §8 (S7), §9
- Inputs: spike S7 report (not in the public tree; its section 5 is the proposal this ADR adopts), spec §4.2.3,
  §4.2.4, §4.2.6, §4.2.7, ADR 0003 §3.3.1 (the residual), spike S3 report
- Evidence: spike code `spikes/s7/` (throwaway, not in the public tree, never imported by a product crate), raw results
  `spikes/s7/results/`; reproduce command and cold time in section 6

Amended 2026-10-23: ADR written and Accepted; the ADR 0003 §6 q1 marker; the sign-off of the project owner on ADR 0003 §6 recorded; the QUIC switch waits for conditions 2.5 b and f.
Amended 2026-11-08: 2.1 and 2.2: QUIC holds where the node's QUIC listener is on, TCP + Noise + Yamux otherwise; wording only.
Amended 2026-11-16: values moved to spec §4.3.2; this page keeps the reasons.
Amended 2026-11-23: 2.7: the control-plane message cap and the mailbox blob exception, from spec §4.3 and §4.3.2.

## 1. Context

Spec §4.3 splits traffic into a control plane (libp2p) and a data plane for bulk data: files, history and
replication between the nodes of a swarm. It lists three candidates and leaves the choice to S7: a custom
protocol over rust-libp2p streams, iroh-blobs, and direct HTTP/3 (quinn). The S7 criterion of spec §8 is: a 1 GB
file, at least 80% of iperf3 on a LAN; with 50 ms and 1% loss, at least 2x the current UI on the same link and
no stalls; the simplest candidate that passes wins; if none passes, the data plane design is revised before
continuing. ADR 0003 added what S7 must measure for private networks, which cannot use QUIC with `pnet` (the
measurements M1 to M6 of the S7 report), and the decision rule: TCP+pnet must meet the full thresholds because it is
the recommended default of private networks (spec §4.2.7).

### 1.1 Definitions fixed by the project owner (2026-10-23)

The spec had no value for these; the project owner decided them after S7 ran with stand-ins. The four decisions (the baseline
of the 2x criterion, "LAN", "a stall" and the libp2p-quic patch) are in spec §1, decision-log row "S7 definitions",
and in the S7 row of §8. The baseline measured 3.2 Mbit/s at 50 ms RTT and 1% loss (3.1 to 3.8 over 3 runs); a 10 Gbit
link is a stress result, never the verdict.

### 1.2 Results (S7; 3 runs unless stated; Docker VM with 4 vCPUs, so CPU-bound numbers are lower bounds)

| Question | Result |
|---|---|
| 80% of iperf3 on a 1 Gbit LAN (iperf3 960 Mbit/s) | Our protocol on QUIC 952 Mbit/s (99%), with and without the gate. HTTP/3 and iroh-blobs 99%. **TCP+pnet+Noise+Yamux 958 Mbit/s (99.8%).** On a 10 Gbit link none reaches 80% in this VM (libp2p QUIC 46 to 48%, TCP+pnet 37%); not used for the verdict |
| 50 ms RTT and 1% loss, complete 1 GiB transfers | libp2p QUIC 6.6 Mbit/s public and 6.5 gated (**2.0 to 2.1x** the 3.2 baseline); HTTP/3 6.5 (2.0x); iroh-blobs 5.0 (1.6x); **TCP+pnet 3.6 (1.1x)**. 60 s windows: QUIC 2.2 to 2.6x, TCP+pnet 1.2x |
| Same link with BBR instead of Cubic (spike-only patch) | libp2p QUIC **462 to 466 Mbit/s** (452 to 531), 1 GiB in 16 to 19 s; with 3 replicas 947 Mbit/s. quinn+h3 699 to 747. Price on a clean link: 932 to 939 Mbit/s at 1 Gbit (98%) |
| Stalls (gap of 5 s or more) | None. Longest gaps: 0.1 to 0.4 s in 60 s windows, 0.14 to 1.9 s in complete transfers |
| 3 replicas under loss | QUIC 23.0 Mbit/s, TCP+pnet 11.1: replicas scale about 3x for every option |
| Connection set-up at 50 ms RTT | QUIC about 55 ms to connected, 157 ms to first byte; TCP+pnet 271 ms and 429 ms (about 5 round trips) |
| Gateability (spec §4.2.6 i to iv) | All four candidates pass; a removed member loses its connection in 1 to 5 ms |
| Cost of rejecting non-members under flood (M4) | **Not bounded** on libp2p-quic 0.14.0 as released: spoofed Initials at 10 000 per second cut a running transfer from 947 to 267 to 815 Mbit/s over three passes and 13 of 36 member connects time out. With Retry (spike patch) the transfer stays at 942 to 949 Mbit/s up to 40 000 spoofed Initials per second at 0.03 to 0.25 cores, but member connects then fail 6 of 36 even without a flood (open defect, cause not found). TCP+pnet showed no cost in the narrow cases tested (not shown bounded) |
| One node, 1 versus 3 private networks (M6) | An idle extra network costs under 0.1 MiB; a transferring one about 15 MiB (QUIC) or 2 MiB (TCP+pnet); CPU per GiB does not grow. Nothing argues against one swarm per network |

The public-network pass of the 2x criterion is **marginal**: with a baseline of 3.8 Mbit/s (the top of the iperf3
spread) Cubic QUIC would be 1.7x and only BBR would pass.

## 2. Decision

### 2.1 The protocol

The winner is **our own block protocol on a libp2p stream** (the first candidate of spec §4.3). Spec §4.3 states the
request, the response and the verification of each block; spec §4.3.2 holds the configuration S7 measured.

- It is an application protocol on a libp2p stream. Parallel download takes ranges from a shared queue over **one
  connection per replica** with several streams each. The block size, the range size and the number of streams are
  the configuration S7 measured, **not** decided values (spec §4.3.2).
- It runs on whatever transport the network has (spec §4.2.1, §4.3): QUIC where the node's QUIC listener is on, and
  TCP with Noise and Yamux otherwise, which is the default `--listen` until the distributed DoS run of the
  release plan (spec §1, decision-log row of 2026-11-08); in private networks by default, TCP with `pnet`, Noise and Yamux. One stack, one
  node identity, and the membership gate of spec §4.2.3 covers it by construction because it runs inside the gated swarm.
- The same protocol carries the mailbox blobs above 64 KiB (spec §4.3.2).

### 2.2 Transport per network

The transport of each network (public, private by default, private with QUIC on by the network's policy, client to
gateway node) is the table of spec §4.2.1 and the data-plane text of spec §4.3. In short: the public network and
the native client use QUIC where the node's QUIC listener is on, and TCP + Noise + Yamux otherwise, which is the
default `--listen` until the distributed DoS run of the release plan (spec §1, decision-log row of 2026-11-08); a
private network uses TCP + `pnet` + Noise + Yamux, and QUIC only by the network's policy, an opt-in the project
owner accepted on 2026-10-23 (ADR 0003 §6 q1); a browser client reaches its gateway node by WebRTC-direct (spec §4.2.1, §4.2.8, ADR 0005).

S7 measured the public pass on QUIC only. The default public surface (libp2p TCP + Noise + Yamux, no `pnet`)
measured 3.7 Mbit/s, 1.2x the baseline, in the 60 s windows, with no complete 1 GiB run, which is below the 2x
criterion of spec §8 (S7 report 2.2); closed in M2.3 (spec §9).

### 2.3 Candidates not adopted

- **HTTP/3 (quinn + h3)** performs the same as our protocol on QUIC but is a second stack with a hand-made binding
  of the node certificate to the node key (a custom construction) and cannot run on TCP+pnet.
- **iroh-blobs** is the slowest under loss (1.6 to 1.8x), is a third stack, cannot run on TCP+pnet, and its QUIC
  (noq 1.4.0) closes connections at high rates with "too many gaps in stream buffer" (a fixed assembler limit of
  1 024 chunks; its BBRv3 run failed in every run). The noq issue is reported upstream only if iroh-blobs becomes an option again.
- Both pass the gate tests (M5), so they stay available if the libp2p path fails later.

### 2.4 ADR 0003's fail path applied to private networks

Spec §4.2.7 says the default of "QUIC on the network" becomes **on** only if TCP+pnet misses the S7 thresholds
**and** the cost of rejecting non-members on QUIC is bounded; if TCP+pnet misses and that cost is not bounded, the
S7 fail path applies. S7: TCP+pnet misses the loss threshold (1.1x) and M4 is not bounded on libp2p-quic 0.14.0
as released. Therefore **the default stays QUIC off** (the outcome of the decision rule; confirmed by the project owner on 2026-10-23, ADR 0003 §6 q2), and the private-network data-plane design is revised as
follows. The choice of winner does not change.

1. Allow several TCP+pnet connections per peer for bulk data. This is expected to multiply throughput under loss
   by the number of connections (iperf3 with 4 streams gives 15.1 Mbit/s against 3.2) but is **not measured**:
   a measurement of it is needed (not built yet).
2. Enable QUIC per network by policy, as spec §4.2.7 already allows (accepted by the project owner on 2026-10-23, ADR 0003 §6 q1).
   The switch is **not offered in the UI, CLI or SDK until conditions 2.5 b and f are built** (neither is built yet;
   E1 alone is not enough; Retry is not a precondition until the defect of 2.5 c is closed), see spec §4.6.
3. Revisit the default after the upstream pull request and the Retry defect (2.5 b and c), through a new
   decision-log entry. Until then the default is off: the project owner confirmed it on 2026-10-23, together with ADR 0003 §6 question 3.

### 2.5 Required work, in order (the conditions of the S7 verdict)

Each row is a condition of spec §4.3.2 (same letters, same order). The finding behind it:

| # | Finding |
|---|---|
| a | `libp2p-stream 0.5.0-alpha` drops inbound streams when its accept channel is full (`mpsc::channel(0)`, capacity 1; "Channel is full, dropping inbound stream"; 0 to 8 of 256 requests per GiB in S7) |
| b | libp2p-quic: Cubic is the released default and collapses on every loss event (spec §4.3, "Congestion control and QUIC hooks") |
| c | 6 of 36 member connects fail while a transfer keeps the server's egress queue full (hypothesis: a Retry or the retried Initial dropped by the full queue) |
| d | Not tested in S7 |
| e | Not measured (2.4, item 1); the CPU-bound cases come from a 4-vCPU VM shared with other agents (3) |
| f | A per-packet limit would meet a member's own 90 000 packets per second at 1 Gbit, so E1 matches Initials only; the values S7 proposes are in spec §4.3.2 |

### 2.6 Constraints for the implementation

- The gate used in S7 is the allow-list behaviour (`libp2p-allow-block-list`), not the spec §4.2.3 construction
  (no governance log, canonical-form checks or generation counters); its decision cost was 19 to 25 ns,
  independent of the set size. The real gate is the membership gate of spec §4.2.3 (not built yet).
- Block and range sizes, queue depths and stream counts are configuration values, never constants (spec §4.3.2).
- Docker's `--internal` networks drop packets whose source address is outside the subnet. A spoofed-flood lab on such
  a network needs the spoof space inside the subnet (S7 used 100.64.0.0/10 plus a static route).

### 2.7 The control-plane message cap and the mailbox blob exception (built)

Moved here from spec §4.3 (the "Carries" bullet of the control plane) and spec §4.3.2 (the "Mailbox blobs" bullet);
checked in the code on 2026-11-23 (`crates/proto/src/limits.rs`, `crates/proto/src/directory/limits.rs`).

- Requests and small messages on the control plane are at most 64 KiB per message (`MAX_DIRECTORY_MESSAGE_BYTES`,
  `crates/proto/src/directory/limits.rs`).
- One exception holds until card PS-903 (M2.7) is Done: `/pigeon/mailbox/1` carries a `Put` or `PutIntro` blob of up to
  256 KiB (`MAX_BLOB_BYTES`, the largest padding bucket of ADR 0021) and answers a `Get` or a `ReadIntro` with up to
  `MAX_RESPONSE_BYTES` (about 1 MiB: `MAX_GET_RESPONSE_BLOB_BYTES` plus 4 KiB of framing), both above the 64 KiB cap,
  bounded by the read and response byte budgets of the mailbox byte budgets (ADR 0021, `docs/guide/node.md`) and by the
  hard limit read before any decoding. PS-903 moves the blobs above 64 KiB to the data plane and closes the exception.
- **Mailbox blobs.** The same protocol carries the mailbox blobs above 64 KiB (card PS-903, M2.7; the cap above versus
  the 256 KiB bucket of ADR 0021). Until PS-903 is Done, `/pigeon/mailbox/1` carries blobs of up to 256 KiB and answers
  a `Get` with up to `MAX_RESPONSE_BYTES`, above the 64 KiB cap of the first bullet, bounded by the mailbox byte
  budgets (ADR 0021, `docs/guide/node.md`).

## 3. Consequences

Positive:
- One stack, one node identity, one gate; the same code on QUIC and on TCP+pnet.
- The 80%-of-iperf3 criterion holds on 1 Gbit for every option (the options cannot be told apart there).
- Parallel download from replicas triples throughput under loss for either transport.

Negative / accepted:
- **Private networks by default miss the loss criterion**: TCP+pnet is 1.1x the single-TCP-stream baseline against
  the required 2x (3.6 Mbit/s per connection, 11.1 with 3 replicas). This is the price of the stealth default of
  ADR 0003. Until several connections per peer are measured (2.4 item 1), F25-class transfers on a private network under 1% loss are slow
  (1 GiB in about 40 minutes on one connection). It is a known gap against spec §8, recorded in the S7 row.
- The public-network pass is marginal (2.0 to 2.1x with Cubic) and depends on the user's baseline; BBR through the
  vendored patch is what gives a margin. **Which congestion controller is the default of the product is not decided
  here**: the vendored patch makes it selectable (not built yet) and the choice is made with its measurements.
- A vendored patch of libp2p-quic is a maintenance burden until an upstream release carries the hooks.
- Our own `ConnectionHandler` is code we own (not built yet; 2.5 a).
- The reject cost on QUIC is unbounded without E1 and Retry; E1 does not help against many or spoofed sources.
- TCP+pnet needs about 5 round trips to be usable (271 ms at 50 ms RTT against 55 ms for QUIC).
- CPU-bound results come from a 4-vCPU aarch64 VM shared with other agents; x86-64 servers would shift them.

## 4. Alternatives rejected

1. **HTTP/3 (quinn + h3) as the data plane.** Second stack, hand-made key binding, no TCP+pnet (2.3).
2. **iroh-blobs with relays on our nodes.** Third stack, slowest under loss, noq assembler limit, no TCP+pnet (2.3).
3. **QUIC on by default in private networks now.** The reject cost is not bounded (M4) and the leaks of ADR 0003
   option 2 would apply to every network; spec §4.2.7 forbids it.
4. **Keep `libp2p-stream` as it is.** It drops inbound streams under a burst (2.5 a).
5. **Fork libp2p-quic.** Same maintenance cost as ADR 0003 section 5, item 2; a vendored patch plus an upstream pull
   request gives the same result and a way out.
6. **Take the 10 Gbit result as the verdict.** No spec value names a 10 Gbit LAN; the user fixed LAN = 1 Gbit.
7. **A different "current UI" baseline.** The user fixed one iperf3 TCP stream. Context only, from S7: a baseline of
   3.8 Mbit/s loses the Cubic public pass; four TCP streams (15.1) would leave only BBR passing; a stall of 1 s
   would have counted one gated QUIC run (1.7 s) and one TCP+pnet run (1.9 s).

## 5. References

- S7 report (not in the public tree): verdict, sections 1 to 3 (results), 4 (findings), 5 (the decision text), 6, 7.
- Spec §4.2.3 (gate), §4.2.4 (E1 to E3), §4.2.6, §4.2.7; ADR 0003 (reasons); spike S3 report.
- libp2p-stream 0.5.0-alpha `src/shared.rs`; libp2p-quic 0.14.0 `config.rs`, `transport.rs`; noq-proto 1.4.0
  `connection/streams/recv.rs`, `connection/assembler.rs`; iroh 1.4.1 examples `incoming-filter.rs`, `auth-hook.rs`.
- RFC 9000 §8.1 (address validation, Retry): https://www.rfc-editor.org/rfc/rfc9000#section-8.1

## 6. Reproduce

`spikes/s7/run.sh <output-dir> [group ...]` (default groups `baseline m1-lan m1-lan10 m1-lossy m2 m3 m4 m4-retry m5
m6 cc cpu`, about 2 hours; extra groups `m1-raw` and `lossy-full`, which runs complete 1 GiB loss transfers of
12 to 50 minutes). Only Docker, bash and python3 are needed. It builds the four crates in the pinned Rust image
(`sha256:48b7f435…50af5b8`) and a runtime image pinned by digest (`debian@sha256:7ff6ba31…`), creates a Docker
`--internal` network and six containers named with `S7_PREFIX` (default `pigeon-ps007`; reviewers use their own),
and removes everything at the end. Cold build with empty volumes: 353 s (266 s in the independent run). Warm
rebuild of one crate: 15 to 60 s. The raw results of the report are in `spikes/s7/results/main` and the three
`main-m4*`, `main-full*` directories.
