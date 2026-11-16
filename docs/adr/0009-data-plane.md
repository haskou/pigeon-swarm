<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0009 — Data plane: our own block protocol over rust-libp2p streams

- Status: **Accepted** (2026-10-23, card PS-018 Done) (spike S7 verdict PASS WITH CONDITIONS and the user decisions of 2026-10-23; card
  PS-018). It applies the S7 fail path of ADR 0003 §3.6 and spec §4.2.7 to private networks (section 2.4) and so amends
  ADR 0003. The private-network performance shortfall of section 3 is a known gap, not a pass.
  The user signed off on 2026-10-23 (card PS-196, ADR 0003 §6): QUIC on a private network is optional per
  network, off by default, and turning it on shows a warning of what it reveals; the default "off" is confirmed (2.4).
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S7 report of PE-PS007 · Reviewer: code-reviewer (card PS-018);
  security-lead reviews the flood-protection items (2.5, follow-ups)
- Spec: `docs/architecture/v1-design.md` §1 (Network), §4.2, §4.3, §4.5, §7.1 point 7, §8 (S7), §9
- Inputs: spike S7 report (studio-internal; its section 5 is the proposal this ADR adopts), spec §4.2.3,
  §4.2.4, §4.2.6, §4.2.7, ADR 0003 §3.3.1 (the residual), spike S3 report
- Evidence: spike code `spikes/s7/` (studio-internal, throwaway, never imported by a product crate), raw results
  `spikes/s7/results/`; reproduce command and cold time in section 8

## 1. Context

Spec §4.3 splits traffic into a control plane (libp2p) and a data plane for bulk data: files, history and
replication between the nodes of a swarm. It lists three candidates and leaves the choice to S7: a custom
protocol over rust-libp2p streams, iroh-blobs, and direct HTTP/3 (quinn). The S7 criterion of spec §8 is: a 1 GB
file, at least 80% of iperf3 on a LAN; with 50 ms and 1% loss, at least 2x the current UI on the same link and
no stalls; the simplest candidate that passes wins; if none passes, the data plane design is revised before
continuing. ADR 0003 added what S7 must measure for private networks, which cannot use QUIC with `pnet` (the
measurements M1 to M6 of the S7 report), and the decision rule: TCP+pnet must meet the full thresholds because it is
the recommended default of private networks (spec §4.2.7).

### 1.1 Definitions fixed by the user (2026-10-23)

The spec had no value for these; the user decided them after S7 ran with stand-ins.

| Term | Decision |
|---|---|
| "The current UI" (baseline of the 2x criterion) | **One iperf3 TCP stream on the same link.** At 50 ms RTT and 1% loss it measured 3.2 Mbit/s (3.1 to 3.8 over 3 runs) |
| "LAN" | **1 Gbit/s.** A 10 Gbit link is a stress result, never the verdict |
| "A stall" | **A gap of 5 s or more** between two received chunks |
| libp2p-quic | **BBR and the Retry / `Incoming` hooks go through a vendored, pinned patch (`[patch]`) while an upstream pull request is prepared. Nothing is sent upstream without the user's approval.** |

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

The winner is **our own block protocol on a libp2p stream** (the first candidate of spec §4.3):

- It is an application protocol on a libp2p stream: the request is `(first block, count)`, the response is the
  blocks, each verified on arrival against the signed manifest with streaming BLAKE3 (spec §4.3). Objects are
  encrypted by the client before they are split.
- Parallel download takes ranges from a shared queue over **one connection per replica** with several streams each.
  S7 measured 256 KiB blocks, 4 MiB ranges (16 blocks) and 4 streams per peer. These are the measured
  configuration, **not** decided values: card PS-031 sets the defaults in the validated config file.
- It runs on whatever transport the network has: QUIC (the public network on a node whose QUIC listener is on, and
  private networks with QUIC on), or TCP with Noise and Yamux (the public network on a node without a QUIC listener,
  which is the default `--listen` until the M5 distributed DoS run, spec §1, decision-log row of 2026-11-08) and, in private networks by default, TCP
  with `pnet`, Noise and Yamux. One stack, one node identity, and the membership gate
  of spec §4.2.3 covers it by construction because it runs inside the gated swarm.
- The same protocol carries the mailbox blobs above 64 KiB (card PS-031 criterion 3, spec §4.3 versus §4.5).

### 2.2 Transport per network

| Network | Data-plane transport | Notes |
|---|---|---|
| Public | QUIC where the node's QUIC listener is on; TCP + Noise + Yamux otherwise, which is the default `--listen` until the M5 distributed DoS run (spec §1, decision-log row of 2026-11-08) | libp2p-quic with the vendored patch (2.5). S7 measured the public pass on QUIC only; the default public surface (libp2p TCP + Noise + Yamux, no `pnet`) measured 3.7 Mbit/s, 1.2x the baseline, in the 60 s windows, with no complete 1 GiB run, which is below the 2x criterion of spec §8 (S7 report 2.2); closed in M2.3 |
| Private, default | TCP + `pnet` + Noise + Yamux | spec §4.2.7: QUIC off |
| Private, QUIC on by the network's policy | QUIC behind the membership gate; TCP+pnet kept | Opt-in per network, accepted by the user on 2026-10-23 (ADR 0003 §6 q1). Turning it on shows a warning of the privacy cost, which is ADR 0003 §2 option 2 (spec §4.6) |
| Client to gateway node | Native: the address the gateway listens on, QUIC where its QUIC listener is on and TCP + Noise + Yamux otherwise (the default `--listen`, spec §1, decision-log row of 2026-11-08); WebRTC-direct (browser) | spec §4.2.1, §4.2.8, ADR 0005 |

### 2.3 Candidates not adopted

- **HTTP/3 (quinn + h3)** performs the same as our protocol on QUIC but is a second stack with a hand-made binding
  of the node certificate to the node key (a custom construction) and cannot run on TCP+pnet.
- **iroh-blobs** is the slowest under loss (1.6 to 1.8x), is a third stack, cannot run on TCP+pnet, and its QUIC
  (noq 1.4.0) closes connections at high rates with "too many gaps in stream buffer" (a fixed assembler limit of
  1 024 chunks; its BBRv3 run failed in every run).
- Both pass the gate tests (M5), so they stay available if the libp2p path fails later.

### 2.4 ADR 0003's fail path applied to private networks

Spec §4.2.7 says the default of "QUIC on the network" becomes **on** only if TCP+pnet misses the S7 thresholds
**and** the cost of rejecting non-members on QUIC is bounded; if TCP+pnet misses and that cost is not bounded, the
S7 fail path applies. S7: TCP+pnet misses the loss threshold (1.1x) and M4 is not bounded on libp2p-quic 0.14.0
as released. Therefore **the default stays QUIC off** (the outcome of the decision rule; confirmed by the user on 2026-10-23, ADR 0003 §6 q2), and the private-network data-plane design is revised as
follows. The choice of winner does not change.

1. Allow several TCP+pnet connections per peer for bulk data. This is expected to multiply throughput under loss
   by the number of connections (iperf3 with 4 streams gives 15.1 Mbit/s against 3.2) but is **not measured**:
   card PS-185 measures it.
2. Enable QUIC per network by policy, as spec §4.2.7 already allows (accepted by the user on 2026-10-23, ADR 0003 §6 q1).
   The switch is **not offered in the UI, CLI or SDK until PS-182 and PS-190 are Done** (2.5 b and f; E1 alone is
   not enough; Retry is not a precondition until PS-183 closes), see spec §4.6.
3. Revisit the default after the upstream pull request and the Retry defect (PS-182, PS-183), through a new
   decision-log entry. Until then the default is off: the user confirmed it on 2026-10-23, together with ADR 0003 §6 question 3 (M0 gate decision 2; card PS-196).

### 2.5 Required work, in order (the conditions of the S7 verdict)

| # | Condition | Card |
|---|---|---|
| a | `libp2p-stream 0.5.0-alpha` drops inbound streams when its accept channel is full (`mpsc::channel(0)`, capacity 1; "Channel is full, dropping inbound stream"; 0 to 8 of 256 requests per GiB in S7). The product uses its **own `ConnectionHandler`** with a bounded queue and backpressure, and a test that floods inbound streams and loses none | **PS-181** |
| b | **libp2p-quic**: a configurable congestion controller (BBR; Cubic is the released default and collapses on every loss event), a QUIC Retry / `Incoming` filter, `max_incoming`, and the expected PeerId of a dial (ADR 0003 F10, F11; spec §4.2.4, E2). The S7 spike patch is **vendored and pinned through `[patch]`**, with its own tests; an upstream pull request is prepared in `internal/` and **sent only after the user approves it** (user decision 4) | **PS-182** |
| c | Investigate the Retry connect failures: 6 of 36 member connects fail while a transfer keeps the server's egress queue full (hypothesis: a Retry or the retried Initial dropped by the full queue). Retry is not relied upon until this is solved or shown to be a lab artefact | **PS-183** |
| d | TCP+pnet: pending-connection cap, held-open connections, stall after the `pnet` nonce, many sources (not tested in S7) | **PS-184** |
| e | Several TCP+pnet connections per peer under loss, and re-measure the CPU-bound cases (10 Gbit link, flood rates) on hardware without foreign load | **PS-185** |
| f | The host rule E1 of spec §4.2.4, documented in the node image with the **Initial-only match** (a per-packet limit would meet a member's own 90 000 packets per second at 1 Gbit) and a positive and a negative control; a sweep of `max_incoming` and `max_pending_incoming` after the pull request | **PS-190** (E1 and Retry hardening on public and private QUIC ports) |

Values proposed by S7 for (f), from its runs only and for the hardening card to confirm: E1 matches only QUIC
Initials (first UDP payload byte 0xC0 to 0xCF) and limits per source address to 50 per second with a burst of
100 (one real source at 10 000 per second was held to 54 per second and a second member connected in 13 to 15 ms).
It does not stop 64 sources or spoofed sources. A global cap of 2 000 Initials per second bounds the CPU (0.35
cores) but also drops members' Initials (3 to 4 of 36 connects fail). The arithmetic bound on half-open
connections (about 5 000 Initials per second times the 5 s handshake timeout) suggests a cap of the order of 256
to 1 000; it is not measured.

### 2.6 Constraints for the implementation

- The gate used in S7 is the allow-list behaviour (`libp2p-allow-block-list`), not the spec §4.2.3 construction
  (no governance log, canonical-form checks or generation counters); its decision cost was 19 to 25 ns,
  independent of the set size. The real gate is PS-091.
- Handbook engineering rules: everything from the network is validated with size limits before processing, and
  configurable values live in validated files. Block and range sizes, queue depths and stream counts are
  configuration values, never constants.
- Docker's `--internal` networks drop packets whose source address is outside the subnet. A spoofed-flood lab on such
  a network needs the spoof space inside the subnet (S7 used 100.64.0.0/10 plus a static route).

## 3. Consequences

Positive:
- One stack, one node identity, one gate; the same code on QUIC and on TCP+pnet.
- The 80%-of-iperf3 criterion holds on 1 Gbit for every option (the options cannot be told apart there).
- Parallel download from replicas triples throughput under loss for either transport.

Negative / accepted:
- **Private networks by default miss the loss criterion**: TCP+pnet is 1.1x the single-TCP-stream baseline against
  the required 2x (3.6 Mbit/s per connection, 11.1 with 3 replicas). This is the price of the stealth default of
  ADR 0003. Until PS-185 shows otherwise, F25-class transfers on a private network under 1% loss are slow
  (1 GiB in about 40 minutes on one connection). It is a known gap against spec §8, recorded in the S7 row.
- The public-network pass is marginal (2.0 to 2.1x with Cubic) and depends on the user's baseline; BBR through the
  vendored patch is what gives a margin. **Which congestion controller is the default of the product is not decided
  here**: PS-182 makes it selectable and the choice is made with its measurements.
- A vendored patch of libp2p-quic is a maintenance burden until an upstream release carries the hooks.
- Our own `ConnectionHandler` is code we own (PS-181).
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

## 5. Follow-ups

Existing cards: PS-181, PS-182, PS-183, PS-184, PS-185 (section 2.5), PS-031 (the data plane), PS-091 (the gate).
Cards created by the producer, and one proposed:

| Title | Owner | Points |
|---|---|---|
| PS-190: E1 documented in the node image (Initial-only match, positive and negative control) and the `max_incoming` / `max_pending_incoming` sweep after the QUIC patch (2.5 f) | security-lead | 3 |
| Report noq "too many gaps in stream buffer" upstream, only if iroh-blobs becomes an option again | network-engineer | 1 |

## 6. References

- S7 report (studio-internal): verdict, sections 1 to 3 (results), 4 (findings), 5 (the decision text), 6, 7.
- Spec §4.2.3 (gate), §4.2.4 (E1 to E3), §4.2.6, §4.2.7; ADR 0003 (reasons); spike S3 report.
- libp2p-stream 0.5.0-alpha `src/shared.rs`; libp2p-quic 0.14.0 `config.rs`, `transport.rs`; noq-proto 1.4.0
  `connection/streams/recv.rs`, `connection/assembler.rs`; iroh 1.4.1 examples `incoming-filter.rs`, `auth-hook.rs`.
- RFC 9000 §8.1 (address validation, Retry): https://www.rfc-editor.org/rfc/rfc9000#section-8.1
- Spec §4.3, §4.5, §8.

## 7. Compliance with the card

- Criterion 1, item "data plane": sections 2.1 to 2.6.
- Criterion 2: decision-log rows, the §4.3 data-plane text, the §7.1 benchmark definitions and the S7 row of spec §8.
- Criterion 3: section 1.1 (the four user decisions) and 2.5 b (the vendored patch), recorded in the spec decision
  log and in the S7 row.

## 8. Reproduce

`spikes/s7/run.sh <output-dir> [group ...]` (default groups `baseline m1-lan m1-lan10 m1-lossy m2 m3 m4 m4-retry m5
m6 cc cpu`, about 2 hours; extra groups `m1-raw` and `lossy-full`, which runs complete 1 GiB loss transfers of
12 to 50 minutes). Only Docker, bash and python3 are needed. It builds the four crates in the pinned Rust image
(`sha256:48b7f435…50af5b8`) and a runtime image pinned by digest (`debian@sha256:7ff6ba31…`), creates a Docker
`--internal` network and six containers named with `S7_PREFIX` (default `pigeon-ps007`; reviewers use their own),
and removes everything at the end. Cold build with empty volumes: 353 s (266 s in the independent run). Warm
rebuild of one crate: 15 to 60 s. The raw results of the report are in `spikes/s7/results/main` and the three
`main-m4*`, `main-full*` directories.

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written; status Accepted. Records the S7 user decisions of 2026-10-23 and applies ADR 0003's fail path to private networks |
| 2026-10-23 | PS-018 (rework) | Pending-sign-off marker (ADR 0003 §6 q1) in the status and in 2.2; questions 2 and 3 no longer called answered (2.4); condition 2.5 f mapped to PS-190 |
| 2026-10-23 | PS-196 | User sign-off of ADR 0003 §6 recorded: pending and interim wording replaced in the status, 2.2 and 2.4 |
| 2026-10-23 | PS-196 (rework) | 2.4 item 2: the QUIC switch waits for PS-182 and PS-190; question 3 recorded as confirmed by the user |
| 2026-11-08 | PS-1101 | 2.1 transport bullet and 2.2 rows Public and Client to gateway node: QUIC holds where the node's QUIC listener is on, TCP + Noise + Yamux otherwise (the default `--listen` is TCP only until the M5 distributed DoS run, spec §1, decision-log row of 2026-11-08; aligns with ADR 0003, PS-1099). Wording only: no value changed |
