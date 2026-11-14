<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0003 — Private network transport: pnet only on TCP, one port per network, browser

- Status: **Accepted** (2026-10-23, card PS-196). The user signed off on 2026-10-23 (user decision, given in chat
  to the producer): QUIC is optional on private networks, off by default and with a warning; the default "off" is
  confirmed. Answers to questions 1 to 3: section 6. The default **off** is also the outcome of the §3.6 decision
  rule on the S7 results, and the S7 fail path applies to private networks (ADR 0009 §2.4).
  Turning QUIC on shows a clear warning of what it reveals (section 4, spec §4.6), and the switch is not offered in the
  UI, CLI or SDK until PS-182 and PS-190 are Done (section 3.6). The default `--listen` of `pigeon-node` is a
  separate default: TCP only until the M5 distributed DoS run, spec §1, decision-log row of 2026-11-08 ("QUIC stays off
  by default until the M5 distributed DoS run"); the QUIC listener of a private network follows its policy (section
  3.6, default off; spec §4.6). It changes no value of this ADR.
- History: the revision log of section 10; earlier text in git 79d8b74.
- Amended 2026-11-14 by PS-1202: re-pointed cites after the ADR 0011, 0012, 0021 and 0024 rewrites.
- Date: 2026-10-22
- Author: TD-PS073, TD-PS073-r2 (technical-director) · Reviewer: security-lead
- Spec: `docs/architecture/v1-design.md` §1, §4.2, §4.3, §4.3.1, §4.6, §4.8, §7.3, §8 (S3, S7), §9
- Inputs: spike S3 report, libp2p multi-network (studio-internal; spike S3, card PS-003, verified by TD and QA)
- Evidence: spike code `spikes/s3/` (studio-internal, throwaway; reproduce commands in S3 "How to reproduce") and the libp2p, quinn
  and rustls sources listed in section 8, read in the `pigeon-cargo-registry` volume on 2026-10-22.
- **Custom construction:** the membership gate (section 3.3) is a construction of ours on top of libp2p and
  governance (§4.6). It is marked for **security-lead review** (§9 of the spec, handbook rule).
  It applies to every connection of a private-network swarm, not only to QUIC; implementation card PS-091.
- Language: English. Appendix A quotes the English spec `docs/architecture/v1-design.md` (r3).

## 1. Context

The spec promises three things that cannot all hold with rust-libp2p 0.57.1:

1. §4.2: each private network isolates its transport with a shared key (`pnet`), and a node needs a
   membership certificate on top of it.
2. §4.2: ports come from a configurable range, "a single port for all networks if the spike allows it".
3. §4.3: the data plane goes "always over a direct QUIC connection"; the client reaches its gateway node
   over QUIC, or over WebTransport in the browser.

Facts established by S3 (re-checked by TD and QA; source lines re-read for this ADR, section 8):

| # | Fact | Evidence |
|---|---|---|
| F1 | `pnet` wraps only raw byte streams (`PnetConfig::handshake<S: AsyncRead + AsyncWrite>`). It cannot be applied to QUIC, whose transport already yields an authenticated, multiplexed `(PeerId, Connection)`. QUIC+pnet does not compile. | S3 (b), `spikes/s3/examples/quic_pnet_attempt.rs` |
| F2 | One listener has one PSK. There is no "pick the PSK by what arrives" API. | S3 (a).4 |
| F3 | `libp2p-tcp 0.45.0` sets `SO_REUSEPORT` on every listening socket. A second `listen_on` on the same port succeeds silently and the kernel splits incoming connections between networks (25-55% of legitimate dials succeeded in three runs). The node itself must reject duplicate ports. | S3 (a).3, `same_port_two_networks_is_not_reliable` |
| F4 | `libp2p-quic 0.14.0` binds its UDP socket without `SO_REUSEPORT` (`transport.rs` `create_socket`), so a second QUIC listener on the same UDP port fails to bind instead of splitting. Read in source, not measured. | section 8 |
| F5 | `pnet` writes a 24-byte nonce to every TCP connection before reading anything. It does **not** hide that a node listens on the port, and the "24 random bytes, then silence" behaviour is itself recognisable. What it hides: multistream-select, Noise, the per-network PeerId and any libp2p protocol. It rejects non-members before any asymmetric cryptography. | S3 (a).4, (c) |
| F6 | A wrong PSK produces no recognisable error, only non-deterministic Noise/multistream garbage. | S3 (c) |
| F7 | QUIC without pnet works; its TLS ALPN is the constant `libp2p` (`libp2p-tls 0.7.0`, `P2P_ALPN`), not configurable. Any party that reaches the UDP port completes the QUIC/TLS 1.3 handshake and receives the node's self-signed certificate, which carries its PeerId. | S3 (b), section 8 |
| F8 | rust-libp2p offers connection gating at establishment: `NetworkBehaviour::handle_established_inbound_connection(conn, peer, local, remote)` and `handle_established_outbound_connection(...)` return `Err(ConnectionDenied)` before any handler (and therefore any stream, identify or protocol) exists; the swarm then emits `IncomingConnectionError` and drops the connection. `handle_pending_inbound_connection` sees only addresses, no PeerId. | `libp2p-swarm 0.48.0` `behaviour.rs` l.137-208, `lib.rs` l.734-765 |
| F9 | Browser: no native WebTransport server in rust-libp2p (`libp2p-quic` rejects `/quic-v1/webtransport`; issue #2993 open, three server PRs closed unmerged). WebRTC-direct server exists as `libp2p-webrtc 0.10.0-alpha` (webrtc-rs 0.17), listener announces `/webrtc-direct/certhash/…`; dial not validated end to end, never tried with a real browser. | S3 (d) |
| F10 | `libp2p-quic 0.14.0` calls `incoming.accept()` on every incoming QUIC connection (`transport.rs` l.595). It never uses quinn's address validation (`Incoming::retry`, `remote_address_validated`, `may_retry`, quinn 0.11.12 `incoming.rs` l.52-95) and does not expose quinn's `ServerConfig::max_incoming` (default 65 536, quinn-proto 0.11.19 `config/mod.rs` l.251). `accept()` processes the ClientHello, so the server's ECDHE and certificate signature are done before the swarm learns of the connection. The swarm calls `handle_pending_inbound_connection` (and so `libp2p-connection-limits`) only afterwards, on `TransportEvent::Incoming` (`libp2p-swarm 0.48.0` `lib.rs` l.947-990). | section 8 |
| F11 | `libp2p-quic 0.14.0` builds one client TLS config without an expected PeerId (`config.rs` l.81: `make_client_config(keypair, None)`) and reuses it for every dial (`transport.rs` l.297). `libp2p-tls` can check an expected PeerId (`make_client_config(.., Some(peer))`, `verifier.rs` l.118-123), but libp2p-quic does not pass one. A QUIC dialer therefore completes TLS 1.3 with whoever answers at the address and sends it its certificate (its per-network PeerId) before the swarm compares PeerIds. | section 8 |
| F12 | `libp2p-tls 0.7.0` sets `crypto.key_log = Arc::new(rustls::KeyLogFile::new())` in the client and the server config (`lib.rs` l.65, l.90). `rustls 0.23.46` `KeyLogFile::new` reads `SSLKEYLOGFILE` and, if it is set, writes the TLS session secrets to that file (`key_log_file.rs` l.81-95). Any process that uses libp2p QUIC (public or private network, native client) writes its traffic secrets to disk when that variable is set. | section 8 |
| F13 | `libp2p-swarm-derive 0.36.0` composes `handle_pending_inbound_connection`, `handle_established_inbound_connection` and `handle_established_outbound_connection` field by field, in declaration order, each call followed by `?` (`lib.rs` l.272-305, l.340-356). A field declared before the gate is called, and builds its handler, before the gate can deny. | section 8 |

Consequences of F1-F5 for the spec text: a private network over `pnet` is a TCP network; it needs its own
TCP port; and "data plane always over direct QUIC" is false for a pnet-only private network. Something has
to give. Three options follow.

## 2. Options

### Option 1 — Private networks over TCP+pnet only (the plan B of spec §8, S3 row)

Each private network listens only on TCP → pnet (XSalsa20) → Noise → Yamux. Control plane and data plane
of a private network both run on that connection. The public network keeps QUIC+TCP.

- Protects: an outsider without the PSK sees one open TCP port per network that emits 24 bytes and waits
  (F5). It learns no stable identifier, cannot tell which network, and costs the node one XSalsa20 setup,
  no asymmetric crypto. The reject path cannot be reached with a spoofed source address: the TCP
  handshake must complete first (the kernel handles SYN floods). Membership is still checked after pnet,
  by the same gate as in option 2 (section 3.3, rule 3).
- Risks:
  - **Data plane on TCP.** Yamux multiplexes all streams on one TCP flow: a lost segment stalls every
    stream (head-of-line blocking). S7's lossy criterion (50 ms, 1% loss, ≥2× current UI, no stalls) is
    the case where this hurts most, and parallel download from several replicas (§4.3) multiplies it.
    S7 measured it: TCP+pnet misses the loss threshold (3.6).
  - **Weaker NAT traversal.** DCUtR hole punching over TCP (simultaneous open) succeeds less often than
    over QUIC/UDP. More private-network traffic falls back to "via another member node reachable from
    the Internet" (§4.3), loading those nodes.
  - **Excludes 2 of the 3 S7 candidates** for private networks: iroh-blobs and HTTP/3 (quinn) are
    QUIC-only and have no pnet. Only "own protocol over libp2p streams" runs on TCP+pnet, and S7 chose
    it (ADR 0009).
  - The spec sentence "data plane always over direct QUIC" becomes false for every private network, for
    good, not only as a fallback.
  - **No in-band recovery after a missed PSK rotation.** A node that was offline (not expelled) while
    the PSK rotated cannot complete pnet with anyone. It recovers only if the new key reaches it outside
    that network (section 3.4).
- Cost: lowest. No new construction beyond the membership gate that TCP needs anyway (section 3.3);
  pnet and Noise are upstream.

### Option 2 — QUIC for private networks gated by the membership certificate, TCP+pnet kept

Each private network listens on **TCP+pnet** (as in option 1) **and on QUIC without pnet**, on its own
port. A connection is admitted only if the remote per-network PeerId holds a valid, non-revoked
membership certificate in the local governance log (§4.6); otherwise it is denied before any stream (F8).
The same gate covers TCP+pnet, QUIC and every other path into the swarm. Details in section 3.3.

- Protects: content, membership list and every protocol. A scanner without a certificate cannot open a
  single stream, run identify, or learn which network the port belongs to. Members keep the property
  "without a valid certificate you do not get in, even with the key" on both transports.
- **Accepted leak (this is the privacy change):** anyone who reaches the UDP port can complete a QUIC/TLS
  handshake and learn (a) that a libp2p QUIC endpoint is there (ALPN `libp2p`) and (b) the node's
  **stable per-network PeerId** (F7). They do not learn which network it is, who the other members are,
  or anything else. Because the PeerId is stable, a scanner can recognise the same node across IP or port
  changes (tracking), which TCP+pnet does not allow. Passive on-path observers do not learn the PeerId:
  TLS 1.3 certificates travel in encrypted Handshake packets.
  Two more leaks:
  - **Outbound.** A QUIC dialer shows its per-network PeerId to whoever answers at the dialed address,
    before the mutual check (F11). The gate denies dials that do not name a member PeerId (section 3.3,
    rule 4); what remains is an attacker who controls an address listed for a member (stale address, IP
    reuse, hijack), until the upstream fix in section 3.3.1 lands.
  - **Fingerprint.** The same port number answering on TCP with 24 bytes and silence (F5) and on UDP with
    libp2p QUIC identifies the host as a Pigeon private-network node, not just as some libp2p node.
- Risks:
  - **Custom construction** (gate + its relation to governance state) → security-lead review.
  - **Asymmetric crypto for anyone, not bounded today.** Every inbound QUIC Initial costs the node an
    ECDHE plus a signature before anything of ours runs (F10). `libp2p-connection-limits` and any per-IP
    limit inside the swarm only cap concurrency **after** that cost is paid, and spoofed source addresses
    bypass per-IP limits. Real enforcement points and what stays unprotected: section 3.3.1.
  - **Governance skew.** A node whose log is behind denies a newly admitted member on both transports
    (false deny) until the admission reaches it through log replication between admitted peers; it may
    also still admit a just-expelled node until the revocation reaches it (the same window as the PSK
    rotation on TCP). TCP+pnet does not heal false denies any more, because it uses the same gate.
  - Two listeners and two ports (TCP + UDP) per private network; more firewall/NAT rules per network.
- Benefits: QUIC data plane and QUIC hole punching for private networks; all 3 S7 candidates stay
  eligible (if they meet section 3.5); spec §4.3 stays almost intact. QUIC to admitted peers is the
  only in-band resync path for a node that missed a PSK rotation (section 3.4).
- Cost: medium. One `NetworkBehaviour` (the gate) on top of the governance log that M3 builds anyway,
  plus the port registry (PS-076) covering UDP. Plus a vendored, pinned patch of libp2p-quic and an upstream PR (section 3.3.1).

### Option 3 — Fork `libp2p-quic` / `libp2p-tls` with an ALPN derived from the PSK

Replace the constant ALPN `libp2p` with e.g. `HKDF(psk, "pigeon.alpn.v1")`, so a server aborts with
`no_application_protocol` before sending its certificate. Rejected (section 7, item 2): anyone on the path
decrypts the QUIC ClientHello (RFC 9001 §5.2), so the ALPN is a **per-network bearer token sent in the clear**
that labels the network's connections and lets an observer enumerate its nodes (§4.3.1); the ECDHE cost is
only partly avoided and spoofed Initials still reach `incoming.accept()` (F10); it is a custom construction on
TLS/QUIC internals **and** a fork of two libp2p crates to rebase on every libp2p release. Cost: highest, recurring.

### Comparison

| | 1. TCP+pnet only | 2. Cert-gated QUIC + TCP+pnet |
|---|---|---|
| Outsider learns a node listens | yes (F5) | yes |
| Outsider learns a stable identifier | no | **yes: per-network PeerId** (not the network) |
| Whoever answers an outbound dial learns the dialer's PeerId | no (pnet first) | only at an address listed for a member (F11, rule 4) |
| Host recognisable as a Pigeon private node | weakly (24 bytes, silence) | **yes** (same port TCP pnet + UDP libp2p QUIC) |
| Passive observer can tag a network's traffic | no | no |
| Outsider can enumerate a network's nodes | no | no |
| Cost to reject a non-member | XSalsa20 setup | full TLS 1.3 handshake |
| Reject path reachable from spoofed sources | no (TCP handshake first) | **yes, until upstream Retry** (F10) |
| Data plane | TCP + Yamux (HoL) | QUIC; TCP+pnet fallback |
| Hole punching | TCP only | QUIC + TCP |
| In-band resync after a missed PSK rotation | no | yes, over QUIC |
| S7 candidates usable in private networks | 1 of 3 | 3 of 3 if gateable |
| Custom construction | membership gate (TCP) | membership gate (all transports) |
| Upstream maintenance | none | a vendored patch of libp2p-quic; one upstream PR |

## 3. Decision (recommended)

**Option 2 as the architecture**: every private network runs TCP+pnet, and QUIC behind the membership gate
is available per network through a policy switch (3.6). Option 1 is what a network gets with QUIC off.
The default of that switch is **off** (3.6).

### 3.1 Transport matrix

| Network | Listeners | Admission |
|---|---|---|
| Public | QUIC + TCP (Noise + Yamux); a node listens on QUIC only if its owner asks, the default `--listen` is TCP only until the M5 distributed DoS run (spec §1, decision-log row of 2026-11-08) | as in §4.3 (no pnet, no certificate) |
| Private, QUIC on by policy | TCP → pnet → Noise → Yamux **and** QUIC | TCP: PSK, then membership gate. QUIC: membership gate. Rules in 3.3 |
| Private, QUIC off (the default, 3.6) | TCP → pnet → Noise → Yamux | PSK, then membership gate (option 1) |
| Client ↔ gateway node | native client: it dials the address the gateway listens on, TCP with Noise and Yamux on the default listener, QUIC only where the gateway's QUIC listener is on; browser: WebRTC-direct (3.7) | not a network member; never pnet |

Each private network keeps its own libp2p instance and keypair (§4.2). The same per-network keypair
signs the TCP/Noise and the QUIC/TLS handshakes; nothing is shared with the public instance or with other
networks. A private instance never joins Amino or the public network with its per-network PeerId.

### 3.2 Ports

- One port **per private network**, taken from the configurable range (§4.2). Recommended: the same number
  for its TCP (pnet) and UDP (QUIC) listeners, so one firewall rule "port N tcp+udp" serves a network.
  Cost: that pair fingerprints a Pigeon private node (section 2, option 2). Different numbers would
  not hide it from a scanner that probes every port, so the recommendation stands.
- No single shared port for several networks in v1 (F2, F3). The node keeps a port registry and refuses
  to give the same `(protocol, port)` to two instances (public, each private network, client endpoint),
  because libp2p-tcp would accept it silently (F3). Card PS-076 implements it; this ADR widens it to UDP.
- A single shared port remains possible only with our own demultiplexing listener (S3 (a).5, trial
  decryption). Not in v1; reopen only if the number of networks per node or firewalls demand it.

### 3.3 Membership gate (custom construction — security-lead review) [R2: rewritten]

Inputs: the local, verified governance log of the network (§4.6). `M(net)` = the set of per-network
PeerIds that hold a membership certificate valid under the policy at the head of the local log, not
revoked and, if certificates carry an expiry (governance design, M3), not expired. Only verified log
entries feed `M`; rendezvous records, peer exchange and addresses in invitations never add to it.
With witnessed finality, `M(net)` takes additions at finality and removals at once, and the gate has one more class: an
expelled witness keeps a governance-only connection until its expulsion is final (spec §4.6.15, G1). The gate admits that
class for the governance protocol alone (spec §4.6.15, G1′, W-8); rules 7 and 8 stand (G2).

Rules:

1. **Placement.** The gate is a `NetworkBehaviour` and the **first field** of the per-network derived
   behaviour. `libp2p-swarm-derive 0.36.0` calls the fields in order with `?` (F13), so any field before
   the gate would build its handler and see the connection before the deny. A test with a recording
   behaviour as the second field proves it never sees a denied connection.
2. **Deny by default.** The gate classifies every connection of the private-network swarm by its address,
   with an allowlist:
   - TCP (the swarm's only TCP stack is TCP → pnet → Noise → Yamux): admit iff `peer ∈ M`.
   - QUIC (`/udp/…/quic-v1`): admit iff the network policy has QUIC on **and** `peer ∈ M`.
   - `/p2p-circuit` (relayed signalling, needed by DCUtR): admit iff the relay PeerId **and** `peer` are
     in `M`.
   - Anything else (WebRTC, WebSocket, WebTransport, memory, any future or unparseable address): deny.
   The classifier fails loudly: tests cover unknown protocols, empty and unparseable addresses, and a new
   transport that is not on the list (handbook guard rule).
3. **Inbound** (`handle_established_inbound_connection`): verdict of rule 2, with the PeerId authenticated
   by libp2p-tls (QUIC) or Noise inside pnet (TCP). No stream, identify or protocol runs on a denied
   connection (F8). This is the TCP mechanism that §4.2 "certificate checked after pnet" needs.
4. **Outbound (mutual).** `handle_pending_outbound_connection`: deny when `maybe_peer` is `None` or not in
   `M`, on every transport: a private-network swarm never dials an address without an expected member
   PeerId (F11). `handle_established_outbound_connection`: verdict of rule 2 for **every**
   `role_override` (`Dialer` and `Listener`; DCUtR hole-punch dials arrive with `Listener`) and every
   `port_use`.
5. **No certificate exchange path in v1.** Admission depends only on the local log, on both transports.
   There is no "present your certificate" protocol. If a later card adds one, it is reachable only on
   TCP+pnet (PSK holders), it is exactly one protocol with size limits on every message, it is the only
   handler on that connection, and it gets its own security-lead review.
6. **Canonical identifiers.** Each per-network PeerId taken from a log entry is validated in canonical form
   (exact length, key type, identity multihash of the encoded public key, decode then re-encode gives the
   same bytes) before it enters `M`, and the gate compares canonical bytes only (handbook canonical-form
   rule). Requirement on governance (M3): the admission entry names the node's per-network PeerId.
7. **State lives in the gate, inside the swarm task.** The governance component sends each new verified
   log head to the swarm task as an event carrying the full set `M` and a **generation counter**. No other
   task reads or writes `M`; nothing shares a lock with it. Each admitted connection records the
   generation it was admitted under.
8. **Re-check on every change.** On every new generation the gate re-evaluates **every** open connection
   against the full new set (not only the removed PeerIds, so a coalesced or missed intermediate update
   cannot leave a connection admitted under an old generation) and closes each one that no longer passes
   (`ToSwarm::CloseConnection`; `Swarm::close_connection`, `lib.rs` l.656). A timer armed at the earliest
   certificate expiry in `M` runs the same re-check. Expulsion therefore closes the expelled node's open
   connections on both transports at once; the PSK rotation of §4.6 continues as before.
9. **Turning QUIC off** (policy change) closes every QUIC connection of that network and removes its QUIC
   listener (`Swarm::remove_listener`, `lib.rs` l.397), so the UDP port is unbound and returned to the
   port registry. Turning it on adds the listener.
10. **Logs and key material.** Denials are counted in metrics. Logs never contain PSKs, private key
    material or key bytes. **The node refuses to start when `SSLKEYLOGFILE` is set** (any value,
    including empty), because libp2p-tls would write TLS secrets to disk (F12); a test proves it. This
    applies to the public network too, and to every process that uses libp2p QUIC (CLI, native client,
    `sdk-node`). Guard: card PS-097.

What the security-lead review must confirm: the gate cannot be bypassed by a connection that reaches a
handler through another code path (rules 1-2); `M(net)` is computed only from verified, canonical log state
(rules 6-7); the outbound check (rule 4); the re-check on change and expiry (rule 8); behaviour on log skew
and during PSK rotation (3.4); the DoS enforcement points (3.3.1).

### 3.3.1 Denial of service on QUIC [R2: new]

The gate cannot limit the cost of rejecting a non-member: by the time any `NetworkBehaviour` runs, the
node has done ECDHE and a signature (F10). Where limits really apply:

| # | Enforcement point | Stops | Does not stop |
|---|---|---|---|
| E1 | **Host per-source UDP rate limit** on each private network's QUIC port (packet filter in front of the process; the node image documents the rule, the port registry gives the port) | floods from few real source addresses, before quinn sees a packet | spoofed sources (each looks new); distributed floods below the per-source rate. A global cap on the port bounds CPU but also blocks members during a flood |
| E2 | **QUIC address validation (Retry) or an `Incoming` filter**, via a **vendored, pinned patch of libp2p-quic** (`[patch]`, PS-182, ADR 0009 §2.5 b) while an **upstream PR** is prepared (not a maintained fork): an option to answer unvalidated Initials with `Incoming::retry()`, or a hook that can `accept`/`retry`/`refuse`/`ignore` an `Incoming` before `accept()`; the same patch exposes quinn's `max_incoming` and passes the expected PeerId of a dial to `make_client_config` (F11) | spoofed sources: they never receive the Retry token, so they cost a stateless token check, no ECDHE or signature | real-source floods (one extra round trip, then full cost) |
| E3 | quinn `max_incoming` (needs E2's patch to be configurable) and `libp2p-connection-limits` `max_pending_incoming` / `max_established_incoming` / per peer | memory and task growth | the crypto cost: they act after it is paid |

What stays unprotected in v1 until E2 is released upstream and adopted: a flood of spoofed-source
Initials makes the node pay one ECDHE and one signature each, limited only by E1's global cap and the CPU,
and the CPU is shared by every network of the process. A node that listens on QUIC for the public network exposes the
same cost on that port (the baseline in M4); since the default `--listen` is TCP only until the M5 distributed DoS run
(spec §1, decision-log row of 2026-11-08), that exposure exists only where the owner turned the QUIC listener on. QUIC on
a private network adds that exposure to a node that is private only. This is the main reason for the default in 3.6. TCP+pnet has no such path (option 1).

### 3.4 Dialing, fallback and stale governance [R2: rewritten]

- A node dials only PeerIds in `M` (rule 4). With QUIC on, it dials both the QUIC and the TCP+pnet address
  of a peer and keeps the first connection that passes the gate; the data plane prefers QUIC when both
  exist. QUIC denied or unreachable (UDP blocked, policy) → TCP+pnet; only performance drops.
- Invitations and encrypted rendezvous records (§4.3.1) list every address of each node per network.
- **Log behind, same PSK.** The node connects, on either transport, to peers that are in `M` on both
  sides and replicates the governance log from them. It denies newer members until their admission
  arrives (false deny; healed by replication, not by TCP).
- **Missed PSK rotation (node offline, not expelled).** It cannot complete pnet with anyone, so **QUIC to
  admitted peers is its only in-band resync path**: they still have it in `M`, it still has them. With QUIC
  off for that network, the node recovers only if the new key reaches it outside that network (for
  example E2EE to its owner's identity, as §4.6 delivers the first key) or by being admitted again. The
  governance design (M3) must say which; open point in section 6.
- **New member.** It receives the governance log together with its certificate and PSK (§4.6, step 3), so
  its `M` already holds the approving nodes, and its invitation lists addresses of nodes whose log
  includes its admission. Other nodes deny it until the admission reaches them.
- **Per-network PeerId rotation** (for example at certificate renewal, to limit tracking) would lock
  out every node whose log has not yet seen the new PeerId, on both transports. Not in v1; recorded in
  section 6.

### 3.5 Data plane in private networks

Whatever wins S7 must, for a private network: (i) authenticate with that network's keypair, (ii) apply
the same membership gate before any application byte, (iii) take its port from the port registry,
(iv) if it runs outside the gated swarm (iroh-blobs, HTTP/3 with quinn), subscribe to the gate's
membership generations and close its connections to a peer as soon as that peer leaves `M`, and all of
them when QUIC is turned off. A candidate that cannot do all four is not eligible for private networks.
The candidate "own protocol over rust-libp2p streams" meets them by construction (it runs inside the gated
swarm) and is the only one that also runs on TCP+pnet; S7 chose it (ADR 0009). With QUIC off by default
(3.6), it is the only candidate for private networks unless a network opts in.

### 3.6 Per-network policy switch and its default [R2: rewritten]

Add to the governance policy (§4.6) a setting **"QUIC on the network"** (on / off), changed like any other
policy change. Off = option 1 for that network. **User decision, 2026-10-23: off.** The switch is not offered in the UI, CLI or SDK until PS-182
(vendored libp2p-quic patch with `max_incoming`, `max_pending_incoming` and the Retry hook) and PS-190 (rule E1
on Initials only, with controls, and the cap sweep) are Done; E1 alone is not enough, and Retry is not a
precondition until PS-183 closes (spec §4.6).

The technical-director first proposed **on** (r1: QUIC data plane without head-of-line blocking, better hole
punching, in-band resync); the security-lead (SL-PS073) proposed **off** until S7 shows that TCP+pnet misses the
thresholds **and** M4 shows a bounded reject cost, with TCP+pnet held to the **full** S7 thresholds because it
decides the default. The TD adopted that position (r2): the QUIC reject cost is not bounded against spoofed
sources with libp2p-quic 0.14.0 (F10, 3.3.1). History in git 79d8b74. The cost of off
is known and stated: no in-band recovery after a missed rotation (3.4), weaker hole punching, one data
plane candidate for private networks. Rule for changing it: the default becomes **on** through a new
decision-log entry only if S7 M1(c)/M2(c) miss the thresholds **and** M4 shows a bounded reject cost
(section 5). If TCP+pnet misses and M4 is not bounded, the S7 fail path applies (revise the data plane
design). Once the switch is offered (the precondition above), a network can turn QUIC on at any time by policy,
after the warning of section 4 (spec §4.6), and accepts the leaks of section 2 when it does.

**S7 outcome (ADR 0009 §2.4).** The decision rule above was applied to the S7 results: TCP+pnet misses
the loss threshold (1.1x the single-TCP-stream baseline against 2x; 99.8% of a 1 Gbit LAN passes) and M4 is **not
bounded** on libp2p-quic 0.14.0 as released (spoofed Initials at 10 000 per second cut a running transfer to 267
to 815 Mbit/s; with Retry the transfer holds up to 40 000 per second but members' connects fail 6 of 36, cause
unknown). So the default stays **off** (confirmed by the user on 2026-10-23, section 6) and the S7 fail path applies to private networks: several TCP+pnet
connections per peer (card PS-185), QUIC per network by policy, and a new look at the default after the
upstream pull request and the Retry defect (cards PS-182, PS-183). The default can become **on** only through a new
decision-log entry.

**The node-wide listener default (2026-11-08).** The default `--listen` of `pigeon-node` is TCP only until
the distributed DoS run of M5 passes its row bound; the QUIC listener of a private network follows that network's policy
(the per-network default below, off; the switch of spec §4.6); PS-182 and PS-190 ship QUIC behind the
operator setting, default off, and no longer restore the default listener (spec §1, decision-log row "QUIC stays off by
default until the M5 distributed DoS run", 2026-11-08). The per-network default of this section stays **off**, and the
default of either changes only through a new decision-log entry. No value of this ADR changes.

### 3.7 Browser transport

- WebTransport is removed from §4.3 until rust-libp2p has a native server (issue #2993).
- **Planned: WebRTC-direct** (`libp2p-webrtc 0.10.0-alpha` on the node, `libp2p-webrtc-websys 0.5.0` in
  the browser). The address carries the `certhash` of the node's WebRTC certificate, so the browser
  authenticates the node without a domain or TLS certificate, as §4.3 requires. The node persists that
  certificate (`Certificate::serialize_pem` / `from_pem` exist in 0.10.0-alpha) with its other private
  keys, so the address does not change on restart.
- **Pending a real browser test: card PS-078** (Playwright/Chromium against a native node). Until it
  passes, the web client cannot depend on it. S3 could not even complete a native→native WebRTC-direct
  dial inside Docker (ICE timeout).
- If PS-078 fails: (a) our own WebTransport endpoint (`wtransport`/`h3` plus a libp2p-style
  authentication by hand) — a custom construction for security-lead review and another UDP port; or
  (b) postpone the web, as S1's fail path already allows. Secure WebSocket is rejected (needs a domain and
  TLS certificate, contradicts §4.3); plain `ws://` is blocked by browsers on HTTPS pages.
- Clients never hold the PSK (§4.6 gives it to nodes only), so client ↔ node never uses pnet. Which
  identity the client endpoint shows, and to whom it reveals the node's networks, is out of this ADR
  (open point, section 6). WebRTC is never accepted by a private-network swarm (3.3, rule 2): the
  browser reaches only the client endpoint.

## 4. Consequences

Positive:
- Private networks keep today's stealth by default (TCP+pnet) and can opt into QUIC (no Yamux
  head-of-line blocking, better hole punching, all S7 candidates) per network; §4.3 states the fallback.
- Defence in depth: TCP+pnet needs PSK + certificate; QUIC needs the certificate; nothing runs for a
  non-member on either. One gate, first in the behaviour, deny by default, covers every transport.
- No maintained fork of libp2p; the gate uses public libp2p API (F8). One vendored, pinned patch of libp2p-quic and one upstream PR (3.3.1, E2).

Negative / accepted:
- **Privacy change (accepted by the user on 2026-10-23), only for networks with QUIC on:** an outsider learns the
  node's stable per-network PeerId and that it runs libp2p, though not which network; the TCP+UDP port
  pair marks it as a Pigeon private node; whoever controls an address listed for a member learns the
  dialer's PeerId (F11). §4.2 and §4.8 must say so. Turning QUIC on shows a clear warning of exactly these
  three leaks (stable per-network PeerId, port-pair fingerprint, dialer PeerId at a hijacked address); spec §4.6 holds
  the requirement for the network-settings and governance cards.
- With QUIC on, unauthenticated parties, including spoofed sources, can make the node do TLS
  handshakes; only host limits bound it until the upstream PR lands (3.3.1).
- With QUIC off, a node that misses a PSK rotation needs an out-of-band path or re-admission (3.4).
- Two ports (TCP + UDP) per private network with QUIC on; N networks → N port forwards on NAT routers.
- One more custom construction in the §9 list (the gate).
- Admission depends on governance replication; lag shows up as false denies on both transports.
- Web client depends on an alpha crate tied to webrtc-rs 0.17, a line upstream no longer recommends.

Affected cards:
- PS-076 (port registry): cover UDP and the client endpoint; same number for TCP and UDP of a network;
  free the UDP port when QUIC is turned off.
- PS-077 (wrong-key UX): unchanged (F6); the PSK fingerprint in the invitation still applies to TCP+pnet.
- PS-078 (browser test): it is the gate for the web transport decision in 3.7.
- PS-031 (data plane): implements 3.5 (i)-(iv) for private networks.
- **PS-091 (membership gate implementation, reviewer security-lead):** implements 3.3 rules 1-10 on
  every transport, with tests for each rule (first-field placement, allowlist incl. unknown transports,
  outbound pending/established for both `role_override`, re-check with generations and expiry timer,
  QUIC off).

## 5. What S7 must measure for this option

Same file (1 GB), same conditions (LAN; tc netem 50 ms + 1% loss) and same thresholds as spec §8
(≥80% of iperf3 on LAN; ≥2× the current UI with loss, without stalls) unless stated otherwise.

| # | Measurement | Configurations | Output |
|---|---|---|---|
| M1 | Throughput and stalls | (a) public QUIC, every candidate; (b) **private network over cert-gated QUIC**, every gateable candidate, gate on; (c) **private network over TCP+pnet+Noise+Yamux**, "libp2p streams" candidate only, gate on | table vs thresholds; longest stall per run |
| M2 | Parallel download from 3 replicas (§4.3) with loss | (b) and (c) | throughput, longest stall; shows Yamux HoL on (c) |
| M3 | Gate overhead | (a) vs (b) vs (c): time from dial to first data byte; gate check time with `M(net)` of 10, 100 and 1000 PeerIds; time from a membership change to the close of every connection of the removed peer, with 1000 open connections | ms per configuration |
| M4 | Cost of rejecting non-members under flood | Flood types: (1) one real source, (2) many real sources, (3) **spoofed random sources** (raw sockets in a throwaway network namespace). Targets: (i) **public QUIC listener (baseline)**, (ii) private QUIC with the gate, (iii) private TCP+pnet (flood types 1-2 only; spoofing cannot pass the TCP handshake). Each with and without the host per-source limit (E1), and, if the upstream PR of 3.3.1 exists by then, with Retry on (patched build inside the spike only). Increasing rates while a 1 GB member transfer runs | CPU per rejected attempt; sustained rejects/s; throughput of the running transfer vs the thresholds; time for a member to connect during the flood vs libp2p-quic's `handshake_timeout` (5 s, `config.rs` l.91); proposed values for the E1 rate, `max_incoming` and `max_pending_incoming`. **Bounded** (proposal for the user and security-lead): at the highest rate E1 lets through, (ii) keeps the running transfer within the thresholds and members connect within the timeout, with spoofed sources included |
| M5 | Gateability of each candidate | iroh-blobs, HTTP/3 (quinn), libp2p streams | PASS/FAIL per candidate on 3.5 (i)-(iv) |
| M6 | Several networks in one node | 1 and 3 private networks, each with TCP+QUIC listeners, concurrent transfers | memory and CPU per extra network; aggregate throughput |

Decision rule for S7 (applied in 3.6): the winner must pass the spec thresholds on (a) and, because TCP+pnet
is the default for private networks (3.6), on **(c) in full** (confirmed by the user, section 6, question 3).
(b) and M4 decide whether the default can change to on (3.6). If (c) misses and M4 is not
bounded, the S7 fail path applies. S7 has no NAT topology, so hole punching (TCP vs QUIC) is measured later in the e2e harness
(follow-up).

## 6. Open points and questions for sign-off

Questions for the user (through the producer), answered on 2026-10-23:
1. Accept the privacy change of option 2 for networks that turn QUIC on (stable per-network PeerId visible
   to scanners, Pigeon port-pair fingerprint, dialer PeerId visible at a hijacked member address)?
2. Default of the per-network policy "QUIC on the network": **off** until S7 shows TCP+pnet misses the
   thresholds and M4 shows a bounded reject cost (security-lead position; TD final recommendation), or on
   (TD r1 position)? Both positions: 3.6.
3. Must TCP+pnet meet the full S7 thresholds (security-lead and TD recommendation: yes, it is the
   default path), or only be reported?

**User decision, 2026-10-23 (card PS-196)**, given in chat to the producer (in Spanish; this repository is English only). In English: yes, QUIC is optional on
private networks, off by default and with a warning; the user also confirms that the default is off.
- Question 1: **accepted.** QUIC is optional per private network, and turning it on shows a clear warning of what it
  reveals (section 4, spec §4.6).
- Question 2: **off**, confirmed. It is also the outcome of the §3.6 decision rule on the S7 results.
- Question 3: **q3 confirmed by the user with q2 (M0 gate decision 2): TCP with `pnet` was held to the full thresholds and misses the loss threshold (1.1×).** TCP+pnet was held to the full thresholds, as recommended; it misses the loss
  threshold, which is why the S7 fail path applies (ADR 0009 §2.4).

Open points for other cards:
- Client endpoint: its identity and what it reveals about the node's networks to a connected identity.
- Per-network PeerId rotation to limit scanner tracking: it would lock out nodes with a stale log
  (3.4). Not in v1; security-lead to judge a design that announces the new PeerId in the log first.
- Recovery of a node that missed a PSK rotation when QUIC is off: out-of-band key delivery to the
  owner identity or re-admission (governance design, M3).
- The vendored libp2p-quic patch (PS-182), its Retry defect (PS-183), and the upstream PR and its adoption (3.3.1, E2); until then, E1 is the only bound.
- Hole punching TCP vs QUIC in the e2e harness.
- Browser data plane throughput over WebRTC data channels (criteria to be set by producer/user; PS-078
  or a follow-up).

## 7. Alternatives rejected

1. **Option 1 as the only transport, with no way to enable QUIC.** Stealthier, but pays the TCP data plane
   on every private network for good and narrows S7 to one candidate. It is the
   default, kept switchable per network.
2. **Option 3 (fork with PSK-derived ALPN).** The ALPN is readable by any on-path observer (RFC 9001
   §5.2), so it becomes a network label and an enumeration key; plus fork maintenance and a construction
   on TLS internals. It does not bound the reject cost either (F10).
3. **Membership gate with an in-band certificate exchange** (allow a short "present certificate" protocol
   before admission). It gives non-members a protocol to talk to and parse; log replication between
   admitted peers covers the same need. Not in v1 on either transport; conditions for a later card in
   3.3 rule 5.
4. **Single port with our own demultiplexing listener** (trial decryption, S3 (a).5). Feasible, but a
   custom construction maintained against every `libp2p-pnet` change, for a benefit (fewer ports) v1
   does not need.
5. **Secure WebSocket for the browser.** Needs a domain and certificate (contradicts §4.3).
6. **DoS limits inside the swarm only** (connection limits, per-IP limit in a behaviour). They run
   after the handshake crypto (F10) and per-IP counts are void against spoofed sources.
7. **A maintained fork of libp2p-quic to add Retry.** Same maintenance cost as option 3; a vendored, pinned
   patch plus an upstream PR (ADR 0009 §2.5 b) gives the same result until an upstream release carries the hooks.

## 8. References

- Spike S3 report (studio-internal): libp2p multi-network (a), (b), (c), (d); code `spikes/s3/` (studio-internal).
- `libp2p-swarm 0.48.0` (cargo registry): `src/behaviour.rs` l.137-144 (`handle_pending_inbound_connection`,
  addresses only), l.157-163 (`handle_established_inbound_connection`), l.181-189
  (`handle_pending_outbound_connection`, `maybe_peer`), l.201-208 (`handle_established_outbound_connection`,
  `role_override`, `port_use`); `src/lib.rs` l.734-765 (denial → `ListenError::Denied`,
  `IncomingConnectionError`, no handler); l.947-990 (`TransportEvent::Incoming` → pending check after
  the transport accepted), l.461 (pending outbound check), l.701 (established outbound), l.656
  (`close_connection`), l.397 (`remove_listener`).
- `libp2p-swarm-derive 0.36.0`: `src/lib.rs` l.272-286 (pending inbound, fields in order with `?`),
  l.289-305 (established inbound), l.340-356 (established outbound).
- `libp2p-tls 0.7.0`: `src/lib.rs` l.39 (`P2P_ALPN = b"libp2p"`), l.42-64 (`make_client_config`,
  optional `remote_peer_id`), l.89; l.65, l.90 (`key_log = KeyLogFile::new()`); `src/verifier.rs`
  l.118-123 (expected PeerId check).
- `libp2p-quic 0.14.0`: `src/transport.rs` l.183-196 (`create_socket`: UDP bind without `SO_REUSEPORT`);
  l.595 (`incoming.accept()` on every incoming connection), l.297 (one client config for every
  dial); `src/config.rs` l.81 (`make_client_config(keypair, None)`), l.91 (`handshake_timeout` 5 s),
  l.157-162 (server config: only transport and migration set).
- `quinn 0.11.12`: `src/incoming.rs` l.27 (`accept`), l.44 (`refuse`), l.52 (`retry`), l.63
  (`ignore`), l.85 (`remote_address_validated`), l.93 (`may_retry`).
- `quinn-proto 0.11.19`: `src/endpoint.rs` l.553-560 (`accept`), l.748 (`retry`);
  `src/config/mod.rs` l.251 (`max_incoming` default `1 << 16`), l.324 (setter).
- `rustls 0.23.46`: `src/key_log_file.rs` l.81-95 (`KeyLogFile::new` reads `SSLKEYLOGFILE`).
- `libp2p-connection-limits 0.7.0`: `src/lib.rs` l.189 (`with_max_pending_incoming`), l.201, l.225;
  l.235-252 (checks run in `handle_pending_inbound_connection`, after the transport accepted).
- `libp2p-webrtc 0.10.0-alpha`: `src/tokio/certificate.rs` (`generate`, `from_pem`, `serialize_pem`).
- RFC 9001 (QUIC-TLS) §5.2 Initial secrets: https://www.rfc-editor.org/rfc/rfc9001#section-5.2
- RFC 9000 §8.1 address validation and Retry: https://www.rfc-editor.org/rfc/rfc9000#section-8.1
- RFC 7301 (ALPN) §3.2 `no_application_protocol`: https://www.rfc-editor.org/rfc/rfc7301#section-3.2
- rust-libp2p WebTransport server issue #2993: https://github.com/libp2p/rust-libp2p/issues/2993
  (status as reported by S3 on 2026-10-22).

## 9. Compliance with the card

- The choice between TCP+pnet, the membership certificate without pnet and a fork of libp2p-quic, with risks:
  sections 2 and 3, rejected alternatives in 7. The spec changes: Appendix A (the §1 "Decisions" row of A.1,
  applied by PS-018; the user decision row, PS-196). What S7 measures: section 5.

## 10. Revision log [R2]

This is the decision log of this ADR: one row per revision, oldest first.

| Rev | Date | By | Changes |
|---|---|---|---|
| r1 | 2026-10-22 | TD-PS073 | First version; recommended option 2 with QUIC on by default |
| r2 | 2026-10-22 | TD-PS073-r2 | Security-lead findings SL-PS073 1-7, sources re-read in `pigeon-cargo-registry`: F10-F13 added; DoS enforcement points and unprotected residue (3.3.1, M4 with spoofed sources and public-QUIC baseline, A.8); gate rewritten as deny-by-default, first field, all transports incl. TCP, outbound pending and every `role_override`, no certificate-exchange path in v1 (3.3 rules 1-5); canonical PeerIds (rule 6); revocation with generations, full re-check, expiry timer, QUIC off unbinds, data plane condition (iv) (rules 7-9, 3.5); stale governance corrected (3.4); `SSLKEYLOGFILE` refusal (rule 10, F12); leaks completed (section 2, A.2, A.6); §7.3 tests (A.9); PS-091 and PS-097 under affected cards; default re-argued with both positions, final recommendation off (3.6); S7 rule: TCP+pnet must meet full thresholds (section 5) |
| r3 | 2026-10-22 | TD-PS089 | Spec translated to English (PS-089): Appendix A rewritten in English against `docs/architecture/v1-design.md` with uniform Anchor/Replace/With labels (17 blocks, each Replace checked to occur exactly once); A.1 now also amends the §1 "Network" row and A.4 the data-plane candidate line; policy name "QUIC on the network"; spike report paths moved to the studio-internal folder. No decision changed; still Proposed, Appendix A not applied |
| r4 | 2026-10-23 | TD-PS018 | S7 outcome recorded (3.6, section 6, ADR 0009). **Appendix A applied to the spec** with these deviations from its text: (1) A.1 "Network" row now names the own block protocol and ADR 0009; the "Private network transport" row says default **off** (S7), and says that ADR 0003 is still Proposed with question 1 pending, instead of "signed off by the user on <date>"; (2) A.3 first block: the policy default is **off** and it changes only through a new decision-log entry; (3) A.4 blocks 3 and 4 (the S7 candidate lines) are replaced by one text that records the S7 winner and the vendored libp2p-quic patch; (4) A.5 is merged into the rewritten §4.3.1 item 4 of ADR 0010 (Amino rejects `PUT_VALUE` under custom keys); (5) A.7 S7 row carries the user definitions of 2026-10-23 and the S7 result; (6) A.8 adds the keystore and rendezvous constructions and four risks. Everything else is verbatim. No decision of this ADR changed |
| r4a | 2026-10-23 | TD-PS018 (rework) | The R2 sentence on applying the decision-log entry "with the acceptance" is marked superseded by r4; questions 2 and 3 of section 6 are no longer called answered: interim default off, to be confirmed by the user; question 1 goes on the M0 gate agenda; pending marker "pending user sign-off (ADR 0003 §6 q1)" added to the places in the spec and in ADR 0009 that read as decided |
| r5 | 2026-10-23 | TD-PS196 | **Accepted**, on the user's sign-off of 2026-10-23: q1 accepted (QUIC optional per private network, with a warning on turning it on), q2 default off confirmed, q3 confirmed with q2 (M0 gate decision 2). Status, 3.6, section 4 (warning requirement), section 6, the section 9 and Appendix A notes updated; the "pending user sign-off" and "to be confirmed" wording removed. Spec: decision-log row, §4.2, §4.6, §6.3, §9 and the S3 and S7 rows of §8 updated; ADR 0009 status, 2.2 and 2.4 updated. No technical decision changed |
| r5a | 2026-10-23 | TD-PS196 (rework, security-lead) | Precondition recorded in 3.6 and the Status: the switch is not offered in the UI, CLI or SDK until PS-182 and PS-190 are Done (E1 alone is not enough; Retry waits for PS-183); q3 recorded as confirmed by the user with q2 (M0 gate decision 2); warning content, timing and surfaces in spec §4.6. No technical decision changed |
| r6 | 2026-11-01 | TD-PS480 | Appendix A.5: the single rendezvous label of the first draft is removed from the Replace and With blocks (ADR 0010 replaced it with the registered labels of its §2.3.3); a note records it. No decision changed |
| r7 | 2026-11-07 | TD-PS1016 | Body rewritten as the decision in force (card PS-1016): no rule added, dropped or changed in meaning. Every heading (with its anchor), section number, fact F1-F13, rule, enforcement point E1-E3, measurement M1-M6, question, alternative and Appendix A block A.1-A.9 kept; the option 2 leaks, the section 4 accepted residuals and the user decision of section 6 kept word for word. Amendment marks `[R2]` to `[R5]` dropped from body text and table cells (headings and Appendix A blocks keep theirs). History in git 79d8b74; contradictions on the card, rows below once ruled |
| r7 | 2026-11-07 | TD-PS1016 (summary) | Header: the Status history (Proposed, superseded application rule, S7 inputs) and the Date list of revisions moved to this log; History line added; the Language bullet shortened (r3 row) |
| r7 | 2026-11-07 | TD-PS1016 (summary) | Section 1: "named on the card" cut. Section 2: option 1 "not measured yet" and "if another candidate wins S7" replaced by the S7 results (3.6, ADR 0009, Accepted); option 3 cut to one paragraph (bearer-token ALPN, fork of two crates, F10 not fixed, highest recurring cost; section 7 item 2) and its column of the comparison table dropped |
| r7 | 2026-11-07 | TD-PS1016 (summary) | Section 3: intro, 3.1 and 3.5 state the decided default (off) and the S7 choice (ADR 0009); 3.6: "the default is a user decision" cut, the r1/r2 position table and the TD r2 argument cut to one paragraph (TCP+pnet held to the full thresholds kept), the rule for changing the default and the S7 outcome kept word for word |
| r7 | 2026-11-07 | TD-PS1016 (summary) | Section 4: affected-card bullets of PS-007 and PS-097 cut (both Done on the board; rule 10 of 3.3 keeps the PS-097 scope), the PS-091 title note cut (board title). Section 5: the decision rule stated as applied, question 3 answered (section 6). Section 6: the pre-sign-off state cut. Section 8: "re-verify at sign-off" cut. Section 9 condensed. Section 10: intro line. Appendix A: intro notes condensed, blocks unchanged |
| r7 | 2026-11-07 | TD-PS1016 (ruling K1, security-lead SL-PS1016-RULE) | K1: E2 vehicle aligned with user decision 4 of 2026-10-23 (ADR 0009 1.1, 2.5 b; spec 4.3): a vendored, pinned `[patch]` of libp2p-quic (PS-182) while an upstream PR is prepared, sent only after user approval; not a maintained fork. Changed: 3.3.1 E2 and E3, option 2 cost and table, section 4 positive, section 6 open point, section 7 item 7. Residual texts (3.3.1 what stays unprotected, section 4 QUIC-on residual, option 2 outbound leak) keep their upstream closing condition: documented until the patch is merged upstream (PS-182 criterion 3). No rule changed |
| r7 | 2026-11-07 | TD-PS1016 (ruling K2, security-lead SL-PS1016-RULE) | K2: the r2 sentence that a network can turn QUIC on at any time is bound to the r5a precondition (switch not offered in UI, CLI or SDK until PS-182 and PS-190 are Done; spec 4.6) and to the warning of section 4. No rule changed |
| r8 | 2026-11-08 | TD-PS1099 (SL-PS1092-REV FU1, TD-PS1092-fix follow-up) | Status, 3.1 (public row and client row), 3.3.1 (what stays unprotected) and 3.6 (new paragraph) point to the spec §1 decision-log row of 2026-11-08, "QUIC stays off by default until the M5 distributed DoS run" (card PS-1092): the default `--listen` of `pigeon-node` is TCP only, so the public network's default surface has no QUIC port (threat model 2.9), while the QUIC listener of a private network follows its policy (3.6, default off; spec §4.6). 3.1 states what the native client dials: the address the gateway listens on, TCP with Noise and Yamux on the default listener, QUIC only where the gateway's QUIC listener is on (spec §1 row 147: no M1 flow uses QUIC; `crates/sdk/src/transport.rs`, `build_swarm`, builds both transports). The per-network default (off, section 6) and every value, rule and precondition of this ADR are unchanged. Appendix A, which quotes the spec text as applied in 2026-10, is not changed |

---

## Appendix A — Proposed spec changes (exact text)

**Applied to `docs/architecture/v1-design.md` by PS-018 on 2026-10-23**, with the deviations of the r4 row
of section 10; the blocks below are the record of what was proposed (A.1 to A.9 as written at r3, so their
`Replace` texts no longer occur in the spec). The `[USER DECISION: …]` placeholders correspond to the answers
of section 6 (q1 accepted, q2 off, q3 confirmed), and the spec carries those answers (§1 decision-log row of
PS-196; §4.2, §4.6). The decision-log entry is the new row of the spec §1 "Decisions" table (A.1).

The blocks are written in English against `docs/architecture/v1-design.md` (r3), with the meaning of r2; A.1
also amends the §1 "Network" row and A.4 the data-plane candidate line. Every block has the same three labels:

- **Anchor:** the spec section and the place of the change, in words;
- **Replace:** text that occurs exactly once in the spec, verbatim (a pure insertion replaces the line it
  goes after, and repeats that line first in **With**);
- **With:** the new text.

### A.1 §1 Decisions — "Network" row and new row after it [R2; R3: "Network" row]

**Anchor:** §1 Decisions table, the "Network" row.

**Replace:**

```
| Network | libp2p for control (DHT, events, records); a separate data plane over direct QUIC for bulk (implementation decided in spike S7) |
```

**With:**

```
| Network | libp2p for control (DHT, events, records); a separate data plane over direct connections for bulk: QUIC in the public network; in private networks TCP with `pnet`, or QUIC behind the membership gate if the network's policy turns it on (implementation decided in spike S7; ADR 0003) |
| Private network transport | Each private network listens on TCP with `pnet` and a membership certificate gate; the network's policy can also turn on QUIC behind the same gate (default: [USER DECISION: off / on]); one port per network; browser over WebRTC-direct. ADR 0003 (2026-10-22), signed off by the user on <date> |
```

### A.2 §4.2 Networks [R2]

**Anchor:** §4.2, the two sub-bullets of "Private networks" and the "Ports" bullet.

**Replace:**

```
  - Transport isolation uses a shared key (`pnet`).
  - In addition, each node needs a **membership certificate** signed according to the governance policy (§4.6). Without a valid certificate it does not get in, even if it has the key.
- **Ports:** assigned automatically within a configurable range. If the phase 0 spike allows it, a single port is used for all networks.
```

**With:**

```
  - Each node needs a **membership certificate** signed according to the governance policy (§4.6). Without a valid certificate it does not get in through any transport, even if it has the key.
  - **Transport (ADR 0003).** Each private network listens on TCP with a shared key (`pnet`): whoever does not have the key is rejected before any asymmetric cryptography. The network's policy (§4.6) can also turn on **QUIC without `pnet`** (`pnet` does not work over QUIC).
  - **Membership gate.** On every transport, the node rejects the connection as soon as it is established, before opening any stream, if the PeerId of the other end does not have a valid membership certificate in its governance log. The check is mutual, and a node only connects to PeerIds of members. Any other transport is rejected. When membership changes, the node re-checks all its open connections and closes those that no longer qualify.
  - **What an outsider sees.** Anyone who can reach the node sees that it listens on one port per network. Over TCP with `pnet` they obtain no identifier. In a network with QUIC turned on they can complete the handshake, obtain the node's PeerId in that network and learn that it is libp2p, but not which network it belongs to, nor its members, nor any content. Because that PeerId is stable, it lets the node be recognized even if it changes IP. The same port number on TCP (24 bytes and silence) and on UDP (QUIC) gives away that it is a node of a Pigeon private network. Whoever controls an announced address of a member sees the PeerId of the node that connects to it over QUIC.
- **Ports:** one port per private network (the same number on TCP for `pnet` and on UDP for QUIC), assigned automatically within a configurable range. The node keeps a port registry and refuses to give the same port to two instances: libp2p does not prevent it and the operating system would silently share out the connections between networks. In v1 there is no single port shared between networks.
```

### A.3 §4.6 Administration [R2]

**Anchor:** §4.6 "Default policy", after the threshold bullet (insertion).

**Replace:**

```
  - configurable threshold (default 1) to admit a new node;
```

**With:**

```
  - configurable threshold (default 1) to admit a new node;
  - QUIC on the network (§4.2): [USER DECISION: off | on; recommendation of the TD and the security-lead: off until S7 shows that TCP with `pnet` does not pass and that the cost of rejecting QUIC connections is bounded]. Changing it is a policy change; when it is turned off, the node closes the network's QUIC connections and stops listening on its UDP port.
```

**Anchor:** §4.6 "Joining a private network", step 3.

**Replace:**

```
  3. The node receives its certificate and the `pnet` key, E2EE-encrypted to its owner's identity.
```

**With:**

```
  3. The node receives its certificate, the `pnet` key and the governance log, E2EE-encrypted to its owner's identity.
```

**Anchor:** §4.6 "Expelling a node".

**Replace:**

```
- **Expelling a node:** its certificate is revoked and the `pnet` key is rotated. The new key is distributed encrypted only to the nodes that remain inside.
```

**With:**

```
- **Expelling a node:** its certificate is revoked and the `pnet` key is rotated. The new key is distributed encrypted only to the nodes that remain inside. Each node immediately closes its connections with the expelled node, on every transport.
```

### A.4 §4.3 Transport [R2; R3: candidate line]

**Anchor:** §4.3 "Control plane (libp2p)", first bullet.

**Replace:**

```
- rust-libp2p with QUIC and TCP (Noise + Yamux), Kademlia, AutoNAT, circuit relay v2 and DCUtR.
```

**With:**

```
- rust-libp2p with QUIC and TCP (Noise + Yamux), Kademlia, AutoNAT, circuit relay v2 and DCUtR. In private networks, TCP carries `pnet`, QUIC exists only if the network's policy turns it on, and every connection goes through the membership gate (§4.2, ADR 0003).
```

**Anchor:** §4.3 "Data plane (bulk)", the "Always over a direct QUIC connection" and "Client ↔ gateway node" bullets.

**Replace:**

```
- **Always over a direct QUIC connection.** If two nodes cannot reach each other directly, the data goes through another node of the same network that is reachable from the Internet. Never through the circuit relay or third-party servers.
- **Client ↔ gateway node:** direct QUIC stream, or WebTransport in the browser.
```

**With:**

```
- **Always over a direct connection.** In the public network, over QUIC. In a private network, over QUIC if its policy turns it on and it is available; otherwise, over TCP with `pnet`. If two nodes cannot reach each other directly, the data goes through another node of the same network that is reachable from the Internet. Never through the circuit relay or third-party servers.
- **Client ↔ gateway node:** direct QUIC stream from the native client. From the browser, WebRTC-direct: the address carries the `certhash` of the node's WebRTC certificate. It depends on a test with a real browser (task PS-078); if that fails, an own WebTransport endpoint is used (custom construction, security-lead review) or the web is postponed. rust-libp2p has no WebTransport server. The client never holds the `pnet` key.
```

**Anchor:** §4.3 "Data plane (bulk)", the S7 candidate list, first candidate. [R3]

**Replace:**

```
  - a custom protocol over rust-libp2p QUIC streams (preferred if it passes, because it keeps a single stack and a single node identity);
```

**With:**

```
  - a custom protocol over rust-libp2p streams, on QUIC and, in private networks, on TCP with `pnet` (preferred if it passes, because it keeps a single stack and a single node identity; it is the only candidate that also runs on TCP with `pnet`, ADR 0003 §3.5);
```

**Anchor:** §4.3 "Data plane (bulk)", the S7 candidate list, after the last candidate (insertion).

**Replace:**

```
  - direct HTTP/3 (quinn) authenticated with the node's key.
```

**With:**

```
  - direct HTTP/3 (quinn) authenticated with the node's key.
  - In private networks, the candidate must authenticate with that network's key, apply the same membership gate before any data, take its port from the registry and close its connections with a node as soon as that node stops being a member. If it cannot, it is not eligible for private networks. S7 also measures the data plane over TCP with `pnet`, which must meet the same criteria (ADR 0003 §5).
```

**Anchor:** §4.3 "Node address and authentication", first bullet.

**Replace:**

```
- The node address (`pigeon://<peer-id>@host:port`) carries its key. That way the client authenticates the node without a domain or a TLS certificate, on both planes.
```

**With:**

```
- The node address (`pigeon://<peer-id>@host:port`) carries its key. That way the client authenticates the node without a domain or a TLS certificate, on both planes. For the browser, the address also carries the `certhash` of the node's WebRTC certificate; the node stores that certificate so that the address does not change on restart.
```

### A.5 §4.3.1 Bootstrap — "Private networks" bullet, append [R2]

**Anchor:** §4.3.1 item 4, the "Private networks" sub-bullet (insertion of a continuation line).

[R6, PS-480] The first draft of this bullet named a single label for the rendezvous key, which ADR 0010 replaced (the registered labels of ADR 0010 §2.3.3, one per key, with epoch and slot). Both blocks below now carry the ADR 0010 wording of the key and the record; the sentence appended in **With** is the one the spec carries (§4.3.1 item 4, as rewritten by ADR 0010 and PS-480).

**Replace:**

```
   - **Private networks:** the rendezvous name keys are derived from the network secret with the registered labels of ADR 0010 §2.3.3 (rotating every epoch and when the key changes) and the record is encrypted with a key derived from the same secret. Only members can find each other, and their nodes cannot be enumerated from outside.
```

**With:**

```
   - **Private networks:** the rendezvous name keys are derived from the network secret with the registered labels of ADR 0010 §2.3.3 (rotating every epoch and when the key changes) and the record is encrypted with a key derived from the same secret. Only members can find each other, and their nodes cannot be enumerated from outside.
     Each node's record lists its addresses in that network: TCP (`pnet`) and, if the network has QUIC turned on, QUIC.
```

### A.6 §4.8 What each actor can learn — new rows before "Global traffic observer" [R2]

**Anchor:** §4.8 table, before the "Global traffic observer" row (insertion).

**Replace:**

```
| Global traffic observer | Timing patterns | Content |
```

**With:**

```
| Network scanner (without key or certificate) | That the node listens and on how many ports; that it is a node of a Pigeon private network if the same port answers over TCP (24 bytes and silence) and over QUIC. In networks with QUIC turned on: the node's PeerId in each network, stable even if it changes IP, and that it is libp2p | Which network each port belongs to, its members, the content |
| Whoever controls an announced address of a member | In networks with QUIC turned on: the PeerId in that network of the node that connects to it | The same as the scanner |
| Global traffic observer | Timing patterns | Content |
```

### A.7 §8 Phases — S3 and S7 rows [R2]

**Anchor:** §8 spike table, the S3 row.

**Replace:**

```
| S3 | rust-libp2p: several `pnet` networks in one process, a single port or several? QUIC with `pnet`. WebTransport to the browser | Automatic ports within a range; TCP for private networks |
```

**With:**

```
| S3 | rust-libp2p: several `pnet` networks in one process, a single port or several? QUIC with `pnet`. WebTransport to the browser | Automatic ports within a range; TCP for private networks. **Result (PS-003):** one port per network; `pnet` only over TCP; no WebTransport server in rust-libp2p. Decision in ADR 0003: TCP with `pnet` and membership gate; QUIC with the same gate if the network's policy turns it on; WebRTC-direct in the browser |
```

**Anchor:** §8 spike table, the S7 row.

**Replace:**

```
| S7 | Data plane: compare the custom protocol over rust-libp2p QUIC, iroh-blobs and HTTP/3 (quinn). Criterion: 1 GB file, ≥80% of iperf3 on LAN; with 50 ms and 1% loss, ≥2× the current UI on the same link and without stalls. The simplest one that passes wins | If none passes, the data plane design is revised before continuing |
```

**With:**

```
| S7 | Data plane: compare the custom protocol over rust-libp2p QUIC, iroh-blobs and HTTP/3 (quinn). Criterion: 1 GB file, ≥80% of iperf3 on LAN; with 50 ms and 1% loss, ≥2× the current UI on the same link and without stalls. Measured in the public network (QUIC), in a private network over TCP with `pnet` (it must meet the same criterion) and over QUIC with the membership gate, plus the measurements of ADR 0003 §5, including the cost of rejecting QUIC floods with and without spoofed source IPs. The simplest one that passes wins | If none passes, the data plane design is revised before continuing |
```

### A.8 §9 Risks — additions [R2]

**Anchor:** §9 "Custom constructions … that require external review", after the last item (insertion).

**Replace:**

```
  - `DeviceList` merging.
```

**With:**

```
  - `DeviceList` merging;
  - the membership certificate gate of private networks, on every transport (ADR 0003).
```

**Anchor:** §9, after the last bullet (insertion).

**Replace:**

```
- Dioxus is less mature than React: compensated with our own components and with tests on the web version.
```

**With:**

```
- Dioxus is less mature than React: compensated with our own components and with tests on the web version.
- With QUIC turned on, a private network lets anyone who scans the node see its PeerId in that network, stable even if it changes IP, and that it is libp2p, although not which network it is; the same port on TCP and UDP gives away a Pigeon private node. A network that does not accept this leaves QUIC turned off.
- Each incoming QUIC handshake costs asymmetric cryptography before the node can reject it, and libp2p-quic accepts all of them without validating the source address. libp2p's connection limits only act after that cost, and per-IP limits do not work against spoofed IPs. They are bounded by a per-source UDP packet limit on the host and, once it exists, the address validation (Retry) that will be proposed to libp2p-quic. Until then, a flood with spoofed IPs is limited only by the host's global cap. That is why QUIC is off by default in private networks.
- A node that was disconnected when the `pnet` key was rotated cannot use TCP with `pnet`: it can only catch up over QUIC with admitted nodes or, with QUIC turned off, outside the network.
- If `SSLKEYLOGFILE` is set, libp2p's TLS stack writes the secrets of the QUIC sessions to disk. The node refuses to start if it is set.
- libp2p does not prevent two networks from listening on the same TCP port: the node's port registry prevents it.
- A wrong `pnet` key gives no recognizable error: the invitation carries the fingerprint of the key so that the node can say "wrong network key".
- The WebRTC-direct server of rust-libp2p is alpha (`libp2p-webrtc 0.10.0-alpha`) and depends on a line of webrtc-rs that upstream no longer recommends. The web version depends on the test with a real browser (PS-078).
```

### A.9 §7.3 Security tests — "Attacks that must fail" [R2: new]

**Anchor:** §7.3 "Attacks that must fail", the certificate item.

**Replace:**

```
  - node without a certificate, or expelled, trying to get in;
```

**With:**

```
  - node without a certificate, or expelled, trying to get in, over TCP with `pnet` and over QUIC, on incoming and outgoing connections;
  - expelled node that keeps open connections: they are closed when the expulsion is applied, on both transports;
  - connection of a member over a transport that is not allowed (circuit relay without a member relay, WebRTC, WebSocket);
  - flood of QUIC handshakes, with and without spoofed source IPs: the node keeps serving its members within the limits measured in S7;
  - starting the node with `SSLKEYLOGFILE` set;
```
