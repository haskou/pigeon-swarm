<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0003 — Private network transport: pnet only on TCP, one port per network, browser

- Status: **Accepted**. QUIC is optional on private networks, off by default and with a warning (decided 2026-10-23,
  section 6). The default **off** is also the outcome of the rule of section 3.6 on the S7 results, and the S7 fail path
  applies to private networks (ADR 0009 section 2.4). Turning QUIC on shows a clear warning of what it reveals (section 4,
  not built yet), and the switch is not offered in the UI, CLI or SDK until its precondition in section 3.6 is built. The
  default `--listen` of `pigeon-node` is a separate default: TCP only until the distributed DoS run of milestone M5
  ([decision row in section 6.1](#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)); the QUIC listener of a
  private network follows its policy (default off). It changes no value of this ADR.
- Spec: sections 3.3.1 and 3.6 hold the decided values and rules. Of the rest of the design, the TCP transport, the ports
  and the deny half of the gate are built (section 4); the certificate half, dialing by membership, the data plane and the
  browser transport are not built yet and their design is not published yet; this page keeps the reasons.
  See also threat model sections 2.9 and 3.
- Inputs: a libp2p multi-network spike (S3), whose facts section 1 records.
- Evidence: the libp2p, quinn and rustls sources listed in section 7, read in the cargo registry on 2026-10-22.
- **Custom construction:** the membership gate (section 3.3, its deny half built) is a construction of ours on top of
  libp2p and governance (not built yet). It is marked for **security review** (threat model section 3). It applies
  to every connection of a private-network swarm, not only to QUIC; the open implementation work is listed in section 4.

## 1. Context

The design for private networks asks for three things that cannot all hold with rust-libp2p 0.57.1:

1. Each private network isolates its transport with a shared key (`pnet`), and a node needs a
   membership certificate on top of it.
2. Ports come from a configurable range, "a single port for all networks if the spike allows it".
3. The data plane goes "always over a direct QUIC connection"; the client reaches its gateway node
   over QUIC, or over WebTransport in the browser.

Facts established by S3 (source lines in section 7):

| # | Fact | Evidence |
|---|---|---|
| F1 | `pnet` wraps only raw byte streams (`PnetConfig::handshake<S: AsyncRead + AsyncWrite>`). It cannot be applied to QUIC, whose transport already yields an authenticated, multiplexed `(PeerId, Connection)`. QUIC+pnet does not compile. | S3 (b), the `quic_pnet_attempt` example of the spike |
| F2 | One listener has one PSK. There is no "pick the PSK by what arrives" API. | S3 (a).4 |
| F3 | `libp2p-tcp 0.45.0` sets `SO_REUSEPORT` on every listening socket. A second `listen_on` on the same port succeeds silently and the kernel splits incoming connections between networks (25-55% of legitimate dials succeeded in three runs). The node itself must reject duplicate ports. | S3 (a).3, `same_port_two_networks_is_not_reliable` |
| F4 | `libp2p-quic 0.14.0` binds its UDP socket without `SO_REUSEPORT` (`transport.rs` `create_socket`), so a second QUIC listener on the same UDP port fails to bind instead of splitting. Read in source, not measured. | section 7 |
| F5 | `pnet` writes a 24-byte nonce to every TCP connection before reading anything. It does **not** hide that a node listens on the port, and the "24 random bytes, then silence" behaviour is itself recognisable. What it hides: multistream-select, the secure channel, the per-network PeerId and any libp2p protocol. It rejects a host that has neither the key nor recorded traffic of the network before any asymmetric cryptography. `pnet` has no freshness and no integrity: a recorded opening sent again passes it and makes the node start a TLS handshake (threat model section 2.9, "Residual, CPU of TCP handshakes"). | S3 (a).4, (c) |
| F6 | A wrong PSK produces no recognisable error, only non-deterministic garbage in the negotiation and the handshake of the secure channel (S3 ran Noise there). | S3 (c) |
| F7 | QUIC without pnet works; its TLS ALPN is the constant `libp2p` (`libp2p-tls 0.7.0`, `P2P_ALPN`), not configurable. Any party that reaches the UDP port completes the QUIC/TLS 1.3 handshake and receives the node's self-signed certificate, which carries its PeerId. | S3 (b), section 7 |
| F8 | rust-libp2p offers connection gating at establishment: `NetworkBehaviour::handle_established_inbound_connection(conn, peer, local, remote)` and `handle_established_outbound_connection(...)` return `Err(ConnectionDenied)` before any handler (and therefore any stream, identify or protocol) exists; the swarm then emits `IncomingConnectionError` and drops the connection. `handle_pending_inbound_connection` sees only addresses, no PeerId. | `libp2p-swarm 0.48.0`, section 7 |
| F9 | Browser: no native WebTransport server in rust-libp2p (`libp2p-quic` rejects `/quic-v1/webtransport`; issue #2993 open, three server PRs closed unmerged). WebRTC-direct server exists as `libp2p-webrtc 0.10.0-alpha` (webrtc-rs 0.17), listener announces `/webrtc-direct/certhash/…`; dial not validated end to end, never tried with a real browser. S3 could not even complete a native→native WebRTC-direct dial inside Docker (ICE timeout). | S3 (d) |
| F10 | `libp2p-quic 0.14.0` calls `incoming.accept()` on every incoming QUIC connection. It never uses quinn's address validation (`Incoming::retry`, `remote_address_validated`, `may_retry`) and does not expose quinn's `ServerConfig::max_incoming` (default 65 536). `accept()` processes the ClientHello, so the server's ECDHE and certificate signature are done before the swarm learns of the connection. The swarm calls `handle_pending_inbound_connection` (and so `libp2p-connection-limits`) only afterwards, on `TransportEvent::Incoming`. | section 7 |
| F11 | `libp2p-quic 0.14.0` builds one client TLS config without an expected PeerId (`make_client_config(keypair, None)`) and reuses it for every dial. `libp2p-tls` can check an expected PeerId (`make_client_config(.., Some(peer))`), but libp2p-quic does not pass one. A QUIC dialer therefore completes TLS 1.3 with whoever answers at the address and sends it its certificate (its per-network PeerId) before the swarm compares PeerIds. The TCP upgrade of `libp2p-tls` does the same (`src/upgrade.rs`: `make_client_config(identity, None)`); on a private network `pnet` comes first, on the public network nothing does. | section 7 |
| F12 | `libp2p-tls 0.7.0` sets `crypto.key_log = Arc::new(rustls::KeyLogFile::new())` in the client and the server config. `rustls 0.23.46` `KeyLogFile::new` reads `SSLKEYLOGFILE` and, if it is set, writes the TLS session secrets to that file. Any process that uses the TLS of libp2p, over TCP or QUIC (public or private network, native client), writes its traffic secrets to disk when that variable is set. This is the release; the copy that Pigeon builds sets no key log ([ADR 0004 section 6](0004-crate-graph.md#6-cryptographic-toolkits-below-other-crates)). | section 7 |
| F13 | `libp2p-swarm-derive 0.36.0` composes `handle_pending_inbound_connection`, `handle_established_inbound_connection` and `handle_established_outbound_connection` field by field, in declaration order, each call followed by `?`. A field declared before the gate is called, and builds its handler, before the gate can deny. | section 7 |

Consequences of F1-F5 for that design: a private network over `pnet` is a TCP network; it needs its own
TCP port; and "data plane always over direct QUIC" is false for a pnet-only private network. Something has
to give.

## 2. Options

### Option 1 — Private networks over TCP+pnet only (plan B, row S3)

Each private network listens only on TCP → pnet (XSalsa20) → TLS → Yamux. Control plane and data plane
of a private network both run on that connection. The public network keeps QUIC+TCP.

- Protects: an outsider without the PSK sees one open TCP port per network that emits 24 bytes and waits
  (F5). It learns no stable identifier, cannot tell which network, and costs the node one XSalsa20 setup,
  no asymmetric crypto unless it sends recorded traffic of the network again (F5). The reject path cannot be reached
  with a spoofed source address: the TCP
  handshake must complete first (the kernel handles SYN floods). Membership is still checked after pnet,
  by the same gate as in option 2 (section 3.3, rule 3).
- Risks:
  - **Data plane on TCP.** Yamux multiplexes all streams on one TCP flow: a lost segment stalls every
    stream (head-of-line blocking). S7's lossy criterion (50 ms, 1% loss, ≥2× current UI, no stalls) is
    the case where this hurts most, and parallel download from several replicas (ADR 0009 section 2.1) multiplies it.
    S7 measured it: TCP+pnet misses the loss threshold (3.6).
  - **Weaker NAT traversal.** DCUtR hole punching over TCP (simultaneous open) succeeds less often than
    over QUIC/UDP. More private-network traffic falls back to "via another member node reachable from
    the Internet", loading those nodes.
  - **Excludes 2 of the 3 S7 candidates** for private networks: iroh-blobs and HTTP/3 (quinn) are
    QUIC-only and have no pnet. Only "own protocol over libp2p streams" runs on TCP+pnet, and S7 chose
    it (ADR 0009).
  - The statement "data plane always over direct QUIC" becomes false for every private network, for
    good, not only as a fallback.
  - **No in-band recovery after a missed PSK rotation.** A node that was offline (not expelled) while
    the PSK rotated cannot complete pnet with anyone. It recovers only if the new key reaches it outside
    that network (3.4).
- Cost: lowest. No new construction beyond the membership gate that TCP needs anyway (3.3);
  pnet is upstream, and TLS is the libp2p one with the group list of [ADR 0004 section 6](0004-crate-graph.md#6-cryptographic-toolkits-below-other-crates).

### Option 2 — QUIC for private networks gated by the membership certificate, TCP+pnet kept

Each private network listens on **TCP+pnet** (as in option 1) **and on QUIC without pnet**, on its own
port. A connection is admitted only if the remote per-network PeerId holds a valid, non-revoked
membership certificate in the local governance log (not built yet); otherwise it is denied before any stream (F8).
The same gate covers TCP+pnet, QUIC and every other path into the swarm (3.3).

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
    before the mutual check (F11). The gate denies dials that do not name a member PeerId (not built yet,
    rule 4 of the gate, section 3.3); what remains is an attacker who controls an address listed for a member (stale address, IP
    reuse, hijack), until the upstream fix of 3.3.1 lands.
  - **Fingerprint.** The same port number answering on TCP with 24 bytes and silence (F5) and on UDP with
    libp2p QUIC identifies the host as a Pigeon private-network node, not just as some libp2p node.
- Risks:
  - **Custom construction** (gate + its relation to governance state) → security review.
  - **Asymmetric crypto for anyone with a real address.** Every inbound QUIC handshake costs the node an
    ECDHE plus a signature before anything of ours runs (F10). `libp2p-connection-limits` and any per-IP
    limit inside the swarm only cap concurrency **after** that cost is paid; Retry keeps spoofed source
    addresses out of it. Real enforcement points and what stays unprotected: 3.3.1.
  - **Governance skew.** A node whose log is behind denies a newly admitted member on both transports
    (false deny) until the admission reaches it through log replication between admitted peers; it may
    also still admit a just-expelled node until the revocation reaches it (the same window as the PSK
    rotation on TCP). TCP+pnet does not heal false denies either, because it uses the same gate.
  - Two listeners and two ports (TCP + UDP) per private network; more firewall/NAT rules per network.
- Benefits: QUIC data plane and QUIC hole punching for private networks; all 3 S7 candidates stay
  eligible (if they meet the conditions of section 3.5); section 3.1 stays almost intact. QUIC to admitted peers is the
  only in-band resync path for a node that missed a PSK rotation (3.4).
- Cost: medium. One `NetworkBehaviour` (the gate) on top of the governance log that M3 builds anyway,
  plus the port registry covering UDP. Plus a vendored, pinned patch of libp2p-quic and an upstream
  PR (3.3.1).

### Comparison

| | 1. TCP+pnet only | 2. Cert-gated QUIC + TCP+pnet |
|---|---|---|
| Outsider learns a node listens | yes (F5) | yes |
| Outsider learns a stable identifier | no | **yes: per-network PeerId** (not the network) |
| Whoever answers an outbound dial learns the dialer's PeerId | no (pnet first) | only at an address listed for a member (F11, gate rule 4) |
| Host recognisable as a Pigeon private node | weakly (24 bytes, silence) | **yes** (same port TCP pnet + UDP libp2p QUIC) |
| Passive observer can tag a network's traffic | no | no |
| Outsider can enumerate a network's nodes | no | no |
| Cost to reject a non-member | XSalsa20 setup | full TLS 1.3 handshake |
| Reject path reachable from spoofed sources | no (TCP handshake first) | no with Retry on (3.3.1, E2); yes in the release (F10) |
| Data plane | TCP + Yamux (HoL) | QUIC; TCP+pnet fallback |
| Hole punching | TCP only | QUIC + TCP |
| In-band resync after a missed PSK rotation | no | yes, over QUIC |
| S7 candidates usable in private networks | 1 of 3 | 3 of 3 if gateable |
| Custom construction | membership gate (TCP) | membership gate (all transports) |
| Upstream maintenance | none | a vendored patch of libp2p-quic; one upstream PR |

## 3. Decision

**Option 2 as the architecture**: every private network runs TCP+pnet, and QUIC behind the membership gate
is available per network through a policy switch (3.6). Option 1 is what a network gets with QUIC off.
The default of that switch is **off** (3.6).

Each subsection below holds the reasons, and says what of it is built.

### 3.1 Transport matrix

Built for TCP (section 4, "One instance per private network"); QUIC on a private network is not built.

Each private network keeps its own libp2p instance and keypair, so the same node cannot be correlated across
networks by its PeerId. The same per-network keypair signs the TLS
handshakes of TCP and of QUIC; nothing is shared with the public instance. A private instance never joins Amino with its
per-network PeerId. A client is not a network member and never holds the PSK, so client ↔ gateway never uses
pnet.

### 3.2 Ports

The port registry is built (`crates/node/src/port_registry.rs`): one for the process, for TCP and UDP ports, and every
private instance takes its TCP port from it. No private network has a UDP listener yet.

- The same number for the TCP and UDP listeners of a network lets one firewall rule serve it. The cost is
  that the pair fingerprints a Pigeon private node (section 2, option 2). Different numbers would not hide it
  from a scanner that probes every port, so the recommendation stands.
- No shared port in v1 (F2, F3): libp2p-tcp would accept a duplicate silently, so the node must refuse it.
- A shared port needs our own demultiplexing listener (S3 (a).5, trial decryption). It is a custom construction
  maintained against every `libp2p-pnet` change, for a benefit (fewer ports) v1 does not need.

### 3.3 Membership gate (custom construction, for security review)

The deny half is built (section 4, "Deny half of the membership gate"); the certificate half is planned for milestone M3.
The design of the certificate half (the set `M(net)` of member PeerIds and the rules that read it) is not published yet.

Reasons by rule:

- **1 Placement.** `libp2p-swarm-derive` calls the fields in order with `?` (F13): a field before the gate
  would build its handler and see a connection that the gate then denies.
- **2 Deny by default.** An allowlist by address means a new or unparseable transport is denied, not admitted.
  Relayed signalling is admitted only when both the relay and the peer are members, because DCUtR needs it.
- **3 and 4 Inbound and outbound.** Denial at establishment runs before any stream, identify or protocol (F8).
  The outbound check is mutual because a QUIC dialer shows its PeerId before the swarm compares PeerIds
  (F11); a swarm that never dials without an expected member PeerId closes that path except at a hijacked
  member address (section 2, option 2, outbound leak).
- **5 No certificate exchange path.** It would give non-members a protocol to talk to and parse; log
  replication between admitted peers covers the same need (section 5, item 3).
- **6 Canonical identifiers.** One PeerId must not have several encodings (the canonical-form rule), so the
  gate compares canonical bytes only.
- **7 and 8 State and re-check.** One task owns `M`: no other task reads or writes it and nothing shares a lock
  with it. The re-check evaluates every open connection against the full set, not only the removed PeerIds, so a
  coalesced or missed intermediate update cannot leave a connection admitted under an old generation.
- **9 QUIC off** closes every QUIC connection of the network and unbinds its UDP port, which goes back to the
  port registry.
- **10 `SSLKEYLOGFILE`.** The release of libp2p-tls always sets a key log (F12) and the copy that Pigeon builds sets
  none. The node refuses to start when the variable is set all the same, so one lost change of the copy opens
  nothing; the rule covers every process that uses libp2p TLS, over TCP or QUIC.

What the security review must confirm: the gate cannot be bypassed by a connection that reaches a
handler through another code path (rules 1-2); `M(net)` is computed only from verified, canonical log state
(rules 6-7); the outbound check (rule 4); the re-check on change and expiry (rule 8); behaviour on log skew
and during PSK rotation (3.4); the DoS enforcement points (3.3.1).

### 3.3.1 Denial of service on QUIC

The gate cannot limit the cost of rejecting a non-member: by the time any `NetworkBehaviour` runs, the node has
done its key exchange and a signature (F10). Limits apply only at three points, all built for the public instance, the
only one that can listen on QUIC.

- **E1, the host.** The firewall rule of the node guide, "QUIC listener": an nftables table in front of the process that
  matches QUIC Initial packets only (ADR 0009 section 2.5, row f) and lets through 50 a second with a burst of 100 from one
  IPv4 address or IPv6 `/56`.
  - *The match* is the long header with type 0, whatever the fixed bit says (first byte 0x80 to 0x8f and 0xc0 to 0xcf),
    because an Initial with that bit cleared is still an Initial. No packet of an open connection matches it.
  - *Fragments* to the port are dropped: a first fragment can end before the byte that the rule reads, and QUIC never
    fragments. A host that tracks connections (every Docker host) puts fragments together before the rule sees them: the
    whole packet then matches as an Initial and meets the same limit.
  - *Merged packets* would pass it: the kernel can join packets of one sender before the rule sees them, and the rule
    then counts one and reads the first byte only. The kernel does that for a socket that asks for it, as the one of
    `quinn` does; the listener turns it off through the vendored patch (`vendor/libp2p-quic/PIGEON-PATCH.md`, change
    Q-G), so each packet from another machine is counted. A sender on the same machine still passes the rule, and a
    device option of the host, off by default, has the same effect (threat model section 2.9).
  - *No limit over all sources:* in a flood it would drop the Initials of members too, and E2 stops spoofed sources.
  - The rule stops floods from few real addresses, not a distributed flood.
- **E2, the transport.** QUIC address validation (Retry), through the vendored, pinned patch of libp2p-quic and an
  upstream pull request. The node has it on, and there is no setting to turn it off: an Initial of a source that has
  not shown that it receives at its address gets one Retry packet, no key exchange, no signature and no handshake
  slot. A Retry that the send buffer refuses waits for room (ADR 0009 section 2.5, row c). The same patch exposes
  quinn's `max_incoming` and passes the expected PeerId of a dial to the TLS client config (F11). It stops spoofed
  sources, which never receive the Retry token. It does not stop floods from real sources.
- **E3, caps.** quinn's `max_incoming` (`--max-waiting-quic-incoming`, 256) caps the attempts that wait for the node; the
  connection gate caps the QUIC handshakes in progress (`--max-pending-quic-incoming`, 256, with a share for each source).
  They bound memory and task growth, not the crypto cost: the node takes up an attempt, and pays, before the gate sees it.
  QUIC handshakes take no slot and no share of TCP ([ADR 0021 section
  2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), "QUIC handshakes"),
  so a flood of one transport leaves the other its slots, and the count does not rely on E2: charging an address that
  nobody checked would let anyone lock out its real owner.

**Residual (accepted).** What stays unprotected: a flood from real addresses makes the node pay one key exchange and
one signature for each handshake, limited only by E1 for each address of another machine and by the CPU, and the CPU is shared by every
network of the process. A spoofed Initial costs one Retry packet; on an upload below about 50 Mbit/s that a transfer
fills, a flood of them makes some new QUIC connects fail (threat model section 2.9). A node that listens on QUIC for
the public network exposes the same cost on that port (the baseline of S7 measurement M4, ADR 0009 section 1.2); since
the default `--listen` is TCP only until the M5 distributed DoS run ([decision row in section
6.1](#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)), that exposure exists only where the owner
turned the QUIC listener on. QUIC on a private network adds that exposure to a node that is private only. This is the
main reason for the default in 3.6. TCP+pnet has no such path (option 1). Closers: the upstream PR of the vendored
patch, and the distributed DoS run of M5; threat model section 3.1 states the risk.

### 3.4 Dialing, fallback and stale governance

Not built yet. The design of dialing and fallback is not published yet; the work is planned with the membership gate
(milestones M2 and M3).

- A node dials only PeerIds in `M` (gate rule 4, 3.3); rendezvous records, peer exchange and invitations never add to `M`.
- **Missed PSK rotation.** The node cannot complete pnet with anyone, so QUIC to admitted peers is its only
  in-band resync path: they still have it in `M`, it still has them. With QUIC off, it needs the new key out of
  band or a new admission. Open point: the governance design (M3) must say which (section 6).
- **Per-network PeerId rotation** would lock out every node whose log has not yet seen the new PeerId. Not in v1
  (section 6).

### 3.5 Data plane in private networks

Not built yet. The design of the data plane conditions is not published yet; the work is planned for milestone M2.

Whatever data plane runs in a private network must: (i) authenticate with that network's keypair; (ii) apply the same
membership gate before any application byte; (iii) take its port from the port registry; (iv) if it runs outside the gated
swarm (iroh-blobs, HTTP/3 with quinn), subscribe to the gate's membership generations (rules 7 and 8 of 3.3) and close its
connections to a peer as soon as that peer leaves `M`, and all of them when QUIC is turned off. A candidate that cannot do all four is not eligible for private
networks.

The conditions exist because a candidate outside the gated swarm (iroh-blobs, HTTP/3 with quinn) would otherwise
carry bytes for a peer that already left `M`. "Own protocol over rust-libp2p streams" meets them by construction
and is the only candidate that also runs on TCP+pnet; S7 chose it (ADR 0009). With QUIC off by default (3.6) it
is the only candidate for private networks unless a network opts in.

### 3.6 Per-network policy switch and its default

The setting is a per-network governance policy, on or off (not built yet; governance is planned for milestone M3). The
default is **off**. It becomes **on** only through a new decision row (an amendment of this ADR), and only if TCP+pnet, held to the full S7
thresholds, misses them **and** the cost of rejecting non-members on QUIC (S7 measurement M4) is bounded; if TCP+pnet
misses and that cost is not bounded, the S7 fail path applies (ADR 0009 section 2.4).

- **Why off.** The reject cost of QUIC is not bounded against spoofed sources with libp2p-quic 0.14.0 as released
  (F10), and against many real sources not with Retry either (3.3.1). TCP+pnet is held to the **full** S7 thresholds
  because it decides the default.
- **S7 outcome** (ADR 0009 sections 1.2 and 2.4): TCP+pnet misses the loss threshold and the reject cost is not bounded
  as released, so the default stays **off** (decided 2026-10-23, section 6) and the S7 fail path
  applies to private networks: several TCP+pnet connections for bulk data, one to each node that holds the object, QUIC per network by policy,
  and a new look at the default after the upstream pull request.
- **The cost of off is known and stated:** no in-band recovery after a missed rotation (3.4), weaker hole
  punching, one data plane candidate for private networks.
- **Precondition for offering the switch.** It is not offered in the UI, CLI or SDK until all three hold: the vendored
  QUIC patch (ADR 0009 section 2.5, row b), E1 on Initials (row f) and the close of row c, which is that the connect
  failures with Retry are fixed and Retry is on. All three hold, E1 for senders on other machines (3.3.1); the switch itself
  is not built yet. Turning it on shows a warning first (section 4).
- **The node-wide listener default** is separate: the [decision row in section 6.1](#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run). The vendored patch and E1 on Initials ship QUIC behind
  the operator setting, default off; the default listener stays TCP only.

### 3.7 Browser transport

Not built yet. The design of the browser transport is not published yet; the work is planned for milestone M4.

WebRTC-direct is planned because its address carries the `certhash` of the node's certificate, so the browser
authenticates the node without a domain or TLS certificate, which the web client needs (ADR 0005 section 2.4, gate G2). It is the only server
transport that rust-libp2p has for a browser (F9), and it waits for the real browser test (section 4). Clients never
hold the PSK (3.1; only nodes do). [ADR 0038](0038-client-access-to-the-networks-of-a-node.md) decides the client endpoint.

## 4. Consequences

Positive:
- Private networks are stealthy by default (TCP+pnet) and can opt into QUIC (no Yamux
  head-of-line blocking, better hole punching, all S7 candidates) per network; section 3.4 states the fallback.
- Defence in depth: TCP+pnet needs PSK + certificate; QUIC needs the certificate; nothing runs for a
  non-member on either. One gate, first in the behaviour, deny by default, covers every transport.
- No maintained fork of libp2p; the gate uses public libp2p API (F8). One vendored, pinned patch of libp2p-quic
  and one upstream PR (section 3.3.1, E2).

Negative / accepted:
- **Privacy change (accepted 2026-10-23), only for networks with QUIC on:** an outsider learns the
  node's stable per-network PeerId and that it runs libp2p, though not which network; the TCP+UDP port
  pair marks it as a Pigeon private node; whoever controls an address listed for a member learns the
  dialer's PeerId (F11). Threat model section 2 says so. Turning QUIC on shows a clear warning of exactly these
  three leaks (stable per-network PeerId, port-pair fingerprint, dialer PeerId at a hijacked address). Not built yet: the warning
  ships with the per-network QUIC switch (milestone M4), and its design is not published yet.
- With QUIC on, unauthenticated parties with a real address can make the node do TLS
  handshakes; only the host limit bounds it (3.3.1).
- With QUIC off, a node that misses a PSK rotation needs an out-of-band path or re-admission (3.4).
- Two ports (TCP + UDP) per private network with QUIC on; N networks → N port forwards on NAT routers.
- One more custom construction in the threat model section 3 list (the gate).
- Admission depends on governance replication; lag shows up as false denies on both transports.
- The web client depends on an alpha crate tied to webrtc-rs 0.17, a line upstream no longer recommends.

As built (checked in the code). `libp2p` is pinned with the `tcp`, `quic`, `tls` and `yamux` features and no WebRTC
(root `Cargo.toml`); `pigeon-node` alone adds `pnet`. Of the crates of `libp2p`, `[patch.crates-io]` holds `yamux`,
`libp2p-tls` and `libp2p-quic`. libp2p-pnet is used unmodified. The copy of libp2p-quic (`vendor/libp2p-quic`) checks the
PeerId of a dialled address in the handshake (F11) and has the settings of E2 and E3; the node sets `max_incoming` and
turns Retry on (3.3.1). Not built, with the milestone that closes each gap:
- the certificate half of the membership gate: M3, after governance;
- the upstream PR of libp2p-quic: prepared, not sent;
- the WebRTC-direct endpoint and its browser test: M4;
- the `SSLKEYLOGFILE` refusal (rule 10) is built in `pigeon-node` and `pigeon-cli`
  (`pigeon_platform::refuse_key_log_env`, empty value included); the native client and `sdk-node` come in M4.

`crates/node/src/connection_gate.rs` (`ConnectionGate`) is the connection-limit behaviour, not the
membership gate of 3.3.

**One instance per private network.** For each `--private-network` whose sealed `pnet` key file is in the data directory,
the node runs one more libp2p instance (`crates/node/src/private_network/instance.rs`): its own swarm, `PeerId`, key, port
and connection counts, on a task of its own, over TCP, `pnet`, TLS and Yamux and nothing else
(`crates/node/src/private_network/transport.rs`). It dials only the peers its owner lists, joins no DHT and serves no
protocol but `identify`, the forwarding between members
([ADR 0040](0040-member-node-forwarding.md)) and, on a node with a store cap, the stored objects of the network
([ADR 0009 section 2.10](0009-data-plane.md#210-objects-of-a-node)): clients reach the stores of the network through the client endpoint of the node
([ADR 0038](0038-client-access-to-the-networks-of-a-node.md)), and the replication of a private network is not built yet. A node
without the key file warns and runs without that network. An instance that ends stops the node. The number of connections of each network is in
[ADR 0031 section 11](0031-node-key-at-rest.md#11-decision-rows).

**Deny half of the membership gate.** `DenyGate` (`crates/node/src/private_network/deny_gate.rs`) is the first field of
`PrivateBehaviour`, the behaviour of a private instance, and `ConnectionGate` is the second. It checks the address of every
connection, in both directions, before a handler exists. Only plain TCP passes: `/ip4` or `/ip6`, then `/tcp` with a port
other than 0, then at most one `/p2p` that names the peer of the connection
(`crates/node/src/private_network/tcp_address.rs`). QUIC, `/p2p-circuit` and every other form are denied, for members too:
there is no exception yet. A dial must name its peer and at least one address, and one bad address denies the whole dial.
No later field adds an address to a dial: `identify` runs without its address cache. The public instance has no such gate.
The gate counts its denials, one for each denied attempt, in a counter that stays at its largest value; only
`DenyGate::denials` reads it, with no log line and no field in the status file.

Until the certificate half exists (M3), TCP admits every peer that completes `pnet` and TLS: any holder of the network key,
with no certificate. A leaked key therefore admits its holder until the key of every node of the network is replaced, and
replacing keys arrives in M3 too. Until then a node takes the key only from a sealed file that no shipped program writes
([ADR 0031 section 5.8](0031-node-key-at-rest.md#58-the-pnet-key-in-the-harness-and-the-container)).

Built listeners (from section 3.6 and the decision row of 6.1; checked in the code). The public network listens on QUIC + TCP (TLS +
Yamux); a node listens on QUIC only if its owner asks, the default `--listen` is TCP only until the M5 distributed DoS
run ([decision row in section 6.1](#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)). An owner can still pass a QUIC address to `--listen`; the node warns
once at start (`crates/node/src/node.rs`; tests `a_node_started_without_listen_prints_only_tcp_listen_lines` and
`an_owner_quic_address_is_listened_on_served_and_warned_once` in `crates/node/tests/integration/startup.rs`). Client ↔
gateway node: the native client dials the address the gateway listens on, TCP with TLS and Yamux on the default
listener, QUIC only where the gateway's QUIC listener is on (`crates/libp2p-client/src/transport.rs`; no M1 flow uses QUIC). The
QUIC listener of a private network follows its policy (default off) and is not built.

Implementation work: the wrong-key UX (unchanged by F6), the browser test, the data plane (not built yet) and
the certificate half of the membership gate (reviewed in the security
review, with tests for each rule of 3.3).

## 5. Alternatives rejected

1. **Option 1 as the only transport, with no way to enable QUIC.** Stealthier, but pays the TCP data plane
   on every private network for good and narrows S7 to one candidate. It is the
   default, kept switchable per network.
2. **Option 3: fork `libp2p-quic` / `libp2p-tls` with an ALPN derived from the PSK**, for example
   `HKDF(psk, "pigeon.alpn.v1")`, so that a server aborts with `no_application_protocol` before sending its
   certificate. Anyone on the path decrypts the QUIC ClientHello (RFC 9001 §5.2), so the ALPN is a **per-network
   bearer token sent in the clear** that labels the network's connections and lets an observer enumerate its
   nodes (not built yet); the ECDHE cost is only partly avoided and spoofed Initials still reach
   `incoming.accept()` (F10); it is a custom construction on TLS/QUIC internals **and** a fork of two libp2p
   crates to rebase on every libp2p release. Cost: highest, recurring.
3. **Membership gate with an in-band certificate exchange** (allow a short "present certificate" protocol
   before admission). It gives non-members a protocol to talk to and parse; log replication between
   admitted peers covers the same need. Not in v1 on either transport (gate rule 5, 3.3).
4. **Single port with our own demultiplexing listener** (trial decryption, S3 (a).5). Feasible, but a
   custom construction maintained against every `libp2p-pnet` change, for a benefit (fewer ports) v1
   does not need.
5. **Secure WebSocket for the browser.** Needs a domain and certificate (contradicts the browser transport requirement of 3.7); plain `ws://` is
   blocked by browsers on HTTPS pages.
6. **DoS limits inside the swarm only** (connection limits, per-IP limit in a behaviour). They run
   after the handshake crypto (F10) and per-IP counts are void against spoofed sources.
7. **A maintained fork of libp2p-quic to add Retry.** Same maintenance cost as option 3; a vendored, pinned
   patch plus an upstream PR (ADR 0009 section 2.5 row b) gives the same result until an upstream release carries the hooks.
8. **QUIC on by default in private networks** (QUIC data plane without head-of-line blocking, better hole
   punching, in-band resync). Rejected until S7 shows that TCP+pnet misses the thresholds **and** the QUIC reject
   cost is bounded; S7 showed the first and not the second (3.6).

## 6. Decision and open points

Questions decided on 2026-10-23:
1. Accept the privacy change of option 2 for networks that turn QUIC on (stable per-network PeerId visible
   to scanners, Pigeon port-pair fingerprint, dialer PeerId visible at a hijacked member address)?
2. Default of the per-network policy "QUIC on the network": **off** until S7 shows TCP+pnet misses the
   thresholds and S7 measurement M4 shows a bounded reject cost, or on?
3. Must TCP+pnet meet the full S7 thresholds (recommended: yes, it is the default path), or only be reported?

**Decision (2026-10-23):** QUIC is optional on private networks, off by default and with a warning.
- Question 1: **accepted.** QUIC is optional per private network, and turning it on shows a clear warning of what it
  reveals (section 4, not built yet).
- Question 2: **off**. It is also the outcome of the rule of section 3.6 on the S7 results.
- Question 3: **yes, decided with question 2: TCP with `pnet` was held to the full
  thresholds and misses the loss threshold (1.1×).** That is why the S7 fail path applies (ADR 0009 section 2.4).

Open points for other work:
- Client endpoint: decided. A connection serves one network, named by its first request; the node answers the same for a
  network it does not serve and for an account that is not in it. [ADR 0038](0038-client-access-to-the-networks-of-a-node.md) holds
  the formats of the connection and of the file that enters a member, and
  [ADR 0039](0039-account-proof-on-a-private-connection.md) those of the account proof and of the list of networks.
- Per-network PeerId rotation to limit scanner tracking: it would lock out nodes with a stale log
  (3.4). Not in v1; the security review judges a design that announces the new PeerId in the log first.
- Recovery of a node that missed a PSK rotation when QUIC is off: out-of-band key delivery to the
  owner identity or re-admission (governance work, milestone M3).
- The upstream PR of the vendored libp2p-quic patch and its adoption (3.3.1, E2).
- Hole punching TCP vs QUIC in the e2e harness (S7 has no NAT topology; follow-up).
- Browser data plane throughput over WebRTC data channels (criteria still to be set; the browser test or a
  follow-up).

### 6.1 QUIC stays off by default until the M5 distributed DoS run

Decided on 2026-11-08.

The default `--listen` of `pigeon-node` stays TCP only until the distributed DoS run of milestone M5 passes its row bound
for the QUIC Initial flood (threat model section 2.9). The M2.3 work that builds the vendored patch and E1 on Initials
ships QUIC behind the operator setting, default off, and with it the per-network switch of section 3.6 may be
offered (its precondition is unchanged); it does not restore the default listener. After the run the default changes only
through a new decision row (an amendment of this ADR).

## 7. References

- Spike S3 report: libp2p multi-network (a), (b), (c), (d).
- `libp2p-swarm 0.48.0` (cargo registry): `src/behaviour.rs` l.137-144 (`handle_pending_inbound_connection`,
  addresses only), l.157-163 (`handle_established_inbound_connection`), l.181-189
  (`handle_pending_outbound_connection`, `maybe_peer`), l.201-208 (`handle_established_outbound_connection`,
  `role_override`, `port_use`); `src/lib.rs` l.734-765 (denial → `ListenError::Denied`,
  `IncomingConnectionError`, no handler); l.947-990 (`TransportEvent::Incoming` → pending check after
  the transport accepted), l.461 (pending outbound check), l.701 (established outbound), l.656
  (`close_connection`), l.397 (`remove_listener`).
- `libp2p-swarm-derive 0.36.0`: `src/lib.rs` l.272-286 (pending inbound, fields in order with `?`),
  l.289-305 (established inbound), l.340-356 (established outbound).
- `libp2p-tls 0.7.0` (the release, before the changes of `vendor/libp2p-tls`): `src/lib.rs` l.39 (`P2P_ALPN = b"libp2p"`), l.42-64 (`make_client_config`,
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
