<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0034 — Proof of work in the `PeerId` of a node of the public network

- Status: **Accepted** (2026-12-10). Built: the puzzle, the key check, the difficulty values and the proof at start (sections 2.1 to 2.3, 2.6, 2.7), and
  the proof stream, the node and client classes and the deadline of section 2.4. Not built: the DHT-only class of
  section 2.4, which comes with the first Kademlia client dial of the public instance. Section 5 lists the numbers,
  fixed on 2026-12-10 from the measured cost of section 3, and section 10 holds the decision rows. Decision source:
  the measured cost of section 3 (2026-12-10).
- Custom construction: **yes.** The puzzle (a labelled SHA-256 over the node's public key and a nonce), the 9-byte proof
  message, the stream that carries it and the order of the checks are ours; no standard protocol fixes them. Section 4.6
  holds the checklist. No primitive is new: SHA-256 is already in `pigeon-crypto`, and so is `curve25519-dalek` in the lock; the Ed25519 point decoder is reached through one new direct edge of `pigeon-crypto` (section 2.2).
- Date: 2026-12-10
- Where the values are: **the values of this page are in this ADR.** What it relies on and does not
  change: no proof of work for client `PeerId`s ([ADR 0018 section 11](0018-client-peer-id.md)), the start order
  ([ADR 0031 section 5.3](0031-node-key-at-rest.md)), the crate graph ([ADR 0004 section
  13.2](0004-crate-graph.md)), the registry of `pigeon.` strings ([ADR 0001 section
  2.3.1](0001-seed-and-identity-derivation.md)) and the floor rules AG3 and AG4 ([ADR 0012 section
  10.1](0012-crypto-agility-and-pq-roadmap.md)).
- Rules this note relies on: the node `PeerId` of the public instance is the hash of one Ed25519 key, one key per
  network instance (networks design 4.2.1); the connection is authenticated by TLS before any stream; a private
  network bounds Sybils with membership certificates ([ADR 0003 section 3.3](0003-private-network-transport.md)); the
  connection limits and the request limits of a node ([ADR 0021 section 2.0](0021-mailbox-write-permission.md)); the
  threat model ([section 3.1](../security/threat-model.md#31-risks-and-points-to-verify), "Sybil in the public network",
  and [section 2.12](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals) for the form of
  a residual).
- Inputs: networks design 4.4 ("the node `PeerId` must include a proof of work (S/Kademlia style)") and 4.2.3 rule 6
  (canonical identifiers); the S/Kademlia puzzles (Baumgart and Mies, section 8); the spike `S-NODE-POW` (section 3 and
  section 9), whose programs and report are kept outside the public tree.
- Non-goals: any code; the row of the domain string in the registry of ADR 0001 and in `signing_domains.rs` (the build
  registers both together); a proof for a client `PeerId`; a proof in a private network; the rule that places replicas
  on nodes (ADR 0033).

## 1. Context

The public network has no membership certificate, so a node is whoever holds a key. A `PeerId` costs one Ed25519 key
generation (22 µs, section 3), and the routing table, the peer cache and the replica set of a swarm are made of
`PeerId`s. An attacker who mints thousands of them holds many of the places that a lookup, a store or a replica set
picks. The spec asks for a proof of work in the node `PeerId` so that every identity costs CPU time (networks design
4.4). Clients carry none: a client only dials a gateway and never joins the DHT (ADR 0018 section 11).

A proof of work **raises the cost of an identity, it does not prevent the attack** (threat model section 3.1). This ADR
decides the puzzle, where it travels, what a node does with a peer that has none, and the numbers, and it states in
section 4 how little the proof buys against an attacker with a GPU. It is one layer: lookups over disjoint paths, the
per-source connection limits and the placement rule of ADR 0033 are the others.

What libp2p gives (the `PeerId` specification; networks design 4.2.3 rule 6 states the same canonical form): the
`PeerId` of an Ed25519 key is the identity multihash of the protobuf-encoded public key: 38 bytes, the code `0x00`, the
length `0x24`, then the 36-byte encoding `08 01 12 20` and the 32-byte key; a connection has proved possession of that
key when the first stream may open (TLS 1.3 over TCP and on QUIC), **except for a key of small order**: `libp2p-identity` 0.3.0 calls the plain `verify` of
`ed25519-dalek` 3.0.0, which accepts the signature `R` = identity, `s` = 0 on every message for the identity point or any
other torsion point, so for such a key the handshake proves nothing and the proof check refuses it (section 2.4).

## 2. Decision

### 2.1 (a) The puzzle: the nonce puzzle over the public key

```text
input   = "pigeon.node-peerid-pow.v1" (25 bytes ASCII) || 0x00 || version (1) || key (32) || nonce (8, big endian)
digest  = SHA-256(input)
valid at difficulty d  <=>  the first d bits of digest are zero          (1 <= d <= 64)
proof   = version || nonce                                               (9 bytes for version 0x01)
```

- `key` is the canonical 32-byte Ed25519 public key of the node's identity on the public instance (networks design
  4.2.1), validated before it is hashed (section 2.4). Version `0x01` means "SHA-256 over an Ed25519 `PeerId` key".
- **The nonce puzzle, no challenge.** S/Kademlia has two puzzles: a static one that fixes the key itself
  (`H(H(key))` with leading zeros, the key is generated until it passes) and a dynamic one over `H(NodeID xor X)` with a
  free `X`, which impedes Sybils (slide 9 of the source). This ADR takes the dynamic shape over the key, the **nonce
  puzzle**, and only it; the static key puzzle is not taken (section 6). The input is the key and a nonce and nothing
  from the verifier or the clock, so the node grinds once per key, stores the proof (section 2.6) and shows the same 9
  bytes to every peer. A challenge from the verifier (a fresh value per connection or per epoch) was rejected because it makes
  every node solve a puzzle of the size of the proof at every connection or epoch (minutes of CPU per connection at the
  decided difficulty), needs a second round trip before any stream, needs agreed clocks for an epoch, and helps only
  against a stockpile, which the floor raise bounds instead (section 4.2).
- **Post-quantum status.** The puzzle is a hash search, so Grover's search applies and gives at most a square-root
  speed-up: about `(pi/4) * 2^(d/2)` serial evaluations of a reversible two-block SHA-256 per identity (derived),
  against `2^d` classical ones, and `d` bits are worth `d/2` against a quantum attacker (28 bits become about 12 900
  evaluations). Amy et al. size one reversible SHA-256 evaluation at about `2^12.6` logical qubits on a fault-tolerant
  machine (source), so the per-identity cost of such an attacker is a statement about that machine and is not compared
  with the CPU and GPU numbers here; residual Q1 (section 4.7) says what holds. The raise of `d` is the answer, and it
  is already allowed (section 2.7).
- **The version byte.** The first byte of the proof is the scheme, and it is inside the hashed input. Version `0x01` has
  one length, 9 bytes. A new node key type (a per-network ML-DSA-87 node key, ADR 0031 section 5.2 reserves its kind
  byte) or a new hash gets a new version value with its own exact length and its own label version; the proof message
  stays "version byte, then the body that the version fixes", so no wire shape changes, and the window is `[1, 1]` until
  then (ADR 0012 AG3, AG4: a verifier refuses a version below its floor and a version it does not know).
- **Is the ML-DSA-87 node key bound by the proof or by the dual node signature?** By the dual node signature, not by the
  proof. The proof prices the creation of an identity, and the identity of a node on the public network is its Ed25519
  `PeerId`; a post-quantum key joins that identity through a signature of the identity key and through the node PQ key
  hash that the dual node signature carries (the dual-signature rule of ADR 0012 section 2.8; the node-key rows are
  ADR 0012 section 1.3, row "Node keys", and section 8, R18, closed by the M3 work). Binding the PQ key into the puzzle
  would add nothing to the cost of minting a `PeerId` and would force a new proof, and a new `PeerId`, whenever the PQ
  key changes. What neither the proof nor a PQ key stops is a quantum attacker who derives the
  Ed25519 secret key of an existing node from its public key and reuses that node's public proof: that is the
  impersonation residual of [threat model 2.12, "Node keys stay classical"](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals), closed by the dual signature of M3.

### 2.2 (b) The hash, the crate that runs it, the crate that calls it

SHA-256 through `sha2` 0.11.1, the version that the workspace lock resolves and that `pigeon-crypto` already uses
and that the seed derive of `crates/crypto-primitives/src/seed.rs` uses. Only `crates/crypto` and `crates/crypto-primitives` depend on `sha2` (ADR 0004 section 13.2), so the check and the grinder are one new
module in `crates/crypto`: `pigeon_crypto::node_pow`, with `verify_node_proof(key: &[u8; 32], proof: &[u8], floor: PowDifficulty)`
and `solve_node_proof(key: &[u8; 32], difficulty: PowDifficulty)`. `crates/node` calls them (it depends on
`pigeon-crypto` and on `libp2p`, section 13.2); `crates/net` calls nothing. The codec of the 9-byte
message and its 10-byte read cap are one file of the stream handler in `crates/node`, the only reader of the stream: the cap sits
where the stream is read, and an abstraction belongs to its consumer (ADR 0028 section 2.4), so `net` gets no codec. One new direct dependency edge, `pigeon-crypto` to `curve25519-dalek` (exact pin, no default features; no new package: libsignal and `ed25519-dalek` already resolve it), for the point decoder of the key check. `PowDifficulty` is a type
that cannot hold a value below the floor or above the ceiling of section 2.7.

The grinder uses the first-block trick that any attacker can use too: the input is 67 bytes, so the first SHA-256 block
holds the label, the key and the first 5 bytes of the nonce and the second block holds the last 3 nonce bytes and the
padding. Counting the nonce up changes only the last 3 bytes for `2^24` attempts at a time, so the node compresses the
first block once per `2^24` attempts and pays one compression per attempt (the spike measures both loops; section 3).
The measured honest rate is therefore the rate of the loop that an attacker also runs on a CPU.

### 2.3 (c) The domain string

`pigeon.node-peerid-pow.v1`, in the `pigeon.<purpose>.vN` form (ADR 0001 section 2.3). It is a hash label, not a signing
domain. It is registered in ADR 0001 section 2.3.1 and in `signing_domains.rs`, which a test keeps equal. A label that is a prefix
of another registered string is refused by the prefix-freeness test; the input has a fixed length after the label, so
one label cannot be read as another.

### 2.4 (d) Where the proof travels and when a peer checks it

**Only on the public instance, never on a client endpoint, never in a private network** (there the membership
certificate is the Sybil bound, networks design 4.2.3). A private-network swarm does not register the proof protocol.

**The proof stream.** The proof travels on one stream, protocol `/pigeon/node-proof/1`, opened by the **dialer** of a
connection as the first stream and answered on the same stream. The request is the dialer's proof and the response is
the listener's proof, so one exchange proves both ends. The listener verifies the request first and sends its own proof
only if that verifies; otherwise it closes the connection and sends nothing. The dialer is the initiator of the
TLS handshake after any `role_override` (a DCUtR hole-punch dial arrives with `Listener`). Relay, AutoNAT and DCUtR
streams of the public instance run only on node-class connections; a `/p2p-circuit` connection is a connection of its
own and makes its own exchange. DCUtR (built) runs only on a `/p2p-circuit` connection: the node that was asked, which
answers the proof exchange, opens its stream, and the other one accepts it. The direct connection that it leads to makes
an exchange of its own too, and the relayed one ends when that proof verified.

**The second place, not built yet.** A forwarded path
([ADR 0040 §2.4](0040-member-node-forwarding.md#24-d-the-wire-format)) is no connection, so its two ends send
the same 9 bytes in the opening frame of their end-to-end channel and check them in the order below; the node in the
middle vouches for neither.

**Classes of a connection** (decided per connection, before any other stream; the class is never taken from anything the
peer sends):

| Class | Who | What decides it | What it may open |
|---|---|---|---|
| Node | a peer with a valid proof on this connection | the proof exchange verified at the node's accepted difficulty | every node protocol; a reused connection gets node streams only after a proof verified on it |
| Client | an inbound connection, no proof | its first stream is one of the client protocols: the request-response protocols (ADR 0018 section 3.3) and the notify protocols (ADR 0036) | only those protocols; never Kademlia, Identify or a node protocol; **never asked for a proof** |
| DHT-only | an outbound dial made by the Kademlia client of the node to a DHT server, no proof | the dial purpose, set by the node when it dials, never by the peer | Kademlia as dialer, and Identify as dialer only; no inbound stream is accepted on it |

The limits of the last column hold in both directions: the node itself opens no node-protocol stream on a client-class or
DHT-only connection (no Identify either); to reach such a peer as a node it dials a new connection and makes the exchange
on it.

**The class is a state of the connection handler.** The handler sits between the swarm and every other behaviour of the
node, so the class is decided before any stream reaches them. An inbound connection starts undecided and offers the
proof protocol and the client protocols, and nothing else, at the moment each stream arrives; the first stream decides:
the proof protocol starts the exchange, a client protocol makes the connection a client-class one. On a connection the node
dialed, the node opens the proof stream itself and runs its exchange as the dialer; the listener verifies it first, so
the listener may open its own streams (Identify, Kademlia) before the answer reaches the node. Until the exchange has
verified, the node therefore offers the client and node protocols on that connection, negotiates each stream that
arrives, and holds it unread: nothing reads it and no behaviour sees it. When the exchange verifies, the held streams
go to their behaviours; when it is refused or the deadline passes, they are dropped with the connection. The held
streams are bounded by the stream limit of the transport and by the deadline. A connection that was dialed with the
listener role (a hole-punch) is the answering end: it offers the proof protocol and nothing else.
A connection that this node opened in the listener role counts as an incoming one everywhere: limits, bootstrap,
peer cache, request shares. It holds no handshake slot: the gate checks the total before the dial, and every limit
of an established connection once it is open. A stream another
behaviour wants to open waits until the class is node; on a client-class or closed connection it is refused. The class belongs to the connection, never to the `PeerId`: a second connection of a peer that has a proof
elsewhere is undecided, and the replica treatment and the request-rate exemption of a configured peer apply only on a
node-class connection.

Before any stream, whatever its class, a connection of the public instance whose remote `PeerId` fails the
canonical-form and small-order checks of item 2 below is closed; the check costs 4.2 µs for a key that passes and at most
7.1 µs for one that is refused, against at least 60 µs of handshake work (section 4.4).

Every other connection without a proof is closed. **One deadline of 5 seconds**, validated to 1 to 30 s (decided; the
`libp2p-quic` handshake timeout is 5 s, ADR 0003 section 7), runs from the moment the connection is established until
the proof exchange has verified (node class) or a client request stream has opened (client class); a connection that
has neither by then is closed, whatever it has sent. A stream that stays open without ending cannot keep a slot: each
side **half-closes** its stream after its 9 bytes (the listener too, after its response), and the listener closes the
connection at the deadline if the 9 bytes did not arrive. Client-class and DHT-only peers never enter the peer cache,
the Pigeon routing table or the replica set.

**Identify.** A DHT-only connection needs Identify as dialer only: the spike S8 node learned the addresses of
Kademlia-capable peers from it, the library's standard pattern. Identify is therefore the one
extra protocol, as dialer, with no push, no inbound Identify and no listen address in what the node sends (networks
design 4.3.3.9). Nothing else is opened on a DHT-only connection.

**What a verifier checks, in this order, and what each refusal costs** (the proof is checked once per connection, in the
handler that reads the stream, before any allocation that grows with input):

1. **One exact length.** The reader takes at most 10 bytes from the stream (the longest known proof, 9 bytes, plus one
   so that a longer message is seen), refuses a message of any other length than the one that its version byte fixes (9
   for version `0x01`), refuses an unknown version, **before any hash and before the key is touched**.
2. **The puzzle key is the key of the authenticated remote `PeerId`, never a field of the message.** The message carries
   no key. The node takes the key from the `PeerId` that the TLS handshake authenticated for this connection:
   the `PeerId` bytes must be exactly 38: the multihash code `0x00` (identity), the length `0x24`, then `08 01 12 20`
   (key type Ed25519) and the key, and decode then re-encode to the same bytes (networks design 4.2.3 rule 6); then `pigeon-crypto` decompresses the 32 bytes as an
   Ed25519 point and refuses the key unless re-compressing gives the same bytes (one encoding per key) and the point is
   not of small order (`is_weak`: the identity and the other torsion points; the rule of networks design 4.3.3.5 and of
   ADR 0033 for `node_key`).
3. **One hash** and a compare with the floor: the first `d` bits of the digest are zero for the verifier's `d`.

Any refusal closes the connection (section 2.5). The messages hold no secret and nothing in them is a key.

**Mining at the floor in tests.** Integration and end-to-end nodes grind a real proof at the floor like any node. No
feature, build flag or `cfg(test)` path in product code lowers the floor or skips the check; only unit tests inside
`pigeon-crypto` call the private inner check with a smaller `d`. The cost of a test node is the floor's generation time
of section 3 (the build reports the end-to-end start cost).

### 2.5 (e) A `PeerId` without a valid proof

The connection is closed and no stream of a node protocol ever opens on it. The peer is **never added** to the routing
table, the peer cache or the replica set (and never offered as a replica, never counted toward a quorum or a witness
set). The close sends no reason bytes. Two cases need a statement: a peer that fails on a **raised** floor is treated
exactly like a peer that never had a proof (section 2.7); a peer that sent a proof of the wrong length or of an unknown
version is closed at the first check, with no hash computed.

### 2.6 (f) The key-change rule

A new key needs a new proof, because the proof is over the key. The proof is stored with the key; the file (its name,
its 9 bytes, how it is written and replaced) and the rule for a stored proof that does not verify (ground again for the
same key, so a floor raise never changes a `PeerId`) are fixed once, in [ADR 0031 section 5.3, rule
9](0031-node-key-at-rest.md#53-creating-the-files-the-start-order-and-the-refusals). This ADR keeps the rest: a node
holds a verified proof before it listens on the public instance (the start order of ADR 0031, step 7), and

- the grind runs off the swarm loop, in a thread of its own, and the node listens only after it ends;
- a proof is never copied between keys or networks; there is no transfer and no rotation of a node key (ADR 0031).

### 2.7 (g) The difficulty: a validated value, a protocol floor, and how the floor rises

- **One config value**, `accepted_difficulty` (bits), validated at start: an integer from the protocol **floor** to a
  **ceiling**. Zero, a value below the floor and a value above the ceiling are refused at start. The node requires at
  least this value of every peer. A node whose operator raises it above the floor can only isolate itself from lower
  proofs; the floor is the value every node accepts by default.
- **Three constants of the node release, never settings and never build features:** the **floor**, the **ceiling** and
  the **own difficulty** `OWN_DIFFICULTY` (at least the floor; equal to it except during a raise). The node grinds its
  own proof at the larger of `accepted_difficulty` and `OWN_DIFFICULTY`, so it never demands of others more than it
  holds. The public verify API takes `PowDifficulty`, which cannot hold a value below the floor or above the ceiling.
- **Values** (decided on 2026-12-10, section 5): floor 28, ceiling 40, `OWN_DIFFICULTY` 28, default
  `accepted_difficulty` = the floor. Why 28: it is the largest of the measured candidates whose expected 95th percentile
  on one core stays near a minute (about three times the mean of 19 s), the cost of every first start and of every
  end-to-end test node; 30 bits take four times as long (section 3). Each added bit doubles the cost for the honest node
  and for the attacker alike, so the ceiling of 40 (about 22 hours of one core) is where a node stops being startable.
  Section 4.1 says what 28 does and does not buy.
- **How the floor rises** (ADR 0012 AG3 and AG4: writers write the newest, readers read from the floor, the floor only
  goes up). Two releases: release N raises `OWN_DIFFICULTY` to the new value and leaves the floor, so its nodes grind at
  the new value (a stored proof below it is ground again for the same key at the next start) and still accept the old
  floor; release N+1 raises the floor to the new value. Between the two releases nobody is refused. What each part does
  at the raise:

| Part | What it does with a peer whose proof is below the raised floor |
|---|---|
| A running node | A floor changes with a release and a restart, so every connection is new and is checked at the new floor. There is no re-check of open connections mid-run; none is needed |
| The peer cache | An entry is a dial hint and holds no proof (the cache is not a proof). A dial to it is checked like any connection; a failure closes it and the entry is dropped on the usual failure rule |
| The routing table | An entry exists only after a verified connection. A persisted table is not used without a fresh verified connection; a peer that fails on reconnect is removed |
| Bootstrap (cache, invitation addresses, rendezvous providers) | Each dial is checked like any other. A bootstrap peer below the floor is not a bootstrap peer; the node falls through to the next layer of its bootstrap order |

## 3. Measured cost (spike `S-NODE-POW`)

Reference machine: the `pigeon-dev` image of the development Linux box (AMD Ryzen 7 7800X3D, SHA-NI present) in a container
with `--cpus=1`; Rust 1.99.1; `sha2` 0.11.1, `ed25519-dalek` 3.0.0, `argon2` 0.5.3 (all as the workspace lock resolves
them; the spike lock is a pruned copy of it, digest in the report). The box was loaded (load average 31.47, 25.92, 19.91
on 16 threads), which widens the spread. The command is in section 9.

**Generation** (one core, 20 runs per difficulty, a fresh key per run; seconds):

| d | runs | median | p95 | mean | min | max | expected `2^d` / rate of its run |
|---|---|---|---|---|---|---|---|
| 24 | 20 | 0.71 | 2.98 | 0.98 | 0.03 | 3.7 | 1.2 |
| 28 | 20 | 5.71 | 25.03 | 11.28 | 0.56 | 38.0 | 19.3 |
| 30 | 20 | 64.81 | 199.44 | 82.77 | 4.31 | 300.7 | 77.2 |
| 32 | 20 | 129.39 | 517.91 | 177.00 | 6.17 | 530.9 | 279.7 |

The grinder runs at 13.9 M attempts/s with the shared first block (one compression per attempt) and 9.8 M attempts/s
without it (two) in run A (rows 24 to 30), and 15.4 M attempts/s in run B (row 32, a second container that ran at the
same time). The time to a proof is geometric: the median is about 0.69 of the mean and the 95th percentile about 3 times
the mean, whatever `d` is; 20 runs give a spread of the mean of about 22 %, so the expected column is the better guide
for a difficulty that was not run (the means of rows 28 and 32 came out below it by 42 % and 37 %, a little under two
standard deviations each; row 30 came out 7 % above).

**Verification** (median of 10 000 checks per difficulty on valid proofs; microseconds; row 32 is from run B):

| d | full check (length, version, canonical key, hash) | 99th percentile | hash step alone |
|---|---|---|---|
| 24 | 3.62 | 4.69 | 0.11 |
| 28 | 3.63 | 5.44 | 0.11 |
| 30 | 3.62 | 4.53 | 0.11 |
| 32 | 4.80 | 5.89 | 0.11 |

The difficulty does not change the cost of a check. The small-order refusal (section 2.4) was added after rows 28 to 32
were run; run C (row 24 again, 20 runs of generation, load average about 16) measures the check with it: full check 4.11
µs (99th percentile 4.97), hash alone 0.11 µs, and the signature work of the same run 23.5 µs and 31.6 µs. Refusals
(median, 10 000 checks; run A for the first four, run C for the last three): wrong length 0.02 µs, unknown version 0.02
µs, a proof with a wrong nonce 3.62 µs, a non-canonical key 3.63 µs; run C: wrong nonce 4.09 µs, non-canonical key 4.01
µs, the identity point 4.01 µs, one order-8 point 4.01 µs (both with a proof ground for them). The clock of the container ticks in
steps of about 10 ns, so the two cheapest rows are bounds, not exact values.

The built check (run D: the `pigeon-crypto` function on a release build, one core, a loaded box, medians of 10 000 checks)
uses the RFC 8032 canonical decode of `curve25519-dalek` (`decompress_rfc8032`: the point is re-encoded from its affine
coordinates, with no field inversion) and measures a full check on a valid proof at 4.18 µs (99th percentile 5.2), a key of
small order at 4.07 µs, and a non-canonical key at 7.10 µs and a key that is not a point at 7.00 µs (the refusal path
decodes a second time to name the cause). The spike's check called a key type whose `to_bytes` returns the bytes it was
given, so it never re-encoded; the built check re-encodes without the inversion and costs the same within the spread.

**Reference costs** (median, 20 000 runs; microseconds), run A: one key-grinding attempt (key generation and one hash)
22.6; one Ed25519 signature 23.7; one `verify_strict` 36.1. Run B, on a box at load average 30 and the row 32 check at
4.80 µs, shows every per-operation cost 30 % to 45 % higher (33.1, 31.7 and 42.1): the ratios between the checks and the
handshake work stay the same.

**One Argon2id evaluation** (the rejected memory-hard puzzle, `p = 1`, median of 11 runs; milliseconds):

| memory | passes | run A | run B |
|---|---|---|---|
| 1 MiB | 1 | 0.6 | 0.8 |
| 19 MiB | 2 | 10.8 | 14.1 |
| 64 MiB | 3 | 56.6 | 107.7 |

## 4. Security

### 4.1 The Sybil bound: cost per identity at the decided difficulty

An identity costs `2^d` attempts. The table gives the time for one identity on the reference CPU (**measured** rate),
and on attacker hardware from the cited rates (**derived** from them). The attacker rate for a GPU is the SHA-256
benchmark of hashcat on an RTX 4090 (22.1 GH/s, one compression per candidate; **source**), which is also what our
puzzle costs an attacker with the first-block trick. The ASIC figure is the Bitcoin miner Bitmain Antminer S21 (200 TH/s
of double SHA-256, 17.5 J/TH; **source**); a double hash is two compressions per attempt once the first block is cached,
so 400 T compressions per second is the ceiling for our puzzle if someone built the same core into a miner that grinds
it. **No such ASIC exists for this puzzle**: a Bitcoin miner is hard-wired to its header layout, so the ASIC column is a
bound for a custom chip, not an offer on the market.

| d | CPU, one core (measured rate) | GPU, RTX 4090 (derived) | ASIC bound (derived) | ASIC energy per identity (derived) |
|---|---|---|---|---|
| 24 | 1 s | 758 µs | 42 ns | 0.000147 J |
| 28 | 19 s | 12 ms | 671 ns | 0.00235 J |
| 30 | 77 s | 49 ms | 3 µs | 0.0094 J |
| 32 | 5 min | 194 ms | 11 µs | 0.0376 J |
| 36 | 82 min | 3 s | 172 µs | 0.601 J |
| 40 | 22 h | 50 s | 3 ms | 9.62 J |

**The proof raises the cost, does not prevent.** At the floor of 28 bits an identity costs 19 s on one core and
12 ms on one GPU: the proof stops a casual attacker and costs an attacker with one GPU almost nothing, and no difficulty
that an honest node can pay once on one core changes that (the GPU is about 1 591 times a core; a node that spends a day
of one core on its proof, 40 bits, still costs a GPU under a minute). The protection of the public network therefore
rests on the other layers too (section 1). The proof is a floor under the cost of minting identities (a million of them
take about 3.4 hours of one GPU at 28 bits, against nothing without it), not a barrier. A memory-hard puzzle would
narrow the gap and costs the verifier too much (section 6). The proof does not bound the median attack either: a
majority of `N` counted members is about `N/2` proofs, about 61 s of one RTX 4090 (5 000 times 12.1 ms, derived) or about 27
core-hours at `N = 10 000`; what bounds it is `q_min` and the challenges ([ADR 0033 section 5.2](0033-swarm-placement-capacity-and-loss.md#52-attacks-bounds-and-residuals), T11).

### 4.2 The stockpile: identities ground offline in advance

The proof has no challenge, so it never expires: an attacker grinds `M` identities at `M * 2^d` attempts whenever it
likes and uses them later, all at once. The cost is linear in `M` (for a million identities at 32 bits, 54 GPU-hours),
with no cost at the moment of use. Bound: only a floor raise cuts a stockpile (every proof below the new floor is dead);
a proof at or above the floor stays valid. Closer: the floor-raise rule of section 2.7, the S/Kademlia argument that the
difficulty is raised as computation gets cheaper (slide 10); the residual is R2.

### 4.3 The targeted grind: an identity inside the responsible set of one chosen key

An attacker who wants identities near a chosen key chooses the key, not the nonce: a candidate key costs one key
generation (22.6 µs measured) and is kept when its `PeerId` lies in the responsible set, which takes about `N/k`
candidates for a network of `N` nodes and a replica set of `k`, and only then pays the proof, once. So each identity
placed costs **one proof plus about `N/k` key generations** (for `N = 10 000` and `k = 3`, at most 75 ms of CPU
with standard key generation), and holding all `k` copies costs `k` proofs and `k` distinct diversity domains, which no
proof prices. **The cost is not `proof * N/k`**: that multiplier needs a puzzle that fixes the key itself, which this ADR
does not take (section 6). The effect of such a placement is the availability of one chosen object and the blob metadata
of one key; contents stay end-to-end encrypted and an altered copy fails the manifest check. The row that takes this
number is T3 of [ADR 0033 section 5.2](0033-swarm-placement-capacity-and-loss.md#52-attacks-bounds-and-residuals).

### 4.4 The verification-cost DoS: work per inbound connection before the rejection

What an inbound connection costs the node **before** this ADR's check is the transport handshake, TLS on TCP and on QUIC,
which libp2p-quic accepts from any source (threat model 3.1, "each incoming QUIC handshake"). For the first message of the
peer the node pays an X25519 key generation and agreement, an ML-KEM-768 encapsulation and a P-256 signature. To finish
the handshake it checks the certificate of the peer three times, which with the signature of the handshake makes four
signature checks under the certificate key, whose type the peer picks (P-256 up to RSA-8192), and three Ed25519 checks
under its identity key. The node signs with its own Ed25519 key once per TLS configuration, not per handshake.

The figure that this section compares with is **60 µs**: one Ed25519 signature and one verification, 23.7 µs and 36.1 µs on
the reference core (measured; the TLS handshake itself is not measured). It is a floor: the three Ed25519
checks of a finished TLS handshake alone are 3 x 36.1 = 108 µs (computed). The residual for the handshake cost itself is
in the threat model, section 2.9, "CPU of TCP handshakes". The limits of ADR 0021 section 2.0 act after that cost: 118 established incoming, 128 in their
handshake, 4 per peer, 16 per source prefix.

The check adds, in the order of section 2.4: **0.02 µs** for a wrong length or version (no hash, no allocation), **4.1
µs** for the canonical-key and small-order check (a point decompression and an affine re-encoding) and **0.11 µs** for
the hash, 4.2 µs at most for a proof that fails on the hash and for one that passes, and at most **7.1 µs** for a key
that is refused (it decodes a second time to name the cause; all measured, run D of section 3, medians of 10 000 checks).
That is about 7 % of those 60 µs, and less of the work that the attacker already forced with the handshake (12 % for the
refused key; 7.5 % and 13 % against the 55 µs that run C itself measured), so the proof check does not move the cost of a connection flood. Memory: the reader takes at most 10
bytes and the hash input is a 67-byte stack array; nothing allocates in proportion to what the peer sends. A connection
that has not finished the exchange holds its slot for at most the 5-second deadline of section 2.4, counted from the
moment it is established, and then closes: no first stream, and a proof stream that sends 0 to 8 bytes and never ends,
both. Without that scope an attacker would pin all 118 incoming slots, 16 per source prefix, at no proof cost. The slot arithmetic of the existing limits is unchanged (residual of threat model 2.9, "half-open and established
connections").

### 4.5 Precomputation and reuse of a proof across networks

The key is per network (networks design 4.2.1: nothing shared between the public instance and a private network), and
the proof is checked only on the public instance, so a proof has one use. The label names no network because the key
already does. If one key were used in two networks (the node never does it, ADR 0031 section 5.3), a proof would verify
in both and buy one identity in each: no advantage over grinding it once. Precomputation of a proof for a key that does
not exist yet is impossible (the key is the input); precomputation of keys and proofs together is the stockpile (section
4.2).

### 4.6 The custom-construction checklist

| Item | Answer |
|---|---|
| DoS cost paid before rejection | Section 4.4: 0.02 µs for a wrong length or version, at most 4.2 µs otherwise and 7.1 µs for a refused key, 10 bytes read, no allocation that grows with input, one proof check per connection; one 5-second deadline from establishment until the proof verified or a client request stream opened, and each side half-closes after its 9 bytes. A test: a proof stream with 8 bytes that then stalls is closed at the deadline. |
| **Exact proof length** | One length per version, fixed by the version byte: 9 bytes for `0x01`. The reader takes at most 10 bytes, refuses any other length and any unknown version before any hash and before the key is decoded. A test per case: 0, 8, 10 and 65 536 bytes, a known version with an unknown length, an unknown version with a known length. |
| **Binding of the puzzle key to the handshake `PeerId`** | The key is taken only from the remote `PeerId` that the TLS handshake authenticated for this connection (38 bytes: the identity multihash code `0x00`, the length `0x24`, then `08 01 12 20` for key type Ed25519 and the key; decode and re-encode equal, then an Ed25519 point that re-compresses to the same bytes and is not of small order), never from the proof message, which has no key field. A proof valid for key A fails on a connection whose authenticated peer is B because the hash input differs. A test replays a valid proof of A on a connection of B, a non-canonical encoding of A's key, and a small-order key (the identity encoding and one order-8 encoding, each with a proof ground for it) refused before the hash. |
| Bypass paths | The class is chosen by direction, dial purpose and first stream, never by the peer's claim; a client-class or DHT-only connection cannot open a node protocol; a reused connection gets node streams only after a proof verified on it; no relayed, QUIC, TCP or `/p2p-circuit` path skips the handler (it is in the first behaviour that sees the connection); the node opens no node-protocol stream on a connection of another class. Section 2.4. A test sends a node request to a peer that holds only a client-class connection and sees a new connection with the exchange. |
| Revocation and expiry timing | None: a proof does not expire and cannot be revoked; a floor raise is the only invalidation (section 2.7). A key that is exposed gets a new key and a new proof (ADR 0031). |
| Bootstrap and stale-state recovery | A stored proof that fails is ground again for the same key (section 2.6); a crash during the grind leaves no proof file, or the old whole one, because the file is written whole, after the grinder found the proof (every later start verifies it through the standard SHA-256 path, which pins the grinder's hand-written padding), by the atomic replace of ADR 0031 section 5.3 rule 9. |
| Secrets reaching env, disk or logs | None: the proof and the key it covers are public. The key's secret never enters the grinder (it needs the public key only). A refusal is logged per connection at `DEBUG` only, with the `PeerId` and the refusal kind and never the proof bytes, like the other per-request lines of the node (`docs/security/logging.md`). |
| Canonical form of hashed inputs | A fixed 67-byte layout, one encoding of every field: the key is checked canonical and not of small order before it is hashed (section 2.4), the version is a byte of a closed set, the nonce is 8 bytes big endian, the label is a constant. |
| Version window and floor | `[1, 1]` for the version; difficulty floor as section 2.7; AG3 and AG4 of ADR 0012. |

### 4.7 Residuals

Each has the form of threat model section 2.12: the attacker, the bound today and what closes it.

**R1. A GPU or an ASIC attacker mints identities at a small cost.**

- *Attacker:* anyone with GPU hardware who wants many identities in the public network.
- *Bound today:* the cost of section 4.1: 12 ms per identity at the floor on one RTX 4090, and about 3.4
  GPU-hours for a million; a custom ASIC would be thousands of times cheaper. What stays bounded is the number of
  connections per source prefix (16, ADR 0021 section 2.0), the one-key-per-`PeerId` rule, the lookups over disjoint
  paths and the placement rule.
- *Closes it:* inherent to a proof of work; the floor rise (section 2.7) follows the hardware; the placement rule of ADR
  0033 for the replica sets.

**R2. A stockpile of identities ground offline.**

- *Attacker:* anyone who grinds ahead of time.
- *Bound today:* section 4.2: linear cost, no deadline; every proof below a later floor is lost.
- *Closes it:* the floor raise (section 2.7); inherent for the proofs at or above the floor.

**R3. An identity placed near a chosen key at the price of one proof.**

- *Attacker:* anyone who wants to hold nodes of the responsible set of a chosen key.
- *Bound today:* section 4.3: `k` proofs plus about `N/k` key generations each, in `k` distinct diversity domains; the
  effect is availability and the blob metadata of one key, contents stay end-to-end encrypted and integrity-checked.
- *Closes it:* inherent to free key choice on an open network; held by the proof check (built) and by the diversity
  filter and the repair of [ADR 0033 section 5.2](0033-swarm-placement-capacity-and-loss.md#52-attacks-bounds-and-residuals) (placement work M2.5b), whose tests pin it.

**R4. A node that raises its accepted difficulty isolates itself.**

- *Attacker:* none; an operator choice.
- *Bound today:* the node refuses every peer below its value and its own proof is accepted by every peer at or below it;
  nothing else is affected.
- *Closes it:* inherent (an operator decision).

**Q1. A quantum attacker grinds identities by Grover's search.**

- *Attacker:* an attacker with a large fault-tolerant quantum computer.
- *Bound today:* at most the square root of the classical attempts per identity (section 2.1); the cost of one
  reversible SHA-256 evaluation on such a machine is not estimated here.
- *Closes it:* raising the difficulty (a floor raise); the impersonation of an existing node by a quantum attacker is
  the node-key residual of [threat model 2.12, "Node keys stay classical"](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals) (ADR 0012 section 8, R18), closed by the dual node signature of milestone M3.

## 5. Values

All values of this ADR are decided (2026-12-10). V1 to V4 are fixed from the numbers of section 3.

| # | Value | Decided | Consumer | Kind | Decides |
|---|---|---|---|---|---|
| V1 | Protocol floor `d` | 28 bits | `node_pow` constant | constant | this ADR |
| V2 | Ceiling of the accepted range | 40 bits | node config validation | constant | same |
| V3 | Default `accepted_difficulty`, and `OWN_DIFFICULTY` | the floor, and the floor | node config, `node_pow` | config default, constant | same |
| V4 | Deadline from connection established until the proof verified or a client request stream opened | 5 s, validated to 1 to 30 s (zero and values outside refused at start; 30 s is the request timeout of ADR 0021 section 2.0) | connection handler | config, validated | same |

## 6. Alternatives rejected

| Alternative | Why not |
|---|---|
| A **memory-hard puzzle** (Argon2id, `argon2` 0.5.3 is pinned in `pigeon-crypto`) | It narrows the CPU to GPU and ASIC gap, and the verifier pays one full evaluation per proof: **11 ms** at 19 MiB and 2 passes, 57 ms at 64 MiB and 3 passes, 0.6 ms at 1 MiB (measured, one core), against 0.11 µs for the hash: 5 000 to 500 000 times more, and 181 times the 60 µs of signature work the attacker already forces at 19 MiB. 128 handshakes in flight would hold 2.4 GiB at 19 MiB. The proof is checked once per inbound connection before any rejection of a peer, so the verifier's cost is what a flood buys the attacker; section 4.4. The puzzle would also have to be solved `2^d` times at that cost, so `d` would be about 12 bits for a minute of honest CPU, against 30 for the hash at the same wall time (derived). |
| **Key grinding only** (the static S/Kademlia puzzle: generate keys until `H(label, key)` has `d` zero bits; the `PeerId` is the proof) | No proof message, and a targeted placement would cost `2^d * N/k` key generations. Not taken: (1) it does not price what T3 of [ADR 0033 section 5.2](0033-swarm-placement-capacity-and-loss.md#52-attacks-bounds-and-residuals) needs priced: the effect of a targeted placement is availability and the blob metadata of one key, an altered copy fails the manifest check, and holding all `k` copies needs `k` identities in `k` distinct diversity domains; (2) `c1` is fixed for the life of the key, a raise needs a new key and with it a new `PeerId` (ADR 0031 section 5.3 rule 9 and section 1), so it cannot follow hardware; (3) the attacker's key loop is cheaper than the honest one: `c1 = 20` costs the honest node `2^20 * 22.6 µs`, about 24 s of one core (measured), and a targeted identity at `N = 10 000`, `k = 3` about `2^20 * 3 333 / 44 M keys/s`, about 80 s of one RTX 3090 (derived from one vanity-grinder source, a different loop): no barrier; (4) it adds a loop to key creation (the hedged draws of ADR 0013). |
| **Both puzzles** (the key puzzle at a small `c1` plus the nonce puzzle of this ADR) | Not taken, for the same reasons (1) to (4): the key part fixes `c1` for the life of a key, changes ADR 0031 step 5 and adds nothing the diversity filter does not already hold; the nonce difficulty rises without a new key anyway. |
| A **challenge-bound proof** (the verifier's nonce in the input) | Section 2.1: minutes per connection at the decided difficulty, a round trip before any stream, a clock for an epoch, and it helps only against a stockpile. |
| The proof **inside the TLS handshake** | The TLS certificate of libp2p has a fixed content (the identity key and its signature, `libp2p-tls` 0.7.0 `src/certificate.rs`); a field for ours would need one more change of `vendor/libp2p-tls`. A separate first stream needs no patch. |
| The proof **in the Identify record** | Identify runs after other protocols may have started, clients and DHT servers do not run Pigeon's, and the record's fields are libp2p's. |
| An **unbounded or 16-byte nonce** | More bytes for no gain: 2^64 nonces cover every difficulty to 64 bits. |
| A **difficulty carried in the proof** | The verifier would read the claimed difficulty from the peer; the verifier's own value decides, and the proof is only a nonce. |

## 7. Consequences

- A new module `pigeon_crypto::node_pow` and one new stream protocol in
  `crates/node`. One new dependency edge, `pigeon-crypto` to `curve25519-dalek`, and no new package.
- A node's first start takes the grind time of section 3 at its own difficulty (at the floor on one core about
  13 s at the median and 58 s at the 95th percentile, expected; the spread is that of an exponential: the 95th
  percentile is about 4.3 times the median). Every later start reads a 9-byte file.
- The registry of ADR 0001 section 2.3.1 gains one row (`pigeon.node-peerid-pow.v1`) in the build, together with the
  test of `signing_domains.rs`. ADR 0031 section 2 lists the proof as a public sibling file, and its section 5.3
  rule 9 fixes the file's name, length and replacement.
- Other texts (this ADR edits none of them): networks design 4.4.1 holds the values and rules; the threat model section
  3.1 Sybil bullet points to section 4.1; the node guide documents `--accepted-pow-difficulty`; ADR 0033 section 5.2 (T3 and T11) cites sections 4.3 and 4.1.
- Every inbound connection to a node of the public instance gains a deadline and a class.

## 8. Sources

- I. Baumgart, S. Mies, "S/Kademlia: A Practicable Approach Towards Secure Key-Based Routing", P2P-NVE 2007, Hsinchu;
  the puzzle shapes on slide 9 and the "adapt when computational resources become cheaper" line on slide 10 of the
  authors' slides: https://telematics.tm.kit.edu/publications/Files/267/SKademlia_slides_2007.pdf
- hashcat 7.0.0 benchmark, mode 1400 (SHA2-256), NVIDIA GeForce RTX 4090, `Speed.#01: 22138.4 MH/s`:
  https://hashcat.net/forum/post-63595.html
- Bitmain Antminer S21, SHA-256, 200 TH/s, 17.5 J/TH: https://www.asicminervalue.com/miners/bitmain/antminer-s21-200th
  (the manufacturer's page, https://support.bitmain.com/hc/en-us/articles/23794895251609-S21-Specification, was
  not readable when checked)
- M. Amy, O. Di Matteo, V. Gheorghiu, M. Mosca, A. Parent, J. Schanck, "Estimating the cost of generic quantum pre-image
  attacks on SHA-2 and SHA-3", SAC 2016: https://eprint.iacr.org/2016/992 (SHA-256: about `2^12.6` logical qubits)
- A Solana vanity-address grinder reporting 44 M keys/s on an RTX 3090 and 455 k keys/s on 16 CPU threads, a source that
  measures a different loop (Ed25519 key generation with a suffix test):
  https://dev.to/alhimikix/how-i-optimized-a-solana-vanity-address-grinder-to-44m-keyssec-on-gpu-4l48

## 9. Reproduce

Versions: Rust 1.99.1 in the `./dev` image, `sha2` 0.11.1, `ed25519-dalek` 3.0.0, `argon2` 0.5.3, as the workspace lock
resolves them. The spike has its own `Cargo.toml` and `Cargo.lock` (a copy of the root lock that cargo pruned to the
three crates and their dependencies), is not a workspace member, is never imported by a product crate and is kept
outside the public tree with its report. A maintainer who has it runs, from the repository root, with a prefix of its
own for the container and the target volume:

```sh
sh <spike folder>/run.sh <prefix> 24,28,30 20      # rows 24, 28 and 30 of section 3 (about 40 minutes)
sh <spike folder>/run.sh <prefix>b 32 20           # row 32 (about 60 minutes)
sh <spike folder>/run.sh <prefix>c 24 20           # run C: the check with the small-order refusal (about 5 minutes)
```

It starts `./dev` with `--cpus=1` and a fresh target volume `<prefix>-target`, prints the CPU, the versions, the lock
digest, the cold-build time and the measurement lines (`RATE`, `GEN`, `VERIFY`, `KEYGRIND_ATTEMPT`, `ED25519_*`,
`ARGON2ID`), and leaves the volume to be removed with `docker volume rm <prefix>-target`. The numbers of section 3 come
from the two runs of 2026-12-10, started a few seconds apart, and run C of the same day for the check with the small-order refusal;
the report of the spike holds the three logs.

## 10. Decision rows

The rows of the decision log of the node `PeerId` proof of work, with the answer each one fixes and its date. The rules
and values are in sections 2 and 5; the reasons are in sections 3, 4 and 6.

| Topic | Decision |
|---|---|
| Proof of work in the node `PeerId` (decided on 2026-12-10) | The nonce puzzle over the node's Ed25519 key (section 2.1): `SHA-256("pigeon.node-peerid-pow.v1" \|\| 0x00 \|\| version \|\| key \|\| nonce)` with `d` leading zero bits; the proof is the version byte and an 8-byte nonce, 9 bytes. The dialer sends it as the first stream of a connection, protocol `/pigeon/node-proof/1`, and the listener answers with its own only if the first verified; the check order is the exact length, then the key of the authenticated `PeerId`, then one hash (section 2.4). A peer without a valid proof is closed and never enters the routing table, the peer cache or the replica set (section 2.5). Public instance only: no client, no private network. A new key needs a new proof, ground again for the same key when a stored proof fails (section 2.6) |
| Difficulty of the proof (decided on 2026-12-10, from the measured numbers of section 3) | Floor **28** bits, ceiling **40** bits, `OWN_DIFFICULTY` **28** (equal to the floor outside a raise), default `accepted_difficulty` the floor. The floor rises in two releases: `OWN_DIFFICULTY` first, the floor next (section 2.7). Reference machine of the numbers: the `pigeon-dev` image on the development Linux box (AMD Ryzen 7 7800X3D) at `--cpus=1` (section 3) |
| First-stream deadline (decided on 2026-12-10) | **5 seconds**, validated to 1 to 30 s (zero and values outside refused at start), from the connection being established until the proof exchange has verified (node class) or a client request stream has opened (client class); a connection with neither by then is closed (section 2.4) |
| The static key puzzle of S/Kademlia (decided on 2026-12-10) | Not taken, alone or with the nonce puzzle: it does not price a targeted placement (the effect is availability and blob metadata of one key), it fixes the difficulty for the life of a key, its key loop is cheaper for the attacker than for the honest node and it adds a loop to key creation (sections 4.3 and 6). The GPU rate of that loop is therefore not needed; its cited source stays a source |
| No proof of work for client `PeerId`s ([ADR 0018 section 11](0018-client-peer-id.md#11-the-decided-row-of-the-spec-no-proof-of-work-for-client-peerids); decided on 2026-10-30) | A client `PeerId` carries none: a client only dials a gateway and never joins the DHT (section 1) |
