<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm v1 — design

Date: 2026-10-22
Status: draft for review
Code location: `/Users/hasko/Projects/new-pigeon-swarm` (local, no git until further notice; commits per slice when asked)
Language: English. Translated from the Spanish original of the same date (which this file replaces) on 2026-10-22 by card PS-089 with the meaning unchanged; the only changes of substance are the amendments logged in the §1 decisions table. The value-by-value check of the translation is a studio-internal document.

## 0. Intent

Rebuild Pigeon Swarm from scratch as a monorepo with a solid foundation. Today it is 4 repos (`pigeon-swarm`, `-node`, `-ui`, `-crypto`) with misaligned versions, unaudited custom crypto and privacy guarantees that exist only on paper.

**Priorities, in this order:** security, usability, everything else.

**What is delivered:**

- a node (backend) that is distributed as a Docker image and can also serve the web client;
- an independent client that can connect to any node;
- an SDK to build headless clients and bots, with a Node.js binding.

**User requirements:**

- Decentralized: a network of nodes with no central server.
- End-to-end encryption (E2EE) from day one. One exception, decided on 2026-10-24: public communities (a later phase) are not end-to-end encrypted, are opt-in per community and never apply to conversations (§1).
- Audited crypto: libsignal, with OpenMLS for large communities. The crypto must be at least as strong as the current one.
- Every user flow covered by an e2e test.
- One UI: the web version is literally the same code as the installable version.
- AGPL-3.0 licence, with no third-party copyrighted assets.

**Assumptions (confirmed during the design):**

- It is a greenfield: no data migration and no compatibility with the current formats.
- The website, the landing page and the video are out of the scope of this spec.

**v1 success criterion:**

- Every flow of §7.2 has its e2e test green against the publishable Docker image.
- The canary tests (§7.3) find no secret outside the device.
- `just ci` passes in full locally.

## 1. Decisions

| Topic | Decision |
|---|---|
| Language | Rust everywhere: core, node, SDK, CLI and UI. napi-rs binding for Node.js |
| UI | Dioxus: a single crate for desktop, web (WASM) and, later, mobile (not yet placed in the phase plan of §8) |
| Platforms | Native first (desktop). Web optional, with the same code |
| Crypto for 1:1 | libsignal (`libsignal-protocol`): PQXDH, Double Ratchet, fingerprints. Small groups no longer use it: user decision 2026-10-24, see "Small groups use MLS" below |
| Crypto for communities (thousands of members) and small groups | OpenMLS, with the credential signed by the libsignal identity (small groups: user decision 2026-10-24, see "Small groups use MLS" below) |
| Licence | AGPL-3.0 across the whole monorepo, with REUSE compliance |
| Topology | P2P nodes in networks; storage in swarms; you enter from any node |
| Network | libp2p for control (DHT, events, records); a separate data plane over direct connections for bulk: QUIC in the public network; in private networks TCP with `pnet`, or QUIC behind the membership gate if the network's policy turns it on (user decision 2026-10-23, ADR 0003 §6 q1) (own block protocol over libp2p streams, decided in spike S7; ADR 0009, ADR 0003) |
| Private network transport (ADR 0003; applied by PS-018, 2026-10-23) | Each private network listens on TCP with `pnet` and a membership certificate gate; the network's policy can also turn on QUIC behind the same gate (default: off, the outcome of the ADR 0003 §3.6 decision rule on the S7 results, confirmed by the user on 2026-10-23, ADR 0003 §6 q2 and q3; ADR 0009 §2.4); one port per network; browser over WebRTC-direct. ADR 0003 is **Accepted** (user sign-off 2026-10-23, card PS-196) |
| Bootstrap | No URLs of our own: peer cache, addresses in invitations/QR, mDNS and a rendezvous point in the public IPFS DHT |
| Replication | Full in small networks; k copies per object in large networks |
| Networks | One global public network and N private networks per node. One identity can be in several |
| Propagation between networks | Always done by the client, plus bridge nodes that each private network can disable |
| Docker | One image, one node. Several nodes only in `e2e/` |
| Git | None for now |
| Secret exits (amendment 2026-10-22, PS-089; ADR 0001 §2.5) | Secret types leave only through an explicit function that encrypts them, with a single exception: the one-time display of the seed at account creation (§3.4.3, §3.5) |
| `AccountId` (amendment 2026-10-22, PS-089; ADR 0001 §2.9) | `AccountId` = `SHA-256("pigeon.account-id.v1" || identity_public_key)`, computed only from a validated canonical identity public key; the same rule applies to the temporary identity of device linking (§3.1, §3.2) |
| Web password (amendment 2026-10-22, PS-089; ADR 0002 §2.6, §2.8) | The password-free mode exists only on desktop; on the web a password is mandatory (§3.3). Narrowed on 2026-10-23: desktop with user presence only, and a password on mobile (see "No-password mode needs user presence" below) |
| Mailbox padding buckets (amendment 2026-10-22, PS-089; producer decision in the PS-014 rework) | The 4, 16, 64 and 256 KiB buckets are sizes of the stored mailbox blob, so the largest plaintext of one message is 256 KiB minus the ciphertext overhead (§4.5) |
| Internal crate graph (amendment 2026-10-22, PS-089; ADR 0004, card PS-106) | `node` may also depend on `platform` (process hardening); `crypto` may depend on `platform` (locked-memory port; the `Clock` trait lives in `pigeon_platform::clock` and `crypto` re-exports it); `platform` is a leaf (§2.2); a twelfth crate, the leaf `image` (image codec), has one edge in, from `core` (ADR 0017 §2.8, ADR 0004 §7; card PS-354) |
| Username (user decisions 2026-10-22, card PS-155) | Every identity has a **unique username (handle)**, never an email address or a phone number; no field, lookup or contact discovery uses either. (1) **Scope:** name plus a suffix, shown as `name#SUFFIX`; the suffix is derived from the `AccountId` (first 10 bytes, Crockford base32, 16 characters), so the full handle is unique with no agreement mechanism (a deliberate collision costs about 2^80 work, impractical); the bare name is not unique. **The suffix is shown only when needed:** clients show the bare name when no other account with that name is known in the current context, and the suffix (or its shortest unique prefix) as soon as there is a duplicate (§3.6.6). The same rule applies to mentions and to typing a username on a device, where the bare name is enough unless it is ambiguous (§3.6.8); a username is never sent to a node as a credential. **Search:** both ways: lookup by full handle, link, QR or invitation (the reliable path), and search by bare name through a second, name-only index per network, whose results are untrusted and capped (§3.6.4, §3.6.6). Per-network unique names and global unique names were rejected (§3.6.2). (2) **Values:** name 3-24 characters, `a-z 0-9 _ .` (ASCII only, after NFKC and lowercase), suffix 16 characters (80 bits), one rename per 24 hours, entry lifetime 90 days (renewed), entry size 256 bytes, 8 entries per index key, reserved names `pigeon`, `admin`, `administrator`, `support`, `system`, `security`, `root` (§3.6.3-3.6.5). (3) **Publication:** per network, chosen by the user among three states (not published, published for full-handle lookup only, published and findable by name search); a new network starts not published until the user opts in (§3.6.4). The cap of 32 accounts per name key is confirmed. The username is an alias for the `AccountId`, not an authenticator: the safety number stays the only proof of who someone is (§3.6) |
| Read challenge limits (user decision 2026-10-22, card PS-166) | Challenge time to live: default 30 s, at most 300 s. Open challenges over all peers: default 65536, at most 262144. Open challenges per peer: default 16, never above the total. The node refuses to start with values above the caps (§4.5) |
| Node connection and request limits (user decision 2026-10-23, card PS-128) | Defaults, all configurable and validated at start-up (§4.5): at most 512 established incoming connections over all sources; at most 128 incoming connections still in their handshake; at most 4 established connections per peer, in both directions; at most 16 incoming connections (pending and established) per source prefix, where the prefix is the IPv4 /32 (exact address) or the IPv6 /56; at most 10 mailbox requests per second per connection with a burst of 20. A request over the rate is dropped unanswered (an explicit `RATE_LIMITED` error code is a follow-up). There is no separate per-address request bucket: the per-prefix connection limit times the per-connection rate bounds it (16 x 10 = 160 requests per second per prefix), and that bound holds across reconnects because a closed connection's bucket is kept under its prefix until full again (§4.5). The node refuses to start with a zero count, a per-peer or per-prefix share above the incoming total, or a prefix length outside 1 to 32 (IPv4) or 1 to 128 (IPv6). These limits act after the transport accepted the connection: the cost of QUIC Initial floods is bounded by PS-182 and PS-190, not here |
| Configured peers are exempt from the request rate (user decision 2026-10-23, card PS-128) | A request whose Noise-authenticated `PeerId` is in the receiving node's `--peer` list skips the per-connection request rate, so replica `Put`s between configured nodes (A replicates to B) are not lost; such peers stay bound by the connection limits. The exemption works only on the node that lists the sender: B must list A (§4.5) |
| Documentation (amendment 2026-10-22, PS-089) | The spec and the product documentation are in English under `docs/`; studio-internal material (spike reports, retrospectives, gates, plans) lives under `internal/` and is not versioned (§2.1) |
| Seed and password KDF values (spike S2; ADR 0001, ADR 0002; card PS-018, 2026-10-23) | The identity key and the history key are `HKDF-SHA256` over the 64 ASCII bytes of the seed, no salt, with the labels `pigeon.identity.v1` and `pigeon.history.v1` (§3.1). The password KDF is Argon2id 0x13 with RustCrypto `argon2` 0.5.3 called directly (libsignal's Argon2 is for PIN hashing): floor 256 MiB and t=3, p=4, a 16-byte salt per wrap, a header window of 256 MiB to 1 GiB in 64 MiB steps with t=3 and p=4; raised on unlock in 64 MiB steps, at most one eighth of the machine's RAM, inside a time budget of 1000 ms by default (§3.3). The web floor is open until M4 (ADR 0002 §2.8) |
| Web client (spike S1; ADR 0005; card PS-018, 2026-10-23) | The web stays in v1: spike S1 passed, so the fail path "the web is postponed" does not apply. Six gates must be met by their cards: a wasm crypto test in CI on Node 22 and Chromium, with `getrandom` `wasm_js` as a plain feature in `crates/crypto` (PS-068); a real browser reaching a node over WebRTC-direct (PS-078); web local protection: the Argon2 floor (PS-072) and the web second factor, a passkey PRF or a non-extractable WebCrypto key (PS-186); an encrypted IndexedDB store (PS-194); Playwright on three engines (PS-056); browser hardening, G6: crypto in a dedicated Worker, CSP `script-src 'self' 'wasm-unsafe-eval'`, Trusted Types and COOP/COEP verified by a test, RNG integrity and memory hygiene, and a threat-model note that invariant 3.4.4 is not achievable on the web (PS-072). A browser client that holds keys does not ship without G6. A failed gate reopens ADR 0005 |
| Crypto-library exceptions (ADR 0004 §6, ADR 0006 §2.3; card PS-237, 2026-10-23) | §2.2 "only `crypto` depends on cryptographic libraries" has two recorded exceptions, nothing else: OpenSSL, vendored by `openssl-src` and linked by `openssl-sys`, below `rusqlite` with the feature `bundled-sqlcipher-vendored-openssl`, enabled by `pigeon-store` alone, for SQLCipher page encryption (store code never calls OpenSSL directly); and the `libp2p` transport toolkits `ring` and `aws-lc-rs` / `aws-lc-sys`, accepted below the `libp2p` facade of `pigeon-node` and `pigeon-sdk`, which records what Noise and QUIC/TLS pull in under the existing facade rule (`ring` is not pure Rust; removing `aws-lc` is PS-281). The guard (`just guards`) walks the dependency closure of every crate but `pigeon-crypto` for cryptographic toolkits (`openssl*`, `boring*`, `aws-lc*`, `ring`, `wolfssl*`, `mbedtls*`, `botan*`, `nettle*`, `gnutls*`, `bssl*`, `s2n-tls*`, `pqcrypto*`, `oqs*`, `secp256k1-sys`, `blst`, `native-tls`, `libsodium-sys*`, `sodiumoxide`) and allows only the entries of an explicit allow-list (`tools/guards/crypto-exceptions.txt`) |
| OpenMLS for communities (spike S4; ADR 0006; card PS-018, 2026-10-23) | OpenMLS with `openmls_rust_crypto`, ciphersuite 0x0001, the upstream SQLite storage on the SQLCipher connection (native), and a 152-byte binding certificate signed by the identity key for a per-device MLS key. Conditions C1 to C6 before Phase 6 (communities, §8), among them the commit-ordering design. Open: certificate lifetime and the size limits of network-fed MLS objects. ADR 0006 stays Proposed: it moves to Accepted only when the security review (card PS-187) has resolved blockers B1 to B10 of the binding |
| Client e2e tooling (spike S5; ADR 0007; card PS-018, 2026-10-23) | Playwright (Chromium, Firefox, WebKit) for the web build; WebdriverIO with `@wdio/dioxus-service` for one desktop smoke test per platform, in a separate test crate that cannot compile in release builds and is kept out of product crates by a guard; manual desktop smoke test as plan B |
| Hardware second factor (spike S6; ADR 0008; card PS-018, 2026-10-23) | A deterministic 32-byte factor per platform (Secure Enclave ECDH plus HKDF on macOS, TPM HMAC on Linux, TPM ECDH on Windows; `platform` returns only the raw hardware output and the HKDF and `hash_to_curve` run in `crypto`, ADR 0004 rule 2); three explicit tiers (hardware, OS credential store, none); the tier is in the header and never downgrades silently. Open for the user: the macOS Rust route (Swift shim recommended, or a signed app) and whether Rust may run on macOS hardware |
| Data plane (spike S7; ADR 0009; card PS-018, 2026-10-23) | Our own block protocol over rust-libp2p streams: QUIC in the public network, TCP with `pnet` by default in private networks, QUIC opt-in per network (default off; user decision 2026-10-23, ADR 0003 §6 q1 and q2). HTTP/3 and iroh-blobs are not adopted. S7 is PASS WITH CONDITIONS; TCP with `pnet` misses the loss threshold (1.1×) and the cost of rejecting QUIC floods is not bounded, so ADR 0003's fail path applies to private networks. Conditions and cards: own `ConnectionHandler` (PS-181), vendored libp2p-quic patch (PS-182), Retry defect (PS-183), TCP flood tests (PS-184), several TCP connections per peer (PS-185) |
| S7 definitions (user decisions 2026-10-23, via the producer; card PS-018) | (1) The current-UI baseline of the 2× criterion is **one iperf3 TCP stream on the same link** (3.2 Mbit/s at 50 ms and 1% loss). (2) **LAN means 1 Gbit/s**; 10 Gbit is a stress result only. (3) **A stall is a gap of 5 s or more** between received chunks. (4) **libp2p-quic gets BBR and Retry through a vendored, pinned patch (`[patch]`) while an upstream pull request is prepared; nothing is sent upstream without the user's approval** (§4.3, §7.1, §8 S7 row, ADR 0009 §1.1) |
| Rendezvous on Amino (spike S8; ADR 0010; card PS-018, 2026-10-23) | Amino rejects `PUT_VALUE` under custom keys, so §4.3.1 item 4 changes: provider records under a well-known multihash for the public network, a sealed IPNS record for private networks (plaintext provider records only with the user's written acceptance, which does not exist). The embedded bootstrap list is used; no AutoConf URL. Plan B (Mainline) is not brought forward. ADR 0010 stays Proposed: it moves to Accepted only when the security review (card PS-188) has resolved blockers R1 to R7 of the private construction and O1 to O5 are decided or escalated; the public publication test needs the user's approval |
| QUIC opt-in on private networks (user decision 2026-10-23, card PS-196; ADR 0003 §6) | QUIC is **optional per private network, off by default**, and turning it on shows a clear warning of what it reveals (§4.6). The user accepted the privacy cost of ADR 0003 §2 option 2 for the networks that turn it on (q1) and confirmed the default off (q2); q3 confirmed by the user with q2 (M0 gate decision 2): TCP with `pnet` was held to the full thresholds and misses the loss threshold (1.1×) (ADR 0009 §2.4). ADR 0003 is Accepted. The switch is not offered in the UI, CLI or SDK until PS-182 and PS-190 are Done (§4.6). The default changes only through a new decision-log entry (ADR 0003 §3.6) |
| Seed confirmation (user decision 2026-10-23, card PS-114; ADR 0001 §2.5) | At account creation, right after the one-time display, the user retypes **one of the 16 display groups of 4 characters** of the seed; `crates/crypto` picks the group at random with the OS random source. The answer is normalized with the rules of ADR 0001 §2.2 and compared in constant time (`subtle::ConstantTimeEq`); a wrong answer discards the seed and the creation restarts with a new seed (§3.5) |
| UI language (user decision 2026-10-23, card PS-206) | All UI and landing copy is English only for now. Every user-visible string is kept translatable (no text built by concatenation, no string in code that bypasses the translation layer), so more languages can be added later without redesign |
| Crypto agility and post-quantum roadmap (ADR 0012; card PS-227, 2026-10-23; user decision 2026-10-23: communities get a post-quantum alternative even without an official suite) | Nine rules (AG1 to AG9) for every versioned construction, with a registry of 14 of them (ADR 0012 §2.1, §2.2): the version sits inside the authenticated bytes, every verifier has a floor, negotiation is never unauthenticated, a format ratchet refuses a lower version for a subject once a higher one was seen, a new asymmetric family enters as a hybrid, and every version has a frozen vector and a downgrade test. Only a change of the identity key type or derivation, of the `AccountId` construction, or of the seed format forces a new account; the identity key stays classical and `AccountId` unchanged. **1:1** is post-quantum for confidentiality at the pin: PQXDH with Kyber1024 as in NIST round 3 (not the final ML-KEM) and the Triple Ratchet with SPQR, which is what the "Double Ratchet" of this section means in practice. **Communities are not post-quantum in v1.** Target for them: the OpenMLS hybrid suite (ML-KEM-768 + X25519) behind the cargo feature `draft-ietf-mls-pq-ciphersuites`, off by default, under six gates; fallback, specified as a custom construction flagged for the security lead (§9): a post-quantum PSK injected into the MLS key schedule with an ML-KEM sidecar per joiner; it is a creation-time property of the community (an existing classical community moves in only by ReInit). **Signatures (user decision 2026-10-23, against the security lead's recommendation): dual signatures in v1.** `IdentityDoc`, `DeviceList` and `Profile` (M1), then governance operations (M3), carry a classical (XEdDSA) and an ML-DSA-65 signature from v1 and verifiers require both; the ML-DSA key is derived from the seed, `AccountId` is unchanged, `HandleEntry` and the IPNS record stay as they are; the choice of the ML-DSA implementation is a security-lead decision recorded in the ADR before any code (D-SIG), decided on 2026-10-23 (card PS-264, ADR 0012 §2.8): RustCrypto `ml-dsa` pinned `=0.1.1` (unaudited, like the alternative; no open advisory), chosen over `libcrux-ml-dsa` 0.0.11 because it wipes its secret state and adds no duplicate crate; checked on NIST ACVP vectors and against OpenSSL 3.6.3. Measured costs: a hybrid KeyPackage is 6.3 times, a steady commit 13.6 times and a Welcome 5.6 times larger than ciphersuite 0x0001. The history key needs no change (256-bit symmetric). ADR 0012 stays Proposed until the security lead approves card PS-227; further user decisions of 2026-10-23: coexistence windows (local formats readable 24 months, network objects their lifetime plus 30 days, protocol ids 180 days); no successor statement in v1; PQ rekey on removal on by default, capped at 1 000 remaining members (above the cap the setting text says removed members are not excluded against a future quantum attacker; until tree-by-reference exists the 256 KiB Welcome limit is reached at about 126 members); security-lead decisions: provisional OpenMLS code points Pigeon-internal only (allow-list, exit by ReInit), ML-KEM-1024 through libsignal for Track B |
| Randomness (card PS-234; ADR 0013; user decision 2026-10-23 on user entropy) | Threat model: a compromised OS is out of scope (it reads secrets directly); weak or repeated generator output (library bugs such as Debian OpenSSL 2008, faulty `RDRAND`/`RDSEED`, cloned VMs, fork) is in scope. Every random value starts from the OS generator, drawn per value, with no user-space generator state. Every salt, nonce and key Pigeon derives itself is **hedged**: HKDF-SHA256 with 32 fresh OS bytes as salt, a device secret as input keying material (the client hedge key from the root key; the seed for the root key; a node hedge key once the node has a persistent secret) and a registered `pigeon.random.*` domain plus context; AES-GCM nonces are also bound to their plaintext and AAD. The seed (and a root key made without a seed) cannot be hedged: no secret exists yet, so the OS generator and the health check cover it. libsignal's XEdDSA signatures are hedged by libsignal itself; libsignal key generation keeps the plain OS generator in v1, without a hedge (user decision 2026-10-23; revisit later). A generator error aborts the process (`pigeon-crypto`) or is fatal for it (node, SDK), never retried or replaced; a start-up health check refuses all-zero or repeated output. **User-supplied entropy (mouse or device motion) is rejected** (user decision 2026-10-23): OS pools already mix sources, its entropy is unmeasurable, malware can read the same sensors, it adds friction at creation and web motion sensors need a permission (ADR 0013 §3.3, §3.4 and §5.1) |
| Linking asks before it sends (user decision 2026-10-23; card PS-226; design U1, N4) | After scanning (or pasting) and checking the bundle, the existing device asks "Send your account to this device?" and requires the password or user presence before step 2 sends the provisioning; presence replaces the password only where the hardware key enforces it, otherwise the password is asked. Order: scan, check, confirm, send, compare the safety numbers, both confirm. Because the seed is already sent when the numbers are compared, the comparison proves the right account and is not a take-back (§3.2, §3.5) |
| Revoking a device asks first (user decision 2026-10-23; card PS-226; design U3) | Revocation requires the password or user presence before the `DeviceList` v+1 is signed, with the same presence rule as linking (§3.2) |
| Text invitation code and check code (user decision 2026-10-23; security-lead N1, N6, Q21; card PS-226; design P1) | A text code with the QR's payload may replace the QR when no camera is available: no secret, one use, 2 minutes, withdrawn with the QR. Both devices show a 16-character check code (first 10 bytes of the new device's temporary `AccountId`, Crockford base32, 80 bits), computed by the existing device from the key of the bundle it fetched, never from the pasted text; the user confirms it before Send (required on the paste path, shown on the QR path). The parser has a fixed maximum size and one canonical encoding (§3.2) |
| No-password mode needs user presence (user decision 2026-10-23; ADR 0008 §2.3 rule 2, §2.5 D3; cards PS-189, PS-226; design U2, P4) | The no-password mode exists only at T0 on a desktop whose platform offers user presence (Touch ID, Windows Hello, a hardware-key policy such as a Windows TPM policy), requires it at every unlock and is not offered where presence is unavailable (Linux: a TPM PIN is a password). The password is mandatory on mobile in v1 and on the web (§3.3). This narrows the 2026-10-22 "Web password" row ("only on desktop") to desktops with user presence |
| Secret screens and fields; capture always on; core dumps (user decisions 2026-10-23; card PS-226; design U8, P3, SEC-34, SEC-35) | Screen-capture protection is always on for the whole app, with no toggle, blocked where the OS allows and never promised (Linux and the web cannot block it, and Security and recovery says so in one line); secret fields turn off spellcheck, autocorrect, learning and autofill; core dumps are disabled at process start (§3.4 invariants 4, 6 and 7) |
| Paper-copy check (user decision 2026-10-23; card PS-295; design U9, SEC-51) | Security and recovery has a "Check my paper copy" flow: all 64 typed characters in one secret field, compared through the `AccountId` derived from them, answering only matches or does not match, never a partial check (§3.5) |
| `IdentityDoc` carries no pointer (user decision 2026-10-23; card PS-020, Q2; ADR 0011 §2.6) | The `DeviceList` and the device bundles are located from the `AccountId` (and the device id), not from a field of the `IdentityDoc` (§3.1) |
| Profile images and presence (user decisions 2026-10-23; cards PS-299, PS-020; design U11, U12; ADR 0011 §2.6) | Avatar thumbnail 192 x 192 at most 12 KiB, banner thumbnail 768 x 256 at most 24 KiB (WebP, lossy VP8 only); originals: avatar at most 1024 x 1024 and 1 MiB, banner at most 1800 x 600 and 2 MiB. There is no presence indicator (online dot) in v1 (§3.1) |
| Dark theme only in v1 (user decision 2026-10-23; card PS-226; design U4) | The UI has one theme, dark. There is no light theme in v1 (§6.1) |
| Message times follow the Discord pattern (user decision 2026-10-23; card PS-226; design U13) | Messages are grouped by author. The first message of a group shows the avatar, the name with the handle and the time next to the name; a continuation shows no avatar and no name, and on hover (desktop) its short time appears in the left gutter; on a phone only the first message of a group shows the time. The chat list keeps the time on its second line, right-aligned (§6.1) |
| Identity record transport and the one-time prekey limit (user decision 2026-10-24 for the limit; card PS-308; ADR 0014) | A second request-response protocol, `/pigeon/directory/0`, publishes and fetches `IdentityDoc`, `DeviceList`, `Profile` and device bundles and fetches-and-consumes one-time prekeys (§4.5). Swarm keys are SHA-256 of a registered hash prefix and the `AccountId` (and the device id for a bundle). A record is self-certifying, so anyone who holds a valid one may relay it; a bundle and a prekey batch are written only by the device authentication key that is the active holder of the device id in the node's join of the `DeviceList`s, and a `DeviceList` that would bring back a revoked key is refused. Every message is at most 64 KiB, a bundle at most 4 KiB, at most 100 one-time prekeys per publish and per device; versions and sequences only go up. Each one-time prekey is held by one node and is never replicated. **Rate limit (user decision 2026-10-24):** per requester (source prefix) per target device **10 per hour with a burst of 5**; per target device over all requesters **200 per hour**; at the limit the node serves the bundle **without** a one-time prekey, and PQXDH still works. The values are defaults of the validated node configuration, with ranges (§4.5) |
| Phase plan after v1 (user decision 2026-10-24; card PS-312) | After v1 the work runs in this order: Phase 2 1:1 conversations with markdown, with a calls spike in parallel; Phase 3 attachments; Phase 4 encrypted 1:1 calls; Phase 5 stickers; Phase 6 communities; Phase 7 polls; Phase 8 small groups on MLS. The order is the user's decision; the content of each phase is the plan approved as a plan, not individual user decisions. The plan, the seams v1 must leave for it and what is not yet placed are in §8 |
| Calls are relay-only by default (user decision 2026-10-24; card PS-312) | A call's media goes through a relay by default, so the other party never sees the caller's IP address. This row decides only the default. **Consequence (design, not decided by the user):** the relay operator sees the IP and the call timing, and the setting says so. The call design (signalling, key exchange, media encryption, the WebRTC stack) is fixed by the Phase 2 calls spike and a call ADR before Phase 4 |
| Small groups use MLS like communities (user decision 2026-10-24; card PS-312) | Small group conversations use OpenMLS, the same engine as communities, not libsignal. This replaces the earlier "libsignal for small groups" in the crypto rows above and in the old Phase 2 line of §8. They arrive in Phase 8, after communities, so they reuse the Phase 6 MLS work. 1:1 stays on libsignal |
| Typing indicator and read receipts (user decision 2026-10-24; card PS-312) | Both are **on by default**. The user can turn each off; a user who has turned them off also sees none from others. **Consequence (design, not decided by the user):** this is separate from the presence indicator, which stays out of v1 (§3.1) |
| Link previews (user decision 2026-10-24; card PS-312) | The **sender's** client builds the preview and sends it inside the encrypted message; the receiver never fetches the link, and no node does. The user can turn previews off |
| No fixed attachment size limit; the node decides before the upload (user decision 2026-10-24; card PS-312) | The protocol has no maximum attachment size. Before sending any byte, the client asks the node that would store the file whether it accepts it (the node's policy and the sender's quota) and whether it has the space; the upload starts only if the answer is yes. Chunking, resumable transfer, per-chunk encryption and the data plane must work for arbitrarily large files. **Consequences (design, not decided by the user):** the reply is accept or a typed refusal, never a string; F25 (100 MB) is a test size, not a limit |
| File deduplication (user decisions 2026-10-24; card PS-312) | (1) **Forwarding reuses the existing ciphertext and key:** the forward sends a new descriptor for the same object and uploads nothing. (2) **Inside one account** a keyed hash of the plaintext (HMAC under a key derived from the account) lets the client avoid uploading the same file twice; the index stays in the encrypted local store and the hash value never leaves the device, so nodes learn nothing. (3) **Convergent encryption across users is rejected**: it allows confirmation-of-file and guessable-content attacks. (4) **Unencrypted, globally deduplicated uploads (by plain hash) exist only for the content of public communities**, never in conversations and never for an end-to-end encrypted object (the public network itself still carries E2EE conversations and objects), behind an explicit opt-in with a warning; they belong to Phase 6. **Consequence (design, not decided by the user):** reusing one object for several sends links those sends for a storing node, and everyone who holds the key can read the object while it exists, so the design must state an access rule by capability, not by the bare object id, and records both residuals. The access rule for rule 4 is part of the security-lead design review of public communities below |
| Attachment retention is set by each node (user decision 2026-10-24; card PS-312) | Each node's owner sets how long it keeps attachment objects. The protocol has no default retention period. This is about attachment objects; the mailbox rule of §4.5 (no time-based expiry for messages) is unchanged |
| Stickers are static and animated from the start (user decision 2026-10-24; card PS-312) | Phase 5 supports both static and animated stickers from its first release. **Consequence (design, not decided by the user):** stickers need transparency and animation, so the lossy-VP8-only rule of §3.1 stays for profile images and does not apply to them; the sticker image format and its limits are fixed by an ADR written in v1 (the seam in §8) and by the Phase 5 design |
| Public communities and a public network exist, at lower priority (user decision 2026-10-24; card PS-312) | Public communities exist beside private ones, together with the public network (§4.2); both are lower priority and are built in Phase 6. A public community is a plaintext mode: its messages and objects are **not end-to-end encrypted**, and it is discoverable. Plaintext and the global deduplication of rule 4 apply **only to the content of public communities**, never to E2EE objects; the public network still carries E2EE conversations. **Opt-in only:** the mode is chosen per community at creation, is never the default, never applies to conversations, and a private community is never silently converted into a public one. **Consequence (design, not decided by the user) - who sees what:** every node that stores or relays the content, any member of the network, and anyone who joins the community can read it; senders stay authenticated by their signature. **UI (design, to be confirmed by the review below):** a persistent "not encrypted" mark in the community, and a warning at creation and at join. **Consequence (design, not decided by the user) - blocking gate:** no public-community card starts before the security lead has approved a design review covering marking, discovery, moderation, abuse, authenticity and the access rule of dedup rule 4. This is the only exception to §0 "end-to-end encryption from day one" |
| Distribution order: native binaries first, the web lower priority (user direction 2026-10-23; card PS-208; ADR 0020) | Native binaries come before the web (user direction 2026-10-23, as recorded on card PS-208); for mobile see §8. **Read narrowly in ADR 0020 (Q1, awaiting the user's confirmation):** it fixes the order of distribution work, with the web release artifact last; ADR 0005 and flow F24 are unchanged. **Mobile stays "not yet placed" in §8** (push blocks it) and moves into a phase only if the user decides so (ADR 0020 Q2). ADR 0020 (Proposed) holds the per-platform build, packaging, signing, update and store plan and the questions that need the user (publisher identity, budget, channels, legal advice on AGPL with Apple and on export filings); no store account, certificate or key exists yet |
| Sender records in the first message (user decision 2026-10-24; placement by the security lead, card PS-477; ADR 0011 §2.6) | A first message carries the sender's signed `IdentityDoc` and `DeviceList`, so the receiver verifies them with no node lookup, and it uses the 16 KiB bucket (user decision). **Placement (security-lead decision, PS-477):** inside the end-to-end encrypted, padded plaintext, never in clear in the envelope, so no node and no observer learns more than before (§4.8); the receiver decrypts, verifies the records, then binds the session to the sender's device (decrypt-then-bind, §4.5). The records travel in every message a session sends while it is session-starting. **Open for the user (PS-477):** the rule when records and payload pass the 16 KiB bucket (§4.5, Q2); and whether one-way sessions stay after v1 (Q3): the provenance rule of ADR 0011 §2.6, which v1 keeps, means a session never ratchets in both directions, so 1:1 loses post-compromise security and the SPQR steps; the recommended alternative is a bound reply session, a custom construction proposed in ADR 0011 §2.6 (CB1), before Phase 2 conversations. Sessions are not stored yet; their persistence, with the provenance, is a separate store card |
| The mailbox key names the device (correction, card PS-477; §3.2, §4.5, §4.8) | A mailbox is registered and read with the device authentication key (§3.2), which the public `DeviceList` lists, so a node that holds a mailbox's registration and the account's `DeviceList` knows the device and the account behind that mailbox, and recognises that device's reads across connections and IP changes. The envelope header, in clear, names the sender's account and device for every blob (sealed sender is Phase 2). §4.8 said that a gateway cannot learn the identity behind each mailbox; that was wrong and is corrected. Whether v1 keeps this linkage is listed for the user (PS-477 Q4) |

## 2. Architecture

### 2.1 Structure

```
Cargo.toml                 workspace
rust-toolchain.toml        pinned Rust version
justfile                   `just ci` = the same as CI
crates/
  proto      network types in protobuf (prost), versioned; shared between node and client
  crypto     facade over libsignal + openmls + KDF/AEAD; the ONLY crate with cryptographic dependencies
  store      encrypted local storage (trait; native=SQLCipher, web=encrypted IndexedDB)
  net        client↔node transport over libp2p; node discovery and selection
  core       account, device, network and sync logic. No direct I/O (ports/traits)
  platform   per-platform adapters: keychain, disk, transport. The ONLY place with platform cfg
  image      pure-Rust image codec (WebP, PNG, JPEG decode; WebP and PNG encode); depends on no internal crate
  sdk        stable public API + event stream
  sdk-node   napi-rs binding → npm package for bots
  cli        headless client / bot runner
  node       the node: libp2p, swarms, mailboxes, governance, administration, serves the web client (feature)
apps/
  client     Dioxus UI (desktop + web with the same code)
e2e/         harness: N nodes + N clients in containers
docs/
  architecture/  this document
  adr/       architecture decision records
  flows.yaml list of user flows ↔ e2e test
internal/    studio-internal working material (spike reports, retrospectives, gates, plans); not product documentation, not in git
```

### 2.2 Dependency rules (checked in CI)

- `crypto` ← `core` ← `sdk` ← {`client`, `cli`, `sdk-node`}.
- `node` depends on `proto`, `crypto` and `net`, never on `core` or `sdk`. It may also depend on `platform` (process hardening, §3.4.4; ADR 0004).
- `crypto` may depend on `platform` (the locked-memory port for secret buffers, §3.4.4, ADR 0001 §2.7 rule 11; and the `Clock` trait, which lives in `pigeon_platform::clock` and is re-exported by `crypto`). `platform` is a leaf: it depends on no internal crate, and it never derives, encrypts or signs. The full allowed crate graph is ADR 0004.
- `core` may also depend on `image` (ADR 0017 §2.8; ADR 0004 §7). `image` is a leaf: it depends on no internal crate, does pure computation on bytes, and only `core` has an edge to it, so the node carries no codec. Only `image` may depend directly on an image-codec library (`image-webp`, `zenwebp`, `png`, `zune-*`, …); the guard checks it.
- No crate outside `crypto` may depend on cryptographic libraries (`libsignal-*`, `openmls*`, `aes*`, `ed25519*`, `x25519*`, `argon2`, `hkdf`, `sha2`, `ring`, etc.).
- In `apps/client` no `#[cfg(target_arch…)]` or `#[cfg(target_os…)]` is allowed. Platform differences go in `platform`.
- `sdk-node` and the UI only translate types. They contain no protocol logic.

### 2.3 Why Rust everywhere

- A single language for everything critical.
- Protocol types are shared between node and client.
- The postinstall patches to helia, orbitdb, kad-dht and libp2p disappear.
- libsignal and OpenMLS are native Rust.

## 3. Identity and devices

### 3.1 Identity

- The identity is a libsignal `IdentityKeyPair`, **derived from the recovery seed**. All the devices of the account share it, as in Signal.
- The seed uses libsignal's `AccountEntropyPool` format (64 characters, ≥256 bits). Derivation: `HKDF-SHA256(seed, info="pigeon.identity.v1")` → 32 bytes → libsignal `PrivateKey`; the input keying material is the 64 ASCII bytes of the seed and there is no salt (ADR 0001 §2.3).
- `AccountId` = hash of the identity public key. There is no phone number and no email. The account does not belong to any node.
  - The hash is fixed by ADR 0001 §2.9: `AccountId = SHA-256("pigeon.account-id.v1" || identity_public_key)` (32 bytes), computed **only** from a validated canonical `IdentityPublicKey` (exactly 33 bytes, type byte `0x05`, canonical encoding); a non-canonical key is rejected, never normalized. The same rule applies to the temporary identity of the linking QR (§3.2 step 1).
- **Identity records** (public, signed by the identity, with a monotonic version):
  - `IdentityDoc`: public key, networks. **It carries no pointer** to the device list or to the prekeys (user decision 2026-10-23, card PS-020): the `DeviceList` and the device bundles are located from the `AccountId` (and the device id) under the swarm keys of ADR 0014 §2.3. The fields are in ADR 0011 §2.6.
  - `DeviceList`: active and revoked devices.
  - `Profile`: display name and the images (an avatar and a banner). The username is not in the `Profile`: it is published per network in a `HandleEntry` (§3.6.4). **Images (user decision 2026-10-23, card PS-299; layout in ADR 0011 §2.6):** each picture is optional and independent and has two parts, a **thumbnail** inline in the signed `Profile` and an **original** stored apart and referenced by its hash, exact byte length, format and dimensions under both signatures.

    | Picture | Thumbnail (inline) | Original (stored apart) |
    |---|---|---|
    | Avatar | exactly 192 x 192 px, at most 12 KiB (12 288 bytes) | at most 1024 x 1024 px and 1 MiB |
    | Banner | exactly 768 x 256 px, at most 24 KiB (24 576 bytes) | at most 1800 x 600 px and 2 MiB |

    Thumbnails are WebP, lossy VP8 only, in the simple form (a RIFF container with one `VP8` chunk; VP8L, VP8X and the chunks ALPH, ANIM, ICCP, EXIF and XMP are refused); there is no JPEG fallback. Originals use the same simple form. Pictures arrive from the network inside a signed record, so they are untrusted input: the record size cap and both signatures are checked before any image header is parsed, and decoding happens in Rust, never in libwebp or the webview. The sender always re-encodes, so a camera file is never forwarded and location and camera data are dropped. The whole signed `Profile` stays under the 64 KiB control-plane message cap (§4.3) together with both signatures (ADR 0012 §2.8). Originals are public content-addressed objects, so the UI never promises that a removed or replaced picture is deleted. **There is no presence indicator in v1:** no online dot on any avatar (user decision 2026-10-23).

  A record with a version equal to or lower than the known one, or with an invalid signature, is rejected.
- **Merging concurrent `DeviceList`s:** additions are unioned, revocations too, and **a revocation always wins**. The result is signed as version+1.

### 3.2 Devices

- Each device has a `device_id`, a `registration_id`, a signed prekey, a Kyber prekey (PQXDH) and one-time prekeys. All of it is published in the swarms of each network of the identity, under the swarm keys of ADR 0014 §2.3. **The one-time prekeys are the exception to replication (card PS-308, ADR 0014 §2.6):** each is held by exactly one node, never replicated, and deleted when it is handed out; a device that publishes to several nodes publishes a different set to each, and draws every id at random.
- Each device also has its own authentication key (libsignal `KeyPair`, XEdDSA signature), included in the `DeviceList`. It is used to register and read mailboxes.
- **Linking a device** (no custom crypto). Order, as the user decided on 2026-10-23: scan, check, confirm with the password or user presence, send, compare the safety numbers, both confirm.
  1. The new device generates a temporary identity and its bundle, and shows a QR with {node address, temporary AccountId, bundle fingerprint, nonce}. It expires after 2 minutes and is single-use. **A text invitation code** with the same payload replaces the QR when there is no camera, or the camera is not allowed (user decision 2026-10-23): it holds no secret, works once and for 2 minutes, and is withdrawn together with the QR. It is not the same protection as the QR, so both devices also show a **check code**: the first 10 bytes of the new device's temporary `AccountId` in Crockford base32 (16 characters in 4 groups of 4, 80 bits), with the same function and format as the account number and the username suffix (§3.6.4). The new device computes it from its own key.
  2. The existing device scans the QR (or reads the pasted text code), downloads the bundle and checks that the fingerprint matches the one in the QR. It computes the check code **from the identity key of the bundle it fetched and checked, never from the pasted text**, and refuses to continue if the `AccountId` in the code is not the hash of that key (ADR 0001 §2.9); there is no continue-anyway action. It then asks **"Send your account to this device?"**, shows the check code and asks the user whether the new device shows the same code. That confirmation is required on the paste path and shown on the QR path. **Before anything is sent it requires the password or user presence** (user decision 2026-10-23): the password is checked locally, cleared after use, and nothing is remembered; presence may replace the password only where the hardware key itself enforces it (§3.3), otherwise the password is asked; a wrong password or an unavailable key store sends nothing. The gate sits in the core/SDK operation that sends the provisioning, not only in the client UI: that operation takes the result of the password check or the presence confirmation, so no other front end (CLI, binding) can skip it. Only then it opens a standard libsignal session and sends the provisioning (seed and nonce) as a normal libsignal message. The seed is transferred because the identity and the history key (§4.4) are derived from it; the new device recovers the account state from the swarms.
  3. The new device shows the account's safety number. The user confirms that it matches on both before activating it. The seed was already sent at step 2, so this comparison proves that the new device holds the right account; it is **not a take-back**. If the numbers differ, the new device is not activated and deletes everything it received, but the seed cannot be recalled: only a new account stops someone who has it (§3.5).
  4. The new device publishes its prekeys and the existing one signs the `DeviceList` v+1. The node accepts a device's bundle only after a `DeviceList` that lists its authentication key is stored, so on the wire the existing device publishes the `DeviceList` v+1 first and the new device then publishes its bundle (ADR 0014 §2.4, "Linking order").

  The text-code parser is one parser for both forms. It checks a fixed maximum size on the raw input before anything else (the value belongs to the linking card), skips only space, tab, CR, LF and NBSP, accepts either case, refuses the Crockford look-alikes `I`, `L` and `O` instead of folding them, and accepts one canonical encoding only: a version prefix (`psw1`) and exact field lengths, checked on the decoded fields. A refusal never echoes the input. The existing device warns that a code someone sent must never be pasted.
- **Revoking a device:** it requires the password or user presence before anything is signed (user decision 2026-10-23; the same rule as linking step 2, and like it enforced in the core/SDK operation that signs the `DeviceList`, not only in the client UI). Then a `DeviceList` v+1 is signed and propagated with priority (§4.7).
- **Verification:** libsignal `Fingerprint` (numeric + QR). If the identity of a verified contact changes, sending is blocked until it is reconfirmed. If the contact was not verified, a visible warning is shown.

### 3.3 Local key protection

The scheme is the current one, with each piece equal or stronger.

| Piece | Current | v1 |
|---|---|---|
| Password KDF | scrypt N=2¹⁸ r=8 p=1 | Argon2id; floor of 256 MiB and t=3 on desktop. Parameters in the header; raised on unlock if the machine allows it. Fixed by ADR 0002: p=4, a 16-byte salt per wrap, a header window of 256 MiB to 1 GiB in 64 MiB steps with t=3; the web floor is decided in M4 |
| Second factor | HMAC with a non-extractable WebCrypto key, stored on disk | Hardware-backed OS keychain: Secure Enclave on macOS, TPM on Windows/Linux. On the web: passkey PRF or, if there is none, a non-extractable WebCrypto key. Without hardware the factor falls back to the OS credential store or to none, the tier is in the header and never changes silently (ADR 0008) |
| Combination | HKDF-SHA256(pw_key ‖ factor) | Same |
| Root key | 256 random bits, AES-256-GCM with AAD | Same; it wraps the key of the SQLCipher database |
| Local data | MLS state in clear in IndexedDB | **Everything** in SQLCipher: keys, libsignal sessions, MLS state, history |
| Legacy formats | Readers without AAD and PBKDF2 | Do not exist |

- On desktop the password is optional **only where the platform offers user presence** (Touch ID on macOS, Windows Hello on Windows; user decision 2026-10-23, ADR 0008 §2.3 rule 2 and §2.5 D3). The no-password mode exists only at tier T0 (hardware factor) and **requires user presence at every unlock**, enforced by the access policy of the hardware key (Secure Enclave access control, a Windows Hello key, a TPM policy) and not by a prompt in the app. Where presence is unavailable the mode is not offered: there is no no-password mode on Linux (a TPM PIN is a password), and the safe option, a password, is the primary choice where the mode is offered. With a password, the factor and the password are both needed.
- On mobile the password is mandatory in v1: there is no password-free mode (user decision 2026-10-23).
- On the web the password is mandatory: there is no password-free mode (ADR 0002 §2.6, §2.8).
- Changing the password only re-wraps the root key.

### 3.4 Invariants on secrets

1. The password is never stored, never logged and never leaves the process. It lives only in memory, in `zeroize` types.
2. Private keys and the seed never exist in clear outside the device's memory. On disk they are only inside SQLCipher. They only travel during linking, inside a libsignal session.
3. Secret types (`Password`, `Seed`, `IdentityPrivateKey`, etc.) do not implement `Serialize`, `Debug` or `Display`. They only leave through an explicit function that encrypts them. Single exception: the seed is shown once at account creation (§3.5) via `expose_for_display` (ADR 0001 §2.5). That nobody can bypass this is checked with compile tests (`trybuild`).
4. Process memory dumps are disabled and `mlock` is used where it exists. Core dumps are disabled at process start, and the pages of secret buffers are kept out of any dump where the OS has a way (user decision 2026-10-23, card PS-080; ADR 0004).
5. No node receives anything it could decrypt.
6. **Screen capture.** Capture protection is always on for the **whole app**, with no toggle (user decision 2026-10-23). It covers every screen, and explicitly the seed screens (the one-time display and the confirmation) and the revealed restore seed. It blocks screenshots, screen recording and app-switcher snapshots where the OS allows, and this is a requirement, never a promise: Windows `WDA_EXCLUDEFROMCAPTURE`, macOS window sharing type none, Android `FLAG_SECURE` (it also blanks the app switcher), iOS covers the view when the app resigns active. **Linux has no reliable mechanism and is not blocked; the web cannot block capture at all.** The seed screens keep asking the user not to take a photo or a screenshot, and Security and recovery says in one line that on Linux and on the web the app cannot block capture.
7. **Secret fields.** Every field that takes a secret (password, repeated password, the confirmation password asked for linking and for removing a device, the restore seed, the group answer at account creation, the paper-copy check of §3.5) switches off spellcheck, autocorrect, text suggestions, keyboard learning and autofill, before and after the user chooses Show. On the web: `autocomplete` off, `autocapitalize` none, `autocorrect` off, `spellcheck` false and the password-manager opt-outs; on Android a no-suggestions input type and no autofill; on iOS autocorrect and spell checking off.

### 3.5 Recovery

- The seed is shown only once when the account is created, and the user is asked to confirm part of it: they retype one of its 16 groups of 4 characters, chosen at random by `crates/crypto` (user decision 2026-10-23, §1). A wrong answer discards that seed and the creation starts again with a new one (ADR 0001 §2.5).
- **Check my paper copy** (user decision 2026-10-23; implemented by card PS-295): Security and recovery lets the user check the written seed without exposing the stored one. The user types **all 64 characters** in one secret field (§3.4 invariant 7, capture blocked), masked by default and cleared after every result and when the screen closes; `crates/crypto` derives the `AccountId` from the typed text, compares it with this account's `AccountId` and drops it (the seed has no general accessor, ADR 0001 §2.5). The only answers are "matches" and "does not match": **never a partial check**, never per group or per character, and never a hint about which group or character differs. A format error (too short, a bad character) is the restore sentence and compares nothing. Nothing is changed or sent.
- Recovering = entering the seed on a new device. The identity is derived from it, and the account and the history are recovered from the swarms (§4.4).
- There is no backup of the identity on any node.
- Without devices and without the seed, the account is unrecoverable. This is by design.
- Rotating the identity amounts to creating a new account (accepted limitation).

### 3.6 Username (handle)

The user decided (§1) that every identity has a unique username, never an email or a phone number, shown as `name#SUFFIX`, and that it is published only in the networks the user chooses.

#### 3.6.1 What the username is, and is not

- The username is a **public alias** for an `AccountId`, chosen by the user and published in a signed `HandleEntry` per network (§3.6.4).
- It is **not** an identifier of the protocol: sessions, mailboxes, device lists and safety numbers are keyed by `AccountId`. A handle is resolved to an `AccountId` only when a user adds a contact; after that the contact is pinned by `AccountId` and the handle is a label that can change.
- It is **not** a credential: knowing or claiming a handle gives no access to anything.
- It is **not** the display name. `Profile` keeps a free-form display name (any Unicode, not unique, not trusted). The UI never shows a display name without the handle next to it (§3.6.6).
- Email addresses and phone numbers are not accepted anywhere: the character set cannot express `@`, and the UI offers no contact import or discovery by address book.

#### 3.6.2 Uniqueness: name plus suffix

The full handle `name#SUFFIX` is unique: `SUFFIX` comes from the `AccountId` (§3.6.4), so two accounts share a full handle only on an 80-bit coincidence of their `AccountId` with the same name. A deliberate collision (grinding keys until the first 80 bits of the `AccountId` match a victim's) costs about 2^80 key generations, which is impractical. The handle is still an alias and never proof of identity; the fingerprint and the safety number stay the verification (§3.6.1, §3.6.6, §3.6.7). Nothing has to be agreed between nodes, so it works with no server, in the public network and in private ones, and there is nothing to squat: nobody can take `alice`, everybody gets `alice#<own suffix>`. The bare name is **not** unique, and the suffix is shown only when a duplicate makes it necessary (§3.6.6).

Rejected alternatives: a first-come claim per network cannot be made reliable in the public network without a trust anchor (the "oldest claim wins" rule depends on a timestamp the claimant chooses, and partitions accept different claims), and the same name could belong to different accounts in different networks, which propagation (§4.7) makes visible; a globally unique bare name needs a global ledger or registry, which the requirements exclude (§0).

Possible later layer, **not v1**: in a private network, administrators could assign short names through the governance log (§4.6). The record formats here do not prevent it.

#### 3.6.3 Format and normalisation

| Rule | Value |
|---|---|
| Input form | Unicode NFKC, then lowercase (Unicode default case folding), then validated. Full-width and compatibility characters fold to ASCII before the check |
| Allowed characters after normalisation | `a-z`, `0-9`, `_`, `.`. ASCII only: letters of other scripts are **rejected**, not mapped, so Cyrillic or Greek lookalikes (confusables) cannot exist in a handle. Non-Latin names go in the display name, which is never trusted |
| Start and end | Starts with `a-z`; does not end with `.` or `_` |
| Separators | No two of `.` and `_` in a row |
| Length | 3 to 24 characters |
| Reserved names | `pigeon`, `admin`, `administrator`, `support`, `system`, `security`, `root`. Kept in the validated config, not as a constant; refused at publication and treated as reserved by clients |
| Not accepted | Anything with `@`, and any string that parses as an email address or as a phone number (E.164, or 7 or more digits) |
| Canonical form | The normalised ASCII string is the only form that is signed, stored, hashed and compared. A non-canonical input is rejected by the verifier, never normalised there (same rule as ADR 0001 §2.9) |

The remaining ASCII lookalikes (`l`/`1`/`i`, `0`/`o`, `rn`/`m`, `_`/`.`) cannot be forbidden without making most names illegal. The client computes a *skeleton* (map `1`,`l`,`i` to `l`; `0` to `o`; `rn` to `m`; drop `.` and `_`) and warns when two different accounts visible to the user have the same skeleton (§3.6.6). A skeleton collision never merges accounts.

#### 3.6.4 Binding to the `AccountId` and publication per network

- The **full handle** is `name#SUFFIX`. `SUFFIX` is the first 10 bytes (80 bits) of the `AccountId` in Crockford base32 (16 characters, without `I`, `L`, `O`, `U`), written in groups of four (`K7Q2-M9XD-3F6T-HW48`) and case-insensitive on input. The client computes it from the `AccountId`; it is never stored as a separate value that could disagree with it. Whether the suffix is displayed is a display rule (§3.6.6), not part of the identity.
- `HandleEntry` = {`kind` (`entry` or `withdrawal`), `name`, `account_id`, `identity_public_key` (33 bytes, canonical), `network_id`, `version`, `published_at`, signature by the identity key}.
  - `version` is a counter per (`account_id`, `network_id`), increased by one on every publication, including withdrawals.
  - `published_at` is Unix time in seconds, set by the publishing device and covered by the signature.
  - A **withdrawal** (tombstone) is a `HandleEntry` with `kind = withdrawal` that carries the **old** `name` and a higher `version`; it is stored under the **old** key, next to the entry it supersedes.
  - The signature by the key whose hash is the `AccountId` is the binding; nobody else can attach a name to an account.
- **Canonical signed bytes.** The signature covers exactly: `domain || u8 kind (0x01 entry, 0x02 withdrawal) || u8 len(name) || name || account_id (32) || identity_public_key (33) || u8 len(network_id) || network_id || u64 version (big endian) || u64 published_at (big endian)`, with `domain` = `pigeon.handle-entry.v1` (ASCII, no NUL, no length prefix). There is one encoding of the signed bytes; a record that does not re-encode to the same bytes is rejected.
- **Strings (ADR 0001 §2.3 [A4], §2.9).** Three different strings, never reused for each other (the name-only index adds no signing domain: it stores the same signed `HandleEntry`):
  - signing domain `pigeon.handle-entry.v1`;
  - index-key hash prefix `pigeon.handle-index-key.v1`, used with SHA-256 (full-handle key, below);
  - name-key hash prefix `pigeon.handle-name-key.v1`, used with SHA-256 (name-only key, below).

  All three are `pigeon.` strings and must be registered by an ADR 0001 addendum in the card that implements this. Signing domains of the **identity** key (today the registry lists only domains of the device auth key) go in **one prefix-free registry**, with the [A4] rules (no domain a prefix of another, none equal) and one more: the first byte of every identity-key domain can never be `0x05` or `0x08`, the type bytes of libsignal public keys and prekeys, so a signed message can never be read as a key. `p` (`0x70`) satisfies it.
- The verifier checks: canonical key (ADR 0001 §2.9); `SHA-256("pigeon.account-id.v1" || identity_public_key)` equals `account_id`; `network_id` is the network where it is stored; `name` is canonical and not reserved; the signature is valid over the canonical bytes; `version` is higher than the highest known for that (`account_id`, key), or equal with identical bytes (idempotent); `published_at` is not later than the node's clock plus the maximum clock skew (default 5 minutes, configurable in the validated config) and not older than the lifetime (§3.6.5); the entry is at most 256 bytes. **Storage key:** for both index kinds the node (and the client) recomputes the key from the entry and drops an entry stored under any other key: full-handle key `SHA-256("pigeon.handle-index-key.v1" || u8 len(name) || name || first 10 bytes of account_id)`, name key `SHA-256("pigeon.handle-name-key.v1" || u8 len(name) || name)`. Without this an attacker could park 8 cheap entries under a victim's full-handle key and lock them out. Each index kind has a test with an entry stored under the wrong key. Anything else is dropped.
- **Lookup.** To resolve `alice#K7Q2-M9XD-3F6T-HW48` a client reads the entries under the swarm key `SHA-256("pigeon.handle-index-key.v1" || u8 len(name) || name || suffix_bytes (10))`. The key contains the full suffix, so a flood of fake `alice` entries cannot push out the real one: an attacker would have to grind keys until the first 80 bits of their `AccountId` equal the victim's. A lookup by this key needs the **full** handle; a bare name is searched through the name key below; handles reach a user through links, QR codes, invitations and copy-paste, and mentions and local sign-in resolve against entries the client already knows (§3.6.8).
- **Search by name.** A second, name-only index per network lets a user search for a bare name. Swarm key: `SHA-256("pigeon.handle-name-key.v1" || u8 len(name) || name)`. It stores the **same signed `HandleEntry`** (no new signing domain, no new record format) for every account that chose "published and findable by name" for that name **in that network**; an account in another state there does not appear (publication states, below). In state 3 a client writes an entry under **both** keys, and withdraws it from both.
  - **Rules identical to the full-handle entries:** the same checks, `version` and `published_at`, 90-day expiry, replication (full mode or k copies, §4.4), retention of the highest `version` per (`account_id`, key) for at least 90 days, and replay handling (§3.6.5). A withdrawal is stored under the old name key as well as under the old full-handle key; a rename withdraws under both old keys and publishes under both new ones.
  - **Cap:** at most 32 accounts per name key, counted per name key; the incumbent is never evicted and a new account is rejected when the key is full, as for the full-handle key (below).
  - **Flooding, said plainly:** the name key has no suffix, so filling it is cheap: one account can sign entries for many names, so filling a name key costs one signature per name, not one account. An attacker can fill a popular name with fake accounts so that the real one is **not listed**. A search by name is therefore a convenience that can be incomplete or polluted; the lookup by full handle, link, QR code or invitation stays the reliable path.
  - **Results are untrusted:** they always show name, full suffix and fingerprint, are labelled unverified unless verified, are never auto-selected, and are capped and paginated in the client (§3.6.6 item 2).
- **Slots per key.** A node keeps at most 8 accounts per full-handle key (and 32 per name key, above); entries are accepted only from identities that belong to that network (§4.2).
  - When the key is full, a **new account is rejected**; an incumbent is never evicted. Eviction would let an attacker who grinds 8 matching keys push the real owner out; rejection makes them fill the slots first, and an expired or withdrawn entry frees its slot.
  - An account already holding a slot keeps it when it publishes a higher `version` (an entry or a withdrawal).
  - A client that finds a key held by **more than one account** flags it ("several accounts use this handle") and shows each with its fingerprint (§3.6.6).
- **Publication is chosen by the user, per network, in one of three states:**
  1. **Not published** (the default for a new network): no `HandleEntry` is written in that network.
  2. **Published for lookup only:** the entry is written under the full-handle key only, so the identity is found by full handle, link, QR code or invitation, but not by a search for the bare name.
  3. **Published and findable by name:** the entry is written under the full-handle key **and** the name key.

  The user can opt in, and change the state at any time, in My networks (§6.3). The choice is part of the account state kept encrypted in the swarms (§4.4), so it is recovered with the seed (§3.5). A network where the entry is not published never sees the name, and a lookup or a search for that identity finds nothing there; the identity stays reachable by `AccountId`, QR or invitation.
- **Propagation (§4.7).** `HandleEntry` is **never** copied by bridge nodes, and clients publish it only to the networks the user selected. It is not part of `IdentityDoc`, `DeviceList` or `Profile`.

#### 3.6.5 Rename, release and expiry

- **Rename:** the device publishes, in each selected network, first a withdrawal under **both** old keys (old `name`, `version` + 1; the name key only if the old entry was findable by name) and then the new entry under **both** new keys (`version` + 2; the name key only in the third state of the publication choice). Contacts keep the `AccountId`, so a rename breaks nothing; their client shows "alice is now bob" (with the suffix when there is a duplicate) once.
- **Rename limit:** one rename per 24 hours. **Clients enforce it**, from the `published_at` of the account's own consecutive entries; nodes cannot, because the old and the new entry are under different keys and no node sees both. A device that does not respect it can publish more often, and the effect is only churn bounded by the slot limit.
- **Release:** nothing is reserved and nothing is released by magic. The old key keeps the withdrawal, so a lookup of the old handle finds it as withdrawn. Nodes keep the highest `version` per (`account_id`, key) for **at least 90 days** after its `published_at`, withdrawals included, so an older entry cannot come back while it is still valid (§3.6.4, replay).
- **Expiry:** an entry is valid until `published_at` + 90 days (the signed value, not the time a node received it) and is renewed (republished with a higher `version`) by any device of the account while it is online, by the same path as §4.7 point 1. Nodes drop expired entries, and clients drop them too. An account that disappears disappears from lookups; messages to an `AccountId` already known still work.
- **Replication of withdrawals:** a withdrawal is replicated exactly like an entry (full mode, or k copies, §4.4), so the nodes that hold the entry also hold what supersedes it. A client that receives, from any node, an entry together with a higher `version` for the same account and key drops the entry.
- **Withdrawing or deleting:** the user can unpublish in one network or in all, by withdrawals; the account stays reachable by `AccountId`, QR or invitation.
- **Seed recovery** (§3.5): the chosen name and the list of networks are recovered with the account state; if no copy survives the user picks a new name. The suffix never changes for an `AccountId`.

#### 3.6.6 How clients show it (anti-impersonation)

1. **Display rule.** The client keeps, for the current context, the set of known entries: those of the network being viewed plus the user's contacts. It shows the **bare name** (`alice`) when no other account in that set uses the same name, and `alice#SUFFIX` as soon as there is a duplicate. For the suffix it shows the **shortest prefix of the suffix that is unique among the accounts with that name in the set, at least 4 characters** (`alice#K7Q2`), and the full 16 characters on tap, in the profile and in the contact card. Reasons: the user reads and compares 4 characters, a longer one is never needed to tell the accounts apart, and the prefix grows by itself when a new duplicate appears. The prefix is only a display aid: everything that is stored, sent, inserted or compared uses the full handle or the `AccountId`. In search results, message requests and invitations (a person the user does not know yet) the display name is never shown alone, and the result shows the fingerprint (item 2).
2. A search returns **every** valid entry it finds and never picks one: a lookup by full handle shows the entries of that key; a search by bare name shows the entries of the name key, **capped and paginated in the client** (a page of results at a time; the number per page is a UI value, not a protocol one). Each result shows the name with its **full suffix**, the display name, the avatar and the fingerprint of the identity (libsignal `Fingerprint`, §3.2), and is **labelled unverified unless verified** (item 3). Name-search results are never ranked as more trustworthy for being first, and a notice says the list may be incomplete (§3.6.4, flooding). Adding a contact stores the `AccountId`; from then on the contact is identified by it.
3. **Verified badge** only after the safety-number verification of §3.2. It is tied to the `AccountId`; a rename does not remove it, a change of identity key does (§3.2).
4. **Local nickname:** the user can give a contact a private name that overrides everything else on that device and is never shown to others.
5. **Lookalike warning:** if two accounts visible to the user have the same display name or the same skeleton (§3.6.3), both show a visible warning and the full handle.
6. An unverified account with a reserved name gets a "not official" mark; the client never gives any account an "official" look.
7. Handles typed or pasted by the user are normalised and validated with the same code as the node (shared in `crypto`/`core`), so what the UI accepts is what the network accepts.
8. An unverified account is **labelled unverified even when its bare name is shown and even when it is the only match**: a single result does not mean it is the right person, since a bare name proves nothing: an impersonator in a network where the real owner did not publish appears as plain `alice` (§3.6.7).
9. Links, QR codes and invitations carry the **full `AccountId`**, not only the handle; the handle is displayed next to it. Adding a contact from a link never goes through a lookup by handle.
10. Contacts are pinned by `AccountId`: a later duplicate never changes who an existing contact or mention points to; only the displayed text may gain a suffix.
11. When a lookup or a search queries a network (§3.6.4), the client queries only the network the search was opened from, and the user must choose any other network explicitly; the UI says which one.
12. Strings from the network are escaped for direction-control and zero-width characters: `name` cannot contain them (§3.6.3); the display name has them stripped for display.

#### 3.6.7 Suffix length and its limit

The suffix is 80 bits. Forging a victim's suffix costs about 2^80 key generations to hit one chosen victim, which is impractical (against N published accounts the cost is about 2^80/N, but it hits a random victim, not a chosen one), so two accounts with the same full handle are not a realistic attack. The residual risks are about **display**, not about the suffix: (1) the bare name is shown whenever the client sees no duplicate, so in a network where the real owner did not publish (or in which the client has not seen them) an impersonator appears as plain `alice`; (2) a shortest-prefix display of 4 characters can be matched by grinding (about 2^20 work), so the prefix is only a convenience and never a proof. The defences are: the unverified label on every unverified account (§3.6.6 item 8), contacts pinned by `AccountId`, links, QR codes and invitations that carry the full `AccountId`, and the fingerprint and safety number as the verification. Open follow-up for the security-lead: confirm the display rule.

#### 3.6.8 Mentions and typing a username

- **Mentions** (`@alice`) resolve against the entries the client knows in the current context (§3.6.6 item 1). A bare mention is accepted only when it is **unambiguous**: exactly one known account has that name. Otherwise the client asks the user to pick one (showing suffix prefix, display name and avatar) and inserts the full handle. A stored mention keeps the `AccountId`, so a later duplicate never changes who it points to.
- **Typing a username on a device** (for example choosing which local identity to unlock, or adding an account on this device): the bare name is enough unless it matches more than one candidate among the local identities or the entries shown; then the client asks for the suffix (a prefix of at least 4 characters is enough to select among the candidates).
- **A username is never a credential and is never sent to a node for this.** Unlocking an identity stays local: it uses the password and the keychain factor (§3.3, ADR 0002), and the seed for recovery (§3.5). Selecting a local identity by username is a lookup in the device's own store.
- Adding a person that is not yet known uses the full handle, a link, a QR code or an invitation (reliable), or a search by bare name (§3.6.4), whose results are untrusted and shown with the full suffix and the fingerprint (§3.6.6 item 2).

## 4. Nodes, networks and storage

### 4.1 The node

- One process, one Docker image, one node. Unprivileged user, read-only file system except `/data`, all capabilities dropped.
- Functions: gateway for clients, swarm member (if it offers quota), prekey directory, bridge between networks (if it is in several), administration and, optionally, serving the web client.
- Persistence in SQLite. It stores only encrypted data and signed public records.
- It never holds plaintext, private keys or passwords. There is no IPFS and no OrbitDB.

### 4.2 Networks

- **Public network:** a single one, global, the same for everyone and without administrators. A node decides whether it takes part.
- **Private networks:** a node can be in several. Each network uses an isolated libp2p instance with its own PeerId, so that the same node cannot be correlated across networks.
  - Each node needs a **membership certificate** signed according to the governance policy (§4.6). Without a valid certificate it does not get in through any transport, even if it has the key.
  - **Transport (ADR 0003).** Each private network listens on TCP with a shared key (`pnet`): whoever does not have the key is rejected before any asymmetric cryptography. The network's policy (§4.6) can also turn on **QUIC without `pnet`** (`pnet` does not work over QUIC). *QUIC is optional per private network and off by default (user decision 2026-10-23, ADR 0003 §6 q1 and q2); turning it on shows the warning of §4.6, which states the privacy trade-off below.*
  - **Membership gate.** On every transport, the node rejects the connection as soon as it is established, before opening any stream, if the PeerId of the other end does not have a valid membership certificate in its governance log. The check is mutual, and a node only connects to PeerIds of members. Any other transport is rejected. When membership changes, the node re-checks all its open connections and closes those that no longer qualify.
  - **What an outsider sees.** Anyone who can reach the node sees that it listens on one port per network. Over TCP with `pnet` they obtain no identifier. In a network with QUIC turned on they can complete the handshake, obtain the node's PeerId in that network and learn that it is libp2p, but not which network it belongs to, nor its members, nor any content. Because that PeerId is stable, it lets the node be recognized even if it changes IP. The same port number on TCP (24 bytes and silence) and on UDP (QUIC) gives away that it is a node of a Pigeon private network. Whoever controls an announced address of a member sees the PeerId of the node that connects to it over QUIC.
- **Ports:** one port per private network (the same number on TCP for `pnet` and on UDP for QUIC), assigned automatically within a configurable range. The node keeps a port registry and refuses to give the same port to two instances: libp2p does not prevent it and the operating system would silently share out the connections between networks. In v1 there is no single port shared between networks.
- **Identity and networks:** an identity belongs to one or more networks. A node takes part in one or more networks. **A client connected to a node sees the intersection:** the networks of that node in which its identity is.
  - The UI shows the identity's networks that are not available from the current node, with an indication of how to reach them.
  - The data of a private network only passes through nodes of that network.
- **An identity entering a private network:** it happens through a node of that network whose owner allows new identities. The network's policy can additionally require an invitation signed by an administrator.

### 4.3 Transport

Traffic is split into two planes. The current system is slow because of bitswap, because of js-libp2p and because data goes through the circuit relay, which is limited by design. The split avoids repeating those problems.

**Control plane (libp2p).**

- rust-libp2p with QUIC and TCP (Noise + Yamux), Kademlia, AutoNAT, circuit relay v2 and DCUtR. In private networks, TCP carries `pnet`, QUIC exists only if the network's policy turns it on, and every connection goes through the membership gate (§4.2, ADR 0003).
- Carries: DHT, events, identity records, governance, requests and small messages (at most 64 KiB per message).
- The circuit relay only carries signalling. Never bulk data.

**Data plane (bulk).**

- Carries: files, history and replication between the nodes of a swarm.
- Objects are encrypted on the client. They are split into blocks identified and verified with streaming BLAKE3, so that each block is checked on arrival.
- **Parallel download:** different blocks are requested from several replicas at once.
- **Always over a direct connection.** In the public network, over QUIC. In a private network, over QUIC if its policy turns it on and it is available; otherwise, over TCP with `pnet`. If two nodes cannot reach each other directly, the data goes through another node of the same network that is reachable from the Internet. Never through the circuit relay or third-party servers.
- **Client ↔ gateway node:** direct QUIC stream from the native client. From the browser, WebRTC-direct: the address carries the `certhash` of the node's WebRTC certificate. It depends on a test with a real browser (task PS-078); if that fails, an own WebTransport endpoint is used (custom construction, security-lead review) or the web is postponed. rust-libp2p has no WebTransport server. The client never holds the `pnet` key.
- **Decided in spike S7 (ADR 0009): our own block protocol over rust-libp2p streams.** The request is `(first block, count)` and the response is the blocks, each verified on arrival against the signed manifest; parallel download takes ranges from a shared queue over one connection per replica. It runs on QUIC (the public network, and private networks whose policy turns QUIC on) and on TCP with `pnet`, Noise and Yamux (private networks by default), inside the gated swarm. iroh-blobs and direct HTTP/3 (quinn) were not adopted: each is a second stack and neither runs on TCP with `pnet`.
- **Congestion control and QUIC hooks.** libp2p-quic 0.14.0 has no choice of congestion controller (Cubic collapses under 1% loss), no Retry and no cap on incoming handshakes. The node uses a vendored, pinned patch of libp2p-quic (BBR selectable, Retry, `max_incoming`) while an upstream pull request is prepared; nothing is sent upstream without the user's approval (ADR 0009 §2.5).
- In private networks the data plane authenticates with that network's key, applies the same membership gate before any data, takes its port from the registry and closes its connections with a node as soon as that node stops being a member (ADR 0003 §3.5).

**Node address and authentication.**

- The node address (`pigeon://<peer-id>@host:port`) carries its key. That way the client authenticates the node without a domain or a TLS certificate, on both planes. For the browser, the address also carries the `certhash` of the node's WebRTC certificate; the node stores that certificate so that the address does not change on restart.
- The client chooses the node by pasting or scanning its address, or from a list of discovered nodes with their status.

### 4.3.1 Bootstrap without centralization

No URL and no node of our own is published or hardcoded. Without any known address it is impossible to find the first peer, so the seed comes from several independent sources. They are tried in this order:

1. **Peer cache.** Every node and every client stores the peers it has seen (signed, with their last successful connection). After the first contact, nothing external is needed.
2. **Addresses in invitations.** `pigeon://` links or QRs and invitations to private networks include several node addresses, signed by the inviter.
3. **LAN:** mDNS.
4. **Rendezvous point in the public IPFS DHT (Amino),** which the node joins with rust-libp2p, as today. Its bootstrap list is embedded and configurable and defaults to the standard IPFS one (seven addresses for six peers); no list is fetched from a URL. The Amino servers tested (go-libp2p-kad-dht, which the public Amino servers overwhelmingly run) accept `PUT_VALUE` only under `/ipns` and `/pk`, so a signed or encrypted record cannot be stored at a derived raw key (spike S8, ADR 0010).
   - **Public network:** nodes reachable from the Internet advertise themselves as **providers** of one well-known key (the SHA-256 multihash of `pigeon.rendezvous.public.v1`). The provider record carries only addresses. A reader dials each provider and trusts the PeerId authenticated by Noise and the signed peer record of Identify. The set of providers is capped and probed against junk.
   - **Private networks:** a **sealed IPNS record** (Proposed, ADR 0010 §2.3; blockers R1-R7, card PS-188). The name keys are derived from the network secret (`HKDF(psk, "pigeon.rendezvous.v1/name/" + slot)`, rotating when the key changes) and the value is the signed record (PeerId, addresses, capabilities) encrypted with a key derived from the same secret, at most 10 240 bytes. Only members can find and read it, and their nodes cannot be enumerated from outside the network by reading the records; caveat (ADR 0010 O2, open): the DHT servers that store a slot see the IPs that publish and read it, so a server operator can learn which IPs take part in some private network, though not which one. Plaintext provider records are not used for private networks. Each node's record lists its addresses in that network: TCP (`pnet`) and, if the network has QUIC turned on, QUIC.
   - **Plan B, if Amino is not reliable:** signed records in the BitTorrent Mainline DHT (pkarr), behind the same `RendezvousBackend` interface. Not implemented in v1; the switch triggers are in ADR 0010 §2.6.
5. **Peer exchange:** once connected, the node asks its peers for more addresses of the same network.

### 4.4 Swarms

- Every stored object (mailbox, identity record, prekeys, encrypted history) has a key in the DHT key space.
- Any node acts as a gateway: it locates the data and serves the request. That is why you can enter through any node of the network and see the same thing.
- **Replication adapts to the size of the network.** Only nodes that offer quota in that network count.

| Mode | When | What each node stores |
|---|---|---|
| Full | Network with N ≤ T nodes (T per network; default 16) | Everything, if it fits in its quota, except the one-time prekey pools, which are never replicated (§3.2, §4.5). Reads are local |
| k copies | Network with N > T | The objects whose key is among its k closest (k per network; default 8) |

- **Hysteresis:** the network switches to k copies when N > 1.25·T and goes back to full when N < 0.75·T. During the transition nothing is deleted until the object has its k copies confirmed on the new nodes.
- **How N is known:**
  - in private networks it is exact, from the current certificates of the governance log;
  - in the public network it is estimated from the density of the Kademlia routing table.
- **Options:**
  - a private network's policy can set "always full" or change T and k;
  - a node owner can offer it as an **archive node** of a network, which stores everything that fits in its quota, in any mode.
- **Partial replica:** if everything does not fit on a node in full mode, it stores what it can and declares it. The administration UI shows the minimum and the average number of copies per object.
- **Synchronization:**
  - in full mode, nodes compare their inventories with range-based set reconciliation (Negentropy style) on the control plane and download what they lack over the data plane;
  - in k mode, swarm members re-replicate when a node disappears or a closer one appears, to keep k copies.
- **What is stored**, always encrypted except the signed public records:
  - identity records (public, signed), including the username index entries (`HandleEntry`, §3.6.4), only in the networks the user chose;
  - prekeys: the static part of each device bundle is replicated like a record; the one-time prekeys are held by one node and **never replicated** (§3.2, §4.5, ADR 0014 §2.6);
  - delivery mailboxes;
  - account state and history, encrypted with a key derived from the seed.
- **Sybil defences in the public network:**
  - the PeerId must include a proof of work (S/Kademlia style);
  - lookups go over several disjoint paths;
  - encrypted acknowledgements let the client detect missing messages.

  In private networks, the Sybil risk is bounded by the membership certificates.

### 4.5 Mailboxes and quotas

- Mailboxes have random 256-bit identifiers. Each one is registered with the authentication key of the device that reads it (§3.2), which the public `DeviceList` lists: the id says nothing about the identity, but the key names the device and the account to any node that holds the registration and the `DeviceList` (§4.8; correction, card PS-477).
  - Reading requires signing a challenge; any node of the swarm can verify the signature.
  - **Challenge limits (user decision 2026-10-22):** a read challenge is valid for 30 s by default (at most 300 s); a node holds at most 65536 open challenges by default (at most 262144), and at most 16 per requesting peer by default (never above the total). `Config::validate` refuses larger values at start-up. The node keeps, per peer, an ordered set of that peer's open challenges, so issuing a challenge neither scans the open ones nor depends on how many other peers hold. At the total limit the node drops the oldest challenge of the peer that holds the most (fair share; among peers with the same count, the one whose oldest challenge is oldest), not the oldest overall. **The real bound** (`C` = open-challenge limit, `T` = time to live): a reader with one open challenge is displaced before `T` only when all `C` open challenges belong to different peers and its own is the oldest. That takes `C - 1` challenges from `C - 1` distinct authenticated identities, all arriving inside the reader's own window between getting its challenge and using it (using it removes it); the window is at most `T` and normally one round trip, so the flood needs at least `(C - 1) / window` fresh identities per second (about 2184 per second even for a whole `T` of 30 s, with the defaults). Before fair share, `C` divided by the per-peer limit identities (4096 with the defaults) were enough. **The connection limits do not bound that rate:** they bound how many connections exist at once, not how fast identities arrive (an identity can ask for a challenge and disconnect; with 128 pending slots and a 20 ms handshake about 6400 new identities per second can be set up). What bounds it is the request rate per source prefix (below): a prefix with `k` connection slots is served at most `k x (burst + rate x t)` requests over `t` however often it reconnects, so a flood of `C - 1` identities inside a window takes `(C - 1) / (k x (burst + rate x window))` prefixes working in parallel.
  - Writing requires a permission that is only given to contacts, inside an E2EE session. In v1 only your own devices write.
- Everything is padded to fixed sizes: 4, 16, 64 or 256 KiB. These buckets are sizes of the mailbox blob the node stores (ciphertext, framing and padding header included), so the largest plaintext of one message is 256 KiB minus the ciphertext overhead (`MAX_PLAINTEXT` = 256 KiB − overhead; the overhead value is fixed in `crates/crypto`).
- **The sender's records in the first message (user decision 2026-10-24; placement card PS-477, ADR 0011 §2.6).** A message that starts a session carries the sender's signed `IdentityDoc` and `DeviceList`, so the receiver needs no node lookup to verify them, and uses the 16 KiB bucket.
  - **Placement:** inside the padded plaintext, before encryption, in a frame (a version byte, each record in its wire form after a 4-byte length, then the payload) with one encoding: exact lengths, no trailing bytes, each record checked by the receiver rules of ADR 0011 §2.6. Never in clear in the envelope. The records go in every message a session seals while it is session-starting, because any of them may arrive first.
  - **Decrypt-then-bind:** a receiver that does not yet hold the sender's device opens the message into an unbound first message (never stored, never used to send, no prekey spent), verifies the records, takes the active holder of the claimed device id from the verified `DeviceList` and only then binds the session to that device; any failure drops the plaintext and the session. The contact, the spent one-time prekey and the session are stored in one transaction before the plaintext is handed out.
  - **Sizes:** the records take about 8.7 KiB with one network and two devices (an `IdentityDoc` about 5.4 KiB, a `DeviceList` about 3.4 KiB plus 41 bytes per entry), leaving about 4.2 KiB of the 13 KiB padded plaintext of the 16 KiB bucket. They pass 13 KiB at about 108 device entries or about 17 network ids of 255 bytes, and pass the 64 KiB bucket at their caps (about 66 KiB).
  - **When records and payload pass the 16 KiB bucket: needs the user (PS-477 Q2).** Options: (a) the smallest bucket that holds the frame, never below 16 KiB (what the padding step already does with the frame as its payload; no new value), recommended; (b) records first and the payload in the next messages of the same session; (c) refuse to send. Until the user decides, an implementing card supports only frames that fit the 16 KiB bucket and refuses any other with a typed error, sending nothing.
- **Mailbox key linkage: needs the user (PS-477 Q4, ADR 0011 §2.6).** Keep the mailbox key = device authentication key in v1 (a node can refuse a revoked device's reads; the sender is in clear anyway), or a fresh random key per mailbox (no record names the device, but revoked reads need a new mechanism). Recommended: keep it in v1 and revisit with sealed sender in Phase 2.
- **There is no time-based expiry.** A message leaves the delivery mailbox when all the recipient devices confirm that they received it, and then it moves to the encrypted history.
- **If there is no quota in the swarm, the write is rejected** with an explicit error and the client retries. Nothing is ever deleted silently.
- **Node owner configuration:**
  - quota per network (0 = it only acts as a gateway);
  - allow or not new identities through this node, both to create an identity and for an existing identity to enter one of its networks for the first time;
  - space limit per identity;
  - request limits per device and per peer;
  - **connection and request limits (user decisions 2026-10-23, PS-128):** at most 512 established incoming connections, 128 incoming connections in their handshake, 4 established connections per peer and 16 incoming connections per source prefix (IPv4 /32, IPv6 /56); each connection may send 10 mailbox requests per second with a burst of 20, and a request over the rate is dropped unanswered. `Config::validate` refuses a zero count, a per-peer or per-prefix share above the incoming total, and a prefix length out of range. The connection gate is the first behaviour of the swarm, so a refused connection costs no stream, buffer or task; it acts after the transport accepted the connection, so it does not bound QUIC Initial floods (ADR 0009 §2.5 f, PS-182, PS-190).
    - **Source prefix grouping:** the prefix is cut from the remote IP address the transport saw. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is counted as the IPv4 address `a.b.c.d`, so the mapped form cannot dodge the IPv4 limit. An address with no IP component is refused (fail closed).
    - **Reconnecting does not bring back the burst:** when a connection closes, its request bucket is kept under its source prefix until it would be full again, and the next connection from that prefix takes the fullest kept bucket instead of a fresh one. A prefix with `k` slots is therefore served at most `k x (burst + rate x t)` requests over `t` (a probe that reconnected as fast as possible got 1980 requests in 2 s before this, against a bound of 7 for one slot; now 6). The kept buckets are bounded by the prefix share per prefix and by the incoming total over all prefixes; past a bound the bucket that regains fullness first is dropped. Residual: an attacker with more distinct prefixes than the incoming total can make a prefix's kept bucket fall out and get a fresh burst, paying one slot, one handshake and the prefix share for each.
    - **Configured peers are exempt from the request rate (user decision 2026-10-23):** a request whose Noise-authenticated `PeerId` is in this node's `--peer` list is never dropped for its rate, so replica `Put`s between configured nodes are not lost; those peers stay bound by the connection limits (4 connections per peer). The exemption works only on the node that lists the sender: if A replicates to B, B must list A, otherwise B limits A's replicas like any other connection.
    - **Residual, handshake pool:** the 128 handshake slots are shared by all sources. An attacker that holds 16 handshake slots from each of 8 prefixes (the per-prefix share, slow handshakes) can fill them until they time out, and new connections from other sources are refused meanwhile; established connections and their requests are not affected. Measuring and hardening the handshake pool belongs to PS-184 (TCP flood tests) and PS-190 (QUIC); this card does not close it.

- **Identity records and prekeys (user decision 2026-10-24 for the limit; card PS-308, ADR 0014):** the node is also a prekey directory (§4.1), on the protocol `/pigeon/directory/0`, behind the same connection gate and the same per-connection request rate as the mailbox protocol.
  - **What travels.** Publish and fetch of `IdentityDoc`, `DeviceList` and `Profile`; publish of a device's bundle (registration id, signed prekey, Kyber prekey, signed by the device authentication key) and of batches of one-time prekeys; fetch of a bundle, which consumes one one-time prekey. Swarm keys: `SHA-256(prefix || account_id)` with the prefixes `pigeon.identity-doc-key.v1`, `pigeon.device-list-key.v1` and `pigeon.profile-key.v1`, and `SHA-256("pigeon.device-bundle-key.v1" || account_id || u8 device_id)` for a bundle and its pool (ADR 0014 §2.3).
  - **Who may write.** The three records are self-certifying: the dual signature is the authorization, so anyone who holds a valid record may submit it (clients, other devices, bridge nodes, §4.7), after the node's checks: canonical form and caps, `AccountId` equal to the hash of the key, signatures under the keys of the stored `IdentityDoc`, a version above the floor. A first `IdentityDoc` of an unknown account that a client submits to this node also needs the owner's "allow new identities" and a free place under `max_identities`, and it must list the network the node serves. **That switch and `max_identities` gate only identities that enter a network through this node;** records admitted elsewhere that arrive by replication (§4.4) or by a bridge (§4.7) are not refused by them, and their intake is bounded by the per-network quota of §4.4 (the swarm card specifies it, ADR 0014 O6). A bundle and a prekey batch are written only by the device authentication key that is the active holder of the device id in the node's join of the accepted `DeviceList`s; the node refuses a `DeviceList` that would list as active a key it holds as revoked, and deletes a device's bundle and pool as soon as its key is no longer the active one.
  - **Caps.** Every request and response is at most 64 KiB (§4.3), read with a hard limit before any decoding; a bundle is at most 4 KiB; at most 100 one-time prekeys per publish and per device (`max_one_time_prekeys_per_device`, default and maximum 100). One account stores less than 1 MiB in the worst case. Nothing is deleted to make room.
  - **Replay and rollback.** A record, a bundle or a prekey batch is accepted only with a version (batches: a sequence, bound to the node) above the stored floor, or identical to the stored one; an older one is refused whatever its signatures. A floor lives as long as the account on the node.
  - **One-time prekeys.** Each is held by exactly one node, is never replicated and is deleted in the same transaction that hands it out, so two senders never get the same one. Only the device's own key can publish them.
  - **One-time prekey rate limit (user decision 2026-10-24).** Per requester per target device: **10 per hour, burst 5** (a token bucket of 5, one token regained every 6 minutes). Per target device over all requesters: **200 per hour** (any sliding hour). The requester is the source prefix of the connection (IPv4 /32, IPv6 /56 as in the connection limits), not the `PeerId`; clients that reach the node through one reverse proxy share one prefix. **At the limit, and when the pool is empty or the requester has no IP source, the node serves the bundle without a one-time prekey and answers success**, so PQXDH still works and the requester learns nothing about the pool. A requester over its limit does not use up the target's budget. Configured peers have no exemption. The state is in memory.
  - **Node configuration for these** (validated at start-up; the node refuses to start with a zero or an out-of-range value): `prekey_requester_per_hour` default 10, range 1 to 60; `prekey_requester_burst` default 5, range 1 to 20 and at most the hourly value; `prekey_target_per_hour` default 200, range 1 to 1 000 and at least `prekey_requester_per_hour`; `max_one_time_prekeys_per_device` default 100, range 1 to 100. The defaults are the user's decision; the ranges are the technical director's and the security lead's to confirm. The owner's "allow new identities" (above) also gates a first `IdentityDoc`, with `max_identities` (no default: the owner chooses, required with the switch).
  - **What a node learns.** A fetch carries the raw `account_id` (and the device id for a bundle) and shows the time and the requester's IP: every node that serves or forwards it learns exactly which account is looked up and by whom, and a bundle fetch says that this address is about to open a session with that device. The requests carry no identity of the requester. Nothing in v1 hides this (§4.8, "not protected in v1"). A publisher shows its IP and when it published. The answer to a fetch never shows whether the pool is empty or the limit was hit.

### 4.6 Administration

**Of the node:**

- On first start, the node prints a single-use code in the logs (also as a QR). An identity redeems it from the app and is registered as the owner.
- Administration actions are signed by the owner's identity. There are no administration passwords.
- **File and UI.** The file (`pigeon-node.toml`) gives the values at start-up. Changes made from the UI are stored on the node. A value marked as `locked` in the file is shown locked in the UI and cannot be changed from it.

**Of a private network:**

- Whoever creates the network is its first administrator. Administrators are always owners of nodes of that network.
- **Governance log:** a hash-chained sequence of operations, signed by administrators. Every node of the network replicates and verifies it. An operation is valid only if it meets the policy in force at its position in the chain.
- **Default policy:**
  - more than half of the administrators to change administrators, expel a node, rotate the key or change the policy;
  - configurable threshold (default 1) to admit a new node;
  - QUIC on the network (§4.2): **default off** (user decision 2026-10-23, ADR 0003 §6 q1 to q3; optional per private network) (spike S7, ADR 0009 §2.4: TCP with `pnet` misses the loss threshold but the cost of rejecting QUIC connections is not bounded); the default changes only through a new decision-log entry once that cost is bounded (ADR 0003 §3.6). Changing it is a policy change; when it is turned off, the node closes the network's QUIC connections and stops listening on its UDP port.
  - **Precondition: the switch is not offered until PS-182 and PS-190 are Done.** The per-network "QUIC on the network" switch must not be offered in the UI, the CLI or the SDK until PS-182 (the vendored libp2p-quic patch with `max_incoming`, `max_pending_incoming` and the Retry hook) and PS-190 (rule E1 of ADR 0003 §3.3.1 on QUIC Initials only, with its controls, and the cap sweep) are Done. E1 alone is not enough. Retry itself is not a precondition while PS-183 (the Retry connect failures) is open (ADR 0003 §3.6, ADR 0009 §2.4 and §2.5 b, c and f).
  - **Warning when QUIC is turned on (user decision 2026-10-23, ADR 0003 §6 q1).** Every surface (UI, CLI, SDK) shows a clear warning **before any proposal or approval that turns "QUIC on the network" from off to on is signed**, so the administrators who approve it see it too; the network administration screen is §6.3. A non-interactive CLI or SDK call prints the same content and needs an explicit acknowledgement. Its content, fixed by the decision, is what a network with QUIC on reveals (§4.2, §4.8): (1) the PeerId in that network of every member node is stable, even if its IP changes, and anyone who can reach a node's port can read it and see that the node runs libp2p, though not which network it belongs to; (2) the TCP and UDP port pair marks the node as a Pigeon private node; (3) whoever controls an address listed for a member learns the PeerId of the node that dials it. The wording of the warning belongs to the UX designer; no screen-copy document exists yet, so the screen card creates it and carries this content. Open point: telling the members who are not administrators that QUIC was turned on is card PS-197 (ux-designer with security-lead).
  - requiring a majority prevents two conflicting operations from being accepted at the same time.
- **Joining a private network:**
  1. A node owner sends a request.
  2. Administrators approve it until the threshold is reached.
  3. The node receives its certificate, the `pnet` key and the governance log, E2EE-encrypted to its owner's identity.
- **Expelling a node:** its certificate is revoked and the `pnet` key is rotated. The new key is distributed encrypted only to the nodes that remain inside. Each node immediately closes its connections with the expelled node, on every transport.
- This governance log is a custom construction (libsignal signatures over canonical records). It is marked for external review.

### 4.7 Identity propagation between networks

1. **From the client (always on).** When any device connects to a node of a network, it compares the versions of its identity records with those of that network and publishes the newer ones.
2. **Bridge nodes (on by default; each private network can disable it).** A node that is in networks X and Y copies to Y the newest version of a **public** identity record (`IdentityDoc`, `DeviceList`, `Profile`) only if that identity already belongs to both networks. It never copies mailboxes, history or anything encrypted.
3. **Revocations with priority.** A revocation pending in some network is shown in red in the UI ("the revoked device remains valid in Family until it propagates").
4. **The UI shows the propagation status:** "Profile updated in 2 of 3 networks".

### 4.8 What each actor can learn

| Actor | Can learn | Cannot learn |
|---|---|---|
| Gateway node | Your IP, which mailboxes you request, when, padded sizes. For a mailbox whose registration it holds: the device and the account behind it, because the mailbox key is the device authentication key listed in the public `DeviceList` (§3.2, §4.5), and so that device's reads across connections and IP changes. For every blob: the sender's account and device id, from the envelope header in clear (correction, card PS-477) | Content, keys, password |
| Swarm node | That a mailbox exists and its padded volume; for every stored blob, the sender's account and device id (envelope header); the recipient device and account once it holds the mailbox key (registrations are local to the node today; §4.5 lets any swarm node verify reads) (correction, card PS-477) | Content |
| Node serving or forwarding a record or bundle fetch (ADR 0014 §2.11) | The raw `account_id` (and device id) asked for, the time and the requester's IP, so who looks up whom; a bundle fetch also says that this address is about to open a session with that device. It also sees, for a publisher, its IP and when it published | Who the requester is as an account (a fetch carries no identity, key or signature), whether the pool of one-time prekeys is empty or the limit was hit (the answer is the same), any key it can use |
| Bridge node | Your public identity records in both networks | Nothing private |
| Malicious node | Can refuse to serve or to store | Read or forge. Losses are detected with encrypted acknowledgements |
| Network scanner (without key or certificate) | That the node listens and on how many ports; that it is a node of a Pigeon private network if the same port answers over TCP (24 bytes and silence) and over QUIC. In networks with QUIC turned on: the node's PeerId in each network, stable even if it changes IP, and that it is libp2p | Which network each port belongs to, its members, the content |
| Whoever controls an announced address of a member | In networks with QUIC turned on: the PeerId in that network of the node that connects to it | The same as the scanner |
| Global traffic observer | Timing patterns | Content |
| Anyone who can read the swarm of a network where the user **published** the handle | The `HandleEntry`: `name`, `AccountId`, identity key, and (through `IdentityDoc`) which networks list the identity. A handle is a stable pseudonym, so it links the identity across the networks where it is published, and to the real person if the user uses a real name | The real name, email or phone number (none is ever collected) |
| Anyone who can read the swarm of a network where the handle is **not** published (the default for a new network) | The `AccountId`, `IdentityDoc`, `DeviceList` and `Profile` as before; no username. A lookup or a search for the handle there finds nothing, but the lookup itself reaches them (see the lookup row below) | The username, even if it is public in another network (bridge nodes never copy `HandleEntry`, §3.6.4) |
| Anyone who can read the name key of a network | For each name, the list of accounts that chose "findable by name" for it in that network (`HandleEntry` of each: name, `AccountId`, identity key), i.e. a directory of the names in use; names can be tried one by one, there is no list-all of names | Accounts that did not publish in that network, or published for full-handle lookup only (state 2) |
| Node serving a search by name, in any network the client queries | The name key searched, and with it the name: the key is a hash, but a guessed name is confirmed by hashing it; and when; also in a network where nobody published it. The client queries only the network the search was opened from unless the user chooses others (§3.6.6) | Who asked, if the client uses the same path as other reads |
| Node serving a handle lookup, in any network the client queries | The index key, and with it the handle looked up: the key is a hash, but anyone who can guess the name and knows the suffix confirms the guess. This happens **also in a network where the target did not publish**: the lookup there finds nothing but still sends the key. The client therefore queries only the network the search was opened from, unless the user chooses others (§3.6.6) | Who asked, if the client uses the same path as other reads; the content of any conversation |
| Attacker trying to squat or impersonate | Create an identity whose handle has the same `name`; try to match a victim's suffix, which would cost about 2^80 key generations (impractical), or only the 4-character display prefix (about 2^20, cheap, so the prefix is a convenience, not a proof); **appear as plain `alice`** where the real owner did not publish a handle, or where the client has not seen them, because the bare name is shown when the client sees no duplicate; fill the 8 slots of a full-handle key, or the 32 slots of a name key (cheap, because the name key has no suffix: the real account may then be missing from a search by name, §3.6.4); enumerate a name only by guessing `name#SUFFIX`, since there is no list-all. **Replay:** an old entry still inside its 90 days can be served by a node that never saw the newer entry or its withdrawal, so a client that reaches only such nodes sees a stale name until that entry expires (at most 90 days from its `published_at`) | Take over an existing `AccountId`, forge or alter an entry, produce a full-handle collision, or pass the safety-number check |

Not protected in v1 (left for later phases): hiding who sends to whom (sealed sender, Phase 2 in §8), onion routing or OHTTP to hide the IP from the gateway, and resistance to a global observer.

**The sender's records in the first message (user decision 2026-10-24; placement card PS-477, ADR 0011 §2.6).** They travel inside the encrypted, padded plaintext (§4.5). "Before" is the design in which the receiver fetched the sender's records from a node.

| Actor | Before | After |
|---|---|---|
| Recipient device | The sender's `IdentityDoc` and `DeviceList` from a fetch, if it reached a node that holds them | The same records, from the message; it decrypts, verifies them, then binds the session to the sender's device |
| Recipient mailbox node | The rows above: the sender's account and device id (envelope header), the recipient device and account (mailbox key), IPs, sizes, times | Unchanged; a record-carrying message is in the 16 KiB bucket or larger, so its size marks it |
| Replica nodes | As the mailbox node, without the clients' IPs | Unchanged |
| Node serving a record or bundle fetch | The sender's bundle fetch (this IP opens a session with that device), and at receive time the receiver's record fetch (this IP receives from that account) | No fetch at receive time. A reply still fetches the bundle of each sender device (the provenance rule of ADR 0011 §2.6) |
| Swarm readers | The records, in each network where the account publishes them | Unchanged |
| Wire observers | IPs, timing, padded sizes | Unchanged, except that a short record-carrying message is larger than a short later one |

The records in clear in the envelope were rejected: every node that stores or replicates the blob would get the sender's whole records, and, because the device authentication key is the mailbox key, a map from the sender's mailbox keys to its account, which labels the sender's own reads at any node; sealed sender would have to undo it (ADR 0011 §2.6). Whatever the client's `PeerId`, everything on one connection to a node is linked (ADR 0018 §3.1 item 2, proposed): a bundle fetch and a `Put` on one connection tell the node which device the mailbox belongs to, without the key.

## 5. SDK, binding and CLI

- `sdk` is the public API. It exposes asynchronous operations (create identity, connect to a node, link, revoke, manage networks, administer the node) and a stream of typed events.
- Its contract is stable and versioned with semver. Secret types are not serializable (§3.4).
- `sdk-node` is a napi-rs binding published as an npm package (publishing requires explicit approval). It includes native libsignal and OpenMLS, so bots have real E2EE. It only translates types and events.
- `cli` is a headless client on top of `sdk`: it serves for scripts, for the e2e harness and as a bot runner.

## 6. UI

### 6.1 Principles

- A single Dioxus crate. The web is the same code compiled to WASM (§2.2).
- Inspired by Discord and by the current UI. Improved where needed.
- Only own assets or assets with a compatible licence, inventoried with REUSE. The Blue Archive sounds and images are not included.
- The UI language is English only for now; every user-visible string stays translatable so more languages can be added later (decision log, 2026-10-23).
- The theme is dark only in v1 (user decision 2026-10-23).
- Message times follow the Discord pattern (user decision 2026-10-23): messages are grouped by author; the first of a group shows the avatar, the name with the handle and the time next to the name; a continuation shows no avatar and no name, and on hover (desktop) its short time appears in the left gutter; on a phone only the first message shows the time. The chat list keeps the time on the second line, right-aligned.

### 6.2 Structure

- **Left bar:** home (DMs, from phase 2), communities (Phase 6), each with a mark of its network, "+" and, at the bottom, access to administration (only if you own a node).
- **Second column** with navigation and a **user panel** at the bottom: avatar, connected node and connection status.
- **User settings** full screen with a side menu:
  - My account (profile and propagation status);
  - Devices (where each one keeps the key; the web appears as "less secure");
  - Security and recovery;
  - My networks (including those not available from the current node).
- **Node settings**, only for the owner, as a window with tabs as now: Info, Networks, Configuration, Peers, Log, Blocks and Share. Quotas per network, allow new identities and the per-identity limit are added. Values locked by the file appear marked.
- **Private network administration:** members, administrators, pending requests with the approvals still missing, governance history, expel nodes, rotate the key and policy.

### 6.3 v1 screens

- Welcome: create identity, or "I already have one" (link with QR or recover with seed).
- Choose node.
- Create password (optional only on desktop where user presence is available, §3.3).
- Recovery seed.
- Unlock.
- Link device (show the QR or a text code, or scan or paste it; confirm the check code and the password or user presence; confirm the safety number, §3.2).
- Device list and revocation (confirmed with the password or user presence, §3.2).
- Verify.
- My account / profile.
- My networks.
- Node settings.
- Claim node.
- Network administration (turning "QUIC on the network" on shows the warning required by §4.6).

### 6.4 States and errors

Status and error messages must be actionable. Instead of "0% synced", the UI says what is happening and what to do: for example, "No peer connected. Check remote access or enable link nodes".

## 7. Quality

### 7.1 Test types

No test uses fake crypto. The network or the disk may be simulated, but never encryption or signatures.

1. **Unit tests** with `cargo nextest`, plus `proptest` for the state machines: record versions, `DeviceList` merging and governance log.
2. **Fuzzing** with `cargo-fuzz` of everything that comes from the network: a short pass in CI and a long one every night.
3. **Single-process integration:** N nodes and M clients with real libp2p on loopback. Covers swarms, repair, network partitions and quotas.
4. **E2E in Docker against the publishable image:**
   - public network of 4 nodes and private network of 3, with one node in both;
   - clients: CLI, Node.js bot and UI;
   - the "public DHT" is a local Kademlia container that imitates Amino, so that tests do not depend on the Internet. The connection to the real Amino is tested separately, in the nightly job.
5. **UI:** Playwright on the web build, plus a smoke test of the desktop version.
6. **Chaos:** node crashes, latency and partitions (`tc netem`), simulated NAT.
7. **Performance:** data plane benchmark (1 GB file, on a 1 Gbit/s LAN and with 50 ms latency and 1% loss; the baseline of the loss case is one iperf3 TCP stream on the same link and a stall is a gap of 5 s or more: user decisions of 2026-10-23, ADR 0009) and event latency of the control plane. CI fails if a metric worsens by more than 20% against the last accepted baseline, stored in the repo.

### 7.2 v1 flows (each with its e2e test in `docs/flows.yaml`)

| ID | Flow |
|---|---|
| F01 | Create an identity on a node that allows it |
| F02 | A node refuses to create the identity; it is created on another node and then enters the first one |
| F03 | Enter another node of the same network and see the same state |
| F04 | Unlock with password + factor; a wrong factor fails |
| F05 | Change the local password |
| F06 | Link a device by QR with confirmation of the safety number |
| F07 | Revoke a device; contacts stop accepting it |
| F08 | Recover with the seed on a new device, including the account history |
| F09 | Verify the fingerprint; a change of a verified identity blocks sending |
| F10 | Claim a node with the first-start code |
| F11 | Configure the node from the UI; a value locked by the file cannot be changed |
| F12 | A node joins and leaves the public network |
| F13 | Create a private network |
| F14 | A node requests to join a private network and is approved by threshold |
| F15 | Add and remove administrators with quorum; an operation without quorum is rejected |
| F16 | Expel a node and rotate the key; the expelled node cannot get back in |
| F17 | An identity enters a private network according to its policy |
| F18 | A client sees only the node ∩ identity intersection, with a notice of the unavailable networks |
| F19 | Propagation between networks by the client |
| F20 | Propagation by bridge node; with the bridge disabled, nothing propagates |
| F21 | Quota full: explicit rejection and retry on another node |
| F22 | A swarm node goes down and the swarm repairs itself |
| F23 | A Node.js bot creates its identity, connects and receives events |
| F24 | The web serves the same UI: smoke test of flows F01 and F06 |
| F25 | A large file (≥100 MB) is uploaded, replicated and downloaded from another node over the data plane; the relay counters confirm it did not go through the relay |
| F26 | A new node joins with only the addresses of an invitation (no public DHT, no mDNS); after a restart, it reconnects with only its peer cache |
| F27 | The nodes of a private network find each other through the derived rendezvous point; a node without the secret cannot enumerate them |
| F28 | The network switches from full replication to k copies as it grows, and back as it shrinks, without losing data (T reduced in the test configuration) |

CI fails if a flow has no test or if a test does not correspond to any flow.

### 7.3 Security tests (inside e2e)

- **Canaries:** known test passwords, seeds and keys are used. At the end their bytes are searched for on the nodes' disks, in their logs and in the traffic captured between containers. If they appear, the test fails.
- **Attacks that must fail:**
  - identity record with an old version or an invalid signature;
  - governance operation without quorum;
  - node without a certificate, or expelled, trying to get in, over TCP with `pnet` and over QUIC, on incoming and outgoing connections;
  - expelled node that keeps open connections: they are closed when the expulsion is applied, on both transports;
  - connection of a member over a transport that is not allowed (circuit relay without a member relay, WebRTC, WebSocket);
  - flood of QUIC handshakes, with and without spoofed source IPs: the node keeps serving its members within the hardening values of ADR 0009 §2.5 f (S7 measured no bound on libp2p-quic 0.14.0 as released);
  - starting the node with `SSLKEYLOGFILE` set;
  - reading a mailbox without its key;
  - writing to a mailbox without permission;
  - draining the one-time prekeys above the limit: a requester past 10 per hour (burst 5) per target device, and all requesters past 200 per hour per target device, get the bundle without a one-time prekey, indistinguishable from an empty pool, and a requester over its limit does not use up the target's budget (§4.5);
  - handing out one one-time prekey twice, replaying a captured one-time prekey batch (to the same node after a key was consumed, or to another node), or retrying a batch that was already applied;
  - a bundle or a prekey batch written by a revoked key, a standby key, a key not in the `DeviceList`, or with the signature of another device or account;
  - a `DeviceList` of a higher version that lists a revoked key again, in either order of arrival;
  - a record, bundle or prekey batch over its size cap (refused before decoding), or with a lower or equal version;
  - "resurrecting" a revoked device through a merge.

### 7.4 CI (`just ci`; later GitHub Actions will run this same command)

1. `cargo fmt --check`
2. `cargo clippy -D warnings`
3. `cargo-deny` (AGPL-compatible licences, vulnerabilities, duplicate dependencies)
4. `reuse lint`
5. Architecture checks (§2.2)
6. Unit tests and compile tests (`trybuild`)
7. Short fuzzing
8. Integration
9. Coverage: ≥90% of lines in `crypto` and `core` (`cargo-llvm-cov`)
10. Build the Docker image
11. E2E against that image
12. Performance benchmark against the baseline
13. Check `flows.yaml`

**Reproducibility:** pinned `rust-toolchain.toml`, mandatory `Cargo.lock`, `--locked` in every build and base images pinned by digest.

**Publishing** (out of scope while there is no git): the image that passed the e2e tests is promoted by digest, with a cosign signature and an SBOM. It is never rebuilt.

## 8. Phases

**Phase 0: spikes and skeleton.** Spikes first; each one ends in a written recommendation and its code is throwaway.

| Spike | Question | If it fails |
|---|---|---|
| S1 | Does `libsignal-protocol` compile to `wasm32-unknown-unknown` and work in the browser? | The web is postponed; desktop is not affected. **Result (PS-001): PASS**, so the fail path is not taken. libsignal v0.105.4 compiles unpatched and runs PQXDH and the Double Ratchet on Node 22 and Chromium 155; the web stays in v1 behind the gates of ADR 0005 |
| S2 | Which libsignal API has `AccountEntropyPool` and `IdentityKeyPair` from bytes? Which Argon2 implementation does libsignal use? | They are derived with RustCrypto HKDF/Argon2, with review. **Result (PS-002): PASS.** `AccountEntropyPool` is in `libsignal-account-keys` and the identity is built from 32 HKDF bytes with public libsignal API (ADR 0001); libsignal's Argon2 is for PIN hashing with fixed weak parameters, so the password KDF uses RustCrypto `argon2` 0.5.3 directly (ADR 0002) |
| S3 | rust-libp2p: several `pnet` networks in one process, a single port or several? QUIC with `pnet`. WebTransport to the browser | Automatic ports within a range; TCP for private networks. **Result (PS-003):** one port per network; `pnet` only over TCP; no WebTransport server in rust-libp2p. Decision in ADR 0003: TCP with `pnet` and membership gate; QUIC with the same gate if the network's policy turns it on (user decision 2026-10-23, ADR 0003 §6 q1); WebRTC-direct in the browser |
| S4 | OpenMLS: audit status, storage API, binding the credential to the libsignal identity | Re-evaluated before Phase 6. **Result (PS-004): PASS WITH CONDITIONS** (ADR 0006). The protocol core had an independent audit, the providers and the binding did not; the upstream SQLite storage runs on SQLCipher; a 152-byte certificate signed by the identity key binds a per-device MLS key; conditions C1 to C6 before Phase 6 |
| S5 | Tools for Dioxus e2e tests on desktop and web | Playwright only on the web, with a manual smoke test on desktop. **Result (PS-005): PASS** (ADR 0007). Playwright on three engines for the web; WebdriverIO with `@wdio/dioxus-service` for a desktop smoke test, in a separate test crate; the plan B stays available |
| S6 | Hardware keychain: Secure Enclave, TPM and secret-service from Rust | Keychain without hardware, with a warning in the UI. **Result (PS-006): PASS WITH CONDITIONS** (ADR 0008). Proven on macOS hardware in Swift; the Rust binding was not run; Windows and Linux are designs; three explicit tiers; the macOS route (Swift shim or signed app) is an open user decision |
| S7 | Data plane: compare the custom protocol over rust-libp2p, iroh-blobs and HTTP/3 (quinn). Criterion: 1 GB file, ≥80% of iperf3 on LAN; with 50 ms and 1% loss, ≥2× the current UI on the same link and without stalls. Measured in the public network (QUIC), in a private network over TCP with `pnet` (it must meet the same criterion) and over QUIC with the membership gate, plus the measurements of ADR 0003 §5, including the cost of rejecting QUIC floods with and without spoofed source IPs. **Definitions (user decisions, 2026-10-23):** the current UI = one iperf3 TCP stream on the same link (3.2 Mbit/s at 50 ms and 1% loss); LAN = 1 Gbit/s; a stall = a gap of 5 s or more between received chunks; libp2p-quic gets BBR and Retry through a vendored, pinned patch while an upstream pull request is prepared, and nothing is sent upstream without the user's approval. The simplest one that passes wins | If none passes, the data plane design is revised before continuing. **Result (PS-007, ADR 0009): PASS WITH CONDITIONS.** Winner: our own block protocol over rust-libp2p streams. 1 Gbit LAN: 99% of iperf3 on QUIC and 99.8% on TCP with `pnet`. With 50 ms and 1% loss: QUIC 2.0 to 2.1× (marginal; with BBR 140 to 165×), iroh-blobs 1.6×, TCP with `pnet` 1.1× (misses); no stall (longest gap 1.9 s). The cost of rejecting QUIC floods is not bounded on libp2p-quic 0.14.0 as released, so the fail path applies to private networks: TCP with `pnet` stays the default (confirmed by the user on 2026-10-23, ADR 0003 §6 q2), QUIC is opt-in per network (user decision 2026-10-23, ADR 0003 §6 q1), and the private-network design is revised in ADR 0009 §2.4 (cards PS-181 to PS-185) |
| S8 | Can rust-libp2p join Amino, publish and read signed (public) and encrypted (private) rendezvous records with reasonable latency (<10 s p95)? | Plan B (Mainline DHT with pkarr) is brought forward. **Result (PS-008, ADR 0010): FAIL as worded**: Amino servers reject `PUT_VALUE` under custom keys. Joining and reads work (first result p95 at most 6.2 s; a full walk, which only publishing needs, p95 16.7 to 22.4 s). The mechanism is amended (§4.3.1 item 4: provider records for the public network, sealed IPNS records for private ones) and plan B is not brought forward |

**Skeleton.** One command brings up 2 nodes in Docker. Two CLI clients on different nodes:

1. create their identity;
2. publish their prekeys;
3. find each other through the DHT;
4. open a libsignal session;
5. send each other an encrypted payload through a swarm mailbox.

The e2e test checks that the payload arrives and that the node holds only ciphertext (canary).

**Phases after v1.** The order is the user's decision (2026-10-24, §1); the phase contents are plan content approved as a plan. Phase 1 is this spec's v1 (flows F01-F28, success criterion in §0). New flows of the later phases are numbered from F29. The earlier plan (DMs and small groups on libsignal and attachments in Phase 2, communities in Phase 3, calls, polls and stickers in Phase 4) is replaced by this one.

| Phase | Name | Content | Notes |
|---|---|---|---|
| 1 | v1 | Flows F01-F28: identity, devices, networks, swarms, the data plane (F25, 100 MB), governance, the bot flow F23 and the web client F24 | Leaves the seams listed below, as design and types only, with no feature code |
| 2 | 1:1 conversations with markdown | Text over libsignal and the swarm mailboxes; reply, edit, delete for everyone, Unicode emoji reactions; delivery state and outbox; a copy of each message to the user's other devices; unread state; read receipts and typing indicator (on by default, switchable, §1); link previews built by the sender (§1); the adapted sealed sender (hiding who sends to whom, §4.8); contacts, local search, drafts, local notifications; contact verification in the chat (F09 already exists). Markdown is a safe subset only (bold, italic, strikethrough, inline code, code blocks, headings 1 to 3, quotes, lists, links), parsed in Rust with a size cap, **no HTML at all**, and the parser is fuzzed | |
| 2, in parallel | Calls spike | Choice of the WebRTC stack (a webview with a transform compiled from `crates/crypto`, a native library with a frame cryptor, or a pure Rust stack), frame encryption with SFrame (RFC 9605) keyed from `crates/crypto`, the media relay design and the IP policy of the relay-only default (§1) | Its result is needed before Phase 4 starts; the security lead reviews the key schedule. It is a spike, so its code is throwaway |
| 3 | Attachments | **Images and small files:** re-encode in Rust, thumbnails, albums, a safe viewer (the file type is untrusted, nothing is opened or run automatically, no file name is used as a path). **Arbitrarily large files:** the admission check before upload (§1), streaming per-chunk encryption in which each data-plane block is both hash-verified and decrypted alone, a tree manifest so the message carries one root, resumable upload and download, quotas, a padding scheme for large objects, forwarding reuse and in-account deduplication (§1); streaming reads and writes on both sides, never the whole file in memory | No fixed size limit (§1). Retention is each node's choice (§1). Large-file tests run in the nightly job from a generated source. The padding step is a security-lead decision |
| 4 | Encrypted 1:1 calls | Voice, then video, then screen share; end-to-end encrypted (a libsignal key exchange and SFrame media encryption, as the calls spike confirms); relay-only by default (§1); call history and missed-call entries; call sounds with a licence that allows them | Needs the call ADR (§1) and the calls spike result first. Community calls wait for Phase 6 |
| 5 | Stickers | Pack format and the sticker image format, **static and animated from the start** (§1); library (saved, favourites, recent); sticker messages; a pack creation tool (convert, preview, publish); search by pack name | The image format is fixed by the ADR written in v1 (seam below) |
| 6 | Communities | OpenMLS, after ADR 0006 conditions C1 to C6; roles and the permission model; text channels; invitations and join requests; kick, ban and a moderation log; discovery; pins, threads and mentions; per-community notification settings; **community voice and video calls** (media keys from the MLS exporter, an SFU forwarding ciphertext); **public communities (plaintext, opt-in per community, §1)**; deduplication rule 4, for public-community content only (§1) | Public communities exist (§1) and are the lowest priority inside this phase. **Blocking gate:** no public-community card starts before the security-lead design review of §1 is approved |
| 7 | Polls | Create, vote, change a vote, close, expiry | Placement is the user's decision; the content is plan content. Plan note (not a user decision): votes are end-to-end encrypted in conversations and in private communities |
| 8 | Small groups on MLS | Group conversations on OpenMLS (§1), roster changes, group profile (name and picture), group calls, threads | Placement and the use of MLS are the user's decisions; the rest is plan content. Reuses the Phase 6 MLS work |

**Seams v1 leaves for the later phases** (design and types only; they exist so the later phases do not force a format change). Each becomes a card or a criterion on a v1 card:

1. **Message envelope.** A versioned payload envelope in `crates/proto` with a type tag that already has room for every record kind the later phases need (text, reply, edit, delete, reaction, receipt, typing, attachment descriptor, sticker reference, call signal, poll), under the size and validation rules of §4.5.
2. **Attachment descriptor and admission.** The shape of the small encrypted attachment descriptor (object id, manifest root, file key, size, name, media type, optional thumbnail) and the `admit` pre-flight of the node's quota API, with typed refusals for policy, quota and space (the node-side quota logic of §4.5, extended with reserve-before-write).
3. **Block size usable by a streaming AEAD.** The block and range settings of the data plane are chosen so that one block can be one independently decryptable chunk, with the object, the chunk index and a last-chunk flag bound in, and a hash tree can sit over the blocks.
4. **Call signalling path.** The live, non-stored, short-lived message path in `crates/net` is designed so that a call signal never needs an `AccountId` outside the encrypted payload.
5. **Sticker image format ADR.** One ADR fixes the sticker image format (transparency and animation), its limits and the decoder policy, apart from the profile-image rule of §3.1.

**Not yet placed in a phase** (each needs its own card; none blocks the phases above except push, which blocks a useful mobile client): web push and its native equivalents, the mobile client, a presence indicator (excluded from v1, §3.1), notification settings (levels, mute), a profile biography, node moderation tools (shared block lists, registration codes), a diagnostics session and further UI languages.

## 9. Risks and points to verify

- libsignal is not published on crates.io: it is used as a git dependency pinned by tag, its API changes without notice and Signal does not support external uses. That is why it is isolated in `crypto`.
- Custom constructions, although based on standard primitives, that require external review:
  - derivation of the identity from the seed;
  - combination of password and factor;
  - governance log;
  - binding between the MLS credential and the libsignal identity;
  - `DeviceList` merging;
  - the membership certificate gate of private networks, on every transport (ADR 0003);
  - the derivations of the hardware second factor (`pigeon.factor.*`, ADR 0008);
  - the sealed rendezvous record of private networks (ADR 0010).
- Sybil in the public network: the proof of work in the PeerId only makes the attack more expensive, it does not prevent it.
- The rendezvous point depends on the IPFS DHT (Amino) and on its standard bootstrap list. It is mitigated by the peer cache, the addresses in invitations, mDNS and the Mainline plan B (ADR 0010). No piece is ours and none is a single point of failure.
- The rendezvous records of the public network let anyone enumerate the reachable public nodes. This is accepted, because they are public by definition. Those of private networks cannot be enumerated by reading them, but the DHT servers that store a slot see the IPs that publish and read it (ADR 0010 O2, open).
- Full replication in small networks multiplies storage by N. Quotas limit it, and the partial replica is visible in the UI.
- Storage abuse in the public network: mitigated with quotas, write permissions and request limits.
- The identity is the same in all its networks, so whoever shares two networks with you can correlate them (accepted). A username published in several networks makes that link human-readable; publication is per network and off by default (§3.6.4, §4.8).
- Usernames: the 80-bit suffix of `name#SUFFIX` makes a deliberate full-handle collision impractical. The remaining risk is display: clients show the bare name when they see no duplicate, so an impersonator in a network where the real owner did not publish a handle appears as plain `alice`. Mitigations: every unverified account is labelled unverified, contacts are pinned by `AccountId`, links, QR codes and invitations carry the `AccountId`, and the safety number is the verification (§3.6.6-3.6.8). The bare name is not unique by design (§3.6.2).
- The web is less secure: the origin that serves the code could modify it. This is marked in the UI, and the recommendation is to serve a reproducible bundle from a trusted origin.
- Dioxus is less mature than React: compensated with our own components and with tests on the web version.
- With QUIC turned on, a private network lets anyone who scans the node see its PeerId in that network, stable even if it changes IP, and that it is libp2p, although not which network it is; the same port on TCP and UDP gives away a Pigeon private node. A network that does not accept this leaves QUIC turned off.
- Each incoming QUIC handshake costs asymmetric cryptography before the node can reject it, and libp2p-quic accepts all of them without validating the source address. libp2p's connection limits only act after that cost, and per-IP limits do not work against spoofed IPs. They are bounded by a per-source limit on QUIC Initials only (not on UDP packets in general: a member's own traffic would hit it) on the host and, once it exists, the address validation (Retry) that will be proposed to libp2p-quic. Until then, a flood with spoofed IPs is limited only by the host's global cap. That is why QUIC is off by default in private networks (default confirmed by the user on 2026-10-23, ADR 0003 §6 q2).
- A node that was disconnected when the `pnet` key was rotated cannot use TCP with `pnet`: it can only catch up over QUIC with admitted nodes or, with QUIC turned off, outside the network.
- If `SSLKEYLOGFILE` is set, libp2p's TLS stack writes the secrets of the QUIC sessions to disk. The node refuses to start if it is set.
- libp2p does not prevent two networks from listening on the same TCP port: the node's port registry prevents it.
- A wrong `pnet` key gives no recognizable error: the invitation carries the fingerprint of the key so that the node can say "wrong network key".
- The WebRTC-direct server of rust-libp2p is alpha (`libp2p-webrtc 0.10.0-alpha`) and depends on a line of webrtc-rs that upstream no longer recommends. The web version depends on the test with a real browser (PS-078).
- "Audited crypto" (§0) is true for libsignal. For OpenMLS only the protocol core was audited (SRLabs, report of March 2026, code up to the commit of 22 October 2025); the crypto provider, the storage provider and Pigeon's credential binding were not (ADR 0006 §2.5). Documents and the UI say so.
- Amino servers (go-libp2p-kad-dht) accept `PUT_VALUE` only under `/ipns` and `/pk` and limit an IPNS record to 10 240 bytes. The private rendezvous record is a sealed IPNS record; any member can overwrite a slot, and which identity and IP publish it is open (ADR 0010 §2.4). Nothing is known yet about our own records' replication or read latency on the real network; the test needs the user's approval.
- In private networks the default data plane (TCP with `pnet`) reaches only 1.1× a single TCP stream under 1% loss, below the 2× criterion, until several connections per peer or QUIC are measured and adopted (ADR 0009 §2.4, PS-185). The public-network pass (2.0 to 2.1×) is marginal.
- The desktop e2e driver (`wdio-dioxus-embedded-driver`) is an unauthenticated JavaScript-execution endpoint. It lives only in a separate test crate that cannot compile in release builds, and a guard keeps it out of product crates (ADR 0007 §2.3).
- The hardware second factor is bound to the device, not to the application: malware running as the same user on the same machine can ask the chip for it. Windows and Linux T0 are designs that were not run; the macOS route is an open user decision (ADR 0008 §2.5).

## 10. Immediate hygiene (outside the monorepo; user action)

- Rotate the npm token of `pigeon-swarm-crypto/.npmrc`.
- Delete `pigeon-node-claude/` (it contains a libp2p private key and the TURN secret in clear).
- Review the versioned `.env*` files in `pigeon-swarm-node`.
- Change the password of the test server, because it was shared in the chat.
- Inventory the current assets: the Blue Archive ones do not go into the monorepo.
