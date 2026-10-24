<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0004 — Allowed internal crate graph

- Status: **Accepted** once card PS-106 is Done (technical-director decision within spec §2.2; the
  one addition to the spec's text, `node -> platform`, is listed in section 5 for the decision log).
- Date: 2026-10-22 · amended 2026-10-23 by card PS-237 (section 6: the one crypto-library exception)
  · amended 2026-10-24 by card PS-302 (section 7: `pigeon-image`, decided, applied by the card that creates the crate)
- Author: TD-PS106 (technical-director) · Reviewer: code-reviewer
- Spec: `docs/architecture/v1-design.md` §2.1 (crates), §2.2 (dependency rules),
  §3.4.4 (memory hardening)
- Inputs: ADR 0001 §2.7 rule 11 (locked-allocation port in `crates/platform`, card PS-080);
  `crates/platform/src/hardening.rs` (`harden_process`, card PS-017); card PS-115 (`SystemClock`).
- Enforced by: `tools/guards/src/rules.rs` (`ALLOWED_EDGES`), checked by `just guards` in `just ci`.
  `tools/guards/tests/adr_graph.rs` fails when the table in section 3 and `ALLOWED_EDGES` differ.
  Section 6 is enforced by `tools/guards/src/transitive.rs` and `tools/guards/crypto-exceptions.txt`.

## 1. Context

Spec §2.2 fixes two chains, `crypto` ← `core` ← `sdk` ← {`client`, `cli`, `sdk-node`} and
`node` → {`proto`, `crypto`, `net`} (never `core` or `sdk`). It does not say where `proto`, `store`,
`net` and `platform` sit. `tools/guards/src/rules.rs` (PS-011) filled the gaps from §2.1 without an
ADR. Two cards now need edges that the guard rejects:

1. **`crypto -> platform`.** ADR 0001 rule 11: the heap buffers of `Seed`, `IdentityPrivateKey` and
   `HistoryKey` come from a locked-allocation port in `crates/platform` (PS-080), because only
   `platform` may hold platform `cfg` (`mlock`/`VirtualLock`, a no-op on wasm). `crypto` must call it
   and keeps no `unsafe` or platform call of its own.
2. **`node -> platform`.** The node holds secrets (its identity, mailbox keys) and must call
   `pigeon_platform::harden_process` at start-up (no core dumps, spec §3.4.4, PS-017).

A conflict comes with the first edge: card PS-115 plans a `SystemClock` **in `platform`** that
implements `pigeon_crypto::Clock`. That impl needs `platform -> crypto`, which with `crypto ->
platform` is a cycle. Cargo rejects a normal-dependency cycle but accepts one closed by a
dev-dependency, so the guard has to forbid it explicitly.

## 2. Decision

1. **`platform` is a leaf.** It depends on no internal crate. It holds the operating-system
   services the other layers consume: process hardening, the locked-allocation port, the clock, and
   later keychain, disk and transport adapters (§2.1). Being a leaf is what makes `crypto ->
   platform` safe: nothing below `crypto` can reach back up.
2. **`crypto -> platform` is allowed** (locked-allocation port, ADR 0001 rule 11). Only `crypto` may
   use cryptographic libraries (§2.2, `Rule::Crypto`), and that rule applies to `platform` too:
   `platform` allocates, locks and wipes bytes, it never derives, encrypts or signs.
3. **`node -> platform` is allowed** (process hardening, PS-017). `node` already reaches `platform`
   through `net`; the direct edge only lets it name `harden_process`. `node` still never reaches
   `core` or `sdk`, not even transitively.
4. **The clock conflict is resolved by moving the `Clock` trait into `platform`.** The port is a
   generic time source (`fn now(&self) -> SystemTime`, `Send + Sync`), not cryptography.
   `pigeon_platform::clock` defines the trait and the `SystemClock` adapter; `pigeon_crypto::clock`
   re-exports the trait (`pub use pigeon_platform::clock::Clock;`), so `pigeon_crypto::clock::Clock`
   and every existing signature (`generate_prekeys`, `Session::initiate`, `Session::accept`) stay
   valid and `crypto`'s private `epoch_millis` stays in `crypto`. `platform` never depends on
   `crypto`. What PS-115 has to do is listed in section 4.
5. **`core` stays free of direct I/O** (§2.1): its direct edges are `crypto` and `proto` only. With
   decision 2 it reaches `platform` transitively through `crypto`, which is harmless: Rust code can
   name only its direct dependencies, so `core` cannot call `platform`; it gets the clock through
   the `pigeon_crypto::clock::Clock` re-export and every adapter from `sdk`. `core` reaches neither
   `store` nor `net`, not even transitively.

Alternatives rejected for the clock:

- **`SystemClock` in `sdk`** (a newtype over a `platform` time function, implementing
  `pigeon_crypto::Clock`): `node` cannot depend on `sdk` (§2.2), so `node` would need a second copy
  of the adapter; and the wasm path (`js` `Date`) needs platform `cfg`, which only `platform` may
  have.
- **Trait stays in `crypto`, `crypto` implements it for `pigeon_platform::SystemClock`** (allowed by
  the orphan rule): it works, but then `platform` cannot ship the fixed-clock test double that PS-115
  asks for (a double in `platform` could not implement a `crypto` trait), and the adapter's impl
  would live outside the adapter crate.
- **A new leaf crate for the trait** (`pigeon-time`): §2.1 lists exactly eleven crates; one trait
  does not justify a twelfth.

## 3. Allowed edges

One row per allowed edge, read "row crate may depend on column crate". A crate with no edge has one
row with `—`. Every dependency kind counts (normal, build, dev) and any internal edge not listed
fails `just guards` (`Rule::Direction`). This table is parsed by `tools/guards/tests/adr_graph.rs`:
keep the format (backticked package names, three cells).

<!-- crate-graph:begin -->
| Crate | May depend on | Why (one line) |
|---|---|---|
| `pigeon-proto` | — | Leaf: wire types shared by node and client (§2.1); they must compile everywhere with no logic below them. |
| `pigeon-platform` | — | Leaf: operating-system services (hardening, locked memory, clock, keychain, disk); a leaf so `crypto -> platform` cannot close a cycle (decision 1). |
| `pigeon-crypto` | `pigeon-proto` | Encodes and verifies the signed records whose wire form `proto` defines. |
| `pigeon-crypto` | `pigeon-platform` | Locked-allocation port for secret buffers (ADR 0001 rule 11, PS-080) and the `Clock` trait it re-exports (decision 4). |
| `pigeon-store` | `pigeon-crypto` | Database key handling and record encryption go through the facade, never a crypto library (§2.2). |
| `pigeon-store` | `pigeon-proto` | Persists wire types as received (mailbox blobs, records). |
| `pigeon-store` | `pigeon-platform` | Disk location and per-platform backend (`SQLCipher` native, encrypted `IndexedDB` web, §2.1). |
| `pigeon-net` | `pigeon-crypto` | Authenticates peers and records with the identity keys behind the facade. |
| `pigeon-net` | `pigeon-proto` | Sends and receives the wire types. |
| `pigeon-net` | `pigeon-platform` | Per-platform transport (TCP/QUIC native, WebTransport browser, §2.1). |
| `pigeon-core` | `pigeon-crypto` | §2.2 chain `crypto` ← `core`: account, device and sync logic over the crypto facade. |
| `pigeon-core` | `pigeon-proto` | Builds and reads the wire types of its flows; I/O stays behind ports (§2.1). |
| `pigeon-sdk` | `pigeon-core` | §2.2 chain `core` ← `sdk`: the stable API over the domain logic. |
| `pigeon-sdk` | `pigeon-crypto` | Hands crypto types (`Clock`, keys' public halves) across the public API. |
| `pigeon-sdk` | `pigeon-proto` | Exposes wire-level identifiers in events. |
| `pigeon-sdk` | `pigeon-store` | Wires the storage adapter into `core`'s ports. |
| `pigeon-sdk` | `pigeon-net` | Wires the transport adapter into `core`'s ports. |
| `pigeon-sdk` | `pigeon-platform` | Wires platform adapters (clock, keychain) into `core`'s ports. |
| `pigeon-client` | `pigeon-sdk` | §2.2: the UI reaches everything through `sdk` and only translates types. |
| `pigeon-client` | `pigeon-platform` | Platform differences of the app (and `harden_process` on desktop) come from `platform`, never from `cfg` in the UI (§2.2). |
| `pigeon-cli` | `pigeon-sdk` | §2.2: headless client and bot runner over `sdk`. |
| `pigeon-cli` | `pigeon-platform` | Calls `harden_process` at start-up (spec §3.4.4) and uses platform adapters. |
| `pigeon-sdk-node` | `pigeon-sdk` | §2.2: the napi-rs binding only translates `sdk` types; no protocol logic. |
| `pigeon-node` | `pigeon-proto` | §2.2: the node speaks the wire types. |
| `pigeon-node` | `pigeon-crypto` | §2.2: verifies signatures and mailbox auth through the facade. |
| `pigeon-node` | `pigeon-net` | §2.2: libp2p transport and discovery. |
| `pigeon-node` | `pigeon-platform` | Calls `harden_process` at start-up (no core dumps, spec §3.4.4, PS-017). |
<!-- crate-graph:end -->

Properties the guard's unit tests (`rules.rs`) and fixtures prove:

- The graph is acyclic (every crate's closure excludes itself), including dev edges.
- `platform` and `proto` are leaves; nothing reaches `core` or `sdk` from below.
- `node`'s closure contains neither `core` nor `sdk`.
- `core` has no direct edge to `store`, `net` or `platform`, and its closure contains neither
  `store` nor `net`.
- Fixtures: `tools/guards/fixtures/edge-crypto-platform/` and `edge-node-platform/` pass with the
  new edges and fail with the old table; `bad-platform-edges/` (platform -> proto, a dev edge
  platform -> crypto that cargo accepts as a cycle, core -> platform) fails three times.

## 4. What card PS-115 (`SystemClock`) must do

1. Add `crates/platform/src/clock.rs` with the `Clock` trait moved from `crates/crypto/src/clock.rs`
   (same signature and docs) and `SystemClock` implementing it. Native: `SystemTime::now`, the only
   allowed call site, with a scoped `#[expect(clippy::disallowed_methods, reason = ...)]`
   (`crates/platform/clippy.toml` forbids `SystemTime::now`, so the lint does cover `platform`).
   It is `expect`, not `allow`: an unfulfilled expectation fails `clippy -D warnings`, so the
   attribute is its own negative control (it breaks the build if the lint ever stops firing, e.g.
   the `clippy.toml` entry is removed). Browser: `js` `Date` under `cfg(target_arch = "wasm32")`.
   `platform` gains no internal dependency.
2. Replace the trait definition in `crates/crypto/src/clock.rs` by
   `pub use pigeon_platform::clock::Clock;` and add `pigeon-platform` to `crates/crypto/Cargo.toml`.
   `epoch_millis` and `crypto`'s internal `FixedClock` stay where they are; update
   `crates/crypto/public_items.txt` for the re-export. These are `crates/crypto` paths: the card's
   paths must include them (or a crypto-engineer does that step), after PS-014 is Done.
3. Ship the fixed-clock test double in `platform` (it implements `platform`'s trait, so every
   caller can use it).
4. Never add `pigeon-crypto` to `crates/platform/Cargo.toml`, not even under `[dev-dependencies]`:
   `just guards` fails (fixture `bad-platform-edges`). Tests that need both live in `crypto`.
5. The PS-115 acceptance criterion "SystemClock implementing `pigeon_crypto::Clock`" holds through
   the re-export; the producer may reword it to "implementing `pigeon_platform::clock::Clock`,
   re-exported as `pigeon_crypto::clock::Clock`".

## 5. Consequences

- **Spec text.** §2.2 says `node` depends on `proto`, `crypto` and `net`. This ADR adds `platform`
  to that list; the prohibition (never `core` or `sdk`) is unchanged. Proposed decision-log entry:
  "§2.2: `node` may also depend on `platform` (process hardening), ADR 0004." The producer applies it
  (spec edits are outside this card).
- **Wiring is not done here.** No crate calls `harden_process` yet; `node`, `cli` and `client` each
  need a start-up call (follow-up cards). Whichever of PS-115 and PS-080 lands first adds
  `pigeon-platform` to `crates/crypto/Cargo.toml`; this card only allows the edge.
- **Changing this table** needs a technical-director review and an amendment of this ADR; the
  sync test makes a change in only one of the two places fail.

## 6. Cryptographic toolkits below other crates (amendment, card PS-237)

**Context.** Spec §2.2 and this ADR say only `crypto` depends on cryptographic libraries. The guard
checked only direct dependencies (`Rule::Crypto`, `CRYPTO_PATTERNS`), and it names `rusqlite` as not
cryptographic. The code review of PS-021 found the gap: `crates/store` enables the `rusqlite` feature
`bundled-sqlcipher-vendored-openssl`, which makes `libsqlite3-sys` depend on `openssl-sys` and
`openssl-src` (`Cargo.lock`: `rusqlite` -> `libsqlite3-sys` -> `openssl-sys` -> `openssl-src`). A
wrapper crate could add the same kind of dependency below any other crate and no rule would notice.
The same walk shows that the `libp2p` facade (spec §2.2, `CRYPTO_PATTERNS`) brings `ring` (through
`libp2p-noise` -> `snow`, and `libp2p-quic`) and `aws-lc-rs` / `aws-lc-sys` (through `libp2p-quic` ->
`quinn-proto`) below `pigeon-node` and `pigeon-sdk`.

**Decision.**

1. **Two groups of exceptions, nothing else.** The only cryptographic libraries allowed in the
   dependency closure of a crate other than `pigeon-crypto` are:
   - **OpenSSL, as built by `openssl-src` and linked by `openssl-sys`, below `rusqlite` with the feature
     `bundled-sqlcipher-vendored-openssl`, enabled by `pigeon-store` alone.** The reason is SQLCipher
     page encryption: the encrypted database (spec §3.4, ADR 0006 §2.3) is SQLCipher, and SQLCipher
     needs a crypto provider; the vendored build keeps it reproducible and independent of a system
     OpenSSL. It is the encryption of pages at rest, not a protocol primitive of Pigeon Swarm.
   - **The `libp2p` transport toolkits, `ring` and `aws-lc-rs` / `aws-lc-sys`, below the `libp2p` facade of
     `pigeon-node` and `pigeon-sdk`.** This records, under the existing facade rule, what `libp2p` pulls
     in for Noise and QUIC/TLS. `ring` is not pure Rust (it has a C and assembly core) and `aws-lc` is a
     native C library; both are listed, not waved through. They reach `node` and `sdk` only: `cli` gets
     them through `sdk`, and the walk does not enter another member. Removing `aws-lc` from the tree is
     the follow-up PS-281.
2. **Store code never calls OpenSSL directly.** No crate named `openssl*` (or any other entry of
   `CRYPTO_PATTERNS`) is a direct dependency of `pigeon-store` or of any crate but `pigeon-crypto`
   (`Rule::Crypto`, unchanged), so no store source can name `openssl` or `openssl_sys`; and the workspace
   lint `unsafe_code = "forbid"` blocks hand-written FFI to libcrypto. The database key reaches
   SQLCipher only through `pigeon-crypto` (`DatabaseKey::with_sqlcipher_key_statement`, ADR 0002), as a
   `PRAGMA key` statement.
3. **The closure is checked, not only the direct dependencies.** `Rule::TransitiveCrypto` walks the
   resolved graph of `Cargo.lock` from every workspace member except `pigeon-crypto` (never into
   another member, which is walked on its own) and refuses a package of `TRANSITIVE_CRYPTO_PATTERNS`,
   reporting the path that reaches it: `openssl*`, `boring*`, `aws-lc*`, `ring`, `wolfssl*`, `mbedtls*`,
   `botan*`, `nettle*`, `gnutls*`, `bssl*`, `s2n-tls*`, `pqcrypto*`, `oqs*`, `secp256k1-sys`, `blst`,
   `native-tls`, `libsodium-sys*`, `sodiumoxide`. Each is also in `CRYPTO_PATTERNS` (a test checks
   it). The RustCrypto crates and the Rust TLS and Noise stacks (`sha2`, `rustls`, `snow`, …) are not on
   the list: the facade rule accepts them and they are not a second native implementation.
4. **The allow-list is explicit**, `tools/guards/crypto-exceptions.txt`, one line per member, gateway
   and feature: `pigeon-store` / `rusqlite` / `bundled-sqlcipher-vendored-openssl` (`openssl-src`,
   `openssl-sys`), and `pigeon-node` and `pigeon-sdk` / `libp2p` / `noise` (`ring`) and `quic`
   (`aws-lc-rs`, `aws-lc-sys`). An entry excuses its packages only below its **gateway**, the crates.io
   package that the member's own lock entry names (a git or path package with the same name is not the
   gateway); the same packages reached any other way are reported. Several entries may share a gateway
   (two members on `libp2p`): a package is excused when any entry of a gateway on its path lists it.
   The lock is unified over the whole workspace, so it cannot say which crate enabled a feature; a
   second check closes that: a member with no entry of its own for a gateway and feature that enables
   the feature on the gateway, in a dependency entry or in its `[features]` table (`<key>/<feature>` and
   `<key>?/<feature>`), is a violation. A malformed entry, an entry for a crate, dependency, feature
   or package the workspace does not have, a feature the member enables only as a dev or build
   dependency, a gateway that is not a crates.io package, a package not reached below the gateway from
   the entry's own member (a stale entry) or a duplicate stops the guard with an error (exit 2), never
   a pass. A missing file is an empty list.

**Consequences.**

- Adding a native toolkit anywhere but under `pigeon-crypto` fails `just guards` until an ADR
  amendment adds an entry, reviewed by security-lead.
- `Cargo.lock` is feature-unified: `pigeon-node` lists `rusqlite` (feature `bundled`) directly, and
  today the lock shows OpenSSL below it too, because `store` enables SQLCipher in the same workspace.
  `cargo build --workspace` therefore builds one `libsqlite3-sys` with SQLCipher for both crates, while
  `cargo build -p pigeon-node` does not. This is the "accident to pin" of ADR 0006 §2.3; the guard
  does not decide it (follow-up PS-280). Features enabled per member through another dependency's
  features (PS-278) and the `links` key of the native crates (PS-279) are follow-ups as well.
- Cost of the check: it reads `Cargo.lock` only (no registry access), so it runs offline on the
  hand-written fixtures.

**Source.** Review finding of PS-021 (code-reviewer) and security review SL-R-PS237; `Cargo.lock` of
the workspace on 2026-10-23 (`libsqlite3-sys` 0.38.2 depends on `openssl-sys` 0.9.117, which depends
on `openssl-src` 300.6.1+3.6.3; `libp2p-quic` depends on `ring` 0.17.14 and, through `quinn-proto`,
on `aws-lc-rs` 1.18.2); `crates/store/Cargo.toml` (feature on `rusqlite` 0.40.2); fixtures
`tools/guards/fixtures/pass-store-sqlcipher`, `pass-two-members-one-gateway`, `bad-transitive-*`,
`bad-crypto-exceptions/` and `adversarial/git-gateway-name`.

## 7. Pending amendment: the image codec crate `pigeon-image` (card PS-302, ADR 0017 section 2.8)

**Decision (ADR 0017, proposed until the security-lead approves it).** A new leaf crate `pigeon-image`
(`crates/image`): a pure-Rust image codec that depends on no internal crate. Its only dependant is `pigeon-core`
(one new edge, `core -> image`); `core` re-exports what `sdk` must name, as it does for `Clock`. `node`, `store`,
`net`, `crypto`, `proto` and `platform` never reach it, so the node carries no codec. The reasons, and why not
`core`, `platform` or `sdk`, are in ADR 0017 section 2.8.

**Why it is not in the section 3 table yet.** The table and `ALLOWED_EDGES` must change in the same pass
(`tools/guards/tests/adr_graph.rs`), and `just guards` runs with `--require-all-members` (`justfile`), which fails
with `Rule::Membership` for a listed crate that is not a workspace member. Writing the rows now would turn `just ci`
red for every card until `crates/image` exists, and that needs the root `Cargo.toml` and `Cargo.lock`. The rows below
are therefore **not** between the `crate-graph` markers; the card that creates the crate moves them there.

| Crate | May depend on | Why (one line) |
|---|---|---|
| `pigeon-image` | — | Leaf: pure-Rust image codec (WebP, PNG, JPEG decode; WebP and PNG encode); limits come in as parameters, so it needs no wire type, no crypto and no platform call (ADR 0017 section 2.8). |
| `pigeon-core` | `pigeon-image` | Builds and validates the pictures of `Profile` and link previews; re-exports `DisplayPng` for `sdk` (ADR 0017 sections 2.4 to 2.6). |

**What the card that creates the crate changes, together** (the checklist was derived by applying the two rows in a
scratch copy of `tools/guards` and running its tests: ADR 0017 section 7, probe 4):

1. Root `Cargo.toml` (member `crates/image`, `pigeon-image` in `[workspace.dependencies]`), `Cargo.lock`, the
   crate skeleton, `crates/core/Cargo.toml` (the edge).
2. This ADR: the two rows into section 3 (between the markers); the properties list of section 3 gains "`image` is a
   leaf and only `core` has an edge to it; no other crate's closure contains it, `node`'s in particular"; this
   section 7 becomes a note "applied by card PS-xxx". Section 1 and the intro lines say eleven crates: they say twelve.
3. `tools/guards/src/rules.rs`: `ALLOWED_EDGES` (`("pigeon-image", &[])` and `pigeon-image` in `core`'s list; update
   the doc comment above it); the test `graph_covers_spec_2_1_crates_and_names_only_known_ones` (11 becomes 12);
   a new unit test that `image` has no edges, that `core` is its only direct dependant and that the closures of
   `crypto`, `store`, `net`, `node`, `platform` and `proto` do not contain it.
4. `tools/guards/tests/fixtures.rs`: `pass_fixture_keeps_every_rule` (members 11 becomes 12; the `pass` fixture gains
   `crates/image` and the `core -> image` edge) and `require_all_members_flags_missing_crates` (7 becomes 8).
5. Negative controls, each a fixture listed in `fixtures.rs` (and the first also in `ADDED_EDGES` of
   `tests/edges.rs`, which checks fixtures in both directions): `edge-core-image` passes; `bad-image-edges` fails
   with `direction` for `node -> image`, `image -> platform`, `image -> proto` and a dev-dependency `image -> core`
   (a cycle cargo accepts, like `bad-platform-edges`).
6. The new rule of ADR 0017 section 4 (codec crates only as direct dependencies of `pigeon-image`, matched on the
   real package so a renamed dependency does not escape), with a fixture where `core` depends on `png` directly and an
   adversarial fixture with `package = "png"` under another name.
7. `deny.toml`: the exact skip `miniz_oxide@=0.8.9` (ADR 0017 section 4), copied to `tools/guards/deny.toml` if
   `just deny` requires it; spec §2.1 and §2.2 (the producer).
