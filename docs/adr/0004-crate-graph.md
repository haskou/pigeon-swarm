<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0004 — Allowed internal crate graph

- Status: **Accepted** (2026-10-29). The technical-director decision within spec §2.2; its one addition to the
  spec's text, `node -> platform`, is in spec §2.2 (section 5).
- History: the decision log of section 12.
- Date: 2026-10-22
- Author: TD-PS106 (technical-director) · Reviewer: code-reviewer
- Spec: `docs/architecture/v1-design.md` §2.1 (crates), §2.2 (dependency rules),
  §3.4.4 (memory hardening)
- Inputs: spec §3.13.5 rule 11 (locked-allocation port in `crates/platform`, card PS-080);
  `crates/platform/src/hardening.rs` (`harden_process`, card PS-017); card PS-115 (`SystemClock`).
- Enforced by: `tools/guards/src/rules.rs` (`ALLOWED_EDGES`), checked by `just guards` in `just ci`.
  `tools/guards/tests/adr_graph.rs` fails when the table in section 3 and `ALLOWED_EDGES` differ.
  Section 6 is enforced by `tools/guards/src/transitive.rs` and `tools/guards/crypto-exceptions.txt`;
  section 7 by `Rule::CodecDependency` (`tools/guards/src/deps.rs`, `rules::CODEC_PATTERNS`);
  section 8 by `Rule::ClippyBans` (`tools/guards/src/clippybans.rs`, the list `tools/guards/clippy-bans.toml` and
  the pin table in `tools/guards/src/lockfile/pins.rs`).
  Section 9 by `rules::DEV_ONLY_EDGES` and `Rule::Direction` (`tools/guards/src/deps.rs`); `tests/adr_graph.rs`
  fails when the section 9 table and `DEV_ONLY_EDGES` differ.
  Section 11 by `Rule::UnsafeLeaf` (`tools/guards/src/unsafeleaf.rs`, `rules::WIN32_CRATE`, `WIN32_SYS_FEATURES`,
  `WIN32_EXTRA_LINTS`) and, for the single dependent, `Rule::Direction` over `ALLOWED_EDGES`; the compiler holds
  the rest (rustc error E0453).
  Section 10 is a record of decisions, not a rule that code checks: review holds it (the guard guide, "Attacker
  class", and the review guide, "Escape versus residual").

## 1. Context

Spec §2.2 fixes two chains, `crypto` ← `core` ← `sdk` ← {`client`, `cli`, `sdk-node`} and
`node` → {`proto`, `crypto`, `net`} (never `core` or `sdk`). It does not say where `proto`, `store`,
`net` and `platform` sit; this ADR fixes the whole graph (section 3). Two edges go beyond the spec's
chains:

1. **`crypto -> platform`.** spec §3.13.5 rule 11: the heap buffers of `Seed`, `IdentityPrivateKey` and
   `HistoryKey` come from a locked-allocation port in `crates/platform` (PS-080), because only
   `platform` may hold platform `cfg` (`mlock`/`VirtualLock`, a no-op on wasm). `crypto` must call it
   and keeps no `unsafe` or platform call of its own.
2. **`node -> platform`.** The node holds secrets (its identity, mailbox keys) and must call
   `pigeon_platform::harden_process` at start-up (no core dumps, spec §3.4.4, PS-017).

A conflict comes with the first edge: a `SystemClock` **in `platform`** that implements a `Clock`
trait of `crypto` needs `platform -> crypto`, which with `crypto ->
platform` is a cycle. Cargo rejects a normal-dependency cycle but accepts one closed by a
dev-dependency, so the guard has to forbid it explicitly.

## 2. Decision

1. **`platform` is a leaf.** Its only internal dependency is the Win32 leaf `pigeon-win32` (section 11), which
   depends on no internal crate. It holds the operating-system
   services the other layers consume: process hardening, the locked-allocation port, the clock, and
   later keychain, disk and transport adapters (§2.1). Being a leaf is what makes `crypto ->
   platform` safe: nothing below `crypto` can reach back up.
2. **`crypto -> platform` is allowed** (locked-allocation port, spec §3.13.5 rule 11). Only `crypto` may
   use cryptographic libraries (§2.2, `Rule::Crypto`), and that rule applies to `platform` too:
   `platform` allocates, locks and wipes bytes, it never derives, encrypts or signs.
3. **`node -> platform` is allowed** (process hardening, PS-017). `node` already reaches `platform`
   through `net`; the direct edge only lets it name `harden_process`. `node` still never reaches
   `core` or `sdk`, not even transitively.
4. **The clock conflict is resolved by moving the `Clock` trait into `platform`.** The port is a
   generic time source (`fn now(&self) -> SystemTime`, `Send + Sync`), not cryptography.
   `pigeon_platform::clock` defines the trait and the `SystemClock` adapter; `pigeon_crypto::clock`
   re-exports the trait (`pub use pigeon_platform::clock::Clock;`), so `pigeon_crypto::clock::Clock`
   and every existing signature (`generate_prekeys_with_registration_id`) stay
   valid (`Session::initiate_with_registration_id` and `Session::accept` went with PS-438: every session is device-bound) and `crypto`'s private `epoch_millis` stays in `crypto`. `platform` never depends on
   `crypto`. Section 4 states where each part lives.
5. **`core` stays free of direct I/O** (§2.1): its direct edges are `crypto`, `proto` and the
   pure codec leaf `image` (section 7; no I/O, no platform call). With decision 2 it reaches `platform` transitively through `crypto`, which is harmless: Rust code can
   name only its direct dependencies, so `core` cannot call `platform`; it gets the clock through
   the `pigeon_crypto::clock::Clock` re-export and every adapter from `sdk`. `core` reaches neither
   `store` nor `net`, not even transitively.

Alternatives rejected for the clock:

- **`SystemClock` in `sdk`**: `node` cannot depend on `sdk` (§2.2), and the wasm path needs platform `cfg`, which only `platform` may have.
- **Trait stays in `crypto`, implemented for `pigeon_platform::SystemClock`**: `platform` could not ship the fixed-clock double (it cannot implement a `crypto` trait).
- **A new leaf crate for the trait** (`pigeon-time`): one trait does not justify a crate of its own (section 7's codec does).

## 3. Allowed edges

One row per allowed edge, read "row crate may depend on column crate". A crate with no edge has one
row with `—`. Every dependency kind counts (normal, build, dev) and any internal edge not listed
fails `just guards` (`Rule::Direction`). This table is parsed by `tools/guards/tests/adr_graph.rs`:
keep the format (backticked package names, three cells).

<!-- crate-graph:begin -->
| Crate | May depend on | Why (one line) |
|---|---|---|
| `pigeon-proto` | — | Leaf: wire types shared by node and client (§2.1); they must compile everywhere with no logic below them. |
| `pigeon-platform` | `pigeon-win32` | Wraps the Win32 `unsafe` calls (owner-only check, console input, dump control, memory probe, durable rename) in its own ports; the only dependent of the Win32 leaf (section 11). |
| `pigeon-win32` | — | Leaf: the one crate with `unsafe_code = "deny"`, every Win32 call behind a safe typed function; depends on no internal crate (section 11). |
| `pigeon-image` | — | Leaf: pure-Rust image codec (WebP, PNG, JPEG decode; WebP and PNG encode); limits come in as parameters, so it needs no wire type, no crypto and no platform call (ADR 0017 section 2.8). |
| `pigeon-crypto` | `pigeon-proto` | Encodes and verifies the signed records whose wire form `proto` defines. |
| `pigeon-crypto` | `pigeon-platform` | Locked-allocation port for secret buffers (spec §3.13.5 rule 11, PS-080) and the `Clock` trait it re-exports (decision 4). |
| `pigeon-store` | `pigeon-crypto` | Database key handling and record encryption go through the facade, never a crypto library (§2.2). |
| `pigeon-store` | `pigeon-proto` | Persists wire types as received (mailbox blobs, records). |
| `pigeon-store` | `pigeon-platform` | Disk location and per-platform backend (`SQLCipher` native, encrypted `IndexedDB` web, §2.1). |
| `pigeon-net` | `pigeon-crypto` | Authenticates peers and records with the identity keys behind the facade. |
| `pigeon-net` | `pigeon-proto` | Sends and receives the wire types. |
| `pigeon-net` | `pigeon-platform` | Per-platform transport (TCP/QUIC native, WebTransport browser, §2.1). |
| `pigeon-core` | `pigeon-crypto` | §2.2 chain `crypto` ← `core`: account, device and sync logic over the crypto facade. |
| `pigeon-core` | `pigeon-proto` | Builds and reads the wire types of its flows; I/O stays behind ports (§2.1). |
| `pigeon-core` | `pigeon-image` | Builds and validates the pictures of `Profile` and link previews; re-exports `DisplayPng` for `sdk` (ADR 0017 sections 2.4 to 2.6). |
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
- `proto` is a leaf and `platform` is a leaf of the product graph apart from its one edge to `win32`, which is a
  leaf; nothing reaches `core` or `sdk` from below.
- `win32` is a leaf and only `platform` has an edge to it; `crypto`, `store`, `net`, `node`, `sdk`, `client` and `cli`
  reach it through `platform` and cannot name it (section 11).
- `node`'s closure contains neither `core` nor `sdk`.
- `core` has no direct edge to `store`, `net` or `platform`, and its closure contains neither
  `store` nor `net`.
- `image` is a leaf and only `core` has an edge to it; no other crate's closure contains it except `sdk`'s
  (through `core`), and `node`'s in particular does not: a node carries no codec (section 7).
- Fixtures: `tools/guards/fixtures/edge-crypto-platform/` and `edge-node-platform/` pass with the
  new edges and fail with the old table; `bad-platform-edges/` (platform -> proto, a dev edge
  platform -> crypto that cargo accepts as a cycle, core -> platform) fails three times;
  `edge-core-image/` passes with `core -> image` and `bad-image-edges/` (node -> image, image -> platform,
  image -> proto, a dev edge image -> core that cargo accepts as a cycle) fails four times.
  `edge-platform-win32/` passes with `platform -> win32` and `bad-win32-edges/` (crypto -> win32, cli -> win32, a dev
  edge win32 -> platform that cargo accepts as a cycle, win32 -> proto) fails four times.

## 4. What card PS-115 (`SystemClock`) must do

Where each part of decision 4 lives (applied by card PS-115):

1. `crates/platform/src/clock.rs` holds the `Clock` trait, moved from `crates/crypto/src/clock.rs`
   (same signature and docs), and `SystemClock` implementing it. Native: `SystemTime::now`, the only
   allowed call site, with a scoped `#[expect(clippy::disallowed_methods, reason = ...)]`
   (`crates/platform/clippy.toml` forbids `SystemTime::now`, so the lint does cover `platform`).
   It is `expect`, not `allow`: an unfulfilled expectation fails `clippy -D warnings`, so the
   attribute is its own negative control (it breaks the build if the lint ever stops firing, e.g.
   the `clippy.toml` entry is removed). Browser: `js` `Date` under `cfg(target_arch = "wasm32")`.
   `platform` gains no internal dependency.
2. `crates/crypto/src/clock.rs` holds `pub use pigeon_platform::clock::Clock;` in place of the trait, and
   `crates/crypto/Cargo.toml` depends on `pigeon-platform`. `epoch_millis` and `crypto`'s internal `FixedClock`
   stay in `crypto`; `crates/crypto/public_items.txt` lists the re-export.
3. The fixed-clock test double lives in `platform` (it implements `platform`'s trait, so every
   caller can use it).
4. Never add `pigeon-crypto` to `crates/platform/Cargo.toml`, not even under `[dev-dependencies]`:
   `just guards` fails (fixture `bad-platform-edges`). Tests that need both live in `crypto`.

## 5. Consequences

- **Spec text.** Spec §2.2 lets `node` also depend on `platform` (process hardening, this ADR); the
  prohibition (never `core` or `sdk`) is unchanged.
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
`quinn-proto`) below `pigeon-node`, `pigeon-sdk` and `pigeon-net`.

**Decision.**

1. **Two groups of exceptions, nothing else.** The only cryptographic libraries allowed in the
   dependency closure of a crate other than `pigeon-crypto` are:
   - **OpenSSL, as built by `openssl-src` and linked by `openssl-sys`, below `rusqlite` with the feature
     `bundled-sqlcipher-vendored-openssl`, enabled by `pigeon-store` alone.** The reason is SQLCipher
     page encryption: the encrypted database (spec §3.4, ADR 0006 §2.3) is SQLCipher, and SQLCipher
     needs a crypto provider; the vendored build keeps it reproducible and independent of a system
     OpenSSL. It is the encryption of pages at rest, not a protocol primitive of Pigeon Swarm.
   - **The `libp2p` transport toolkits, `ring` and `aws-lc-rs` / `aws-lc-sys`, below the `libp2p` facade of
     `pigeon-node`, `pigeon-sdk` and `pigeon-net`.** This records, under the existing facade rule, what `libp2p` pulls
     in for Noise and QUIC/TLS. `ring` is not pure Rust (it has a C and assembly core) and `aws-lc` is a
     native C library; both are listed, not waved through. They reach `node`, `sdk` and `net` only: `cli` gets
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
   `openssl-sys`), and `pigeon-node`, `pigeon-sdk` and `pigeon-net` / `libp2p` / `noise` (`ring`) and `quic`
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
  features and the `links` key of the native crates are follow-ups as well (PS-282).
- Cost of the check: it reads `Cargo.lock` only (no registry access), so it runs offline on the
  hand-written fixtures.

**Source.** Review finding of PS-021 (code-reviewer) and security review SL-R-PS237; `Cargo.lock` of
the workspace on 2026-10-23 (`libsqlite3-sys` 0.38.2 depends on `openssl-sys` 0.9.117, which depends
on `openssl-src` 300.6.1+3.6.3; `libp2p-quic` depends on `ring` 0.17.14 and, through `quinn-proto`,
on `aws-lc-rs` 1.18.2); `crates/store/Cargo.toml` (feature on `rusqlite` 0.40.2); fixtures
`tools/guards/fixtures/pass-store-sqlcipher`, `pass-two-members-one-gateway`, `bad-transitive-*`,
`bad-crypto-exceptions/` and `adversarial/git-gateway-name`.

## 7. The image codec crate `pigeon-image` (card PS-302, ADR 0017 section 2.8; applied by card PS-354)

**Decision (ADR 0017, accepted on the security-lead approval SL-R2-PS302 of card PS-302; its encoder choice, ADR
0017 section 2.3, stays proposed until card PS-355).** A new leaf crate `pigeon-image`
(`crates/image`): a pure-Rust image codec that depends on no internal crate. Its only dependant is `pigeon-core`
(one new edge, `core -> image`); `core` re-exports what `sdk` must name, as it does for `Clock`. `node`, `store`,
`net`, `crypto`, `proto` and `platform` never reach it, so the node carries no codec. The reasons, and why not
`core`, `platform` or `sdk`, are in ADR 0017 section 2.8. The two rows are in the section 3 table.

**What holds the crate** (card PS-354, the checklist of ADR 0017 section 7, probe 4):

1. Root `Cargo.toml` (member `crates/image`, `pigeon-image` in `[workspace.dependencies]`), `Cargo.lock` (the new
   package and the `core` dependency line only), the crate (`crates/image`: a crate doc, `missing_docs`
   denied) and the edge in `crates/core/Cargo.toml`.
2. The two rows in section 3, the properties list, section 1 and the intro lines (this file).
3. `tools/guards/src/rules.rs`: `ALLOWED_EDGES`, the crate-count test, and the unit tests
   `image_is_a_leaf_that_only_core_depends_on` and `codec_patterns_match_the_adr_0017_list_and_spare_others`.
4. `tools/guards/tests/fixtures.rs`: the `pass` fixture (`core -> image`, and `png` in the image crate as
   the positive control of the codec rule) and `require_all_members_flags_missing_crates`.
5. Negative controls: `edge-core-image` passes (listed in `ADDED_EDGES` of `tests/edges.rs`, which checks fixtures
   in both directions); `bad-image-edges` fails with `direction` four times.
6. The codec rule `Rule::CodecDependency` (`codec-dependency`): `CODEC_PATTERNS` (`image-webp`, `zenwebp`,
   `webpkit`, `png`, `zune-*`, `jpeg-*`, `flate2`, `miniz_oxide`, `image`, `webp`, `libwebp*`, `turbojpeg*`,
   `webp-animation`, `mozjpeg*`, `lodepng`, `png-*`, `webp-sys`, `gif`, `qoi`, `tiff`, `bmp`, `ravif`, `rav1e`,
   `avif-*`, `libavif*`, `dav1d*`, `libheif*`, `jpegxl*`, `oxipng`, `pngquant`: the 30 of `tools/guards/src/rules.rs`,
   the same list as ADR 0017 section 4; a trailing `*` matches any suffix, any other entry is the whole package
   name) are refused as direct dependencies of every crate but `pigeon-image`, in every dependency kind, matched on
   the real package. Fixtures: `bad-codec-dependency` (`core` on `png`, `node` on `image-webp` as a dev
   dependency, `store` on `flate2` as a build dependency, and the image crate holding three codecs without a report)
   and the adversarial `renamed-codec-package` (`package = "png"` under the alias `picture`,
   `[dependencies.thumb] package = "zune-jpeg"`, and the renamed workspace key `decoder` for `image-webp`).
7. `deny.toml`: the skip `miniz_oxide@=0.8.9` (ADR 0017 section 4) is needed only once
   `png` is in the tree, because `png` 0.18.1 depends on `miniz_oxide` 0.8.9 and `flate2` on 0.9.1; a skip for a
   package that is not in the lock fails `just deny` (`-D unmatched-skip`). The card that adds `png` to
   `crates/image/Cargo.toml` (ADR 0017 F2) adds the skip, with its parent named, in the same pass. Spec §2.1 and
   §2.2 carry the `image` crate.

## 8. Adding a crate, and the clippy ban list every member carries (card PS-748)

Clippy reads the nearest `clippy.toml` only, so a crate that has no file of its own falls back to the root file
and is not subject to any ban. The ban list is therefore one file, `tools/guards/clippy-bans.toml` (one `[[ban]]`
per path: `kind`, `package`, `reason`, `source`), and each member's `clippy.toml` repeats the entries that reach it:
those whose package (and version prefix) is in the member's resolved closure in `Cargo.lock`, above a marker line;
entries only that crate may carry go below the marker. `Rule::ClippyBans` fails on a missing, changed, extra or
reordered shared entry, on `allow-invalid`, on a missing root key or marker, on a member without its own file, on a
`.clippy.toml`, on `CLIPPY_CONF_DIR` in a build file (see below), on a list entry that is a type alias (kind `type-alias`), starts
with a Cargo rename key or names an unlocked package, and on a locked version of a pinned package that is not in
`REVIEWED_PINS` (`tools/guards/src/lockfile/pins.rs`; spec §3.12.7 condition 10). What the text cannot show,
that clippy resolves a path, is `tools/guards/tests/clippy_bans.rs`: clippy runs on
`tools/guards/fixtures/clippy-bans/` (one planted use per entry, a build script and the never-spelled targets), each
entry is reported exactly once, and on the repository, where every "does not refer to a reachable ..." warning must
be a `[[unreachable]]` row of the list because `-D warnings` exits 0 on it.

`CLIPPY_CONF_DIR` is a closed list of exact lines, not a search for exports (PS-789). Clippy reads it from the environment,
so a value from a shell, a setup script or a build file would lint a run against another `clippy.toml` and drop the
ban list. Per file, one line that names it is allowed, compared after trimming spaces, tabs and carriage returns:
`unexport CLIPPY_CONF_DIR` in the `justfile`, and the line is required. Any other line that names the variable fails,
a comment and the same line in another file included.
The rule reads the `justfile`, `dev`, both `Dockerfile`s, `.env`, `.envrc`, `Makefile`, every file of `.cargo/` and
`.config/`, and every non-Rust file under `tools/` except the directories `fixtures`, `target` and `node_modules`.
`tools/dev/clippy-conf-dir-selftest.sh`, which has to spell the variable to prove the line takes effect, is the one
other file allowed to: it is accepted only while the SHA-256 of its bytes is the reviewed digest in
`tools/guards/src/clippybans/member/conf_dir.rs`, so an edit, or a copy at another path, fails until the digest is
changed in a reviewed change. The behaviour (every clippy stage and recipe runs without the variable) is shown by
`tools/dev/clippy-conf-dir-selftest.sh` with a fake `cargo`, over every justfile recipe that runs clippy (the card-tier
ones included; a new recipe that starts clippy is counted there). The nested
`cargo clippy` runs of Rust tests remove the variable from the child environment
(`crates/crypto/tests/clippy_disallowed.rs`, `tools/guards/tests/clippy_bans.rs`, `tools/guards/tests/workspace_lints.rs`,
each with a test over `Command::get_envs`). A name built by concatenation or indirection is not found by the text;
the self-test is the only proof for the entries it knows.

Adding a crate is, in order:

1. The member in the root `Cargo.toml` (`[workspace]` and `[workspace.dependencies]`) and its `Cargo.lock` lines.
2. The rows in section 3 and `ALLOWED_EDGES` in `tools/guards/src/rules.rs`, with the crate-count and fixture tests
   (`tools/guards/tests/fixtures.rs`, `tests/edges.rs`).
3. The crate's `clippy.toml`: the two root keys, the shared entries that reach it and the marker, as the guard
   expects (the failure message names what is missing). Entries the list does not carry go below the marker, each with
   its negative control.
4. A new entry for the list: a `[[ban]]` table, a planted use in `tools/guards/fixtures/clippy-bans/workspace/bans`,
   its path in `fixtures/clippy-bans/planted.txt`, and the regenerated `clippy.toml` of every member that reaches it.
5. A new package behind an all-methods entry set: a row in `REVIEWED_PINS`.
6. A crate that needs `unsafe` is not added by this list: `unsafe_code` is `forbid` in every member, and the one
   crate that may lower it is `pigeon-win32` (section 11). A new Win32 call goes into that crate.

Crates added by this list so far: `pigeon-image` (section 7) and `pigeon-win32` (section 11, which names the steps
it followed).

File bans (card PS-868, holder decision SL-HOLD-PS868): below the marker of the `disallowed-methods` array, each member carries a
hand-written block between the lines `# ---- PS-868 file bans: begin` and `# ---- PS-868 file bans: end ----`, which bans the
`std::fs` and `std::os::unix::fs` mutators (20 paths), the minting and mutators of `pigeon_platform::profile_lock::ProfileLock` and
`pigeon_platform::key_files` (8 paths) and `pigeon_store::database::Database::create`, so a file of a profile is written only through
`pigeon-store` and `pigeon-platform`; a new member with `pigeon-sdk` or `pigeon-platform` in its closure carries the block, and
`tokio::fs` is kept out by the `[[bans.features]]` row of `deny.toml` instead of by entries. The block is a hand-written part of the
file, so a deleted or misspelled entry in one member is residual row 6 of section 10 (review reads every edit of a `clippy.toml`), and
no guard compares the members with one another; `tools/guards/tests/clippy_bans.rs` holds the paths of the block (the cases
`each_file_ban_fires_exactly_once_in_the_fixture` and `every_spelling_of_a_file_mutator_is_reported`) and the real-workspace test holds
that each path resolves in a member whose closure loads its crate (a path of a crate the member does not load
is silent until the dependency arrives).

## 9. Dev-only edges to `pigeon-crypto` for the Argon2 group holder (amendment, card PS-832)

**Context.** A derivation of the password KDF at the production cost allocates a matrix of 256 MiB or more (ADR 0002
section 2.4), and `.config/nextest.toml` caps how many run at once by putting the tests that derive at that cost
into the nextest group `argon2-heavy`. Card PS-832 makes the production entry of `pigeon-crypto`
(`kdf::derivation::argon2id`) fail a nextest test outside that group (`crates/crypto/src/argon2_group.rs`). The
check is compiled only under `cfg(test)` or the `test-support` feature of `pigeon-crypto`, so a product build never
carries it (`tools/dev/product-artifact-check.sh`, marker `argon2_group`). The test-cost policy of the ADR 0002
amendment of 2026-11-10 (`kdf::cost::test_cost`, 64 MiB) is a second Argon2id entry, gated by the same
`test-support` feature and reached only through the hook-free `argon2id_core`, so a test at the test cost runs
outside the group; the same marker rule (`test_cost` in `PAC_MARKERS`) keeps it out of every product artifact. A test build of another crate gets it
only when its own graph enables the feature: `cargo nextest run --workspace` unifies it from any dev-dependency
of the workspace, but `cargo nextest run -p <crate>` does not. The security review of PS-832 judged a crate whose
`-p` run derives without the check an escape. `pigeon-sdk`, `pigeon-store` and `pigeon-node` already have a
`crypto` edge and add the feature in their `[dev-dependencies]`. Two crates cannot:

- `pigeon-cli` opens profiles (production Argon2id) in its tests through `sdk`, and spec §2.2 gives it no `crypto`
  edge. A feature of `sdk` that forwards `pigeon-crypto/test-support` is refused by the `crypto-test-support` rule
  (PS-611), so the feature cannot travel through `sdk`.
- `pigeon-crypto` itself: its unit tests have `cfg(test)`, but its integration binaries (`tests/*.rs`) link the
  library without it.

**Decision.** Two dev-only edges, each allowed only as a `[dev-dependencies]` entry whose features are exactly
`["test-support"]`:

<!-- crate-graph-dev-only:begin -->
| Crate | Dev-dependency | Feature | Why |
|---|---|---|---|
| `pigeon-cli` | `pigeon-crypto` | `test-support` | Compiles the Argon2 group holder into every test build of `cli`, also `-p pigeon-cli`; its tests open profiles through `sdk` (PS-832). |
| `pigeon-crypto` | `pigeon-crypto` | `test-support` | Self dev-dependency: compiles the holder into the integration binaries of `crypto`, which link the library without `cfg(test)`; cargo resolves it to the same package (PS-832). |
<!-- crate-graph-dev-only:end -->

1. **Not product edges.** The edges are not in section 3 and not in `ALLOWED_EDGES`; the graph properties of
   section 3 (acyclic, `cli` reaches everything through `sdk`) are unchanged. A product build never activates a
   dev-dependency, and `just product` proves that no product artifact carries `test-support` code.
2. **Enforced.** `Rule::Direction` accepts an edge of `rules::DEV_ONLY_EDGES` only as a `[dev-dependencies]`
   entry with exactly its feature: the same edge under `[dependencies]` or `[build-dependencies]`, without the
   feature or with another feature, fails (fixtures `pass-dev-only-crypto-edges/` and
   `bad-dev-only-crypto-edges/`). `cli` source still names only `sdk` and `platform` types: Rust code could name
   `pigeon_crypto` in a test, which is the price of the edge, and it stays test code.
3. **Required where it is needed.** `tools/dev/nextest-groups-check.py` (run by `just test` and `just ci-crate`)
   fails when a workspace package whose dependency graph reaches `pigeon-crypto` does not enable `test-support`
   in its own `[dev-dependencies]`, so a new crate cannot add tests that derive outside the holder.
4. **Changing this table** needs the same review as section 3 and the sync test fails when only one side changes.

## 10. The attacker class of the guards and the residual that sits outside the repository (amendment, card PS-913)

**Attacker class (user decision 2026-11-01).** The guards of this repository hold against a careless or check-gaming contributor, and an input shape that such a contributor can produce is an escape that blocks and is closed in code; a deliberate writer to the repository, or code that already runs on the host, the Docker daemon, a build script or a procedural macro on the gate path, is outside what any repository file can stop, is recorded as a residual row with the user's sign-off, and is left to independent review, dependency review and a gate run from a clean clone.

**Status: rows 1 to 5 signed by the user on 2026-11-01, to be reviewed again in the M5 hardening card (PS-911). Row 6 changed wording on 2026-11-02 and row 7 is new: both signed by the user on 2026-11-03 (delegated to the safest option on security-lead review SL-ASK-M11), and so is the addition to ADR 0002 R7 (section 2.10). Rows 1, 4 and 5 gained facts on 2026-11-02 (`DEV_DOCKER_ARGS`; `cargo install`; registry and git volumes reused). Row 5 gained the target volume fact on 2026-11-04 (card PS-953). Rows 6 and 7 gained the compiler oracle of the clippy stage and the `JUST_` namespace removal of the stage runner on 2026-11-09 (card PS-956): row 7 is held in code at that stage, the wrapper and the runner edits are row 6; delegated to the safest option on security-lead holder SL-HOLD-PS956 A3 and A5.**

**Context.** Card PS-859 planned to make every clippy run read the build the product ships, with a held entry
script and SHA-256 pins on every gate file. The user dropped it on 2026-11-01 (the SL-GUARDS re-scope, decision D1):
the held entry, `Rule::ClippyRows` and the digest table are not in the repository, and the useful part of the work
is plain clippy rows in the `justfile` (card PS-912). What remains true is the attacker class above. A guard names a
fact the diff cannot show or a silent harm to an app user that review could miss; it does not try to stop someone
who writes the repository on purpose, or who already runs code where the gate runs. This section lists those things.
It is not a place for an input shape that defeats a stated bound: such a shape is an escape, it blocks the card and
is closed in code (the review guide, "Escape versus residual"). Every row below is a cost the design still allows,
with the attacker it needs and the test that pins the bound, or the statement that no test can.

**Decision.** The seven rows are accepted as residual, each only with the user's sign-off on that row.

| Row | What is outside the repository | Attacker and cost | Test that pins the bound | User sign-off |
| --- | --- | --- | --- | --- |
| 1. Host shell | The shell that starts `./dev`: a function or alias on the host that replaces the wrapper or `docker` itself runs before any file of the repository. | Code execution as the developer on the host, which already reads every secret and source the gate protects. | None exists: no process inside the gate runs before the host shell. `./dev` forwards into the container the names of its own list (the `ENV_FLAGS` loop and the fixed `-e` lines of `dev`), so a `RUSTFLAGS` of the host shell does not reach it by that route; but `dev` also appends `DEV_DOCKER_ARGS` raw to `docker run`, so `DEV_DOCKER_ARGS="-e RUSTFLAGS=..."` on the host reaches the container, and `tools/dev/clean-clone-ci.sh` passes the variable through (row 7). Both are properties of the scripts that review reads, not tests. | 2026-11-01 |
| 2. Docker daemon | Its configuration, a registry mirror, an image tag that is rebuilt under the same name. | Control of the daemon host (root on it), or of the registry the tag is pulled from. | None exists for the daemon. For a rebuilt tag, the wasm image is keyed on the content of its base image and `tools/dev/wasm/selftest.sh` pins that selection (the cases `the same base image id must keep the tag` and `a rebuilt base under the same tag (new id) must change the derived tag`); the key-type lint image is selected by the tag of its base image and carries the hash of its recipe (`tools/dev/keylint-image-selftest.sh`). Both run in `just ci-selftest`. | 2026-11-01 |
| 3. Base images | Trust in the publisher of each base image at the digest the Dockerfiles pin. | The publisher, or whoever can publish under that digest (a broken hash function). | The base image reference is a digest on a line of `tools/dev/Dockerfile`, `Dockerfile`, `e2e/cli/Dockerfile` and (the Node image) `tools/dev/wasm/Dockerfile`: a changed base is an edit that a reviewer reads in the diff. No test can judge the publisher. | 2026-11-01 |
| 4. Fetches during an image build | `rustup component add`, `rustup target add`, `rustup toolchain install`, `cargo install` and the apt mirrors fetch at build time: in `tools/dev/Dockerfile` (components, targets, apt, and `cargo install --locked` at exact versions of `just` 1.59.0, `cargo-nextest` 0.9.149, `cargo-deny` 0.20.2, `cargo-llvm-cov` 0.9.1 and `cargo-mutants` 27.1.0, whose `.crate` sha256 the same `RUN` checks), `tools/guards/keylint/Dockerfile` (the pinned nightly with `rustc-dev`, which the `guards` recipe runs), `tools/refactor/Dockerfile` (the pinned nightly and `cargo install` of `cargo-public-api`), `tools/dev/wasm/Dockerfile` (targets, `cargo install` of `wasm-bindgen-cli`, apt) and `tools/dev/fuzz/Dockerfile` (`cargo install --locked` of `cargo-fuzz` 0.13.2, which `just fuzz-run` builds on the host). None of these is pinned by digest, and the digest-pinned base image does not cover them. | The operator of the rustup distribution server, of an apt mirror or of the crates.io registry (for `cargo install`), or a network position between them and the builder. | Partial: the toolchain channel is pinned (`rust-toolchain.toml`, which must equal the Rust version of `tools/dev/Dockerfile`; `RUSTUP_AUTO_INSTALL=0` there makes a mismatch fail instead of downloading another toolchain) and the Python packages are hash-pinned (`tools/dev/requirements.txt`, `tools/dev/requirements-build.txt`, installed with `--require-hashes`); the version of each installed tool is a build argument (`NIGHTLY`, `CARGO_PUBLIC_API`, `WASM_BINDGEN_VERSION`) or an exact version in the install line (`cargo-fuzz@0.13.2`, installed with `--locked`); and the key-type lint (`tools/guards/keylint/run.sh`) compares the `rustc -vV` commit of the fetched nightly with the pinned `RUSTC_COMMIT` and stops on a difference. The fetched components, targets and apt packages are not compared with a digest; no test can. | 2026-11-01 |
| 5. Named volumes | The registry, git, target and `sccache` volumes. The extracted registry source in the registry volume is not re-verified against `Cargo.lock` after the first extraction. | Whoever can write to the Docker volumes of the host, which is the Docker daemon operator of row 2. | Partial: `cargo build --locked` checks the lock file and the checksums of the registry index at download, and the milestone gate runs from a clean clone with a new target volume (the gate guide, "M1 gate"), so it starts from no earlier build output; the registry and git volumes are reused by that run. A modified extracted source in a reused registry volume is not detected; no test can. **Target volume (card PS-953):** cargo decides that a unit is fresh from the mtime of its sources against the build time it recorded, so a source edit with an old mtime (`rsync -a`, `touch -d`, a restored copy) leaves a stale result on a reused target volume. That is not a residual for the tests and clippy of the card tier: `just ci-crate-review` removes the build output and the fingerprints of every package whose source is null (`just ci-crate-clean-only`: the one piece of own code of the card tier, no standard tool forces a rebuild of path packages only), nested trybuild builds included, checks that none is left, and runs the tests and clippy; the audit pass, the key-type lint build and the guard tool clean first (consequence 4). The doc, members, product and wasm stages stay owner-tier on a reused volume, and the gate from a new volume holds them, failing loud. **Card-tier test selection (card PS-1188, LOW, fails closed):** the card tier selects tests with nextest `rdeps(<package>)` plus the one union `card_always_on` of the `justfile`, and no completeness guard or anchor check reads that union any more. A new test that reads files outside its crate and is not added to the union, or a renamed union test, is skipped by the card tier for cards outside its `rdeps`; it still runs in the milestone-close `just ci` (every test), so the gap is a detection delay and never a silent pass at a gate. Example: a card in `pigeon-node` names the unsigned revocation function and `trusted_revocations` fell out of the union; no group run sees it before the gate. Fix in place: each union term was proved to list a test when the union was written, and the reviewer of a card that adds a test reading outside its crate checks the union. Closing card: PS-911 (M5, build-trust residuals). | 2026-11-01 |
| 6. An edit of a gate file, visible in the diff | A gate file edited by anyone: the `justfile` (its stage list `ci_stages` and its recipe bodies), `deny.toml`, `clippy.toml`, a script under `tools/` that no self-test reads, a guard rule or its table. | A shape that defeats a guard and leaves the rule, its fixture and the gate file untouched is an escape and blocks. An edit of the gate file itself, by anyone, is this row: a contributor whose change the one reviewer of a two-step card does not read closely, or a reviewer who approves a change they did not diff. | An edit of a guard rule is pinned by its fixtures (`tools/guards/tests`, `tools/guards/fixtures`). The gate files are not pinned: `ci_stages` is read only by `tools/dev/product-artifact-check.sh` and `tools/dev/wasm/checks.sh`, and only for the words `product` and `wasm`, so removing `guards`, `clippy` or `deny` from it, or an entry added to `ignore` in `deny.toml`, turns no test red, and a clean clone runs the same `justfile`: one edit, nothing red. The gate report compares the stages run with the previous gate (the gate guide, "M1 gate"). Review alone holds it, and the two-step lane has one reviewer: security-lead reads every edit of a gate script, `clippy.toml` or `deny.toml`, and every new build script, procedural macro, `allow`, `expect` or `cfg(clippy)`. Since card PS-956 four checks see part of the clippy stage. `tools/dev/lint-oracle.sh` compares `just --show` of the `clippy` and `lint-oracle` recipes with the reviewed text at the clippy stage, so a prefix, a `--config` argument, a shebang, a `[script]`, `[env]` or `[working-directory]` attribute, a parameter, a second dependency or an extra line fails that stage (`tools/dev/lint-oracle-selftest.sh`, cases R1 to R11). The `ci` recipe of the `justfile` is the stage runner (card PS-1187): for each word of `ci_stages` it runs `/usr/bin/env -i <literal list of names> <just by absolute path> --justfile <this justfile> <stage>`, keeps going after a red stage and exits 1 when any stage was red. The names of the list are copied from the outer process when they are set (`PATH`, `HOME`, the cargo and rustup homes, the target directory, the cargo build knobs, the git configuration that `dev` injects, the compiler cache variables, `RUST_BACKTRACE`, `RUST_LOG`) and an unset name stays unset; no glob or prefix expansion is used, so no `JUST_` variable, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `BASH_ENV` or exported function of the outer process reaches a stage. A justfile export, `set export`, recipe attribute, recipe prefix or outer variable therefore cannot make a stage skip its dependencies, run dry or read another justfile, short of code that a shell of the gate runs (below) (cases J10 to J15 of the lint-oracle self-test; J14 and J15 expect the planted variable absent from the stage). `tools/dev/clippy-conf-dir-selftest.sh` (P1 to P6) runs `just clippy` with a red stub oracle and requires the recipe to fail with no row started, which a shebang, a script attribute or a second definition of `lint-oracle` would hide, and requires the word `clippy` in `ci_stages`. The text of the `ci` recipe is held by review alone; case 41 of `tools/dev/guards-select-selftest.sh` pins only that it passes `ci_stages` and starts the stages under `/usr/bin/env -i`. The self-tests run in `just ci-selftest`, which is no gate stage. Still review alone, and closing in card PS-911 (M5, criterion 2: the row of the deliberate repository writer): the dependency deleted from `clippy` together with that self-test; `--no-deps` added to the `ci` recipe, or its `env -i` edited out, together with the case 41 pin; the word `clippy` removed from `ci_stages` together with the P6 pin; a compiler wrapper (`RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, `build.rustc-wrapper`), a program on the gate path that can add any flag, a non-lint one such as `--cfg` included, or act on the crate name, the profile or its arguments, which the oracle sees only when it lowers a lint of a planted crate; code that a shell on the gate path runs from a file or a variable (a `BASH_ENV` or `ENV` file, an exported function, a `set shell` program), which can replace a builtin or keyword of the shell that runs the `ci` recipe (`/usr/bin/env` and `just` are absolute paths, so a function of that name cannot replace them, but that is not a bound on such code in general); and a `cargo --config` file in a stage that no lint result relies on (`test`, `product`, `doc`). | Signed 2026-11-01 as a digest row. New wording: Signed by the user, 2026-11-03: delegated to the safest option on security-lead review SL-ASK-M11. Amended 2026-11-09 (card PS-956): delegated to the safest option on security-lead holder SL-HOLD-PS956 A3 and A5 (user delegation 2026-11-08). Amended 2026-11-13 (card PS-1187): the stage runner is the `ci` recipe under `env -i`; delegated to the safest option on security-lead holder SL-HOLD-PS1187 A3. |
| 7. `--cap-lints` in the environment of the build | The environment of the build. `--cap-lints allow`, `--cap-lints warn` or `--cap-lints deny` in `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS` (separator `0x1f`), `CARGO_BUILD_RUSTFLAGS` or `CARGO_TARGET_<host>_RUSTFLAGS` lifts `forbid(unsafe_code)` for every member, the leaf rule of section 11 item 5 included (a member's `unsafe` then compiles), because the cap lowers every lint: under `allow` and `warn` even a bare `unsafe` block compiles, and `deny` removes the E0453 refusal of a source `allow(unsafe_code)`, so that source's `unsafe` compiles while a bare block stays refused; `forbid` is the only harmless cap level (probed by SL-PS918 on `rustc` 1.99.1). | Code or configuration on the gate that can set a build variable: the host shell, `DEV_DOCKER_ARGS` (`dev` appends it raw to `docker run`, so `-e RUSTFLAGS=...` reaches the container, and `tools/dev/clean-clone-ci.sh` passes it through), a container or daemon setting, a runner variable. This row is the environment route only. The repository-file route is closed by `Rule::LintSuppression` (card PS-918): in every build file it reads, every word that contains `cap-lints` is a finding unless the next word is exactly `forbid`, so `--cap-lints $LEVEL`, `--cap-lints ${LEVEL}` and the `0x1f` form are findings. Constant text in a read file is a spelling and a finding: the scan reads quotes, numeric escapes, line continuations (with the indent after them) and redirections, and no more; a quoted redirection target that holds a blank (`-A >'a b' <lint>`) is not read and is row 6 too. Any shell expansion (a variable, a command substitution, a brace expansion, a glob, `eval`) is row 6, held by that row's review pin and, for the cap, by the compiler oracle in the test column. The files it reads are the `justfile`, cargo config files, the `dev` script, the root `Dockerfile` and the Dockerfiles of the dev, wasm, key-type lint, refactor and CLI end-to-end images, and the scripts under `tools/dev`, `tools/dev/wasm` and `tools/guards/keylint`. Since card PS-956 the clippy stage holds this route in code: the compiler oracle `tools/dev/lint-oracle.sh` (the recipe `lint-oracle`, a dependency of `clippy`, so no row starts when it is red) inherits the whole environment of the stage and runs real cargo on five planted crates. A flag that reaches `CARGO_ENCODED_RUSTFLAGS` of a build script is refused whatever its kind (`RUSTFLAGS`, `RUSTFLAGS=@file`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, the target variables, a config file in `CARGO_HOME` or `.cargo`, `DEV_DOCKER_ARGS -e RUSTFLAGS=...`, a runner variable). A profile flag needs a cargo that accepts unstable features (`RUSTC_BOOTSTRAP=1` or the cargo channel override), and the `stable` case refuses such a cargo (a planted manifest with `cargo-features = ["profile-rustflags"]` must be refused), so a profile flag of any kind, a lint cap or a `--cfg` that hides code, fails the stage. A compiler wrapper is held here for caps and lint lowering only, through the behaviour cases; its other flags are row 6. Every stage of `just ci` starts under `env -i` with a literal list of names (row 6), so no `JUST_` variable can skip the oracle and no `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` or target variable of the outer process reaches a stage through the `ci` recipe (the compiler cache variables stay in the list, so the wrapper residual is unchanged; code that a shell of the gate runs from a file or a variable is row 6); what sets the environment of the outer `just ci` process itself (the host shell, `DEV_DOCKER_ARGS`, for example `JUST_DRY_RUN` or `JUST_JUSTFILE` on that one process) is row 1. A flag assembled at run time (a variable, a command substitution or a just expression: `$FLAG allow`, `--cap-{{ "lints" }}`, a brace expansion, a glob, `eval`) is row 6; constant text in a file the rule reads (`"--cap-""lints"`, `-'A'`, a numeric escape in either hex case such as `\x1F`, a continuation and its indent, a redirection such as `-A 2>&1 <lint>`) is a spelling and a finding. | `only_the_lint_cap_lifts_the_forbid_from_outside_the_manifests` (`tools/guards/tests/unsafe_leaf.rs`) sets `RUSTFLAGS` on a probe and pins that `--cap-lints allow` and `--cap-lints warn` lift the forbid for a bare block and that `-A`, `-W`, `-D` and `--force-warn unsafe_code` do not lift it, so a `rustc` change is seen. `the_cap_level_deny_lifts_a_source_allow_and_forbid_still_refuses_it` (same file) pins that `--cap-lints deny` lifts it for a source `allow(unsafe_code)` (which then compiles) and not for a bare block, and that `--cap-lints forbid` is refused with E0453. The first test also sets `--cap-lints allow` and `--cap-lints warn` in `CARGO_ENCODED_RUSTFLAGS` (flags joined by `0x1f`), `CARGO_BUILD_RUSTFLAGS` and `CARGO_TARGET_<host>_RUSTFLAGS` and pins that each lifts; the lint flags are probed in `RUSTFLAGS` only. The `rows_probe_case` of `tools/dev/clippy-conf-dir-selftest.sh` plants `#[allow(unsafe_code)]` and an `unsafe` block in a member under the inherited `forbid` and requires E0453 on every clippy row but `win32`; its negative control runs the `workspace` row under an exported `RUSTFLAGS=--cap-lints deny` and under `RUSTFLAGS=@argfile` holding `--cap-lints=allow` and requires the row to go green (the oracle case then fails on it). `tools/dev/lint-oracle-selftest.sh` runs the oracle with real cargo and requires it to name exactly the passes and cases a route breaks: C1 clean, C2 to C9 a flag file (cap at `allow`, `warn`, `deny`; `-A` of both bans, of the types only; `--force-warn`; `-A undocumented_unsafe_blocks`; `--cfg`), C10 to C16 the other routes of a flag (second position, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, the target variable of the host and of the Windows, wasm and macOS targets, `CARGO_HOME`, `.cargo/config.toml` at the repository root), C17 to C23 wrappers, `CARGO_ALIAS_CLIPPY`, a fake cargo, profile flags under `RUSTC_BOOTSTRAP` (C20: the `stable` case names every pass and the cap its own), and the compiler cache as `RUSTC_WRAPPER` (green); C24 the `stable` case under `RUSTC_BOOTSTRAP=1`, under the cargo channel override and under either with a profile `--cfg`; J1, J1b and J5 to J9 the same routes through the real `ci` and `clippy` recipes (a prefix in the `env -i` list, `just export`, `dotenv-load`, `dotenv-path`, `set shell`, and a `BASH_ENV` file, which the `ci` recipe reads and no stage does, so that case expects a green oracle); J10 to J15 the `JUST_` namespace (J14 and J15, the outer process and a prefix of the `env -i` command, expect the planted variable absent from the stage), J16 a global `set working-directory`; K3 a failing cargo output of 300 KB still names every case and prints the closing line; and the passes it runs are the distinct (target, profile, all-targets) tuples of `CLIPPY_ROWS`, which the self-test derives with its own code. Routes that are inert on cargo and rustc 1.99.1 (`RUSTC` and `CARGO_BUILD_RUSTC` naming a wrapper, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_PROFILE_TEST_RUSTFLAGS` and `_BENCH_`: `clippy-driver` compiles in process and `cargo clippy` replaces its workspace wrapper) have cases that assert the planted code is still refused and name the route inert. Not covered by the oracle, and closing in card PS-1001 (milestone MPUB, criterion 4; moved from M1.4 with the CI freeze, user decision 2026-11-11): the `guards-self-tests` row (it lints the guard tool only); since card PS-1188 the card-tier clippy (`card-clippy`, a recipe) takes `lint-oracle` as a dependency, so it is behind the oracle too. A cap set only in a stage that no lint result relies on is the row 6 class above (card PS-911, M5). The fixture `bad-lint-suppression` and `lint_suppression_outside_the_allowed_places_fails` (`tools/guards/tests/fixtures.rs`) pin the repository route: in the `justfile` `$LEVEL`, `${LEVEL}`, the `0x1f` form and its numeric escapes (`\x1f`, `\x1F`, `\037`, `\u001f`, `\U0000001f`), `--cap-lints deny`, `--force-warn` on a guarded lint, shell metacharacters next to `-A` and `--allow`, and quote or backslash joins of the cap word and of `-A` and `--allow` (the second pass runs the whole flag check), in `tools/dev/ci.sh` a backslash-newline join of the cap word; an `ENV` line in each of the four other Dockerfiles; and a script under `tools/dev/wasm` and `tools/guards/keylint`. No test can read the environment of a gate run on another machine. | Signed by the user, 2026-11-03: delegated to the safest option on security-lead review SL-PS918. Amended 2026-11-09 (card PS-956): no new residual; delegated to the safest option on security-lead holder SL-HOLD-PS956 A3 and A5 (user delegation 2026-11-08). Amended 2026-11-13 (card PS-1187): the stage environment is `env -i` with a literal list of names; no new residual; delegated to the safest option on security-lead holder SL-HOLD-PS1187 A3. |

**Consequences.**

1. Each row has its own sign-off line. Rows 1 to 5 and the first wording of row 6 were signed in the card record of
   PS-859 (2026-11-01); the new wording of row 6, row 7 and the R7 addition were signed on 2026-11-03 (delegated to the safest option on
   security-lead review SL-ASK-M11) and are recorded in the card record of PS-913. A row without the user's sign-off is
   not residual: until it is signed it is an open ask on the card, and the user may decide to close it in code.
2. A new thing outside the repository that a gate row depends on is a new row here, or an escape: it is not
   added to the text of `docs/dev.md` alone.
3. `docs/dev.md`, "Residual outside the repository", states the rows in the developer guide and points here.
4. This section never closes an escape. A shape that a careless or check-gaming contributor can produce is fixed in
   code with a permanent fixture, whatever its cost.
5. ADR 0002 section 2.10, R7, carries the consequence of a rolled-back profile file for the persisted sessions (the
   same sign-off applies).

**Source.** User decision 2026-11-01 (SL-GUARDS re-scope on the closed card PS-859, decision D1) and the user's
sign-off of the same day on the six rows of the first wording, on condition that card PS-911 reviews them again;
row 7: the review of card PS-879 by security-lead (SL-PS879, round 2), the producer ruling of the same card and the
probes of SL-PS913; rows 4, 6 and 7 as corrected by the review SL-PS913;
`tools/guards/tests/unsafe_leaf.rs`; section 11 item 5 of this ADR; `tools/dev/wasm/selftest.sh`,
`tools/dev/keylint-image-selftest.sh`; `rust-toolchain.toml`. Review rules: the guard guide, "Attacker class", and
the review guide, "Escape versus residual".

## 11. The Win32 leaf `pigeon-win32` (amendment, card PS-879)

**Context.** The M1 flows run on Windows (cards PS-877 and PS-880, runners from PS-876), and five things there need
a Win32 call that no safe wrapper in the dependency tree covers: the owner-only check of the profile files (a DACL,
set at creation and read at check; ADR 0008 section 2.10), hidden console input (`ReadConsoleW` into a wiped buffer;
the console echo cannot be turned off through `std`), crash-dump control (Windows Error Reporting, spec §3.4
invariant 4), the memory probe of the password KDF (`GlobalMemoryStatusEx`, ADR 0002 section 2.5) and the durable
rename of the power-loss rule (`FlushFileBuffers` on the source, `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`, then
`FlushFileBuffers` on the moved file). Each needs
raw pointers or handles, and the workspace sets `unsafe_code = "forbid"`, which no `allow` can lower. The user
chose, on 2026-11-01 (the open ask of SL-RUNNERS2, question 5, option C), one leaf crate that holds every such call;
option A (safe wrappers only) does not reach the DACL or WER calls and option B (a scoped exception inside
`platform`) would put `unsafe` in a crate that has much more code and every other platform `cfg`.

**Decision.**

1. **One crate, `pigeon-win32`, in `crates/win32`.** It is a leaf: it depends on no internal crate. Its only
   dependent is `pigeon-platform`, which wraps the functions in its own ports. The two rows of the section 3 table and `ALLOWED_EDGES` carry the edge, so a second
   dependent fails `Rule::Direction` (fixture `bad-win32-edges`). `platform` stays a leaf of the product graph: it
   still depends on no crate that holds product logic, and `crypto -> platform` stays acyclic because `win32` depends
   on nothing internal.
2. **Safe typed functions only.** No function of the public surface is `unsafe`, none takes or returns a raw
   pointer or a `HANDLE`, and the caller never reads `GetLastError` by hand. Each module has a portable half,
   compiled on every target and unit-tested on Linux in CI (the flag set of the rename, the judgement of an access
   control list over typed values, the console buffer, the dump report, the memory figures), and a Windows half
   under `cfg(windows)` in `src/sys` that only translates between those typed values and the system call. The
   Windows half is type-checked and linted for `x86_64-pc-windows-msvc` in the toolchain image and its tests are
   built for a Windows target; running them on a real machine is the job of the real-runner cards.
3. **The one secret-bearing call** is `ConsoleInput::read`. It reads UTF-16 units into a `ConsoleLine` that the
   caller owns: a fixed-capacity buffer (no reallocation, so no copy of the secret is left behind) that has no
   `Debug`, `Display`, `Clone` or `Serialize` (proved by an `implements!`-style probe with its positive control) and
   that zeroizes its whole storage on `clear`, on drop and when a read fails. The conversion to UTF-8 and the
   normalisation of the password are the caller's, in code that is not `unsafe`. Nothing else in the crate touches a
   secret; nothing in it is a cryptographic primitive (`crypto` stays the only crate with cryptographic libraries,
   and the closure rule of section 6 applies to `win32` like to every crate).
4. **What the five functions do.**
   - `rename::durable_rename(from, to, policy)`, three steps: `FlushFileBuffers` on `from` (so the new name never
     points at data that is still only in the cache), `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` always, plus
     `MOVEFILE_REPLACE_EXISTING` for the replacing policy only (the create-only policy keeps exactly one winner
     among concurrent creators; the loser gets `AlreadyExists`), never `MOVEFILE_COPY_ALLOWED`; then
     `FlushFileBuffers` on the moved file. The flag set is a portable function with a unit test
     (`rename::move_file_flags`), so it is pinned on every target and not only on a Windows machine. The set is the
     one of the power-loss criterion of PS-877 (SL-POWERLOSS 2026-11-01).
   - `owner`: create a file or a directory with the owner-only descriptor given at creation
     (`SECURITY_ATTRIBUTES`), restrict an existing object (the caller names its `ObjectKind`), and read an object's owner and DACL into typed values
     that `owner::judge` rules on: owner is the current user, a DACL exists, it is protected from inheritance, every
     entry is known, every allowing entry names the owner and one does. A planted widening (an `Everyone` entry, a
     second user, an unprotected list, a null DACL, a foreign owner, an entry of a type that is not read) fails each
     in its own test. A directory's entry is inheritable (`OICI`, `ObjectKind::Directory`): the access check passes
     on the traverse right, so the list of a directory does not protect a file inside it, and a file that the
     standard library or SQLite creates there would otherwise start with the default list of the user's token
     (`SYSTEM`, and `Administrators` when elevated). `restrict_to_owner` on a directory re-applies the inheritable
     entry to the children that exist, which keeps the owner's access to them. `judge` reads one object's owner,
     protection and trustees; it does not read inheritance flags, so the children of a directory are judged one by
     one by their callers.
   - `console::ConsoleInput`: raw mode without echo, line editing or `Ctrl-C` processing for its life, restored on
     drop (also on unwind); `Ctrl-C` arrives as a unit so the caller ends the read with the mode put back.
   - `dump::disable_crash_dumps`: the error mode (`SetErrorMode` with the three "no dialog" bits, read back), an
     unhandled-exception filter that ends the process without the default filter (which is what starts WER and its
     dump), and `WerSetFlags` (no heap, no UI), reported per control. A fail-fast (`abort`) bypasses the filter and
     goes to WER, so a `LocalDumps` policy still gets a dump there: that residual is the caller's to state (PS-877,
     the dump matrix).
   - `memory::read_memory_status`: `GlobalMemoryStatusEx`, `available` never above `total`.
5. **`unsafe_code` stays `forbid` everywhere else, held by the compiler and one manifest rule.** The root
   `[workspace.lints.rust]` has `unsafe_code = "forbid"` and every member inherits it with `[lints] workspace =
   true`. Under `forbid`, `rustc` refuses an `allow(unsafe_code)` anywhere in the crate (error E0453), including one
   behind `cfg_attr`, so no source edit in another member can open an `unsafe` block; the test
   `tools/guards/tests/unsafe_leaf.rs` runs `rustc` on a probe member with each spelling and requires E0453 (the
   negative control). That holds only for a member that inherits the table, so `Rule::UnsafeLeaf` fails on a member
   other than the leaf without `[lints] workspace = true` or with any other key under `lints` (a `[lints.rust]`
   table, a dotted or inline spelling, a `[workspace]` table with `lints`), and on a root table whose `unsafe_code`
   is not `"forbid"`. (Cargo itself refuses `workspace = true` next to another key under `lints`, so the cases the
   rule has to catch are a member that spells its own table without `workspace = true`, and a member with no
   `lints` table at all. A multi-line string, `"""` or `'''`, in a manifest the rule reads is a finding too: text inside
   one can pass for `[lints]` and `workspace = true` to a text scan while Cargo reads it as a plain value; fixtures
   `bad-unsafe-leaf-fake-{inheritance,forbid,entry}` plant it in a member, the root and the leaf.) The leaf has a lints table of its own, because Cargo does not merge `workspace = true` with
   other keys: the guard requires it to be the workspace table with `unsafe_code = "deny"` (each module with
   `unsafe` opts in with `#[allow(unsafe_code)]` on its own `mod`, so the portable half cannot hold one) and
   `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` added at `deny`, and nothing
   else. Flags from outside the manifests were probed too (the same test file, `RUSTFLAGS` on the probe): `-A unsafe_code`,
   `-A warnings`, `-W unsafe_code`, `-D unsafe_code` and `--force-warn unsafe_code` in `RUSTFLAGS` do not lift the
   `forbid`; only the cap does: `--cap-lints allow` and `--cap-lints warn` let even a bare `unsafe` block
   compile, `--cap-lints deny` removes the E0453 refusal of a source `allow(unsafe_code)`, so that source's
   `unsafe` block compiles while a bare block stays refused, and `--cap-lints forbid` is refused with E0453, so
   `forbid` is the only harmless level. The cap
   caps every lint, and it does so through every variable that carries rustc flags (`RUSTFLAGS`,
   `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_<host>_RUSTFLAGS`; probed by SL-PS918).
   The test `only_the_lint_cap_lifts_the_forbid_from_outside_the_manifests` sets each of the four variables on a
   probe and pins that `allow` and `warn` lift the `forbid` for a bare block, and
   `the_cap_level_deny_lifts_a_source_allow_and_forbid_still_refuses_it` pins that `deny` lifts it for a source
   `allow` and not for a bare block and that `forbid` is refused with E0453, so a `rustc` change is seen; the `rows_probe_case` of
   `tools/dev/clippy-conf-dir-selftest.sh` plants the source `allow` and an `unsafe` block under the inherited
   `forbid` and requires E0453 on every clippy row but `win32`. `Rule::LintSuppression` refuses every spelling of
   the cap in the build files it reads (a `cap-lints` word not followed by `forbid`, ADR 0002 section 5, card
   PS-918), the files that section 10 row 7 lists; a `Dockerfile` or a script outside that list is not read. Constant text in a read file is a spelling and a finding (quotes, numeric escapes, line continuations and redirections are read); any shell expansion (variable, command substitution, brace expansion, glob, `eval`) is row 6 of section 10, and the environment of the build is row 7.
6. **A closed `windows-sys` feature list.** The leaf's one binding dependency is `windows-sys` 0.61.2 (the version
   already in `Cargo.lock`), `default-features = false`, with exactly the features of
   `rules::WIN32_SYS_FEATURES`, one per Win32 module the crate calls (`Win32_Foundation`, `Win32_Security`,
   `Win32_Security_Authorization`, `Win32_Storage_FileSystem`, `Win32_System_Console`,
   `Win32_System_Diagnostics_Debug`, `Win32_System_ErrorReporting`, `Win32_System_Kernel`,
   `Win32_System_SystemInformation`, `Win32_System_Threading`). `Rule::UnsafeLeaf` requires the manifest to carry
   exactly this list (a stale entry fails too) and refuses a feature of the leaf that forwards to a `windows-sys`
   feature. It does not check default features (`windows-sys` 0.61.2 has `default = []`) or a rename (the rule
   matches the real package name, and a rename changes nothing about what is compiled). Adding a feature is a change of the list, the manifest and this ADR in
   one reviewed change.
7. **Platform `cfg` in `win32`.** The Windows half exists only under `cfg(windows)`, in the source and in the
   manifest (`[target.'cfg(windows)'.dependencies]`). `Rule::PlatformCfg` therefore exempts `pigeon-win32` like
   `pigeon-platform` (`rules::may_have_platform_cfg`); every other member is scanned as before (fixtures
   `bad-platform-cfg`, `bad-win32-edges`).

**Adding a crate (section 8), as followed.** Step 1: member and `[workspace.dependencies]` entry in the root
`Cargo.toml`, `Cargo.lock` lines for the new package only. Step 2: the two rows in section 3, `ALLOWED_EDGES`, the
crate-count tests, the `pass` fixture and `require_all_members_flags_missing_crates`, fixtures
`edge-platform-win32` (listed in `ADDED_EDGES` of `tests/edges.rs`) and `bad-win32-edges`. Step 3:
`crates/win32/clippy.toml` with the two root keys, the shared entries that reach the crate and the marker. Steps 4
and 5: no new list entry and no new pinned package (`windows-sys` 0.61.2 was in the lock). Step 6 is the rule of this
section.

**Consequences.**

- Review holds what no guard reads: that every `unsafe` block has one operation and a true `// SAFETY:` comment (the
  two clippy lints check that the comment exists and the operation count, not that the comment is right), that a
  public function is never `unsafe` or raw-pointer typed, and that a new `allow` or `expect` stays inside the leaf.
  Security-lead reads every `unsafe` block of this crate in the card that adds it.
- Windows behaviour is proved by unit tests built for a Windows target and run by the real-runner cards (PS-876,
  PS-877); a Linux CI run proves the portable half and the type-check of the Windows half.
- The two `unsafe` lints must fire on the Windows half, which no host `clippy` run compiles.
  `tools/guards/tests/unsafe_leaf_lints.rs` runs `clippy` for `x86_64-pc-windows-msvc` on a probe with the leaf's real
  lints tables: an undocumented block and a two-operation block each fire once, a documented one-operation block
  does not, and the same probe is clean for the host target. The `clippy` recipe of the `justfile` lints `pigeon-win32` itself
  for that target (`cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D
  warnings`), which also proves the closed feature list, because `-p` alone has no feature unification from other
  members.
- A dependency of `windows-sys` that is not in the lock fails the license and ban check (`deny`); the crate adds
  none (`windows-link` is already there for the 0.61.2 line).

**Source.** User decision 2026-11-01 (SL-RUNNERS2 question 5, option C) and the SL-GUARDS acceptance of the holder
(2026-11-01) on card PS-879; SL-POWERLOSS on PS-877 criterion 10 (the rename flags); the Win32 documentation of
`MoveFileExW`, `FlushFileBuffers`, `ReadConsoleW`, `SetConsoleMode`, `GlobalMemoryStatusEx`, `SetErrorMode`,
`SetUnhandledExceptionFilter`, `WerSetFlags`, `GetNamedSecurityInfoW`, `SetNamedSecurityInfoW` and
`ConvertStringSecurityDescriptorToSecurityDescriptorW`; the declarations of `windows-sys` 0.61.2 (the signatures and
constants this crate uses were read from its source); rustc error index E0453.

## 12. Decision log

One row per change of this ADR, oldest first. The text of each earlier version is in git (79d8b74 and before).

| Date | Card | Change |
|---|---|---|
| 2026-10-22 | PS-106 (technical-director TD-PS106) | ADR written: the allowed crate graph (section 3, `ALLOWED_EDGES`), `crypto -> platform`, `node -> platform` and the `Clock` trait in `platform` (sections 2 and 4); Accepted once PS-106 is Done |
| 2026-10-23 | PS-237 | Section 6: the two groups of cryptographic toolkits below other crates and the closure rule (`Rule::TransitiveCrypto`, `tools/guards/crypto-exceptions.txt`) |
| 2026-10-24 | PS-302 | Section 7: the leaf `pigeon-image` decided (ADR 0017 section 2.8) |
| 2026-10-24 | PS-354 | Section 7 applied: crate created, section 3 rows, guard, fixtures |
| 2026-10-24 | PS-394 | Decision 4: the registration id names of the signatures that stay valid |
| 2026-10-26 | PS-161 | Section 6: `pigeon-net` joins `pigeon-node` and `pigeon-sdk` below the `libp2p` facade |
| 2026-10-29 | PS-745 | Status: the condition "Accepted once card PS-106 is Done" met by PS-106 Done |
| 2026-10-29 | PS-748 | Section 8: the shared clippy ban list reaches every member; the adding-a-crate list |
| 2026-10-30 | PS-789 | Section 8: `CLIPPY_CONF_DIR` as a closed list of exact lines |
| 2026-10-31 | PS-832 | Section 9: two dev-only edges to `pigeon-crypto` for its `test-support` feature, `cli -> crypto` and `crypto -> crypto`; never product edges |
| 2026-11-01 | PS-879 | Section 11: the Win32 leaf `pigeon-win32`, the one crate that may hold `unsafe`; `platform` stays the leaf of the product graph apart from it |
| 2026-11-02 | (commit 9b2af49) | Section 8 step 5: generated entry sets removed |
| 2026-11-02 | PS-913 | Section 10: the attacker class of the guards and the seven residual rows outside the repository; rows 1 to 5 signed 2026-11-01, row 6 new wording and row 7 signed 2026-11-03; no rule of the graph changes |
| 2026-11-03 | PS-918 | Sections 10 and 11: the repository route of `--cap-lints` closed by `Rule::LintSuppression`; the probe covers all four variables and the `deny` cap; no rule of the graph changes |
| 2026-11-04 | PS-953 | Section 10 row 5: the target volume fact (forced rebuild of `just ci-crate-review`) |
| 2026-11-05 | PS-868 (holder decision SL-HOLD-PS868) | Section 8: the file-ban block every member with `pigeon-sdk` or `pigeon-platform` in its closure carries |
| 2026-11-06 | PS-958 | Section 10 row 4: the fetch of `tools/dev/fuzz/Dockerfile` (`cargo install --locked` of `cargo-fuzz` 0.13.2, which `just fuzz-run` builds on the host); the sign-off cell is unchanged |
| 2026-11-07 | PS-1017 (technical-director TD-PS1017) | Body rewritten as the decision in force; no rule added, dropped or changed in meaning; headings, section numbers, numbered items, both guard tables, section 10, section 6 decisions, section 9 and the PS-868 block unchanged; history in git 79d8b74; contradictions K1 to K5 listed on the card with both texts (rows below once ruled) |
| 2026-11-07 | PS-1017 (summary) | Header: the Status condition and the Date amendment list moved to this log; History line added; history in git 79d8b74 |
| 2026-11-07 | PS-1017 (summary) | Section 1 and decisions 1, 4 and 5: present-tense context; the inline amendment marks folded into the text (`platform`'s one edge to `win32`, `core -> image`) |
| 2026-11-07 | PS-1017 (summary) | Section 2: the three rejected clock options cut to one line each (the reason "one trait does not justify a crate of its own" kept); history in git 79d8b74 |
| 2026-11-07 | PS-1017 (summary) | Section 4: present tense (PS-115 Done); item 2's card-path note and item 5 (the criterion rewording) cut; item 1 `expect` and its negative control unchanged |
| 2026-11-07 | PS-1017 (summary) | Section 5: applied consequences cut: the spec-text bullet reduced to the fact (spec §2.2 carries `node -> platform`), the wiring bullet cut (`harden_process` called in `crates/node/src/startup.rs`, `crates/cli/src/startup.rs`, `apps/client/src/startup.rs`; `crates/crypto/Cargo.toml` has the edge); history in git 79d8b74 |
| 2026-11-07 | PS-1017 (summary) | Section 6 consequences: PS-278 and PS-279 merged into PS-282; section 7: pass-history wording cut (intro, crate-count deltas, item 7 "in this pass"), items keep their numbers; section 11: card-id note of item 1 and the applied spec consequence cut |
| 2026-11-07 | PS-1017 (ruling producer 2026-11-07, K1) | Section 8: the PS-781 and PS-782 sentence cut; no step owed |
| 2026-11-07 | PS-1017 (ruling producer 2026-11-07, K2) | Section 11 consequence: the `win32` Windows row is in the `clippy` recipe |
| 2026-11-07 | PS-1017 (ruling SL-RULE-PS1017 K3) | Section 11 item 5: the read set of `Rule::LintSuppression` points to section 10 row 7 instead of "every `Dockerfile`", which was false (`tools/dev/fuzz/Dockerfile` and the e2e stub, secret-service and tcpdump images are not read); no rule changes; finding SL-RULE-PS1017-F1 (LOW) carded |
| 2026-11-07 | PS-1017 (ruling producer 2026-11-07, K4) | Section 7 items 1 and 4, section 11: pass-time counts and "yet" cut |
| 2026-11-07 | PS-1017 (ruling producer 2026-11-07, K5) | Section 7: "proposed until the security-lead approves it" kept; ADR 0017 status is ADR 0017's |
| 2026-11-07 | PS-1017 (ruling SL-RULE-PS1017 O1) | Section 10 row 5: "(consequence 4)" checked: it cites section 10 consequence 4 (a careless shape is closed in code, not residual), the ground of the target-volume fact (SL review of PS-953); text unchanged |
| 2026-11-07 | PS-1036 (security-lead SL-PS1036) | Section 7: the decision line follows ADR 0017's status, accepted on the approval SL-R2-PS302 (card PS-302) with the encoder choice proposed until PS-355; replaces the "kept" of the K5 row; no rule changes |
| 2026-11-07 | PS-1056 (technical-director TD-PS1056) | Section 7 item 6: the list of `CODEC_PATTERNS` is the 30 patterns of `tools/guards/src/rules.rs` (it named 8; the guard and ADR 0017 section 4 have 30, PS-362); no rule changes |
| 2026-11-13 | PS-1188 (security-lead SL-HOLD-PS1188) | Section 8: the `unset` line of `tools/dev/ci-crate.sh` is gone from the `CLIPPY_CONF_DIR` list (the card tier is justfile recipes, covered by the `unexport` line); section 10 row 5: the forced rebuild is `just ci-crate-clean-only`, and the card-tier test selection residual (LOW, closing card PS-911); row 7: the card-tier clippy is behind the oracle; no rule of the graph changes |
| 2026-11-13 | PS-1187 (security-lead SL-HOLD-PS1187 A3) | Section 10 rows 6 and 7: the stage runner is the `ci` recipe under `env -i` with a literal list of names (stronger: `RUSTFLAGS`, `BASH_ENV` and exported functions of the outer process no longer reach a stage); `ci_stage_invoke`, `ci_run_stages` and the ci-stages self-test cases Q1 to Q4 removed from the text; J list as retargeted; no new residual |
