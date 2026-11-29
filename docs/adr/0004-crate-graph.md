<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0004 — Allowed internal crate graph

- Status: **Accepted** (2026-10-29). The technical-director decision within spec §2.2; its one addition to the
  spec's text, `node -> platform`, is in spec §2.2 (section 5).
- Date: 2026-10-22
- Author: technical-director
- Spec: `docs/architecture/v1-design.md` §3.4 item 4 (memory hardening), §3.13.5 rule 11. The crate list, the dependency
  rules and the values and rules of this ADR (spec §2.1, §2.2 and §2.2.1) are in section 13 of this page.
- Enforced by: `just guards` (`tools/guards`). Its dependency rules are one stdlib Python script run by the guard
  binary, `tools/guards/metadata_check.py`, which reads `cargo metadata --locked --offline` and `Cargo.lock` and
  prints each finding under the tag of its rule (`[direction]`, `[crypto]`, `[codec-dependency]`,
  `[transitive-crypto]`, `[unsafe-leaf]`). The tables of sections 3 and 9 are parsed by
  `tools/guards/tests/adr_graph.rs` against `ALLOWED_EDGES` and `DEV_ONLY_EDGES` of that script; section 6 by its
  `[crypto]` and `[transitive-crypto]` rules, `tools/guards/crypto-exceptions.txt` and the rows of the root
  `deny.toml` that bound `getrandom`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `openssl-sys`, `openssl-src`, the
  gateways `libp2p` and `rusqlite` (by the crates that may name them) and the features of `rusqlite` and `libsqlite3-sys` (`tools/guards/tests/deny_dependency_policy.rs` holds each row with a
  negative control); section 7 by `[codec-dependency]` and `[transitive-codec]`; section 8 by `Rule::ClippyBans`;
  section 11 by `[unsafe-leaf]` and the compiler (rustc error E0453); section 12 by `[direction]`, the block of
  `crates/new-device/clippy.toml` (`tools/guards/tests/clippy_bans.rs`) and the `fs` ban of `deny.toml`. The script
  also refuses a cargo configuration of the tree that replaces a source, sets `paths` or sets the
  `getrandom_backend` cfg (`[cargo-config]`). Section 10 is
  a record of decisions that no code checks: review holds it (the guard guide, "Attacker class", and the review
  guide, "Escape versus residual").

Amended 2026-10-23 (section 6).
Amended 2026-10-24 (section 7).
Amended 2026-10-26 (section 6: `pigeon-net`).
Amended 2026-10-29 (section 8).
Amended 2026-10-30 (section 8: `CLIPPY_CONF_DIR`).
Amended 2026-10-31 (section 9).
Amended 2026-11-01 (section 11).
Amended 2026-11-02 (section 10).
Amended 2026-11-03 (sections 10, 11: the `--cap-lints` route).
Amended 2026-11-05 (section 8: file bans).
Amended 2026-11-13 (section 10).
Amended 2026-11-19 (section 12: `pigeon-new-device`; section 3 rows; section 8 list).
Amended 2026-11-24: the values and rules of spec §2.1, §2.2 and §2.2.1, the `sdk` and `cli` bullets of spec §5 and the decision rows of the crate graph are in section 13, the decision row of the crypto-library exceptions in section 6, the reasons for Rust in section 1; the edge row of `pigeon-core` to `pigeon-image` is marked not built yet.
Amended 2026-11-25: section 14: the record backend, the edge `store -> core` and the crate `pigeon-libp2p-client`, all decided and not built yet; the why-text of six rows of the section 3 table, the one of `core -> image` saying allowed, not declared; section 7; the wording of `core -> image` in sections 3, 7 and 13; the same text in section 13, with rules 3 and 6 of 13.3 reworded and a decision row in 13.5; the decision rows of section 6; ADR 0028.
Amended 2026-11-26: section 4: the reasons and the per-target sources of the monotonic clock, moved out of the module doc of `crates/platform/src/monotonic.rs`.
Amended 2026-11-28 (sections 10, 11, 13.3: the repository route of the cap and of lint flags is row 6, a gate-file edit).

## 1. Context

Spec §2.2 fixes two chains, `crypto` ← `core` ← `sdk` ← {`client`, `cli`, `sdk-node`} and
`node` → {`proto`, `crypto`, `net`} (never `core` or `sdk`). It does not say where `proto`, `store`,
`net` and `platform` sit; this ADR fixes the whole graph (section 3). Two edges go beyond the spec's
chains:

1. **`crypto -> platform`.** spec §3.13.5 rule 11: the heap buffers of `Seed`, `IdentityPrivateKey` and
   `HistoryKey` come from a locked-allocation port in `crates/platform`, because only
   `platform` may hold platform `cfg` (`mlock`/`VirtualLock`, a no-op on wasm). `crypto` must call it
   and keeps no `unsafe` or platform call of its own.
2. **`node -> platform`.** The node holds secrets (its identity, mailbox keys) and must call
   `pigeon_platform::harden_process` at start-up (no core dumps, spec §3.4 item 4).

A conflict comes with the first edge: a `SystemClock` **in `platform`** that implements a `Clock`
trait of `crypto` needs `platform -> crypto`, which with `crypto -> platform` is a cycle. Cargo rejects a
normal-dependency cycle but accepts one closed by a dev-dependency, so the guard has to forbid it explicitly.

**Why Rust everywhere.**

- A single language for everything critical.
- Protocol types are shared between node and client.
- The postinstall patches to helia, orbitdb, kad-dht and libp2p disappear.
- libsignal and OpenMLS are native Rust.

## 2. Decision

1. **`platform` is a leaf.** Its only internal dependency is the Win32 leaf `pigeon-win32` (section 11), which
   depends on no internal crate. It holds the operating-system services the other layers consume: process
   hardening, the locked-allocation port, the clock, and later keychain, disk and transport adapters (§2.1).
   Being a leaf is what makes `crypto -> platform` safe: nothing below `crypto` can reach back up.
2. **`crypto -> platform` is allowed** (locked-allocation port, spec §3.13.5 rule 11). Only `crypto` may
   use cryptographic libraries (§2.2, `[crypto]` of `metadata_check.py`), and that rule applies to `platform` too:
   `platform` allocates, locks and wipes bytes, it never derives, encrypts or signs.
3. **`node -> platform` is allowed** (process hardening). `node` already reaches `platform`
   through `net`; the direct edge only lets it name `harden_process`. `node` still never reaches
   `core` or `sdk`, not even transitively.
4. **The clock conflict is resolved by moving the `Clock` trait into `platform`.** The port is a
   generic time source, not cryptography. `pigeon_platform::clock` defines the trait and the `SystemClock`
   adapter; `pigeon_crypto::clock` re-exports the trait, so `pigeon_crypto::clock::Clock` and every existing
   signature stay valid. `platform` never depends on `crypto`. Where each part lives: section 4.
5. **`core` stays free of direct I/O** (§2.1): its direct edges are `crypto` and `proto`, and the
   pure codec leaf `image` is allowed with the first use (section 7; no I/O, no platform call). With decision 2 it reaches `platform`
   transitively through `crypto`, which is harmless: Rust code can name only its direct dependencies, so
   `core` cannot call `platform`. `core` reaches neither `store` nor `net`, not even transitively.

Alternatives rejected for the clock:

- **`SystemClock` in `sdk`**: `node` cannot depend on `sdk` (§2.2), and the wasm path needs platform `cfg`, which only `platform` may have.
- **Trait stays in `crypto`, implemented for `pigeon_platform::SystemClock`**: `platform` could not ship the fixed-clock double (it cannot implement a `crypto` trait).
- **A new leaf crate for the trait** (`pigeon-time`): one trait does not justify a crate of its own (section 7's codec does).

## 3. Allowed edges

One row per allowed edge, read "row crate may depend on column crate". A crate with no edge has one
row with `—`. Every dependency kind counts (normal, build, dev) and any internal edge not listed
fails `just guards` (`[direction]` of `metadata_check.py`). This table is parsed by `tools/guards/tests/adr_graph.rs`:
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
| `pigeon-store` | `pigeon-platform` | Disk location, key files and the profile lock of the `SQLCipher` backend; the platform primitives of any other backend live in `platform`, never in `store` (ADR 0028 section 2.1). |
| `pigeon-net` | `pigeon-crypto` | Authenticates peers and records with the identity keys behind the facade. |
| `pigeon-net` | `pigeon-proto` | Sends and receives the wire types. |
| `pigeon-net` | `pigeon-platform` | Per-platform transport (TCP/QUIC native, WebTransport browser, §2.1). |
| `pigeon-core` | `pigeon-crypto` | §2.2 chain `crypto` ← `core`: account, device and sync logic over the crypto facade. |
| `pigeon-core` | `pigeon-proto` | Builds and reads the wire types of its flows; `core` does no I/O and owns no port (ADR 0028 section 2.4). |
| `pigeon-core` | `pigeon-image` | Not built yet: no code of `pigeon-core` calls `pigeon-image`, `DisplayPng` does not exist and `pigeon-core` has no dependency on it (PS-1597); the edge is allowed and checked (this row and `ALLOWED_EDGES` of `metadata_check.py`), and the first use adds the dependency. Designed use: builds and validates the pictures of `Profile` and link previews; re-exports `DisplayPng` for `sdk` (ADR 0017 sections 2.4 to 2.6). |
| `pigeon-new-device` | `pigeon-crypto` | The keys and bundle types of the linking and the `Clock` and `MonotonicClock` it is given, behind the facade (§2.2; section 12). |
| `pigeon-new-device` | `pigeon-proto` | The wire types of the mailbox protocol that its connector port carries (section 12). |
| `pigeon-new-device` | `pigeon-core` | Padding, envelope and account derivation that the two sides of the linking share (section 12); `core` has no I/O, so the edge adds none. |
| `pigeon-new-device` | `pigeon-net` | Only the wire types of `/pigeon/directory/0` that its connector port names; no transport, because `libp2p` is not a dependency of the crate (section 12). |
| `pigeon-sdk` | `pigeon-core` | §2.2 chain `core` ← `sdk`: the stable API over the domain logic. |
| `pigeon-sdk` | `pigeon-crypto` | Hands crypto types (`Clock`, keys' public halves) across the public API. |
| `pigeon-sdk` | `pigeon-proto` | Exposes wire-level identifiers in events. |
| `pigeon-sdk` | `pigeon-store` | Opens the profile database and uses the typed record modules over the record backend of `store` (ADR 0028 section 2.1). |
| `pigeon-sdk` | `pigeon-net` | Uses the wire codecs of `net` and hosts the libp2p adapters of its ports; both leave `sdk` for `pigeon-libp2p-client` and this row goes with them (ADR 0028 section 2.4). |
| `pigeon-sdk` | `pigeon-platform` | Wires platform adapters (clock, keychain) into the ports of `sdk`. |
| `pigeon-sdk` | `pigeon-new-device` | Runs the new-device state machine and implements its ports over the store and the node connection (section 12). |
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

The graph properties the guard proves (acyclic, the leaves, what `node` and `core` cannot reach) are in section 13.3,
"Graph".

## 4. Where the clock lives

Section 13.3, "The `Clock` trait", holds the layout. The reasons:

1. The trait moves to `platform`, not `SystemClock` to `crypto`, because `platform` must never depend on `crypto`
   (decision 4).
2. The one call site of `SystemTime::now` carries `#[expect(...)]`, not `#[allow(...)]`: an unfulfilled
   expectation fails `clippy -D warnings`, so the attribute is its own negative control. It breaks the build if the
   lint ever stops firing, for example when the `clippy.toml` entry is removed.
3. `pigeon-crypto` is never added to `crates/platform/Cargo.toml`, not even under `[dev-dependencies]`: a dev edge
   closes the cycle that Cargo accepts and the guard must refuse (section 1).
4. **The monotonic clock (`crates/platform/src/monotonic.rs`).** `pigeon-crypto` re-exports `MonotonicClock` as `pigeon_crypto::local_protection::MonotonicClock`, the same way as `crate::clock::Clock` (this section): the adapter needs platform `cfg`, which only this crate may have, and it must implement the port. A deadline measured on a clock that stops while the machine sleeps outlives the suspend: a laptop closed for an hour with a pending linking (ADR 0025 section 2.8.4, value LV10) or with a new device waiting for its device list (ADR 0025 section 2.8.5, value LV12, "measured on a monotonic clock that counts the time the device is suspended") would wake up still inside its window. `std::time::Instant` is such a clock on Linux, Android, macOS and iOS (`CLOCK_MONOTONIC` and `CLOCK_UPTIME_RAW`). `SuspendCountingClock` reads, per target:
   - **Linux and Android**: `CLOCK_BOOTTIME`, "identical to `CLOCK_MONOTONIC`, except that it also includes any time that the system is suspended" (`clock_gettime(2)`), through `rustix`.
   - **macOS, iOS and the other Apple targets**: `CLOCK_MONOTONIC`, which on Apple "will continue to increment while the system is asleep" (Apple `Libc`, `clock_gettime(3)`). `Libc` computes it as the calendar time minus the boot time, and the kernel moves the boot time by the same amount when the calendar is set (`xnu`, `clock_set_calendar_microtime`), so setting the device clock does not move it. `mach_continuous_time` also counts sleep, but only through an `unsafe` foreign call, which this crate forbids (`unsafe_code = "forbid"` in the root `Cargo.toml`); `rustix` reads `CLOCK_MONOTONIC` safely. Apple's `CLOCK_UPTIME_RAW`, the one `std` uses, "does not increment while the system is asleep".
   - **Windows**: `std::time::Instant`, which is `QueryPerformanceCounter` there. Microsoft documents that it returns "the total number of ticks that have occurred since the Windows operating system was started, including the time when the machine was in a sleep state such as standby, hibernate, or connected standby" ("Acquiring high-resolution time stamps"). `QueryInterruptTime` counts sleep too, but only through an `unsafe` foreign call.
   - **The browser (`wasm32`)**: no browser API promises to count a suspend (the High Resolution Time specification leaves it open and engines differ), so a reading is the larger of the `performance.now()` time and the `Date.now()` wall time since the clock started. A deadline therefore ends at the first of the monotonic deadline and a wall-clock deadline taken at start: a wall clock moved forward can only end it earlier, and one moved back never extends it, because the monotonic part still counts.

   Every other target fails to compile: a clock that silently stops during a suspend must not ship. Two rules hold on every target, whatever the source does:
   - the reported time never decreases (a high-water mark), so a wall clock that jumps forward and then back on the web cannot reopen a deadline it already ended;
   - a reading that cannot be taken (on the web: no `performance` object) fails closed. From then on every read reports `UNREADABLE_READING_STEP` more than the read before, so every deadline open at that point ends at the next read instead of waiting on a clock that does not run.

## 5. Consequences

- **Spec text.** Spec §2.2 lets `node` also depend on `platform` (process hardening, this ADR); the
  prohibition (never `core` or `sdk`) is unchanged.
- **Changing the table** needs a technical-director review and an amendment of this ADR; the
  sync test makes a change in only one of the two places fail.

## 6. Cryptographic toolkits below other crates

**Context.** Spec §2.2 and this ADR say only `crypto` depends on cryptographic libraries. The guard checked only
direct dependencies (`[crypto]` of `metadata_check.py`, `CRYPTO_PATTERNS`), and it names `rusqlite` as not cryptographic. The gap: a
crate can enable a feature that pulls a native cryptographic toolkit below it, and no rule would notice. `crates/store`
does: `rusqlite` with `bundled-sqlcipher-vendored-openssl` makes `libsqlite3-sys` depend on `openssl-sys` and
`openssl-src`. The `libp2p` facade brings `ring` (through `libp2p-noise` -> `snow`, and `libp2p-quic`) and
`aws-lc-rs` / `aws-lc-sys` (through `libp2p-quic` -> `quinn-proto`) below `pigeon-node`, `pigeon-sdk` and `pigeon-net`.

**Decision.** The values are in section 13.3, "Cryptographic toolkits below other crates". The reasons:

1. **Two groups of exceptions, nothing else.** SQLCipher needs a crypto provider for page encryption of the database
   at rest (spec §3.4, §3.14.2); the vendored build keeps it reproducible and independent of a system
   OpenSSL. It is not a protocol primitive of Pigeon Swarm. The `libp2p` toolkits are what Noise and QUIC/TLS pull
   in under the facade rule. `ring` is not pure Rust (it has a C and assembly core) and `aws-lc` is a native C
   library; both are listed, not waved through.
2. **Store code never calls OpenSSL directly.** The direct-dependency rule and `unsafe_code = "forbid"` keep any
   store source from naming `openssl` or writing FFI to libcrypto; the database key reaches SQLCipher only through
   `pigeon-crypto`.
3. **The closure is checked, not only the direct dependencies** (`[transitive-crypto]` of `metadata_check.py`), because a wrapper crate
   could add the same kind of dependency below any other crate. The RustCrypto crates and the Rust TLS and Noise
   stacks are not on the list: the facade rule accepts them and they are not a second native implementation.
4. **The allow-list is explicit and bound to a gateway.** An entry excuses a package only below its gateway, the
   crates.io package named by the member's own lock entry, so a git or path package with the same name excuses
   nothing. The lock is unified over the workspace and cannot say which crate enabled a feature, so a second check
   refuses a member that enables the feature without an entry of its own. A malformed or stale entry stops the guard
   (exit 2); it is never a pass.

**Consequences.** Adding a native toolkit anywhere but under `pigeon-crypto` fails `just guards` until an
amendment adds an entry, reviewed by security-lead. The feature-unification effect on `Cargo.lock` and the
follow-up (PS-280) is in section 13.3. The check reads `Cargo.lock` only, so it runs offline on
hand-written fixtures.

**The decision row of the spec table** (the recorded exceptions, as the table of the design states them):

| Topic | Decision |
|---|---|
| Crypto-library exceptions (ADR 0004 §6, §3.14.2; 2026-10-23) | section 13.2 "only `crypto` depends on cryptographic libraries" has two recorded exceptions, nothing else: OpenSSL, vendored by `openssl-src` and linked by `openssl-sys`, below `rusqlite` with the feature `bundled-sqlcipher-vendored-openssl`, enabled by `pigeon-store` alone, for SQLCipher page encryption (store code never calls OpenSSL directly; the SQLCipher and SQLite C sources come from the crate `sqlcipher-src` 420.0.0, which also carries libtomcrypt sources that the native build does not compile, and no new toolkit is linked; the `wasm32` SQLCipher route would compile libtomcrypt and is not built in v1, §3.14.2); and the `libp2p` transport toolkits `ring` and `aws-lc-rs` / `aws-lc-sys`, accepted below the `libp2p` facade of `pigeon-node`, `pigeon-sdk` and `pigeon-net`, which records what Noise and QUIC/TLS pull in under the existing facade rule (`ring` is not pure Rust; `aws-lc` is not removed: there is no ring-only TLS provider, and `aws-lc-rs` stays as the only `X25519MLKEM768` source). The guard (`just guards`) walks the dependency closure of every crate but `pigeon-crypto` for cryptographic toolkits (`openssl*`, `boring*`, `aws-lc*`, `ring`, `wolfssl*`, `mbedtls*`, `botan*`, `nettle*`, `gnutls*`, `bssl*`, `s2n-tls*`, `pqcrypto*`, `oqs*`, `secp256k1-sys`, `blst`, `native-tls`, `libsodium-sys*`, `sodiumoxide`) and allows only the entries of an explicit allow-list (`tools/guards/crypto-exceptions.txt`); not built yet: the `libp2p` toolkits leave `sdk` with the adapters (ADR 0028 §2.4), and the exception of `pigeon-sdk` is then recorded for `pigeon-libp2p-client` |

## 7. The image codec crate `pigeon-image`

**Decision** (ADR 0017 section 2.8, accepted on the security-lead approval; its encoder choice,
ADR 0017 section 2.3, stays proposed until PS-355). A new leaf crate `pigeon-image` (`crates/image`): a
pure-Rust image codec that depends on no internal crate. Its only allowed dependant is `pigeon-core` (the edge
`core -> image`, allowed; the dependency comes with the first use); `core` will re-export what `sdk` must name, as it does for `Clock`. `node`, `net`, `crypto`, `proto` and
`platform` never reach it, so the node carries no codec; `store` reaches it only through the edge `store -> core` of
section 14, which adds no I/O because `image` is pure computation. The reasons, and why not `core`, `platform` or
`sdk`, are in ADR 0017 section 2.8. The two rows are in the section 3 table; the codec rule and its list are in section 13.3,
"The image codec crate". A second rule of the same script, `[transitive-codec]`, refuses the same
packages anywhere in the closure of a member other than `pigeon-image` (a member's own dependencies are walked, never
another member's), so a third-party crate cannot carry a codec into a crate that may not name one.

## 8. Adding a crate, and the clippy ban list every member carries

Clippy reads the nearest `clippy.toml` only, so a crate that has no file of its own falls back to the root file
and is not subject to any ban. The ban list is therefore one file, `tools/guards/clippy-bans.toml`, and each
member's `clippy.toml` repeats the entries that reach it; `Rule::ClippyBans` compares them. The values are in section 13.3,
"The clippy ban list". The reasons:

- **`CLIPPY_CONF_DIR` is a closed list of exact lines, not a search for exports.** Clippy reads it from the
  environment, so a value from a shell, a setup script or a build file would lint a run against another
  `clippy.toml` and drop the ban list. A search for exports would miss a spelling; the list names the one line that
  is allowed.
- **File bans are a hand-written block**, so a deleted or misspelled entry in one member is residual row 6 of
  section 10: review reads every edit of a `clippy.toml`.
- **A crate that needs `unsafe` is not added by this list.** `unsafe_code` is `forbid` in every member and only
  `pigeon-win32` may lower it (section 11).

The crates added by the list so far are `pigeon-image` (section 7), `pigeon-win32` (section 11) and `pigeon-new-device` (section 12).

## 9. Dev-only `test-support` edges: the Argon2 group holder and the device signing key of `sdk`

**Context.** A derivation of the password KDF at the production cost allocates a matrix of 256 MiB or more (spec
§3.3.4), and `.config/nextest.toml` caps how many run at once with the nextest group `argon2-heavy`. The production
entry of `pigeon-crypto` (`kdf::derivation::argon2id`) fails a nextest test outside that group
(`crates/crypto/src/argon2_group.rs`). The check is compiled only under `cfg(test)` or the `test-support` feature of
`pigeon-crypto`, so a product build never carries it (`tools/dev/product-artifact-check.sh`). A test build of another
crate gets the check only when its own graph enables the feature: `cargo nextest run --workspace` unifies it from any
dev-dependency of the workspace, but `cargo nextest run -p <crate>` does not, and a crate whose `-p` run derives
without the check is an escape. `pigeon-sdk`, `pigeon-store` and `pigeon-node` already have a `crypto` edge and add
the feature in their `[dev-dependencies]`. Two crates cannot:

- `pigeon-cli` opens profiles (production Argon2id) in its tests through `sdk`, and spec §2.2 gives it no `crypto`
  edge. A feature of `sdk` that forwards `pigeon-crypto/test-support` is refused by the `crypto-test-support` rule,
  so the feature cannot travel through `sdk`.
- `pigeon-crypto` itself: its unit tests have `cfg(test)`, but its integration binaries (`tests/*.rs`) link the
  library without it.

The third edge is of another kind: `pigeon-sdk` has no `crypto` feature to forward. Its self dev-dependency compiles
`Profile::device_for_test`, the one way for the integration tests of `sdk` to reach the device signing key without a
`SendPermit` (ADR 0027 section 2.4), and no product build carries it.

**Decision.** Three dev-only edges, each allowed only as a `[dev-dependencies]` entry whose features are exactly
`["test-support"]`:

<!-- crate-graph-dev-only:begin -->
| Crate | Dev-dependency | Feature | Why |
|---|---|---|---|
| `pigeon-cli` | `pigeon-crypto` | `test-support` | Compiles the Argon2 group holder into every test build of `cli`, also `-p pigeon-cli`; its tests open profiles through `sdk` (PS-832). |
| `pigeon-crypto` | `pigeon-crypto` | `test-support` | Self dev-dependency: compiles the holder into the integration binaries of `crypto`, which link the library without `cfg(test)`; cargo resolves it to the same package (PS-832). |
| `pigeon-sdk` | `pigeon-sdk` | `test-support` | Self dev-dependency: compiles `Profile::device_for_test`, the one way to reach the device signing key from outside the crate, into the integration binaries of `sdk`, which link the library without `cfg(test)`; cargo resolves it to the same package. |
<!-- crate-graph-dev-only:end -->

The rules are in section 13.3, "Dev-only `test-support` edges". They are not product edges: they are not in
the section 3 table, so the graph properties are unchanged. Changing this table needs the same review as section 3,
and the sync test fails when only one side changes. The reasons for the other rules: `[direction]` accepts the
edge only with exactly its feature, so a product build never carries `test-support`; and
`tools/dev/nextest-groups-check.py` requires the feature in every package whose graph reaches `pigeon-crypto`, so a
new crate cannot add tests that derive outside the holder.

## 10. The attacker class of the guards and the residual that sits outside the repository

**Attacker class (user decision 2026-11-01; amended 2026-11-28 to the careless contributor).** The guards of this repository hold against a careless contributor: a shape that such a contributor can produce is an escape that blocks and is closed in code with a permanent fixture. A guard names a fact the diff cannot show (dependency or macro output, feature unification, the compiled set, shipped artifacts) or a silent harm to an app user that review could miss. A check-gaming edit of a gate file is held by the `GATE-CHANGE` verdict, the approve of the security-lead or the technical-director and the diff-tree hash of row 8; a check-gaming shape in product source is held only where a compiler-level holder sees it, and otherwise it is row 6. No lexical spelling hardening is required. A deliberate writer to the repository, or code that already runs on the host, the Docker daemon, a build script or a procedural macro on the gate path, is outside what any repository file can stop, is recorded as a residual row with the user's sign-off, and is left to independent review, dependency review and the milestone gate run on the Forgejo runner from a checkout of the milestone tip on new volumes (row 8).

**Status.** Rows 1 to 5 were signed by the user on 2026-11-01, to be reviewed again in the M5 hardening work (PS-911). Row 6 changed wording on 2026-11-02 and row 7 is new: both signed by the user on 2026-11-03 (delegated to the safest option on the security-lead review), and so is the addition to ADR 0002 R7 (section 2.10). Row 8 is new on 2026-11-27 and signed the same way as rows 6 and 7. The attacker class and row 6 were amended on 2026-11-28 (the T1 class; the source scans read the tracked files and no longer follow the module tree), delegated the same way. The sign-off cell of each row below is the record.

**Context.** A plan existed to make every clippy run read the build the product ships, with a held entry
script and SHA-256 pins on every gate file. The user dropped it on 2026-11-01 (the guard re-scope, decision D1):
the held entry, `Rule::ClippyRows` and the digest table are not in the repository, and the useful part of the work
is plain clippy rows in the `justfile`. What remains true is the attacker class above. A guard names a
fact the diff cannot show or a silent harm to an app user that review could miss; it does not try to stop someone
who writes the repository on purpose, or who already runs code where the gate runs. This section lists those things.
It is not a place for an input shape that a careless contributor can produce and that defeats a stated bound: such a
shape is an escape, it blocks the card and is closed in code (the review guide, "Escape versus residual"). Every row below is a cost the design still allows,
with the attacker it needs and the test that pins the bound, or the statement that no test can.

**Decision.** The eight rows are accepted as residual, each only with the user's sign-off on that row.

| Row | What is outside the repository | Attacker and cost | Test that pins the bound | User sign-off |
| --- | --- | --- | --- | --- |
| 1. Host shell | The shell that starts `./dev`: a function or alias on the host that replaces the wrapper or `docker` itself runs before any file of the repository. | Code execution as the developer on the host, which already reads every secret and source the gate protects. | None exists: no process inside the gate runs before the host shell. `./dev` forwards into the container the names of its own list (the `ENV_FLAGS` loop and the fixed `-e` lines of `dev`), so a `RUSTFLAGS` of the host shell does not reach it by that route; but `dev` also appends `DEV_DOCKER_ARGS` raw to `docker run`, so `DEV_DOCKER_ARGS="-e RUSTFLAGS=..."` on the host reaches the container; the milestone mode of the gate job (row 8) runs every step under `env -i` with a literal list of names that omits it, and refuses to start when a compiler wrapper or a rustc flag reaches the container (row 7). Both are properties of the scripts that review reads, not tests; the gate probes plant the variable and require the refusal. | 2026-11-01 |
| 2. Docker daemon | Its configuration, a registry mirror, an image tag that is rebuilt under the same name. | Control of the daemon host (root on it), or of the registry the tag is pulled from. | None exists for the daemon. For a rebuilt tag, the wasm image is keyed on the content of its base image and `tools/dev/wasm/selftest.sh` pins that selection (the cases `the same base image id must keep the tag` and `a rebuilt base under the same tag (new id) must change the derived tag`); the key-type lint image is selected by the tag of its base image and carries the hash of its recipe (`tools/dev/keylint-image-selftest.sh`). Both run in `just ci-selftest`. | 2026-11-01 |
| 3. Base images | Trust in the publisher of each base image at the digest the Dockerfiles pin. | The publisher, or whoever can publish under that digest (a broken hash function). | The base image reference is a digest on a line of `tools/dev/Dockerfile`, `Dockerfile`, `e2e/cli/Dockerfile` and (the Node image) `tools/dev/wasm/Dockerfile`: a changed base is an edit that a reviewer reads in the diff. No test can judge the publisher. | 2026-11-01 |
| 4. Fetches during an image build | `rustup component add`, `rustup target add`, `rustup toolchain install`, `cargo install` and the apt mirrors fetch at build time: in `tools/dev/Dockerfile` (components, targets, apt, and `cargo install --locked` at exact versions of `just` 1.59.0, `cargo-nextest` 0.9.149, `cargo-deny` 0.20.2, `cargo-llvm-cov` 0.9.1 and `cargo-mutants` 27.1.0, whose `.crate` sha256 the same `RUN` checks), `tools/guards/keylint/Dockerfile` (the pinned nightly with `rustc-dev`, which the `guards` recipe runs), `tools/refactor/Dockerfile` (the pinned nightly and `cargo install` of `cargo-public-api`), `tools/dev/wasm/Dockerfile` (targets, `cargo install` of `wasm-bindgen-cli`, apt) and `tools/dev/fuzz/Dockerfile` (`cargo install --locked` of `cargo-fuzz` 0.13.2, which `just fuzz-run` builds on the host). None of these is pinned by digest, and the digest-pinned base image does not cover them. | The operator of the rustup distribution server, of an apt mirror or of the crates.io registry (for `cargo install`), or a network position between them and the builder. | Partial: the toolchain channel is pinned (`rust-toolchain.toml`, which must equal the Rust version of `tools/dev/Dockerfile`; `RUSTUP_AUTO_INSTALL=0` there makes a mismatch fail instead of downloading another toolchain) and the Python packages are hash-pinned (`tools/dev/requirements.txt`, `tools/dev/requirements-build.txt`, installed with `--require-hashes`); the version of each installed tool is a build argument (`NIGHTLY`, `CARGO_PUBLIC_API`, `WASM_BINDGEN_VERSION`) or an exact version in the install line (`cargo-fuzz@0.13.2`, installed with `--locked`); and the key-type lint (the `toolchain` stage of `tools/guards/keylint`, `lib-stages.sh`) compares the `rustc -vV` commit of the fetched nightly with the pinned `RUSTC_COMMIT` and stops on a difference. The fetched components, targets and apt packages are not compared with a digest; no test can. | 2026-11-01 |
| 5. Named volumes | The registry, git, target and `sccache` volumes. The extracted registry source in the registry volume is not re-verified against `Cargo.lock` after the first extraction. | Whoever can write to the Docker volumes of the host, which is the Docker daemon operator of row 2. | Partial: `cargo build --locked` checks the lock file and the checksums of the registry index at download, and the milestone gate runs in a checkout of the tip on a target volume that the job creates and refuses to reuse (the gate guide, "M1 gate"; `docs/dev.md`, "Done evidence and the Forgejo gate executor"), so it starts from no earlier build output; the registry and git volumes are reused by that run. A modified extracted source in a reused registry volume is not detected; no test can. **Target volume:** cargo decides that a unit is fresh from the mtime of its sources against the build time it recorded, so a source edit with an old mtime (`rsync -a`, `touch -d`, a restored copy) leaves a stale result on a reused target volume. That is not a residual for the tests and clippy of the card tier: `just ci-crate-review` removes the build output and the fingerprints of every package whose source is null (`just ci-crate-clean-only`: the one piece of own code of the card tier, no standard tool forces a rebuild of path packages only), nested trybuild builds included, checks that none is left, and runs the tests and clippy; the audit pass, the key-type lint build and the guard tool clean first (consequence 4). The doc, members, product and wasm stages stay owner-tier on a reused volume, and the gate from a new volume holds them, failing loud. **Card-tier test selection (LOW, fails closed):** the card tier selects tests with nextest `rdeps(<package>)` plus the one union `card_always_on` of the `justfile`, and no completeness guard or anchor check reads that union any more. A new test that reads files outside its crate and is not added to the union, or a renamed union test, is skipped by the card tier for cards outside its `rdeps`; it still runs in the `just ci` of the closing gate (every test), so the gap is a detection delay and never a silent pass at a gate. Example: a card in `pigeon-node` breaks the wire that `pigeon-sdk` `node_wire` drives and `node_wire` fell out of the union; no group run sees it before the gate. Fix in place: each union term was proved to list a test when the union was written, and the reviewer of a card that adds a test reading outside its crate checks the union. Closing card: PS-911 (M5, build-trust residuals). | 2026-11-01 |
| 6. An edit of a gate file, visible in the diff | A gate file edited by anyone: the `justfile` (its stage list `ci_stages` and its recipe bodies), `deny.toml`, `clippy.toml`, a script under `tools/` that no self-test reads, a guard rule or its table, a lint flag or a `--cap-lints` word in any gate file (the `justfile`, `dev`, a Dockerfile, anything under `tools/` or `e2e/`; no guard reads those files for flags). Also a compiled reference that the source scans of the guard tool no longer follow, because they read every tracked `*.rs` of a crate and not its module tree: a `mod`, `#[path]` or `include*!` that reaches a file outside the crate, inside its `tests/` or `benches/` folder, under a name that is not `*.rs`, or through a folded spelling; a reference or a target `src_path` that names no file (rustc or cargo refuses it, unless a build script writes the file, and every build script has a reviewed digest row of `REVIEWED_BUILD_SCRIPTS`, which is the bound); an inline `mod` in a block; a compiled reference into an exempt fixture tree (`tools/` is a gate path). Since PS-1147 the clippy-cfg rule reads the identifier `clippy` inside an attribute or a `cfg!`, `cfg_select!` or `cfg_if!` argument (comments and strings skipped, `clippy::` paths allowed). A macro that takes the name from its arguments or a path, a string that a dependency macro turns into tokens, and an escape in a manifest string are this row (closing PS-911, M5). Build scripts keep their SHA-256 rows, manifests and cargo config their `cfg` group rule, and a `.cargo` entry stays refused everywhere. | A shape that defeats a guard and leaves the rule, its fixture and the gate file untouched is an escape and blocks. An edit of the gate file itself, by anyone, is this row: a contributor whose change the one reviewer of a two-step card does not read closely, or a reviewer who approves a change they did not diff. | An edit of a guard rule is pinned by its fixtures (`tools/guards/tests`, `tools/guards/fixtures`). The gate files are not pinned: `ci_stages` is read only by `tools/dev/product-artifact-check.sh` and `tools/dev/wasm/checks.sh`, and only for the words `product` and `wasm`, so removing `guards`, `clippy` or `deny` from it, or an entry added to `ignore` in `deny.toml`, turns no test red, and a clean clone runs the same `justfile`: one edit, nothing red. The gate report compares the stages run with the previous gate (the gate guide, "M1 gate"). For the compiled references of the cell above, the bound is the compiler holders, which see every compiled file whatever its path (clippy `disallowed-*` on the `--all-targets` rows, the key-type lint rules K1 and V, rustc `forbid(unsafe_code)`); the crate-level source scans that skip `tests/` do not see a file pulled in from there (the crypto `trusted_revocations`, capability files and linking witness, the node `surface_guards`, the sdk linking source tests), and no test pins that. Review alone holds it, and the two-step lane has one reviewer: security-lead reads every edit of a gate script, `clippy.toml` or `deny.toml`, and every new build script, procedural macro, `allow`, `expect` or `cfg(clippy)`. Four checks see part of the clippy stage. `tools/dev/lint-oracle.sh` compares `just --show` of the `clippy` and `lint-oracle` recipes with the reviewed text at the clippy stage, so a prefix, a `--config` argument, a shebang, a `[script]`, `[env]` or `[working-directory]` attribute, a parameter, a second dependency or an extra line fails that stage (`tools/dev/lint-oracle-selftest.sh`, cases R1 to R11). The `ci` recipe of the `justfile` is the stage runner: for each word of `ci_stages` it runs `/usr/bin/env -i <literal list of names> <just by absolute path> --justfile <this justfile> <stage>`, keeps going after a red stage and exits 1 when any stage was red. The names of the list are copied from the outer process when they are set (`PATH`, `HOME`, the cargo and rustup homes, the target directory, the cargo build knobs, the git configuration that `dev` injects, the compiler cache variables, `RUST_BACKTRACE`, `RUST_LOG`) and an unset name stays unset; no glob or prefix expansion is used, so no `JUST_` variable, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `BASH_ENV` or exported function of the outer process reaches a stage. A justfile export, `set export`, recipe attribute, recipe prefix or outer variable therefore cannot make a stage skip its dependencies, run dry or read another justfile, short of code that a shell of the gate runs (below) (cases J10 to J15 of the lint-oracle self-test; J14 and J15 expect the planted variable absent from the stage). `tools/dev/clippy-rows-selftest.sh` (P1 to P6) runs `just clippy` with a red stub oracle and requires the recipe to fail with no row started, which a shebang, a script attribute or a second definition of `lint-oracle` would hide, and requires the word `clippy` in `ci_stages`. The text of the `ci` recipe is held by review alone; case 41 of `tools/dev/guards-select-selftest.sh` pins only that it passes `ci_stages` and starts the stages under `/usr/bin/env -i`. The self-tests run in `just ci-selftest`, which is no gate stage. Still review alone, and closing in PS-911 (M5: the row of the deliberate repository writer): the dependency deleted from `clippy` together with that self-test; `--no-deps` added to the `ci` recipe, or its `env -i` edited out, together with the case 41 pin; the word `clippy` removed from `ci_stages` together with the P6 pin; a compiler wrapper (`RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, `build.rustc-wrapper`), a program on the gate path that can add any flag, a non-lint one such as `--cfg` included, or act on the crate name, the profile or its arguments, which the oracle sees only when it lowers a lint of a planted crate; code that a shell on the gate path runs from a file or a variable (a `BASH_ENV` or `ENV` file, an exported function, a `set shell` program), which can replace a builtin or keyword of the shell that runs the `ci` recipe (`/usr/bin/env` and `just` are absolute paths, so a function of that name cannot replace them, but that is not a bound on such code in general); and a `cargo --config` file in a stage that no lint result relies on (`test`, `product`, `doc`). | Signed 2026-11-01 as a digest row. New wording: Signed by the user, 2026-11-03: delegated to the safest option on the security-lead review. Amended 2026-11-09: delegated to the safest option on the security-lead holder note A3 and A5 (user delegation 2026-11-08). Amended 2026-11-13: the stage runner is the `ci` recipe under `env -i`; delegated to the safest option on the security-lead holder note A3. Amended 2026-11-28: T1 attacker class (SL-CIDEC 2026-11-10 pick); cards brought into M1.5 by the user 2026-11-27; delegated to the safest option on the security-lead review (user delegation 2026-11-08). Amended 2026-11-28: R12 token scan; delegated to the safest option on the security-lead review (user delegation 2026-11-08). Amended 2026-11-28: R9 deleted; delegated to the safest option on the security-lead review (user delegation 2026-11-08). |
| 7. `--cap-lints` in the environment of the build | The environment of the build. `--cap-lints allow`, `--cap-lints warn` or `--cap-lints deny` in `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS` (separator `0x1f`), `CARGO_BUILD_RUSTFLAGS` or `CARGO_TARGET_<host>_RUSTFLAGS` lifts `forbid(unsafe_code)` for every member, the leaf rule of section 11 item 5 included (a member's `unsafe` then compiles), because the cap lowers every lint: under `allow` and `warn` even a bare `unsafe` block compiles, and `deny` removes the E0453 refusal of a source `allow(unsafe_code)`, so that source's `unsafe` compiles while a bare block stays refused; `forbid` is the only harmless cap level (probed on `rustc` 1.99.1). | Code or configuration on the gate that can set a build variable: the host shell, `DEV_DOCKER_ARGS` (`dev` appends it raw to `docker run`, so `-e RUSTFLAGS=...` reaches the container; the milestone mode of the gate job omits it from the `env -i` list of every step and refuses a container that has a compiler wrapper or a rustc flag), a container or daemon setting, a runner variable. This row is the environment route only. The repository-file route is row 6: every file that can carry such a flag is a gate path (the `justfile`, `dev`, the Dockerfiles, everything under `tools/` and `e2e/`), so its edit needs the `GATE-CHANGE` approve of row 8, whatever the spelling of the flag; a cargo configuration file is refused anywhere by `Rule::ClippyCfg` and the root configuration must decode empty (`tools/guards/keylint/lib-holders.sh`); the oracle holds the environment route and the root `.cargo` as before. The clippy stage holds this route in code: the compiler oracle `tools/dev/lint-oracle.sh` (the recipe `lint-oracle`, a dependency of `clippy`, so no row starts when it is red) inherits the whole environment of the stage and runs real cargo on five planted crates. A flag that reaches `CARGO_ENCODED_RUSTFLAGS` of a build script is refused whatever its kind (`RUSTFLAGS`, `RUSTFLAGS=@file`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, the target variables, a config file in `CARGO_HOME` or `.cargo`, `DEV_DOCKER_ARGS -e RUSTFLAGS=...`, a runner variable). A profile flag needs a cargo that accepts unstable features (`RUSTC_BOOTSTRAP=1` or the cargo channel override), and the `stable` case refuses such a cargo (a planted manifest with `cargo-features = ["profile-rustflags"]` must be refused), so a profile flag of any kind, a lint cap or a `--cfg` that hides code, fails the stage. A compiler wrapper is held here for caps and lint lowering only, through the behaviour cases; its other flags are row 6. Every stage of `just ci` starts under `env -i` with a literal list of names (row 6), so no `JUST_` variable can skip the oracle and no `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` or target variable of the outer process reaches a stage through the `ci` recipe (the compiler cache variables stay in the list, so the wrapper residual is unchanged; code that a shell of the gate runs from a file or a variable is row 6); what sets the environment of the outer `just ci` process itself (the host shell, `DEV_DOCKER_ARGS`, for example `JUST_DRY_RUN` or `JUST_JUSTFILE` on that one process) is row 1. A flag in a file of the repository, assembled at run time (a variable, a command substitution or a just expression: `$FLAG allow`, `--cap-{{ "lints" }}`, a brace expansion, a glob, `eval`) or written as constant text, is row 6. | `only_the_lint_cap_lifts_the_forbid_from_outside_the_manifests` (`tools/guards/tests/unsafe_leaf.rs`) sets `RUSTFLAGS` on a probe and pins that `--cap-lints allow` and `--cap-lints warn` lift the forbid for a bare block and that `-A`, `-W`, `-D` and `--force-warn unsafe_code` do not lift it, so a `rustc` change is seen. `the_cap_level_deny_lifts_a_source_allow_and_forbid_still_refuses_it` (same file) pins that `--cap-lints deny` lifts it for a source `allow(unsafe_code)` (which then compiles) and not for a bare block, and that `--cap-lints forbid` is refused with E0453. The first test also sets `--cap-lints allow` and `--cap-lints warn` in `CARGO_ENCODED_RUSTFLAGS` (flags joined by `0x1f`), `CARGO_BUILD_RUSTFLAGS` and `CARGO_TARGET_<host>_RUSTFLAGS` and pins that each lifts; the lint flags are probed in `RUSTFLAGS` only. The `rows_probe_case` of `tools/dev/clippy-rows-selftest.sh` plants `#[allow(unsafe_code)]` and an `unsafe` block in a member under the inherited `forbid` and requires E0453 on every clippy row but `win32`; its negative control runs the `workspace` row under an exported `RUSTFLAGS=--cap-lints deny` and under `RUSTFLAGS=@argfile` holding `--cap-lints=allow` and requires the row to go green (the oracle case then fails on it). `tools/dev/lint-oracle-selftest.sh` runs the oracle with real cargo and requires it to name exactly the passes and cases a route breaks: C1 clean, C2 to C9 a flag file (cap at `allow`, `warn`, `deny`; `-A` of both bans, of the types only; `--force-warn`; `-A undocumented_unsafe_blocks`; `--cfg`), C10 to C16 the other routes of a flag (second position, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, the target variable of the host and of the Windows, wasm and macOS targets, `CARGO_HOME`, `.cargo/config.toml` at the repository root), C17 to C23 wrappers, `CARGO_ALIAS_CLIPPY`, a fake cargo, profile flags under `RUSTC_BOOTSTRAP` (C20: the `stable` case names every pass and the cap its own), and the compiler cache as `RUSTC_WRAPPER` (green); C24 the `stable` case under `RUSTC_BOOTSTRAP=1`, under the cargo channel override and under either with a profile `--cfg`; J1, J1b and J5 to J9 the same routes through the real `ci` and `clippy` recipes (a prefix in the `env -i` list, `just export`, `dotenv-load`, `dotenv-path`, `set shell`, and a `BASH_ENV` file, which the `ci` recipe reads and no stage does, so that case expects a green oracle); J10 to J15 the `JUST_` namespace (J14 and J15, the outer process and a prefix of the `env -i` command, expect the planted variable absent from the stage), J16 a global `set working-directory`; K3 a failing cargo output of 300 KB still names every case and prints the closing line; and the passes it runs are the distinct (target, profile, all-targets) tuples of `CLIPPY_ROWS`, which the self-test derives with its own code. Routes that are inert on cargo and rustc 1.99.1 (`RUSTC` and `CARGO_BUILD_RUSTC` naming a wrapper, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_PROFILE_TEST_RUSTFLAGS` and `_BENCH_`: `clippy-driver` compiles in process and `cargo clippy` replaces its workspace wrapper) have cases that assert the planted code is still refused and name the route inert. Not covered by the oracle, and closing in PS-1001 (milestone MPUB; user decision 2026-11-11): the `guards-self-tests` row (it lints the guard tool only); the card-tier clippy (`card-clippy`, a recipe) takes `lint-oracle` as a dependency, so it is behind the oracle too. A cap set only in a stage that no lint result relies on is the row 6 class above (PS-911, M5). The repository route has no guard test: it is row 6, and the path match of the gate files is pinned by `gate paths match an exact file or a folder entry, nothing else` (`tools/kanban/test/ci.test.mjs`). No test can read the environment of a gate run on another machine. | Signed by the user, 2026-11-03: delegated to the safest option on the security-lead review. Amended 2026-11-09: no new residual; delegated to the safest option on the security-lead holder note A3 and A5 (user delegation 2026-11-08). Amended 2026-11-13: the stage environment is `env -i` with a literal list of names; no new residual; delegated to the safest option on the security-lead holder note A3. Amended 2026-11-28: R9 deleted; delegated to the safest option on the security-lead review (user delegation 2026-11-08). |
| 8. The Forgejo gate executor | The local Forgejo and its Actions runner, which run every group run and the milestone gate and whose commit status on the pull request head is what the board reads before a card goes to Done. (a) The runner runs as the host user, the one that owns the Docker socket and every worktree. (b) `.forgejo/workflows/group-run.yml` and `.forgejo/scripts/ci-job.sh` come from the base commit of the pull request (`pull_request_target`: the workflow fetches the script by the base SHA), never from the tree under test, so a card that edits either is judged by the old copy, and its edit is a gate path (`.forgejo/`). (c) The API token file of the Forgejo admin account (mode 0600, read by `tools/kanban/ci.mjs` through `KW_CI_TOKEN_FILE`): whoever can read it can write a commit status, which is a forged green; the job hands its own token to the one `git` process that fetches through `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0` in the environment of that process only (never an argument, never exported; only the host user and root read it), the workflow does the same for its own fetch of the job script, and the job unsets `CI_TOKEN` after the fetch, so no script of the head tree sees it. The same token holder can open a `milestone-gate` pull request: the job cannot authenticate the opener and claims no identity, the board never reads that title as Done evidence, and the squash rule binds the verdict to a tree, never to a person. (d) The group target volume `pigeon-target-psNNNci`, reused by every run of the group and swept at the start of each run (`just ci-crate-clean-only`, the first stage; row 5): the output of third-party build scripts and the extracted registry source stay, as in row 5. (e) The registry and git volumes, shared by every run (row 5). (f) The advisory database, fetched on the host with network access by host step 1 of the group run and mounted read-only into the network-less container; its stamp is one hour old at most and its newest commit seven days. (g) `internal/` and `spikes/`, which are not in git, are not in the CI tree: the job copies nothing from the main checkout, the guards read tracked files only (`tools/guards/src/tracked.rs`) and the flows checks skip `internal/` when it is absent, so no local file that git does not hold is a gate input; the milestone mode also refuses a tree that holds any file the commit does not. (h) The e2e and cross-namespace host steps run scripts of the head tree on the host with the Docker socket, outside the container that has `--network none`: `e2e/harness/run.sh`, `e2e/flows/*/run.sh`, `tools/dev/guards-select.sh` and `tools/dev/secret-service/cross-ns.sh`. They also run `tools/dev/tree-hash.py` (the check that voids a step) and `docker build` of `Dockerfile`, `e2e/cli/Dockerfile` and `e2e/tcpdump` with the build network, so a build script, procedural macro or `RUN` line of the head tree runs with network access outside the `--network none` container, and the capture container runs on `--network host`. In a group run the cross-namespace step compares the tree hash before it runs only and the e2e step before and after; in the milestone mode every step compares it before and after. The container of the group run has no socket; these steps do. | (a), (c), (d), (e): code that already runs on the host as the developer, or whoever can write the volumes (row 5), the token file or the main checkout, can forge a green or bend a stage; no repository file stops them. (b) and (h): a contributor whose edit of a script the host steps run, or of the workflow, passes the one reviewer of a two-step card; the edit then runs as the host user with the Docker socket, which is more reach than the container of the group run has. The attacker class is row 6 plus the host of row 1. | Bounds held by the scripts, not by tests: `ci-job.sh` refuses a base or head that is not a 40-hex id and a title that is not `group-run PS-NNN ...`, reads `.forgejo/gate-paths.txt` from the base, ends `CI-VERDICT GATE-CHANGE` when the diff touches a gate path, and voids the cross-namespace and e2e steps when the tree hash differs from the one the group run tested at the start or at the end; `.forgejo/gate-paths.txt` lists `.forgejo/`, `tools/` and `e2e/`, so an edit of the workflow, the job script or a host-step script under `tools/` or `e2e/` needs the approve of `security-lead` or `technical-director` after the last rework of the card (`gateChanges` and `GATE_APPROVERS` in `tools/kanban/ci.mjs`), and the board refuses the builder of a card as its reviewer (`tools/kanban/workflow.mjs`, the `approve` rule). Tests: `tools/kanban/test/ci.test.mjs` (`done is refused on a red runner verdict, with or without --force`, `done is refused when the runner never saw the card`, `a forced move to done of a card the runner never saw is marked NO-CI`, `gate paths match an exact file or a folder entry, nothing else`) and `tools/kanban/test/gates.test.mjs` (`approve refuses the agent that claimed the card, whatever the letter case`). No test reads the approve branch of `gateChanges`; no test can judge the host user, the token file, the volumes, the advisory database or the host steps. The milestone mode (title `milestone-gate <milestone>`, head branch `gate/<milestone>`) refuses before any build a head that has not exactly one parent equal to the base, a head tree that is not the base tree, a tree that holds a file the commit does not, a studio mount, a volume that exists, and a compiler wrapper or rustc flag in the container; it runs the four steps under `env -i` with a literal list, compares the tree hash around every step, and ends `GREEN` only when all four exit 0 (`docs/dev.md`, "Done evidence and the Forgejo gate executor"). The Done rule that binds the landed commit to the tested one (the staged tree of the card paths, new files included, equal to the head the run tested; the merge base of the head and the tip equal to the tip, or no file landed since it that sets a path class the run ran) is in `docs/dev.md`, "Done evidence and the Forgejo gate executor". The approve of a gate change is read by the board by role and time only, and a push to the pull request is no board event, so an approve given for one head counts for a later head; the bound in the Done rule is that on a gate-change run `git diff-tree -p --full-index <merge base> <head> -- <gate files of the diff> | sha256sum` equals the hash named in the approve (or the `GATE-FILES OK` note it cites), else the Done is `NO-CI`, and the milestone audit reruns it for every such card; the board reads the most recently updated pull request that names the card, so the Done note must cite the highest-numbered one and the pull request of the board's reason line, else `NO-CI`. Closing: the hash bound and the audit rerun above are held by review and the milestone audit until PS-911 (M5) closes them, together with the re-review of the whole row. The copy of (g) and the token in the `git` argument of (c) are closed (M1.5). | Signed as rows 6 and 7, 2026-11-27: delegated to the safest option on the security-lead review (user delegation 2026-11-08). |

**Consequences.**

1. Each row has its own sign-off line. Rows 1 to 5 and the first wording of row 6 were signed on 2026-11-01; the new
   wording of row 6, row 7 and the R7 addition were signed on 2026-11-03, row 8 on 2026-11-27 and the T1 amendment of
   row 6 on 2026-11-28 (delegated to the safest option on the security-lead review). On 2026-11-28 the milestone mode of the gate job
   replaced the clean-clone run in rows 1, 5, 7 and 8, and the token and the copy of (g) of row 8 were closed; no new residual, delegated to the
   safest option on the security-lead review. A row without the user's sign-off is
   not residual: until it is signed it is an open ask, and the user may decide to close it in code.
2. A new thing outside the repository that a gate row depends on is a new row here, or an escape: it is not
   added to the text of `docs/dev.md` alone.
3. `docs/dev.md`, "Residual outside the repository", states the rows in the developer guide and points here.
4. This section never closes an escape. A shape that a careless contributor can produce is fixed in code with a
   permanent fixture, whatever its cost; a check-gaming shape is row 6 unless a compiler-level holder sees it.
5. ADR 0002 section 2.10, R7, carries the consequence of a rolled-back profile file for the persisted sessions (the
   same sign-off applies).

**Source.** User decision 2026-11-01 (the guard re-scope, decision D1) and the user's
sign-off of the same day on the six rows of the first wording, on condition that PS-911 reviews them again;
`tools/guards/tests/unsafe_leaf.rs`; section 11 item 5 of this ADR; `tools/dev/wasm/selftest.sh`,
`tools/dev/keylint-image-selftest.sh`; `rust-toolchain.toml`. Review rules: the guard guide, "Attacker class", and
the review guide, "Escape versus residual".

## 11. The Win32 leaf `pigeon-win32`

**Context.** The M1 flows run on Windows, and five things there need a Win32 call that no safe wrapper in the
dependency tree covers: the owner-only check of the profile files (a DACL, set at creation and read at check; spec
§3.15.7), hidden console input (`ReadConsoleW` into a wiped buffer; the console echo cannot be turned off
through `std`), crash-dump control (Windows Error Reporting, spec §3.4 invariant 4), the memory probe of the
password KDF (`GlobalMemoryStatusEx`, spec §3.3.5) and the durable rename of the power-loss rule. Each needs raw
pointers or handles, and the workspace sets `unsafe_code = "forbid"`, which no `allow` can lower. The user chose, on
2026-11-01, one leaf crate that holds every such call. Rejected: safe wrappers only (option A: they do not reach the
DACL or WER calls) and a scoped exception inside `platform` (option B: it would put `unsafe` in a crate that has much
more code and every other platform `cfg`).

**Decision.** The values are in section 13.3, "The Win32 leaf". Items 1 to 4 below are items 1 to 4 there, item 5 is
items 5 and 6 there, item 6 is item 7 there and item 7 is item 8 there. Item 8 is recorded here only.

1. **One crate, `pigeon-win32`, in `crates/win32`.** A leaf with one dependent, `pigeon-platform`. The two rows of
   the section 3 table carry the edge, so a second dependent fails `[direction]`. `platform` stays a leaf of the
   product graph, and `crypto -> platform` stays acyclic because `win32` depends on nothing internal.
2. **Safe typed functions only.** The unsafe part is behind a typed boundary and the portable half is tested on
   Linux in CI.
3. **The one secret-bearing call** is `ConsoleInput::read`, into a fixed-capacity buffer that has no `Debug`,
   `Display`, `Clone` or `Serialize` and zeroizes on `clear`, on drop and on a failed read. Nothing else in the
   crate touches a secret and nothing in it is a cryptographic primitive.
4. **The five functions** (durable rename, owner-only access, console input, crash-dump control, memory status) and
   what each does are in the spec. The rename is three steps (flush the source, move with write-through, flush the
   moved file), so the new name never points at data that is still only in the cache; its flag set is the one of
   the power-loss rule.
5. **`unsafe_code` stays `forbid` everywhere else, held by the compiler and one manifest rule.** `rustc` refuses an
   `allow(unsafe_code)` under `forbid` (error E0453), so no source edit in another member can open an `unsafe`
   block; the manifest rule closes the one gap, a member that does not inherit the workspace table. Flags from
   outside the manifests were probed: only `--cap-lints` lifts the `forbid`, through every variable that carries
   rustc flags. That is why the build files that can carry the cap are gate paths (row 6 of section 10), a cargo
   configuration file is refused anywhere by `Rule::ClippyCfg` and the root one must decode empty
   (`tools/guards/keylint/lib-holders.sh`), and the compiler oracle refuses the cap in the environment of the
   build and in the root `.cargo` (row 7).
6. **A closed `windows-sys` feature list**, so the binding surface of the leaf cannot grow without a reviewed change
   of the list, the manifest and the spec.
7. **Platform `cfg` in `win32`.** The Windows half exists only under `cfg(windows)`, so `Rule::PlatformCfg`
   exempts `pigeon-win32` like `pigeon-platform` and scans every other member as before.
8. **Recorded exception: two planted generators in test trees.** `crates/cli/tests/generator_check/planted_generator.rs`
   and `crates/node/tests/generator_check/planted_generator.rs` hold raw `unsafe` (a shadow of the C library's
   `getrandom` that the test loads with `LD_PRELOAD` into the real binary). They are not cargo targets: the tests
   compile them with plain `rustc` at test time, so the workspace `forbid` of item 5 does not reach them, and
   no safe form exists, because a preloaded shadow of a C symbol is an `extern "C"` definition. What holds them is review
   of those two paths: a diff that touches either file is read as `unsafe` code by the reviewer of its card, and no guard
   scans them. Nothing else in a test tree is built that way: the seccomp filter of the `pigeon-cli` core-limit
   test comes from the `seccompiler` crate behind the `test-support` feature of `pigeon-platform`, so that test holds no
   `unsafe` and compiles nothing.

**Consequences.**

- Review holds what no guard reads (section 13.3, "The Win32 leaf", item 9) and the two files of item 8.
- Windows behaviour is proved by unit tests built for a Windows target and run on real runners; a Linux CI run proves the portable half and the type-check of the Windows half.

**Source.** User decision 2026-11-01 (option C of the runners question); the Win32 documentation of
`MoveFileExW`, `FlushFileBuffers`, `ReadConsoleW`, `SetConsoleMode`, `GlobalMemoryStatusEx`, `SetErrorMode`,
`SetUnhandledExceptionFilter`, `WerSetFlags`, `GetNamedSecurityInfoW`, `SetNamedSecurityInfoW` and
`ConvertStringSecurityDescriptorToSecurityDescriptorW`; the declarations of `windows-sys` 0.61.2; rustc error index
E0453.

## 12. The new-device linking crate `pigeon-new-device`

**Context.** An audit of the sdk (finding M2) found a false claim in the code and
the test that holds it. `crates/sdk/src/linking/wire/source_tests.rs` says its scan "keeps the sources of the module from
reaching for the disk", and the module documentation of `new_device/draft.rs` says "The linking module takes no disk and
no store". **That claim is false.** The scan lists the existing-device files `existing/step_four.rs` and
`existing/step_four/listing.rs`, which write the SQLCipher store through `Profile` (the publish loop of
`keep_offered_records` and `store_linked_device_grants`); the test passes only because the word `Profile` is not in its
list of disk words. It is also no proof for the new-device side: a substring scan cannot see a wrapper type that
reaches the disk. The invariant that is true, and that ADR 0025 section 2.8.5 and spec §3.2 rely on, is narrower: **the
new device holds the account's secrets in memory only until it is activated**; the existing device does write the
store. A source scan cannot hold that, and the first mechanism of the guard guide ("Mechanism first") can: a crate
boundary. The coordinator chose it on 2026-10-29 (decision D4 (b), over a deny
list of disk words).

**Decision.**

1. **One crate, `pigeon-new-device` (`crates/new-device`, library `pigeon_new_device`).** It holds the new-device state
   machine of ADR 0025 sections 2.8.3 to 2.8.5: accept the provisioning, wait for the confirmation of the safety number,
   send the one reply, wait for the `DeviceList` that lists the device, wipe on every other exit.
2. **Edges** (the five rows of section 3). Out: `crypto` (keys, bundle types, `Clock`, `MonotonicClock`), `proto` (the
   mailbox wire types of the connector port), `core` (padding, envelope and account derivation that both sides of the
   linking share) and `net`, for the wire types of `/pigeon/directory/0` that the connector port names and for nothing
   else: `libp2p` is not a dependency of the crate, so it opens no connection. In: `sdk` only, so `node`, which reaches
   neither `core` nor `sdk`, never reaches it, and `client`, `cli` and `sdk-node` reach it through `sdk`. **Never
   `pigeon-store` and never `pigeon-platform`, in any dependency kind, `[dev-dependencies]` included.** `store` holds
   the database and profile types; `platform` holds every disk adapter (key files, the profile lock, the data
   directory, the keystore). A crate that cannot name them cannot open a profile, and `[direction]` fails
   `just guards` on either edge. The crate reaches `platform` below `crypto` and `net`, as `core` does, and cannot name
   it (decision 5 of section 2).
3. **Ports.** Every effect on the world outside the process is a trait the crate defines and `pigeon-sdk` implements;
   The code fixes the names, this ADR fixes the rule and the three kinds. (a) The node connection: the mailbox and
   directory requests of the linking (today `LinkingConnector` and `LinkingNode` in `crates/sdk/src/port.rs`). (b) The
   draft: `DeviceDraft` (the profile, the root key, the device key and the mailbox keys of a device that is not
   active), which `pigeon-sdk` implements in memory (`MemoryDrafter`) and whose activation writes the store; the crate
   only asks for the keys, uses them for the reply and orders the erase. The seed and the `DeviceDrafter` that derives
   the draft from it stay in `pigeon-sdk` (decision 4): the port the crate defines takes no seed. (c) The clocks, as the
   `Clock` and the sealed `MonotonicClock` of `pigeon-crypto`, injected. The reason for ports and not for the types
   themselves: each edge above is exactly what a port signature needs, and nothing it does not need is nameable.
4. **No file and no process, by a clippy block with no row.** `crates/new-device/clippy.toml` carries below its marker
   one block of hand entries: every function of `std::fs`, the five functions of `std::os::unix::fs` (`symlink`,
   `chown`, `lchown`, `fchown`, `chroot`) and the file-system methods of `std::path::Path` (`exists`, `metadata`,
   `read_dir`, `canonicalize` and the rest) in `disallowed-methods`; the types of `std::fs` (`File`, `OpenOptions`,
   `DirBuilder`, `ReadDir`, `DirEntry`, `Metadata`, `Permissions`, `FileType`, `FileTimes`) and `std::process::Command`
   and `Child` in `disallowed-types`. The lint runs on every target of the crate, tests included. **The seed stays in
   the sdk** (seam verdict, finding F1, 2026-11-21): the same `disallowed-types` array bans
   `pigeon_crypto::seed::Seed`, so the crate names no `Seed` type, in no field, parameter or item, private ones
   included. The reason is the type system: a `pub` trait method that takes a `&Seed` (a `SeedDerive`) would let any
   crate that names `pigeon-new-device`, an out-of-workspace Rust front end included, where `[direction]` does not
   run, write an implementation and receive the plain account seed, against spec §3.2 (a front end never holds it).
   `ProvisionedSeed`, `DeviceDrafter` and `MemoryDrafter` stay in `pigeon-sdk` with their `pub(crate)` seed getters; the
   crate holds the seed only as an opaque sdk type behind a port whose methods take no seed, and the accept step
   (`Seed::from_provisioning`) stays in `pigeon-sdk`. A second hand block below it (`seed bans`) bans `Seed::from_provisioning`, `Seed::parse_typed` and `Account::seed` as clippy entries (the `core` and `sdk` blocks hold the same three; the `sdk` block adds `DeviceAccount::seed`, `Profile::stored_seed`, `AcceptedProvisioning::seed` and `ProvisionedSeed::seed`, so no other seed source reaches the provisioning writer), and their call sites in `core` and `sdk` are pinned rows of `tools/guards/keylint/suppression-sites.txt`. **There is no pinned row**: `tools/guards/keylint/suppression-sites.txt` has no row for `pigeon-new-device`, so an
   `expect(clippy::disallowed_methods)` or `expect(clippy::disallowed_types)` anywhere in the crate is a finding of
   `Rule::LintSuppression`. A test that must read a file does not belong in this crate: it runs in `pigeon-sdk`
   (decision 6). The list is hand-written because the generated sets were removed on 2026-11-02 (`docs/dev.md`, "Generated clippy sets"): they
   banned nothing. Each entry, the `Seed` entry included (the fixture names the stub of `pigeon-crypto`), has a planted use
   in `tools/guards/fixtures/clippy-bans/workspace/new-device` and fires exactly once there
   (`every_new_device_row_fires_exactly_once_on_its_planted_use`).
5. **The surfaces that need no entry, and why.** `tokio::fs` and `tokio::process`: the features `fs` and `process` of
   `tokio` are denied for every member by `deny.toml` (`tools/guards/tests/deny_tokio_fs_ban.rs` runs both), so the paths do not exist in any build, and a clippy entry for a
   path that does not exist forbids nothing (it warns, and `-D warnings` does not fail on the warning).
   `std::os::windows::fs`: it exists only under `cfg(windows)`, and only `platform` and `win32` may carry a platform
   `cfg` (`Rule::PlatformCfg`), so this crate has no code that could name it.
6. **Tests that need the clock doubles live in `pigeon-sdk`.** `ManualClock` and `ManualMonotonicClock` are in
   `pigeon-platform` behind its `test-support` feature, which also exports the key-file mode helpers and the data
   directory helpers. A dev edge to `platform` would hand a test of this crate the whole disk adapter, and the
   fixture `bad-new-device-edges` plants exactly that edge. The unit tests of the state machine that need no clock
   move with it; the tests that need a clock double run in `pigeon-sdk` against the public API of this crate, as the
   sdk already has the dev edge. `pigeon-crypto` with `test-support` is the one dev edge, because every package that
   reaches `crypto` has to carry it (section 9).

**Alternatives rejected.**

- **A deny list of disk words in the source scan** (the coordinator's option a): every new wrapper type is a new word, and
  a scan cannot see a type that wraps the disk (the audit finding).
- **The new-device state machine stays in `pigeon-sdk`, with a clippy ban on `Profile` and the store types**: the
  ban would be a list of what the crate must not name, where the crate boundary is a list of what it may.
- **`pigeon-platform` as a dev edge for the clock doubles**: see decision 6.

**Consequences.**

- Section 13 lists the new crate and its rules: 13.1 (the crate list), 13.2 (the dependency rules), 13.3 ("Graph",
  items 3, 5 and 6, and the new crate) and the row "Internal crate graph" of 13.5, because the values of this ADR live
  there. ADR 0025 section 2.8.5 and the code comments that make the false claim are corrected with the
  move.
- **Held by review, not by a mechanism.** The external dependencies of `crates/new-device/Cargo.toml`: a third-party
  crate that opens files itself (`tempfile`, `rustix`) is not a `std::fs` path and no entry names it. The expected
  external dependencies are the ones the moved code already uses (`thiserror`, `tokio`, `tracing`, `zeroize`);
  any other is a security-lead decision, read in the diff of the manifest.
- Changing section 3 or this section needs the same review as any amendment of the table; the sync test
  (`tools/guards/tests/adr_graph.rs`) fails when the table and `ALLOWED_EDGES` of `metadata_check.py` differ.

**Source.** The sdk audit (finding M2, 2026-10-29) and the guard replacement plan (row S3, decision D4 (b)), both studio-internal; the
guard guide, "Mechanism first"; the `fs` feature ban of `tokio` in `deny.toml`; `docs/dev.md` ("Generated clippy
sets (removed 2026-11-02)"); the clippy documentation of `disallowed_methods` and `disallowed_types`, checked by the
fixture tests of `tools/guards/tests/clippy_bans.rs` on the pinned toolchain; the case "new-device names no store and no platform, and only sdk names it" of
`tools/guards/tests/metadata_check.rs`.

## 13. Values: the crate list, the dependency rules and the decision rows

The values and rules that sections 1 to 12 give the reasons for. They are the text of the design document sections
2.1 (structure), 2.2 (dependency rules) and 2.2.1 (crate graph), the `sdk` and `cli` bullets of its section 5 and the
rows of its decision table about the crate graph, moved here on 2026-11-24. `just guards` checks
13.3; the tables of sections 3 and 9 are the ones that `tools/guards/tests/adr_graph.rs` reads. What the workspace does
not build yet is marked "Not built yet", as of that date.

### 13.1 Structure

```
Cargo.toml                 workspace
rust-toolchain.toml        pinned Rust version
justfile                   `just ci` = the same as CI
crates/
  proto      network types in protobuf (prost), versioned; shared between node and client
  crypto     facade over libsignal + openmls + KDF/AEAD; the ONLY crate with cryptographic dependencies
  store      encrypted local storage behind the record backend trait (ADR 0028 §2.1; not built yet); the record tags and the record-set sum of ADR 0002 §2.12 stay in `Database`, above the trait; SQLCipher is the one backend, a second backend is a crate of its own
  net        client↔node transport over libp2p; node discovery and selection
  core       account, device, network and sync logic as pure rules over values: no I/O and no ports (ADR 0028 §2.4)
  platform   per-platform adapters: keychain, disk, transport. With its leaf `win32`, the ONLY place with platform cfg
  win32      the one crate with Win32 `unsafe` calls, behind safe typed functions; a leaf, `platform` is its only dependent (ADR 0004 §11)
  image      pure-Rust image codec (WebP, PNG, JPEG decode; WebP and PNG encode); depends on no internal crate
  new-device the new-device side of device linking: a port-driven state machine, no edge to `store` or `platform`, no file or process access (ADR 0004 §12)
  sdk        stable public API + event stream; owns the ports that the node adapters implement (ADR 0028 §2.4)
  libp2p-client  the libp2p adapters of the ports of sdk; a composition root depends on it (ADR 0028 §2.4; not built yet)
  sdk-node   napi-rs binding → npm package for bots
  cli        headless client / bot runner
  node       the node: libp2p, swarms, mailboxes, governance, administration, serves the web client (feature)
apps/
  client     Dioxus UI (desktop + web with the same code)
e2e/         harness: N nodes + N clients in containers; flows.yaml lists the user flows, each with its e2e test
docs/
  architecture/  the design document
  adr/       architecture decision records
```

Not built yet, in this listing: the web adapter of `store` (the page-encrypted SQLite adapter over OPFS, `sqlite-wasm-rs` `sahpool`, is ADR 0005 gate G4); the
transport adapters of `platform` and the node discovery and selection of `net` (`net` holds the wire layers of
`/pigeon/directory/0` and `/pigeon/mailbox/1` only); the swarms, the governance, the administration and the serving of
the web client of `node` (it is the public-network mailbox node, and its manifest has no feature for the web); the
`napi-rs` binding of `sdk-node` (an empty skeleton); the Dioxus UI of `client` (a placeholder that holds the start-up
guards). Every crate and folder of the listing exists, except `libp2p-client` (ADR 0028 section 2.4), and `store` has
no record backend trait yet.

### 13.2 Dependency rules (checked in CI)

- `crypto` ← `core` ← `sdk` ← {`client`, `cli`, `sdk-node`}.
- `node` depends on `proto`, `crypto` and `net`, never on `core` or `sdk`. It may also depend on `platform` (process hardening, §3.4 item 4; ADR 0004).
- `crypto` may depend on `platform` (the locked-memory port for secret buffers, §3.4 item 4, §3.13.5 rule 11; and the `Clock` trait, which lives in `pigeon_platform::clock` and is re-exported by `crypto`). `platform` is a leaf of the product graph apart from `win32` (below): its only internal dependency is `win32`, and it never derives, encrypts or signs. The full allowed crate graph is the table of section 3.
- `core` may also depend on `image` (§3.17.8; ADR 0004 §7). `image` is a leaf: it depends on no internal crate, does pure computation on bytes, and only `core` may have an edge to it (none exists until the first use of the codec), so the node carries no codec. Only `image` may depend directly on an image-codec library (`image-webp`, `zenwebp`, `png`, `zune-*`, …); the guard checks it.
- `store` may depend on `core` (ADR 0028 §2.6): `core` makes the verdicts that a record writer of `store` takes in place of the facts, and no other crate can make them. `core` never depends on `store`. Not built yet: `store` has no edge to `core`.
- `sdk` owns the ports of the node connections (ADR 0028 §2.4). Their libp2p adapters live in `libp2p-client` (`crates/libp2p-client`), which depends on `sdk`, `core`, `crypto`, `proto`, `net` and `platform`; only a composition root (`cli`, and `client` and `sdk-node` when they wire a node) depends on it. Once it exists `sdk` has no direct dependency on `libp2p` and no edge to `net`. Not built yet: the adapters are in `sdk`.
- `new-device` holds the new-device side of device linking (ADR 0004 §12): `crypto` ← `core` ← `new-device` ← `sdk`. Its direct edges are `crypto`, `proto`, `core` and `net` (the wire types of `/pigeon/directory/0` only), never `store` or `platform`, in any dependency kind, and only `sdk` depends on it. It reaches the disk only through ports that `sdk` implements: its clippy configuration bans the `std::fs`, `std::os::unix::fs` and `std::process::Command` surface and the file-system methods of `std::path::Path`, with no row that excuses a use.
- `win32` is the one crate that holds Win32 `unsafe` calls (ADR 0004 §11; user decision 2026-11-01, option C of the Win32 route): the Windows owner-only access check, console input into a caller-owned wiped buffer, crash-dump control, the memory probe and the durable rename. It exposes safe typed functions only, depends on no internal crate and on `windows-sys` with a closed feature list, and only `platform` depends on it. `unsafe_code` is `forbid` in the workspace lints and in every member but `win32`, where it is `deny`; `rustc` refuses an `allow(unsafe_code)` under `forbid` (error E0453), and the guard refuses a lints table of its own in any other member. Platform `cfg` may appear in `platform` and in `win32` only.
- No crate outside `crypto` may depend on cryptographic libraries (`libsignal-*`, `openmls*`, `aes*`, `ed25519*`, `x25519*`, `argon2`, `hkdf`, `sha2`, `ring`, etc.).
- In `apps/client` no `#[cfg(target_arch…)]` or `#[cfg(target_os…)]` is allowed. Platform differences go in `platform`.
- `sdk-node` and the UI only translate types. They contain no protocol logic.

### 13.3 Crate graph: the values and rules

The values and rules of this ADR follow; sections 1 to 12 hold the reasons. The allowed internal edges are the two tables of ADR 0004 section 3 (product edges) and section 9 (dev-only edges); `tools/guards/tests/adr_graph.rs` fails when a table and `ALLOWED_EDGES` or `DEV_ONLY_EDGES` of `tools/guards/metadata_check.py` differ. `just guards` checks every rule below. Changing a table needs a technical-director review and an amendment of ADR 0004.

**Graph.**

1. Every dependency kind counts (normal, build, dev). Any internal edge not in the table fails `just guards` (`[direction]`).
2. The graph is acyclic (every crate's closure excludes itself), dev edges included.
3. `proto` is a leaf. `platform` is a leaf of the product graph apart from its one edge to `win32`, which is a leaf. `crypto`, `proto`, `platform`, `win32`, `image` and `net` reach neither `core` nor `sdk`; `store` reaches `core` only through rule 10 and never reaches `sdk`.
4. `win32` is a leaf and only `platform` has an edge to it. `crypto`, `store`, `net`, `node`, `sdk`, `client` and `cli` reach it through `platform` and cannot name it.
5. `node`'s closure contains none of `core`, `sdk` and `new-device`.
6. `core` has no direct edge to `store`, `net` or `platform`, and its closure contains neither `store` nor `net`. Its direct edges are `crypto` and `proto`, and `image` is allowed and joins them with the first use of the codec; it reaches `platform` only through `crypto`, so it gets the clock through the `pigeon_crypto::clock::Clock` re-export. `core` does no I/O: the ports and their adapters are outside `core` (ADR 0028 §2.4).
7. `image` is a leaf and only `core` may have an edge to it; none exists yet, so no closure contains it today. Once `core` depends on it, no crate's closure contains it unless the crate reaches `core`: `new-device`, `sdk` and the crates above `sdk` do, and so does `store` once the edge of rule 10 exists; `node`'s does not: a node carries no codec.
8. `platform` never derives, encrypts or signs: the rule that only `crypto` uses cryptographic libraries (`[crypto]`) applies to it too.
9. `new-device` has no direct edge to `store` or `platform` and its closure contains no `store`; it reaches `platform` only through `crypto` and `net` and cannot name it. Only `sdk` has an edge to it.
10. `store` may depend on `core`, besides `crypto`, `proto` and `platform` (ADR 0028 §2.6). `core` never reaches `store`, so the graph stays acyclic, and the closure of `store` then contains `core`, and `image` as soon as `core` depends on it. Not built yet: the edge is neither in the table of ADR 0004 section 3 nor in `ALLOWED_EDGES` of `metadata_check.py`. The change that declares it adds both, with the test `Graph.test_image_is_a_leaf_that_only_core_depends_on` of `tools/guards/tests/support/metadata_check_units.py` amended to match, and the first verdict that `store` takes adds the dependency.
11. `libp2p-client` (`crates/libp2p-client`; ADR 0028 §2.4) may depend on `sdk`, `core`, `crypto`, `proto`, `net` and `platform`. Only a composition root depends on it (`cli`, and `client` and `sdk-node` when they wire a node); `sdk` has no edge to it, and it carries the file-ban block of the clippy ban list. Not built yet: the crate does not exist; its rows arrive in the change that creates it.

**The `Clock` trait.**

1. The trait is `fn now(&self) -> SystemTime`, `Send + Sync`. It lives in `crates/platform/src/clock.rs` with `SystemClock`, which implements it. `crates/crypto/src/clock.rs` holds `pub use pigeon_platform::clock::Clock;` in place of the trait, and `crates/crypto/Cargo.toml` depends on `pigeon-platform`. `crates/crypto/public_items.txt` lists the re-export.
2. `SystemClock` on native calls `SystemTime::now`, the only allowed call site, with a scoped `#[expect(clippy::disallowed_methods, reason = ...)]` (`crates/platform/clippy.toml` forbids `SystemTime::now`). In the browser it uses the `js` `Date` under `cfg(target_arch = "wasm32")`. `platform` gains no internal dependency.
3. `epoch_millis` and `crypto`'s internal `FixedClock` stay in `crypto`. The fixed-clock test double for other callers lives in `platform`.
4. `pigeon-crypto` is never added to `crates/platform/Cargo.toml`, not even under `[dev-dependencies]`: `just guards` fails (fixture `bad-platform-edges`). Tests that need both live in `crypto`.

**Cryptographic toolkits below other crates (ADR 0004 section 6).**

1. The only cryptographic libraries allowed in the dependency closure of a crate other than `pigeon-crypto` are two groups:
   - OpenSSL, as built by `openssl-src` and linked by `openssl-sys`, below `rusqlite` with the feature `bundled-sqlcipher-vendored-openssl`, enabled by `pigeon-store` alone. It is SQLCipher page encryption of the database at rest (§3.4, §3.14.2), not a protocol primitive of Pigeon Swarm.
   - The `libp2p` transport toolkits, `ring` and `aws-lc-rs` / `aws-lc-sys`, below the `libp2p` facade of `pigeon-node`, `pigeon-sdk` and `pigeon-net`. They reach `node`, `sdk` and `net` only: `cli` gets them through `sdk`, and the walk does not enter another member. `aws-lc-rs` stays in the tree: there is no ring-only TLS provider, and `aws-lc-rs` is the only `X25519MLKEM768` source. Not built yet: with the move of ADR 0028 §2.4 `pigeon-sdk` leaves this group and `cli` gets the toolkits through `pigeon-libp2p-client`.
2. No crate named `openssl*` (or any other entry of `CRYPTO_PATTERNS`) is a direct dependency of `pigeon-store` or of any crate but `pigeon-crypto` (`[crypto]`). The workspace lint `unsafe_code = "forbid"` blocks hand-written FFI to libcrypto. The database key reaches SQLCipher only through `pigeon-crypto` (`DatabaseKey::with_sqlcipher_key_statement`, §3.3), as a `PRAGMA key` statement.
3. `[transitive-crypto]` walks the resolved graph of `Cargo.lock` from every workspace member except `pigeon-crypto` (never into another member, which is walked on its own) and refuses a package of `TRANSITIVE_CRYPTO_PATTERNS`, reporting the path that reaches it: `openssl*`, `boring*`, `aws-lc*`, `ring`, `wolfssl*`, `mbedtls*`, `botan*`, `nettle*`, `gnutls*`, `bssl*`, `s2n-tls*`, `pqcrypto*`, `oqs*`, `secp256k1-sys`, `blst`, `native-tls`, `libsodium-sys*`, `sodiumoxide`. Each is also in `CRYPTO_PATTERNS` (a test checks it). The RustCrypto crates and the Rust TLS and Noise stacks (`sha2`, `rustls`, `snow`, …) are not on the list: the facade rule accepts them and they are not a second native implementation.
4. The allow-list is `tools/guards/crypto-exceptions.txt`, one line per member, gateway and feature: `pigeon-store` / `rusqlite` / `bundled-sqlcipher-vendored-openssl` (`openssl-src`, `openssl-sys`), and `pigeon-node`, `pigeon-sdk` and `pigeon-net` / `libp2p` / `noise` (`ring`) and `quic` (`aws-lc-rs`, `aws-lc-sys`). An entry excuses its packages only below its gateway, the crates.io package that the member's own lock entry names (a git or path package with the same name is not the gateway); the same packages reached any other way are reported. Several entries may share a gateway (two members on `libp2p`): a package is excused when any entry of a gateway on its path lists it.
5. The lock is unified over the whole workspace, so it cannot say which crate enabled a feature. A second check closes that: a member with no entry of its own for a gateway and feature that enables the feature on the gateway, in a dependency entry or in its `[features]` table (`<key>/<feature>` and `<key>?/<feature>`), is a violation.
6. A malformed entry, an entry for a crate, dependency, feature or package the workspace does not have, a feature the member enables only as a dev or build dependency, a gateway that is not a crates.io package, a package not reached below the gateway from the entry's own member (a stale entry) or a duplicate stops the guard with an error (exit 2), never a pass. A missing file is an empty list.
7. Adding a native toolkit anywhere but under `pigeon-crypto` fails `just guards` until an amendment of ADR 0004 adds an entry, reviewed by security-lead.
8. `Cargo.lock` is feature-unified: `pigeon-node` lists `rusqlite` (feature `bundled`) directly, and the lock shows OpenSSL below it too, because `store` enables SQLCipher in the same workspace. `cargo build --workspace` therefore builds one `libsqlite3-sys` with SQLCipher for both crates, while `cargo build -p pigeon-node` does not. This is the "accident to pin" of §3.14.2; the guard does not decide it (follow-up PS-280). Features enabled per member through another dependency's features and the `links` key of the native crates are follow-ups as well (PS-1140). The check reads `Cargo.lock` only (no registry access), so it runs offline.

**The image codec crate (ADR 0004 section 7).** `pigeon-image` (`crates/image`) is a pure-Rust image codec that depends on no internal crate; its only allowed dependant is `pigeon-core`, which will re-export what `sdk` must name, as it does for `Clock`. Not built yet: no code of `pigeon-core` calls `pigeon-image`, `DisplayPng` does not exist and `pigeon-core` has no dependency on it, so the re-export has nothing to carry; the edge is allowed in the table of section 3 and in `ALLOWED_EDGES` of `metadata_check.py` and checked by `[direction]`, and the first use adds the dependency. `node`, `net`, `crypto`, `proto` and `platform` never reach it; `store` reaches it only through the edge of rule 10 (ADR 0028 §2.6), which adds no I/O because `image` is pure computation. `[codec-dependency]` of `metadata_check.py` refuses the codec packages of `CODEC_PATTERNS` (`tools/guards/metadata_check.py`; the list is §3.17.8) as direct dependencies of every crate but `pigeon-image`, in every dependency kind, matched on the real package: a rename (`package = "png"` under another key) is refused too. The `deny.toml` skip of `miniz_oxide` is §3.17.8.

**The new-device crate (ADR 0004 section 12).** `pigeon-new-device` (`crates/new-device`) holds the state machine of the new side of device linking (ADR 0025 sections 2.8.3 to 2.8.5). It takes `crypto`, `proto`, `core` and `net` and has no edge to `store` or `platform`, so the invariant "the new device holds the account's secrets in memory only until it is activated" is structural: the crate can name no database, key file or profile type, and `[direction]` fails `just guards` on such an edge in any dependency kind, `[dev-dependencies]` included. What it needs from the outside it takes as ports that `sdk` implements: the node connection, the in-memory draft of the device (the activation that writes the store stays in `sdk`), and the injected clocks. Its clippy configuration carries a block that bans every function of `std::fs`, the five functions of `std::os::unix::fs`, the file-system methods of `std::path::Path`, the types of `std::fs` and `std::process::Command` and `Child`, with no pinned row in `tools/guards/keylint/suppression-sites.txt`; the `fs` and `process` features of `tokio` are denied by `deny.toml`. The audit finding that the earlier claim "linking reaches no file and no store" was false (the sdk audit, finding M2) is restated in ADR 0004 section 12.

**The clippy ban list (ADR 0004 section 8).**

1. The ban list is one file, `tools/guards/clippy-bans.toml` (one `[[ban]]` per path: `kind`, `package`, `reason`, `source`). Each member's `clippy.toml` repeats the entries that reach it: those whose package (and version prefix) is in the member's resolved closure in `Cargo.lock`, above a marker line. Entries only that crate may carry go below the marker.
2. `Rule::ClippyBans` fails on a missing, changed, extra or reordered shared entry, on `allow-invalid`, on a missing root key or marker, on a member without its own file, on a `.clippy.toml`, on `CLIPPY_CONF_DIR` in a build file (item 3), on a list entry that is a type alias (kind `type-alias`), starts with a Cargo rename key or names an unlocked package, and on a locked version of a pinned package that is not in `REVIEWED_PINS` (`tools/guards/src/lockfile/pins.rs`; §3.12.7 condition 10).
3. `tools/guards/tests/clippy_bans.rs` proves that clippy resolves each path: clippy runs on `tools/guards/fixtures/clippy-bans/` (one planted use per entry, a build script and the never-spelled targets) and each entry is reported exactly once; on the repository, every "does not refer to a reachable ..." warning must be a `[[unreachable]]` row of the list, because `-D warnings` exits 0 on it.
4. `CLIPPY_CONF_DIR` is a closed list of exact lines, not a search for exports. Per file, one line that names it is allowed, compared after trimming spaces, tabs and carriage returns: `unexport CLIPPY_CONF_DIR` in the `justfile`, and the line is required. Any other line that names the variable fails, a comment and the same line in another file included. The rule reads the `justfile`, `dev`, both `Dockerfile`s, `.env`, `.envrc`, `Makefile`, every file of `.cargo/` and `.config/`, and every non-Rust file under `tools/` except the directories `fixtures`, `target` and `node_modules`. `tools/dev/clippy-conf-dir-selftest.sh`, which has to spell the variable to prove the line takes effect, is the one other file allowed to: it is accepted only while the SHA-256 of its bytes is the reviewed digest in `tools/guards/src/clippybans/member/conf_dir.rs`, so an edit, or a copy at another path, fails until the digest is changed in a reviewed change. The self-test, with a fake `cargo`, shows that every clippy stage and recipe runs without the variable, over every `justfile` recipe that runs clippy (a new recipe that starts clippy is counted there). The nested `cargo clippy` runs of Rust tests remove the variable from the child environment (`crates/crypto/tests/clippy_disallowed.rs`, `tools/guards/tests/clippy_bans.rs`, `tools/guards/tests/workspace_lints.rs`, `tools/guards/tests/lint_gates.rs`, each with a test over `Command::get_envs`). A name built by concatenation or indirection is not found by the text; the self-test is the only proof for the entries it knows.
5. File bans: below the marker of the `disallowed-methods` array, each member carries a hand-written block between the lines `# ---- file bans: begin` and `# ---- file bans: end ----`. It bans the `std::fs` and `std::os::unix::fs` mutators (20 paths), the minting and mutators of `pigeon_platform::profile_lock::ProfileLock` and `pigeon_platform::key_files` (10 paths) and `pigeon_store::database::Database::create`, so a file of a profile is written only through `pigeon-store` and `pigeon-platform`. A new member with `pigeon-sdk` or `pigeon-platform` in its closure carries the block. `tokio::fs` is kept out by the `[[bans.features]]` row of `deny.toml` instead of by entries. No guard compares the members with one another (residual row 6 of ADR 0004 section 10); `tools/guards/tests/clippy_bans.rs` holds the paths of the block (the cases `each_file_ban_fires_exactly_once_in_the_fixture` and `every_spelling_of_a_file_mutator_is_reported`) and the real-workspace test holds that each path resolves in a member whose closure loads its crate (a path of a crate the member does not load is silent until the dependency arrives). In `pigeon-platform` and `pigeon-store` the block runs from `# ---- durability barrier file bans: begin` to `# ---- durability barrier file bans: end ----` (below the marker) and bans the same 20 `std` paths, plus `std::process::Command::new`; `pigeon-platform` also bans the `rustix::fs` mutators, and `pigeon-store` the SQLite openers `rusqlite::Connection::{open, open_with_flags, open_with_flags_and_vfs}`, the in-memory openers `open_in_memory`, `open_in_memory_with_flags` and `open_in_memory_with_flags_and_vfs`, and `rusqlite::Connection::set_limit`. Each allowed site is a reviewed `expect` in `tools/guards/keylint/suppression-sites.txt`, only in the barrier, the named sites and one `cfg(test)` wrapper per test surface. Every store connection sets `SQLITE_LIMIT_ATTACHED` to 0 before any SQL, so no SQL text attaches or vacuums into a file. Status of the members (read from the member files on 2026-11-24): the block of `pigeon-cli`, `pigeon-client`, `pigeon-core`, `pigeon-sdk` and `pigeon-sdk-node` holds the 20 `std` paths, the 10 platform paths and `Database::create`; the block of `pigeon-crypto` and `pigeon-node` holds the 10 platform paths only and has no row for the `std` mutators.
6. Adding a crate is, in order: (1) the member in the root `Cargo.toml` (`[workspace]` and `[workspace.dependencies]`) and its `Cargo.lock` lines; (2) the rows in the ADR 0004 section 3 table and `ALLOWED_EDGES` of `metadata_check.py`, with the crate-count and fixture tests (`tools/guards/tests/fixtures.rs`, `tests/metadata_check.rs`, the `Graph` controls of `tests/support/metadata_check_units.py`); (3) the crate's `clippy.toml`: the two root keys, the shared entries that reach it and the marker, as the guard expects (the failure message names what is missing); entries the list does not carry go below the marker, each with its negative control; (4) a new entry for the list: a `[[ban]]` table, a planted use in `tools/guards/fixtures/clippy-bans/workspace/bans`, its path in `fixtures/clippy-bans/planted.txt`, and the regenerated `clippy.toml` of every member that reaches it; (5) a new package behind an all-methods entry set: a row in `REVIEWED_PINS`; (6) a crate that needs `unsafe` is not added by this list: `unsafe_code` is `forbid` in every member, and the one crate that may lower it is `pigeon-win32`; a new Win32 call goes into that crate.

**Dev-only `test-support` edges (ADR 0004 section 9).**

1. Three edges, each allowed only as a `[dev-dependencies]` entry whose features are exactly `["test-support"]`: `pigeon-cli` -> `pigeon-crypto`, `pigeon-crypto` -> `pigeon-crypto` and `pigeon-sdk` -> `pigeon-sdk` (the last two are self dev-dependencies). They are not product edges: they are not in the section 3 table and not in `ALLOWED_EDGES`, and the graph properties above are unchanged. `just product` proves that no product artifact carries `test-support` code.
2. `[direction]` accepts an edge of `DEV_ONLY_EDGES` only as a `[dev-dependencies]` entry with exactly its feature: the same edge under `[dependencies]` or `[build-dependencies]`, without the feature or with another feature, fails (fixtures `pass-dev-only-crypto-edges/` and `bad-dev-only-crypto-edges/`). `cli` source still names only `sdk` and `platform` types: Rust code could name `pigeon_crypto` in a test, which is the price of the edge, and it stays test code.
3. `tools/dev/nextest-groups-check.py` (run by `just test` and `just ci-crate`) fails when a workspace package whose dependency graph reaches `pigeon-crypto` does not enable `test-support` in its own `[dev-dependencies]`, so a new crate cannot add tests that derive outside the `argon2-heavy` nextest group (§3.3.4).
4. Changing the dev-only table needs the same review as the section 3 table, and the sync test fails when only one side changes.
5. The Argon2 group check (`crates/crypto/src/argon2_group.rs`) is compiled only under `cfg(test)` or the `test-support` feature of `pigeon-crypto`, and `tools/dev/product-artifact-check.sh` (marker `argon2_group`) proves that no product artifact carries it. The test-cost policy (the test tuple of §3.3.3, `kdf::cost::test_cost`, 16 MiB) is a second Argon2id entry, gated by the same feature and reached only through the hook-free `argon2id_core`, so a test at the test cost runs outside the group; the marker `test_cost` in `PAC_MARKERS` keeps it out of every product artifact.

**The Win32 leaf (ADR 0004 section 11).**

1. `pigeon-win32` (`crates/win32`) is a leaf: it depends on no internal crate. Its only dependent is `pigeon-platform`, which wraps the functions in its own ports; a second dependent fails `[direction]` (fixture `bad-win32-edges`).
2. Its public functions are safe and typed. None is `unsafe`, none takes or returns a raw pointer or a `HANDLE`, and the caller never reads `GetLastError` by hand. Each module has a portable half, compiled on every target and unit-tested on Linux in CI, and a Windows half under `cfg(windows)` in `src/sys` that only translates between the typed values and the system call. The Windows half is type-checked and linted for `x86_64-pc-windows-msvc` in the toolchain image and its tests are built for a Windows target.
3. The one secret-bearing call is `ConsoleInput::read`. It reads UTF-16 units into a `ConsoleLine` that the caller owns: a fixed-capacity buffer (no reallocation, so no copy of the secret is left behind) that has no `Debug`, `Display`, `Clone` or `Serialize` (proved by an `implements!`-style probe with its positive control) and that zeroizes its whole storage on `clear`, on drop and when a read fails. The conversion to UTF-8 and the normalisation of the password are the caller's, in code that is not `unsafe`. Nothing else in the crate touches a secret; nothing in it is a cryptographic primitive, and the closure rule of "Cryptographic toolkits" above applies to `win32` like to every crate.
4. The five functions:
   - `rename::durable_rename(from, to, policy)`, three steps: `FlushFileBuffers` on `from` (so the new name never points at data that is still only in the cache), `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` always, plus `MOVEFILE_REPLACE_EXISTING` for the replacing policy only (the create-only policy keeps exactly one winner among concurrent creators; the loser gets `AlreadyExists`), never `MOVEFILE_COPY_ALLOWED`; then `FlushFileBuffers` on the moved file. The flag set is a portable function with a unit test (`rename::move_file_flags`).
   - `owner`: create a file or a directory with the owner-only descriptor given at creation (`SECURITY_ATTRIBUTES`), restrict an existing object (the caller names its `ObjectKind`), and read an object's owner and DACL into typed values that `owner::judge` rules on: owner is the current user, a DACL exists, it is protected from inheritance, every entry is known, every allowing entry names the owner and one does. A planted widening (an `Everyone` entry, a second user, an unprotected list, a null DACL, a foreign owner, an entry of a type that is not read) fails each in its own test. A directory's entry is inheritable (`OICI`, `ObjectKind::Directory`): the access check passes on the traverse right, so the list of a directory does not protect a file inside it, and a file that the standard library or SQLite creates there would otherwise start with the default list of the user's token (`SYSTEM`, and `Administrators` when elevated). `restrict_to_owner` on a directory re-applies the inheritable entry to the children that exist, which keeps the owner's access to them. `judge` reads one object's owner, protection and trustees; it does not read inheritance flags, so the children of a directory are judged one by one by their callers.
   - `console::ConsoleInput`: raw mode without echo, line editing or `Ctrl-C` processing for its life, restored on drop (also on unwind); `Ctrl-C` arrives as a unit so the caller ends the read with the mode put back.
   - `dump::disable_crash_dumps`: the error mode (`SetErrorMode` with the three "no dialog" bits, read back), an unhandled-exception filter that ends the process without the default filter (which is what starts WER and its dump), and `WerSetFlags` (no heap, no UI), reported per control. A fail-fast (`abort`) bypasses the filter and goes to WER, so a `LocalDumps` policy still gets a dump there: that residual is the caller's to state.
   - `memory::read_memory_status`: `GlobalMemoryStatusEx`, `available` never above `total`.
5. `unsafe_code` is `forbid` in the root `[workspace.lints.rust]` and every member inherits it with `[lints] workspace = true`, except the leaf. Under `forbid`, `rustc` refuses an `allow(unsafe_code)` anywhere in the crate (error E0453), including one behind `cfg_attr`; the test `tools/guards/tests/unsafe_leaf.rs` runs `rustc` on a probe member with each spelling and requires E0453. That holds only for a member that inherits the table, so `[unsafe-leaf]` fails on a member other than the leaf without `[lints] workspace = true` or with any other key under `lints` (a `[lints.rust]` table, a dotted or inline spelling, a `[workspace]` table with `lints`), and on a root table whose `unsafe_code` is not `"forbid"`. The rule reads each manifest as TOML, as Cargo does, so text inside a multi-line string cannot pass for `[lints]` or `workspace = true` (fixtures `bad-unsafe-leaf-fake-{inheritance,forbid,entry}`). The leaf has a lints table of its own, because Cargo does not merge `workspace = true` with other keys: the guard requires it to be the workspace table with `unsafe_code = "deny"` (each module with `unsafe` opts in with `#[allow(unsafe_code)]` on its own `mod`, so the portable half cannot hold one) and `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` added at `deny`, and nothing else.
6. Flags from outside the manifests: `-A unsafe_code`, `-A warnings`, `-W unsafe_code`, `-D unsafe_code` and `--force-warn unsafe_code` in `RUSTFLAGS` do not lift the `forbid`; only the cap does. `--cap-lints allow` and `--cap-lints warn` let even a bare `unsafe` block compile, `--cap-lints deny` removes the E0453 refusal of a source `allow(unsafe_code)`, so that source's `unsafe` block compiles while a bare block stays refused, and `--cap-lints forbid` is refused with E0453, so `forbid` is the only harmless level. The cap does so through every variable that carries rustc flags (`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_<host>_RUSTFLAGS`). The test `only_the_lint_cap_lifts_the_forbid_from_outside_the_manifests` sets each of the four variables on a probe and pins that `allow` and `warn` lift the `forbid` for a bare block, and `the_cap_level_deny_lifts_a_source_allow_and_forbid_still_refuses_it` pins that `deny` lifts it for a source `allow` and not for a bare block and that `forbid` is refused with E0453, so a `rustc` change is seen. The `rows_probe_case` of `tools/dev/clippy-rows-selftest.sh` plants the source `allow` and an `unsafe` block under the inherited `forbid` and requires E0453 on every clippy row but `win32`. The build files that can carry the cap are gate paths (row 6 of ADR 0004 section 10: an edit needs the `GATE-CHANGE` approve), a cargo configuration file is refused anywhere by `Rule::ClippyCfg` and the root one must decode empty (`tools/guards/keylint/lib-holders.sh`), and the compiler oracle refuses the cap in the environment of the build and in the root `.cargo` (row 7).
7. The leaf's one binding dependency is `windows-sys` 0.61.2, `default-features = false`, with exactly the features of `WIN32_SYS_FEATURES` of `metadata_check.py`, one per Win32 module the crate calls: `Win32_Foundation`, `Win32_Security`, `Win32_Security_Authorization`, `Win32_Storage_FileSystem`, `Win32_System_Console`, `Win32_System_Diagnostics_Debug`, `Win32_System_ErrorReporting`, `Win32_System_Kernel`, `Win32_System_SystemInformation`, `Win32_System_Threading`. `[unsafe-leaf]` requires the manifest to carry exactly this list (a stale entry fails too) and refuses a feature of the leaf that forwards to a `windows-sys` feature. It does not check default features (`windows-sys` 0.61.2 has `default = []`) or a rename (the rule matches the real package name). Adding a feature is a change of the list, the manifest and this section in one reviewed change.
8. The Windows half exists only under `cfg(windows)`, in the source and in the manifest (`[target.'cfg(windows)'.dependencies]`). `Rule::PlatformCfg` therefore exempts `pigeon-win32` like `pigeon-platform` (`rules::may_have_platform_cfg`); every other member is scanned as before (fixtures `bad-platform-cfg`, `bad-win32-edges`).
9. Review holds what no guard reads: that every `unsafe` block has one operation and a true `// SAFETY:` comment (the two clippy lints check that the comment exists and the operation count, not that the comment is right), that a public function is never `unsafe` or raw-pointer typed, and that a new `allow` or `expect` stays inside the leaf. Security-lead reads every `unsafe` block of this crate in the change that adds it.
10. The two `unsafe` lints must fire on the Windows half, which no host `clippy` run compiles. `tools/guards/tests/unsafe_leaf_lints.rs` runs `clippy` for `x86_64-pc-windows-msvc` on a probe with the leaf's real lints tables: an undocumented block and a two-operation block each fire once, a documented one-operation block does not, and the same probe is clean for the host target. The `clippy` recipe of the `justfile` lints `pigeon-win32` itself for that target (`cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings`), which also proves the closed feature list, because `-p` alone has no feature unification from other members. A dependency of `windows-sys` that is not in the lock fails the license and ban check (`deny`); the crate adds none.

### 13.4 The `sdk` and `cli` crates

- `sdk` is the public API. It exposes asynchronous operations (create identity, connect to a node, link, revoke, manage networks, administer the node) and a stream of typed events.
- Its contract is stable and versioned with semver. Secret types are not serializable (§3.4). Not built yet: the contract is not stable (the workspace version is 0.0.0), and the SDK has no managing of networks, no administering of the node and no general stream of typed events (only the device-change event streams `OwnDeviceEvents` and `ContactDeviceEvents`).
- `cli` is a headless client on top of `sdk`: it serves for scripts, for the e2e harness and as a bot runner.

### 13.5 Decision rows of the design table

The rows about the crate graph, as the table of the design states them (one cite re-pointed to section 13.2). The `Platforms` row is split at its sentence boundary: the web sentence is
in ADR 0005 section 2.6. The desktop UI of the first sentence is not built yet; the native targets that exist are the
Linux CLI and the node, and every other native target refuses to start (the last row).

| Topic | Decision |
|---|---|
| Language | Rust everywhere: core, node, SDK, CLI and UI. napi-rs binding for Node.js |
| Platforms | Native first (desktop). |
| Licence | AGPL-3.0 across the whole monorepo, with REUSE compliance |
| Docker | One image, one node. Several nodes only in `e2e/` |
| Internal crate graph (amendment 2026-10-22; ADR 0004) | `node` may also depend on `platform` (process hardening); `crypto` may depend on `platform` (locked-memory port; the `Clock` trait lives in `pigeon_platform::clock` and `crypto` re-exports it); `platform` is a leaf of the product graph apart from `win32` (section 13.2); a twelfth crate, the leaf `image` (image codec), may have one edge in, from `core` (§3.17.8, ADR 0004 §7; allowed and not built, the dependency is added with the first use of the codec); a thirteenth crate, the leaf `win32` (Win32 `unsafe` calls), has one edge in, from `platform` (ADR 0004 §11); a fourteenth crate, `new-device` (the new-device side of device linking), takes `crypto`, `proto`, `core` and `net`, has one edge in, from `sdk`, and no edge to `store` or `platform` in any dependency kind (ADR 0004 §12); decided 2026-11-25 and not built yet (ADR 0028 §2.4, §2.6): `store` may depend on `core`, and a fifteenth crate, `libp2p-client`, holds the libp2p adapters of `sdk` and has one edge in, from each composition root |
| Where rules and ports live (user decision 2026-11-25; ADR 0028) | The store is a trait over the record key-value (`RecordBackend` in `store`, 12 operations; the record tags and the record-set sum of ADR 0002 §2.12 stay in `Database`, above the trait), so the storage backend is swappable; `SQLCipher` is the only implementation now, and a second backend ships only with the amendment of the claims that name `SQLCipher` (ADR 0028 §2.1, §3). `store` may depend on `core` and takes verdict tokens that only `core` makes (§2.6). The ports stay in `sdk` and the libp2p adapters move to a fifteenth crate, `libp2p-client` (§2.4). `Profile` gets capability handles, a pilot first (§2.5). The device-list rules stay in `crypto` (§2.3). No web work now. Not built yet: all of it |
| Key adapter macro and clippy holders (user decision 2026-10-30, option O1+O3) | The source-text rules that guarded macro use and clippy suppressions inside `crates/crypto/src/keys` are replaced by compiler-based holders: the keylint driver checks that every macro expansion called from `src/keys` is defined in `src/keys` or in a trusted crate identified by origin (std, core, alloc by sysroot path; proptest by locked registry source), refuses `include!` and out-of-folder modules there, and fails closed on any invocation it did not see; a second clippy pass over `pigeon-crypto` with `--cfg pigeon_keys_audit` applies every non-key row to `src/keys`. A separate key crate (option O5) was not chosen. |
| macOS and Windows move to MPLAT; native targets other than Linux refuse (user decision 2026-11-21) | Every native target other than Linux fails closed until its lift (PS-1474 Windows, PS-1475 macOS, in MPLAT) is built: `pigeon_platform` answers every owner-only check, owner-only restriction and directory barrier with `io::ErrorKind::Unsupported` off unix until the platform's own implementation replaces it, and refuses in `harden_process` and in `ProfileLock::acquire` on every native target it does not admit, so `pigeon-cli`, `pigeon-node` and every SDK or Node-binding call that opens a profile return a typed refusal before any key file, password file, lock or database is created or read. No test switch, environment variable, feature or configuration value admits a target; only a code change of the admitted list does. The refusal is compiled natively under `cfg(test)` and tested on Linux, and the cross clippy rows type-check it for Windows and macOS. No product binary or Node-binding prebuild for a target other than Linux is built for release or published before Gate MPLAT. wasm32 is outside this rule; the web keeps F24 and its own gate in M4. |

## 14. The record backend, the verdict edge and the adapter crate (ADR 0028)

ADR 0028 (2026-11-25) decides three changes to the graph and to what the guards hold. None is built yet. This section
is what the rows, tests and probes must say when each is built. The table of section 3, `ALLOWED_EDGES` of `metadata_check.py` and the
test `tools/guards/tests/adr_graph.rs` that compares them change together in the change that builds an edge or a crate,
and in no other; until then the table is the graph that exists.

**Rows and edges, in the order they are built.**

1. **The record backend** (ADR 0028 section 2.1) adds no edge. `store` keeps `crypto`, `proto` and `platform`. The
   trait is inside `store`; a second backend is a crate of its own that depends on `store`, and its rows arrive with it.
   `store` keeps no `cfg(target_arch)` and no `cfg(target_os)`. Probes and rows of the change: the constructor
   `Database::with_backend` is banned in the 5 members that ban `Database::create` (the rows of the file-ban block, with
   their plants and spellings in `tools/guards/fixtures/clippy-bans/`); the `test-support` feature of `pigeon-store` joins
   the guarded features of `tools/guards/src/testsupport.rs`, with a fixture that shows the guard fires; no public
   backend setter exists on `DraftEnvironment`. The record tags and the record-set sum of ADR 0002 section 2.12 stay in
   `Database`, above the trait, and the suite runs their cases (an old row put back alone, a spliced row) on a test
   backend with planting hooks as well as on `SQLCipher`.
2. **`pigeon-store` -> `pigeon-core`** (ADR 0028 section 2.6). One row in the table and one entry in `ALLOWED_EDGES` of `metadata_check.py`.
   This edge has the shape that `core -> image` has (in the table and in `ALLOWED_EDGES` of `metadata_check.py`, with no
   `Cargo.toml` dependency): the first verdict that `store` takes adds `pigeon-core` to its `Cargo.toml`, and until then
   the closure of the edge table (the `Graph` controls of `tools/guards/tests/support/metadata_check_units.py`) lists
   `core` in the closure of `store` and `cargo tree` does not. The closure of `store` becomes `core`, `crypto`,
   `platform`, `proto`, and `image` as soon as `core` depends on it (as the edge table already counts it). The test
   `Graph.test_image_is_a_leaf_that_only_core_depends_on` of that file stops asserting that the closure of `pigeon-store`
   lacks `pigeon-image`; it keeps the assertions for `crypto`, `net`, `node`, `platform` and `proto`. Rules 5 and 6 of
   section 13.3 hold unchanged apart from the text on adapters in rule 6; rule 3 is reworded, and rule 7 and the new
   rule 10 are the text of that section.
3. **`pigeon-libp2p-client`** (ADR 0028 section 2.4), in the order of section 13.3, "The clippy ban list", item 6:
   the member in the root `Cargo.toml` and `Cargo.lock`; rows `pigeon-libp2p-client` -> `pigeon-sdk`, `pigeon-core`,
   `pigeon-crypto`, `pigeon-proto`, `pigeon-net`, `pigeon-platform` (each only if the crate uses it) and `pigeon-cli` ->
   `pigeon-libp2p-client`; the row `pigeon-sdk` -> `pigeon-net` leaves, because the adapters and the `mailbox_v1`
   codec use leave `sdk`; the `clippy.toml` of the crate with the file-ban block (its closure holds `pigeon-sdk`); the
   rows of `REUSE.toml` and `tools/guards/reuse-lint.sh`; the counts of `tools/guards/tests/fixtures.rs` and the edge cases of
   `tests/metadata_check.rs`. The two lines of `tools/guards/crypto-exceptions.txt` that name `pigeon-sdk` name
   `pigeon-libp2p-client` instead; `cli` gets `ring` and `aws-lc-*` through the new crate, and the walk of
   `[transitive-crypto]` does not enter another member. The step of the crate comes after the directory wire layer
   is in `proto` and after `pigeon-new-device` has lost its edge to `net`, so that `sdk` can drop `net` and `libp2p`.
   Probes of the change: none of `SendPermit`, `PreActivationPermit` and `ViaClient` can be built from the new crate,
   and `OwnIntroQueue::auth_key` and any other accessor of a secret key reference cannot be named from the new crate or
   from `cli` (the intro proofs are signed through the sealed typed signer of `sdk`).

**Closures after the three changes** (check with `cargo tree -p <package> -e normal,build,dev --prefix none --no-dedupe`;
each list of a crate that reaches `core` gains `image` when the first use of the codec adds the dependency of `core`):
`store`: `core`, `crypto`, `platform`, `proto`. `sdk`: `core`, `crypto`, `new-device`, `platform`, `proto`, `store`.
`node`: `crypto`, `net`, `platform`, `proto`, unchanged. `libp2p-client`: `sdk` and its closure plus `net`. For `cli`
the line lists direct edges, not a closure: `sdk`, `platform` and `libp2p-client`; its closure is the union of theirs.

**Probes the changes carry** (each has a legal path that compiles as its control, so a probe that fails for another
reason fails the control):

- the verdict token of ADR 0028 section 2.6 cannot be built from `store` or `sdk`, and a token decided for one subject
  is refused by the writer of another subject whose record holds the same bytes;
- `SendPermit`, `PreActivationPermit` and `ViaClient` cannot be built from `pigeon-libp2p-client`, and no `pub` or
  `test-support` constructor of them exists;
- a test backend that checks no name still refuses a write into the sessions namespace through `Database` and
  `Transaction`;
- an old row planted below the tags fails the next open and a spliced row fails its read, on the test backend and on
  `SQLCipher` (ADR 0002 section 2.12);
- `Profile::device()` is not reachable from `cli`.

**Review.** Every row, test and exception line above is a gate hunk: the security-lead reads it, and the
technical-director reviews the table change (section 13.3: changing a table needs a technical-director review).
