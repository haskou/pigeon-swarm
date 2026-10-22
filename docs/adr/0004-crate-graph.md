<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0004 — Allowed internal crate graph

- Status: **Accepted** once card PS-106 is Done (technical-director decision within spec §2.2; the
  one addition to the spec's text, `node -> platform`, is listed in section 5 for the decision log).
- Date: 2026-10-22
- Author: TD-PS106 (technical-director) · Reviewer: code-reviewer
- Spec: `docs/architecture/v1-design.md` §2.1 (crates), §2.2 (dependency rules),
  §3.4.4 (memory hardening)
- Inputs: ADR 0001 §2.7 rule 11 (locked-allocation port in `crates/platform`, card PS-080);
  `crates/platform/src/hardening.rs` (`harden_process`, card PS-017); card PS-115 (`SystemClock`).
- Enforced by: `tools/guards/src/rules.rs` (`ALLOWED_EDGES`), checked by `just guards` in `just ci`.
  `tools/guards/tests/adr_graph.rs` fails when the table in section 3 and `ALLOWED_EDGES` differ.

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
