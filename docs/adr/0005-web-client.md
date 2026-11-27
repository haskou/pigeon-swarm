<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0005 — Web client: it stays in v1, behind six named gates

- Status: **Accepted** (2026-10-23). A technical-director decision within spec §1 "Platforms" and the S1 row of §8.
  A gate that fails reopens this ADR. The security-lead reviews the gates that touch keys (G3, G6).
- Date: 2026-10-23
- Spec: `docs/architecture/v1-design.md` §1 (Platforms), §2.1 (`store`), §2.2, §3.3.8, §4.2.8, §6.1,
  §7.2 (F24), §8 (S1, S3, S5), §9 (the web is less secure). The gates and the wasm settings, which were spec §2.2.2,
  are the values of this ADR: sections 2.4 and 2.5.
- Inputs: spike S1 report (primary), S2 §4.2 item 4, S3 (d), S4 §3.3 and §7 item 7, S5, S6 §4 (all
  studio-internal)
- Evidence: spike code `spikes/s1/` (studio-internal, throwaway); the reproduce command is in the S1 report,
  section "Pinned, read-only reproduce"

Amended 2026-10-23 by PS-018 (the `getrandom` settings in `crates/crypto`; gate G6).
Amended 2026-10-23 by PS-068 (section 2.3: three `getrandom` entries).
Amended 2026-11-16 by PS-1287 (values moved to spec §2.2.2; this page keeps the reasons).
Amended 2026-11-24 by PS-1564 (the gates and the wasm settings of spec §2.2.2 are back in sections 2.4 and 2.5; G2 to G6 are marked not built yet; the two decision rows about the web are in section 2.6).
Amended 2026-11-25 by PS-1599 (gate G4: the store trait is the record backend trait of ADR 0028; the web is not worked now).
Amended 2026-11-26 by PS-1640 (W7 and gate G4: the web backend is page-encrypted SQLite over OPFS, not IndexedDB;
MLS state uses the provider over the `Database` handle, ADR 0006 section 2.3).

## 1. Context

Spec §1 says "Native first (desktop). Web optional, with the same code", §0 requires that "the web version is
literally the same code as the installable version", and the v1 success criterion needs every flow of §7.2
green, including F24 (the web serves the same UI). The S1 row of §8 asks whether `libsignal-protocol` compiles
to `wasm32-unknown-unknown` and works in the browser; its fail path is "The web is postponed; desktop is not
affected". Other spikes put further conditions on the web, so the question "web yes or no" is answered here
once, with the evidence of all of them.

Facts (each from the spike named; versions are the ones the spike used):

| # | Fact | Source |
|---|---|---|
| W1 | `libsignal-protocol` (tag `v0.105.4`, commit `b2a5c30f`) compiles to `wasm32-unknown-unknown` with **no patch to libsignal** and runs a full PQXDH (Kyber1024) plus Double Ratchet exchange, one message each way, on Node 22.23.4 and on headless Chromium 155. Real cryptography, no mocks. | S1 verdict, "Reproduce" |
| W2 | Compiling needs two Cargo settings in the consuming build: `getrandom` 0.3 and 0.4 (both versions are in the graph) with the feature `wasm_js`. `--cfg getrandom_backend="wasm_js"` was not needed with 0.3.4. | S1 error log |
| W3 | Two runtime traps that do not fail at compile time: `KyberPreKeyRecord::generate` calls `SystemTime::now()`, which panics on this target; the clock must be passed in. Sealed-sender fan-out uses `rayon` and falls back to one thread; it was not tested. | S1 error log |
| W4 | Debian's Node 18.20.4 crashes V8 on the test `.wasm`; Node 22 and Chromium 155 pass. Firefox and Safari were not tested for crypto. | S1 "Failures found outside libsignal" |
| W5 | The browser reaches a rust-libp2p node only through WebRTC-direct (server crate in alpha, native-to-native dial unproven in Docker, never tried with a real browser). rust-libp2p has no WebTransport server. Crate versions: spec §4.2.8. | S3 (d), spec §4.2.8 |
| W6 | The Argon2id floor of spec §3.3.1 is allowed inside a 32-bit wasm linear memory but is a large allocation for browsers; wasm memory only grows; no web value is decided. | S2 §4.2 item 4, spec §3.3.8 |
| W7 | `openmls_sqlite_storage` does not support wasm32, so MLS state on the web needs another `StorageProvider` (option B or C of S4 §3.3); the provider over the `Database` handle (ADR 0006 section 2.3) serves every backend, so the web needs no own one. | S4 §3.3, §7 item 7 |
| W8 | The same Dioxus crate runs on desktop and on web; Playwright tests it on Chromium, Firefox and WebKit. | S5 verdict |

## 2. Decision

### 2.1 The web client is in v1

S1 passed, so the fail path "the web is postponed" is **not** taken. The web is the same Dioxus crate compiled to
WASM (spec §2.2, §6.1). Flow F24 stays in `docs/flows.yaml`. The web remains "less secure" in the UI and in the
risks of spec §9, because the origin that serves the code could change it.

### 2.2 Gates

The web build may be called done only when each of six gates is met by the card that owns it. None of the gates
changes a desktop decision. The conditions, the owner cards and what happens when a gate fails are in section 2.4.
Why each gate exists:

- **G1, crypto on wasm.** The `getrandom` settings (W2; section 2.5 lists all three entries) and the injected clock (W3) are failures that
  only show on this target, so CI runs the crypto tests on Node 22 or later and on headless Chromium. Node 18
  crashes (W4).
- **G2, browser to node transport.** The only route is WebRTC-direct, and nobody has tried it with a real
  browser (W5). The gate makes the check a test, so nobody learns late that the web transport does not work.
- **G3, local protection.** The web has no password-free mode (spec §3.3.6). The floor of spec §3.3.1 is a large
  allocation in a browser (W6), so the web value is decided with measurements, and no web value below the
  desktop floor is written before that. The second factor is a passkey PRF or a non-extractable WebCrypto key,
  and the client never falls silently from one to the other.
- **G4, storage.** The web has no local store until a web backend of the record backend trait of `store` exists
  (ADR 0028 section 2.1). It is page-encrypted SQLite over the OPFS sync access handle in the Worker of G6 (a), so the
  trait and `Profile` stay synchronous; IndexedDB is async only and is no backend. The trait is built in the native
  work; the backend is not worked now (ADR 0028 section 2.7). MLS state uses the `StorageProvider` over the `Database`
  handle on every backend (ADR 0006 section 2.3), so communities on the web wait only for this backend (W7).
- **G5, tests.** F24 is part of the success criterion, so the release web build is tested on the three engines
  (W8, ADR 0007).
- **G6, browser hardening.** JavaScript of the same origin can read what the page realm holds, and the engine
  copies and keeps memory. Keys therefore live only in a dedicated Worker, the headers that limit what script
  may run are verified by a test, and the threat model says plainly that invariant 3.4.4 is not achievable on
  the web. A browser client that holds keys does not ship without it.

### 2.3 Where the wasm settings live

The `getrandom` entries go in `crates/crypto/Cargo.toml` as plain dependency entries, under three alias keys,
with no `[target]` table (section 2.5). This is the variant of card PS-068 criterion 3
("plain feature in `crates/crypto`, no `[target]` table, proven harmless on native"). Version 0.2 is in the wasm
graph through `libsignal-account-keys`, then `argon2`, `password-hash` and `rand_core` 0.6 (it appeared with
PS-114). Reasons for the plain feature:

- It does not depend on Cargo feature unification reaching the libsignal copy of `getrandom` through another
  crate; the entry sits in the crate that owns the libsignal dependency, so it is in every graph that has
  libsignal.
- The handbook allows platform `cfg` only in `platform`, and the architecture guard forbids a `[target]` table
  outside it; a plain feature needs neither.
- The architecture guard does not treat `getrandom` as a cryptographic package, so `crypto` may depend on it
  directly.

**Both variants fail loudly.** Without `wasm_js` (`js` for 0.2) the wasm build of `getrandom` stops with a compile
error; there is no silent weak random source. The choice is therefore about maintenance (no reliance on
unification), not about security.

### 2.4 Values: the gates

The web stays in v1. The web build may be called done only when each gate below is met by the card that owns it. None of the gates changes a desktop decision. A gate that fails reopens ADR 0005.

Status on 2026-11-24: G1 is built (stage `wasm` of `just ci`; card PS-068 is Done). G2 to G6 are not built yet: their
owner cards (PS-078, PS-072, PS-186, PS-194, PS-056) are in milestone M4, and no web server, web store, Worker host or
`docs/security/web-threat-model.md` exists.

**Gates.**

| Gate | Condition | Owner card | If it fails |
|---|---|---|---|
| G1 | Crypto on wasm: the `getrandom` features of the wasm settings below are set as plain features in `crates/crypto`, the clock is injected (ADR 0005 W3), and CI runs `cargo test --target wasm32-unknown-unknown` on Node 22 or later **and** headless Chromium, as in the spike. | PS-068 | CI is red; no web release |
| G2 | **Not built yet.** Browser to node transport: a real Chromium reaches a native node over WebRTC-direct (Playwright, native node). | PS-078 | §4.2.8 fail path: our own WebTransport endpoint (custom construction, security-lead review) or the web is postponed |
| G3 | **Not built yet.** Local protection on the web: password mandatory (§3.3.6, §3.3.8); the Argon2id floor is decided in §3.3.8 with measurements; the second factor is a passkey PRF or a non-extractable WebCrypto key, with no silent downgrade between the two. | PS-072 (Argon2id floor), PS-186 (second factor) | The web does not ship; desktop is unaffected |
| G4 | **Not built yet.** Storage: a second backend behind the record backend trait of `store` (ADR 0004 section 13.1; ADR 0028 section 2.1): page-encrypted SQLite (`sqlite-wasm-rs` `sahpool` and SQLite3MultipleCiphers, SQLCipher scheme) over the OPFS sync access handle in the Worker of G6 (a). `xSync` flushes OPFS before `commit` returns `Ok`, and the exclusive handle refuses a second tab. An async-only medium (IndexedDB) is not a backend. The wasm cipher library needs an ADR and a security-lead review in PS-194, and browser eviction stays a residual measured and closed there (ADR 0028 section 3). The web is not worked now (ADR 0028 section 2.7). Communities on the web (phase 3) use the OpenMLS `StorageProvider` over the `Database` handle (ADR 0006 section 2.3), which every backend inherits. | PS-194 (web store adapter), ADR 0006 | Communities are desktop-only until it exists; the web has no local store, so no web release |
| G5 | **Not built yet.** Tests: Playwright on Chromium, Firefox and WebKit against the release web build (ADR 0007). | PS-056 | F24 is red |
| G6 | **Not built yet.** Browser hardening: (a) all cryptography and every key run in a dedicated Worker, never in the page realm; (b) the web server sends CSP `script-src 'self' 'wasm-unsafe-eval'`, Trusted Types enforcement and COOP/COEP headers, **verified by a test** that fails when a header is missing or weaker; (c) RNG integrity (the only source is the browser CSPRNG through `getrandom` `wasm_js`; a missing source is a compile or start-up error, never a fallback) and memory hygiene (secrets zeroized, Argon2id in a disposable Worker because wasm memory is never released, ADR 0002 §2.8) are written into `docs/security/web-threat-model.md`; (d) that document states that invariant 3.4.4 (§3.4) is **not achievable on the web**: JavaScript of the same origin can read what the page realm holds, and the engine copies and keeps memory. | PS-072 | **A browser client that holds keys does not ship without G6.** The web stays out of the release; desktop is unaffected |

### 2.5 Values: the wasm settings (gate G1)

**The wasm settings (gate G1).**

1. The three `getrandom` entries go in **`crates/crypto/Cargo.toml`** as plain dependency entries: version 0.3 and version 0.4 with the feature `wasm_js`, and version 0.2 with the feature `js`. No `[target]` table, no `cfg`.
2. One manifest cannot name three versions of one package without alias keys, so the entries are `getrandom02`, `getrandom03` and `getrandom04`, each with `package = "getrandom"`. The architecture guard's `crypto-rename` rule allows exactly these three aliases next to `rand09` (`CRYPTO_ALLOWED_RENAMES` in `tools/guards/metadata_check.py`, with positive and negative test rows). The aliases hide no libsignal type from the public-inventory test, which is why the rule exists.
3. Without `wasm_js` (`js` for 0.2) the wasm build of `getrandom` stops with a compile error; there is no silent weak random source.
4. The architecture guard does not treat `getrandom` as a cryptographic package (`CRYPTO_PATTERNS` in `tools/guards/metadata_check.py`, with its list of non-crypto names in the unit controls), so `crypto` may depend on it directly.
5. PS-068 proves the plain features harmless on native targets and runs the crypto tests on Node and headless Chromium in `just ci` (stage `wasm`, `docs/dev.md`).
6. On every libsignal tag bump, check which `getrandom` versions are in the wasm graph (`cargo tree --target wasm32-unknown-unknown -i getrandom@<version>`).

### 2.6 Decision rows of the design table

The two rows about the web, as the table of the design states them (one cite re-pointed to section 2.4). The `Platforms` row is split at its sentence boundary: its first sentence
(native first) is in ADR 0004 section 13.5. Spike S1 passed, so the web stays in v1 behind the gates of section 2.4
(the second row); the word "optional" in the first row is the wording of the table before that decision.

| Topic | Decision |
|---|---|
| Platforms | **Not built yet.** Web optional, with the same code |
| Web client (spike S1; ADR 0005; card PS-018, 2026-10-23) | The web stays in v1: spike S1 passed, so the fail path "the web is postponed" does not apply. Six gates (G1 to G6: wasm crypto test in CI, browser transport, web local protection, page-encrypted SQLite store on OPFS, Playwright on three engines, browser hardening) must be met by their cards; their conditions and owner cards are in section 2.4 of this ADR. A browser client that holds keys does not ship without G6. A failed gate reopens ADR 0005 |

## 3. Consequences

Positive:
- One UI and one crypto stack on desktop and web (spec §0).
- The postponement trigger is explicit and owned by named cards, so nobody learns late that the web transport
  does not work.

Negative / accepted:
- The web depends on two alpha or young pieces (W5): the `libp2p-webrtc` server crate, and a webrtc-rs line that
  upstream no longer recommends. G2 is the check.
- Firefox and Safari were not exercised for libsignal in S1 (W4); G5 covers the UI on all three engines, but
  G1 covers crypto on Chromium and Node only. PS-192 criterion 3 decides the browser matrix that widens G1.
- Sealed sender on the web is untested (W3); PS-069 owns the test, and it is not a gate.
- Invariant 3.4.4 cannot be met on the web (G6). G6 limits the damage; it does not remove it.
- The web build is a large allocation for Argon2id (W6); G3 may force a smaller floor, which would be a
  visible weakening that spec §3.3.8 forbids until the web floor is decided there.

## 4. Alternatives rejected

1. **Postpone the web now.** S1 passed; G2 and G3 are cheaper to test than to leave open, and F24 is part of
   the v1 success criterion.
2. **A separate web crypto stack (WebCrypto or JavaScript libsignal).** Violates "same code" (spec §0) and the
   single crypto facade (spec §2.2).
3. **Put the `getrandom` entries in `platform`, in a `wasm32` target table.** Allowed by the `cfg` rule, but it
   relies on Cargo unifying the features of `getrandom` across the graph (unproven) and gains nothing over the
   plain feature in `crypto`. Both variants fail loudly; PS-068 chose the plain feature, see 2.3.
4. **Secure WebSocket or plain `ws://` to the node.** Rejected in ADR 0003 section 5, item 5.

## 5. References

- S1 report (studio-internal): libsignal on wasm, sections "Verdict", "Error log", "Recommendations".
- Spec §3.3.8 (web; reasons in ADR 0002 section 2.8), spec §4.2.8 (browser transport; reasons in ADR 0003
  section 3.7), ADR 0004 section 4 (the `Clock` in `platform`; values in ADR 0004 section 13.3).
- Spec §0, §1, §2.2, §6.1, §8, §9; sections 2.4 and 2.5 of this ADR.
- libsignal `rust/protocol/src/state/kyber_prekey.rs` l.63 and `sealed_sender.rs` l.1585 (tag `v0.105.4`).
