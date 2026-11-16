<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0005 — Web client: it stays in v1, behind six named gates

- Status: **Accepted** (2026-10-23, card PS-018 Done) (technical-director decision within spec §1 "Platforms" and the S1 row of §8; card
  PS-018). The six gates of section 2.2 belong to the cards named there; a gate that fails reopens this ADR.
- Date: 2026-10-23
- Author: TD-PS018 (technical-director) · Reviewer: code-reviewer (card PS-018); security-lead reviews the
  gates that touch keys (G3, G6)
- Spec: `docs/architecture/v1-design.md` §1 (Platforms), §2.1 (`store`), §2.2, §3.3, §6.1, §7.1, §7.2 (F24),
  §8 (S1, S3, S5), §9 (the web is less secure)
- Inputs: spike S1 report (primary), S2 §4.2 item 4, S3 (d), S4 §3.3 and §7 item 7, S5, S6 §4 (all
  studio-internal), spec §3.3.8, spec §4.2.8 (browser transport)
- Evidence: spike code `spikes/s1/` (studio-internal, throwaway; reproduce command and cold time in section 8)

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
| W5 | The browser reaches a rust-libp2p node only through WebRTC-direct (server crate `libp2p-webrtc 0.10.0-alpha`, native-to-native dial unproven in Docker, never tried with a real browser). rust-libp2p has no WebTransport server. | S3 (d), spec §4.2.8 |
| W6 | The Argon2id floor of 256 MiB is allowed inside a 32-bit wasm linear memory but is a large allocation for browsers; wasm memory only grows; no web value is decided. | S2 §4.2 item 4, spec §3.3.8 |
| W7 | `openmls_sqlite_storage` does not support wasm32, so MLS state on the web needs another `StorageProvider` (option B or C of S4 §3.3). | S4 §3.3, §7 item 7 |
| W8 | The same Dioxus crate runs on desktop and on web; Playwright tests it on Chromium, Firefox and WebKit. | S5 verdict |

## 2. Decision

### 2.1 The web client is in v1

S1 passed, so the fail path "the web is postponed" is **not** taken. The web is the same Dioxus crate compiled to
WASM (spec §2.2, §6.1). Flow F24 stays in `docs/flows.yaml`. The web remains "less secure" in the UI and in the
risks of spec §9, because the origin that serves the code could change it.

### 2.2 Gates

The web build may be called done only when each gate below is met by the card that owns it. None of the
gates changes a desktop decision.

| Gate | Condition | Owner card | If it fails |
|---|---|---|---|
| G1 | Crypto on wasm: the `getrandom` features of W2 are set as plain features in `crates/crypto` (section 2.3), the clock is injected (W3), and CI runs `cargo test --target wasm32-unknown-unknown` on Node 22 or later **and** headless Chromium, as in the spike. | PS-068 | CI is red; no web release |
| G2 | Browser to node transport: a real Chromium reaches a native node over WebRTC-direct (Playwright, native node). | PS-078 | spec §4.2.8 fail path: our own WebTransport endpoint (custom construction, security-lead review) or the web is postponed |
| G3 | Local protection on the web: password mandatory (spec §3.3.6, §3.3.8); the Argon2id floor is decided in spec §3.3.8 with measurements; the second factor is a passkey PRF or a non-extractable WebCrypto key, with no silent downgrade between the two. | PS-072 (Argon2id floor), PS-186 (second factor) | The web does not ship; desktop is unaffected |
| G4 | Storage: encrypted IndexedDB behind the `store` trait (spec §2.1). Communities on the web (phase 3) need an own `StorageProvider` for OpenMLS (W7); that is part of the OpenMLS decision (ADR 0006), not of v1 flows. | PS-194 (web store adapter), ADR 0006 | Communities are desktop-only until it exists; the web has no local store, so no web release |
| G5 | Tests: Playwright on Chromium, Firefox and WebKit against the release web build (ADR 0007). | PS-056 | F24 is red |
| G6 | Browser hardening: (a) all cryptography and every key run in a dedicated Worker, never in the page realm; (b) the web server sends CSP `script-src 'self' 'wasm-unsafe-eval'`, Trusted Types enforcement and COOP/COEP headers, **verified by a test** that fails when a header is missing or weaker; (c) RNG integrity (the only source is the browser CSPRNG through `getrandom` `wasm_js`; a missing source is a compile or start-up error, never a fallback) and memory hygiene (secrets zeroized, Argon2id in a disposable Worker because wasm memory is never released, ADR 0002 §2.8) are written into `docs/security/web-threat-model.md`; (d) that document states that spec invariant 3.4.4 is **not achievable on the web**: JavaScript of the same origin can read what the page realm holds, and the engine copies and keeps memory. | PS-072 | **A browser client that holds keys does not ship without G6.** The web stays out of the release; desktop is unaffected |

### 2.3 Where the wasm settings live (S1 recommendation 1, as card PS-068 fixes it)

The three `getrandom` entries go in **`crates/crypto/Cargo.toml`** as plain dependency entries: version 0.3 and
version 0.4 with the feature `wasm_js` (both in the graph, W2), and version 0.2 with the feature `js` (the 0.2 line
is in the wasm graph through `libsignal-account-keys`, then `argon2`, `password-hash` and `rand_core` 0.6; it
appeared with PS-114). No `[target]` table, no `cfg`. One manifest cannot name three versions of one package
without alias keys, so the entries are `getrandom02`, `getrandom03` and `getrandom04`, each with
`package = "getrandom"`; the architecture guard's `crypto-rename` rule allows exactly these three aliases next to
`rand09` (`CRYPTO_ALLOWED_RENAMES` in `tools/guards/src/rules.rs`, with positive and negative test rows). The
aliases hide no libsignal type from the public-inventory test, which is why the rule exists. This is the variant of
card PS-068 criterion 3 ("plain feature in `crates/crypto`, no `[target]` table, proven harmless on native"), and
it wins over the variant first drafted in this ADR (entries in `crates/platform` under a `wasm32` target table).
Reasons:
- It does not depend on Cargo feature unification reaching the libsignal copy of `getrandom` through another
  crate; the entry sits in the crate that owns the libsignal dependency, so it is in every graph that has
  libsignal.
- The handbook allows platform `cfg` only in `platform`, and the architecture guard forbids a `[target]` table
  outside it; a plain feature needs neither.
- The architecture guard does not treat `getrandom` as a cryptographic package
  (`tools/guards/src/rules.rs`, test list of non-crypto names), so `crypto` may depend on it directly.

**Both variants fail loudly.** Without `wasm_js` (`js` for 0.2) the wasm build of `getrandom` stops with a compile error;
there is no silent weak random source. The choice is therefore about maintenance (no reliance on unification),
not about security. PS-068 proves the plain features harmless on native targets and runs the crypto tests on
Node and headless Chromium in `just ci` (stage `wasm`, `docs/dev.md`). On every libsignal tag bump,
check which `getrandom` versions are in the wasm graph
(`cargo tree --target wasm32-unknown-unknown -i getrandom@<version>`).

## 3. Consequences

Positive:
- One UI and one crypto stack on desktop and web (spec §0).
- The postponement trigger is explicit and owned by named cards, so nobody learns late that the web transport
  does not work.

Negative / accepted:
- The web depends on two alpha or young pieces (W5): `libp2p-webrtc 0.10.0-alpha`, and a webrtc-rs line that
  upstream no longer recommends. G2 is the check.
- Firefox and Safari were not exercised for libsignal in S1 (W4); G5 covers the UI on all three engines, but
  G1 covers crypto on Chromium and Node only. PS-192 criterion 3 decides the browser matrix that widens G1.
- Sealed sender on the web is untested (W3); PS-069 owns the test.
- Invariant 3.4.4 cannot be met on the web (G6 d). G6 limits the damage; it does not remove it.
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

## 5. Follow-ups

Existing cards own G1 to G6 (PS-068, PS-078, PS-072 with PS-186, PS-194, PS-056, PS-072). The browser matrix for the wasm crypto test (Firefox, WebKit) is criterion 3 of PS-192, not new work. Sealed sender on the web (W3) stays with PS-069, which is not a gate. No new work is proposed.

## 6. References

- S1 report (studio-internal): libsignal on wasm, sections "Verdict", "Error log", "Recommendations".
- Spec §3.3.8 (web; reasons in ADR 0002 section 2.8), spec §4.2.8 (browser transport; reasons in ADR 0003 section 3.7), ADR 0004 section 4 (`Clock` in `platform`).
- Spec §0, §1, §2.2, §6.1, §8, §9.
- libsignal `rust/protocol/src/state/kyber_prekey.rs` l.63 and `sealed_sender.rs` l.1585 (tag `v0.105.4`).

## 7. Compliance with the card

- Criterion 1, item "web yes/no": sections 2.1 and 2.2.
- Criterion 2: the decision-log row and the S1 row of spec §8 (amendment log below).

## 8. Reproduce

The S1 evidence is reproduced as in the S1 report: `spikes/s1/check.sh`, or the pinned, read-only variant in
its "Pinned, read-only reproduce" section (rust image pinned by digest `sha256:48b7f435…50af5b8`, `node:22-bookworm`
index `sha256:63538dfe…f3384`, spike mounted read-only, throwaway volumes with your own prefix). Cold time
measured by TD-PS089 on 2026-10-22: image build 85 s, then the four test steps on empty volumes 59 s.
Expected: native, Node v22.23.4 and headless Chromium tests all pass.

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written; status Accepted |
| 2026-10-23 | PS-018 (rework) | `getrandom` `wasm_js` as a plain feature in `crates/crypto`, as card PS-068 fixes it (G1, 2.3, alternative 3); duplicate follow-up dropped; G3 no longer lists PS-069, G4 is card PS-194, the browser matrix is PS-192 criterion 3; gate G6 (browser hardening, PS-072) added; web second factor owned by PS-186 (G3) |
| 2026-10-23 | PS-068 | Section 2.3: three `getrandom` entries, not two (0.2 with `js` added; it comes through `libsignal-account-keys`), under the alias keys `getrandom02`, `getrandom03`, `getrandom04`; the guard rule `crypto-rename` allows these aliases; gate G1 is the `wasm` stage of `just ci` |
