<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0005 — Web client: it stays in v1, behind six named gates

- Status: **Accepted** (2026-10-23). A technical-director decision within spec §1 "Platforms" and the S1 row of §8.
  A gate that fails reopens this ADR. The security-lead reviews the gates that touch keys (G3, G6).
- Date: 2026-10-23
- Spec: `docs/architecture/v1-design.md` §2.2.2 (the gates and the wasm settings: the values of this ADR; this
  page keeps the reasons and the spike facts), §1 (Platforms), §2.1 (`store`), §2.2, §3.3.8, §4.2.8, §6.1,
  §7.2 (F24), §8 (S1, S3, S5), §9 (the web is less secure)
- Inputs: spike S1 report (primary), S2 §4.2 item 4, S3 (d), S4 §3.3 and §7 item 7, S5, S6 §4 (all
  studio-internal)
- Evidence: spike code `spikes/s1/` (studio-internal, throwaway); the reproduce command is in the S1 report,
  section "Pinned, read-only reproduce"

Amended 2026-10-23 by PS-018 (the `getrandom` settings in `crates/crypto`; gate G6).
Amended 2026-10-23 by PS-068 (section 2.3: three `getrandom` entries).
Amended 2026-11-16 by PS-1287 (values moved to spec §2.2.2; this page keeps the reasons).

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
| W7 | `openmls_sqlite_storage` does not support wasm32, so MLS state on the web needs another `StorageProvider` (option B or C of S4 §3.3). | S4 §3.3, §7 item 7 |
| W8 | The same Dioxus crate runs on desktop and on web; Playwright tests it on Chromium, Firefox and WebKit. | S5 verdict |

## 2. Decision

### 2.1 The web client is in v1

S1 passed, so the fail path "the web is postponed" is **not** taken. The web is the same Dioxus crate compiled to
WASM (spec §2.2, §6.1). Flow F24 stays in `docs/flows.yaml`. The web remains "less secure" in the UI and in the
risks of spec §9, because the origin that serves the code could change it.

### 2.2 Gates

The web build may be called done only when each of six gates is met by the card that owns it. None of the gates
changes a desktop decision. The conditions, the owner cards and what happens when a gate fails are in spec
§2.2.2. Why each gate exists:

- **G1, crypto on wasm.** The `getrandom` settings (W2; spec §2.2.2 lists all three entries) and the injected clock (W3) are failures that
  only show on this target, so CI runs the crypto tests on Node 22 or later and on headless Chromium. Node 18
  crashes (W4).
- **G2, browser to node transport.** The only route is WebRTC-direct, and nobody has tried it with a real
  browser (W5). The gate makes the check a test, so nobody learns late that the web transport does not work.
- **G3, local protection.** The web has no password-free mode (spec §3.3.6). The floor of spec §3.3.1 is a large
  allocation in a browser (W6), so the web value is decided with measurements, and no web value below the
  desktop floor is written before that. The second factor is a passkey PRF or a non-extractable WebCrypto key,
  and the client never falls silently from one to the other.
- **G4, storage.** The web has no local store until the encrypted IndexedDB adapter exists. MLS state on the web
  needs its own `StorageProvider` (W7); that belongs to the OpenMLS decision (ADR 0006), so communities stay
  desktop-only until then.
- **G5, tests.** F24 is part of the success criterion, so the release web build is tested on the three engines
  (W8, ADR 0007).
- **G6, browser hardening.** JavaScript of the same origin can read what the page realm holds, and the engine
  copies and keeps memory. Keys therefore live only in a dedicated Worker, the headers that limit what script
  may run are verified by a test, and the threat model says plainly that invariant 3.4.4 is not achievable on
  the web. A browser client that holds keys does not ship without it.

### 2.3 Where the wasm settings live

The `getrandom` entries go in `crates/crypto/Cargo.toml` as plain dependency entries, under three alias keys,
with no `[target]` table (spec §2.2.2, "The wasm settings"). This is the variant of card PS-068 criterion 3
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
  section 3.7), ADR 0004 section 4 (the `Clock` in `platform`; values in spec §2.2.1).
- Spec §0, §1, §2.2, §2.2.2, §6.1, §8, §9.
- libsignal `rust/protocol/src/state/kyber_prekey.rs` l.63 and `sealed_sender.rs` l.1585 (tag `v0.105.4`).
