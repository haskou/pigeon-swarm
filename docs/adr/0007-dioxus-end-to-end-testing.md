<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0007 — End-to-end testing of the Dioxus client: Playwright on the web, WebdriverIO on desktop

- Status: **Accepted** (2026-10-23, card PS-018 Done) (technical-director decision within spec §7.1 point 5 and the S5 row of §8; card PS-018).
  The desktop driver is a young test-only dependency; the plan B of spec §8 stays valid (2.6).
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S5 report of CL-PS005-r2 · Reviewer: code-reviewer (card PS-018)
- Spec: `docs/architecture/v1-design.md` §2.2 (no platform `cfg` in `apps/client`), §6.1, §7.1 point 5, §7.2 (F24),
  §8 (S5), §9 (Dioxus maturity)
- Inputs: spike S5 report (studio-internal), ADR 0004 (crate graph), ADR 0005 (web)
- Evidence: spike code `spikes/s5/` (studio-internal, throwaway; 3 of 3 web tests, 9 of 9 with `--repeat-each=3`,
  1 desktop test, mutation and `compile_error!` negative controls; reproduce commands and times in section 8)

## 1. Context

Spec §7.1 point 5 asks for "Playwright on the web build, plus a smoke test of the desktop version". Dioxus
desktop is `wry`: WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux. It is not Chromium, so Playwright
cannot drive it directly except on Windows. S5 checked whether one Dioxus crate runs on both targets with the
same code and which tools test each.

Facts (S5; Dioxus 0.7.10, `dioxus-cli` 0.7.10, Playwright 1.64.1, WebdriverIO 9.30.0, `@wdio/dioxus-service`
1.0.0, `wdio-dioxus-embedded-driver` 1.0.0, WebKitGTK 2.52.6; everything ran on aarch64):

| # | Fact |
|---|---|
| T1 | The same `App` component runs on web and desktop; `main.rs` has no platform `cfg`, the platform is a cargo feature or `dx --platform`. |
| T2 | Playwright passes on Chromium, Firefox and WebKit against `dx build --platform web --release` output served statically. A mutated build (adds 2 per click) makes the test fail, so it is not vacuous. |
| T3 | WebdriverIO with the `embedded` provider drives the desktop build on Linux under Xvfb. The service's documentation does not match its code: `wdio_dioxus_embedded_driver::install(config)` works, `wdio_dioxus_bridge::install(config)` (as documented) does not. |
| T4 | `tauri-driver` and `WebKitWebDriver` are blocked on Linux (Dioxus does not enable WebKit automation); no WKWebView driver exists on macOS; Playwright can attach to WebView2 over CDP on Windows only. |
| T5 | The embedded driver starts an HTTP server **unconditionally** when `install()` is called, binds `127.0.0.1` (default port 4444, env `WDIO_EMBEDDED_PORT`) with **no authentication and no `Host` or `Origin` check**, and implements W3C WebDriver including arbitrary JavaScript execution in the webview. Its webview data directory is the predictable `<temp_dir>/wdio-dioxus-<port>`. Attackers: any local process or user, any web page by DNS rebinding, any container sharing the loopback. |
| T6 | `required-features = ["wdio"]` on a bin only keeps `cargo build` from building it by default; `--all-features`, `--release --features wdio` or feature unification elsewhere in a workspace can still build it. |
| T7 | On Windows/WebView2 the driver's synthetic keyboard events arrive with `isTrusted:false` (wdio issue #720), so keyboard flows need the `external` provider or CDP there. Clicks work. |
| T8 | `dx build` downloads `wasm-bindgen-cli` 0.2.129, binaryen `wasm-opt` (`version_129`) and `esbuild` 0.27.3 on every clean build without a checksum check on our side. The two Dockerfiles install unpinned apt packages (WebKitGTK version affects results). |
| T9 | The debug desktop binary is 219 MB with symbols; the cargo cache was not fully effective across runs; a cold builder image takes about 6.5 minutes. |

## 2. Decision

### 2.1 Web: Playwright

- Playwright 1.64.x with the projects Chromium, Firefox and WebKit, against `dx build --platform web --release`
  output served statically.
- Run in the official Playwright image **pinned by digest**, inside the e2e harness (PS-013).
- Selectors by `data-testid`. A test waits for hydration before it acts. Every UI test also fails on any console
  or page error.
- S5 recommends this suite for every screen of spec §6.3 and for flow F24. S5 showed a test can fail by
  running it against a mutated build; the same check can be applied to new tests.

### 2.2 Desktop: WebdriverIO with `@wdio/dioxus-service`, `embedded` provider

- One smoke test per platform (starts, unlocks, shows the welcome screen); the web suite is not duplicated.
- Linux under Xvfb is the minimum. macOS and Windows runners are added once CI exists (T4, T9 and the follow-up
  below). Linux x86_64 is confirmed there too, since S5 ran on aarch64 only.
- Windows keyboard flows use Playwright over CDP to WebView2 or WebdriverIO's `external` provider (T7).

### 2.3 Containing the embedded driver (T5, T6)

The driver is a remote-control endpoint for a messenger window. The rules below are binding:

1. The test binary lives in a **separate crate** `apps/client-e2e` that depends on the client library.
   `apps/client` has no `wdio` feature and no `wdio-*` dependency.
2. The test binary contains `#[cfg(not(debug_assertions))] compile_error!(…)` (done in the spike; the
   negative control `cargo check --release … --bin s5-desktop-wdio` fails as intended).
3. The crate has `publish = false` and is not in `default-members`; release CI jobs and `--all-features`
   runs exclude it.
4. A guard in `tools/guards` fails if `wdio-*` appears in `cargo tree` of any product crate, or if a release or
   `--all-features` build contains the driver. It ships with a negative control (handbook rule).
5. Each run sets a random `WDIO_EMBEDDED_PORT` when more than one job shares a machine, and the desktop test
   runs in an ephemeral container or VM that holds no real keys or accounts. It is never run on a machine with a real
   account and never shipped.
6. **The driver binds to loopback only** (`127.0.0.1`, as in T5; never `0.0.0.0` or a LAN address). The test crate
   sets the bind address explicitly instead of relying on the default, a test of the e2e harness asserts that the
   listening socket is on loopback, and the container that runs the desktop test does not publish the driver port.
   Loopback alone is not a defence against DNS rebinding or a neighbour on the same loopback (T5); rules 1 to 5 stay.

`apps/client-e2e` is a new node in the crate graph. ADR 0004 and `tools/guards` (`ALLOWED_EDGES`, checked against
the ADR table by `tools/guards/tests/adr_graph.rs`) must be amended **together** by the follow-up card; this ADR
does not edit ADR 0004 because the guard test would fail on a table that has no matching rule.

### 2.4 Components with logic

Unit tests with `VirtualDom` plus `dioxus-ssr` (`rebuild_to_vec`, render to string) under `cargo nextest`, no
browser. They do not replace e2e: they do not fire real user events.

### 2.5 Pins

- Dioxus and `dioxus-cli` 0.7.x; the client card (PS-051) pins the exact version with `=` and `Cargo.lock`
  (`0.8.0-alpha.1` exists and is not used).
- Playwright image by digest; `@wdio/dioxus-service`, `wdio-dioxus-embedded-driver` and the WebdriverIO packages
  by exact version. Test dependencies only: none is a product dependency.
- The tools that `dx` downloads (T8) are pinned by checksum in the builder image before this tooling is relied on in CI.

### 2.6 Plan B

If the WebdriverIO service proves unstable or is abandoned: Playwright on the web only, plus a **manual** desktop
smoke test (spec §8, S5 row). This does not weaken the web suite.

## 3. Consequences

Positive:
- The web suite is cheap (46 s to 1 min 11 s cold in S5) and runs on three engines.
- The driver cannot reach a release build by accident once rules 1 to 4 are enforced by the guard.

Negative / accepted:
- `wdio-dioxus-*` is young (1.0.0 in August 2026, low download counts, open issues). It is a test dependency and
  may change without notice (exact pins).
- Desktop e2e proves WebKitGTK on Linux only until the macOS and Windows runners exist; WKWebView and WebView2
  behaviour is not covered meanwhile.
- A second crate and a guard to maintain.
- `dx` downloads are not reproducible offline until pinned (T8).

## 4. Alternatives rejected

1. **Playwright for desktop** (CDP): Windows only (T4).
2. **`tauri-driver` / `WebKitWebDriver`**: blocked on Linux, absent on macOS (T4).
3. **Accessibility or XCUITest (Appium Mac2)**: possible on macOS in theory, web elements are unreliable; revisit only
   if the embedded driver fails on macOS.
4. **A `wdio` feature in `apps/client`** (the S5 spike layout): opt-in is not a guard (T6).
5. **Manual desktop smoke test only**: stays as plan B, not as the plan.
6. **Visible text as the selector**: breaks when copy changes. `data-testid` is used. (S5's test strings are in
   Spanish and cite spec §6.4 for it; the spec does not fix the UI language, so nothing here depends on it.)

## 5. Follow-ups

| Title | Owner | Points |
|---|---|---|
| `apps/client-e2e` crate with the wdio test bin, `compile_error!` outside debug builds, and the guard with negative control; amend ADR 0004 and `ALLOWED_EDGES` together (card PS-191) | technical-director (with client-engineer) | 2 |
| Pin the tools `dx` downloads by checksum in the builder image (S5 follow-up 1 lists the observed aarch64 SHA-256 values; x86_64 needs its own); pin the apt packages of both Dockerfiles with a dated snapshot mirror and record the WebKitGTK version in the e2e output; macOS, Windows and Linux x86_64 desktop smoke runners (all in card PS-192) | devops-engineer | 5 |

## 6. References

- S5 report (studio-internal): verdict, options table, "Findings and risks", "Security", "Follow-ups".
- Dioxus web testing guide: https://dioxuslabs.com/learn/0.7/guides/testing/web/
- WebdriverIO Dioxus service: https://webdriver.io/docs/desktop-testing/dioxus · issues #712, #713, #720:
  https://github.com/webdriverio/desktop-mobile
- Playwright and WebView2: https://playwright.dev/docs/webview2
- ADR 0004 (crate graph), ADR 0005 (web), PS-013 (e2e harness), PS-051 (client shell), PS-056 (F24).

## 7. Compliance with the card

- Criterion 1, item "Dioxus e2e": sections 2.1 to 2.6.
- Criterion 2: decision-log row and the S5 row of spec §8 (amendment log below).

## 8. Reproduce

As in the S5 report: `spikes/s5/run-web.sh <outdir>` and `spikes/s5/run-desktop.sh <outdir>` with an output
directory outside the repository (the scripts refuse otherwise); only Docker is needed. Images: Rust
`sha256:48b7f435…50af5b8`, Playwright `mcr.microsoft.com/playwright:v1.64.1-noble@sha256:7852dc5a…d9bbf`. Times (aarch64,
nothing else compiling): builder image cold 6 min 32 s; web run cold 46 s to 1 min 11 s; desktop run cold 1 min 55 s.
Expected: 3 of 3 Playwright tests pass; the desktop test passes (1 passing); the release-build `compile_error!` check fails as intended.

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written; status Accepted |
| 2026-10-23 | PS-018 (rework) | Rule 6 of 2.3: the driver binds to loopback only; follow-ups mapped to PS-191 and PS-192 |
