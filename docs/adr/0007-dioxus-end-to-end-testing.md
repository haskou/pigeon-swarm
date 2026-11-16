<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0007 — End-to-end testing of the Dioxus client: Playwright on the web, WebdriverIO on desktop

- Status: **Accepted** (2026-10-23, card PS-018 Done) (technical-director decision within spec §7.1 point 5 and the S5 row of §8; card PS-018).
  The desktop driver is a young test-only dependency; the plan B of spec §8 stays valid (2.6).
- Date: 2026-10-23
- Spec: `docs/architecture/v1-design.md` §7.1.1 (the values of this ADR; this page keeps the reasons, the spike
  facts and the rejected alternatives), §2.2 (no platform `cfg` in `apps/client`), §6.1, §7.1 point 5, §7.2 (F24),
  §8 (S5), §9 (Dioxus maturity)
- Inputs: spike S5 report (studio-internal), ADR 0004 (crate graph), ADR 0005 (web)
- Evidence: spike code `spikes/s5/` (studio-internal, throwaway; 3 of 3 web tests, 9 of 9 with `--repeat-each=3`,
  1 desktop test, mutation and `compile_error!` negative controls; the reproduce commands are in the S5 report)

Amended 2026-10-23 by PS-018 (rule 6 of 2.3: the driver binds to loopback only).
Amended 2026-11-16 by PS-1289 (values moved to spec §7.1.1; this page keeps the reasons).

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

The values of each part are in spec §7.1.1; the reasons are here.

### 2.1 Web: Playwright

Playwright passes on Chromium, Firefox and WebKit against the release web build (T2). The image is pinned by
digest (spec §7.4, reproducibility) and the selector is `data-testid`, because visible text breaks when copy
changes (alternative 6). S5 showed a test can fail by running it against a mutated build (T2); the same check can be
applied to new tests.

### 2.2 Desktop: WebdriverIO with `@wdio/dioxus-service`, `embedded` provider

It drove the desktop build in S5 (T3); the other routes are blocked or limited to Windows (T4). One smoke test
per platform because the web suite is not duplicated. Linux under Xvfb is the minimum (S5 ran there, aarch64 only; T3). Windows keyboard events need another route (T7).

### 2.3 Containing the embedded driver (T5, T6)

The driver is a remote-control endpoint for a messenger window, so the rules of spec §7.1.1 are binding.

- **Rules 1 to 4: separation by crate and a guard.** A feature that is off by default is not a guard (T6;
  alternative 4). The test binary is in its own crate, refuses to compile outside debug builds, is kept out of
  `default-members` and of release and `--all-features` jobs, and a guard with a negative control fails when the
  driver reaches a product crate or a release build.
- **Rule 5: where it runs.** The driver has no authentication (T5), so the desktop test runs only where there
  is nothing to lose: an ephemeral container or VM with no real keys or accounts, and a random port when jobs
  share a machine.
- **Rule 6: loopback only.** The driver binds `127.0.0.1` by default (T5). The test crate states the address
  instead of relying on the default, and a harness test asserts it. Loopback does not stop DNS rebinding or a
  neighbour on the same loopback (T5), so rules 1 to 5 stay.

`apps/client-e2e` is a new node in the crate graph. ADR 0004 and `tools/guards` must be amended together by the
follow-up card; this ADR does not edit ADR 0004 because the guard test would fail on a table that has no matching rule.

### 2.4 Components with logic

`VirtualDom` plus `dioxus-ssr` runs under `cargo nextest` without a browser. It does not replace e2e because it
does not fire real user events.

### 2.5 Pins

Dioxus is exact-pinned by the client card, with `0.8.0-alpha.1` not used. Test tools are exact-pinned and are test
dependencies only. `dx` downloads tools on every clean build without a checksum check on our side (T8), so they
are pinned by checksum before the tooling is relied on in CI.

### 2.6 Plan B

If the WebdriverIO service proves unstable or is abandoned, the web suite stays and the desktop smoke test is
manual (spec §8, S5 row). This does not weaken the web suite.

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
- Spec §7.1.1 (the values); ADR 0004 (crate graph), ADR 0005 (web), PS-013 (e2e harness), PS-051 (client shell),
  PS-056 (F24).
