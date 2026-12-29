<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Security rules of the desktop client

The desktop client is a Dioxus application: a native window that holds a system webview. This page lists the rules
that every change to `apps/client` (package `pigeon-client`) must meet, the threat each rule answers and the test or
guard that holds it. The decision records in [`docs/adr/`](../adr/) are the higher authority: if this page and a
linked section disagree, the linked section wins.

## 1. Scope and status

**What exists today.** `apps/client` is a Dioxus desktop client with one window, the first-run set-up and an app
shell. Its `main` (`apps/client/src/main.rs`) hardens the process, sets the log filter, reads the start arguments,
loads the messages, judges and locks the profile folder, reads the settings file, starts the backends and opens the
window.
Linux and macOS are the admitted native targets (`crates/platform/src/target_gate.rs`); on every other
native target it exits with a refusal at the first call, and no profile opens there.

Not built yet: the Networks page of the settings, and a packaged app for release. A local macOS
bundle can be made ([`docs/dev.md`](../dev.md#macos-app), "macOS app"); open decision 21 says which of its checks passed on a
Mac and which are open.
A rule without its test is not met.

**macOS.** No macOS build is supported or released. What is proven on a real Mac (Apple Silicon, macOS 27.3), on the
landed code: the item rules of the macOS store, the owner-only checks with the extended access list (a file whose mode
bits say owner-only but whose ACL has an allow entry, for any principal, is refused; deny entries pass), the no-follow and descriptor checks, and the
negative cases of the data directory. The desktop client was also built there in release mode, and its
local bundle was made and signed there. That bundle was opened on 2026-12-23, by the command `open`, and again on
2026-12-24, each time on an empty profile with no account: the window came, and the app ended when asked. What the page
in the window showed was not checked, nobody has opened the bundle from the Finder, and no account was opened in it. The
other windows of the client that were opened on a Mac belong to other test builds. What is not proven, and is closed in the platform release:

1. the unlock, lock and upgrade paths of the Keychain adapter against a real login Keychain;
2. the command-line client, which has run on a Mac only to print its version;
3. the whole repository built natively on a Mac, with its whole test suite passing there.

On a Mac with Apple silicon and macOS 26 or later a new account is at tier T0, with a key in the security chip and in
every build, the local ad-hoc one included. The key protects a copied disk, not against a program of the same user
([threat model section 2.2](threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)). A lost chip key ends in
a restore from the seed. macOS 26 is the documented minimum; tested on macOS 27.3.1; a macOS upgrade and a second Mac were not
tested, and no account was made in the desktop client with it. The level is offered only when the library says that the
chip made and used its keys. On a Mac without such a chip, a build that carries an Apple-issued signature has tier T1, a
login Keychain item. A build without one, the local ad-hoc build among them, sets up no Keychain key: its
profile is password-only (T2) and the banner says so. macOS would refuse the item of a build with another signature,
an ad-hoc one included, to its next build, so an update would lock the user out; and it would let every other unsigned
program past the partition check of an item that a program with no signature made
([ADR 0008 section 2.3](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware), rule 3). The access list of
that item admits any application of the user with no prompt (`crates/macos/src/sys/access.rs`); the item is not limited
to the client ([threat model section 2.3](threat-model.md#23-malware-running-as-the-same-user)).

**The UI runtime.** The client takes Dioxus 0.7.10 through a patched copy of `dioxus-desktop` 0.7.10, kept in
`vendor/dioxus-desktop` with a `PIGEON-PATCH.md` that lists every changed line
([ADR 0004 section 6, items 5 and 6, and section 7](../adr/0004-crate-graph.md#6-cryptographic-toolkits-below-other-crates);
decided and built). This page calls it "the copy".
The copy removes code, denies navigation by default and sends the page changes over the app's own custom protocol, so
the client process opens no socket for its UI. Two more crates of the runtime are patched:
`vendor/dioxus-interpreter-js`, which among other things wipes the buffers of the edit channel on reset, and
`vendor/muda`, which builds the macOS menu icon without a PNG encoder, so no image codec is in the closure of the
client. `vendor/dioxus-interpreter-js/PIGEON-PATCH.md` and `vendor/muda/PIGEON-PATCH.md` list every change.

**What this page binds.** Sections 2 and 3 bind every later change of `apps/client` and of the copy. Section 5
lists what the design does not protect and what is not decided. A change that needs a channel, a switch or a file
that this page does not list changes this page first.

**How the runtime was read.** Statements about the runtime come from the source of `dioxus-desktop` 0.7.10 with the
changes of the copy, `dioxus-interpreter-js` 0.7.10, `dioxus-asset-resolver` 0.7.10, `wry` 0.53.5, `tao` 0.34.8 and
`muda` 0.17.2, read on 2026-12-05. They were read, not run, unless the text says "measured". What AppKit and the
system webview do by themselves is in none of these sources: where a rule depends on it, the text says "not
measured".

**Kinds of holder.** "Held by" names one of these:

- **Render test:** a `VirtualDom` rendered with `dioxus-ssr` under `cargo nextest`, with no webview. It fires no
  user event ([ADR 0007 section 2.4](../adr/0007-dioxus-end-to-end-testing.md#24-components-with-logic)).
- **Wiring test:** a test that calls the same handler or the same configuration function as the product and checks
  what it does, with test doubles. Tests inside the copy are wiring tests.
- **Webview run:** a run of the app in a real webview that types, clicks and reads the result.
- **Release-binary test:** a check of the binary built with the release profile, of the packaged app, or of a run
  of either.
- **Guard rule:** a static check that fails the build (`just guards`, a `clippy.toml` ban, a `deny.toml` row).

A rule about the behaviour of the webview itself needs a webview run. Automated desktop runs cover WebKitGTK on
Linux only; WKWebView on macOS has no driver
([ADR 0007 section 3](../adr/0007-dioxus-end-to-end-testing.md#3-consequences)). Where a rule needs WKWebView, the
check is a manual step on Apple hardware until a driver exists, and the rule says so.

Tiers T0, T1 and T2 are the key-protection tiers of
[ADR 0008 section 2.3](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware).

## 2. Rules

### 2.1 The webview: origin, navigation, policy, channels, inspector

1. **One window, one webview, one page.** The client opens one window. It never calls `new_window` of the runtime.
   The page is the app's own document, served by the custom protocol `dioxus` (`dioxus://index.html/` on macOS and
   Linux, `BASE_URI` in `src/protocol.rs` of the copy).

   **Why:** every window is one more page with the full set of channels of rule 5.

   **Held by:** a wiring test on the launch configuration (one window: `the_launch_configuration_opens_that_window`
   in `apps/client/src/app/tests.rs`, `the_client_launches_one_window` in `apps/client/tests/source_rules.rs`); a
   guard rule that bans `new_window` in `apps/client/clippy.toml`.

2. **Local content only.** The page loads nothing from the network: no remote script, style sheet, font, image,
   frame, form target or connection, and no name is resolved for it. The only address the page asks is its own
   origin. Two mechanisms hold the rule together: the policy of rule 4, and a request filter that cancels every
   request and navigation that is not the app's own handler or `blob:`
   ([ADR 0017 section 2.6](../adr/0017-image-codec.md#26-the-webview-only-receives-png-generated-by-our-code-ic7)).
   The policy alone does not hold the rule. Measured on WKWebView (macOS 27.2.1, 2026-12-06) under the policy:
   WebRTC sent STUN datagrams, `link rel=preconnect` opened a TCP connection and `link rel=dns-prefetch` (made by
   script or rendered from `rsx!`) resolved its host. Built in the copy: an initialization script that runs first
   (`NO_CONNECTIONS_SCRIPT` in `src/webview.rs`) deletes the WebRTC constructors and `navigator.mediaDevices` and
   drops a `rel` that holds a resource hint in `setAttribute`, `setAttributeNS` and the `rel` property of a `link`;
   on macOS the copy also switches WebKit's `LinkPreconnect`, link prefetch, speculation rules, `PeerConnection`,
   media devices and beacon features off on the built webview (`src/webkit_features.rs`); the index carries
   `X-DNS-Prefetch-Control: off`. Measured after: no datagram, no connection, no lookup by the webview, and a style
   sheet link still applies. Not built: the request filter of ADR 0017 (open decision 15); hint markup parsed from
   text and `relList` are not guarded (no path from the client: `dangerous_inner_html` is banned, the page runs
   only its two constant scripts). Measured on WebKitGTK 2.54.4: open decisions 1 and 15. There a press on a link
   looked up the host and opened a connection before the navigation handler refused it, so the same script refuses
   every press on a link before the engine acts on it; after that, no connection.

   **Why:** a remote load runs or decodes bytes of an attacker and tells a server the reader's address
   ([threat model section 2.1](threat-model.md#21-network-and-node-attackers)). A name lookup alone tells a
   resolver that a message was rendered.

   **Held by:** the test of ADR 0017 section 2.6 (a message whose text holds a remote image renders no image element
   and a test server records zero requests); the webview run of rule 4, which watches sockets and the resolver and
   not only a test server.

3. **Navigation away from the app's own origin is denied, always, and nothing is downloaded.** The first load of
   the app's own address is the only navigation. The client installs no navigation handler, so nothing can allow
   another address. The copy refuses a second load of the app's address, every `http:`, `https:` and `mailto:`
   address and every other scheme. A request for a new window is refused (`wry` opens one only when a handler allows
   it, and none is installed).
   A download is refused. `wry` 0.53.5 allows every download by default (its default `download_started_handler`
   returns true and the file goes to the download directory of the user). Built in the copy: every webview starts
   from `locked_attributes` (`src/webview.rs`), whose download handler `refuse_download` returns false for every
   address. Measured on WKWebView: a click on an `a download` writes nothing to `~/Downloads`. Measured on WebKitGTK
   2.54.4: the click opened a connection and sent no request; now the press is refused before that (rule 2).

   **Why:** a navigation replaces the app's page with a page of someone else inside a window the user trusts, and a
   download writes bytes of someone else to the disk.

   **Held by:** a wiring test in the copy that calls the navigation closure with the app's address twice, an address
   whose host only starts like the app's, `http:`, `https:`, `mailto:`, `file:`, `about:` and `javascript:`
   addresses; a wiring test in the copy that the download handler is installed and returns false for the app's own
   address and for a remote one (built: `src/webview.rs` tests); a webview run with a planted anchor that carries a `download` attribute, after
   which the download directory holds no new file; a guard rule that bans `Config::with_navigation_handler` in
   `apps/client/clippy.toml`. WKWebView: manual step.

4. **Content security policy.** The page is served with a policy whose baseline is `default-src 'none'`
   ([ADR 0017 section 2.6](../adr/0017-image-codec.md#26-the-webview-only-receives-png-generated-by-our-code-ic7)).
   A directive is added only for what the runtime provably needs, and each added directive carries its reason next
   to the policy text. Forbidden in every directive: a remote source (any host, `*`, or a scheme source such as
   `https:`, `http:`, `ws:`, `wss:`), and `'unsafe-eval'`. `frame-src`, `form-action` and `base-uri` are `'none'`.
   The exact policy is not final: it is fixed when Dioxus enters the tree (open decision 1). The feasibility build
   of the copy (WKWebView on macOS arm64, 2026-12-05, not reviewed) shows that the target needs no `'unsafe-inline'`:

   - The crates.io release puts two scripts inline in the index page and sends no policy. The copy serves the two
     scripts as files of the custom protocol and sends the policy as a response header of the index page.
   - Its default policy is `default-src 'none'`, then `'self'` for `script-src`, `connect-src`, `style-src`,
     `img-src` and `font-src`, and `'none'` for `base-uri`, `form-action`, `frame-src`, `frame-ancestors` and
     `object-src`.
   - Measured under that policy: the page renders and takes updates; `eval`, a function built from text, an inline
     script element, a text `style` attribute, and a `fetch` and an image of another origin are refused.
   - So a screen styles with classes and a style sheet file, or with named style properties, never with a text
     `style` attribute. The only named style properties are a person's colour: `background-color` of an
     avatar and `color` of the name over a message, each `#` and six hex digits worked out from the account bytes
     (`apps/client/src/components/user_colour.rs`). Measured under the policy: they apply, and a text `style`
     attribute in the same run is refused ([webview checks](desktop-client-webview-checks.md)). Held by
     `assert_only_user_colours` in the render tests and `no_file_writes_a_text_style_attribute`.

   The reason of each directive that is not `'none'`:

   | Directive | What needs it |
   |---|---|
   | `script-src 'self'` | The two scripts of the page, served by the custom protocol |
   | `connect-src 'self'` | The page asks its own origin for edits (`fetch`) and sends events (`XMLHttpRequest`), rule 5 |
   | `style-src 'self'`, `font-src 'self'` | The app's style sheet and fonts |
   | `img-src 'self'` | The app's own images. `blob:` joins it only when the client shows an image it encoded itself ([ADR 0017 section 2.6](../adr/0017-image-codec.md#26-the-webview-only-receives-png-generated-by-our-code-ic7); not built yet) |

   The client keeps this policy or a stricter one; it never passes a wider one to the runtime. `'self'` is only as
   narrow as the routes of the custom protocol: the reserved routes of rule 5 and the closed list of files of rule 6.

   **Why:** the policy is the first line against injected markup; the renderer rules of section 2.2 are the second.

   **Held by:** a wiring test that compares the served policy with one constant and refuses each forbidden token; a
   webview run with planted payloads in which no payload runs, no payload makes a request and no name is resolved.
   The payloads: an inline script, a remote image, a frame, a call of `eval`; a `link` element of each kind
   `dns-prefetch`, `preconnect`, `prefetch` and `preload`; a `meta` refresh; an anchor with a `ping` attribute;
   `video`, `audio`, `object` and `embed` sources; a style sheet with `@import` and with `url()`. With a script that
   only the test allows: an `RTCPeerConnection` with a STUN address, `sendBeacon`, a `WebSocket` and `window.open`.
   The run plants a host name that nothing else asks. It observes the helper processes of the webview (no socket)
   and the resolver (no query for the planted name), because the client process has its own connections to nodes
   and a test server sees only requests aimed at itself. WKWebView: manual step.

5. **The channels between the page and the process are a closed list.** The tables below are the whole list. The
   client adds none. The two data routes `__edits` and `__events` and the message channel answer only the page of
   the app's own origin. For a route the own-page check is: the exact route, the expected method, the marker header
   of the route, no query, and no `Origin` header or the app's own. For a message it is the address of the sender.
   The crates.io release applies no such check to `__events` and takes a message from any frame. The index page and
   the two script routes carry constant text and have no own-page check.

   Routes of the custom protocol `dioxus`:

   | Route | Direction | What it carries | Rule |
   |---|---|---|---|
   | `GET /` | process to page | The index page | Constant text of the copy, with the policy header of rule 4. No own-page check. The client passes no custom head and no custom index |
   | `GET /__boot.js`, `GET /__eval.js` | process to page | The two scripts of the page: the interpreter with the edit transport, and the script runner | Constant text of the runtime; no data of the user. No own-page check |
   | `GET /__edits`, header `dioxus-edits-applied` | process to page | Each batch of page changes, so everything the window shows | Own-page check. Replaces the WebSocket of the crates.io release |
   | `POST /__events`, header `dioxus-event: body` | page to process | Every DOM event that has a listener, in the request body: for a form event the values of the enclosing form as hex text, for other events no `value` or `values` | Own-page check; the copy parses form events itself into wiped buffers |
   | `/<name>/...` of a registered asset handler | page to process | Whatever a component registered with `use_asset_handler` | The client registers none |
   | Any other path | process to page | A file of the closed list of `Config::with_embedded_assets`, or 404 | Rule 6 |
   | A protocol added with `Config::with_custom_protocol` or `with_asynchronous_custom_protocol` | both | Anything | The client adds none |

   Messages of the `wry` message channel (`window.ipc.postMessage`, a JSON object with `method` and `params`):

   | Method | Direction | What it carries | Rule |
   |---|---|---|---|
   | `initialize` | page to process | Nothing; the page is loaded | The process renders and shows the window |
   | `query` | page to process | The result, an error or a message of a script the process started (`return`, `return_error`, `send`, `drop`) | Accepted only for a live query id |
   | `user_event` | page to process | An event | Parsed and ignored on desktop |
   | `browser_open` | page to process | The `href` of an anchor the user clicked | Parsed and dropped by the copy; nothing is opened |
   | Any other method | page to process | Anything | Ignored |

   Other calls across the boundary:

   | Call | Direction | Rule |
   |---|---|---|
   | `evaluate_script` (`src/query.rs` of the copy): element focus, scroll and size, `document::eval`, and the `document` head components | process to page | Constant script text only (rule 11). The script is the body of a function in the evaluated text; no function is built from text in the page (`query_script`, with a unit test) |
   | The `wry` webview itself, the field `DesktopService::webview` (`pub(crate)` in the copy): `evaluate_script`, `load_url`, `load_html`, `print` | process to page | Not reachable from the client; the client never calls `DesktopService::print` |
   | The initialization scripts that take away connections (rule 2), refuse every drag, drop the repeats of a held Enter key and switch the context menu off | process to page | Rules 2, 7 and 28, and section 3, rule 10 |
   | The navigation callback | page to process | Rule 3 |
   | The download callbacks of `wry` | page to system | Rule 3 |
   | The pasteboard write of the Copy button: `pigeon_platform::clipboard::write_public_text` | process to system | Public values only: the port takes `PublicCopy`, which holds a node ID and nothing else (rule 28) |
   | The read, comparison and clear of the pasteboard for a seed that was just accepted: `pigeon_platform::pasted_secret::clear_if_still_held`, and nothing else | system to process, process to system | Rule 28. Nothing that was read leaves that function. Called on Linux only, by the restore of an account and by the check of the paper copy after a match; on every other system the client reads and clears nothing |
   | The drag-and-drop callback, the file panel and the media-capture answer of `wry` | system to process, page to system | Rule 8 |
   | A custom event handler (`Config::with_custom_event_handler`, `DesktopService::create_wry_event_handler`, `use_wry_event_handler`): every event of `tao`, with the addresses the system asks the app to open | system to process | The client installs none (rule 37) |

   **Why:** each channel is input from a page that may hold injected content, or output of what the user sees. An
   unlisted channel is unreviewed surface (threat model [section 2.1](threat-model.md#21-network-and-node-attackers)).

   **Held by:** wiring tests in the copy, one set of refusal tests for `__edits`, one for `__events` and one for the
   message channel (another origin, a missing marker, another method, a query string; for a message, another
   sender); a wiring test on the launch configuration (no custom head, no custom index, no custom protocol, no
   custom event handler); a guard rule that bans, in `apps/client/clippy.toml`, `Config::with_custom_protocol`,
   `Config::with_asynchronous_custom_protocol`, `Config::with_custom_head`, `Config::with_custom_index`,
   `Config::with_custom_event_handler`, `use_asset_handler`, `register_asset_handler`, `use_wry_event_handler`,
   `DesktopService::create_wry_event_handler` and `DesktopService::print`; the field `DesktopService::webview` is
   `pub(crate)` in the copy (a `clippy.toml` ban cannot name a field), held by
   `the_wry_webview_is_not_reachable_from_outside_the_copy` (`src/source_rules.rs`).

6. **The asset route serves only the assets shipped with the app.** Every path that is not reserved goes to the
   asset route (`embedded_asset` in `src/protocol.rs` of the copy). The route answers only for a file shipped with
   the app. It refuses an absolute path of the file system, a path with a `..` component, a
   percent-encoded form of either and a link that leaves the asset directory, each with 404 and without reading a
   file. Its responses carry no `Access-Control-Allow-Origin` header.
   Built in the copy: the route answers only the files of `Config::with_embedded_assets`, a closed list whose bytes
   are part of the program (`EmbeddedAsset`), compares the path as written, takes `GET` with no query, opens no
   file, and sends `X-Content-Type-Options: nosniff` and no `Access-Control-Allow-Origin` (`embedded_asset` in
   `src/protocol.rs`). The resolver crate is no longer a dependency. The client lists six files: three style sheets, the logo and two
   fonts (`ASSETS` in `apps/client/src/app.rs`).

   **Why:** if the route served any readable file, `'self'` in the policy of rule 4 would name every file the user
   can read. One injected `script` element that names a file at a known path would pass `script-src 'self'` and run
   in the page that holds the channels of rule 5, and `connect-src 'self'` would let it read the profile files
   through the same route.

   **Held by:** wiring tests in the copy: a request for `/etc/passwd`, for a file in a temporary directory, for a file
   of the profile directory, for `/assets/../../x`, for the same path with `%2e%2e`, and for a symlink inside the
   asset directory that points outside it each gets 404 and no file is read; a shipped asset gets 200 with no
   `Access-Control-Allow-Origin` header. Built so far: `only_a_listed_file_is_answered_and_no_path_of_the_filesystem`
   (`src/protocol.rs`) covers an existing absolute path, `/etc/hosts`, a doubled or trailing slash, a query, another
   case, a percent-encoded name, a path with `..` and a `POST` (each 404 with an empty body) and a listed file (200,
   its content type, `nosniff`, no `Access-Control-Allow-Origin`), and
   `no_file_outside_the_list_is_answered_temp_profile_dot_dot_or_symlink` covers a file in a temporary directory, a
   file of a profile directory, a symlink to `/etc/hosts`, `../..`, `%2e%2e`, `%2E%2E`, encoded slashes and
   `/etc/passwd`. The client test `the_page_may_load_six_files_and_no_other`.
   A webview run in which a planted `script` element that names a file outside
   the bundle does not run. WKWebView: manual step.

7. **The webview shows no context menu.** In no state: on selected message text, on a secret field before and
   after "Show", on the seed view. The copy switches the menu off with an initialization script that cancels the
   `contextmenu` event. It installs the script only when `disable_context_menu` of the configuration is true, and
   the default is true in every profile (`Config::new` in `src/config.rs`; `locked_attributes` in
   `src/webview.rs`). The client never calls `Config::with_disable_context_menu`. Not measured: a secondary click
   on the window with real input (needs a person or a granted input tool).

   **Why:** the context menu of a system webview acts on selected text and on a field: it can hand the text to
   another program or to a search in the browser, and it can paste, correct and fill a field. The closed list of
   rule 5 names none of these.

   **Held by:** a guard rule that bans `Config::with_disable_context_menu` in `apps/client/clippy.toml`; a wiring
   test in the copy that the configuration installs the script (built:
   `the_default_configuration_has_no_context_menu_and_no_drop_callback`,
   `the_context_menu_script_is_installed_when_the_configuration_asks`); a webview run on the release build in which
   a secondary click and a control-click on selected message text, on a secret field and on the seed view show no
   menu. WKWebView: manual step.

8. **The page takes no file, no dropped content and no device.** No screen of the client renders a file input,
   takes a dropped file, or asks for a camera or a microphone. Three paths are open by default in the runtime.
   Decided and built in the copy: the drag-and-drop callback of the configuration is off (`Config::new`), the
   client bans `Config::with_disable_drag_drop_handler`, and the callback of `locked_attributes` consumes every drop
   (`consume_drop`), because with no callback `wry` hands the drop to WebKit, which inserts dropped text into a
   field or loads a dropped file; every drag and drop in the page is refused by `NO_DRAG_SCRIPT` (rule 28). `wry` opens its own file panel for a file input that has
   no listener (no screen renders one; injected markup cannot reach the page), and answers "grant" to every
   media-capture request (`src/wkwebview/class/wry_web_view_ui_delegate.rs`): the page has no
   `navigator.mediaDevices` (rule 2 script, and WebKit's media devices feature off on macOS; measured: absent on
   `dioxus://`, which is a secure context).

   **Why:** each of the three hands the page something from outside the app (a path, a file, a device) on the word
   of a page that may hold injected content.

   **Held by:** a render test over every screen and state: the output holds no `input` of type `file`, no anchor with
   an `href`, no `form` with an `action`, no `contenteditable` attribute and no `video` or `audio` element; a wiring
   test on the launch configuration that the drag-and-drop callback is off (built:
   `the_default_configuration_has_no_context_menu_and_no_drop_callback`) and that every webview consumes every
   drop (built: `every_webview_starts_without_inspector_store_download_or_drop_callback`); a
   release-binary test on the packaged app: its `Info.plist` holds no usage text for the camera or the microphone
   (rule 37 lists its fields) and its signature holds no entitlement for either (the local bundle holds none at all).

9. **No web inspector in the release binary.** The copy never calls `with_devtools`, and no manifest enables the
   `devtools` feature of `wry` or of `dioxus`. The client never enables the `desktop` feature of `dioxus`: it
   switches the default features of `dioxus-desktop` on. In the crates.io release `devtools` is among them; in the
   copy the default set is empty and the feature `devtools` enables nothing, so the ban guards the day the copy
   goes away (ADR 0004 section 6, item 5). `wry` enables the inspector by default in a build with debug assertions;
   the copy sets `devtools = false` in every profile (`locked_attributes`), so a debug build has none either.

   **Why:** the inspector reads and rewrites the page, and with it every secret on screen.

   **Held by:** a release-binary test: the resolved feature set of the release build holds no `devtools` feature, and
   the release binary does not contain the inspector switch (`developerExtrasEnabled` on macOS, which `wry` compiles
   only with debug assertions or the feature). Built: `the_build_resolves_no_inspector_feature`
   (`apps/client/tests/source_rules.rs`) and the wiring test of `locked_attributes`; the string check is a recorded
   measurement of a release build (`docs/security/desktop-client-webview-checks.md`).

### 2.2 Untrusted content

Untrusted text is every string that came from the network or from the pasteboard: message text, display name, bio,
handle, the title and description of a link preview, and a pasted contact card.

10. **Untrusted text is rendered as text.** It reaches the page only as a text node, which the renderer escapes. It
    never becomes an element name, an attribute name, or the value of an attribute that the webview reads as an
    address, a style or a script (`href`, `src`, `srcset`, `style`, an event handler). `dangerous_inner_html` is not
    used anywhere in `apps/client`: the page script assigns it to `innerHTML`. The renderer emits no `img`,
    `picture`, `source`, `svg`, `video`, `audio`, `object`, `embed`, `iframe` or `link` element from untrusted text
    ([ADR 0017 section 2.6](../adr/0017-image-codec.md#26-the-webview-only-receives-png-generated-by-our-code-ic7)).
    Text shown from a contact is wrapped in a bidirectional isolate, as
    [ADR 0011](../adr/0011-identity-signing-domains.md#26-the-identity-records-and-the-first-message) asks of a
    front end. A name or a username loses every direction control first (the embeddings and overrides U+202A to
    U+202E, the isolates U+2066 to U+2069, the marks U+200E and U+200F and the Arabic letter mark U+061C) and has
    U+2028 and U+2029 turned into a space: the profile rules let those characters through, and a pop of the
    isolate followed by an override in a name would end the isolate the page puts around it and turn the words
    that follow. One function does it for the element and for the value of an attribute
    (`plain_name` in `apps/client/src/text/names.rs`; `components/untrusted.rs` draws through it). A name never goes through the message formatter: the message is cut
    at the place of the name before any name exists, and the screen draws the name there as its own element
    ([ADR 0037](../adr/0037-client-translation-layer.md)). No message has such a place for the name of another person
    (rule 13): the messages that have one take a username of the user, the name and port of a node, a path or a part
    that is not built.

    A name in the form of an account number is not shown as a name: four groups in a row, the first three of four
    letters or digits and the last of four or more, with a digit among the first four characters of a group. The last
    group may be longer, because a long name is cut where it is drawn. An ordinary space parts two groups. Every other
    blank (a thin space, the blank of Braille, a Hangul filler) is judged at each place both as a space and as nothing,
    because fonts draw it wide, thin or not at all. A name that only resembles a number, with other groups, with marks
    on its letters or with letters in place of every digit, still is shown. A few honest names have the form too, for
    example "Club 2026 Real Madrid", and are not shown. The rule is for every name that another person signed, in the list, a chat and a request
    (`signed_name` in `apps/client/src/port/chat.rs`), and for the username of a contact in the list and a chat: the
    username stands in the place of a signed name, else the true account number, and a request has no name. A username
    stays as it is in the results of a search and in the contact just added, where the true account number stands beside
    it. The alias that the user gives and the user's own name are not judged.

    **Why:** markup from a peer would run script in the page that holds the channels of rule 5, or make the webview
    fetch and decode the peer's bytes. An unnamed contact is shown by its account number, so a person could sign the
    number of another one as a name and be taken for that person.

    **Held by:** a guard rule that fails on `dangerous_inner_html` in `apps/client`; the planted-payload test of
    rule 13; for the names, `a_signed_name_in_the_form_of_an_account_number_is_no_name`,
    `a_row_never_shows_a_signed_account_number_as_the_name`,
    `a_contact_never_shows_a_username_in_the_form_of_an_account_number`,
    `no_message_of_any_language_has_a_place_for_the_name_of_another_person`,
    `the_answer_of_an_add_and_a_chat_never_show_a_signed_account_number_as_the_name` and
    `a_request_never_shows_a_signed_account_number_as_the_name`.

11. **No script is built from text that is not a constant.** The argument of `document::eval`, and the content of a
    script, style or link element in the document head, is a string literal of the client's source. No part of it
    comes from the network, the pasteboard, a file or the user.

    **Why:** script built from data is the same injection as rule 10 by another route.

    **Held by:** a guard rule on the call sites in `apps/client` (literal arguments only).

12. **A link is text and never navigates.** An address in a message is shown as plain text. The client renders no
    anchor whose target comes from untrusted text. No click opens a browser: the copy drops the `browser_open`
    message and rule 3 denies the navigation. The client fetches nothing for a link preview
    ([ADR 0016 section 2.6](../adr/0016-link-previews.md#26-the-receiver-never-fetches-anything), proposed; no
    preview is built).

    **Why:** a click on a peer's link would leave the app or reveal the reader's address.

    **Held by:** the planted-payload test of rule 13 (no anchor in the output); the wiring tests of rules 3 and 5.

13. **One planted-payload render test for each source of untrusted text.** For message text, display name, bio,
    handle, link preview and pasted contact card, a render test feeds a set of payloads: a script element, an image
    element with a remote source and an error handler, a `javascript:` address, an attribute break-out, a style with
    a remote `url()`, a `link` element of each kind `dns-prefetch`, `preconnect`, `prefetch` and `preload`, a `meta`
    refresh, an anchor with a `ping` attribute, and bidirectional override characters. The rendered output holds
    each payload only in escaped form, and holds no element or attribute that the payload names.

    **Why:** it proves rules 10 to 12 for each source, and fails when a new screen renders a source another way.

    **Held by:** the render test itself, one case for each source and each screen that shows it. The text of a message
    that was not sent is read from the profile again at each open: `an_unsent_message_shows_a_payload_as_text` and
    `an_unsent_text_of_a_removed_device_shows_a_payload_as_text`.

### 2.3 Secrets in the state of the UI

A secret here is a password, a recovery seed or any part of one, the answer to the seed confirmation, and any key.

14. **No UI state holds a secret.** No signal, store, memo, context value, prop or field of a model type holds one.
    A model type has no `Debug`, `Display`, `Serialize` or `Clone` path to a secret
    ([ADR 0001 section 2.7.2, invariant 3](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)).

    The shell has two secret forms: the seed of the paper copy, and the change of the password with its three fields.
    The submit handler reads them into `SecretText`s, with the readers of the set-up (`take_seed` and `take_change` in
    `screens/first_run/forms.rs`). It compares the two copies of the new password and drops one, so the model learns
    only whether they are equal and whether a space stands at an end. It gives the rest on beside the effect of the
    model, in a type of its own (`ShellCarried` in `apps/client/src/shell_secret.rs`): not a part of the effect, an
    event or an answer, with no `Debug`, `Clone` or `PartialEq`. The driver performs the effect and the secret only as
    the pair that belongs together (`shell_driver::run`): another pair calls no port. The secret is dropped, and with it
    wiped, when the model refuses the submit, when the pair is wrong, and when the app is locking before the port was
    called.

    **Why:** UI state lives as long as the screen or the app, is copied on every render and is not wiped.

    **Held by:** a wiring test that gives the submit handler a planted secret and finds it in no model value
    afterwards; a render test of the model state after that submit, whose output holds no planted text; for the shell,
    `a_planted_seed_arrives_once_at_the_port_and_in_no_model_value`,
    `a_refused_submit_drops_the_seed_and_calls_nothing`, `a_secret_of_another_kind_reaches_no_port`,
    `a_lock_during_the_hand_over_drops_the_secret`,
    `the_lock_of_the_settings_takes_the_field_away_and_hands_nothing_over` and
    `a_secret_on_its_way_cannot_be_printed_copied_or_compared`; for the change of the password,
    `three_planted_passwords_arrive_once_at_the_port_and_in_no_model_value`,
    `different_new_passwords_and_the_first_space_at_an_end_ask_no_port`,
    `the_two_passwords_go_to_the_change_once_and_in_their_order`,
    `passwords_beside_another_effect_reach_no_port_and_a_change_without_them_is_not_confirmed` and
    `a_lock_during_the_hand_over_drops_the_passwords`; code review of every secret field
    ([ADR 0001 section 2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed)
    names the client code a review point).

15. **A secret field is read once at each submit, into a zeroizing type, and is cleared as soon as its text is handed
    on.** The value goes straight to the entry point that takes it (`Password::for_set`, `Password::for_unlock`, the
    seed parser of the SDK). A submit that hands the text on clears the field, whatever the answer; so does leaving
    the screen ([ADR 0002 section 2.10, R3](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks);
    [client design notes](../../design/client/nest/NOTES.md#1-security-relevant-ui-claims), SEC-08 and SEC-11).
    One text stays in its field: a new password that the client refuses before it hands anything on, because the two
    fields differ, because it breaks a rule of a new password, or because it has a space at an end. The person then
    corrects it instead of typing it again. The fields are masked again, the text is only in the page, as while it was
    typed, and every copy that Rust code holds in the client process is wiped (what other code keeps there: section
    5.1). At a space at an end the repeated password is cleared, so a second press cannot accept the space unread. In
    the change of the password the current password stays with the new one. A kept text ends with the submit that
    hands it on, with the way out of its screen, with a lock and with the app; it has no time limit. The rules of a
    new password are asked of the account library in the submit handler, and the library checks them again when the
    password is set. A password typed to unlock or to confirm a deletion, a recovery seed and a seed group are never
    kept.
    Undo restores nothing of a cleared value. Measured on WKWebView (harness of the copy, 2026-12-06): the form is a
    new element after the submit, as in the client after a submit that hands the text on; Undo sent to the webview
    after the submit leaves the new field empty (control: Undo right after typing removes the typed text, so the
    action reaches the page). The same on WebKitGTK 2.54.4, with the same control and with the key listener of a
    dialog mounted: the field was empty 0.08 s after the submit.
    In a kept field Undo works on what the person typed there, as before the submit. The page has one list for Undo:
    after the notice about a space, Undo in the new repeated field leaves that field empty and can take text out of
    the kept password. Measured on WebKitGTK 2.54.4 with real keys, in the two forms that take a new password, at a
    small and a large window: after a kept refusal and a later submit that hands the text on, Undo leaves every new
    field empty (controls: Undo right after typing, and in a kept field, takes typed text out); the focus that comes
    back to a kept field selects no text; typing and correcting send no request. Undo was the edit command of the page
    there, because Ctrl+Z did nothing in the window. Not yet measured on WKWebView: the same after a kept refusal.
    The form of the change of the password is a new one after every submit that starts a change, whatever the answer,
    and after a way out of its page. The typed texts are wiped before the change waits for its turn behind a call that
    runs; the account library holds its own copies, which it wipes, until the change ends.
    A typed recovery seed has the same path. The backend lends its text to the seed parser of the SDK. A refused text is
    wiped at once and nothing of it is kept but the reason: a place, the numbers of groups, or a kind. The text of an
    accepted seed is moved, not copied, to the clear of rule 28 where the client makes that call, and is wiped at once
    where it does not. The parsed seed stays in the thread of the backend, and the UI gets only the account number. The
    one node the person accepted is asked after that, in a call of its own; another try and another node use the parsed
    seed. When the account is found, the seed stays inside it until the person answers. "Yes, this is my account" uses
    both up in the one call that restores the account, and no failure gives them back: the seed is typed again. They
    are dropped without that call when another seed is typed, when the person goes back to the field, when the set-up
    is cancelled, when the first run starts again, as it does after every lock, and when the app quits.
    On Linux the client reads the keys of its own window only. The window library `tao` has a thread for X11 sessions
    that asks the display for the raw key events of every program and never frees them, so the code of each typed key,
    in its order, would stay in the memory of the client to the end of the process. The copy of the window crate builds
    `tao` without its feature `x11`, and that thread is not in the program (`PIGEON-PATCH.md` of the copy, "Cargo.toml").
    Held by: the pinned file list of the copy (`tools/guards/metadata_check.py`), and the list of allowed packages in
    `deny.toml`: the thread needs the library `x11-dl`, which is not in that list.
    Between the focus of a secret field and its submit, no request to `__events` carries a character of the field, a
    key or composed text. Each submit carries the value once. Measured on WebKitGTK 2.54.4 with the key listener of a
    dialog mounted: the only request in between was the one of an Escape, with no value, and the submit was one request
    with the value as hex in its body.
    The page script of the runtime (`serialize.ts` of `dioxus-interpreter-js`) serializes field content with these
    kinds of event; the copy now sends each event in the request body, removes `value` and `values` from every event
    that is not a form event, and sends the text of a form event as hex (see rule 5 and section 5.1):

    - every keyboard event carries the key;
    - every event that is an `InputEvent` (`input`, and `beforeinput` when an element listens for it) and every
      `input`, `change`, `click`, `submit` and `reset` event carries the value of its target and every value of the
      enclosing form;
    - every composition event carries the text an input method composed.

    It does so for any element as soon as one element of the page listens for that kind of event, because listeners
    of bubbling events are attached to the root (`core.ts`). One key listener anywhere on a screen with a secret
    field (a shortcut, Enter to submit, Escape to close) would send a typed seed as one request for each key. So the
    page script of the copy (`handleEvent` in `vendor/dioxus-interpreter-js`, `src/ts/native.ts` and its compiled
    `src/js/native.js`) drops every keyboard event whose key is not `Escape` before it serializes the
    event and before any request: an Escape request carries no value. The key listeners of the client are the
    dialog and the Escape scope of the four screens of the setup that have a cancel control (seed gate, shown
    seed, check your notes, group that did not match), both in `components/dialog.rs`, the only file that may set
    `onkeydown`; each hears Escape and nothing else (the scope presses the cancel control of its screen, which
    opens the question; it is drawn beside the dialog, never around it).
    The field component that meets this rule is built (`components/secret_field.rs`: no value held, no key or input
    listener), and the whole client may listen only for submit, toggle, copy, cut, the `keydown` of
    `components/dialog.rs` and the `visible` of `components/end_mark.rs`
    (`the_client_listens_only_for_submit_toggle_copy_cut_the_key_of_a_dialog_and_the_end_mark` and
    `the_page_script_sends_no_key_but_escape` in `apps/client/tests/source_rules.rs`; open decision 7).

    The end mark is an empty element after the last message of a conversation. The runtime tells the process when it
    comes into the window or leaves it. The event carries the boxes of the element and of the window and the time;
    it carries no text, no key, no field and no name, and it does not bubble. The client reads one yes or no from
    it, for the chat, its opening, the message, the press and the last drawing of waiting messages the mark was
    drawn with, and uses it on this device only: to keep the messages a person reads in their place, to stop
    counting messages as new, and to offer the way to the newest message. A message of the contact that comes while
    the end of the chat is out of view waits undrawn. It is drawn when the end is in view again, when the person
    sends a message, when the person presses the button that leads to the newest message, and when the history was
    numbered anew. That button is there only while the event says that the end is out of view. A press on it, and a
    message sent while the end is out of view, draw the list anew, which starts at its end; no script moves the
    view. A message that waits is in the history like any other. One that this device could not store waits in
    memory only: the newest 50 of a contact are kept, and they go with the lock. When the account library names a full
    history as the cause, a notice in the chat of the sender says so, and so does the row of a chat that is not open,
    beside the state of an own last message that is not known to be sent.
    Both hold no part of the message, are never stored and go with the lock. A press on "Show more of it" at the
    end, and the drawing of messages that waited, count as leaving the end until the mark drawn with them answers.
    While no event came for a mark, no new message starts to wait because of it. A missing or damaged event counts
    as no. After a yes, the account library records in the profile of this device that the chat was shown up to the
    newest stored message that was drawn, and counts only later ones as new. The value is never logged or sent, and
    no receipt depends on it. It says that the end of the chat was laid out in the window, not that a person looked:
    a window behind another one counts, and so does a chat under an open dialog. A minimised window sends nothing on
    X11. On Wayland the window system does not tell the app that it is minimised, so there it counts like one behind
    another (both seen on WebKitGTK 2.54.4 with KWin; not yet seen on WKWebView). A message that comes to the open
    chat at such a time is in the history, but it is no longer counted as new, also after a lock or a restart. No
    scroll listener exists.

    A second empty element of the same file, the empty mark, stands after the message field of a chat. The style
    sheet draws it only while the field is empty, so the same event says one yes or no: the field is empty, or it is
    not known to be. The event comes when a form is drawn and when the mark comes into the window or leaves it, not at
    each key. It carries what the event of the end mark carries: nothing of the text, not its length, no key and no
    field. So before Send the model knows of a typed text only that there is one. It keeps that with the open chat, for
    the form it was said of, and drops it with the chat and with the lock. It is never stored, logged or sent, and no
    other field has such a mark. Its one use: a message refused because the history is full goes back into the field
    only while the field is not known to hold a text; else it stays in the chat as not sent, so what the person typed
    since is not replaced. A damaged event counts as not empty. A missing one leaves the last answer standing, and a
    new form counts as empty: a text typed there can then be replaced. Seen on WebKitGTK 2.54.4: one event at the
    first key, none at the next keys, one when the field was empty again. Not yet seen on WKWebView.

    **Why:** every crossing leaves copies of the secret in buffers that are not wiped (section 5.1), and each piece
    can reach the request dump of rule 33.

    **Held by:** a wiring test of the submit handler (the value arrives once, the field is a new empty one after a
    submit that hands it on and the same one after a refusal of the client); for the typed seed
    `a_planted_seed_is_in_no_model_value_and_no_rendered_state_after_submit`,
    `the_seed_travels_once_and_a_call_without_it_does_nothing`, `going_back_drops_the_seed`,
    `a_cancel_drops_the_seed_of_the_restore`, `a_flow_that_starts_again_after_a_lock_finds_no_seed` and
    `a_refused_seed_says_where_and_holds_nothing`; for the change of the password
    `every_change_that_the_port_refuses_gives_three_new_empty_fields` and
    `the_page_hears_only_what_a_secret_field_may`; for a new password on the way in
    `every_password_that_is_handed_on_leaves_two_new_empty_fields`; for the text that stays
    `a_password_refused_before_it_is_handed_on_stays_in_its_masked_fields`,
    `a_new_password_the_client_refuses_stays_in_its_masked_fields`,
    `what_was_typed_and_said_goes_when_the_form_leaves_the_page`; for the rules, on both real backends,
    `the_rules_are_those_of_the_account_library`,
    `a_new_password_below_the_floor_is_refused_as_too_short_and_changes_no_file` and
    `a_new_password_below_the_floor_is_named_before_a_change_is_asked`; a webview run that types a planted secret made
    of characters that appear nowhere else in the run. It lists every request to `__events` between focus and submit
    and compares the list with the closed list of open decision 7. No request before the submit holds a single planted
    character in a header or in the body, and exactly one request, the submit, holds the value. Then it submits and
    uses Undo: the field stays empty.
    Measured on WKWebView: one request to `__events` between focus and submit, the submit; it holds the planted
    text only as hex in the body, no header holds it, and the handler gets the exact text; Undo as above.

16. **The attributes of a secret field.** Every secret field (password, repeated password, current password, restore
    seed, seed group answer, seed of the paper copy, confirmation password) is masked by default with `type=password`, and "Show" is an
    explicit action. Before and after "Show" it carries `autocomplete` off, `autocapitalize` none, `autocorrect` off,
    `spellcheck` false, `writingsuggestions` false and the opt-outs of password managers ([client design
    notes](../../design/client/nest/NOTES.md#1-security-relevant-ui-claims), SEC-34). The field that takes the whole
    seed, in the restore and in the check of the paper copy, is one field with these attributes (SEC-51). It has no
    pattern and no length: the seed parser of the library is the one reader of a seed.

    **Why:** spell checking, suggestions, keyboard learning and autofill copy the typed text to other parts of the
    system.

    **Held by:** a render test that reads the attributes of each secret field before and after "Show" (the proof SEC-34
    asks for), for the change of the password `the_fields_have_the_attributes_of_a_secret_before_and_after_show`.

17. **The seed on screen.** The seed text exists in the UI only inside the closure of `expose_for_display` and in
    the node that closure builds. It is not selectable, has no copy control, and is dropped when the view closes
    (SEC-01, SEC-03;
    [ADR 0001 section 2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed)).
    "Not selectable" is behaviour of the webview: a render test sees the attribute or the class and not that Select
    All and Copy leave the seed out, so rule 28 checks it in a webview.
    While the seed is shown it is live in the node, in the page and in the helper processes of the webview; the
    spelling for a screen reader is a wiping buffer of exact size (`spell_seed_group`). Once dropped, every buffer
    of Rust code in this process that held it is zeroed. The page, the helpers and, on Linux, the blocks that other code
    frees in this process are not (section 5.1).

    The seed is drawn as its 16 groups of 4 characters, each followed by the check letter the library gave with it, in
    a box of its own. The letters are seed material
    ([ADR 0001 section 2.1.2](../adr/0001-seed-and-identity-derivation.md#212-the-seed-canonical-form-and-typed-input)):
    this rule covers them as it covers the groups, and the client computes none. The screen says that they help find a
    copying mistake, and never that they make the seed stronger or repair a mistake (SEC-03). A screen reader says the
    group and then its check letter, named as such (SEC-36).

    The group the person types back is taken in the two forms of ADR 0001 section 2.5.1: its 4 characters, or these and
    the check letter. Any other text (another length, a space, a sign) is refused by its shape before the seed is
    asked, because the library discards the seed on a wrong answer (SEC-06). This is stricter than the library, which
    skips spaces and dashes: `3my6-k` would match there and is not sent here. The field sets no maximum length,
    because an answer cut by the webview can have the right shape: a longer one stays whole in the field and is not
    sent. The shape says nothing about the seed: a check letter that does not fit has the right shape, is sent and
    costs the seed. Every text about a typed seed says 16 groups, with or without the check letters, and gives no
    number of characters for the whole (SEC-09).

    The settings show no seed. "Check my paper copy" on the page "Security and recovery" takes the whole typed seed and
    gives it to the account library, on this device (`Handle::check_paper_seed`); the client counts and judges no
    character of it. The result of the comparison never says which group or character differs. A check letter that does
    not fit is found in the typed text alone, before the comparison, and names its group (SEC-51); the numbers of those
    groups are on the page and in no log line. A check that did not run is shown as "not checked", or as a closed
    account when it is closed, and an answer the client does not know as "not checked": never as a match or as another
    seed. The page says "The seed you typed is right" and not that the paper is: a pasted seed gives the same answer.
    The number of the account beside a match is the one the shell holds; it is never beside the field. Every answer
    gives a new empty field, and leaving the page, a press on any item of the settings menu and a lock drop the check
    and its result.

    **Why:** the one-time display is the only exit of the seed in clear, and the text the UI renders is outside the
    control of the crypto crate.

    **Held by:** a render test (before "Show my seed" the output holds no seed text; after the view closes no state
    holds it; every group is followed by the letter of the library, and no other place of the page or of the model
    holds the letters); a wiring test that `expose_for_display` is called once, from the "Show" handler; tests of
    answers of 3, 4, 5 and 6 characters, with a space and with a sign, against the shape rule (`answer_shape`), the
    submit and the library; a test over the texts of every language; the webview run of rule 28; for the paper copy,
    `every_outcome_gives_a_new_empty_field`, `a_check_that_did_not_run_never_says_no_match`,
    `an_answer_after_the_page_was_left_changes_nothing`, `lock_during_a_check_leaves_no_state` and, against a real
    account, `the_paper_copy_of_the_seed_is_checked` in `apps/client/tests/chat_backend.rs`.

### 2.4 The settings file

The file is `settings.toml` in the profile folder (rule 22), beside `profile.db`, on every
operating system. It is a flat TOML table of at most 16 KiB (16384 bytes) of UTF-8 with the closed list of eight keys
of rule 20. The node has no configuration file (every node setting is a command-line flag, see the
[node guide](../guide/node.md)), so no file format existed in the repository to reuse.

Built: the reader and the writer (`read_settings_file` and `update_settings_file` of
`crates/platform/src/key_files/settings_file.rs`), the parse rule (`apps/client/src/model/settings.rs`) and their
caller (`apps/client/src/backend/settings.rs`). The file is read once at start (`backend::start`, through
`read_settings` in `apps/client/src/backend/sdk_first_run.rs`): the unlock budget goes into every environment the
account worker builds, the re-check minutes into the re-check of the own device list, the history page size into
every page read and send, and the language into the start of the window. A refused folder, file or value stops the
start with the error text of rule 20. The language page writes the language through `SettingsLanguage`
(`apps/client/src/backend/language.rs`), the privacy page writes `chat_previews` and the accessibility page
`sender_place`, both through `SettingsChoice` (`apps/client/src/backend/choice.rs`). The first run, the node step after
an unlock and the Nodes page of the settings write `node_addresses` through `apps/client/src/backend/settings.rs` and
`apps/client/src/backend/sdk_first_run/node.rs`. The node list is read again, under the same judgement, at each check of
a node (its ids can refuse) and at an unlock of an account with no stored node (its first node is the start value); a
file that is refused then gives no node. The reader and the writer answer `Unsupported` before any file call off unix;
on Linux and macOS they judge the folder and the file by the mode bits, and on macOS also refuse an extended ACL allow
entry on the folder, its ancestors, its entries or the file, and write a new file only in a folder without one.

18. **The location is built in one place, from the profile folder.** The path is the profile folder after the folder
    checks of `data_dir::check` joined with the constant `SETTINGS_FILE_NAME` (`judged_file_path` in
    `crates/platform/src/key_files/settings_file.rs`); no other function names it. Nothing but the profile folder
    chooses it (rule 22 says which folder that is), so two profiles share no file: the node addresses and the unlock
    budget belong to one account. `apps/client` holds no platform `cfg` ([ADR 0004 section
    13.2](../adr/0004-crate-graph.md#132-dependency-rules-checked-in-ci)).

    **Why:** one reviewed place decides where a file with node addresses and unlock settings may live, and no
    environment variable can move it out of the profile folder (rule 21).

    **Held by:** a guard rule (`Rule::PlatformCfg` of `just guards`, built); the platform tests of the reader and the
    writer on a profile folder (`crates/platform/src/key_files/settings_file/tests.rs`).

19. **Owner-only, never through a link, and written only by `pigeon-platform`.** The file is readable and writable by
    its owner only (mode `0600` in a folder of mode `0700`). The folder is judged on every read and every write, also
    when the file is absent: ancestors that only root or the user can change, the folder opened without following a
    link, the user's own, no group or other bit, its entries of root or the user with one name each. The file is
    opened without following a link or blocking and judged on the open descriptor: a regular file, the user's own, no
    group or other bit, one name. A file or a folder that another local user can reach is refused, never repaired;
    only a name that is not there (`ENOENT`) is absent. The read takes at most 16 KiB and one byte more, so a longer file is refused without
    reading it whole.

    `apps/client` cannot write a file itself (the file-ban block of `apps/client/clippy.toml`), so the write goes
    through `pigeon-platform`, and the client writes only four keys: `language` (the language page),
    `chat_previews` (the privacy page), `sender_place` (the accessibility page) and `node_addresses` (the first run, the node step after an unlock and the
    Nodes page). A write reads the current file
    under the same judgement and refuses it whole when it breaks a rule of rule 20 (no repair), sets only its key,
    renders the table again, checks that the result reads back as the same values with the new value, and refuses more
    than 16 KiB before any temporary is created. A new node goes first in `node_addresses`, replaces any address of
    the same name and port, and is refused (the file stays as it is) when the list would hold more than four; no
    address is dropped to make room. A rewrite keeps every value and drops the comments. The bytes go to an exclusive
    owner-only temporary `settings.toml.tmp-<n>` beside the file, are synced, renamed over the file, and the folder is
    synced, so a crash leaves the old file or the new one (and an unread temporary). One writer at a time
    reads the file, changes its key and renames the new file into place, so of a language and a node saved at once
    neither is lost. That holds inside the app; no lock binds the file itself: it holds no key material, the rename is
    atomic, and a second instance cannot reach the settings (the client lock stops it at the start, rule 23).

    **The node of the account lives in the encrypted profile.** An unlock reads it there and nowhere else. The node
    list of this file is a start value for an account with no stored node, and a list of known nodes: it chooses no
    node by itself, and its ids can only refuse. **Why:** the file is not authenticated, so whoever can write it
    without the password would choose the node.

    The unlock reads the record once (`Handle::stored_node`), before the account goes over to the app, and only when
    this device belongs to the account (rule 23b). The app opens on that node with its id, after a start and after a
    lock alike. A node that does not answer, or that proves another id, is not replaced by any other: nothing is
    dialled in its place and nothing is written. With no record the node step opens with the name and port of the
    first node of the file in its field, and that node is used only after the check and the press of "Use this node".
    A record that cannot be read is said so and is not rewritten before the person saves a node. A save writes the
    file and then the record (`Handle::keep_node`), and is a save only when both are done. In the first run there is
    no account yet: the save writes the file, and the publication writes the record.

    **The node page and the pin (rules R1 to R4).** The stored node is the entry node, and its
    `/p2p/<peer id>` is the pin: a node that answers at the saved name and port must prove that id.
    R1: the only way to replace a pin is the question "Use the new node?" of the Nodes page; it pins exactly the id
    that was shown in the question (the node that answered, kept in the state of the page, never a second answer),
    its Keep button holds the focus when it opens, Escape and closing mean "Keep the saved ID", and the Use button
    is refused, by the form and again by the model, unless the box naming the end of the new id is ticked. R2: the
    write of the file goes through `pigeon-platform` as above, and the write of the record through the account
    library. R3: no other path moves a pin: a node typed at the saved name and port is asked with the saved id and a
    different answer is shown and never stored; a first-run or typed long address names the id the node must prove;
    only a name and port that neither the account nor the file knows learn their id from the node. An id of the file
    refuses a node that proves another one, and a node that proves it is shown with its whole id, unless the person
    typed that id in a long address, never as the saved one. R4: ids are compared as peer id values, never as the short text a person reads. The page draws the whole id
    (groups of four, monospace) wherever two ids are compared and the last five characters in the list.

    **A node that does not hold the account (rule R5).** An account cannot be published on a second node yet, so with a
    node that does not hold it new people cannot find the user and the answers of contacts go to another node. Before a
    node is written as the entry node of an account that is on a node already, it is asked for the identity document of
    that account: in the form of the Nodes page, in the question "Use the new node?" and in the node step after an
    unlock. "Check the node" asks nothing about the account. The first run and a restore do not ask: the publication
    puts the account on the node, and the restore finds it there. A node with the id of the node the account keeps is
    not asked. The answers and what follows them:

    - The node serves a document that verifies: it is saved.
    - It says that it holds none. Only then the node of the open session is asked, and the node the account keeps when
      it is another address. A record of the kept node that cannot be read names no node: the node of the session still
      counts. The session node counts as serving when its inbox was read last time, unless it says itself that it does
      not hold the account; so a slow answer to this question opens no way past the refusal. A node that failed the last
      read of the mailbox, or gave no answer to those reads for as long as rule 35d says, does not count as serving:
      then the user decides in the question below. The other node counts as serving only on its own word. While one of
      them serves, the save is refused, nothing is written and the page says why. While the session is still opening,
      nothing is saved either. When none serves, the user decides in a question whose Cancel button holds the focus,
      where Escape and closing mean Cancel, and whose "Use this node anyway" button is refused, by the form and again by
      the model, unless its box is ticked.
    - There is no usable answer (silence, any refusal, a document that does not verify): nothing is saved, and one text
      for every cause says that the account could not be checked, never that the node does not hold it.

    The first ask has one limit of 30 seconds, with the read of the node the account keeps in it, and what follows it
    has another, so nothing takes longer than a minute; a read or an ask that is cut is no usable answer. Each ask goes
    over a connection of its own, beside the open account, so the chats go on; Back and Cancel work meanwhile, and an
    answer that comes later is dropped. **What the ask tells:** the node learns that this account was asked for, from
    this internet address and at this time, also when the node is then not used; the Nodes page says so in "Switching
    nodes today", and every one of the three ways says so while it asks. **What it does not prove:** the records of an
    account are public, so a node can say that it holds an account it does not serve; the ask catches an honest node and
    no liar.

    After an open that worked, or that failed while the node answered, the node of the session is asked the same: once
    after the first open that failed, once when the inbox opens, and again at most once an hour after no usable answer
    or when it stops handing over the first messages of new people (the partly state of rule 35d). Its word that it does
    not hold the account shows a notice on every screen, with a button to the Nodes page and no close button, until it
    says otherwise or another node is saved; the same node at a new address keeps it. One case shows another notice:
    when the open ended because the node takes no new accounts, the notice about that stands alone, on the main page and
    not in the settings. The refusal of the first messages alone never shows it, and a report of a node that is not the
    one saved last is refused.

    **The removal of a saved node.** A saved node that is not the node of the account can be removed on the Nodes
    page, after a question; the next start does not check it. The node of the account is read from the profile at the
    moment of the removal, and while it is not known nothing can be removed. The file keeps at least one address: when
    the last other node goes, the address that the profile holds, id included, takes its place. A fifth address is
    refused, nothing is dropped, and the page says that four are saved.

    **The banner (built).** While another node answers at the address of the node the runtime reads its inbox on,
    every screen of the shell shows a notice with the saved name and port and a button to the Nodes page, which that
    page itself does not draw. Two calls feed it, the opening of the inbox and each read of it: both dial that one
    node and no other, and only the failure "the node proved another id" counts. The error of a send is never looked
    at, because a send may dial the node of a contact. The banner changes no setting, moves no pin and has no close
    button. It goes when the saved node answers again (the opening of the inbox, a read of it, or the check of the
    Nodes page) and when the person saves another node; a report of a node that is not the one saved last is refused.
    A save whose page was left before its answer is learned when the Nodes page opens again. The runtime stays on its
    first node until the next unlock, so a node saved meanwhile is watched from then on.

    **The saved nodes at the unlock screen.** The first unlock screen of a run checks each node of the file once, at
    most four, before any password: a name lookup and one handshake with a fresh key that names no account, no
    request, one time limit. So the owner of every listed node, also of one that the person no longer uses, and the
    name service learn when the app starts and from which address. Whoever can write the file chooses those names,
    loopback and the local network included. The list says only whether a node answers, and with the ID of the file
    or another one: the file is plain text, so a match is no proof that the person chose the node. The result moves
    no pin, writes nothing and chooses no node.

    **Why:** whoever can edit the file could change the unlock budget, put a node of their own in the field of an
    account with no stored node, or make the client refuse a good node; and a pin that any path could replace would
    make the id a node proves worth nothing.

    **Held by:** the tests of `crates/platform/src/key_files/settings_file/tests.rs` (wrong mode, wrong owner, a
    symlink valid or dangling, a hard link, a pipe, a folder open to others, the size limit at and beyond its edge, a
    refused file never composed over, the round trip of the language key); the clippy ban list (a guard rule, built);
    for the question, `the_question_lies_outside_every_inert_element_and_keep_has_the_focus`,
    `keeping_the_saved_id_gives_the_focus_back_to_the_button_that_opened_the_question` and
    `escape_closes_each_dialog_and_no_other_key_does` (the question is one of its dialogs)
    (`apps/client/src/screens/shell/tests/nodes.rs`, `apps/client/src/screens/shell/tests/dialogs.rs`), and
    `nothing_is_sent_retried_or_opened_behind_an_open_dialog`
    (`apps/client/src/model/shell/tests/dialog.rs`); for a node that does not hold the account, the tests of
    `apps/client/src/backend/account_at/tests.rs`, `apps/client/src/backend/chat/account_at/tests.rs`,
    `apps/client/src/backend/chat/account/tests/account_at.rs`, `apps/client/src/model/account_at/tests.rs` and
    `apps/client/src/model/shell/tests/node_account.rs`, of them
    `no_error_says_that_the_node_does_not_have_the_account`,
    `a_slow_answer_of_a_node_whose_inbox_is_read_refuses`,
    `a_node_without_the_account_is_not_saved_while_another_serves_or_nothing_is_known` and
    `a_refused_queue_for_first_messages_alone_shows_no_notice`, and with two real nodes
    `a_node_without_the_account_is_not_saved_and_a_chat_on_the_first_node_goes_on`
    (`apps/client/tests/chat_backend/node_account.rs`); for the pin,
    `the_node_that_is_saved_is_the_one_that_was_shown_in_the_question`,
    `the_new_node_is_not_used_unless_the_box_was_ticked` and `keeping_the_saved_id_closes_the_question_and_changes_nothing`
    (`apps/client/src/model/shell/tests/nodes.rs`), `the_node_that_answered_with_another_id_is_the_one_to_save_and_names_that_id`,
    `the_saved_node_at_the_same_name_and_port_must_prove_its_saved_id`, `a_refused_id_is_never_stored` and
    `a_typed_id_cannot_replace_the_saved_id_of_the_node_it_names`
    (`apps/client/src/backend/sdk_first_run/node/tests.rs`); for the banner,
    `no_other_failure_says_that_another_node_answered` (`apps/client/src/backend/chat/account/tests/own_node.rs`),
    `a_send_to_a_contact_whose_node_was_not_reached_shows_no_banner`,
    `saving_another_node_ends_the_banner_and_a_late_report_of_the_earlier_one_changes_nothing` and
    `another_node_shows_the_banner_and_changes_nothing_else` (`apps/client/src/model/shell/tests/own_node.rs`) and
    `every_screen_shows_the_banner_while_another_node_answers_and_none_does_before`
    (`apps/client/src/screens/shell/tests/own_node.rs`); and
    `the_unlocked_account_goes_to_the_chat_runtime_with_its_node` (`apps/client/tests/sdk_backend.rs`); for the node
    of the account,
    `after_a_start_and_after_a_lock_the_app_dials_the_node_of_the_account_and_never_the_one_of_the_file`
    (`apps/client/tests/sdk_backend.rs`),
    `a_node_that_proves_another_id_is_not_used_and_changes_nothing_after_a_start_or_a_lock` and
    `a_locked_account_opens_again_and_receives_and_moves_to_a_saved_node_only_with_a_whole_save`
    (`apps/client/tests/chat_backend.rs`, with a real node),
    `an_id_the_file_lists_can_refuse_a_node_and_never_makes_it_the_saved_one` and
    `a_file_with_another_id_at_the_name_of_the_saved_node_changes_nothing`
    (`apps/client/src/backend/sdk_first_run/node/tests.rs`); for the removal,
    `the_node_of_the_account_is_not_removed_whatever_the_file_lists_first`,
    `a_node_is_saved_in_a_full_list_after_one_removal` (the same file),
    `the_last_other_node_gives_its_place_to_the_node_of_the_account`,
    `a_file_with_the_same_name_and_another_id_loses_only_the_row_that_was_pressed`
    (`apps/client/src/backend/settings/tests.rs`), `a_switch_before_the_removal_writes_the_new_node`
    (`apps/client/src/shell_driver/tests.rs`),
    `while_the_node_of_the_account_is_not_known_no_node_can_be_removed`
    (`apps/client/src/model/shell/tests/saved_nodes.rs`) and
    `after_a_removal_no_later_start_dials_the_node_and_each_other_one_is_dialled_once`
    (`apps/client/src/backend/saved_nodes/tests.rs`); for the full list,
    `a_full_list_has_its_own_text_wherever_a_node_is_saved_and_a_failed_write_names_the_folder`
    (`apps/client/src/screens/first_run/tests/wiring.rs`); for the two writers, `of_two_saves_at_once_none_is_lost`
    (`apps/client/src/backend/settings/tests.rs`); and
    `with_no_node_kept_the_first_listed_one_is_in_the_field_and_is_used_only_after_two_presses`
    (`apps/client/src/model/first_run/tests/unlock.rs`).

20. **Every key is validated into a type before use, and nothing is clamped.** The file is read once at start,
    before any value is used; only the node list is read again later (section 2.4). An unknown key, a repeated key, a value of the wrong kind and a value outside its
    range are each a typed error that names the key and both ends of the range, as the node does for its flags
    (`crates/node/src/flag_range.rs`). No value is clamped and no default replaces a bad value. A missing key takes
    its documented default; a missing file (`ENOENT` only) takes every default. A refusal of the folder, of the file
    (rule 19) or of a value stops the start before the profile opens and before any value is used. The error text
    carries no other content of the file.
    The eight keys, and no other, with the type that validates each:

    | Key | Validated by | Range | Default |
    |---|---|---|---|
    | `unlock_budget_ms` | `UnlockBudget::new` | 250 to 3000 ms | 1000 ms ([ADR 0002 section 2.5.1](../adr/0002-password-kdf.md#251-raising-m-on-unlock-the-floor-re-wrap)) |
    | `recheck_min_minutes` and `recheck_max_minutes` | `RecheckSettings::new` | each 5 to 45 minutes, minimum not above maximum | 15 and 45 minutes ([ADR 0027 section 10](../adr/0027-own-device-list-change-notice.md#10-values-and-stored-forms-of-the-notice)) |
    | `history_page_size` | `HistoryPageSize::new` | 1 to 99, one less than the smallest history a chat can keep, so that a new message always changes the place of the newest one | 50 ([ADR 0028 section 2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread)) |
    | `node_addresses` | `KnownNode::parse` of the SDK (`apps/client/src/backend/settings.rs`) | 1 to 4 distinct addresses, each exactly the text `KnownNode::address` writes: `/dns/<name>` or `/ip4/<address>`, `/tcp/<port>`, `/p2p/<peer id>` and nothing else, a name of at most 253 bytes in lower case, and at most `MAX_NODE_ADDRESS_BYTES` (255) bytes in binary form | none |
    | `language` | `Language` of `apps/client/src/model/settings.rs` | the string `"en"` or `"es"`, exactly: no trim, no case folding, no alias, no region | none: with no key the client uses the system language, and the system language never overrides a key that is present |
    | `chat_previews` | `Settings::parse` (`apps/client/src/model/settings.rs`) | the boolean `true` or `false` | `true`: the chat list shows the last message of each chat and its time (rule 21) |
    | `sender_place` | `SenderPlace` of `apps/client/src/port/senders.rs` | the string `"each"`, `"first"` or `"last"`, exactly | `"last"`: the name, the avatar and the time stand at the last of the messages in a row of one sender (rule 21) |

    The upper end of the re-check is the widest interval that ADR 0027 states, so a setting can only tighten it. Only
    `language`, `chat_previews`, `sender_place` and `node_addresses` are written by the client; every other key is changed by hand. The stored form of
    a node keeps its `/p2p/<peer id>`: a text without it, in another order, with a component more, or that does not
    read back as the same text is refused whole, so one node has one text.

    **Why:** a silent clamp or default hides a wrong file, and a value used before validation is an unchecked input.

    **Held by:** one test for each key and each end of its range, one for an unknown key, one for each refused spelling
    of `language`, and one that a bad value never yields the default
    (`apps/client/src/model/settings/tests.rs`); the backend tests of the start (the values of a file reach the
    library types, a bad file stops the start with the key and its range, a value the library refuses stops it) and
    the tests that the budget, the re-check bounds and the page size reach the worker, the open and the history calls
    (`apps/client/src/backend/settings/tests.rs`, `apps/client/src/backend/worker/tests.rs`,
    `apps/client/src/backend/chat/account/tests.rs`, `apps/client/src/backend/chat/talk/tests.rs`).

21. **What the settings file never holds.** No secret. No key-derivation parameter and no `pinned` flag: those are read
    only from the authenticated wrap ([ADR 0002 section
    2.5.1](../adr/0002-password-kdf.md#251-raising-m-on-unlock-the-floor-re-wrap)). Nothing that rule 36 forbids. No
    environment variable sets or overrides a setting. The one environment read besides the refusal of the webview
    switches (rule 36) is the locale: `LC_ALL`, `LC_MESSAGES` and `LANG`, in that order, read in `startup.rs` only when
    the file names no language. On macOS the list of preferred languages of the system comes before them: `startup.rs`
    asks `pigeon-platform` for it (`ui_language`), also only when the file names no language, and reads the variables
    only when the list has no usable name. At most the first eight entries of the list are read. In the list and in the
    variables alike the first name that is not empty decides, only its language part counts, and only `"en"` or `"es"`
    is accepted; a value that is not text or is longer than 64 bytes counts as empty and the next one decides; any other
    language falls to English. Neither source overrides a saved language, and no name of either is shown, kept or sent;
    the file is written only by the language page, by the privacy page, by the accessibility page and by the node pages
    of rule 19. The language is no protection switch: it changes words only. `chat_previews` is none either: it decides
    what the chat list of the unlocked app shows of a message that this device already holds, so that nobody beside the
    person reads it there. Nothing is encrypted, deleted or sent because of it, and whoever changes it in the file
    learns nothing without the password. The list shows the start of the last message on one line (at most 256 bytes,
    cut by the account library, each line break drawn as a space), in its own isolate without direction controls (rule
    10), and its time. A message request is not in this list; the page of the message requests shows the start of its
    first message either way. The unlock screen, the title of the window and the logs show no message either way, and a
    lock drops the list. With the switch off a row keeps the name, the number of new messages, the state of an own last
    message unless it is sent, that an own message was not sent (which then stands in the place of that state), and that
    a received one was not saved, which none of the others hides. `sender_place` is no protection switch either: it
    decides at which messages of a chat the sender is drawn. In each choice every message names its sender to a screen
    reader, and own and other messages are never of one group.

    **Why:** the file is not authenticated; anything it could weaken would be weakened by whoever can write it.

    **Held by:** a test over the closed list of keys (`the_keys_are_the_closed_list_of_the_decision`); for
    `chat_previews`, the tests of `apps/client/src/screens/shell/tests/previews.rs` and
    `a_removed_device_hides_the_last_messages_as_the_open_app_does`,
    `a_chat_with_a_message_not_sent_and_one_not_saved_says_both`,
    `a_message_that_was_not_sent_stands_in_the_place_of_the_state_of_the_newest_one` and
    `a_message_not_saved_does_not_hide_where_the_newest_own_message_is`; for `sender_place`, the tests of
    `apps/client/src/screens/shell/tests/grouping.rs` and `a_removed_device_names_the_sender_where_the_open_app_does`; the source rule
    that the client reads the environment in two places only, both in `startup.rs`: the refusal of the webview
    switches and the locale (`the_client_reads_the_environment_only_in_its_start_up_guard`); the tests that a saved
    language wins over every locale, that the locale picks only `"en"` or `"es"` and that a value over 64 bytes counts
    as empty (`startup::tests`, `text::tests::spanish`); the tests of the macOS list: its first usable name decides
    (`the_first_preferred_language_of_the_system_decides`,
    `a_first_preferred_language_the_client_does_not_ship_is_english`), it goes before the environment
    (`the_preferred_language_wins_over_the_environment`), without a usable name the environment decides
    (`a_list_with_no_usable_name_leaves_the_choice_to_the_environment`), it is not read when a language is saved
    (`with_a_saved_language_the_system_is_not_asked`), and its two bounds hold in `pigeon-macos`
    (`only_the_first_eight_entries_are_read`,
    `a_name_of_exactly_the_limit_is_kept_and_one_byte_more_is_left_out`); the source rule that the files of the settings
    hold no conditional compilation but the declaration of their tests, so no build that exists only for tests gives
    a value (`no_setting_is_set_by_the_environment_or_by_a_test_only_path`).

### 2.5 Two instances and the shared key store

22. **One profile directory for each instance.** An instance works on one profile directory. A start with no argument
    works on the default folder of the user, which `pigeon-platform` gives (`crates/platform/src/default_dir.rs`): on
    Linux `pigeon-swarm` in `XDG_DATA_HOME` or, when that is not set or empty, in `.local/share` of the home; on macOS
    `Pigeon Swarm` in `Library/Application Support` of the home that the user database names, with no variable read. A
    base that is not a full path or not there is refused, never ignored. The start argument `--profile-dir <path>`
    (`apps/client/src/args.rs`) names another folder, for a second profile. No start falls back from one folder to
    another (`start_folder::choose` in `apps/client/src/start_folder.rs`). The start arguments are a closed list
    (nothing, or that one argument): any other argument, also after a good pair, is a typed error, and the process
    exits with no window and before it opens a key store or the profile (rule 36).

    Once the messages are parsed, `profile_dir::prepare` (`apps/client/src/profile_dir.rs`) hands the folder to
    `data_dir::prepare_held` of `pigeon-platform`, whose judgement is the one the settings file gets (rule 19): a
    missing folder is made with mode `0700` (its parent must exist), and a link in place of the folder, a folder that is
    not the user's or that the group or others can reach, a parent or an ancestor that another user can change, a file in
    place of the folder and an entry with a second name are each refused, never repaired, with the one exception below.
    The client goes on with the folder the platform resolved. Two instances on two folders run side by side. Off unix
    the platform judges no folder and answers `Unsupported`; the start then ends as the refusal of the target when
    `target_gate` refuses it (rule 23). On a target the gate admits, `Unsupported` is a refusal of its own, so no
    profile opens in an unjudged folder.

    **A first setup that stopped halfway.** The key file `profile.db.rootkey` is made as a hard link of its temporary
    `profile.db.rootkey.tmp-<digits>`, which is then removed
    ([ADR 0008 section 2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)). A stop between the two, or a
    removal that failed, leaves one file with two names, and the judgement alone would refuse every later start. So the
    start clears that second name before it judges the entries. It works in this order:

    1. the folder and its ancestors are judged;
    2. the files that the locks open are judged by the rule of the entries, where they are there;
    3. `client.lock` is taken (rule 23);
    4. only when the key file has a second name, the lock of the profile is tried once. A creation holds that lock from
       its link to its removal, so no creation is halfway while the start holds it;
    5. each numbered temporary that is the key file itself is removed: the same file of the same disk, a regular file of
       the user, no link followed. The name `profile.db.rootkey` is never the one removed;
    6. every entry is judged.

    Any other second name, a file of another owner and a second name found while another program holds the profile are
    left alone and refused in step 6. A temporary that is another file is left where it is and judged as any entry, so it
    refuses the start only for what refuses any entry (a foreign owner, a second name). The command-line client does not
    take `client.lock`, so a creation that it runs at that moment can refuse the start once. The start then says that the
    file has a second name and what can have made it; it does not say that another user has access, because nothing shows
    that. A temporary that cannot be removed is refused with words of its own.
    What opens afterwards depends on where the setup stopped. When only the removal failed, the account opens. When the
    setup ended before its database was moved into place, no account was made yet: the unlock says so and the app offers
    a new setup.

    **A refused start.** Every refusal prints one line on standard error. One function, `form` in
    `apps/client/src/start_refusal.rs`, says which refusals also open a window:

    | Refusal | Window |
    | --- | --- |
    | a process guard, a refused variable, the log filter, the system allocator (section 5.1 and rule 36) | no: the process is not safe |
    | a start argument | no: AppKit would read the arguments (rule 36) |
    | the messages; a target or a folder that nobody can judge; a runtime or a thread that did not start | no: no words, no judged target, or no thread for a webview |
    | no default folder; a refused folder; `client.lock` held or not usable (rule 23); a refused `settings.toml` | yes |
    | the sandbox of the webview cannot run on this system (Linux, rule 36) | a plain message of the system, with no webview |

    That window has the configuration of the app window (one window, capture protection, the same page files) and a
    root of its own that takes no backend, so no profile, key store or connection is in its reach. It shows a fixed
    sentence, at most one path as untrusted text (rule 10; a control character in it becomes U+FFFD) and one button that
    closes it. The text of a system error and a value of the settings file stay on standard error. A refusal with no
    window, or with the plain message, ends the process with code 1. After a refusal window is closed the code is 0, as after the window of the
    app, so a script reads the line on standard error and not the code.

    A path that another user may reach has one sentence, and a path whose access list could not be read (macOS) has
    another, which claims no access by anyone. Both advise a private folder of the person, or whoever manages the
    computer. Neither says to remove an access: the path can be a shared folder above the profile.

    **Why:** two accounts on one machine must not share files, and a folder that another local user can reach or swap
    for a link would let that user plant the files the profile opens. A person who starts the app from the desktop
    sees no standard error, and another folder opened in silence would look like a lost account.

    **Held by:** a wiring test of the argument parser (nothing, the listed argument, an unknown one, a repeated one);
    the start path over a given default folder, good and refused (`apps/client/src/start_folder/tests.rs`); the table
    of refusals, one test for each variant (`apps/client/src/start_refusal/tests.rs`), and each window in both
    languages with a hostile path (`apps/client/src/screens/start_refusal/tests.rs`); the cases of the folder
    judgement (a missing folder made with mode `0700`, a link and a dangling link, a folder open to the group, an
    unsafe ancestor, a missing parent, a file in place, a hard-linked entry) in
    `crates/platform/src/data_dir/tests.rs`; the second names of the key file, the one that goes and each one that is
    refused, and the locks around them in `crates/platform/src/data_dir/profile_folder/tests.rs`, and the start after a
    setup that stopped halfway (`a_first_setup_that_left_two_names_of_the_key_file_does_not_stop_the_next_start`; on a
    real account `an_account_whose_key_file_kept_its_temporary_opens_whole_at_the_next_start` and
    `a_setup_that_ended_before_its_temporary_went_does_not_block_a_new_one` of `apps/client/tests/sdk_backend.rs`); the
    wiring in `apps/client/src/profile_dir/tests.rs` (the folder kept is the resolved one, the refusal and its cause,
    `Unsupported` as the refusal of the target only where the gate refuses it) and
    `apps/client/tests/start_refusal.rs` (a start on a link is refused). No test starts the binary with no
    argument: it would open the profile of the person who runs the tests.

22b. **A restore never runs in a folder that holds account data.** Every way to the restore looks at the folder first.
With account data there, or when the folder cannot be read, the screen names no seed field and no node: it says to start
the app with a new folder and to keep this one. The client writes nothing there. The restored account is a new device;
the old one stays on the account until it is revoked. A restore that stopped in this folder is finished in it
(rule 23d); where it may never end, the same screen is the second way on. What an unfinished setup left is no account:
the restore takes its place, as a new account does. Only the folder says so, each time it is read (rule 23f): a folder
that reads as an account takes no restore, also when an unlock or a restore in this run found such a leftover there.
What happened to a seed in this run never decides it: another program may have made an account in the folder since. So
the call that saves the node of a new restore reads the folder once more, right before it writes, and writes nothing
into a folder that takes no restore any more. Between that look and the write another program can still make an account
there. Then the settings file of that account names the node of this restore. No key, no contact and no message is
touched, and the restore itself never writes over a profile.

The start line on that screen is a constant with an example path. It never holds a path of this computer, so no name of
a folder can become part of a command.

**Why:** a restore beside or over the old files could lose the only copy of messages that no seed brings back.

**Held by:** the tests of `apps/client/src/model/first_run/tests/new_folder.rs`, of them
`the_folder_and_never_the_history_of_a_seed_decides_the_way` for the leftover,
`only_the_node_of_a_restore_with_no_profile_yet_is_saved_after_a_look` and
`a_folder_that_got_account_data_before_the_save_leads_to_a_new_one` for the second look, with
`the_node_of_a_restore_is_not_saved_in_a_folder_that_got_an_account_since` (`apps/client/src/driver/tests.rs`) and
`the_node_of_a_restore_is_written_only_into_a_folder_that_holds_no_account` (`apps/client/src/backend/worker/tests.rs`),
`restore_from_seed_leads_to_a_new_folder_and_back_to_the_same_state` for every state of the unlock,
`the_start_line_takes_no_value_and_holds_no_curly_quote` and `no_text_of_the_screen_claims_a_restore_or_a_removal`
(screens, in both languages), `an_old_folder_is_byte_for_byte_the_same_after_restore_is_pressed` of
`apps/client/tests/sdk_backend.rs`, and with a node
`an_account_is_restored_from_its_seed_in_a_new_folder_and_receives_a_message` (`apps/client/tests/chat_backend.rs`).

23. **A second start and a second open are refused.** Once the folder itself is judged and before its entries are, the
    start takes the lock `client.lock` in it (`data_dir::prepare_held` of `pigeon-platform`, through
    `ProfileLock::acquire`) and the client holds it to the end of the process. A second start on the same folder ends
    before a backend starts and says that the folder is in use (`backend::start` takes the held folder,
    `StartFolder`, which only that lock makes); a lock file that cannot be opened or locked says so in
    other words. The file is empty and never deleted. It does not replace the lock of the profile, which every program
    that opens the account takes, the command-line client among them.

    A second open of the profile gets `ProfileError::AlreadyOpen` from the SDK, which takes `ProfileLock::acquire`
    before it reads any file (`crates/platform/src/profile_lock.rs`; built, Linux and macOS), and shows its own
    message. It never waits for the lock, never removes it and never opens the files.

    **Why:** two writers on one profile destroy or strand its keys
    ([ADR 0008 section 2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)).

    **Held by:** for the start, `a_folder_whose_client_lock_is_held_is_in_use_and_no_backend_starts`,
    `a_start_holds_its_folder_for_as_long_as_it_runs` and `a_folder_in_the_place_of_the_client_lock_is_a_broken_lock`
    of `apps/client/tests/start_refusal.rs`, and
    `a_second_start_is_told_the_folder_is_in_use_before_its_files_are_judged` of
    `apps/client/src/start_folder/tests.rs`; for the open, a wiring test that starts a second open on a held directory
    and gets the refusal (`a_second_unlock_while_the_account_is_open_is_refused_and_the_open_account_stays` and
    `two_instances_on_two_folders_run_side_by_side_and_each_folder_has_one_owner` of
    `apps/client/tests/sdk_backend.rs`), and the screen test that the refusal shows its own words
    (`each_fault_screen_shows_its_own_words`). No automated test repeats that `main` keeps the folder while the window
    is open: a second start on the folder of a running client shows it.

23a. **An account that no node confirmed never opens as a normal account.** `backend/opening.rs` is the one place that
opens a profile and starts a session. It translates the answer of the SDK, which reads the state from the profile
first. Without a confirmation there is no session, no mailbox and no linking: the screen offers to send the kept
records again to the node they are signed for, or says that the account was not finished. An unreadable state does not
open. The client signs nothing here, and removes nothing but by rule 23c.

**Why:** a message received or a device linked in this state ends the resend, and a person would use an account nobody
can reach.

**Held by:** the types of `pigeon_sdk` (ADR 0028 section 2.9), the bans in `apps/client/clippy.toml`, the tests of
`backend/opening`, and the tests with real folders in `apps/client/tests/sdk_backend.rs`:
`a_never_signed_account_starts_no_session_after_a_restart` and
`an_account_no_node_confirmed_starts_no_session_after_a_restart_and_names_its_node`.

23b. **A device that was removed from its account opens for reading only, and one whose state cannot be read does not
open.** Right after a session starts, `backend/standing.rs` reads the state of this device from the own device list in
the profile (`Handle::own_devices`); no node is asked. The list decides and not the pending notices, because a removal
can leave no notice. The saved node (rule 19) is read only when the list says that this device belongs to the account.

- **Removed:** the account goes to the chat runtime with no node, also when the profile keeps one. Every call that
  asks a node takes it from there, so none runs: no node step, inbox, re-check of the own list (rule 34), rotation
  (rule 35), renewal, retry or linking. The screens hold the runtime as `StoredChats`, which can read the profile, lock
  it and delete it (rule 23e) and has no other call. They show the stored chats, each with its last message and its
  time unless `chat_previews` hides them (rule 21), the contacts and the messages, and no composer, request, contact,
  username or linking action.
- **Not read:** the list gives an error, or does not name this device. The account goes nowhere. The screen offers to
  read the state again or to lock.

No text says who removed the device, whether messages were read, or that the account was deleted: the device does not
know. When message requests are stored, or cannot be counted, a line says that they may be on this device and are not
shown. An own message shows where it is, as the profile has it. One that a node took shows as sent. One that was still
not sealed when the device was removed shows that it could not be sent, and one that the app had given up before shows
that nobody confirmed it. One that was queued shows that it is not known whether it arrived, because a node may have
taken it, and so does one that the profile still has as waiting or paused. One that was kept for some places only shows
that it may not have arrived in every place, with no word about sending it again. No message offers a second send. An
app that is open when the removal arrives locks once it has read it; rule 34b says which calls that read waits for.

**Why:** a removed device that starts tells its node when it is used, and a state that opens as normal when it cannot
be read hides a removal.

**Held by:** `an_unlock_of_a_removed_device_calls_no_start` of `apps/client/tests/sdk_backend.rs`, which watches the
socket of the node of the account, and `only_a_removed_device_opens_for_reading` beside it; the model test
`a_state_that_cannot_be_read_never_opens_as_normal`; the screen tests of `apps/client/src/screens/removed/tests.rs`
(`no_control_calls_anything_but_a_read_of_the_profile_and_the_lock`); and, for the texts in both languages,
`no_text_of_a_removed_device_says_who_removed_it_or_what_was_read`.

23c. **At the start, the client asks for the removal of an account in one case: it was never signed, and the person
confirmed it.**
The screen of rule 23a for an account that was never signed offers "Make a new account". A question comes first. "Keep
it" has the focus; Escape, the close button and the backdrop keep too. The other answer does nothing in the first 700
ms: its button can lie where the one that asked was, and the second press of a double click would reach it. Only that
answer calls `UnfinishedProfile::remove_never_signed`, with the profile that the password just opened. The client passes
no path, closes nothing before the call and touches no file of the profile itself. The SDK reads again that the account
was never signed and that the profile holds no record but those a creation writes, under the lock it holds since the
open, and refuses every other profile with no file changed
([ADR 0014 section 2.9.1](../adr/0014-identity-record-transport.md#291-values-and-rules),
[ADR 0008 section 2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)). The other cases are the
open account of a removed device (rule 23e) and what a deletion that stopped left (rule 23f). No other screen and no
failed unlock removes an account, and no start removes anything by itself.

After the call the client reads the folder (`Profile::stored_in`) and says what is there. It never tells it from the
kind of the error. An account that is still there is opened with its password again. A folder that is empty after a
removal that did not end is told as an entry that may be left in the key store: the removal may not have reached it.
Where nothing is in the way, the first run goes on at the node step in the same folder. A key file with no database is
said and left as it is on that screen; the next start asks about it (rule 23f).

"Never signed" is what this device knows. An older copy of the folder of an account that exists reads the same. So the
screen, the question and the screen that says what a removal left tell the person to keep the seed. No text says that
the seed is worth nothing, that notes can be thrown away or that nobody can have written.

**Why:** without it the folder of an attempt that failed takes no account any more, and a removal on the word of the
client alone could take an account that exists.

**Held by:** `only_the_confirmed_answer_removes_the_account_that_was_never_signed` and
`an_account_is_removed_only_by_the_answer_to_the_question` (model),
`the_second_press_of_a_double_click_on_the_offer_removes_nothing`,
`the_removal_asks_first_with_the_answer_that_keeps_in_focus`,
`escape_in_the_question_about_the_removal_keeps_the_account` and
`no_text_of_these_states_makes_a_forbidden_claim` (screens, the last in both languages),
`what_a_removal_left_comes_from_the_folder_and_never_from_the_error` (`backend/mapping`), and in
`apps/client/tests/sdk_backend.rs` `a_new_account_in_the_folder_of_a_never_signed_one_opens`,
`an_account_that_was_signed_is_never_removed_and_its_password_opens_it_again`,
`a_removal_with_no_unfinished_account_held_removes_nothing`,
`an_account_whose_records_cannot_be_read_is_kept` and
`a_file_that_cannot_go_is_told_as_what_the_folder_still_holds`.

23d. **A restore that stopped half way is finished with the seed, and only the SDK says that an account is restored.**
One call of the SDK ends every restore: `activate` in a folder with no account, `finish` or `resume` in a folder where a
restore stopped. The open of the profile says which of the two, not the person. The screen says "Your account is
restored" only after that call answered, or after an open that found the same account confirmed and its keys published.
A profile that was made, or an account that was found, is not a restored account.

After an error the client reads the folder (`Profile::stored_in`) and never asks the error what is left. "No account was
left on this computer" is said only over a folder with no account. It does not say that nothing was changed: a lock file
can stay, and so can an entry of the key store that could not be removed. A folder that holds a profile, or that cannot
be read, is told as a restore that is kept. The way on is to finish it, or to give it up as the limit below says. The
client removes no such profile by itself. The SDK removes one in `finish`, when nothing of it was sent or when its key
was revoked, and the screen says which. An account that came into the folder from somewhere else is neither opened nor
touched.

A password that opens a stopped restore opens no account: no session, no mailbox, no linking. The client keeps that
password for the one call that ends the restore, and for no other answer of the unlock. It is dropped when the account
opens, at the next unlock, when the person goes back to the unlock and when the app quits. After the SDK removed the
restore it stays for the new restore of the same setup, as in any setup (rule 15).

An unlock that finds what an unfinished setup left cannot tell a new account from a restore. So the next seed screen
calls no earlier seed worthless: it says that the seed of an account that was being restored must be kept.

The limit: a stopped restore ends only with the seed of its account and with the password it was made with. The password
cannot be changed before the restore ends. Without the seed the client can neither finish it nor remove it, and this
device may already be in the device list of the account: it stays there until another device of the account removes it.

The person can give up two kinds of stopped restore, with the seed. In the first one this device was removed from the
account before its keys went out. Before a stopped restore goes on, the client asks the SDK for the proof
(`preview_removed_device`): the list of the node, signed for the account of the seed. The deletion
(`delete_removed_device_profile`) signs and sends nothing. In the second one the node refuses the last step with a
number that this profile cannot answer. The node does not sign that number, so a node that lies can bring a person to
this question, and after the password to the deletion of a restore that was good. The removal then holds for every copy
of this profile folder, and the question says so. The account, the seed and the other devices stay. The SDK
(`give_up_stuck_publication`) sends that step once more. Only after the same refusal it takes this device out of the
account, and it deletes once a list shows that. When the node takes the step, nothing is deleted, the account is
restored, and the last screen says both.

Neither deletion runs without a question, its wait and a password that is typed again, as in rule 23e. The question
comes from the answer of the SDK alone. While it is open the client holds the account that was found, and with it the
seed; "Keep it", the lock and the quit drop both. "The unfinished restore was deleted" is said only when the SDK said
that all of it is gone and the folder holds none of it. After any other end the screen says what is left.

A node can hide that this device was removed, or have an older list. Then the client has no proof and offers no
deletion. When the profile itself holds a removal of its device, the screen names another node and does not call the
removal confirmed. The removal can be one that the give-up signed and that reached no node. The SDK never sends that one
again, because a late copy could replace a newer list (ADR 0027 section 2.4). Then no node shows it, and the device
stays in the list of the account until another device of the account removes it. The client cannot do that yet; the
command line can (`revoke-device`). After that, finishing the stopped restore leads to the question and the deletion.

When the profile holds no removal, the client cannot tell an older list from a removal: the screen names both, and does
not promise that the restore can be finished later. In both the seed restores the account in another profile folder, on
the screen of rule 22b. That screen says to keep this folder, and this is right here too: the node may only have an
older list.

A person who restored the account in a new folder can also delete the old folder by hand. The screen does not advise it:
the old folder can hold messages and contacts that are nowhere else. With the folder and all its copies gone, nobody
holds the key of that device. It stays in the list as a device that nobody uses: contacts can still address a copy of a
message to it, which nobody reads. That costs no secret (ADR 0025, residuals R11 and R17). As long as the folder or a
copy exists, whoever has it and its password has a listed device and the seed.

**Why:** a device that is listed and has no profile is a key nobody holds, and a person who reads "restored" too early
throws the seed away.

**Held by:** `restored_is_reached_only_from_the_answer_of_the_library`,
`a_failure_that_kept_the_profile_offers_only_to_finish_it` and
`an_unfinished_restore_at_the_unlock_leads_to_its_node_and_the_seed` (model),
the tests of `apps/client/src/model/first_run/tests/give_up.rs`, of them `only_a_proof_offers_the_deletion`,
`a_restore_is_given_up_only_by_the_answer_to_its_question` (model),
`keep_it_comes_first_with_the_focus_and_escape_gives_it_too`,
`no_text_of_a_restore_says_that_the_account_is_lost_or_who_removed_the_device` (screens),
`no_account_was_left_is_said_only_when_none_is`,
`a_device_the_node_does_not_show_names_both_causes_and_the_way_out`,
`a_new_setup_after_an_unfinished_one_tells_nobody_to_throw_a_seed_away` and
`restored_is_said_only_of_an_account_that_is` (screens, in both languages), and in `apps/client/tests/sdk_backend.rs`
`a_failed_restore_asks_the_disk_and_not_the_error_what_is_left`,
`a_disk_that_cannot_be_read_counts_as_a_kept_profile`,
`the_password_is_kept_for_an_unfinished_restore_and_for_no_other_fault`,
`a_kept_restore_is_named_at_the_next_unlock_and_finished_there`,
`the_seed_of_another_account_finishes_no_restore`,
`an_account_that_came_into_the_folder_is_not_opened_by_a_restore`,
`a_restore_whose_device_the_first_one_removed_is_deleted_after_the_question`,
`a_node_with_an_old_list_offers_no_deletion`,
`a_node_that_hides_the_removal_leads_to_no_other_question` and
`a_restore_the_node_refuses_for_good_is_given_up_after_the_question`. With a node:
`an_account_is_restored_from_its_seed_in_a_new_folder_and_receives_a_message` (`apps/client/tests/chat_backend.rs`).

23e. **The app asks for the removal of an open account in one case: this device was removed from the account, and the
person gave the password.** Only the screen that says that the device was removed offers it, never a chat, the shell or
the unlock. A question comes first. "Keep it" is its first answer and has the focus; Escape, the close button and the
backdrop keep too. No button takes a press in the first 700 ms, so the second press of a double click answers nothing.
The answer that deletes needs a typed password, and Enter in that field does nothing. The question is a new one at
each try, so no typed text stays in its field and "Keep it" has the focus again.

The password goes to the runtime beside its one effect, and in no event, state or context value. The runtime refuses
an account that has a node, so the account of a device that was not removed is never deleted. It then calls
`Handle::delete_this_device_profile`, which confirms the password with the profile open, closes the session and removes
the files under the lock it holds. The client passes no path and touches no file. No lock and no quit comes between the
password and the last file.

"Nothing was deleted" is said only after an answer that the library gives before the first file goes: the password was
not confirmed, the account is still being sent to another device, or the first call was refused. A lost answer and an
error that the client does not know say that the deletion did not finish. After a refusal of the password the account
stays open; after every other answer the runtime and the model hold nothing of it.

When the key of this device is gone no password can be confirmed. The question then has no field and no button that
deletes. It names the profile folder, as the app found it at the start, and says what to do by hand. A path that the
page would draw as another one is not shown, and then there is no such advice. No control opens, copies or deletes the
folder. A deletion that stopped half way is finished at the next start (rule 23f).

**Why:** the one who holds an unlocked window is not always the owner of the account, and a deletion cannot be undone.

**Held by:** the model tests of `apps/client/src/model/removed/tests/deletion.rs`, the screen tests of
`apps/client/src/screens/removed/tests/deletion.rs`, `backend/chat/deletion.rs`
(`an_answer_that_was_lost_or_is_not_known_never_says_that_nothing_was_deleted`), and in
`apps/client/tests/sdk_backend.rs` `a_removed_device_deletes_its_profile_behind_its_password_only` and
`a_device_of_the_account_is_never_deleted_by_the_app`. That Enter deletes nothing depends on the engine. It was tried
with real keys in the window on Linux (WebKitGTK), and not on macOS or Windows.

23f. **A start says what the folder holds before it offers anything, and deletes only a key file with no messages file,
after a question.** The app reads the folder with `Profile::stored_in` at the start and again at "Create a new account".
Where that finds nothing, it also asks `Profile::check_new_in` with an empty password, which ends before any key store:
a messages file with no key file reads as nothing, and only this check names it. What was typed, or what an earlier
unlock found, decides nothing at these two looks, nor at the look before a restore (rule 22b).

- **A key file with no messages file:** a deletion stopped, or somebody took the messages file away. The page asks.
  "Keep it" is its first answer and has the focus, and closes the app at the next press with no file changed. No button
  that deletes takes a press in the first 700 ms. No password is asked, because there is no messages file to check one
  against. The other answer calls `Profile::remove_key_file_alone_in`, which looks under the lock of the profile,
  removes nothing when a messages file is there, and never removes a messages file.
- **A messages file with no key file:** no key opens it, so the app offers a new profile folder and no deletion, and
  says to put the key file back when there is a copy.
- **A key file that cannot be used, or a folder that cannot be read:** the app says so. It offers a new profile folder,
  never a new account in this one and never a deletion, because it does not know what is there.

The end of the deletion never says that nothing was deleted: a part was gone before the question. It speaks of what was
left in this folder and of the key file, never of the messages: the messages file may only have been moved. An entry or
a file that stays is named, here and after a deletion on the open account, and only "Continue" is offered: another try
would only read the folder.

**Why:** a start that took any of these folders for an empty one would offer an account that the library then refuses,
or would hide that an account was there. A deletion with no question could take the last copy of a key file whose
messages file can still come back.

**Held by:** the model tests of `apps/client/src/model/first_run/tests/folder.rs`, the screen tests of
`apps/client/src/screens/first_run/tests/folder.rs`, the mapping tests of `apps/client/src/backend/mapping/tests.rs`,
and in `apps/client/tests/sdk_backend.rs`
`a_key_file_alone_is_asked_about_and_goes_only_by_the_call_that_deletes_it`,
`a_database_there_is_never_deleted`,
`a_database_that_comes_back_during_the_deletion_keeps_its_bytes` and
`a_database_with_no_key_file_is_named_before_a_new_account_and_no_file_changes`.

24. **Two profiles share the key store of the operating system and never touch each other's items.** At tier T1
    both profiles use the same store, and each item name carries one of its store marks
    ([ADR 0008 section 2.7](../adr/0008-keystore-second-factor.md#27-the-factor-port), "Prepare and the store
    mark"). The attempt list of a profile names only its own items, and a clean-up removes only names on that list,
    never by a search of the service, by age or by pattern
    ([ADR 0008 section 2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)). Two first-run set-ups at
    the same time must both succeed: the marks made by such a race are all valid, and their number refuses no later
    set-up (ADR 0008 section 2.7).
    A copy of a profile folder is no second profile: it names the same item, so removing one of the two can leave the
    other unable to open. A question that comes before the removal of an account that was sent to a node must say so.
    The T1 adapter for the macOS Keychain is built, and its item rules ran on a real Mac; its unlock, lock and upgrade
    paths did not (section 1, "macOS"). A build without an Apple-issued signature puts no item in that store (section 1,
    "macOS"); it still opens and removes an item that it stored. The item names, the store mark and how profiles share the store
    on macOS are in ADR 0008 section 2.7, "T1 on macOS, pinned".

    **Why:** a clean-up in one profile that removed the item of another would lock that profile out of its key.

    **Held by:** a wiring test against a real store with two profile directories (clean-up isolation; two first-run T1
    set-ups at once). On Linux it runs against the Secret Service; on macOS it waits for the run of the adapter against a real login Keychain. The tests are
    `removing_one_profile_never_touches_the_item_of_the_other_on_the_same_keyring` and
    `two_first_run_set_ups_at_once_on_one_keyring_both_make_a_t1_profile` of
    `crates/libp2p-client/tests/os_keychain_profile_daemon.rs`, in the `secret-service` stage.

### 2.6 What the app leaves on disk

25. **The webview keeps nothing of the page on disk.** The webview runs with the non-persistent data store
    (`with_incognito` of `wry`, which selects `WKWebsiteDataStore::nonPersistentDataStore` on macOS). The client uses no
    `localStorage`, `sessionStorage`, IndexedDB, cookie, Cache API or service worker, and never calls
    `Config::with_data_directory`.
    What the app itself writes goes into the profile directory, with one exception: at tier T1 a profile also has an
    item in the key store of the system (rule 24), on macOS in `~/Library/Keychains/login.keychain-db`. On macOS the
    system and the helper processes of WebKit add files and folders of their own. This list names all that are
    allowed; any other new or changed file or folder of the app is a failure. `<id>` is the bundle id of the app
    (`CFBundleIdentifier` in its `Info.plist`):

    - `~/Library/WebKit/<id>/ContentRuleLists/`: one file,
      `ContentRuleList-com.apple.WebPrivacy.DefaultContentRuleList`, the list of known trackers that WebKit takes from
      macOS, also for a non-persistent webview.
    - `~/Library/Preferences/<id>.plist`: the key `com.apple.WebPrivacy.DefaultContentRuleListVersion`, and the
      language when the person chose one for this app in the settings of macOS.
    - The temporary directory of the user: `<id>.savedState` (rule 26) and one folder for each helper process,
      `com.apple.WebKit.<process>+<id>`. All are empty after the quit. macOS 27.3 protects the folders of the helper
      processes (System Integrity Protection) and refused to delete them for the user; what runs as the user, the app
      included, cannot delete them either.
    - The cache directory of the user: `<id>` and `com.apple.WebKit.<process>+<id>`. The only files are `functions.*`
      and `libraries.*` in a folder `com.apple.metal`: the graphics functions that macOS compiled for the app.

    No way is known by which a text or a picture of the page gets into one of them: by the public source of WebKit the
    tracker list takes nothing from the page, and the graphics cache keeps compiled programs, and the page brings none
    of its own (no canvas, no WebGL). Nobody read the files, and Apple does not document their form. These files and
    folders show that the app was started in this account of the Mac, and they stay when the profile is deleted
    ([threat model section 2.2](threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)). The protected
    folders stay also when the app itself is deleted. Whether macOS removes them later was not looked at.
    Built in the copy: every webview starts from `locked_attributes` (`src/webview.rs`), which is incognito in every
    profile. Measured: see the rows of rule 25 in the [webview checks](desktop-client-webview-checks.md). Not
    measured: a session with an account, and any session on Linux. Not known: whether the graphics cache depends on
    the text of the page. The one comparison, on macOS 27.3, gave no answer.

    **Why:** a persistent store would write page data, and possibly rendered secrets, outside the encrypted profile
    ([threat model section 2.2](threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)).

    **Held by:** a wiring test that the webview is built non-persistent (built: the `locked_attributes` tests of
    `src/webview.rs`); a guard rule that bans `Config::with_data_directory` in `apps/client/clippy.toml`; and a
    release-binary test on the packaged app, which has not run yet (open decision 21). The test runs a session with a
    planted seed on screen and planted message text and ends with a real quit. It compares the files before and after
    in the user's home, in the per-user cache and temporary directories (the ones `getconf DARWIN_USER_CACHE_DIR` and
    `getconf DARWIN_USER_TEMP_DIR` name on macOS, which are outside the home directory and where the helper processes
    of the webview can write) and in the directory of the user's crash reports.
    Changes are in the profile directory, at tier T1 in the file of the key store, and in the places of the list above
    only, each by its full path and with what the list says of it (one file, only those keys, empty, only those file
    names); any other new or changed file or folder of the app fails. No new or changed file, those of the list
    included, holds a planted string, as UTF-8 or UTF-16, and the same search finds a planted control. That search
    does not see a text inside a compressed or compiled file. So nothing holds this rule for the graphics cache today.
    A comparison on each new macOS version can: one page is drawn with two made-up texts of the same length, each in
    several fresh starts, and a program compares the files block by block and shows no content. It fails when a block
    is the same in every start with one text, the same in every start with the other, and different between the two. A
    block that differs between starts with the same text says nothing, and the checks page then says "not known". A
    result holds for the page that was drawn and for no other. The first comparison looked at whole files only, and
    all of them differed.

26. **The window is not restorable and the client keeps no saved window state.** On macOS AppKit can keep
    restoration data for the windows of an app, outside the app's own files. `tao` 0.34.8 never switches restoration
    off for a window and answers yes to `applicationSupportsSecureRestorableState`
    (`src/platform_impl/macos/app_delegate.rs`). The client switches restoration off for its
    window, and a session leaves no saved state that holds window data.
    Built in the copy: `setRestorable: NO` on the window, beside the upstream `setCollectionBehavior`
    (`src/webview.rs`, held by `the_macos_window_is_not_restorable`), and `ApplePersistenceIgnoreState` pinned in
    the argument domain at start (`src/input_defaults.rs`). Measured on the bundled harness: `isRestorable` true
    before, false after; no `Saved Application State` folder written in either run, also with
    `NSQuitAlwaysKeepsWindows` stored as true.
    The pin keeps AppKit from reading or changing the state in `Saved Application State`; new state goes to
    `<id>.savedState` in the temporary directory of the user (`<id>` as in rule 25), and what keeps the window out of
    it is `setRestorable: NO`. On macOS 27.3 that folder was empty after a start with no account. After a crash,
    launches without the pin stopped before the page in four runs and went through in one, and launches with the pin
    went through (cause of the stop not established). Not measured: app-switcher snapshots (macOS keeps none on disk
    as far as read). SEC-35 of the
    [client design notes](../../design/client/nest/NOTES.md#1-security-relevant-ui-claims) asks to block
    app-switcher snapshots as well as screen capture.

    **Why:** saved window state is a file outside the encrypted profile that may hold what the window showed.

    **Held by:** the release-binary test of rule 25, which has not run yet: after the quit, the packaged app has no
    folder in `Saved Application State`, and its folder in the temporary directory of the user is empty or not there.

### 2.7 Text fields

27. **Autofill, spell checking and suggestions are off for every secret field.** This is rule 16, and it holds
    for every screen and every later field of that kind, before and after "Show".

    **Why:** as rule 16.

    **Held by:** the render test of rule 16, extended with each new secret field.

28. **No secret goes to the pasteboard.** The client offers no copy, cut, export or print of a secret, and the
    seed on screen is not selectable (SEC-03;
    [ADR 0001 section 2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed),
    "no generic expose"). The rule covers the commands of the system as well as the controls of the client. The
    Edit menu of rule 29 has Cut, Copy and Select All, and once "Show" makes the value of a secret field readable
    the webview treats it as ordinary text. So for every secret field, before and after "Show", Cut and Copy (menu
    item or shortcut) and a drag of the selection put no character of the value on the pasteboard or in a drop
    target; on the seed view, Select All and Copy put no seed character on the pasteboard.
    Built: the secret field stops `copy` and `cut` (`components/secret_field.rs`), the whole flow root does while the
    seed is shown (`screens/first_run.rs`), and the seed text is not selectable (`assets/app.css`). Measured on
    WKWebView (harness of the copy, actions sent to the webview, with positive controls): Copy and Cut of a revealed
    secret field put no character on the pasteboard and leave the field as it was; Select All and Copy put the page
    text but no seed text on the pasteboard, with and without the page guard. Built: every drag is refused at its
    start and every drop in the page is refused (`NO_DRAG_SCRIPT` in `src/webview.rs` of the copy, capture phase,
    sends nothing to the process), and every drop on the window is consumed before WebKit sees it
    (`consume_drop`). Not measured with real input: a drag of a selection out of the window (needs the user's grant
    of the input tool).
    The client itself puts a text on the pasteboard in one place: the Copy button beside a whole node ID, a public
    value.
    The port takes `PublicCopy`, a closed type whose only variant is a `NodeId`
    (`apps/client/src/port/public_copy.rs`): a `SecretText`, a `String` or a `&str` does not compile in its place, and
    there is no conversion from one. The adapter `apps/client/src/backend/public_copy.rs` is the only caller of
    `pigeon_platform::clipboard::write_public_text`. That function takes any text, so the compiler does not keep a
    second caller out. The adapter writes the whole ID, without the spaces the page draws between its groups. The call
    can block, so it runs on a thread of its own, and nothing waits for it, not even the end of the app. At most one
    write runs and one waits; a newer press takes the place of the one that waits, so the last press is the last
    write. The page says "Copied" only after the write of the last press reported success, under the box that was
    pressed and only while that box shows the same ID. It never says that the ID is the right one: the person compares
    it with the ID the owner of the node gave. On Linux this process serves the copied text, so without a clipboard
    manager it is gone when the app ends.
    Paste into a secret field is allowed (SEC-08). The rule for a pasted seed: once the seed of the restore field is
    accepted, and before any node is asked, the client tries to remove it from the pasteboard with
    `pigeon_platform::pasted_secret::clear_if_still_held`: one read, a comparison with the text of the field in which
    white space does not count, and a clear only if they are equal; on Linux also for the PRIMARY selection. A text that
    is not accepted stays where it is: it may not be a seed, and clearing it would delete data of the user. The function
    reports nothing, so no text of the client says that the pasteboard was cleared. Section 5 lists what this cannot
    reach.
    The client makes this call on Linux only. On every other system it reads no pasteboard and clears none, so a pasted
    seed stays there until something else is copied. On macOS the system can ask the person before a program reads the
    pasteboard, and the client must not cause a question that the person did not start. Not built yet: the call on macOS,
    which needs `pigeon-platform` to ask the system first and to read only when the system always allows it. One value of
    `pigeon-platform` says whether the call is made, and the line under the seed field comes from the same value
    (`PastedCopy::of`). So where the call is made the page says that the app tries, and only after it accepts the seed;
    where it is not, that the app does not clear the clipboard on this system. The line stands there before a submit and
    beside every refusal, and asks the person to copy something else.
    The call is made once for each accepted submit, also for a seed that was typed by hand: the client hears no paste.
    The check of the paper copy makes the same call when the typed seed is the one of the open account, and shows the
    same line under its field and beside every answer. A seed of another account and a text that is no seed stay where
    they are.
    The function is measured on macOS ([checks](desktop-client-webview-checks.md)) and on X11 (a private X server where
    another program owned both selections). The adapter `apps/client/src/backend/pasted_seed.rs` is the only code of the
    client that names it. The adapter takes the seed as a `SecretText` by value and lends it to one call on a thread of
    its own, which nothing waits for. The text is wiped when the call returns; a seed that comes while a call of the
    same adapter runs is wiped at once and clears nothing. The restore and the check of the paper copy have one adapter
    each, made once when the app starts, so at most two calls run at the same time. A clipboard that keeps the call of the
    restore waiting does not stop the try after a match. The clear and the Copy button share no lock of the client or of
    `pigeon-platform`, so a program that keeps the read waiting does not hold up a copy.

    **Why:** the pasteboard is readable by every program of the user, and on macOS it can be synchronised to other
    devices and kept by a pasteboard manager.

    **Held by:** a render test (no copy control on a secret; the seed text carries the mark that makes it not
    selectable); for the Copy button, `the_copy_control_is_drawn_only_beside_a_node_id`,
    `the_port_takes_a_node_id_and_no_text` and `the_last_press_is_the_last_write`; for the clear of an accepted seed,
    `another_text_is_never_cleared` (`pigeon-platform`), `the_call_returns_while_the_clipboard_hangs`,
    `a_second_call_is_dropped_while_one_runs`, `the_seed_is_wiped_before_another_can_be_taken`,
    `an_accepted_seed_goes_to_the_clipboard_port_after_the_parse_and_before_the_lookup`,
    `a_refused_seed_never_reaches_the_clipboard_port` and `another_try_at_a_node_makes_no_second_clipboard_call`; for the
    line about it, `the_screen_says_that_the_app_tries_exactly_where_a_seed_reaches_the_port`,
    `the_clipboard_line_is_there_before_a_submit_and_beside_each_refusal` and
    `no_text_of_the_restore_says_that_the_clipboard_was_cleared`; for the check of the paper copy,
    `only_a_paper_copy_that_matches_reaches_the_clipboard_port`,
    `a_text_too_long_for_a_seed_reaches_neither_the_library_nor_the_clipboard_port`,
    `a_lock_during_the_check_reaches_no_clipboard_port`,
    `the_check_says_that_the_app_tries_exactly_where_a_port_is` and
    `the_check_says_what_happens_to_a_pasted_seed_at_every_step`;
    `copy_is_stopped_on_a_secret_field`, `cut_is_stopped_on_a_secret_field` and
    `copy_and_cut_are_stopped_on_the_whole_seed_screen`; no test holds that a handler gives no secret to
    `write_public_text`: the port type and the review do; a webview run for each secret field:
    type a planted secret, "Show", Select All, then Copy, Cut and a drag of the selection out of the window, after
    which the pasteboard and the drop target hold no planted text. On the seed view: Select All and Copy, after
    which the pasteboard holds no seed character. WKWebView: run by the harness, except the drag (manual step).

    **Run by hand:** the read and the clear of the real pasteboard. The gate has no X server and builds no macOS code, so
    `the_real_clipboard_loses_the_planted_text` and `the_real_clipboard_keeps_another_text` of `pigeon-platform` are
    ignored there. Whoever changes `crates/platform/src/pasted_secret.rs` or a file of its folder runs both, for each
    change, on X11 (another program owns both selections) and on a Mac. The two runs are a step of the release check: a
    release that carries such a change waits for them.

### 2.8 The Edit menu on macOS

29. **The menu bar has an Edit menu with Undo, Redo, Cut, Copy, Paste and Select All.** On macOS the paste
    shortcut reaches a text field of the webview only through that menu item, and the user needs paste for the
    recovery seed and the contact card
    ([ADR 0004 section 7](../adr/0004-crate-graph.md#7-the-image-codec-crate-pigeon-image)). The client keeps the
    default menu bar of the runtime (Window and Edit; `default_menu_bar` in `src/menubar.rs` of the copy) or builds
    one with the same Edit items. The client gives that menu bar its words, in the language of the app, also when the
    person changes the language while the app runs (`Config::with_menu_texts`, `DesktopService::set_menu_texts`). It
    gives words only: the items, their order and their shortcuts are fixed in the copy. On Linux the window has no
    menu bar: the webview handles the shortcuts itself, and rule 28 covers them. Cut and Copy exist for ordinary
    text; on a secret field and on the seed view they copy nothing (rule 28), and Undo restores no cleared secret
    (rule 15). The menu has no icon and no item that opens an inspector, another window or a file. The menu at run
    time holds the reviewed items and no other.
    Measured: AppKit added AutoFill, Start Dictation and Emoji & Symbols to the Edit menu; the copy pins the user
    defaults that take them out in the argument domain at start (`src/input_defaults.rs`), and the menu at run time
    then holds Undo, Redo, Cut, Copy, Paste and Select All only, also with a stored default that asks for
    Dictation. Writing Tools was not in the menu on this machine before or after (pinned, not observed). That was
    measured with the English title "Edit"; with a Spanish title, and after a change of the language while the app
    runs, the menu has not been read on a Mac yet.

    **Why:** without the menu a user cannot paste a seed and would type its 16 groups by hand or give up on recovery.

    **Held by:** three unit tests of the copy: the menu bar holds the reviewed items, the paste item among them, and
    no other, each with its own word (`the_menu_bar_holds_the_reviewed_rows_and_each_word_names_its_own_item`); each
    item does what its row says (`each_row_builds_the_item_of_its_own_action`); other words rename the same items and
    add none (`other_words_rename_the_same_items_and_add_none`, on Linux, where no window shows the menu). Two tests
    of the client hold the words in each language (`the_menu_bar_is_in_english_when_the_app_is`,
    `the_menu_bar_is_in_spanish_when_the_app_is`). No test runs the page's own call when the language changes. A
    manual step on macOS on the release build: read both menus of the running app in both languages, change the
    language while it runs and read them again, compare them with the reviewed list, then paste into the seed field
    and into the contact-card field.

### 2.9 Closing the window and quitting

30. **Quit stops the receive loop and closes the profile.** On quit the client stops the receive loop and awaits
    `Handle::close`, with no other call of the library before it: such a call would wait behind the command that runs.
    The close ends the re-check (rule 34) and the owner thread, zeroizes the root key and releases the
    profile lock ([ADR 0028 section 2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread),
    "Shutdown and drop order"). `tao` ends the process itself after the event loop is destroyed, so this runs before
    the loop ends and not after `launch` returns, which it never does.

    A lock closes the profile in the same way, and the account leaves the screen first. At the press the window drops
    every contact, message, draft, card and name, except the own display name, which it keeps for the unlock screen and
    does not show yet, and shows only that the app is locking (and the notice of a development build), with nothing to
    press; an answer or a message that comes later is not shown and not kept by the window. Until the account is closed
    this page never says that the app is locked. The unlock screen then shows its title, the name below and the field of
    the password, and says only what is new: that a text that was still in a message box was not kept, that it is not
    known whether a message was sent, that this device was removed, or which password to try first when it is not known
    whether a change of it was made. For the open chat the page has told the window
    whether its box is empty, and nothing else of it: no letter and no length. So the line comes also for a text that
    was only typed, and for one that had gone back into the box, which can have been changed since; the line says that a
    message shown as not sent is still in its chat. It cannot know what was typed in the last moment before the press,
    when the page had not said it yet. A text typed in a chat that the person left before is gone from that moment, and
    no line speaks of it. Of a chat that is not open the line speaks when the app could not store its text, or when the
    text had gone back into the box and its chat history was deleted since. The gate of a device whose state cannot be
    read (rule 23b) asks for the password again at the press: no request to a node runs there.

    **The name on the unlock screen.** After a lock the unlock screen shows the own display name, at most 32 characters
    of it, wherever it asks for the password, so that a person with more than one account knows which one the password
    is for. Whoever is at the locked computer can read it. The screen never shows the username, the account number or
    the colour of the account, and an account with no display name has no such line. The name is held in the memory of
    the app only. It goes when the account opens, when the folder no longer leads to the unlock screen, and when the app
    ends. After a removal of this device, and after a lock on the screens of a removed device, no name is kept, because
    the device may be in other hands. At the start of the app the unlock screen names no account: the name is in the
    encrypted profile, and the app keeps no copy of it outside. Swap and a hibernation image can hold it, as they can
    hold what the window showed. Who does not want the name on a locked screen closes the app instead.

    **A message that is not stored in the history yet.** At the press of Send the account library writes the text to
    the encrypted profile, before the app waits for anything, and only then does the field empty and the chat say that
    the message is being sent. Until then the text stays in the field. The transaction that writes the message to the
    history removes that text. So after a lock, a quit, a kill or a crash a message stands in the history with its
    state, or at the end of its chat as not sent, with a button that sends it and one that deletes it. The list of
    chats says it too. The app never sends such a message by itself, because a warning about changed keys must be seen
    when the message goes. Nothing outside the encrypted profile tells that a message was written or to whom, and
    after a quit the unlock screen says nothing about it. A quit adds at most one local write before the keys leave
    memory, and no node is asked for it. A text that was only typed, one that the app said it could not store, and one
    that went back into the field and whose chat history was deleted since, are lost. A deletion of a chat, of a
    contact or of message requests that still waited is not done: what it was to remove is still there after the
    unlock, and it can be deleted again.

    **A message written while the node was not reached since the start.** The app has no open inbox then, and nothing can
    be sent. The account library keeps the text: it becomes a message of the history that waits, also after the app was
    closed and opened, and it goes out by itself, in the order it was written, once the account is open (rule 35c). The
    client has no list of such texts. One rule in one place picks the call (`send_or_keep` in
    `apps/client/src/backend/chat/talk.rs`): with an open inbox a text is sent, and with none it is kept. The other call
    is made only when the library says that nothing was stored and that the other call is the one: an inbox opened
    meanwhile, or the inbox is gone. Each call runs once at most for one press, and after any other end the other call is
    never made, so no text is there twice. When it is not known whether a text was kept, the app reads the profile and
    makes no call again.

    A kept message goes with no press. So the library keeps none when the keys of the contact changed, because the
    warning must be seen then. It also keeps none for a person who was not accepted on this device, and none while this
    device knows of no inbox of its own. The text then stays in the profile as not sent, at the end of the chat, and the
    chat says why. No text says that a message will be sent: one that waits ends after some days. "Try again" under a
    message of the history keeps nothing: its text is in the history already.

    **What a lock and a quit wait for.** Lock and quit wait for no node. The screen of the account goes when Lock is
    pressed. The keys leave memory when the account is closed, at most 5 seconds later; until then the window says
    that it is locking. A contact that was being added is not added, unless one of its nodes had answered by then. A
    message that the account library already took for a contact is kept and goes after the next unlock, unless every
    node it can go to had refused it for good. A message still waiting its turn is kept as not sent: after a lock the
    app also says that it may not have been sent. A username that was being changed may be withdrawn with no new one
    published; the username page shows it, and the person publishes the new name. The bound of 5 seconds is the one of
    the account library. It is measured and no timer: work on this device that has started is not cut at 5 seconds,
    and [ADR 0028 section 2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread), "The
    lock bound, measured", gives the figures and what they leave out.

    The account worker of the first run does not wait for the answer of a node. When the app quits, it drops the node
    call that runs and starts no queued one, then closes the account. An account whose publication was cut is found by
    the next unlock as it is after a crash: never published, or not confirmed and ready to be sent again. A restore that
    was cut is found by the next unlock as a restore that stopped (rule 23d). A lookup of an account that was cut wrote
    nothing. The typed seed and the password go with the call that was cut. The derivation of a key from the password is
    not cut: a quit waits until it ends. "Back" on the node step of an unlocked account, and the start of the unlock
    screen after a lock, end a node check that still runs. A name lookup that the system does not end may outlive the
    account; it holds the name of the node and no secret.

    An add and an accept answer as soon as the contact is stored. The confirm (of an add) and the fetch of the profile
    come after the answer (`apps/client/src/backend/chat/adding.rs`, `requests.rs`), and the list of contacts is read
    again when they ended. An add that failed with a store or a crypto error may have stored the contact, so the client
    reads that one contact from the store before it says anything. A contact that is there was added: its chat opens,
    and the confirm and the fetch follow. One that is not there gets the text of the error. When it cannot be read, the
    text says that it is not known whether the contact was added. When the library did store the contact and only its
    answer cannot be read, the confirm and the fetch follow whatever that read says, and no text says that the contact
    was not added.
    Until the confirm and the fetch ended, a step that writes or asks a node, such as a send, a delete or a second add,
    and the arrival of new messages wait for the call that runs: up to 210 seconds for the confirm and up to 180
    seconds for the fetch, when the nodes of the contact are silent. Opening a chat, reading the list and every other
    read of the profile wait for no node. No new message is lost by the wait, because the node keeps it until the app
    took it. A bound of one request for the wait of new messages is planned for milestone M4.

    **Which nodes of a contact are asked, and when.** The library keeps the nodes of a contact's card that answered at
    the add, and makes the target of each call from the stored contact
    ([ADR 0021 section 2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules)). The
    client keeps no target and no node of a contact, makes one target for each call, and never shows or logs a node of a
    contact. The only card it holds is the one that was read last, for the add that follows. Opening the account and
    drawing the list of contacts ask no node of a contact: each call to one tells its owner that this person is there
    now. Only what still waits to be sent, a text or the reply of an accept, is sent again by itself after the open, to
    the nodes of its contact. The profile of a contact is fetched when it is added or accepted, or when its details are
    shown first, and once at most in each opening of the account; an add or an accept of the contact allows one more.
    The profile of a person whose request was accepted is asked at the own node, because no card named another one: a
    person whose profile is not there is listed by the account number. When a card changes the nodes of a contact that
    the person had already, the answer of the add says that this person is now looked for through the nodes of that
    card. When an add by username deletes the nodes of an earlier card, it says that this person is now looked for
    through the own node. No text says through which node a message goes, because a message goes to the node that a held
    permission of the contact names, and neither text says that somebody is proven or verified.

    **The app says this before the press that begins it.** The question before the add of a card says that the nodes of
    the card can see that the person connects: when, from which internet address and which account is asked for. The app
    connects to one or more of them at the press, and again, to them or to the node that the contact uses, each time it
    has to reach the contact, also by itself. The question also says that they cannot read a message, and that the card
    does not prove who made it. Reading the card and going back ask no node and store nothing. The question before the
    add of an account that a search found, and the one before the accept of a message request, have no card that names a
    node: they say that messages can go to the node that the other person uses, and that its owner sees the time and the
    internet address. No node is named on the screen: whoever made the card wrote the address, and nobody can judge a
    person by it. The relay hop of milestone M2.8 closes this for the internet address, and both texts change then.

    A confirm that failed is tried again by itself until the app is locked or closed, one contact at a time. Each
    contact waits 30 seconds after its first failure and twice as long after each later one, 16 minutes at most. After a
    failed try the client also waits four times as long as the try took, 16 minutes at most, so silent nodes hold up
    those steps for a fifth of the time at most. The first new try can follow the confirm of the add at once. Deleting
    the contact ends its tries. Nothing marks the contact meanwhile: its messages come with no name, never under a wrong
    one. After the next unlock it is a contact of an earlier run, which
    a send confirms. When a confirm proves another account, the client lets go of the account it held in memory for the
    contact.

    A lock takes no call back. A contact that was being added, when one of its nodes had answered, or a request that was
    being accepted, can be there after the unlock.

    **A change of the password and the lock.** A change that has started runs to its end, and a lock at that moment does
    not wait for its answer on screen. So the client says that the password was not changed for two answers only: the
    refusal that the account library names so, and a full queue, which took nothing. Every other error, also one that
    the client does not know, is "not confirmed": the page tells the person to try the new password first and then the
    old one. That line comes again on the unlock screen after a lock, over every form that takes a password, and stays
    until an unlock succeeds. "Done" on the notice does not take it away, a wrong password does not, and a later change
    does only when it is confirmed. A lock while a change runs has the line too. The line lives in memory only: after a
    quit or a crash the unlock says nothing, so the page of a running change already says which password to try first. A
    person who was told "not changed" by mistake would throw away the only password that opens the account.

    **Why:** a profile that stays open after the user quit keeps its key in memory and its lock held. A chat that stays
    on the screen while the account closes is read by whoever is beside the device.

    **Held by:** a wiring test that drives the quit path with a test double of the handle (no receive after quit; no
    call before `close`, which is awaited:
    `a_lock_or_a_quit_stops_the_loop_and_the_tick_and_calls_nothing_before_the_close`). For the lock,
    `the_press_leaves_nothing_of_the_account_in_the_shell`,
    `a_late_answer_or_event_changes_nothing_while_the_account_closes`,
    `while_the_account_closes_the_page_shows_nothing_of_the_chat_and_nothing_to_press`,
    `while_the_account_closes_neither_page_shows_a_chat_or_a_control`,
    `a_lock_that_ends_after_its_page_was_drawn_leads_from_the_shell_to_the_unlock` and
    `a_lock_that_ends_after_its_page_was_drawn_leads_from_a_removed_device_to_the_unlock`. For what they wait for, the
    tests of the account library in `crates/sdk/src/handle/tests/closing.rs` and
    `crates/libp2p-client/tests/it/handle/lock_bound.rs`, and for a username
    `after_a_rename_that_a_lock_cut_the_page_publishes_the_new_name_and_renames_nothing`. For a change of the password,
    `an_unknown_error_never_says_nothing_was_changed`,
    `an_answer_that_never_came_does_not_say_nothing_was_changed`, `the_unlock_line_after_a_lock`,
    `done_on_a_change_that_is_not_confirmed_keeps_the_unlock_line`,
    `only_a_confirmed_change_settles_an_earlier_doubt`, `a_lock_while_the_change_runs_is_told_to_the_unlock_screen`,
    `the_gate_after_a_lock_keeps_the_note_until_the_account_opens` and
    `in_doubt_about_the_password_every_form_says_which_one_to_try_first`. For the order of an add,
    `an_add_answers_when_the_contact_is_stored_and_waits_for_no_confirm`,
    `what_the_confirm_finds_after_the_answer_is_recorded_and_told_once`,
    `an_add_the_library_refused_asks_for_nothing_more_and_tells_nothing`,
    `a_stored_contact_whose_answer_cannot_be_read_is_confirmed_all_the_same`,
    `a_store_error_after_the_account_was_kept_is_an_add_that_ended`,
    `a_store_error_says_what_the_list_says_and_asks_for_nothing_more` and
    `a_later_confirm_that_proves_another_account_is_told_too`. For the new tries of a confirm,
    `a_confirm_that_failed_after_a_long_time_rests_four_times_as_long`,
    `a_confirm_that_fails_at_once_waits_twice_as_long_each_time_up_to_sixteen_minutes`,
    `a_new_add_of_a_contact_starts_its_waits_again` and `the_contacts_that_wait_are_tried_in_turn_one_on_a_tick`. For
    the calls to the nodes of a contact, `contacts_that_are_only_held_are_never_confirmed_by_themselves`, `the_profile_of_a_contact_is_asked_for_once_in_an_open`,
    `an_account_that_is_no_contact_and_an_account_with_no_node_ask_for_no_profile`,
    `only_new_nodes_of_a_contact_held_before_are_a_change_to_tell`,
    `the_added_card_tells_that_it_changed_the_nodes_of_a_contact_and_a_first_add_does_not` and the source rule
    `no_card_is_made_of_a_contact_and_every_contact_is_written_to_at_its_target`. Built: the copy drops every
    page when the event loop is destroyed (`handle_loop_destroyed`, held by
    `the_end_of_the_event_loop_drops_every_page`); dropping the page drops the backend
    (`dropping_the_page_releases_the_backend`), which closes its command channel and then joins the worker thread
    (`dropping_the_worker_handle_waits_until_the_thread_has_ended`,
    `the_worker_is_joined_after_its_channel_is_closed`). Measured: a root-context value reports its drop after
    `terminate:`. For the node calls of the first run, in `apps/client/tests/sdk_backend.rs`,
    `a_quit_in_the_first_dial_of_a_publication_waits_for_no_node_and_nothing_was_signed`,
    `a_quit_in_a_publication_that_kept_its_records_waits_for_no_node_and_one_send_confirms_it`,
    `a_quit_while_the_kept_records_are_sent_waits_for_no_node_and_changes_nothing`,
    `a_quit_while_an_account_is_looked_for_waits_for_no_node_and_writes_nothing`,
    `a_quit_in_the_first_dial_of_a_restore_waits_for_no_node_and_nothing_was_sent`,
    `a_quit_in_a_restore_that_was_sent_waits_for_no_node_and_the_next_run_ends_it_with_one_device`,
    `a_quit_does_not_wait_for_a_name_lookup_that_a_publication_left_behind`,
    `a_quit_does_not_wait_for_the_name_lookup_a_publication_waits_for`,
    `a_quit_does_not_wait_for_a_node_check_and_neither_does_a_drop`,
    `a_quit_while_the_name_of_a_new_account_is_published_waits_for_no_node`,
    `a_way_back_from_an_unlocked_account_ends_the_node_checks_before_it_and_no_later_one`,
    `the_password_form_after_a_lock_does_not_wait_for_a_node_check`,
    `a_new_start_and_a_way_back_do_not_cut_a_publication` and `a_command_that_still_waits_at_a_quit_does_not_run`.

    For the name on the unlock screen: `a_press_keeps_the_own_display_name_and_nothing_else_of_the_account`,
    `a_long_name_or_one_with_direction_controls_is_kept_cut_and_plain`,
    `an_account_without_a_display_name_keeps_none_and_its_username_does_not_take_the_place`, `a_removal_keeps_no_name`
    and `a_kept_name_is_in_no_debug_output` of the shell model;
    `the_name_goes_when_the_account_opens_or_the_folder_leads_elsewhere`,
    `a_look_at_the_restore_and_back_keeps_the_name` and `the_name_of_a_locked_account_is_in_no_debug_output_of_the_flow`
    of the first run; `the_name_stands_wherever_the_password_is_asked_after_a_lock_and_nowhere_else`,
    `the_name_stands_once_in_an_element_of_its_own_under_the_title` and
    `a_name_with_markup_or_direction_controls_is_drawn_as_text_and_cut` of the screen;
    `locking_from_the_user_menu_shows_the_unlock_screen_and_unlocking_goes_back_to_the_shell`,
    `a_lock_that_ends_after_its_page_was_drawn_leads_from_the_shell_to_the_unlock` and
    `a_lock_that_ends_after_its_page_was_drawn_leads_from_a_removed_device_to_the_unlock` of the window; and, on a real
    node, `an_unsent_text_leaves_no_trace_outside_the_profile`, which also looks for the name.

    For a message that is not stored in the history yet: `a_text_is_stored_before_its_send_waits_for_anything`,
    `a_send_a_second_before_a_quit_reached_the_library` and
    `a_quit_given_while_a_store_has_no_answer_is_served_at_once` of the chat runtime;
    `the_field_keeps_the_text_until_it_is_stored`,
    `a_text_that_could_not_be_stored_stays_in_the_field_and_nothing_is_sent`,
    `a_text_put_back_after_a_full_history_replaces_its_unsent_text`,
    `a_send_with_no_known_end_is_shown_from_what_the_profile_holds`,
    `a_deleted_history_leaves_no_row_that_was_not_sent`, `a_refused_message_that_is_stored_is_no_draft` and
    `of_a_chat_that_is_not_open_only_a_text_with_no_copy_in_the_profile_is_a_draft` of the shell model;
    `an_unsent_message_is_never_sent_without_a_press` of the chat runtime over seven days and of the shell model;
    `the_accounts_with_unsent_texts_are_read_before_any_node_is_asked`; and, on a real node,
    `a_message_behind_the_confirm_of_another_contact_is_not_lost_by_a_quit`,
    `a_message_behind_another_send_is_not_lost_by_a_quit` and
    `a_send_does_not_wait_behind_the_read_before_a_resend_and_a_quit_loses_no_text` (rule 35b), each also from a copy
    of the profile as a crash leaves it, and
    `a_quit_while_a_chat_waits_to_be_deleted_sends_nothing` and `an_unsent_text_leaves_no_trace_outside_the_profile`.

    For a message written while the node was not reached: the tests of `apps/client/src/backend/chat/tests/kept.rs`, one
    for each row of the rule (among them `after_any_other_end_of_one_call_the_other_call_is_never_made` and
    `two_calls_that_name_each_other_for_ever_end_after_one_round_as_not_sent`);
    `every_refusal_of_a_text_that_was_to_wait_has_its_fault` of the mapping;
    `each_reason_for_which_a_text_was_not_kept_has_its_own_words_in_both_languages` of the page; and, on a real node,
    `texts_written_while_the_node_is_away_since_the_start_wait_and_go_out_first_and_once`
    (`apps/client/tests/chat_backend/away.rs`).

31. **Closing the window quits the app, on every system.** The client has one window (rule 1). Closing it drops the
    page and ends the event loop, which is a quit under rule 30: both backends close the account they hold, and then the
    process ends. The close has no branch for one system (`handle_close_requested` in `src/app.rs` of the copy). The
    client keeps the defaults of the copy and calls none of the functions that change them
    (`Config::with_exits_when_last_window_closes`, `Config::with_close_behaviour`,
    `DesktopService::set_close_behavior`), so the app never goes on with no window. The window of a refused start ends
    the process in the same way; no account is open there. The process ends when both backends have finished. Neither
    waits for a node. The keys of an open account leave memory at most 5 seconds later; a derivation of a key that the
    account worker of the first run has started ends first (rule 30).

    **Why:** an app that goes on with no window is unlocked while the user believes it is closed: it receives, and its
    keys are in memory. A closed app holds no key in memory: its account is closed and its process has ended.

    **Held by:** `closing_the_window_drops_the_chat_backend_and_calls_nothing_after`
    (`apps/client/src/screens/shell/tests/quit.rs`), which drops the page as the close does;
    `quitting_during_a_keyed_write_ends_the_process_with_status_0_every_time` (`apps/client/tests/sdk_backend.rs`),
    which drops the real backends as the close does, finds the profile lock free and sees the process end; and the tests
    of rule 30. No test closes a real window. The three functions that change the defaults of the copy are rows of the
    ban list in `apps/client/clippy.toml` (`the_webview_block_bans_every_switch_the_client_must_not_flip`).

### 2.10 Logs

32. **Where logs go.** The client writes its log to stderr and nowhere else: it writes no log file and
    calls no system log. The `logger` feature of `dioxus` stays off (ADR 0004 section 6,
    item 5).

    Who started the client decides where stderr ends. From a terminal it is the terminal. On Linux a start from a
    desktop file hands stderr to the program that starts it (seen with `gio launch` and `kioclient`). Where the desktop
    runs its programs as services of the user, as KDE Plasma did in the measured session, `systemd` sends stderr to the
    journal of the user. The journal is kept on the disk, the programs of the user can read it, and it stays when the
    profile is deleted. So a line may name a node address and a time there, and rule 33 keeps secrets and message text
    out of it.

    **Why:** a log that the client keeps itself, or sends to the system on every start, is one more copy of what the
    person did.

    **Held by:** the root `deny.toml` bans the crates of the usual other sinks (`env_logger`, `fern`, `oslog`, `syslog`,
    `tracing-appender`), and its closed `[bans] allow` list refuses any other crate (`tracing-journald`, `log4rs`,
    `simplelog`, ...) until a reviewed edit of that file; `apps/client/clippy.toml` disallows the calls that install a
    second subscriber or a logger (`set_default`, `dispatcher::set_global_default`, `dispatcher::with_default`, `init`,
    `try_init`, `set_logger`, `set_boxed_logger`, `LogTracer::init`, `LogTracer::builder().init()`), and its file bans
    block keeps the client from creating or writing a file, so no file writer exists in its log set-up; and
    `the_subscriber_is_built_in_the_log_set_up_and_installed_in_main` (`apps/client/tests/source_rules.rs`) holds that
    no module but `apps/client/src/logging.rs` names the subscriber crate and that only `main` calls
    `set_global_default`: the root manifest forbids silencing a clippy ban, so that one call and the builder cannot be
    banned. The same holds for `tracing::subscriber::with_default`, which stays open and which only the tests of the log
    set-up use. Each sink ban has a negative control in `tools/guards`: every crate of the `deny.toml` block is planted
    and refused (`deny_refuses_each_banned_store_crate_and_log_sink`, with a clean-tree control), and every row of the
    `log sink bans` block of `apps/client/clippy.toml` fires once on its planted use
    (`every_client_log_sink_row_fires_exactly_once_on_its_planted_use`). Not built yet: a
    release-binary test that a session creates no log file.

33. **What a log line may hold.** No password, seed, key or value derived from one, no character of a typed
    secret ([ADR 0001 section 2.7.1, rule 7](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types)),
    no message text, no record bytes and no lower error text that carries any of these. The subscriber is built as
    the node and the CLI build theirs ([log hygiene of the node](logging.md)): installed with `set_global_default`,
    with no bridge from the `log` crate, behind a cap that no `RUST_LOG` value can raise. The cap holds the targets
    of `dioxus`, `wry` and `tao` at `warn`, and holds the libraries the client links through the SDK and the libp2p
    adapter at the levels of `pigeon_platform::log_caps::LOG_CAPS`, the one table the CLI and the node read too
    (`crates/cli/src/logging.rs`, `crates/node/src/logging.rs`). The client installs a panic hook that prints no message
    ([ADR 0028 section 3, item 8](../adr/0028-where-rules-and-ports-live.md#3-consequences); built:
    `startup::install_panic_hook`, held by `apps/client/tests/panic_hook.rs`).
    The line of the runtime that logged the whole request when an event failed to parse is gone: the copy logs a
    constant line and answers 400 (`an_unreadable_event_is_refused_with_constant_text_and_no_log_holds_the_typed_text`
    in `src/webview.rs`). The subscriber is built: `apps/client/src/logging.rs` holds every other target at `warn`
    and the client's own at `info`, reads no environment variable, and caps the targets of `dioxus` (each crate
    on its own), `wry` and `tao` with rows of its own, and every row of `LOG_CAPS` (libsignal, `quinn_proto`,
    `quinn_udp` and the two libp2p behaviours that warn once for every stream a peer opens).
    Measured on macOS: the system log of
    the app and the WebKit helpers at debug level, during typing, submit, Undo, "Show", Copy and Cut of a planted
    secret (each action with a passing control; the app's own lines are in the capture), held no planted
    character, its hex or the seed text, and none of a marker the page wrote with `console.log`, `console.error`
    and `console.warn`.

    **Why:** a log outlives the session and is pasted into bug reports.

    **Held by:** the tests of the subscriber in `apps/client/src/logging/tests.rs` (every level of the window
    targets in `the_filter_holds_every_window_target_at_warn` and of every row of `LOG_CAPS` in
    `the_filter_holds_every_row_of_the_shared_cap_table`); the log tests at the end of
    `apps/client/tests/chat_backend.rs`, which install the global subscriber, send and receive a planted text
    through two accounts and a node, and find in the captured log neither that text, nor a name, nor a card, nor a
    run of 64 hex digits. Typing a planted secret is held by the measurement above.

### 2.11 Revocation timing

34. **The own-list re-check runs for the whole unlocked life.** Right after unlock the client calls
    `Handle::start_own_list_recheck` once, with every network it uses and with `RecheckSettings`, and never stops it:
    the close at a lock or at a quit ends it (rule 30). The first check of each network runs at that start, and a
    message, an acceptance, a resend, a publication, withdrawal or rename of the username, a renewal of it that is
    due, and a publication of the own profile wait for it, 10 seconds at most from its start. After it the
    default interval is uniform between 15 and 45 minutes for each network, and the floor is 5 minutes ([ADR 0027 section 8, O1](../adr/0027-own-device-list-change-notice.md#8-open-points);
    `crates/sdk/src/own_recheck.rs`). Nothing runs while the profile is locked, nor on a
    removed device (rule 23b).

    **Why:** without it a device that was removed, or an account that gained a key the user did not add, is noticed
    only at the next unlock
    ([threat model section 2.6](threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed)).

    **Held by:** a wiring test with a test clock (started once after unlock, alive across a long receive, no
    call to stop it before the close); and `a_revocation_while_the_app_is_open_reaches_the_runtime`
    (`apps/client/src/backend/chat/tests/removal_while_open.rs`), which opens a real handle on the in-memory network of
    the SDK (`pigeon_sdk::test_support::OwnDeviceScene`, signed lists, a clock the test moves), starts the chat runtime
    as `start` does, moves the clock of the re-check past its longest interval and waits for the runtime to report
    `LinkState::DeviceRemoved`. The scene speaks SDK types only: its API gives a client test no seed, key, signer, send
    permit, crypto type or protocol type.

    The scene is held out of the product by four rules, and no scan of the client artifact is claimed: the module
    exists only under `cfg(test)` or the `test-support` feature of `pigeon-sdk`; the client names that feature only
    under `[dev-dependencies]` (`tools/guards` rule `sdk-test-support`, which refuses a normal edge that enables it,
    with `product-member-check` and the resolver of the workspace); `SendPermit::for_test`, which makes a permit with
    no check, stays `cfg(test)` of the SDK (the feature also compiles the `_for_test` accessors of `Profile`, among
    them `device_key_for_test` and `send_permit_for_test`, which refuses a removed device; no client test calls one);
    and `tools/dev/product-artifact-check.sh` finds no symbol of the module in `pigeon-node` and `pigeon-cli`. `just
    product` does not build `pigeon-client`, so the artifact check gives no proof about the client binary: the dev-only
    edge is the hold.

34b. **An own-device notice comes before everything, and a removal ends the session.** The first call after an unlock
    reads the state of this device and the pending notices from the profile, before a node is asked for or reached. An
    account that no node confirmed yet has no session, so its notices are read once it opens. A pending notice covers
    the whole window, and it leaves only by a stored answer or by "Decide later", which stores nothing: a line at the
    top of the window then says how many changes wait, with no control that closes it, and the notice is first again at
    the next unlock. Behind an open notice the app takes messages as usual, because an answer changes nothing in the
    account. A list that cannot be read stops the start, with a button that reads it again; only a device that was
    removed opens for reading without it, and says that there may be other changes. A change that comes while the app is
    open shows the same line, and the region of the window says once that a change waits (rule 11), and it is taken from
    the wake of `Handle::own_device_notice_wake`, which is held before the first list is read. An account that the setup
    or a repeated first send opened shows a change as that line too, and not over the window; no call between that open
    and the start of the app asks a node for the own list, so no removal comes there. A read or an answer that meets a
    full queue is asked again.

    When a read finds that this device was removed, every notice leaves the window, no answer is taken any more, and the
    client locks, over a dialog, a settings page or a send that runs. Until the account is closed no message says that
    the app sends it again. Later unlocks start no re-check, inbox, rotation or retry (rule 23b), and no try to
    open again (rule 35c).

    Every lock takes the notices off the window with the account, at once (rule 30): no line, notice or button stays
    over the page of the lock, and the next unlock shows what still waits. When a removal is found while the account
    closes, the lock that runs goes on and no second one starts. The page of the lock does not say that this device was
    removed; the unlock screen says it.

    The answers take a press 0.7 seconds after they were drawn, and each new drawing (the next change, a changed list, an
    answer that was not saved) starts that wait again on new buttons. A press that began before, and the second press
    of a double click, answer nothing. Enter does nothing on the heading, which takes the focus; Escape does nothing on a
    notice. An answer needs its own button.

    The library runs one command at a time and answers a read of the profile beside it. So the read that finds a change
    or a removal waits for no node and for no read of the inbox. An answer is a command: it ends a quiet read of the
    inbox, as every step of the person does (rule 35b), and it waits for the command that runs, which a silent node can
    make long. The notice says that the answer is being saved until it is. How long the close of the account waits is
    in rule 30.

    **Why:** a node that is down must not hide a removal, a removed device may be in other hands, and an answer is
    final, so it must belong to the change the person read.

    **Residual:** a system whose double-click time is set above 0.7 seconds can let the second press through. A lock
    by a removal drops what is only typed: a text in a message field is lost, and the unlock does not say so. A
    message whose send the lock cut leaves the window with its chat. The unlock screen says that it may not have been
    sent (rule 30). The stored chats then show it as not sent when nothing of it went out, and otherwise with the
    state of the profile and the words that the contact may not have it. On a removed device neither can be sent
    again.

    **Held by:** the tests of `apps/client/src/model/first_run/tests/notices.rs`,
    `apps/client/src/backend/notices/tests.rs` (a real profile, on the in-memory network of the SDK) and
    `apps/client/src/screens/notices/tests.rs`; `the_notices_are_read_before_the_node_step_and_before_any_dial` and
    `a_node_that_never_answers_does_not_hide_a_pending_notice` of
    `apps/client/src/backend/sdk_first_run/tests/own_changes.rs`;
    `an_unlocked_account_goes_the_way_its_read_leaves_open` of the account worker;
    `only_what_the_person_asks_for_ends_a_quiet_read_of_the_inbox` and
    `a_removal_is_told_before_the_calls_that_are_asked_after_its_read` of the notices beside it;
    `a_removal_while_open_locks_at_once_over_a_dialog_and_a_running_send`,
    `a_removal_locks_whatever_the_open_of_the_account_came_to` and
    `a_removal_during_a_lock_the_person_asked_for_locks_once_and_is_said` of the shell model;
    `no_change_that_waits_or_comes_is_on_the_page_of_the_lock`,
    `a_removal_that_the_chats_report_takes_an_open_notice_off_the_window` and
    `a_new_read_that_ends_during_the_lock_of_a_removed_device_shows_nothing` of the window; and, for the texts in both
    languages, `no_text_of_a_notice_makes_a_forbidden_claim`.

35. **`run_due_rotations` runs at the open and on every tick.** The client calls `Handle::run_due_rotations` for
    each network when the profile opens and then every `ROTATION_TICK`, 10 seconds, while it is unlocked
    ([ADR 0028 section 2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread);
    `crates/sdk/src/messenger/rotation_run/driver.rs`). The client takes the constant from the SDK and holds no
    number of its own. A call while a round waits sends nothing: a round that did not complete is tried again after
    60 s, the wait doubling up to 16 min, with no cap. While the app is open and the device is awake, the next attempt
    starts at most 16 minutes and one tick after the last one failed, later only by the call the account library is
    running at that moment; a clock set back restarts the wait. The deadline is between 1 and 48 hours after the device
    learned the removal. The old write keys end at the first attempt after it that the node accepts, so no text of the
    client promises 48 hours: a closed app, a sleeping device or a node that cannot be reached has no bound in hours.

    **The name of an own device.** On the devices page the person can give each device of the account a name, change it
    and remove it: this device, another one, and one that is out of the account. The name tells the person which device
    is which, and it proves nothing.
    - **It stays on this device.** The account library keeps it in the profile file, which is encrypted, and never
      publishes or sends it. So the other devices of the account, the contacts and the node do not learn it, and a name
      given on another device does not show here. The page and the dialog say this.
    - **It never stands without the fingerprint.** Two devices can have the same name. The row and the dialog draw one
      box (`DeviceWho` in `src/screens/shell/device_name.rs`): the name, the fingerprint of the key, whether it is this
      device, and its state. Beside a name the fingerprint has a visible label, because a name can be typed that looks
      like the fingerprint of another device. The buttons of a row are described by the fingerprint. The app has no
      removal of a device yet, and so no question before one.
    - **One rule for typed names.** The name goes through the check of an alias (`checked` in
      `src/backend/chat/naming.rs`): the account library refuses an empty text, one over 128 bytes and one with a
      control character, and the client refuses one that draws nothing. A refusal says why in the dialog, and the text
      stays in its field. A name is drawn isolated, with no direction control and in two lines at most.
    - **It is in no log and in no words of the app.** The types that hold a row have no `Debug`, or one that prints how
      many rows there are. No title, button, label or status region holds a name. The key of the device does not reach
      the page: a number that only this run knows stands for it. The page is drawn from memory: the names stay there
      until the devices are read again or the app locks.

    Held by `a_type_that_holds_a_device_name_prints_no_name`,
    `the_page_and_the_dialog_say_that_nobody_else_sees_the_name`,
    `two_devices_with_the_same_name_are_told_apart_in_the_list_and_in_the_dialog`,
    `a_name_that_looks_like_a_fingerprint_stands_over_the_labelled_fingerprint_of_its_device`,
    `the_row_and_the_dialog_draw_a_name_isolated_with_no_direction_control`,
    `a_name_stands_only_in_its_own_element_and_in_the_field`,
    `a_text_that_is_no_name_is_refused_before_the_account_is_asked` and, on a real node,
    `a_name_of_this_device_is_set_read_after_a_restart_changed_and_removed`.

    **Where a wait is shown.** While `Handle::rotation_status` holds an entry, one text stands above the list of the
    devices page and says why the removal of a device is not finished. No other page, no notice, no mark and no
    notification says it, and the text gives no time, no count and no network. The page gets the causes with the
    devices when it opens; then the tick reads them after each round and tells the page while something waits, and
    once more when nothing does, so the text goes away by itself. With several entries the page shows the first of
    this order: the node refused the new key, this device could not read or save its data, the node was not reached or
    was full, the contacts were not told. The last of these is not about a removal: a removal is finished when the node
    took the new key. `removal_wait` (`apps/client/src/backend/mapping.rs`) names every cause of the library, so a new
    one does not compile. No text says that something is safe or done at once, that the removed device cannot read
    messages, or that it can no longer leave any. A page with no such text is no proof that a removed
    device is out. The library lists a rotation only after an attempt of it failed, and keeps the list in memory. So
    nothing is shown from the moment this device learned the removal until the first attempt after the deadline failed,
    and after an unlock until the first attempt of that run ended, although the old write key can still work in that
    time. A read of the causes that fails on the tick changes nothing on the page; the next tick reads them again. When
    it fails as the page opens, the page says that the devices could not be read.

    **Why:** the rotation of the write keys after a revocation has a deadline, and the owned handle runs no loop for
    it: the two rotation drivers of `Messenger` are not commands of `Handle` (ADR 0028 section 2.9), so the front
    end makes the call on its tick.

    **Held by:** a wiring test with a test clock (one call at the open, one for each tick, none after lock), and the
    tests of `crates/sdk/src/messenger/rotation_run/tests/pacing.rs` for the retry. For what is shown:
    `each_round_tells_why_a_removal_waits_and_once_more_when_nothing_waits` of the runtime,
    `each_cause_of_a_rotation_that_waits_is_why_the_removal_is_not_finished` of the mapping,
    `of_several_causes_the_first_of_the_order_is_shown_wherever_it_stands` of the shell model, and
    `each_cause_of_a_removal_that_waits_has_its_signed_words_in_both_languages`,
    `no_other_page_says_that_a_removal_waits` and
    `no_text_of_the_page_gives_a_time_or_says_what_a_removed_device_cannot_read` of the page.

35a. **What waits for a contact goes out again by itself, slowly, and never before the inbox was read.** At the
    open and then every 10 seconds the client may send again what waits for one contact, whoever wrote it and in
    whichever run (`apps/client/src/backend/chat/retry.rs`):

    - The contacts come from `Handle::contacts_to_send`, read at the open and after each message that was read. A
      send marks its own contact.
    - Before each try the client reads the inbox until it is empty and the node answered the read of the mailbox, and
      reads nothing else until the try is over. With a mailbox that failed, or that gave no answer yet, there is no
      try. An inbox that still gives messages after 10 seconds is left for the next tick. When the SDK leaves copies
      alone because something new came into the mailbox meanwhile, the client reads the inbox to empty and tries once
      more, and only once: after that the contact waits as below.
    - One tick tries one contact, in the order of the account bytes, never by name or by last message.
    - A contact stays due until the SDK says that nothing is left for it, or until it is deleted. An error never
      takes it out. The next try follows the time in the report of the SDK, and comes after 16 minutes at the
      latest, also when the report names no time to come. A new send, a message of the contact, a verification or a
      new confirmation of its key ends that wait.
    - After each try, one that failed too, the client reads the trust in the contact from the profile. It also reads it
      with the list of chats, with each page of a chat and after a comparison of the number. When the keys of the
      contact changed, a text that is not sealed yet shows as paused, and for a verified contact a sealed one too. The
      newest paused message of a chat says that the number is to be compared first. No text says that a paused message
      goes out by itself, or that it was not sent.
    - A device that was removed from its account tries nothing any more. The retries start with the inbox, and an
      account that is open for reading only (rule 23b) has neither an inbox nor a node: it reads no list of what waits.

    **Why:** a copy can end by its age alone. A client that tried first and read later would tell the user that a
    message was lost while the confirmation of it lay in the mailbox. The order and the pace keep a try from
    telling the node who matters most to the user; what the node still learns is in
    [threat model section 2.1](threat-model.md#21-network-and-node-attackers).

    **Held by:** the tests of `retry.rs` on a double of the account (among them
    `no_resend_runs_before_the_inbox_was_read_to_empty`, `no_resend_runs_while_the_mailbox_cannot_be_read`,
    `no_resend_runs_while_the_mailbox_is_silent`, `an_account_with_no_node_lists_reads_and_sends_nothing`,
    `a_tick_tries_no_more_contacts_than_the_limit_in_account_order`,
    `a_contact_whose_sending_is_paused_is_not_looked_up_on_every_tick` and
    `the_trust_in_a_contact_is_read_after_every_resend_one_that_failed_too`),
    `changed_keys_pause_the_copies_that_the_library_holds_back` of `delivery.rs`, and on a real node
    `a_message_queued_offline_goes_out_after_a_reopen_with_no_new_message` and
    `an_acknowledgement_waiting_in_the_mailbox_wins_over_the_retry_after_a_long_close`
    (`apps/client/tests/chat_backend.rs`).

35b. **A step of the person does not move the reads of the inbox.** A step ends the wait for a new message, so it is
    answered at once (`apps/client/src/backend/chat/inbox.rs`). The next read still starts when the wait would have
    ended, two seconds after the last read was asked for, and so does the one after it. A read that had to wait for
    other work of the account library can end later than that: then the next one starts at the end of the two-second
    window in which the step came. The inbox loop never has two of its own reads in a row ended by a step: a step waits
    for the read after an ended one, two seconds at most, so the inbox is read however fast the steps come.

    The read before a retry (rule 35a) keeps to the same clock. A step ends that read too, at whatever time, also when
    the step before it ended another read, and a step that runs already ends it as soon as it has to wait. So a step
    does not wait for the answer to that read. It still waits while the client confirms to the node a message that the
    read brought, and while something is sent again. After an ended read nothing is sent again in that turn, and the
    contact has its next turn as usual. The next read starts at the end of a two-second window, counted from the start
    of the read that was ended, and the inbox loop has it before the next retry when it waits for one. A message that
    an ended read had is kept and comes with the next one. Key rotations, the renewal of the username and a new try to
    confirm a contact do not wait for this clock.

    **Why:** the own node sees the time of every read. A read that followed each step would tell it when the person is
    at the device, also for a step that asks no node, such as opening a chat. The price is that a message that lands
    shortly after a step waits up to two seconds. A step during the read before a retry, or one that runs already when
    that read begins, puts the retry off to the next turn, ten seconds later as a rule, at a silent node and at a slow
    one. The read of a chat that the app makes by itself after a message came counts as a step here. Steps that come
    faster than the node answers put the retries off for as long as they go on, with no upper limit. The contact stays
    due meanwhile, and the first turn that no step ends tries it. When the read that a step ended had lasted longer
    than two seconds, the time of the next read tells the node in which window of two seconds the step came, and never
    its moment. A request that waits for the end of a read goes out at the step, though, and can show it. What else the
    node can still see is in [threat model section 2.1](threat-model.md#21-network-and-node-attackers).

    **Held by:** tests on a paused clock that compare the times of all reads with and without steps
    (`no_command_moves_a_read_of_the_inbox`, `no_command_moves_the_read_before_a_retry` and
    `the_read_after_one_that_a_command_ended_starts_at_the_end_of_a_window`),
    `a_command_ends_the_read_before_a_resend_and_the_contact_stays_due` and
    `the_loop_reads_after_each_long_pass_that_a_command_ended_and_tells_of_a_silent_node`, all in
    `apps/client/src/backend/chat/account/tests/person.rs`;
    `a_command_that_ends_the_read_before_a_resend_shortens_no_pause` and
    `a_pass_after_one_that_a_command_ended_waits_for_no_loop_that_pauses_or_is_over` of `outage.rs` beside it; and, at
    a real node that takes a connection and never answers,
    `a_send_does_not_wait_behind_the_read_before_a_resend_and_a_quit_loses_no_text`
    (`apps/client/tests/chat_backend/unstored.rs`).

35c. **An account whose node is away is opened again by itself, and shows what it keeps meanwhile.** The app reads the
    own name, the contacts, the chats and the message requests from the profile before it asks any node. Then it asks
    the own node for its id, on a connection that names no account, and only a node that proves the saved id is asked to
    open the inbox (`apps/client/src/backend/chat/open.rs`). Once the account is open the message requests are read
    again. When the node does not answer, the client asks again after 1 second, then after pauses twice as long, 30
    seconds at most (`BACKOFF_MAX` of `apps/client/src/backend/chat/timing.rs`), until the account is open, it is locked
    or the app is closed. "Try again" asks at once. Only silence and another node at the address keep the tries going.
    Any other answer ends them, to a try or to a press: a refusal, an address that cannot be used, an internal error of
    the node and a full queue of the library included. Then only the person asks again.

    **Why:** an app that shows an empty list while its node is away looks as if every chat was lost. The library runs
    one command at a time, and the opening of an inbox lasts until a silent node times out: asked first, on a connection
    of its own, such a node holds up no command. What waits for a contact goes out only once the inbox is
    open, in the order of rule 35a. A message can be written meanwhile, and waits (rule 30).

    **Held by:** the tests of `apps/client/src/backend/chat/account/tests/reopen.rs` on a paused clock (among them
    `a_node_that_is_away_is_asked_after_growing_pauses_that_have_an_upper_bound`), for the message requests
    `the_stored_requests_show_with_the_node_away_and_are_read_once_more_after_the_open` and
    `the_message_requests_show_with_the_node_away_and_are_read_once_more_when_it_is_back`, and on a real node
    `an_app_opened_while_its_node_is_away_shows_what_it_keeps_and_comes_back_by_itself`
    (`apps/client/tests/chat_backend/away.rs`).

35d. **The bar says what the node hands over, and never why it holds something back.** An open account has one of five
    states (`LinkState`, `apps/client/src/port/chat.rs`): connected; partly, when the last read of the mailbox worked
    and the last read of the queue for first messages did not; the node cannot be reached, when the mailbox cannot be
    read; this device was removed; and closed. The app asks the library what the last reads came to, and asks the node
    nothing for it. In the partly state it reads on with no pause and sends what waits, and a notice says that some
    messages cannot arrive now. Neither text gives a reason, and the state holds none. A source counts as one that failed
    when the library ends its read with an error, about 30 seconds after a request that got no answer. A read can wait
    for the other source or for other work of the app, so it can take a few minutes until the bar says it. While no read
    ends with an answer or with such an error, a source that gave no answer for 240 seconds counts as failed. Until then
    the state stays what it was, and the first answer that reaches the app takes it back. The end of a window of the app
    (2 seconds) is not an answer. The time in which the computer slept counts too. So after a sleep, after long work of
    the app or on a very slow line, the bar can say that a working node cannot be reached, until the next answer. While
    the node cannot be reached, the app waits up to 30 seconds before it asks again, but never while an answer is still
    on its way. Only the reads of the own node count: a message that waits because no node of its sender gives the
    device list of the sender changes neither the state nor the time of the next read.

    The app takes over what the library says when a read of the inbox loop ends with a message, an answer or a failure
    of the mailbox, and when a wait for a new message has lasted its two seconds. A wait that a step of the person ends
    (rule 35b) tells nothing, nor does the read after it when that one has no end within two seconds, nor the read
    before a retry. So a bar that says connected or partly keeps that state at a silent node for as long as steps end
    each of these waits, also past the 240 seconds, with no upper limit. The first wait that no step ends tells it.

    **Why:** a person who is told "connected" does not know that nobody new can write to them, and one who is told that
    the node cannot be reached looks for a fault of the network. A refusal of the queue does not prove that the node
    does not have the account, so no text says so.

    **Held by:** `every_pair_of_the_two_sources_gives_one_state_and_the_mailbox_decides_first`
    (`apps/client/src/backend/chat/inbox/sources/tests.rs`), the tests of
    `apps/client/src/backend/chat/account/tests/partly.rs`, one for each way a read ends, those of `silent.rs` beside it
    for a node that gives no answer, those of `held.rs` for a message that waits for a list, those of `outage.rs` for
    the reads while the node cannot be reached,
    `the_words_of_a_node_that_hands_over_only_a_part_give_no_reason_in_both_languages`
    (`apps/client/src/text/tests/spanish.rs`), `a_silence_is_told_after_four_of_the_longest_reads_of_the_library`
    (`apps/client/src/backend/chat/timing.rs`) for the 240 seconds, and on a real node
    `a_node_that_takes_the_connection_and_answers_nothing_is_told_in_less_than_70_seconds`
    (`apps/client/tests/chat_backend/away.rs`) and, beside it,
    `after_an_outage_an_app_on_a_slow_line_is_connected_again_and_receives_in_less_than_a_minute`.

35e. **An own message can be sent again only when no device of the contact is known to have it.** "Try again" stands
    under a message that the app gave up with no confirmation: nobody confirmed either of its rounds, it waited too
    long, every node refused it, every device it was for left the account of the contact, the account of the contact is
    closed, or the contact or the text is gone. A node can have had a copy, so its line is "No confirmation so far. This
    person may have it.", with the reason below it when it is known (for example "It waited too long."), and then that
    it may arrive twice. The line is quiet only when the wait for an answer to a message request is over
    (`Failed(Unanswered)`). It is a warning in every other case, also when a message to a contact who never accepted
    this account waited too long, because the message may be lost. "This message couldn’t be sent." stands only under a
    message that no node can have had, which is one that was never sealed when this device was removed from its account
    or when the use of its network ended on this device. The list of chats then says "Couldn’t send", and for a message
    that a node can have had "No confirmation so far". No other state has the button: not one that waits, is paused, was
    sent, went out in part or is not known. A device that was removed from its account offers none (rule 23b).

    A second send is a new message for the library, so both stand in the chat. When a later own message of the chat, or
    one below it that was not sent, has the same text, the older one says that the same text is in a message below, and
    has no button. The client reads that from the messages themselves and stores nothing for it, so it is the same after a
    restart. A message that was not sent may have gone out after all when its deletion finds it gone, when the text that
    takes its place from the message box finds it gone, or when its send ended with no answer that says whether it went
    out. Then no message of the chat offers a second send until the newest page was read again.

    While no message of the contact was stored since it was added, the newest message that waits also says that only a few
    messages can go out until this person answers. That is the rule for every message that waits and not the cause of this
    one, which the client does not know: a node that is away and a queue with no room look the same.

    **Why:** the sender sees the same for a message that was deleted, refused, never read or lost, and a text that named
    one of them would be a guess, or would tell what the other person did.

    **Residual:** a second send can reach a person who has the first one already, and then the text stands twice there.
    A second send can itself end with no answer that says whether it went out. While the app runs, its row stays below and
    the older message has no button. When that copy was not stored, a restart takes the row away, and the older message
    offers "Try again" once more although the copy may have gone out: the person can get the text twice.
    When the person deleted the chat or the request, the new message arrives only after the wait of a new seal (ADR 0021
    section 2.6.2).

    **Held by:** the tests of `apps/client/src/model/shell/tests/second_send.rs`, one for each row of the rule,
    `only_a_message_no_device_is_known_to_have_is_sent_again` (`apps/client/src/model/shell/tests/delivery.rs`),
    `a_message_sent_again_offers_no_button_after_a_restart_either` (`apps/client/src/model/shell/tests/unsent.rs`),
    `a_removed_device_says_that_a_text_is_below_and_offers_no_second_send` (`apps/client/src/model/removed/tests.rs`),
    `only_a_message_no_node_can_have_had_is_called_not_delivered` and
    `every_way_to_not_delivered_is_one_where_no_copy_left` (`apps/client/src/backend/chat/delivery/tests.rs`),
    `a_message_that_was_not_sent_and_one_in_doubt_stand_apart_in_the_list`,
    `a_message_that_was_not_sent_and_one_in_doubt_stand_apart_in_the_chat`,
    `the_line_of_an_answer_that_did_not_come_blames_nobody` and
    `a_message_nobody_confirmed_may_arrive_twice_only_where_it_can_be_sent_again`
    (`apps/client/src/text/tests/delivery.rs`), the tests of `apps/client/src/screens/shell/tests/second_send.rs`, and on a
    real node `a_message_nobody_answered_twice_reaches_the_person_after_try_again`
    (`apps/client/tests/chat_backend/unanswered.rs`).

### 2.12 No switch weakens protection

36. **Nothing outside the code changes the tier, the capture protection or the seed display.** No start
    argument, environment variable, Cargo feature, settings key, build profile or user default of the operating
    system:

    - selects or lowers the key-protection tier. The tier follows the rules of
      [ADR 0008 section 2.3](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware) and
      [section 2.9](../adr/0008-keystore-second-factor.md#29-unlock-modes-header-and-aad-no-silent-downgrade), and
      moves down only by an explicit choice of the user on screen. A macOS build without an Apple-issued signature has
      no T1 store and is T2 from the start: that is the state of the signature of the program, which the system checks
      on the running code (`check_own_signature` of `crates/macos/src/sys/signature.rs`, no argument), not a switch;
    - switches screen-capture protection off. It is on for the whole window, always (SEC-35). Built: the client's
      window is built with `with_content_protection(true)` (`window()` in `apps/client/src/app.rs`, held by
      `the_window_is_kept_out_of_screen_captures_and_has_the_title_of_the_app` and
      `the_launch_configuration_opens_that_window`), and the client bans `Window::set_content_protection`. On macOS
      this is window sharing type "none"; on Linux `tao` does nothing (no API keeps a window out of a capture).
      Measured on macOS 27.3 (2026-12-22, an app bundle with an ad-hoc signature): with the seed shown, and with a
      password field revealed, `screencapture` of the window gives no picture, and a picture of the whole screen holds
      nothing of the window; the same commands on a window of another program give its picture. Screen
      sharing, screen recording and other capture programs were not tried. It covers pictures only, not what the
      system hands to assistive programs (section 5.1);
    - changes how the seed is shown: once, with no copy, export or second display
      ([ADR 0001 section 2.5](../adr/0001-seed-and-identity-derivation.md#25-only-a-validated-seed-carries-seed-bytes)).

    The start arguments are a closed list, empty or `--profile-dir <path>`, and any other argument stops the start
    with no window (rule 22). This matters on macOS: AppKit reads pairs of the form `-Key value` on the command line
    as user defaults that win over the stored ones, so an argument the client's parser lets through can change the
    behaviour of AppKit and of the webview without passing any code of the client. The refusal runs before any call of
    AppKit, and it opens no window of its own for the same reason. A start with no argument reads `XDG_DATA_HOME` and
    `HOME` on Linux to find the default folder, inside `pigeon-platform`; another value opens another folder, which is
    judged the same way, and lowers none of the protections above.
    Two classes of switch do not pass the client's parser at all: the stored user defaults of the app, which any
    program of the user can write (threat model section 2.3), and environment variables that a library reads by
    itself. `wry`, `tao` and `muda` read none. The copy reads one on macOS, `MallocScribble`, and only the exact value
    `1` lets the start go on (`scribble_freed_memory`, section 5.1); the reads of `DIOXUS_ALWAYS_ON_TOP`,
    `DIOXUS_APP_TITLE` and `DIOXUS_SESSION_CACHE_DIR` are removed with the window-state file
    (`no_file_reads_the_environment_but_the_listed_platform_checks` in `src/source_rules.rs`). Measured stored defaults on
    the bundled harness: `WebKitDeveloperExtras` leaves the inspector off; `NSQuitAlwaysKeepsWindows` and the Edit
    menu defaults are overridden by the copy's pins in the argument domain (`src/input_defaults.rs`, rules 26
    and 29).
    On Linux the web process of WebKitGTK, which lays out the text of other people, runs in the sandbox of WebKitGTK.
    The GTK 3 build of the library leaves the sandbox off, so the client starts itself again with
    `WEBKIT_FORCE_SANDBOX=1` before the first window (`src/webkit_env.rs` of the copy), and the copy makes no window
    without it. Measured with WebKitGTK 2.54.4 on X11 and on Wayland. Before the change the web process shared every
    namespace of the client and had no filter of system calls. With it the process has its own user, file, process and
    network namespaces, a filter of system calls and no way to gain a right, and it does not see the data folder of
    the client. What the sandbox leaves open: the network process of WebKitGTK runs outside it; on X11 the web process
    reaches the X server; and it reads the installed programs' libraries, the fonts and `/etc`.
    Where the system forbids user namespaces, the client finds it before it opens the profile folder, says so in a
    plain window with no webview and on stderr, and ends. It never runs without the sandbox. The look runs `bwrap`
    with the arguments of the trial run of WebKitGTK and asks whether `xdg-dbus-proxy` is there
    (`src/webkit_sandbox.rs` of the copy); it also refuses inside a Flatpak, where the sandbox is built in another way.
    It comes before the folder is chosen, so a refused start makes no folder.
    The same start sets `WEBKIT_DISABLE_DMABUF_RENDERER` on a Wayland session with a graphics device. The copy does
    not choose the window system: on Wayland the window is a Wayland window, whose keys and pixels the other programs
    of the session do not get. Those libraries read variables of their own, and the guard below sees only
    `apps/client`. These switches of WebKitGTK and GTK, which weaken the sandbox, load code into it, hand out the page or
    open an inspector, stop the start, on every system, as `SSLKEYLOGFILE` does: `WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS`,
    `WEBKIT_INSPECTOR_SERVER`, `WEBKIT_INSPECTOR_HTTP_SERVER`, `WEBKIT_A11Y_BUS_ADDRESS`, `AT_SPI_BUS_ADDRESS`,
    `WEBKIT_INJECTED_BUNDLE_PATH`, `WEBKIT_ENABLE_DEBUG_PERMISSIONS_IN_SANDBOX`, `SNAP_REVISION` and `GTK_DEBUG`
    (`apps/client/src/webview_env.rs`, in `startup::secure_process`; the error names the variable, never its
    value).

    **Why:** a switch that exists will be set, by a user who follows bad advice or by malware that edits a launcher.

    **Held by:** a wiring test over the closed lists of start arguments and settings keys; a release-binary test that
    starts the binary with one extra `-AnyKey value` pair and gets the typed error and no window; the source rule
    `the_client_reads_the_environment_only_in_its_start_up_guard`: `apps/client` reads the environment only in
    `startup.rs`, the webview switches and the three locale variables of rule 21; the log filter reads none; a
    release-binary test that the Cargo features of `pigeon-client` are the reviewed list.

37. **The app declares no entry point for other programs.** The packaged app declares no URL scheme, no document
    type, no service and no user activity type, and the client installs no custom event handler (rule 5). `tao`
    delivers the addresses the system asks an app to open as the event `Opened`
    (`src/platform_impl/macos/app_delegate.rs`); the event loop of the copy has no arm for it (`src/launch.rs`), so
    it is dropped, and only a custom event handler would receive it.
    The fields of `Info.plist` (`apps/client/macos/Info.plist`) are a closed list of 15: `CFBundleName`,
    `CFBundleDisplayName`, `CFBundleExecutable`, `CFBundleIdentifier`, `CFBundlePackageType`,
    `CFBundleInfoDictionaryVersion`, `CFBundleShortVersionString`, `CFBundleVersion`, `CFBundleIconFile`,
    `CFBundleDevelopmentRegion` (English), `CFBundleLocalizations` (English, Spanish), `LSApplicationCategoryType`,
    `LSMinimumSystemVersion`, `NSHighResolutionCapable` and `NSLocalNetworkUsageDescription`. The last one is the only
    permission text, in English and Spanish: macOS asks when the app connects to a node on the local network. Four
    absences have a reason beyond this rule:

    - `LSEnvironment`: a file would set variables of the process (rule 36);
    - `NSAppTransportSecurity`: the page loads nothing from the network (rule 2), so there is nothing to except;
    - `LSMultipleInstancesProhibited`: it would stop the second instance on a second profile (rule 22);
    - `NSSupportsAutomaticTermination` and `NSSupportsSuddenTermination`: macOS could end the process before the profile
      is closed (rule 30).

    The window title is one message of the client that takes no value, so it holds no name and no message text. The
    client posts no system notification (section 5.2, entry 22).

    **Why:** a declared scheme, document type or service lets another program or a web page start the app with data
    of its choice; a title or a notification is read by other programs and shown on a locked screen.

    **Held by:** a release-binary test on the packaged app: its `Info.plist` has the fields of the list and no other, so
    no `CFBundleURLTypes`, `CFBundleDocumentTypes`, `UTExportedTypeDeclarations`, `UTImportedTypeDeclarations`,
    `NSServices` or `NSUserActivityTypes` key (`docs/dev.md`, "Bundle and signature"); a test that reads the file for
    the two keys of rule 30 (built: `macos_never_ends_the_app_without_its_ordered_close`); the guard rule of rule 5 (no custom event
    handler); a test that the window title is a message that takes no value (built:
    `the_window_title_takes_no_value`) and a wiring test on the launch configuration (built:
    `the_launch_configuration_opens_that_window`).

## 3. Screen rules

Every screen of the client meets all of these:

1. The state lives in a plain Rust model type. The view only renders it and holds no logic.
2. Each control has one wiring test that calls the same handler as the click.
3. Each state of the model has one render test
   ([ADR 0007 section 2.4](../adr/0007-dioxus-end-to-end-testing.md#24-components-with-logic)).
4. Untrusted text is escaped (rules 10 to 13).
5. A secret is entered only through the secret fields (rules 14 to 16).
6. `apps/client` has no platform `cfg`.
7. Every control that is not built shows the
   [not-built-yet marker](../../design/client/nest/README.md#the-not-built-yet-marker) and does nothing.
8. A security control is built, or the flow that needs it refuses. A marker never stands in for one.
9. Nothing secret or internal is on screen or in a log: no key material, record bytes, seed, password or lower
   error text.
10. A dialog holds the screen. While it is open, everything behind it is inert (the `inert` attribute on the layer
    behind), the focus enters the dialog on its safe action, or on the one field it asks for, Tab reaches nothing behind
    it, Escape takes the safe answer through the key listener of the dialog (`components/dialog.rs`), and the focus goes
    back to the control that opened it, which is drawn again as a new element. Tab after the last control leaves the
    page for one press, as it does in a browser: no control of the client has the focus then, a key does nothing, Escape
    neither, and the next Tab is in the dialog again. The screen that asks for a group of the seed has no button that
    opens its question: there the element that hears Escape takes the focus back, and what was typed stays in the field.
    When a press in a dialog, or the answer to it, turns a control of the dialog off or takes it away, the title of the
    dialog takes the focus as a new element, so Escape is still heard; Enter and Space do nothing on the title. A screen
    reader reads the title then, beside the line of the status region if the dialog has one (rule 11). No title holds a
    name. A dialog that is about one account is described by the box that says who it is (`aria-describedby`, rule 13):
    a screen reader reads that box when the focus enters the dialog, the words of the app and the account number first
    and the name after them. Nothing that a contact, a stranger or a node sends starts it, except the answer to a press
    of the person. The title of an open dialog takes the focus in the same way when a notice of a change that lay over it
    leaves (`a_dialog_under_a_notice_takes_the_focus_each_time_the_notice_leaves`). The restore card of the first run is
    no dialog: each of its steps and the last screen of a restored account give the focus to their title, and the step
    with no account to "Check the seed", and the screen of a new folder to "Back"
    (`each_step_of_the_restore_gives_the_focus_to_its_title`,
    `each_state_of_the_restore_itself_gives_the_focus_to_its_title`).
    A button asks for the focus only while it is on: a button that opened a dialog and is off when the dialog
    closes gets the focus when it is on again. When the confirmed action takes that button away, no control has the
    focus and the next Tab enters the page. A dialog that opens on an answer of the node, with no press at that moment,
    has the focus on the control that only closes it, so an Enter meant for something else sends and deletes nothing.
    An Enter key that is held down acts once: the page script of the copy (`NO_HELD_ENTER_SCRIPT` in `src/webview.rs`)
    drops its repeats everywhere but in a field of several lines, so one press that moves the focus into the message
    box, or into a field of any other form, never submits that form. Seen on WebKitGTK 2.54.4 with real keys; not yet
    seen on WKWebView or on Wayland. The script goes by what the engine calls a repeat.
    On X11 the first event of a key that was pressed in another window is not called one, so an Enter that is still held
    when this window gets the keyboard can submit the form, or press the control, that has the focus. That happens once
    for each change of window; the page cannot tell it from an own press, and a rule that waited would drop own presses
    too.
    The page script moves the focus (`src/ts/native.ts` and `src/js/native.js` in `vendor/dioxus-interpreter-js`): after
    each batch of changes it gives the focus once to an element that newly has `autofocus` and is not inert. The rule
    does not rest on the engine, because WebKitGTK obeys `autofocus` once in the life of a page. The step sends nothing
    to the process and reads no value of a field. It does not take the focus from a field in use, except when a dialog
    opens over it. A control that destroys something never has `autofocus`. Seen on WebKitGTK 2.54.4 and 2.50.6; not yet
    seen on WKWebView. When no element asks, and the control that had the focus left the page with that batch, the
    script gives the focus to the element that this control names, unless it is inert; "Got it" of rule 11 names one,
    and so do the message box, its Send button, "Try again" and "Delete message" of a chat: they name the message box of
    the same opening of that chat. While the box holds a text, or can hold one, the element around it is named instead,
    where Enter does nothing. A text that was put back into the box never gets the focus by itself, because an engine
    selects it whole and the next key replaces it. This was looked at with real keys on WebKitGTK under X11, and not yet
    on WKWebView, on Wayland or with a screen reader. The shell model refuses a message, a retry and a change of chat
    while a dialog is open, so the rule does not rest on the page alone (SEC-31). A dialog that waits for a call it
    cannot take back, such as an add or the accept of a request, cannot be closed. It then has "Lock Pigeon Swarm" as
    the first control of its foot, for the user menu behind it is inert
    (`a_dialog_that_cannot_be_closed_has_a_way_to_lock_and_no_other_dialog_has`). The press closes the dialog, and what
    was typed goes (rule 30).
11. The conversation has one status region (`role="status"`, without `aria-live`), beside the list of messages and
    never around it. It takes no focus and holds no control. It holds nothing, or one of three messages of the client
    that take no value: two after a press on "Show more of it", one after a received message is drawn in the open
    chat. So a contact cannot choose a word that is read aloud. A received message is announced at most once in
    30 seconds; the ones that come in that time are announced once, at its end. A message request that arrives, another
    chat, the opening of a chat, an older page, an own message and a delivery state announce nothing. The conversation
    announces nothing while a dialog is open, and a wait ends with the chat, the lock and the quit
    (`a_hundred_messages_in_thirty_seconds_are_announced_twice_at_most`, `a_wait_ends_with_the_chat`).

    The add dialog, the dialog of an alias, the dialog of the name of an own device, the questions about the accept and
    the deletion of a message request, the questions about the deletion of a contact and of a history, and the page of
    the own username have the region in place of the conversation or of the panel of a request
    (`apps/client/src/components/doing.rs`), because a dialog makes the page behind it inert and nothing there is heard.
    The shell never has more than one region in the page, except for the boxes of a whole node ID below. The region of
    the window, also below, lies outside the shell. The region of these dialogs and of that page holds nothing, or,
    while the call that the person started there runs, the words for it: that the contact is being added, that the alias
    is being saved, that the name of the device is being saved, that the request is being accepted, that the history is
    being deleted, or that the change of the username is being sent. Two cards of the first run have the region too. The
    card of a restore, from the seed field on, says that the node is asked, and never the account number or the answer.
    The card of the names says that the names are being saved, and never a name. These are constant messages of the
    client. They take no value, so the region reads no name, alias, device name or username aloud, and they never say
    that the call worked. Nothing that a contact, a stranger or a node sends starts them. They are written once for each
    press and go with the answer; a page that is opened again while its call still runs may say them again. A question
    about one account says one more constant message there, after a press that was held (rule 13): that another account
    with a name like this one just appeared. The press writes it, at most once for each opening of the question, and not
    the contact whose name came. The deletion of a contact and of a request say nothing else in their region. That a
    history was deleted is a line on the page, outside the region.

    The panel of a message request has the region in the same way, unless the add dialog or the question about its
    accept lies over it. It holds nothing, or, after the account library answered that the number the person just typed
    matches, one constant message that says that the numbers match. It never says who the sender is, and it holds no
    name, no account number and no part of the safety number. Only that answer writes it: not a stored state, a list
    that is read again or a request that arrives. The next press of the person ends it, and an answer that comes while a
    dialog or the settings lie over the panel is not read aloud: the panel shows it. A number that does not match is
    shown and not read aloud, and "Accept" stays off.

    Each box of a whole node ID on the Nodes page and in its question has a region of its own: the line under the box
    (`apps/client/src/components/code_box.rs`). It holds nothing, or, after a press on the Copy button of that box, one
    of two constant messages: that the ID was copied, or that it was not and how to copy it with the keyboard. The box
    takes the answer and no text, so no ID, no name and nothing that a node sends is read aloud by it. At most one box
    holds a message, the one that was pressed last, and the next press ends it. Apart from the region of the window, a
    page with such a box has no region of another kind. The node step of the first run has the same box.

    The check of the paper copy has no region (`apps/client/src/screens/shell/security.rs`): its answer is read where
    the focus lands. After a match the title takes the focus. After every other answer the new seed field takes it,
    empty and masked, and the notice of the answer is its description, so the person hears what happened and can type
    again at once. Only the answer to a press of the person writes that notice, and the one value it can hold is the
    numbers of the groups whose check letter does not fit in the text the person typed. Not measured: what each screen
    reader says of a description. One that reads none says the label of an empty field, which is never the answer of a
    match.

    The ask to a node whether it has the account has no region (`apps/client/src/screens/account_question.rs`). The
    button that was pressed goes off, so the text that says what is asked takes the focus. In the question about a new
    node ID that text is the description of "Keep the saved ID", which has the focus. It is a constant message of the
    client, and only a press of the person starts it. What follows is read where the focus lands: the title of the page
    after a save, the notice of a refusal, or "Cancel" in the question. The notice that the node says it does not have
    the account stands over every page and is no region, so nothing that a node sends is read aloud by it.

    The change of the password has no region of its own (`apps/client/src/screens/shell/password.rs`). After a submit
    that changed nothing, the field with the fault takes the focus, or the first one under a notice; it is masked, and
    what the page says is its description. After an answer of the account library the fields are empty, and a line
    says so. After a refusal of the client before it hands anything on, what was typed stays, with no such line, and
    the focus goes to the field to correct: the repeated password when the two differ, else the new one. At a space at
    an end only the repeated password is empty. While the change runs, and after a change that is done or not
    confirmed, the title takes the focus. While it runs, and when it is not confirmed, the title is described by the
    words that say which password to try first. The notice of a change that is not confirmed also stands over the
    chats and over the page for an account that may be compromised, until "Done". While the page of the change is not
    open, the region of the window, below, says the title of that notice. Any other end that comes while that page is
    not open is said only by the card of the Security and recovery page, and nothing reads it aloud.

    The lines about the devices of a contact have no region (`role="status"`) and are not read aloud when they come or
    change, because a contact can cause them. After a press on "Got it" the focus goes to a sentence and never to such a
    button: to the sentence that says that it was not saved, or that the changes could not be read, or to the first
    sentence of the line that is left; with no line left it goes to the message box (or to the element around it, when a
    text was put back into the box). The sentence is a new element. Enter does nothing on it, and Space only scrolls the
    chat. It does not take the focus from a field in use. "Got it" ends the only sign of a change, so a key that was
    meant for something else must not press it.

    A press on "Got it" counts only 0.7 seconds after the line was drawn, after its number changed and after the last
    change that the app drew around it: a message, also one that was not sent, a line under a message, a notice, a note
    at the message box or a bar that comes or goes, or a dialog, the settings or a notice about the own devices that
    closes. Until then the button belongs to no form.
    When the button is drawn anew while it has the focus, the page script gives the focus to the first sentence of its
    line, and the next Tab is the button. On the sentence Enter does nothing and Space only scrolls the chat: neither
    ends a line. A message of the contact can cause this move, and a screen reader then reads the sentence; it happens
    only while the focus is on that button.

    **Residual:** the app does not see every move. When the person scrolls, or when the window or its text gets another
    size or the window another place, no wait begins, here and at the other buttons that wait 0.7 seconds: the client
    does not listen for these (rule 5). A press that lands on "Got it" by such a move ends that one line, with the
    devices it counts and no other. A later change has a line of its own, and the trust in the contact and the sending
    do not change.

    The window has one region of its own, before every page and outside it (`apps/client/src/screens/notices.rs`), so it
    can be in the page beside one of the regions above. It is empty, or holds one or more of three constant messages:
    that a change to the devices of the account waits for an answer, that these changes, or the state of this device,
    cannot be read, and that the password may have changed. No number, no name and no fingerprint is read aloud there,
    and it holds no control: the bars with the number and the buttons stand after it and are no region. It is the only
    region that something from outside can start, without a press. A change comes from a list of the own devices that
    the library verified, so only somebody who can sign for the account can make one; a node can only choose when the
    list arrives. What bounds it is the person and not a clock: however many changes come, the first message is read
    once, and not again before the person opened a notice, which also says how many more wait. The second is read once,
    and not again before a press on "View now" or "Try again". When one message comes while another stands, a screen
    reader may read all of them, so the other can be heard once more with it. A fault that came and went behind a notice
    is not read aloud, and it does not silence the next one. Nothing from outside starts the third: it comes only from a
    change of the password that the person started and that is not confirmed (rule 30). It is read once, and again only
    after the person left the page of the change without "Done", or after a notice covered the window. It never says
    that the password was changed or that it was not. The region is empty while a notice covers the window and while the
    account closes. Not measured: whether every screen reader reads it while a dialog of the shell is open. The bar
    stays in any case, and the notice comes first at the next unlock (rule 34b).

    The notice of a change has the region in the same way as a dialog (`apps/client/src/components/doing.rs`). It holds
    nothing, or, after a press on an answer, a constant message: that the answer is being saved, or that the notices are
    read again because that change no longer waits. The page behind the notice is inert, so no region there is heard.

    The unlock screen has one region, for the words of its state (`apps/client/src/screens/first_run/unlock.rs`), and
    after a lock for the note of rule 30 and the line about the password. With none of them it is empty and takes no
    place on the page. They are constant messages of the client; the
    one value among them is the memory that the unlock needs and that this device has. A reason why the account did not
    open is told only where the account library or the client itself knows it, and any other cause is said to be not
    known. No reason speaks of the typed password. A missing record, a node address that cannot be read and a session
    that did not start can come only after the right password, as the screen of a damaged record does; no reason tells
    how near a wrong password was. The page of the lock has no region: its title takes the focus and is read with its
    sentence. No region speaks another text. What a screen reader reads where the focus lands is in rule 10. The own
    display name after a lock (rule 30) stands outside the region, in an element of its own, and is not read aloud by
    it.

    **Held by:** `every_state_has_at_most_one_region_and_it_speaks_only_the_closed_list` (every page of the shell, in
    the window where a change just came),
    `only_the_unlock_the_restore_the_names_and_the_box_of_a_node_have_a_status_region`,
    `every_reason_keeps_the_form_and_says_its_own_cause_in_both_languages`,
    `no_reason_speaks_of_the_password_that_was_typed`,
    `the_names_say_once_that_they_are_being_saved_and_the_region_is_there_before`,
    `only_the_question_to_the_node_is_read_aloud` (the restore),
    `after_a_deletion_the_page_it_was_asked_on_says_that_it_was_done`,
    `only_a_chat_has_a_status_region_and_it_is_the_one_of_the_conversation` (the screens of a removed device),
    `the_window_reads_only_constant_words_aloud_and_the_bars_none` and
    `the_words_of_a_change_are_a_new_element_and_a_second_change_touches_only_the_bar`; for the check of the paper copy,
    `an_answer_that_is_no_match_gives_the_focus_to_the_new_field_it_describes`,
    `the_same_answer_twice_is_a_new_masked_field_that_asks_for_the_focus_each_time` and
    `one_thing_takes_the_focus_at_each_step_and_no_step_has_a_region`; for the change of the password,
    `every_kind_of_refusal_gives_the_focus_to_one_field_and_describes_it`,
    `no_step_has_a_region_and_each_asks_for_the_focus_at_most_once`,
    `the_notice_over_the_chats_adds_no_region_and_takes_no_focus`,
    `the_title_that_takes_the_focus_is_described_by_which_password_to_try_first`,
    `the_window_says_once_that_a_change_is_not_confirmed_over_every_other_page`,
    `the_window_says_nothing_on_the_page_of_the_change_after_done_and_from_the_first_step_of_a_lock`,
    `a_notice_that_covers_the_window_silences_the_password_until_it_leaves` and
    `going_from_page_to_page_does_not_write_the_words_of_the_window_again`; and, of the model of the notices,
    `many_changes_are_said_once_until_the_person_opens_a_notice`,
    `a_change_with_another_part_is_a_new_one_and_a_list_with_none_says_nothing`,
    `a_change_that_comes_behind_a_notice_is_said_after_it_unless_it_was_drawn`,
    `a_state_that_is_lost_and_found_again_is_said_once_until_the_person_asks`,
    `a_fault_behind_a_notice_is_said_after_it_only_while_it_stands`,
    `a_notice_that_the_person_opens_lets_the_next_fault_be_said` and `a_removed_device_and_a_lock_say_nothing`.
12. A message request is shown apart from the chats and never as a known person (SEC-54). The name is text the
    sender chose: isolated and cut at 32 characters (`cut_name` in `src/text/names.rs`; a character that draws nothing
    is not counted, so none can push the name out). In the dialog that accepts a request and the one that deletes it,
    the name is a value of its own, always beside the account number, never in a title, a button label or a sentence. It is
    in no button but the row of the list, where it is an isolated element of its own. The state reads "Not confirmed", or "Number compared" when the account library says that the
    number was compared, so it is the same after a restart; no text says "verified" before the accept. A request gives
    no notification.
    The panel shows the messages of the chosen request as plain text: one isolated paragraph for each line, a link in it
    opens nothing, nothing is loaded, and a long one is cut as in a chat (`MessageBody`). A note says that they are from
    an unconfirmed sender, or, after a number that matched, that the device that sent them is not checked before the
    accept. A row of the list shows the start of the first message: one line, cut at 44 characters (`cut_line` in
    `src/text/names.rs`), beside the button of the row and never in it. No text of the sender is in a button, a title, a
    status region or a log. Over each message stands when it arrived on this device; no text calls that time "written"
    or "sent", here or in a chat.
    The texts are in memory only while the page is open. The page reads one request at a time, and the first line of a
    request once while it is held, so a sender who writes again and again causes no more reads of it (`texts.rs` in
    `src/model/shell/requests/`). The messages of the request on the page are read again when its sender writes, one read
    at a time and at most 64 KiB. "This request has no message" is said only when no message is held and none was lost; when some
    were not kept, that is said, with no number.
    "Accept" is off until the messages were read, and after every read that failed: the person can read them again or
    delete the request. After an accept, "Their messages are now in the chat" is said only when at least one is there
    and none was lost. In the chat they count as new until its end was in view (rule 15), also when the person read them
    on the page of the request, which marks nothing.
    An accept is refused while the keys of the sender are marked as changed: at the button and at the confirmation
    (`may_accept` in `src/model/shell/requests.rs`), and in the backend, which reads the trust again right before
    the accept, because the list may be old (`accept_checked` in `src/backend/chat/requests.rs`, the only file that
    accepts: `apps/client/tests/source_rules.rs`). The account library refuses an account that is marked as changed and
    was never accepted here, for an accept, a first message and an add by username or by card: nothing is sent or added,
    and the app leads to the comparison of the number. A refused first message pauses the chat until then, also for a
    person who was never verified. The app holds this pause only until it locks or closes. After that the account
    library refuses the next message as well, before anything is sealed, and the pause is back. An add leads to it
    through the message request of that person; when no request waits, only the refusal is said, because the client
    cannot compare the number of an account that is no contact and has no request. A refusal says what happened and what to do (SEC-30). Accepting
    and deleting ask first, with the safe action focused (SEC-31). A question acts only on the request it was drawn
    for: when a newer request of the same account took its place, the question closes (`settled` in
    `src/model/shell/requests.rs`), and the backend compares when the request was first seen right before the accept
    or the deletion (`replaced` in `src/backend/chat/requests.rs`). An answer that comes late, or after a lock, claims
    nothing: the lists are read again from the store. A message that arrives during a read of the list never drops
    the answer of that read, so messages from outside cannot keep the list away.
    "Delete all" removes the requests that its question counted: those on the list when the person pressed it. A request
    that comes later stays, also while the question is open or the deletion runs, and so does a newer request of an
    account whose older one was counted (`ask_delete_set` in `src/model/shell/requests/ask.rs`). A message that a
    counted request got while the question was open goes with that request, also when the page never showed it. The
    account library compares when each request was first seen, in seconds, in the transaction that deletes
    (`Handle::delete_message_requests`): two requests of one account within the same second count as one. A request that
    cannot be read is in no such question. The line that counts those has a button of its own, "Delete what cannot be
    read", when the library names at least one of them for a deletion; its question counts the named ones, takes no row
    of the list, and says that nobody can see here who sent them. A named one whose contact record or history counter
    does not read back either is not deleted, and the page counts it as one that could not be deleted. One whose contact
    record is damaged, one that is stored as an accepted person, and one that names no account cannot be deleted: it
    stays in the count. Neither question names anybody. After the answer the page says how many were deleted and how
    many of the confirmed ones this device could not delete, by the counts of the library (`Said::DeletedMany`), and
    never that all requests are gone. When each confirmed one had left the list already, it says only that the request
    is no longer in the list (`Said::Gone`). A lock or a quit while such a deletion runs can take it back: then nothing
    was deleted, and the list shows every request after the next unlock. The comparison of the number names the sender
    nowhere. Its note says where they find the number in their app, and that the place is there once they added the user
    or accepted a request; it shows the user's own name. With no open inbox (rule 35c) the stored requests show, and
    comparing a number and deleting work, because they ask no node. An accept is then refused before any call of the
    library, with nothing sent, and says why the inbox did not open, as a send does (`inbox` in
    `src/backend/chat/session.rs`). Deleting removes the request and its session on this device. The sender is not told.
    A message that the sender goes on writing on the removed session is refused by the library: usually no new request
    appears and this device shows nothing. A new request appears when the sender starts a new session
    (`Handle::delete_message_request`). Deleting is not a block. **Held by:**
    `a_request_marked_changed_after_the_list_was_read_is_not_accepted`,
    `an_accept_with_changed_keys_is_refused_at_button_and_confirm`,
    `no_text_calls_a_compared_sender_unconfirmed_and_none_says_verified_before_the_accept`,
    `a_name_is_never_in_a_button_a_title_or_a_sentence`,
    `the_comparison_says_where_the_sender_finds_the_number_and_never_their_name`,
    `characters_that_draw_nothing_do_not_push_the_name_of_a_stranger_out`,
    `an_open_question_closes_when_a_newer_request_of_the_account_took_its_place`,
    `a_request_whose_place_a_newer_one_took_is_not_accepted_and_not_deleted`,
    `a_read_overtaken_by_messages_again_and_again_still_shows_the_list_and_its_actions`,
    `delete_all_deletes_the_requests_of_its_question_whatever_the_list_shows_by_then`,
    `delete_all_leaves_the_requests_that_came_while_its_question_was_open`,
    `what_cannot_be_read_is_deleted_by_a_question_of_its_own`,
    `delete_what_cannot_be_read_is_offered_when_one_of_them_can_be_deleted`,
    `after_a_deletion_of_many_the_page_says_the_counts_of_the_answer_and_never_all`,
    `a_question_about_many_reads_its_number_and_its_body_and_names_nobody`,
    `lock_drops_the_requests_and_an_answer_after_it_is_refused`,
    `a_message_of_a_request_shows_a_payload_as_text_in_the_row_and_the_panel`,
    `a_text_of_a_stranger_is_never_in_a_button_a_title_or_a_status`,
    `nothing_the_shell_prints_about_itself_holds_a_text_of_a_stranger`,
    `ten_messages_of_one_sender_cost_one_read_of_the_first_line`,
    `a_request_with_no_text_says_so_only_when_every_message_was_kept`,
    `every_failed_read_turns_the_accept_off_and_leaves_try_again_and_the_deletion`,
    `each_message_stands_under_its_arrival_and_no_word_calls_it_written_or_sent`,
    `the_messages_of_an_accepted_request_are_new_in_its_chat_until_it_is_shown`,
    `no_time_of_a_message_is_called_written_or_sent`,
    `an_accept_refused_for_changed_keys_shows_the_screen_of_the_changed_keys`,
    `a_first_send_refused_for_changed_keys_leads_to_the_comparison_and_then_goes_on`,
    `an_add_refused_for_changed_keys_leads_to_the_comparison_and_then_goes_on` and
    `with_no_inbox_an_accept_and_a_send_say_why_it_did_not_open_and_call_no_library`, and, on a real node,
    `delete_all_leaves_a_request_that_came_while_its_question_was_open`.
13. Where the person decides about another account, its whole account number (16 symbols) stands with the name: in the
    results of a search and the card before an add, in the contact just added, in the questions that accept or delete a
    request, delete a contact or delete the history of a chat, in the dialog of an alias, and in the details. A dialog
    shows the number, the name and the state of trust in one box (`Who` in `src/screens/shell/parts.rs`). The number
    comes from the account library, which makes it from the whole account id; the client formats none. A contact that
    nobody named, not the person and not the contact, has no name in the box or the row: its number stands there alone,
    once, on its own line after the word "Account" (`beside_number` in the same file). In the details the whole account
    id stands in the place of the name.
    - **It is not a verification.** It says which account this is, not who the person is. It changes no trust state,
      and no text says "verified" because of it. Only the comparison of the safety number does.
    - **An open question keeps the name and the number that it opened with** (`Subject` in
      `src/model/shell/subject.rs`, `settled` in `src/model/shell/requests.rs`), because the other person can change
      the name at any time. The trust is not kept: a change of the keys shows at once. The call goes to the account.
    - **No text of the app holds the name of another person**: no sentence, title, button label or foot of a dialog.
      A name can read like a sentence of the app, and a long one would push a button out of the dialog. The texts say
      "this person", and the name stands beside them as an isolated element of its own, also in the row of a list,
      which is one button. The field of a message is described by the name in the head of the chat.
    - **A chat does not say who can read it while the keys of the contact are marked as changed.** Else it says the
      same for a contact added by card and for one found by username: whoever holds the account can read it, and only
      the safety number proves who that is. Anyone can take a username, so no text calls the contact its owner.
    - **A screen reader gets the account number before the name**, so the words of the app come first.
    - **The head of a chat shows the state of trust of every contact**, "Not verified" too.

    - **Accounts that are shown by the same name are marked** (`src/model/shell/alike.rs`). The account library says
      which names look equal (ADR 0028 section 2.9); the client compares its answers and never shows, stores or sends
      them. A contact that shares its name with another contact, with a message request or with the own account has the
      start of its account number under the name, in the list of the chats and in the head of its chat: whole groups of
      four symbols, one at least and as many as tell it from every other account with the name. Letters and digits that
      are read for one another count as the same symbol there.
    - **Where the person decides, a text says that a contact has the name too:** in the details, in a chosen message
      request, in the contact just added, in the questions that add an account from a search, accept or delete a
      request, delete a contact or delete the history of a chat, and over the message box of a contact that is not
      verified. Only another contact causes such a text. A stranger who takes the name of a contact gives that contact
      a mark in the list and nothing more, and an account that a search found gives it nothing.
    - **A contact with the name that comes while a question is open is said, and holds one press**
      (`src/model/shell/name_note.rs`). The note of the question changes at once. The next press of the action does
      nothing but say that the name came, and a press within the next second does nothing either. After that the action
      works, whatever changes. So a double press goes past no text, and a contact that changes its name again and
      again stops no deletion. "Cancel" and the lock always work.
    - **While the names of all contacts are not known**, because the read failed or a contact cannot be read, every row
      has a mark of two groups at least. A contact with an equal name that is known is still said and still holds a
      press: one contact that cannot be read takes no warning away. No text says that a name is the only one. The names
      of all contacts are read once at each opening, before the list is drawn, so no row stands there without its mark.
      With a release build on an x86-64 Linux machine this read took 1.24 s for 1000 contacts with a profile
      (2026-12). The list is empty until then, and no text says that there is no chat. After that one contact is read for one change; while a contact cannot be read, all are read again at most
      once a minute, and only after a change. When the read of all contacts itself fails, it is tried again a minute
      later, with no change needed. Until one such read has succeeded, the text that another contact has the same name
      can be missing, and every row has its mark of two groups. A lock takes everything off the screen at once, and the
      account closes when the read that runs has ended.
    - **What this does not find:** a name that is only similar, "Ada L." beside "Ada"; a request whose sender wrote the
      letters of their own account number behind the name of a contact; and a contact with an alias, whose own chosen
      name counts only beside a request, an account that a search found and the contact just added. A person who does
      not read a mark can still write to the wrong account.
    - **An account that is not verified and calls itself like the app or like a reserved name has the mark "Not
      official"** (`src/model/shell/official.rs`). It counts what the account chose, the display name or the username:
      the chip stands at that name in the list and the head of its chat, in the list of chats whose history can be
      deleted, in the details, in a search result, in a message request, in the contact just added and in the questions
      about the account. An alias that the user typed never has it. The own account has it in one place only: a search
      finds it like any other account. A verified contact is free of it. A search result carries it also when the
      account is a verified contact, because a search reads no trust. So does the question that adds it, also after an
      add that was refused for changed keys, until the number was compared and matched. The name over a
      message and the name in the card of an empty chat do not carry it: the head of the chat stays in view over them,
      shows the same name and carries the chip. This holds for a chat with one other person; a chat with more people has
      no such head and needs its own rule.
    - **The answer is a part of the name.** The backend asks for it when it makes the name (`src/backend/chat/reserved.rs`),
      with the number of that one account, so no row, no question and no "Accept" or "Add" is drawn before it, also
      while the names of the contacts are not read. The reserved names are those of the username configuration. It is
      made once, before the session starts, and the account library runs with the same one; when it is not valid, no
      session starts. Which names look like a reserved one is the rule of the library that compares names (ADR 0028
      section 2.9).
    - **It is a hint.** No mark never means that an account is official, and the app calls no account official. It does
      not find "Pigeon Support", "Support Team", a reserved word in another language such as "Soporte", a badge or a
      sign written into a name, and the letters of the number of another account behind a reserved name.
    - **An add that is refused because the keys of the account changed leads to the comparison of the number.** The
      account library names the account that the profile holds for the card or the search entry; with no answer from it
      there is no comparison, and no button deletes the record as a way out. Until the add went through the screen says
      that the person is not added, and it says "Number compared" and never "Verified". A match adds nobody: the person
      presses "Add this contact" again, and that press makes one add.
    **Held by:** `a_dialog_about_an_account_is_described_by_the_box_with_its_number_name_and_chip`,
    `a_contact_that_nobody_named_has_its_number_once_in_every_box_and_row`,
    `the_question_that_accepts_a_request_never_shows_a_signed_account_number_as_the_name`,
    `no_title_no_button_and_no_foot_of_a_dialog_holds_a_name`, `no_row_of_the_details_holds_a_name`,
    `no_sentence_about_a_contact_holds_its_name`, `the_field_of_a_message_is_described_by_the_name_in_the_head`,
    `nothing_says_who_can_read_a_chat_whose_keys_are_marked_as_changed`,
    `a_long_name_stays_inside_its_box`,
    `an_open_question_keeps_the_name_and_the_number_it_opened_with`,
    `an_open_question_about_a_request_keeps_its_name_and_takes_the_trust_of_the_list`,
    `the_rows_and_the_heads_say_the_number_before_the_name`, `the_head_of_a_chat_has_the_chip_of_every_trust`,
    `an_account_number_changes_no_chip`; for the names that look equal,
    `both_of_two_contacts_with_one_name_are_marked_and_no_other`,
    `a_mark_grows_by_whole_groups_until_it_differs`,
    `a_stranger_or_the_own_account_with_the_name_of_a_contact_marks_it_and_warns_of_nothing`,
    `the_name_under_an_alias_counts_beside_an_account_with_no_alias_yet`,
    `a_contact_that_cannot_be_read_gives_every_row_two_groups_and_takes_no_warning_away`,
    `before_any_name_is_known_every_row_has_two_groups_and_nothing_is_said`,
    `a_failed_read_after_a_good_one_keeps_the_names_and_their_warning`,
    `one_contact_that_cannot_be_read_again_keeps_its_name_and_the_warning`,
    `all_contacts_are_read_again_only_while_one_is_missing_and_once_a_minute`,
    `only_a_failed_read_of_all_contacts_is_tried_again_with_no_change`,
    `the_wait_for_a_change_ends_when_the_next_try_is_due`,
    `a_look_alike_of_the_app_or_of_a_reserved_name_imitates_it`,
    `a_name_that_is_only_similar_imitates_nobody`,
    `the_library_and_the_mark_have_one_list`,
    `only_a_verified_account_is_free_of_the_mark`,
    `a_contact_with_a_reserved_name_has_the_chip_in_every_place_until_it_is_verified`,
    `a_request_with_a_reserved_name_has_the_chip_in_every_place_until_it_is_compared`,
    `a_search_result_has_the_chip_beside_not_verified_and_so_has_its_question`,
    `an_add_refused_for_changed_keys_keeps_the_chip_until_its_number_matched`,
    `a_row_with_a_message_that_was_not_sent_keeps_the_chip`,
    `an_alias_has_no_chip_and_the_name_under_it_has_one`,
    `the_chip_is_there_before_the_names_of_the_contacts_are_read`,
    `the_head_alone_has_the_chip_over_the_messages_and_over_an_empty_chat`,
    `a_removed_device_has_the_chip_in_the_head_and_not_over_the_messages`,
    `two_contacts_with_a_reserved_name_keep_the_mark_and_the_warning`,
    `another_answer_on_what_a_name_imitates_takes_no_warning_and_no_held_press_away`,
    `a_name_that_comes_while_another_contact_cannot_be_read_holds_one_press`,
    `texts_made_with_other_numbers_are_not_compared_and_the_note_stays`,
    `a_contact_on_a_page_that_is_not_read_marks_the_one_on_the_screen`,
    `the_head_of_a_chat_and_the_composer_say_that_another_contact_has_the_name`,
    `a_name_that_comes_while_the_question_is_open_holds_one_press_and_the_double_press`,
    `a_loop_of_renames_holds_one_press_and_stops_nothing`,
    `a_question_changes_its_note_at_once_and_holds_one_press`,
    `a_removed_device_marks_the_rows_and_the_head_of_a_chat_with_one_name` and, with a real node,
    `the_compared_names_are_those_of_the_rows_and_every_change_is_told`; and, in the account library,
    `a_card_and_the_account_it_names_have_one_account_number` and
    `a_found_username_and_the_account_that_holds_it_have_one_account_number`. The add that is refused for changed keys is
    held by the tests of `src/model/shell/tests/add_keys.rs`,
    `nothing_before_the_add_calls_the_account_a_contact_verified_or_safe`,
    `the_card_says_that_the_keys_changed_until_the_number_matched` and, with a real node,
    `a_card_whose_keys_changed_is_added_after_its_number_was_compared` and
    `a_username_whose_keys_changed_is_added_after_its_number_was_compared`.
14. The privacy page has a switch that refuses the first messages of people the person has not added (SEC-55), off by
    default. The account library holds the value and applies it; the client only shows it (`strangers.rs` in
    `src/model/shell/`).
    - **The switch shows the last answer of the library, never what was asked for.** The value is read when the page
      opens and again after every change, also one that failed; a change that failed says "The setting was not saved."
      While a call runs the switch keeps the old value and takes no press.
    - **A value that cannot be read is shown as none.** The library may drop messages of strangers then, so the page says
      so and offers two buttons, "On" and "Off", in the place of the switch.
    - **The page says what the switch costs.** The dropped messages cannot be got back and this device tells nobody. The
      setting is for one device, it does not block one person, and a person who was deleted counts as a stranger.
    - An empty list of message requests says that strangers are refused while the switch is on, and never that a request
      may appear.

    **Held by:** `the_switch_shows_the_value_that_was_read_and_no_other`,
    `the_switch_shows_the_new_value_only_when_the_library_gave_it`,
    `a_set_that_failed_says_so_and_the_value_is_read_again`, `a_setting_that_is_not_known_shows_no_switch`,
    `a_setting_that_cannot_be_read_has_no_value_and_takes_a_choice`,
    `the_card_says_who_counts_as_a_stranger_in_both_languages`,
    `an_empty_list_speaks_of_new_requests_only_when_strangers_are_let_in` and, on a real node,
    `a_stranger_is_refused_while_the_setting_is_on_and_a_person_who_was_added_is_not`.
15. The protection of this device is never shown better than it is known. Password only has its banner on every screen but
    the short page while the account closes; a level that is not known has a banner that says so, on the same screens.
    Neither can be closed. One function decides it for the unlock gate, the first run, the shell and the screen of a
    removed device (`protection_banner` in `src/model/first_run/strings.rs`). A first run asks once a profile exists.
    Before the password the gate shows the level that the key file names, and from the open on the one that the opened
    account names.

    **Held by:** `every_level_has_its_own_banner_or_none`,
    `the_gate_of_an_opened_account_shows_the_level_the_account_names`,
    `the_gate_of_a_removed_device_shows_the_level_the_account_names`,
    `a_restore_that_left_a_profile_has_a_level_and_one_that_left_nothing_has_none`,
    `a_restore_that_was_not_wholly_deleted_keeps_its_level_until_the_folder_is_read_again`,
    `the_banner_of_the_protection_is_on_every_screen_once_there_is_a_profile`,
    `no_step_before_the_creation_has_the_banner_when_the_person_chose_the_password_alone`,
    `the_shell_has_the_banner_that_its_protection_asks_for`,
    `a_removed_device_has_the_banner_that_its_protection_asks_for` and
    `every_state_of_the_gate_has_the_banner_that_its_level_asks_for`.

## 4. No idle auto-lock

The client locks by itself only when this device was removed from the account (rule 34b), never after a time without
input. An app that is left alone stays unlocked, and whoever uses the computer then can read and write as the user.
Before leaving the computer, a person can:

- **lock by hand**, with "Lock Pigeon Swarm" in the user menu, in the menu of the settings and in a dialog that cannot
  be closed: the client closes the account and shows the unlock screen, with the own display name (rule 30)
  (`locking_from_the_user_menu_shows_the_unlock_screen_and_unlocking_goes_back_to_the_shell`);
- **quit**, by closing the window (rule 31).

Whether the client gets an idle lock is open (open decision 13).

## 5. Residuals and open decisions

### 5.1 Residuals

What these rules do not protect against:

- **Malware running as the same user.** It can read the profile files, ask the key store what its tier allows, log
  keys and read the screen ([threat model section 2.3](threat-model.md#23-malware-running-as-the-same-user)). No
  rule of this page changes that.
- **A compromised operating system.** Out of scope
  ([threat model section 2.4](threat-model.md#24-a-compromised-operating-system-or-hypervisor)).
- **The webview content process.** The page lives in helper processes of the system webview (three on macOS,
  measured). They hold everything the window shows and every character typed into a field before it is submitted.
  `harden_process` acts on the process that calls it; of its dump protection the helpers inherit the core limit and
  the dump filter
  ([ADR 0001 section 2.12](../adr/0001-seed-and-identity-derivation.md#212-process-hardening-why-rlimit_core--0-is-not-enough-on-linux-272-item-4)),
  and the client cannot wipe their memory. On Linux that limit is 1, soft and hard: when a helper crashes, the kernel
  starts no dump program, also not one that ignores a limit of 0. Measured on Linux 7.3.8 with `systemd-coredump` 262
  and WebKitGTK 2.54.4, in a release build with an empty new profile: the web process in its sandbox and the network
  process each had the limit of 1 and an empty dump filter. Each was ended by `SIGABRT`: the kernel wrote that it
  aborts the core, and the dump program had no entry (control: a plain program with a limit of 0 had one). Not
  measured: another kernel, another signal, and a plain file as the core pattern, where the kernel source says that
  no file is written. In two cases a dump program may still start: on a system whose core pattern is a socket, where
  the kernel does not read the limit, and on a system that starts the client with a hard core limit of 0, which the
  client cannot raise. The image then holds no process memory, because the helpers also inherit an empty dump filter;
  what is left is the registers of each thread (a few bytes of a copy in progress), the names of the mapped files and
  the start of the command line. A program that runs as root can read the helpers anyway
  ([threat model section 2.4](threat-model.md#24-a-compromised-operating-system-or-hypervisor)). Neither case was run with the web process
  at these values, and what the image holds was read in the kernel source, not measured. In an older build, whose
  limit was 0, `systemd-coredump` stored no memory image of the web process but wrote a record to the journal, with
  the environment, the memory map and the open files. On macOS `harden_process` sets the core limit only, to 0 (the
  module table of `crates/platform/src/hardening.rs`), with no equivalent of the Linux `dumpable` switch. What
  another process of the same user can read in the client process and in the helpers depends on the operating system
  and was not measured.
- **One crash with no known cause.** On 2026-12-23 a test build of the client ended on Linux with a segmentation
  fault while a group of a test seed was typed: the process jumped to an address with no code. The same steps were
  run 1 065 times after it, 838 of them past that point, and it did not come back. The cause is not known, and
  neither is whether input from another person can lead to it. The process is not dumpable, so the crash wrote none
  of its memory to the disk
  ([ADR 0001 section 2.12](../adr/0001-seed-and-identity-derivation.md#212-process-hardening-why-rlimit_core--0-is-not-enough-on-linux-272-item-4)).
- **Memory of rendered and typed secrets.** The copy wipes what it holds: the event body `wry` hands over, the
  parsed form data and each clone of it, and the edit batches are zeroizing buffers (`src/webview.rs`,
  `src/file_upload.rs`, `src/edits.rs`), and form text crosses as hex so the parser makes no scratch copy. The
  channel of the interpreter zeroes its whole capacity after each batch (`vendor/dioxus-interpreter-js`). Every other
  block that Rust code of this process frees is zeroed first: the client's global allocator `WipeOnFree` covers
  every Rust allocation (the text nodes of the `VirtualDom`, the copy of each edit batch `wry` drops, the blocks
  `wry` frees while it reads a body stream, growth copies), and on macOS the process starts with `MallocScribble`
  so the system allocator overwrites the freed Foundation objects of the protocol handler (`NSURLRequest`,
  `NSData`). Measured on macOS 27.2.1 in a probe of the two modules, with a control: freed blocks of 16 KiB and
  more kept every planted copy with neither, none with either; the window runs under both (webview checks with
  their controls). Measured on macOS 27.3 (Apple M5) under the hardened runtime: the memory library of the system
  reports the switch as on in the signed bundle. In a probe program with the same kind of signature, freed blocks of
  16 KiB and 256 KiB kept the planted bytes without the switch and came back overwritten with it. Freed blocks of 64 and
  1024 bytes held nothing of what was planted, with the switch or without it, so for those sizes the probe shows no
  effect of the switch. A heap scan of the running client was not done on macOS. What stays, and why it cannot be
  closed by this process: buffers that are live while a seed is shown or a secret is typed (they hold what the window must
  show or send); Foundation objects while WebKit holds them (immutable, owned by WebKit; writing through them is
  undefined behaviour); and the memory of the webview helper processes, which this process cannot reach.
  On Linux nothing like `MallocScribble` is built, so the blocks that WebKitGTK and GLib free keep their bytes until
  they are used again. Measured in the window of a release build (glibc 2.44, GLib 2.90, WebKitGTK 2.54.4, one
  machine, accessibility on), 60 seconds after the event, three runs with and three without
  `GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0:glibc.malloc.mxfast=0`, which makes glibc
  overwrite the blocks that it frees. The table has the planted bytes that were left, without the variable and then
  with it:

  | Text | Client process | Web process |
  | --- | --- | --- |
  | The 16 spoken labels of the shown seed, after its step | 648 to 685, then 0 | 4973 to 6053, then 5074 to 5705 |
  | A password of 16 characters, after the unlock | 0, then 0 | 16 to 32, then 16 |
  | Marks of 20 bytes in 200 messages, after the lock | 0, then 0 | 6520 to 10360, then 6500 to 10420 |

  Counting trial runs, 8 of 10 runs without the variable left the seed in the client process. The client does not set
  the variable: it clears one copy, and the web process keeps as much of the seed for the same reader. A run without
  accessibility, which adds copies of the labels, was not made. In a probe program, not the client, WebKitGTK kept
  typed bodies of 400 bytes in the client process in blocks of its own allocator, which the variable does not reach;
  the window run found no such copy of the password.
  Message text on screen is in the same buffers. The live ones and the freed ones can reach swap or a hibernation image
  ([threat model section 2.2](threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)). This residue is
  risk R3 of [ADR 0002 section 2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks), which
  says what bounds it and what does not. The shown seed is also the honest limit of
  [ADR 0001 section 2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed).
- **Screenshots where capture protection is not available.** Built and measured on macOS (rule 36). On Linux no
  mechanism exists (SEC-35). What the release package still has to show on macOS is in
  [ADR 0020 section 4.1](../adr/0020-distribution.md#41-macos) (proposed). A camera pointed at the screen is never
  stopped. On Linux a capture of the unlock screen after a lock holds the own display name (rule 30).
- **Programs that read the screen for assistive technology.** A screen reader has to say the seed, so the 16 groups
  and their check letters are in the accessibility labels while the seed is shown (rule 17), and text on screen is
  readable the same way. Capture protection does not cover that. On macOS a program needs the Accessibility
  permission, which the user gives it. On Linux no permission exists: any program that reaches the session bus of the
  user can turn the accessibility service on and read the page, without a question to the user. Seen with WebKitGTK
  2.54.4: a test program read the 16 groups that way. Without the labels the groups would still be readable as text of
  the page, so the labels stay. Such a program runs as the user ([threat model section
  2.3](threat-model.md#23-malware-running-as-the-same-user)), and no rule of this page stops it. The labels go with
  the seed: they were gone from the accessibility tree while the question about stopping the set-up stood in its place
  (macOS 27.3).
- **Window restoration data and app-switcher snapshots on macOS.** Window not restorable: built and measured. The pin
  against reading stored AppKit state: built, and measured only by launches after a crash (rule 26). App-switcher
  snapshots: not measured.
- **The pasteboard.** On macOS nothing clears a pasted seed, and the page says so (rule 28). On Linux the clear after an
  accepted seed is best effort. It does not reach: a copy in a pasteboard history (a history manager is a program of
  the user, threat model section 2.3; some may put the last entry back after a clear, not measured); a copy that
  Universal Clipboard already sent to another device; what another program read before; the file or note the seed was
  copied from; a seed that was pasted but not submitted, was refused, or was edited after the paste; a Wayland
  session, where without XWayland nothing happens and with it the compositor decides (not measured); Windows, where
  the function does nothing. While an X11 owner holds its answer back, the call does not return, and the accepted seed
  stays in the memory of this process until it returns or the process ends. Measured on X11 with an owner that never
  answers: about 24 seconds for each selection. An owner that keeps sending has no bound (not measured). What the user
  copies between the start of the read and the clear can be lost, and on X11 a slow owner of the selection makes that
  time seconds long. This includes
  a node ID of the Copy button: the page says "Copied" and there is nothing to paste. No secret is exposed. Copy and
  Cut of a revealed secret field put nothing on the pasteboard (rule 28, measured); a drag is refused and a drop
  consumed (rule 28, built), not measured with real input.
- **Name lookups and connections outside the policy.** DNS prefetch, preconnect and WebRTC were measured and are
  closed on WKWebView by the copy (rule 2). The request filter is not built. On WebKitGTK the paths of open decision
  15 are closed.
- **User defaults and environment variables read by AppKit, the system webview and WebKitGTK.** Whoever writes the
  stored defaults or a launcher's environment is a program of the user (threat model section 2.3). The defaults
  measured on macOS are pinned or have no effect (rules 26, 29, 36). The environment switches of WebKitGTK and
  GTK that rule 36 names stop the start. Open decision 20 has the run on WebKitGTK.
- **WKWebView behaviour that no automated test covers.** Until a driver exists, the webview checks on macOS are
  manual steps.
- **What the system webview writes to the system log by itself.** Measured on macOS at debug level during typing,
  submit, Undo, "Show", Copy and Cut of a planted secret: no line held the planted text, its hex, the seed text or
  page console text (rule 33). What WebKit's own processes log is theirs; the measurement is the evidence.
- **Debug builds.** The copy has no path for debug builds only: no inspector, no context menu and no window-state
  file in any profile (`src/source_rules.rs`, `locked_attributes`).

### 5.2 Open decisions

An entry that says "needs" is still open, and says what is needed to decide it. An entry that only says "decided" needs
no decision; what it calls "not measured" is still to be measured. The numbers stay, because other texts cite them.

1. **The exact content security policy.** Measured on WKWebView (macOS arm64) and on WebKitGTK 2.54.4. In the
   WebKitGTK run one page tried 29 kinds of request (images, styles, scripts, fonts, frames, `fetch`, sockets,
   workers, beacons), all of which reached a listener on `127.0.0.1` from a plain window. Under the policy none did,
   also with the navigation handler off; without the policy the handler alone let 20 through. Tried one by one, with
   a plain window that sent each: `preconnect`, `preload`, `modulepreload`, `ping`, a form, a refresh of the page, a
   change of address, the poster and the track of a video. None left the page. A press on a link did open a
   connection and is now refused (rule 2). No result, because the plain window sent nothing either: `dns-prefetch`,
   `prefetch`, the icon and manifest links, `window.open`, a form for a new window, WebRTC (this build of the library
   has none), a `file:` image or frame, video and audio. Needs a review of the default policy of the copy, and the
   point at which `blob:` joins `img-src`.
2. **The runtime builds functions from text.** Decided and built: the copy makes the script the body of a function
   in the evaluated text, and no function constructor is used (`query_script` in `src/query.rs`, with a unit test);
   measured with `get_client_rect` under the policy.
3. **The asset route.** Decided and built: a closed list of files compiled into the program, and every answer
   carries `X-Content-Type-Options: nosniff` (rule 6). Whether the system webview honours that header on a custom
   protocol was not measured; the content type of each file comes from the closed list.
4. **The non-persistent data store.** Decided and built in the copy (rule 25).
5. **The list of changes of the copy.** ADR 0004 section 6, item 5 names six changes (code removed, navigation denied
   by default, no socket for the edits, the web process in its sandbox on Linux, a press on a link refused, no raw
   keys of the display on Linux) and the own-page check of the edit route. Every further change needs its line there
   and in `PIGEON-PATCH.md` (each change of the copy has its line in `PIGEON-PATCH.md`). Decided: the field
   `DesktopService::webview` is `pub(crate)` (no ban can name a field); `DesktopService::print`,
   `Config::with_disable_context_menu`, `Config::with_custom_head`, `Config::with_custom_index` and
   `Config::with_data_directory` stay public and are banned in `apps/client/clippy.toml`. On Linux the webview gives
   the message handler the address of the main frame, so the check on messages holds there only while the page has no
   frame of another origin. Measured on WebKitGTK 2.54.4: the policy alone and the navigation handler alone each kept
   every such frame from sending a message; with both off, the messages came through as the page's own. A
   `javascript:` frame has the origin of the page itself, and the policy alone stops it. Needs a decision whether two
   refusals are enough.
6. **Drag and drop, the file panel and the media-capture answer.** Decided and built (rule 8): the drag-and-drop
   callback of the configuration is off and banned in the client, and the copy's own callback consumes every drop
   before WebKit sees it (`consume_drop`); the page has no media devices. Not measured with real input: a file
   dropped on the window (needs the user's grant of the input tool).
7. **The secret field.** Designed and built (`components/secret_field.rs`, `screens/first_run/handlers.rs`,
   `screens/first_run/forms.rs`, and for the shell `screens/shell/handlers.rs`, with the same reader; listener rule in
   `apps/client/tests/source_rules.rs`); the copy parses only form events itself and strips field values from every
   other event (rule 5); its page script sends no key but Escape, for the key listeners of the dialog and of the Escape
   scope (rule 15). Measured on WKWebView: rules 15 and 28, except a drag of a selection and the Escape filter.
   Measured on WebKitGTK 2.54.4: rule 15 with the Escape filter. Not measured: rule 28 on WebKitGTK, and the Escape
   filter on WKWebView.
8. **The settings file.** Decided and built (rules 18 to 21): `settings.toml` in the profile folder, eight keys, and the
   client writes only `language`, `chat_previews`, `sender_place` and `node_addresses`, through `pigeon-platform`. The file is read once at start
   (`backend::start`, `apps/client/src/backend.rs`): a refused file or value stops the start, and the unlock budget,
   the history page size and the re-check bounds reach the library calls, and the language the file names is the
   language the window opens in (with no key: the language of the system when it is Spanish or English, else
   English). The language page writes the key before the window changes language, and a failed write keeps the
   language in use (`apps/client/src/backend/language.rs`). The first run, the node step after an unlock and the Nodes
   page of the settings write `node_addresses`; the node of the account is in the encrypted profile (rule 19), and the
   chat runtime opens on it. The client keeps its bans of every read and write of a file (`std::fs::read`,
   `read_to_string`, `read_dir`, `read_link`, `File::open`, and `OpenOptions::open` with the file bans) in the form
   and read bans of `apps/client/clippy.toml`, held by `the_form_and_read_bans_hold_every_accessor`.
9. **The profile directory.** Decided and built: the default folder of the user for a start with no argument, the
   argument `--profile-dir <path>` for another one, and no other start argument (rule 22; tests in
   `apps/client/src/args/tests.rs` and `apps/client/src/start_folder/tests.rs`).
10. **T1 on macOS.** Decided and built, for a Mac without a security chip that Pigeon Swarm can use: only a build with an Apple-issued signature sets up a Keychain key
    (ADR 0008 section 2.3 rule 3). The item names, the store mark and how profiles share the store are in ADR 0008
    section 2.7, "T1 on macOS, pinned".
11. **The pasteboard after a seed paste, and the Edit menu at run time.** Decided: after the seed is accepted, the
    pasteboard is cleared only if it still holds that seed (rule 28), so another text of the user is not removed, except
    one that is copied while the clear runs (section 5). Built on Linux; on macOS the call waits until the platform crate
    asks the system first (rule 28). The Edit menu part is measured and built (rule 29).
12. **Closing the last window.** Decided and built: it quits the app on every system, so a closed app holds no key in
    memory (rule 31).
13. **Idle auto-lock.** The client has none. A person can lock by hand or quit (section 4). Needs a product decision:
    whether to add one, after how long, and what happens to work in progress.
14. **Log lines of the runtime.** Decided and built: the request dump is gone, the system log was measured, the
    client reads no `RUST_LOG`, and the capped targets are `WINDOW_TARGETS` and the rows of `LOG_CAPS` (rule 33;
    `apps/client/src/logging.rs`).
15. **The request filter of ADR 0017 section 2.6.** That section asks desktop builds for a filter that cancels
    every request that is not the app's handler or `blob:`. The copy has the navigation handler only. Needs a
    decision how the filter is built. Measured on WKWebView: the policy alone does not hold the rule (rule 2); the
    copy closes the paths found. Measured on WebKitGTK 2.54.4: the one path found was the press on a link, and the
    copy closes it (entry 1 has the kinds of request, and those with no result).
16. **Webview checks on macOS.** Decided: the list and the results are in
    [desktop-client-webview-checks.md](desktop-client-webview-checks.md).
17. **Downloads.** Decided and built (rule 3); measured on WKWebView and WebKitGTK.
18. **The memory residue of the UI.** Decided: it is risk R3 of
    [ADR 0002 section 2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks), for typed
    secrets, the shown seed and message text, in the client process and in the helper processes of the webview. What was
    measured is in section 5.1.
19. **Window restoration on macOS.** Decided and built in the copy, measured on a bundled build (rule 26). The
    packaged app repeats the check (entry 21).
20. **User defaults and library environment variables.** macOS measured and pinned (rule 36). On Linux the variables
    that rule 36 lists stop the start. Measured with a release build on WebKitGTK 2.54.4, before they were on the
    list: `AT_SPI_BUS_ADDRESS` sent the accessibility tree of the whole page to the bus it named;
    `WEBKIT_INJECTED_BUNDLE_PATH` made the web process load a library from the folder it named;
    `WEBKIT_ENABLE_DEBUG_PERMISSIONS_IN_SANDBOX` showed the web process two more folders of programs; and with
    `SNAP`, `SNAP_NAME` and `SNAP_REVISION` all set, as in a program started from a snap package, the web process ran
    with no sandbox although it was asked for. `WEBKIT_FORCE_SANDBOX=0` changes nothing, because the client sets it.
    Options of the script engine (`JSC_...`) opened no port, and a module named by `GTK_MODULES` was not loaded.
    `LD_PRELOAD` and its kind act before any code of the client, so no list reaches them. The stored setting
    `enable-inspector-keybinding` of GTK, off by default, let a shortcut open the inspector of GTK; the copy refuses
    it. A start with a screen reader running was not measured.
21. **The packaged app.** Decided for the local bundle: its identifier is `io.github.haskou.pigeonswarm.dev`, its
    fields are those of rule 37, its signature is ad-hoc with the hardened runtime and no entitlement, and
    [`docs/dev.md`](../dev.md#macos-app), "macOS app", makes and checks it. It is a local build, not a release (ADR 0004
    section 13.5). Checked by hand on a Mac (macOS 27.3): the release build, the files of the bundle, the fields of
    `Info.plist` (rules 8 and 37), and the signature with no entitlement, whose check fails after one changed byte. On
    2026-12-23 and 2026-12-24 its window also came, on an empty profile with no account; what the page showed was not
    checked. Nobody has opened that bundle from the Finder yet. Needs its start from the Finder, the capture of the window (rule 36) on
    that bundle and the release-binary tests of rules 25 and 26 on it, by hand on a Mac;
    the release bundle (ADR 0020 section 4.1, proposed) repeats them.
22. **What the app shows outside its window.** Decided: the window title is one message of the client that
    takes no value (held by `the_window_title_takes_no_value` and `the_launch_configuration_opens_that_window`), and
    the client posts no system notification: no code of `apps/client` or of the copy calls one. No test holds that. A
    change that adds a notification first decides on this page what text it may hold, because other programs can read it
    and a locked screen can show it.
