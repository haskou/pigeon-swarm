<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Security rules of the desktop client

The desktop client is a Dioxus application: a native window that holds a system webview. This page lists the rules
that every change to `apps/client` (package `pigeon-client`) must meet, the threat each rule answers and the test or
guard that holds it. The decision records in [`docs/adr/`](../adr/) are the higher authority: if this page and a
linked section disagree, the linked section wins.

## 1. Scope and status

**What exists today.** `apps/client` is a placeholder. Its `main` runs the start-up guard (`harden_process`, then
the `SSLKEYLOGFILE` refusal, `apps/client/src/startup.rs`) and exits. It opens no window and has no dependency on
Dioxus. On macOS it exits with a refusal at that first call: Linux is the one admitted native target
(`crates/platform/src/target_gate.rs`), so `harden_process` and `ProfileLock::acquire` refuse on macOS and no profile
opens there.

Not built yet: the macOS lift of the target gate
([ADR 0004 section 13.5](../adr/0004-crate-graph.md#135-decision-rows-about-the-crate-graph);
[threat model section 2.2](threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database), "Platforms"), the
window, every screen, the settings file, the client log set-up, screen-capture protection, the patched copy of the UI
runtime in the tree, the packaged app, and every test and guard that this page names under "Held by". A rule without
its test is not met.

**The UI runtime.** The client takes Dioxus 0.7.10 through a patched copy of `dioxus-desktop` 0.7.10, kept in
`vendor/dioxus-desktop` with a `PIGEON-PATCH.md` that lists every changed line
([ADR 0004 section 6, items 5 and 6, and section 7](../adr/0004-crate-graph.md#6-cryptographic-toolkits-below-other-crates);
decided, not built yet). This page calls it "the copy". The copy removes code, denies navigation by default and sends
the page changes over the app's own custom protocol, so the client process opens no socket for its UI.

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

   **Held by:** a wiring test on the launch configuration (one window); a guard rule that bans `new_window` in
   `apps/client/clippy.toml`.

2. **Local content only.** The page loads nothing from the network: no remote script, style sheet, font, image,
   frame, form target or connection, and no name is resolved for it. The only address the page asks is its own
   origin. Two mechanisms hold the rule together: the policy of rule 4, and a request filter that cancels every
   request and navigation that is not the app's own handler or `blob:`
   ([ADR 0017 section 2.6](../adr/0017-image-codec.md#26-the-webview-only-receives-png-generated-by-our-code-ic7)).
   Not built yet: the filter (open decision 15). The policy alone does not hold the rule: a content security policy
   has no directive for a DNS prefetch hint, and whether the system webview applies it to a preconnect hint and to
   WebRTC was not measured.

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
   A download is refused. Not built yet: `wry` 0.53.5 allows every download by default. Its default
   `download_started_handler` returns true (`WebViewAttributes::default` in `src/lib.rs`) and the file goes to the
   download directory of the user (`src/wkwebview/download.rs`). On macOS a navigation that the webview marks as a
   download is not given to the navigation handler, and a response the webview cannot show becomes a download
   (`src/wkwebview/navigation.rs`). WebKitGTK registers the same default handler (`src/webkitgtk/mod.rs`). The copy
   does not touch it. So a download would pass this rule, could load a remote address (rule 2) and would write a
   file outside the profile (rule 25). The copy must install a download handler that returns false (open
   decision 17).

   **Why:** a navigation replaces the app's page with a page of someone else inside a window the user trusts, and a
   download writes bytes of someone else to the disk.

   **Held by:** a wiring test in the copy that calls the navigation closure with the app's address twice, an address
   whose host only starts like the app's, `http:`, `https:`, `mailto:`, `file:`, `about:` and `javascript:`
   addresses; a wiring test in the copy that the download handler is installed and returns false for the app's own
   address and for a remote one; a webview run with a planted anchor that carries a `download` attribute, after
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
     `style` attribute.

   The reason of each directive that is not `'none'`:

   | Directive | What needs it |
   |---|---|
   | `script-src 'self'` | The two scripts of the page, served by the custom protocol |
   | `connect-src 'self'` | The page asks its own origin for edits (`fetch`) and sends events (`XMLHttpRequest`), rule 5 |
   | `style-src 'self'`, `font-src 'self'` | The app's style sheet and fonts |
   | `img-src 'self'` | The app's own images. `blob:` joins it only when the client shows an image it encoded itself ([ADR 0017 section 2.6](../adr/0017-image-codec.md#26-the-webview-only-receives-png-generated-by-our-code-ic7); not built yet) |

   The client keeps this policy or a stricter one; it never passes a wider one to the runtime. `'self'` is only as
   narrow as the routes of the custom protocol: while the asset route serves any file (rule 6), `'self'` names every
   file the user can read.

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
   | `POST /__events`, header `dioxus-data` | page to process | Every DOM event that has a listener, with its data: the value of the field, the values of the enclosing form, the key | Own-page check |
   | `/<name>/...` of a registered asset handler | page to process | Whatever a component registered with `use_asset_handler` | The client registers none |
   | Any other path | process to page | A file, read by `dioxus_asset_resolver::native::serve_asset` | Rule 6 |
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
   | `evaluate_script` (`src/query.rs` of the copy): element focus, scroll and size, `document::eval`, and the `document` head components | process to page | Constant script text only (rule 11). It builds a function from text in the page, which the policy of rule 4 forbids (open decision 2) |
   | The `wry` webview itself, the public field `DesktopService::webview`: `evaluate_script`, `load_url`, `load_html`, `print` | process to page | The client never uses the field, and never calls `DesktopService::print` |
   | The initialization script that switches the context menu off | process to page | Rule 7 |
   | The navigation callback | page to process | Rule 3 |
   | The download callbacks of `wry` | page to system | Rule 3 |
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
   `DesktopService::create_wry_event_handler` and `DesktopService::print`; a guard rule on any use of the field
   `DesktopService::webview` in `apps/client` (a `clippy.toml` ban cannot name a field; open decision 5).

6. **The asset route serves only the assets shipped with the app.** Every path that is not reserved goes to
   `dioxus_asset_resolver::native::serve_asset` (`src/protocol.rs` of the copy). The route answers only for a file
   shipped with the app. It refuses an absolute path of the file system, a path with a `..` component, a
   percent-encoded form of either and a link that leaves the asset directory, each with 404 and without reading a
   file. Its responses carry no `Access-Control-Allow-Origin` header.
   Not built yet: version 0.7.10 of the resolver serves any existing absolute path as it is, joins any other path
   to the bundle directory with no check for `..`, sends `Access-Control-Allow-Origin: *` with every asset and
   serves a `.js` file as script (`src/native.rs`). The copy removed that header from the index page only. The
   change of the copy is open decision 3.

   **Why:** until this rule is built, `'self'` in the policy of rule 4 names every file the user can read. One
   injected `script` element that names a file at a known path would pass `script-src 'self'` and run in the page
   that holds the channels of rule 5, and `connect-src 'self'` would let it read the profile files through the same
   route. The policy is no second line until then.

   **Held by:** wiring tests in the copy: a request for `/etc/passwd`, for a file in a temporary directory, for a file
   of the profile directory, for `/assets/../../x`, for the same path with `%2e%2e`, and for a symlink inside the
   asset directory that points outside it each gets 404 and no file is read; a shipped asset gets 200 with no
   `Access-Control-Allow-Origin` header. A webview run in which a planted `script` element that names a file outside
   the bundle does not run. WKWebView: manual step.

7. **The webview shows no context menu.** In no state: on selected message text, on a secret field before and
   after "Show", on the seed view. The copy switches the menu off with an initialization script that cancels the
   `contextmenu` event. It installs the script only when `disable_context_menu` of the configuration is true, and
   the default is true outside debug builds (`Config::new` in `src/config.rs`; `src/webview.rs`). The client never
   calls `Config::with_disable_context_menu`. A debug build shows the menu, so daily work does not show a
   regression of the release build. Not measured: that a release build shows no menu, and which items the system
   webview offers when it does.

   **Why:** the context menu of a system webview acts on selected text and on a field: it can hand the text to
   another program or to a search in the browser, and it can paste, correct and fill a field. The closed list of
   rule 5 names none of these.

   **Held by:** a guard rule that bans `Config::with_disable_context_menu` in `apps/client/clippy.toml`; a wiring
   test in the copy that the release configuration installs the script; a webview run on the release build in which
   a secondary click and a control-click on selected message text, on a secret field and on the seed view show no
   menu. WKWebView: manual step.

8. **The page takes no file, no dropped content and no device.** No screen of this milestone renders a file input,
   takes a dropped file, or asks for a camera or a microphone. Three paths are open by default in the runtime. The
   copy installs the drag-and-drop callback (`disable_file_drop_handler` is false in `Config::new`), which gives the
   process the paths of files dragged over the window. `wry` opens its own file panel for a file input that has no
   listener, and answers "grant" to every media-capture request of the webview
   (`src/wkwebview/class/wry_web_view_ui_delegate.rs`). Whether the callback is switched off and whether the two
   `wry` defaults are changed is not decided (open decision 6).

   **Why:** each of the three hands the page something from outside the app (a path, a file, a device) on the word
   of a page that may hold injected content.

   **Held by:** a render test over every screen and state: the output holds no `input` of type `file`, no anchor with
   an `href`, no `form` with an `action`, no `contenteditable` attribute and no `video` or `audio` element; a wiring
   test on the launch configuration for the state of the drag-and-drop callback that open decision 6 fixes; a
   release-binary test on the packaged app: its `Info.plist` holds no usage text for the camera or the microphone
   and its signature holds no entitlement for either.

9. **No web inspector in the release binary.** The copy never calls `with_devtools`, and no manifest enables the
   `devtools` feature of `wry` or of `dioxus`. The client never enables the `desktop` feature of `dioxus`: it
   switches the default features of `dioxus-desktop` on. In the crates.io release `devtools` is among them; in the
   copy the default set is empty and the feature `devtools` enables nothing, so the ban guards the day the copy
   goes away (ADR 0004 section 6, item 5). `wry` enables the inspector by default in a build with debug assertions,
   so a debug build has one and is never distributed.

   **Why:** the inspector reads and rewrites the page, and with it every secret on screen.

   **Held by:** a release-binary test: the resolved feature set of the release build holds no `devtools` feature, and
   the release binary does not contain the inspector switch (`developerExtrasEnabled` on macOS, which `wry` compiles
   only with debug assertions or the feature).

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
    front end.

    **Why:** markup from a peer would run script in the page that holds the channels of rule 5, or make the webview
    fetch and decode the peer's bytes.

    **Held by:** a guard rule that fails on `dangerous_inner_html` in `apps/client`; the planted-payload test of
    rule 13.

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

    **Held by:** the render test itself, one case for each source and each screen that shows it.

### 2.3 Secrets in the state of the UI

A secret here is a password, a recovery seed or any part of one, the answer to the seed confirmation, and any key.

14. **No UI state holds a secret.** No signal, store, memo, context value, prop or field of a model type holds one.
    A model type has no `Debug`, `Display`, `Serialize` or `Clone` path to a secret
    ([ADR 0001 section 2.7.2, invariant 3](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)).

    **Why:** UI state lives as long as the screen or the app, is copied on every render and is not wiped.

    **Held by:** a wiring test that gives the submit handler a planted secret and finds it in no model value
    afterwards; a render test of the model state after that submit, whose output holds no planted text; code review
    of every secret field
    ([ADR 0001 section 2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed)
    names the client code a review point).

15. **A secret field is read once, on submit, into a zeroizing type, and then cleared.** The value goes straight
    to the entry point that takes it (`Password::for_set`, `Password::for_unlock`, the seed parser of the SDK). The
    field is cleared after every submit, also a failed one, and when the screen is left
    ([ADR 0002 section 2.10, R3](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks);
    [client design notes](../../design/client/nest/NOTES.md#1-security-relevant-ui-claims), SEC-08 and SEC-11).
    Undo restores nothing of a cleared value (the Edit menu of rule 29 has an Undo item; what it does after the
    client clears a field was not measured).
    Between the focus of a secret field and its submit, no request to `__events` carries a character of the field, a
    key or composed text. The submit carries the value once.
    What the runtime does today works against this. The page script (`serialize.ts` of `dioxus-interpreter-js`)
    sends field content with these kinds of event:

    - every keyboard event carries the key;
    - every event that is an `InputEvent` (`input`, and `beforeinput` when an element listens for it) and every
      `input`, `change`, `click`, `submit` and `reset` event carries the value of its target and every value of the
      enclosing form;
    - every composition event carries the text an input method composed.

    It does so for any element as soon as one element of the page listens for that kind of event, because listeners
    of bubbling events are attached to the root (`core.ts`). One key listener anywhere on a screen with a secret
    field (a shortcut, Enter to submit, Escape to close) would send a 64-character seed as 64 requests of one key
    each. The field component that meets this rule is not designed, and the closed list of events that a screen with
    a secret field may send (for example the click on "Show") is part of that design (open decision 7).

    **Why:** every crossing leaves copies of the secret in buffers that are not wiped (section 5.1), and each piece
    can reach the request dump of rule 33.

    **Held by:** a wiring test of the submit handler (the value arrives once, the field is empty afterwards, a retry
    asks again); a webview run that types a planted secret made of characters that appear nowhere else in the run.
    It lists every request to `__events` between focus and submit and compares the list with the closed list of open
    decision 7. No request before the submit holds a single planted character in a header or in the body, and
    exactly one request, the submit, holds the value. Then it submits and uses Undo: the field stays empty.
    WKWebView: manual step.

16. **The attributes of a secret field.** Every secret field (password, repeated password, restore seed, seed
    group answer, confirmation password) is masked by default with `type=password`, and "Show" is an explicit
    action. Before and after "Show" it carries `autocomplete` off, `autocapitalize` none, `autocorrect` off,
    `spellcheck` false and the opt-outs of password managers
    ([client design notes](../../design/client/nest/NOTES.md#1-security-relevant-ui-claims), SEC-34). The field that
    takes the whole seed is one field with these attributes (SEC-51).

    **Why:** spell checking, suggestions, keyboard learning and autofill copy the typed text to other parts of the
    system.

    **Held by:** a render test that reads the attributes of each secret field before and after "Show" (the proof SEC-34
    asks for).

17. **The seed on screen.** The seed text exists in the UI only inside the closure of `expose_for_display` and in
    the node that closure builds. It is not selectable, has no copy control, and is dropped when the view closes
    (SEC-01, SEC-03;
    [ADR 0001 section 2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed)).
    "Not selectable" is behaviour of the webview: a render test sees the attribute or the class and not that Select
    All and Copy leave the seed out, so rule 28 checks it in a webview.
    While the seed is shown, copies exist that the client cannot wipe. They are a stated residual (section 5.1), not
    a closed risk.

    **Why:** the one-time display is the only exit of the seed in clear, and the text the UI renders is outside the
    control of the crypto crate.

    **Held by:** a render test (before "Show my seed" the output holds no seed text; after the view closes no state
    holds it); a wiring test that `expose_for_display` is called once, from the "Show" handler; the webview run of
    rule 28.

### 2.4 The settings file

Not built yet: the file, its reader and the path function. The node has no configuration file (every node setting
is a command-line flag, see the [node guide](../guide/node.md)), so no file format exists in the repository to
reuse. What is fixed here is how the file is validated and protected. Its location, name, format and key names are
not specified (open decision 8).

18. **The location comes from `pigeon-platform`.** One function of `pigeon-platform` returns the path for each
    operating system. `apps/client` holds no platform `cfg`
    ([ADR 0004 section 13.2](../adr/0004-crate-graph.md#132-dependency-rules-checked-in-ci)). No such function
    exists today: `crates/platform/src/data_dir.rs` is the node's data directory, on Linux only.

    **Why:** one reviewed place decides where a file with node addresses and unlock settings may live.

    **Held by:** a guard rule (`Rule::PlatformCfg` of `just guards`, built); a wiring test of the path function for each
    target.

19. **Owner-only, and never through a link.** The file is readable and writable by its owner only (mode `0600`
    in a directory of mode `0700`). It is opened without following a link and judged on the open descriptor, as the
    node's data directory is. A file or a parent that another local user can reach is refused, never repaired.
    `apps/client` cannot write a file itself (the file-ban block of `apps/client/clippy.toml`), so any write goes
    through `pigeon-platform`.

    **Why:** another local user who can edit the file could point the client at a node of their own or change the unlock
    budget.

    **Held by:** wiring tests of the reader (wrong mode, wrong owner, a symlink, an unsafe parent: each refused); the
    clippy ban list (a guard rule, built).

20. **Every key is validated into a type before use, and nothing is clamped.** The file is read once at start,
    before any value is used. An unknown key, a repeated key, a value of the wrong kind and a value outside its
    range are each a typed error that names the key and both ends of the range, as the node does for its flags
    (`crates/node/src/flag_range.rs`). No value is clamped and no default replaces a bad value. A missing key takes
    its documented default. The error text carries no other content of the file.
    Values the file can carry, with the type that validates each. An ADR names only the first two as settings;
    whether the other two are keys of the file is part of open decision 8:

    | Setting | Validated by | Range | Default | Key name |
    |---|---|---|---|---|
    | Unlock time budget | `UnlockBudget::new` | 250 to 3000 ms | 1000 ms ([ADR 0002 section 2.5.1](../adr/0002-password-kdf.md#251-raising-m-on-unlock-the-floor-re-wrap)) | not specified |
    | Interval of the own-list re-check | `RecheckSettings::new` | minimum at least 5 minutes, minimum not above maximum; no upper end is specified | 15 to 45 minutes ([ADR 0027 section 10](../adr/0027-own-device-list-change-notice.md#10-values-and-stored-forms-of-the-notice)) | not specified |
    | History page size | `HistoryPageSize::new` | 1 to 100 | 50 ([ADR 0028 section 2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread)) | not specified |
    | Node addresses | `check_node_address` of the SDK | a canonical multiaddr of 1 to 255 bytes whose last component is `/p2p/<peer id>`; the number of addresses is not specified | none | not specified |

    **Why:** a silent clamp or default hides a wrong file, and a value used before validation is an unchecked input.

    **Held by:** one wiring test for each key and each end of its range, one for an unknown key, and one that a bad
    value never yields the default.

21. **What the settings file never holds.** No secret. No key-derivation parameter and no `pinned` flag: those
    are read only from the authenticated wrap
    ([ADR 0002 section 2.5.1](../adr/0002-password-kdf.md#251-raising-m-on-unlock-the-floor-re-wrap)). Nothing that
    rule 36 forbids. No environment variable sets or overrides a setting.

    **Why:** the file is not authenticated; anything it could weaken would be weakened by whoever can write it.

    **Held by:** a wiring test over the closed list of keys; a wiring test that no environment variable changes a
    parsed value.

### 2.5 Two instances and the shared key store

22. **One profile directory for each instance.** An instance works on one profile directory, named by a start
    argument. The name of the argument and the default directory are not specified (open decision 9). The start
    arguments are a closed list: an unknown or a repeated argument is a typed error, and the process exits before it
    opens a window, a key store or the profile (rule 36).

    **Why:** two accounts on one machine must not share files.

    **Held by:** a wiring test of the argument parser (each listed argument, an unknown one, a repeated one).

23. **The profile lock refuses a second open.** A second instance on the same directory gets
    `ProfileError::AlreadyOpen` from the SDK, which takes `ProfileLock::acquire` before it reads any file
    (`crates/platform/src/profile_lock.rs`; built, Linux only), and shows its own message. It never waits for the
    lock, never removes it and never opens the files. On macOS every open is refused with
    `ProfileError::TargetRefused` until the lift of the target gate (section 1), so the rule cannot be shown there
    before the lift.

    **Why:** two writers on one profile destroy or strand its keys
    ([ADR 0008 section 2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)).

    **Held by:** a wiring test that starts a second open on a held directory and gets the refusal.

24. **Two profiles share the key store of the operating system and never touch each other's items.** At tier T1
    both profiles use the same store and the same store mark
    ([ADR 0008 section 2.7](../adr/0008-keystore-second-factor.md#27-the-factor-port), "Prepare and the store
    mark"). The attempt list of a profile names only its own items, and a clean-up removes only names on that list,
    never by a search of the service, by age or by pattern
    ([ADR 0008 section 2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)). Two first-run set-ups at
    the same time must both succeed: two marks made by such a race are both valid, and a store with more than three
    marks refuses new set-ups (ADR 0008 section 2.7).
    Not built yet: the T1 adapter for the macOS Keychain. ADR 0008 has no text for item names and the store mark on
    macOS (open decision 10).

    **Why:** a clean-up in one profile that removed the item of another would lock that profile out of its key.

    **Held by:** a wiring test against a real store with two profile directories (clean-up isolation; two first-run T1
    set-ups at once). On Linux it runs against the Secret Service; on macOS it waits for the adapter.

### 2.6 What the app leaves on disk

25. **The webview keeps nothing on disk.** The webview runs with the non-persistent data store (`with_incognito`
    of `wry`, which selects `WKWebsiteDataStore::nonPersistentDataStore` on macOS). The client uses no
    `localStorage`, `sessionStorage`, IndexedDB, cookie, Cache API or service worker, and never calls
    `Config::with_data_directory`. A session changes files in the profile directory and nowhere else.
    Not built yet: the `Config` of the runtime has no switch for it, and the copy builds the webview itself, so the
    copy needs one more change (open decision 4).

    **Why:** a persistent store would write page data, and possibly rendered secrets, outside the encrypted profile
    ([threat model section 2.2](threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)).

    **Held by:** a wiring test that the webview is built non-persistent; a guard rule that bans
    `Config::with_data_directory` in `apps/client/clippy.toml`; a release-binary test on the packaged app. It runs
    a session with a planted seed on screen and planted message text and ends with a real quit. It compares the
    files before and after in the user's home, in the per-user cache and temporary directories (the ones
    `getconf DARWIN_USER_CACHE_DIR` and `getconf DARWIN_USER_TEMP_DIR` name on macOS, which are outside the home
    directory and where the helper processes of the webview can write) and in the directory of the user's crash
    reports. Changes are in the profile directory only, and no new or changed file holds a planted string.

26. **The window is not restorable and the client keeps no saved window state.** On macOS AppKit can keep
    restoration data for the windows of an app, outside the app's own files. `tao` 0.34.8 never switches restoration
    off for a window and answers yes to `applicationSupportsSecureRestorableState`
    (`src/platform_impl/macos/app_delegate.rs`); the copy adds nothing. The client switches restoration off for its
    window, and a session leaves no saved state that holds window data.
    Not built yet, and not measured: whether the window of the client leaves such data and where, whether the data
    holds a picture of the window while a seed or a chat is shown, and whether window sharing type "none" (rule 36)
    keeps a picture out. The switch needs one more change of the copy or a call through `pigeon-platform` (open
    decision 19). SEC-35 of the
    [client design notes](../../design/client/nest/NOTES.md#1-security-relevant-ui-claims) asks to block
    app-switcher snapshots as well as screen capture.

    **Why:** saved window state is a file outside the encrypted profile that may hold what the window showed.

    **Held by:** the release-binary test of rule 25: after the quit, the saved application state of the packaged app
    holds no window data.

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
    Not built yet: no handler of the client runs on that path today. How the field and the seed view stop these
    commands is part of open decision 7.
    Paste into a secret field is allowed (SEC-08). What happens to the pasteboard after a seed was pasted is not
    specified (open decision 11).

    **Why:** the pasteboard is readable by every program of the user, and on macOS it can be synchronised to other
    devices and kept by a pasteboard manager.

    **Held by:** a render test (no copy control; the seed text carries the mark that makes it not selectable); a
    wiring test that no handler of a secret field writes to the pasteboard; a webview run for each secret field:
    type a planted secret, "Show", Select All, then Copy, Cut and a drag of the selection out of the window, after
    which the pasteboard and the drop target hold no planted text. On the seed view: Select All and Copy, after
    which the pasteboard holds no seed character. WKWebView: manual step.

### 2.8 The Edit menu on macOS

29. **The menu bar has an Edit menu with Undo, Redo, Cut, Copy, Paste and Select All.** On macOS the paste
    shortcut reaches a text field of the webview only through that menu item, and the user needs paste for the
    recovery seed and the contact card
    ([ADR 0004 section 7](../adr/0004-crate-graph.md#7-the-image-codec-crate-pigeon-image)). The client keeps the
    default menu bar of the runtime (Window and Edit; `default_menu_bar` in `src/menubar.rs` of the copy) or builds
    one with the same Edit items. Cut and Copy exist for ordinary text; on a secret field and on the seed view they
    copy nothing (rule 28), and Undo restores no cleared secret (rule 15). The menu has no icon and no item that
    opens an inspector, another window or a file. The menu at run time holds the reviewed items and no other. Not
    measured: whether AppKit adds items of its own to a menu named Edit.

    **Why:** without the menu a user cannot paste a seed and would type 64 characters or give up on recovery.

    **Held by:** a wiring test that the menu the client installs holds the paste item and only the reviewed items; a
    manual step on macOS on the release build: read the Edit menu of the running app and compare it with the
    reviewed list, then paste into the seed field and into the contact-card field.

### 2.9 Closing the window and quitting

30. **Quit stops the receive loop and closes the profile.** On quit the client stops the receive loop and the
    re-check and awaits `Handle::close`, which ends the owner thread, zeroizes the root key and releases the
    profile lock ([ADR 0028 section 2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread),
    "Shutdown and drop order"). `tao` ends the process itself after the event loop is destroyed, so this runs before
    the loop ends and not after `launch` returns, which it never does.

    **Why:** a profile that stays open after the user quit keeps its key in memory and its lock held.

    **Held by:** a wiring test that drives the quit path with a test double of the handle (no receive after quit;
    `close` awaited).

31. **Closing the window: not specified.** What closing the one window does on macOS (quit, or stay running
    with no window) is not decided (open decision 12). Until it is, the default of the runtime applies: closing the
    last window ends the event loop, which is a quit under rule 30. The client never keeps a profile unlocked and
    receiving with no window unless that decision says so.

    **Why:** an app that receives with no visible window is unlocked while the user believes it is closed.

    **Held by:** a wiring test that closing the window takes the quit path.

### 2.10 Logs

32. **Where logs go.** The client writes its log to stderr and nowhere else in this milestone: no log file, and
    never the system log of the operating system. The `logger` feature of `dioxus` stays off (ADR 0004 section 6,
    item 5).

    **Why:** stderr of a desktop app is seen only by whoever started it from a terminal; the system log is readable by
    other programs and is kept.

    **Held by:** a guard rule (no system-log crate in the closure of `pigeon-client`, no file writer in its log set-up);
    a release-binary test that a session creates no log file.

33. **What a log line may hold.** No password, seed, key or value derived from one, no character of a typed
    secret ([ADR 0001 section 2.7.1, rule 7](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types)),
    no message text, no record bytes and no lower error text that carries any of these. The subscriber is built as
    the node and the CLI build theirs ([log hygiene of the node](logging.md)): installed with `set_global_default`,
    with no bridge from the `log` crate, behind a cap that no `RUST_LOG` value can raise. The cap holds the targets
    of `dioxus`, `wry` and `tao` at `warn`, and holds the libraries the client links through the SDK and the libp2p
    adapter at the levels the CLI and the node hold them (`crates/cli/src/logging.rs`,
    `crates/node/src/logging.rs`). The client installs a panic hook that prints no message
    ([ADR 0028 section 3, item 8](../adr/0028-where-rules-and-ports-live.md#3-consequences); not built yet).
    One line of the runtime is above the cap: when an event fails to parse, `dioxus-desktop` logs the whole request
    at `error`, with the header that carries the event data (`try_handle_event` in `src/webview.rs`). It must go or
    be capped (open decision 14).

    **Why:** a log outlives the session and is pasted into bug reports.

    **Held by:** wiring tests of the subscriber as the node has them (for every capped target, no `RUST_LOG` value
    raises it); a wiring test that sends and receives a planted text, types a planted secret and finds neither in
    the captured stderr.

### 2.11 Revocation timing

34. **The own-list re-check runs for the whole unlocked life.** Right after unlock the client calls
    `Handle::start_own_list_recheck` once, with every network it uses and with `RecheckSettings`, and stops it only
    at lock and at quit. The default interval is uniform between 15 and 45 minutes for each network, and the floor is
    5 minutes ([ADR 0027 section 8, O1](../adr/0027-own-device-list-change-notice.md#8-open-points);
    `crates/sdk/src/own_recheck.rs`). Nothing runs while the profile is locked.

    **Why:** without it a device that was removed, or an account that gained a key the user did not add, is noticed
    only at the next unlock
    ([threat model section 2.6](threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed)).

    **Held by:** a wiring test with a test clock (started once after unlock, alive across a long receive, stopped at
    lock); a test in which a revocation arrives while the app stays open and is shown. The second needs a public
    test double of the network from the SDK, which does not exist yet.

35. **`run_due_rotations` runs at the open and on every tick.** The client calls `Handle::run_due_rotations` for
    each network when the profile opens and then every `ROTATION_TICK`, 10 seconds, while it is unlocked
    ([ADR 0028 section 2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread);
    `crates/sdk/src/messenger/rotation_run/driver.rs`). The client takes the constant from the SDK and holds no
    number of its own.

    **Why:** the rotation of the write keys after a revocation has a deadline, and the owned handle runs no loop for
    it: the two rotation drivers of `Messenger` are not commands of `Handle` (ADR 0028 section 2.9), so the front
    end makes the call on its tick.

    **Held by:** a wiring test with a test clock (one call at the open, one for each tick, none after lock).

### 2.12 No switch weakens protection

36. **Nothing outside the code changes the tier, the capture protection or the seed display.** No start
    argument, environment variable, Cargo feature, settings key, build profile or user default of the operating
    system:

    - selects or lowers the key-protection tier. The tier follows the rules of
      [ADR 0008 section 2.3](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware) and
      [section 2.9](../adr/0008-keystore-second-factor.md#29-unlock-modes-header-and-aad-no-silent-downgrade), and
      moves down only by an explicit choice of the user on screen;
    - switches screen-capture protection off. It is on for the whole window, always (SEC-35). Not built yet: `tao`
      has the call (`set_content_protection`, window sharing type "none" on macOS; it does nothing on Linux);
    - changes how the seed is shown: once, with no copy, export or second display
      ([ADR 0001 section 2.5](../adr/0001-seed-and-identity-derivation.md#25-only-a-validated-seed-carries-seed-bytes)).

    The start arguments are a closed list, and an unknown or a repeated argument stops the start (rule 22). This
    matters on macOS: AppKit reads pairs of the form `-Key value` on the command line as user defaults that win over
    the stored ones, so an argument the client's parser lets through can change the behaviour of AppKit and of the
    webview without passing any code of the client. The refusal runs before any call of AppKit.
    Two classes of switch do not pass the client's parser at all, and what they change was not measured (open
    decision 20): the stored user defaults of the app, which any program of the user can write, and environment
    variables that a library reads by itself. `wry`, `tao` and `muda` read none, and the copy reads none on macOS.
    On Linux the copy reads `XDG_SESSION_TYPE` and sets `WEBKIT_DISABLE_DMABUF_RENDERER` and `GDK_BACKEND` for
    WebKitGTK and GDK (`disable_dma_buf` in `src/app.rs`), so those libraries read variables of their own, and the
    guard below sees only `apps/client`.

    **Why:** a switch that exists will be set, by a user who follows bad advice or by malware that edits a launcher.

    **Held by:** a wiring test over the closed lists of start arguments and settings keys; a release-binary test that
    starts the binary with one extra `-AnyKey value` pair and gets the typed error and no window; a guard rule that
    `apps/client` reads no environment variable (the start-up guard and the log filter read theirs in reviewed
    places); a release-binary test that the Cargo features of `pigeon-client` are the reviewed list.

37. **The app declares no entry point for other programs.** The packaged app declares no URL scheme, no document
    type, no service and no user activity type, and the client installs no custom event handler (rule 5). `tao`
    delivers the addresses the system asks an app to open as the event `Opened`
    (`src/platform_impl/macos/app_delegate.rs`); the event loop of the copy has no arm for it (`src/launch.rs`), so
    it is dropped, and only a custom event handler would receive it.
    What the app shows outside its window is not specified (open decision 22). Until it is decided the window title
    is a constant and the client posts no system notification, so neither holds a contact name or message text.

    **Why:** a declared scheme, document type or service lets another program or a web page start the app with data
    of its choice; a title or a notification is read by other programs and shown on a locked screen.

    **Held by:** a release-binary test on the packaged app: its `Info.plist` has no `CFBundleURLTypes`,
    `CFBundleDocumentTypes`, `NSServices` or `NSUserActivityTypes` key; the guard rule of rule 5 (no custom event
    handler); a wiring test on the launch configuration that the window title is the constant.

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

## 4. Idle auto-lock: not specified

No rule exists for locking the profile after a time without input. It is not specified whether the client locks by
itself, after how long, or what it does to a message in progress (open decision 13). Until it is decided the client
locks only when the user asks and when it quits.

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
  `harden_process` acts on the process that calls it, never on these helpers
  ([ADR 0001 section 2.12](../adr/0001-seed-and-identity-derivation.md#212-process-hardening-why-rlimit_core--0-is-not-enough-on-linux-and-macos-272-item-4)),
  and the client cannot wipe their memory. On macOS it does not run at all today: it refuses the target (section 1).
  What it does there is part of the lift; the module table of `crates/platform/src/hardening.rs` names the core
  limit only, with no equivalent of the Linux `dumpable` switch. What another process of the same user can read in
  the client process and in the helpers depends on the operating system and was not measured.
- **Memory of rendered and typed secrets.** While a seed is on screen, and while a secret travels from a field to
  the process, copies exist in plain buffers that are never wiped: the nodes of the `VirtualDom`, the edit batch
  (kept until the page acknowledges it), the buffers of `wry`, and the header and the parsed form of an event.
  Message text on screen is in the same buffers. They can reach swap or a hibernation image
  ([threat model section 2.2](threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)). This is the
  same kind of residue as risk R3 of
  [ADR 0002 section 2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks), and wider: R3
  covers the typed password text only. The shown seed is the honest limit of
  [ADR 0001 section 2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed);
  message text is in neither. The wider residue is not accepted in an ADR yet (open decision 18).
- **Screenshots where capture protection is not available.** Not built anywhere yet. On Linux no mechanism exists
  (SEC-35). On macOS the protection must be verified in the packaged app
  ([ADR 0020 section 4.1](../adr/0020-distribution.md#41-macos), proposed). A camera pointed at the screen is never
  stopped.
- **Window restoration data and app-switcher snapshots on macOS.** Not measured (rule 26).
- **The pasteboard.** A pasted seed stays where the user copied it from, in the pasteboard and in whatever keeps
  its history. Until rule 28 is built, Copy and Cut of the Edit menu put the selected value of a revealed secret
  field on the pasteboard.
- **The asset route.** Until rule 6 is built, the policy does not stop an injected script that is a file on the
  machine.
- **Name lookups and connections outside the policy.** DNS prefetch, preconnect and WebRTC under the policy were not
  measured, and the request filter is not built (rule 2).
- **User defaults and environment variables read by AppKit, the system webview and WebKitGTK.** Not measured
  (rule 36).
- **WKWebView behaviour that no automated test covers.** Until a driver exists, the webview checks on macOS are
  manual steps.
- **What the system webview writes to the system log by itself.** Not measured.
- **Debug builds.** They carry the web inspector and the context menu and write a window-state file. They are never
  distributed.

### 5.2 Open decisions

Each entry is "not specified" today. The entry says what is needed to decide it.

1. **The exact content security policy.** Needs the same measurement on WebKitGTK (only WKWebView on macOS arm64
   was measured), a review of the default policy of the copy, and the point at which `blob:` joins `img-src`.
2. **The runtime builds functions from text.** `evaluate_script` wraps each script in a function constructor
   (`src/query.rs`), and a function built from text was refused under the policy. Needs a measurement of which calls
   the client uses go that way (element focus, scroll and size; `document::eval`; the `document` head components)
   and a route for them that needs no evaluation.
3. **The asset route serves any readable file.** Needs a change of the copy that meets rule 6: how the route knows
   the shipped assets (a closed list of names built at compile time, or a check of the resolved path against the
   asset directory), and whether its responses also carry `X-Content-Type-Options: nosniff` (whether the system
   webview honours that header on a custom protocol was not measured).
4. **The non-persistent data store.** Needs a change of the copy: the webview is built there.
5. **The list of changes of the copy.** ADR 0004 section 6, item 5 names three changes (code removed, navigation
   denied by default, no socket for the edits) and the own-page check of the edit route. Every further change needs
   its line there and in `PIGEON-PATCH.md`: the policy header and the scripts as files, the own-page check on
   `__events` and on the message channel, the download handler of entry 17, the window restoration switch of
   entry 19 if it goes into the copy, and the changes of entries 3 and 4. Needs a decision whether the copy also
   removes what the client must never use, so that a guard is not the only holder: the public field
   `DesktopService::webview`, `DesktopService::print`, `Config::with_disable_context_menu`,
   `Config::with_custom_head`, `Config::with_custom_index` and `Config::with_data_directory`. On Linux the webview
   gives the message handler the address of the main frame, so the check on messages holds there only while the
   page has no frame of another origin; needs a decision whether that is enough.
6. **Drag and drop, the file panel and the media-capture answer.** Needs a decision to switch the drag-and-drop
   callback off until a screen takes a dropped file (`Config::with_disable_drag_drop_handler(true)`), with a
   measurement of what the webview then does with a file dropped on the window, and whether the `wry` defaults for
   the file panel and the permission answer are acceptable or must be changed.
7. **The secret field.** Needs a design of a field whose value reaches the process once: the closed list of events
   a screen with a secret field may listen for and send, where the "Show" control sits, and how the screen knows
   the shape of the answer (SEC-06 enables a button on exactly four characters; SEC-11 flags a leading or trailing
   space) without the value on every key. The same design says how a secret field stops Cut, Copy and a drag of
   its value before and after "Show", how the seed view stays out of Select All and Copy, whether the copy drops an
   event of a secret field that is not the submit before it parses it, and what Undo does after a clear. Needs the
   measurements of rules 15 and 28 in both webviews.
8. **The settings file.** Needs the location for each operating system, the file name, the format, the name of
   every key, the upper end of the re-check interval, a limit on the number of node addresses, and whether the
   client writes the file or only reads it. ADR 0002 section 2.5.1 says the unlock budget is "a value in the
   validated configuration file" and names no file, format or key; that ADR needs the amendment once these are
   decided.
9. **The profile directory.** Needs the name of the start argument, the default directory for each operating
   system and the closed list of every other start argument.
10. **T1 on macOS.** Needs the ADR 0008 text for the Keychain adapter: item names, the store mark, and how two
    profiles share the store.
11. **The pasteboard after a seed paste, and the Edit menu at run time.** Needs a decision whether the client
    clears the pasteboard, and the stated limits (synchronised pasteboards, pasteboard managers). Needs a
    measurement of the items AppKit adds to the Edit menu, and a decision for each.
12. **Closing the last window on macOS.** Needs a product decision: quit, or stay running.
13. **Idle auto-lock.** Needs a product decision: whether, after how long, and what happens to work in progress.
14. **Log lines of the runtime.** Needs the removal or the cap of the request dump in `try_handle_event`, the list
    of capped targets for the client, whether the client reads `RUST_LOG` at all, and a measurement of what the
    system webview logs by itself.
15. **The request filter of ADR 0017 section 2.6.** That section asks desktop builds for a filter that cancels
    every request that is not the app's handler or `blob:`. The copy has the navigation handler only. Needs a
    decision how the filter is built. An amendment that the policy alone holds the rule is not an option until
    DNS prefetch, preconnect and WebRTC are measured under the policy in WKWebView and WebKitGTK.
16. **Webview checks on macOS.** Needs a list of the manual steps (rules 3, 4, 6, 7, 15, 28 and 29) and where their
    results are recorded.
17. **Downloads.** Needs a change of the copy that installs a download handler which returns false, and a
    measurement that an anchor with a `download` attribute and a response the webview cannot show then write no
    file and load no remote address, in WKWebView and WebKitGTK.
18. **The memory residue of the UI is not accepted in an ADR.** R3 of ADR 0002 section 2.10 covers the typed
    password text, and ADR 0001 section 2.5.1 states the limit for the shown seed. Neither covers a typed seed in
    the buffers of the UI runtime and of the webview helper processes, or message text. Needs an ADR amendment that
    states the wider residue and accepts it or asks for more.
19. **Window restoration on macOS.** Needs a measurement of what a session of the packaged app leaves as saved
    application state and whether it holds a picture of the window, and the place of the switch: one more change of
    the copy, or a call through `pigeon-platform` (`apps/client` holds no `unsafe` and no platform `cfg`).
20. **User defaults and library environment variables.** Needs a measurement of which user defaults of the app
    change the behaviour of AppKit and of WKWebView (window restoration and the inspector first), which of them the
    client pins at start, and which environment variables of WebKitGTK change the sandbox or the inspector in a
    release build.
21. **The packaged app.** The release-binary tests of rules 8, 25, 26 and 37 need the packaged app: its bundle
    identifier, its `Info.plist` and its signature. ADR 0020 section 4.1 is proposed and the macOS build of this
    milestone is a local build, not a release (ADR 0004 section 13.5). Needs the place where the bundle is
    described and where these tests run.
22. **What the app shows outside its window.** Needs a product decision on the window title and on system
    notifications: whether the client posts any, and what text they may hold.
