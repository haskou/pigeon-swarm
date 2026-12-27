<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm patch of `dioxus-desktop` 0.7.10

`vendor/dioxus-desktop` is the crates.io release `dioxus-desktop` 0.7.10 with code removed, the
edit transport replaced (see "Edit transport") and checks added (see "Own-page check", "Content
security policy", "Closed surface" and "Event route"). The root manifest points
`[patch.crates-io]` at this folder, so `pigeon-client` uses this copy and no other.

The folder was read for security at commit `94289df713bbb81096d344caab0cc116b87f2791` (as text;
nothing was run in that reading), when its content had the git tree hash
`0462accb28493787c2b612ab914a2bd1d6ffddd2` (`git rev-parse <commit>:vendor/dioxus-desktop`
prints it). That reading took every line that changed since commit
`7aa18ac5abffc917978c5d83aa8226e860875870`, and the list of the files that differ from the release.
The older changes to the release were read at that earlier commit, also as text, when the tree hash was
`349c3223a6767453f11c91b151c85f26cf3bde97`; the later reading did not read them again.
Changed between the two: `muda` without `libxdo`, no default menu bar on Linux,
the start of the webview library on Linux (`src/webkit_env.rs`), the check of its sandbox, the
message without a webview and the refused GTK inspector (`src/webkit_sandbox.rs`, with the `gtk`
dependency), the refused press on a link, the script against a held Enter key, `tao` without its
feature `x11`, the removed option `with_disable_dma_buf_on_wayland`, the words on the stored state of
AppKit (`src/input_defaults.rs`, comments and one test name), tests that build the webview attributes
without a context, and the removal of `.cargo-ok` and `.vscode/settings.json`.
Changed after the later reading, and read on its own: the default menu bar takes its words from the
client (`src/menubar.rs`, `src/config.rs`, `src/desktop_context.rs`, `src/webview.rs`, `src/lib.rs`),
this file, and `SHA256SUMS`, which was added and holds the sha256 of every other file as it is now.
`tools/guards/metadata_check.py` holds the reviewed sha256 of `SHA256SUMS`; a changed file fails
`just guards-scan`.

## Pristine source

- Pristine file: `dioxus-desktop-0.7.10.crate` from crates.io, unpacked before any change.
- Its sha256 is `236deb81f1a04de704fb80cf7838c65607441c76914de2e036709540c540a39d`.
- Licence: `MIT OR Apache-2.0` (Jonathan Kelley and the Dioxus authors); the patched files keep
  the crate's own licence.
- Removed from the unpacked crate: `.cargo-ok` (a mark of cargo), `.vscode/settings.json` (editor) and
  `Cargo.lock` (the root build uses the lock file of the repository).
- To read only the changed lines, unpack the `.crate` beside this folder and run
  `diff -ru dioxus-desktop-0.7.10/src vendor/dioxus-desktop/src` and
  `diff -u dioxus-desktop-0.7.10/Cargo.toml vendor/dioxus-desktop/Cargo.toml`.
  Most changed lines carry no marker comment; code added after the first spike says
  "Pigeon Swarm patch" in a comment or a module header. Added files: `PIGEON-PATCH.md`,
  `src/own_page.rs`, `src/source_rules.rs` (tests only), `src/input_defaults.rs`,
  `src/webkit_features.rs` (macOS only), `src/wiping_alloc.rs`, `src/malloc_scribble.rs`,
  `src/webkit_env.rs`, `src/webkit_sandbox.rs`.

## Why

The client needs a window, a webview, the menu bar, the custom protocol, IPC and the edit queue.
Upstream also links a tray icon, global hotkeys, native file dialogs, an image decoder, a call
that hands URLs to the operating system, and the hot-reload client. Each is attack surface or a
dependency subtree the client never uses, and none is behind a Cargo feature upstream.

## `Cargo.toml`

- Removed dependencies: `image`, `infer`, `rfd`, `tray-icon`, `global-hotkey`, `webbrowser`,
  `dioxus-devtools`.
- Removed with the edit transport: `tungstenite` (both target tables), `rand`, `subtle`. They
  left the closure of `pigeon-client` together with `httparse`, `sha1`, `data-encoding`,
  `rand_core` 0.9, `rand_chacha` 0.9, `getrandom` 0.3 and three crates of other targets
  (`r-efi`, `wasip2`, `wit-bindgen`).
- Removed with the window-state code: `signal-hook` (`cfg(unix)`).
- Added: `zeroize` 1.9.1 (already in the workspace and the lock): the event body, the form data
  and the edit batches are wiped.
- Features: `default = []` (was `tokio_runtime`, `transparent`, `devtools`); `devtools = []`
  (was `wry/devtools`, `dep:dioxus-devtools`, `dioxus-signals`). The name stays so a caller that
  names the feature still resolves; it switches nothing on.
- `tokio` (feature `tokio_runtime`): the features `fs` and `io-util` are gone, so the list is
  `sync`, `rt-multi-thread`, `rt`, `time`, `macros`. Upstream used them only for an import of
  `tokio::fs::File` and `tokio::io::AsyncReadExt` in `src/file_upload.rs` that no code called (the
  file reads dropped files with `std::fs`); the import is removed with them. `deny.toml` bans the
  `fs` feature of `tokio` for every crate of the lock (no `tokio::fs` mutator outside the key-file
  store, ADR 0004 section 8).
- Added on Linux: `gtk` 0.18.2, the release that `tao` and `wry` already bring; no package is new in the
  lock. Neither of them exports it again. The refusal of the GTK inspector and the message without a
  webview need it.
- `muda`: `default-features = false` and the feature `gtk` alone, so its feature `libxdo` is off.
  With it the program needed `libxdo.so.3` and did not start on Arch or CachyOS, whose package
  has another version of that library. The crates `libxdo` and `libxdo-sys` leave the lock.
- `tao`: `default-features = false` and the feature `rwh_06` alone (`wry` takes its window handle),
  so its feature `x11` is off. With it `tao` starts a thread on every X11 session
  (`src/platform_impl/linux/device.rs`) that asks the display for the raw key events of every
  program and never frees them (no `XFreeEventData`), so the code of each typed key stays in the
  memory of the client. The feature `rwh_05` had to go with it: that code of `tao` names `x11-dl`
  with no check of the feature, and nothing here uses the old handles. The X11 window itself is
  drawn by GTK and needs neither. On X11 `tao` now gives no raw window or display handle; no code
  of this copy or of the client asks for one. The crates `x11-dl`, `gdkx11-sys`, `x11` and
  `raw-window-handle` 0.5 leave the lock.
- Removed the build script: the line `build = "build.rs"` and the build dependency
  `lazy-js-bundle`. See "Build script".

## Files deleted

| File | What it was | Why removed |
| --- | --- | --- |
| `src/trayicon.rs` | tray icon types, `init_tray_icon`, `default_tray_icon`, `use_tray_icon` | tray icon support (`tray-icon`) |
| `src/shortcut.rs` | `ShortcutRegistry`, `ShortcutHandle`, `IntoAccelerator`, key-code tables | global hotkeys (`global-hotkey`) |
| `src/mobile_shortcut.rs` | fake `global-hotkey` types for iOS and Android | only `shortcut.rs` used it |
| `src/default_icon.rs` | `DioxusIconTrait`, `default_icon`, `icon_from_memory`, `icon_from_path` | image decode (`image`); the tray icon type |
| `src/assets/default_icon.bin`, `src/assets/default_icon.png` | the fallback icon (raw RGBA and PNG) | only `default_icon.rs` read them |
| `src/assets/dev.index.html` | debug index page with the hot-reload toast script and markup | hot-reload UI; debug and release now serve `prod.index.html` |
| `architecure/Desktop Event Architecture.png` | a drawing for readers of the source | no code reads it, and the image builds refuse a file name with white space |
| `build.rs` | the build script: a warning for Windows GNU targets, a copy of workspace examples into the crate when `DIOXUS_RELEASE` is set, and `lazy_js_bundle` over `src/ts` | see "Build script" |

## Files changed

### `src/lib.rs`

- Removed `mod default_icon`, `mod shortcut`, `mod mobile_shortcut`, `pub mod trayicon`.
- Removed the re-exports `default_icon`, `icon_from_memory`, `icon_from_path`, `HotKeyState`,
  `ShortcutHandle`, `ShortcutRegistryError`.
- Added `mod own_page` (see "Own-page check"), `mod input_defaults`, `mod webkit_features`
  (macOS), `mod wiping_alloc`, `mod malloc_scribble` and `#[cfg(test)] mod source_rules`.
- Added the re-exports `pub use config::EmbeddedAsset` (the closed list of files, rule 6),
  `pub use protocol::DEFAULT_CONTENT_SECURITY_POLICY` (the client's test compares against it),
  `pub use wiping_alloc::WipeOnFree` and `pub use malloc_scribble::scribble_freed_memory` (see
  "Freed memory").
- Added `mod webkit_env` with the re-export `prepare_webkit_environment`, and `mod webkit_sandbox` with
  the re-exports `check_webkit_sandbox`, `show_plain_message` and `SandboxUnavailable`: the start of the
  webview library on Linux, the check of its sandbox, and the message without a webview (see "Web
  process on Linux").

### `src/ipc.rs`

- Removed the `UserWindowEvent` variants `GlobalHotKeyEvent`, `TrayIconEvent`, `TrayMenuEvent`
  (types of the removed crates) and `HotReloadEvent` (`cfg(feature = "devtools")`).

### `src/launch.rs`

- Removed the four event-loop arms of the variants above.
- `IpcMethod::BrowserOpen` now does nothing (see "Lines changed, not removed").
- `launch_virtual_dom_blocking` first calls `input_defaults::pin` (see "Closed surface" 9).
- `Event::LoopDestroyed` calls `App::handle_loop_destroyed`, which drops every page (see
  "Closed surface" 12).

### `src/app.rs`

- Tray: field `tray_icon_show_window_on_click`, `set_tray_icon_receiver`,
  `handle_tray_menu_event`, `handle_tray_icon_event`.
- Hotkeys: `SharedContext::shortcut_manager`, `set_global_hotkey_handler`,
  `handle_global_hotkey`.
- Hot reload: `connect_hotreload`, `handle_hot_reload_msg`, `send_toast_to_all` (all
  `cfg(feature = "devtools")`), and the `Duration` import only they used.
- External URLs: `handle_browser_open`, the only caller of `webbrowser::open` for the
  `browser_open` IPC message.
- Edit socket: the import of `EditWebsocket`, the field `SharedContext::websocket` and
  `EditWebsocket::start()`, which bound the listener when the app started.
- Window state and float: `float_all`, the menu arm `"dioxus-float-top"`,
  `connect_preserve_window_state_handler` (a SIGINT/SIGTERM thread), `persist_window_state`,
  `resume_from_state`, `PreservedWindowState` and `restore_file` (a JSON file in
  `$DIOXUS_SESSION_CACHE_DIR` or `$TMPDIR`, outside the profile; debug builds only).
  `handle_menu_event` now does nothing; `handle_loop_destroyed` clears `webviews`.
- Web inspector: field `show_devtools` and the menu arm `"dioxus-toggle-dev-tools"`. The arm
  called `WebView::open_devtools`, which `wry` compiles only with `debug_assertions` or its
  `devtools` feature; with `wry/devtools` gone the release build did not compile (E0599).
- Linux: `disable_dma_buf` is gone, with the setting that switched it. `App::new` panics when nobody
  asked for the sandbox of the web process (see "Web process on Linux").

### `src/menubar.rs`

- Removed the debug-only menu item "Toggle Developer Tools" (its handler is gone).
- Removed the type alias `DioxusMenuIcon` (`muda::Icon`); only `default_icon.rs` used it.
- Removed the debug-only Help menu with "Float on Top". The default menu bar is Window and Edit
  in every profile; Linux has none (see "`src/config.rs`").
- Added `MenuTexts`: the two titles and one word for each item of the default menu bar. The items,
  their order and what they do are a fixed list in this file; the caller gives words only, and the
  shortcuts stay those of `muda`. `default_menu_bar` takes the words and is `pub(crate)`. A unit
  test compares the list and the place of each word on every system.
- Added `rename_default_menu_bar`: it sets the words of the existing items and adds, removes or
  replaces none. Two unit tests on Linux build the items and rename them.

### `src/desktop_context.rs`

- Removed `DesktopService::create_shortcut`, `remove_shortcut`, `remove_all_shortcuts`.
- Added `DesktopService::set_menu_texts`, which gives the default menu bar other words while the
  window is open (the app can change its language). A menu of `Config::with_menu` is not touched.
- Removed `DesktopService::devtool` (opened the web inspector in debug builds).
- The field `DesktopService::webview` (the `wry` webview) is `pub(crate)`: a lint ban cannot name
  a field, so the client cannot reach the webview at all.

### `src/hooks.rs`

- Removed `use_tray_menu_event_handler`, `use_tray_icon_event_handler`, `use_global_shortcut`.

### `src/config.rs`

- Removed the field `tray_icon_show_window_on_click` and `with_tray_icon_show_window_on_click`.
- `Config::with_icon` stays: it takes a ready `tao` icon and decodes nothing.
- `Config::new` builds `WindowBuilder::new().with_title("Dioxus App")`: no read of
  `DIOXUS_APP_TITLE` or `DIOXUS_ALWAYS_ON_TOP` (`dioxus_cli_config`), no always-on-top in debug.
- Added `Config::window_attributes` (read-only view of the window the configuration opens), for
  the client's wiring test.
- Added `Config::with_menu_texts` and the read-only `Config::menu_texts`: the words of the default
  menu bar. Without them the words are the English ones of `muda`, but "Hide" and "Quit" do not
  name the app.
- Removed the field `disable_dma_buf_on_wayland` and `with_disable_dma_buf_on_wayland`.
- A window on Linux has no default menu bar. There `muda` shows only Cut, Copy, Paste and Select
  All of the default items, and those four worked only through `libxdo` (see "`Cargo.toml`"); what
  is left is two menus with nothing but lines. The page itself handles Ctrl+C, Ctrl+X, Ctrl+V and
  Ctrl+A. The items of the menu bar of macOS are unchanged.

### `src/file_upload.rs`

- Removed `FileDialogRequest` (every `rfd` call) and the `Filters` type that only it used.
- Drag and drop (`NativeFileHover`, `DesktopFileDragEvent`, `DesktopFileData`) is unchanged.
- `DesktopFormData::wipe` zeroes the value, every key and every text value; `Drop` calls it.
- Removed the unused import `tokio::{fs::File, io::AsyncReadExt}` (see "`Cargo.toml`").

### `src/protocol.rs`

- Removed the `__file_dialog` route, `file_dialog_responder_sync`, `respond_to_file_dialog` and
  their imports. A request for that route now falls through to the asset lookup and gets 404,
  so the page script that asked for it dispatches no `input` or `change` event.
- `DEFAULT_INDEX` is `prod.index.html` in every profile.
- Edit transport: the route `__edits`, and in `module_loader` the script that replaces
  `waitForRequest` and `markEditsFinished`. `module_loader` and `index_request` no longer take
  the edit state: the page gets no URL and no key.
- Content security policy: the routes `__boot.js` and `__eval.js`, the header on the index,
  `DEFAULT_CONTENT_SECURITY_POLICY`; `module_loader` returns a script, not markup.
- The route `__events` passes the base URL to `handle_event` (see "Own-page check").
- `index_request` no longer sends `Access-Control-Allow-Origin: *` with the page, and sends
  `X-DNS-Prefetch-Control: off`.
- The boot script replaces `window.interpreter.sendSerializedEvent` (see "Event route").

### `src/webview.rs`

- Removed the default window icon (`crate::default_icon()`); a window has no icon unless
  `Config::with_icon` sets one.
- Removed `webbrowser::open` from the navigation handler.
- Removed `with_devtools(true)`, `kick_stylsheets` and `show_toast`.
- `locked_attributes`: the attributes every webview starts from, in every profile: no inspector
  (`devtools = false`; `wry` turns it on under `debug_assertions`), incognito, the refusing
  download handler, no drag-and-drop callback, `NO_CONNECTIONS_SCRIPT` first, then
  `NO_DRAG_SCRIPT`, `NO_HELD_ENTER_SCRIPT` and the context-menu script. The builder starts from
  them (`WebViewBuilder::new_with_attributes`). It takes the context as an `Option`, so its unit
  tests need no GTK and no display on Linux.
- macOS window: `setRestorable: NO` beside the upstream `setCollectionBehavior`; after the build,
  `switch_webkit_features` (see "Closed surface" 10).
- Edit transport: a webview makes its own queue (`WryQueue::default()`). Removed from
  `poll_vdom` the block that sent a new socket URL and key to the page with `evaluate_script`.
- `handle_event` refuses a request that is not the page's own with 403, and one that carries no
  readable event with 400 (upstream stopped the process there: `expect`).
- The message handler drops a message whose URL is not the page's (see "Own-page check").

## Build script

The upstream `build.rs` is deleted, with the line `build = "build.rs"` and the build dependency
`lazy-js-bundle` 0.7.10. It did three things:

1. It printed a cargo warning on Windows GNU targets unless the feature `gnu` was on. The client
   builds no Windows GNU target; the feature `gnu` stays and switches nothing on.
2. When `DIOXUS_RELEASE` was set at build time, it appended `[[example]]` tables to this crate's
   `Cargo.toml` and copied files from `../../examples/assets` into the crate: a build that
   rewrote its own manifest.
3. It ran `lazy_js_bundle` over `src/ts`: it hashed the TypeScript files, compared the hash with
   `src/js/hash.txt`, and when they differed it started `bun` from `PATH`
   (`bun build src/ts/native_eval.ts --outfile src/js/native_eval.js`) and rewrote `src/js` and
   `hash.txt`. A build of the client could thus start a program found on `PATH` and write into
   the source tree.

The crate takes its script with `include_str!("./js/native_eval.js")` (`src/document.rs`), so the
committed `src/js/native_eval.js` is the source of the build now; `src/ts/native_eval.ts` and
`src/js/hash.txt` stay as the upstream files and are read by nothing. With no build script the
crate has no `OUT_DIR` content and nothing runs at build time.

To regenerate the script by hand after a change of `src/ts/native_eval.ts`, outside the build:
`bun build src/ts/native_eval.ts --outfile src/js/native_eval.js --minify-whitespace
--minify-syntax` in this folder (the arguments `lazy_js_bundle` used), then review the diff of
`src/js/native_eval.js` like any other source change. The client build never does this.

## Lines changed, not removed

1. `src/webview.rs`, navigation handler: the fallback for a URL that is neither the app URL nor
   `http:`, `https:`, `mailto:` is `unwrap_or(false)` (was `true`). Without a
   `Config::with_navigation_handler` every URL but the first load of the app URL is denied;
   upstream allowed them "to keep iframes working". Two comments beside it say so.
2. `src/config.rs`, doc comment of `NavigationHandler`: says "denied" where it said "allowed".
3. `src/launch.rs`: `IpcMethod::BrowserOpen => {}` (was a call of `handle_browser_open`). The
   message is still parsed, then dropped.
4. `src/protocol.rs`, `src/hooks.rs`, `src/webview.rs`: `use` lines shortened to what is left.

## Edit transport

`src/edits.rs` is rewritten.

What replaced what:

- Upstream: `EditWebsocket` binds a TCP listener on `127.0.0.1:0` when the app starts. The page
  opens `ws://127.0.0.1:<port>/<webview id>/<key>`; edits are binary WebSocket messages and an
  empty binary message from the page acknowledges a batch. Two 256-byte keys from `rand`,
  compared with `subtle`, tell the two ends apart from strangers.
- Now: the page long-polls the custom protocol it is served from. It asks
  `GET dioxus://index.html/__edits` with the header `dioxus-edits-applied: <n>`, where `n` counts
  the batches it has run. `WryQueue::handle_poll` keeps the `wry::RequestAsyncResponder` until a
  batch is ready and answers with the bytes of `MutationState::export_memory()`. The next
  request carries `n + 1`; that is the acknowledgement. There is no key: nothing outside the
  webview can reach the custom protocol.
- Page side: the inline script of `module_loader` replaces two methods of `window.interpreter`,
  `waitForRequest` (one `fetch`, then `rafEdits`) and `markEditsFinished` (add one to the count,
  ask again). This needs no change of `dioxus-interpreter-js`; the copy of that crate has changes for
  other reasons (`vendor/dioxus-interpreter-js/PIGEON-PATCH.md`). No edit goes through `evaluate_script`.

Why: a listener on loopback takes connections from every local process and from any page in the
user's browser, so the handshake parser read input from strangers, and everything the window
shows crossed loopback in clear.

Invariants:

1. No listener. The crate opens no socket and has no dependency that can. Measured on macOS
   arm64 with the example running: `lsof -nP -iTCP -a -p <pid>` and `-iUDP` print nothing for
   the app and for its three WebKit helper processes (before: one `LISTEN` socket and one
   connection on `127.0.0.1`).
2. Back-pressure. `poll_edits_flushed` is ready only when no batch is queued and none is
   unacknowledged, so `poll_vdom` does not run the `VirtualDom` over an unapplied batch, as
   upstream. A batch stays in `WryQueueInner::unapplied` until the page acknowledges it; a
   request that repeats the old count gets the same batch again. A count that is neither the
   old one nor the old one plus one is answered 409 and changes nothing.
3. One queue for each webview. Each webview has its own protocol handler, which owns its
   `WryQueue`; no id travels in the URL.
4. Origin check (`poll_of_own_page`). A request is answered only if the method is `GET`, the URL
   is exactly `<base>__edits`, the count header is there, and there is no `Origin` header or it
   names the origin of the page. Anything else gets 403 before the queue is touched. Measured in
   WKWebView with a sandboxed frame: its `no-cors` `GET`, its `POST` and its `img` arrive
   without the count header; its `fetch` with the count header arrives with `Origin: null`, and
   without a preflight. All four are refused. The page's own request has no `Origin` header.
5. The page makes one request at a time. If the webview gives a request up, the page asks again
   after 100 ms; that is the only timer. An open request was held 122 s with no retry.

## Own-page check

New file `src/own_page.rs`. Upstream answered every request for a reserved path and took every
message, whoever sent it. Both channels are reachable only from content inside the webview, so
the check is about a frame of another origin.

1. `marked_request`: a request for a reserved path is taken only if it has the expected method,
   the scheme and host of the page, the reserved path, no query, the header the page script
   sets, and no `Origin` header or the origin of the page. `__edits` (`GET`,
   `dioxus-edits-applied`) and `__events` (`POST`, `dioxus-event: body`) both go through it;
   anything else gets 403.
2. `is_own_uri`: the message handler drops a message whose URL has another scheme or host.
3. Measured in WKWebView (macOS arm64) with a sandboxed `srcdoc` frame that the example allowed:
   its `POST` to `__events` with the header gets 403. `window.ipc` does not exist in the frame,
   but `window.webkit.messageHandlers.ipc.postMessage` does, and its message arrives with the
   URL `about:srcdoc`: with the check off the message reached the event loop, with the check on
   it did not. The page's own events and messages still arrive (200 updates, `onmounted`).

## Content security policy

1. Upstream put the two scripts of the page inline in the index and sent no policy. Here they are
   files of the custom protocol (`__boot.js`: interpreter and edit transport, made for each
   webview; `__eval.js`), and the index goes with a `Content-Security-Policy` header.
2. The default is `DEFAULT_CONTENT_SECURITY_POLICY`: `default-src 'none'`, then `'self'` for
   script, connect, style, image and font, and `'none'` for base, form target, frame, frame
   ancestors and object. `Config::with_content_security_policy` replaces it.
3. Measured in WKWebView (macOS arm64) under the default: the page renders and takes 200 updates;
   `eval`, `new Function`, an inline `script` element, a `style` attribute, a `fetch` and an
   image of another origin are refused (`script-src`, `script-src-elem`, `style-src-attr`,
   `connect-src`, `img-src`). `element.style.setProperty` still works, and that is what the
   interpreter uses for a style the app sets by name.
4. Not refused by the policy: a `srcdoc` frame (no request, so `frame-src` does not see it). The
   navigation handler denies it, and such a frame inherits the policy.
5. A text `style: "..."` attribute in `rsx!` is refused by the policy. An app styles with classes
   and a stylesheet file, or with named style properties.

## Closed surface

1. Files of the page. Upstream handed every path that is no reserved route to
   `dioxus_asset_resolver::native::serve_asset`, which reads any existing absolute path of the
   filesystem and answers it with `Access-Control-Allow-Origin: *`. Here the page gets only the
   files of `Config::with_embedded_assets`: a closed list whose bytes are part of the program
   (`EmbeddedAsset`). The path is compared as written, `GET` only, no query; anything else is
   404 and no file is opened. The dependency `dioxus-asset-resolver` is gone, and `infer` with
   it. A dropped file has no guessed content type (`file_upload.rs`).
2. Data store. The webview is built incognito (`locked_attributes`). Measured on macOS: a first run
   creates no folder under `~/Library/WebKit`, `~/Library/Caches` or `~/Library/HTTPStorages`
   (`localStorage` still takes a write, in memory). Re-measured 2026-12-06 with a fresh bundle id
   launched through LaunchServices: no such folder after the run. (A folder that an earlier
   run with a persistent store left under another id was touched.)
3. Downloads. `wry` allows every download by default; the webview is built with a handler that
   refuses. Measured: a click on an `a download` writes nothing to `~/Downloads`.
4. Runtime queries (`src/query.rs`). Upstream built the script of a query with the
   `AsyncFunction` constructor, which the policy refuses. The script is now the body of a
   function in the text that `evaluate_script` runs (`query_script`, with a unit test). A script with a syntax error gives no
   answer (upstream answered "Invalid JS"): a query script is constant text of the program.
   Measured: `get_client_rect` answers under the default policy.
5. Logs. `try_handle_event` printed the whole request, with what the user typed, when an event
   did not parse. It prints a constant line.
6. Defaults of `Config`: the context menu is off in every profile (was on in a debug build) and
   the drag-and-drop callback is off (was on). The setters are still there; the client bans
   them (`apps/client/clippy.toml`).
7. No environment read but the listed platform checks (Windows `LOCALAPPDATA`, macOS
   `MallocScribble`, Linux `XDG_SESSION_TYPE` and the two variables of "Web process on Linux"), no `debug_assertions` path, no signal thread, no window-state file, no
   always-on-top: `src/source_rules.rs`.
8. Window restoration (macOS): `setRestorable: NO`. Measured: `isRestorable` true before, false
   after; no `Saved Application State` folder was written in either run on this machine.
9. AppKit state and Edit menu additions (macOS): `input_defaults::pin` sets, in the volatile
   argument domain (searched before every stored default), `ApplePersistenceIgnoreState` (AppKit
   reads no stored state, and writes new state to a folder in the temporary directory; after a
   crash, launches without it stopped before the page in four runs and went through in one;
   with it they went through),
   `NSDisabledDictationMenuItem`,
   `NSDisabledCharacterPaletteMenuItem`, `NSAutoFillSystemInsertMenuEnabled`,
   `NSAutoFillHeuristicsEnabled`, `NSAutoFillPanelEnabled`, `NSCreditCardAutoFillEnabled` and
   `NSMenuDoesNotAutomaticallyInsertWritingToolsItems`. Measured: AutoFill, Start Dictation and
   Emoji & Symbols were in the Edit menu before, none after, with a stored
   `NSDisabledDictationMenuItem = 0`. Writing Tools was not in the menu before or after on this
   machine, so that pin is not observed.
10. Connections outside the policy. `NO_CONNECTIONS_SCRIPT` (first initialization script)
    deletes the WebRTC constructors, `navigator.mediaDevices` and `getUserMedia`. On macOS,
    `webkit_features::switch_off` turns off, on the live `WKPreferences` of the built webview,
    `LinkPreconnect`, `LinkPreconnectEarlyHintsEnabled`, `LinkPrefetchEnabled`,
    `SpeculationRulesPrefetchEnabled`, `PeerConnectionEnabled`, `MediaDevicesEnabled` and
    `BeaconAPIEnabled` through WebKit's `_WKFeature` interface (not public API; a missing
    feature is logged by name and left as it is), and `_setDNSPrefetchingEnabled: NO`. Measured
    with listeners on `127.0.0.1`: before, a STUN server got UDP datagrams from
    `RTCPeerConnection` and `link rel=preconnect` opened a TCP connection (the policy covers
    neither); after, no datagram and no connection. Name lookups, watched in the log of
    `mDNSResponder` (the webview's `getaddrinfo` calls): a `link rel=dns-prefetch`, made by page
    script or rendered by the interpreter from `rsx!`, resolved its host with
    `X-DNS-Prefetch-Control: off` on the index and with the DNS prefetch switch off. So
    `NO_CONNECTIONS_SCRIPT` also drops a `rel` that holds a resource hint (`dns-prefetch`,
    `preconnect`, `prefetch`, `prerender`, `preload`, `modulepreload`) in `setAttribute`,
    `setAttributeNS` and the `rel` property of `HTMLLinkElement`: after it, no lookup, and a
    `rel=stylesheet` link still applies. Not guarded: hint markup parsed from text
    (`innerHTML`; the client bans `dangerous_inner_html`) and `relList`.
    A press on a link: WebKitGTK looks up the host and opens a connection before it asks the
    navigation handler, which then refuses. So the same script refuses every press (`click` and
    `auxclick`) on an `a` or an `area` before the engine acts on it. Measured on WebKitGTK 2.54.4 with
    a listener on `127.0.0.1`: one connection with no request before, none after, for a plain link and
    for one that asks for a new window. The client draws no link.
11. Event route (see "Event route").
12. Quit. `tao` ends the process on macOS right after `LoopDestroyed`, so nothing the loop owned
    was dropped. `handle_loop_destroyed` clears the pages: each `VirtualDom`, its root context
    and what the root context holds. Measured: a root-context value reports its drop after
    `terminate:` (it did not before).

## Event route

Upstream sent each event in the `dioxus-data` request header, base64 of the JSON, and parsed it
through `serde_json::Value` (copies of every string, an error text built from the data). Now:

1. The boot script replaces `window.interpreter.sendSerializedEvent`: one synchronous `POST` to
   `__events` with the marker header `dioxus-event: body` and the JSON `{name, element, bubbles,
   data}` in the body. For a form event (`change`, `input`, `invalid`, `reset`, `submit`) every
   text value is sent as hex (so no string has a JSON escape); other events have their `value`
   and `values` removed.
2. `event_of_request` takes the body into `Zeroizing`, parses a form event with own types straight
   into `DesktopFormData` (hex decoded into wiped buffers) and every other event through
   `HtmlEvent`. A non-form event that carries `value` or `values` is refused. A request that is
   not the page's gets 403 with an empty body; one that does not parse gets 400 with
   `{"preventDefault":true}`, and the log line is constant.
3. Measured on WKWebView: the body reaches the custom scheme as `HTTPBody` in one copy; between
   focus and submit only the submit request holds the typed text, and only as hex; no header
   holds it; the handler gets the exact text.
4. The edit batches (`edits.rs`) are `Zeroizing<Vec<u8>>`; `wry` gets a copy of the batch it
   sends and frees it unwiped itself; the allocator of "Freed memory" zeroes that block.
5. The sender fails closed: a round trip that throws, or an answer that is not 200 (a refused
   request has an empty body), returns `{preventDefault: true}`, so a copy or cut of a secret
   field or a submit never runs its default because the answer was lost. Held by
   `the_event_sender_keeps_the_default_from_running_when_the_round_trip_fails`.

## Drag and drop

- `NO_DRAG_SCRIPT` (`src/webview.rs`), the second initialization script of every webview:
  `dragstart`, `dragenter`, `dragover` and `drop` are cancelled in the capture phase on the
  window. A drag of a selection out of a revealed secret field or out of the seed would put its
  characters in a drop target of another program; CSS `-webkit-user-drag` covers element drags
  only. The script sends nothing to the process.
- `locked_attributes` sets the drag-and-drop callback to `consume_drop`, which answers `true` to
  every event: `wry` then never calls `super` (`wkwebview/drag_drop.rs`), so WebKit neither
  inserts a dropped text nor loads a dropped file. Upstream had no callback by default, and with
  none `wry` hands every drop to WebKit. The callback of the configuration
  (`with_disable_drag_drop_handler(false)`, banned in the client) still replaces it.
- Held by `the_drag_script_runs_second_in_every_configuration` and
  `every_webview_starts_without_inspector_store_download_or_drop_callback`. Not measured with real
  input.

## Held Enter key

- `NO_HELD_ENTER_SCRIPT` (`src/webview.rs`), the third initialization script of every webview: a
  `keydown` of Enter that the engine marks as a repeat is cancelled in the capture phase on the
  window, except in a `textarea`. The page submits a form with one field on Enter by itself, and
  a press can move the focus into the field of another form. Without the script, one Enter held
  on such a button submitted the text of that field at the first repeat (WebKitGTK 2.54.4, keys
  sent with XTest). The first event of a press goes on. The script sends nothing to the process.
- Held by `the_script_against_a_held_enter_runs_third_in_every_configuration` and
  `the_script_against_a_held_enter_stops_every_repeat_and_sends_nothing`. On X11 the first event
  of a key pressed in another window is no repeat for the engine, so it goes on.

## Web process on Linux

`src/webkit_env.rs`: `prepare_webkit_environment` starts the process again, same program and
arguments, when a variable that WebKitGTK reads does not hold its value (`restart` of
`src/malloc_scribble.rs` does it on both systems):

- `WEBKIT_FORCE_SANDBOX=1`, always: the web process runs in the sandbox of WebKitGTK. The GTK 3
  build leaves the sandbox off, and `wry` starts the web process before it hands out its context, so
  no call can switch it on in time.
- `WEBKIT_DISABLE_DMABUF_RENDERER=1`, on a Wayland session with `/dev/dri`: kept from upstream.

Upstream also set `GDK_BACKEND=x11` there. That is gone. In a run on Wayland the window was a Wayland
window with that variable too, because `tao` had opened its display before; only the web process
inherited it. Upstream wrote both variables into the running process after its threads had started.
The WebKitGTK of the development image starts a thread before `main`, so a write in `main` is not
sound either.

Measured with WebKitGTK 2.54.4 on X11, on Wayland with XWayland and on Wayland alone. Before: the web
process shared the user, file, process and network namespaces of the client, with no filter of system
calls. After: its own namespaces, a filter, no new privileges, only the loopback interface, and the data
folder of the client cannot be seen; the page draws and answers. The network process of WebKitGTK stays
outside: WebKitGTK does not put it in the sandbox.

`src/webkit_sandbox.rs`: `check_webkit_sandbox` looks whether the system can run that sandbox: a trial
run of `/usr/bin/bwrap` with the arguments WebKitGTK uses for its own, `/usr/bin/xdg-dbus-proxy`, and no
Flatpak around the program. Without it WebKitGTK ends the program with no window or, in a container, goes
on with no sandbox. `show_plain_message` shows a text in a message of GTK with one button and no webview.

## Inspector of GTK

GTK binds two shortcuts, Ctrl+Shift+D and Ctrl+Shift+I, that open its inspector on the window when the
stored setting `enable-inspector-keybinding` is on. It is off by default, and any program of the user
can switch it on. `refuse_gtk_inspector` (`src/webkit_sandbox.rs`) stops the signal `enable-debugging` of
the window before the handler of GTK runs. Measured with the setting on: each shortcut opened the
inspector before, and opens nothing now.

## Freed memory

- `src/wiping_alloc.rs`: `WipeOnFree`, a `GlobalAlloc` over `System` that zeroes every block
  before it frees it (through `zeroize`, volatile writes) and never resizes in place (`realloc` =
  new block, copy, zero, free). The client declares it as the global allocator of its binary
  (`apps/client/src/main.rs`). It reaches the copies this crate cannot wipe itself: the text
  nodes of the `VirtualDom`, the batch copy `wry` drops, the blocks `wry` frees while it reads a
  body stream, the growth copies of `collect`. Held by four unit tests with a recording inner
  allocator (one positive control); measured on macOS 27.2.1 in a probe: freed blocks of 16 KiB
  and more kept every planted copy with `System` and none with `WipeOnFree`.
- `src/malloc_scribble.rs`: `scribble_freed_memory` starts the process again, same program and
  arguments, with `MallocScribble=1` when that is not already the exact value; libmalloc then
  fills every freed block with `0x55`. It reaches the Foundation objects of the protocol handler
  (`NSURLRequest`, `NSData`) once WebKit releases them. One environment read, named in
  `no_file_reads_the_environment_but_the_listed_platform_checks`. macOS only; the Linux equivalent is
  not built.
- The channel of the interpreter kept the last batch in its capacity after `reset`: fixed in the
  vendored `dioxus-interpreter-js` (`vendor/dioxus-interpreter-js/PIGEON-PATCH.md`).

## What the patch does not cover

- `wry` 0.53.5 answers a click on an `<input type="file">` that has no Dioxus listener with its
  own `NSOpenPanel` (`wkwebview/class/wry_web_view_ui_delegate.rs`). That code is in `wry`, not
  here. The interpreter script cancels the click only for an input with a Dioxus element id.
- `wry` switches the web inspector on by default when it is built with `debug_assertions`; this
  copy sets `devtools = false` in every profile, and nothing enables `wry/devtools`.
- Copies `wry` makes of a request body and a response body are freed by `wry` unwiped; the
  allocator of the client zeroes them when they are freed ("Freed memory"). While they are live
  they are not wiped. The strings inside WebKit's processes are outside this process.
- `writingToolsBehavior` is a `WKWebViewConfiguration` property that `wry` sets up before the
  webview exists; only a patch of `wry` reaches it.
- Event route: Android cannot hand a request body to the custom scheme, so the route does not
  work there. Linux needs the `wry` feature `linux-body` and WebKitGTK 2.40 or newer; run with
  WebKitGTK 2.54.4.
- The measurement harness (an example of the client with the `dioxus` feature `document`) is
  not part of the patch.
- The copy of `muda` in `vendor/muda` does not depend on `png`, so no PNG encoder is linked through it;
  its `PIGEON-PATCH.md` says what was removed. This crate passes no icon to a menu item.
- `anyhow` is no longer used by `src`; `async-trait`, `dunce`, `percent-encoding` and
  `core-foundation` were already unused upstream; `base64` is used only by a test of
  `src/webview.rs` since the header route is gone. All six are still runtime dependencies in
  `Cargo.toml`.
- `headless_tests/` is unchanged and was not built or run: it needs the `dioxus` umbrella crate,
  which the published manifest does not declare, and the root build never compiles it.
- Only macOS arm64 and Linux x86-64 with `tokio_runtime` were built. Other targets and the build
  without `tokio_runtime` are untested.
- Edit transport, not verified: Windows, Android and iOS (their webviews may send other
  headers, and upstream left long-polling "due to bugs in wry on android"); a frame of an
  `http:` or `https:` origin (the navigation handler denies every frame, so only a sandboxed
  `srcdoc` frame that the example allowed was tried); the repeat of a lost batch, which never
  happened in a run; an idle request longer than 122 s.
- Own-page check on Linux: `wry` gives the message handler the URL of the main frame, so a message
  of a frame of another origin is not told apart there. Measured on WebKitGTK 2.54.4: with the
  policy and the navigation handler both off, such messages came through as the page's own; with
  either one on, none did.
- A window that is shown when it is created (every window but the first) has pages that are not
  `headless`, so `rafEdits` (upstream, unchanged) waits for `requestAnimationFrame`. While such
  a window is covered WebKit reports the page hidden and gives no frame: the batch arrives, is
  not run and is not acknowledged, and that window's `VirtualDom` waits. The first window is
  created hidden, so its pages are `headless` and do not wait for a frame.
- `tokio` keeps the feature `sync`, which only the removed socket code used.

## Upstream status and removal condition

- Upstream (`github.com/DioxusLabs/dioxus`) has no feature that switches these parts off, and
  no edit transport without a socket.
  No issue or pull request was sent.
- Remove this folder and its `[patch.crates-io]` entry when an upstream release puts the tray
  icon, hotkeys, file dialogs, the icon decode, `webbrowser` and the hot-reload client behind
  features that default builds can leave off, and sends edits without a listener.
