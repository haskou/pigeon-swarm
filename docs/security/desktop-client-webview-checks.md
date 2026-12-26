<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Webview checks of the desktop client

Some rules of [desktop-client.md](desktop-client.md) are behaviour of the system webview. A unit test cannot see
them, and Apple ships no WebDriver for a WKWebView inside a third-party app. This page lists those checks and
records each run (open decision 16 of that page).

## How a check runs

- **Harness.** An example program of the client that uses the copy of `dioxus-desktop` and the real WKWebView. It
  runs one probe per start (`PIGEON_PROBE`), drives AppKit from inside the process (window state, menus, actions
  sent to the webview, `terminate:` through the run loop) and prints one `measure:` line per fact. For the event
  route, a print in the copy's protocol handler records each `POST` (path, body length, whether the planted text is
  in the body, in hex, or in a header). The harness is not in the repository yet (section "Not done").
- **Bundle.** The harness binary is copied into a minimal unsigned `.app` with a throwaway bundle id, so AppKit
  treats it as an app (user defaults, restoration state, LaunchServices launch). Throwaway defaults are deleted
  after the runs.
- **Planted text.** `PLANTEDX7Q"\é`: characters that appear nowhere else, with a quote, a backslash and a
  non-ASCII letter. The seed stand-in is `PLANTEDX7Q seed words`.
- **Positive control.** A check counts only if a control in the same run shows that the action reached the page.
  For example: Copy of a plain field puts its text on the pasteboard, Select All and Copy put the page text there,
  and Undo right after typing removes the typed text. Runs whose control failed were discarded.
- **Network.** Listeners on `127.0.0.1` (TCP 47811, UDP 47812) record every connection and datagram. Name lookups
  are read from the log of `mDNSResponder` (`getaddrinfo` calls whose client is a WebKit process). The host names
  are hashed in that log, so each run uses its own host.

## Results

Machine: macOS 27.2.1 (26B131), arm64. Date: 2026-12-06. Copy of `dioxus-desktop` as in this tree; harness binary
hashes are in each record. A row that names another system or date was measured there. `<id>` in a row is the bundle
id of the app or of the harness in that run.

| Rule | Check | Result | Evidence |
|---|---|---|---|
| 2 | WebRTC with a STUN server on `127.0.0.1` | Before: 5 UDP datagrams. After: `RTCPeerConnection` undefined, no datagram | listener logs before and after |
| 2 | `link rel=preconnect` to `127.0.0.1` | Before: one TCP connection. After: none | listener logs, per hint |
| 2 | `link rel=dns-prefetch`, by script and rendered from `rsx!` | Before: one lookup by the webview, also with `X-DNS-Prefetch-Control: off` and the DNS prefetch preference off. After the hint guard: no lookup; a style sheet link still applies | `mDNSResponder` log counts |
| 2 | `prefetch`, `preload`, anchor, image of another host | No lookup, no connection; `preload` and the image refused by the policy | listener logs, policy violations |
| 2 | Beacon, WebSocket | Refused by the policy; after the feature switch `sendBeacon` is undefined | probe answer |
| 3 | Anchor with `download` | Nothing written to `~/Downloads` (earlier spike run) | `PIGEON-PATCH.md`, closed surface 3 |
| 4 | A person's colour as named style properties, under the default policy of the copy (2026-12-07, own probe program, binary SHA-256 `f3f371f0…78e1`) | The avatar fill and the name colour apply (`rgb(44, 83, 137)` and `rgb(181, 211, 254)`, the values of `usercolor.py`); the white initial stays. Control in the same run: a text `style` attribute set by script is refused (`style-src-attr` violation) and changes nothing | computed styles and violation events read by the probe |
| 8 | `navigator.mediaDevices` on `dioxus://` (a secure context) | Before: present. After: undefined | probe answer |
| 9 | Inspector | `isInspectable` false and developer extras false, also with `WebKitDeveloperExtras` stored as true; the release binary holds no `developerExtrasEnabled` or `setInspectable:` | window probe; `strings` of the release build |
| 15 | Events between focus and submit | One request to `__events`, the submit; the planted text only as hex in the body; no header holds it; the handler gets the exact text | harness print of each `POST` |
| 15 | Undo after a submit | The form is a new element; Undo leaves the new field empty (control passed) | probe answers |
| 25 | Files of the webview, macOS 27.2.1, 2026-12-06 | Fresh bundle id: no folder under `~/Library/WebKit`, `~/Library/Caches`, `~/Library/HTTPStorages`. Only these three were looked at. The cache directory of the user was not; bundles started on 6, 7 and 11 December left a graphics cache there, found on 2026-12-23 | listing after the run |
| 25 | Files of the webview, signed bundle, macOS 27.3 (26C62), 2026-12-23, no account | `ContentRuleList-com.apple.WebPrivacy.DefaultContentRuleList` (4075 bytes, 0600) and the preferences file with its one key. Temporary directory: `<id>.savedState` and three folders `com.apple.WebKit.GPU+<id>`, `...Networking+<id>`, `...WebContent+<id>`, all empty. Cache directory: the same three and `<id>`; the only files are `functions.data` (16384 bytes) and `functions.list` (324 bytes) in `com.apple.metal` of the GPU process, written in the second start. Contents not read. No network connection seen. Whether the graphics cache changes with the text of the page: next row | listing after the run |
| 25 | Comparison of the graphics cache with two made-up texts, macOS 27.3 (26C62), arm64, 2026-12-23, no account | **Not known** whether the text matters. The page of a refused start showed the made-up name of a folder: two names of 24 letters, each in three copies of the app with a bundle id of its own, two starts for each copy. Each copy left `functions.data` (16384 bytes) and `functions.list` (324 bytes). No two copies had equal contents, also with the same name. Contents not read, and nobody looked which bytes differ. A page with a chat was not compared. Run once | sizes and SHA-256 of the 12 files |
| 25 | Deletion of the files that macOS keeps, after that comparison, macOS 27.3 (26C62), 2026-12-23 | All that was found of the six bundle ids went, but for 18 empty folders in the temporary directory of the user: `com.apple.WebKit.GPU+<id>`, `...Networking+<id>` and `...WebContent+<id>` (0700, flag `sunlnk`, attribute `com.apple.rootless`). The deletion of these: "Operation not permitted". Whether macOS removes them later: not looked at | answer of the deletion, listing with flags |
| 26 | Window restoration | `isRestorable` true before, false after; no `Saved Application State` folder in either run, also with `NSQuitAlwaysKeepsWindows` stored as true | window probe, listing |
| 26 | Launch after a crash | Without the `ApplePersistenceIgnoreState` pin: stopped before the page in four runs, went through in one. With it: went through (one launch right after the crash was killed by the system before it printed anything; the next went through). Cause of the stop not established | A/B record |
| 28 | Copy and Cut of a revealed secret field | Nothing of the value on the pasteboard; field unchanged (control passed) | pasteboard reads |
| 17, 28 | Select All and Copy with the seed shown | Page text on the pasteboard, no seed text, with and without the page guard | pasteboard reads |
| 28 | Clear of an accepted seed: the function `clear_if_still_held` alone, on macOS 27.3 (2026-12-22), started from the shell and from an `.app` bundle | The text `PLANTEDX7Q` that `pbcopy` put there is gone (`pbpaste` prints nothing); another text that begins with it stays. No privacy prompt: this macOS reports the access "always allow" (`accessBehavior`) for a bundle that never read the pasteboard before, also with the stored default `EnablePasteboardPrivacyDeveloperPreview`. The states "ask" and "always deny" could not be produced and are not measured: only tests with doubles show that the client then reads and clears nothing. This run was made before the function asked for the setting itself (section "Not done"). Control in the same run: without the planted text the test fails | the two ignored tests of `pasted_secret`, `pbpaste` before and after |
| 29 | Edit menu at run time | Before: AutoFill, Start Dictation, Emoji & Symbols added by AppKit. After the pins: Undo, Redo, Cut, Copy, Paste, Select All only, also with a stored default that asks for Dictation. Writing Tools absent before and after | menu listing |
| 30 | Quit | A root-context value reports its drop after `terminate:` (not before the change) | probe output |
| 33 | System log | 17 797 lines of the app and the WebKit helpers at debug level during typing, submit, Undo, Show, Copy and Cut (controls passed; the app's own AppKit lines are in the capture): none holds the planted text, its hex, the seed text, or a marker the page wrote with `console.log`, `console.error` and `console.warn` | `log stream` counts |
| 36 | Capture of the window | macOS 27.3, 2026-12-22, the client itself in a test bundle with an ad-hoc signature, neither the harness nor the bundle of `docs/dev.md`: with the seed shown, and with a password field revealed, `screencapture` of the window ends with an error and makes no picture; a picture of the whole screen holds nothing of the window (control passed: the same command makes a picture of a TextEdit window with its text) | exit codes, text search in the pictures |

### WebKitGTK

Machine: Linux x86-64, WebKitGTK 2.54.4. Date: 2026-12-23. The window ran in a hidden KWin session with its own D-Bus,
its own home folder and only the loopback network. A program sent the keys. "Before" is the client without the
change that a row names.

| Rule | Check | Result | Evidence |
|---|---|---|---|
| 2, 4 | 29 kinds of request in one page, then others one by one | None left the page, except the press on a link. The control, a plain window, sent all 29 | listener and name server logs |
| 2, 3 | A press on a link, on one for a new window and on one with `download` | Before: a name lookup and a connection with no request. After: the press is refused, no connection | listener logs |
| 5 | A message of a frame of another origin | With the policy or the navigation handler on: none. With both off: taken as a message of the page | print of the message handler |
| 15 | Events between focus and submit, with the key listener of a dialog mounted | Only Escape made a request, with no value; the submit carried the text once, as hex in the body | print of each `POST` |
| 15 | Undo after a submit | The new field stays empty (control: Undo right after typing) | probe answers |
| 32 | Where stderr goes on a start from a desktop file | To the program that starts it (`gio launch`, `kioclient`) | its output |
| 36 | Sandbox of the web process, on X11, on Wayland with XWayland and on Wayland alone | Before: the namespaces of the client and no filter of system calls. After: its own namespaces and a filter | `/proc` of the process |
| 36 | `SNAP`, `SNAP_NAME` and `SNAP_REVISION` set | Before: the web process ran with no filter of system calls and in the namespaces of the client (control, `SNAP` alone: sandboxed). After: the start is refused, exit code 1 | `/proc` of the process, exit code |
| 36 | Each of the nine variables of the list set by itself | The start is refused, exit code 1. Four of them were not on the list before; open decision 20 says what each of those did | stderr, exit code |
| 36 | User namespaces forbidden (the client inside `bwrap --disable-userns`), new home folder | Before: the client ended with no window. After: the plain message in English and in Spanish, one line on stderr, exit code 1, no new file or folder in the home folder (without `XDG_RUNTIME_DIR`, which a login session sets, GLib makes an empty `~/.cache`; a plain GTK program does the same) | list of windows, picture, listing of the folder |
| 36 | The shortcuts of the GTK inspector, with its setting on | Before: each one opened the inspector. After: none does (control, setting off: none before either) | list of windows |
| 36 | A start with a screen reader running | Not measured: none on that machine | |
| 36 | Window system on Wayland | A Wayland window, before and after | protocol trace, list of X11 windows |
| 5.1 | A crash of the web process and of the network process (`SIGABRT`, empty first run) | Before, at a core limit of 0: no memory image, a record in the journal. After, at a limit of 1 with an empty dump filter: the kernel starts no dump program, no entry (control: a plain program at a limit of 0 has one) | `/proc` of the process, kernel log, `coredumpctl` |

## Not done

- The harness as a program in the repository (`examples/webview_checks.rs` of the copy). It needs an `[[example]]`
  with a dev-dependency on the `dioxus` umbrella crate in the copy.
- Checks that need real input: a secondary click (rule 7), a drag of a selection out of the window (rule 28), a
  file dropped on the window (rule 8). They need a person or an input tool the user grants.
- The focus of a dialog on WKWebView (rule 10 of the rules for every screen). Four checks: (a) each of 15 elements
  inserted with `autofocus` gets the focus; (b) in each dialog Escape, with no click before it, takes the safe answer,
  and the focus goes back to the control that opened the dialog; in the dialog that adds a contact, Search pressed by
  its button: while it runs the title has the focus and Escape closes the dialog; (c) a full round of Tab and one of
  Shift+Tab, in one dialog of the set-up and one of the shell: the page is left for one press at most, nothing behind
  the dialog has the focus, Enter, Space and Escape at that stop change nothing, and the next press is in the dialog;
  (d) on the screen that asks for a group of the seed: two characters, Escape three times, "Keep going", then Tab ends
  in the field with the two characters in it. They need key presses from an input tool the user grants.
- The clear of an accepted seed since `clear_if_still_held` asks macOS for the setting first (rule 28): the two ignored
  tests of `pasted_secret`, which print the answer, and one run of the client itself with the answer before a paste,
  after a real paste into a field of the web view and after the clear.
- Screen sharing, screen recording and capture programs other than `screencapture` against the window (rule 36).
- On WebKitGTK: the checks of rules 7, 8, 25 and 28, and the kinds of request with no result (open decision 1).
- The release-binary test of rule 25 on the packaged app, and a comparison of its graphics cache block by block, also
  with a page that shows a chat.
