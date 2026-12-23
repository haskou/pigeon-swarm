<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Webview checks of the desktop client on macOS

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
hashes are in each record.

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
| 25 | Files of the webview | Fresh bundle id: no folder under `~/Library/WebKit`, `~/Library/Caches`, `~/Library/HTTPStorages` | listing after the run |
| 26 | Window restoration | `isRestorable` true before, false after; no `Saved Application State` folder in either run, also with `NSQuitAlwaysKeepsWindows` stored as true | window probe, listing |
| 26 | Launch after a crash | Without the `ApplePersistenceIgnoreState` pin: stopped before the page in four runs, went through in one. With it: went through (one launch right after the crash was killed by the system before it printed anything; the next went through). Cause of the stop not established | A/B record |
| 28 | Copy and Cut of a revealed secret field | Nothing of the value on the pasteboard; field unchanged (control passed) | pasteboard reads |
| 17, 28 | Select All and Copy with the seed shown | Page text on the pasteboard, no seed text, with and without the page guard | pasteboard reads |
| 28 | Clear of an accepted seed: the function `clear_if_still_held` alone, on macOS 27.3 (2026-12-22), started from the shell and from an `.app` bundle | The text `PLANTEDX7Q` that `pbcopy` put there is gone (`pbpaste` prints nothing); another text that begins with it stays. No privacy prompt: this macOS reports the access "always allow" (`accessBehavior`) for a bundle that never read the pasteboard before, also with the stored default `EnablePasteboardPrivacyDeveloperPreview`. The states "ask" and "always deny" could not be produced and are not measured. Control in the same run: without the planted text the test fails | the two ignored tests of `pasted_secret`, `pbpaste` before and after |
| 29 | Edit menu at run time | Before: AutoFill, Start Dictation, Emoji & Symbols added by AppKit. After the pins: Undo, Redo, Cut, Copy, Paste, Select All only, also with a stored default that asks for Dictation. Writing Tools absent before and after | menu listing |
| 30 | Quit | A root-context value reports its drop after `terminate:` (not before the change) | probe output |
| 33 | System log | 17 797 lines of the app and the WebKit helpers at debug level during typing, submit, Undo, Show, Copy and Cut (controls passed; the app's own AppKit lines are in the capture): none holds the planted text, its hex, the seed text, or a marker the page wrote with `console.log`, `console.error` and `console.warn` | `log stream` counts |
| 36 | Capture of the window | macOS 27.3, 2026-12-22, the client itself in a test bundle with an ad-hoc signature, neither the harness nor the bundle of `docs/dev.md`: with the seed shown, and with a password field revealed, `screencapture` of the window ends with an error and makes no picture; a picture of the whole screen holds nothing of the window (control passed: the same command makes a picture of a TextEdit window with its text) | exit codes, text search in the pictures |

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
- Screen sharing, screen recording and capture programs other than `screencapture` against the window (rule 36).
- WebKitGTK: the `./dev` image has no GTK, so nothing of this page ran on Linux.
