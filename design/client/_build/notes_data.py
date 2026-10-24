# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Hand-written content of NOTES.md: security claims, requirements and open questions."""

# id -> (claim, source, what the implementation must prove)
CLAIMS = {
    "SEC-01": (
        "No part of the seed is on screen until the user presses Show my seed. The characters are held only by the seed view, "
        "and dropped when that view closes; never in a global or signal-backed store, a log, the clipboard or a URL.",
        "ADR 0001 2.5 (one-time display, the closure borrows the text); ADR 0001 [A1] (the text rendered by the UI framework is outside the crate's control); design/README.md review rule 2.",
        "Before the press, the view holds no seed text; `expose_for_display` is called once, from the Show handler, and the node it builds is held until Continue or cancel."),
    "SEC-02": (
        "The seed is displayed once. After Continue there is no way back to it: no Back control on the seed, confirm or mismatch screens "
        "(desktop and mobile), no Show again, no hide-and-show toggle. The seed screens are one state machine in one route, not router routes.",
        "ADR 0001 2.5 (`AlreadyDisplayed`); client feasibility review CL-R-PS223.",
        "A second `expose_for_display` returns `AlreadyDisplayed` and no control asks for it; a re-render (ticking the checkbox) does not call it again; the seed text is in no global, signal-backed store, log, clipboard or URL."),
    "SEC-03": (
        "There is no copy button, no export, no print and no QR of the seed, and the seed text is not selectable (user-select none, no copy or context-menu handler). "
        "The screen asks the user not to photograph it; SEC-35 covers capture.",
        "ADR 0001 2.5 (\"No generic expose\": no clipboard, export or QR); spec 3.5 mentions none; `fn expose_` appears exactly once.",
        "Seed cells use non-selectable text; no code path hands the seed to the clipboard API."),
    "SEC-04": (
        "The group the user retypes is the one `PendingSeed::confirmation_group()` returns (a 0-based index; the screen shows it as Group n of 16). The UI never chooses it.",
        "Spec 1 \"Seed confirmation\" (user decision D1, 2026-10-23); ADR 0001 2.5 [A8].",
        "The number shown is `confirmation_group() + 1`; a test fails if the UI computes its own."),
    "SEC-05": (
        "A wrong group discards that seed. There is no second try on the same seed, no hint about which characters were right, and the user is told to throw away the notes. "
        "The warning is shown before the answer is sent, Start again with a new seed is always available, and the next screen is the gate with a new seed (CA-16b).",
        "ADR 0001 2.5 (confirm consumes the PendingSeed, no oracle); ADR 0001 section 4 [A2] (\"the UX card words the screen accordingly\").",
        "After a mismatch the next screen is a new `creation::begin`; no code path reuses the old seed or reports partial matches."),
    "SEC-06": (
        "Check is enabled only when exactly 4 letters or digits are typed. This looks at the shape of the answer, never at the seed, so it reveals nothing. "
        "Reason: a malformed answer counts as a mismatch, and one slip of the finger must not burn a seed.",
        "ADR 0001 2.5 [A8] (a malformed answer is a `Mismatch`); ADR 0001 section 5 (clear the typed text after use).",
        "Unit test: disabled for 3 characters, enabled for 4; the field is cleared after submit."),
    "SEC-07": (
        "Leaving the seed screen in any way (Cancel setup, closing the window, a crash, a reload) discards the seed; on mobile, going to the background does too (on desktop, a window blur or minimise does not). "
        "The next attempt starts at the gate and says it is a new seed (CA-16c). The Cancel setup dialog says so, and its backdrop is fully opaque while the seed nodes are display:none, so the seed cannot be read or captured from the dialog (CL-R d).",
        "ADR 0001 2.5 (the seed exists only inside the PendingSeed); spec 3.4.2; security review SL-R-PS223 L4.",
        "No persistence of a `PendingSeed`; a restart of the app starts at the gate with a new seed; the background hook exists on mobile only; the seed nodes are display:none while the dialog is open."),
    "SEC-08": (
        "On Restore from seed the field is masked by default, Show is an explicit action, paste is allowed, and the field is cleared after submit and when the screen is left.",
        "ADR 0001 2.2 (typed or pasted input is normalized in `crates/crypto`); ADR 0001 section 5 (clear the input).",
        "The typed text goes to `Seed::parse_typed` only; no logging of the field; cleared on submit and on navigation."),
    "SEC-09": (
        "Restore errors never show the offending character and never show a count the crypto crate did not give: too short and too long are plain sentences, and an invalid character is a position (`InvalidCharacter { index }`).",
        "ADR 0001 2.2 point 4; client feasibility review (`SeedError::TooShort` carries no count; the client must not re-implement the normalizer).",
        "The message is built from the error variant and the index only."),
    "SEC-10": (
        "A typo in a seed still gives a valid but different account, so the user can check the account number: it is shown at creation (CA-25) and derived locally at restore (UL-17), "
        "the first 10 bytes of the AccountId in Crockford base32, the same 16 characters as the username suffix. The same function formats the link check code (SEC-39).",
        "ADR 0001 section 5 (\"recovery confirmation screen showing the derived account fingerprint\"); spec 3.6.1.",
        "Needs an SDK function that returns the fingerprint from a validated seed without the network (Q10); the client does not format it itself."),
    "SEC-11": (
        "Passwords are masked by default and Show is an explicit action; the field is cleared after submit, so every Retry asks for the password again; a leading or trailing space is flagged, never trimmed; "
        "unassigned and private-use characters are refused only when a password is set, never at unlock; the error names the position (Character n).",
        "Spec 3.4.1; ADR 0002 2.2 (no trimming, set-time check) and R3 (typed text exists in the UI layer, clear after submit).",
        "Field cleared after `Password::for_set`/`for_unlock`; the whitespace notice is visible; the set-time check never runs on the unlock path."),
    "SEC-12": (
        "The no-password option is offered only where user presence (Touch ID, Windows Hello) is available, and presence is enforced by the hardware key's own access policy (Secure Enclave access control, a Windows Hello key, a TPM policy), "
        "never by an in-app prompt (N4). It is never offered on mobile or the web, where the password is mandatory in v1, and not on Linux (a TPM PIN is a password; Q4 decided). "
        "Choosing it first states the risks (including any app running on your account), the safe option (Use a password) is the primary button, and the badge says Hardware key, no password.",
        "User decision U2 (2026-10-23); security-lead N4 and Q4; spec 3.3; ADR 0002 2.6 and 2.8; ADR 0008 2.3 rule 2, 2.9 and D3; security review M5.",
        "The option is not rendered unless the platform reports hardware-enforced presence; the writer and the reader refuse the (mode, kind) pair; every unlock in this mode asks the hardware for presence."),
    "SEC-13": (
        "The protection level (hardware, hardware with no password, system login, password only) is shown when creating, at every unlock and in Devices. "
        "It never goes down on its own: if the hardware store is only temporarily unavailable at first run, a lower level is an explicit choice with its own warning (T1 in CA-12, T2 in CA-12b).",
        "ADR 0008 2.3 rules 1 and 3; ADR 0008 2.9 rule 3; spec 6.2 (Devices shows where each key lives).",
        "Tier read from the wrap header; a `Temporary` answer never selects a lower tier by itself."),
    "SEC-14": (
        "The T1 and T2 wording is the ADR 0008 text. T1 is an inline notice (creation, unlock) and the lower-tier confirmation adds that programs running as you can read the key; "
        "T2 is a persistent banner under the title bar on every screen while the device is T2, and it cannot be dismissed. There is no \"switch later\" promise.",
        "ADR 0008 2.3 table and open question Q1 (wording and placement; placement is this design's proposal); security review L3.",
        "Banner present on every route while the tier is T2; no close control."),
    "SEC-15": (
        "A failed unlock, link confirmation or removal confirmation says the same thing whether the password or the factor was wrong, because the wrap key mixes both. "
        "No attempt counter and no lockout are shown (none is specified, see Q9).",
        "ADR 0002 2.6 (HKDF over `pw_key` and the factor); spec F04.",
        "One error text for every authentication failure; no counter in the UI."),
    "SEC-16": (
        "A temporary key-store failure and key loss are separate screens with different titles, icons and primary actions: temporary says Retry and that nothing changed; key loss says Restore from seed (and offers linking from another device). "
        "Anything the adapter cannot classify is shown as temporary, never as key loss.",
        "ADR 0008 2.3 rule 1 (\"a wrong restore-from-seed is the more harmful error\") and 2.7 (error classes).",
        "UI switches on the two error classes only; unknown becomes `Temporary`."),
    "SEC-17": (
        "Restore from seed is reachable from the unlock screen at every tier and from every unlock failure: wrong password, not enough memory, memory not allocated, temporary failure, key loss, adapter fault, presence not confirmed.",
        "ADR 0008 2.3 rule 1 [PS-093] (\"restore from seed stays reachable\").",
        "A link or button with that action on each of those screens; a test per screen."),
    "SEC-18": (
        "An adapter fault (for example an all-zero factor, which `crypto` refuses) has its own message and never tells the user to unlock a key store.",
        "ADR 0008 2.7 and 2.8 rule 2 (`AdapterFault`).",
        "`TemporaryReason::AdapterFault` maps to UL-12, not to UL-10."),
    "SEC-19": (
        "No screen deletes, rewrites or moves anything by itself. The words Nothing was changed or Nothing was deleted appear only where that is true. "
        "Restore creates a new profile next to the old one; removing the old data is a separate action with its own confirmation, which warns about messages that exist only on this computer.",
        "ADR 0008 2.3 rule 1 [PS-093] (no failure deletes anything; \"Remove the old data from this device\" is explicit).",
        "Each failure path has a test that the profile files are unchanged; the removal runs only from UL-21."),
    "SEC-20": (
        "The not-enough-memory dialog offers Retry and Try anyway. Try anyway covers one attempt only and there is no remember option. Retry asks for the password again.",
        "ADR 0002 2.4 (`RamPolicy::Proceed` rules a to d); ADR 0002 R3.",
        "No setting, flag or checkbox stores the choice; the next unlock starts with `Checked`."),
    "SEC-21": (
        "While the protection is being improved, closing the app loses nothing and the step is tried again next time.",
        "ADR 0002 2.5 step 5 (atomic replace; a failure leaves the old blob untouched).",
        "Kill test during the upgrade: the old wrap still opens."),
    "SEC-22": (
        "The QR is shown only on the new device. It holds the node address, a temporary AccountId, the bundle fingerprint and a nonce, and no seed or key. "
        "The same payload is available as a text code (SEC-39); nothing else about the invitation is shown.",
        "Spec 3.2 step 1; spec 3.4.2.",
        "The QR payload is built from those four fields only."),
    "SEC-23": (
        "The invitation works once and for 2 minutes. The countdown is visible, with words as well as a bar. An expired code disappears from the screen and is withdrawn (SEC-42); a new one appears only after an explicit action.",
        "Spec 3.2 step 1 (\"expires after 2 minutes and is single-use\").",
        "Expiry enforced by the new device; the screen switches to LN-03 at zero."),
    "SEC-24": (
        "The existing device compares the bundle fingerprint with the one in the QR before it asks to send anything. A mismatch is a hard stop with no continue-anyway action. "
        "If the safety numbers differ after sending, the screens stop and say what is true (SEC-41).",
        "Spec 3.2 steps 2 and 3.",
        "The confirmation screen (LE-07) is not reachable until the comparison passes."),
    "SEC-25": (
        "Before the camera opens (or a text code is pasted), the existing device says the account leaves this device after the user confirms, that the new device receives the recovery seed and full access, "
        "and that only a code on a device in the user's hands may be scanned, never a code someone sent or showed remotely.",
        "Spec 3.2 step 2 (\"The seed is transferred\"); security review H1.",
        "The warning is part of the scan and paste screens and cannot be skipped."),
    "SEC-26": (
        "Both devices show the safety number and the new device is activated only after the user confirms on both. Choosing They are different aborts the link. "
        "The numbers are read digit by digit by a screen reader (SEC-36).",
        "Spec 3.2 step 3.",
        "Activation (publishing prekeys, signing the DeviceList) waits for both confirmations."),
    "SEC-27": (
        "The remove dialog names the device, says contacts will stop accepting it, says it cannot be undone, says local data is not erased, and says plainly that removal does not lock out someone who already unlocked it, "
        "because every device holds the seed. It adds that only a new account with a new seed protects the user, and that this does not stop the person who has the old seed from using the old account. The same note is on the success screen (RD-04) and the link-done screen (LE-09). "
        "Cancel has the focus, the destructive button is a danger button, and Esc or a click outside cancels.",
        "Spec 3.1 (a revocation always wins), 3.2, 3.5 (the seed is shared); F07; security review H2; design/README.md.",
        "Default focus on Cancel; Esc cancels; wording re-checked by the security lead."),
    "SEC-28": (
        "The device in use has no Remove button; the text points to another linked device.",
        "Own decision (out of scope: removing the current device, see Q15).",
        "No remove action is rendered for the row marked This device."),
    "SEC-29": (
        "The removed device says only what is guaranteed: contacts no longer accept messages from it. It does not claim its data was wiped or that the account is locked.",
        "Spec 3.1, 3.2, 3.5.",
        "Text re-checked by the security lead."),
    "SEC-30": (
        "Error texts name a class of cause and an action. They never contain a password, seed character, key, path or internal code; the only user data they echo is what the user just typed (a node address) or a position.",
        "Spec 6.4; ADR 0001 2.2 point 4; Handbook security rules.",
        "Messages are built from fixed strings and typed counters only; a test lists the placeholders and none is secret."),
    "SEC-31": (
        "Confirmation dialogs for steps that cannot be undone put the safe action first and give it the focus. Esc and a click outside cancel; nothing is confirmed by a timer.",
        "design/README.md review rule 2 (\"warnings are not dismissible by accident\").",
        "Dialog focus trap; Esc handler; no auto-confirm."),
    "SEC-32": (
        "Every seed, number, text code and QR in these designs is placeholder data made for the design (fixed pseudo-random strings, not derived from any key). The QR is not scannable.",
        "Handbook security rules (no secret in hand-backs).",
        "None for the implementation; for reviewers: do not treat the sample seed as a test vector."),
    "SEC-33": (
        "A revocation is reported as done only after the new DeviceList was signed and published. Until then the device stays in the list with a progress state, and a failure says nothing was changed.",
        "Spec 3.2 (revoking: a DeviceList v+1 is signed and propagated with priority); spec 6.4.",
        "The list changes only on success of the publish call."),
    "SEC-34": (
        "Every secret field (password, repeat password, restore seed, group answer, and the confirmation password for linking and removing) switches off spellcheck, autocorrect, text suggestions, keyboard learning and autofill, "
        "also after Show. Web: autocomplete off, autocapitalize none, autocorrect off, spellcheck false, and the password-manager opt-outs; Android: no-suggestions input type and no autofill; iOS: autocorrect and spell checking off.",
        "Security review M2; handbook secret rules.",
        "A test reads the attributes on each secret field before and after Show."),
    "SEC-35": (
        "Screen capture and app-switcher snapshots of the seed (and of the revealed restore seed) are blocked where the OS allows. This is a requirement, never a promise, and the screen copy stays the same: "
        "Windows `WDA_EXCLUDEFROMCAPTURE`; macOS window sharing type none; Android `FLAG_SECURE` (also blanks the app switcher); iOS covers the view when the app resigns active; "
        "Linux has no reliable mechanism and is not blocked; the web cannot block capture at all, and that limit is stated here, not in the UI.",
        "User decision 2026-10-23: capture protection is always on for the whole app, with no toggle; Security and recovery says so in one line, including that on Linux and on the web the app cannot block capture (sr.capture). "
        "Spec 3.4 invariant 2; producer decision on Q3a; client review (tao set_content_protection behind a platform port); security review M1.",
        "A platform port with one implementation per OS and a test that the seed view requests it; the web build documents that it does nothing."),
    "SEC-36": (
        "For screen readers each seed group is the label \"Group n: <characters spelled one by one>\", with 0 as zero, o as letter o, 1 as one and l as letter l; it is read only when the cell has focus and is never a live region; "
        "cells are marked sensitive. The gate tells screen-reader users the characters will be spoken aloud (CA-16d). The same rule gives the safety number digit by digit in groups of five, the check code and the account number character by character with the same function (same readout), and the text invitation code in its groups of four (a11y INFO): each group is read on focus, spelled one character at a time with a pause between groups, never a live region.",
        "Producer decision on Q3b (security lead's proposal); A11Y-03; ADR 0001 [A1] (accepted local exposure of rendered text).",
        "No `aria-live` on these elements; labels built by one function from the characters; a test for the spelling table."),
    "SEC-37": (
        "On CA-16 to CA-24 and CAM-04 to CAM-07, Esc and the system back open the Cancel setup dialog (CA-19, CAM-09) and never leave silently. On the web the creation flow is one route that creates no history entries; "
        "the seed DOM is removed on `pagehide`; a reload or a restore from the back-forward cache starts at the gate with a new seed (CA-16c); `beforeunload` asks before leaving.",
        "Security review M4; client review (state machine in one route, `beforeunload` through the web eval hook).",
        "No router routes inside the creation flow; a test that `pagehide` empties the seed view."),
    "SEC-38": (
        "Before the existing device sends the account (LE-07) and before a device is removed (RD-02), it asks for the password or, where available, user presence. The password is checked locally, cleared on send, "
        "a wrong one sends or removes nothing, and there is no remember option.",
        "User decisions U1 and U3 (2026-10-23); security-lead N4. Presence may replace the password here (LE-07b, RD-02b) only where the hardware key enforces it; otherwise the password is asked. Failures show the same inline notices as the unlock screens UL-09 to UL-12 (CL-R c), and a wrong password never says \"did not match\".",
        "Nothing is sent or published before the check passes; a test per outcome."),
    "SEC-39": (
        "The text invitation carries the same payload as the QR (node address, temporary AccountId, bundle fingerprint, nonce), holds no secret, works once and for 2 minutes, and is withdrawn together with the QR. "
        "It is not the same protection as the QR: the text path relies on the user comparing the check code on both devices (N1). The check code is 80 bits: the first 10 bytes of the new device's temporary AccountId "
        "(ADR 0001 2.9, the hash of the canonical temporary identity key) in Crockford base32, 16 characters in 4 groups of 4, with the same function, format and readout as the account number (SEC-10, SEC-36). "
        "The new device computes it from its own key. The existing device computes it from the identity key of the bundle it fetched and checked (LE-02), never from the pasted text, and LE-03 refuses if the AccountId in the code does not match the hash of that key. "
        "The new device shows the code (LN-01, LN-01b, LN-02) and the existing device shows it and asks \"Does your new device show this code?\" before Send (LE-07); this is required on the paste path and shown on the QR path too. "
        "The paste screen warns never to paste a code someone sent. "
        "The text-code parser (N6) first caps the raw size (a fixed maximum owned by the linking card), skips only a fixed set of whitespace characters (space, tab, CR, LF, NBSP), accepts either case, refuses the Crockford look-alikes I, L and O instead of folding them, "
        "and checks the canonical form on the decoded fields (the psw1 prefix and exact lengths); a refusal never echoes the input (LE-01c). Copy places the canonical string on the clipboard, which is fine because the code holds no secret. "
        "Approved by the user on 2026-10-23 (P1); the spec 3.2 amendment is recorded on PS-226.",
        "User decision P1 (2026-10-23, spec amendment on PS-226); security-lead N1, N6 and Q21; ADR 0001 2.9; spec 3.2 step 1.",
        "One parser for both forms; the maximum length, the whitespace set, case handling, look-alike refusal and canonical form are tested; the check code comes from the fetched bundle's key on the existing device and from its own key on the new device; Send stays disabled until the user confirms the code; the same function formats the account number and the check code."),
    "SEC-40": (
        "The account number is shown at creation with a prompt to write it next to the seed (CA-25). At restore the screen shows the number derived locally and the result of looking the account up on the network (UL-17). "
        "Found means an IdentityDoc whose signature verifies under the identity key derived from the typed seed (N3), not just any record under that number. The lookup has three outcomes: found (UL-17), not found (UL-17c), unreachable (UL-19, Retry). "
        "The restore says restored only when the account was found (UL-20). On not found, Continue anyway is allowed (Q20 decided): it creates an empty profile only after a confirmation that names it as empty (UL-17d), "
        "and it never comes with remove-old-data (UL-20b has no remove action).",
        "Security review M3 and N3; Q20 (decided by the security lead); ADR 0001 section 5.",
        "The remove action is not rendered unless the lookup found a verified IdentityDoc; the empty profile needs the UL-17d confirmation."),
    "SEC-41": (
        "When linking is aborted the new device deletes everything it received (LN-06, LN-09). The existing device says what is true: if the safety numbers differ, the account was already sent, the new device was not activated, "
        "but the seed cannot be taken back, and only a new account with a new seed protects the user; it does not stop them using the old one (LE-08c); a failure after sending says the same, including \"If you do not know that device, treat your account as exposed\" (LE-10, N5).",
        "Spec 3.2 (the seed is sent at step 2, before the safety number); security review H1.",
        "The provisioning buffer is wiped on every abort path; copy reviewed by the security lead."),
    "SEC-42": (
        "The existing device cannot tell an expired code from a used or withdrawn one, so it shows one message (LE-04). The new device withdraws the invitation by unpublishing its temporary bundle and no longer answering on the nonce "
        "when the code is used, cancelled, expired (2 minutes) or its screen is left; the existing device only sees that the bundle cannot be fetched or the nonce is refused.",
        "Spec 3.2 step 1 (the QR holds no expiry field); security review M6.",
        "Withdrawal on all four triggers; one error mapped to LE-04."),
    "SEC-43": (
        "The option \"I think my account was compromised\" is off by default, and a normal change stays quick (CP-01b, CP-06: only the root key is re-wrapped). Where the option is offered (CP-02) the form shows what rotation does in a short notice and a link, \"What this does and does not do\", to the full text (CP-02b); "
        "the full text (everything below, the two F3 sentences and the way out for an exposed seed) is shown in full on CP-02b, on the confirmation before anything happens (CP-03) and on the result (CP-05). "
        "The copy says plainly what rotation does (an old copy of the key file plus the old password no longer opens the data; everything stored on the device is encrypted again, seconds to minutes) "
        "and what it does not do: it does not undo what someone already read or copied, it does not change other devices, it does not change the recovery seed, "
        "it does not help while someone still controls this device (for example through a harmful app), and backups made before still open with the old password (F3). "
        "If the seed may have been seen, the only defence is a new account with a new seed, and a link leads to the guidance screen SE-01 (PS-230). The screens never promise that the account is safe again, and say that a new account does not stop the person who has the old seed from using the old one.",
        "User decision 2026-10-23 (card PS-252); security-lead F3; spec 3.3 (\"changing the password only re-wraps the root key\") and 3.5 (the seed is shared by every device); PS-251; PS-230.",
        "The checkbox default is false and is not remembered; the rotation path is chosen only when it is ticked; the strings are the ones in section 9; the link target is the SE-01 guidance screen (PS-230)."),
    "SEC-44": (
        "While keys are replaced, the re-encryption stays in the foreground: one screen with no Back and no Cancel, a warning to keep the app open, and a confirmation before it starts that says it cannot be cancelled. "
        "`PRAGMA rekey` reports no progress, so the normal screen is indeterminate: words plus the elapsed time, no percentage, no amounts and no estimate of time (CP-04); a determinate variant (CP-04c) exists only for a store that reports totals. "
        "The moving segment of the bar stops with reduced motion; the elapsed time in the words still changes, and it is announced at most every 30 seconds. "
        "A close request (window close, back gesture) opens a dialog whose default is to keep the app open (CP-04b). The close guard is best effort: Cmd+Q, an OS shutdown, a force quit and a crash cannot be vetoed, and SEC-47 covers them; closing anyway is allowed because the data is safe, but the dialog says the change may not be finished. "
        "On mobile the app keeps the screen awake natively, says to stay on the screen, and re-reads the store state when the user comes back (Q28, closed).",
        "User decision 2026-10-23 (card PS-252); PS-251 criteria 3, 5 and 7 (crash-order tests, `Progress { done, total: Option<u64> }`, exclusive store); client-engineer review (Q25, Q28); design/README.md review rule 2.",
        "No cancel control and no route away while the rekey runs; the close handler shows CP-04b; a native wake lock is held on mobile and the store state is re-read on return; the indeterminate form is used whenever `total` is None."),
    "SEC-45": (
        "Success is shown only after the staged key file was renamed over the key file (PS-251 criterion 8, step 3). If the work stops part way, the screen says the old state was kept (old password and old key file still work), nothing was lost, and that the user should try again soon if a compromise is suspected (CP-10). "
        "Free space is checked before anything starts (CP-09), and the notice says nothing was changed.",
        "PS-251 criterion 3 and 8 (either the old or the new state is openable); spec 6.4 (actionable errors).",
        "The result screen is reached only from the success of the atomic rename; every error path leaves the old key file and database untouched and says so."),
    "SEC-46": (
        "Changing the password asks for the current password. A wrong one, a low-memory refusal and a key-store failure reuse the unlock sentences and notices (UL-08, UL-09, UL-10; UL-11 and UL-12 appear the same way), "
        "inline above the fields and with Retry; a wrong password never says \"did not match\". After any failed send all three password fields are cleared (F2, Q27 closed; ADR 0002 R3, SEC-11), so Retry asks for the passwords again and says so. "
        "A local validation error (the two new passwords differ, CP-08) is not a send and keeps the fields. "
        "There is no Try anyway on the memory notice: ADR 0002 2.4 (d) makes password change a Checked caller (Q26, confirmed).",
        "ADR 0002 2.4, 2.7, R3; security review CL-R c and F2; SEC-11, SEC-30, SEC-34.",
        "One mapping from the unlock outcome enum to these notices; the memory policy is `Checked`; all three fields are cleared after each send; the three password fields carry the SEC-34 attributes."),
    "SEC-47": (
        "\"The old or the new password opens it\" holds only with the crash-safe write order of PS-251 (criterion 8): 1) a staged key file `<key file>.next` is written exclusively and synced before anything else; "
        "2) the rekey runs in one transaction in rollback-journal mode, never WAL; 3) the staged file is renamed over the key file atomically and the directory synced; "
        "4) on open, the typed password is tried on both key files and the one whose database key opens the database is kept. "
        "The screens say what that order guarantees and nothing more. CP-04, CP-04b and CP-10 say that after a power loss or a kill the data is not lost and opens with the old or the new password. "
        "CP-11 shows before the user types, and only when a staged key file is found (that file is the marker, Q24 closed). "
        "When the old password unwraps the old key file but no longer opens the database, the rekey had finished: the message is \"The change finished. Use your new password\" (CP-12), never \"Could not unlock\". "
        "CP-12b is the mirror, found by the designer and to be confirmed: the new password unwraps the staged file but the rekey was rolled back, so the message is \"The change did not finish. Use your old password\". The close guard (SEC-44) cannot stop these cases.",
        "PS-251 criteria 3, 6 and 8 (security-lead review of PS-252, F1); user decision 2026-10-23.",
        "Crash tests at every step, including between the rekey commit and the rename; both key files are tried on open; the unlock outcome distinguishes `ChangeFinished` and `ChangeNotFinished` from a wrong password and the client maps them to CP-12 and CP-12b; CP-11 is shown only when the staged file exists."),
    "SEC-48": (
        "Security and recovery never shows the seed or any part of it. It says that the seed was shown once, cannot be shown again, and cannot be recovered by anyone else; "
        "it tells the user to keep the paper copy safe and offline. It shows the account number, which is public (the first 10 bytes of the AccountId, 16 Crockford characters in 4 groups of 4) "
        "with the same format and readout as CA-25 (SEC-10, SEC-36), and never next to a seed.",
        "ADR 0001 2.5 (the seed is displayed once; no generic expose); spec 3.5; SEC-01 to SEC-03.",
        "No call of `expose_for_display` or any seed accessor from this page; the account number comes from the AccountId function only; the readout is spelled on focus and never a live region."),
    "SEC-49": (
        "The protection section shows the tier from the key file header, never inferred, with the ADR 0008 wording: T0 has its label (hardware-protected, or hardware key with no password); "
        "T0 with no password says the data opens only on this computer and that anyone using it while signed in can start the request; T1 keeps its notice and adds that programs running as the user can read the key; "
        "T2 keeps its persistent banner on the whole page. No control on this page changes the tier (Add a password is card PS-291; turning the password off and the T1 to T0 move are PS-292 and PS-293, so the page shows no entry for them, Q29).",
        "ADR 0008 2.3 (tiers, rule 3: the tier never changes silently), 2.6; ADR 0002 2.6, 2.7; user decision U2.",
        "The label comes from the header; a test per tier checks the text shown; the no-password variant is not rendered on mobile or the web."),
    "SEC-50": (
        "The way out is stated in plain words on every state: if someone may have seen the recovery seed, or the user does not know a device that has the account, changing the password does not help, and only a new account with a new seed protects the user; it does not stop them using the old one. "
        "The link to the guidance screen SE-01 (PS-230) is not drawn on this page yet (follow-up: it needs the page file, outside card PS-230 paths); the text stays. The devices section says that removing a device does not lock out someone who already unlocked it (SEC-27).",
        "Spec 3.5 (the seed is shared by every device); SEC-27, SEC-41; Q19.",
        "The block is rendered in every tier; the link goes to SE-01 (PS-230)."),
    "SEC-51": (
        "Check my paper copy takes all 64 characters in one secret field (SEC-34 attributes, capture blocked, masked by default, cleared when the screen closes and after the result), never a single group, a partial seed or a per-character answer. "
        "The only answers are that the paper copy matches or does not match, and the comparison uses the account number derived from the typed seed against this account's number (SEC-10); "
        "a format error (too short, a bad character) is the restore sentence and compares nothing. The result never says which group or character differs, and nothing is changed or sent.",
        "User decision 2026-10-23 (card PS-295 implements it); ADR 0001 2.5 (the seed has no general accessor: the check derives the number inside `crypto` from the typed text and drops it); SEC-08, SEC-34.",
        "One crypto function from the typed text to a match or no match; no seed text in a signal, log or the clipboard; the field is cleared on every exit; a test that no outcome other than match and no match exists."),
    "SEC-52": (
        "The avatar and banner arrive from the network inside a signed Profile, so they are untrusted input. The order is fixed: the record size cap, then both Profile signatures, then the WebP header parse (exact 192 x 192 and 768 x 256, the byte cap, the simple lossy form only: RIFF plus one VP8 chunk; VP8L, VP8X, ALPH, ANIM, ICCP, EXIF and XMP are refused), "
        "then a decode into a buffer sized from the exact dimensions, in Rust with a memory-safe decoder (`image-webp`), never with libwebp or the webview: the UI only ever receives pixels the client decoded itself, or a PNG it re-encoded from them, never the received WebP bytes or a data URL. "
        "Anything that fails shows the initial letter on a flat tone (PF-02b). The Profile carries, for each original, its hash, exact byte length, format and dimensions under both signatures; the download stops at the declared length (at or below the cap) before any hashing, the hash is checked before any parse, then the same rules run. "
        "The sender re-encodes thumbnails and originals (orientation applied, location and camera data dropped). The copy never promises that a removed or replaced picture is deleted, because copies already fetched or replicated stay.",
        "User decision 2026-10-23 (Profile with two thumbnails); security-lead input on PS-299 (SL-R-PS299); spec 3.1 (Profile), handbook rule on network input; ADR 0012 2.8 (both signatures).",
        "The order above; one validator shared with the encoder (they must agree); a fuzz target for the validator and the decoder (fuzz/, security-lead); a test that a wrong size, a wrong chunk or a bad signature shows the fallback; a decoder choice recorded in a short ADR."),
}

# (id, question, who decides, where it shows)
QUESTIONS = [
    ("Q1", "Minimum password length and strength rule. ADR 0002 section 5 item 5 hands it to UX but gives no number. The screens show an error with no number (CA-13) and no strength meter.", "security-lead, then the user", "CA-07 to CA-15"),
    ("Q5", "Wording of the removal and linking warnings (SEC-27, SEC-41) is the security lead's to confirm on re-review.", "security-lead", "RD-02, RD-04, LE-08c, LE-09"),
    ("Q7", "Safety number format for linking. The design assumes the libsignal numeric fingerprint, 60 digits in 12 groups of 5 (spec 3.2 step 3 and \"Verification\"). Confirm, and say whether the user also compares a QR.", "sdk-engineer, security-lead", "LN-04, LE-08b"),
    ("Q8", "Choose a node on first run. There is no central list (spec 4.3.1). The design offers an address field and nodes found by mDNS on the local network (an assumption). Is an invitation address or QR the normal way in? Does the web build skip this step because it is served by a node?", "producer, network-engineer", "CA-03 to CA-06"),
    ("Q9", "Unlock attempts. The spec and ADRs give no counter, delay or lockout beyond the Argon2 cost. The design shows none. Should repeated failures slow down or point harder at Restore from seed?", "security-lead", "UL-08"),
    ("Q10", "Account number: an SDK function that derives it from a validated seed offline, one implementation shared with the username suffix (core, not the client), and the lookup by that number on the network (UL-17).", "sdk-engineer, security-lead", "CA-25, UL-17"),
    ("Q11", "T1 and T2 warnings (ADR 0008 Q1): the wording is the ADR text plus the T1 caveat; the placement (inline at creation and unlock, persistent banner for T2) is a proposal.", "security-lead", "CA-09 to CA-12b, UL-03, UL-04"),
    ("Q12", "Minimum window size. Desktop frames are 1280 x 800 and mobile frames 390 x 844; screens that do not fit scroll inside the frame with a sticky footer. The client review proposes a minimum of 800 x 600 logical and a mobile layout below 640 px width; confirm.", "client-engineer", "Foundations, every scrolling frame"),
    ("Q14", "Where does a user report a problem? The texts say \"if it keeps happening, restore from seed\" because there is no support address or URL of our own.", "the user", "UL-12"),
    ("Q15", "Removing or signing out the device you are using is not designed (the row shows a pointer to another device).", "producer", "RD-01"),
    ("Q16", "The restore flow reuses Choose a node and Protect this device (CA-03 to CA-10); they are not drawn again. Order (client review b): seed, node, account number and lookup, protect, recovery. The lookup needs the node, so the node comes first.", "producer", "UL-13 to UL-20"),
    ("Q17", "Languages: English only for now. Strings are keys with placeholders; right-to-left layout is not drawn.", "later", "Copy text"),
    ("Q18", "Cards PS-051, PS-052 and PS-053 (and the client-engineer brief) mention Spanish copy and light plus dark themes; spec 6.1 says English only and the user decided dark only in v1 (U4). The acceptance criteria need fixing.", "producer", "Foundations"),
    ("Q19 (closed)", "After a link where the safety numbers differed, or a stolen device, the honest advice is a new account with a new seed (spec 3.5). User decision 2026-10-24: no account move in v1; one guidance screen (SE-01, card PS-230) reached from LE-08c, LE-10, RD-02 and RD-04.", "LE-08c, RD-02"),
    ("Q23 (closed)", "The link on the change-password screens reads If your seed may be exposed and opens the guidance screen SE-01 (card PS-230; there is no account move in v1). The node name of the button still carries the old placeholder annotation (follow-up, outside card PS-230 paths).", "CP-02, CP-03, CP-05"),
] 

# user and producer decisions applied in this pass
DECISIONS = [
    ("U1", "Linking: after the existing device scans the QR it asks \"Send your account to this device?\" and requires the password or user presence before anything is sent. Order: scan, check, confirm with password or presence, send, compare safety numbers, both confirm.", "LE-01 to LE-08c, LN-04 to LN-06"),
    ("U2", "No-password mode only where user presence is available, and it requires it; never on mobile, where the password is mandatory in v1.", "CA-07, CA-07b, CA-08, CAM-03, UL-05, UL-05b"),
    ("U3", "Removing a device requires the password or user presence before the removal completes.", "RD-02, RD-02b, RD-02c"),
    ("U4", "Dark theme only in v1.", "Foundations"),
    ("U5", "The user approved the M1 flow designs on 2026-10-23 (round 2 overviews: create account, unlock, link device, remove device; desktop and mobile). Recorded on the card by the producer.", "All flows"),
    ("P1", "A paste-invitation text fallback on both sides: same payload as the QR, no secret, single use, 2 minutes, protected by the check-code comparison. Approved by the user on 2026-10-23; the spec 3.2 amendment is recorded on PS-226.", "LN-01, LN-01b, LE-01, LE-01b, LE-01c, LE-06"),
    ("P2", "Screen readers: each group is the label \"Group n: ...\", read only on focus and never live; characters spelled one by one, naming 0, o, 1 and l; cells marked sensitive; the gate tells screen-reader users the characters will be spoken aloud.", "SEC-36, CA-16d"),
    ("P3", "Screen capture is blocked where the OS allows; the web limit is stated in NOTES, not in the UI.", "SEC-35"),
    ("P4", "Linux has no no-password mode (a TPM PIN is a password). Presence may replace the password on LE-07b and RD-02b only where the hardware key enforces it (N4); otherwise the password is asked.", "SEC-12, SEC-38"),
    ("P5", "UL-17c Continue anyway is allowed. On not found it creates an empty profile only after a confirmation that names it as empty, and never with remove-old-data.", "UL-17c, UL-17d, UL-20b"),
    ("U7", "The user approved the change-password design (PS-252) on 2026-10-23, looking at the round 3 overviews (desktop and mobile), after the client-engineer feasibility APPROVE, the security-lead review (F1 to F3 applied), the security-lead re-review APPROVE and the F3 check APPROVE. The width, vertical rhythm and scroll-fold passes were applied to every flow before the approval; the earlier flows were regenerated with geometry changes only (section 7). Implementation: PS-251; the Security and recovery page: PS-257.", "CP-00 to CP-12b"),
    ("U10", "The user approved the Security and recovery page design (PS-257, SR-01 to SR-09 and their mobile twins) on 2026-10-23, after the security-lead review APPROVE (SL-R-PS257), the security-lead check APPROVE of SR-05 to SR-09 and the capture line, and the client-engineer feasibility APPROVE (CL-R-PS257). Follow-on cards: PS-291 (add a password), PS-295 (check my paper copy), PS-230 (the new-account flow; its link stays hidden until then).", "SR-01 to SR-09"),
    ("U8", "Screen-capture protection is always on for the whole app, with no toggle. Security and recovery says so in one line, including that on Linux and on the web the app cannot block capture (user decision 2026-10-23).", "SR-01 to SR-04, SEC-35"),
    ("U9", "Security and recovery has a Check my paper copy entry on the recovery card and a short flow: all 64 characters in one secret field, then matches or does not match, never partial or per group, compared through the account number derived from the typed seed. Implementation: crypto card PS-295 (user decision 2026-10-23).", "SR-01, SR-05 to SR-09, SEC-51"),
    ("Q29 (closed)", "Add a password stays as an entry on the no-password state; its flow is card PS-291 (M1). Turn off the password and the move from T1 to T0 are later cards (PS-292, PS-293), so the page shows no entry for them (producer decision).", "SR-02, SR-03"),
    ("Q30 (closed)", "The web state of the page waits for the web threat model (PS-072, M4); nothing is drawn for it now.", "SR-01"),
    ("Q31 (closed)", "A check of the paper copy of the seed is wanted: see U9.", "SR-05 to SR-09"),
    ("PS-230 link", "The link to the guidance screen SE-01 (PS-230) is not yet drawn on Security and recovery: the page file is outside card PS-230 paths. The exposed-account text stays and no longer claims that a new account stops the person who has the old seed.", "SR-01 to SR-04"),
    ("U11", "The user approved the profile design (PS-299) on 2026-10-23: the compact popover, the full profile with no tabs, the full-screen profile on a phone, the own profile with a small status chip, and the sizes: avatar thumbnail 192 x 192 at most 12 KiB, banner thumbnail 768 x 256 at most 24 KiB (WebP), originals avatar at most 1024 x 1024 and 1 MiB, banner at most 1800 x 600 and 2 MiB. After the client-engineer feasibility APPROVE (CL-R-PS299) and the security-lead input (SL-R-PS299). PS-020 takes the sizes.", "PF-01 to PF-05, PFM-01 to PFM-04, section 10"),
    ("U12", "There is no presence indicator in v1: no online dot on any avatar (user decision 2026-10-23; closes Q36).", "PF-02, PF-02b, PF-02c, PF-03, PFM-02"),
    ("U13", "Message times follow the Discord pattern (user decision 2026-10-23): messages are grouped by author; the first of a group shows the avatar, the name with the handle and the time next to the name; a continuation shows no avatar and no name, and on hover (desktop) its short time appears in the left gutter; on a phone only the first message shows the time. The chat list keeps the time on the second line, right-aligned (closes Q35).", "PF-04, PF-04b, PFM-03, PFM-04"),
    ("Q32 (closed)", "Originals: avatar at most 1024 x 1024 and 1 MiB, banner at most 1800 x 600 and 2 MiB, WebP in the simple form (approved, U11).", "section 10"),
    ("Q33 (closed)", "The whole Profile is fetched to show one avatar: accepted. Cache by Profile version and re-fetch only when the version changes, show visible rows first; no separate avatar record (security-lead and client-engineer). Revisit if real Profiles come near the cap.", "PF-04, PFM-03"),
    ("Q34 (closed)", "WebP is accepted with the security-lead's rules: decode in Rust (`image-webp`), never with libwebp or the webview; simple lossy form only; signatures before the header parse; exact dimensions; no JPEG fallback; a fuzz target (SEC-52).", "SEC-52"),
    ("Q35 (closed)", "The chat list time stays on the second line, right-aligned, and the handle stays next to the name (U13).", "PF-04, PFM-03"),
    ("Q36 (closed)", "No presence dot in v1 (U12).", "PF-02, PF-03"),
    ("Q22 (closed)", "Change password is entered from Settings, Security and recovery (producer decision). That page is designed in card PS-257; CP-00 is a placeholder with only the Change password row.", "CP-00"),
    ("Q24 (closed)", "The staged key file `<key file>.next` is the marker of an interrupted change (PS-251 criteria 6 and 8). CP-11 shows only when it is found; CP-12 and CP-12b cover the two states where a password unwraps but the database does not open.", "CP-11, CP-12, CP-12b, SEC-47"),
    ("Q25 (closed)", "`PRAGMA rekey` reports no progress, so the progress screen is indeterminate (words plus elapsed time, reduced-motion fallback); the determinate form stays as a variant for a store that reports totals.", "CP-04, CP-04c, SEC-44"),
    ("Q26 (closed)", "No Try anyway on the low-memory notice of the change-password screen (ADR 0002 2.4 (d)).", "CP-07b"),
    ("Q27 (closed)", "After any failed send all three password fields are cleared (security-lead F2; ADR 0002 R3).", "CP-07, CP-07b, CP-07c, CP-09"),
    ("Q28 (closed)", "Mobile: the wording \"may pause until you come back\" stays; the app keeps the screen awake natively and re-reads the store state on return.", "CPM-04, CPM-04b, SEC-44"),
    ("U6", "Changing the password stays fast by default (only the root key is re-wrapped). A checkbox \"I think my account was compromised\" on the change-password screen also rotates the root key and the database key (SQLCipher rekey, seconds to minutes) and afterwards an old key file copy plus the old password no longer opens the database. The copy is honest: it does not undo what an attacker already read, does not affect other devices or the seed, and a possibly exposed seed means a new account (guided flow on PS-230). Implementation: PS-251. Design: PS-252, not approved yet.", "CP-00 to CP-12b"),
]

# review findings of the merged fix list: (finding, fix, where)
FINDINGS = [
    ("CL-R a, SL INFO", "The CAM-04 back arrow is removed (the gate has no Back; system back opens CAM-09).", "CAM-04"),
    ("CL-R b", "The restore lookup has three outcomes: found (UL-17), not found (UL-17c), unreachable (UL-19, Retry). Restore order: seed, node, number and lookup, protect, recovery.", "UL-17, UL-17b, UL-17c, UL-19, Q16"),
    ("CL-R c", "LE-07 and RD-02 reuse the unlock notices inline (UL-09 to UL-12 texts); a wrong password says \"Could not unlock\", never \"did not match\". New frames show the key-store notice inline.", "LE-07c, LE-07d, RD-02c, RD-02d"),
    ("CL-R d", "The cancel dialog backdrop on the seed screens is fully opaque and the seed nodes are display:none while it is open.", "CA-19, CAM-09, SEC-07"),
    ("N1 (MEDIUM), Q21", "LN-01, LN-01b, LN-02 and LNM-01 show an 80-bit check code (16 Crockford characters in 4 groups of 4, the first 10 bytes of the new device's temporary AccountId; same function and readout as the account number); LE-07, LE-07b, LE-07c, LE-07d and LEM-02 show it; LE-07 shows it and asks \"Does your new device show this code?\" before Send, on the QR path as well as the paste path. SEC-39 now says the text path relies on that comparison. The paste fallback is approved (P1); removing LN-01b, LE-01b, LE-01c and the two links would leave the QR flow intact.", "LN-01, LN-01b, LN-02, LNM-01, LE-07 to LE-07d, LEM-02, SEC-39"),
    ("N2", "Initial focus on LE-07b and LEM-02 is Cancel.", "LE-07b, LEM-02, SEC-31"),
    ("N3", "Found means an IdentityDoc whose signature verifies under the identity key derived from the typed seed.", "UL-17, SEC-40"),
    ("N4", "Presence is enforced by the hardware key's access policy, not by an in-app prompt.", "SEC-12, SEC-38"),
    ("N5", "LE-10 adds \"If you do not know that device, treat your account as exposed.\"", "LE-10, SEC-41"),
    ("N6", "The text-code parser caps the raw size first, skips only space, tab, CR, LF and NBSP, accepts either case, refuses the look-alikes I, L and O, and checks the canonical form on the decoded fields (psw1 prefix, exact lengths); Copy puts the canonical string on the clipboard; a refusal never echoes the input.", "LE-01c, LN-01b, SEC-39"),
    ("Q21 (closes N1)", "The check code is bound to the keys: the existing device computes it from the identity key of the bundle it fetched and checked (LE-02), never from the pasted text; LE-03 refuses if the AccountId does not match the hash of that key; the new device computes it from its own key.", "LE-02, LE-03, SEC-39"),
    ("Q4", "No no-password mode on Linux; a TPM PIN is a password.", "SEC-12"),
    ("Q20", "Continue anyway on not found is allowed, through a confirmation that names the profile as empty, and never with remove-old-data.", "UL-17c, UL-17d, UL-20b, SEC-40"),
    ("Client question", "Presence may replace the password on LE-07b and RD-02b only where presence is hardware-enforced; otherwise the password is asked.", "LE-07b, RD-02b, SEC-38"),
    ("A11Y INFO", "The text invitation code is displayed in groups of four and read like the seed: each group on focus, characters one by one, with a pause between groups; the check code digit by digit.", "LN-01b, LE-01b, SEC-36, accessible names"),
    ("PS-252 F1 (MEDIUM)", "SEC-47 names the crash-safe write order of PS-251 criterion 8 and cites it. New states: CP-12 (the old password unwraps but the database no longer opens: \"The change finished. Use your new password\") and its mirror CP-12b. CP-11 shows only when a staged key file is found.", "SEC-47, CP-04, CP-04b, CP-11, CP-12, CP-12b and the mobile twins"),
    ("PS-252 F2", "After any failed send all three password fields are cleared; Retry stays disabled until they are filled and says it asks for the passwords again.", "CP-07, CP-07b, CP-07c, CP-09 and the mobile twins, SEC-46"),
    ("PS-252 F3", "Two sentences added: it does not help while someone still controls the device (for example through a harmful app); backups made before still open with the old password.", "CP-02, CP-03, CP-05 and the mobile twins, SEC-43"),
]

# element -> (accessible name key, rule, where)
ACCESSIBLE_NAMES = [
    ("QR code", "`a11y.qr`", "An image with this name; the text code (link below it) is the alternative.", "LN-01, LN-02, LNM-01"),
    ("Countdown bar", "`a11y.countdown`", "`role=progressbar` with the time left; announced at 1:00, 0:30 and 0:15 only, never every second.", "LN-01, LN-01b, LN-02, LNM-01"),
    ("Camera view", "`a11y.camera`", "Named region; the hint text is announced with it.", "LE-01, LEM-01"),
    ("Mobile back", "`a11y.back`", "The 44 x 44 control is named Back.", "every mobile screen with a back control"),
    ("Show control on a password field", "`a11y.show_password`, `a11y.show_repeat`", "Visible label Show or Hide; the accessible name is fixed and `aria-pressed` carries the state.", "CA-07 to CA-15, UL-01 to UL-12, LE-07, RD-02"),
    ("Show control on the restore seed", "`a11y.show_seed`", "Same pattern.", "UL-13 to UL-16"),
    ("Remove on a device row", "`a11y.remove_device` (Remove Phone)", "Visible label Remove; the accessible name includes the device, so the three rows are distinct.", "RD-01 to RD-05, RDM-01"),
    ("Seed group, safety number group, account number", "`a11y.seed_group` and the rule of SEC-36", "Label read on focus only; never a live region; marked sensitive.", "CA-17 to CA-19, CA-24, CAM-05, LN-04, LE-08b, CA-25, UL-17"),
    ("Status icons and spinners", "none", "Decorative and hidden from assistive technology; the title or status text next to each one says the same thing.", "every notice, UL-05, UL-07, UL-18, LE-02, LE-08"),
    ("Text invitation code", "`a11y.text_code`", "Groups of four characters, read on focus, one character at a time with a pause between groups; never a live region. The canonical form is the displayed one.", "LN-01b, LE-01b, LE-01c"),
    ("Check code", "`a11y.check_code`", "Read on focus only, one character at a time, groups of four, same function as the account number; compared by the user on both devices.", "LN-01, LN-01b, LN-02, LNM-01, LE-07 to LE-07d, LEM-02"),
    ("Disabled primary button", "reason in nearby text", "`aria-disabled` (so it stays focusable) plus `aria-describedby` pointing at the reason (the unticked checkbox, the empty field); the disabled label is exempt from the contrast rule.", "most forms"),
    ("Radio card and button with similar labels", "unique labels", "The radio is Use a password; the button on CA-08 is Use a password instead.", "CA-07, CA-08"),
    ("Indeterminate progress of the key replacement", "`a11y.progress_working`", "`role=progressbar` without a value; the status text carries the elapsed time and is announced at most every 30 seconds. With reduced motion the segment does not move.", "CP-04, CP-04b, CPM-04, CPM-04b"),
    ("Determinate progress, only if the store reports totals", "`a11y.progress`", "`role=progressbar` with the percentage in its name; announced at 25, 50, 75 and 100 percent only, never continuously. The status text is the programmatic focus target.", "CP-04c, CPM-04c"),
    ("Show control on the change-password fields", "`a11y.show_current`, `a11y.show_new`, `a11y.show_repeat`", "Same pattern as the other password fields: fixed accessible name, `aria-pressed` for the state, SEC-34 attributes.", "CP-01 to CP-09"),
    ("Option checkbox and its explanation", "`cp.option_label`", "One checkbox; the help text and, when ticked, the notice and the two sentences are tied to it with `aria-describedby`; the whole row is the hit area.", "CP-01 to CP-09"),
    ("Account number on the Security and recovery page", "`a11y.account_number`", "Read on focus only, character by character in groups of four, never a live region; marked as not secret but not announced unasked.", "SR-01 to SR-04, SRM-01, SRM-03, SRM-04"),
    ("Link to a new account", "`a11y.new_account_link`", "A link-styled control named What to do if your recovery seed may be exposed; the destination is the SE-01 guidance screen (PS-230).", "CP-02, CP-03, CP-05"),
]
# screens whose geometry changed in the width pass (user feedback on PS-252): (what was wrong, the fix, screens)
GEOMETRY_CHANGES = [
    ("Scrolled desktop cards: the scrolling content and its fades were 2 px wider than the scroll area (the 1 px card border is laid out like padding, and the content width ignored it), so the right edge of every field, notice and card was clipped, and text wrapped on a 2 px wider line than the measured one.",
     "The content is now exactly the content box of the card (`flowkit.card_inner_width`); the scroll bar stays in the card padding, right of the scroll area.",
     "CA-07, CA-07-scrolled, CA-08, CA-08-scrolled, CA-17, CA-17-scrolled, CA-18, CA-18-scrolled, CA-24, CA-24-scrolled, LE-07d, LE-07d-scrolled, LN-01, LN-01-scrolled, LN-02, LN-02-scrolled"),
    ("Progress bars were drawn 2 px wider than the card content box.",
     "The bar takes the content width (`ctx.inner_width`).",
     "LN-07, UL-18 (and CP-04, CP-04b, CP-04c in the change-password flow)"),
    ("The camera view hint text was 2 px wider than the view, so the corner marks and the hint were off centre.",
     "The view takes the content width; the corner marks and the hint are placed from it.",
     "LE-01"),
    ("The focus ring of the Cancel button was cut by its button group (every frame is clipped by default and the group had no padding).",
     "The two button groups no longer clip, so the 2 px ring draws into the 4 px row padding. No other button row changes visibly.",
     "LE-07b"),
    ("The masked seed in the restore field was one unbroken run of 61 or 64 dots, 587 and 615 px wide in a 294 px box, so it was cut off.",
     "The masked sample is shown in groups of four dots separated by spaces, as a user may type or paste it, so it wraps inside the field. The copy and the states are unchanged.",
     "UL-15, UL-16"),
    ("Vertical rhythm, seed cells: the cell number sat 2 px above the characters.",
     "4 px (`space/1`), the minimum for a bold first line or caption above its text.",
     "CA-17, CA-17-scrolled, CA-18, CA-18-scrolled, CA-24, CA-24-scrolled, CAM-05, CAM-05-scrolled; and the foundations board checkbox-badge-progress-dialog-icons"),
    ("Vertical rhythm, welcome value points: the bold title sat 2 px above its text.",
     "4 px (`space/1`).",
     "CA-01, CAM-01"),
    ("Vertical rhythm, devices heading: the title sat 4 px above its text.",
     "8 px (`space/2`).",
     "RD-01, RD-02, RD-02b, RD-02c, RD-02d, RD-03, RD-04, RD-05"),
    ("Vertical rhythm, small cards with 8 px between a label, a value and its help text (account number, check code, device rows, the restore lookup).",
     "12 px (`space/3`, paragraph to paragraph).",
     "CA-25, CAM-08, UL-17, UL-17b, UL-17c, UL-17d, LE-07, LE-07b, LE-07c, LE-07d, LE-07d-scrolled, LEM-02, LN-01, LN-01-scrolled, LN-01b, LN-02, LN-02-scrolled, LNM-01, LNM-01-scrolled, RD-01 to RD-05 and RDM-01 (device rows)"),
    ("Vertical rhythm, mobile: the last content ended 16 px above the action bar at the end of a scroll.",
     "The scroll content has 24 px (`space/5`) of bottom padding, so every phone frame keeps 24 px above the bar; a frame that now needs more room scrolls.",
     "CAM-05, CAM-05-scrolled, LNM-01, LNM-01-scrolled (the only earlier phone frames that changed; the others have room to spare)"),
    ("Vertical rhythm, desktop cards: the card gap between the content and the footer is at least 24 px even when the content gap is smaller (the change-password cards use 16 px between their items).",
     "`footer_gap`, default 24 px. The earlier flows already used 24 px, so no earlier desktop card changed for this reason.",
     "none of the earlier flows; CP-01 to CP-12b use it"),
    ("Scroll folds, every scrolling desktop and phone frame (user feedback, round 3): the cut notice and the cut footer read as a broken layout, with no separation between the faded content and the buttons.",
     "A cut scroll area now has a visible footer separation: a 1 px divider (`border/subtle`) on desktop footers (phone action bars already have their border), and at least 16 px of empty space between the end of the faded content and the divider (a spacer on phones). "
     "A fold never slices a notice: if the title and two lines would not stay above the fade, the fold moves into the gap above the notice (top frame) or below it (scrolled frame), leaving an empty band instead. The scroll area height now counts the card border, so the scrolled frames end exactly at the last content.",
     "CA-07, CA-07-scrolled, CA-08, CA-08-scrolled, CA-17, CA-17-scrolled, CA-18, CA-18-scrolled, CA-24, CA-24-scrolled, CAM-05, CAM-05-scrolled, LE-07d, LE-07d-scrolled, LN-01, LN-01-scrolled, LN-02, LN-02-scrolled, LNM-01, LNM-01-scrolled; every scrolling frame of the change-password flow"),
]

# ---- profile images (PS-299): sizes the design displays, measured bytes, proposals -----------------------------------------
# (picture, where, drawn at in CSS px)
PROFILE_DISPLAY = [
    ("Avatar", "Full profile (PF-03)", "112 x 112"),
    ("Avatar", "Own profile (PF-01)", "96 x 96"),
    ("Avatar", "Popover (PF-02), phone profile (PFM-01, PFM-02)", "80 x 80"),
    ("Avatar", "Chat list row, phone (PFM-03)", "48 x 48"),
    ("Avatar", "Chat list row and message author, desktop and phone (PF-04, PFM-04)", "40 x 40"),
    ("Avatar", "Conversation header, phone (PFM-04)", "36 x 36"),
    ("Avatar", "Conversation header, user panel and member list, desktop (PF-02c, PF-04)", "32 x 32"),
    ("Banner", "Own profile, desktop (PF-01)", "600 x 200 (3 to 1)"),
    ("Banner", "Full profile (PF-03)", "558 x 186 (3 to 1)"),
    ("Banner", "Popover (PF-02)", "346 x 115 (3 to 1)"),
    ("Banner", "Phone profile (PFM-02) and own profile (PFM-01)", "348 x 115 and 348 x 117 (3 to 1)"),
]

# how sharp one thumbnail is where it is drawn at 2x (3x on a phone): thumbnail pixels divided by physical pixels needed.
# (picture, where, physical px needed, ratio with the small thumbnail, ratio with the larger one)
PROFILE_RECHECK = [
    ("Avatar", "Popover, 80 px at 2x", 160, "1.20 (sharp)", "192 x 192 is the only size proposed"),
    ("Avatar", "Own profile, 96 px at 2x", 192, "1.00 (sharp)", ""),
    ("Avatar", "Full profile, 112 px at 2x", 224, "0.86 (a little soft, the original replaces it)", ""),
    ("Avatar", "Phone profile, 80 px at 3x", 240, "0.80 (the original replaces it)", ""),
    ("Avatar", "Chat list, 40 px at 3x", 120, "1.60 (sharp)", ""),
    ("Banner", "Popover, 346 px at 2x", 692, "600 px: 0.87 (slightly soft)", "768 px: 1.11 (sharp)"),
    ("Banner", "Full profile, 558 px at 2x", 1116, "600 px: 0.54", "768 px: 0.69 (the original replaces it)"),
    ("Banner", "Own profile, 600 px at 2x", 1200, "600 px: 0.50", "768 px: 0.64 (the original replaces it)"),
    ("Banner", "Phone profile, 348 px at 3x", 1044, "600 px: 0.57", "768 px: 0.74 (the original replaces it)"),
]

# (candidate, measured by design/client/_build/profile_image_check.sh in the pinned dev image; bytes)
# columns: sample, WebP q75, WebP q85, JPEG q80, PNG
PROFILE_MEASURED = [
    ("Avatar 128 x 128, logo", 2208, 3000, 3949, 20235),
    ("Avatar 128 x 128, sticker", 3006, 3904, 4669, 17835),
    ("Avatar 128 x 128, photo-like worst case", 1630, 3384, 3048, 32700),
    ("Avatar 192 x 192, logo", 3358, 4706, 6714, 39250),
    ("Avatar 192 x 192, sticker", 4724, 6204, 7813, 31334),
    ("Avatar 192 x 192, photo-like worst case", 3202, 7348, 6015, 72873),
    ("Avatar 256 x 256, logo", 4534, 6290, 9189, 63073),
    ("Avatar 256 x 256, sticker", 6498, 8862, 11759, 43803),
    ("Avatar 256 x 256, photo-like worst case", 5452, 13240, 10161, 128912),
    ("Banner 480 x 160, gradient and sticker", 3540, 4908, 7051, 46908),
    ("Banner 480 x 160, photo-like worst case", 6218, 15564, 11954, 151406),
    ("Banner 600 x 200, gradient and sticker", 4756, 6478, 9393, 64266),
    ("Banner 600 x 200, photo-like worst case", 9692, 24308, 18433, 235985),
    ("Banner 768 x 256, gradient and sticker", 6492, 8526, 13424, 90709),
    ("Banner 768 x 256, photo-like worst case", 15256, 38596, 28856, 385944),
]

# (item, proposal, provisional value of the crypto engineer or none, why)
PROFILE_PROPOSAL = [
    ("Avatar thumbnail, pixels", "192 x 192 (1 to 1, cropped to a square on the device, drawn round)", "none",
     "the popover (80 px at 2x = 160) and the own profile (96 at 2x = 192) are sharp; the 32 to 48 px rows at 3x need 96 to 144; the full profile (224 at 2x) and the phone header (240 at 3x) show it 1.2 times enlarged until the original loads"),
    ("Avatar thumbnail, byte cap", "12 KiB (12 288 bytes)", "16 KiB",
     "measured 3 to 7 KiB at quality 75 to 85, also for the photo-like worst case; 12 KiB leaves 1.6 times headroom over the worst case at quality 85"),
    ("Banner thumbnail, pixels", "768 x 256 (3 to 1), one thumbnail for the popover, the full profile and the phone", "none",
     "the popover is the view seen most and draws the banner at 346 px, which needs 692 at 2x: 768 is sharp there (1.11) where 600 is slightly soft (0.87); the larger views show the original when it has arrived"),
    ("Banner thumbnail, byte cap", "24 KiB (24 576 bytes)", "24 KiB",
     "measured 6 to 9 KiB for graphics and 15 KiB for the photo-like worst case at quality 75; the worst case at quality 85 (39 KiB) is brought under the cap by the encoder loop at quality 75"),
    ("Format of both", "WebP, lossy, opaque, static, sRGB, in the simple form only: RIFF plus one VP8 chunk. Refused: VP8L, VP8X, ALPH, ANIM, ICCP, EXIF, XMP. No JPEG fallback (one format, one parser to harden)", "WebP preferred",
     "WebP is 1.7 to 2 times smaller than JPEG at the same dimensions (192 x 192 logo: 3.4 KiB against 6.7 KiB) and about 12 times smaller than PNG; a refused picture shows the first letter (PF-02b); decided with the security lead (CVE-2023-4863 was in the lossless path)"),
    ("Encoder rule", "The sender always re-encodes: start at quality 80 with the slowest method; while over the cap lower the quality by 5 down to 40; if still over, refuse with a plain message and keep the old picture", "none",
     "a camera file is never forwarded: this also strips location and camera data"),
    ("Original avatar", "at most 1024 x 1024 px and 1 MiB, WebP in the same simple form; approved by the user", "none",
     "the largest display need is 240 px (80 px at 3x); 1024 px leaves room to crop and to zoom; the Profile carries its hash, exact byte length, format and dimensions under both signatures"),
    ("Original banner", "at most 1800 x 600 px and 2 MiB, WebP in the same simple form; approved by the user", "none",
     "600 px at 3x is 1800; 2 MiB is far above the 0.2 to 0.5 MiB a normal banner takes; originals count against the owner's storage quota and are public content-addressed objects: a removed or replaced picture is never promised deleted"),
]

# the signed Profile against the 64 KiB control-plane cap (spec 4.3, ADR 0012 2.8): name, bytes with the proposal, bytes with the provisional caps
PROFILE_BUDGET = [
    ("Display name (cap)", 128, 128),
    ("Avatar thumbnail (cap)", 12288, 16384),
    ("Banner thumbnail (cap)", 24576, 24576),
    ("Two hashes of the originals (2 x 32, estimate)", 64, 64),
    ("ML-DSA-65 signature (ADR 0012 2.8)", 3309, 3309),
    ("XEdDSA signature", 64, 64),
    ("Version, `AccountId`, sequence, time, field tags and lengths (estimate, to be fixed by PS-020)", 512, 512),
]
PROFILE_CAP = 65536
