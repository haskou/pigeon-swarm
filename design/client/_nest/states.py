# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Every other state of the account flows in the Nest look: refusals, waits, confirmations and faults. The security
claims the screens follow are in `design/client/nest/NOTES.md`."""

from components import A, LOGO, todo
from flows import (ACCOUNT, BANNER, CAPTURE, CHECK_CODE, HANDLE_NOTE, LIMITS, LINKED_TEXT, METHOD, ONLY_NEW, SEED_EXPOSED, SEED_LINK, SEED_TEXT, area, back_bar, body, bullets, camera, card, check,
                   code_box, device, device_list, devices_page, av, card_top, done_mark, masked, nav, numbers, over, password_pair, phone_page, plain_bar, progress, radio, seed_grid, seed_link, shell,
                   step, step_bar, tier_banner, unlock_card, with_tier)
from kit import F, IC, IMG, LINE, SP, T, X
from screens import ALICE, ME, big_avatar, btn, chip, field, foot, gate, menu, modal, note, phone, place, profile_top, DESK_H, DESK_W
from screens import settings_screens as networks_screen

TEXT_CODE = "psw1 7KQ9 XD4T 0WBZ 8HMX 3Y2N 0A4F 1E9C\n7D2B 6A8E 3F5C 0D1A 9B7E 2F4C 6D8A 0B3E"
NEW_SEED = "q4hz 81km wd0p 3ffa n7c2 yt6e 0vbx j5ls 9ago 2rmu h8qd zk31 e6wn 4pxy c0ti b7js".split()
PW = "•••••••••••••"
TITLE = lambda text: T(text, "title", w="fill")
KEYSTORE = ("Unlock it, then try again. Nothing was changed on this computer.", "The key store is not available right now", "warn")


def dialog_on(name, behind, dialog):
    """A confirmation over a first-run card: the card stays behind a scrim."""
    behind["name"] = name
    behind["kids"] = list(behind.get("kids", [])) + [over(dialog)]
    return behind


def opaque(dialog):
    """A dialog over a backdrop that hides everything behind it: used where a secret was on screen (no see-through scrim)."""
    return F("Backdrop", dialog, w=DESK_W, h=DESK_H, fill="bg/rail", main="center", cross="center", at=(0, 0))


def first_run_states():
    node = lambda name, *mid, value="node.example.org:4001", state="filled", cta=btn("Connect"): gate(
        name, step(1), TITLE("Choose a node"), body("A node stores your encrypted messages. Your account does not belong to it, and you can use other nodes later."), *mid,
        field("Node address", value, state, "The owner of the node can give you the address or a QR code."), foot(btn("Back", "ghost"), cta))
    checking = node("First run / node, checking", cta=btn("Checking the node", state="disabled"))
    unreachable = node("First run / node, unreachable", note("Check the address and your internet connection, then try again.", "Cannot reach this node", "danger"), state="error")
    head = lambda level, kind="ok", glyph="shield": [step(2), TITLE("Protect this device"), F("Level", chip(level, kind, glyph), w="fill")]
    t0 = "A key in this computer's security chip protects your data, so it cannot be opened on another computer. A password adds a second lock."
    go = lambda label="Continue", **kw: foot(btn("Back", "ghost"), btn(label, **kw))
    no_presence = gate("First run / protect, no presence available", *head("Hardware-protected"), body(t0), *password_pair(), go())
    nopw = gate("First run / protect, no password", *head("Hardware key, no password"), body(t0), radio("Use a password", "Recommended. You type it each time you open Pigeon Swarm."),
                radio(f"No password, confirm with {METHOD}", f"You confirm with {METHOD} each time you open Pigeon Swarm, instead of typing a password. Anyone using this computer while you are signed in to it, and any app running on your account, can start that request.", True),
                note("Your data can only be opened on this computer. If its security chip is reset, or your data moves to another computer, you will need your recovery seed.",
                     "Before you turn the password off", "warn"),
                F("Choices", btn("Use a password instead", w="fill"), btn(f"Use {METHOD} instead of a password", "neutral", w="fill"), d="v", w="fill", gap=10),
                foot(btn("Back", "ghost"), SP()), w=600)
    system = gate("First run / protect, system login", *head("System login", "line", "lock"),
                  note("Your key is protected by your system login only. A password is required.", "This device has no hardware key store"), *password_pair(), go())
    only = with_tier(gate("First run / protect, password only, clean", *head("Password only", "warn", "alert"), *password_pair(), go()))
    store = gate("First run / protect, key store unavailable", *head("Hardware-protected"),
                 note("Unlock it and try again. Nothing was changed. You can also choose a lower level of protection, with its warning.", "The key store is not available right now", "warn"),
                 *password_pair(), foot(btn("Use system login protection instead", "ghost"), btn("Try again")))
    no_store = gate("First run / protect, no key store", *head("Hardware-protected"),
                    note("Neither the hardware key store nor the system login store answers. Try again, or use a password alone, with its warning.", "No key store is available right now", "warn"),
                    *password_pair(), foot(btn("Use password only instead", "ghost"), btn("Try again")))
    lower = lambda name, title, text, cta: dialog_on(name, gate("", *head("Hardware-protected"), *password_pair(), go()),
                                                     modal("Confirm dialog", body(text), title=title, foot=[SP(), btn("Cancel", "neutral", state="focus"), btn(cta)]))
    lower1 = lower("First run / protect, lower to system login", "Use system login protection?",
                   "This device has no hardware key store. Your key is protected by your system login only. Programs running as you can read it, so keep your system login strong.", "Use system login")
    lower2 = lower("First run / protect, lower to password only", "Use password only?", "No hardware or system key store. Your data depends on your password alone. Use a long password.", "Use password only")
    space = gate("First run / protect, space and mismatch", *head("Hardware-protected"),
                 note("Spaces are kept exactly as you type them, so you will need to type the same space every time.", "Your password starts or ends with a space", "warn"),
                 field("Password", "•••••••••••••••••", "filled"), field("Repeat password", "•••••••••••••••", "error", "The two passwords are different. Type them again."), go(state="disabled"))
    char = gate("First run / protect, unsupported character", *head("Hardware-protected"),
                field("Password", "•••••••••••••••••", "error", "Character 7 may not work on your other devices. Choose a different one."), field("Repeat password", "Type it again", "empty"), go(state="disabled"))
    before = lambda name, *top: gate(name, step(3), TITLE("Your recovery seed"), *top,
                                     body("This is the only way to get your account back if you lose all your devices. We cannot recover it for you, and nobody else can."),
                                     bullets("Find a private place. Anyone who sees the seed can take over your account.", "Have a pen and paper ready. You will write down 16 groups of 4 characters.",
                                             "You will see the seed once. It cannot be shown again."), foot(btn("Cancel setup", "ghost"), btn("Show my seed")))
    after_wrong = before("First run / seed, before, after a mismatch",
                         note("The last seed was discarded. Throw away the notes you made for it, because they will not work.", "This will be a new seed", "warn"))
    interrupted = before("First run / seed, before, after an interruption",
                         note("The last seed was discarded, so this is a new seed. Throw away any notes you made for the last one.", "Setup was interrupted", "warn"))
    reader = before("First run / seed, before, screen reader on",
                    note("Each group is spoken one character at a time, saying zero and letter o, one and letter l. Check that nobody can hear it and that nothing is recording.",
                         "A screen reader will read the seed aloud", "warn"))
    shown = lambda name, groups, *top, on=False: gate(name, step(3), TITLE("Your recovery seed"), *top, body("Write all 16 groups on paper, in order, exactly as shown. Letters are lowercase."),
                                                      seed_grid(groups), T("0 is the number zero and o is a letter. 1 is the number one and l is a letter.", "support", "text/2", w="fill"),
                                                      check("I have written down all 16 groups in order. I know this screen cannot be shown again.", on),
                                                      foot(btn("Cancel setup", "ghost"), btn("Continue", state=None if on else "disabled")), w=600)
    from screens import SEED
    unticked = shown("First run / seed, shown, not ticked yet", SEED,
                     note("Do not take a photo or screenshot, and do not save it in a file, an email or a cloud note. Anyone who has these characters has your account.", "Keep it offline", "warn"))
    new_seed = shown("First run / seed, new after a mismatch", NEW_SEED,
                     note("The last seed was discarded. The notes you made for it do not work. Throw them away and write this one down.", "This is a new seed", "warn"))
    cancel = F("First run / seed, cancel setup", opaque(modal("Cancel dialog", body("The seed on this screen will be discarded and cannot be shown again. If you start again, you get a new seed."),
                                                              title="Stop setting up your account?", foot=[SP(), btn("Stop setup", "neutral"), btn("Keep going", state="focus")])),
               w=DESK_W, h=DESK_H, fill="bg/rail", clip=True)
    notes = lambda name, value, state, cta: gate(name, step(4), TITLE("Check your notes"), body("Type group 7 of the seed you wrote down. The seed is not shown again."),
                                                 field("Group 7", value, state, "4 letters or digits. Capital letters are fine."),
                                                 note("That seed is discarded and you get a new one to write down. Nothing is saved from it.", "If it does not match, you start again", "warn"),
                                                 foot(btn("Start again with a new seed", "ghost"), cta))
    empty = notes("First run / check your notes, empty", "4 characters", "empty", btn("Check", state="disabled"))
    busy = notes("First run / check your notes, checking", "3my6", "disabled", btn("Checking", state="disabled"))
    return place([checking, unreachable, no_presence, nopw, system, only, store, no_store, lower1, lower2, space, char, after_wrong, interrupted, reader, unticked, new_seed, cancel, empty, busy])


def unlock_states():
    lead = T("Type your password to open your account on this device.", "body", "text/2", w="fill", align="center")
    hint = F("Restore", T("Forgot your password? Your recovery seed can restore your account on this device.", "support", "text/3", w="fill", align="center"),
             btn("Restore from seed", "ghost", w="fill"), d="v", w="fill", gap=6)
    pw = lambda state="focus", help_text=None, value=PW: field("Password", value, state, help_text)
    system = unlock_card("Unlock / system login", note("Your key is protected by your system login only. A password is required.", "This device has no hardware key store"), pw(), btn("Unlock", w="fill"), hint,
                         level=("System login", "line", "lock"))
    only = with_tier(unlock_card("Unlock / password only", pw(), btn("Unlock", w="fill"), hint, level=("Password only", "warn", "alert")))
    failed = unlock_card("Unlock / presence did not go through", note(f"{METHOD.capitalize()} was cancelled or did not recognise you. Try again.", "The confirmation did not go through", "warn"),
                         btn("Try again", w="fill"), btn("Restore from seed", "ghost", w="fill"), level=("Hardware key, no password", "ok", "shield"))
    busy = unlock_card("Unlock / unlocking", T("Unlocking", "heading", w="fill", align="center"),
                       T("This takes a moment on purpose: it makes your password hard to guess.", "body", "text/2", w="fill", align="center"), pw("disabled"), btn("Unlock", w="fill", state="disabled"))
    upgrade = unlock_card("Unlock / improving protection", T("Improving the protection of your key", "heading", w="fill", align="center"),
                          T("This happens once and takes a few seconds longer. If you close the app now, nothing is lost and it will try again next time.", "body", "text/2", w="fill", align="center"),
                          progress())
    memory = unlock_card("Unlock / not enough free memory",
                         note("Unlocking needs about 1 GB of free memory and about 300 MB is free now. Close some apps and retry.", "Not enough free memory to unlock", "warn"),
                         T("Retry asks for your password again. It is cleared as soon as you send it.", "support", "text/3", w="fill", align="center"), btn("Retry", w="fill"),
                         btn("Try anyway", "neutral", w="fill"),
                         T("Trying anyway may slow your computer down or close other apps. Nothing is changed if it fails.", "support", "text/3", w="fill", align="center"),
                         btn("Restore from seed", "ghost", w="fill"))
    # After Try anyway: the plain form with one notice and its own button label. The choice covers this one submit only (SEC-20).
    anyway_note = note("Unlocking may slow your computer down or close other apps. Nothing is changed if it fails. If your password is wrong, the next attempt checks the memory again.",
                       "One attempt with the memory you have", "warn")
    one_try = unlock_card("Unlock / one attempt with less memory", anyway_note, pw(), btn("Unlock anyway", w="fill"), btn("Back", "ghost", w="fill"), hint)
    # A wrong password after Try anyway: the usual refusal, and a line that says the choice is spent. Nothing is kept for the next attempt.
    spent = unlock_card("Unlock / password did not unlock after one attempt", lead, pw("error", "Could not unlock. Check your password and try again.", value="Password"), btn("Unlock", w="fill"),
                        T("That was your one attempt with less memory. The next attempt checks the memory again.", "support", "text/3", w="fill", align="center"), hint)
    alloc = unlock_card("Unlock / memory could not be allocated", note("Close some apps and try again. Nothing was changed.", "Your computer could not give Pigeon Swarm enough memory", "danger"),
                        T("Retry asks for your password again. It is cleared as soon as you send it.", "support", "text/3", w="fill", align="center"), btn("Retry", w="fill"),
                        btn("Restore from seed", "ghost", w="fill"))
    store = unlock_card("Unlock / key store unavailable", note(*KEYSTORE), btn("Try again", w="fill"),
                        T("If it never comes back, you can restore your account from your recovery seed.", "support", "text/3", w="fill", align="center"), btn("Restore from seed", "ghost", w="fill"))
    fault = unlock_card("Unlock / unexpected key store result", note("Pigeon Swarm stopped before changing anything. Close the app and open it again.", "The key store returned an unexpected result", "danger"),
                        btn("Close Pigeon Swarm", w="fill"), T("If it keeps happening, you can restore your account from your recovery seed.", "support", "text/3", w="fill", align="center"),
                        btn("Restore from seed", "ghost", w="fill"))
    change = lambda name, title, text, kind: unlock_card(name, note(text, title, kind), pw(), btn("Unlock", w="fill"), hint)
    cp11 = change("Unlock / after an interrupted change", "A password change may not have finished",
                  "If Pigeon Swarm closed or lost power while it was replacing your keys, your data is safe. Your old password or your new one opens it. If your old password works, start the change again.", "warn")
    cp12 = change("Unlock / old password, the change finished", "The change finished. Use your new password", "Pigeon Swarm was closed before it could tell you. Your old password no longer opens your data.", "warn")
    cp12b = change("Unlock / new password, the change did not finish", "The change did not finish. Use your old password",
                   "Nothing was lost. Your new password does not open your data yet. After you unlock, start the change again.", "warn")
    restore = lambda name, value, help_text=None, state="focus", ok=True, reveal="Show": gate(
        name, TITLE("Restore from your recovery seed"), body("Type or paste the 64 characters you wrote down. Spaces, dashes and capital letters are fine."),
        area("Recovery seed", value, help_text, state, reveal=reveal), note("Restoring creates a new profile on this device. Nothing is deleted."),
        foot(btn("Back", "ghost"), btn("Continue", state=None if ok else "disabled")), w=640)
    empty = restore("Restore / empty", "16 groups of 4 characters", ok=False)
    typed_masked = restore("Restore / type your seed, masked", SEED_TEXT)
    bad = restore("Restore / invalid character", SEED_TEXT.replace("y0l1", "y0l!"), "Character 11 is not a letter or a digit. Check it against your notes.", "error", False)
    looking = gate("Restore / looking for the account", TITLE("Looking for your account"), body("Asking the network for this account."), code_box("Account number", ACCOUNT), progress(.3))
    none = gate("", TITLE("No account found for this seed"), code_box("Account number", ACCOUNT), foot(btn("Continue anyway", "ghost"), btn("Check the seed")))
    anyway = dialog_on("Restore / continue anyway", none,
                       modal("Confirm dialog", body("No account was found for this seed. This creates an empty profile on this device for that seed. If you made a typo, it is a different, empty account. Nothing is removed from this computer."),
                             title="Create an empty profile?", foot=[SP(), btn("Create empty profile", "neutral"), btn("Check the seed")]))
    nopeer = gate("Restore / no peer connected", TITLE("Recovering your account"), note("Check remote access or enable link nodes, then try again.", "No peer connected", "danger"),
                  foot(btn("Back", "ghost"), btn("Try again")))
    nothing = gate("Restore / done, no account found", TITLE("No account found for this seed"),
                   body("Nothing was restored. The old profile on this computer was not touched. Check the seed, or try again when you are connected."), foot(SP(), btn("Back to the seed")))
    done = gate("", done_mark(), TITLE("Your account is restored"), body("Your account is now on this device. The old profile is still stored on this computer."),
                foot(btn("Remove the old data from this device", "ghost"), btn("Open Pigeon Swarm")))
    remove = dialog_on("Restore / remove the old data", done,
                       modal("Confirm dialog", body("This deletes the old profile stored on this computer. It cannot be undone. Messages that were only stored here and never reached the network are lost for good. Your account and your restored profile stay as they are."),
                             title="Remove the old data?", foot=[SP(), btn("Remove old data", "danger"), btn("Keep it for now")]))
    return place([system, only, failed, busy, upgrade, memory, one_try, spent, alloc, store, fault, cp11, cp12, cp12b, empty, typed_masked, bad, looking, anyway, nopeer, nothing, remove])


def link_states():
    text = gate("Link, new device / text code", TITLE("Link this device"), area("Text code", TEXT_CODE, "Paste this text on your other device. It works once and for 2 minutes, like the QR code. It holds no secret, but share it only with a device in your hands.", "default"),
                code_box("Check code", CHECK_CODE, "Your other device asks you to compare this code, character by character, before it sends your account."),
                F("Do", btn("Copy text code", "neutral"), btn("Show the QR code", "ghost"), gap=8), foot(btn("Cancel", "ghost"), SP()), w=640)
    from screens import qr
    soon = gate("Link, new device / about to expire", TITLE("Link this device"),
                body("On a device where you are already signed in, open Settings, then Devices, then Link a device, and scan this code."),
                F("Code", qr(220), F("Side", F("Time", chip("This code expires in 20 seconds", "warn", "clock"), w="fill"), T("The code works once only and for 2 minutes.", "support", "text/2", w="fill"),
                                     code_box("Check code", CHECK_CODE), d="v", w="fill", gap=12), w="fill", gap=20), foot(btn("Cancel", "ghost"), btn("Cannot scan? Show a text code", "neutral")), w=640)
    waiting = gate("Link, new device / waiting for the other device", TITLE("Check the safety number"), numbers(),
                   F("Waiting", IC("clock", 16, "text/2"), T("Waiting for your other device to confirm", "body", "text/2"), gap=8, cross="center"), progress(.5), foot(btn("Cancel", "ghost"), SP()))
    new_fail = gate("Link, new device / failed", TITLE("Could not finish linking"),
                    note("The other device did not answer. This device deleted anything it received. Make sure both devices are online, then make a new code to try again.", kind="danger"),
                    foot(btn("Cancel", "ghost"), btn("Make a new code")))
    paste = lambda name, value, state="focus", help_text=None, ok=True: gate(
        name, TITLE("Paste the text code"), area("Text code", value, help_text, state),
        note("Never paste a code that someone sent you or showed you remotely.", kind="warn"), foot(btn("Scan the QR code instead", "ghost"), btn("Check code", state=None if ok else "disabled")), w=640)
    pasted = paste("Link, existing device / paste a text code", TEXT_CODE)
    invalid = paste("Link, existing device / not a valid code", "psw1 7KQ9 XD4T", "error", "That is not a valid code. Check that you pasted the whole code from the new device.", False)
    checking = gate("Link, existing device / checking the device", TITLE("Checking the new device"), body("Making sure the code matches the device that made it."), progress(.4),
                    T("Continue only if that device is in your hands and you just made the code.", "support", "text/2", w="fill"))
    stop = lambda name, title, text, cta="Scan again", kind="danger": gate(name, TITLE(title), note(text, kind=kind), foot(btn("Cancel", "ghost"), btn(cta)))
    mismatch = stop("Link, existing device / code does not match the device", "This code does not match the device",
                    "The device did not match the code, so nothing was linked. Do not use this code. Make a new code on the new device and scan again.")
    stale = stop("Link, existing device / code no longer works", "This code no longer works",
                 "It may have expired or already been used. Codes work for 2 minutes and once only. Make a new code on the new device and scan it again.", kind="warn")
    nocam = stop("Link, existing device / no camera", "The camera is not available",
                 "Allow Pigeon Swarm to use the camera in your system settings, then try again. You can also paste a text code from the new device.", "Paste a text code instead", "warn")
    send = lambda name, *auth, cta="Send my account", top=None, ok=True: gate(
        name, TITLE("Send your account to this device?"), top,
        body("This sends your recovery seed to the device that made the code. It gets full access to your account. Continue only if that device is in your hands and you just made the code."),
        code_box("Does your new device show this code?", CHECK_CODE, "If it shows a different code, cancel: someone else may have made this code."), check(f"Yes, my new device shows {CHECK_CODE}", True), *auth,
        foot(btn("Cancel", "ghost"), btn(cta, state=None if ok else "disabled")), w=600)
    presence = send("Link, existing device / confirm with presence", T(f"You will be asked to confirm with {METHOD}.", "support", "text/2", w="fill"), cta=f"Confirm with {METHOD} and send")
    wrong = send("Link, existing device / password did not unlock", field("Password", "Password", "error", "Could not unlock. Check your password and try again."), ok=False)
    store = send("Link, existing device / key store unavailable", field("Password", "Password", "empty", "The password was cleared. Type it again."), top=note(*KEYSTORE), ok=False)
    sending = gate("Link, existing device / sending", TITLE("Sending your account to the new device"), body("Keep both devices open and online."), progress(.55))
    old_fail = gate("Link, existing device / failed", TITLE("Could not finish linking"),
                    note("The new device did not answer. If your account was already sent, that device still holds your recovery seed, but it was not activated. If you do not know that device, treat your account as exposed. Make a new code to try again.", kind="danger"),
                    foot(btn("Close", "ghost"), btn("What to do if your seed may be exposed", "neutral")), w=600)
    return place([text, soon, waiting, new_fail, pasted, invalid, checking, mismatch, stale, nocam, presence, wrong, store, sending, old_fail])


def popover(person, pictures=True, full=False):
    """What a contact's profile shows: compact beside a row, or the full profile with the same content larger."""
    width, banner_h, size = (558, 186, 112) if full else (346, 115, 80)
    words = F("Words", F("Name", F("Line", T("Alice Martin", "heading"), chip("Verified"), gap=8, cross="center"), T("alice#K7Q2-M9XD-3F6T-HW48", "code/small", "text/3"), d="v"),
              T("Climbing, bad puns, good pasta.", "body", "text/2", w="fill"),
              F("Networks", T("Networks", "label", "text/3"), F("List", chip("Public network", "line", "globe"), chip("Casa Rivera", "line", "lock"), gap=6), d="v", gap=6),
              code_box("Account number", "K7Q2 M9XD 3F6T HW48") if full else None,
              F("Do", btn("Send a message", w="fill"), None if full else btn("View full profile", "neutral", w="fill"), d="v", w="fill", gap=8), d="v", w="fill", gap=14, pad=(0, 20, 20, 20))
    top = card_top(person, width, banner_h, size, pictures)
    if full:
        top["kids"].append(F("Close", X("Icon button", {"Glyph": "x"}, name="Close"), w=36, h=36, r="radius/pill", fill="bg/scrim", at=(width - 48, 12)))
    return F("Profile", top, words, d="v", w=width, r=22, fill="bg/panel", stroke="border/soft", shadow=True, clip=True)


def settings_states():
    dlg = lambda name, *kids, title, foot_, new=False: shell(name, "Devices", *devices_page(new), overlay=over(modal("Dialog", *kids, title=title, foot=foot_)))
    revoke = [body("Your contacts will stop accepting messages from this device. This cannot be undone: to use it again, you must link it again."),
              note("Every device holds your recovery seed, so someone who opened this device can still read your history and add a new device. " + ONLY_NEW,
                   "Removing does not lock out someone who already unlocked it", "warn"), seed_link("fill"),
              T("Removing a device does not erase what is already stored on it.", "support", "text/3", w="fill")]
    ends = lambda cta="Remove device", ok=True: [SP(), btn("Cancel", "neutral", state="focus"), btn(cta, "danger") if ok else btn(cta, state="disabled")]
    notice = shell("Settings / devices, linked notice", "Devices", *devices_page(True))
    presence = dlg("Settings / remove, confirm with presence", *revoke, T(f"You will be asked to confirm with {METHOD}.", "support", "text/2", w="fill"), title="Remove Phone?",
                   foot_=ends(f"Confirm with {METHOD} and remove"))
    new_remove = dlg("Settings / remove the new device", *revoke, T(f"You will be asked to confirm with {METHOD}.", "support", "text/2", w="fill"), title="Remove Tablet?",
                     foot_=ends(f"Confirm with {METHOD} and remove"), new=True)
    wrong = dlg("Settings / remove, password did not unlock", *revoke, field("Password", "Password", "error", "Could not unlock. Check your password and try again."), title="Remove Phone?", foot_=ends(ok=False))
    store = dlg("Settings / remove, key store unavailable", note(*KEYSTORE), *revoke, field("Password", "Password", "empty", "The password was cleared. Type it again."), title="Remove Phone?", foot_=ends(ok=False))
    rows = device_list()
    removing = shell("Settings / removing a device", "Devices", T("Devices", "title", w="fill"), note("Signing the new device list and sending it to the network.", "Removing Phone"), progress(.5), *rows)
    failed = shell("Settings / could not remove", "Devices", T("Devices", "title", w="fill"),
                   note("No peer connected. Check remote access or enable link nodes, then try again. Nothing was changed.", "Could not remove the device yet", "danger"), *rows)
    page = lambda name, level, *protect, password=True, banner=None: shell(
        name, "Security and recovery", T("Security and recovery", "title", w="fill"), body("Keep your account safe, and know how to get it back."),
        card("Password", body("You type your password each time you open Pigeon Swarm. A new password applies to this device only." if password else
                              f"No password is set. You confirm with {METHOD} each time you open Pigeon Swarm.", style="support"),
             F("Do", btn("Change password", "neutral", True)) if password else None),
        card("How this device is protected", F("Level", chip(*level)), *protect, body(CAPTURE, style="support")),
        card("Recovery seed and account number",
             body("You saw your recovery seed once, when you made your account. It is the only way to get your account back if you lose all your devices, and it cannot be shown again. We cannot recover it for you, and nobody else can.", style="support"),
             body("Keep your paper copy somewhere safe and offline. Anyone who sees it can take over your account.", style="support"),
             F("Row", T("Account number", "support", "text/2"), T(ACCOUNT, "code/small"), SP(), btn("Check my paper copy", "neutral", True), w="fill", gap=10, cross="center")),
        card("Devices", body("Removing a device does not lock out someone who already unlocked it. " + ONLY_NEW, style="support"), F("Do", btn("Manage devices", "neutral", True))),
        card("If your account may be exposed",
             body("If someone may have seen your recovery seed, or you do not know a device that has your account, changing your password does not help. " + ONLY_NEW, style="support"),
             F("Do", btn(SEED_LINK, "neutral", True))), height=1160, banner=banner)
    nopw = page("Settings / security, hardware key, no password", ("Hardware key, no password", "ok", "shield"),
                note("If its security chip is reset, or your data moves to another computer, you will need your recovery seed.", "Your data can only be opened on this computer", "warn"),
                body(f"Anyone using this computer while you are signed in to it, and any app running on your account, can start the {METHOD} request.", style="support"), password=False)
    system = page("Settings / security, system login", ("System login", "line", "lock"),
                  note("Your key is protected by your system login only. A password is required.", "This device has no hardware key store"),
                  body("Programs running as you can read it. Keep your system login strong so others cannot use your account on this computer.", style="support"))
    only = page("Settings / security, password only", ("Password only", "warn", "alert"),
                body("There is no hardware or system key store on this device. Your password is the only thing that protects your data on it.", style="support"), banner=tier_banner())
    short = shell("Settings / paper copy, too short", "Security and recovery", T("Check your paper copy", "title", w="fill"),
                  body("Type all 64 characters you wrote down. Spaces, dashes and capital letters are fine. Nothing is changed and nothing leaves this device."),
                  area("Recovery seed", SEED_TEXT[:60], "That seed is too short. Check that you typed all 16 groups.", "error", reveal="Show"), foot(btn("Back", "ghost"), btn("Check", state="disabled")))
    def form(*top, current=("filled", None), repeat=("filled", None), ticked=True, cta="Replace keys and change password", ok=True, cleared=False):
        """`cleared`: a send failed, so all three password fields are empty and the button waits until they are filled again."""
        if cleared:
            fields = [field("Current password", "Current password", *(current if current[1] else ("empty", None))),
                      field("New password", "New password", "empty"), field("Repeat new password", "Repeat new password", "empty")]
            ok = False
        else:
            fields = [field("Current password", PW, *current), field("New password", "•••••••••••••••••", "filled"), field("Repeat new password", "•••••••••••••••••", *repeat)]
        again = [T("Your passwords were cleared when you sent them. Type them again.", "support", "text/2", w="fill")] if cleared else []
        return [T("Change password", "title", w="fill"), *top, *fields, check("I think my account was compromised", ticked), *again, foot(btn("Back", "ghost"), btn(cta, state=None if ok else "disabled"))]
    cp = lambda name, *a, overlay=None, **k: shell(name, "Security and recovery", *form(*a, **k), overlay=overlay)
    quick = cp("Settings / change password, quick change ready", body("Choose a new password for this device. Your recovery seed does not change."), ticked=False, cta="Change password")
    limits = cp("Settings / what this does and does not do", overlay=over(modal(
        "Limits dialog", body("Everything stored on this device is encrypted again with new keys. This can take from a few seconds to several minutes. An old copy of your key file then stops working, even with your old password."),
        note(LIMITS, "What this does not do"), note("If someone may have seen your recovery seed, only a new account with a new seed protects you. It does not stop them using the old one.", kind="warn"),
        title="What this does and does not do", foot=[btn("If your seed may be exposed", "ghost"), SP(), btn("Close", "neutral")])))
    cur_wrong = cp("Settings / change password, current password did not unlock", current=("error", "Could not unlock. Check your password and try again."), cleared=True)
    differ = cp("Settings / change password, new passwords differ", repeat=("error", "The two passwords are different. Type them again."), ok=False)
    memory = cp("Settings / change password, not enough free memory",
                note("Unlocking needs about 1 GB of free memory and about 300 MB is free now. Close some apps and retry. Retry asks for your passwords again. They are cleared as soon as you send them.",
                     "Not enough free memory to unlock", "warn"), cta="Retry", cleared=True)
    store2 = cp("Settings / change password, key store unavailable", note(*KEYSTORE), cta="Try again", cleared=True)
    disk = cp("Settings / change password, not enough free space",
              note("Replacing your keys needs about 2 GB of free space and about 600 MB is free now. Free some space, then try again. Nothing was changed, and your old password still works.",
                   "Not enough free space", "danger"), cta="Try again", cleared=True)
    working = lambda name, *extra: gate(name, TITLE("Replacing your keys"), body("Pigeon Swarm is encrypting everything stored on this device again with new keys."), *extra,
                                        note("Do not close the app or turn off this device. You cannot cancel once this has started.", "Keep Pigeon Swarm open", "warn"), w=600)
    totals = working("Settings / replacing keys, with totals", progress(.62), F("Amount", T("62 percent done", "support/strong"), SP(), T("1.2 GB of 1.9 GB", "support", "text/2"), w="fill"))
    closing = dialog_on("Settings / replacing keys, closing", working("", progress(), T("Still working. 0:42 so far.", "support", "text/2")),
                        modal("Close dialog", body("Your data is not lost, but the change may not be finished. When you open the app again, use your old password or your new one. To be sure it finishes, keep the app open."),
                              title="Close Pigeon Swarm now?", foot=[SP(), btn("Close anyway", "neutral"), btn("Keep Pigeon Swarm open")]))
    stopped = gate("Settings / replacing keys, stopped", TITLE("Could not finish replacing your keys"),
                   note("Something stopped the work part way, for example a full or disconnected disk. Nothing was lost. Pigeon Swarm went back to how it was, so your old password and your old key file still work.",
                        "Your keys were not changed", "danger"),
                   T("Because the old key file still works, try again soon if you think your account was compromised.", "support", "text/2", w="fill"),
                   T("Retry asks for your passwords again. They are cleared as soon as you send them.", "support", "text/3", w="fill"), foot(btn("Close", "ghost"), btn("Retry")), w=600)
    owned = lambda name, role, action, detail, kind="line": F(name, F("Title", T(name, "body/strong"), chip(role, kind), gap=8, cross="center"), T(action, "support/strong", w="fill"),
                                                              T(detail, "support", "text/2", w="fill"), d="v", w="fill", gap=4, pad=(12, 14), r="radius/sm", fill="bg/field")
    exposed = shell("Settings / if your seed may be exposed, lower part", "Security and recovery", T("If your recovery seed may be exposed", "title", w="fill"),
                    card("Check each contact yourself",
                         body("Meet each contact in person, or phone them on a number you already know. Give them your new account number, then compare the safety number on both screens. Tell them not to trust your old account any more: a message from it proves nothing, because anyone with the old seed can send it as you.", style="support")),
                    card("Nodes and networks you run",
                         body("A new account does not take these over by itself. Until you reclaim them, whoever has the seed can still use the old account in these roles.", style="support"),
                         owned("Home node", "A node you own", "Reclaim from the node's host", "The host of the node gives your new account a single-use code, as on first start."),
                         owned("Design guild", "A private network you administer", "Ask the other administrators to replace your old account",
                               "The other administrators can replace your old account: it needs more than half of all administrators, and your new account must first own a node in the network."),
                         owned("Reading room", "One or two administrators, including you", "The other administrators cannot replace your old account",
                               "Without your old account they cannot reach more than half of the administrators. How you take this network back is part of the reclaim design and is not settled yet: do not count on it.", "warn")),
                    foot(btn("Close", "ghost"), btn("Create a new account")), width=820)
    return place([notice, presence, new_remove, wrong, store, removing, failed, nopw, system, only, short, quick, limits, cur_wrong, differ, memory, store2, disk, totals, closing, stopped,
                  exposed])


# ---------------------------------------------------------------- profile and username
FULL_HANDLE = "sam#4HTD-9P2K-XW6M-R3QA"
PUBLIC = "Public network"


def backdrop(name):
    """My networks, where the user chooses per network how the username is published."""
    networks = networks_screen()[0]
    networks["kids"][0] = nav("My networks")
    networks["name"] = name
    return networks


def username_row():
    return F("Username", F("Words", T("Username", "support/strong", "text/2"), T(FULL_HANDLE, "code"), T("Findable by name in 1 of 3 networks", "support", "text/3"), d="v", gap=2, w="fill"),
             btn("Change username", "neutral", True), w="fill", pad=(12, 14), gap=12, cross="center", r="radius/sm", fill="bg/field")


def edit_top(width=600, banner_h=200, size=96, ring="bg/chat", below=False):
    top = card_top(ME, width, banner_h, size, ring=ring)
    change = btn("Change banner", "neutral", True)
    change["at"] = (width - 150, 14)
    top["kids"].append(change)
    actions = F("Picture actions", btn("Change picture", "neutral", True), btn("Remove picture", "neutral", True), gap=8,
                at=(20, banner_h + size // 2 + 10) if below else (20 + size + 16, banner_h + 6))
    top["kids"].append(actions)
    if below:
        top["h"] += 44
    return top


def edit_profile(name, *notes, overlay=None):
    return shell(name, "My account", T("Edit your profile", "title", w="fill"), body("Everyone who can see your profile sees these details."), *notes, edit_top(),
                 field("Display name", "Sam Rivera", "filled", "Anything you like. It does not have to be unique."),
                 field("About you", "Coffee, long walks, slow replies.", "filled"), username_row(), foot(btn("Cancel", "ghost"), btn("Save")), overlay=overlay)


def network_row(letter, tone, network, status, kind="ok"):
    mark = F("Mark", T(letter, "label", "text/on-brand"), w=32, h=32, r="radius/pill", fill=tone, main="center", cross="center")
    return F(network, mark, T(network, "body/strong", w="fill"), chip(status, kind), btn("Manage", "neutral", True), w="fill", pad=(10, 14), gap=12, cross="center", r="radius/md", fill="bg/panel",
             stroke="border/soft")


def username_page(name, value="sam", state="focus", help_text="Lowercase letters, numbers, dot and underscore.", *top, valid=True, ok=True):
    where = F("Where", T("Where people can find you", "name"), body("You choose this for each network. Manage opens the choice for that network.", style="support"),
              network_row("P", "avatar/2", PUBLIC, "Findable by name"), network_row("CR", "avatar/1", "Casa Rivera", "Full username only", "line"),
              network_row("TB", "avatar/3", "Taller Barro", "Not published", "line"), d="v", w="fill", gap=8)
    return shell(name, "My account", T("Your username", "title", w="fill"), body("People use it to find you and to add you. It does not unlock anything."), *top,
                 field("Username", value, state, help_text),
                 note(HANDLE_NOTE, f"Your full username is {FULL_HANDLE}") if valid else None,
                 note("Your contacts keep you when you change it. You can change it once every 24 hours.") if valid else None,
                 where, foot(btn("Cancel", "ghost"), btn("Save and publish", state=None if ok else "disabled")))


def publish_dialog(name, *kids, title, foot_):
    return dialog_on(name, backdrop(name), modal("Dialog", *kids, title=title, foot=foot_))


def profile_screens():
    pictures = edit_profile("Profile / edit your profile")
    too_big = edit_profile("Profile / picture too large", note("The picture is still too large after Pigeon Swarm made it smaller. Choose a smaller picture. Your current picture stays.",
                                                              "This picture could not be used", "danger"))
    page = lambda name, *a, **k: username_page(name, *a, **k)
    username = page("Profile / your username")
    bad = page("Profile / username, not allowed", "7sam", "error", "Use 3 to 24 lowercase letters, numbers, dots or underscores. Start with a letter, and do not end with a dot or underscore.", valid=False, ok=False)
    reserved = page("Profile / username, kept for the app", "admin", "error", "That name is kept for Pigeon Swarm. Choose another one.", valid=False, ok=False)
    mail = page("Profile / username, looks like an email or phone number", "sam@example.org", "error", "A username cannot be an email address or a phone number. Choose a name.", valid=False, ok=False)
    soon = page("Profile / username, changed too recently", "samuel", "filled", "Lowercase letters, numbers, dot and underscore.",
                note("You changed your username less than 24 hours ago. You can change it again after 09:14 tomorrow. Nothing was changed.", "Try again later", "warn"), valid=False, ok=False)
    choose = publish_dialog("Profile / publish in a network", body(f"Choose who can find {FULL_HANDLE} in this network. You can change this at any time."),
                            radio("Do not publish a username here", "Nobody finds you here by username. People can still add you with a link, a QR code or an invitation."),
                            radio("Only with my full username, link or QR code", "You decide who gets it."), radio("People can find me by name", "Searching for “sam” in a network you are in shows you.", True),
                            title=f"Username in {PUBLIC}", foot_=[SP(), btn("Cancel", "neutral"), btn("Publish")])
    sending = publish_dialog("Profile / publishing", note(f"Signing your username and sending it to the nodes of {PUBLIC}.", "Publishing sam"), progress(.5),
                             title=f"Username in {PUBLIC}", foot_=[SP(), btn("Publish", state="disabled")])
    done = publish_dialog("Profile / username published", F("Done", done_mark(), w="fill", main="center"),
                          body(f"People can now find {FULL_HANDLE} by name in {PUBLIC}. Pigeon Swarm renews it while one of your devices is online."),
                          title="Your username is published", foot_=[SP(), btn("Done")])
    refused = lambda name, title, text, *buttons, kind="danger": publish_dialog(name, note(text, title, kind), title="Could not publish your username",
                                                                                 foot_=[SP(), *(buttons or (btn("Close", "neutral"),))])
    key_full = refused("Profile / username, name has no room", "Too many people use that name here",
                       f"{PUBLIC} cannot list one more account named sam. Choose another name, or let people find you only with your full username.",
                       btn("Only with my full username", "neutral"), btn("Choose another name"))
    cap = refused("Profile / username, limit of this network", "You have reached the limit for this network",
                  f"{PUBLIC} limits how many usernames one account can publish, and you have reached it. Withdraw one you no longer use, then try again.", btn("Close", "neutral"))
    full = refused("Profile / username, network full", "This network has no room right now", f"The nodes of {PUBLIC} cannot store more usernames at the moment. Try again later.",
                   btn("Close", "neutral"), btn("Try again"), kind="warn")
    limit = refused("Profile / username, node limit", "Your node cannot take more accounts",
                    f"Your node has reached its limit of accounts for {PUBLIC}. Ask the owner of the node to raise it, or connect through another node.", btn("Close", "neutral"), btn("Try again"))
    other = refused("Profile / username, not accepted", f"{PUBLIC} did not accept your username",
                    "Check that you are still a member of this network and that the date and time on this device are right. Nothing was published.", btn("Close", "neutral"), btn("Try again"))
    stale = refused("Profile / username, newer version held", "A newer version is already stored",
                    f"{PUBLIC} already holds a newer version of your username. This can happen when the date or time on this device is wrong. Check it, then try again.",
                    btn("Close", "neutral"), btn("Try again"), kind="warn")
    half = publish_dialog("Profile / rename not finished", note(f"Your old username sam is withdrawn from {PUBLIC}, but the new one, samuel, was not accepted there. "
                                                                 "People cannot find you by name in this network until you publish again.", "Your new username is not published there", "danger"),
                          title="Could not finish changing your username", foot_=[btn("Take sam back", "neutral"), SP(), btn("Choose another name")])
    popover_a = F("Profile / popover", popover(ALICE), w=1440, h=900, fill="bg/chat", main="center", cross="center")
    popover_b = F("Profile / popover, no pictures", popover(ALICE, False), w=1440, h=900, fill="bg/chat", main="center", cross="center")
    full_profile = F("Profile / full profile", popover(ALICE, True, True), w=1440, h=900, fill="bg/chat", main="center", cross="center")
    return place([pictures, too_big, username, bad, reserved, mail, soon, choose, sending, done, key_full, cap, full, limit, other, stale, half, popover_a, popover_b, full_profile, sizes()])


def sizes():
    """Every size a picture is drawn at, at 1x, so the design and the pictures a device keeps agree."""
    label = lambda text: T(text, "support", "text/2")
    cell = lambda picture, *words: F("Size", picture, *[label(w) for w in words], d="v", gap=6)
    banner = lambda w, h, where: cell(IMG(BANNER, w, h, r=12, name=f"Banner {w} x {h}"), f"{w} x {h}", where)
    avatar = lambda size, where: cell(F("Picture", av(ME, size, "bg/rail"), pad=6), f"{size} x {size}", where)
    return F("Profile / image sizes", T("Picture sizes", "title"),
             T("Every size a picture is drawn at, at 1x. A picture is cropped on the device that sets it, and an avatar is shown round.", "body", "text/2", w=900),
             F("Banner sizes", T("Banners, 3 to 1", "label", "text/3"), F("Row", banner(600, 200, "Your own profile"), banner(558, 186, "Full profile"), gap=32), F("Row", banner(346, 115, "Profile popover"),
               banner(348, 115, "Profile on a phone"), banner(348, 117, "Your own profile on a phone"), gap=32), d="v", gap=12),
             F("Avatar sizes", T("Avatars, 1 to 1", "label", "text/3"),
               F("Row", avatar(112, "Full profile"), avatar(96, "Your own profile"), avatar(80, "Popover and phone profile"), avatar(48, "Chat list on a phone"), avatar(40, "Chat list and messages"),
                 avatar(36, "Phone conversation header"), avatar(32, "Header, user panel and member list"), gap=26, cross="max"), d="v", gap=12),
             d="v", gap=24, pad=40, w=1440, fill="bg/rail")


def phone_states():
    P = lambda name, title, *kids: phone(name, [back_bar(title), phone_page(*kids)], 0, "bg/rail")
    logo = lambda: IMG(LOGO, 80, 80, name="Logo", mode="fit")
    U = lambda name, *kids: phone(name, [F("Unlock", SP(d="v"), logo(), T("Unlock Pigeon Swarm", "title", w="fill", align="center"), *kids, SP(d="v"), btn("Restore from seed", "ghost", w="fill"),
                                           d="v", w="fill", h="fill", gap=14, pad=(20, 24, 34, 24), cross="center")], 0, "bg/rail")
    wrong = U("Phone / unlock, password did not unlock", chip("Hardware-protected", "ok", "shield"), field("Password", "Password", "error", "Could not unlock. Check your password and try again."), btn("Unlock", w="fill"))
    store = U("Phone / unlock, key store unavailable", note(*KEYSTORE), btn("Try again", w="fill"))
    lost = U("Phone / unlock, device key lost", note("This device no longer has the key that protects your data. Nothing was deleted. Restore your account from your recovery seed.", "The device key is unavailable", "danger"),
             btn("Link with another device", "neutral", w="fill"))
    fault = U("Phone / unlock, unexpected key store result", note("Pigeon Swarm stopped before changing anything. Close the app and open it again.", "The key store returned an unexpected result", "danger"),
              btn("Close Pigeon Swarm", w="fill"))
    restore = P("Phone / restore, empty", "Restore from seed", body("Type or paste the 64 characters you wrote down. Spaces, dashes and capital letters are fine."),
                area("Recovery seed", "16 groups of 4 characters", state="focus", lines=4, reveal="Show"), note("Restoring creates a new profile on this device. Nothing is deleted."), SP(d="v"),
                btn("Continue", w="fill", state="disabled"))
    confirm = P("Phone / link, confirm to send", "Send your account?", body("This sends your recovery seed to the device that made the code. It gets full access to your account."),
                code_box("Does your new device show this code?", CHECK_CODE, "If it shows a different code, cancel: someone else may have made this code."), check(f"Yes, my new device shows {CHECK_CODE}", True),
                T("Continue only if that device is in your hands and you just made the code.", "support", "text/2", w="fill"),
                T("You will be asked to confirm with Face ID or fingerprint.", "support", "text/2", w="fill"), SP(d="v"), btn("Confirm and send", w="fill"))
    removal = lambda name, device: P(name, f"Remove {device}?", body("Your contacts will stop accepting messages from this device. This cannot be undone: to use it again, you must link it again."),
                                     note("Every device holds your recovery seed, so someone who opened this device can still read your history and add a new device. " + ONLY_NEW,
                                          "Removing does not lock out someone who already unlocked it", "warn"), seed_link("fill"),
                                     T("Removing a device does not erase what is already stored on it.", "support", "text/3", w="fill"),
                                     T("You will be asked to confirm with Face ID or fingerprint.", "support", "text/2", w="fill"), SP(d="v"),
                                     btn("Confirm and remove", "danger", w="fill"), btn("Cancel", "neutral", w="fill"))
    remove = removal("Phone / remove a device", "Laptop")
    remove_new = removal("Phone / remove, confirm with presence", "Tablet")
    sec = lambda title, *kids: F(title, T(title, "body/strong"), *kids, d="v", w="fill", gap=8, pad=(14, 16), r="radius/md", fill="bg/panel", stroke="border/soft")
    security = P("Phone / security and recovery", "Security and recovery",
                 sec("Password", T("A new password applies to this device only.", "support", "text/2", w="fill"), F("Do", btn("Change password", "neutral", True))),
                 sec("How this device is protected", F("Level", chip("Hardware-protected", "ok", "shield")),
                     T("A key in this device's security chip protects your data. A password is required on this device.", "support", "text/2", w="fill"), T(CAPTURE, "support", "text/2", w="fill")),
                 sec("Devices", T("Removing a device does not lock out someone who already unlocked it. " + ONLY_NEW, "support", "text/2", w="fill"), F("Do", btn("Manage devices", "neutral", True))))
    security_low = P("Phone / security and recovery, lower part", "Security and recovery",
                     sec("Recovery seed and account number",
                         T("You saw your recovery seed once, when you made your account. It is the only way to get your account back if you lose all your devices, and it cannot be shown again. "
                           "We cannot recover it for you, and nobody else can.", "support", "text/2", w="fill"),
                         T("Keep your paper copy somewhere safe and offline. Anyone who sees it can take over your account.", "support", "text/2", w="fill"),
                         T(ACCOUNT, "code/small"), F("Do", btn("Check my paper copy", "neutral", True))),
                     sec("If your account may be exposed",
                         T("If someone may have seen your recovery seed, or you do not know a device that has your account, changing your password does not help. " + ONLY_NEW, "support", "text/2", w="fill"),
                         F("Do", btn(SEED_LINK, "neutral", True))))
    change = P("Phone / change password", "Change password", field("Current password", PW, "filled"), field("New password", "•••••••••••••••••", "filled"), field("Repeat new password", "•••••••••••••••••", "focus"),
               check("I think my account was compromised", True),
               note("Everything on this device is encrypted again with new keys. This can take a few seconds to several minutes.", "Replacing the keys takes longer", "warn"), SP(d="v"),
               btn("Replace keys and change password", w="fill"))
    working = phone("Phone / replacing keys", [plain_bar("Replacing your keys"), phone_page(body("Pigeon Swarm is encrypting everything stored on this device again with new keys."), progress(), T("Still working. 0:42 so far.", "support", "text/2"),
                note("Stay on this screen. If you switch to another app, the work may pause until you come back.", "Keep Pigeon Swarm open", "warn"),
                note("Your data is not lost. It opens with your old password or your new one, depending on how far this got. If one does not work, try the other. "
                     "If your old password works, this change did not finish: start it again.", "If the device loses power or the app closes"))], 0, "bg/rail")
    exposed = P("Phone / if your seed may be exposed", "If your seed may be exposed",
                note("Anyone who has your recovery seed can use your account as you. Changing your password does not help: it protects only this device.", "Only a new account with a new seed protects you", "danger"),
                note("Whoever has the seed keeps your old account and its history, and can still message your contacts as you.", "Your old account is not stopped", "warn"),
                sec("What you lose", T("Your contacts, your history and your communities. Each contact has to accept your new account and verify it again. To them it shows as unverified until they do.", "support", "text/2", w="fill")), SP(d="v"),
                btn("Create a new account", w="fill"))
    account = P("Phone / my account", "My account", F("Who", big_avatar(ME, 84, "bg/rail"), F("Words", T("Sam Rivera", "heading"), T("sam#4HTD-9P2K-XW6M-R3QA", "code/small", "text/3"), d="v", w="fill"), w="fill", gap=14, cross="center"),
                body("Coffee, long walks, slow replies."), code_box("Account number", ACCOUNT), btn("Edit profile", "neutral", w="fill"),
                menu(("device", "Devices", "3 devices", True, False), ("shield", "Security and recovery", None, True, False), ("globe", "My networks", "3 networks", True, False)))
    dev = lambda name, tags, detail, glyph="device": F(name, F("Title", IC(glyph, 18, "text/2"), T(name, "body/strong"), gap=8, cross="center"), F("Tags", *tags, gap=6),
                                                       T(detail, "support", "text/2", w="fill"), d="v", w="fill", gap=8, pad=(14, 16), r="radius/md", fill="bg/panel", stroke="border/soft")
    rows = lambda new: [dev("Tablet", [chip("New", "warn"), chip("Password only", "line")], LINKED_TEXT)] if new else []
    rows_all = lambda new: [*rows(new), dev("Phone", [chip("This device", "info"), chip("Hardware-protected", "ok", "shield")], "Added 3 Oct 2026.", "phone"),
                            *([] if new else [dev("Laptop", [chip("Hardware-protected", "ok", "shield")], "Last active today. Added 12 Oct 2026.")]),
                            dev("Browser on a shared PC", [chip("Browser (less secure)", "warn", "alert")], "Last active 2 days ago. Added 8 Oct 2026.", "globe")]
    list_page = lambda new: [back_bar("Devices"), phone_page(body("These devices can use your account. Each one keeps its key in a different way."),
                                                             note(LINKED_TEXT, "Tablet was linked to your account", "warn") if new else None, *rows_all(new), SP(d="v"),
                                                             btn("Link a device", glyph="plus", w="fill"))]
    linked = phone("Phone / devices, linked notice", list_page(True), 0, "bg/rail")
    alert_box = F("Linked alert", F("Words", T("Tablet was linked to your account", "heading", w="fill"),
                                    note("Tablet can now send and receive messages as you. Linked 5 minutes ago. If this wasn't you, remove it now.", kind="warn"), d="v", w="fill", gap=12),
                  F("Do", btn("This was me", "neutral", w="fill"), btn("Remove", "danger", w="fill"), d="v", w="fill", gap=8), d="v", w=334, gap=16, pad=(22, 20), r=22, fill="bg/panel", stroke="border/soft", shadow=True)
    alert = phone("Phone / device linked alert", [*list_page(True), F("Scrim", alert_box, d="v", w=390, h=844, fill="bg/scrim", main="center", cross="center", at=(0, 0))], 0, "bg/rail")
    pf_edit = P("Phone / edit your profile", "Edit your profile", edit_top(348, 117, 80, "bg/rail", True),
                field("Display name", "Sam Rivera", "filled", "Anything you like. It does not have to be unique."), field("About you", "Coffee, long walks, slow replies.", "filled"),
                F("Username", T("Username", "support/strong", "text/2"), T(FULL_HANDLE, "code/small"), btn("Change username", "neutral", True),
                  d="v", w="fill", pad=(12, 14), gap=8, r="radius/sm", fill="bg/field"), SP(d="v"), btn("Save", w="fill"))
    pf_full = phone("Phone / full profile", [back_bar("Profile"), F("Profile body", card_top(ALICE, 348, 117, 80, ring="bg/rail"),
                    F("Words", F("Line", T("Alice Martin", "heading"), chip("Verified"), gap=8, cross="center"), T("alice#K7Q2-M9XD-3F6T-HW48", "code/small", "text/3"),
                      T("Climbing, bad puns, good pasta.", "body", "text/2", w="fill"), F("Networks", T("Networks", "label", "text/3"), F("List", chip("Public network", "line", "globe"),
                      chip("Casa Rivera", "line", "lock"), gap=6), d="v", gap=6), code_box("Account number", "K7Q2 M9XD 3F6T HW48"), d="v", w="fill", gap=12),
                    SP(d="v"), btn("Send a message", w="fill"), d="v", w="fill", h="fill", gap=14, pad=(8, 20, 34, 20))], 0, "bg/rail")
    stop = phone("Phone / seed, cancel setup", [F("Backdrop", F("Dialog", T("Stop setting up your account?", "heading", w="fill"),
                                                                 body("The seed on this screen will be discarded and cannot be shown again. If you start again, you get a new seed."),
                                                                 btn("Keep going", state="focus", w="fill"), btn("Stop setup", "neutral", w="fill"), d="v", w=334, gap=14, pad=(22, 20), r=22,
                                                                 fill="bg/panel", stroke="border/soft", shadow=True), d="v", w=390, h=798, fill="bg/rail", main="center", cross="center")], 0, "bg/rail")
    return place([wrong, store, lost, fault, restore, confirm, remove, remove_new, security, security_low, change, working, exposed, account, alert, linked, pf_edit, pf_full, stop])
