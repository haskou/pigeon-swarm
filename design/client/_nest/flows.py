# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The account flows in the Nest look: create an account, unlock, restore, link a device, devices, security and
recovery, change password, seed exposure. The words are the approved ones (`design/client/_build/strings.py`,
`flows/seed-exposure`, `flows/device-linked-notice`); those files stay the source for every state not drawn here."""

from components import A, LOGO
from kit import F, IC, IMG, LINE, SP, T, X
from screens import (DESK_H, DESK_W, ME, SEED, big_avatar, btn, chip, field, foot, gate, modal, note, phone, place, qr,
                     settings_screens as networks_screen)

STEPS = 5
ACCOUNT = "7K3M Q9XD 4T0W BZ8H"
NUMBERS = "27519 04816 93350 61287 40972 18634 75209 33841 90456 12783 58061 24397".split()
CHECK_CODE = "N4Q7 2WZ9 HC3R 6F0V"
METHOD = "fingerprint"
DOTS = "•••• •••• •••• ••••"


def step(n):
    return T(f"Step {n} of {STEPS}", "support", "text/3")


def body(text, color="text/2", style="body"):
    return T(text, style, color, w="fill")


def check(label, on=False):
    return X("Checkbox", {"State": "on" if on else "off", "Label": label}, name=label[:40], w="fill")


def radio(title, text, on=False):
    return X("Radio card", {"State": "on" if on else "off", "Title": title, "Text": text}, name=title, w="fill")


def choice(glyph, title, text):
    return F(title, IC(glyph, 22, "text/brand"), F("Words", T(title, "body/strong", w="fill"), T(text, "support", "text/2", w="fill"), d="v", w="fill", gap=2),
             IC("chev", 16, "text/3"), w="fill", pad=(16, 16), gap=14, cross="center", r="radius/md", stroke="border/strong")


def seed_grid(groups=SEED):
    return F("Seed", *[F(f"Row {r + 1}", *[X("Seed group", {"Number": str(r * 4 + c + 1), "Group": groups[r * 4 + c]}, w="fill") for c in range(4)], w="fill", gap=8)
                       for r in range(4)], d="v", w="fill", gap=8)


def area(label, value, help_text=None, state="focus", lines=2):
    edge = {"focus": "border/focus", "error": "danger", "default": "border/field"}[state]
    return F(label, T(label, "support/strong", "text/2"),
             F("Input", T(value, "code", "text/1" if value[0] not in "P1" else "text/3", w="fill"), w="fill", h=30 + 26 * lines, pad=(12, 14), r="radius/sm", fill="bg/field",
               stroke=edge, sw=2),
             T(help_text, "support", "danger" if state == "error" else "text/3", w="fill") if help_text else None, d="v", w="fill", gap=6)


def numbers(label="Safety number"):
    rows = [F(f"Row {r + 1}", *[F("Group", T(NUMBERS[r * 4 + c], "code"), w="fill", h=40, r="radius/sm", fill="bg/field", main="center", cross="center") for c in range(4)], w="fill", gap=8)
            for r in range(3)]
    return F(label, T(label, "support/strong", "text/2"), *rows, d="v", w="fill", gap=8)


def code_box(label, value, help_text=None):
    return F(label, T(label, "support/strong", "text/2"), F("Value", T(value, "code"), w="fill", h=46, pad=(0, 14), cross="center", r="radius/sm", fill="bg/field", stroke="border/soft"),
             T(help_text, "support", "text/3", w="fill") if help_text else None, d="v", w="fill", gap=6)


def bullets(*lines):
    return F("Points", *[F(f"Point {i + 1}", F("Dot", d=None, w=6, h=6, r=3, fill="text/brand"), T(line, "body", "text/2", w="fill"), w="fill", gap=12, pad=(0, 0, 0, 2), cross="center")
                         for i, line in enumerate(lines)], d="v", w="fill", gap=10)


def progress(share=None):
    bar = F("Bar", F("Done", d=None, w=int(400 * (share or .35)), h=6, r=3, fill="brand", at=(0, 0)), d=None, w="fill", h=6, r=3, fill="bg/raised", clip=True)
    return bar


def done_mark():
    return F("Done mark", IC("check", 28, "teal"), w=56, h=56, r="radius/pill", fill="teal/bg", main="center", cross="center")


def facts(*rows):
    kids = []
    for i, (k, v) in enumerate(rows):
        if i:
            kids.append(LINE())
        kids.append(F(k, T(k, "support", "text/2"), SP(), T(v, "support/strong"), w="fill", pad=(11, 14), cross="center"))
    return F("Facts", *kids, d="v", w="fill", r="radius/md", fill="bg/field", clip=True)


def password_pair(first="Password", second="Repeat password", state="filled", error=None):
    return [field(first, "•••••••••••••••••", "error" if error else state,
                  error or "Use a long password. A few random words work well. Spaces are kept exactly as you type them."),
            field(second, "•••••••••••••••••" if not error else "Type it again", "filled" if not error else "empty")]


# ---------------------------------------------------------------- create an account
def first_run():
    welcome = gate("First run / welcome", F("Hero", IMG(LOGO, 112, 112, name="Logo", mode="fit"), w="fill", main="center"),
                   T("Welcome to Pigeon Swarm", "title", w="fill", align="center"),
                   T("Private messages and communities, run by the people who use them.", "body", "text/2", w="fill", align="center"),
                   F("Facts", chip("End-to-end encrypted", "info"), chip("No phone number, no email", "info"), w="fill", gap=8, main="center"),
                   F("Choices", btn("Create a new account", w="fill"), btn("I already have an account", "neutral", w="fill"), d="v", w="fill", gap=10), w=460)
    have = gate("First run / I already have an account", T("Add your account to this device", "title", w="fill"), body("Choose how to bring your account here."),
                choice("device", "Link with another device", "Scan a code with a device where you are already signed in. Nothing to type."),
                choice("key", "Restore with your recovery seed", "Use the 64 characters you wrote down when you made your account. Choose this if you no longer have another device."),
                foot(btn("Back", "ghost"), SP()))
    node = gate("First run / choose a node", step(1), T("Choose a node", "title", w="fill"),
                body("A node stores your encrypted messages. Your account does not belong to it, and you can use other nodes later."),
                field("Node address", "Paste the address you were given", "empty", "The owner of the node can give you the address or a QR code."),
                F("Found", T("Found on your network", "support/strong", "text/2"),
                  F("Node", IC("server", 20, "teal"), T("Home node on 192.168.1.20", "body/strong"), w="fill", pad=(14, 16), gap=12, cross="center", r="radius/sm", stroke="border/strong"), d="v", w="fill", gap=6),
                foot(btn("Back", "ghost"), btn("Connect")))
    refused = gate("First run / node refuses new accounts", step(1), T("Choose a node", "title", w="fill"),
                   note("The owner of the node has turned off new accounts. Choose another node to create your account. You can still add this node afterwards.",
                        "This node does not accept new accounts", "warn"),
                   field("Node address", "node.example.org:4001", "filled", "The owner of the node can give you the address or a QR code."),
                   foot(btn("Back", "ghost"), btn("Choose another node")))
    protect = gate("First run / protect this device", step(2), T("Protect this device", "title", w="fill"), F("Level", chip("Hardware-protected", "ok", "shield"), w="fill"),
                   body("A key in this computer's security chip protects your data, so it cannot be opened on another computer. A password adds a second lock."),
                   radio("Use a password", "Recommended. You type it each time you open Pigeon Swarm.", True), *password_pair(),
                   radio(f"No password, confirm with {METHOD}", f"You confirm with {METHOD} each time you open Pigeon Swarm, instead of typing a password."),
                   foot(btn("Back", "ghost"), btn("Continue")))
    weak = gate("First run / protect, password only", step(2), T("Protect this device", "title", w="fill"), F("Level", chip("Password only", "warn", "alert"), w="fill"),
                note("Your data depends on your password alone. Use a long password.", "No hardware or system key store", "warn"),
                *password_pair(error="This password is too short. Add more characters or more words."),
                foot(btn("Back", "ghost"), btn("Continue", state="disabled")))
    hidden = gate("First run / recovery seed, before", step(3), T("Your recovery seed", "title", w="fill"),
                  body("This is the only way to get your account back if you lose all your devices. We cannot recover it for you, and nobody else can."),
                  bullets("Find a private place. Anyone who sees the seed can take over your account.",
                          "Have a pen and paper ready. You will write down 16 groups of 4 characters.", "You will see the seed once. It cannot be shown again."),
                  foot(btn("Cancel setup", "ghost"), btn("Show my seed")))
    seed = gate("First run / recovery seed, shown", step(3), T("Your recovery seed", "title", w="fill"),
                body("Write all 16 groups on paper, in order, exactly as shown. Letters are lowercase."), seed_grid(),
                T("0 is the number zero and o is a letter. 1 is the number one and l is a letter.", "support", "text/2", w="fill"),
                note("Do not take a photo or screenshot, and do not save it in a file, an email or a cloud note. Anyone who has these characters has your account.", "Keep it offline", "warn"),
                check("I have written down all 16 groups in order. I know this screen cannot be shown again.", True),
                foot(btn("Cancel setup", "ghost"), btn("Continue")), w=600)
    notes = gate("First run / check your notes", step(4), T("Check your notes", "title", w="fill"), body("Type group 7 of the seed you wrote down. The seed is not shown again."),
                 field("Group 7", "3my6", "focus", "4 letters or digits. Capital letters are fine."),
                 note("That seed is discarded and you get a new one to write down. Nothing is saved from it.", "If it does not match, you start again", "warn"),
                 foot(btn("Start again with a new seed", "ghost"), btn("Check")))
    wrong = gate("First run / group did not match", step(4), T("That group did not match", "title", w="fill"),
                 note("It cannot be used. Throw away the notes you made for it, because they will not work. We will show you a new seed.", "That seed is discarded", "danger"),
                 foot(btn("Cancel setup", "ghost"), btn("Show a new seed")))
    you = gate("First run / how people see you", step(5), F("Head", T("How people see you", "title", w="fill"), T("You can change all of this later in My account.", "body", "text/2"), d="v", w="fill"),
               field("Display name", "Sam Rivera", "filled", "Anything you like. It does not have to be unique."),
               field("Username", "sam", "focus", "Lowercase letters, numbers, dot and underscore."),
               note("The second part comes from your account and cannot be faked.", "Your full username is sam#4HTD-9P2K-XW6M-R3QA"),
               F("Find me", radio("People can find me by name", "Searching for “sam” in a network you are in shows you.", True),
                 radio("Only with my full username, link or QR code", "You decide who gets it."), d="v", w="fill", gap=10),
               foot(SP(), btn("Done")))
    ready = gate("First run / account ready", done_mark(), T("Your account is ready", "title", w="fill"),
                 body("Keep your recovery seed somewhere safe and offline. It is the only way back if you lose all your devices."),
                 facts(("Node", "Home node"), ("This device is protected by", "Hardware key and password")),
                 code_box("Your account number", ACCOUNT, "Write this number on the same paper as your seed. When you restore, it shows that you typed the right seed."),
                 foot(SP(), btn("Open Pigeon Swarm")))
    return place([welcome, have, node, refused, protect, weak, hidden, seed, notes, wrong, you, ready])


# ---------------------------------------------------------------- unlock and restore
def unlock_card(name, *kids, level=("Hardware-protected", "ok", "shield")):
    return gate(name, F("Hero", IMG(LOGO, 72, 72, name="Logo", mode="fit"), w="fill", main="center"), T("Unlock Pigeon Swarm", "title", w="fill", align="center"),
                F("Level", chip(*level), w="fill", main="center"), *kids, w=460)


SEED_TEXT = " ".join(SEED[:8]) + "\n" + " ".join(SEED[8:])


def unlock_screens():
    hint = F("Restore", T("Forgot your password? Your recovery seed can restore your account on this device.", "support", "text/3", w="fill", align="center"),
             btn("Restore from seed", "ghost", w="fill"), d="v", w="fill", gap=6)
    unlock = unlock_card("Unlock / password", T("Type your password to open your account on this device.", "body", "text/2", w="fill", align="center"),
                         field("Password", "•••••••••••••", "focus"), btn("Unlock", w="fill"), hint)
    wrong = unlock_card("Unlock / password did not unlock", T("Type your password to open your account on this device.", "body", "text/2", w="fill", align="center"),
                        field("Password", "Password", "error", "Could not unlock. Check your password and try again."), btn("Unlock", w="fill"), hint)
    presence = unlock_card("Unlock / no password, confirm", T("Confirm to open Pigeon Swarm", "heading", w="fill", align="center"),
                           T(f"Use {METHOD} to unlock with this computer's security chip.", "body", "text/2", w="fill", align="center"), btn("Try again", "neutral", w="fill"),
                           level=("Hardware key, no password", "ok", "shield"))
    lost = gate("Unlock / device key lost", T("The device key is unavailable", "title", w="fill"),
                note("This computer no longer has the key that protects your data. This can happen if the security chip was reset or your data was moved here from another computer.", kind="danger"),
                body("Nothing was deleted. Restore your account from your recovery seed. Restoring creates a new profile next to the old one."),
                F("Choices", btn("Restore from seed", w="fill"), btn("Link with another device", "neutral", w="fill"), d="v", w="fill", gap=10))
    typed = gate("Restore / type your seed", T("Restore from your recovery seed", "title", w="fill"),
                 body("Type or paste the 64 characters you wrote down. Spaces, dashes and capital letters are fine."), area("Recovery seed", SEED_TEXT),
                 note("Restoring creates a new profile on this device. Nothing is deleted."), foot(btn("Back", "ghost"), btn("Continue")), w=640)
    short = gate("Restore / too short", T("Restore from your recovery seed", "title", w="fill"),
                 body("Type or paste the 64 characters you wrote down. Spaces, dashes and capital letters are fine."),
                 area("Recovery seed", " ".join(SEED[:8]) + "\n" + " ".join(SEED[8:13]), "That seed is too short. Check that you typed all 16 groups.", "error"),
                 foot(btn("Back", "ghost"), btn("Continue", state="disabled")), w=640)
    mine = gate("Restore / is this your account", T("Is this your account?", "title", w="fill"),
                body("This number comes from your seed. Compare it with your account on another device or with your notes. If it is different, you made a typo: go back and check the seed."),
                code_box("Account number", ACCOUNT), F("Found", IC("check", 16, "teal"), T("Found on the network: Sam Rivera", "support/strong", "teal"), gap=8, cross="center"),
                foot(btn("No, go back", "ghost"), btn("Yes, this is my account")))
    none = gate("Restore / no account found", T("No account found for this seed", "title", w="fill"),
                note("The nodes you can reach have no account for it. A typo gives a different but valid account, so check the seed against your notes. If this account is new on this network, you can continue.", kind="warn"),
                code_box("Account number", ACCOUNT), foot(btn("Continue anyway", "ghost"), btn("Check the seed")))
    busy = gate("Restore / recovering", T("Recovering your account", "title", w="fill"), body("Getting your account and history from the network. This can take a few minutes."), progress())
    done = gate("Restore / done", done_mark(), T("Your account is restored", "title", w="fill"), body("Your account is now on this device. The old profile is still stored on this computer."),
                foot(btn("Remove the old data from this device", "ghost"), btn("Open Pigeon Swarm")))
    return place([unlock, wrong, presence, lost, typed, short, mine, none, busy, done])


# ---------------------------------------------------------------- link a device
def camera():
    corner = lambda x, y: F("Corner", d=None, w=34, h=34, r=8, stroke="text/on-brand", sw=3, at=(x, y))
    return F("Camera", corner(150, 40), corner(294, 40), corner(150, 150), corner(294, 150),
             F("Hint", T("Looking for a code", "support", "text/on-brand"), h=26, pad=(0, 12), cross="center", r="radius/pill", fill="bg/scrim", at=(176, 210)),
             d=None, w="fill", h=250, r="radius/md", fill="bg/stage", clip=True)


def link_screens():
    new_qr = gate("Link, new device / code shown", T("Link this device", "title", w="fill"),
                  body("On a device where you are already signed in, open Settings, then Devices, then Link a device, and scan this code."),
                  F("Code", qr(220), F("Side", F("Time", chip("Expires in 1:42", "line", "clock"), w="fill"), T("The code works once only and for 2 minutes.", "support", "text/2", w="fill"),
                                        code_box("Check code", CHECK_CODE, "Your other device asks you to compare this code, character by character, before it sends your account."),
                                        d="v", w="fill", gap=12), w="fill", gap=20),
                  foot(btn("Cancel", "ghost"), btn("Cannot scan? Show a text code", "neutral")), w=640)
    expired = gate("Link, new device / code expired", T("Link this device", "title", w="fill"),
                   note("Codes work for 2 minutes and once only. Make a new code and scan it again.", "This code has expired", "warn"), foot(btn("Cancel", "ghost"), btn("Make a new code")))
    new_safe = gate("Link, new device / safety number", T("Check the safety number", "title", w="fill"),
                    body("The same numbers must show on your other device. If they are different, stop. This device is activated only when you confirm here and on your other device."),
                    numbers(), foot(btn("They are different", "danger"), btn("The numbers match")))
    differ = gate("Link, new device / numbers differ", T("Linking stopped", "title", w="fill"),
                  note("The numbers were different. This device deleted everything it received and has no access to your account. Make a new code if you want to try again.", kind="danger"),
                  foot(btn("Cancel", "ghost"), btn("Make a new code")))
    new_busy = gate("Link, new device / linking", T("Linking this device", "title", w="fill"), body("Recovering your account from the network. Keep both devices open and online."), progress(.6))
    new_done = gate("Link, new device / linked", done_mark(), T("This device is linked", "title", w="fill"), body("Your history appears as it arrives from the network."), foot(SP(), btn("Open Pigeon Swarm")))
    scan = gate("Link, existing device / scan", T("Link a new device", "title", w="fill"), body("Point your camera at the code on the new device."), camera(),
                note("The next steps send your recovery seed to the device that made the code, and it gets full access to your account. Scan only a code on a device in your hands, never a code someone sent or showed you remotely.",
                     "Your account leaves this device after you confirm", "warn"),
                foot(btn("Cancel", "ghost"), btn("Paste a text code instead", "neutral")), w=600)
    confirm = gate("Link, existing device / confirm to send", T("Send your account to this device?", "title", w="fill"),
                   body("This sends your recovery seed to the device that made the code. It gets full access to your account. Continue only if that device is in your hands and you just made the code."),
                   code_box("Does your new device show this code?", CHECK_CODE, "If it shows a different code, cancel: someone else may have made this code."),
                   check(f"Yes, my new device shows {CHECK_CODE}", True), field("Password", "•••••••••••••", "focus"), foot(btn("Cancel", "ghost"), btn("Send my account")), w=600)
    old_safe = gate("Link, existing device / safety number", T("Check the safety number", "title", w="fill"),
                    body("Compare these numbers with the new device. The new device is activated only when you confirm here and it confirms too. If they are different, do not confirm."),
                    numbers(), foot(btn("They are different", "danger"), btn("The numbers match")))
    old_differ = gate("Link, existing device / numbers differ", T("Linking stopped", "title", w="fill"),
                      note("Your account was already sent to that device, and it holds your recovery seed. It was not activated, but the seed cannot be taken back. If you do not know that device, treat your account as exposed. Only a new account with a new seed protects you. It does not stop them using the old one.", kind="danger"),
                      foot(btn("Close", "ghost"), btn("What to do if your seed may be exposed", "neutral")), w=600)
    old_done = gate("Link, existing device / linked", done_mark(), T("Device linked", "title", w="fill"),
                    body("Tablet can now use your account. Removing a device later does not lock out someone who already unlocked it, so link only devices you trust."), foot(SP(), btn("Done")))
    return place([new_qr, expired, new_safe, differ, new_busy, new_done, scan, confirm, old_safe, old_differ, old_done])


# ---------------------------------------------------------------- settings
def shell(name, active, *content, overlay=None, width=760):
    nav = F("Settings menu", F("Label", T("User settings", "label", "text/3"), pad=(0, 12, 8, 12)),
            *[X("Settings item", {"Label": label, "State": "on" if label == active else "default"}, w="fill") for label in ("My account", "Devices", "Security and recovery", "My networks", "Voice and video")],
            SP(d="v"), X("Settings item", {"Label": "‹ Back to chats"}, w="fill"), d="v", w=280, h="fill", gap=2, pad=(28, 12), fill="bg/panel")
    page = F(active, *content, d="v", w=width, gap=16, pad=(32, 40))
    return F(name, nav, F("Content", page, w="fill", h="fill", fill="bg/chat", clip=True), overlay, w=DESK_W, h=DESK_H, fill="bg/chat", clip=True)


def over(dialog):
    return F("Scrim", dialog, w=DESK_W, h=DESK_H, fill="bg/scrim", main="center", cross="center", at=(0, 0))


def card(title, *kids):
    return F(title, T(title, "name"), *kids, d="v", w="fill", gap=10, pad=(18, 20), r="radius/md", fill="bg/panel", stroke="border/soft")


def device(name, tags, detail, remove=True, glyph="device"):
    return F(name, F("Mark", IC(glyph, 20, "text/2"), w=44, h=44, r="radius/md", fill="bg/raised", main="center", cross="center"),
             F("Words", F("Title", T(name, "body/strong"), *tags, gap=8, cross="center"), T(detail, "support", "text/2", w="fill"), d="v", w="fill", gap=4),
             btn("Remove", "neutral", True) if remove else None, w="fill", gap=14, pad=(14, 16), cross="center", r="radius/md", fill="bg/panel", stroke="border/soft")


def device_list(new=False):
    rows = [device("Laptop", [chip("This device", "info"), chip("Hardware-protected", "ok", "shield")], "Added 12 Oct 2026. To remove this device, use another linked device.", False),
            device("Phone", [chip("System login", "line")], "Last active today. Added 3 Oct 2026.", glyph="phone"),
            device("Browser on a shared PC", [chip("Browser (less secure)", "warn", "alert")], "Last active 2 days ago. Added 8 Oct 2026.", glyph="globe")]
    if new:
        rows.insert(0, device("Tablet", [chip("New", "warn"), chip("Password only", "line")], "Linked 5 minutes ago. If this wasn't you, remove it now."))
    return rows


def devices_page(new=False):
    return [F("Title", T("Devices", "title", w="fill"), SP(), btn("Link a device", glyph="plus"), w="fill", cross="center"),
            body("These devices can use your account. Each one keeps its key in a different way."), *device_list(new)]


def settings_screens():
    account = shell("Settings / my account", "My account", T("My account", "title", w="fill"),
                    F("Profile", IMG(A + "banner-alice.jpg", 680, 120, name="Banner", r=14),
                      F("Who", big_avatar(ME, 84, "bg/chat"), F("Words", T("Sam Rivera", "heading"), T("sam#4HTD-9P2K-XW6M-R3QA", "code/small", "text/3"), d="v", w="fill"),
                        btn("Edit profile", "neutral"), w="fill", gap=16, cross="center"), d="v", w="fill", gap=14),
                    body("Coffee, long walks, slow replies."), code_box("Account number", ACCOUNT, "Write this number on the same paper as your seed."),
                    note("Taller Barro gets your new picture when one of your devices reaches it.", "Profile updated in 2 of 3 networks", "warn", "clock"))
    devices = shell("Settings / devices", "Devices", *devices_page())
    alert = shell("Settings / device linked alert", "Devices", *devices_page(True),
                  overlay=over(modal("Linked alert", note("Tablet can now send and receive messages as you. Linked 5 minutes ago. If this wasn't you, remove it now.", kind="warn"),
                                     title="Tablet was linked to your account", foot=[SP(), btn("This was me", "neutral"), btn("Remove", "danger")])))
    remove = shell("Settings / remove a device", "Devices", *devices_page(),
                   overlay=over(modal("Remove dialog", body("Your contacts will stop accepting messages from this device. This cannot be undone: to use it again, you must link it again."),
                                      note("Every device holds your recovery seed, so someone who opened this device can still read your history and add a new device. Only a new account with a new seed protects you. It does not stop them using the old one.",
                                           "Removing does not lock out someone who already unlocked it", "warn"),
                                      T("Removing a device does not erase what is already stored on it.", "support", "text/3", w="fill"), field("Password", "•••••••••••••", "focus"),
                                      title="Remove Phone?", foot=[SP(), btn("Cancel", "neutral"), btn("Remove device", "danger")])))
    removed = shell("Settings / device removed", "Devices", F("Title", T("Devices", "title", w="fill"), SP(), btn("Link a device", glyph="plus"), w="fill", cross="center"),
                    note("Contacts will stop accepting it as they receive the update. This can take a while if they are offline.", "Phone was removed"), *device_list()[:1], *device_list()[2:])
    gone = gate("Settings / this device was removed", T("This device was removed from your account", "title", w="fill"),
                body("Your contacts no longer accept messages from this device. To use your account here again, link this device again or restore from your recovery seed."),
                F("Choices", btn("Link this device again", w="fill"), btn("Restore from seed", "neutral", w="fill"), d="v", w="fill", gap=10))
    security = shell("Settings / security and recovery", "Security and recovery", T("Security and recovery", "title", w="fill"), body("Keep your account safe, and know how to get it back."),
                     card("Password", body("You type your password each time you open Pigeon Swarm. A new password applies to this device only.", style="support"),
                          F("Do", btn("Change password", "neutral", True))),
                     card("How this device is protected", F("Level", chip("Hardware-protected", "ok", "shield")),
                          body("A key in this computer's security chip protects your data, so it cannot be opened on another computer. A password adds a second lock.", style="support")),
                     card("Recovery seed and account number",
                          body("You saw your recovery seed once, when you made your account. It is the only way to get your account back if you lose all your devices, and it cannot be shown again.", style="support"),
                          F("Row", T("Account number", "support", "text/2"), T(ACCOUNT, "code/small"), SP(), btn("Check my paper copy", "neutral", True), w="fill", gap=10, cross="center")),
                     card("If your account may be exposed",
                          body("If someone may have seen your recovery seed, or you do not know a device that has your account, changing your password does not help. Only a new account with a new seed protects you. It does not stop them using the old one.", style="support"),
                          F("Do", btn("What to do if your seed may be exposed", "neutral", True))))
    paper = shell("Settings / check my paper copy", "Security and recovery", T("Check your paper copy", "title", w="fill"),
                  body("Type all 64 characters you wrote down. Spaces, dashes and capital letters are fine. Nothing is changed and nothing leaves this device."),
                  area("Recovery seed", SEED_TEXT), foot(btn("Back", "ghost"), btn("Check")))
    paper_ok = shell("Settings / paper copy is right", "Security and recovery", done_mark(), T("Your paper copy is right", "title", w="fill"),
                     body("The seed you typed gives the account number below, the same as this account. It was cleared from this screen."), code_box("Account number", ACCOUNT),
                     foot(SP(), btn("Done")))
    paper_no = shell("Settings / paper copy does not match", "Security and recovery", T("Check your paper copy", "title", w="fill"),
                     note("The seed you typed gives a different account number. Check your paper copy against your notes and type it again. Nothing was changed, and the seed you typed was cleared.",
                          "That is not the seed of this account", "danger"),
                     area("Recovery seed", "16 groups of 4 characters", state="default"), foot(btn("Back", "ghost"), btn("Check", state="disabled")))
    form = lambda ticked: [T("Change password", "title", w="fill"), body("Choose a new password for this device. Your recovery seed does not change."),
                           field("Current password", "•••••••••••••", "filled"), field("New password", "•••••••••••••••••", "filled"),
                           field("Repeat new password", "•••••••••••••••••", "focus" if not ticked else "filled"),
                           check("I think my account was compromised", ticked),
                           T("Tick it if someone may have copied your key file or learned your password.", "support", "text/3", w="fill")]
    change = shell("Settings / change password", "Security and recovery", *form(False), foot(btn("Back", "ghost"), btn("Change password")))
    rotate = shell("Settings / change password, compromised", "Security and recovery", *form(True),
                   note("Everything on this device is encrypted again with new keys. This can take a few seconds to several minutes. An old copy of your key file then stops working.",
                        "Replacing the keys takes longer", "warn"),
                   foot(btn("Back", "ghost"), btn("Replace keys and change password")))
    sure = shell("Settings / confirm replacing the keys", "Security and recovery", *form(True),
                 overlay=over(modal("Confirm dialog", body("Everything stored on this device will be encrypted again. This can take from a few seconds to several minutes. Keep Pigeon Swarm open until it finishes. You cannot cancel once it starts."),
                                    title="Replace your keys and change your password?", foot=[SP(), btn("Cancel", "neutral"), btn("Replace keys and change password")])))
    working = gate("Settings / replacing keys", T("Replacing your keys", "title", w="fill"), body("Pigeon Swarm is encrypting everything stored on this device again with new keys."), progress(),
                   T("Still working. 0:42 so far.", "support", "text/2"),
                   note("Do not close the app or turn off this device. You cannot cancel once this has started.", "Keep Pigeon Swarm open", "warn"),
                   note("Your data is not lost. It opens with your old password or your new one, depending on how far this got. If one does not work, try the other.",
                        "If the device loses power or the app closes"), w=600)
    changed = shell("Settings / password and keys changed", "Security and recovery", done_mark(), T("Your password and keys were changed", "title", w="fill"),
                    body("This device now opens only with your new password. An old copy of your key file no longer opens your data, even with your old password."),
                    note("It does not undo anything someone already read or copied. It does not change your other devices or your recovery seed. It does not help while someone still controls this device, for example through a harmful app. Backups made before this still open with your old password.",
                         "What this does not do"),
                    note("Replacing keys does not help. Only a new account with a new seed protects you. It does not stop someone who has the seed using the old one.",
                         "If someone may have seen your recovery seed", "warn"), foot(SP(), btn("Done")))
    quick = shell("Settings / password changed", "Security and recovery", done_mark(), T("Your password was changed", "title", w="fill"),
                  body("Use your new password the next time you open Pigeon Swarm. Your keys were not replaced, and your other devices keep their own passwords."),
                  T("If you think your account was compromised, change your password again and tick “I think my account was compromised”.", "support", "text/3", w="fill"), foot(SP(), btn("Done")))
    lost = lambda t, b: F(t, T(t, "body/strong", w="fill"), T(b, "support", "text/2", w="fill"), d="v", w="fill", gap=4, pad=(12, 14), r="radius/sm", fill="bg/field")
    exposed = shell("Settings / if your seed may be exposed", "Security and recovery", T("If your recovery seed may be exposed", "title", w="fill"),
                    note("Anyone who has your recovery seed can use your account as you. Changing your password does not help: it protects only this device. Removing a device does not stop them either. Still remove any device you lost or do not know: that keeps it out if nobody has unlocked it yet.",
                         "Only a new account with a new seed protects you", "danger"),
                    note("Whoever has the seed keeps your old account and its history, and can still message your contacts as you. A new account does not change that. It gives you an identity they do not hold.",
                         "Your old account is not stopped", "warn"),
                    card("Start a new account", body("Create a new account with a new recovery seed. Never restore or link your old account for this: that would use the exposed seed again. Setup starts at choosing a node.", style="support")),
                    T("What you lose", "name"),
                    F("Lost", lost("Your contacts", "Each contact has to accept your new account and verify it again."), lost("Your history", "No messages carry over. Your new account starts empty."),
                      lost("Your communities", "You join each one again from scratch, with a new invite."), w="fill", gap=10),
                    foot(btn("Close", "ghost"), btn("Create a new account")), width=820)
    return place([account, devices, alert, remove, removed, gone, security, paper, paper_ok, paper_no, change, rotate, sure, working, changed, quick, exposed] + networks_screen())


# ---------------------------------------------------------------- phone
def back_bar(title):
    return F("Title bar", X("Icon button", {"Glyph": "back"}, name="Back", w=44, h=44), T(title, "name"), w="fill", h=56, pad=(0, 6, 0, 4), gap=8, cross="center")


def phone_page(*kids):
    return F("Body", *kids, d="v", w="fill", h="fill", gap=14, pad=(8, 20, 34, 20))


def phone_screens():
    back, page = back_bar, phone_page
    protect = [back("Step 2 of 5"), page(T("Protect this device", "title", w="fill"), F("Level", chip("Hardware-protected", "ok", "shield"), w="fill"),
                                         body("A key in this device's security chip protects your data. A password is required on this device."), *password_pair(), SP(d="v"), btn("Continue", w="fill"))]
    grid = seed_grid()
    seed = [back("Step 3 of 5"), page(T("Your recovery seed", "heading"), T("Write all 16 groups on paper, in order, exactly as shown. Letters are lowercase.", "support", "text/2", w="fill"), grid,
                                      check("I have written down all 16 groups in order. I know this screen cannot be shown again.", True), btn("Continue", w="fill"))]
    notes = [back("Step 4 of 5"), page(T("Check your notes", "title", w="fill"), body("Type group 7 of the seed you wrote down. The seed is not shown again."),
                                       field("Group 7", "3my6", "focus", "4 letters or digits. Capital letters are fine."),
                                       note("That seed is discarded and you get a new one to write down. Nothing is saved from it.", "If it does not match, you start again", "warn"),
                                       SP(d="v"), btn("Check", w="fill"), btn("Start again with a new seed", "ghost", w="fill"))]
    unlock = [F("Unlock", SP(d="v"), IMG(LOGO, 96, 96, name="Logo", mode="fit"), T("Unlock Pigeon Swarm", "title", w="fill", align="center"), chip("Hardware-protected", "ok", "shield"),
                T("Type your password to open your account on this device.", "body", "text/2", w="fill", align="center"), field("Password", "•••••••••••••", "focus"),
                btn("Unlock", w="fill"), SP(d="v"), btn("Restore from seed", "ghost", w="fill"), d="v", w="fill", h="fill", gap=14, pad=(20, 24, 34, 24), cross="center")]
    link = [back("Link this device"), page(body("On a device where you are already signed in, open Settings, then Devices, then Link a device, and scan this code."),
                                           F("Code", qr(220), w="fill", main="center"), F("Time", chip("Expires in 1:42", "line", "clock"), w="fill", main="center"),
                                           code_box("Check code", CHECK_CODE, "Your other device asks you to compare this code before it sends your account."), SP(d="v"),
                                           btn("Cannot scan? Show a text code", "neutral", w="fill"))]
    scan = [back("Link a new device"), page(body("Point your camera at the code on the new device."), camera(),
                                            note("Scan only a code on a device in your hands, never a code someone sent or showed you remotely.", "Your account leaves this device after you confirm", "warn"),
                                            SP(d="v"), btn("Paste a text code instead", "neutral", w="fill"))]
    safety = [back("Check the safety number"), page(body("The same numbers must show on your other device. If they are different, stop."), numbers(), SP(d="v"),
                                                    btn("The numbers match", w="fill"), btn("They are different", "danger", w="fill"))]
    small = lambda name, tags, detail, glyph="device": F(name, F("Title", IC(glyph, 18, "text/2"), T(name, "body/strong"), gap=8, cross="center"), F("Tags", *tags, gap=6), T(detail, "support", "text/2", w="fill"),
                                                          d="v", w="fill", gap=8, pad=(14, 16), r="radius/md", fill="bg/panel", stroke="border/soft")
    devices = [back("Devices"), page(body("These devices can use your account. Each one keeps its key in a different way."),
                                     small("Phone", [chip("This device", "info"), chip("Hardware-protected", "ok", "shield")], "Added 3 Oct 2026.", "phone"),
                                     small("Laptop", [chip("Hardware-protected", "ok", "shield")], "Last active today. Added 12 Oct 2026."),
                                     small("Browser on a shared PC", [chip("Browser (less secure)", "warn", "alert")], "Last active 2 days ago. Added 8 Oct 2026.", "globe"), SP(d="v"),
                                     btn("Link a device", glyph="plus", w="fill"))]
    return place([phone("Phone / protect this device", protect, 0, "bg/rail"), phone("Phone / recovery seed", seed, 0, "bg/rail"), phone("Phone / check your notes", notes, 0, "bg/rail"),
                  phone("Phone / unlock", unlock, 0, "bg/rail"), phone("Phone / link, code shown", link, 0, "bg/rail"), phone("Phone / link, scan", scan, 0, "bg/rail"),
                  phone("Phone / link, safety number", safety, 0, "bg/rail"), phone("Phone / devices", devices, 0, "bg/rail")])
