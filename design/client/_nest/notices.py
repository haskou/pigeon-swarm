# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The notices about the devices of the own account on the desktop: one frame per kind, several at once, the bar over the open app,
the unlock after this device was removed, notices that cannot be read, and the removed device: its screen, the app for reading only
and the deletion of the account data. `NOTICES`, `REMOVED_READ` and `REMOVED_DELETE` (in `msgreq_copy.py`, English and Spanish) are
the one source of every new string drawn here; the English table in README.md is printed from them (`python3 -B design/client/_nest/notices.py`)."""

from components import LOGO, todo
from flows import body, code_box, shell as settings_shell
from kit import F, IC, IMG, LINE, SP, T, X
from msgreq_copy import FOLDER_COPY, NOTICES, NOTICES_REUSED, PASSWORD_MEMORY, PASSWORD_REUSED, REMOVED_DELETE, REMOVED_READ, REMOVED_REUSED, SAMPLE_SEEN
from screens import (ALICE, DESK_H, DESK_W, ME, avatar, btn, chip, day, desktop, field, gate, mac_composer, mac_header, mac_history, mac_messages, mac_rows, message,
                     modal, note, rail, rows_of, scrim)

ENGLISH, SPANISH = 0, 1
OTHER_KEY = "3F6T-HW48-K7Q2-M9XD"
THIS_KEY = "W5JR-8N2C-QT4E-B7XA"
THIRD_KEY = "9Q0B-T5ZN-1WCE-J8PV"
CARD_W = 640
PROFILE_FOLDER = "/home/sam/.local/share/pigeon-swarm"
KEEP_W = (87, 134)   # the width of the ready button "Keep it" in each language, so that nothing moves
TEXTS = {**PASSWORD_REUSED, **NOTICES, **REMOVED_READ, **REMOVED_DELETE, **NOTICES_REUSED, **REMOVED_REUSED}


def t(key, lang=ENGLISH, count=None):
    """The text of one message in one language; `count` picks the form for one or for every other number."""
    text = TEXTS[key][lang]
    if isinstance(text, tuple):
        text = text[0 if count == 1 else 1]
    return text.replace("{ $count }", str(count)) if count is not None else text


# kind: (title, text, names a device)
KINDS = {
    "added": ("notices-added-title", "notices-added-text", True),
    "added-removed": ("notices-added-removed-title", "notices-added-removed-text", True),
    "added-removed-many": ("notices-added-removed-many-title", "notices-added-removed-many-text", False),
    "sibling": ("notices-sibling-title", "notices-sibling-text", True),
    "removed": ("shell-notice-open-device-removed-title", "notices-removed-text", True),
    "displaced": ("notices-displaced-title", "notices-displaced-text", True),
    "full": ("notices-full-title", "notices-full-text", False),
}


def facts(lang, key=None):
    """What a notice knows: the whole fingerprint, 16 symbols, and when this device saw the change. A notice has no device name."""
    rows = [(t("shell-devices-fingerprint", lang), T(key, "code/small"))] if key else []
    rows.append((t("notices-seen", lang), T(SAMPLE_SEEN[lang], "support/strong")))
    kids = []
    for i, (label, value) in enumerate(rows):
        if i:
            kids.append(LINE())
        kids.append(F(label, T(label, "support", "text/2"), SP(), value, w="fill", pad=(10, 14), cross="center"))
    return F("Facts", *kids, d="v", w="fill", r="radius/md", fill="bg/field", clip=True)


def part(kind, lang, key=OTHER_KEY):
    """One part of a change that has several: its own heading, sentence and facts."""
    title, text, named = KINDS[kind]
    return F("Part", T(t(title, lang), "body/strong", w="fill"), T(t(text, lang), "support", "text/2", w="fill"), facts(lang, key if named else None), d="v", w="fill", gap=8)


def heading(text, kind="warn", focus=True):
    """The heading of the view. It takes the focus when the view opens, so Enter and Space do nothing."""
    ring = dict(stroke="border/focus", sw=2, sa="outside") if focus else {}
    return F("Heading", IC("alert", 24, "danger" if kind == "danger" else "orange"), T(text, "title", w="fill"), w="fill", gap=12, pad=(2, 6), r="radius/sm", cross="center", **ring)


def seed_box(lang):
    """In every notice, whatever the answer: the sentence about the seed and the way to the guide."""
    return F("Seed", IC("key", 17, "orange"), F("Words", T(t("notices-seed-line", lang), "support/strong", w="fill"),
                                                T(t("notices-help-link", lang), "support/strong", "text/brand", name="Link", underline=True), d="v", w="fill", gap=4),
             w="fill", pad=(12, 14), gap=10, r="radius/sm", fill="orange/bg")


def not_ready(label, w="fill", focus=False):
    """An answer for the short time after a change is drawn. It has the size and the words of the ready button, so nothing moves: only the fill
    and the full colour of the words are missing. No clock and no sentence, which belong to "saving the answer"."""
    return F(label, T(label, "body/strong", "text/2"), w=w, h=42, pad=(0, 18), gap=8, main="center", cross="center", r="radius/pill",
             **(dict(stroke="border/focus", sw=2, sa="outside") if focus else dict(stroke="border/strong")))


def answers(lang, busy=False, focus=False, ready=True):
    """The two answers have the same look and the same width; the safer one is first. "Decide later" is the lightest control."""
    state, look = ("disabled", "primary") if busy else (None, "neutral")   # the component has one look for every disabled button
    pair = ([btn(t("notices-not-mine", lang), look, w="fill", state=state or ("focus" if focus else None)), btn(t("notices-mine", lang), look, w="fill", state=state)] if ready
            else [not_ready(t(key, lang)) for key in ("notices-not-mine", "notices-mine")])
    return F("Answer", T(t("notices-question", lang), "name", w="fill"),
             F("Answers", *pair, d="v", w="fill", gap=8, clip=False),
             F("Saving", IC("clock", 14, "text/2"), T(t("notices-saving", lang), "support/strong", "text/2"), gap=8, cross="center") if busy else None,
             T(t("notices-answer-note", lang), "support", "text/2", w="fill"), d="v", w="fill", gap=10, clip=False)


def later(lang, busy=False, ready=True):
    leave = btn(t("notices-later", lang), "primary" if busy else "ghost", state="disabled" if busy else None) if ready else (
        X("Button", {"Kind": "ghost", "Label": t("notices-later", lang), "Icon": False}, name=t("notices-later", lang), over={"Label": {"fill": "text/2"}}))
    return F("Later", T(t("notices-later-note", lang), "support", "text/3", w="fill"), leave, w="fill", gap=12, cross="center")


def scroll_area(kids, h, share, focus=False):
    """The parts of a long change scroll here; the seed sentence and the answers under it stay in view. It takes the focus, so the arrow keys scroll it."""
    ring = dict(stroke="border/focus", sw=2, sa="outside", r="radius/sm", pad=(6, 8)) if focus else {}
    bar = F("Scroll bar", F("Thumb", d=None, w=6, h=int(h * share), r=3, fill="text/3", at=(0, 0)), d=None, w=6, h=h, r=3, fill="bg/raised")
    return F("Parts", F("List", *kids, d="v", w="fill", h=h, gap=16, clip=True), bar, w="fill", h=h + 12 if focus else h, gap=12, **ring)


def view(name, title, text, middle, *, lang=ENGLISH, more=0, news=None, kind="warn", busy=False, focus_answer=False, focus_heading=True, ready=True, size=None):
    """The whole window of one change."""
    kids = [T(t("notices-more", lang, more), "support/strong", "text/2", w="fill") if more else None, news,
            heading(title, kind, focus=focus_heading and not focus_answer and not busy), body(text), middle, seed_box(lang), answers(lang, busy, focus_answer, ready), LINE(), later(lang, busy, ready)]
    frame = gate(name, *[k for k in kids if k], w=CARD_W)
    card = frame["kids"][0]
    card.update(gap=14, pad=(28, 36))
    if size:
        frame["w"], frame["h"] = size
        card.update(gap=8, pad=(14, 28), w=760)
    return frame


def single(name, kind, lang=ENGLISH, count=None, key=OTHER_KEY, **kw):
    title, text, named = KINDS[kind]
    return view(name, t(title, lang, count), t(text, lang), facts(lang, key if named else None), lang=lang, kind="danger" if kind == "removed" else "warn", **kw)


def pair(name, lang=ENGLISH, **kw):
    """The usual change with two parts: one device was added and may take the place of this one. The part about this device is the heading and comes first."""
    parts = F("Parts", part("displaced", lang), part("added", lang), d="v", w="fill", gap=14)
    return view(name, t("notices-displaced-title", lang), t("notices-parts", lang, 2), parts, lang=lang, **kw)


def long_change(name, lang=ENGLISH, small=False, removal=False):
    """The parts keep one order: this device removed, this device displaced, the full list, added, added and removed, another device removed.
    `removal`: the change also removed this device, so that is the heading. `small`: the smallest window, after Tab moved the focus to the parts."""
    kids = [part("removed", lang, THIS_KEY), part("added", lang)] if removal else [part("added", lang)] if small else [part("added", lang), part("sibling", lang, THIRD_KEY)]
    title = t(KINDS["removed"][0] if removal else "notices-change-title", lang)
    return view(name, title, t("notices-parts", lang, 12), scroll_area(kids, 134 if small else 292, .14 if small else .2, focus=small), lang=lang,
                kind="danger" if removal else "warn", focus_heading=not small, size=(960, 640) if small else None)


def short_help(name, lang=ENGLISH, saved=True):
    """What the way to the guide opens until the guide itself is built. It says what the guide says first, so nobody is left with a marker alone."""
    news = note(t("notices-help-saved", lang), glyph="check") if saved else None
    kids = [news, heading(t("notices-help-title", lang), "danger"), note(t("notices-help-new-text", lang), t("notices-help-new-title", lang), "danger"),
            F("How", T(t("notices-help-how-title", lang), "name", w="fill"), body(t("notices-help-how-text", lang)), d="v", w="fill", gap=6),
            F("Old account", T(t("notices-help-old-title", lang), "name", w="fill"), body(t("notices-help-old-text", lang)), d="v", w="fill", gap=6),
            LINE(), F("Full guide", T(t("notices-not-built-help", lang), "support", "text/2", w="fill"), todo("seed-guide", label=t("common-not-built", lang)), w="fill", gap=12, cross="center"),
            F("Actions", SP(), btn(t("common-continue" if saved else "common-back", lang), "primary" if saved else "neutral"), w="fill")]
    return gate(name, *[k for k in kids if k], w=CARD_W)


def bar(text, action):
    """Over every page while a notice waits. It has no close button and no timeout, and no page or dialog covers it."""
    return F("Notice bar", IC("alert", 18, "orange"), T(text, "body/strong", w="fill"), btn(action, "neutral", True), w="fill", pad=(10, 14), gap=12, cross="center", r="radius/md", fill="orange/bg")


def under_bar(name, notice, window):
    """The window with the bar over it. The page under the bar keeps its place."""
    window.update(name="Window", x=None, y=None, w="fill", h="fill")
    return F(name, F("Bar area", notice, w="fill", pad=(10, 12)), window, d="v", w=DESK_W, h=DESK_H, fill="bg/rail", clip=True)


def waiting(lang, count):
    return bar(t("notices-bar", lang, count), t("notices-bar-open", lang))


def chat(typed=None):
    return desktop("Window", [mac_header(), LINE(), mac_history(), mac_composer(typed=typed)], 0, mac=True, chats="all")


def devices():
    from flows import devices_page
    return settings_shell("Window", "Devices", *devices_page())


def unlock(name, lang=ENGLISH, draft=False):
    """The unlock after this device was removed while the app was open. The reason is kept in memory only: after a start of the app the unlock says nothing."""
    words = F("Words", T(t("first-run-unlock-removed-title", lang), "support/strong", w="fill"), T(t("first-run-unlock-removed-text", lang), "support", "text/2", w="fill"),
              T(t("first-run-unlock-locked-draft", lang), "support", "text/2", w="fill") if draft else None, d="v", w="fill", gap=2)
    why = F("Lock note", IC("alert", 17, "orange"), words, w="fill", pad=(12, 14), gap=10, r="radius/sm", fill="orange/bg")
    hint = F("Restore", T(t("first-run-unlock-forgot", lang), "support", "text/3", w="fill", align="center"), btn(t("first-run-unlock-restore", lang), "ghost", w="fill"), d="v", w="fill", gap=6)
    return gate(name, F("Hero", IMG(LOGO, 72, 72, name="Logo", mode="fit"), w="fill", main="center"), T(t("first-run-unlock-title", lang), "title", w="fill", align="center"), why,
                T(t("first-run-unlock-lead", lang), "body", "text/2", w="fill", align="center"), field(t("first-run-unlock-password-label", lang), "•••••••••••••", "focus"),
                btn(t("first-run-unlock-unlock", lang), w="fill"), hint, w=460)


def removed(name, lang=ENGLISH, pending=0, unread=False, offer=False, focus=True):
    """The first screen of a removed device, before any chat. `unread`: the list of changes cannot be read, which is said after the removal and
    does not stop the reading. `offer`: with the deletion of the account data."""
    fault = F("Fault", note(t("notices-unreadable-removed-text", lang), t("notices-unreadable-title", lang), "warn", "alert"), F("Again", SP(), btn(t("common-try-again", lang), "neutral"), w="fill"),
              d="v", w="fill", gap=10) if unread else None
    delete = [LINE(), F("Offer", F("Words", T(t("removed-delete-offer-title", lang), "body/strong", w="fill"), T(t("removed-delete-offer-text", lang), "support", "text/2", w="fill"), d="v", w="fill", gap=2),
                        btn(t("removed-delete-action", lang), "neutral"), w="fill", gap=16, cross="center"), LINE()] if offer else []
    kids = [heading(t("shell-notice-open-device-removed-title", lang), "danger", focus), body(t("notices-removed-text", lang)), seed_box(lang), fault, *delete,
            F("Actions", btn(t("shell-user-menu-lock", lang), "neutral"), SP(), btn(t("notices-removed-read", lang), "neutral"), w="fill", cross="center")]
    frame = gate(name, *[k for k in kids if k], w=CARD_W)
    return under_bar(name, waiting(lang, pending), frame) if pending else frame


def unreadable(name, lang=ENGLISH, busy=False, what="notices-unreadable"):
    """The changes, or the state of this device (`what`), cannot be read at the unlock. Nothing is guessed and no chat opens. "Try again" has the focus."""
    again = btn(t("notices-reading" if busy else "common-try-again", lang), state="disabled" if busy else "focus")
    return gate(name, heading(t(what + "-title", lang), "danger", focus=False), body(t(what + "-text", lang)),
                F("Actions", btn(t("shell-user-menu-lock", lang), "neutral"), SP(), again, w="fill", cross="center", clip=False), w=CARD_W)


def read_side(lang, chats="all", open_alice=True):
    """The list of chats of a removed device. No search, no requests, no "new message", no settings and no connection: only the chats and the lock."""
    listing = None if chats == "none" else F("List", mac_rows(open_alice=open_alice), d="v", w="fill", pad=(0, 8))
    asked = T(t("removed-read-requests", lang), "support", "text/2", w="fill", name="Requests are not shown")
    me = F("Me", F("Who", avatar(32, **ME), F("Words", T("Sam Rivera", "support/strong"), T(t("removed-read-status", lang), "label", "text/2"), d="v", w="fill"), w="fill", gap=10, cross="center"),
           btn(t("shell-user-menu-lock", lang), "neutral", True, "lock", w="fill"), d="v", w="fill", gap=10, pad=(10, 12), r="radius/md", fill="bg/field")
    return F("Side column", F("Section", T(t("shell-side-direct-messages", lang), "label", "text/3"), w="fill", pad=(18, 18, 8, 18)), listing, SP(d="v"),
             F("Foot", F("Requests", asked, w="fill", pad=(0, 10)), me, d="v", w="fill", gap=12, pad=8), d="v", w=304, h="fill", fill="bg/panel")


def read_header():
    """The person and the mark this device last knew. No button: the details of a contact hold actions."""
    return F("Chat header", avatar(40, **ALICE), F("Who", F("Title", T("Alice Martin", "name"), chip("Verified", glyph="shield"), gap=8, cross="center"), T("alice", "support", "text/3", name="Username"), d="v"), SP(),
             w="fill", h=60, pad=(0, 16, 0, 20), gap=12, cross="center")


def read_end(lang):
    """In the place of the composer. It is text, not a field that is off."""
    words = F("Words", T(t("shell-chat-send-device-removed-title", lang), "support/strong", w="fill"), T(t("shell-chat-send-device-removed-text", lang), "support", "text/2", w="fill"), d="v", w="fill")
    return F("Composer area", F("Nothing can be sent", IC("lock", 17, "text/2"), words, w="fill", pad=(10, 16), gap=12, cross="center", r="radius/md", fill="bg/field"), d="v", w="fill", pad=(0, 16, 16, 16))


def middle(*kids):
    return F("Pane", *kids, d="v", w="fill", h="fill", gap=6, main="center", cross="center")


def reading(name, main, lang=ENGLISH, pending=0, **side):
    """The app of a removed device. The line about the removal is over every page, with the way back to the screen of the removed device."""
    words = F("Words", T(t("removed-read-bar", lang), "body/strong", w="fill"), F("Seed", T(t("notices-seed-line", lang), "support", "text/1"),
                                                                                  T(t("notices-help-link", lang), "support/strong", "text/brand", name="Link", underline=True), gap=8), d="v", w="fill", gap=2)
    line = F("Removed bar", IC("device", 18, "text/1"), words, btn(t("common-back", lang), "neutral", True, "back"), w="fill", pad=(10, 14), gap=12,
             cross="center", r="radius/md", fill="bg/raised")
    window = F("Window", rail(communities=False, add=False), read_side(lang, **side), F("Main", *main, d="v", w="fill", h="fill", fill="bg/chat", clip=True), w="fill", h="fill", fill="bg/rail", clip=True)
    return F(name, F("Bar area", waiting(lang, pending) if pending else None, line, d="v", w="fill", gap=8, pad=(10, 12)), window, d="v", w=DESK_W, h=DESK_H, fill="bg/rail", clip=True)


def read_chat(name, lang=ENGLISH, history=None, **kw):
    return reading(name, [read_header(), LINE(), history or mac_history(), read_end(lang)], lang, **kw)


def never_sent(lang):
    """An own message that waited, or failed, when the device was removed: it promises no sending and has no "Try again"."""
    mark = F("Delivery: not delivered", IC("alert", 14, "danger"), T(t("shell-chat-not-delivered", lang), "label", "danger"), gap=8, cross="center")
    return mac_messages(day("Today"), message("them", "Alice Martin", "17:52", "Are we still on for six?"), message("me", "Sam Rivera", "17:55", "Yes, six is good"),
                        message("me", "Sam Rivera", "18:20", "I can bring the dessert", mark))


def empty_chat(lang):
    return mac_messages(T(t("history-erase-empty", lang), "support", "text/2", w="fill", align="center"))


def ask_twice(lang, keep, delete, *between, ready=True):
    """The two answers of a deletion, one under the other on the left: "Keep it" first and with the focus, a line, then the deletion. The buttons
    that open the question are on the right, so the second press of a double click never lies on the deletion."""
    first = btn(t(keep, lang), state="focus") if ready else not_ready(t(keep, lang), w=KEEP_W[lang], focus=True)
    return [F("Keep", first, w="fill", clip=False), LINE(), *between, F("Delete", delete, w="fill", clip=False)]


def gate_notice(lang, cause):
    """Why the password could not be checked: "Nothing was deleted", then the notice of the unlock for that cause, as it is there."""
    said = PASSWORD_MEMORY[lang] if cause == "first-run-unlock-memory" else t(cause + ("-notice-text" if cause == "first-run-unlock-lost" else "-text"), lang)
    return F("Refused", T(t("removed-delete-refused-title", lang), "body/strong", w="fill"), note(said, t(cause + "-title", lang), "warn", "alert"), d="v", w="fill", gap=8)


def delete_question(name, lang=ENGLISH, ready=True, typed=False, line=None, cause=None):
    """"Keep it" is first and has the focus; Escape and the close button mean the same. The deletion is off until a password is typed.
    After a refusal the account is still open and the field is empty. `line`: the reason in one sentence; `cause`: the notice of the unlock."""
    label = t("removed-delete-action", lang)
    delete = btn(label, "danger") if typed else btn(label, state="disabled")
    wrong = line == "removed-delete-wrong-password"
    said = note(t(line, lang), t("removed-delete-refused-title", lang), "danger" if wrong else "warn", "alert") if line else gate_notice(lang, cause) if cause else None
    secret = field(t("first-run-unlock-password-label", lang), "•••••••••••••" if typed else "", "focus" if typed else "error" if wrong else "filled")
    answers = ask_twice(lang, "removed-delete-keep", delete, *[k for k in (said, secret) if k], ready=ready)
    if typed:
        answers[0] = F("Keep", btn(t("removed-delete-keep", lang)), w="fill")
    ask = modal("Confirm dialog", body(t("removed-delete-body", lang)), body(FOLDER_COPY["profile-remove-copy-text"][lang]), T(t("removed-delete-note", lang), "support", "text/2", w="fill"), *answers, title=t("removed-delete-title", lang))
    ask["kids"][1]["clip"] = False
    behind = removed(name, lang, offer=True, focus=False)
    behind["kids"] = [*behind["kids"], scrim(ask)]
    return behind


def key_lost(name, lang=ENGLISH, shown=True, small=False):
    """The device key is gone, so no password can be checked: no field and no deletion, only "Keep it" and the help to delete by hand. `shown`: False
    when the name of the folder cannot be drawn as it is; then neither the folder nor the help is there. The title with the close button and the foot with
    "Keep it" are always in view; the text between them scrolls when it is taller than the window. `small`: that, in the smallest window."""
    help_ = [body(t("removed-delete-lost-by-hand", lang)), code_box(t("removed-delete-lost-folder", lang), PROFILE_FOLDER)] if shown else []
    words = [body(t("removed-delete-body", lang)), T(t("removed-delete-note", lang), "support", "text/2", w="fill"), LINE(), gate_notice(lang, "first-run-unlock-lost"), body(t("removed-delete-lost-text", lang)), *help_]
    ask = modal("Confirm dialog", *([scroll_area(words, 430, .7)] if small else words), title=t("removed-delete-title", lang), foot=[btn(t("removed-delete-keep", lang), state="focus"), SP()])
    behind = removed(name, lang, offer=True, focus=False)
    shade = scrim(ask)
    if small:
        behind["w"], behind["h"] = shade["w"], shade["h"] = 960, 640
    behind["kids"] = [*behind["kids"], shade]
    return behind


def folder_page(name, title, text, lang=ENGLISH, restore=False, again=False):
    """A folder that the start cannot use. It never offers a deletion. The way to the restore writes nothing."""
    label = lambda key, focus: btn(t(key, lang), state="focus") if focus else btn(t(key, lang), "neutral")
    to_restore = label("first-run-existing-restore-title", restore and not again) if restore else None
    close = label("first-run-unlock-close-app-label", not (restore or again))
    above = F("Restore", to_restore, w="fill", clip=False) if restore and again else None
    last = label("common-try-again", True) if again else to_restore or close
    row = F("Actions", None if last is close else close, SP(), last, w="fill", cross="center", clip=False)
    return gate(name, heading(t(title, lang), focus=False), body(t(text, lang)), *([above] if above else []), row, w=CARD_W)


def stopped(name, lang=ENGLISH, ready=True, kept=False):
    """The start of the app in a folder that has the key file and not the messages. It asks, and deletes nothing by itself."""
    answers = ([F("Actions", SP(), btn(t("first-run-unlock-close-app-label", lang), state="focus"), w="fill", clip=False)] if kept
               else ask_twice(lang, "removed-delete-keep", btn(t("removed-stopped-delete", lang), "danger") if ready else
                              X("Button", {"Kind": "danger", "Label": t("removed-stopped-delete", lang), "Icon": False}, name=t("removed-stopped-delete", lang), over={"Label": {"fill": "text/2"}}), ready=ready))
    return gate(name, heading(t("removed-stopped-title", lang), focus=False), body(t("removed-stopped-text", lang)), body(FOLDER_COPY["profile-remove-copy-text"][lang]), *answers, w=CARD_W)


def deleting(name, lang=ENGLISH):
    return gate(name, F("Heading", IC("clock", 24, "text/2"), T(t("removed-delete-busy-title", lang), "title", w="fill"), w="fill", gap=12, cross="center"), body(t("removed-delete-busy-text", lang)), w=CARD_W)


def delete_ended(name, title, *kids, lang=ENGLISH, leave="shell-user-menu-lock", again=True, kind="danger"):
    """An answer that is not the end. The focus is on the button that goes on."""
    left, right = (btn(t(leave, lang), "neutral"), btn(t("common-try-again", lang), state="focus")) if again else (None, btn(t(leave, lang), state="focus"))
    return gate(name, heading(t(title, lang), kind, focus=False), *kids, F("Actions", left, SP(), right, w="fill", cross="center", clip=False), w=CARD_W)


def refused(name, lang=ENGLISH, why=None):
    """Refused after the account was closed and before anything was deleted, so the one button goes to the unlock. Without `why` no reason is known."""
    said = note(t(why + "-text", lang), t(why + "-title", lang), "warn", "alert") if why else body(t("removed-delete-refused-text", lang))
    return delete_ended(name, "removed-delete-refused-title", said, lang=lang, leave="common-continue", again=False)


def not_finished(name, *kids, lang=ENGLISH):
    return delete_ended(name, "removed-delete-partial-title", *kids, lang=lang, leave="first-run-unlock-close-app-label")


def left_over(name, what, lang=ENGLISH):
    """The deletion is over and something is left. "Continue" is the one button: another try would only read the folder and delete nothing."""
    return delete_ended(name, "removed-delete-left-title", body(t("removed-delete-left-gone", lang)), note(t(what, lang), t("removed-delete-left-what", lang), "warn", "alert"),
                        lang=lang, leave="common-continue", again=False, kind="warn")


def first_screen(name, lang=ENGLISH):
    """The first screen of the app as it is today, with one line that says how the deletion ended."""
    return gate(name, note(t("removed-delete-done", lang), glyph="check"), F("Hero", IMG(LOGO, 112, 112, name="Logo", mode="fit"), w="fill", main="center"),
                T(t("first-run-welcome-title", lang), "title", w="fill", align="center"), T(t("first-run-welcome-body", lang), "body", "text/2", w="fill", align="center"),
                F("Facts", chip(t("first-run-welcome-fact-encrypted", lang), "info"), chip(t("first-run-welcome-fact-no-phone", lang), "info"), d="v", w="fill", gap=8, cross="center"),
                F("Choices", btn(t("first-run-welcome-create", lang), w="fill"), btn(t("first-run-welcome-existing", lang), "neutral", w="fill"), d="v", w="fill", gap=10), w=520)


def lines(lang=ENGLISH):
    not_saved = note(t("notices-not-saved-text", lang), t("notices-not-saved-title", lang), "danger")
    kinds = [single("DN-01 Device notices / a device was added", "added", lang), single("DN-01b Device notices / the answers are not ready yet", "added", lang, ready=False),
             single("DN-02 Device notices / a device was added and removed", "added-removed", lang),
             single("DN-02b Device notices / several devices were added and removed", "added-removed-many", lang, count=3),
             single("DN-03 Device notices / another device was removed", "sibling", lang),
             single("DN-04 Device notices / this device was removed", "removed", lang, key=THIS_KEY),
             single("DN-05 Device notices / another device may take this place", "displaced", lang),
             single("DN-06 Device notices / more changes than this device can list", "full", lang)]
    several = [single("DN-07 Device notices / several at once, the removal first", "removed", lang, key=THIS_KEY, more=3),
               pair("DN-08 Device notices / one change with two parts", lang, more=1),
               long_change("DN-09 Device notices / one change with many parts", lang),
               long_change("DN-09b Device notices / many parts, smallest window", lang, small=True),
               long_change("DN-09c Device notices / many parts, this device was removed", lang, removal=True)]
    answering = [single("DN-10 Device notices / keyboard focus on the first answer", "added", lang, focus_answer=True),
                 single("DN-11 Device notices / saving the answer", "added", lang, busy=True),
                 single("DN-12 Device notices / the answer was not saved", "added", lang, news=not_saved),
                 single("DN-12b Device notices / not saved, the answers are not ready yet", "added", lang, news=not_saved, ready=False),
                 single("DN-13 Device notices / the list changed", "sibling", lang, news=note(t("notices-changed", lang))),
                 short_help("DN-14 Device notices / after This was not me", lang), short_help("DN-14b Device notices / opened from the link", lang, saved=False)]
    around = [under_bar("DN-15 Device notices / bar over a chat", waiting(lang, 1), chat("Are you free on Thursday?")),
              under_bar("DN-15b Device notices / bar over the settings", waiting(lang, 3), devices()),
              under_bar("DN-16 Device notices / bar, cannot be read", bar(t("notices-unreadable-title", lang), t("common-try-again", lang)), chat()),
              unlock("DN-17 Device notices / unlock, this device was removed", lang), unlock("DN-17b Device notices / unlock, this device was removed, draft lost", lang, draft=True),
              removed("DN-18 Device notices / removed device", lang), removed("DN-18b Device notices / removed device, a notice waits", lang, pending=1),
              removed("DN-18c Device notices / removed device, the changes cannot be read", lang, unread=True),
              unreadable("DN-19 Device notices / cannot be read at the unlock", lang), unreadable("DN-19b Device notices / reading again", lang, busy=True),
              unreadable("DN-19c Device state / cannot be read at the unlock", lang, what="removed-state")]
    pick = [middle(T(t("removed-read-pick", lang), "heading", "text/2"))]
    nothing = [middle(T(t("removed-read-none-title", lang), "heading"), T(t("removed-read-none-text", lang), "support", "text/2"))]
    failed = [read_header(), LINE(), middle(T(t("shell-chat-history-unreadable-title", lang), "heading"), T(t("shell-chat-history-unreadable-text", lang), "support", "text/2")), read_end(lang)]
    read_only = [reading("DN-20 Removed device / the chats, for reading only", pick, lang, open_alice=False), read_chat("DN-21 Removed device / one chat", lang),
                 read_chat("DN-21b Removed device / one chat, a notice waits", lang, pending=1), read_chat("DN-22 Removed device / a message that was never delivered", lang, never_sent(lang)),
                 read_chat("DN-23 Removed device / a chat with no messages", lang, empty_chat(lang)), reading("DN-23b Removed device / nothing is stored", nothing, lang, chats="none"),
                 reading("DN-24 Removed device / the messages cannot be read", failed, lang)]
    elsewhere = "first-run-notice-open-elsewhere"
    deletion = [removed("DN-25 Removed device / with the deletion of the account data", lang, offer=True), delete_question("DN-26 Removed device / delete the account data?", lang),
                delete_question("DN-26b Removed device / the question is not ready yet", lang, ready=False), delete_question("DN-26c Removed device / the password is typed", lang, typed=True),
                delete_question("DN-26d Removed device / wrong password", lang, line="removed-delete-wrong-password"),
                delete_question("DN-26e Removed device / the account is still being sent", lang, line="removed-delete-linking-text"),
                delete_question("DN-26f Removed device / password not checked, key store", lang, cause="first-run-unlock-temporary"),
                delete_question("DN-26g Removed device / password not checked, not enough free memory", lang, cause="first-run-unlock-memory"),
                delete_question("DN-26h Removed device / password not checked, no memory was given", lang, cause="first-run-unlock-alloc-failed"),
                delete_question("DN-26i Removed device / password not checked, unexpected result", lang, cause="first-run-unlock-adapter-fault"),
                key_lost("DN-26j Removed device / device key unavailable, deletion by hand", lang), key_lost("DN-26k Removed device / device key unavailable, folder not shown", lang, shown=False),
                key_lost("DN-26l Removed device / device key unavailable, smallest window", lang, small=True), deleting("DN-27 Removed device / deleting", lang)]
    ends = [refused("DN-28 Removed device / nothing was deleted, key store", lang, "first-run-unlock-temporary"), refused("DN-28c Removed device / nothing was deleted, no known reason", lang),
            not_finished("DN-28b Removed device / did not finish, open elsewhere", note(t(elsewhere + "-text", lang), t(elsewhere + "-title", lang), "warn", "alert"), lang=lang),
            not_finished("DN-29 Removed device / the deletion did not finish", body(t("removed-delete-partial-text", lang)), lang=lang),
            left_over("DN-30 Removed device / an entry in the key store is left", "removed-delete-left-entry", lang), left_over("DN-30b Removed device / a small file is left", "removed-delete-left-file", lang),
            left_over("DN-30c Removed device / a damaged file is left", "removed-delete-left-damaged", lang), first_screen("DN-31 Removed device / the end, the first screen", lang)]
    halfway = [stopped("DN-32 Start / a deletion that stopped half way", lang), stopped("DN-32b Start / the question is not ready yet", lang, ready=False), stopped("DN-32c Start / after Keep it", lang, kept=True),
               folder_page("DN-33 Start / the folder cannot be read", "first-run-welcome-folder-unusable-title", "first-run-welcome-folder-unusable-text", lang, restore=True, again=True),
               folder_page("DN-33b Start / the folder does not exist", "first-run-welcome-folder-missing-title", "first-run-welcome-folder-missing-text", lang),
               folder_page("DN-34 Start / the key file cannot be used", "removed-key-file-title", "removed-key-file-text", lang, restore=True)]
    return kinds, several, answering, around, read_only, deletion, ends, halfway


def all_screens():
    return rows_of(*lines(), pitch=1020)


def spanish_screens():
    """Every frame in Spanish, to check that the longer words fit. Drawn by `build.py --spanish <folder>`, not kept in the Nest file."""
    out = rows_of(*lines(SPANISH), pitch=1020)
    for frame in out:
        frame["name"] += ", Spanish"
    return out


if __name__ == "__main__":
    print("| Message | English |\n| --- | --- |")
    for key, (text, _spanish) in {**NOTICES, **REMOVED_READ, **REMOVED_DELETE}.items():
        print(f"| `{key}` | {' / '.join(text) if isinstance(text, tuple) else text} |")
