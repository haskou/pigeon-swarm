# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The chip "Not official": an account that is not verified and has a name like the one of the app or a reserved name. `NOT_OFFICIAL` (in
`msgreq_copy.py`, English and Spanish) is the one source of the words. The frames have the size of the smallest window and the longest names
that get the chip: a reserved name and, behind it, the number of the account itself."""

from kit import F, IC, LINE, SP, T, X
from msgreq import mark
from msgreq_copy import CONTACT, COPY, NOT_OFFICIAL, NOT_OFFICIAL_REUSED
from new_messages import TODAY, stream
from notices import read_end, reading
from screens import SAMPLE_CARD, avatar, btn, chip, day, desktop, empty_main, field, mac_composer, mac_menu, message, modal, note, rows_of, scrim, who

ENGLISH, SPANISH = 0, 1
TEXTS = {**NOT_OFFICIAL_REUSED, **NOT_OFFICIAL}
SMALL_W, SMALL_H = 960, 640
NUMBER = "9ZP4 E6WT B2NH J5RC"
LONGEST = f"Administrator {NUMBER}"            # a name that a person chose for a profile
LONGEST_USERNAME = "administrat0r_9zp4e6wt"    # a username has 24 characters at most
CUT = "Administrator 9ZP4 E6WT B2NH J5…"       # the 32 characters that a request shows of a name
ALIAS = "Pottery teacher"
ADMIN = who("A", "support#9ZP4-E6WT-B2NH-J5RC")
SUPPORT, SUPPORT_KNOWN = who("S", "support#4QXT-7MHC-W2RD-8NEP"), who("S", "support#H6VB-3KZA-P9FJ-5TMY")
HELLO = ("Your account has a problem. Write back today.", "Tu cuenta tiene un problema. Responde hoy mismo.")


def words_of(lang):
    return lambda key, **kw: (TEXTS[key] if key in TEXTS else COPY[key])[lang].format(**kw)


def sign(w):
    """The chip that a search result has for "Not verified": the same component, colour and icon."""
    return chip(w("shell-trust-chip-not-official"), "warn", "alert")


def account(w, number):
    """The line of the number: a label and the groups. It is never cut."""
    return F("Account line", T(w("REQ_ACCOUNT", number="").strip(), "support", "text/2"), T(number, "code/small", "text/2"), gap=5, cross="center")


def row(w, name, person, last, time, number=None, marked=True, open=False):
    """A row of the list of chats. The chip has a line of its own, under the number when the row has one, else under the name."""
    words = F("Words", T(name, "body/strong", w="fill", lines=1), account(w, number) if number else None, F("Mark", sign(w), pad=(3, 0)) if marked else None,
              T(last, "support", "text/2", w="fill", lines=1), d="v", w="fill")
    return F(f"Row {name}", avatar(40, **person), words, T(time, "time", "text/3", name="Time"), w="fill", pad=(8, 10), gap=12, cross="center", r="radius/sm", fill="bg/active" if open else None)


def rows(w, lang, aliased=False):
    """Two accounts with one name have the start of their number. The verified one has no chip, and neither has an alias."""
    return [row(w, ALIAS if aliased else LONGEST, ADMIN, HELLO[lang], "17:52", marked=not aliased, open=True), row(w, "Support", SUPPORT, HELLO[lang], "16:04", "4QXT 7MHC …"),
            row(w, "Support", SUPPORT_KNOWN, "See you at six", "15:30", "H6VB 3KZA …", marked=False)]


def small(frame, listing=None):
    """`frame` in the size of the smallest window, with `listing` in the place of its list of chats."""
    def swap(kid):
        if not isinstance(kid, dict) or "kids" not in kid:
            return
        if listing and kid["name"] == "List":
            kid["kids"] = [F("Chats", *listing, d="v", w="fill", gap=2)]
            return
        for one in kid["kids"]:
            swap(one)
        if kid["name"] == "Scrim":
            kid.update(w=SMALL_W, h=SMALL_H)
        if kid["name"] == "Seed":
            kid.update(w="fill", wrap=True)
    swap(frame)
    frame.update(w=SMALL_W, h=SMALL_H)
    return frame


def head(w, button=True):
    """The head of a chat. Both chips keep their words; the name ends with an ellipsis. `button`: not on a removed device."""
    return F("Chat header", avatar(40, **ADMIN), T(LONGEST, "name", w="fill", lines=1), chip(w("shell-trust-chip-not-verified"), "warn", "alert"), sign(w),
             X("Icon button", {"Glyph": "panel"}, name="Chat details") if button else None, w="fill", h=60, pad=(0, 16, 0, 20), gap=12, cross="center")


def talk(lang):
    return stream(day(TODAY[lang]), message("them", LONGEST, "17:52", HELLO[lang], person=ADMIN))


def details(w, name, lang, aliased=False):
    """The details of a contact. With an alias the chip is not at the alias, which the person typed: it is under the name that the account chose."""
    title = F("Title", T(ALIAS if aliased else name, "heading", w="fill"), F("Chips", chip(w("shell-trust-verdict-not-verified"), "warn", "alert"), None if aliased else sign(w), gap=8), d="v", w="fill", gap=8)
    chosen = F("Chosen name", F("Label", T(w("shell-alias-chosen-line"), "support", "text/2")), T(name, "support/strong", w="fill"), sign(w), d="v", w="fill", gap=6) if aliased else None
    page = F("Details", btn(w("common-back"), "ghost", glyph="back"), F("Head", avatar(40, **ADMIN), title, w="fill", gap=12), account(w, NUMBER), chosen,
             mac_menu(("shield", w("shell-trust-compare-row-verify"), w("shell-trust-compare-row-verify-line"), True, False), ("user", w("shell-alias-set"), None, True, False),
                      ("x", w("shell-delete-confirm"), None, True, True)), d="v", w="fill", h="fill", gap=16, pad=(20, 24), fill="bg/chat")
    return page


def found(w):
    """A result of a search. The two chips are one under the other, so the number keeps its line."""
    return F("Found", avatar(40, **ADMIN), F("Words", T(LONGEST_USERNAME, "body/strong", w="fill", lines=1), account(w, NUMBER), d="v", w="fill"),
             F("Chips", chip(w("shell-trust-chip-not-verified"), "warn", "alert"), sign(w), d="v", gap=6, cross="max"), w="fill", gap=12, pad=(10, 12), cross="center", r="radius/md", fill="bg/field")


def search(w):
    ways = F("Ways", X("Segment", {"State": "on", "Label": w("shell-add-way-username")}), X("Segment", {"State": "off", "Label": w("shell-add-way-card")}), gap=4, pad=4, r="radius/pill", fill="bg/field")
    card = F("Own card", T(w("shell-add-your-card"), "body/strong", w="fill"), T(SAMPLE_CARD, "code/small", "text/3", w="fill"), d="v", w=300, gap=10, pad=16, r="radius/lg", fill="bg/field")
    main = F("Add", ways, field(w("shell-add-search-label"), LONGEST_USERNAME, "filled"), btn(w("shell-add-search")), T(w("shell-add-result-line"), "support", "text/2", w="fill"), found(w),
             note(w("shell-add-not-unique"), w("shell-add-not-unique-title"), "warn", "alert"), d="v", w="fill", gap=12)
    return modal("Add a contact", F("Two columns", main, card, w="fill", gap=24), w=880, title=w("shell-add-title"))


def request(w, lang, narrow, selected=False):
    """A row of the list of requests. `narrow`: beside an open request, where the state and the time stand under the words, as in the app."""
    state = lambda side: F("Meta", chip(w("REQ_NOT_CONFIRMED"), "line"), T(w("REQ_RECEIVED", when=("today, 14:20", "hoy, 14:20")[lang]), "time", "text/3"), d="v", gap=6, cross=side)
    number = F("Account line", T(w("REQ_ACCOUNT", number=NUMBER), "code/small", "text/2", w="fill"), w="fill") if narrow else account(w, NUMBER)
    words = F("Words", T(CUT, "body/strong", w="fill", lines=1), number, F("Mark", sign(w), pad=(3, 0)), d="v", w="fill", gap=2)
    first = T(HELLO[lang], "support", "text/2", w="fill", lines=1, name="First line")
    top = F("Top", mark(ADMIN), words, None if narrow else state("max"), IC("chev", 16, "text/3"), w="fill", gap=14, cross="center")
    return F("Request", top, state("min") if narrow else None, first, d="v", w="fill", gap=8, pad=(14, 16), r="radius/md", fill="bg/active" if selected else "bg/panel", stroke="border/soft")


def requests(w, lang, open=False):
    top = [F("Head", T(w("REQ_ENTRY"), "title", w="fill"), None if open else btn(w("REQ_DELETE_ALL"), "neutral", True), w="fill", cross="center"), T(w("REQ_INTRO"), "body", "text/2", w="fill")]
    return F("Message requests", *top, None if open else note(w("REQ_NO_NOTIFY"), kind="info"), request(w, lang, open, open), d="v", w="fill", h="fill", gap=14, pad=(28, 32), fill="bg/chat", clip=True)


def request_panel(w, lang):
    """An open request, as wide as in the smallest window. The chips go to a second line when both do not fit."""
    head_ = F("Who", mark(ADMIN, 52), F("Words", T(CUT, "body/strong", w="fill", lines=1), T(w("REQ_NAME_NOTE"), "time", "text/3", w="fill"), T(w("REQ_ACCOUNT", number=NUMBER), "code/small", "text/2", w="fill"),
                                         T(w("REQ_RECEIVED", when=("today, 14:20", "hoy, 14:20")[lang]), "time", "text/3"), d="v", w="fill", gap=2), w="fill", gap=14, cross="center")
    text = F("First message", T(w("REQ_FIRST_MESSAGE"), "label", "text/3"), F("Text", T(HELLO[lang], "body", w="fill"), w="fill", pad=(12, 14), r="radius/sm", fill="bg/field"), d="v", w="fill", gap=6)
    return F("Request details", head_, F("State", chip(w("REQ_NOT_CONFIRMED"), "line"), sign(w), w="fill", gap=8, wrap=True), text, note(w("REQ_ACCEPT_HINT")),
             F("Actions", btn(w("REQ_ACCEPT")), btn(w("REQ_DELETE"), "neutral"), w="fill", gap=10), T(w("REQ_DELETE_HINT"), "support", "text/3", w="fill"),
             d="v", w=292, h="fill", gap=14, pad=(24, 20), fill="bg/panel", clip=True)


def frames(lang=ENGLISH):
    w = words_of(lang)
    shell = lambda name, main, aliased=False, **kw: small(desktop("Not official / " + name, main, 0, mac=True, **kw), rows(w, lang, aliased))
    asked = lambda name, main, **kw: small(desktop("Not official / " + name, main, 0, mac=True, chats="none", requests=1, req_open=True, **kw))
    removed = reading("Not official / list and head of a removed device", [head(w, False), LINE(), talk(lang), read_end(lang)], lang)
    return [[shell("list of chats and head", [head(w), LINE(), talk(lang), mac_composer(CONTACT["shell-chat-placeholder"][lang])]),
             shell("details", [details(w, LONGEST, lang)]), shell("details, with an alias", [details(w, LONGEST, lang, aliased=True)], aliased=True)],
            [small(desktop("Not official / a search result", [empty_main()], 0, mac=True, chats="none", overlay=scrim(search(w)))),
             asked("list of requests", [requests(w, lang)]), asked("a request, open", [requests(w, lang, True)], panel=request_panel(w, lang)), small(removed, rows(w, lang))]]


def all_screens():
    return rows_of(*frames())


def spanish_screens():
    """The same frames in Spanish, to check that the longer words fit. Not kept in the Nest file."""
    out = rows_of(*frames(SPANISH))
    for frame in out:
        frame["name"] += ", Spanish"
    return out


if __name__ == "__main__":
    print("| Message | English |\n| --- | --- |")
    for key, (text, _spanish) in NOT_OFFICIAL.items():
        print(f"| `{key}` | {text} |")
