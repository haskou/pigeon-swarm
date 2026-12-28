# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Message requests on the desktop: the entry in the side column, the list, accept, delete one, delete all, the
refusal setting. `COPY` (in `msgreq_copy.py`, English and Spanish) is the one source of every string drawn here; the
English table in README.md is printed from it (`python3 -B design/client/_nest/msgreq.py`)."""

from flows import body, bullets, card, shell as settings_shell
from kit import F, IC, LINE, SP, T, X
from msgreq_copy import COPY
from screens import (rows_of, btn, chip, desktop, mac_composer, mac_header, mac_history, modal, note, scrim, who)

english = lambda key, **kw: COPY[key][0].format(**kw)

NAME_LIMIT = 32   # characters of a sender's name shown; the rest is cut and an ellipsis ends it
TEXT_LIMIT = 44   # characters of the first message shown in a list row


def cut(text, limit):
    """Untrusted text, bounded: one line, at most `limit` characters. A cut text ends with one ellipsis: spaces and
    closing punctuation before the cut are dropped, so "gym." never becomes "gym.…"."""
    return text if len(text) <= limit else text[:limit - 1].rstrip(" .,;:!?…") + "…"


MARTA = who("M", "marta#R7DK-2MXP-9QHE-5WLB")
SPAM = who("S", "support#9ZP4-E6WT-B2NH-J5RC")
NONAME = who("", "x#K2WP-7HDA-3QNE-6RCZ")
MORE_TEXTS = [("14:21", "I wanted to ask about the Saturday group. Are there still places left? A friend said the beginners meet at ten."),
              ("14:35", "No rush at all. I will check again on Thursday, after the evening session, in case a place opens.")]
REQUESTS = [
    dict(name="Marta", number="R7DK 2MXP 9QHE 5WLB", when="today 14:20", person=MARTA,
         text="Hi Sam, it is Marta from the climbing gym. Alice gave me your username."),
    dict(name="Official Support Team, verified account, prize winner, claim now", number="9ZP4 E6WT B2NH J5RC", when="yesterday", person=SPAM,
         text="You won a prize! Open cocina.example/prize today to claim it."),
    dict(name=None, number="K2WP 7HDA 3QNE 6RCZ", when="10 Dec", person=NONAME, text="Hello?"),
]


def mark(person, size=40):
    """Avatar of a stranger: an initial in the colour of the account, never a picture. No name, no initial: a person icon."""
    if not person["initial"]:
        return F("Avatar", IC("user", size // 2, "text/on-brand"), w=size, h=size, r="radius/pill", fill=person["color"], main="center", cross="center")
    return X("Avatar", {"Size": str(size), "Initial": person["initial"]}, name="Avatar", fill=person["color"])


def sender_name(r, style="body/strong"):
    """The name a stranger chose: its own bounded line, plain text, never in a button."""
    return T(cut(r["name"], NAME_LIMIT), style, "text/1", name="Sender name", w="fill", lines=1) if r["name"] else T(english("REQ_NO_NAME"), "body", "text/3", name="Sender name")


def request_row(r, selected=False):
    words = F("Words", sender_name(r), T(english("REQ_ACCOUNT", number=r["number"]), "code/small", "text/3"),
              T(cut(r["text"], TEXT_LIMIT), "support", "text/2", name="First line", w="fill", lines=1), d="v", w="fill", gap=2)
    meta = F("Meta", chip(english("REQ_NOT_CONFIRMED"), "line"), T(english("REQ_RECEIVED", when=r["when"]), "time", "text/3"), d="v", gap=6, cross="max")
    return F("Request", mark(r["person"]), words, meta, IC("chev", 16, "text/3"), w="fill", gap=14, pad=(14, 16), cross="center", r="radius/md",
             fill="bg/active" if selected else "bg/panel", stroke="border/soft")


def page(*kids, delete_all=True):
    head = F("Head", T(english("REQ_ENTRY"), "title"), SP(), btn(english("REQ_DELETE_ALL"), "neutral", True) if delete_all else None, w="fill", cross="center")
    foot = F("Privacy", T(english("REQ_PRIVACY_HINT"), "support", "text/3"), btn(english("REQ_PRIVACY_LINK"), "link", True), w="fill", gap=10, cross="center")
    return F("Message requests", head, T(english("REQ_INTRO"), "body", "text/2", w="fill"), note(english("REQ_NO_NOTIFY"), kind="info"), *kids, SP(d="v"), foot,
             d="v", w="fill", h="fill", gap=14, pad=(28, 32), fill="bg/chat")


def detail(r, changed=False, more=None, no_text=False, not_kept=False):
    """The panel of one request: the sender as unconfirmed, the first message as plain text, then the two choices."""
    who_ = F("Who", mark(r["person"], 52), F("Words", sender_name(r, "name"), T(english("REQ_NAME_NOTE"), "time", "text/3", name="Name note") if r["name"] else None, T(english("REQ_ACCOUNT", number=r["number"]), "code/small", "text/3"),
                                              T(english("REQ_RECEIVED", when=r["when"]), "time", "text/3"), d="v", w="fill", gap=2), w="fill", gap=14, cross="center")
    if more:
        texts = [("14:20", r["text"])] + more
        bubbles = [F("Text", T(when, "time", "text/3"), T(text, "body", "text/1", name="Message text", w="fill"), d="v", w="fill", gap=4, pad=(12, 14), r="radius/sm", fill="bg/field")
                   for when, text in texts]
        scroll = F("Scrolling texts", F("Texts", *bubbles, d="v", w="fill", gap=8, clip=True), F("Scroll bar", d=None, w=4, h=120, r=2, fill="text/3", at=(392, 4)),
                   d="h", w="fill", h=250, clip=True)
        message = F("Messages", T(english("REQ_MESSAGES_MANY", count=len(texts)), "label", "text/3"), scroll, T(english("REQ_MESSAGES_NOTE_MANY"), "support", "text/3", w="fill"), d="v", w="fill", gap=6)
    elif no_text:
        message = F("First message", T(english("REQ_FIRST_MESSAGE"), "label", "text/3"),
                    F("No text", T(english("REQ_NO_TEXT"), "body", "text/3", w="fill"), w="fill", pad=(12, 14), r="radius/sm", fill="bg/field"), d="v", w="fill", gap=6)
    else:
        message = F("First message", T(english("REQ_FIRST_MESSAGE"), "label", "text/3"),
                    F("Text", T(r["text"], "body", "text/1", name="Message text", w="fill"), w="fill", pad=(12, 14), r="radius/sm", fill="bg/field"),
                    T(english("REQ_MESSAGE_NOTE"), "support", "text/3", w="fill"),
                    T(english("REQ_NOT_KEPT"), "support", "text/2", w="fill") if not_kept else None, d="v", w="fill", gap=6)
    if changed:
        alert = note(english("REQ_KEYS_TEXT"), english("REQ_KEYS_TITLE"), "danger", "alert")
        actions = F("Actions", btn(english("REQ_COMPARE")), btn(english("REQ_ACCEPT"), state="disabled"), btn(english("REQ_DELETE"), "neutral"), w="fill", gap=10, cross="center")
        hint = T(english("REQ_KEYS_WAIT"), "support", "text/2", w="fill")
    else:
        alert = note(english("REQ_ACCEPT_HINT"))
        actions = F("Actions", btn(english("REQ_ACCEPT")), btn(english("REQ_DELETE"), "neutral"), w="fill", gap=10, cross="center")
        hint = None
    return F("Request details", F("Words", who_, chip(english("REQ_NOT_CONFIRMED"), "line"), message, alert, hint, actions,
                                  T(english("REQ_DELETE_HINT"), "support", "text/3", w="fill"), d="v", w="fill", gap=14, pad=(24, 20)),
             d="v", w=440, h="fill", fill="bg/panel", clip=True)


def empty():
    return F("Empty", F("Box", F("Mark", IC("inbox", 28, "text/2"), w=64, h=64, r="radius/pill", fill="bg/raised", main="center", cross="center"),
                        T(english("REQ_EMPTY_TITLE"), "title"), T(english("REQ_EMPTY_TEXT"), "body", "text/2", w="fill", align="center"), d="v", w=440, gap=14, cross="center"),
             w="fill", h="fill", main="center", cross="center")


def screens():
    rows = lambda items, sel=None: [request_row(r, i == sel) for i, r in enumerate(items)]
    shell = lambda name, main, **kw: desktop(name, main, 0, mac=True, chats="all", open_alice=False, req_open=True, **kw)
    chat = desktop("Requests / in the side column", [mac_header(), LINE(), mac_history(), mac_composer()], 0, mac=True, chats="all", requests=3)
    listing = shell("Requests / list", [page(*rows(REQUESTS))], requests=3)
    first = shell("Requests / one request with its first message", [page(*rows(REQUESTS, 0))], requests=3, panel=detail(REQUESTS[0]))
    accept = shell("Requests / accept", [page(*rows(REQUESTS, 0))], requests=3, panel=detail(REQUESTS[0]),
                   overlay=scrim(modal("Accept", body(english("REQ_ACCEPT_BODY")), w=520, title=english("REQ_ACCEPT_TITLE"),
                                       foot=[btn(english("REQ_CANCEL"), "neutral", state="focus"), SP(), btn(english("REQ_ACCEPT_CONFIRM"))])))
    accepted = shell("Requests / accepted", [page(note(english("REQ_ACCEPTED"), glyph="check"), *rows(REQUESTS[1:]))], requests=2)
    delete_one = shell("Requests / delete one", [page(*rows(REQUESTS, 0))], requests=3, panel=detail(REQUESTS[0]),
                       overlay=scrim(modal("Delete", body(english("REQ_DELETE_BODY")), w=520, title=english("REQ_DELETE_TITLE"),
                                           foot=[btn(english("REQ_CANCEL"), "neutral", state="focus"), SP(), btn(english("REQ_DELETE"), "danger")])))
    damaged = shell("Requests / delete one, history damaged", [page(*rows(REQUESTS, 0))], requests=3, panel=detail(REQUESTS[0]),
                    overlay=scrim(modal("Delete", body(english("REQ_DELETE_BODY")), note(english("REQ_DELETE_FAILED_HISTORY"), english("REQ_DELETE_FAILED_TITLE"), "danger", "alert"),
                                        w=520, title=english("REQ_DELETE_TITLE"), foot=[btn(english("REQ_CANCEL"), "neutral", state="focus"), SP(), btn(english("REQ_DELETE"), state="disabled")])))
    delete_all = shell("Requests / delete all", [page(*rows(REQUESTS))], requests=3,
                       overlay=scrim(modal("Delete all", body(english("REQ_DELETE_ALL_BODY_MANY")), w=520, title=english("REQ_DELETE_ALL_TITLE_MANY", count=3),
                                           foot=[btn(english("REQ_CANCEL"), "neutral", state="focus"), SP(), btn(english("REQ_DELETE_ALL"), "danger")])))
    kept = shell("Requests / delete all, one not deleted", [page(note(english("REQ_UNREADABLE_TEXT_ONE"), english("REQ_UNREADABLE_TITLE_ONE"), "warn", "alert"), delete_all=False)], requests=1)
    none = shell("Requests / empty", [page(empty(), delete_all=False)], requests=0)
    keys = shell("Requests / keys changed", [page(*rows(REQUESTS, 0))], requests=3, panel=detail(REQUESTS[0], changed=True))
    removed = shell("Requests / accepted, messages deleted", [page(note(english("REQ_ACCEPTED"), glyph="check"), note(english("REQ_ACCEPTED_REMOVED_MANY", count=2)), *rows(REQUESTS[1:]))], requests=2)
    several = shell("Requests / one request with several messages", [page(*rows(REQUESTS, 0))], requests=3, panel=detail(REQUESTS[0], more=MORE_TEXTS))
    small = lambda name, **kw: dict(detail(REQUESTS[kw.pop("who", 0)], **kw), name=name, h=620)
    no_text = small("Requests / request without a message", who=2, no_text=True)
    not_kept = small("Requests / request with messages not kept", not_kept=True)
    return [chat, listing, first, accept, accepted, delete_one, delete_all, kept, none, keys], [removed, several, no_text, not_kept, damaged]


def switch_card(on):
    state = english("REQ_SETTING_ON" if on else "REQ_SETTING_OFF")
    toggle = F("Setting", F("Words", T(english("REQ_SETTING_TITLE"), "body/strong", w="fill"), T(english("REQ_SETTING_TEXT"), "support", "text/3", w="fill"), d="v", w="fill", gap=2),
               T(state, "support/strong", "text/2", name="State"), X("Switch", {"State": "on" if on else "off"}, name="Switch"), w="fill", gap=12, cross="center")
    return card(english("REQ_SETTING_CARD"), toggle, LINE(), bullets(english("REQ_SETTING_ADDED"), english("REQ_SETTING_LIST"), english("REQ_SETTING_DEVICE"), english("REQ_SETTING_NOT_BLOCK")),
                note(english("REQ_SETTING_ON_NOTE"), kind="info") if on else None)


def setting_screens():
    page_ = lambda name, on: settings_shell(name, "Privacy", T(english("REQ_SETTING_PAGE"), "title", w="fill"), body(english("REQ_SETTING_INTRO")), switch_card(on))
    return [page_("Settings / privacy, refusing requests off", False), page_("Settings / privacy, refusing requests on", True)]


def all_screens():
    base, added = screens()
    frames = base + setting_screens() + added
    return rows_of(frames[:4], frames[4:8], frames[8:12], frames[12:])


if __name__ == "__main__":
    print("| Constant | English |\n| --- | --- |")
    for key, (text, _spanish) in COPY.items():
        print(f"| `{key}` | {text} |")
