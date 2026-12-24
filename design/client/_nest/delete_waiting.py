# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Deleting a message that still waits to be sent. `DELETE_WAITING` (in `msgreq_copy.py`, English and Spanish) is the one source of the
texts; the English table in README.md is printed from it (`python3 -B design/client/_nest/delete_waiting.py`). The claims the frames
follow are in SEC-66 of `design/client/nest/NOTES.md`."""

from flows import body
from kit import F, IC, LINE, SP, T
from msgreq_copy import DELETE_WAITING, MESSAGE_STATES
from new_messages import TODAY, alice, me, stream
from screens import ALICE, btn, day, desktop, mac_composer, mac_header, modal, rows_of, scrim, state_row, with_first_rows

ENGLISH, SPANISH = 0, 1
TEXTS = {**DELETE_WAITING, **MESSAGE_STATES}
TEXT = "Is the table by the window free?"


def under(words, glyph=None, color="text/3", action=None, style="label"):
    """The line of the app under a message, or in the place of its text."""
    return F("Line of the app", IC(glyph, 13, color) if glyph else None, T(words, style, "text/2" if color == "orange" else color), action, gap=8, cross="center")


def question(w):
    """The safe answer is first and has the focus. The limit has the same size as the rest, because it is what a person may not expect."""
    quoted = F("Message", T(TEXT, "body", w="fill", lines=2), w="fill", pad=(12, 14), r="radius/md", fill="bg/field")
    return modal("Delete message dialog", quoted, body(w("shell-chat-delete-text")), body(w("shell-chat-delete-limit")), w=520, title=w("shell-chat-delete-title"),
                 foot=[btn(w("shell-chat-delete-keep"), state="focus"), btn(w("shell-chat-delete"), "danger"), SP()])


def frames(lang=ENGLISH):
    w = lambda key: TEXTS[key][lang]

    def page(name, *own, row, overlay=None):
        chat = stream(day(TODAY[lang]), alice("17:40", "Are we still on for six?"), me("17:50", "Yes, six is good", under(w("shell-chat-sent"), "check")), me("17:55", *own))
        return with_first_rows(desktop(name, [mac_header(), LINE(), chat, mac_composer()], 0, mac=True, chats="all", overlay=overlay), row)

    waiting = lambda: state_row("Alice Martin", ALICE, w("shell-chats-waiting"), "clock", preview=TEXT, time="17:55", open=True)
    deleted = lambda: state_row("Alice Martin", ALICE, w("shell-chats-deleted"), time="17:55", open=True)
    remove = lambda: btn(w("shell-chat-delete"), "neutral", True, name=w("shell-chat-delete-spoken"))
    line = lambda: under(w("shell-chat-waiting"), "clock", action=remove())
    return [page("Chat / waiting message, delete", TEXT, line(), row=waiting()),
            page("Chat / waiting message, delete it?", TEXT, line(), row=waiting(), overlay=scrim(question(w))),
            page("Chat / waiting message, deleted and not sent", under(w("shell-chat-deleted-not-sent"), style="support"), row=deleted()),
            page("Chat / waiting message, deleted and may arrive", under(w("shell-chat-deleted-may-arrive"), "alert", "orange", style="support"), row=deleted()),
            page("Chat / waiting message, not deleted, it stopped waiting", TEXT, under(w("shell-chat-sent"), "check"), T(w("shell-chat-delete-stopped"), "support", "text/2"),
                 row=state_row("Alice Martin", ALICE, None, "check", preview=TEXT, time="17:55", open=True))]


def below(others):
    """`others` with these frames in a line of their own under them, on the same page."""
    own = rows_of(frames())
    for frame in own:
        frame["y"] = max(other["y"] for other in others) + 1100
    return others + own


def spanish_screens():
    """The same frames in Spanish, to check that the longer words fit. Not kept in the Nest file."""
    out = rows_of(frames(SPANISH))
    for frame in out:
        frame["name"] += ", Spanish"
    return out


if __name__ == "__main__":
    print("| Message | English |\n| --- | --- |")
    for key, (text, _spanish) in DELETE_WAITING.items():
        print(f"| `{key}` | {text} |")
