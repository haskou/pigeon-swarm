# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The lines in a chat when a device was removed from, or added to, the account of the contact, the button that closes them, and the line for changes that cannot be read. `CONTACT_DEVICES`
and `CONTACT_DEVICES_CLOSED` (in `msgreq_copy.py`, English and Spanish) are the one source of their texts; the English table in
README.md is printed from them (`python3 -B design/client/_nest/contact_devices.py`)."""

from kit import F, IC, LINE, T
from msgreq_copy import CONTACT_DEVICES, CONTACT_DEVICES_CLOSED, SAMPLE_SEEN
from screens import btn, day, desktop, mac_composer, mac_header, mac_messages, message, rows_of

ENGLISH, SPANISH = 0, 1
TEXTS = {**CONTACT_DEVICES, **CONTACT_DEVICES_CLOSED}
TODAY = ("Today", "Hoy")
EARLIER = ("Monday, 21 December 2026, 18:40", "lunes, 21 de diciembre de 2026, 18:40")


def t(key, lang, count=1):
    """The text of one message in one language; `count` picks the form for one or for every other number."""
    text = TEXTS[key][lang]
    if isinstance(text, tuple):
        text = text[0 if count == 1 else 1]
    return text.replace("{ $count }", str(count))


def sentences(kind, lang, count, seen):
    """What a line says: the change, what this device does now (for a removal), and when this device saw it."""
    return [T(t(f"shell-chat-device-{kind}", lang, count), "support/strong", "text/2", w="fill"),
            T(t("shell-chat-device-removed-text", lang, count), "support", "text/2", w="fill") if kind == "removed" else None,
            T(f"{t(f'shell-chat-device-{kind}-seen', lang, count)} {seen}", "support", "text/2", w="fill") if seen else None]


def focused(sentence):
    """A sentence that has the keyboard focus after a press of the button. The button never gets it."""
    return F("Focus", F("Focus ring", sentence, w="fill", pad=(2, 6), r="radius/sm", stroke="border/focus", sw=2, sa="outside", clip=False), w="fill", pad=(4, 2), clip=False)


def line(kind="removed", lang=ENGLISH, count=1, seen=SAMPLE_SEEN, close=None):
    """One block of plain text in the middle of the chat. `close`: None (the button is not drawn), "ready", "off", "left" (the other line was closed,
    so the first sentence has the focus) or "failed" (the sentence that says so has it). `kind` "unread": the changes cannot be read."""
    words = [T(t("shell-chat-device-unread", lang), "support", "text/2", w="fill")] if kind == "unread" else sentences(kind, lang, count, seen and seen[lang])
    if close == "left":
        words[0] = focused(words[0])
    if close == "failed":
        words.append(focused(T(t("shell-chat-device-close-failed", lang), "support/strong", "text/1", w="fill")))
    button = btn(t("shell-chat-device-close", lang), "neutral", True) if close else None
    if close == "off":
        button = F("Button off", button, opacity=.7)
    return F("Contact device line", F("Block", IC("device", 16, "text/2"), F("Words", *words, d="v", w="fill", gap=2, clip=False), button, w=600 if close else 520, pad=(10, 14), gap=10,
                                      cross="center" if close else "min", r="radius/md", fill="bg/hover", clip=False), w="fill", main="center", pad=(6, 20), clip=False)


def chat(name, *blocks, lang=ENGLISH, after=False):
    kids = [day(TODAY[lang]), message("me", "Sam Rivera", "08:50", "Are you free on Thursday?"), message("them", "Alice Martin", "08:52", "Yes, after six"), *blocks,
            message("them", "Alice Martin", "09:30", "See you there") if after else None]
    return desktop(name, [mac_header(), LINE(), mac_messages(*[k for k in kids if k]), mac_composer()], 0, mac=True, chats="all")


def lines(lang=ENGLISH):
    both = lambda **kw: (line("removed", lang, 2, EARLIER, **kw), line("added", lang, **kw))
    words = [chat("CD-01 Contact devices / one was removed", line(lang=lang), lang=lang), chat("CD-01b Contact devices / a message came after the line", line(lang=lang), lang=lang, after=True),
             chat("CD-01c Contact devices / no time is known", line(lang=lang, seen=None), lang=lang), chat("CD-02 Contact devices / several were removed", line(lang=lang, count=3), lang=lang),
             chat("CD-03 Contact devices / removed and added", *both(), lang=lang)]
    closed = [chat("CD-04 Contact devices, closed by a button / one line", line(lang=lang, close="ready"), lang=lang),
              chat("CD-04b Contact devices, closed by a button / the other line is left, keyboard focus", line("added", lang, close="left"), lang=lang),
              chat("CD-04c Contact devices, closed by a button / two lines, not saved, keyboard focus", line("removed", lang, 2, EARLIER, close="failed"), line("added", lang, close="ready"), lang=lang),
              chat("CD-05 Contact devices / the changes cannot be read", line(lang=lang, close="off"), line("unread", lang), lang=lang)]
    return words, closed


def all_screens():
    return rows_of(*lines())


def spanish_screens():
    """The same frames in Spanish, to check that the longer words fit. Not kept in the Nest file."""
    out = rows_of(*lines(SPANISH))
    for frame in out:
        frame["name"] += ", Spanish"
    return out


if __name__ == "__main__":
    print("| Message | English |\n| --- | --- |")
    for key, (text, _spanish) in TEXTS.items():
        print(f"| `{key}` | {' / '.join(text) if isinstance(text, tuple) else text} |")
