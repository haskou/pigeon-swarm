# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""A message or an add that did not go through says its real cause: a message that waits until the person answers, one that was sent again, one that
nobody confirmed, one that is too long, and an add that is refused because the keys of the account changed. `CAUSES` and `TOO_LONG_BY` (in
`msgreq_copy.py`, English and Spanish) are the one source of the texts; the English table in README.md is printed from them
(`python3 -B design/client/_nest/real_cause.py`). The claims the frames follow are in SEC-53 of `design/client/nest/NOTES.md`."""

from kit import F, IC, SP, LINE, T
from msgreq_copy import CAUSES, CAUSES_REUSED, CONTACT, TOO_LONG_BY
from new_messages import TODAY, me, stream
from screens import (ALICE, ALICE_ID, HELD_ALICE, avatar, btn, chip, day, desktop, empty_main, field, mac_composer, mac_header, modal, note, rows_of,
                     scrim, state_row, with_first_rows)

ENGLISH, SPANISH = 0, 1
TEXTS = {**CONTACT, **CAUSES_REUSED, **CAUSES}
SMALL_W, SMALL_H = 960, 640   # the smallest window of the app
EARLIER = ("Monday, 14 December 2026", "lunes, 14 de diciembre de 2026")
HELLO = "Hi Alice! It is Sam, from the Tuesday pottery class."
SAFETY = ("30517 88204 61973 02458", "77410 39562 14086 95723", "60139 48275 21794 05368")
TYPED, WRONG = "30517 88204 61973 02458 77410 39562 14086 9", "14086 95723 60139 48275 21794 05386"   # a long number scrolls in its field
LONG = ("Here is the whole recipe, with every note of my grandmother and all that I changed in it over the years. First the dough: flour, water, salt and time, and then more time than you "
        "think. Then the sauce, which nobody in this family makes in the same way. My uncle puts the butter in first and my mother puts it in last, and they have not agreed on it since "
        "the summer of 1998. I will write down both ways, so that you can choose. And at the end the lemons: three big ones, or four if they are small")


def said(line, more=None, glyph="clock", color="text/3", action=None):
    """What stands under an own message: the state, a second line of the app when there is one, and a button. The second line is never in the colour of the state."""
    words = F("Words", T(line, "label", color, w="fill"), T(more, "label", "text/2", w="fill") if more else None, d="v", w="fill", gap=2)
    return F("Delivery", F("State", F("Icon", IC(glyph, 13, color), pad=(2, 0, 0, 0)), words, w="fill", gap=8), action, d="v", w="fill", gap=6)


def small(frame):
    frame.update(w=SMALL_W, h=SMALL_H)
    return frame


def chat_frames(lang=ENGLISH):
    w = lambda key: TEXTS[key][lang]

    def page(name, *messages, row, composer=None, refusal=None):
        standing = F("Held note", note(w("shell-chat-held-note-text"), w("shell-chat-held-note-title"), "info"), d="v", w="fill", pad=(0, 16, 8, 16))
        end = composer or mac_composer(w("shell-chat-placeholder"))
        return with_first_rows(desktop(name, [mac_header("unverified", person=HELD_ALICE), LINE(), stream(*messages), standing, refusal, end], 0, mac=True, chats="held"), row)

    row = lambda words, glyph, text, time: state_row("Alice Martin", HELD_ALICE, words and w(words), glyph, preview=text, time=time, open=True, stacked=bool(words))
    again = lambda: btn(w("common-try-again"), "neutral", True, "retry")
    waits = lambda newest: said(w("shell-chat-waiting"), w("shell-chat-waiting-answer") if newest else None)
    sent = lambda: said(w("shell-chat-sent"), glyph="check")
    unconfirmed = lambda more, action=None: said(w("shell-chat-no-answer"), more, "alert", "orange", action)
    nobody = lambda more, action=None: said(w("shell-chat-no-answer"), more, "info", "text/3", action)
    below, twice = w("shell-chat-same-text-below"), w("shell-chat-partly-lost-more")

    def waiting(name):
        return page(name, day(TODAY[lang]), me("17:20", HELLO), me("17:21", "I got your username from Bruno.", sent()), me("17:24", "Are you free on Thursday?", waits(False)),
                    me("17:25", "I can bring the lemon pasta", waits(True)), row=row("shell-chats-waiting", "clock", "I can bring the lemon pasta", "17:25"))

    def unanswered(name):
        return page(name, day(EARLIER[lang]), me("17:20", HELLO, nobody(twice, again())), row=row("shell-chats-no-answer", "info", HELLO, "14 Dec"))

    def second(name):
        return page(name, day(EARLIER[lang]), me("17:20", HELLO, nobody(below)), day(TODAY[lang]), me("09:41", HELLO, waits(True)), row=row("shell-chats-waiting", "clock", HELLO, "09:41"))

    def left_unsent(name):
        """The message below was never sent, so it has no time: the one of its press is older than the messages over it."""
        left = F("Not sent", note(w("shell-chat-unsent-text"), w("shell-chat-send-not-sent-title"), "warn", "alert"),
                 F("Ways", again(), btn(w("shell-chat-unsent-delete"), "neutral", True), gap=8), d="v", w="fill", gap=8, pad=(4, 0, 0, 0))
        return page(name, day(EARLIER[lang]), me("17:20", HELLO, unconfirmed(below)), me("", HELLO, left),
                    row=state_row("Alice Martin", HELD_ALICE, w("shell-chats-unsent"), "alert", "danger", preview=HELLO, time="14 Dec", open=True, stacked=True))

    def too_long(name, count):
        text = TOO_LONG_BY[lang][0 if count == 1 else 1].replace("{ $count }", str(count))
        box = F("Composer", T(LONG, "body", w="fill"), F("Send", IC("send", 17, "text/on-brand"), w=36, h=36, r="radius/pill", fill="brand", main="center", cross="center"),
                w="fill", pad=(14, 8, 14, 16), gap=12, cross="max", r="radius/md", fill="bg/raised")
        return page(name, day(TODAY[lang]), me("17:20", HELLO, sent()), row=row(None, "check", HELLO, "17:20"),
                    refusal=F("Refusal", note(text, w("shell-chat-send-too-long-title"), "warn", "alert"), d="v", w="fill", pad=(0, 16, 8, 16)),
                    composer=F("Composer area", box, d="v", w="fill", pad=(0, 16, 16, 16)))

    return [waiting("Chat / waiting until this person answers"), small(waiting("Chat / waiting until this person answers, smallest window")),
            page("Chat / sent again, the older one points to it", day(EARLIER[lang]), me("17:20", HELLO, unconfirmed(below)), day(TODAY[lang]), me("09:41", HELLO, sent()),
                 row=row(None, "check", HELLO, "09:41")),
            left_unsent("Chat / not sent in an earlier run, below the same text"),
            unanswered("Chat / no confirmation so far, try again"), small(unanswered("Chat / no confirmation so far, smallest window")),
            second("Chat / no confirmation so far, sent again"), small(second("Chat / no confirmation so far, sent again, smallest window")),
            too_long("Chat / message too long, many characters", 12), too_long("Chat / message too long, one character", 1)]


def add_frames(lang=ENGLISH):
    w = lambda key: TEXTS[key][lang]
    keys = lambda: chip(w("shell-trust-chip-keys-changed"), "warn", "alert")
    compared = lambda: chip(w("requests-compared"))
    back = lambda: btn(w("common-back"), "ghost")
    danger = lambda title, text: note(w(text), w(title), "danger", "alert")

    def who(mark, username=False):
        words = [T(w("shell-add-way-username"), "label", "text/3"), T("alice", "body/strong")] if username else []
        return F("Who", avatar(40, **ALICE_PLAIN), F("Words", *words, T(ALICE_ID.split("#")[1], "code/small", "text/2"), mark, d="v", w="fill", gap=6), w="fill", gap=12, pad=(12, 14), r="radius/md", fill="bg/field")

    def dialog(name, *kids, foot, username=False):
        """The dialog that adds a contact, as wide as in the app. The question stands alone: the own card is only beside the search."""
        lead = None if username else T(w("shell-add-card-for"), "support", "text/2", w="fill")
        return desktop(name, [empty_main()], 0, mac=True, chats="none",
                       overlay=scrim(modal("Add a contact", F("Add", lead, *kids, d="v", w="fill", gap=14), w=880, title=w("shell-add-title"), foot=foot)))

    def comparing(name, typed=TYPED, state="focus", refusal=None):
        number = F("Safety number", *[T(row, "code") for row in SAFETY], d="v", gap=6, pad=(12, 14), r="radius/md", fill="bg/field")
        where = note(w("shell-trust-where-text"), w("shell-trust-where-title"))
        form = [T(w("shell-trust-compare-title"), "body/strong", w="fill"), T(w("shell-add-compare-intro"), "support", "text/2", w="fill"),
                F("Number", T(w("shell-trust-your-screen"), "label", "text/3"), number, d="v", gap=6), where,
                field(w("shell-trust-number-field"), typed, state, w("shell-trust-number-help")), refusal,
                F("Compare actions", btn(w("shell-trust-compare")), btn(w("shell-trust-not-now"), "ghost"), w="fill", gap=10)]
        return dialog(name, who(keys()), F("Compare", *form, d="v", w="fill", gap=10), foot=[back(), SP()])

    refused = lambda: danger("shell-add-unclassified-title", "shell-add-keys-first-text")
    compare = lambda: btn(w("shell-chat-compare-number"))
    return [dialog("Contacts / add refused, keys changed", who(keys()), refused(), foot=[back(), SP(), compare()]),
            dialog("Contacts / add refused, keys changed, from a search", who(keys(), True), note(w("shell-name-ask"), w("shell-add-not-unique-title"), "info"), refused(), foot=[back(), SP(), compare()], username=True),
            comparing("Contacts / add refused, compare the number"),
            comparing("Contacts / add refused, the numbers do not match", WRONG, "error", danger("shell-trust-mismatch-title", "shell-add-compare-mismatch-text")),
            comparing("Contacts / add refused, the account changed meanwhile", "", "empty", note(w("shell-add-compare-changed-text"), w("shell-add-compare-changed-title"), "warn", "alert")),
            dialog("Contacts / the numbers match, not added yet", who(compared()), note(w("shell-add-compare-matched")), foot=[back(), SP(), btn(w("shell-add-add-card"))])]


ALICE_PLAIN = dict(ALICE, img=None)   # before the add no profile is fetched, so there is no picture


def spanish_screens():
    """The same frames in Spanish, to check that the longer words fit. Not kept in the Nest file."""
    out = rows_of(chat_frames(SPANISH), add_frames(SPANISH))
    for frame in out:
        frame["name"] += ", Spanish"
    return out


if __name__ == "__main__":
    print("| Message | English |\n| --- | --- |")
    for key, (text, _spanish) in CAUSES.items():
        print(f"| `{key}` | {text} |")
