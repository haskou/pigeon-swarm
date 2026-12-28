# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""An own message that is paused because the keys of the contact changed. `PAUSED` (in `msgreq_copy.py`, English and Spanish) is the one
source of the texts; the English table in README.md is printed from it (`python3 -B design/client/_nest/paused.py`). The claims the frames follow are in
SEC-67 of `design/client/nest/NOTES.md`."""

from delete_waiting import under
from kit import F, IC, LINE, T, X
from msgreq_copy import CAUSES_REUSED, MESSAGE_STATES, PAUSED
from new_messages import TODAY, alice, me, stream
from screens import ALICE, BRUNO_PIC, CHEN, DANA, compare_button, day, desktop, empty_main, mac_composer, mac_header, note, rows_of, state_row, with_first_rows

ENGLISH, SPANISH = 0, 1
TEXTS = {**CAUSES_REUSED, **PAUSED, **MESSAGE_STATES}


def newest(line, cause):
    """The line under the newest paused message of a chat: orange, with what to do. Every older one has only `under(line, "clock")`."""
    return F("Delivery: paused", IC("alert", 14, "orange"), F("Words", T(line, "label", "orange"), T(cause, "label", "text/2"), d="v", gap=2), gap=8, cross="center")


def frames(lang=ENGLISH):
    w = lambda key: TEXTS[key][lang]
    first = [day(TODAY[lang]), alice("17:40", "Are we still on for six?"), me("17:50", "Yes, six is good")]
    older = lambda time, text: me(time, text, under(w("shell-chat-paused"), "clock"))
    title, compare = w("shell-trust-keys-changed-title"), w("shell-chat-compare-number")

    def page(name, messages, *end, state):
        row = state_row("Alice Martin", ALICE, w(state), "alert", "orange", preview="See you there", time="17:56", open=True, stacked=state != "shell-chats-paused")
        return with_first_rows(desktop(name, [mac_header("warn"), LINE(), stream(*first, *messages), *end], 0, mac=True, chats="all"), row)

    bar = X("Hold bar", {"Title": title, "Text": w("shell-trust-hold-bar-text")}, w="fill", nested={"Action": {"Label": compare}})
    verified = page("Chat / paused messages, verified contact",
                    [older("17:52", "I can bring the dessert"), older("17:55", "Is the table by the window free?"),
                     me("17:56", "See you there", newest(w("shell-chat-paused"), w("shell-chat-send-paused-text")))],
                    F("Hold", bar, d="v", w="fill", pad=(0, 16, 16, 16)), state="shell-chats-paused")
    warning = F("Warning", note(w("shell-trust-keys-changed-not-verified-text"), title, "warn", "alert"), compare_button(compare), d="v", w="fill", gap=8, pad=(0, 16, 8, 16))
    not_verified = page("Chat / paused messages, contact not verified",
                        [older("17:52", "I can bring the dessert"), me("17:56", "See you there", newest(w("shell-chat-partly-paused"), w("shell-chat-send-paused-text")))],
                        warning, mac_composer(), state="shell-chats-partly-paused")
    listed = with_first_rows(desktop("Chat / paused messages, in the list of chats", [empty_main()], 0, mac=True, chats="all", open_alice=False),
                             state_row("Alice Martin", ALICE, w("shell-chats-paused"), "alert", "orange", preview="See you there", time="17:56"),
                             state_row("Bruno", BRUNO_PIC, w("shell-chats-partly-paused"), "alert", "orange", preview="Thanks, see you there", time="17:40", stacked=True),
                             state_row("Chen Wei", CHEN, w("shell-chats-waiting"), "clock", preview="Got it, thank you", time="16:12", stacked=True),
                             state_row("Dana", DANA, w("shell-chats-no-answer"), "alert", "orange", preview="Talk soon", time="15:30", stacked=True))
    return [verified, not_verified, listed]


def spanish_screens():
    """The same frames in Spanish, to check that the longer words fit. Not kept in the Nest file."""
    out = rows_of(frames(SPANISH))
    for frame in out:
        frame["name"] += ", Spanish"
    return out


if __name__ == "__main__":
    print("| Message | English |\n| --- | --- |")
    for key, (text, _spanish) in PAUSED.items():
        print(f"| `{key}` | {text} |")
