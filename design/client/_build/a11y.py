# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""How a screen reader speaks the sensitive groups (PS-223, producer decision on Q3b).

Rules: characters one by one with a pause between groups; the confusable pairs are
named (0 = "zero", o = "letter o", 1 = "one", l = "letter l"); the label is read
only when the cell has focus and is never a live region; cells are marked sensitive.
"""

_DIGITS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
_CONFUSABLE_LETTERS = {"o": "letter o", "l": "letter l"}


def spell(characters):
    words = []
    for ch in characters:
        if ch.isdigit():
            words.append(_DIGITS[int(ch)])
        elif ch.lower() in _CONFUSABLE_LETTERS:
            words.append(_CONFUSABLE_LETTERS[ch.lower()])
        else:
            words.append(ch.lower())
    return ", ".join(words)


def spell_digits(digits):
    return ", ".join(_DIGITS[int(ch)] for ch in digits)
