# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The restore next to an account that is already in the profile folder, in English and Spanish. The claims are in SEC-17
and SEC-19 of `design/client/nest/NOTES.md`.

The app does not restore over data and moves nothing. The screen gives the line that starts the app with a new folder.
It asks for no seed, no node and no password. The line is a constant with an example path: it takes no value and never
holds a path of this computer, so no name of a folder can become part of a command."""

from flows import body, bullets
from kit import F, SP, T
from msgreq_copy import RESTORE_FOLDER, SECURITY_REUSED
from screens import btn, gate, note, rows_of
from security_pages import ENGLISH, SPANISH

TEXTS = {**SECURITY_REUSED, **RESTORE_FOLDER}


def new_folder(name, system, lang):
    """`system`: "linux" or "macos", the one the app runs on. Back is the only button and has the focus."""
    w = lambda key: TEXTS[key][lang]
    part = lambda what: w("first-run-restore-folder-" + what)
    line = F("Line", T(part("line-" + system), "code/small", w="fill"), w="fill", pad=(12, 14), r="radius/sm", fill="bg/field", stroke="border/field")
    return gate(name, T(part("title"), "title", w="fill"), body(part("text")), line, bullets(part("path"), part("then"), part("double-click-" + system), part("nothing")),
                note(part("keep"), kind="warn"), F("Actions", btn(w("common-back"), state="focus"), SP(), w="fill", clip=False), w=640)


def lines(lang=ENGLISH):
    return [[new_folder("UL-22 Restore / in a new profile folder", "linux", lang), new_folder("UL-22b Restore / in a new profile folder, on a Mac", "macos", lang)]]


def all_screens():
    return rows_of(*lines(), pitch=1020)


def spanish_screens():
    return rows_of(*lines(SPANISH), pitch=1020)
