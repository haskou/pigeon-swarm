# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The page "Security and recovery" and the check of the paper copy, in English and Spanish. The security claims the
screens follow are SEC-48 to SEC-51 in `design/client/nest/NOTES.md`.

Every answer empties the secret field. "Check" is off while the field is empty: the form is invalid then, so nothing
has to read the field."""

import flows
from flows import ACCOUNT, METHOD, SEED_TEXT, area, body, card, code_box, done_mark, masked
from kit import F, SP, T
from msgreq_copy import PASSWORD, SECURITY, SECURITY_REUSED
from screens import btn, chip, foot, note, rows_of

ENGLISH, SPANISH = 0, 1
TEXTS = {**SECURITY, **SECURITY_REUSED, **PASSWORD}


def t(key, lang, **values):
    text = TEXTS[key][lang]
    for name, value in values.items():
        text = text.replace("{ $" + name + " }", value)
    return text


def shell(name, lang, *kids, active="Security and recovery", **kw):
    """The settings window with its menu in the language of the page."""
    page = flows.shell(name, active, *kids, **kw)
    if lang != ENGLISH:
        words = dict(SECURITY_REUSED.values())
        words["‹ Back to chats"] = "‹ " + words["Back to chats"]
        def walk(node):
            if node.get("t") == "text":
                node["text"] = words.get(node["text"], node["text"])
            if "Label" in node.get("props", {}):
                node["props"]["Label"] = words.get(node["props"]["Label"], node["props"]["Label"])
            for kid in node.get("kids") or []:
                walk(kid)
        walk(page)
    return page


LEVELS = {   # the chip, its kind and its sign
    "hardware": ("first-run-protect-level-hardware", "ok", "shield"), "system": ("first-run-ready-tier-system-login", "line", "lock"),
    "password": ("first-run-ready-tier-password-only", "warn", "alert"), "unknown": ("first-run-ready-tier-unrecognised", "warn", "alert")}
# A device with no password is a later design: the app has no such device, so these texts have no message and no Spanish.
NO_PASSWORD = {"chip": "Hardware key, no password", "password": f"No password is set. You confirm with {METHOD} each time you open Pigeon Swarm.",
               "title": "Your data can only be opened on this computer", "text": "If its security chip is reset, or your data moves to another computer, you will need your recovery seed.",
               "who": f"Anyone using this computer while you are signed in to it, and any app running on your account, can start the {METHOD} request."}


def overview(name, level, lang=ENGLISH, number=True, password=None):
    """`password`: what the card Password shows in the place of its button. The level is the verified protection of the open profile. A level that is not known is said, never guessed."""
    w = lambda key: t(key, lang)
    small = lambda key: body(w(key), style="support")
    button = lambda key: F("Do", btn(w(key), "neutral", True))
    none = level == "no password"
    label, kind, sign = (None, "ok", "shield") if none else LEVELS[level]
    protect = [note(NO_PASSWORD["text"], NO_PASSWORD["title"], "warn"), body(NO_PASSWORD["who"], style="support")] if none else {"hardware": [small("security-hardware-text")], "password": [small("security-password-only-text")], "unknown": [small("security-unknown-text")],
               "system": [note(w("first-run-notice-system-login-text"), w("first-run-notice-system-login-title")), small("security-system-login-text")]}[level]
    asks = {"password": "first-run-notice-password-only-banner", "unknown": "first-run-notice-unknown-protection-banner"}.get(level)
    banner = note(w(f"{asks}-text"), w(f"{asks}-title"), "warn", w="fill") if asks else None
    # The way to the page for a compromised account. The app has no level without a password.
    way_out = [] if none else [button("password-compromised-open")]
    account = [T(w("security-account-number"), "support", "text/2"), T(ACCOUNT, "code/small")] if number else [T(w("shell-account-number-missing"), "support", "text/2", w="fill")]
    return shell(name, lang, T(w("history-settings-menu-security"), "title", w="fill"), body(w("security-intro")),
                 card(w("first-run-unlock-password-label"), *([body(NO_PASSWORD["password"], style="support")] if none else [small("security-password-text"), password or button("security-password-change")])),
                 card(w("security-protection-title"), F("Level", chip(NO_PASSWORD["chip"] if none else w(label), kind, sign)), *protect, small("security-capture")),
                 card(w("security-seed-title"), small("security-seed-once"), small("security-seed-paper"),
                      F("Row", *account, *([SP()] if number else []), btn(w("security-check-open"), "neutral", True), w="fill", gap=10, cross="center")),
                 card(w("history-settings-menu-devices"), small("security-devices-text"), button("security-devices-open")),
                 card(w("security-exposed-title"), small("security-exposed-text"), *way_out), height=1160, banner=banner)


def paper(name, lang, *news, typed=False, busy=False):
    """One secret field for the whole seed. It is empty again after every answer."""
    w = lambda key: t(key, lang)
    secret = area(w("security-check-label"), masked(SEED_TEXT) if typed else w("security-check-placeholder"), state="default" if busy else "focus", reveal=w("common-show"))
    check = btn(w("security-check-busy"), state="disabled") if busy else btn(w("first-run-check-check"), state=None if typed else "disabled")
    return shell(name, lang, T(w("security-check-title"), "title", w="fill"), *news, body(w("security-check-body")), secret, foot(btn(w("common-back"), "ghost"), check))


def right(name, lang, *kids):
    w = lambda key: t(key, lang)
    return shell(name, lang, done_mark(), T(w("security-check-right-title"), "title", w="fill"), *kids, foot(SP(), btn(w("first-run-names-done"))))


def lines(lang=ENGLISH):
    w = lambda key, **values: t(key, lang, **values)
    pages = [overview("SR-01 Settings / security and recovery", "hardware", lang), overview("SR-03 Settings / security, system login", "system", lang),
             overview("SR-04 Settings / security, password only", "password", lang), overview("SR-04b Settings / security, protection level not known", "unknown", lang),
             overview("SR-04c Settings / security, no account number held", "system", lang, number=False)]
    if lang == ENGLISH:
        pages.insert(1, overview("SR-02 Settings / security, hardware key, no password, a later design", "no password"))
    typing = [paper("SR-05 Settings / check my paper copy, empty", lang), paper("SR-06 Settings / check my paper copy", lang, typed=True), paper("SR-06b Settings / checking the paper copy", lang, typed=True, busy=True)]
    answers = [right("SR-08 Settings / paper copy, the seed is right", lang, body(w("security-check-right-text")), code_box(w("security-account-number"), ACCOUNT)),
               right("SR-08b Settings / paper copy, the seed is right, no number held", lang, body(w("security-check-right-no-number"))),
               paper("SR-09 Settings / paper copy, another seed", lang, note(w("security-check-other-text"), w("security-check-other-title"), "danger"))]
    not_compared = [paper("SR-07 Settings / paper copy, not a seed", lang, note(w("security-check-no-seed"), kind="danger")),
                    paper("SR-07b Settings / paper copy, one check letter does not fit", lang, note(w("security-check-group", groups="7"), kind="danger")),
                    paper("SR-07c Settings / paper copy, several check letters do not fit", lang, note(w("security-check-groups", groups="3, 7, 12"), kind="danger")),
                    paper("SR-07d Settings / paper copy, not checked", lang, note(w("security-check-not-run-text"), w("security-check-not-run-title"), "warn"))]
    return pages, typing + answers, not_compared


def all_screens():
    return rows_of(*lines(), pitch=1300)


def spanish_screens():
    return rows_of(*lines(SPANISH), pitch=1300)
