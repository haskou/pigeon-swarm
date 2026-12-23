# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""A new password for this device, in English and Spanish. The security claims the screens follow are SEC-43 and SEC-46
in `design/client/nest/NOTES.md`.

A change has three ends: it was done, it changed nothing, or it is not confirmed. "Not changed" is said only when the
library says so. Every submit empties the three fields, also a refused one and one that was never sent."""

from components import LOGO
from flows import body, done_mark, progress
from kit import F, IC, IMG, LINE, SP, T
from msgreq_copy import NOTICES, PASSWORD, PASSWORD_MEMORY, PASSWORD_REUSED
from notices import chat
from screens import btn, field, foot, gate, note, rows_of
from security_pages import ENGLISH, SPANISH, TEXTS, overview, shell

TEXTS = {**TEXTS, **NOTICES, **PASSWORD, **PASSWORD_REUSED}
FIELDS = ("password-current", "password-new", "password-repeat")


def t(key, lang, count=None):
    return TEXTS[key][lang].replace("{ $count }", str(count))


def form(name, lang, *news, typed=False, wrong=None, again="password-title"):
    """`wrong`: the field with the fault and the sentence under it. The way to the page for a compromised account is a form of its own, below the
    password form, so it carries no password."""
    w = lambda key: t(key, lang)
    def one(key):
        if wrong and wrong[0] == key:
            return {**field(w(key), w(key), "error", wrong[1], reveal=w("common-show")), "over": {"Value": {"fill": "text/3"}}}
        help_text = w("first-run-protect-password-help") if key == "password-new" and not (news or wrong) else None
        if key == FIELDS[0] and not typed and not wrong:   # the first field has the focus, also after a notice
            return {**field(w(key), w(key), "focus", reveal=w("common-show")), "over": {"Value": {"fill": "text/3"}}}
        return field(w(key), "•" * 17 if typed else w(key), "filled" if typed else "empty", help_text, reveal=w("common-show"))
    cleared = [T(w("password-cleared"), "support", "text/2", w="fill")] if news or wrong else []
    return shell(name, lang, T(w("password-title"), "title", w="fill"), *(news or [body(w("password-body"))]), *[one(key) for key in FIELDS], *cleared,
                 foot(btn(w("common-back"), "ghost"), btn(w(again), state=None if typed else "disabled")), LINE(), F("Compromised", btn(w("password-compromised-open"), "link", True)))


def unsure(lang):
    return note(t("password-unsure-text", lang), t("password-unsure-title", lang), "warn")


def compromised(name, lang):
    """The first three texts say when a new password helps and when it does not. The rest is the guide for an exposed seed, from the same messages."""
    w = lambda key: t(key, lang)
    part = lambda what: F(what, T(w(f"notices-help-{what}-title"), "name", w="fill"), body(w(f"notices-help-{what}-text")), d="v", w="fill", gap=6)
    return shell(name, lang, T(w("password-compromised-title"), "title", w="fill"), *[body(w(f"password-compromised-{what}")) for what in ("copied", "keys", "seen")], LINE(),
                 part("new"), part("how"), part("old"), foot(btn(w("common-back"), "neutral"), SP()))


def over_the_chats(name, lang):
    """The change ended without an answer while the person was in the chats. "Done" closes the notice; the line on the unlock stays."""
    window = chat()
    main = next(kid for kid in window["kids"] if kid and kid.get("name") == "Main")
    main["kids"].insert(0, F("Notice", unsure(lang), btn(t("first-run-names-done", lang), "neutral"), w="fill", pad=(12, 20), gap=12, cross="center"))
    window["name"] = name
    return window


def unlock(name, lang, wrong=False):
    """After a lock while a change was running or was not confirmed. The line stays through wrong tries, until an unlock succeeds."""
    w = lambda key: t(key, lang)
    words = F("Words", T(w("password-unsure-title"), "support/strong", w="fill"), T(w("password-unsure-text"), "support", "text/2", w="fill"), d="v", w="fill", gap=2)
    label = w("first-run-unlock-password-label")
    secret = {**field(label, label, "error", w("first-run-unlock-wrong-password")), "over": {"Value": {"fill": "text/3"}}} if wrong else field(label, "•" * 13, "focus")
    return gate(name, F("Hero", IMG(LOGO, 72, 72, name="Logo", mode="fit"), w="fill", main="center"), T(w("first-run-unlock-title"), "title", w="fill", align="center"),
                F("Lock note", IC("alert", 17, "orange"), words, w="fill", pad=(12, 14), gap=10, r="radius/sm", fill="orange/bg"), secret,
                btn(w("first-run-unlock-unlock"), w="fill", state="disabled" if wrong else None),
                F("Restore", T(w("first-run-unlock-forgot"), "support", "text/3", w="fill", align="center"), btn(w("first-run-unlock-restore"), "ghost", w="fill"), d="v", w="fill", gap=6), w=460)


def lines(lang=ENGLISH):
    w = lambda key, count=None: t(key, lang, count)
    refusal = lambda key, text="-text", said=None: note(said or w(key + text), w(key + "-title"), "warn")
    title = T(w("password-title"), "title", w="fill")
    asking = [form("CP-01 Settings / change password", lang), form("CP-01b Settings / change password, filled in", lang, typed=True),
              form("CP-08 Settings / change password, new passwords differ", lang, wrong=("password-repeat", w("first-run-protect-mismatch-help"))),
              form("CP-08b Settings / change password, too short", lang, wrong=("password-new", w("first-run-protect-password-short-help"))),
              form("CP-08c Settings / change password, a character that may not work", lang, wrong=("password-new", w("first-run-protect-character-help", 11))),
              form("CP-08d Settings / change password, a space at an end", lang, refusal("first-run-protect-edge-space"))]
    refused = [form("CP-07 Settings / change password, current password did not unlock", lang, wrong=("password-current", w("first-run-unlock-wrong-password"))),
               form("CP-07b Settings / change password, not enough free memory", lang, refusal("first-run-unlock-memory", said=PASSWORD_MEMORY[lang]), again="first-run-unlock-retry"),
               form("CP-07c Settings / change password, key store unavailable", lang, refusal("first-run-unlock-temporary"), again="common-try-again"),
               form("CP-07d Settings / change password, no memory was given", lang, refusal("first-run-unlock-alloc-failed"), again="common-try-again"),
               form("CP-07e Settings / change password, unexpected result", lang, refusal("first-run-unlock-adapter-fault"), again="common-try-again"),
               form("CP-07f Settings / change password, device key unavailable", lang, refusal("first-run-unlock-lost", "-notice-text"), again="common-try-again"),
               form("CP-07g Settings / change password, nothing was changed", lang, refusal("password-not-changed"), again="common-try-again")]
    ends = [shell("CP-13 Settings / changing the password", lang, T(w("password-busy-title"), "title", w="fill"), body(w("first-run-unlock-unlocking-body")), progress(),
                  note(w("password-busy-text")), foot(btn(w("common-back"), "ghost"), SP())),
            overview("CP-13b Settings / security, while the password is changed", "system", lang, password=T(w("password-busy-card"), "support/strong", w="fill")),
            shell("CP-06 Settings / password changed", lang, done_mark(), T(w("password-done-title"), "title", w="fill"), body(w("password-done-text")), body(w("password-done-old-copy")),
                  foot(SP(), btn(w("first-run-names-done")))),
            shell("CP-14 Settings / the change is not confirmed", lang, title, unsure(lang), foot(SP(), btn(w("first-run-names-done")))),
            shell("CP-14b Settings / the change is not confirmed, account closed", lang, title, note(w("shell-notice-start-again-text"), w("shell-notice-closed-title"), "danger"), unsure(lang)),
            over_the_chats("CP-14c Chats / the change is not confirmed", lang)]
    after = [unlock("CP-16 Unlock / the password may have changed", lang), unlock("CP-16b Unlock / the password may have changed, wrong try", lang, wrong=True),
             compromised("CP-15 Settings / if you think your account was compromised", lang)]
    return asking, refused, ends, after


def all_screens():
    return rows_of(*lines(), pitch=1300)


def spanish_screens():
    return rows_of(*lines(SPANISH), pitch=1300)
