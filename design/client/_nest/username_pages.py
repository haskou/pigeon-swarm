# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The account page, the form of the profile and the page of the own username, in English and Spanish. The claims the
screens follow are in SEC-62 of `design/client/nest/NOTES.md`.

There is one network, and a username is on the node it was sent to: the texts say "your node" or "people". The full
username is the text of the library; the app joins nothing. While it is not known, only the name shows."""

from flows import ACCOUNT, body, card, card_top, code_box, done_mark, over, progress, radio
from kit import F, SP, T
from msgreq_copy import SECURITY_REUSED, USERNAME, USERNAME_HOURS, USERNAME_REUSED
from screens import ME, btn, chip, field, foot, modal, note, rows_of
from security_pages import ENGLISH, SPANISH, shell
from states import FULL_HANDLE, edit_top

TEXTS = {**SECURITY_REUSED, **USERNAME_REUSED, **USERNAME}
CHIPS = {"by-name": ("shell-account-handle-by-name", "ok"), "full-only": ("shell-account-handle-full-only", "line"), "withdrawn": ("shell-account-handle-withdrawn", "line"),
         "none": ("shell-account-handle-none", "line"), "waiting": ("username-chip-waiting", "line", "clock")}
CHOICES = {"not-published": ("first-run-names-radio-not-published-title", "first-run-names-radio-not-published-text"),
           "full-only": ("first-run-names-radio-full-username-title", "first-run-names-radio-full-username-text"), "by-name": ("first-run-names-radio-by-name-title", "username-by-name-text")}
LIMITS = {"profile-display-name-limit-help": "128", "profile-bio-limit-help": "190"}   # the numbers come from the library
OLD, NEW, HEIGHT = "sam", "samuel", 1120
PERSON, BIO = "Sam Rivera", "Coffee, long walks, slow replies."


def t(key, lang, value=None):
    text = TEXTS[key][lang]
    return text.replace("{ $name }", value).replace("{ $count }", value) if value else text


def state_chip(state, lang):
    key, *look = CHIPS[state]
    return F("State", chip(t(key, lang), *look))


def held(state, lang):
    """The username this device holds. A username that is not published has no full form, so only the name shows."""
    if state in ("none", "withdrawn"):
        return [T(OLD, "body/strong") if state == "withdrawn" else None, state_chip(state, lang)]
    return [code_box(t("username-full-label", lang), FULL_HANDLE), state_chip(state, lang)]


def account(name, lang, state="by-name", *news):
    w = lambda key: t(key, lang)
    open_page = btn(w("shell-home-publish-username" if state == "none" else "profile-username-change"), "neutral", True)
    return shell(name, lang, T(w("history-settings-menu-account"), "title", w="fill"),
                 F("Profile", card_top(ME, 600, 200, 96, ring="bg/chat"), F("Who", T(PERSON, "heading", w="fill"), btn(w("profile-edit"), "neutral"), w="fill", gap=16, cross="center"), d="v", w="fill", gap=14),
                 body(BIO), *news, card(w("shell-account-handle-label"), *held(state, lang), F("Do", open_page)),
                 code_box(w("first-run-ready-number-label"), ACCOUNT, w("first-run-ready-number-help")), active="My account", height=1000)


def edit_profile(name, lang, *notes):
    w = lambda key: t(key, lang)
    limit = lambda key: t(key, lang, LIMITS[key])
    row = F("Username", F("Words", T(w("shell-account-handle-label"), "support/strong", "text/2"), T(OLD, "body/strong"), state_chip("by-name", lang), d="v", gap=4, w="fill"), btn(w("profile-username-change"), "neutral", True),
            w="fill", pad=(12, 14), gap=12, cross="center", r="radius/sm", fill="bg/field")
    pictures = edit_top(words=[w("profile-" + what) for what in ("banner-change", "picture-change", "picture-remove")])
    if lang != ENGLISH:
        pictures["kids"][-2]["at"] = (600 - 160, 14)
    return shell(name, lang, T(w("profile-edit-title"), "title", w="fill"), body(w("profile-edit-intro")), *notes, pictures,
                 field(w("first-run-names-display-name-label"), PERSON, "filled", limit("profile-display-name-limit-help")), field(w("profile-bio-label"), BIO, "filled", limit("profile-bio-limit-help")), row,
                 foot(btn(w("profile-cancel"), "ghost"), btn(w("profile-save"))), active="My account", height=1000)


def page(name, lang, *news, value=OLD, state="filled", help_text=None, shows="by-name", picked="by-name", busy=False, off=False, overlay=None, name_held=OLD):
    """`shows`: what this device holds now, or None when a fault left it not known: then no chip is drawn. With nothing published there are two choices and
    none is picked, so nothing is published by default."""
    w = lambda key: t(key, lang)
    first = shows in ("none", "withdrawn")
    choices = F("Who", T(w("first-run-names-find-title"), "name", w="fill"), *[radio(w(title), w(text), key == picked) for key, (title, text) in CHOICES.items() if not (first and key == "not-published")], d="v", w="fill", gap=8)
    now = card(w("shell-account-handle-label"), *held(shows, lang)) if first else card(w("username-full-label"), F("Value", T(FULL_HANDLE.replace(OLD, name_held, 1), "code"), w="fill", h=46, pad=(0, 14), cross="center", r="radius/sm", fill="bg/field", stroke="border/soft"),
                                                                                             state_chip(shows, lang) if shows else None, T(w("username-full-text"), "support", "text/3", w="fill"))
    typed = field(w("shell-account-handle-label"), value or w("shell-account-handle-label"), "disabled" if busy else state, w(help_text or "first-run-names-username-help"))
    if not value:
        typed = {**typed, "over": {"Value": {"fill": "text/3"}}}
    save = btn(w("username-publish" if first else "username-save"), state="disabled" if busy or off else None)
    if overlay:
        overlay = over(overlay)
        overlay["h"] = HEIGHT
    return shell(name, lang, T(w("username-title"), "title", w="fill"), body(w("username-intro")), *news, now, typed, choices, T(w("username-rule"), "support", "text/2", w="fill"),
                 foot(btn(w("profile-cancel"), "ghost"), save), active="My account", overlay=overlay, height=HEIGHT)


def helps(name, lang):
    """The rule that a typed name breaks is said under the field. One text for each rule."""
    rows = (("sa", "too-short"), ("samuel.rivera.taller.barro", "too-long"), ("sam rivera", "character"), ("7sam", "first-letter"), ("sam_", "ends"), ("sam..rivera", "separators"), ("sam@example.org", "email"),
            ("sam5550123", "phone"), ("admin", "reserved"))
    fields = [field(t("shell-account-handle-label", lang), typed, "error", t(f"username-{key}-help", lang), w=640) for typed, key in rows]
    return F(name, T(t("username-title", lang), "title", w="fill"), *fields, d="v", w=720, gap=18, pad=(32, 40), fill="bg/chat")


def ended(name, lang, title, *texts, shows="by-name", value=OLD, picked="by-name"):
    """An end that was confirmed. The page behind already shows the new state."""
    said = modal("Done dialog", F("Done", done_mark(), w="fill", main="center"), *[body(text) for text in texts], title=title, foot=[SP(), btn(t("first-run-names-done", lang))])
    return page(name, lang, shows=shows, value=value, picked=picked, overlay=said, name_held=value)


def refused(name, lang, what, kind, *buttons, value=None, shows="none", typed=OLD):
    """The answer of the node. A change of the name that is refused after the old name was withdrawn is `PF-09g`. The title does not say that nothing was published, because part of a change may be:
    a full list for the name leaves the full username published, so `PF-09` shows that state behind the answer."""
    w = lambda key, val=None: t(key, lang, val)
    close = btn(w("common-close"), "neutral")
    said = modal("Refused dialog", note(w(f"username-{what}-text", value), w(f"username-{what}-title"), kind), title=w("username-refused-title"), foot=[SP(), *(buttons or (close, btn(w("common-try-again"))))])
    return page(name, lang, value=typed, shows=shows, overlay=said)


def question(name, lang, what, confirm, stay, title, text, **behind):
    w = lambda key: t(key, lang)
    return page(name, lang, overlay=modal("Confirm dialog", body(text), T(w(f"username-{what}-note"), "support", "text/2", w="fill"), title=title,
                                          foot=[btn(w(stay), state="focus"), btn(w(f"username-{what}-confirm"), confirm), SP()]), **behind)


def lines(lang=ENGLISH):
    w = lambda key, value=None: t(key, lang, value)
    say = lambda what, kind="info", text=None: note(text or w(f"username-{what}-text"), w(f"username-{what}-title"), kind)
    keep = w("username-keep-text")
    mine = [account("PF-01 Settings / my account", lang), account("PF-01b Settings / my account, a change that is not confirmed", lang, "by-name", note(w("profile-not-confirmed-text"), w("profile-not-confirmed-title"), "warn")),
            account("PF-01c Settings / my account, no username", lang, "none"), edit_profile("PF-06 Settings / edit your profile", lang)]
    own = [page("PF-07 Your username", lang), page("PF-08 Your username / nothing is published", lang, shows="none", value="", state="empty", picked=None, off=True), helps("PF-07b Your username / every help text", lang),
           page("PF-07c Your username / a name that is not allowed", lang, value="admin", state="error", help_text="username-reserved-help"),
           page("PF-07e Your username / changed too recently", lang, say("too-soon", "warn", USERNAME_HOURS[lang]), value=NEW),
           shell("PF-07f Your username / it is read", lang, T(w("username-title"), "title", w="fill"), body(w("username-loading")), active="My account"),
           shell("PF-07g Your username / it could not be read", lang, T(w("username-title"), "title", w="fill"), note(w("first-run-names-not-saved-text"), w("username-not-read-title"), "warn"),
                 F("Do", btn(w("common-try-again"), "neutral")), active="My account")]
    ask = [question("PF-10 Your username / stop publishing?", lang, "withdraw", "danger", "username-withdraw-keep", w("username-withdraw-title", OLD), w("username-withdraw-text"), picked="not-published"),
           question("PF-10b Your username / change it?", lang, "rename", "neutral", "profile-cancel", w("username-rename-title", NEW), w("username-rename-text", OLD), value=NEW)]
    sent = [page("PF-08b Your username / the change is sent", lang, say("sending"), progress(), value=NEW, busy=True),
            ended("PF-08c Your username / published by name", lang, w("username-published-title"), w("username-published-by-name-text", OLD), keep),
            ended("PF-08d Your username / published, full username only", lang, w("username-published-title"), w("username-published-full-text"), keep, shows="full-only", picked="full-only"),
            ended("PF-08e Your username / changed", lang, w("username-renamed-title", NEW), w("username-renamed-text"), keep, value=NEW),
            ended("PF-08f Your username / no longer published", lang, w("username-withdrawn-title"), w("first-run-names-radio-not-published-text"), shows="withdrawn", picked=None)]
    waits = [page("PF-08g Your username / the node has not confirmed it", lang, say("waiting"), shows="waiting"), page("PF-08h Your username / the renewal is due", lang, say("renewing"), shows="waiting"),
             page("PF-08i Your username / the renewal was refused", lang, say("renew-refused", "warn"), shows="full-only", picked="full-only")]
    another = btn(w("username-choose-another"))
    answers = [refused("PF-09 Your username / no room for this name", lang, "key-full", "danger", btn(w("first-run-names-radio-full-username-title"), "neutral"), another, value=OLD, shows="full-only"),
               refused("PF-09b Your username / no room for another change", lang, "account-cap", "danger", btn(w("common-close"), "neutral")), refused("PF-09c Your username / the node is full", lang, "network-full", "warn"),
               refused("PF-09d Your username / limit of accounts", lang, "node-limit", "danger"), refused("PF-09e Your username / not accepted", lang, "not-accepted", "danger"),
               refused("PF-09f Your username / a newer version", lang, "newer-held", "warn"),
               refused("PF-09g Your username / the change stopped halfway", lang, "rename-stopped", "danger", btn(w("username-take-back", OLD), "neutral"), another, value=OLD, shows="withdrawn", typed=NEW)]
    faults = [page("PF-11 Your username / nothing to change", lang, say("none", "warn"), shows="none", picked=None, value=NEW, off=True), page("PF-11b Your username / this device could not keep it", lang, say("store", "danger"), value=NEW, shows=None),
              page("PF-11c Your username / unknown fault", lang, say("unclassified", "warn"), value=NEW, shows=None), page("PF-11d Your username / node not reached", lang, note(w("shell-notice-transport-text"), w("shell-notice-transport-title"), "warn"), value=NEW)]
    return mine, own, ask + sent, waits, answers, faults


def all_screens():
    """The picture that is too large is a later design: choosing a picture is not built, so its text has no message and no Spanish."""
    first, *rest = lines()
    too_big = edit_profile("PF-06b Settings / picture too large", ENGLISH, note("The picture is still too large after Pigeon Swarm made it smaller. Choose a smaller picture. Your current picture stays.", "This picture could not be used", "danger"))
    return rows_of([*first, too_big], *rest, pitch=1260)


def spanish_screens():
    return rows_of(*lines(SPANISH), pitch=1260)
