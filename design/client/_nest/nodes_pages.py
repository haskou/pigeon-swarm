# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The page "Nodes" of the settings and the removal of a saved node, in English and Spanish. The claims the screens
follow are in SEC-61 of `design/client/nest/NOTES.md`.

The node of the account comes from the encrypted profile. The settings file only lists nodes that were saved, so a row
of that list has a button only while the node of the account is known and the row is not that node."""

from flows import body, card, facts, over
from kit import F, SP, T
from msgreq_copy import NODES, NODES_REUSED, SECURITY_REUSED
from screens import btn, chip, field, foot, modal, note, rows_of
from security_pages import ENGLISH, SPANISH, shell

TEXTS = {**SECURITY_REUSED, **NODES, **NODES_REUSED}
ENTRY = ("mynode.example.org:2049", "DaZsv")
SAVED = (("oldnode.example.org:2049", "k3Tqw"), ("node.example.net:4001", "x9RbL"))


def t(key, lang, **values):
    text = TEXTS[key][lang]
    for name, value in values.items():
        text = text.replace("{ $" + name + " }", value)
    return text


def words(node, lang):
    return F("Words", T(node[0], "support/strong", w="fill"), T(t("signin-node-saved-id", lang, end=node[1]), "support", "text/2", w="fill"), d="v", w="fill", gap=2)


def row(node, lang, remove):
    """The spoken name of the button has the name of the node, because every row has the same visible word."""
    button = btn(t("shell-nodes-remove", lang), "neutral", True) if remove else None
    if button:
        button["name"] = t("shell-nodes-remove-named", lang, name=node[0])
    return F(node[0], words(node, lang), button, w="fill", gap=12, pad=(12, 14), cross="center", r="radius/md", fill="bg/field")


def page(name, lang, *news, known=True, saved=SAVED, overlay=None):
    """`known`: the node of the account was read from the profile. With no other saved node the card of the list is not there."""
    w = lambda key: t(key, lang)
    change = F("Do", btn(w("shell-nodes-use-another"), "neutral", True))
    entry = [card(w("shell-nodes-entry-title"), F("Level", chip(w("shell-nodes-chip-connected"))),
                  facts((w("first-run-node-fact-name"), ENTRY[0]), (w("first-run-node-id-label"), w("first-run-node-id-ends") + ENTRY[1])), change)] if known else [
        note(w("shell-nodes-unreadable-text"), w("shell-nodes-unreadable-title"), "warn"), change]
    listed = card(w("shell-nodes-listed-title"), body(w("shell-nodes-listed-text" if known else "shell-nodes-listed-locked"), style="support"), *[row(node, lang, known) for node in saved])
    return shell(name, lang, T(w("shell-nodes-title"), "title", w="fill"), body(w("shell-nodes-intro")), *news, *entry, listed if saved else None,
                 card(w("shell-nodes-others-title"), body(w("shell-nodes-others-none"), style="support"), body(w("shell-nodes-keep"), style="support")),
                 note(w("shell-nodes-switching-text"), w("shell-nodes-switching-title")), active="Nodes", overlay=overlay, height=1100)


def question(lang):
    """The safe answer is first and has the focus. Both answers are on the left and the button of a row is on the right, so the second press of a double click never lies on the removal."""
    w = lambda key: t(key, lang)
    return modal("Remove node dialog", F("Node", words(SAVED[0], lang), w="fill", pad=(12, 14), r="radius/md", fill="bg/field"), body(w("shell-nodes-remove-text")), body(w("shell-nodes-remove-seen")), body(w("shell-nodes-remove-again"), style="support"),
                 title=w("shell-nodes-remove-title"), foot=[btn(w("shell-nodes-remove-keep"), state="focus"), btn(w("shell-nodes-remove"), "danger"), SP()])


def full(name, lang, locked=False):
    """A fifth node: the check went through and the save was refused, because no saved node is dropped to make room. `locked`: the node of the account is not known, so none can be removed."""
    w = lambda key: t(key, lang)
    return shell(name, lang, btn(w("common-back"), "link", True, "left"), T(w("shell-nodes-use-another"), "title", w="fill"), body(w("shell-nodes-change-intro")),
                 card(w("shell-nodes-new-title"), note(w("shell-nodes-full-locked"), kind="warn") if locked else note(w("shell-nodes-full-text"), w("shell-nodes-full-title"), "warn"),
                      field(w("first-run-node-address-label"), "newnode.example.org:2049", "filled", w("shell-nodes-box-help")),
                      F("Do", btn(w("shell-nodes-cancel"), "ghost"), btn(w("shell-nodes-check-again")), gap=10, cross="center")),
                 note(w("shell-nodes-staying-text"), w("shell-nodes-staying-title")), active="Nodes")


def lines(lang=ENGLISH):
    w = lambda key: t(key, lang)
    dialog = over(question(lang))
    dialog["h"] = 1100
    return [page("ND-01 Settings / nodes", lang), page("ND-01b Settings / nodes, the node of the account cannot be read", lang, known=False)], [
        page("ND-07 Settings / remove a saved node?", lang, overlay=dialog),
        page("ND-07b Settings / saved node removed", lang, note(t("shell-nodes-removed-text", lang, name=SAVED[0][0]), w("shell-nodes-removed-title")), saved=SAVED[1:]),
        page("ND-07c Settings / saved node not removed", lang, note(w("shell-nodes-not-removed-text"), w("shell-nodes-not-removed-title"), "danger")),
        page("ND-07d Settings / saved node not removed, the file refuses the address", lang, note(w("shell-nodes-not-removed-refused-text"), w("shell-nodes-not-removed-title"), "danger"), saved=SAVED[:1])], [
        full("ND-05i Settings / a fifth node is not saved", lang), full("ND-05j Settings / a fifth node is not saved, none can be removed", lang, locked=True)]


def all_screens():
    return rows_of(*lines(), pitch=1240)


def spanish_screens():
    return rows_of(*lines(SPANISH), pitch=1240)
