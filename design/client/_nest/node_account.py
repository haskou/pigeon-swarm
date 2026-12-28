# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""A node that says it does not have the account, in English and Spanish: the ask before a node is saved, the refusal, the question with
its box, an account that could not be checked, and the notice while the node of the account says so.

The refusal and the question go away when an account can be published on a second node. They and their words are in one place for that."""

import nodes_pages
from flows import body, card, check, facts
from kit import F, LINE, SP, T
from msgreq_copy import NODE_ACCOUNT, NODE_ACCOUNT_REUSED, NOTICES_REUSED
from screens import DESK_H, DESK_W, btn, chip, desktop, field, gate, mac_composer, mac_header, mac_history, modal, note, rows_of
from security_pages import ENGLISH, SPANISH, shell

TEXTS = {**NOTICES_REUSED, **nodes_pages.TEXTS, **NODE_ACCOUNT, **NODE_ACCOUNT_REUSED}
NEW = ("newnode.example.org:2049", "7pQfR")
SMALL = (960, 640)   # the smallest window
LEAST = (480, 320)   # the smallest window with the text at 200 percent; exported at twice the size
LARGE_TEXT = (720, 450)   # a window of 1440 x 900 with the text at 200 percent; exported at twice the size


def t(key, lang):
    return TEXTS[key][lang]


def ends(lang, node):
    return t("first-run-node-id-label", lang), t("first-run-node-id-ends", lang) + node[1]


def sized(frame, size):
    """The frame in a window of another size. Everything that covers the window follows it."""
    if size:
        for part in [frame, *frame["kids"]]:
            if part.get("w") == DESK_W:
                part["w"] = size[0]
            if part.get("h") in (DESK_H, 1100):
                part["h"] = size[1]
    return frame


def form(name, lang, *news, asking=False, reached=False, refused=False, overlay=None, height=DESK_H, size=None):
    """The form for another entry node. `reached`: the node answered and the person can save it. `asking`: "Save and use this node" was pressed and the
    new node is asked for the account. Only that button is off: "Back" and "Cancel" leave the ask, and nothing was written. `refused`: the note about the node of
    today is left out, because the refusal says what is needed."""
    news = [box(lang, "refused"), *news] if refused else news
    w = lambda key: t(key, lang)
    top = [btn(w("common-back"), "link", True, "left"), T(w("shell-nodes-use-another"), "title", w="fill"), body(w("shell-nodes-change-intro"))]
    if reached or asking:
        save = btn(w("first-run-node-checking-button"), state="disabled") if asking else btn(w("shell-nodes-save"))
        rest = [card(w("shell-nodes-new-title"), F("Level", chip(w("first-run-node-reached-chip"), "ok", "check")), facts((w("first-run-node-fact-name"), NEW[0]), ends(lang, NEW)),
                     body(w("first-run-node-reached-by-id-text")), body(w("node-account-asking")) if asking else None, F("Do", btn(w("shell-nodes-cancel"), "ghost"), save, gap=10, cross="center")),
                note(w("shell-nodes-old-messages-text"), w("shell-nodes-old-messages-title"), "warn"), note(w("first-run-node-see-text"), w("first-run-node-see-title"))]
    else:
        rest = [card(w("shell-nodes-new-title"), *news, field(w("first-run-node-address-label"), NEW[0], "filled"),
                     F("Do", btn(w("shell-nodes-cancel"), "ghost"), btn(w("shell-nodes-check-again")), gap=10, cross="center")),
                None if refused else note(w("shell-nodes-staying-text"), w("shell-nodes-staying-title"))]
    return sized(shell(name, lang, *top, *rest, active="Nodes", overlay=overlay, height=height, width=size[0] - 280 if size else 760), size)


def box(lang, which, focus=True):
    """The notice of a save that was refused. The button that was pressed is gone, so the notice takes the focus."""
    said = note(t(f"node-account-{which}-text", lang), t(f"node-account-{which}-title", lang), "warn")
    return F("Notice with the focus", said, w="fill", r="radius/sm", stroke="border/focus", sw=2, sa="outside", clip=False) if focus else said


def scrim(dialog, size=None):
    return F("Scrim", dialog, w=(size or (DESK_W, DESK_H))[0], h=(size or (DESK_W, DESK_H))[1], fill="bg/scrim", main="center", cross="center", at=(0, 0))


def question(lang, first, ticked=False, height=None, w=560, node=NEW[0]):
    """"Cancel" has the focus when the question opens, and Escape, the close button and the backdrop mean the same. The other button is off until the box is
    ticked. `first`: why, "not-working", "not-known" or "neither". `height`: in a small window the head and the foot stay and the body scrolls, so the title
    and the focus are in sight together."""
    use = t("node-account-question-use", lang)
    kids = [facts((t("first-run-node-fact-name", lang), node)), T(t(f"node-account-question-{first}", lang), "body", "text/1", w="fill"), body(t("node-account-question-text", lang)), body(t("node-account-question-more", lang)),
            check(t("node-account-question-box", lang), ticked)]
    dialog = modal("Use this node without your account", *kids, title=t("node-account-question-title", lang), w=w,
                   foot=[SP(), btn(t("shell-nodes-cancel", lang), "neutral", state="focus"), btn(use, "danger") if ticked else btn(use, state="disabled")])
    if height:
        inside = dialog["kids"][1]
        inside.update(h=height, clip=True)
        bar = F("Scroll bar", F("Thumb", d=None, w=6, h=height // 2, r=3, fill="text/3", at=(0, 0)), d=None, w=6, h=height - 16, r=3, fill="bg/raised", at=(w - 14, 8))
        dialog["kids"][1] = F("Scroll area", inside, bar, w="fill", h=height, clip=True)
    return dialog


def question_whole(name, lang):
    """The question in a very low window, under the notice: the whole question scrolls, with its title and its buttons, and it opens at its title.
    "Cancel" has the focus and is out of sight below; Escape means the same."""
    w, h = LEAST
    bar = F("Scroll bar", F("Thumb", d=None, w=6, h=54, r=3, fill="text/3", at=(0, 0)), d=None, w=6, h=170, r=3, fill="bg/raised", at=(w - 10, 8))
    layer = F("Scrim", question(lang, "neither", w=w - 48, node=nodes_pages.ENTRY[0]), w=w, h=h, fill="bg/scrim", pad=(24, 24), at=(0, 0), clip=True)
    window = set_up_again("Window", lang, layer)
    window["kids"].append(bar)
    return under(name, missing(lang, way=False), window, LEAST)


def use_new(lang):
    """The question about a new ID, while the node that answered is asked for the account. The safe button has the focus and stays on; it leaves the ask."""
    w = lambda key: t(key, lang)
    ident = lambda key, node: (w(key), w("first-run-node-id-ends") + node[1])
    return modal("Use the new node", body(w("shell-nodes-use-new-text")), facts(ident("shell-nodes-saved-id", nodes_pages.ENTRY), ident("shell-nodes-new-id", NEW)),
                 check(w("shell-nodes-use-new-confirm").replace("{ $name }", NEW[1]), True), body(w("node-account-asking")), title=w("shell-nodes-use-new-title"), w=560,
                 foot=[SP(), btn(w("shell-nodes-keep-saved"), "neutral", state="focus"), btn(w("shell-nodes-use-new"), state="disabled")])


def node_step(name, lang, overlay=None, asking=False):
    """After an unlock, when the node of the account could not be read: no node of the account is known, so the question has its second form."""
    w = lambda key: t(key, lang)
    frame = gate(name, T(w("first-run-node-title"), "title", w="fill"), body(w("first-run-node-opened-body")),
                 note(w("shell-nodes-unreadable-text"), w("shell-nodes-unreadable-title"), "danger"), F("Level", chip(w("first-run-node-reached-chip"), "ok", "check")),
                 facts((w("first-run-node-fact-name"), NEW[0]), ends(lang, NEW)), body(w("node-account-asking")) if asking else None,
                 F("Actions", btn(w("common-back"), "ghost") if asking else None, SP(), btn(w("first-run-node-use-this"), state="disabled" if asking else None), w="fill"))
    frame["kids"] += [overlay] if overlay else []
    return frame


def set_up_again(name, lang, overlay):
    """The node of the account was set up again: another ID answers at the same name. The question about the ID was answered, then this one takes its place."""
    w = lambda key: t(key, lang)
    entry = card(w("shell-nodes-entry-title"), F("Level", chip(w("shell-nodes-chip-different"), "warn", "alert")), facts((w("first-run-node-fact-name"), nodes_pages.ENTRY[0])),
                 F("Do", btn(w("shell-nodes-use-new"), "neutral"), btn(w("shell-nodes-use-another"), "neutral"), gap=10))
    return shell(name, lang, T(w("shell-nodes-title"), "title", w="fill"), body(w("shell-nodes-intro")), note(w("shell-nodes-different-text"), w("shell-nodes-different-title"), "danger"), entry,
                 note(w("shell-nodes-switching-text"), nodes_pages.t("shell-nodes-switching-title", lang)), active="Nodes", overlay=overlay)


def missing(lang, way=True):
    """The notice at the top of every page: a row of its own that no page and no dialog covers, with no close button. `way`: the button to the page Nodes, which that page itself does not have."""
    return F("Notice", note(t("node-account-missing-text", lang), t("node-account-missing-title", lang), "warn"),
             F("Do", btn(t("history-settings-menu-node", lang), "neutral")) if way else None, d="v", w="fill", gap=8)


def under(name, notice, window, size=None):
    window.update(name="Window", x=None, y=None, w="fill", h="fill")
    w, h = size or (DESK_W, DESK_H)
    return F(name, F("Top row", notice, w="fill", pad=(12, 12, 12, 12)), window, d="v", w=w, h=h, fill="bg/rail", clip=True)


def waits(window):
    """The state at the foot of the list as the app draws a state that is not "Connected": in the colour of a wait, and on two lines when it is long."""
    def walk(node):
        if node.get("comp") == "User bar":
            node["over"] = {**node["over"], "Who": {"sizingH": "fill"}, "Connection": {"sizingH": "fill"}, "Status": {"fill": "text/3", "sizingH": "fill", "textAutoResize": "height"}, "Dot": {"fill": "text/3"}}
        for kid in node.get("kids") or []:
            walk(kid)
    walk(window)
    return window


def chat(lang):
    """The node hands over the own messages and refuses the first messages of new people, so the state at the foot of the list is the one between "Connected" and "Cannot reach your node"."""
    return waits(desktop("Window", [mac_header(), LINE(), mac_history(lang), mac_composer()], 0, mac=True, chats="all", status=t("shell-link-partly", lang)))


def closed(name, lang):
    """The node opened no inbox because it takes no new accounts. It is the notice of an open that failed, in the main pane, with "Try again"; the notice above is not shown with it."""
    told = F("Open notice", note(t("node-account-closed-text", lang), t("node-account-closed-title", lang), "warn"),
             F("Do", btn(t("common-try-again", lang), "neutral"), btn(t("history-settings-menu-node", lang), "neutral"), gap=10), d="v", w="fill", gap=8, pad=(16, 20))
    return waits(desktop(name, [told, mac_header(), LINE(), mac_history(lang), mac_composer()], 0, mac=True, chats="all", status=t("shell-link-not-connected", lang)))


def lines(lang=ENGLISH):
    ask = lambda first, **kw: scrim(question(lang, first, **kw))
    return [
        [nodes_pages.page("ND-01c Settings / nodes, what a change of node does", lang), form("ND-08 Settings / another node, reached", lang, reached=True),
         form("ND-08b Settings / another node, asked for the account", lang, asking=True), form("ND-08c Settings / the account could not be checked", lang, box(lang, "unchecked")),
         set_up_again("ND-08d Settings / the new node is asked for the account", lang, scrim(use_new(lang))),
         node_step("ND-08e Choose a node / the node is asked for the account", lang, asking=True)],
        [form("ND-09 Settings / a node without the account is not saved", lang, refused=True),
         form("ND-09b Settings / a node without the account is not saved, smallest window", lang, refused=True, size=SMALL)],
        [form("ND-10 Settings / use a node without the account?", lang, reached=True, overlay=ask("not-working")),
         form("ND-10b Settings / use a node without the account, the box is ticked", lang, reached=True, overlay=ask("not-working", ticked=True)),
         node_step("ND-10c Choose a node / use a node without the account, no node is known", lang, ask("not-known")),
         set_up_again("ND-10d Settings / use a node without the account, the node was set up again", lang, ask("neither", node=nodes_pages.ENTRY[0])),
         form("ND-10e Settings / use a node without the account, smallest window", lang, reached=True, size=SMALL, overlay=scrim(question(lang, "not-working"), SMALL))],
        [under("ND-11 Chat / the node does not have the account", missing(lang), chat(lang)),
         under("ND-11b Settings / nodes, the node does not have the account", missing(lang, way=False), nodes_pages.page("Window", lang)),
         under("ND-11c Chat / the node does not have the account, smallest window", missing(lang), chat(lang), SMALL),
         closed("ND-12 Chats / the node takes no new accounts", lang)]]


def large_text(lang=ENGLISH):
    return [form("ND-09c Settings / a node without the account is not saved, text at 200 percent", lang, refused=True, size=LARGE_TEXT),
            form("ND-10f Settings / use a node without the account, text at 200 percent", lang, reached=True, size=LARGE_TEXT, overlay=scrim(question(lang, "not-working", height=250), LARGE_TEXT)),
            question_whole("ND-10g Settings / use a node without the account, smallest window with the text at 200 percent", lang),
            under("ND-11d Chat / the node does not have the account, text at 200 percent", missing(lang), chat(lang), LARGE_TEXT)]


def all_screens():
    return rows_of(*lines(), pitch=1240)


def spanish_screens():
    return rows_of(*lines(SPANISH), large_text(SPANISH), pitch=1240)
