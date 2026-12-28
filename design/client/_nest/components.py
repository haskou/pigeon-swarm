# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Main components of the Nest design file. Each is a component or a component set with properties."""

from kit import F, IC, LINE, SP, T, X
from msgreq_copy import CONTACT, CONTACT_DEVICES, PAUSED

LOGO = "../docs/assets/logo.png"  # relative to design/, where the CLI runs
A = "client/nest/assets/"
STK = "stickers/"  # the sticker pack, relative to design/


def _btn(kind, state, small=False):
    fill = {"primary": "brand", "neutral": "bg/raised", "ghost": None, "danger": None, "link": None, "go": "call/go", "end": "call/end"}[kind]
    color = {"primary": "text/on-brand", "neutral": "text/1", "ghost": "text/brand", "link": "text/brand", "danger": "danger"}.get(kind, "text/on-brand")
    if state == "disabled":
        fill, color = "bg/raised", "text/3"
    return F("", IC("phone", 17, color), T("Send request", "support/strong" if small else "body/strong", color, name="Label", underline=kind == "link"),
             h=34 if small else 42, pad=(0, 14 if small else 18), gap=8, main="center", cross="center", r="radius/pill", fill=fill,
             stroke="border/focus" if state == "focus" else None, sw=2, sa="outside", opacity=.7 if state == "disabled" else None)


def _chip(kind):
    fill, color = {"ok": ("teal/bg", "teal"), "warn": ("orange/bg", "orange"), "info": ("bg/active", "text/brand"),
                   "line": (None, "text/2"), "dark": ("bg/scrim", "teal")}[kind]
    return F("", IC("shield", 13, color), T("Verified", "label", color, name="Label"), h=24, pad=(0, 10), gap=6, cross="center",
             r="radius/pill", fill=fill, stroke="border/strong" if kind == "line" else None)


def _avatar(size):
    style = {24: "badge", 32: "label", 36: "support/strong", 40: "body/strong", 52: "heading", 72: "title", 84: "title", 148: "title"}[size]
    return F("", T("A", style, "text/on-brand", name="Initial"), w=size, h=size, r="radius/pill", fill="avatar/4", main="center",
             cross="center", clip=True)


def _slot(state):
    return F("", T("Bk", "support/strong", "text/on-brand", name="Label"),
             X("Network mark", name="Mark", at=(-9, -9)),
             F("Selected", d=None, w=4, h=32, r=2, fill="text/1", at=(-12, 8)) if state == "selected" else None,
             X("Badge", {"Count": "2"}, name="Unread", at=(31, 31)) if state == "unread" else None,
             w=48, h=48, r="radius/slot", fill="avatar/4", main="center", cross="center", clip=False)


def _row(state):
    unread = state == "unread"
    ring = dict(stroke="border/focus", sw=2, sa="outside") if state == "focus" else {}
    return F("", X("Avatar", {"Size": "40"}, name="Avatar"),
             F("Who", T("Alice Martin", "body/strong", name="Name", w="fill", lines=1),
               T("See you at six", "support", "text/1" if unread else "text/3", name="Preview", w="fill", lines=1), d="v", w="fill"),
             F("End", T("18:03", "time", "text/3", name="Time"), X("Badge", {"Count": "3"}, name="Unread") if unread else None,
               d="v", gap=4, cross="max"),
             w=288, pad=(8, 10), gap=12, cross="center", r="radius/sm",
             fill={"hover": "bg/hover", "open": "bg/active"}.get(state), **ring)


def _callbtn(kind):
    fill, color = {"default": ("bg/raised", "text/1"), "on": ("call/on", "text/on-light"), "off": ("call/off", "call/off-text"),
                   "end": ("call/end", "text/on-brand"), "go": ("call/go", "text/on-brand")}[kind]
    icon = {"default": "mic", "on": "video", "off": "micoff", "end": "hang", "go": "phone"}[kind]
    return F("", IC(icon, 20, color), w=68 if kind in ("end", "go") else 50, h=50, r="radius/pill", fill=fill, main="center", cross="center")


def _tile(state):
    return F("", X("Avatar", {"Size": "72"}, name="Avatar"),
             F("Tag", T("Alice Martin", "label", "text/1", name="Name"), IC("micoff", 12, "danger", layer="Muted"),
               IC("headoff", 12, "danger", layer="Deafened"), h=22, pad=(0, 9), gap=6, cross="center", r="radius/pill",
               fill="bg/scrim", at=(10, 130)),
             w=250, h=160, r="radius/lg", fill="bg/panel", main="center", cross="center",
             stroke="teal" if state == "talking" else None, sw=3)


def _todo(kind, state):
    """The marker for a part that is not built yet: an icon and words, never colour alone."""
    ring = dict(stroke="border/focus", sw=2, sa="outside") if state == "focus" else dict(stroke="border/strong")
    if kind == "inline":
        return F("", IC("build", 14, "text/1"), T("Not built yet", "label", "text/1", name="Label"), h=24, pad=(0, 10), gap=6, cross="center",
                 r="radius/pill", fill="bg/raised", **ring)
    return F("", F("Badge", IC("build", 22, "text/1"), w=40, h=40, r="radius/pill", fill="bg/field", main="center", cross="center"),
             F("Words", T("Not built yet", "body/strong", "text/1", name="Label", w="fill"),
               T("This part is not available in this version.", "support", "text/2", name="Detail", w="fill"), d="v", w="fill", gap=2),
             w=420, pad=(14, 16), gap=14, cross="center", r="radius/md", fill="bg/raised", **ring)


def todo(key, kind="inline", *, label=None, detail=None, w=None, at=None, state="default"):
    """Place the marker on a screen. `key` names the part in the layer (`Todo: <key>`); it is never shown.
    `kind`: "inline" sits on or next to one control, "panel" covers a whole panel (give `w`)."""
    props = {"Kind": kind, "State": state}
    if label:
        props["Label"] = label
    if detail and kind == "panel":
        props["Detail"] = detail
    return X("Todo marker", props, name=f"Todo: {key}", w=w, at=at)


def define(d):
    """Lay the components out on the current page and register them in `d.comps`."""
    y = 40
    d.component("Button", [(f"Kind={k}, State={s}", _btn(k, s)) for k, s in
                           [("primary", "default"), ("primary", "focus"), ("primary", "disabled"), ("neutral", "default"), ("neutral", "focus"),
                            ("ghost", "default"), ("ghost", "focus"), ("danger", "default"), ("danger", "focus"), ("link", "default"), ("link", "focus"),
                            ("go", "default"), ("end", "default")]],
                [("Label", "text", "Send request", "Label"), ("Icon", "boolean", False, "Icon"), ("Glyph", "instanceSwap", None, "Icon")], 40, y, 190, "One primary button per screen. Every control has a focus state: a 2 px white ring outside it. Link is underlined, so it never relies on colour.")
    y += 130
    d.component("Button small", [(f"Kind={k}", _btn(k, "default", True)) for k in ("neutral", "primary", "link")],
                [("Label", "text", "Call back", "Label"), ("Icon", "boolean", True, "Icon"), ("Glyph", "instanceSwap", None, "Icon")], 40, y, 170)
    d.component("Icon button", [("State=default", F("", IC("phone"), w=36, h=36, r="radius/sm", main="center", cross="center")),
                                ("State=hover", F("", IC("phone", color="text/1"), w=36, h=36, r="radius/sm", main="center", cross="center", fill="bg/hover")),
                                ("State=focus", F("", IC("phone", color="text/1"), w=36, h=36, r="radius/sm", main="center", cross="center", stroke="border/focus", sw=2, sa="outside"))],
                [("Glyph", "instanceSwap", None, "Icon")], 460, y, 70, "36 px on desktop; resize the instance to 44 px on a phone. Every icon-only control has a name for assistive technology.")
    d.component("Badge", [(None, F("", T("3", "badge", "text/on-orange", name="Count"), h=20, pad=(0, 6), r="radius/pill", fill="orange",
                                   main="center", cross="center", stroke="bg/rail", sw=0))],
                [("Count", "text", "3", "Count")], 700, y)
    d.component("Network mark", [("Kind=public", F("", IC("globe", 11, "text/on-brand"), w=20, h=20, r="radius/pill", fill="avatar/2",
                                                   main="center", cross="center", stroke="bg/rail", sw=3, sa="outside", clip=False)),
                                 ("Kind=private", F("", T("C", "badge", "text/on-brand", name="Letter"), w=20, h=20, r="radius/pill",
                                                    fill="avatar/1", main="center", cross="center", stroke="bg/rail", sw=3, sa="outside", clip=False))],
                [("Letter", "text", "C", "Letter")], 820, y, 70, "Which network a community lives in. Public: a globe. Private: its initial and colour.")
    y += 130
    d.component("Chip", [(f"Kind={k}", _chip(k)) for k in ("ok", "warn", "info", "line", "dark")],
                [("Label", "text", "Verified", "Label"), ("Icon", "boolean", True, "Icon"), ("Glyph", "instanceSwap", None, "Icon")], 40, y, 140,
                "ok: private or verified. warn: needs a look. dark: on top of video.")
    y += 120
    d.component("Avatar", [(f"Size={s}", _avatar(s)) for s in (24, 32, 36, 40, 52, 72, 84, 148)], [("Initial", "text", "A", "Initial")], 40, y, 170,
                "Flat colour and an initial when there is no picture. With a picture: place it on the fill and clear the initial.")
    y += 250
    d.component("Rail slot", [(f"State={s}", _slot(s)) for s in ("default", "selected", "unread")], [("Label", "text", "Bk", "Label")], 60, y, 110,
                "A community in the left bar. The mark says which network it lives in.")
    d.component("Rail home", [(None, F("", w=48, h=48, r="radius/slot", d=None, clip=True))], [], 460, y)
    d.add("image.place", {"path": LOGO, "target": d.comps["Rail home"], "mode": "fill"})
    d.component("Rail add", [(None, F("", IC("plus", 20, "teal"), w=48, h=48, r="radius/slot", stroke="border/strong", sw=2, main="center", cross="center"))], [], 580, y)
    y += 140
    d.component("Chat row", [(f"State={s}", _row(s)) for s in ("default", "hover", "open", "unread", "focus")],
                [("Name", "text", "Alice Martin", "Name"), ("Preview", "text", "See you at six", "Preview"), ("Time", "text", "18:03", "Time")], 40, y, 320)
    y += 140
    d.component("Find", [(None, F("", IC("search", 16, "text/3"), T("Find or start a chat", "support", "text/3", name="Placeholder"), w=280, h=38,
                                  pad=(0, 12), gap=8, cross="center", r="radius/sm", fill="bg/field"))], [("Placeholder", "text", "Find or start a chat", "Placeholder")], 40, y)
    d.component("User bar", [(None, F("", X("Avatar", {"Size": "32", "Initial": ""}, name="Avatar", img=LOGO),
                                      F("Who", T("Sam Rivera", "support/strong", name="Name"),
                                        F("Connection", F("Dot", d=None, w=7, h=7, r=4, fill="teal"), T("Connected · 3 networks", "label", "teal", name="Status"), gap=6, cross="center"), d="v", w="fill"),
                                      X("Icon button", {"Glyph": "sliders"}, name="Settings"),
                                      w=288, pad=(10, 12), gap=10, cross="center", r="radius/md", fill="bg/field"))],
                [("Name", "text", "Sam Rivera", "Name"), ("Status", "text", "Connected · 3 networks", "Status")], 380, y)
    d.component("Composer", [(None, F("", X("Icon button", {"Glyph": "plus"}, name="Attach"),
                                      T(CONTACT["shell-chat-placeholder"][0], "body", "text/3", name="Placeholder", w="fill"),
                                      X("Icon button", {"Glyph": "sticker"}, name="Stickers"), X("Icon button", {"Glyph": "smile"}, name="Emoji"),
                                      F("Send", IC("send", 17, "text/on-brand"), w=36, h=36, r="radius/pill", fill="brand", main="center", cross="center"),
                                      w=520, h=52, pad=(0, 8), gap=4, cross="center", r="radius/md", fill="bg/raised"))],
                [("Placeholder", "text", CONTACT["shell-chat-placeholder"][0], "Placeholder"), ("Emoji button", "boolean", True, "Emoji")], 720, y)
    y += 120
    d.component("Message head", [(f"Who={w}", F("", T("Alice Martin", "body/strong", c, name="Name"), T("17:58", "time", "text/3", name="Time"), gap=8, cross="center"))
                                 for w, c in (("them", "text/contact"), ("me", "text/brand"))],
                [("Name", "text", "Alice Martin", "Name"), ("Time", "text", "17:58", "Time")], 40, y, 220)
    d.component("Reaction", [(f"State={s}", F("", F("Emoji", d=None, w=16, h=16), T("1", "support", "text/1" if s == "mine" else "text/2", name="Count"), h=26, pad=(0, 9),
                                              gap=6, cross="center", r="radius/pill", fill="bg/active" if s == "mine" else "bg/raised",
                                              stroke="brand" if s == "mine" else None)) for s in ("default", "mine")],
                [("Count", "text", "1", "Count")], 520, y, 90, "The emoji is a picture placed on the layer Emoji.")
    d.component("Day line", [(None, F("", LINE(), T("Today", "label", "text/3", name="Label"), LINE(), w=420, gap=12, cross="center"))],
                [("Label", "text", "Today", "Label")], 760, y)
    y += 110
    d.component("Quote", [(None, F("", F("Bar", d=None, w=3, h=18, r=2, fill="border/strong"), IC("reply", 14, "text/3"), T("Sam", "support/strong", "text/2", name="Who"),
                                   T("This one? cocina.example/lemon-pasta", "support", "text/3", name="Text", w="fill", lines=1), w=420, gap=8, cross="center"))],
                [("Who", "text", "Sam", "Who"), ("Text", "text", "This one?", "Text")], 40, y)
    d.component("System line", [(None, F("", IC("shield", 13, "teal"), T(CONTACT_DEVICES["shell-chat-device-added"][0][0], "label", "text/2", name="Text"), h=28, pad=(0, 14), gap=8, cross="center",
                                         r="radius/pill", fill="bg/hover"))], [("Text", "text", CONTACT_DEVICES["shell-chat-device-added"][0][0], "Text"), ("Glyph", "instanceSwap", None, "Icon")], 460, y)
    y += 110
    d.component("Link card", [(None, F("", F("Thumb", d=None, w=76, h=76, r="radius/sm", fill="bg/raised", clip=True),
                                       F("Words", T("cocina.example", "time", "text/3", name="Site"), T("Lemon pasta in 20 minutes", "body/strong", "text/brand", name="Title", w="fill"),
                                         T("Five ingredients, one pan, and a lot of lemon.", "support", "text/2", name="Text", w="fill"), d="v", w="fill", gap=2),
                                       w=420, pad=12, gap=12, r="radius/md", fill="bg/panel", stroke="border/soft"))],
                [("Site", "text", "cocina.example", "Site"), ("Title", "text", "Lemon pasta in 20 minutes", "Title"), ("Text", "text", "Five ingredients, one pan.", "Text")], 40, y,
                note="Built by the sender's device. The reader's app never opens the link.")
    d.component("Call row", [(f"Kind={k}", F("", F("Glyph", IC("phone", 18, c), w=36, h=36, r="radius/pill", fill=bg, main="center", cross="center"),
                                             F("Words", T("Missed voice call" if k == "missed" else "Voice call", "body/strong", name="Title"), T("18:01", "support", "text/3", name="Time"), d="v", w="fill"),
                                             X("Button small", {"Label": "Call back", "Icon": False}, name="Action"), w=320, pad=(10, 14), gap=12, cross="center", r="radius/md",
                                             fill="bg/panel", stroke="border/soft")) for k, c, bg in (("missed", "danger", "danger/bg"), ("ended", "teal", "teal/bg"))],
                [("Title", "text", "Missed voice call", "Title"), ("Time", "text", "18:01", "Time")], 520, y, 360)
    y += 150
    d.component("Call button", [(f"Kind={k}", _callbtn(k)) for k in ("default", "on", "off", "end", "go")], [("Glyph", "instanceSwap", None, "Icon")], 40, y, 110,
                "on (white): shared with the other side. off (dark red): microphone or hearing is off. Deafen turns both off.")
    y += 120
    d.component("Call tile", [(f"State={s}", _tile(s)) for s in ("idle", "talking")],
                [("Name", "text", "Alice Martin", "Name"), ("Muted", "boolean", False, "Muted"), ("Deafened", "boolean", False, "Deafened")], 40, y, 290,
                "The teal ring says who is talking.")
    d.component("Mini call", [(None, F("", X("Avatar", {"Size": "36"}, name="Avatar"),
                                       F("Who", T("Alice Martin", "support/strong", name="Name", w="fill", lines=1), T("In call · 04:12", "label", "teal", name="Status"), d="v", w="fill"),
                                       X("Call button", name="Mute", w=32, h=32), X("Call button", {"Glyph": "head", "_size": (32, 32)}, name="Deafen"),
                                       X("Call button", {"Kind": "end", "Glyph": "hang", "_size": (40, 32)}, name="Hang up"),
                                       w=288, pad=(10, 12), gap=7, cross="center", r="radius/md", fill="bg/in-call", stroke="teal/bg"))],
                [("Name", "text", "Alice Martin", "Name"), ("Status", "text", "In call · 04:12", "Status")], 700, y)
    y += 230
    d.component("Tab item", [(f"State={s}", F("", IC("chatb", 22, c), T("Chats", "tab", c, name="Label"), d="v", w=110, h=50, gap=2, main="center", cross="center"))
                             for s, c in (("default", "text/3"), ("on", "text/1"))],
                [("Label", "text", "Chats", "Label"), ("Glyph", "instanceSwap", None, "Icon")], 40, y, 140, "Phone only. A proposal.")
    d.component("Call button labelled", [(None, F("", X("Call button", name="Button", w=68, h=68), T("Mute", "support", "text/2", name="Label"), d="v", gap=8, cross="center"))],
                [("Label", "text", "Mute", "Label")], 400, y, note="Phone call screens: a label under every button.")
    return more(d, y + 160)


def _field(state):
    edge = {"empty": "border/field", "filled": "border/field", "focus": "border/focus", "error": "danger", "disabled": "border/strong"}[state]
    return F("", T("Display name", "support/strong", "text/2", name="Label"),
             F("Input", IC("search", 16, "text/3"), T("How friends see you" if state == "empty" else "Sam Rivera", "body", "text/3" if state == "empty" else "text/1", name="Value", w="fill"),
               T("Show", "support/strong", "text/brand", name="Reveal", underline=True),
               w="fill", h=46, pad=(0, 14), gap=8, cross="center", r="radius/sm", fill=None if state == "disabled" else "bg/field", stroke=edge,
               sw=2 if state in ("focus", "error") else 1),
             T("You can change it any time.", "support", "danger" if state == "error" else "text/3", name="Help", w="fill"), d="v", gap=6, w=300)


def _note(kind):
    return F("", IC("info" if kind == "info" else "alert", 17, {"info": "text/brand", "warn": "orange", "danger": "danger"}[kind]),
             F("Words", T("Names are not unique.", "support/strong", name="Title", w="fill"),
               T("Check the letters after the # with your friend.", "support", "text/2", name="Text", w="fill"), d="v", w="fill", gap=2),
             w=420, pad=(12, 14), gap=10, r="radius/sm", fill={"info": "bg/hover", "warn": "orange/bg", "danger": "danger/bg"}[kind])


def _radio(state):
    on = state == "on"
    dot = F("Dot", F("Mark", d=None, w=8, h=8, r=4, fill="text/brand") if on else None, w=18, h=18, r="radius/pill", stroke="text/brand" if on else "text/3", sw=2,
            main="center", cross="center")
    return F("", dot, F("Words", T("People can find me by name", "body/strong", name="Title", w="fill"),
                        T("Searching for your name in a network you are in shows you.", "support", "text/3", name="Text", w="fill"), d="v", w="fill"),
             w=420, pad=(12, 14), gap=12, r="radius/sm", stroke="border/focus" if state == "focus" else "brand" if on else "border/soft", sw=2 if state == "focus" else 1,
             sa="outside" if state == "focus" else "inside", fill="bg/active" if on else None)


def more(d, y):
    """Components of the first-run, contact, security and settings screens."""
    d.component("Field", [(f"State={s}", _field(s)) for s in ("empty", "filled", "focus", "error", "disabled")],
                [("Label", "text", "Display name", "Label"), ("Value", "text", "Sam Rivera", "Value"), ("Help", "text", "You can change it any time.", "Help"),
                 ("Show help", "boolean", True, "Help"), ("Icon", "boolean", False, "Icon"), ("Glyph", "instanceSwap", None, "Icon"),
                 ("Reveal", "boolean", False, "Reveal"), ("Reveal label", "text", "Show", "Reveal")], 40, y, 340,
                "The label stays above. An error says what to do. A secret field is masked and ends in a Show or Hide control; it is never shown in clear by default.")
    y += 170
    d.component("Note", [(f"Kind={k}", _note(k)) for k in ("info", "warn", "danger")],
                [("Title", "text", "Names are not unique.", "Title"), ("Text", "text", "Check the letters after the #.", "Text"), ("Show title", "boolean", True, "Title"),
                 ("Glyph", "instanceSwap", None, "Icon")], 40, y, 460)
    y += 150
    d.component("Radio card", [(f"State={s}", _radio(s)) for s in ("off", "on", "focus")],
                [("Title", "text", "People can find me by name", "Title"), ("Text", "text", "Searching for your name shows you.", "Text")], 40, y, 460)
    d.component("Segment", [(f"State={s}", F("", T("Username", "support/strong", "text/1" if s in ("on", "focus") else "text/2", name="Label"), h=32, pad=(0, 14), r="radius/pill",
                                             fill="bg/raised" if s == "on" else None, main="center", cross="center",
                                             stroke="border/focus" if s == "focus" else None, sw=2, sa="outside")) for s in ("off", "on", "focus")],
                [("Label", "text", "Username", "Label")], 1000, y, 130)
    y += 150
    d.component("Person", [(f"State={s}", F("", X("Avatar", {"Size": "40"}, name="Avatar"),
                                            F("Who", T("Alice Martin", "body/strong", name="Name", w="fill"), T("alice#K7Q2-M9XD-3F6T-HW48", "code/small", "text/2", name="Username", w="fill"), d="v", w="fill"),
                                            IC("chev", 16, "text/3", layer="Chevron"), w=420, pad=(10, 12), gap=12, cross="center", r="radius/sm",
                                            fill="bg/active" if s == "selected" else None,
                                            stroke="border/focus" if s == "focus" else None, sw=2, sa="outside")) for s in ("default", "selected", "focus")],
                [("Name", "text", "Alice Martin", "Name"), ("Username", "text", "alice#K7Q2-M9XD-3F6T-HW48", "Username")], 40, y, 460)
    y += 130
    d.component("Menu row", [(f"Kind={k}", F("", IC("shield", 18, c), F("Words", T(CONTACT["shell-trust-compare-row-verify"][0], "body", c if k == "danger" else "text/1", name="Title", w="fill"),
                                                                       T(CONTACT["shell-trust-compare-row-verify-line"][0], "time", "text/3", name="Sub", w="fill"), d="v", w="fill"),
                                             IC("chev", 16, "text/3", layer="Chevron"), w=304, pad=(11, 14), gap=12, cross="center",
                                             stroke="border/focus" if k == "focus" else None, sw=2, sa="inside"))
                             for k, c in (("default", "text/2"), ("danger", "danger"), ("focus", "text/2"))],
                [("Title", "text", CONTACT["shell-trust-compare-row-verify"][0], "Title"), ("Sub", "text", CONTACT["shell-trust-compare-row-verify-line"][0], "Sub"), ("Show sub", "boolean", True, "Sub"),
                 ("Chevron", "boolean", True, "Chevron"), ("Glyph", "instanceSwap", None, "Icon")], 40, y, 340)
    d.component("Settings item", [(f"State={s}", F("", T("My networks", "body/strong" if s == "on" else "body", "text/1" if s == "on" else "text/2", name="Label", w="fill"),
                                                   w=256, pad=(9, 12), r="radius/sm", fill="bg/active" if s == "on" else None,
                                                   stroke="border/focus" if s == "focus" else None, sw=2, sa="outside")) for s in ("default", "on", "focus")],
                [("Label", "text", "My networks", "Label")], 760, y, 290)
    y += 130
    d.component("Hold bar", [(None, F("", IC("alert", 22, "danger"),
                                      F("Words", T(PAUSED["shell-trust-keys-changed-title"][0], "body/strong", name="Title", w="fill"),
                                        T(PAUSED["shell-trust-hold-bar-text"][0], "support", "text/2", name="Text", w="fill"), d="v", w="fill"),
                                      X("Button small", {"Kind": "primary", "Label": "Compare number", "Icon": False}, name="Action"),
                                      w=700, pad=(14, 16), gap=14, cross="center", r="radius/md", fill="danger/bg", stroke="danger/edge"))],
                [("Title", "text", PAUSED["shell-trust-keys-changed-title"][0], "Title"), ("Text", "text", PAUSED["shell-trust-hold-bar-text"][0], "Text")], 40, y,
                note="Shown for a verified contact whose key changed: sending stops. An unverified contact gets a warning and can still be written to. One button says what to do.")
    y += 140
    d.component("Nudge", [(None, F("", IC("shield", 16, "orange"), T("You have not checked that this is really Alice.", "support", "text/2", name="Text"),
                                   X("Button small", {"Label": "Verify", "Icon": False}, name="Action"), h=50, pad=(0, 8, 0, 14), gap=12, cross="center", r="radius/pill", fill="orange/bg"))],
                [("Text", "text", "You have not checked that this is really Alice.", "Text")], 40, y)
    d.component("Seed group", [(None, F("", T("1", "time", "text/3", name="Number"), F("Characters", T("lmsc", "code", name="Group"),
                                                                                        F("Check box", T("u", "code", name="Check"), w=20, h=26, r=4, stroke="border/field", main="center", cross="center"),
                                                                                        gap=5, cross="center"), d="v", w=112, gap=2, pad=(8, 12), r="radius/sm", fill="bg/field", stroke="border/soft"))],
                [("Number", "text", "1", "Number"), ("Group", "text", "lmsc", "Group"), ("Check", "text", "u", "Check")], 640, y)
    d.component("Status line", [(None, F("", IC("clock", 13, "text/3"), T("Sent as a request.", "label", "text/3", name="Text"), gap=6, cross="center"))],
                [("Text", "text", "Sent as a request.", "Text"), ("Glyph", "instanceSwap", None, "Icon")], 820, y)
    y += 140
    d.component("Device row", [(f"State={s}", F("", F("Dot", F("Mark", d=None, w=8, h=8, r=4, fill="text/brand") if s == "on" else None, w=18, h=18, r="radius/pill",
                                                       stroke="text/brand" if s == "on" else "text/3", sw=2, main="center", cross="center"),
                                                F("Words", T("USB headset", "body", name="Name", w="fill", lines=1), T("System default", "time", "text/3", name="Sub", w="fill"), d="v", w="fill"),
                                                w=320, pad=(8, 12), gap=12, cross="center", r="radius/sm", fill="bg/active" if s == "on" else None)) for s in ("off", "on")],
                [("Name", "text", "USB headset", "Name"), ("Sub", "text", "System default", "Sub"), ("Show sub", "boolean", False, "Sub")], 40, y, 340,
                "One microphone, speaker or camera in a list. The one in use is marked.")
    d.component("Switch", [(f"State={s}", F("", F("Knob", d=None, w=18, h=18, r=9, fill="text/on-brand" if s == "on" else "text/2", at=(19 if s == "on" else 3, 3)), d=None, w=40, h=24,
                                            r="radius/pill", fill="brand" if s == "on" else "bg/raised", stroke="border/focus" if s == "focus" else None if s == "on" else "border/strong",
                                            sw=2 if s == "focus" else 1, sa="outside" if s == "focus" else "inside")) for s in ("off", "on", "focus")], [], 760, y, 60)
    y += 130
    d.component("Checkbox", [(f"State={s}", F("", F("Box", IC("check", 14, "text/on-brand", layer="Check") if s == "on" else None, w=22, h=22, r=6, fill="brand" if s == "on" else None,
                                                    stroke=None if s == "on" else "text/3", sw=2, main="center", cross="center"),
                                              T("I have written down all 16 groups in order.", "body", name="Label", w="fill"), w=420, gap=12,
                                              stroke="border/focus" if s == "focus" else None, pad=4 if s == "focus" else 0, sw=2)) for s in ("off", "on", "focus")],
                [("Label", "text", "I have written down all 16 groups in order.", "Label")], 40, y, 460, "A promise the person makes before a step that cannot be undone.")
    y += 130
    d.component("Todo marker", [(f"Kind={k}, State={s}", _todo(k, s)) for k in ("inline", "panel") for s in ("default", "focus")],
                [("Label", "text", "Not built yet", "Label"), ("Detail", "text", "This part is not available in this version.", "Detail")], 40, y, 460,
                "Marks a part that is drawn but not built. Inline sits on or beside one control; panel covers a whole panel. An icon and words, so it never relies on colour. Focus is a white ring.")
    return y + 140
