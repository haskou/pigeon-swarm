# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Painters for the core components and the window shells (PS-223).

Each painter draws one component in one state into a parent frame. The same
code builds the variants in `foundations.figcraft` and the screens of every
flow, so a flow can never drift from the foundations. Text arguments are
either plain strings (sample data) or `Cp` strings from the copy table.
"""

from a11y import spell
from tokens import COLORS, TEXT_STYLES

BUTTON_KINDS = {
    # kind: (fill, hover fill, pressed fill, label colour)
    "primary": ("brand/primary", "brand/hover", "brand/pressed", "text/on-brand"),
    "secondary": ("neutral/button", "neutral/button-hover", "neutral/button-pressed", "text/primary"),
    "danger": ("danger/solid", "danger/hover", "danger/pressed", "text/on-brand"),
    "ghost": (None, "bg/raised", "bg/raised", "text/link"),
    "danger-ghost": (None, "danger/bg", "danger/bg", "danger/text"),
}
BUTTON_STATES = ["default", "hover", "pressed", "focus", "disabled", "loading"]
FIELD_STATES = ["default", "hover", "focus", "filled", "error", "error-focus", "disabled"]
NOTICE_KINDS = ["info", "success", "warning", "danger"]
CARD_STATES = ["default", "hover", "selected", "focus", "disabled"]
CHECK_STATES = ["unchecked", "hover", "focus", "checked", "checked-focus", "disabled"]

BADGES = {
    # key: (fill, text colour)
    "hardware": ("success/bg", "success/text"),
    "system": ("info/bg", "info/text"),
    "password": ("warning/bg", "warning/text"),
    "less-secure": ("warning/bg", "warning/text"),
    "hardware-nopw": ("warning/bg", "warning/text"),
    "neutral": ("bg/raised", "text/primary"),
}


def _name(value, fallback):
    return getattr(value, "key", None) or fallback


# -- icons ------------------------------------------------------------------
def icon(d, parent, kind, size=20):
    """Round status icons with a glyph: meaning never rests on colour alone."""
    s = size
    k = s / 24
    box = d.tag(d.frame(parent, f"Icon / {kind} (decorative, hidden from assistive technology)", w=s, h=s, layout=None), "icon")
    ink = "text/on-solid-dark"

    def stem(x, y, h):
        d.rect(box, "stem", 2.2 * k, h * k, fill=ink, radius=1.1 * k, x=x * k, y=y * k, absolute=True)

    def dot(x, y, size_):
        d.ellipse(box, "dot", size_ * k, fill=ink, x=x * k, y=y * k)

    if kind == "check":
        d.ellipse(box, "disc", s, fill="success/solid", x=0, y=0)
        d.path(box, "glyph", f"M{7*k} {12.5*k} L{10.5*k} {16*k} L{17*k} {8.5*k}", (s, s), stroke=ink, sw=2.5 * k)
    elif kind == "warning":
        tri = d.add("node.create", {"type": "polygon", "parent": box, "name": "disc", "x": 0, "y": 1 * k,
                                    "width": s, "height": s * 0.9, "props": {
                                        "pointCount": 3, "fills": [COLORS["warning/solid"]]}})
        d._bind(tri, "fill", "warning/solid")
        stem(10.9, 9.2, 5)
        dot(10.7, 16.6, 2.6)
    elif kind == "info":
        d.ellipse(box, "disc", s, fill="info/solid", x=0, y=0)
        dot(10.6, 6.2, 2.8)
        stem(10.9, 10.4, 7)
    elif kind == "danger":
        d.ellipse(box, "disc", s, fill="danger/text", x=0, y=0)
        stem(10.9, 5.8, 7.4)
        dot(10.6, 15.4, 2.8)
    return box


def spinner(d, parent, size=20, color="text/on-brand"):
    k = size / 24
    box = d.tag(d.frame(parent, "Spinner (decorative; the status text next to it is announced)", w=size, h=size, layout=None), "icon")
    d.path(box, "arc", f"M{12*k} {3*k} A{9*k} {9*k} 0 1 1 {3*k} {12*k}", (size, size), stroke=color, sw=2.5 * k)
    return box


# -- button -----------------------------------------------------------------
def button(d, parent, label, kind="primary", state="default", size="md", w="hug", leading=None):
    """Height hugs the label (40 px medium, 48 px large for one line). In a full
    width button the label may wrap to two lines; rows that do not fit stack."""
    fill, hover, pressed, label_colour = BUTTON_KINDS[kind]
    if state == "disabled":
        fill, label_colour = "disabled/bg", "disabled/text"
    elif state == "hover":
        fill = hover
    elif state == "pressed":
        fill = pressed
    stroke = "border/focus" if state == "focus" else None
    pad = [12, 20] if size == "lg" else [8, 16]
    node = d.tag(d.frame(parent, _name(label, f"Button / {kind} / {state}"), w=w, h="hug", layout="h",
                         gap=8, pad=pad, fill=fill, stroke=stroke, sw=2,
                         sa="outside", radius=8, main="center", cross="center"), "button")
    if state == "loading":
        spinner(d, node, 20, label_colour)
    if leading:
        icon(d, node, leading, 20)
    fill_label = w == "fill"
    d.text(node, _name(label, "Label"), str(label), "body-strong", label_colour,
           w="fill" if fill_label else "hug", align="center" if fill_label else "left")
    return node


# -- text field -------------------------------------------------------------
def field(d, parent, label, value=None, placeholder=None, state="default", helper=None,
          error=None, kind="text", w="fill", size="md", optional_text=None, trailing=None,
          highlight_from=None, reveal=False, mask=False, trailing_name=None, trailing_focus=False):
    """Label, input well, helper and error. `kind`: text, password, seed4, area.

    The trailing control (Show or Hide) is its own focus target. Its hit area is
    44 px high on mobile (the large field) and shows a pressed look while the text
    is revealed. When a field has focus and an error, the white focus edge wins and
    the icon and sentence still carry the error."""
    box_h = 48 if size == "lg" else 40
    if kind == "area":
        box_h = 96
    col = d.tag(d.frame(parent, "Field / " + kind + " / " + state, w=w, h="hug", layout="v", gap=6), "field")
    if label:
        head = d.tag(d.frame(col, "Label row", w="fill", layout="h", gap=6, cross="center"), "label")
        d.text(head, _name(label, "Label"), str(label), "small-strong", "text/primary", w="hug")
        if optional_text:
            d.text(head, _name(optional_text, "Optional"), str(optional_text), "small", "text/muted", w="hug")
    stroke, sw, fill = "border/control", 1, "bg/field"
    if state == "hover":
        stroke = "text/secondary"
    elif state == "focus":
        stroke, sw = "border/focus", 2
    elif state == "error":
        stroke, sw = "danger/text", 2
    elif state == "error-focus":
        stroke, sw = "border/focus", 2
    elif state == "disabled":
        stroke, fill = "border/subtle", "disabled/bg"
    focused = state in ("focus", "error-focus")
    well = d.tag(d.frame(col, "Input", w="fill", h=box_h, layout="h", gap=8,
                         pad=[12, 12] if kind == "area" else [0, 12], fill=fill,
                         stroke=stroke, sw=sw, radius=8, main="min", cross="min" if kind == "area" else "center"), "input")
    style = "seed" if kind == "seed4" else ("code" if kind == "area" else "body")
    colour = "disabled/text" if state == "disabled" else "text/primary"
    shown = value
    if shown is not None and kind == "password" and not reveal:
        shown = "•" * len(value) if not value.startswith("•") else value
    if shown:
        if highlight_from is not None:
            plain, mark = shown[:highlight_from], shown[highlight_from:highlight_from + 1]
            rest = shown[highlight_from + 1:]
            row = d.frame(well, "Typed text", w="fill", layout="h", gap=0, cross="center")
            d.text(row, "typed before", plain, style, colour, w="hug")
            hl = d.frame(row, "Highlighted character", w="hug", h=28, layout="h", pad=[0, 2],
                         fill="danger/bg", stroke="danger/text", sw=2, radius=4, cross="center")
            d.text(hl, "highlighted", mark, style, "danger/text", w="hug")
            d.text(row, "typed after", rest, style, colour, w="hug")
        else:
            d.text(well, _name(value, "Value"), shown, style, colour, w="fill")
    elif placeholder:
        d.text(well, _name(placeholder, "Placeholder"), str(placeholder), style,
               "disabled/text" if state == "disabled" else "text/muted", w="fill")
    else:
        if focused:
            d.rect(well, "Caret", 2, 22, fill="text/primary")
        d.frame(well, "Spacer", w="fill", h=1, layout=None)
    if focused and (shown or placeholder) and not trailing_focus:
        d.rect(well, "Caret", 2, 22, fill="text/primary")
    if trailing:
        pressed = bool(reveal)
        control = d.frame(well, trailing_name or _name(trailing, "Trailing control"), w="hug",
                          h=44 if size == "lg" else 32, layout="h", pad=[0, 10],
                          fill="bg/raised" if pressed else None,
                          stroke="border/focus" if trailing_focus else None, sw=2, radius=6,
                          main="center", cross="center")
        d.text(control, _name(trailing, "Trailing"), str(trailing), "small-strong", "text/link", w="hug")
    if error:
        row = d.tag(d.frame(col, "Error", w="fill", layout="h", gap=6, cross="min"), "help")
        icon(d, row, "danger", 18)
        d.text(row, _name(error, "Error text"), str(error), "small", "danger/text")
    elif helper:
        d.text(col, _name(helper, "Helper"), str(helper), "small", "text/secondary", role="help")
    return col


# -- notice -----------------------------------------------------------------
NOTICE_STYLE = {
    "info": ("info/bg", "info/text", "info"),
    "success": ("success/bg", "success/text", "check"),
    "warning": ("warning/bg", "warning/text", "warning"),
    "danger": ("danger/bg", "danger/text", "danger"),
}


def notice(d, parent, kind, title, body=None, w="fill", radius=8):
    """Banner or inline notice. Never dismissible: it states a fact or a risk."""
    fill, title_colour, glyph = NOTICE_STYLE[kind]
    node = d.tag(d.frame(parent, f"Notice / {kind}", w=w, h="hug", layout="h", gap=12, pad=16, fill=fill,
                         stroke=title_colour, sw=1, radius=radius, cross="min"), "notice")
    icon(d, node, glyph, 22)
    col = d.frame(node, "Text", w="fill", layout="v", gap=4)
    d.text(col, _name(title, "Title"), str(title), "body-strong", title_colour, role="lead")
    if body:
        d.text(col, _name(body, "Body"), str(body), "small", "text/primary")
    return node


# -- card -------------------------------------------------------------------
def choice_card(d, parent, title, body=None, state="default", w="fill", badge=None, radio=True):
    fill, stroke, sw = "bg/panel", "border/control", 1
    if state == "hover":
        fill = "bg/raised"
    elif state == "selected":
        fill, stroke, sw = "bg/raised", "text/link", 2
    elif state == "focus":
        stroke, sw = "border/focus", 2
    elif state == "disabled":
        fill, stroke = "disabled/bg", "border/subtle"
    node = d.tag(d.frame(parent, f"Choice card / {state}", w=w, h="hug", layout="h", gap=16, pad=16,
                         fill=fill, stroke=stroke, sw=sw, radius=12, cross="center"), "card")
    col = d.frame(node, "Text", w="fill", layout="v", gap=4)
    title_colour = "disabled/text" if state == "disabled" else "text/primary"
    d.text(col, _name(title, "Title"), str(title), "body-strong", title_colour, role="lead")
    if body:
        d.text(col, _name(body, "Body"), str(body), "small",
               "disabled/text" if state == "disabled" else "text/secondary")
    if badge:
        badge_chip(d, col, badge[0], badge[1])
    if radio:
        dot = d.frame(node, "Radio", w=22, h=22, layout=None)
        d.ellipse(dot, "ring", 22, stroke="text/link" if state == "selected" else "border/control", sw=2, x=0, y=0)
        if state == "selected":
            d.ellipse(dot, "dot", 10, fill="text/link", x=6, y=6)
    return node


def static_card(d, parent, name="Card", w="fill", pad=24, gap=16, fill="bg/panel"):
    return d.tag(d.frame(parent, name, w=w, h="hug", layout="v", gap=gap, pad=pad, fill=fill,
                         stroke="border/subtle", radius=12), "card")


# -- checkbox, badge, progress, dialog ----------------------------------------
def checkbox(d, parent, label, state="unchecked", w="fill", mobile=False):
    """The whole row is the hit area (at least 44 px high on mobile). A checked box
    keeps a 2 px edge, so the box is visible at 3:1 on its own."""
    row = d.tag(d.frame(parent, f"Checkbox / {state}", w=w, h="hug", layout="h", gap=12, cross="min",
                        pad=[10, 0] if mobile else [2, 0]), "checkbox")
    checked = state in ("checked", "checked-focus")
    stroke, sa = "border/control", "inside"
    if state in ("focus", "checked-focus"):
        stroke, sa = "border/focus", "inside"
    elif checked:
        stroke = "text/link"
    elif state == "hover":
        stroke = "text/secondary"
    elif state == "disabled":
        stroke = "border/subtle"
    boxer = d.frame(row, "Box", w=24, h=24, layout=None,
                    fill="brand/primary" if checked else ("disabled/bg" if state == "disabled" else "bg/field"),
                    stroke=stroke, sw=2, radius=4, sa=sa)
    if checked:
        d.path(boxer, "check", "M5 12.5 L10 17.5 L19 7", (24, 24), stroke="text/on-brand", sw=2.5)
    d.text(row, _name(label, "Label"), str(label), "body", "disabled/text" if state == "disabled" else "text/primary")
    return row


def badge_chip(d, parent, kind, label, w="hug"):
    """Height hugs the text (24 px for one line). Give `w` a width and a long
    translation wraps to two lines; a badge never truncates."""
    fill, colour = BADGES[kind]
    chip = d.tag(d.frame(parent, f"Badge / {kind}", w=w, h="hug", layout="h", pad=[3, 10], fill=fill,
                         stroke=colour, sw=1, radius=12, main="center", cross="center"), "badge")
    d.text(chip, _name(label, "Badge label"), str(label), "caption", colour, w="hug" if w == "hug" else "fill",
           align="left" if w == "hug" else "center")
    return chip


def progress(d, parent, fraction, w=320, color="text/link"):
    track = d.tag(d.frame(parent, "Progress", w=w, h=8, layout=None, fill="bg/raised", radius=4), "bar")
    d.rect(track, "Value", max(4, int(w * fraction)), 8, fill=color, radius=4, x=0, y=0, absolute=True)
    return track


def dialog(d, parent, title, body, actions, w=440, extra=None, stack=False):
    """Modal dialog. Esc or a click outside closes it without confirming. `stack` puts the
    actions in a column, primary first (mobile, or long labels). The gap between stacked
    buttons is the dialog's own side margin (`side_pad` below), so a stacked pair reads as
    evenly spaced, not cramped (PS-517)."""
    side_pad = 24
    node = d.frame(parent, "Dialog", w=w, h="hug", layout="v", gap=16, pad=side_pad, fill="bg/surface",
                   stroke="border/subtle", radius=12, shadow=True)
    d.text(node, _name(title, "Title"), str(title), "heading")
    d.text(node, _name(body, "Body"), str(body), "body", "text/secondary")
    if extra:
        extra(node)
    if stack:
        col = d.tag(d.frame(node, "Actions (stacked)", w="fill", layout="v", gap=side_pad, pad=[4, 4]), "actions")
        for act in reversed(actions):
            button(d, col, **dict(act, w="fill"))
    else:
        row = d.tag(d.frame(node, "Actions", w="fill", layout="h", gap=12, pad=[4, 4], main="max", cross="center"), "actions")
        for act in actions:
            button(d, row, **act)
    return node


# -- seed grid and QR ---------------------------------------------------------
def seed_grid(d, parent, groups, columns=4, mobile=False, mark=None, w="fill"):
    """16 groups of 4 characters, numbered. `mark` highlights one group number."""
    style = "seed-mobile" if mobile else "seed"
    grid = d.tag(d.frame(parent, "Seed groups", w=w, h="hug", layout="v", gap=8), "card")
    rows = len(groups) // columns
    for r in range(rows):
        line = d.frame(grid, f"Row {r + 1}", w="fill", h="hug", layout="h", gap=8)
        for c in range(columns):
            index = r * columns + c
            label = d.cp("a11y.seed_group", n=index + 1, spelled=spell(groups[index]))
            cell = d.frame(line, str(label) + " [sensitive, read on focus only]", w="fill", h="hug", layout="v", gap=4,
                           pad=[8, 8], fill="bg/field", stroke="border/subtle", radius=8, cross="min")
            d.text(cell, "number", str(index + 1), "caption", "text/muted", w="hug", role="lead")
            d.text(cell, "characters", groups[index], style, "text/primary", w="hug")
    return grid


def qr_panel(d, parent, size, seed_value=7):
    """A placeholder pattern that looks like a QR code. It is not scannable."""
    import random

    rnd = random.Random(seed_value)
    n = 29
    module = size / n
    panel = d.tag(d.frame(parent, str(d.cp("a11y.qr")) + " [placeholder pattern, not scannable]", w=size + 32, h=size + 32,
                          layout=None, fill="qr/paper", radius=12), "card")
    parts = []

    def finder(ox, oy):
        for ring, filled in ((7, True), (5, False), (3, True)):
            off = (7 - ring) / 2
            parts.append((ox + off, oy + off, ring, filled))

    cells = []
    for y in range(n):
        for x in range(n):
            in_finder = (x < 8 and y < 8) or (x >= n - 8 and y < 8) or (x < 8 and y >= n - 8)
            if not in_finder and rnd.random() < 0.5:
                cells.append((x, y))
    segs = []
    for x, y in cells:
        px, py = x * module, y * module
        segs.append(f"M{px:.2f} {py:.2f} h{module:.2f} v{module:.2f} h{-module:.2f} z")
    for ox, oy in ((0, 0), (n - 7, 0), (0, n - 7)):
        px, py = ox * module, oy * module
        m7, m5, m3 = 7 * module, 5 * module, 3 * module
        segs.append(f"M{px:.2f} {py:.2f} h{m7:.2f} v{m7:.2f} h{-m7:.2f} z "
                    f"M{px + module:.2f} {py + module:.2f} v{m5:.2f} h{m5:.2f} v{-m5:.2f} z "
                    f"M{px + 2 * module:.2f} {py + 2 * module:.2f} h{m3:.2f} v{m3:.2f} h{-m3:.2f} z")
    d.path(panel, "modules", " ".join(segs), (size, size), fill="qr/ink", x=16, y=16, sw=0, round_caps=False)
    return panel


def menu_item(d, parent, label, state="default", w="fill"):
    """Side-menu item of user settings (spec 6.2). Selected is shown by fill and weight."""
    fill = {"selected": "bg/raised", "hover": "bg/raised"}.get(state)
    node = d.frame(parent, f"Menu item / {state}", w=w, h=40, layout="h", pad=[0, 12], fill=fill,
                   stroke="border/focus" if state == "focus" else None, sw=2, radius=8, cross="center")
    d.text(node, _name(label, "label"), str(label), "body-strong" if state == "selected" else "body",
           "text/primary" if state in ("selected", "hover", "focus") else "text/secondary", w="hug")
    return node


# -- shells -------------------------------------------------------------------
def desktop_window(d, name, x, y, banner=None, w=1280, h=800):
    """Fixed-size window frame (1280 x 800). Returns (root, body, banner); the body centres its content."""
    root = d.frame(None, name, w=w, h=h, layout="v", fill="bg/app", x=x, y=y, clip=True)
    banner_ref = banner(root) if banner else None
    body = d.frame(root, "Body", w="fill", h="fill", layout="v", pad=32, gap=24, main="center", cross="center")
    return root, body, banner_ref


def onboarding_card(d, body, w=560, gap=24, pad=40):
    return d.frame(body, "Card", w=w, h="hug", layout="v", gap=gap, pad=pad, fill="bg/surface",
                   stroke="border/subtle", radius=12)


def brand_row(d, parent, name_text):
    row = d.tag(d.frame(parent, "Brand", w="hug", h="hug", layout="h", gap=12, cross="center"), "icon")
    d.logo(row, 40)
    d.text(row, "brand", str(name_text), "heading", "text/primary", w="hug")
    return row


def mobile_root(d, name, x, y, back=True, w=390, h=844, header_extra=None):
    """Fixed-size phone frame (390 x 844) with its header. The caller adds the scroll area and the sticky bar.
    `header_extra(d, header)` adds more to the header (an avatar and a name, for a conversation)."""
    root = d.frame(None, name, w=w, h=h, layout="v", fill="bg/surface", x=x, y=y, clip=True)
    header = d.frame(root, "Header", w="fill", h=56, layout="h", pad=[0, 8], gap=4, cross="center")
    if back:
        hit = d.frame(header, str(d.cp("a11y.back")) + " [44 x 44 target]", w=44, h=44, layout=None)
        d.path(hit, "chevron", "M26 12 L16 22 L26 32", (44, 44), stroke="text/primary", sw=2.5)
    if header_extra:
        header_extra(d, header)
    return root


# -- avatar and banner (PS-299) --------------------------------------------------------------------------------------
AVATAR_TEXT = {24: "caption", 32: "small-strong", 36: "small-strong", 40: "body-strong", 48: "body-strong", 80: "display", 96: "display", 112: "display"}


def avatar(d, parent, size, image=None, initial=None, tone="bg/raised", mode="fit", name=None):
    """A round avatar of `size` px. With `image` (a path relative to design/) the picture is placed; without it the fallback
    is the first letter of the name on a flat tone, which is also what a contact with no avatar looks like."""
    box = d.tag(d.frame(parent, name or f"Avatar {size} px", w=size, h=size, layout=None, radius=size / 2, clip=True, fill=tone), "avatar")
    if image:
        d.add("image.place", {"path": image, "parent": box, "name": "Avatar image (placeholder picture)", "x": 0, "y": 0,
                              "width": size, "height": size, "mode": mode})
    else:
        style = AVATAR_TEXT[size]
        line = TEXT_STYLES[style][3]
        d.text(box, "Initial (decorative, hidden from assistive technology)", initial or "?", style, "text/primary", w=size,
               align="center", x=0, y=(size - line) / 2)
    return box


def banner(d, parent, width, height, filled=True, name=None):
    """The banner: a 3 to 1 picture across the top of a profile header. Filled is a gradient standing in for the user's
    photo; without a banner the header shows a flat tone."""
    node = d.frame(parent, name or f"Banner {width} x {height} px (placeholder for the user's photo)", w="fill" if width is None else width,
                   h=height, layout=None, fill=None if filled else "bg/raised")
    if filled:
        d.add("node.create", {"type": "rectangle", "parent": node, "name": "Banner picture", "x": 0, "y": 0, "width": width or 600,
                              "height": height, "props": {"fills": [{"type": "linearGradient", "stops": ["#2f39c9", "#4ea1d3"],
                                                                     "from": [0, 0.2], "to": [1, 0.8]}], "absolute": True}})
    return node


def settings_window(d, name, x, y, active="Devices", menu=None, w=1280, h=800, banner=None, scroll=False):
    """User settings (spec 6.2): side menu plus content. Returns (root, content, banner). With `scroll` the content area
    has no padding of its own: the caller puts a scroll area in it, and the page padding is inside the scrolling content."""
    root = d.frame(None, name, w=w, h=h, layout="v", fill="bg/surface", x=x, y=y, clip=True)
    banner_ref = banner(root) if banner else None
    row = d.frame(root, "Settings", w="fill", h="fill", layout="h", gap=0)
    side = d.frame(row, "Side menu", w=280, h="fill", layout="v", gap=4, pad=[40, 16], fill="bg/panel", main="min")
    d.text(side, "heading", "User settings", "caption", "text/muted")
    for item in menu or []:
        selected = str(item) == active
        entry = d.frame(side, f"Menu item / {item}", w="fill", h=40, layout="h", pad=[0, 12],
                        fill="bg/raised" if selected else None, radius=8, cross="center")
        d.text(entry, _name(item, "label"), str(item), "body-strong" if selected else "body",
               "text/primary" if selected else "text/secondary")
    main = d.frame(row, "Content", w="fill", h="fill", layout="v", pad=0 if scroll else [48, 64], gap=24, cross="min")
    return root, main, banner_ref
