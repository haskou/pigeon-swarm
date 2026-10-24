# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Builds design/client/foundations/foundations.figcraft (PS-223, criterion 1)."""

import os

import ui
from contrast import check_all, ratio
from figkit import Doc, kebab
from strings import COPY
from tokens import COLORS, RADIUS, SIZE, SPACE, TEXT_STYLES

# board title, frame name (also the PNG name)
BOARDS = []


def board(d, name, x, y, w, h, title, note=None):
    frame = d.frame(None, name, w=w, h=h, layout=None, fill="bg/app", x=x, y=y, clip=True)
    d.text(frame, "board title", title, "title", "text/primary", w=w - 64, x=32, y=24)
    if note:
        d.text(frame, "board note", note, "small", "text/secondary", w=w - 64, x=32, y=64)
    BOARDS.append(name)
    return frame


def label(d, parent, text, x, y, w=200, style="small", color="text/secondary"):
    return d.text(parent, text, text, style, color, w=w, x=x, y=y)


def colour_board(d, x, y):
    groups = {}
    for token, value in COLORS.items():
        groups.setdefault(token.split("/")[0], []).append((token, value))
    h = 140 + sum(60 + ((len(items) + 3) // 4) * 64 for items in groups.values())
    b = board(d, "Colour tokens", x, y, 1400, h, "Colour tokens",
              "Dark theme. Each token is a FigCraft variable in the collection Color. "
              "Screens use tokens only; a raw hex value in a screen is a defect.")
    col = d.frame(b, "Groups", w=1336, h="hug", layout="v", gap=24, x=32, y=110)
    for group, items in groups.items():
        g = d.frame(col, f"Group {group}", w="fill", layout="v", gap=12)
        d.text(g, "group title", group, "heading", "text/primary", w="hug")
        row = d.frame(g, "Swatches", w="fill", layout="h", gap=16, wrap=True)
        for token, value in items:
            cell = d.frame(row, f"Swatch {token}", w=316, h=52, layout="h", gap=12, cross="center")
            d.rect(cell, "chip", 64, 44, fill=token, stroke="border/control", sw=1, radius=8)
            txt = d.frame(cell, "Text", w="fill", layout="v", gap=0)
            d.text(txt, "token", token, "small-strong", "text/primary")
            d.text(txt, "hex", value, "caption", "text/secondary")


def type_board(d, x, y):
    samples = {
        "display": "Welcome to Pigeon Swarm", "display-mobile": "Welcome to Pigeon Swarm",
        "title": "Your recovery seed", "title-mobile": "Your recovery seed",
        "heading": "Choose how to protect this device",
        "body": "Write down all 16 groups in order, exactly as shown.",
        "body-strong": "Show my seed",
        "small": "Spaces are kept exactly as you type them.",
        "small-strong": "Repeat password",
        "caption": "Expires in 1:52",
        "seed": "k3x9 0o1l qz7m a2b8", "seed-mobile": "k3x9 0o1l qz7m a2b8",
        "code": "Group 7 of 16",
    }
    h = 150 + len(TEXT_STYLES) * 64
    b = board(d, "Type scale", x, y, 1400, h, "Type scale",
              "Inter for text and Liberation Mono for the seed and codes (both built into FigCraft and "
              "free under the SIL OFL). Body text is 16 px on desktop and mobile so mobile browsers do not zoom. "
              "In the seed font, 0 (zero) has a dot and o does not; 1 and l differ.")
    col = d.frame(b, "Rows", w=1336, h="hug", layout="v", gap=8, x=32, y=130)
    for name, (family, style, size, line) in TEXT_STYLES.items():
        row = d.frame(col, f"Style {name}", w="fill", h="hug", layout="h", gap=24, cross="center", pad=[6, 0])
        meta = d.frame(row, "meta", w=320, layout="v", gap=0)
        d.text(meta, "name", name, "small-strong", "text/primary")
        d.text(meta, "spec", f"{family} {style}, {size}/{line}", "caption", "text/secondary")
        d.text(row, "sample", samples[name], name, "text/primary", w="fill")


def space_board(d, x, y):
    b = board(d, "Spacing, radius, size", x, y, 1400, 600, "Spacing, radius and size",
              "A 4 px base. Screens use only these steps for gaps and padding.")
    col = d.frame(b, "Spacing", w=640, h="hug", layout="v", gap=10, x=32, y=110)
    d.text(col, "t", "Spacing", "heading", "text/primary", w="hug")
    for name, value in SPACE.items():
        row = d.frame(col, name, w="fill", layout="h", gap=16, cross="center")
        d.text(row, "n", f"{name}  {value} px", "small", "text/secondary", w=140)
        d.rect(row, "bar", value, 20, fill="brand/primary", radius=2)
    col2 = d.frame(b, "Radius", w=640, h="hug", layout="v", gap=16, x=720, y=110)
    d.text(col2, "t", "Radius", "heading", "text/primary", w="hug")
    row = d.frame(col2, "radii", w="fill", layout="h", gap=20, cross="min", wrap=True)
    for name, value in RADIUS.items():
        cell = d.frame(row, name, w=120, layout="v", gap=8)
        d.rect(cell, "sample", 96, 64, fill="bg/raised", stroke="border/control", radius=min(value, 32))
        d.text(cell, "n", f"{name}  {value}", "caption", "text/secondary", w=120)
    d.text(col2, "t2", "Control sizes", "heading", "text/primary", w="hug")
    sizes = d.frame(col2, "sizes", w="fill", layout="v", gap=10)
    for name, value in SIZE.items():
        r = d.frame(sizes, name, w="fill", layout="h", gap=16, cross="center")
        d.text(r, "n", f"{name}  {value} px", "small", "text/secondary", w=220)
        d.rect(r, "bar", 160, value, fill="neutral/button", radius=8)
    d.text(col2, "t3", "Reference frames", "heading", "text/primary", w="hug")
    d.text(col2, "frames", "Desktop 1280 x 800. Mobile 390 x 844 (content scrolls, action bar stays). "
           "Onboarding card 560 wide on desktop. Settings content column 720 wide. "
           "Minimum window size is an open question for the client engineer.",
           "small", "text/secondary")


def contrast_board(d, x, y):
    rows, failures = check_all()
    assert not failures, failures
    text_rows = [r for r in rows if r[3] == 4.5]
    ui_rows = [r for r in rows if r[3] == 3.0 or r[3] == 7.0]
    n = max(len(text_rows), len(ui_rows))
    b = board(d, "Contrast", x, y, 1400, 200 + n * 46, "Contrast check",
              f"{len(rows)} pairs, all pass. Text needs 4.5:1; borders, icons and focus rings need 3:1. "
              "Disabled controls are exempt (WCAG 1.4.3) and always carry a reason line.")
    for col_index, (title, items) in enumerate((("Text, 4.5:1 or more", text_rows),
                                                ("Borders, icons, focus, QR, 3:1 or more", ui_rows))):
        col = d.frame(b, title, w=656, h="hug", layout="v", gap=6, x=32 + col_index * 680, y=120)
        d.text(col, "t", title, "heading", "text/primary", w="hug")
        for fg, bg, value, minimum, text, ok in items:
            row = d.frame(col, f"{fg} on {bg}", w="fill", layout="h", gap=12, cross="center")
            sample = d.frame(row, "sample", w=88, h=36, layout="h", fill=bg, stroke="border/subtle",
                             radius=6, main="center", cross="center")
            d.text(sample, "Aa", "Aa", "body-strong", fg, w="hug")
            d.text(row, "ratio", f"{value:.2f}:1", "small-strong", "text/primary", w=64)
            d.text(row, "result", "Pass" if ok else "FAIL", "small-strong",
                   "success/text" if ok else "danger/text", w=36)
            d.text(row, "label", f"{text} ({fg} on {bg})", "caption", "text/secondary", w="fill")


def button_board(d, x, y):
    kinds = list(ui.BUTTON_KINDS)
    states = ui.BUTTON_STATES
    cell_w, cell_h = 210, 68
    block = len(kinds) * cell_h + 110
    b = board(d, "Button", x, y, 160 + len(states) * cell_w, 150 + 2 * block, "Button",
              "Kinds: primary (one per screen), secondary, danger (confirms a destructive action, never the default focus), "
              "ghost and danger ghost (low emphasis). Medium is 40 px (desktop); large is 48 px (mobile, 44 px target minimum). "
              "Focus is a 2 px white ring outside the button. Loading replaces the label with a spinner and a verb in -ing.")
    combos = []
    for size in ("Md", "Lg"):
        for kind in kinds:
            for state in states:
                combos.append({"Kind": kind, "State": state, "Size": size})
    for size_index, size in enumerate(("Md", "Lg")):
        base = 130 + size_index * block
        label(d, b, "Medium, desktop (40 px)" if size == "Md" else "Large, mobile (48 px)", 32, base, 400, "heading", "text/primary")
        for i, state in enumerate(states):
            label(d, b, state, 160 + i * cell_w, base + 40, 160, "small-strong", "text/secondary")
        for j, kind in enumerate(kinds):
            label(d, b, kind, 32, base + 96 + j * cell_h + 10, 120)

    refs = []
    for index, combo in enumerate(combos):
        size_index = 0 if combo["Size"] == "Md" else 1
        within = index - size_index * len(kinds) * len(states)
        j, i = divmod(within, len(states))
        px, py = 160 + i * cell_w, 130 + size_index * block + 96 + j * cell_h
        text = "Checking" if combo["State"] == "loading" else "Continue"
        frame = ui.button(d, b, text, combo["Kind"], combo["State"], combo["Size"].lower(), "hug")
        d.add("node.set", {"id": frame, "x": px, "y": py})
        d.add("component.create", {"ids": [frame]})
        d.add("object.rename", {"ids": [frame], "name": ", ".join(f"{k}={v}" for k, v in combo.items())})
        refs.append(frame)
        if within == len(kinds) * len(states) - 1:
            d.add("component.combineVariants", {"ids": refs})
            refs = []


def field_board(d, x, y):
    kinds = [("Text", "text"), ("Password", "password"), ("Seed group", "seed4")]
    states = ui.FIELD_STATES
    cell_w, cell_h = 330, 118
    cols = 3
    rows_per_kind = 3
    block = rows_per_kind * (cell_h + 20) + 90
    b = board(d, "Text field", x, y, 70 + cols * cell_w, 130 + 4 * block, "Text field",
              "Label above, helper or error below. Error text always has an icon and words (never colour alone). "
              "The edge is 3:1 against its surround. Password: masked, with an explicit Show control; the field is cleared after submit. "
              "Seed group: 4 characters in the mono face. Large (48 px) for mobile. With focus and an error at once, the white focus edge wins and the icon and sentence still carry the error. "
              "Secret fields (password, seed, restore seed, group answer) switch off spellcheck, autocorrect, keyboard learning and autofill, also after Show.")
    sample = {"text": ("Node address", "node.example.org", "Paste an address"),
              "password": ("Password", "correct horse battery", "Type your password"),
              "seed4": ("Group 7", "k3x9", "4 characters")}
    refs = []
    blocks = [(name, kind, "Md") for name, kind in kinds] + [("Text", "text", "Lg")]
    for block_index, (kind_name, kind, size) in enumerate(blocks):
        base = 120 + block_index * block
        label(d, b, f"{kind_name}, {'desktop (40 px)' if size == 'Md' else 'mobile (48 px)'}", 32, base, 500, "heading", "text/primary")
        for i, state in enumerate(states):
            r, c = divmod(i, cols)
            px = 32 + c * cell_w
            py = base + 64 + r * (cell_h + 20)
            lab, val, ph = sample[kind]
            filled = state in ("focus", "filled", "error", "error-focus", "disabled", "hover")
            frame = ui.field(
                d, b, lab, value=val if filled else None, placeholder=ph if not filled else None,
                state=state, kind=kind, w=300, size=size.lower(),
                helper="Helper text says what to type." if state in ("default", "hover", "focus", "filled") else None,
                error="This does not look right. Check it and try again." if state in ("error", "error-focus") else None,
                trailing="Show" if kind == "password" else None)
            d.add("node.set", {"id": frame, "x": px, "y": py})
            d.add("component.create", {"ids": [frame]})
            d.add("object.rename", {"ids": [frame], "name": f"Kind={kind_name}, State={state}, Size={size}"})
            refs.append(frame)
        d.add("component.combineVariants", {"ids": refs})
        refs = []


def notice_board(d, x, y):
    b = board(d, "Notice", x, y, 1400, 940, "Notice",
              "Inline or banner. A notice states a fact or a risk and is not dismissible (security rule: warnings are not "
              "dismissed by accident). Every kind has an icon, a title and words. Banner variants are the persistent T1 and T2 key-store notices.")
    sample = {"info": ("This node stores only encrypted data", "It cannot read your messages."),
              "success": ("Device removed", "Contacts will stop accepting it as they receive the update."),
              "warning": ("No hardware or system key store", "Your data depends on your password alone. Use a long password."),
              "danger": ("The device key is unavailable", "Nothing was deleted. Restore your account from your recovery seed.")}
    refs = []
    for i, kind in enumerate(ui.NOTICE_KINDS):
        for j, with_body in enumerate((True, False)):
            title, body = sample[kind]
            frame = ui.notice(d, b, kind, title, body if with_body else None, w=620)
            d.add("node.set", {"id": frame, "x": 32 + j * 660, "y": 130 + i * 150})
            d.add("component.create", {"ids": [frame]})
            d.add("object.rename", {"ids": [frame], "name": f"Kind={kind.capitalize()}, Body={'Yes' if with_body else 'No'}"})
            refs.append(frame)
    d.add("component.combineVariants", {"ids": refs})
    label(d, b, "Persistent banner (full width, sits under the title bar)", 32, 750, 800, "heading", "text/primary")
    banner = ui.notice(d, b, "warning", "No hardware or system key store",
                       "Your data depends on your password alone. Use a long password.", w=1336)
    d.add("node.set", {"id": banner, "x": 32, "y": 790})


def card_board(d, x, y):
    b = board(d, "Card", x, y, 1400, 860, "Card",
              "Static card groups content. Choice card is a selectable option (radio): the edge is 3:1, selected adds a thicker edge and a filled radio "
              "(not colour alone), focus is a white 2 px ring. Device card shows where the key lives with a badge.")
    refs = []
    for i, state in enumerate(ui.CARD_STATES):
        frame = ui.choice_card(d, b, "Use a password", "Recommended. A password adds a second lock on top of this computer's key.",
                               state=state, w=420)
        d.add("node.set", {"id": frame, "x": 32 + (i % 3) * 450, "y": 130 + (i // 3) * 140})
        d.add("component.create", {"ids": [frame]})
        d.add("object.rename", {"ids": [frame], "name": f"Type=Choice, State={state.capitalize()}"})
        refs.append(frame)
    static = ui.static_card(d, b, w=420)
    d.text(static, "t", "Static card", "body-strong")
    d.text(static, "b", "Groups related content. Not interactive.", "small", "text/secondary")
    d.add("node.set", {"id": static, "x": 32 + 2 * 450, "y": 130 + 140})
    d.add("component.create", {"ids": [static]})
    d.add("object.rename", {"ids": [static], "name": "Type=Static, State=Default"})
    refs.append(static)
    d.add("component.combineVariants", {"ids": refs})
    label(d, b, "Device card (used in Devices)", 32, 460, 600, "heading", "text/primary")
    for i, (name, kind, text, note) in enumerate((
            ("This laptop", "hardware", "Hardware-protected", "This device. Added 12 Oct 2026."),
            ("Phone", "system", "System login", "Last active today. Added 3 Oct 2026."),
            ("Browser on a shared PC", "less-secure", "Browser (less secure)", "Last active 2 days ago."))):
        card = ui.static_card(d, b, f"Device card / {i + 1}", w=420, pad=16, gap=8)
        row = d.frame(card, "row", w="fill", layout="h", gap=12, cross="center", main="spaceBetween")
        d.text(row, "name", name, "body-strong", w="fill")
        ui.badge_chip(d, row, kind, text)
        d.text(card, "note", note, "small", "text/secondary")
        d.add("node.set", {"id": card, "x": 32 + i * 450, "y": 500})


def other_board(d, x, y):
    b = board(d, "Checkbox, badge, progress, dialog, icons", x, y, 1400, 1180, "Checkbox, badge, progress, dialog, icons")
    label(d, b, "Checkbox (the whole row is the hit area; a checked box keeps a 2 px edge)", 32, 110, 900, "heading", "text/primary")
    refs = []
    for i, state in enumerate(ui.CHECK_STATES):
        frame = ui.checkbox(d, b, "I have written down all 16 groups", state, w=420)
        d.add("node.set", {"id": frame, "x": 32 + (i % 3) * 450, "y": 156 + (i // 3) * 64})
        d.add("component.create", {"ids": [frame]})
        d.add("object.rename", {"ids": [frame], "name": f"State={state.capitalize()}"})
        refs.append(frame)
    d.add("component.combineVariants", {"ids": refs})
    label(d, b, "Badge (where a key lives, plus This device)", 32, 300, 700, "heading", "text/primary")
    for i, (kind, text) in enumerate((("hardware", "Hardware-protected"), ("system", "System login"),
                                      ("password", "Password only"), ("less-secure", "Browser (less secure)"),
                                      ("neutral", "This device"))):
        chip = ui.badge_chip(d, b, kind, text)
        d.add("node.set", {"id": chip, "x": 32 + i * 240, "y": 348})
    label(d, b, "Progress (invitation countdown)", 32, 410, 700, "heading", "text/primary")
    for i, f in enumerate((1.0, 0.5, 0.1)):
        bar = ui.progress(d, b, f)
        d.add("node.set", {"id": bar, "x": 32 + i * 360, "y": 458})
    label(d, b, "Icons", 32, 500, 300, "heading", "text/primary")
    for i, kind in enumerate(("info", "check", "warning", "danger")):
        ic = ui.icon(d, b, kind, 32)
        d.add("node.set", {"id": ic, "x": 32 + i * 80, "y": 548})
    label(d, b, "Dialog (Esc or a click outside closes it without confirming; the safe action has the focus)", 32, 620, 1300, "heading", "text/primary")
    dlg = ui.dialog(d, b, "Remove this device?", "Your contacts will stop accepting messages from it.",
                    [{"label": "Cancel", "kind": "secondary", "state": "focus"},
                     {"label": "Remove device", "kind": "danger"}])
    d.add("node.set", {"id": dlg, "x": 32, "y": 668})
    label(d, b, "Seed groups", 32, 900, 400, "heading", "text/primary")
    groups = ["k3x9", "0o1l", "qz7m", "a2b8"]
    grid = ui.seed_grid(d, b, groups, 4, w=640)
    d.add("node.set", {"id": grid, "x": 32, "y": 944})
    qr = ui.qr_panel(d, b, 120)
    d.add("node.set", {"id": qr, "x": 760, "y": 900})
    label(d, b, "QR panel (placeholder pattern, not scannable)", 760, 1060, 500, "caption", "text/muted")


def growth_board(d, x, y):
    b = board(d, "Menu, inline control, text growth", x, y, 1400, 1040, "Menu item, inline control, text growth",
              "Text grows when it is translated or when the user raises the system text size. Buttons and badges hug their text and may wrap to two lines; "
              "a button row that does not fit (or that would pass about 40 percent growth of its text) stacks full width with the primary action first. "
              "Dates, sizes and times are formatted for the user's locale.")
    label(d, b, "Side-menu item (settings): default, hover, selected, focus", 32, 130, 900, "heading", "text/primary")
    for i, state in enumerate(("default", "hover", "selected", "focus")):
        item = ui.menu_item(d, b, "Security and recovery", state, w=300)
        d.add("node.set", {"id": item, "x": 32 + i * 330, "y": 176})
    label(d, b, "Inline Show control: default, keyboard focus, pressed (the text is shown; the control says Hide)", 32, 250, 1300, "heading", "text/primary")
    variants = (("default", dict(value="correct horse battery", trailing="Show", trailing_focus=False, reveal=False)),
                ("focus", dict(value="correct horse battery", trailing="Show", trailing_focus=True, reveal=False)),
                ("pressed", dict(value="correct horse battery", trailing="Hide", trailing_focus=False, reveal=True)))
    for i, (name, kw) in enumerate(variants):
        fld = ui.field(d, b, "Password", kind="password", w=300, size="md", **kw)
        d.add("node.set", {"id": fld, "x": 32 + i * 330, "y": 296})
    label(d, b, "Button row that fits (desktop)", 32, 420, 900, "heading", "text/primary")
    row = d.frame(b, "Row fits", w=560, h="hug", layout="h", gap=12, pad=[16, 16], fill="bg/surface",
                  stroke="border/subtle", radius=12, main="spaceBetween", cross="center")
    ui.button(d, row, "Back", "ghost")
    right = d.frame(row, "right", w="hug", layout="h", gap=12)
    ui.button(d, right, "Use another way", "secondary")
    ui.button(d, right, "Retry", "primary")
    d.add("node.set", {"id": row, "x": 32, "y": 466})
    label(d, b, "The same row with longer text (about 40 percent more): stack, primary first, labels may wrap", 32, 560, 1300, "heading", "text/primary")
    # gap=16 matches this frame's own side pad (16, below): a stacked pair reads as evenly
    # spaced, not cramped (PS-517, the gap between stacked buttons equals the component's
    # horizontal side margin).
    stack = d.frame(b, "Row stacked", w=560, h="hug", layout="v", gap=16, pad=[16, 16], fill="bg/surface",
                    stroke="border/subtle", radius=12)
    ui.button(d, stack, "Retry now and ask for my password again", "primary", "default", "md", "fill")
    ui.button(d, stack, "Use a different way to unlock this computer", "secondary", "default", "md", "fill")
    ui.button(d, stack, "Back", "ghost", "default", "md", "fill")
    d.add("node.set", {"id": stack, "x": 32, "y": 606})
    label(d, b, "Badge with a long translation wraps to two lines (it never truncates)", 32, 850, 1300, "heading", "text/primary")
    wrap = d.frame(b, "Badge wrap", w=140, h="hug", layout="h", gap=0)
    ui.badge_chip(d, wrap, "hardware", "Hardware-protected by this computer", w="fill")
    d.add("node.set", {"id": wrap, "x": 32, "y": 896})


def build_foundations():
    """Return the Doc with every board. Pages: Tokens and Components."""
    d = Doc(copy=COPY, bind=True)
    d.define_variables()
    scratch = d.frame(None, "scratch", w=300, h=300, layout="v", x=-1000, y=-1000)
    d.define_text_styles(scratch)
    d.add("edit.delete", {"ids": [scratch]})
    d.add("page.rename", {"index": 0, "name": "Tokens"})
    colour_board(d, 0, 0)
    type_board(d, 1500, 0)
    space_board(d, 0, 1900)
    contrast_board(d, 1500, 1900)
    d.add("page.add", {"name": "Components"})
    d.add("page.select", {"index": 1})
    button_board(d, 0, 0)
    field_board(d, 1600, 0)
    notice_board(d, 0, 1500)
    card_board(d, 1500, 1500)
    other_board(d, 0, 2600)
    growth_board(d, 1500, 2600)
    return d
