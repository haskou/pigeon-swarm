# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Design tokens of direction A, "Nest". One source for colour, type, spacing and corners.

`build.py` writes them into FigCraft variables and text styles; every layer takes its
colour from a variable and its type from a style. `CONTRAST` is checked at build time
and the build stops when a pair is below its minimum.
"""

# name -> (value, what it is for). A value is a hex colour (8 digits carry alpha) or
# ("alpha", other token, opacity): that token's colour at this opacity.
COLORS = {
    "bg/rail": ("#0e0f23", "Left bar, first-run background"),
    "bg/panel": ("#161831", "Side column, cards, modals"),
    "bg/chat": ("#1b1e3c", "Conversation"),
    "bg/raised": ("#272b55", "Composer, neutral buttons"),
    "bg/field": ("#111329", "Inputs, wells, user panel"),
    "bg/stage": ("#0a0b1c", "Call stage"),
    "bg/hover": ("#a0aaff12", "Hovered row or message"),
    "bg/active": ("#6e7aff33", "Open row, own reaction"),
    "bg/scrim": ("#050614b8", "Behind a sheet or over video"),
    "bg/viewer": ("#050614fa", "Behind a photo opened full size"),
    "bg/in-call": ("#123a31", "The small call bar"),
    "text/1": ("#eef0ff", "Names, messages, titles"),
    "text/2": ("#b9bde3", "Supporting sentences"),
    "text/3": ("#9297c4", "Times, hints, placeholders"),
    "text/brand": ("#a9b0ff", "Links"),
    "text/contact": ("#ffb39a", "Default of a name in a chat; each person's own colour replaces it (usercolor.py)"),
    "text/on-brand": ("#ffffff", "Label on brand, call and avatar colours"),
    "text/on-light": ("#0a0b1c", "Icon on a white call button"),
    "text/on-orange": ("#1d1300", "Number on an unread badge"),
    "brand": ("#4f5bff", "The one main action of a screen"),
    "teal": ("#3ad6b5", "Private, verified, connected, who is talking"),
    "teal/bg": (("alpha", "teal", 0.14), "Chip behind teal text"),
    "orange": ("#ffa23e", "Needs a look: unread, not verified"),
    "orange/bg": (("alpha", "orange", 0.14), "Chip or note behind orange"),
    "danger": ("#ff8089", "Stops you: keys changed, failed, destructive"),
    "danger/bg": (("alpha", "danger", 0.13), "Bar behind a danger message"),
    "danger/edge": (("alpha", "danger", 0.4), "Edge of a danger bar"),
    "paper": ("#ffffff", "QR code panel; a QR code is always dark on light"),
    "border/soft": ("#aab4ff1a", "Dividers"),
    "border/strong": ("#aab4ff47", "Card and chip edges"),
    "border/field": ("#aab4ff80", "Input edge (3:1)"),
    "border/focus": ("#ffffff", "Keyboard focus ring"),
    "call/end": ("#d1343b", "Hang up, decline, sharing bar"),
    "call/go": ("#197f56", "Answer"),
    "call/on": ("#ffffff", "Camera or screen is shared"),
    "call/off": ("#4a1c26", "Microphone or hearing is off"),
    "call/off-text": ("#ffb3b9", "Icon and line of an off state"),
    "avatar/1": ("#be4460", "Casa network mark, community marks"),
    "avatar/2": ("#2b7699", "Public network mark, community marks"),
    "avatar/3": ("#9c650c", "Taller network mark, community marks"),
    "avatar/4": ("#6b5ad0", "Community marks; default of the Avatar component"),
    "avatar/5": ("#28805e", "Community marks"),
}

# name -> (family, style, size, line height). Inter and Liberation Mono are built into FigCraft.
TEXT = {
    "title": ("Inter", "Bold", 26, 32),
    "heading": ("Inter", "Bold", 19, 25),
    "name": ("Inter", "Bold", 16, 22),
    "body": ("Inter", "Regular", 15, 22),
    "body/strong": ("Inter", "SemiBold", 15, 22),
    "support": ("Inter", "Regular", 13.5, 19),
    "support/strong": ("Inter", "SemiBold", 13.5, 19),
    "label": ("Inter", "SemiBold", 12.5, 17),
    "time": ("Inter", "Regular", 12, 16),
    "badge": ("Inter", "Bold", 11, 14),
    "tab": ("Inter", "SemiBold", 11.5, 15),
    "code": ("Liberation Mono", "Regular", 18, 26),
    "code/small": ("Liberation Mono", "Regular", 12.5, 17),
}

SPACE = {"space/1": 4, "space/2": 8, "space/3": 12, "space/4": 16, "space/5": 20, "space/6": 24, "space/7": 36}
RADIUS = {"radius/sm": 10, "radius/md": 14, "radius/lg": 18, "radius/xl": 24, "radius/slot": 16, "radius/pill": 999}

# (what, foreground, background, backdrop under a see-through background or None, minimum)
CONTRAST = [(f"{f} on {b}", f, b, None, 4.5) for b in ("bg/rail", "bg/panel", "bg/chat", "bg/raised", "bg/field")
            for f in ("text/1", "text/2", "text/3")] + [
    ("link on chat", "text/brand", "bg/chat", None, 4.5), ("link on panel", "text/brand", "bg/panel", None, 4.5),
    ("contact name on chat", "text/contact", "bg/chat", None, 4.5),
    ("primary button label", "text/on-brand", "brand", None, 4.5),
    ("open row name", "text/1", "bg/active", "bg/panel", 4.5), ("open row preview", "text/3", "bg/active", "bg/panel", 4.5),
    ("hovered message", "text/1", "bg/hover", "bg/chat", 4.5), ("line about a contact's devices", "text/2", "bg/hover", "bg/chat", 4.5),
    ("verified chip", "teal", "teal/bg", "bg/chat", 4.5), ("warning chip", "orange", "orange/bg", "bg/panel", 4.5),
    ("info chip", "text/brand", "bg/active", "bg/panel", 4.5),
    ("danger text on chat", "danger", "bg/chat", None, 4.5), ("orange text on chat", "orange", "bg/chat", None, 4.5), ("orange text in an open row", "orange", "bg/active", "bg/panel", 4.5), ("danger text on panel", "danger", "bg/panel", None, 4.5),
    ("paused bar text", "text/2", "danger/bg", "bg/chat", 4.5),
    ("unread badge", "text/on-orange", "orange", None, 4.5),
    ("answer label", "text/on-brand", "call/go", None, 4.5), ("decline label", "text/on-brand", "call/end", None, 4.5),
    ("off call button icon", "call/off-text", "call/off", None, 3), ("deafened line", "call/off-text", "bg/stage", None, 4.5),
    ("on call button icon", "text/on-light", "call/on", None, 3),
    ("field edge on panel", "border/field", "bg/panel", None, 3), ("focus ring on chat", "border/focus", "bg/chat", None, 3),
    ("talking ring on stage", "teal", "bg/stage", None, 3),
    ("not built yet label", "text/1", "bg/raised", None, 4.5), ("not built yet detail", "text/2", "bg/raised", None, 4.5),
    ("not built yet icon on badge", "text/1", "bg/field", None, 4.5), ("focus ring on the marker", "border/focus", "bg/raised", None, 3),
    ("focus ring on panel", "border/focus", "bg/panel", None, 3),
    ("link on a warning box", "text/brand", "orange/bg", "bg/panel", 4.5), ("text on a warning box", "text/2", "orange/bg", "bg/panel", 4.5),
    ("text on the notice bar", "text/1", "orange/bg", "bg/rail", 4.5), ("icon on the notice bar", "orange", "orange/bg", "bg/rail", 3),
    ("link on field", "text/brand", "bg/field", None, 4.5), ("link on raised", "text/brand", "bg/raised", None, 4.5),
    ("handle on a selected row", "text/2", "bg/active", "bg/chat", 4.5), ("name on a selected row", "text/1", "bg/active", "bg/chat", 4.5),
    ("focus ring on field", "border/focus", "bg/field", None, 3), ("focus ring on rail", "border/focus", "bg/rail", None, 3),
    ("focus ring on a selected row", "border/focus", "bg/active", "bg/panel", 3), ("focus ring on raised", "border/focus", "bg/raised", None, 3),
] + [(f"initial on avatar/{i}", "text/on-brand", f"avatar/{i}", None, 4.5) for i in range(1, 6)]


def rgba(token):
    """The colour of a token as (r, g, b, a) with a in 0..1."""
    value = COLORS[token][0]
    if isinstance(value, tuple):
        r, g, b, _ = rgba(value[1])
        return r, g, b, value[2]
    h = value.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), (int(h[6:8], 16) / 255 if len(h) == 8 else 1.0)


def _over(top, under):
    a = top[3]
    return tuple(top[i] * a + under[i] * (1 - a) for i in range(3)) + (1.0,)


def _lum(c):
    def ch(v):
        v /= 255
        return v / 12.92 if v <= .03928 else ((v + .055) / 1.055) ** 2.4
    return .2126 * ch(c[0]) + .7152 * ch(c[1]) + .0722 * ch(c[2])


def ratio(fg, bg, backdrop=None):
    """WCAG 2.1 contrast of two tokens; a see-through background is flattened on `backdrop`."""
    under = _over(rgba(bg), rgba(backdrop)) if backdrop else rgba(bg)
    hi, lo = sorted((_lum(_over(rgba(fg), under)), _lum(under)), reverse=True)
    return (hi + .05) / (lo + .05)


def flat_hex(token, backdrop=None):
    c = _over(rgba(token), rgba(backdrop)) if backdrop else rgba(token)
    return "#%02x%02x%02x" % tuple(round(v) for v in c[:3])


def check_contrast():
    bad = [(w, round(ratio(f, b, d), 2), m) for w, f, b, d, m in CONTRAST if ratio(f, b, d) < m]
    if bad:
        raise SystemExit(f"contrast below minimum: {bad}")
    return len(CONTRAST)


# One source for every CSS copy of these tokens: pages outside FigCraft (the landing page)
# paste the block that `css()` prints, and test_tokens.py fails when a pasted copy drifts.
def css():
    """The tokens as a CSS `:root` block: `bg/rail` becomes `--bg-rail`, sizes are in px."""
    lines = []
    for name, (value, _) in COLORS.items():
        if isinstance(value, tuple):
            r, g, b, a = rgba(name)
            value = f"rgba({r}, {g}, {b}, {a:g})"
        lines.append(f"--{name.replace('/', '-')}: {value};")
    for table in (SPACE, RADIUS):
        lines += [f"--{name.replace('/', '-')}: {px}px;" for name, px in table.items()]
    return ":root {\n" + "".join(f"  {line}\n" for line in lines) + "}"


if __name__ == "__main__":
    import sys

    if sys.argv[1:] != ["--css"]:
        raise SystemExit("usage: tokens.py --css")
    print(css())
