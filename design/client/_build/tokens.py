# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Design tokens of the Pigeon Swarm client (PS-223).

One source of truth for colour, type, spacing and size. The build script
writes these into FigCraft variables and text styles, and every painter in
`ui.py` reads them from here, so a screen can never use a value that is not a
token. The contrast pairs at the bottom are checked by `contrast.py`; the
build stops when one fails.
"""

# Colour tokens, dark theme (the only theme in v1; a light theme is an open
# question in NOTES.md). Names are `group/role`; they become FigCraft
# variables in the collection "Color".
COLORS = {
    # Surfaces
    "bg/app": "#1e1f22",         # window background, rail, input wells
    "bg/panel": "#2b2d31",       # side panels, banners
    "bg/surface": "#313338",     # main surface, cards
    "bg/raised": "#383a40",      # selected or raised rows
    "bg/field": "#1e1f22",       # text field well
    "bg/scrim": "#000000",       # dialog backdrop (used at 60 % opacity)
    # Text
    "text/primary": "#f2f3f5",
    "text/secondary": "#b5bac1",
    "text/muted": "#a0a5ad",     # still >= 4.5:1 on every surface
    "text/on-brand": "#ffffff",
    "text/on-solid-dark": "#111214",  # dark label on amber or green fills
    "text/link": "#a4abff",
    # Borders and focus (UI components need >= 3:1)
    "border/control": "#80848e",
    "border/subtle": "#4e5058",  # decorative dividers only, never a control edge
    "border/focus": "#ffffff",
    # Brand (logo blue #4450fc)
    "brand/primary": "#4450fc",
    "brand/hover": "#3a45e6",
    "brand/pressed": "#2f39c9",
    # Neutral button
    "neutral/button": "#4e5058",
    "neutral/button-hover": "#5a5d66",
    "neutral/button-pressed": "#43454c",
    # Danger
    "danger/solid": "#da373c",
    "danger/hover": "#c4292e",
    "danger/pressed": "#a82327",
    "danger/text": "#ff8a8d",
    "danger/bg": "#3a2326",
    # Warning
    "warning/solid": "#f0b232",
    "warning/text": "#f5c451",
    "warning/bg": "#3a3120",
    # Success
    "success/solid": "#23a559",
    "success/text": "#57d38c",
    "success/bg": "#1f3a2a",
    # Info
    "info/solid": "#4ea1d3",
    "info/text": "#7cc0ea",
    "info/bg": "#1f2f3b",
    # QR code panel (a QR code is always dark on light)
    "qr/paper": "#ffffff",
    "qr/ink": "#111214",
    # Disabled (exempt from the contrast rule, always paired with a reason)
    "disabled/bg": "#3a3c43",
    "disabled/text": "#80848e",
}

# Text styles: name -> (font family, font style, size, line height).
# Inter ships Regular, SemiBold and Bold; Liberation Mono ships Regular and Bold.
TEXT_STYLES = {
    "display": ("Inter", "SemiBold", 32, 40),
    "display-mobile": ("Inter", "SemiBold", 28, 36),
    "title": ("Inter", "SemiBold", 24, 32),
    "title-mobile": ("Inter", "SemiBold", 22, 30),
    "heading": ("Inter", "SemiBold", 18, 26),
    "body": ("Inter", "Regular", 16, 24),
    "body-strong": ("Inter", "SemiBold", 16, 24),
    "small": ("Inter", "Regular", 14, 20),
    "small-strong": ("Inter", "SemiBold", 14, 20),
    "caption": ("Inter", "Regular", 13, 18),
    "seed": ("Liberation Mono", "Regular", 22, 32),
    "seed-mobile": ("Liberation Mono", "Regular", 18, 28),
    "code": ("Liberation Mono", "Regular", 16, 24),
}

# Spacing scale (px). Variables "space/1" .. "space/8".
SPACE = {"space/1": 4, "space/2": 8, "space/3": 12, "space/4": 16,
         "space/5": 24, "space/6": 32, "space/7": 48, "space/8": 64}

RADIUS = {"radius/sm": 4, "radius/md": 8, "radius/lg": 12, "radius/pill": 999}

# Control sizes. Mobile targets are at least 44 px (accessibility review).
SIZE = {"control/desktop": 40, "control/mobile": 48, "target/min-mobile": 44}

# (foreground token, background token, minimum ratio, what it is)
# 4.5 for text, 3.0 for UI component edges, icons and focus rings (README).
CONTRAST_PAIRS = [
    ("text/primary", "bg/surface", 4.5, "Body text on a card"),
    ("text/secondary", "bg/surface", 4.5, "Secondary text on a card"),
    ("text/muted", "bg/surface", 4.5, "Muted text and placeholders on a card"),
    ("text/primary", "bg/panel", 4.5, "Body text on a panel"),
    ("text/secondary", "bg/panel", 4.5, "Secondary text on a panel"),
    ("text/muted", "bg/panel", 4.5, "Muted text on a panel"),
    ("text/primary", "bg/app", 4.5, "Body text on the window background"),
    ("text/secondary", "bg/app", 4.5, "Secondary text on the window background"),
    ("text/muted", "bg/app", 4.5, "Muted text on the window background"),
    ("text/primary", "bg/field", 4.5, "Typed text in a text field"),
    ("text/muted", "bg/field", 4.5, "Placeholder in a text field"),
    ("text/primary", "bg/raised", 4.5, "Text on a selected row"),
    ("text/secondary", "bg/raised", 4.5, "Secondary text on a selected row"),
    ("text/muted", "bg/raised", 4.5, "Muted text on a selected row"),
    ("text/link", "bg/surface", 4.5, "Link and ghost button label on a card"),
    ("text/link", "bg/panel", 4.5, "Link and ghost button label on a panel"),
    ("text/on-brand", "brand/primary", 4.5, "Primary button label"),
    ("text/on-brand", "brand/hover", 4.5, "Primary button label, hover"),
    ("text/on-brand", "brand/pressed", 4.5, "Primary button label, pressed"),
    ("text/primary", "neutral/button", 4.5, "Secondary button label"),
    ("text/primary", "neutral/button-hover", 4.5, "Secondary button label, hover"),
    ("text/primary", "neutral/button-pressed", 4.5, "Secondary button label, pressed"),
    ("text/on-brand", "danger/solid", 4.5, "Danger button label"),
    ("text/on-brand", "danger/hover", 4.5, "Danger button label, hover"),
    ("text/on-brand", "danger/pressed", 4.5, "Danger button label, pressed"),
    ("text/primary", "danger/bg", 4.5, "Notice text, danger"),
    ("danger/text", "danger/bg", 4.5, "Notice title and error text, danger"),
    ("danger/text", "bg/surface", 4.5, "Error text under a field"),
    ("danger/text", "bg/field", 4.5, "Error text on the field well"),
    ("text/primary", "warning/bg", 4.5, "Notice text, warning"),
    ("warning/text", "warning/bg", 4.5, "Notice title, warning"),
    ("text/primary", "success/bg", 4.5, "Notice text, success"),
    ("success/text", "success/bg", 4.5, "Notice title, success"),
    ("text/primary", "info/bg", 4.5, "Notice text, info"),
    ("info/text", "info/bg", 4.5, "Notice title, info"),
    ("text/on-solid-dark", "warning/solid", 4.5, "Label on an amber fill"),
    ("text/on-solid-dark", "success/solid", 4.5, "Label on a green fill"),
    ("border/control", "bg/surface", 3.0, "Control edge on a card"),
    ("border/control", "bg/field", 3.0, "Text field edge on its well"),
    ("border/control", "bg/panel", 3.0, "Control edge on a panel"),
    ("border/control", "bg/app", 3.0, "Control edge on the window background"),
    ("border/focus", "bg/surface", 3.0, "Focus ring on a card"),
    ("border/focus", "bg/app", 3.0, "Focus ring on the window background"),
    ("border/focus", "brand/primary", 3.0, "Focus ring against the primary button"),
    ("border/focus", "danger/solid", 3.0, "Focus ring against the danger button"),
    ("border/focus", "neutral/button", 3.0, "Focus ring against the secondary button"),
    ("text/link", "bg/raised", 4.5, "Ghost button label, hover, on a raised row"),
    ("text/link", "bg/surface", 3.0, "Checked checkbox edge on a card"),
    ("text/link", "bg/raised", 3.0, "Selected-card edge on a raised row"),
    ("qr/ink", "qr/paper", 7.0, "QR code modules on their light panel"),
    ("text/on-solid-dark", "danger/text", 4.5, "Glyph on the danger icon"),
    ("text/on-solid-dark", "info/solid", 4.5, "Glyph on the info icon"),
    ("danger/text", "bg/surface", 3.0, "Error field edge on a card"),
    ("warning/solid", "warning/bg", 3.0, "Warning icon on its notice"),
    ("success/solid", "success/bg", 3.0, "Success icon on its notice"),
    ("info/solid", "info/bg", 3.0, "Info icon on its notice"),
    ("danger/text", "danger/bg", 3.0, "Danger icon on its notice"),
]
