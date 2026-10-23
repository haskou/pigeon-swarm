# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Vertical rhythm of the client designs (user feedback on PS-252, round 2).

The minimum gap between two neighbouring layers in a vertical stack, by the roles of the two layers. Every minimum is a
spacing token. `framecheck.gap_problems` reads the gaps back from the built file and fails below these; NOTES.md section 2
prints this table. A role is set where a painter draws the layer (`Doc.text` for text, `ui.py` for components); frames that
only group other layers have no role and are looked through (the gap is measured between the visible edges).
"""

from tokens import SPACE

TEXT = frozenset({"body", "small", "heading"})
ANY = None

# (name, roles above, roles below, token); the first row that matches a pair wins. ANY matches every role.
RULES = [
    ("bold first line of a notice or card to its text", {"lead"}, ANY, "space/1"),
    ("list row to list row", {"row"}, {"row"}, "space/1"),
    ("label to field", {"label"}, {"input"}, "space/1"),
    ("field to help or error text", {"input"}, {"help"}, "space/1"),
    ("help or error text to the next label", {"field"}, {"field"}, "space/4"),
    ("field group to checkbox", {"field"}, {"checkbox"}, "space/4"),
    ("last content to the sticky footer", ANY, {"footer"}, "space/5"),
    ("title to body", {"title"}, TEXT, "space/2"),
    ("icon to title", {"icon"}, {"title"}, "space/3"),
    ("progress bar to text", {"bar"}, TEXT, "space/2"),
    ("dialog body to buttons", TEXT | {"notice", "field"}, {"actions"}, "space/4"),
    ("paragraph or checkbox help to notice", TEXT, {"notice"}, "space/4"),
    ("notice to paragraph", {"notice"}, TEXT, "space/4"),
    ("paragraph to paragraph", TEXT, TEXT, "space/3"),
    ("paragraph or notice to link or button", TEXT | {"notice", "field"}, {"button"}, "space/3"),
    ("checkbox to its help text", {"checkbox"}, TEXT, "space/1"),
    ("notice or card to anything else", {"notice", "card"}, ANY, "space/3"),
    ("anything else to a notice or card", ANY, {"notice", "card"}, "space/3"),
]
DEFAULT = ("any other pair", "space/2")


def _matches(roles, role):
    return roles is ANY or role in roles


def required_gap(above, below):
    """(minimum gap in px, rule name) for two roles."""
    for name, upper, lower, token in RULES:
        if _matches(upper, above) and _matches(lower, below):
            return SPACE[token], name
    return SPACE[DEFAULT[1]], DEFAULT[0]


def table_rows():
    """Rows for NOTES.md: (rule, above, below, token, px)."""
    def show(roles):
        return "any" if roles is ANY else ", ".join(sorted(roles))
    rows = [(name, show(upper), show(lower), token, SPACE[token]) for name, upper, lower, token in RULES]
    rows.append((DEFAULT[0], "any", "any", DEFAULT[1], SPACE[DEFAULT[1]]))
    return rows
