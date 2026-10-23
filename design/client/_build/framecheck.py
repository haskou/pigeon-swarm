# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The frame assertion of PS-223: no content may exceed its device frame unless the frame
is marked scrolling. Pure functions, so the self-test needs no FigCraft and no Docker."""

from dataclasses import dataclass, field
from types import SimpleNamespace

from rhythm import required_gap

DESKTOP_H = 800
MOBILE_H = 844
BODY_PAD = 32
SETTINGS_PAD = 48


def frame_problems(screens, heights):
    """`screens`: objects with sid, platform, kind, scrollable; `heights`: sid -> {name: height}."""
    problems = []
    for s in screens:
        h = heights[s.sid]
        device_h = MOBILE_H if s.platform == "mobile" else DESKTOP_H
        if abs(h["root"] - device_h) > 0.5:
            problems.append(f"{s.sid}: frame is {h['root']} high, the device is {device_h}")
        if s.platform == "mobile":
            if not s.scrollable and h["content"] > h["viewport"] + 0.5:
                problems.append(f"{s.sid}: content {h['content']} exceeds its scroll area {h['viewport']} and the frame is not marked scrolling")
        elif s.kind == "window":
            pass  # a whole window drawn by the builder: only the frame height is asserted, above
        elif s.kind == "settings":
            if not s.scrollable and h["content"] > h["main"] - 2 * SETTINGS_PAD + 0.5:
                problems.append(f"{s.sid}: content {h['content']} exceeds the settings area {h['main'] - 2 * SETTINGS_PAD}")
        else:
            avail = h["body"] - 2 * BODY_PAD
            if not s.scrollable and h["card"] > avail + 0.5:
                problems.append(f"{s.sid}: card {h['card']} exceeds the window {avail} and the frame is not marked scrolling")
            if s.scrollable and abs(h["card"] - avail) > 1:
                problems.append(f"{s.sid}: scrolling card is {h['card']}, expected {avail}")
    return problems


# ---- horizontal fit (user feedback on PS-252: nothing may be wider than its container) ----------------------------
EPS = 0.05  # FigCraft bounds are floats; anything above this is a real overflow


@dataclass
class Box:
    """One layer as the width check sees it. `x` and `w` are absolute. `layout` is True for an auto-layout frame
    (children must sit inside its padding, and the padding includes an inside stroke, as FigCraft lays it out)."""
    name: str
    kind: str = "FRAME"
    x: float = 0.0
    w: float = 0.0
    pad_l: float = 0.0
    pad_r: float = 0.0
    layout: bool = False
    absolute: bool = False
    clip: bool = False
    outside_stroke: float = 0.0
    wraps: bool = False          # text that wraps inside a fixed width
    longest_word: float = 0.0    # natural width of its longest word, measured by FigCraft
    y: float = 0.0               # absolute top and height, for the vertical rhythm check
    h: float = 0.0
    vertical: bool = False       # auto layout that stacks its children top to bottom
    role: str = None             # rhythm role (rhythm.py); None for frames that only group other layers
    divider: bool = False        # a sticky footer with a visible top separation (a 1 px line)
    children: list = field(default_factory=list)

    @property
    def bottom(self):
        return self.y + self.h

    @property
    def right(self):
        return self.x + self.w

    @property
    def inner_left(self):
        return self.x + self.pad_l if self.layout else self.x

    @property
    def inner_right(self):
        return self.right - self.pad_r if self.layout else self.right


def _fmt(value):
    return f"{value:.2f}".rstrip("0").rstrip(".")


def box_problems(root, label):
    """Every child's x-range must fit inside its parent's content box (after padding, and for a scroll area after the
    scroll-bar gutter). Absolute children (fades, scroll bars, scrims) must fit inside the parent's bounds. A focus ring
    drawn outside a layer must fit inside the nearest clipping ancestor. A wrapping text must be at least as wide as its
    longest word. Returns a list of lines; empty means every layer fits."""
    problems = []

    def visit(node, path, clips):
        here = f"{path} > {node.name}" if path else node.name
        for child in node.children:
            where = f"{label}: {here} > {child.name}"
            if child.absolute or not node.layout:
                low, high, what = node.x, node.right, "its parent"
            else:
                low, high, what = node.inner_left, node.inner_right, "the content box of its parent"
            if child.x < low - EPS or child.right > high + EPS:
                problems.append(f"{where}: x {_fmt(child.x)} to {_fmt(child.right)} does not fit {what} ({_fmt(low)} to {_fmt(high)})")
            if child.outside_stroke and clips:
                edge = clips[-1]
                if child.x - child.outside_stroke < edge.x - EPS or child.right + child.outside_stroke > edge.right + EPS:
                    problems.append(f"{where}: its outside edge is clipped by {edge.name} ({_fmt(edge.x)} to {_fmt(edge.right)})")
            if child.kind == "TEXT" and child.wraps and child.longest_word > child.w + EPS:
                problems.append(f"{where}: a word is {_fmt(child.longest_word)} wide but its text box is {_fmt(child.w)} (an unbreakable word spills out)")
            visit(child, here, clips + [child] if child.clip else clips)
        _scroll_bar_problems(node, here, label, problems)

    visit(root, "", [root] if root.clip else [])
    return problems


def _scroll_bar_problems(node, here, label, problems):
    """The scroll-bar thumb sits in the gutter: right of the scrolling content, never over it."""
    thumbs = [c for c in node.children if c.name == "Scroll bar"]
    if not thumbs:
        return
    areas = [c for c in node.children if c.name == "Scroll area"]
    areas += [g for c in node.children if c.name == "Scroll frame" for g in c.children if g.name == "Scroll area"]
    if areas:
        edge = max(a.right for a in areas)  # desktop: the bar sits in the card padding, right of the viewport
    elif node.name == "Scroll area":
        edge = max((c.inner_right for c in node.children if not c.absolute and c.name != "Scroll bar"), default=node.x)
    else:
        problems.append(f"{label}: {here}: a scroll bar with no scroll area")
        return
    for thumb in thumbs:
        if thumb.x < edge - EPS:
            problems.append(f"{label}: {here} > Scroll bar: x {_fmt(thumb.x)} is over the content, which ends at {_fmt(edge)}")


# ---- vertical rhythm (user feedback on PS-252, round 2) ----------------------------------------------------------------
def _in_flow(node):
    return [c for c in node.children if not c.absolute]


def _edge(node, side):
    """(role, y) of the visible leaf at the top or bottom of `node`: components have a role and are the leaf; frames that only
    group other layers are looked through. A scroll area is read as it is at the end of the scroll, the worst case for the
    gap to the footer. None when there is nothing to measure."""
    if node.role:
        return node.role, (node.y if side == "top" else node.bottom)
    kids = _in_flow(node)
    if not kids:
        return None
    if node.name == "Scroll area":
        content = kids[0]
        inner = _edge(content, side)
        if inner is None:
            return None
        if side == "top":
            return None if content.y < node.y - EPS else inner  # scrolled: the top of the page is out of sight
        scrolls = content.bottom > node.bottom + EPS
        if scrolls:
            return inner[0], node.bottom - (content.bottom - inner[1])
        return inner
    edges = [(e, c) for c in kids for e in [_edge(c, side)] if e is not None]
    if not edges:
        return None
    pick = min if side == "top" else max
    return pick(edges, key=lambda pair: pair[0][1])[0]


def gap_problems(root, label):
    """In every vertical stack, the gap between two neighbouring layers must reach the minimum that `rhythm.py` gives for
    their roles. The gap is measured between the visible edges, looking through plain grouping frames."""
    problems = []

    def visit(node, path):
        here = f"{path} > {node.name}" if path else node.name
        stacks = [node] if node.vertical else []
        for stack in stacks:
            kids = sorted(_in_flow(stack), key=lambda c: c.y)
            measured = [(kid, _edge(kid, "top"), _edge(kid, "bottom")) for kid in kids]
            measured = [m for m in measured if m[1] is not None or m[2] is not None]  # spacers have no edge: look past them
            for (above, _, low), (below, high, _) in zip(measured, measured[1:]):
                if low is None or high is None:
                    continue
                gap = high[1] - low[1]
                need, rule = required_gap(low[0], high[0])
                if gap < need - EPS:
                    problems.append(f"{label}: {here}: {low[0]} ({above.name}) to {high[0]} ({below.name}) is {_fmt(gap)} px, "
                                    f"the minimum is {need} px ({rule})")
        for child in node.children:
            visit(child, here)

    visit(root, "")
    return problems


def _screen(sid, platform, kind, scrollable):
    return SimpleNamespace(sid=sid, platform=platform, kind=kind, scrollable=scrollable)


def selftest():
    """Negative controls: each planted bug must be reported, each clean case must pass."""
    clean = [
        (_screen("OK-M", "mobile", "mobile", False), {"root": 844, "viewport": 700, "content": 650}),
        (_screen("OK-M2", "mobile", "mobile", True), {"root": 844, "viewport": 700, "content": 1500}),
        (_screen("OK-D", "desktop", "card", False), {"root": 800, "body": 800, "card": 700}),
        (_screen("OK-D2", "desktop", "card", True), {"root": 800, "body": 800, "card": 736}),
        (_screen("OK-S", "desktop", "settings", False), {"root": 800, "main": 800, "content": 600}),
        (_screen("OK-S2", "desktop", "settings", True), {"root": 800, "main": 800, "content": 1400}),
    ]
    planted = [
        ("mobile content over its scroll area", _screen("BAD-M", "mobile", "mobile", False), {"root": 844, "viewport": 700, "content": 900}, "exceeds its scroll area"),
        ("desktop card over the window", _screen("BAD-D", "desktop", "card", False), {"root": 800, "body": 800, "card": 900}, "exceeds the window"),
        ("scrolling card not at the window height", _screen("BAD-D2", "desktop", "card", True), {"root": 800, "body": 800, "card": 600}, "expected"),
        ("frame that grew past the device", _screen("BAD-R", "mobile", "mobile", True), {"root": 1100, "viewport": 700, "content": 650}, "the device is"),
        ("settings content over its area", _screen("BAD-S", "desktop", "settings", False), {"root": 800, "main": 800, "content": 900}, "settings area"),
    ]
    for screen, heights in clean:
        found = frame_problems([screen], {screen.sid: heights})
        assert not found, f"clean case {screen.sid} was flagged: {found}"
    for label, screen, heights, expected in planted:
        found = frame_problems([screen], {screen.sid: heights})
        assert any(expected in line for line in found), f"planted bug not caught ({label}): {found}"
    width_clean, width_planted = _width_selftest()
    gap_clean, gap_planted = _gap_selftest()
    fold_clean, fold_planted = _fold_selftest()
    return len(clean) + width_clean + gap_clean + fold_clean, len(planted) + width_planted + gap_planted + fold_planted


def _card(children, **kw):
    return Box("Card", x=0, w=640, pad_l=33, pad_r=33, layout=True, clip=kw.get("clip", False), children=children)


def _width_selftest():
    """Negative controls of the width check: every planted bug must be reported, every clean tree must pass."""
    ok_field = Box("Field", x=33, w=574, layout=True)
    clean = {
        "a field as wide as the content box": Box("Window", x=0, w=1280, clip=True, children=[_card([ok_field])]),
        "a scrolled card with a gutter": Box("Window", x=0, w=1280, clip=True, children=[
            _card([Box("Scroll area", x=33, w=574, clip=True, children=[Box("Content", x=33, w=574, layout=True, children=[ok_field])]),
                   Box("Scroll bar", x=628, w=4, absolute=True)])]),
        "a mobile scroll bar in the right padding": Box("Phone", x=0, w=390, clip=True, children=[
            Box("Scroll area", x=0, w=390, clip=True, children=[
                Box("Content", x=0, w=390, pad_l=20, pad_r=20, layout=True, children=[Box("Field", x=20, w=350)]),
                Box("Scroll bar", x=382, w=4, absolute=True)])]),
        "a wrapping text with a short word": Box("Window", x=0, w=1280, clip=True, children=[
            _card([Box("Text", "TEXT", x=33, w=574, wraps=True, longest_word=120)])]),
        "a focus ring inside the clip": Box("Window", x=0, w=1280, clip=True, children=[
            _card([Box("Button", x=40, w=100, outside_stroke=2)])]),
    }
    planted = [
        ("a field 1 px too wide", Box("Window", x=0, w=1280, clip=True, children=[_card([Box("Field", x=33, w=575, layout=True)])]), "content box"),
        ("a notice past the scroll area", Box("Window", x=0, w=1280, clip=True, children=[
            _card([Box("Scroll area", x=33, w=574, clip=True, children=[Box("Content", x=33, w=574, layout=True, children=[Box("Notice", x=33, w=576, layout=True)])])])]), "content box"),
        ("a content frame wider than its scroll area", Box("Window", x=0, w=1280, clip=True, children=[
            _card([Box("Scroll area", x=33, w=574, clip=True, children=[Box("Content", x=33, w=576, layout=True)])])]), "its parent"),
        ("a scroll bar over the content", Box("Phone", x=0, w=390, clip=True, children=[
            Box("Scroll area", x=0, w=390, clip=True, children=[
                Box("Content", x=0, w=390, pad_l=20, pad_r=8, layout=True, children=[Box("Field", x=20, w=362)]),
                Box("Scroll bar", x=370, w=4, absolute=True)])]), "over the content"),
        ("a long unbreakable word", Box("Window", x=0, w=1280, clip=True, children=[
            _card([Box("Text", "TEXT", x=33, w=574, wraps=True, longest_word=700)])]), "unbreakable word"),
        ("a focus ring cut by the clip", Box("Window", x=0, w=1280, clip=True, children=[
            Box("Scroll area", x=0, w=300, clip=True, children=[Box("Button", x=0, w=300, outside_stroke=2)])]), "clipped"),
    ]
    for label, tree in clean.items():
        found = box_problems(tree, label)
        assert not found, f"clean width case ({label}) was flagged: {found}"
    for label, tree, expected in planted:
        found = box_problems(tree, label)
        assert any(expected in line for line in found), f"planted width bug not caught ({label}): {found}"
    return len(clean), len(planted)


def _stack(*children, name="Stack"):
    """A vertical stack whose children are placed one under the other with the given gaps: (role, height, gap above)."""
    y, kids = 0.0, []
    for index, (role, height, gap) in enumerate(children):
        y += gap
        kids.append(Box(f"{role} {index}", y=y, h=height, role=role, x=0, w=100))
        y += height
    return Box(name, x=0, w=100, y=0, h=y, vertical=True, layout=True, children=kids)


def _gap_selftest():
    """Negative controls of the vertical rhythm check: every planted bug must be reported, every clean stack must pass."""
    clean = {
        "label, field, help, next label": _stack(("label", 20, 0), ("input", 40, 6), ("help", 20, 6), ("field", 60, 16)),
        "paragraph, notice, paragraph, link": _stack(("small", 40, 0), ("notice", 80, 16), ("small", 40, 16), ("button", 40, 12)),
        "title, body": _stack(("title", 32, 0), ("body", 48, 8)),
        "icon, title": _stack(("icon", 32, 0), ("title", 32, 16)),
        "content and footer": _stack(("body", 40, 0), ("footer", 48, 24)),
    }
    scroll_end = Box("Card", x=0, w=100, y=0, h=400, vertical=True, layout=True, children=[
        Box("Scroll area", x=0, w=100, y=0, h=300, children=[
            Box("Content", x=0, w=100, y=-200, h=500, vertical=True, layout=True, children=[
                Box("link", y=250, h=40, role="button", x=0, w=100)])]),
        Box("Footer", x=0, w=100, y=312, h=48, role="footer")])  # content ends at 300 at the end of the scroll: 12 px to the footer
    planted = [
        ("a label glued to its field", _stack(("label", 20, 0), ("input", 40, 0)), "label to field"),
        ("a field glued to its help text", _stack(("input", 40, 0), ("help", 20, 2)), "field to help"),
        ("help text running into the next label", _stack(("field", 80, 0), ("field", 60, 8)), "next label"),
        ("a notice touching a paragraph", _stack(("small", 40, 0), ("notice", 80, 0)), "notice"),
        ("a paragraph touching the notice above it", _stack(("notice", 80, 0), ("small", 40, 4)), "notice to paragraph"),
        ("a link under a paragraph", _stack(("small", 40, 0), ("button", 40, 4)), "link or button"),
        ("a title glued to its body", _stack(("title", 32, 0), ("body", 48, 2)), "title to body"),
        ("an icon glued to its title", _stack(("icon", 32, 0), ("title", 32, 4)), "icon to title"),
        ("content touching the sticky footer", _stack(("body", 40, 0), ("footer", 48, 0)), "sticky footer"),
        ("a link 12 px from the footer at the end of a scroll", scroll_end, "sticky footer"),
    ]
    for label, tree in clean.items():
        found = gap_problems(tree, label)
        assert not found, f"clean gap case ({label}) was flagged: {found}"
    for label, tree, expected in planted:
        found = gap_problems(tree, label)
        assert any(expected in line for line in found), f"planted gap bug not caught ({label}): {found}"
    return len(clean), len(planted)


# ---- scroll folds (user feedback on PS-252, round 3) ----------------------------------------------------------------
FOLD_GAP = 16          # empty space between the end of the faded content and the footer divider (space/4)
NOTICE_LINE = 20       # line height of a notice body (`small`, 14 / 20)
NOTICE_TITLE_GAP = 4   # between a notice title and its body


def notice_min_visible(notice):
    """Height of a notice, from its top, that must stay visible when a fold cuts it: its title and two lines of its text.
    A notice whose text is not longer than two lines must stay whole."""
    lead = _find(notice, lambda n: n.role == "lead")
    if lead is None:
        return notice.h
    parent = _parent_of(notice, lead)
    body = next((c for c in parent.children if c is not lead and c.kind == "TEXT"), None) if parent else None
    if body is None or body.h <= 2 * NOTICE_LINE + EPS:
        return notice.h
    return lead.bottom + NOTICE_TITLE_GAP + 2 * NOTICE_LINE - notice.y


def _find(node, test):
    for child in node.children:
        if test(child):
            return child
        found = _find(child, test)
        if found is not None:
            return found
    return None


def _parent_of(root, target):
    for child in root.children:
        if child is target:
            return root
        found = _parent_of(child, target)
        if found is not None:
            return found
    return None


def _walk(node):
    yield node
    for child in node.children:
        yield from _walk(child)


def fold_problems(root, label):
    """Where a scroll area is cut, the sticky footer must be set off from it and no notice may be sliced:
    1. the footer has a visible top separation (a 1 px divider);
    2. at least FOLD_GAP of empty space lies between the edge of the scroll area and the footer;
    3. a notice cut by the top fold is not allowed (the title would be gone), and a notice cut by the bottom fold must show
       at least its title and two lines of text."""
    problems = []
    footers = [n for n in _walk(root) if n.role == "footer"]
    for area in (n for n in _walk(root) if n.name == "Scroll area"):
        content = next(iter(_in_flow(area)), None)
        if content is None:
            continue
        scrolls = content.bottom > area.bottom + EPS or content.y < area.y - EPS
        if not scrolls:
            continue
        for footer in footers:
            if not footer.divider:
                problems.append(f"{label}: {footer.name} has no visible top separation although the scroll area above it is cut")
            gap = footer.y - area.bottom
            if gap < FOLD_GAP - EPS:
                problems.append(f"{label}: the scroll area ends {_fmt(gap)} px above {footer.name}, the minimum is {FOLD_GAP} px (fold to footer)")
        for notice in (n for n in _walk(content) if n.role == "notice"):
            if notice.y < area.y - EPS and notice.bottom > area.y + EPS:
                problems.append(f"{label}: a notice ({_fmt(notice.y)} to {_fmt(notice.bottom)}) is cut by the top fold at {_fmt(area.y)}: its title is gone")
            if notice.y < area.bottom - EPS and notice.bottom > area.bottom + EPS:
                visible = area.bottom - notice.y
                need = notice_min_visible(notice)
                if visible < need - EPS:
                    problems.append(f"{label}: a notice is cut by the bottom fold after {_fmt(visible)} px, it must show its title and two lines "
                                    f"({_fmt(need)} px) or none of it")
    return problems


def _notice(y, lines=4):
    """A notice box with a title and `lines` text lines, as ui.notice builds it (padding 16, title 24, gap 4, line 20)."""
    title = Box("Title", "TEXT", x=0, w=100, y=y + 16, h=24, role="lead")
    body = Box("Body", "TEXT", x=0, w=100, y=y + 44, h=NOTICE_LINE * lines, role="small")
    column = Box("Text", x=0, w=100, y=y + 16, h=28 + NOTICE_LINE * lines, vertical=True, layout=True, children=[title, body])
    return Box("Notice", x=0, w=100, y=y, h=32 + 28 + NOTICE_LINE * lines, role="notice", children=[column])


def _scroll_tree(notice, content_y=0, footer_y=420, divider=True, view=(0, 400)):
    """A card with a scroll area (viewport `view` = top, height) over a content frame that starts at `content_y`, a notice
    inside the content and a sticky footer."""
    top, height = view
    content = Box("Content", x=0, w=100, y=content_y, h=900, vertical=True, layout=True, children=[notice])
    area = Box("Scroll area", x=0, w=100, y=top, h=height, clip=True, children=[content])
    footer = Box("Footer (sticky)", x=0, w=100, y=footer_y, h=48, role="footer", divider=divider)
    return Box("Card", x=0, w=100, y=0, h=500, vertical=True, layout=True, children=[area, footer])


def _fold_selftest():
    """Negative controls of the scroll-fold rules: every planted bug must be reported, every clean frame must pass."""
    clean = {
        "a cut with a divider and 20 px to the footer, no notice": _scroll_tree(_notice(600)),
        "a notice cut after its title and two lines": _scroll_tree(_notice(310)),  # 90 px visible, 84 are needed
        "a notice fully visible": _scroll_tree(_notice(100)),
        "a notice fully below the fold": _scroll_tree(_notice(420)),
        "a notice fully above the top fold": _scroll_tree(_notice(-200), content_y=-150, view=(0, 400)),
    }
    planted = [
        ("a scrolling frame without the footer divider", _scroll_tree(_notice(600), divider=False), "no visible top separation"),
        ("a fold only 8 px above the footer", _scroll_tree(_notice(600), footer_y=408), "fold to footer"),
        ("a notice cut inside its title", _scroll_tree(_notice(380)), "title and two lines"),
        ("a notice cut after one line of text", _scroll_tree(_notice(345)), "title and two lines"),
        ("a notice cut by the top fold", _scroll_tree(_notice(-60), content_y=-20), "top fold"),
    ]
    for label, tree in clean.items():
        found = fold_problems(tree, label)
        assert not found, f"clean fold case ({label}) was flagged: {found}"
    for label, tree, expected in planted:
        found = fold_problems(tree, label)
        assert any(expected in line for line in found), f"planted fold bug not caught ({label}): {found}"
    return len(clean), len(planted)
