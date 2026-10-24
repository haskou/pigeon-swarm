# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Screen registry, fixed device frames and scrolling for the flows (PS-223).

Every frame has one fixed size per form factor: desktop 1280 x 800, mobile
390 x 844. Content that does not fit scrolls inside the frame, with the action
buttons in a sticky footer. A scrolling screen is drawn twice: at the top, and a
second frame (id suffix `-scrolled`) scrolled to the bottom. A fade and a
scroll-bar thumb show that there is more.

Drawing takes three passes (see `build_flows.py`): a measure pass (natural sizes),
the final build (fixed frames, scroll where needed), and a verify pass that
asserts no content exceeds its frame unless the frame is scrolling.
"""

import ui
from a11y import spell  # noqa: F401  (re-exported for flow files)
from figkit import Doc, kebab
from strings import COPY

DESKTOP = (1280, 800)
MOBILE = (390, 844)
BODY_PAD = 32        # window padding around the desktop card
MOBILE_HEADER = 56
SETTINGS_PAD = 48    # top and bottom padding of the settings content
SETTINGS_SIDE = 64   # left and right padding of the settings content
SETTINGS_SIDE_MENU = 280  # width of the settings side menu
CARD_STROKE = 1      # the 1 px card border is part of the auto layout: it takes room from the content box
MOBILE_SIDE_PAD = 20  # left and right padding of the mobile content
FOOTER_GAP = 24      # minimum space between the last content and the sticky footer (rhythm.py, space/5)
FOLD_GAP = 16        # empty space between the end of the faded content and the footer divider (space/4)
DIVIDER_SPACE = 1 + 16  # the 1 px divider on top of a footer over a cut scroll area, and the space under it
FADE_HEIGHT = 48     # height of the fade at a cut edge; a notice is kept at a fold only if its title and two lines lie above the fade
FOLD_SNAP = 8        # a fold moved into a gap between two layers lies this far from the layer it avoids


def card_inner_width(width, pad):
    """Width of the content box of a desktop card: FigCraft lays the inside stroke out like padding."""
    return width - 2 * pad - 2 * CARD_STROKE


class Screen:
    def __init__(self, sid, name, variant, platform, kind, summary, claims, focus, builder, options):
        self.sid, self.name, self.variant = sid, name, variant
        self.platform, self.kind = platform, kind
        self.summary, self.claims, self.focus = summary, claims, focus
        self.builder, self.options = builder, options
        self.copy_keys = []
        self.refs = {}          # name -> step index of a node worth measuring
        self.scroll_offset = 0  # content coordinate at the top of the scroll area; >0 for the "-scrolled" clone
        self.inset_top = 0      # empty band above the scroll area, so the top fold does not slice a notice
        self.bottom_extra = 0   # empty band under the scroll area, so the bottom fold does not slice a notice
        self.scrolled = False
        self.base_sid = sid
        self.scrollable = False
        self.hides_content = False  # an opaque dialog covers everything: a scrolled copy would be identical

    @property
    def frame_name(self):
        return f"{self.sid} {self.name} / {self.variant}"

    @property
    def png_name(self):
        return kebab(f"{self.sid} {self.name} {self.variant}") + ".png"

    @property
    def device(self):
        return MOBILE if self.platform == "mobile" else DESKTOP


class Ctx:
    """Drawing context for one screen. `body` takes content; `actions_parent` is the sticky footer."""

    def __init__(self, d, mobile, root, body, footer_host, screen, footer_kind, inner_width=None):
        self.d, self.mobile, self.root, self.body = d, mobile, root, body
        self.inner_width = inner_width  # width of the content box, for fixed-width pieces (bars, viewfinder)
        self.screen = screen
        self._footer_host, self._footer_kind, self._footer = footer_host, footer_kind, None

    # the sticky footer is created on first use, so screens without buttons have none ----
    @property
    def actions_parent(self):
        if self._footer is None:
            d = self.d
            if self._footer_kind == "bar":
                # gap=16 matches this frame's own left/right pad (16, below), so two buttons stacked
                # straight into the bar (mobile `Ctx.buttons`) read as evenly spaced, not cramped (PS-517).
                self._footer = d.tag(d.frame(self._footer_host, "Action bar (sticky)", w="fill", h="hug", layout="v", gap=16,
                                             pad=[12, 16, 24, 16], fill="bg/surface", stroke="border/subtle", sw=1), "footer")
            else:
                cut = self.screen.scrollable and not getattr(self.screen, "no_divider", False)
                self._footer = d.tag(d.frame(self._footer_host, "Footer (sticky)", w="fill", h="hug", layout="v", gap=16 if cut else 8), "footer")
                if cut:  # the scroll area above is cut: set the footer off with a 1 px line
                    d.rect(self._footer, "Footer divider", "fill", 1, fill="border/subtle")
            self.screen.refs["footer"] = self._footer["$step"]
        return self._footer

    @property
    def method(self):
        """The presence method label for this platform (one copy key per platform)."""
        key = "presence.method.mobile" if self.mobile else "presence.method.macos"
        return str(self.d.cp(key))

    # content --------------------------------------------------------------
    def title(self, key, **fmt):
        style = "title-mobile" if self.mobile else "title"
        self.d.ctext(self.body, key, style, fmt=fmt)

    def display(self, key, **fmt):
        style = "display-mobile" if self.mobile else "display"
        self.d.ctext(self.body, key, style, fmt=fmt)

    def step(self, n, total):
        self.d.ctext(self.body, "common.step", "caption", "text/muted", fmt={"n": n, "total": total})

    def text(self, key, style="body", color="text/secondary", **fmt):
        return self.d.ctext(self.body, key, style, color, fmt=fmt)

    def notice(self, kind, title_key, body_key=None, **fmt):
        title = self.d.cp(title_key, **fmt)
        body = self.d.cp(body_key, **fmt) if body_key else None
        return ui.notice(self.d, self.body, kind, title, body)

    def field(self, label_key, **kw):
        fmt = kw.pop("fmt", {})
        label = self.d.cp(label_key, **fmt)
        for k in ("value", "placeholder", "helper", "error", "trailing", "trailing_name"):
            v = kw.get(k)
            if isinstance(v, tuple):
                kw[k] = self.d.cp(v[0], **(v[1] if len(v) > 1 else {}))
        kw.setdefault("size", "lg" if self.mobile else "md")
        return ui.field(self.d, self.body, label, **kw)

    def checkbox(self, key, state="unchecked", parent=None, **fmt):
        return ui.checkbox(self.d, parent or self.body, self.d.cp(key, **fmt), state, mobile=self.mobile)

    def card(self, title_key, body_key, state="default", radio=True, badge=None, **fmt):
        return ui.choice_card(self.d, self.body, self.d.cp(title_key, **fmt), self.d.cp(body_key, **fmt), state,
                              radio=radio, badge=badge)

    def frame(self, name="Group", gap=12, layout="v", **kw):
        return self.d.frame(self.body, name, w=kw.pop("w", "fill"), layout=layout, gap=gap, **kw)

    # buttons ----------------------------------------------------------------
    def buttons(self, specs, stack=False, parent=None):
        """`specs` in desktop order (low emphasis first, primary last).
        Keys: key (copy key) or label, kind, state, left (desktop: left group), fmt.
        On mobile, and on desktop with `stack=True` (long labels), the buttons stack full
        width with the primary action first."""
        d = self.d
        parent = parent or self.actions_parent
        if self.mobile:
            for spec in reversed(specs):
                self._button(parent, spec, "lg", "fill")
            return
        if stack:
            col = d.tag(d.frame(parent, "Actions (stacked)", w="fill", h="hug", layout="v", gap=8), "actions")
            for spec in reversed(specs):
                self._button(col, spec, "md", "fill")
            return
        row = d.tag(d.frame(parent, "Actions", w="fill", h="hug", layout="h", gap=12, pad=[4, 4],
                            main="spaceBetween", cross="center"), "actions")
        left = d.frame(row, "Left actions", w="hug", layout="h", gap=12, cross="center", clip=False)
        right = d.frame(row, "Right actions", w="hug", layout="h", gap=12, cross="center", clip=False)
        for spec in specs:
            self._button(left if spec.get("left") else right, spec, "md", "hug")

    def _button(self, parent, spec, size, width):
        label = self.d.cp(spec["key"], **spec.get("fmt", {})) if "key" in spec else spec["label"]
        return ui.button(self.d, parent, label, spec.get("kind", "primary"), spec.get("state", "default"),
                         size, width, spec.get("leading"))

    # dialog -------------------------------------------------------------------
    def dialog(self, title_key, body_key, actions, extra=None, w=None, scrim=0.6, **fmt):
        """Modal dialog centred over a scrim. `actions`: specs like `buttons` (dialog order)."""
        d = self.d
        width, height = self.screen.device
        if scrim >= 0.99:
            self.screen.hides_content = True
        d.rect(self.root, "Scrim", width, height, fill="bg/scrim", opacity=scrim, x=0, y=0, absolute=True)
        layer = d.frame(self.root, "Dialog layer", w=width, h=height, layout="v", main="center", cross="center",
                        x=0, y=0, absolute=True)
        specs = []
        for spec in actions:
            label = d.cp(spec["key"], **spec.get("fmt", {})) if "key" in spec else spec["label"]
            specs.append({"label": label, "kind": spec.get("kind", "primary"), "state": spec.get("state", "default"),
                          "size": "lg" if self.mobile else "md"})
        return ui.dialog(d, layer, d.cp(title_key, **fmt), d.cp(body_key, **fmt), specs,
                         w=w or (350 if self.mobile else 440), extra=extra, stack=self.mobile)


class Flow:
    def __init__(self, slug, title, intro):
        self.slug, self.title, self.intro = slug, title, intro
        self.screens = []
        self.base = None
        self.force_no_scroll = False  # only the negative controls of the assertions set these three
        self.force_no_snap = False    # scroll folds are not moved off a notice
        self.force_no_divider = False  # a cut scroll area gets no divider over its footer

    def screen(self, sid, name, variant, platform="desktop", kind="card", summary="", claims=(),
               focus="", **options):
        def register(builder):
            self.screens.append(Screen(sid, name, variant, platform, kind, summary, tuple(claims),
                                       focus, builder, options))
            return builder
        return register

    def both(self, sid, msid, name, variant, summary="", claims=(), focus="", mobile_summary=None,
             mobile_options=None, **options):
        """Register one builder for a desktop screen and a mobile screen."""
        def register(builder):
            kind = options.pop("kind", "card")
            self.screens.append(Screen(sid, name, variant, "desktop", kind, summary, tuple(claims), focus,
                                       builder, dict(options)))
            self.screens.append(Screen(msid, name, variant, "mobile", "mobile", mobile_summary or (summary + " Mobile."),
                                       tuple(claims), focus, builder, dict(mobile_options or {})))
            return builder
        return register

    # planning ---------------------------------------------------------------------
    def plan(self, measure):
        """From measured natural sizes decide, per screen id, whether it scrolls and how far."""
        plans = {}
        for s in self.base:
            m = measure[s.sid]
            if s.platform == "mobile":
                bar_h = m.get("footer", 0)
                viewport_h = MOBILE[1] - MOBILE_HEADER - bar_h
                content_h = m["content"]
                over = content_h - viewport_h
                scrollable = over > 0.5
                if scrollable and bar_h:
                    viewport_h -= s.options.get("fold_space", FOLD_GAP)  # empty band between the fold and the bar
                plans[s.sid] = {"scrollable": scrollable, "viewport_h": viewport_h, "content_h": content_h,
                                "offset_max": max(content_h - viewport_h, 0), "footer_h": bar_h}
                if scrollable:
                    plans[s.sid].update(self._folds(viewport_h, content_h, m.get("notices", [])))
            elif s.kind == "window":
                plans[s.sid] = {"scrollable": False}
            elif s.kind == "settings":
                avail = m["main"] - 2 * SETTINGS_PAD
                if m["content"] > avail + 0.5:
                    # A scrolling settings page: the whole content scrolls under the window edge, with the page padding
                    # inside it, so the area is the full height of the settings window.
                    content_h = m["content"] + 2 * SETTINGS_PAD
                    notices = [(top + SETTINGS_PAD, bottom + SETTINGS_PAD, visible) for top, bottom, visible in m.get("notices", [])]
                    plans[s.sid] = {"scrollable": True, "viewport_h": m["main"], "content_h": content_h,
                                    "offset_max": content_h - m["main"], "footer_h": 0}
                    plans[s.sid].update(self._folds(m["main"], content_h, notices))
                else:
                    plans[s.sid] = {"scrollable": False}
            else:
                pad, gap = s.options.get("pad", 40), s.options.get("gap", 24)
                avail = DESKTOP[1] - 2 * BODY_PAD - m.get("banner", 0)
                over = m["card"] - avail
                footer_h = m.get("footer")
                scrollable = over > 0.5
                divider = DIVIDER_SPACE if (scrollable and footer_h) else 0
                viewport_h = avail - 2 * (pad + CARD_STROKE) - (
                    max(gap, s.options.get("footer_gap", FOOTER_GAP)) + footer_h + divider if footer_h else 0)
                plans[s.sid] = {"scrollable": scrollable, "avail": avail, "viewport_h": viewport_h,
                                "content_h": m["content"], "offset_max": max(m["content"] - viewport_h, 0), "footer_h": footer_h or 0}
                if scrollable:
                    plans[s.sid].update(self._folds(viewport_h, m["content"], m.get("notices", [])))
        return plans

    def _folds(self, viewport_h, content_h, notices):
        """Where the two folds fall. `notices`: (top, bottom, height that must stay visible) in content coordinates.
        The bottom fold of the top frame moves up into the gap above a notice it would slice before its title and two
        lines; the top fold of the scrolled frame moves down past a notice it would slice (its title would be gone)."""
        cut = viewport_h
        moved = not self.force_no_snap
        while moved:
            moved = False
            for top, bottom, visible in notices:
                if top < cut - 0.05 and bottom > cut + 0.05 and cut - top < visible + FADE_HEIGHT - 0.05:
                    cut, moved = top - FOLD_SNAP, True
        offset = max(content_h - viewport_h, 0)
        t = offset
        moved = not self.force_no_snap
        while moved:
            moved = False
            for top, bottom, _ in notices:
                if top < t - 0.05 and bottom > t + 0.05:
                    t, moved = bottom + FOLD_SNAP, True
        return {"bottom_extra": max(viewport_h - cut, 0), "top_t": t, "top_inset": max(t - offset, 0)}

    # build -------------------------------------------------------------------
    def build(self, measure=None):
        """measure None: the measure pass (natural sizes; adds node.get steps). Otherwise the final build."""
        if self.base is None:
            self.base = list(self.screens)
        plans = self.plan(measure) if measure else None
        if plans and self.force_no_scroll:
            for p in plans.values():
                p["scrollable"] = False
        screens = []
        for s in self.base:
            s.scrollable = bool(plans and plans[s.sid]["scrollable"])
            s.no_divider = self.force_no_divider
            s.bottom_extra = plans[s.sid].get("bottom_extra", 0) if s.scrollable else 0
            screens.append(s)
            if s.scrollable and not s.hides_content:
                clone = Screen(s.sid + "-scrolled", s.name, s.variant + " (scrolled to the bottom)", s.platform, s.kind,
                               "The same screen scrolled to the bottom: " + s.summary, s.claims, s.focus, s.builder,
                               dict(s.options))
                clone.scroll_offset, clone.scrolled, clone.base_sid, clone.scrollable = plans[s.sid]["top_t"], True, s.sid, True
                clone.inset_top, clone.no_divider = plans[s.sid]["top_inset"], self.force_no_divider
                screens.append(clone)
        d = Doc(copy=COPY, bind=True)
        d.define_variables()
        platforms = []
        for s in screens:
            if s.platform not in platforms:
                platforms.append(s.platform)
        for page_index, platform in enumerate(platforms):
            if page_index == 0:
                d.add("page.rename", {"index": 0, "name": platform.capitalize()})
            else:
                d.add("page.add", {"name": platform.capitalize()})
                d.add("page.select", {"index": page_index})
            size = MOBILE if platform == "mobile" else DESKTOP
            cols = 6 if platform == "mobile" else 3
            on_page = [s for s in screens if s.platform == platform]
            for i, s in enumerate(on_page):
                x = (i % cols) * (size[0] + 120)
                y = (i // cols) * (size[1] + 120)
                log_start = len(d.key_log)
                # A label above the frame on the page (never inside a render): two lines of room.
                d.text(None, f"label {s.sid}", s.frame_name, "small-strong", "bg/app", w=size[0] + 100, x=x, y=y - 56)
                s.refs = {}
                self._draw(d, s, x, y, plans[s.base_sid] if plans else None)
                s.copy_keys = sorted(set(d.key_log[log_start:]))
        self.screens = screens
        self.roles = d.roles  # step index -> role of the final build, read by the vertical rhythm check
        if measure is None:
            self.measure_steps = []
            for s in screens:
                for name, step in s.refs.items():
                    self.measure_steps.append((s.sid, name, d.add("node.get", {"id": {"$step": step}})["$step"]))
        return d

    # drawing -------------------------------------------------------------------
    def _draw(self, d, s, x, y, plan):
        opts = s.options
        banner = opts.get("banner")
        name = s.frame_name
        scroll = bool(plan and plan["scrollable"])
        offset = s.scroll_offset
        if s.platform == "mobile":
            root = ui.mobile_root(d, name, x, y, back=opts.get("back", True), header_extra=opts.get("header_extra"))
            if scroll and s.inset_top:
                d.frame(root, "Fold spacer (top: keeps a notice from being sliced)", w="fill", h=int(s.inset_top), layout=None)
            viewport = d.frame(root, "Scroll area", w="fill", h="fill", layout=None, clip=True)
            bottom_band = (opts.get("fold_space", FOLD_GAP) if plan and plan.get("footer_h") else 0) + s.bottom_extra if scroll else 0
            if bottom_band:
                d.frame(root, "Fold spacer (bottom: empty space above the action bar)", w="fill", h=int(bottom_band), layout=None)
            content = d.frame(viewport, "Content", w=MOBILE[0], h="hug", layout="v", gap=16, pad=[8, 20, opts.get("bottom_pad", FOOTER_GAP), 20],
                              x=0, y=-offset)
            if banner:
                banner(d, content)
            ctx = Ctx(d, True, root, content, root, s, "bar", inner_width=MOBILE[0] - 2 * MOBILE_SIDE_PAD)
            s.refs.update(root=root["$step"], viewport=viewport["$step"], content=content["$step"])
            s.builder(ctx)
            if scroll:
                view_h = plan["viewport_h"] - s.inset_top - s.bottom_extra
                self._indicators(d, viewport, MOBILE[0], view_h, plan["content_h"], offset, "bg/surface")
        elif s.kind == "window":
            # A whole desktop window drawn by the builder (a messenger window, a board): fixed 1280 x 800, nothing scrolls.
            root = d.frame(None, name, w=DESKTOP[0], h=DESKTOP[1], layout="h", fill="bg/app", x=x, y=y, clip=True)
            ctx = Ctx(d, False, root, root, root, s, "footer")
            s.refs.update(root=root["$step"])
            s.builder(ctx)
        elif s.kind == "settings":
            menu = [d.cp(k) for k in ("menu.account", "menu.devices", "menu.security", "menu.networks")]
            root, main, banner_ref = ui.settings_window(d, name, x, y, active=str(d.cp(opts.get("active", "menu.devices"))), menu=menu,
                                                        banner=(lambda r: banner(d, r)) if banner else None, scroll=scroll)
            if scroll:
                main_w = DESKTOP[0] - SETTINGS_SIDE_MENU
                inner = main_w - 2 * SETTINGS_SIDE
                if s.inset_top:
                    d.frame(main, "Fold spacer (top: keeps a notice from being sliced)", w="fill", h=int(s.inset_top), layout=None)
                viewport = d.frame(main, "Scroll area", w="fill", h="fill", layout=None, clip=True)
                if s.bottom_extra:
                    d.frame(main, "Fold spacer (bottom: keeps a notice from being sliced)", w="fill", h=int(s.bottom_extra), layout=None)
                content = d.frame(viewport, "Content", w=inner, h="hug", layout="v", gap=24, cross="min",
                                  pad=[SETTINGS_PAD, 0, SETTINGS_PAD, 0], x=SETTINGS_SIDE, y=-offset)
                ctx = Ctx(d, False, root, content, content, s, "footer", inner_width=inner)
                s.refs.update(root=root["$step"], main=main["$step"], viewport=viewport["$step"], content=content["$step"])
                s.builder(ctx)
                view_h = plan["viewport_h"] - s.inset_top - s.bottom_extra
                self._indicators(d, viewport, main_w, view_h, plan["content_h"], offset, "bg/surface")
            else:
                content = d.frame(main, "Content", w="fill", h="hug", layout="v", gap=24, cross="min")
                ctx = Ctx(d, False, root, content, content, s, "footer", inner_width=DESKTOP[0] - SETTINGS_SIDE_MENU - 2 * SETTINGS_SIDE)
                s.refs.update(root=root["$step"], main=main["$step"], content=content["$step"])
                s.builder(ctx)
        else:
            root, body, banner_ref = ui.desktop_window(d, name, x, y, banner=(lambda r: banner(d, r)) if banner else None)
            width, gap, pad = opts.get("w", 560), opts.get("gap", 24), opts.get("pad", 40)
            card_gap = max(gap, opts.get("footer_gap", FOOTER_GAP))  # between the content and the sticky footer
            inner = card_inner_width(width, pad)
            s.refs.update(root=root["$step"], body=body["$step"])
            if banner_ref is not None:
                s.refs["banner"] = banner_ref["$step"]
            if scroll:
                card = d.frame(body, "Card", w=width, h=int(plan["avail"]), layout="v", gap=card_gap, pad=pad, fill="bg/surface",
                               stroke="border/subtle", radius=12)
                frame = d.frame(card, "Scroll frame", w="fill", h="fill", layout="v", gap=0)
                if s.inset_top:
                    d.frame(frame, "Fold spacer (top: keeps a notice from being sliced)", w="fill", h=int(s.inset_top), layout=None)
                viewport = d.frame(frame, "Scroll area", w="fill", h="fill", layout=None, clip=True)
                if s.bottom_extra:
                    d.frame(frame, "Fold spacer (bottom: keeps a notice from being sliced)", w="fill", h=int(s.bottom_extra), layout=None)
                content = d.frame(viewport, "Content", w=inner, h="hug", layout="v", gap=gap, x=0, y=-offset)
                s.refs.update(card=card["$step"], viewport=viewport["$step"], content=content["$step"])
                ctx = Ctx(d, False, root, content, card, s, "footer", inner_width=inner)
                s.builder(ctx)
                view_h = plan["viewport_h"] - s.inset_top - s.bottom_extra
                self._indicators(d, viewport, inner, view_h, plan["content_h"], offset, "bg/surface",
                                 thumb_host=(card, width - 12, pad + CARD_STROKE + s.inset_top))
            else:
                card = ui.onboarding_card(d, body, w=width, gap=card_gap, pad=pad)
                content = d.frame(card, "Content", w="fill", h="hug", layout="v", gap=gap)
                s.refs.update(card=card["$step"], content=content["$step"])
                ctx = Ctx(d, False, root, content, card, s, "footer", inner_width=inner)
                s.builder(ctx)

    def _indicators(self, d, viewport, width, view_h, content_h, offset, fill, thumb_host=None):
        """Fade at the cut edge and a scroll-bar thumb: the user can see there is more."""
        hex_fill = ui.COLORS[fill]
        if offset < content_h - view_h - 0.5:
            d.add("node.create", {"type": "rectangle", "parent": viewport, "name": "Scroll fade (more below)",
                                  "width": width, "height": 48, "x": 0, "y": view_h - 48, "props": {
                                      "fills": [{"type": "linearGradient", "stops": [hex_fill + "00", hex_fill],
                                                 "from": [0.5, 0], "to": [0.5, 1]}], "absolute": True}})
        if offset > 0.5:
            d.add("node.create", {"type": "rectangle", "parent": viewport, "name": "Scroll fade (more above)",
                                  "width": width, "height": 32, "x": 0, "y": 0, "props": {
                                      "fills": [{"type": "linearGradient", "stops": [hex_fill, hex_fill + "00"],
                                                 "from": [0.5, 0], "to": [0.5, 1]}], "absolute": True}})
        track = view_h - 8
        thumb_h = max(24.0, track * view_h / content_h)
        thumb_y = 4 + (track - thumb_h) * (offset / max(content_h - view_h, 1))
        if thumb_host is None:
            d.rect(viewport, "Scroll bar", 4, thumb_h, fill="border/control", radius=2, x=width - 8, y=thumb_y, absolute=True)
        else:
            # desktop: the bar sits in the card padding, so it never covers content
            host, host_x, host_y = thumb_host
            d.rect(host, "Scroll bar", 4, thumb_h, fill="border/control", radius=2, x=host_x, y=host_y + thumb_y, absolute=True)


def t2_banner(d, parent):
    # the banner sits flush under the title bar: square corners, full width
    return ui.notice(d, parent, "warning", d.cp("tier.t2.title"), d.cp("tier.t2.body"), radius=0)


def t1_notice(ctx):
    ctx.notice("info", "tier.t1.title", "tier.t1.body")
