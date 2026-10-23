# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""A tiny builder for FigCraft scripts (`figcraft-cli run`).

A `Doc` collects steps (`{"command": ..., "params": ...}`) and hands back
references (`{"$step": n}`) so later steps can name the nodes they create. All
colours are token names (see `tokens.py`); each fill, stroke and text colour is
bound to the matching FigCraft variable, so the design stays token-driven.
"""

import json
import os

from tokens import COLORS, RADIUS, SPACE, TEXT_STYLES

LOGO_PATH = "../docs/assets/logo.png"  # relative to design/, where the CLI runs

# Role of a text layer by its style, for the vertical rhythm check (rhythm.py).
TEXT_ROLE = {"display": "title", "display-mobile": "title", "title": "title", "title-mobile": "title",
             "heading": "heading", "body": "body", "body-strong": "body", "small": "small", "small-strong": "small",
             "caption": "small", "seed": "body", "seed-mobile": "body", "code": "body"}


class Cp(str):
    """A copy string that remembers its key, so layers are named after it."""

    key = None


class Doc:
    def __init__(self, copy=None, bind=True):
        self.steps = []
        self.copy = copy or {}
        self.used_copy = {}  # key -> formatted sample string, for NOTES.md
        self.key_log = []    # every key use in order, to attribute copy to screens
        self.roles = {}      # step index -> role, for the vertical rhythm check (rhythm.py)
        self.bind = bind
        self._color_ready = False

    def tag(self, ref, role):
        """Name the role a layer plays in the vertical rhythm (see rhythm.py). Returns the layer."""
        self.roles[ref["$step"]] = role
        return ref

    # -- raw steps ---------------------------------------------------------
    def add(self, command, params):
        self.steps.append({"command": command, "params": params})
        return {"$step": len(self.steps) - 1}

    def save(self, path):
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.steps, handle, indent=1)
            handle.write("\n")

    # -- variables and styles ---------------------------------------------
    def define_variables(self):
        self.add("variable.createCollection", {"name": "Color", "modes": ["Dark"]})
        for name, value in COLORS.items():
            self.add("variable.create", {"collection": "Color", "name": name,
                                         "type": "color", "value": value})
        self.add("variable.createCollection", {"name": "Spacing"})
        for name, value in SPACE.items():
            self.add("variable.create", {"collection": "Spacing", "name": name,
                                         "type": "number", "value": value})
        self.add("variable.createCollection", {"name": "Radius"})
        for name, value in RADIUS.items():
            self.add("variable.create", {"collection": "Radius", "name": name,
                                         "type": "number", "value": value})

    def define_text_styles(self, parent):
        """One sample text per style, turned into a FigCraft text style."""
        for name, (family, style, size, line) in TEXT_STYLES.items():
            sample = self.add("node.create", {
                "type": "text", "parent": parent, "name": f"style sample {name}",
                "text": name, "props": {
                    "fontFamily": family, "fontStyle": style, "fontSize": size,
                    "lineHeight": line, "fill": COLORS["text/primary"]}})
            self.add("style.create", {"type": "text", "name": name, "from": sample})
            self.add("edit.delete", {"ids": [sample]})

    # -- colour binding ----------------------------------------------------
    def _bind(self, ref, field, token):
        if self.bind:
            self.add("variable.bind", {"ids": [ref], "field": field, "variable": token})

    # -- nodes -------------------------------------------------------------
    @staticmethod
    def _padding(pad):
        if isinstance(pad, (int, float)):
            return pad
        if len(pad) == 2:
            return [pad[0], pad[1], pad[0], pad[1]]
        return list(pad)

    def frame(self, parent, name, w="hug", h="hug", layout="v", gap=0, pad=0,
              fill=None, stroke=None, sw=1, sa="inside", radius=0, main="min",
              cross="min", x=None, y=None, absolute=False, opacity=None,
              clip=None, wrap=False, shadow=None, top_width=None, top_height=None):
        """Create a frame. `w`/`h`: an int (fixed), "fill" or "hug"."""
        props = {"fills": [COLORS[fill]] if fill else []}
        if stroke:
            props.update({"strokes": [COLORS[stroke]], "strokeWeight": sw, "strokeAlign": sa})
        if radius:
            props["cornerRadius"] = radius
        if layout:
            props.update({"layout": "vertical" if layout == "v" else "horizontal",
                          "gap": gap, "padding": self._padding(pad),
                          "mainAlign": main, "crossAlign": cross})
            if wrap:
                props["wrap"] = True
        if opacity is not None:
            props["opacity"] = opacity
        if clip is not None:
            # FigCraft clips every frame by default; a group whose children draw a focus ring outside their own box
            # (the button groups) passes clip=False, so the ring is not cut.
            props["clip"] = bool(clip)
        if absolute:
            props["absolute"] = True
        for axis, size in (("H", w), ("V", h)):
            props["sizing" + axis] = size if isinstance(size, str) else "fixed"
        params = {"name": name, "props": props}
        params["width"] = w if isinstance(w, int) else (top_width or 10)
        params["height"] = h if isinstance(h, int) else (top_height or 10)
        if x is not None:
            params["x"] = x
        if y is not None:
            params["y"] = y
        if parent is None:
            ref = self.add("frame.create", params)
        else:
            params.update({"type": "frame", "parent": parent})
            ref = self.add("node.create", params)
        if fill:
            self._bind(ref, "fill", fill)
        if stroke:
            self._bind(ref, "stroke", stroke)
        if shadow:
            self.add("effect.add", {"ids": [ref], "effect": {
                "type": "dropShadow", "color": "#00000099", "offsetX": 0,
                "offsetY": 8, "radius": 24}})
        return ref

    def text(self, parent, name, content, style="body", color="text/primary",
             w="fill", align="left", opacity=None, max_lines=None, x=None, y=None, role=None):
        family, font_style, size, line = TEXT_STYLES[style]
        props = {"fontFamily": family, "fontStyle": font_style, "fontSize": size,
                 "lineHeight": line, "fill": COLORS[color], "textAlign": align}
        if w == "fill":
            props.update({"sizingH": "fill", "textAutoResize": "height"})
        elif w == "hug":
            props["textAutoResize"] = "widthAndHeight"
        else:
            props["textAutoResize"] = "height"
        if opacity is not None:
            props["opacity"] = opacity
        if max_lines:
            props["maxLines"] = max_lines
        params = {"type": "text", "name": name, "text": content, "props": props}
        if parent is not None:
            params["parent"] = parent
        if isinstance(w, int):
            params["width"] = w
        if x is not None:
            params["x"], params["y"] = x, y
        ref = self.add("node.create", params)
        self._bind(ref, "fill", color)
        self.tag(ref, role or TEXT_ROLE[style])
        return ref

    def cp(self, key, **fmt):
        """Look a string up in the copy table (and record it for NOTES.md)."""
        content = Cp(self.copy[key].format(**fmt))
        content.key = key
        self.used_copy.setdefault(key, str(content))
        self.key_log.append(key)
        return content

    def ctext(self, parent, key, style="body", color="text/primary", w="fill",
              align="left", fmt=None, opacity=None, role=None):
        """Text taken from the copy table; the layer is named after the key."""
        content = self.cp(key, **(fmt or {}))
        return self.text(parent, key, str(content), style, color, w, align, opacity, role=role)

    def rect(self, parent, name, w, h, fill=None, stroke=None, sw=1, radius=0,
             x=None, y=None, absolute=False, opacity=None, sa="inside"):
        props = {"fills": [COLORS[fill]] if fill else []}
        if stroke:
            props.update({"strokes": [COLORS[stroke]], "strokeWeight": sw, "strokeAlign": sa})
        if radius:
            props["cornerRadius"] = radius
        if opacity is not None:
            props["opacity"] = opacity
        if absolute:
            props["absolute"] = True
            props["x"] = x or 0
            props["y"] = y or 0
        params = {"type": "rectangle", "parent": parent, "name": name,
                  "width": w, "height": h, "props": props}
        if isinstance(w, str):
            params["width"] = 10
            props["sizingH"] = w
        if isinstance(h, str):
            params["height"] = 10
            props["sizingV"] = h
        ref = self.add("node.create", params)
        if fill:
            self._bind(ref, "fill", fill)
        if stroke:
            self._bind(ref, "stroke", stroke)
        return ref

    def ellipse(self, parent, name, size, fill=None, stroke=None, sw=2, x=None, y=None):
        props = {"fills": [COLORS[fill]] if fill else []}
        if stroke:
            props.update({"strokes": [COLORS[stroke]], "strokeWeight": sw, "strokeAlign": "inside"})
        params = {"type": "ellipse", "parent": parent, "name": name,
                  "width": size, "height": size, "props": props}
        if x is not None:
            params["x"], params["y"] = x, y
        ref = self.add("node.create", params)
        if fill:
            self._bind(ref, "fill", fill)
        if stroke:
            self._bind(ref, "stroke", stroke)
        return ref

    def path(self, parent, name, d, size, stroke=None, fill=None, sw=2, round_caps=True,
             x=0, y=0):
        """Vector from SVG path data. FigCraft draws the path in the node's own
        coordinates (not stretched to the node box), so `x`, `y` place the
        origin of the path space and `size` only needs to cover the drawing."""
        props = {"fills": [COLORS[fill]] if fill else [],
                 "strokes": [COLORS[stroke]] if stroke else [], "strokeWeight": sw}
        if round_caps and stroke:
            props.update({"strokeCap": "round", "strokeJoin": "round"})
        params = {"type": "vector", "parent": parent, "name": name, "path": d,
                  "width": size[0], "height": size[1], "props": props, "x": x, "y": y}
        ref = self.add("node.create", params)
        if stroke:
            self._bind(ref, "stroke", stroke)
        if fill:
            self._bind(ref, "fill", fill)
        return ref

    def logo(self, parent, size, radius=0):
        return self.add("image.place", {"path": LOGO_PATH, "parent": parent, "name": "Logo",
                                        "width": size, "height": size, "mode": "fit"})


def kebab(text):
    out = []
    for ch in text.lower():
        out.append(ch if ch.isalnum() else "-")
    slug = "".join(out)
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug.strip("-")


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)
