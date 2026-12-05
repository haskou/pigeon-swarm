# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Builder for the FigCraft script of the Nest design file (`figcraft-cli run`).

A layer is described by a small dict made with `F` (frame), `T` (text), `IC` (icon), `X` (instance of a
component) or `IMG` (picture). `Doc.emit` turns a tree of them into script steps. Colours are token names and
become variable bindings; text takes a text style; icons and components are placed as instances, so a change to
a main component reaches every screen.
"""

import json

from icons import ICONS
from tokens import COLORS, RADIUS, TEXT


def F(name, *kids, d="h", w="hug", h="hug", gap=0, pad=0, fill=None, stroke=None, sw=1, r=0, main="min",
      cross="min", clip=None, opacity=None, at=None, shadow=False, wrap=False, x=None, y=None, sa="inside"):
    """Frame. `d`: "h", "v" or None (no auto layout). `w`/`h`: a number, "hug" or "fill". `at`: (x, y) absolute."""
    return dict(t="frame", name=name, kids=[k for k in kids if k], d=d, w=w, h=h, gap=gap, pad=pad, fill=fill,
                stroke=stroke, sw=sw, r=r, main=main, cross=cross, clip=clip, opacity=opacity, at=at, shadow=shadow,
                wrap=wrap, x=x, y=y, sa=sa)


def T(text, style="body", color="text/1", name=None, w="hug", align="left", lines=None, opacity=None, at=None, underline=False):
    return dict(t="text", name=name or text[:28], text=text, style=style, color=color, w=w, align=align, lines=lines,
                opacity=opacity, at=at, underline=underline)


def IC(name, size=20, color="text/2", layer=None, at=None):
    return dict(t="icon", icon=name, name=layer or "Icon", size=size, color=color, at=at)


def X(comp, props=None, name=None, w=None, h=None, img=None, fill=None, over=None, nested=None, at=None, opacity=None, root=None):
    """Instance. `props`: component properties. `img`: picture on top of its fill. `over`: {layer name: node
    properties} for layers inside it. `nested`: {layer name: properties of that nested instance}."""
    return dict(t="inst", comp=comp, props=props or {}, name=name, w=w, h=h, img=img, fill=fill, over=over or {},
                nested=nested or {}, at=at, opacity=opacity, root=root or {})


def IMG(path, w, h, r=0, name="Picture", mode="fill", at=None, stroke=None, sw=1):
    return dict(t="img", path=path, w=w, h=h, r=r, name=name, mode=mode, at=at, stroke=stroke, sw=sw)


def SP(name="Spacer", d="h"):
    """Takes the free space of its parent's main axis."""
    return F(name, d=None, w="fill" if d == "h" else 1, h=1 if d == "h" else "fill")


def LINE(d="h", color="border/soft"):
    return F("Divider", d=None, w="fill" if d == "h" else 1, h=1 if d == "h" else "fill", fill=color)


def paint(c):
    if c is None:
        return None
    if c.startswith("#"):
        return c
    assert c in COLORS, c
    return {"$var": c}


def find(spec, name):
    if spec.get("name") == name:
        return spec
    for kid in spec.get("kids", []):
        hit = find(kid, name)
        if hit:
            return hit
    return None


class Doc:
    def __init__(self):
        self.steps = []
        self.comps = {}
        self.icons = {}
        self.glyphs = {}  # component -> [(variant properties, icon size, icon colour)], to restore them after a swap

    def add(self, command, params):
        self.steps.append({"command": command, "params": params})
        return len(self.steps) - 1

    @staticmethod
    def R(step, field=None):
        return {"$step": step, "field": field} if field else {"$step": step}

    def save(self, path):
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.steps, handle, indent=0)
            handle.write("\n")

    # -- tokens ------------------------------------------------------------
    def define_tokens(self):
        self.add("variable.createCollection", {"name": "Color", "modes": ["Dark"]})
        for name, (value, what) in COLORS.items():
            if isinstance(value, tuple):
                value = {"alpha": {"variable": value[1], "opacity": value[2]}}
            self.add("variable.create", {"collection": "Color", "name": name, "type": "color", "value": value,
                                         "description": what})
        for collection, table in (("Spacing", {k: v for k, v in __import__("tokens").SPACE.items()}), ("Radius", RADIUS)):
            self.add("variable.createCollection", {"name": collection})
            for name, value in table.items():
                self.add("variable.create", {"collection": collection, "name": name, "type": "number", "value": value})
        for name, (family, style, size, line) in TEXT.items():
            self.add("style.create", {"type": "text", "name": name, "value": {
                "fontFamily": family, "fontStyle": style, "fontSize": size, "lineHeight": line}})

    def page(self, name, first=False):
        if first:
            self.add("page.rename", {"name": name})
        else:
            self.add("page.select", {"id": self.R(self.add("page.add", {"name": name}), "id")})
        self.add("page.setBackground", {"color": "#07081a"})

    # -- layers ------------------------------------------------------------
    @staticmethod
    def _place(props, spec):
        if spec.get("at"):
            props.update({"absolute": True, "x": spec["at"][0], "y": spec["at"][1]})
        if spec.get("opacity") is not None:
            props["opacity"] = spec["opacity"]

    def emit(self, spec, parent=None):
        kind = spec["t"]
        ref = getattr(self, "_" + kind)(spec, parent)
        spec["ref"] = ref
        return ref

    def _frame(self, s, parent):
        props = {"fill": paint(s["fill"])} if s["fill"] else {"fills": []}
        if s["stroke"]:
            props.update({"stroke": paint(s["stroke"]), "strokeWeight": s["sw"], "strokeAlign": s["sa"]})
        radius = s["r"]
        if radius:
            props["cornerRadius"] = RADIUS[radius] if isinstance(radius, str) else radius
        if s["d"]:
            pad = s["pad"]
            if isinstance(pad, tuple):
                pad = [pad[0], pad[1], pad[0], pad[1]] if len(pad) == 2 else list(pad)
            props.update({"layout": "horizontal" if s["d"] == "h" else "vertical", "gap": s["gap"], "padding": pad,
                          "mainAlign": s["main"], "crossAlign": s["cross"]})
            if s["wrap"]:
                props["wrap"] = True
        if s["clip"] is not None:
            props["clip"] = s["clip"]
        for axis, size in (("H", s["w"]), ("V", s["h"])):
            props["sizing" + axis] = size if isinstance(size, str) else "fixed"
        if s["shadow"]:
            props["effects"] = [{"type": "dropShadow", "color": "#00000080", "offset": [0, 18], "radius": 44}]
        self._place(props, s)
        params = {"type": "frame", "name": s["name"], "props": props,
                  "width": s["w"] if not isinstance(s["w"], str) else 10,
                  "height": s["h"] if not isinstance(s["h"], str) else 10}
        if parent is not None:
            params["parent"] = parent
        if s["x"] is not None:
            params.update({"x": s["x"], "y": s["y"]})
        ref = self.R(self.add("node.create", params), "id")
        if isinstance(radius, str):
            self.add("variable.bind", {"ids": [ref], "field": "cornerRadius", "variable": radius})
        for kid in s["kids"]:
            self.emit(kid, ref)
        return ref

    def _text(self, s, parent):
        props = {"fill": paint(s["color"]), "textStyle": s["style"], "textAlign": s["align"]}
        params = {"type": "text", "name": s["name"], "text": s["text"], "props": props}
        if s["w"] == "hug":
            props["textAutoResize"] = "widthAndHeight"
        elif s["w"] == "fill":
            props.update({"sizingH": "fill", "textAutoResize": "height"})
        else:
            props["textAutoResize"] = "height"
            params["width"] = s["w"]
        if s["lines"]:
            props["maxLines"] = s["lines"]
        self._place(props, s)
        if parent is not None:
            params["parent"] = parent
        ref = self.R(self.add("node.create", params), "id")
        if s["underline"]:  # after the text style: applying a style clears a decoration
            self.add("node.set", {"ids": [ref], "textDecoration": "underline"})
        return ref

    def _inside(self, ref, layer):
        return self.R(self.add("node.find", {"root": ref, "name": layer, "limit": 1}), "ids/0")

    def _icon(self, s, parent):
        params = {"component": self.icons[s["icon"]]}
        if parent is not None:
            params["parent"] = parent
        ref = self.R(self.add("instance.create", params), "id")
        props = {"name": s["name"]}
        if s["size"] != 24:
            props.update({"width": s["size"], "height": s["size"]})
        self._place(props, s)
        self.add("node.set", {"ids": [ref], **props})
        if s["color"] != "text/2":
            self.add("node.set", {"ids": [self._inside(ref, "Vector")], "stroke": paint(s["color"])})
        return ref

    def _props(self, values):
        """Component properties; a Glyph is given by its icon name."""
        return {k: (self.icons[v] if k == "Glyph" and isinstance(v, str) else v) for k, v in values.items() if not k.startswith("_")}

    def _set_props(self, ref, comp, values):
        """Set properties, then put back what a swap or a variant change resets: the icon's size and colour, and
        a size given as `_size`."""
        self.add("instance.setProperties", {"ids": [ref], "properties": self._props(values)})
        if "_size" in values:
            self.add("node.set", {"ids": [ref], "width": values["_size"][0], "height": values["_size"][1]})
        if "Glyph" in values and comp in self.glyphs:
            table = self.glyphs[comp]
            size, color = next(((s, c) for v, s, c in table if all(str(values.get(k, v[k])) == v[k] for k in v) and
                                all(k in values for k in v)), table[0][1:])
            for v, s, c in table:
                if all(str(values.get(k)) == v[k] for k in v):
                    size, color = s, c
            icon = self._inside(ref, "Icon")
            self.add("node.set", {"ids": [icon], "width": size, "height": size})
            self.add("node.set", {"ids": [self._inside(icon, "Vector")], "stroke": paint(color)})

    def _inst(self, s, parent):
        params = {"component": self.comps[s["comp"]]}
        if parent is not None:
            params["parent"] = parent
        ref = self.R(self.add("instance.create", params), "id")
        if s["props"]:
            self._set_props(ref, s["comp"], s["props"])
        props = {}
        if s["name"]:
            props["name"] = s["name"]
        for axis, key in (("H", "w"), ("V", "h")):
            if isinstance(s[key], str):
                props["sizing" + axis] = s[key]
            elif s[key] is not None:
                props["width" if key == "w" else "height"] = s[key]
        if s["fill"]:
            props["fill"] = paint(s["fill"])
        for key, value in s["root"].items():
            props[key] = paint(value) if key in ("fill", "stroke") else value
        self._place(props, s)
        if props:
            self.add("node.set", {"ids": [ref], **props})
        if s["img"]:
            self.add("image.place", {"path": s["img"], "target": ref, "mode": "fill"})
        for layer, values in s["nested"].items():
            self._set_props(self._inside(ref, layer), values.get("_comp"), values)
        for layer, values in s["over"].items():
            values = dict(values)
            img = values.pop("img", None)
            for key in ("fill", "stroke"):
                if key in values:
                    values[key] = paint(values[key])
            target = self._inside(ref, layer)
            if values:
                self.add("node.set", {"ids": [target], **values})
            if img:
                self.add("image.place", {"path": img, "target": target, "mode": "fill"})
        return ref

    def _img(self, s, parent):
        props = {"fills": [], "clip": True}
        if s["r"]:
            props["cornerRadius"] = s["r"]
        if s["stroke"]:
            props.update({"stroke": paint(s["stroke"]), "strokeWeight": s["sw"], "strokeAlign": "inside"})
        self._place(props, s)
        params = {"type": "frame", "name": s["name"], "width": s["w"], "height": s["h"], "props": props}
        if parent is not None:
            params["parent"] = parent
        ref = self.R(self.add("node.create", params), "id")
        self.add("image.place", {"path": s["path"], "target": ref, "mode": s["mode"]})
        return ref

    # -- components --------------------------------------------------------
    def define_icons(self, x, y, per_row=11, cell=64):
        """One main component per icon, 24 x 24, stroke bound to text/2. Instances scale with their size."""
        for i, (name, d) in enumerate(sorted(ICONS.items())):
            frame = self.R(self.add("node.create", {
                "type": "frame", "name": f"Icon/{name}", "width": 24, "height": 24,
                "x": x + (i % per_row) * cell, "y": y + (i // per_row) * cell, "props": {"fills": [], "clip": False}}), "id")
            self.add("node.create", {"type": "vector", "parent": frame, "name": "Vector", "path": d, "x": 0, "y": 0,
                                     "props": {"fills": [], "stroke": paint("text/2"), "strokeWeight": 2,
                                               "strokeCap": "round", "strokeJoin": "round",
                                               "constraints": {"horizontal": "scale", "vertical": "scale"}}})
            self.icons[name] = self.R(self.add("component.create", {"ids": [frame]}), "id")

    def component(self, name, variants, props=(), x=0, y=0, step=None, note=None):
        """`variants`: [(variant name or None, spec)]. `props`: [(property, type, default, layer name)]; the
        layer is bound in every variant that has it. Returns the main component or the set."""
        mains = []
        cursor = x
        for vname, spec in variants:
            icon = find(spec, "Icon")
            if icon and icon["t"] == "icon":
                keys = dict(part.split("=") for part in vname.split(", ")) if vname else {}
                self.glyphs.setdefault(name, []).append((keys, icon["size"], icon["color"]))
        for vname, spec in variants:
            spec["name"] = vname or name
            spec["x"], spec["y"] = cursor, y
            cursor += step or 200
            frame = self.emit(spec)
            mains.append(self.R(self.add("component.create", {"ids": [frame]}), "id"))
        target = mains[0]
        if len(variants) > 1:
            target = self.R(self.add("component.combineVariants", {"ids": mains}), "id")
            self.add("node.set", {"ids": [target], "name": name})
        if note:
            self.add("node.set", {"ids": [target], "description": note})
        field = {"text": "characters", "boolean": "visible", "instanceSwap": "mainComponent"}
        for pname, ptype, default, layer in props:
            made = False
            for _, spec in variants:
                hit = find(spec, layer)
                if not hit:
                    continue
                if not made:
                    params = {"id": target, "name": pname, "type": ptype, "layer": hit["ref"]}
                    if default is not None:
                        params["default"] = default
                    self.add("component.addProperty", params)
                    made = True
                else:
                    self.add("component.bindProperty", {"layer": hit["ref"], "property": pname, "field": field[ptype]})
            assert made, (name, pname, layer)
        self.comps[name] = target
        label = self.emit(T(name, "label", "text/3"), None)
        self.add("node.set", {"ids": [label], "x": x, "y": y - 34})
        return target
