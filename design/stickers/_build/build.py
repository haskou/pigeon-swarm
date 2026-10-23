#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Rebuilds every sticker from source (PS-253): `python3 -I design/stickers/_build/build.py`.

For each sticker: `vectorcraft-cli run` draws the pigeon into
`src/<slug>.vectorcraft`, then `vectorcraft-cli convert` renders
`renders/<slug>.png` and `renders/<slug>.webp` (512 x 512, transparent).
Tests for the checker run first (`test_checks.py`); at the end `checks.py` verifies size, transparency and the Telegram limits.
"""

import os
import sys

sys.dont_write_bytecode = True  # keep design/stickers/ free of __pycache__
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import checks  # noqa: E402
import test_checks  # noqa: E402
import pigeon  # noqa: E402
import runner  # noqa: E402

SIZE = 512
CREATED = 1792713600     # 2026-10-23 00:00 UTC, pinned so a rebuild is byte-identical
OUTLINE_WIDTH = 26          # 13 px of white around the figure on each side
SHADOW = {"x": 0, "y": 7, "blur": 7, "opacity": 38, "color": "#1B1A52", "mode": "multiply"}


def _paint(color_or_gradient, fill):
    command = "paint.setFill" if fill else "paint.setStroke"
    if color_or_gradient is None:
        return (command, {"none": True})
    if isinstance(color_or_gradient, str):
        return (command, {"color": color_or_gradient})
    return (command, dict(color_or_gradient))


def _create(piece):
    if piece["kind"] == "ellipse":
        return ("shape.ellipse", {"x": piece["x"], "y": piece["y"],
                                  "width": piece["w"], "height": piece["h"]})
    return ("path.create", {"d": piece["d"]})


def _styled(piece, fill, stroke, weight):
    steps = [_create(piece), _paint(fill, True), _paint(stroke, False)]
    if stroke is not None:
        steps.append(("stroke.set", {"weight": weight, "join": "round", "cap": "round"}))
    return steps


def outline_backing(pieces):
    """White, fat copies of every outlined piece: the sticker's white border."""
    steps = []
    for piece in pieces:
        if not piece["outline"]:
            continue
        open_line = piece["fill"] is None
        weight = piece["weight"] + OUTLINE_WIDTH - 2 if open_line else OUTLINE_WIDTH
        steps += _styled(piece, None if open_line else "#FFFFFF", "#FFFFFF", weight)
    return steps


def figure(pieces):
    """The coloured art, in drawing order."""
    steps = []
    for piece in pieces:
        steps += _styled(piece, piece["fill"], piece["stroke"], piece["weight"])
        if piece["opacity"] is not None:
            steps.append(("object.setProps", {"opacity": piece["opacity"]}))
    return steps


def sticker_steps(spec):
    """Every command that draws one sticker, from an empty document."""
    pieces = spec["pieces"]()
    return ([("file.new", {"name": f"Pigeon sticker - {spec['name']}", "width": SIZE,
                           "height": SIZE, "units": "Pixels", "backgroundContents": "transparent",
                           "created": CREATED})]
            + outline_backing(pieces)
            + [("select.all", {}), ("object.group", {}),
               ("object.setProps", {"name": "White outline and shadow"}),
               ("effect.apply", {"effect": "stylize.dropShadow", "params": SHADOW})]
            + figure(pieces)
            + [("select.none", {})])


def main():
    test_checks.run()  # the checker is proven before it judges any render
    os.makedirs(os.path.join(runner.STICKERS, "src"), exist_ok=True)
    os.makedirs(os.path.join(runner.STICKERS, "renders"), exist_ok=True)
    for spec in pigeon.STICKERS:
        slug = spec["slug"]
        source = f"src/{slug}.vectorcraft"
        runner.run(sticker_steps(spec), exports=[source])
        runner.convert(source, f"renders/{slug}.png")
        runner.convert(source, f"renders/{slug}.webp")
        print(f"built {slug}")
    checks.check_all([s["slug"] for s in pigeon.STICKERS], runner.STICKERS)


if __name__ == "__main__":
    main()
