# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Tiny helpers on SVG path data (absolute M, L, C, Q, Z only; PS-253)."""

import math
import re

_TOKEN = re.compile(r"([MLCQZ])|(-?\d+(?:\.\d+)?)")


def _map_points(d, fn):
    out, numbers = [], []

    def flush():
        for i in range(0, len(numbers), 2):
            x, y = fn(numbers[i], numbers[i + 1])
            out.append(f"{x:.2f} {y:.2f}")
        numbers.clear()

    for letter, number in _TOKEN.findall(d):
        if letter:
            flush()
            out.append(letter)
        else:
            numbers.append(float(number))
    flush()
    if len(numbers):
        raise ValueError("odd number of coordinates")
    return " ".join(out)


def mirror(d, axis_x=256.0):
    """Mirror left-right about the vertical line x = axis_x."""
    return _map_points(d, lambda x, y: (2 * axis_x - x, y))


def rotate(d, degrees, pivot):
    """Rotate clockwise on screen (y down) by `degrees` about `pivot`."""
    a = math.radians(degrees)
    c, s = math.cos(a), math.sin(a)
    px, py = pivot

    def fn(x, y):
        dx, dy = x - px, y - py
        return px + dx * c - dy * s, py + dx * s + dy * c

    return _map_points(d, fn)


def translate(d, dx, dy):
    """Move by (dx, dy)."""
    return _map_points(d, lambda x, y: (x + dx, y + dy))


def sparkle(cx, cy, r):
    """A four-point sparkle with curved sides."""
    return (f"M {cx} {cy - r} Q {cx} {cy} {cx + r} {cy} Q {cx} {cy} {cx} {cy + r} "
            f"Q {cx} {cy} {cx - r} {cy} Q {cx} {cy} {cx} {cy - r} Z")
