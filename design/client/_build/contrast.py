# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""WCAG 2.x contrast ratios for the design tokens."""

from tokens import COLORS, CONTRAST_PAIRS


def _channel(value: int) -> float:
    c = value / 255
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def ratio(a: str, b: str) -> float:
    luminance_a, luminance_b = luminance(a), luminance(b)
    if luminance_a < luminance_b:
        luminance_a, luminance_b = luminance_b, luminance_a
    return (luminance_a + 0.05) / (luminance_b + 0.05)


def check_all():
    """Return (rows, failures). A row is (fg, bg, ratio, minimum, label, ok)."""
    rows, failures = [], []
    for fg, bg, minimum, label in CONTRAST_PAIRS:
        value = ratio(COLORS[fg], COLORS[bg])
        ok = value >= minimum
        rows.append((fg, bg, value, minimum, label, ok))
        if not ok:
            failures.append((fg, bg, value, minimum, label))
    return rows, failures


if __name__ == "__main__":
    rows, failures = check_all()
    for fg, bg, value, minimum, label, ok in rows:
        print(f"{'ok ' if ok else 'BAD'} {value:5.2f} >= {minimum}  {fg} on {bg}  ({label})")
    raise SystemExit(1 if failures else 0)
