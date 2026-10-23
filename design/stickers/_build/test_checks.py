# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Tests for checks.py: one good render and one planted-bad render per rule (PS-253).

Run alone with `python3 -I design/stickers/_build/test_checks.py`; `build.py`
runs them first, so a checker that stopped firing can never bless a render.
"""

import os
import struct
import sys
import unittest
import zlib

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import checks  # noqa: E402


def make_png(width, height, pixel, color_type=6):
    """An 8-bit PNG; `pixel(x, y)` returns the pixel's bytes (4 for RGBA, 3 for RGB)."""
    raw = b"".join(b"\x00" + b"".join(pixel(x, y) for x in range(width)) for y in range(height))

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    header = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def disc(width, height, corner_alpha=0):
    """RGBA pixels: an opaque disc (about half the area) on a background of `corner_alpha`."""
    cx, cy, r = width / 2, height / 2, min(width, height) * 0.4
    return lambda x, y: (b"\x40\x40\xc0\xff" if (x - cx) ** 2 + (y - cy) ** 2 <= r * r
                         else bytes([0x40, 0x40, 0xc0, corner_alpha]))


def make_webp(width, height, extra=0):
    """A lossless (VP8L) WebP header of the given size, padded by `extra` bytes."""
    bits = (width - 1) | ((height - 1) << 14)
    body = b"VP8L" + struct.pack("<I", 5 + extra) + b"\x2f" + struct.pack("<I", bits) + bytes(extra)
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WEBP" + body


GOOD_PNG = make_png(checks.SIDE, checks.SIDE, disc(checks.SIDE, checks.SIDE))
GOOD_WEBP = make_webp(checks.SIDE, checks.SIDE)


class CheckRenderTests(unittest.TestCase):
    def test_a_good_render_passes(self):
        self.assertIn("ok good", checks.check_render("good", GOOD_PNG, GOOD_WEBP))

    def test_opaque_corners_are_refused(self):
        png = make_png(checks.SIDE, checks.SIDE, disc(checks.SIDE, checks.SIDE, corner_alpha=255))
        with self.assertRaisesRegex(checks.StickerRuleError, "corners are not transparent"):
            checks.check_render("bad", png, GOOD_WEBP)

    def test_a_png_with_no_side_of_512_is_refused(self):
        png = make_png(256, 256, disc(256, 256))
        with self.assertRaisesRegex(checks.StickerRuleError, r"bad\.png is 256x256"):
            checks.check_render("bad", png, GOOD_WEBP)

    def test_a_webp_with_no_side_of_512_is_refused(self):
        with self.assertRaisesRegex(checks.StickerRuleError, r"bad\.webp is 256x256"):
            checks.check_render("bad", GOOD_PNG, make_webp(256, 256))

    def test_a_file_over_512_kb_is_refused(self):
        with self.assertRaisesRegex(checks.StickerRuleError, "over 512 KB"):
            checks.check_render("bad", GOOD_PNG, make_webp(checks.SIDE, checks.SIDE, extra=checks.MAX_BYTES))

    def test_a_png_that_is_not_rgba_is_refused(self):
        png = make_png(checks.SIDE, checks.SIDE, lambda x, y: b"\x40\x40\xc0", color_type=2)
        with self.assertRaisesRegex(ValueError, "expected 8-bit RGBA"):
            checks.check_render("bad", png, GOOD_WEBP)

    def test_a_fully_transparent_png_is_refused(self):
        png = make_png(checks.SIDE, checks.SIDE, lambda x, y: b"\x00\x00\x00\x00")
        with self.assertRaisesRegex(checks.StickerRuleError, "opaque share"):
            checks.check_render("bad", png, GOOD_WEBP)

    def test_a_file_that_is_not_a_png_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not a PNG"):
            checks.check_render("bad", b"GIF89a" + bytes(40), GOOD_WEBP)

    def test_a_file_that_is_not_a_webp_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not a WebP"):
            checks.check_render("bad", GOOD_PNG, GOOD_PNG)


def run():
    """Run the tests; raise `SystemExit` when any fails."""
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CheckRenderTests)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful():
        raise SystemExit("test_checks failed: the render checker is not trustworthy")


if __name__ == "__main__":
    run()
