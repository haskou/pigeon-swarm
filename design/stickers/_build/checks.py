# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Checks the renders against Telegram's static sticker rules (PS-253)."""

import os
import struct
import zlib

MAX_BYTES = 512 * 1024
SIDE = 512


def png_size_and_alpha(data):
    """Return (width, height, alpha of the four corners) of an 8-bit RGBA PNG."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    width, height, depth, color, _, _, interlace = struct.unpack(">IIBBBBB", data[16:29])
    if (depth, color, interlace) != (8, 6, 0):
        raise ValueError(f"expected 8-bit RGBA, not interlaced; got {(depth, color, interlace)}")
    pos, idat = 8, b""
    while pos < len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        if kind == b"IDAT":
            idat += data[pos + 8:pos + 8 + length]
        pos += 12 + length
    raw, stride = zlib.decompress(idat), width * 4
    rows, prev = [], bytes(stride)
    for y in range(height):
        base = y * (stride + 1)
        filt, line = raw[base], bytearray(raw[base + 1:base + 1 + stride])
        for i in range(stride):
            a = line[i - 4] if i >= 4 else 0
            b, c = prev[i], (prev[i - 4] if i >= 4 else 0)
            if filt == 1:
                line[i] = (line[i] + a) & 255
            elif filt == 2:
                line[i] = (line[i] + b) & 255
            elif filt == 3:
                line[i] = (line[i] + ((a + b) >> 1)) & 255
            elif filt == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                line[i] = (line[i] + pred) & 255
            elif filt != 0:
                raise ValueError(f"bad PNG filter {filt}")
        prev = bytes(line)
        rows.append(prev)
    corners = [rows[y][x * 4 + 3] for y in (0, height - 1) for x in (0, width - 1)]
    opaque = sum(1 for row in rows for x in range(width) if row[x * 4 + 3] > 250)
    return width, height, corners, opaque / (width * height)


def webp_size(data):
    """Return (width, height) of a lossless (VP8L) or lossy (VP8) WebP."""
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise ValueError("not a WebP")
    kind = data[12:16]
    if kind == b"VP8L":
        bits = struct.unpack("<I", data[21:25])[0]
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    if kind == b"VP8 ":
        width, height = struct.unpack("<HH", data[26:30])
        return width & 0x3FFF, height & 0x3FFF
    if kind == b"VP8X":
        return (int.from_bytes(data[24:27], "little") + 1, int.from_bytes(data[27:30], "little") + 1)
    raise ValueError(f"unknown WebP chunk {kind!r}")


class StickerRuleError(ValueError):
    """A render breaks one of Telegram's static sticker rules."""


def check_render(name, png, webp):
    """Raise `StickerRuleError` on the first broken rule; return a one-line summary.

    Raises explicitly (never `assert`, which `python -O` would strip).
    """
    width, height, corners, opaque_share = png_size_and_alpha(png)
    wsize = webp_size(webp)
    if max(width, height) != SIDE:
        raise StickerRuleError(f"{name}.png is {width}x{height}, one side must be {SIDE}")
    if max(wsize) != SIDE:
        raise StickerRuleError(f"{name}.webp is {wsize[0]}x{wsize[1]}, one side must be {SIDE}")
    if any(corners):
        raise StickerRuleError(f"{name}.png corners are not transparent: {corners}")
    if not 0.15 < opaque_share < 0.8:
        raise StickerRuleError(f"{name}.png opaque share {opaque_share:.2f} looks wrong")
    if len(png) >= MAX_BYTES or len(webp) >= MAX_BYTES:
        raise StickerRuleError(f"{name} is over 512 KB")
    return (f"ok {name}: png {width}x{height} {len(png)} B, webp {wsize[0]}x{wsize[1]} {len(webp)} B, "
            f"corners transparent, opaque share {opaque_share:.2f}")


def check_all(slugs, root):
    """Check every sticker's PNG and WebP under `root/renders/`; print one line each."""
    for slug in slugs:
        with open(os.path.join(root, "renders", f"{slug}.png"), "rb") as png_file, \
                open(os.path.join(root, "renders", f"{slug}.webp"), "rb") as webp_file:
            print(check_render(slug, png_file.read(), webp_file.read()))
