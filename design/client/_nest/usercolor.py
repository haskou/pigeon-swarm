# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""A person's colour, worked out from their account alone.

Every device computes the same colour for the same account, with nothing stored and nothing sent. Two bytes
pick one of 360 hues and one byte picks one of 3 tones, so there are 1080 colours. Lightness and colour
strength are fixed per tone in OKLCH, so every hue looks equally bright on the dark theme: one darker shade
fills an avatar without a picture (white initial on top) and one lighter shade writes the name in a chat.

Everybody sees the same colour for the same person, their own included, so a colour can be said out loud:
"the green Dani". Nothing is shifted per device.

It is decoration, never proof of who someone is: two accounts can share a colour or have close ones (about one pair in six has
hues within 30 degrees), and anyone can make
accounts until one has the colour they want. The username, the account number and the safety number stay
the only cues of identity.
"""

import hashlib
import math

HUES = 360
# (lightness, colour strength) of the avatar fill and of the name, per tone.
TONES = (((.50, .13), (.80, .11)), ((.44, .10), (.86, .08)), ((.54, .09), (.76, .13)))
BACKGROUNDS = {"bg/chat": "#1b1e3c", "bg/panel": "#161831", "bg/raised": "#272b55"}
INITIAL = "#ffffff"
MINIMUM = 4.5


def _linear(lightness, chroma, hue):
    a, b = chroma * math.cos(math.radians(hue)), chroma * math.sin(math.radians(hue))
    l, m, s = ((lightness + x * a + y * b) ** 3 for x, y in ((.3963377774, .2158037573), (-.1055613458, -.0638541728), (-.0894841775, -1.2914855480)))
    return (4.0767416621 * l - 3.3077115913 * m + .2309699292 * s, -1.2684380046 * l + 2.6097574011 * m - .3413193965 * s,
            -.0041960863 * l - .7034186147 * m + 1.7076147010 * s)


def oklch(lightness, chroma, hue):
    """OKLCH to an sRGB hex colour; colour strength is lowered until the colour exists on a screen."""
    while True:
        rgb = _linear(lightness, chroma, hue)
        if all(-.0005 <= v <= 1.0005 for v in rgb) or chroma <= 0:
            break
        chroma -= .004
    gamma = lambda v: 12.92 * v if v <= .0031308 else 1.055 * v ** (1 / 2.4) - .055
    return "#%02x%02x%02x" % tuple(round(255 * gamma(min(1, max(0, v)))) for v in rgb)


def colour(hue, tone):
    fill, name = TONES[tone]
    return {"fill": oklch(*fill, hue), "name": oklch(*name, hue)}


def from_account(account_id):
    """`account_id`: the bytes of the account identifier. Bytes 0 and 1 give the hue, byte 2 the tone."""
    return colour(int.from_bytes(account_id[:2], "big") % HUES, account_id[2] % len(TONES))


def sample(username):
    """For the design file only: a stand-in account identifier made from a sample username."""
    return from_account(hashlib.sha256(username.encode()).digest())


def _luminance(hex_colour):
    channel = lambda v: v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4
    r, g, b = (channel(int(hex_colour[i:i + 2], 16) / 255) for i in (1, 3, 5))
    return .2126 * r + .7152 * g + .0722 * b


def contrast(one, two):
    hi, lo = sorted((_luminance(one), _luminance(two)), reverse=True)
    return (hi + .05) / (lo + .05)


def check():
    """Every one of the 1080 colours against what is drawn on it; stops the build when one fails."""
    worst = {"initial on fill": 99.0, **{f"name on {b}": 99.0 for b in BACKGROUNDS}}
    for tone in range(len(TONES)):
        for hue in range(HUES):
            c = colour(hue, tone)
            worst["initial on fill"] = min(worst["initial on fill"], contrast(INITIAL, c["fill"]))
            for token, value in BACKGROUNDS.items():
                worst[f"name on {token}"] = min(worst[f"name on {token}"], contrast(c["name"], value))
    bad = {k: round(v, 2) for k, v in worst.items() if v < MINIMUM}
    if bad:
        raise SystemExit(f"user colour below {MINIMUM}: {bad}")
    return {k: round(v, 2) for k, v in worst.items()}


if __name__ == "__main__":
    print(check(), len({colour(h, t)["fill"] for h in range(HUES) for t in range(len(TONES))}), "distinct fills")
