# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The Pigeon Swarm pigeon, redrawn as vector pieces (PS-253).

Drawn by hand from the mascot's look (`docs/assets/logo.png`: round indigo
bird, teal chest, big navy eyes with light-blue lower lids, orange beak, a
small crest), never traced from its pixels. Canvas is 512 x 512, y down.
A piece is a dict; `outline: True` pieces also get the white sticker outline.
"""

import geometry as g

NAVY = "#1B1A52"
INDIGO_LIGHT, INDIGO_DARK = "#7C7BF2", "#5551CF"
WING_LIGHT, WING_DARK = "#625FDD", "#3E3AA8"
TEAL_LIGHT, TEAL_DARK = "#44D2B4", "#23A0A8"
SKY = "#8FD8F8"
CORAL = "#FF5E7E"
GOLD_LIGHT, GOLD_DARK = "#FFDB5E", "#F0A41A"


def _gradient(top, bottom, angle=270):
    return {"gradient": {"kind": "linear", "angle": angle,
                         "stops": [{"offset": 0, "color": top}, {"offset": 1, "color": bottom}]}}


def path(d, fill=None, stroke=None, weight=5, outline=True, opacity=None):
    """A path piece; `fill` is a colour or a gradient dict, `stroke` a colour."""
    return {"kind": "path", "d": d, "fill": fill, "stroke": stroke, "weight": weight,
            "outline": outline, "opacity": opacity}


def ellipse(cx, cy, rx, ry, fill, stroke=None, weight=5, outline=False, opacity=None):
    """An ellipse piece given by its centre and radii."""
    return {"kind": "ellipse", "x": cx - rx, "y": cy - ry, "w": 2 * rx, "h": 2 * ry,
            "fill": fill, "stroke": stroke, "weight": weight, "outline": outline,
            "opacity": opacity}


# --- Pigeon parts ----------------------------------------------------------

BODY = ("M 256 72 C 330 72 372 128 372 196 C 372 232 392 262 402 312 "
        "C 412 372 388 424 330 440 C 300 448 212 448 182 440 "
        "C 124 424 100 372 110 312 C 120 262 140 232 140 196 C 140 128 182 72 256 72 Z")
CREST = "M 230 84 C 232 60 246 44 266 38 C 262 56 270 70 288 80 Z"
CHEST = ("M 150 332 C 168 302 200 312 214 298 C 232 312 250 294 264 302 "
         "C 280 294 300 310 318 300 C 334 310 352 306 362 332 "
         "C 372 386 340 430 256 432 C 172 430 140 386 150 332 Z")
BEAK_UPPER = ("M 226 244 C 232 222 288 222 294 244 C 292 258 272 272 260 274 "
              "C 248 272 228 258 226 244 Z")
BEAK_LOWER = "M 232 253 C 244 263 276 263 288 253 C 284 265 270 275 260 276 C 250 275 236 265 232 253 Z"
FOOT_LEFT = "M 214 440 L 214 462 C 200 462 196 470 204 474 L 232 474 C 238 470 232 462 228 462 L 228 440 Z"
FOOT_RIGHT = g.mirror(FOOT_LEFT)

# A wing hanging down from the left shoulder at (140, 296).
WING_LEFT_PIVOT = (140, 296)
WING_LEFT = ("M 140 290 C 104 298 80 350 92 408 C 98 430 124 442 142 424 "
             "C 170 398 178 340 166 300 C 160 290 150 288 140 290 Z")
WING_RIGHT_PIVOT = (372, 296)
WING_RIGHT = g.mirror(WING_LEFT)


def wing(side, degrees=0):
    """A wing, rotated about its shoulder; positive degrees turn it clockwise on screen."""
    base, pivot = (WING_LEFT, WING_LEFT_PIVOT) if side == "left" else (WING_RIGHT, WING_RIGHT_PIVOT)
    return path(g.rotate(base, degrees, pivot), _gradient(WING_LIGHT, WING_DARK), NAVY, 6)


def feet():
    """Two orange feet, drawn behind the body."""
    fill = _gradient("#FFB02E", "#F07A1E")
    return [path(FOOT_LEFT, fill, NAVY, 4), path(FOOT_RIGHT, fill, NAVY, 4)]


def pigeon_back():
    """Crest and body, drawn first."""
    return [path(CREST, _gradient(INDIGO_LIGHT, INDIGO_DARK), NAVY, 6),
            path(BODY, _gradient(INDIGO_LIGHT, INDIGO_DARK), NAVY, 6),
            path(CHEST, _gradient(TEAL_LIGHT, TEAL_DARK), None, 0, outline=False)]


def face():
    """Eyes, cheeks and beak."""
    pieces = []
    for cx, cy in ((208, 196), (312, 194)):
        pieces.append(ellipse(cx, cy + 8, 37, 42, SKY))
        pieces.append(ellipse(cx, cy, 32, 38, "#15133F"))
        pieces.append(ellipse(cx + 12, cy - 16, 10, 10, "#FFFFFF"))
        pieces.append(ellipse(cx - 10, cy + 18, 5, 5, "#FFFFFF"))
    pieces.append(ellipse(166, 252, 20, 12, "#FF8FA8", opacity=55))
    pieces.append(ellipse(346, 250, 20, 12, "#FF8FA8", opacity=55))
    pieces.append(path(BEAK_UPPER, _gradient("#FFC83F", "#F59A1E"), None, 0, outline=False))
    pieces.append(path(BEAK_LOWER, "#E4502B", None, 0, outline=False))
    return pieces


# --- Props ------------------------------------------------------------------

def line(d, stroke, weight, outline=True):
    """An open stroked line with round ends."""
    return path(d, None, stroke, weight, outline)


def speech_hi():
    """A bubble at the top right with a hand-drawn bold 'Hi!'; its tail points at the beak."""
    bubble = ("M 340 66 C 340 46 356 36 378 36 L 416 36 C 438 36 454 46 454 66 "
              "L 454 96 C 454 116 438 126 416 126 L 392 126 L 338 164 L 362 126 "
              "C 350 122 340 114 340 96 Z")
    ink, dx = "#4B49C0", 278
    return [path(bubble, "#F6F5FF", NAVY, 5),
            line(f"M {86 + dx} 58 L {86 + dx} 104", ink, 11, False),
            line(f"M {112 + dx} 58 L {112 + dx} 104", ink, 11, False),
            line(f"M {86 + dx} 81 L {112 + dx} 81", ink, 11, False),
            line(f"M {130 + dx} 78 L {130 + dx} 104", ink, 11, False), ellipse(130 + dx, 60, 6, 6, ink),
            line(f"M {154 + dx} 56 L {154 + dx} 84", ink, 11, False), ellipse(154 + dx, 104, 6, 6, ink)]


def envelope():
    """A closed envelope with a coral seal, tilted a little."""
    body = "M 166 324 L 346 324 L 346 438 L 166 438 Z"
    pieces = [path(body, "#FFFFFF", NAVY, 6),
              line("M 166 438 L 232 376", NAVY, 4, False), line("M 346 438 L 280 376", NAVY, 4, False),
              line("M 166 326 L 256 396 L 346 326", NAVY, 6, False),
              ellipse(256, 394, 15, 15, CORAL, NAVY, 4)]
    return pieces


def tilt(pieces, degrees, pivot):
    """Rotate every path piece about `pivot` (ellipses become circles of the same centre)."""
    out = []
    for p in pieces:
        p = dict(p)
        if p["kind"] == "path":
            p["d"] = g.rotate(p["d"], degrees, pivot)
        else:
            cx, cy = p["x"] + p["w"] / 2, p["y"] + p["h"] / 2
            nd = g.rotate(f"M {cx} {cy}", degrees, pivot).split()
            cx, cy = float(nd[1]), float(nd[2])
            p["x"], p["y"] = cx - p["w"] / 2, cy - p["h"] / 2
        out.append(p)
    return out


def check_badge():
    """A green round badge with a white check mark."""
    return [ellipse(408, 96, 36, 36, "#2FBF71", NAVY, 5, outline=True),
            line("M 390 98 L 404 112 L 428 82", "#FFFFFF", 11, False)]


def padlock():
    """A gold padlock with a silver shackle and a keyhole."""
    shackle = "M 216 364 L 216 336 C 216 296 296 296 296 336 L 296 364"
    return [line(shackle, NAVY, 22), line(shackle, "#D9DDF5", 10, False),
            path("M 186 362 L 326 362 L 326 452 L 186 452 Z", _gradient(GOLD_LIGHT, GOLD_DARK), NAVY, 6),
            ellipse(256, 400, 13, 13, NAVY),
            path("M 249 406 L 263 406 L 268 432 L 244 432 Z", NAVY, None, 0, False)]


def sparkles(points):
    """Gold four-point sparkles at (x, y, radius) points."""
    return [path(g.sparkle(x, y, r), "#FFE066", NAVY, 4) for x, y, r in points]


# --- The three stickers -------------------------------------------------------

def sticker_hi():
    """'Hi!': waving the left wing, with a speech bubble pointing at the beak."""
    return (feet() + pigeon_back() + [wing("right")] + face()
            + [wing("left", 138)]
            + [line(g.mirror("M 454 168 C 472 176 476 198 468 214"), NAVY, 6),
               line(g.mirror("M 462 140 C 488 152 494 190 482 218"), NAVY, 6)]
            + speech_hi())


def sticker_sent():
    """'Sent!': holding an envelope with both wings, with a check badge."""
    return (feet() + pigeon_back() + face() + tilt(envelope(), -6, (256, 380))
            + [wing("left", -20), wing("right", 20)] + check_badge())


def sticker_encrypted():
    """'Encrypted': holding a padlock with both wings, with sparkles."""
    return (feet() + pigeon_back() + face() + padlock()
            + [wing("left", -22), wing("right", 22)]
            + sparkles([(96, 150, 20), (424, 118, 26), (452, 226, 16)]))


STICKERS = [
    {"slug": "hi", "name": "Hi!", "emoji": "\U0001F44B", "pieces": sticker_hi},
    {"slug": "sent", "name": "Sent!", "emoji": "✉️", "pieces": sticker_sent},
    {"slug": "encrypted", "name": "Encrypted", "emoji": "\U0001F512", "pieces": sticker_encrypted},
]
