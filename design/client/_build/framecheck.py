# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The frame assertion of PS-223: no content may exceed its device frame unless the frame
is marked scrolling. Pure functions, so the self-test needs no FigCraft and no Docker."""

from types import SimpleNamespace

DESKTOP_H = 800
MOBILE_H = 844
BODY_PAD = 32
SETTINGS_PAD = 48


def frame_problems(screens, heights):
    """`screens`: objects with sid, platform, kind, scrollable; `heights`: sid -> {name: height}."""
    problems = []
    for s in screens:
        h = heights[s.sid]
        device_h = MOBILE_H if s.platform == "mobile" else DESKTOP_H
        if abs(h["root"] - device_h) > 0.5:
            problems.append(f"{s.sid}: frame is {h['root']} high, the device is {device_h}")
        if s.platform == "mobile":
            if not s.scrollable and h["content"] > h["viewport"] + 0.5:
                problems.append(f"{s.sid}: content {h['content']} exceeds its scroll area {h['viewport']} and the frame is not marked scrolling")
        elif s.kind == "settings":
            if h["content"] > h["main"] - 2 * SETTINGS_PAD + 0.5:
                problems.append(f"{s.sid}: content {h['content']} exceeds the settings area {h['main'] - 2 * SETTINGS_PAD}")
        else:
            avail = h["body"] - 2 * BODY_PAD
            if not s.scrollable and h["card"] > avail + 0.5:
                problems.append(f"{s.sid}: card {h['card']} exceeds the window {avail} and the frame is not marked scrolling")
            if s.scrollable and abs(h["card"] - avail) > 1:
                problems.append(f"{s.sid}: scrolling card is {h['card']}, expected {avail}")
    return problems


def _screen(sid, platform, kind, scrollable):
    return SimpleNamespace(sid=sid, platform=platform, kind=kind, scrollable=scrollable)


def selftest():
    """Negative controls: each planted bug must be reported, each clean case must pass."""
    clean = [
        (_screen("OK-M", "mobile", "mobile", False), {"root": 844, "viewport": 700, "content": 650}),
        (_screen("OK-M2", "mobile", "mobile", True), {"root": 844, "viewport": 700, "content": 1500}),
        (_screen("OK-D", "desktop", "card", False), {"root": 800, "body": 800, "card": 700}),
        (_screen("OK-D2", "desktop", "card", True), {"root": 800, "body": 800, "card": 736}),
        (_screen("OK-S", "desktop", "settings", False), {"root": 800, "main": 800, "content": 600}),
    ]
    planted = [
        ("mobile content over its scroll area", _screen("BAD-M", "mobile", "mobile", False), {"root": 844, "viewport": 700, "content": 900}, "exceeds its scroll area"),
        ("desktop card over the window", _screen("BAD-D", "desktop", "card", False), {"root": 800, "body": 800, "card": 900}, "exceeds the window"),
        ("scrolling card not at the window height", _screen("BAD-D2", "desktop", "card", True), {"root": 800, "body": 800, "card": 600}, "expected"),
        ("frame that grew past the device", _screen("BAD-R", "mobile", "mobile", True), {"root": 1100, "viewport": 700, "content": 650}, "the device is"),
        ("settings content over its area", _screen("BAD-S", "desktop", "settings", False), {"root": 800, "main": 800, "content": 900}, "settings area"),
    ]
    for screen, heights in clean:
        found = frame_problems([screen], {screen.sid: heights})
        assert not found, f"clean case {screen.sid} was flagged: {found}"
    for label, screen, heights, expected in planted:
        found = frame_problems([screen], {screen.sid: heights})
        assert any(expected in line for line in found), f"planted bug not caught ({label}): {found}"
    return len(clean), len(planted)
