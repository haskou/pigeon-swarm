# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Build every flow file and its renders: `python3 build_flows.py [slug ...]`."""

import importlib
import json
import os
import sys
import tempfile

import framecheck
import runner
import ui
from framecheck import Box
from figkit import ensure_dir

FLOW_MODULES = {
    "create-account": "flow_create_account",
    "unlock": "flow_unlock",
    "link-device": "flow_link_device",
    "revoke-device": "flow_revoke_device",
    "change-password": "flow_change_password",
    "security-recovery": "flow_security",
    "profile": "flow_profile",
}


def load(slug):
    return importlib.import_module(FLOW_MODULES[slug]).FLOW


def measure_flow(flow):
    """Pass 1: draw at natural sizes and read the heights back."""
    doc = flow.build(None)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "measure.script.json")
        figcraft = os.path.join(tmp, "measure.figcraft")
        doc.save(path)
        rows = runner.build_file(path, figcraft)
        measure = {}
        for sid, name, step in flow.measure_steps:
            measure.setdefault(sid, {})[name] = rows[step]["height"]
        # Where the notices sit in each screen's content, so a scroll fold can be kept off them (flowkit.Flow._folds).
        content_ids = {s.sid: rows[s.refs["content"]]["id"] for s in flow.screens if "content" in s.refs}
        raw, _ = _raw_trees(figcraft, list(content_ids.values()))
        roles = {rows[step]["id"]: role for step, role in doc.roles.items() if step in rows and "id" in rows[step]}
        for sid, node_id in content_ids.items():
            content = _to_box(node_id, raw, {}, roles)
            measure[sid]["notices"] = [(n.y - content.y, n.bottom - content.y, framecheck.notice_min_visible(n))
                                       for n in framecheck._walk(content) if n.role == "notice"]
    return measure


def verify_flow(flow, rows, figcraft):
    """Pass 3: no content may exceed its device frame unless the frame is marked scrolling."""
    queries = []
    for s in flow.screens:
        for name, step in s.refs.items():
            queries.append((s, name, rows[step]["id"]))
    steps = [{"command": "node.get", "params": {"id": node_id}} for _, _, node_id in queries]
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "verify.script.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(steps, handle)
        result = runner.run_steps(path, source=figcraft)
    heights = {}
    for index, (s, name, _) in enumerate(queries):
        heights.setdefault(s.sid, {})[name] = result[index]["height"]
    problems = framecheck.frame_problems(flow.screens, heights)
    if problems:
        raise AssertionError("frame checks failed:\n" + "\n".join(problems))
    problems = width_problems(flow, rows, figcraft)
    if problems:
        raise AssertionError("layout checks failed:\n" + "\n".join(problems))


# ---- the horizontal fit check (reads every layer back from the built file) -------------------------------------------
MIN_WORD = 5  # shorter words cannot spill out of any box in these designs


def _get_nodes(figcraft, ids):
    """node.get for many ids in one FigCraft run. Returns the results in the same order."""
    steps = [{"command": "node.get", "params": {"id": node_id}} for node_id in ids]
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "boxes.script.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(steps, handle)
        result = runner.run_steps(path, source=figcraft)
    return [result[index] for index in range(len(ids))]


def _raw_trees(figcraft, root_ids):
    """Breadth first, one FigCraft run per level: {id: raw node} for every layer under the roots, plus parent links."""
    raw, parent_of = {}, {}
    level = list(root_ids)
    while level:
        nodes = _get_nodes(figcraft, level)
        next_level = []
        for node_id, node in zip(level, nodes):
            raw[node_id] = node
            for child in node.get("children", []):
                parent_of[child["id"]] = node_id
                next_level.append(child["id"])
        level = next_level
    return raw, parent_of


def _word_widths(figcraft, raw):
    """Natural width of every distinct word of the wrapping texts, measured by drawing it on one line in a throw-away run
    (the file is not saved). Key: (font family, style, size, letter spacing, word)."""
    wanted = {}
    for node in raw.values():
        if node.get("type") == "TEXT" and node.get("textAutoResize") != "widthAndHeight":
            for word in node.get("characters", "").split():
                if len(word) >= MIN_WORD:
                    wanted[(node["fontFamily"], node["fontStyle"], node["fontSize"], node.get("letterSpacing", "0%"), word)] = None
    keys = list(wanted)
    steps = []
    for family, style, size, spacing, word in keys:
        steps.append({"command": "node.create", "params": {"type": "text", "name": "word probe", "text": word, "props": {
            "fontFamily": family, "fontStyle": style, "fontSize": size, "textAutoResize": "widthAndHeight"}}})
    if not steps:
        return wanted
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "words.script.json")
        for index in range(len(steps)):
            steps.append({"command": "node.get", "params": {"id": {"$step": index}}})
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(steps, handle)
        result = runner.run_steps(path, source=figcraft)
    count = len(keys)
    for index, key in enumerate(keys):
        wanted[key] = result[count + index]["width"]
    return wanted


def _to_box(node_id, raw, words, roles):
    node = raw[node_id]
    layout = node.get("layout") or {}
    pad = layout.get("padding") or [0, 0, 0, 0]
    bounds = node["absoluteBounds"]
    wraps = node.get("type") == "TEXT" and node.get("textAutoResize") != "widthAndHeight"
    longest = 0.0
    if wraps:
        for word in node.get("characters", "").split():
            key = (node["fontFamily"], node["fontStyle"], node["fontSize"], node.get("letterSpacing", "0%"), word)
            longest = max(longest, words.get(key) or 0.0)
    return Box(name=node["name"], kind=node["type"], x=bounds["x"], w=bounds["width"], pad_l=pad[3], pad_r=pad[1],
               y=bounds["y"], h=bounds["height"], vertical=layout.get("mode") == "vertical", role=roles.get(node_id),
               layout=layout.get("mode") in ("horizontal", "vertical"), absolute=bool(node.get("absolute")),
               clip=bool(node.get("clip")),
               divider=(roles.get(node_id) == "footer" and (
                   any(child["name"] == "Footer divider" for child in node.get("children", []))
                   or (bool(node.get("strokes")) and node.get("strokeWeight", 0) >= 1))),
               outside_stroke=(node.get("strokeWeight", 0) if node.get("strokeAlign") == "outside" and node.get("strokes") else 0),
               wraps=wraps, longest_word=longest,
               children=[_to_box(child["id"], raw, words, roles) for child in node.get("children", [])])


def width_problems(flow, rows, figcraft):
    """Pass 4: every layer of every frame fits horizontally inside its parent (framecheck.box_problems) and every pair of
    neighbours in a vertical stack keeps the minimum gap of rhythm.py (framecheck.gap_problems)."""
    roots = [(s, rows[s.refs["root"]]["id"]) for s in flow.screens]
    raw, _ = _raw_trees(figcraft, [node_id for _, node_id in roots])
    words = _word_widths(figcraft, raw)
    roles = {rows[step]["id"]: role for step, role in flow.roles.items() if step in rows and "id" in rows[step]}
    problems = []
    for screen, node_id in roots:
        tree = _to_box(node_id, raw, words, roles)
        problems += framecheck.box_problems(tree, screen.sid)
        problems += framecheck.gap_problems(tree, screen.sid)
        problems += framecheck.fold_problems(tree, screen.sid)
    return problems


def _planted_flow():
    """A one-screen flow whose content is far taller than a phone."""
    from flowkit import Flow
    flow = Flow("selftest", "Self-test", "Planted overflow")

    @flow.screen("ST-01", "Planted", "oversized content", platform="mobile", kind="mobile")
    def planted(ctx):
        ctx.title("welcome.title")
        ctx.d.frame(ctx.body, "Oversized", w="fill", h=1600, layout=None, fill="bg/raised")
    return flow


def _planted_width_flow(variant):
    """One-screen flows with a horizontal overflow of one kind. Each must fail the width check."""
    from flowkit import Flow
    flow = Flow("selftest-width", "Self-test", "Planted width bug: " + variant)

    if variant == "field one pixel too wide":
        @flow.screen("SW-01", "Planted", variant, platform="desktop", kind="card")
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.d.frame(ctx.body, "Wide field", w=ctx.inner_width + 1, h=40, layout=None, fill="bg/raised")
    elif variant == "field one pixel too wide in a scrolling card":
        @flow.screen("SW-02", "Planted", variant, platform="desktop", kind="card")
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.d.frame(ctx.body, "Wide field", w=ctx.inner_width + 1, h=40, layout=None, fill="bg/raised")
            ctx.d.frame(ctx.body, "Tall filler", w="fill", h=1200, layout=None, fill="bg/raised")
    elif variant == "notice past the gutter on a phone":
        @flow.screen("SW-03", "Planted", variant, platform="mobile", kind="mobile")
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.d.frame(ctx.body, "Wide notice", w=ctx.inner_width + 12, h=60, layout=None, fill="bg/raised")
    elif variant == "unbreakable word":
        @flow.screen("SW-04", "Planted", variant, platform="desktop", kind="card")
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.d.text(ctx.body, "Unbreakable", "x" * 90, "body", "text/primary")
    elif variant == "label glued to a field":
        @flow.screen("SW-05", "Planted", variant, platform="desktop", kind="card")
        def planted(ctx):
            ctx.title("welcome.title")
            stack = ctx.frame("Glued", gap=0)
            ctx.d.tag(ctx.d.frame(stack, "Label", w="fill", h=20, layout=None, fill="bg/raised"), "label")
            ctx.d.tag(ctx.d.frame(stack, "Input", w="fill", h=40, layout=None, fill="bg/field"), "input")
    elif variant == "notice touching a paragraph":
        @flow.screen("SW-06", "Planted", variant, platform="desktop", kind="card")
        def planted(ctx):
            ctx.title("welcome.title")
            stack = ctx.frame("Glued", gap=0)
            ctx.d.ctext(stack, "welcome.body", "small", "text/secondary")
            ui.notice(ctx.d, stack, "warning", ctx.d.cp("tier.t1.title"), ctx.d.cp("tier.t1.body"))
    elif variant == "content touching the footer":
        @flow.screen("SW-07", "Planted", variant, platform="desktop", kind="card", gap=0, footer_gap=0)
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.buttons([{"key": "common.back", "kind": "ghost", "left": True}, {"key": "welcome.create", "kind": "primary"}])
    elif variant == "content touching the bar on a phone":
        @flow.screen("SW-08", "Planted", variant, platform="mobile", kind="mobile", bottom_pad=0)
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.d.frame(ctx.body, "Tall filler", w="fill", h=1200, layout=None, fill="bg/raised")
            ctx.d.tag(ctx.d.frame(ctx.body, "Last line", w="fill", h=24, layout=None, fill="bg/field"), "body")
            ctx.buttons([{"key": "welcome.create", "kind": "primary"}])
    elif variant == "cut scroll area without a footer divider":
        flow.force_no_divider = True

        @flow.screen("SW-09", "Planted", variant, platform="desktop", kind="card")
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.d.frame(ctx.body, "Tall filler", w="fill", h=1200, layout=None, fill="bg/raised")
            ctx.buttons([{"key": "welcome.create", "kind": "primary"}])
    elif variant == "fold under 16 px above the footer":
        @flow.screen("SW-10", "Planted", variant, platform="desktop", kind="card", gap=0, footer_gap=0)
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.d.frame(ctx.body, "Tall filler", w="fill", h=1200, layout=None, fill="bg/raised")
            ctx.buttons([{"key": "welcome.create", "kind": "primary"}])
    elif variant == "notice sliced by the fold":
        flow.force_no_snap = True

        @flow.screen("SW-11", "Planted", variant, platform="desktop", kind="card")
        def planted(ctx):
            ctx.title("welcome.title")
            ctx.d.frame(ctx.body, "Filler", w="fill", h=465, layout=None, fill="bg/raised")
            ui.notice(ctx.d, ctx.body, "warning", ctx.d.cp("tier.t1.title"), ctx.d.cp("tier.t1.body"))
            ctx.d.frame(ctx.body, "Tall filler", w="fill", h=600, layout=None, fill="bg/raised")
            ctx.buttons([{"key": "welcome.create", "kind": "primary"}])
    else:
        raise ValueError(variant)
    return flow


WIDTH_VARIANTS = ("field one pixel too wide", "field one pixel too wide in a scrolling card",
                  "notice past the gutter on a phone", "unbreakable word", "label glued to a field",
                  "notice touching a paragraph", "content touching the footer", "content touching the bar on a phone",
                  "cut scroll area without a footer divider", "fold under 16 px above the footer", "notice sliced by the fold")


FOLD_EXPECTED = {"cut scroll area without a footer divider": "no visible top separation",
                 "fold under 16 px above the footer": "fold to footer",
                 "notice sliced by the fold": "title and two lines"}


def selftest():
    """Negative controls of the frame and width assertions (docker-free).

    1. Pure: each planted bug is reported and each clean case passes (framecheck.selftest).
    2. End to end: a planted oversized mobile frame built with scrolling forced off must fail
       the verify pass; the same frame built normally must pass.
    3. End to end: each planted layout bug (a field one pixel too wide, also in a scrolling card; a notice past the
       gutter on a phone; an unbreakable word; a label glued to its field; a notice touching a paragraph; content
       touching the footer, on a card and on a phone; a cut scroll area without a footer divider; a fold under 16 px above
       the footer; a notice sliced by the fold) must fail the verify pass."""
    clean, planted = framecheck.selftest()
    with tempfile.TemporaryDirectory() as tmp:
        for forced in (False, True):
            flow = _planted_flow()
            flow.force_no_scroll = forced
            measure = measure_flow(flow)
            doc = flow.build(measure)
            script = os.path.join(tmp, f"selftest-{forced}.script.json")
            figcraft = os.path.join(tmp, f"selftest-{forced}.figcraft")
            doc.save(script)
            rows = runner.build_file(script, figcraft)
            try:
                verify_flow(flow, rows, figcraft)
            except AssertionError:
                if not forced:
                    raise
            else:
                assert not forced, "negative control failed: an oversized frame passed the frame assertion"
        for index, variant in enumerate(WIDTH_VARIANTS):
            flow = _planted_width_flow(variant)
            measure = measure_flow(flow)
            doc = flow.build(measure)
            script = os.path.join(tmp, f"selftest-width-{index}.script.json")
            figcraft = os.path.join(tmp, f"selftest-width-{index}.figcraft")
            doc.save(script)
            rows = runner.build_file(script, figcraft)
            try:
                verify_flow(flow, rows, figcraft)
            except AssertionError as error:
                assert "layout checks failed" in str(error), f"{variant}: failed for another reason: {error}"
                expected = FOLD_EXPECTED.get(variant)
                assert expected is None or expected in str(error), f"{variant}: the build failed but not for the fold rule: {error}"
            else:
                raise AssertionError(f"negative control failed: '{variant}' passed the layout assertion")
    print(f"frame, width, rhythm and fold assertion self-test: {planted} planted bugs caught, {clean} clean cases pass, "
          f"end-to-end controls fire ({len(WIDTH_VARIANTS)} layout bugs, 1 height bug)")


def build_one(flow):
    rel = f"client/flows/{flow.slug}"
    out_dir = os.path.join(runner.DESIGN, rel)
    ensure_dir(os.path.join(out_dir, "renders"))
    measure = measure_flow(flow)
    d = flow.build(measure)
    d.save(os.path.join(out_dir, f"{flow.slug}.script.json"))
    rows = runner.build_file(f"{rel}/{flow.slug}.script.json", f"{rel}/{flow.slug}.figcraft")
    verify_flow(flow, rows, f"{rel}/{flow.slug}.figcraft")
    renders = os.path.join(out_dir, "renders")
    for name in os.listdir(renders):
        if name.endswith(".png"):
            os.remove(os.path.join(renders, name))
    pages = []
    for s in flow.screens:
        runner.export_node(f"{rel}/{flow.slug}.figcraft", s.frame_name, f"{rel}/renders/{s.png_name}",
                           scale=2, page=s.platform.capitalize())
        if s.platform not in pages:
            pages.append(s.platform)
    by_id = {s.sid: s for s in flow.screens}
    for s in flow.screens:
        if s.scrolled:
            top = os.path.join(renders, by_id[s.base_sid].png_name)
            low = os.path.join(renders, s.png_name)
            if open(top, "rb").read() == open(low, "rb").read():
                raise AssertionError(f"{s.sid} is identical to {s.base_sid}: a scrolled frame must differ from its top frame")
    for platform in pages:
        runner.render_page(f"{rel}/{flow.slug}.figcraft", f"{rel}/renders/_overview-{platform}.png",
                           scale=1, page=platform.capitalize())
    return d


def main(argv):
    slugs = argv or list(FLOW_MODULES)
    for slug in slugs:
        try:
            flow = load(slug)
        except ModuleNotFoundError as err:
            print(f"skip {slug}: {err}")
            continue
        build_one(flow)
        print(f"built {slug}: {len(flow.screens)} screens")


if __name__ == "__main__":
    main(sys.argv[1:])
