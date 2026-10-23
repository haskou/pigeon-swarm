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
from figkit import ensure_dir

FLOW_MODULES = {
    "create-account": "flow_create_account",
    "unlock": "flow_unlock",
    "link-device": "flow_link_device",
    "revoke-device": "flow_revoke_device",
}


def load(slug):
    return importlib.import_module(FLOW_MODULES[slug]).FLOW


def measure_flow(flow):
    """Pass 1: draw at natural sizes and read the heights back."""
    doc = flow.build(None)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "measure.script.json")
        doc.save(path)
        rows = runner.run_steps(path)
    measure = {}
    for sid, name, step in flow.measure_steps:
        measure.setdefault(sid, {})[name] = rows[step]["height"]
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


def _planted_flow():
    """A one-screen flow whose content is far taller than a phone."""
    from flowkit import Flow
    flow = Flow("selftest", "Self-test", "Planted overflow")

    @flow.screen("ST-01", "Planted", "oversized content", platform="mobile", kind="mobile")
    def planted(ctx):
        ctx.title("welcome.title")
        ctx.d.frame(ctx.body, "Oversized", w="fill", h=1600, layout=None, fill="bg/raised")
    return flow


def selftest():
    """Negative controls of the frame assertion (docker-free).

    1. Pure: each planted bug is reported and each clean case passes (framecheck.selftest).
    2. End to end: a planted oversized mobile frame built with scrolling forced off must fail
       the verify pass; the same frame built normally must pass."""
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
    print(f"frame assertion self-test: {planted} planted bugs caught, {clean} clean cases pass, end-to-end control fires")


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
