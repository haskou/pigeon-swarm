# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Build the foundations file and its renders: `python3 build_foundations.py`."""

import os
import sys

import foundations
import runner
from figkit import ensure_dir, kebab

REL = "client/foundations"


def main():
    out_dir = os.path.join(runner.DESIGN, REL)
    ensure_dir(os.path.join(out_dir, "renders"))
    d = foundations.build_foundations()
    d.save(os.path.join(out_dir, "foundations.script.json"))
    runner.build_file(f"{REL}/foundations.script.json", f"{REL}/foundations.figcraft")
    # old renders out, new in
    for name in os.listdir(os.path.join(out_dir, "renders")):
        if name.endswith(".png"):
            os.remove(os.path.join(out_dir, "renders", name))
    pages = {"Tokens": ["Colour tokens", "Type scale", "Spacing, radius, size", "Contrast"],
             "Components": ["Button", "Text field", "Notice", "Card",
                            "Checkbox, badge, progress, dialog, icons", "Menu, inline control, text growth"]}
    for page, frames in pages.items():
        for frame in frames:
            runner.export_node(f"{REL}/foundations.figcraft", frame,
                               f"{REL}/renders/{kebab(frame)}.png", scale=2, page=page)
    print("foundations built")


if __name__ == "__main__":
    sys.exit(main())
