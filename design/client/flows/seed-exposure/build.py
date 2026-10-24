# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Builds the seed-exposure guidance screen (card PS-230) with the shared pipeline in `design/client/_build/`.

Run from anywhere: `python3 design/client/flows/seed-exposure/build.py`.

This script only *imports* the shared `_build` modules (flowkit, ui, runner, build_flows); it never edits
them. The screen's own copy table lives in `strings_seed_exposure.py`, next to this file, and is merged into
the shared `strings.COPY` dict in memory for this process only, so `design/client/_build/strings.py` itself is
never written. `build_flows.py`'s own `FLOW_MODULES` registry is also left untouched: this script calls
`build_flows.build_one(FLOW)` directly instead of going through `build_flows.load(slug)`.
"""

import os
import sys

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD_DIR = os.path.abspath(os.path.join(HERE, "..", "..", "_build"))

for path in (BUILD_DIR, HERE):
    if path not in sys.path:
        sys.path.insert(0, path)

import strings  # noqa: E402  (design/client/_build/strings.py, shared, read-only)
import build_flows  # noqa: E402  (design/client/_build/build_flows.py, shared, read-only)
from strings_seed_exposure import SEED_EXPOSURE_COPY  # noqa: E402
import flow_seed_exposure  # noqa: E402


def main():
    strings.COPY.update(SEED_EXPOSURE_COPY)
    flow = flow_seed_exposure.FLOW
    build_flows.build_one(flow)
    print(f"built {flow.slug}: {len(flow.screens)} screens")


if __name__ == "__main__":
    main()
