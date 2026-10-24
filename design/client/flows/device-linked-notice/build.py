# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Builds this flow only: `python3 build.py`.

Calls `design/client/_build/build_flows.build_one`, the same generic, shared
pipeline (figcraft-cli round trip, the frame/width verify pass, PNG export)
every other flow under `design/client/flows/` uses, read-only: this card's own
paths are only this folder (`device-linked-notice/`).
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "_build"))
sys.dont_write_bytecode = True

import build_flows  # noqa: E402
import flow_device_linked  # noqa: E402


def main():
    build_flows.build_one(flow_device_linked.FLOW)
    print(f"built device-linked-notice: {len(flow_device_linked.FLOW.screens)} screens")


if __name__ == "__main__":
    main()
