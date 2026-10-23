# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Rebuild everything for PS-223: `python3 build_all.py`."""

import os
import sys

sys.dont_write_bytecode = True

import build_flows
import build_foundations
import notes
import runner


def main():
    build_flows.selftest()
    build_foundations.main()
    flows = []
    for slug in build_flows.FLOW_MODULES:
        flow = build_flows.load(slug)
        build_flows.build_one(flow)
        flows.append(flow)
        print(f"built {slug}: {len(flow.screens)} screens")
    notes.build_notes(flows, os.path.join(runner.DESIGN, "client", "NOTES.md"))
    print("NOTES.md written")


if __name__ == "__main__":
    main()
