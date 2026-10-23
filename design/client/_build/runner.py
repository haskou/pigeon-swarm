# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Runs `figcraft-cli` from design/ with built-in fonts only (design/README.md)."""

import json
import os
import subprocess

CLI = "/Applications/figcraft-cli/figcraft-cli"
DESIGN = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def _run(args):
    result = subprocess.run([CLI, *args, "--no-system-fonts"], cwd=DESIGN,
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"figcraft-cli {' '.join(args)} failed:\n{result.stdout}\n{result.stderr}")
    return result.stdout


def run_steps(script, out=None, source=None):
    """Run a script (paths relative to design/). Returns {step: result} for every step."""
    args = ["run", script]
    if source:
        args += ["--in", source]
    if out:
        args += ["--out", out]
    text = _run(args)
    rows = {}
    for line in text.splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            if not row.get("ok"):
                raise RuntimeError(f"step failed: {row}")
            rows[row["step"]] = row.get("result", {})
    return rows


def build_file(script, figcraft):
    """Run a script into a .figcraft file. Both paths are relative to design/. Returns {step: result}."""
    return run_steps(script, out=figcraft)


def export_node(figcraft, node_name, png, scale=2, page=None):
    args = ["export", figcraft, "-o", png, "--node", node_name, "--scale", str(scale)]
    if page:
        args += ["--page", page]
    _run(args)


def export_all(figcraft, out_dir, scale=2, page=None):
    args = ["export", figcraft, "-o", out_dir, "--scale", str(scale)]
    if page:
        args += ["--page", page]
    _run(args)


def render_page(figcraft, png, scale=1, page=None):
    args = ["render", figcraft, "-o", png, "--scale", str(scale)]
    if page:
        args += ["--page", page]
    _run(args)
