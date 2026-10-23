# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Runs `vectorcraft-cli` confined to design/stickers/ (PS-253).

`vectorcraft-cli run` and `convert` take no `--automation-read-root` or
`--automation-write-root` (only `mcp` does), so every call goes through
macOS `sandbox-exec`: the process can write only inside design/stickers/ and
read user files only inside design/stickers/ and docs/assets/logo.png.
It also has no network access (`deny network*`), and never uses online
sharing or collaboration commands.
"""

import json
import os
import subprocess

CLI = "/Applications/vectorcraft-cli/vectorcraft-cli"
STICKERS = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO = os.path.abspath(os.path.join(STICKERS, "..", ".."))
LOGO = os.path.join(REPO, "docs", "assets", "logo.png")

# Writes: only the sticker folder (and /dev for the null device).
# Reads of file contents: everything outside /Users stays readable (the app
# bundle, system libraries); under /Users only the sticker folder and the logo.
_PROFILE = """
(version 1)
(allow default)
(deny network*)
(deny file-write*)
(allow file-write* (subpath "/dev") (subpath (param "STICKERS")))
(deny file-read-data (subpath "/Users"))
(allow file-read-data (subpath (param "STICKERS")) (literal (param "LOGO")))
"""


def _sandboxed(args):
    return ["sandbox-exec", "-D", f"STICKERS={os.path.realpath(STICKERS)}",
            "-D", f"LOGO={os.path.realpath(LOGO)}", "-p", _PROFILE, CLI, *args]


def _call(args):
    result = subprocess.run(_sandboxed(args), cwd=STICKERS, capture_output=True,
                            text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"vectorcraft-cli {args[0]} failed:\n{result.stdout}\n{result.stderr}")
    return result.stdout


def run(steps, exports=(), source=None):
    """Run `steps` [(command id, params dict)] headless; export each path (relative to design/stickers/).

    Returns the parsed JSON result of every step. A step that reports an
    `error` raises, so a bad path or parameter never passes silently.
    """
    args = ["run"]
    if source:
        args += ["--in", source]
    for command, params in steps:
        args += ["--cmd", command, "--params", json.dumps(params)]
    for path in exports:
        args += ["--export", path]
    out = _call(args)
    rows = [json.loads(line) for line in out.splitlines() if line.strip().startswith("{")]
    for row in rows:
        if "error" in row:
            raise RuntimeError(f"step failed: {row}")
    return rows


def convert(source, target, scale=None):
    """Convert `source` to `target` (format from the extension)."""
    args = ["convert", source, target]
    if scale:
        args += ["--scale", str(scale)]
    return _call(args)
