# SPDX-License-Identifier: AGPL-3.0-only
"""The tree manifest (I1, I2): every file the tree hash covers, with its mode and sha256, and the paths that differ between two manifests."""

import os
import stat
import subprocess

from mutants_carry.common import read_text, sha256_bytes

def git_listing(root):
    """Every tracked and every untracked file (`.gitignore` honoured), byte-sorted: the files `tree-hash.py` covers."""
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    done = subprocess.run(
        ["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-per-directory=.gitignore"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if done.returncode != 0:
        raise ValueError("git ls-files failed: " + done.stderr.decode("utf-8", "replace").strip())
    return sorted(set(path for path in done.stdout.split(b"\0") if path))


def manifest_entry(root, relative):
    """`path<TAB>mode<TAB>sha256` for one file, as `tree-hash.py` reads it: a link by its target, a missing file as deleted."""
    if b"\n" in relative or b"\t" in relative:
        raise ValueError("a path holds a tab or newline: %r" % relative)
    full = os.path.join(os.fsencode(root), relative)
    try:
        info = os.lstat(full)
    except FileNotFoundError:
        return relative + b"\tdeleted\t-"
    if stat.S_ISLNK(info.st_mode):
        content = os.readlink(full)
    else:
        with open(full, "rb") as handle:
            content = handle.read()
    return relative + b"\t" + oct(info.st_mode).encode() + b"\t" + sha256_bytes(content).encode()


def write_manifest(root, out):
    """Write the manifest of the whole tree (byte-sorted, LF) and return its sha256."""
    data = b"".join(manifest_entry(root, relative) + b"\n" for relative in git_listing(root))
    with open(out, "wb") as handle:
        handle.write(data)
    return sha256_bytes(data)


def read_manifest(path):
    """The manifest as `{path: (mode, sha256)}`; a malformed or duplicated line is an error, never a skipped one."""
    entries = {}
    for line in read_text(path).split("\n")[:-1]:
        parts = line.split("\t")
        if len(parts) != 3 or not parts[0] or parts[0] in entries:
            raise ValueError("%s: malformed or duplicated manifest line %r" % (path, line))
        entries[parts[0]] = (parts[1], parts[2])
    return entries


def changed_paths(base_manifest, final_manifest):
    """The paths whose mode or content differ between the two manifests, an added or a removed path included."""
    return sorted(path for path in set(base_manifest) | set(final_manifest) if base_manifest.get(path) != final_manifest.get(path))
