# SPDX-License-Identifier: AGPL-3.0-only
"""The cargo closure of a scope and the classification of changed paths (I1, I1b)."""

import os
import posixpath
import re
import subprocess

from mutants_carry.common import HERE, Full

TREE_LOCAL_PATH = re.compile(r" \((/[^()]*)\)")
TREE_NAME = re.compile(r"^(\S+) v")


def relative_to_root(path, root, what):
    """A path under the workspace root as a relative POSIX path, `..` resolved first (I6b); anything else is FULL."""
    normal = posixpath.normpath(path if path.startswith("/") else posixpath.join(root, path))
    if normal == root:
        return ""
    if not normal.startswith(root.rstrip("/") + "/"):
        raise Full("I6b: %s lies outside the workspace root (%s): the full scope runs" % (what, path))
    return normal[len(root.rstrip("/")) + 1:]


def closure_packages(text, root, what):
    """The local-path packages of one `cargo tree --prefix none -f '{p}'` text: `{name: relative folder}`; none is FULL."""
    found = {}
    for line in text.split("\n"):
        located = TREE_LOCAL_PATH.search(line)
        if located:
            name = TREE_NAME.match(line)
            if not name:
                raise Full("I1: %s has a package line this reader does not know (%s): the full scope runs" % (what, line))
            found[name.group(1)] = relative_to_root(located.group(1), root, "a package of " + what)
    if not found:
        raise Full("I1: %s lists no local package (a failed cargo tree): the full scope runs" % what)
    return found


def closure_folders(normal_text, all_features_text, root, scope_packages):
    """The union of the two closures (`-e normal,dev,build --target all`, and the same with `--all-features`), vendor/ included."""
    folders = {}
    for text, what in ((normal_text, "the cargo tree"), (all_features_text, "the cargo tree --all-features")):
        packages = closure_packages(text, root, what)
        missing = [name for name in scope_packages if name not in packages]
        if missing:
            raise Full("I1: %s lacks the scope package %s: the full scope runs" % (what, missing[0]))
        folders.update(packages)
    return sorted(set(folders.values()))


def classify_paths(paths):
    """`{path: (is_build_shape, is_document)}` read from the group-run path table of `guards-select.sh`, never copied.

    A document is a path whose class has the document flag and no package: `docs/adr/vectors/...` maps to `pigeon-crypto`
    there, so it is no document here.
    """
    if not paths:
        return {}
    script = (
        'source "$1" || exit 2\n'
        'while IFS= read -r path; do\n'
        '  shape=0; gs_is_build_shape "$path" && shape=1\n'
        '  gs_group_path_class "$path"\n'
        '  document=0; [[ $GS_CLASS_DOC -eq 1 && -z $GS_CLASS_PACKAGE ]] && document=1\n'
        '  printf "%s\\t%s\\t%s\\n" "$shape" "$document" "$path"\n'
        'done\n'
    )
    done = subprocess.run(
        ["bash", "-c", script, "_", os.path.join(HERE, "guards-select.sh")],
        input="\n".join(paths) + "\n", capture_output=True, text=True, check=False,
    )
    if done.returncode != 0:
        raise Full("I1: the path table of guards-select.sh could not be read: the full scope runs")
    table = {}
    for line in done.stdout.split("\n")[:-1]:
        shape, document, path = line.split("\t", 2)
        table[path] = (shape == "1", document == "1")
    if set(table) != set(paths):
        raise Full("I1: the path table answered for other paths than asked: the full scope runs")
    return table


def inside_folder(path, folders):
    return any(path == folder or path.startswith(folder + "/") for folder in folders)


def sort_changes(changed, folders, member_folders, scope_packages, always_on, root):
    """Split the changed paths: `inside` the closure (needs the units), and refuse (FULL) every path that no rule excuses (I1b, I1b')."""
    table = classify_paths(changed)
    reads_documents = sorted(set(scope_packages) & set(always_on))
    inside = []
    for path in changed:
        shape, document = table[path]
        if shape:
            raise Full("I1: %s is a build shape (a manifest, build script, ignore, toolchain, clippy or .cargo file): the full scope runs" % path)
        if inside_folder(path, folders):
            inside.append(path)
        elif document or inside_folder(path, member_folders):
            if reads_documents:
                raise Full("I1b: %s changed and %s reads documents or other members at run time: the full scope runs" % (path, reads_documents[0]))
        else:
            raise Full("I1: %s is neither in the cargo closure, a member folder outside it nor a document (tools/, e2e/, vectors, shared files): the full scope runs" % path)
    return inside
