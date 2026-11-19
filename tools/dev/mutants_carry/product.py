# SPDX-License-Identifier: AGPL-3.0-only
"""The files that the non-test units of the closure read (I6): their dep-info, build-script inputs and bin sources."""

import json
import posixpath
import re

from mutants_carry.closure import relative_to_root
from mutants_carry.common import Full, read_text

ALLOWED_ENV_DEP = re.compile(r"^(CARGO|CARGO_MANIFEST_DIR|CARGO_PKG_[A-Z_]+|OUT_DIR)$")
LOCAL_PACKAGE_ID = re.compile(r"^path\+file://(/[^#%]*)#")
LIBRARY_KINDS = ("lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro")
BUILD_SCRIPT_RERUN = re.compile(r"^cargo::?rerun-if-changed=(.+)$")


def unescape_dep_info(token):
    return token.replace("\\ ", " ")


def parse_dep_info(text):
    """`(dependency paths, env-dep names)` of one rustc dep-info file (`target: dep dep`, then `# env-dep:NAME=value` lines)."""
    dependencies, variables = [], []
    for line in text.split("\n"):
        if line.startswith("# env-dep:"):
            variables.append(line[len("# env-dep:"):].split("=", 1)[0])
        elif line and not line.startswith("#") and ": " in line:
            right = line.split(": ", 1)[1]
            dependencies += [unescape_dep_info(token) for token in re.split(r"(?<!\\) +", right) if token]
    return dependencies, variables


def dep_info_path(artifact):
    """The `.d` file of one cargo artifact message, or None: a library unit names `lib<crate>-<hash>.<ext>`, a build script `.../build-script-build`."""
    kinds, filenames = artifact["target"]["kind"], artifact.get("filenames") or []
    if "custom-build" in kinds:
        folder = posixpath.dirname(filenames[0]) if filenames else ""
        return "%s/build_script_build-%s.d" % (folder, posixpath.basename(folder).rsplit("-", 1)[-1]) if folder else None
    if not any(kind in LIBRARY_KINDS for kind in kinds):
        return None
    for filename in filenames:
        stem = posixpath.splitext(posixpath.basename(filename))[0]
        if stem.startswith("lib"):
            return "%s/%s.d" % (posixpath.dirname(filename), stem[3:])
    return None


class ProductSet:
    """The files that a non-test unit of the closure reads (I6): everything else in a closure folder is test code."""

    def __init__(self, root, folders):
        self.root, self.folders = root, folders
        self.files, self.whole_folders = set(), set()
        # I6d: example and bin units name only the uplifted file, so no .d belongs to this run: their sources are product.
        self.prefixes = tuple(folder + "/" + part for folder in folders for part in ("examples/", "benches/", "src/bin/"))
        self.exact = {folder + "/src/main.rs" for folder in folders}

    def contains(self, path):
        return (
            path in self.files or path in self.exact or path.startswith(self.prefixes)
            or any(path.startswith(folder + "/") for folder in self.whole_folders)
        )


def read_units(units_path):
    """The JSON messages of `cargo test --no-run --message-format=json` (one object per line); anything else is FULL."""
    messages = []
    try:
        for line in read_text(units_path).split("\n"):
            if line.strip():
                message = json.loads(line)
                if not isinstance(message, dict):
                    raise ValueError("not an object")
                messages.append(message)
    except (OSError, ValueError) as error:
        raise Full("I6: the cargo units of this run are unreadable (%s): the full scope runs" % error) from error
    if not messages:
        raise Full("I6: the cargo units of this run are empty: the full scope runs")
    return messages


def add_dep_info(product, d_path, args):
    """Add the files of one `.d` to the product set; an unreadable file, a path outside the allowed places or an unknown env var is FULL."""
    try:
        dependencies, variables = parse_dep_info(read_text(d_path))
    except OSError as error:
        raise Full("I6: the dep-info %s of a non-test unit is unreadable (%s), so every file is product: the full scope runs" % (d_path, error)) from error
    for variable in variables:
        if not ALLOWED_ENV_DEP.match(variable):
            raise Full("I6e: the dep-info %s reads the environment variable %s: the full scope runs" % (d_path, variable))
    for dependency in dependencies:
        normal = posixpath.normpath(dependency if dependency.startswith("/") else posixpath.join(product.root, dependency))
        root = product.root.rstrip("/") + "/"
        external = [args.cargo_home.rstrip("/") + "/registry/", args.cargo_home.rstrip("/") + "/git/"]
        if normal.startswith(root):
            product.files.add(normal[len(root):])
        elif any(normal.startswith(prefix) for prefix in external) or re.match(r"^%s/[^/]+/build/[^/]+/out/" % re.escape(args.target_dir.rstrip("/")), normal):
            continue
        else:
            raise Full("I6b: the dep-info %s names %s, outside the workspace, the cargo registry and the build out folders: the full scope runs" % (d_path, dependency))


def add_build_script_inputs(product, message):
    """I6c: the `rerun-if-changed` paths of an executed build script are product; with none, its whole package folder is."""
    folder = relative_to_root(LOCAL_PACKAGE_ID.match(message["package_id"]).group(1), product.root, "a build script package")
    try:
        output = read_text(posixpath.join(posixpath.dirname(message["out_dir"]), "output"))
    except (OSError, KeyError):
        product.whole_folders.add(folder)
        return
    reruns = [BUILD_SCRIPT_RERUN.match(line).group(1) for line in output.split("\n") if BUILD_SCRIPT_RERUN.match(line)]
    if not reruns:
        product.whole_folders.add(folder)
    for path in reruns:
        product.files.add(relative_to_root(posixpath.join(product.root, folder, path), product.root, "a rerun-if-changed path"))


def product_set(units_path, root, folders, args):
    """The product files of the scope's closure from this run's cargo JSON (I6): the dep-info of every non-test unit, the build-script inputs and the bin sources."""
    product = ProductSet(root, folders)
    seen, scripts, executed = set(), set(), set()
    for message in read_units(units_path):
        reason = message.get("reason")
        local = LOCAL_PACKAGE_ID.match(str(message.get("package_id", "")))
        if not local or reason not in ("compiler-artifact", "build-script-executed"):
            continue
        folder = relative_to_root(local.group(1), root, "a unit package")
        if folder not in folders:
            raise Full("I6: a unit of %s is outside the cargo tree closure: the full scope runs" % folder)
        if reason == "build-script-executed":
            executed.add(folder)
            add_build_script_inputs(product, message)
            continue
        if message["profile"]["test"]:
            continue
        if "custom-build" in message["target"]["kind"]:
            scripts.add(folder)
        if not any(kind in LIBRARY_KINDS + ("custom-build",) for kind in message["target"]["kind"]):
            continue
        d_path = dep_info_path(message)
        if d_path is None:
            raise Full("I6: a non-test unit of %s has no dep-info path, so every file is product: the full scope runs" % folder)
        if d_path not in seen:
            seen.add(d_path)
            add_dep_info(product, d_path, args)
    product.whole_folders |= scripts - executed
    return product
