# SPDX-License-Identifier: AGPL-3.0-only
"""The reader set of the in-place group mutant runner (tools/dev/group-mutants-preflight.sh,
docs/dev.md, "Prebuilt node and the two passes" and "Group-run mutants in place").

    python3 -I group-mutants-readers.py <worktree>

A reader is a workspace package whose tests can reach the prebuilt node: a package that owns a
file holding the text PIGEON_NODE_BIN or the path text prebuilt/pigeon-node, a package that pulls
in such a file through a literal #[path] attribute or an include! macro (also through the
`mod name;` declarations of the file it pulls in, at any depth), and every workspace
package that depends on a reader (any dependency table, any path dependency, transitively). The
runner builds the node only for a row whose selection holds a reader.

Every regular file under the root of every workspace member is read (src/, tests/, benches/,
examples/, build.rs and anything else, a superset of the places a test can read from), except the
`target/` folder at the member root. Each hit file is mapped to its package by
group-mutants-package-of.py. The script reads and writes nothing but its output, and it
runs on the worktree it is given, never on its own folder or the current directory.

Output, one line each: `member <package>` for every workspace member, `reader <package> <why>`
for every reader (`file <path>`, `includes <path>` or `depends-on <package>`), `all <reason>` when
the derivation cannot be trusted (the runner then treats every row as a reader), and a last line
`end`. Anything else, or a missing `end`, is read by the runner as `all`. It fails closed: a
workspace that does not parse, a member without a manifest, a symlink under a member root, a hit
that cannot be mapped to a workspace member and any other error print `all <reason>`.
"""
import glob, os, re, subprocess, sys, tomllib

NEEDLES = (b"PIGEON_NODE_BIN", b"prebuilt/pigeon-node")
PACKAGE_OF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "group-mutants-package-of.py")
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "dev_dependencies", "build-dependencies", "build_dependencies")
# A literal path of a #[path] attribute (also inside cfg_attr) or of an include macro. A dynamic
# include (env!, concat!) has no literal: the baseline of the runner, which runs a skipped row with
# the variable unset, turns a reader missed that way into BASELINE-RED before any patch.
PATH_ATTRIBUTE = re.compile(rb'#\s*\[\s*path\s*=\s*"([^"\n]*)"')
CFG_ATTR_PATH = re.compile(rb'cfg_attr\s*\([^\]]*?\bpath\s*=\s*"([^"\n]*)"')
INCLUDE_MACRO = re.compile(rb'\binclude(?:_str|_bytes)?\s*!\s*[\(\[\{]\s*"([^"\n]*)"')
# A non-inline module declaration (`mod name;`, with any visibility or attribute in front of it). It is
# matched anywhere in the text (also in a comment or a string): a superset, never a miss.
MODULE_DECLARATION = re.compile(rb"(?<![A-Za-z0-9_])mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
# The files whose folder is the module folder of their own declarations.
MODULE_ROOTS = ("mod.rs", "lib.rs", "main.rs")


class Closed(Exception):
    """The derivation cannot be trusted: every row is a reader."""


def clean(text):
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise Closed("a name or path with a control character: %r" % text)
    return text


def load_toml(path, shown):
    with open(path, "rb") as handle:
        try:
            return tomllib.load(handle)
        except tomllib.TOMLDecodeError as error:
            raise Closed("%s does not parse: %s" % (shown, error))


def workspace_members(root):
    """The members of the root workspace: glob patterns expanded, `exclude` removed."""
    data = load_toml(os.path.join(root, "Cargo.toml"), "Cargo.toml")
    workspace = data.get("workspace")
    if not isinstance(workspace, dict):
        raise Closed("Cargo.toml has no [workspace] table")
    if "package" in data:
        raise Closed("the root Cargo.toml is a package itself")
    patterns = workspace.get("members")
    excluded = workspace.get("exclude", [])
    if not isinstance(patterns, list) or not isinstance(excluded, list):
        raise Closed("[workspace] members or exclude is not a list")
    if not all(isinstance(item, str) for item in patterns + excluded):
        raise Closed("[workspace] members or exclude holds a value that is not a string")
    skipped = [os.path.normpath(item) for item in excluded]
    found = []
    for pattern in patterns:
        if os.path.isabs(pattern) or ".." in pattern.split("/"):
            raise Closed("the workspace member pattern %r leaves the tree" % pattern)
        magic = any(char in pattern for char in "*?[")
        matches = sorted(glob.glob(os.path.join(root, pattern))) if magic else [os.path.join(root, pattern)]
        for match in matches:
            rel = os.path.relpath(match, root)
            if any(rel == item or rel.startswith(item + os.sep) for item in skipped):
                continue
            if not os.path.isdir(match):
                if magic:
                    continue
                raise Closed("the workspace member %s is not a folder" % rel)
            if rel not in [member["rel"] for member in found]:
                found.append({"rel": rel, "dir": match})
    members = []
    for member in found:
        manifest = os.path.join(member["dir"], "Cargo.toml")
        if not os.path.isfile(manifest):
            raise Closed("the workspace member %s has no Cargo.toml" % member["rel"])
        data = load_toml(manifest, member["rel"] + "/Cargo.toml")
        package = data.get("package")
        name = package.get("name") if isinstance(package, dict) else None
        if not isinstance(name, str) or not name:
            raise Closed("the workspace member %s has no [package].name" % member["rel"])
        members.append({"rel": member["rel"], "dir": member["dir"], "name": clean(name), "data": data})
    if len(set(member["name"] for member in members)) != len(members):
        raise Closed("two workspace members share a package name")
    return members, workspace.get("dependencies", {})


def package_of(root, rel):
    """The package that owns a file, as group-mutants-package-of.py reads it."""
    result = subprocess.run([sys.executable, "-I", PACKAGE_OF, root, rel], capture_output=True, text=True)
    if result.returncode != 0:
        raise Closed("the package of %s could not be read (exit %d)" % (rel, result.returncode))
    name = result.stdout.strip()
    if not name:
        raise Closed("no package owns %s" % rel)
    return clean(name)


def has_needle(data):
    return any(needle in data for needle in NEEDLES)


def include_targets(data, path):
    """The files that a literal #[path] attribute or include macro of a source file names and that exist."""
    folder = os.path.dirname(path)
    stem = os.path.splitext(os.path.basename(path))[0]
    found = []
    for pattern in (PATH_ATTRIBUTE, CFG_ATTR_PATH, INCLUDE_MACRO):
        for raw in pattern.findall(data):
            try:
                target = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise Closed("an include path of %s is not UTF-8" % path)
            # A path attribute reads from the folder of the file, and from the folder named after a
            # file that is not a module root (the rule for a nested module): both are scanned.
            for base in (folder, os.path.join(folder, stem)):
                candidate = os.path.normpath(os.path.join(base, target))
                if os.path.isfile(candidate) and candidate not in found:
                    found.append(candidate)
    return found


def module_targets(data, path):
    """The files that the `mod name;` declarations of a source file name and that exist: `name.rs` and
    `name/mod.rs`, under the folder of the file and under the folder named after it (the module folder
    of a file that is not a module root, and of a #[path] target): both bases are scanned, a superset."""
    folder = os.path.dirname(path)
    stem = os.path.splitext(os.path.basename(path))[0]
    bases = [folder] if os.path.basename(path) in MODULE_ROOTS else [folder, os.path.join(folder, stem)]
    found = []
    for raw in MODULE_DECLARATION.findall(data):
        name = raw.decode("ascii")
        for base in bases:
            for candidate in (os.path.join(base, name + ".rs"), os.path.join(base, name, "mod.rs")):
                candidate = os.path.normpath(candidate)
                if os.path.isfile(candidate) and candidate not in found:
                    found.append(candidate)
    return found


def reads_the_node(path, memo):
    """The file, or a file it pulls in (a literal include, a #[path] attribute or a `mod name;` declaration, at any depth), holds a needle."""
    if path in memo:
        return memo[path]
    memo[path] = False
    with open(path, "rb") as handle:
        data = handle.read()
    result = has_needle(data)
    if not result and path.endswith(".rs"):
        pulled = include_targets(data, path) + module_targets(data, path)
        result = any(reads_the_node(target, memo) for target in pulled)
    memo[path] = result
    return result


def shown(root, path):
    rel = os.path.relpath(path, root)
    return clean(path if rel.startswith("..") else rel.replace(os.sep, "/"))


def scan_member(root, member, names, readers, memo):
    top = member["dir"]
    for folder, folders, files in os.walk(top, followlinks=False):
        if folder == top:
            folders[:] = [name for name in folders if name != "target"]
        folders.sort()
        for name in folders + files:
            if os.path.islink(os.path.join(folder, name)):
                raise Closed("a symlink under the member root: %s" % shown(root, os.path.join(folder, name)))
        for name in sorted(files):
            path = os.path.join(folder, name)
            if not os.path.isfile(path):
                raise Closed("not a regular file under the member root: %s" % shown(root, path))
            rel = shown(root, path)
            with open(path, "rb") as handle:
                data = handle.read()
            if has_needle(data):
                owner = package_of(root, rel)
                if owner not in names:
                    raise Closed("%s holds the node path and belongs to %s, which is not a workspace member" % (rel, owner))
                readers.setdefault(owner, "file " + rel)
            if name.endswith(".rs"):
                for target in include_targets(data, path):
                    if reads_the_node(target, memo):
                        readers.setdefault(member["name"], "includes " + shown(root, target))


def dependency_names(member, workspace_dependencies, directories):
    """The package names a member depends on: by key, by `package =` rename, by `workspace = true`, by path."""
    tables = [member["data"].get(key) for key in DEPENDENCY_TABLES]
    target = member["data"].get("target")
    if isinstance(target, dict):
        for section in target.values():
            if isinstance(section, dict):
                tables.extend(section.get(key) for key in DEPENDENCY_TABLES)
    names = set()
    for table in tables:
        if table is None:
            continue
        if not isinstance(table, dict):
            raise Closed("a dependency table of %s is not a table" % member["name"])
        for key, value in table.items():
            names.add(key)
            specs = [value]
            if isinstance(value, dict) and value.get("workspace") is True and isinstance(workspace_dependencies, dict):
                specs.append(workspace_dependencies.get(key))
            for spec in specs:
                if not isinstance(spec, dict):
                    continue
                if isinstance(spec.get("package"), str):
                    names.add(spec["package"])
                if isinstance(spec.get("path"), str):
                    base = member["dir"] if spec is value else directories["workspace"]
                    owner = directories.get(os.path.realpath(os.path.join(base, spec["path"])))
                    if owner:
                        names.add(owner)
    return names


def derive(root):
    members, workspace_dependencies = workspace_members(root)
    names = set(member["name"] for member in members)
    readers = {}
    memo = {}
    for member in sorted(members, key=lambda item: item["name"]):
        scan_member(root, member, names, readers, memo)
    directories = {os.path.realpath(member["dir"]): member["name"] for member in members}
    directories["workspace"] = root
    dependencies = {member["name"]: dependency_names(member, workspace_dependencies, directories) for member in members}
    changed = True
    while changed:
        changed = False
        for name in sorted(dependencies):
            if name in readers:
                continue
            for dependency in sorted(dependencies[name]):
                if dependency in readers:
                    readers[name] = "depends-on " + dependency
                    changed = True
                    break
    lines = ["member " + name for name in sorted(names)]
    lines += ["reader %s %s" % (name, readers[name]) for name in sorted(readers)]
    return lines


def main():
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        lines = ["all the worktree argument is missing or not a folder"]
    else:
        root = os.path.realpath(sys.argv[1])
        try:
            lines = derive(root)
        except Closed as why:
            lines = ["all %s" % str(why).replace("\n", " ")]
        except Exception as error:
            lines = ["all the derivation failed: %s: %s" % (type(error).__name__, str(error).replace("\n", " "))]
    sys.stdout.write("".join(line + "\n" for line in lines) + "end\n")


main()
# end of group-mutants-readers.py
