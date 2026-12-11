# SPDX-License-Identifier: AGPL-3.0-only
"""The reachability half of the census (census.sh `reach`): which macros can a member invoke.

A member invokes only macros that resolve through its direct dependencies: the extern prelude, and the
public paths below a dependency (its own `#[macro_export]` macros, derive, attribute and function-like
proc macros, and what it re-exports). The rule: the package that defines every such macro has a
`reviewed:` row in `[bans] allow` of the deny.toml (a `listed-only:` row only names what the package exports;
a macro of it that a member can reach is red, and so is any row of an identifier joiner or a toolchain
discriminator). The inputs are `cargo metadata` and the rustdoc JSON that `cargo +nightly rustdoc` writes;
the source text is read for one thing only: whether a reached package exports a macro that rustdoc, which
builds with `cfg(doc)`, does not show.

  probe <meta.json> <probe dir> [member,member,...]
      Writes the manifest of a throwaway package that depends on every direct dependency of every member
      (only the named members when a list is given) at the exact version and the features of the metadata,
      and prints the `name@version` of each one.
  judge <meta.json> <deny.toml> <json dir> [member,member,...]
      Reads `<json dir>/<name>@<version>.json` of the direct dependencies and of every package that one
      of them re-exports. Prints `need <name>@<version>` for a package whose JSON is missing (exit 10:
      generate it, run again), else `red: <line>` per refused macro (exit 1) or nothing (exit 0).
  rows <deny.toml>
      Prints `name<TAB>version or -<TAB>kind` for every `[bans] allow` row: the one place that reads the
      reason of a row (kinds R reviewed, L listed-only, F reviewed text on an identifier joiner, X another
      reason, N none).
  exporters <packages.tsv>
      Prints `name<TAB>=version<TAB>source` for every package of the census table that exports a macro.
"""

import json
import sys
import tomllib
from pathlib import Path

# The macros of the standard library are trusted: they come from the pinned toolchain, not from a package.
SYSROOT_CRATES = {"core", "alloc", "std", "proc_macro"}
MACRO_KINDS = {"macro", "proc_attribute", "proc_derive"}
CRATE_KINDS = {"module", "extern_crate"}
JOINERS = {"paste", "pastey", "rustversion"}
LIB_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}


def load_meta(path):
    meta = json.loads(Path(path).read_text())
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    return packages, nodes, set(meta["workspace_members"]), meta["workspace_root"]


def lib_name(package):
    for target in package["targets"]:
        if LIB_KINDS & set(target["kind"]):
            return target["name"].replace("-", "_")
    return None


def spec(package):
    return f'{package["name"]}@{package["version"].split("+")[0]}'


def selected_members(packages, members, names):
    """The members whose direct dependencies are judged: the named ones, or every member when no name is given."""
    if not names:
        return sorted(members)
    by_name = {packages[pid]["name"]: pid for pid in members}
    unknown = [name for name in names if name not in by_name]
    if unknown:
        raise SystemExit(f"reach.py: no workspace member named {', '.join(unknown)}")
    return sorted(by_name[name] for name in names)


def direct_packages(packages, nodes, members, names):
    """The packages that a selected member depends on directly, other members included (they must define no macro)."""
    found = set()
    for member in selected_members(packages, members, names):
        for dep in nodes[member]["deps"]:
            found.add(dep["pkg"])
    return sorted(found, key=lambda pid: (packages[pid]["name"], packages[pid]["version"]))


def toml_string(value):
    return json.dumps(value)  # a JSON string is a TOML basic string for the ASCII text of a manifest


def patch_lines(workspace_root, direct_paths):
    """The `[patch.*]` tables of the root manifest (paths made absolute), plus the path packages the probe names.

    A patched package that is no direct dependency must resolve to the patched source, as it does in the build.
    """
    tables = tomllib.loads((Path(workspace_root) / "Cargo.toml").read_text()).get("patch", {})
    tables.setdefault("crates-io", {})
    lines = []
    for registry, entries in tables.items():
        if registry == "crates-io":
            entries = {**direct_paths, **entries}
        lines += ["", f"[patch.{toml_string(registry)}]"]
        for name, values in entries.items():
            if "path" in values:
                values = {**values, "path": str(Path(workspace_root) / values["path"])}
            lines.append(f"{toml_string(name)} = {{ " + ", ".join(f"{key} = {toml_string(value) if isinstance(value, str) else json.dumps(value)}" for key, value in values.items()) + " }")
    return lines


def probe(meta_path, probe_dir, names):
    packages, nodes, members, workspace_root = load_meta(meta_path)
    probe_dir = Path(probe_dir)
    (probe_dir / "src").mkdir(parents=True)
    (probe_dir / "src" / "lib.rs").write_text("")
    lines = ['[package]', 'name = "census-probe"', 'version = "0.0.0"', 'edition = "2021"', "", "[workspace]", "", "[dependencies]"]
    direct_paths = {}
    for index, pid in enumerate(direct_packages(packages, nodes, members, names)):
        package = packages[pid]
        source = package["source"]
        entry = f'package = {toml_string(package["name"])}, default-features = false, features = {json.dumps(sorted(nodes[pid]["features"]))}'
        if source is None:
            folder = str(Path(package["manifest_path"]).parent)
            entry += f", path = {toml_string(folder)}"
            direct_paths[package["name"]] = {"path": folder}
        elif source.startswith("git+"):
            url, _, commit = source[4:].partition("#")
            revision = url.partition("rev=")[2] or commit
            entry += f', git = {toml_string(url.split("?")[0])}, rev = {toml_string(revision)}'
        else:
            entry += f', version = {toml_string("=" + package["version"].split("+")[0])}'
        lines.append(f"d{index} = {{ {entry} }}")
        print(spec(package))
    (probe_dir / "Cargo.toml").write_text("\n".join(lines + patch_lines(workspace_root, direct_paths)) + "\n")


def row_kind(row):
    """R reviewed, L listed-only, F reviewed text on an identifier joiner (no review clears it), X another reason, N none."""
    reason = row.get("reason") or ""
    if not reason:
        return "N"
    if reason.startswith("reviewed:"):
        return "F" if row["name"] in JOINERS else "R"
    return "L" if reason.startswith("listed-only:") else "X"


def read_rows(deny_path):
    """[(name, version or None, kind)] of every `[bans] allow` row."""
    return [(row["name"], row.get("version"), row_kind(row)) for row in tomllib.loads(Path(deny_path).read_text())["bans"]["allow"]]


def row_of(package, rows):
    version = None if package["source"] is None else "=" + package["version"]
    return rows.get((package["name"], version), "-")


ROW_TEXT = {
    "-": "no row in deny.toml",
    "L": "a listed-only row, which no review backs",
    "F": "reviewed text on an identifier joiner or a toolchain discriminator, which no review clears",
    "X": "a row whose reason is neither reviewed nor listed-only",
    "N": "a row with no reason",
}


def exports_macro(folder, proc_macro):
    """A proc-macro package, or one whose source has `macro_export`: a superset of what rustdoc shows (it builds with cfg(doc))."""
    return proc_macro or any(b"macro_export" in path.read_bytes() for path in Path(folder).rglob("*.rs"))


def exporters(table_path):
    for line in Path(table_path).read_text().splitlines():
        name, version, folder, proc_macro, source = line.split("\t")
        if Path(folder).is_dir() and exports_macro(folder, proc_macro == "1"):
            print(f"{name}\t={version}\t{source}")


def closure(start, nodes):
    """Every package that `start` reaches through normal dependencies (a re-export cannot name another kind)."""
    seen, todo = {start}, [start]
    while todo:
        for dep in nodes[todo.pop()]["deps"]:
            if any(kind["kind"] is None for kind in dep["dep_kinds"]) and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                todo.append(dep["pkg"])
    return seen


def providers_of(document):
    """What one rustdoc JSON makes reachable: the macros it defines, and the foreign items it re-exports.

    Returns (own macro names, [(crate name, what, item name)], [first path segment of every use that rustdoc
    did not resolve]). A foreign macro is named, a module or crate is followed whole, whatever else is no macro.
    """
    own, foreign, unresolved = [], [], []
    external = document["external_crates"]
    for item in document["index"].values():
        inner = item["inner"]
        is_macro = "macro" in inner or "proc_macro" in inner
        if is_macro and item["crate_id"] == 0:
            own.append(item["name"])
        elif is_macro:
            foreign.append((external[str(item["crate_id"])]["name"], "macro", item["name"]))
        if item["visibility"] != "public":
            continue
        if "extern_crate" in inner:
            foreign.append((inner["extern_crate"]["name"], "crate", inner["extern_crate"]["name"]))
        use = inner.get("use")
        if use is None:
            continue
        target = None if use["id"] is None else document["paths"].get(str(use["id"]))
        if target is None and (use["id"] is None or str(use["id"]) not in document["index"]):
            unresolved.append(use["source"].removeprefix("::").split("::")[0])
        elif target is not None and target["crate_id"] != 0:
            kind = "macro" if target["kind"] in MACRO_KINDS else "crate" if target["kind"] in CRATE_KINDS else None
            if kind:
                foreign.append((external[str(target["crate_id"])]["name"], kind, "::".join(target["path"])))
    return sorted(set(own)), sorted(set(foreign)), sorted(set(unresolved))


def document_of(path, package):
    """The rustdoc JSON of the package, or None when the file documents another crate or version (a shared output folder)."""
    document = json.loads(path.read_text())
    root = document["index"][str(document["root"])]
    version = (document.get("crate_version") or "").split("+")[0]
    if root["name"] == lib_name(package) and version == package["version"].split("+")[0]:
        return document
    return None


def judge(meta_path, deny_path, json_dir, names):
    packages, nodes, members, _ = load_meta(meta_path)
    rows = {(name, version): kind for name, version, kind in read_rows(deny_path)}
    by_lib = {}
    for pid, package in packages.items():
        by_lib.setdefault(lib_name(package), []).append(pid)
    reach = {}
    red, need, done, defining = [], [], set(), set()
    todo = [(pid, pid) for pid in direct_packages(packages, nodes, members, names)]

    def refuse(reached_by, text, target):
        defining.add(spec(target))
        if row_of(target, rows) != "R":
            red.append(f"{reached_by} makes {text} reachable, defined in {spec(target)} with {ROW_TEXT[row_of(target, rows)]}")

    while todo:
        pid, root = todo.pop()
        if pid in done:
            continue
        done.add(pid)
        package, reached_by = packages[pid], spec(packages[root])
        if lib_name(package) is None:
            red.append(f"{spec(package)} has no library target, so the macros it makes reachable were not read")
            continue
        path = Path(json_dir) / f"{spec(package)}.json"
        if not path.is_file():
            need.append(spec(package))
            continue
        document = document_of(path, package)
        if document is None:
            red.append(f"{path.name} is the rustdoc JSON of another crate or version than {spec(package)}")
            continue
        own, foreign, unresolved = providers_of(document)
        # An unresolved `use` names a dependency (the extern prelude is the direct dependencies) or a local item; a local
        # item holds no foreign macro that a public path does not show, so only a dependency is followed, whole.
        for dep in nodes[pid]["deps"]:
            if dep["name"].replace("-", "_") in unresolved and any(kind["kind"] is None for kind in dep["dep_kinds"]):
                todo.append((dep["pkg"], root))
        proc_macro = any("proc-macro" in target["kind"] for target in package["targets"])
        if not own and exports_macro(Path(package["manifest_path"]).parent, proc_macro):
            own = ["(a macro that the rustdoc JSON does not show)"]
        if own and pid in members:
            defining.add(spec(package))
            red.append(f"{reached_by} makes the macros {', '.join(own[:6])} reachable, defined in the workspace member {spec(package)}: a member defines no macro for another member")
        elif own:
            refuse(reached_by, f"the macros {', '.join(own[:6])}", package)
        for crate, kind, name in foreign:
            if crate in SYSROOT_CRATES:
                continue
            if pid not in reach:
                reach[pid] = closure(pid, nodes)
            candidates = [c for c in by_lib.get(crate, []) if c in reach[pid]] or by_lib.get(crate, [])
            if not candidates:
                red.append(f"{spec(package)} re-exports {name} of the crate {crate}, which is in no package of the resolved graph")
            for target in candidates:
                if kind == "crate":
                    todo.append((target, root))
                else:
                    refuse(reached_by, f"the macro {name} (re-exported by {spec(package)})", packages[target])
    for line in sorted(set(need)):
        print(f"need {line}")
    if need:
        return 10
    for line in sorted(set(red)):
        print(f"red: {line}")
    if not red:
        print(f"reach: {len(defining)} packages define macros that a member can reach, each with a reviewed row", file=sys.stderr)
    return 1 if red else 0


def member_names(rest):
    """The member names of an optional last argument (`a,b`, or empty for every member)."""
    return [name for name in rest[0].split(",") if name] if rest else []


def main(argv):
    if argv[1:2] == ["probe"] and len(argv) in (4, 5):
        probe(argv[2], argv[3], member_names(argv[4:]))
        return 0
    if argv[1:2] == ["judge"] and len(argv) in (5, 6):
        return judge(argv[2], argv[3], argv[4], member_names(argv[5:]))
    if argv[1:2] == ["rows"] and len(argv) == 3:
        for name, version, kind in read_rows(argv[2]):
            print(name, version or "-", kind, sep="\t")
        return 0
    if argv[1:2] == ["exporters"] and len(argv) == 3:
        exporters(argv[2])
        return 0
    print("usage: reach.py probe <meta.json> <dir> [members] | judge <meta.json> <deny.toml> <json dir> [members] | rows <deny.toml> | exporters <packages.tsv>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
