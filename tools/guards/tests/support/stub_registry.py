#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test support of tests/metadata_check.rs: makes a guard fixture tree resolvable by cargo with no network.

  stub_registry.py <tree> <cargo home>

Every registry and git package that the manifests or the hand-written Cargo.lock of the tree name
becomes an empty stub crate in `<cargo home>/stubs` (its name, version, `links` from
`<tree>/stub-links.txt` lines `name=value`, the features the tree asks for, and the dependencies
the hand-written Cargo.lock of the tree gives it). `<cargo home>/config.toml` replaces crates.io
(and each git source) by that directory source. The replacement lives in the cargo home, outside
the tree, because the check under test refuses a source replacement in any cargo configuration of
the tree. The tree gets a fresh Cargo.lock from `cargo generate-lockfile --offline`, unless it holds
an empty file `stub-keep-lock` (its own lock is then cargo-valid as written: a case that needs one
package name and version from two sources). Cargo cannot
resolve a replaced git source without a lock, so a git dependency is first resolved as a registry
one (its manifest entry rewritten for that one call), and its lock entry is then given the git
source id the manifest names.
"""
import json, os, re, subprocess, sys, tomllib
from pathlib import Path

KINDS = ("dependencies", "dev-dependencies", "build-dependencies")
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def manifests(tree):
    return [Path(folder) / "Cargo.toml" for folder, _, files in os.walk(tree) if "Cargo.toml" in files]


def tables(manifest):
    """Every dependency table of a manifest, target tables and the workspace table included."""
    found = [manifest.get(kind, {}) for kind in KINDS] + [manifest.get("workspace", {}).get("dependencies", {})]
    for target in manifest.get("target", {}).values():
        found += [target.get(kind, {}) for kind in KINDS]
    return found


def lowest_version(requirement):
    """The first version number a requirement mentions, padded to three parts (`^0.9` -> 0.9.0, `*` -> 0.0.1)."""
    found = re.search(r"\d+(\.\d+){0,2}", requirement)
    parts = (found.group(0).split(".") if found else ["0", "0", "1"]) + ["0", "0"]
    return ".".join(parts[:3]) if found else "0.0.1"


def main(tree, home):
    tree, home = Path(tree), Path(home)
    links = dict(line.split("=", 1) for line in (tree / "stub-links.txt").read_text().split() ) if (tree / "stub-links.txt").exists() else {}
    stubs, git_sources, git_names = {}, {}, {}  # (name, version) -> {"deps": set, "features": set}

    def stub(name, version):
        return stubs.setdefault((name, version), {"deps": set(), "features": set()})

    lock_path = tree / "Cargo.lock"
    lock = tomllib.loads(lock_path.read_text()).get("package", []) if lock_path.exists() else []
    for package in lock:
        source = package.get("source", "")
        if source.startswith(("registry+", "git+")):
            entry = stub(package["name"], package["version"])
            for dependency in package.get("dependencies", []):
                words = dependency.split(" ")
                entry["deps"].add((words[0], words[1] if len(words) > 1 else None))
            if source.startswith("git+"):
                location = source[4:].partition("#")[0]
                url, _, selector = location.partition("?")
                git_sources[(url, selector)] = None
                git_names[package["name"]] = (url, selector)
    for path in manifests(tree):
        try:
            manifest = tomllib.loads(path.read_text())
        except tomllib.TOMLDecodeError:
            continue  # cargo reports it, and the check under test must refuse the tree
        aliases = {}
        for table in tables(manifest):
            for key, spec in table.items():
                spec = {"version": spec} if isinstance(spec, str) else spec
                aliases[key] = spec.get("package", key)
                if "path" in spec or spec.get("workspace"):
                    continue
                if "git" in spec:
                    selector = "&".join(f"{k}={spec[k]}" for k in ("rev", "tag", "branch") if k in spec)
                    git_sources[(spec["git"], selector)] = None
                    git_names[aliases[key]] = (spec["git"], selector)
                requirement = spec.get("version", "*")
                version = lowest_version(requirement)
                same = [v for (n, v) in stubs if n == aliases[key]]
                # A requirement with no number takes a stub the lock already has; otherwise the same series.
                have = [v for v in same if not re.search(r"\d", requirement) or v.split(".")[:2] == version.split(".")[:2 if version.startswith("0.") else 1]]
                stub(aliases[key], have[0] if have else version)["features"].update(spec.get("features", []))
        for values in manifest.get("features", {}).values():
            for value in values:
                head, _, feature = value.partition("/")
                package = aliases.get(head.removeprefix("dep:").removesuffix("?"))
                matching = [entry for (n, _), entry in stubs.items() if n == package]
                for entry in matching if feature else ():
                    entry["features"].add(feature)
    write_stubs(home, stubs, links, git_names, use_git=False)
    config = f'[source.crates-io]\nreplace-with = "stubs"\n\n[source.stubs]\ndirectory = "{home / "stubs"}"\n'
    for number, (url, selector) in enumerate(git_sources):
        config += f'\n[source.git-{number}]\ngit = "{url}"\n{pins_of(selector)}replace-with = "stubs"\n'
    (home / "config.toml").write_text(config)
    if (tree / "stub-keep-lock").exists():  # the lock of the tree is cargo-valid as written: one name at one version from two sources
        write_stubs(home, stubs, links, git_names, use_git=True)
        return
    originals = {path: path.read_text() for path in manifests(tree)}
    lock_path.unlink(missing_ok=True)
    try:
        for path, text in originals.items():
            path.write_text(as_registry(text))
        run = subprocess.run(["cargo", "generate-lockfile", "--offline", "--manifest-path", str(tree / "Cargo.toml")],
                             env={**os.environ, "CARGO_HOME": str(home)}, capture_output=True, text=True, check=False)
    finally:
        for path, text in originals.items():
            path.write_text(text)
    if run.returncode:  # no lock: the check under test meets the same cargo error and must refuse the tree
        print(f"stub_registry: cargo generate-lockfile failed for {tree}:\n{run.stderr}", file=sys.stderr)
        return
    def git_source(found):
        """The lock entry of a git dependency: the source id the manifest names, no checksum."""
        name = found.group(2)
        if name not in git_names:
            return found.group(0)
        url, selector = git_names[name]
        return f'{found.group(1)}"git+{url}{"?" + selector if selector else ""}#{"1" * 40}"'

    lock_path.write_text(re.sub(r'(name = "([^"]+)"\nversion = "[^"]+"\nsource = )"registry\+[^"]*"(\nchecksum = "[^"]*")?',
                                git_source, lock_path.read_text()))
    write_stubs(home, stubs, links, git_names, use_git=True)  # the lock now names the git sources


def pins_of(selector):
    return "".join(f'{k} = "{v}"\n' for k, v in (pair.split("=", 1) for pair in selector.split("&") if pair))


def write_stubs(home, stubs, links, git_names, use_git):
    """The stub crates; a dependency on a git package is written as a git one only once the lock exists."""
    def dependency(name, version):
        if use_git and name in git_names:
            url, selector = git_names[name]
            return f'{name} = {{ git = "{url}"{"".join(", " + pin for pin in pins_of(selector).splitlines())} }}\n'
        return f'{name} = "={version}"\n' if version else f'{name} = "*"\n'

    (home / "stubs").mkdir(parents=True, exist_ok=True)
    for (name, version), entry in stubs.items():
        folder = home / "stubs" / f"{name}-{version}"
        (folder / "src").mkdir(parents=True, exist_ok=True)
        (folder / "src" / "lib.rs").write_text("")
        text = f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n'
        if name in links:
            text += f'links = "{links[name]}"\n'
            (folder / "build.rs").write_text("fn main() {}\n")
        text += "\n[features]\n" + "".join(f'"{feature}" = []\n' for feature in sorted(entry["features"]))
        text += "\n[dependencies]\n" + "".join(dependency(dep, ver) for dep, ver in sorted(entry["deps"], key=str))
        (folder / "Cargo.toml").write_text(text)
        (folder / ".cargo-checksum.json").write_text(json.dumps({"files": {}, "package": None}))


def as_registry(text):
    """A manifest with each git dependency written as a registry one, for the one lock-generating call."""
    def one(found):
        table = re.sub(r'\b(git|rev|tag|branch)\s*=\s*"[^"]*"\s*,?\s*', "", found.group(0))
        return re.sub(r",\s*}", " }", "{ version = \"*\", " + table[1:].lstrip())
    return re.sub(r'\{[^{}]*\bgit\s*=\s*"[^"]*"[^{}]*\}', one, text)


if __name__ == "__main__":
    main(*sys.argv[1:3])
