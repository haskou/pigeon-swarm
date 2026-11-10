#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check the nextest groups and the thread cap of `.config/nextest.toml` (PS-633).

Why: the development VM has 7.5 GiB. Every test that runs the production
Argon2id (256 MiB or more) or starts a nested `cargo` (clippy, trybuild, a
`cargo build`) is heavy; nextest runs every test in its own process, with as
many processes at once as it has threads. `.config/nextest.toml` therefore caps
the threads and puts the heavy tests into test groups with a small
`max-threads`. A heavy test that is not in a group silently runs next to all the
others, so this check finds the heavy tests by their source and fails when one
is outside its group.

What it checks (exit 1 with one line per finding, 0 when clean). Time bounds
and retries are a closed allowlist: nothing but the keys named here may set one.
  - `[profile.default] test-threads` is 4, the groups `argon2-heavy` (max-threads
    2) and `nested-cargo` (max-threads 1) exist, nothing else is in
    `[test-groups]`, and no profile has a `default-filter` (a hidden skip);
  - `[profile.default] slow-timeout` is `{ period = "30s", terminate-after = 4 }`
    and the `nested-cargo` override carries `{ period = "60s", terminate-after =
    12 }` (PS-713): a test that hangs, as a mutant that loops forever does, is
    terminated and reported as a failure instead of blocking the run; the
    values are in the comment of `.config/nextest.toml`; `[profile.default]`
    holds only `test-threads`, `slow-timeout` and `overrides`; every default
    override is a group override (an override without `test-group`, or with a
    key beyond `filter`, `test-group` and, for `nested-cargo`, `slow-timeout`,
    is refused, so none can widen a time bound or add a retry); no other profile
    sets `slow-timeout`, `retries`, `global-timeout`, `leak-timeout` or
    `flaky-result`, and its overrides hold only `filter` and `test-group`;
  - every `test-group` override filter uses only the supported grammar (below),
    and every package, binary and module it names exists (a filter that names
    something unreachable forbids nothing);
  - every test binary (`tests/*.rs`, `tests/*/main.rs`) and every unit-test
    module (`src/**`: an inline `mod x { .. }` or a `mod x;` file gated by a cfg
    that names `test`, below) whose source, or the helper module it declares with
    `mod x;`, contains a heavy marker lands in a group of that kind, taking
    nextest's rule that the first matching override wins;
  - (PS-832, ADR 0004 section 9) when the tree has the package
    `pigeon-crypto`, it defines the feature `test-support`, and every workspace
    package of the root `[workspace].members` (globs expanded as cargo does,
    `exclude` honoured; a member it cannot read is an error) whose test build
    links `pigeon-crypto` (crypto itself; a package
    whose own normal or dev dependencies, or the normal dependencies of the
    members below them, reach it) turns that feature on in its OWN
    `[dev-dependencies]` (a target table counts, a `package =` rename is
    followed, also through `workspace = true`; crypto through its self
    dev-dependency). The runtime holder of the Argon2 group (below) is compiled
    only under `cfg(test)` or that feature, and an integration binary or
    another package links `pigeon-crypto` without `cfg(test)`. With the entry
    in every such manifest, `cargo nextest run -p <package>` carries the holder
    as much as a `--workspace` run does; without it the holder would be
    compiled out of that package's tests with no other sign.

Heavy markers (source text, comments included: a comment that names one only
over-groups a test, which is harmless):
  - argon2-heavy: calls of `exclusive_memory_lock`, `create_password_only`,
    `create_password_only_with_seed`, `unlock_password_only`, `change_password`,
    `reduce_memory_use`, `strengthen_now`, `pw_key`, `take_slot` (the slot of
    the `kdf_slots` copies in store, cli and sdk: a test that takes a slot runs
    a derivation, so it must be inside the group too); and (PS-830) every
    constructor of the sdk `Profile`, which derives the password key with the
    production Argon2id: the bare method names `open_or_create`,
    `open_or_create_as_device`,
    `open_or_create_with_budget` (PS-1073),
    `create_with_seed_as_device`, `open_unconfirmed_with_seed`, `open_in_as`,
    `open_or_link` and `open_or_link_with` (whatever path or rename names them),
    and, in `pigeon-sdk` and every package whose Cargo.toml depends on it (read
    from the manifests: dependencies, dev- and build-dependencies, target tables,
    `package =` renames), the word `Profile` itself (`SCOPED_MARKERS`): the plain
    `open` and `open_in` are common names of other types, and the type name covers
    every way to reach them (an alias, a `use` rename, `<Profile>::open`,
    `<Profile as T>::open`); in `pigeon-sdk` also the word `test_support`, the
    helper module whose `Existing::profile()` opens a profile for its callers. In
    a dependent the word counts whatever it means (an over-group, never a miss).
    Why a source scan: nextest group membership is scheduler configuration, so
    rustc cannot hold it (guards-and-source-rules.md, "Mechanism first"). A new
    constructor of `Profile` is added to the bare names, and a new heavy sdk
    helper module to `SCOPED_MARKERS`, in the same card;
  - nested-cargo: the word `trybuild`; `env!("CARGO")`, `var_os("CARGO")` and
    `var("CARGO")` (also with `"RUSTC"`, also `option_env!`); and any string
    literal that is exactly `"cargo"`, `"rustc"`, `"cargo-clippy"` or
    `"clippy-driver"` (also as `r"..."`), which covers `Command::new("cargo")`,
    the `"cargo".into()` fallback of `var_os("CARGO")` and `const TOOL: &str =
    "cargo"`. `CARGO_BIN_EXE_`, `"Cargo.toml"` and `"cargo-deny"` are not
    markers: they do not start a compiler.

Filter grammar (a subset of nextest's filterset language, anything else is an
error so the check never guesses): `a | b`, `a & b`, parentheses and the
predicates `package(name)`, `binary(name)`, `kind(lib|bin)` and
`test(/^module::path::/)`. An integration binary is covered by a term only if
the term does not depend on the test name; a unit module is covered by a
`test(/^m::/)` whose module `m` is the module or an ancestor of it.

Merged binary (SL-HOLD-S02S07, S07): a per-crate test merge turns the integration
binaries of a crate into the modules of one `tests/it/main.rs` binary named `it`
(MERGED_BINARY); the module is the old file stem, so a test is `x::name`. The
check models each top-level `mod x;` of that binary as a unit of its own, and a
term covers it as `package(p) & binary(it) & test(/^x::/)` (the module, or an
ancestor of it, in the test name) or as the whole binary, `package(p) &
binary(it)`. Its limits:
  - `nextest` itself refuses a `binary()` term that names no binary (exit 94, and
    96 for a term in `nextest.toml`, which stops every nextest command), so the
    terms of a crate cannot be rekeyed before its merge: each merge rewrites its
    own crate terms in the same change, and the old `binary(x)` terms are then
    refused here (`has no test binary`) as well as by nextest;
  - a term that names a module of `it` checks the module under `tests/it/`
    (`has no module`), never under `src/`: a merged term needs `binary(it)` next
    to its `test()`;
  - markers in the `main.rs` root itself belong to the unit with module `''`,
    which only a whole-binary term covers;
  - a shared helper module of the binary (`mod support;`) is scanned as a unit
    too (a heavy helper is listed with `test(/^support::/)`, which matches no
    test and is harmless), and its markers count for every top-level module that
    reaches it: by a path (`crate::support`, `super::support`, `self::support`),
    inside a use list (`use crate::{a::{b}, support}`, nested lists too), by a
    glob (`use super::*`, `use crate::*`: it names every top-level module, an
    over-group and never a miss), by a renamed path root (`use crate as r;`,
    `use super as r;`, `extern crate self as r;`: read as a glob), or through
    the root of the binary (a root `use` that names it, or a root `macro_rules!`
    or function that names it by a path: every module may call those), and
    through other helpers as well. A helper that exports macros (declared
    `#[macro_use]`, or holding `#[macro_export]`) is reached by every module: a
    macro is called by its bare name or as `crate::name!()` with no path to the
    helper. The root of the binary is the one place a helper can be named without
    a path from a module, so that is where those cases are read.

Test-gated module: any `#[cfg(..)]` that names the predicate `test` and can hold
when `test` is set: `test`, `all(test, unix)`, `any(test, feature = "x")` and
`any(unix, not(test))` are; `not(test)`, `all(not(test), unix)` and
`feature = "test-support"` are not. A cfg that names `test` and does not parse is
an error, never a pass.

Limits, so nobody trusts it for more than it does: a tool name built at run time
(`concat!`, an escape such as `"\x63argo"`, a variable read from the environment)
is not seen; a `mod x;` declared inside an inline test module is not followed; a module path comes from the
file path (a `#[path]` attribute on a unit-test module is not followed; one on
an integration helper is); a helper module declared inside a function body is
not seen. A heavy helper that a test reaches by a path from another module (not by
`mod x;` below it, and not under one of the names above) is not seen: the check
reads text, not the call graph, so a module that only calls a helper that opens a
profile is marked only through the names listed here. The class is closed by a
runtime holder, not by more words (PS-832): nextest sets `NEXTEST_TEST_GROUP` for
each test, and `pigeon-crypto` `argon2_group`, called by the one Argon2id entry
(`kdf::derivation::argon2id`) under `cfg(any(test, feature = "test-support"))`,
panics in a nextest test whose group is not `argon2-heavy` (or the stricter
`nested-cargo`, where a test that also starts `cargo` lands), naming the group.

Why the argon2 markers stay (PS-832): the holder decides the group, in every
nextest run of every package that links `pigeon-crypto` (the dev-dependency
check above keeps it compiled in, `-p` runs included). The markers are only a
fast pre-check: they fail in seconds, before any build, with the file to fix,
where the holder fails once the test runs. A marker miss is caught by the
holder, so the markers may over-group but no longer decide anything alone.

Use:    python3 tools/dev/nextest-groups-check.py [root]   (default: repo root)
        python3 tools/dev/nextest-groups-check.py --list [root]  (the inventory)
Self-test with planted bugs: bash tools/dev/nextest-groups-selftest.sh
"""

import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

REQUIRED_TEST_THREADS = 4
# PS-713: the longest honest test of a workspace run took 114 s (a nested-cargo
# trybuild test under load) and 16 s outside that group; `.config/nextest.toml`
# explains the choice. A missing terminate-after means a hung test never ends.
REQUIRED_SLOW_TIMEOUT = {"period": "30s", "terminate-after": 4}
REQUIRED_NESTED_SLOW_TIMEOUT = {"period": "60s", "terminate-after": 12}
# Closed allowlists (guards-and-source-rules.md: allow forms, never deny shapes).
# A profile inherits the default profile, and an override applies to every test
# its filter matches, so a key that sets or widens a time bound or a retry is
# refused wherever it is not named here, whatever its filter or profile.
DEFAULT_PROFILE_KEYS = ("test-threads", "slow-timeout", "overrides")
GROUP_OVERRIDE_KEYS = {
    "nested-cargo": ("filter", "test-group", "slow-timeout"),
    "argon2-heavy": ("filter", "test-group"),
}
# What another profile may set in an override; it may set no timeout or retry.
OTHER_OVERRIDE_KEYS = ("filter", "test-group")
TIME_AND_RETRY_KEYS = ("slow-timeout", "retries", "global-timeout", "leak-timeout", "flaky-result")
# Group name -> required max-threads. The order is the order of the overrides:
# the first matching override wins, so a test that is both nested-cargo and
# argon2-heavy must land in the stricter nested-cargo group.
REQUIRED_GROUPS = {"nested-cargo": 1, "argon2-heavy": 2}

MARKERS = {
    "argon2-heavy": re.compile(
        r"(?<!fn )\b(?:exclusive_memory_lock|create_password_only(?:_with_seed)?"
        r"|unlock_password_only|change_password|reduce_memory_use|strengthen_now"
        r"|pw_key|take_slot)\b"
        # Every constructor of `pigeon-sdk` `Profile` derives the password key with
        # the production Argon2id, whatever path names it (`Profile::x`, `Self::x`,
        # a `use` rename, a function value), so the bare method name is the marker.
        r"|(?<!fn )\b(?:open_or_create(?:_as_device|_with_budget)?"
        r"|create_with_seed_as_device|open_unconfirmed_with_seed|open_in_as"
        r"|open_or_link(?:_with)?)\b"
    ),
    "nested-cargo": re.compile(
        r"""\btrybuild\b"""
        r"""|env!\(\s*"(?:CARGO|RUSTC)"\s*\)|var(?:_os)?\(\s*"(?:CARGO|RUSTC)"\s*\)"""
        # A string literal that is exactly a compiler tool name covers every way
        # to spawn it by name: `Command::new("cargo")`, `"cargo".into()` as the
        # fallback of `var_os("CARGO")`, `const TOOL: &str = "cargo"`, `r"cargo"`.
        r"""|"(?:cargo|rustc|cargo-clippy|clippy-driver)\""""
    ),
}

# Run over `code_view(text)`: `mod x;` inside a string literal or a comment (a
# scanner's fixture such as "pub mod z;\n") is text, not a module declaration.
MOD_DECLARATION = re.compile(
    r"""(?P<attributes>(?:\#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(?P<name>\w+)\s*;""",
)
PATH_ATTRIBUTE = re.compile(r"""\#\[path\s*=\s*"([^"]+)"\s*\]""")
MODULE_REGEX = re.compile(r"^/\^((?:[A-Za-z0-9_]+::)+)/$")


class CheckError(Exception):
    """A finding that stops the check: unusable input or an unsupported shape."""


@dataclass(frozen=True)
class Unit:
    """One thing nextest runs: an integration binary or a unit-test module."""

    package: str
    kind: str  # "test" for an integration binary, "lib" or "bin" for unit tests
    binary: str | None  # integration binary name, else None
    module: str | None  # unit-test module path (empty string: the crate root)
    source: Path
    needs: frozenset[str]

    def label(self) -> str:
        if self.binary is not None and self.module is not None:
            return f"{self.package} binary {self.binary}, module '{self.module}' ({self.source})"
        if self.binary is not None:
            return f"{self.package} binary {self.binary} ({self.source})"
        return f"{self.package} unit tests in module '{self.module}' ({self.source})"

    def test_name(self) -> str | None:
        """A representative test name of a unit module, None for a binary."""
        if self.module is None:
            return None
        # The inline module is `tests`; a separate test file's name is its path.
        return f"{self.module}::a_test" if self.module else "a_test"


# The binary a per-crate test merge produces (SL-HOLD-S02S07, S07): `tests/it/main.rs`
# whose top-level modules are the old integration binaries. Only this name is split
# into one unit per module; any other `tests/<dir>/main.rs` stays one unit.
MERGED_BINARY = "it"

SDK_PACKAGE = "pigeon-sdk"

# Markers that hold in some packages only (PS-830). `open` and `open_in` are
# common names of other types, so they are not markers by themselves; the type is.
# - scope "sdk-family" (`pigeon-sdk` and every package whose Cargo.toml depends on
#   it, read from the manifests, not from a list): the word `Profile`. The sdk
#   `Profile` has no cheap constructor, so a test that names it holds one made with
#   Argon2id, and every alias, `use` rename, `<Profile>::open(..)` and
#   `<Profile as T>::open(..)` form has to spell the word somewhere in the file
#   (`ProfileError` does not match: no word boundary inside it). A package outside
#   the family cannot name the type, and uses the word for other things (a record
#   kind, a node store); the bare constructor names above still apply there.
# - scope "sdk" (`pigeon-sdk` only): the names of its heavy helper modules, which
#   open a profile for the test that calls them without naming `Profile` or a
#   constructor itself: `test_support` (`linking::test_support`, `Existing::profile`).
#   A new heavy helper module of the sdk is added here in the same card.
SCOPED_MARKERS = {
    "sdk-family": {"argon2-heavy": re.compile(r"\bProfile\b")},
    "sdk": {"argon2-heavy": re.compile(r"\btest_support\b")},
}


def markers_in(text: str, scopes: frozenset[str]) -> frozenset[str]:
    scoped = [SCOPED_MARKERS[scope] for scope in sorted(scopes)]
    return frozenset(
        name
        for name in MARKERS
        if MARKERS[name].search(text) or any(name in extra and extra[name].search(text) for extra in scoped)
    )


def dependency_tables(manifest: dict) -> list[dict]:
    """Every dependency table of a parsed Cargo.toml, target-specific ones included."""
    keys = ("dependencies", "dev-dependencies", "build-dependencies")
    tables = [manifest.get(key, {}) for key in keys]
    for target in manifest.get("target", {}).values():
        tables += [target.get(key, {}) for key in keys]
    return tables


def depends_on_sdk(manifest: dict) -> bool:
    """Whether a Cargo.toml names `pigeon-sdk`, also under a `package = ` rename."""
    for table in dependency_tables(manifest):
        for key, specification in table.items():
            real = specification.get("package", key) if isinstance(specification, dict) else key
            if real == SDK_PACKAGE:
                return True
    return False


def scopes_of(package: str, manifest: dict) -> frozenset[str]:
    if package == SDK_PACKAGE:
        return frozenset({"sdk", "sdk-family"})
    return frozenset({"sdk-family"}) if depends_on_sdk(manifest) else frozenset()


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise CheckError(f"cannot read {path}: {error}") from error


def code_view(text: str) -> str:
    """`text` with comments and string literals blanked, same length and newlines.

    Quotes of a string stay, its content becomes spaces, so `#[path = "x"]`
    keeps its shape but is read from the raw text by `module_declarations`.
    """
    out, index, length = [], 0, len(text)

    def blank(chunk: str) -> str:
        return "".join(c if c == "\n" else " " for c in chunk)

    while index < length:
        two = text[index:index + 2]
        if two == "//":
            end = text.find("\n", index)
            end = length if end < 0 else end
            out.append(blank(text[index:end]))
            index = end
        elif two == "/*":
            depth, end = 1, index + 2
            while end < length and depth:
                if text.startswith("/*", end):
                    depth, end = depth + 1, end + 2
                elif text.startswith("*/", end):
                    depth, end = depth - 1, end + 2
                else:
                    end += 1
            out.append(blank(text[index:end]))
            index = end
        else:
            raw = re.match(r'b?r(#*)"', text[index:])
            if raw:
                closing = '"' + raw.group(1)
                end = text.find(closing, index + raw.end())
                end = length if end < 0 else end + len(closing)
                out.append(blank(text[index:end]))
                index = end
            elif text[index] == '"' or text.startswith('b"', index):
                end = index + (2 if text[index] == "b" else 1)
                while end < length and text[end] != '"':
                    end += 2 if text[end] == "\\" else 1
                end = min(end + 1, length)
                out.append(blank(text[index:end]))
                index = end
            else:
                char = re.match(r"'(?:\\.[^']{0,8}|[^\\'])'", text[index:])
                if char:
                    out.append(blank(char.group(0)))
                    index += char.end()
                else:
                    out.append(text[index])
                    index += 1
    return "".join(out)


def module_declarations(text: str):
    """The `mod x;` declarations of the code in `text`, not of strings or comments.

    Each is a dict: `name`, `attributes` and `inline`, the names of the inline
    `mod y { ... }` blocks around it (rustc looks in a `y/` directory for it).
    """
    view = code_view(text)
    events = sorted(
        [(m.start(), "open", m["name"]) for m in re.finditer(r"\bmod\s+(?P<name>\w+)\s*\{", view)]
        + [(m.start(), "brace", "") for m in re.finditer(r"\{", view)
           if not re.search(r"\bmod\s+\w+\s*$", view[:m.start()])]
        + [(m.start(), "close", "") for m in re.finditer(r"\}", view)]
        + [(m.start(), "declare", m) for m in MOD_DECLARATION.finditer(view)],
        key=lambda event: event[0],
    )
    stack: list[str | None] = []
    for _, kind, payload in events:
        if kind == "open":
            stack.append(payload)
        elif kind == "brace":
            stack.append(None)
        elif kind == "close":
            if stack:
                stack.pop()
        else:
            # The attributes are read from the raw text at the same offsets.
            attributes = text[payload.start("attributes"):payload.end("attributes")]
            yield {
                "name": payload["name"],
                "attributes": attributes,
                "inline": [name for name in stack if name],
            }


def children_directory(path: Path, is_root: bool) -> Path:
    """Where the `mod x;` files of the module in `path` live (rustc's rule).

    A crate root (`tests/x.rs`, `tests/x/main.rs`) and a `mod.rs` keep them
    beside the file; any other `y.rs` keeps them in a `y/` directory.
    """
    if is_root or path.name == "mod.rs":
        return path.parent
    return path.parent / path.stem


def resolve_module(path: Path, is_root: bool, declaration: dict) -> Path:
    """The file of the `mod <name>;` declaration made in `path`."""
    name = declaration["name"]
    explicit = PATH_ATTRIBUTE.search(declaration["attributes"])
    if explicit:
        candidates = [path.parent.joinpath(*declaration["inline"], explicit.group(1))]
    else:
        children = children_directory(path, is_root).joinpath(*declaration["inline"])
        candidates = [children / f"{name}.rs", children / name / "mod.rs"]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise CheckError(f"cannot resolve `mod {name};` in {path} (looked for {', '.join(map(str, candidates))})")


def module_markers(path: Path, is_root: bool, seen: set[Path], scopes: frozenset[str]) -> frozenset[str]:
    """Markers of the file at `path` and of every `mod x;` module it declares."""
    if path in seen:
        return frozenset()
    seen.add(path)
    text = read(path)
    found = set(markers_in(text, scopes))
    for declaration in module_declarations(text):
        child = resolve_module(path, is_root, declaration)
        found |= module_markers(child, False, seen, scopes)
    return frozenset(found)


def integration_units(package: str, directory: Path, scopes: frozenset[str]) -> list[Unit]:
    tests = directory / "tests"
    if not tests.is_dir():
        return []
    units = []
    for entry in sorted(tests.iterdir()):
        if entry.is_file() and entry.suffix == ".rs":
            binary, root = entry.stem, entry
        elif (entry / "main.rs").is_file():
            binary, root = entry.name, entry / "main.rs"
        else:
            continue
        if binary == MERGED_BINARY and root.name == "main.rs":
            units += merged_units(package, binary, root, scopes)
            continue
        found = module_markers(root, True, set(), scopes)
        units.append(Unit(package, "test", binary, None, root, found))
    return units


def module_code(path: Path, is_root: bool, seen: set[Path]) -> str:
    """The code (comments and strings blanked) of the file at `path` and of its `mod x;` modules."""
    if path in seen:
        return ""
    seen.add(path)
    text = read(path)
    parts = [code_view(text)]
    for declaration in module_declarations(text):
        parts.append(module_code(resolve_module(path, is_root, declaration), False, seen))
    return "\n".join(parts)


PATH_ROOT = r"\b(?:crate|super|self)::"
# A path root bound to another name (`use crate as r;`, `extern crate self as r;`)
# hides every path through it, so it is read as a glob.
RENAMED_ROOT = re.compile(r"\b(?:crate|super|self)\s+as\b")
EXPORTS_MACROS = re.compile(r"#\s*\[\s*(?:macro_use|macro_export)\b")
USE_STATEMENT = re.compile(r"\buse\b[^;]*;")


def braced_group(code: str, start: int) -> str:
    """The text inside the `{..}` group that opens at `start`, nested groups included."""
    depth = 0
    for index in range(start, len(code)):
        depth += {"{": 1, "}": -1}.get(code[index], 0)
        if depth == 0:
            return code[start + 1:index]
    return code[start + 1:]


def names_module(code: str, name: str) -> bool:
    """Whether `code` reaches the top-level module `name` of its binary.

    By a path (`crate::name`), a use list that holds the name at any depth, or a
    glob of the binary root (`crate::*`, `super::*`, `{.., *}`) or a renamed path
    root, which name every module.
    """
    if re.search(rf"{PATH_ROOT}{name}\b", code) or re.search(rf"{PATH_ROOT}\*", code):
        return True
    if RENAMED_ROOT.search(code):
        return True
    for match in re.finditer(rf"{PATH_ROOT}(?=\{{)", code):
        group = braced_group(code, match.end())
        if re.search(rf"\b{name}\b", group):
            return True
        top_level = group
        while (inner := re.sub(r"\{[^{}]*\}", "", top_level)) != top_level:
            top_level = inner
        if re.search(r"(?:^|,)\s*\*", top_level):
            return True
    return False


def root_reaches(root_code: str, modules: dict[str, dict]) -> set[str]:
    """The top-level modules that the root of the binary re-exports or names in code.

    A root `use` or a root macro or function that names a helper (also by the path
    `support::open`, which is relative to the root there) makes it callable from
    every module without a path of its own; so does a module that exports macros
    (`#[macro_use]` on its declaration or anywhere in it, or `#[macro_export]`),
    which a module calls by its bare name or as `crate::name!()`.
    """
    uses = " ".join(USE_STATEMENT.findall(root_code))
    return {name for name, entry in modules.items()
            if entry["exports_macros"] or names_module(root_code, name) or re.search(rf"\b{name}\b", uses)
            or re.search(rf"(?<!::)\b{name}::", root_code)}


def reached_modules(starts: set[str], modules: dict[str, dict]) -> set[str]:
    """`starts` and every top-level module they name by a path, through other modules too."""
    reached, todo = set(starts), list(starts)
    while todo:
        current = todo.pop()
        for other in modules:
            if other not in reached and names_module(modules[current]["code"], other):
                reached.add(other)
                todo.append(other)
    return reached


def merged_units(package: str, binary: str, root: Path, scopes: frozenset[str]) -> list[Unit]:
    """One unit per top-level module of a merged `tests/it/main.rs` binary (and one for its root).

    The markers of a module are its own, those of the modules below it, and those
    of every top-level module it reaches (`names_module`, `root_reaches`), also
    through other such modules: before the merge a helper was declared by the
    binary that used it, so its markers counted for that binary.
    """
    text = read(root)
    modules: dict[str, dict] = {}
    root_found = set(markers_in(text, scopes))
    root_code = code_view(text)
    for declaration in module_declarations(text):
        child = resolve_module(root, True, declaration)
        found = module_markers(child, False, set(), scopes)
        if declaration["inline"]:
            root_found |= found
            continue
        entry = modules.setdefault(
            declaration["name"], {"path": child, "found": set(), "code": "", "exports_macros": False})
        entry["found"] |= found
        entry["code"] += module_code(child, False, set())
        entry["exports_macros"] |= bool(
            EXPORTS_MACROS.search(declaration["attributes"]) or EXPORTS_MACROS.search(entry["code"]))
    from_root = reached_modules(root_reaches(root_code, modules), modules)
    root_found = root_found.union(*(modules[reached_name]["found"] for reached_name in from_root))
    units = [Unit(package, "test", binary, "", root, frozenset(root_found))]
    for name, entry in sorted(modules.items()):
        reached = reached_modules({name} | from_root, modules)
        needs = frozenset().union(*(modules[reached_name]["found"] for reached_name in reached))
        units.append(Unit(package, "test", binary, name, entry["path"], needs))
    return units


def module_path(relative: Path) -> str:
    parts = list(relative.with_suffix("").parts)
    if parts and parts[-1] in ("mod", "lib", "main"):
        parts.pop()
    return "::".join(parts)


def is_test_file(relative: Path) -> bool:
    name = relative.name
    return name == "tests.rs" or name.endswith("_tests.rs") or "tests" in relative.parts[:-1]


INLINE_MODULE = re.compile(
    r"(?P<attributes>(?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?mod\s+(?P<name>\w+)\s*\{"
)
ATTRIBUTE = re.compile(r"#\[(?P<body>[^\]]*)\]")
CFG_TOKEN = re.compile(r"""\s*(?:(?P<ident>[A-Za-z_][A-Za-z0-9_]*)|(?P<string>"(?:[^"\\]|\\.)*")|(?P<punct>[(),=]))""")
WORD_TEST = re.compile(r"\btest\b")


def cfg_tokens(body: str) -> list[tuple[str, str]]:
    tokens, index = [], 0
    while body[index:].strip():
        match = CFG_TOKEN.match(body, index)
        if not match:
            raise CheckError(f"cannot parse the cfg attribute `{body.strip()}` (it names `test`)")
        kind = match.lastgroup
        tokens.append((kind, match[kind]))
        index = match.end()
    return tokens


def cfg_expression(body: str, tokens: list[tuple[str, str]], position: int):
    """Parse one cfg predicate at `position`: (can_be_true, can_be_false, next position).

    `test` is fixed to true (this is the unit-test build); every other predicate
    is unknown, so it can be either. A module is test-gated when the attribute
    names `test` and can hold in the test build: `test`, `all(test, unix)`,
    `any(test, feature = "x")` and `any(unix, not(test))` are; `not(test)`,
    `all(not(test), unix)` and `feature = "test-support"` are not.
    """
    def fail(reason: str):
        raise CheckError(f"cannot parse the cfg attribute `{body.strip()}` (it names `test`): {reason}")

    if position >= len(tokens) or tokens[position][0] != "ident":
        fail("expected a predicate")
    name = tokens[position][1]
    position += 1
    following = tokens[position] if position < len(tokens) else ("end", "")
    if following == ("punct", "="):
        if position + 1 >= len(tokens) or tokens[position + 1][0] != "string":
            fail("expected a string after `=`")
        return True, True, position + 2
    if following != ("punct", "("):
        return (True, False, position) if name == "test" else (True, True, position)
    if name not in ("cfg", "all", "any", "not"):
        fail(f"unknown combinator `{name}`")
    position += 1
    operands = []
    while position < len(tokens) and tokens[position] != ("punct", ")"):
        can_true, can_false, position = cfg_expression(body, tokens, position)
        operands.append((can_true, can_false))
        if position < len(tokens) and tokens[position] == ("punct", ","):
            position += 1
        elif position >= len(tokens) or tokens[position] != ("punct", ")"):
            fail("expected `,` or `)`")
    if position >= len(tokens):
        fail("missing `)`")
    position += 1
    if name in ("cfg", "not"):
        if len(operands) != 1:
            fail(f"`{name}` takes one predicate")
        if name == "cfg":
            return operands[0][0], operands[0][1], position
        return operands[0][1], operands[0][0], position
    if name == "all":
        return all(t for t, _ in operands), any(f for _, f in operands), position
    return any(t for t, _ in operands), all(f for _, f in operands), position


def cfg_gates_tests(attributes: str) -> bool:
    """Whether a run of attributes puts the item after it in the unit-test build.

    True for any `#[cfg(..)]` that names the predicate `test` and can hold when
    `test` is set (see `cfg_expression`). An attribute that names `test` and does
    not parse is an error, never a pass.
    """
    view = code_view(attributes)
    for match in ATTRIBUTE.finditer(view):
        body = attributes[match.start("body"):match.end("body")]
        if not re.match(r"\s*cfg\s*\(", body):
            continue
        # `test` inside a string (`feature = "test-support"`) is blanked in `view`.
        if not WORD_TEST.search(view[match.start("body"):match.end("body")]):
            continue
        tokens = cfg_tokens(body)
        can_true, _, position = cfg_expression(body, tokens, 0)
        if position != len(tokens):
            raise CheckError(f"cannot parse the cfg attribute `{body.strip()}` (it names `test`): trailing text")
        if can_true:
            return True
    return False


def inline_test_modules(text: str) -> list[tuple[str, str]]:
    """(name, body) of every test-gated `mod name { ... }` block of `text`."""
    view = code_view(text)
    blocks = []
    for match in INLINE_MODULE.finditer(view):
        if not cfg_gates_tests(text[match.start("attributes"):match.end("attributes")]):
            continue
        depth, end = 1, match.end()
        while end < len(view) and depth:
            depth += {"{": 1, "}": -1}.get(view[end], 0)
            end += 1
        blocks.append((match["name"], text[match.start():end]))
    return blocks


def declared_test_files(source: Path) -> set[Path]:
    """Files declared as `#[cfg(test)] mod x;` and the modules they declare."""
    found: set[Path] = set()

    def add_with_children(path: Path) -> None:
        if path in found:
            return
        found.add(path)
        for declaration in module_declarations(read(path)):
            add_with_children(resolve_module(path, False, declaration))

    for path in sorted(source.rglob("*.rs")):
        is_root = path.name in ("lib.rs", "main.rs") and path.parent == source
        for declaration in module_declarations(read(path)):
            if cfg_gates_tests(declaration["attributes"]):
                add_with_children(resolve_module(path, is_root, declaration))
    return found


def unit_test_units(package: str, directory: Path, scopes: frozenset[str]) -> list[Unit]:
    source = directory / "src"
    if not source.is_dir():
        return []
    kind = "lib" if (source / "lib.rs").is_file() else "bin"
    declared = declared_test_files(source)
    units = []
    for path in sorted(source.rglob("*.rs")):
        relative = path.relative_to(source)
        text = read(path)
        base = module_path(relative)
        if is_test_file(relative) or path in declared:
            bodies = [(base, text)]
        else:
            bodies = [(f"{base}::{name}" if base else name, body)
                      for name, body in inline_test_modules(text)]
        for module, body in bodies:
            found = markers_in(body, scopes)
            if found:
                units.append(Unit(package, kind, None, module, path, found))
    return units


def discover(root: Path) -> list[Unit]:
    units: list[Unit] = []
    manifests = sorted([*root.glob("crates/*/Cargo.toml"), *root.glob("apps/*/Cargo.toml")])
    if not manifests:
        raise CheckError(f"no crate under {root}/crates or {root}/apps")
    for manifest in manifests:
        data = tomllib.loads(read(manifest))
        package = data.get("package", {}).get("name")
        if not package:
            raise CheckError(f"{manifest}: no package name")
        for table in data.get("test", []):
            if "path" in table:
                raise CheckError(f"{manifest}: a [[test]] with a custom path is not supported")
        scopes = scopes_of(package, data)
        units += integration_units(package, manifest.parent, scopes)
        units += unit_test_units(package, manifest.parent, scopes)
    return [unit for unit in units if unit.needs]


# ---- filter language -------------------------------------------------------

TOKEN = re.compile(r"\s*(?:(?P<op>[()&|])|(?P<predicate>[a-z_]+)\((?P<argument>[^()]*)\))")


class Filter:
    """A parsed filterset in the supported grammar."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens = self._tokenise(text)
        self.position = 0
        self.tree = self._or()
        if self.position != len(self.tokens):
            raise CheckError(f"filter `{text}`: unexpected `{self.tokens[self.position][1]}`")

    @staticmethod
    def _tokenise(text: str) -> list[tuple[str, str]]:
        tokens, index = [], 0
        while index < len(text):
            if text[index:].strip() == "":
                break
            match = TOKEN.match(text, index)
            if not match:
                raise CheckError(f"filter `{text}`: unsupported syntax near `{text[index:index + 20].strip()}`")
            if match["op"]:
                tokens.append(("op", match["op"]))
            else:
                name, argument = match["predicate"], match["argument"].strip()
                tokens.append(("predicate", (name, argument)))
            index = match.end()
        if not tokens:
            raise CheckError("empty filter")
        return tokens

    def _peek(self) -> tuple[str, object] | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def _or(self):
        node = self._and()
        while self._peek() == ("op", "|"):
            self.position += 1
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._atom()
        while self._peek() == ("op", "&"):
            self.position += 1
            node = ("and", node, self._atom())
        return node

    def _atom(self):
        token = self._peek()
        if token is None:
            raise CheckError(f"filter `{self.text}`: ends early")
        self.position += 1
        if token == ("op", "("):
            node = self._or()
            if self._peek() != ("op", ")"):
                raise CheckError(f"filter `{self.text}`: missing `)`")
            self.position += 1
            return node
        if token[0] != "predicate":
            raise CheckError(f"filter `{self.text}`: unexpected `{token[1]}`")
        name, argument = token[1]
        if name in ("package", "binary") and re.fullmatch(r"[A-Za-z0-9_-]+", argument):
            return ("predicate", name, argument)
        if name == "kind" and argument in ("lib", "bin"):
            return ("predicate", name, argument)
        if name == "test":
            match = MODULE_REGEX.match(argument)
            if match:
                return ("predicate", name, match.group(1)[:-2])
        raise CheckError(f"filter `{self.text}`: unsupported predicate `{name}({argument})`")

    def predicates(self):
        stack, found = [self.tree], []
        while stack:
            node = stack.pop()
            if node[0] == "predicate":
                found.append(node)
            else:
                stack += [node[1], node[2]]
        return found

    def matches(self, unit: Unit) -> bool:
        return self._evaluate(self.tree, unit)

    def _evaluate(self, node, unit: Unit) -> bool:
        if node[0] == "or":
            return self._evaluate(node[1], unit) or self._evaluate(node[2], unit)
        if node[0] == "and":
            return self._evaluate(node[1], unit) and self._evaluate(node[2], unit)
        _, name, argument = node
        if name == "package":
            return unit.package == argument
        if name == "binary":
            return unit.binary == argument
        if name == "kind":
            return unit.kind == argument
        # test(/^m::/): module `m` covers the unit when it is the module or an ancestor
        # (a unit-test module, or a top-level module of a merged `it` binary).
        if unit.module is None:
            return False
        module = argument  # "a::b" without the trailing "::"
        return unit.module == module or unit.module.startswith(module + "::")


# ---- configuration ---------------------------------------------------------

def load_config(root: Path) -> dict:
    path = root / ".config" / "nextest.toml"
    try:
        return tomllib.loads(read(path))
    except tomllib.TOMLDecodeError as error:
        raise CheckError(f"{path}: {error}") from error


def config_findings(config: dict) -> list[str]:
    findings = []
    profiles = config.get("profile", {})
    default = profiles.get("default", {})
    if default.get("test-threads") != REQUIRED_TEST_THREADS:
        findings.append(
            f"[profile.default] test-threads must be {REQUIRED_TEST_THREADS}, "
            f"is {default.get('test-threads')!r}"
        )
    if default.get("slow-timeout") != REQUIRED_SLOW_TIMEOUT:
        findings.append(
            f"[profile.default] slow-timeout must be {REQUIRED_SLOW_TIMEOUT}, "
            f"is {default.get('slow-timeout')!r}"
        )
    for key in default:
        if key not in DEFAULT_PROFILE_KEYS:
            findings.append(
                f"[profile.default] sets `{key}`; only {', '.join(DEFAULT_PROFILE_KEYS)} are allowed "
                "(a new key is added to DEFAULT_PROFILE_KEYS in the same change)"
            )
    for name, profile in profiles.items():
        if "default-filter" in profile:
            findings.append(f"[profile.{name}] default-filter hides tests; remove it")
        if name != "default":
            findings += other_profile_findings(name, profile)
    groups = config.get("test-groups", {})
    for name, limit in REQUIRED_GROUPS.items():
        if name not in groups:
            findings.append(f"[test-groups] has no `{name}` group")
        elif groups[name].get("max-threads") != limit:
            findings.append(
                f"test group `{name}` max-threads must be {limit}, is {groups[name].get('max-threads')!r}"
            )
    for name in groups:
        if name not in REQUIRED_GROUPS:
            findings.append(f"test group `{name}` is not one of {sorted(REQUIRED_GROUPS)}")
    return findings


def other_profile_findings(name: str, profile: dict) -> list[str]:
    """A profile inherits the default one: it may not set a time bound or a retry."""
    findings = [
        f"[profile.{name}] sets `{key}`; a profile other than default may not change time bounds or retries"
        for key in TIME_AND_RETRY_KEYS if key in profile
    ]
    overrides = profile.get("overrides", [])
    if not isinstance(overrides, list):
        return findings + [f"[profile.{name}] overrides is not a list of tables"]
    for override in overrides:
        findings += [
            f"[profile.{name}] has an override that sets `{key}`; only {' and '.join(OTHER_OVERRIDE_KEYS)} are allowed"
            for key in override if key not in OTHER_OVERRIDE_KEYS
        ]
    return findings


def group_filters(config: dict) -> list[tuple[str, Filter]]:
    """The (group, filter) of every default-profile override that sets a group, in order."""
    overrides = config.get("profile", {}).get("default", {}).get("overrides", [])
    if not isinstance(overrides, list):
        raise CheckError("[profile.default] overrides is not a list of tables")
    result = []
    for override in overrides:
        # Closed allowlist: the only overrides are the group overrides; one
        # without a group (`filter = "all()"` with a slow-timeout or retries)
        # would reach every test the filter matches.
        group = override.get("test-group")
        if group is None:
            raise CheckError(
                f"an override of [profile.default] has no test-group (keys: {', '.join(override) or 'none'}); "
                f"only the overrides of the groups {sorted(REQUIRED_GROUPS)} are allowed"
            )
        if not isinstance(group, str) or group not in REQUIRED_GROUPS:
            raise CheckError(f"an override uses the unknown test group `{group}`")
        if "filter" not in override:
            raise CheckError(f"the override of group `{group}` has no filter")
        allowed = GROUP_OVERRIDE_KEYS[group]
        for key in override:
            if key not in allowed:
                raise CheckError(f"the override of group `{group}` sets `{key}`; keep it to {' and '.join(allowed)}")
        if group == "nested-cargo" and override.get("slow-timeout") != REQUIRED_NESTED_SLOW_TIMEOUT:
            raise CheckError(
                f"the override of group `nested-cargo` must set slow-timeout = {REQUIRED_NESTED_SLOW_TIMEOUT}, "
                f"has {override.get('slow-timeout')!r}"
            )
        result.append((group, Filter(override["filter"])))
    return result


def reachability_findings(root: Path, filters: list[tuple[str, Filter]]) -> list[str]:
    """Every package, binary and module a filter names must exist."""
    findings = []
    packages: dict[str, Path] = {}
    for manifest in sorted([*root.glob("crates/*/Cargo.toml"), *root.glob("apps/*/Cargo.toml")]):
        packages[tomllib.loads(read(manifest))["package"]["name"]] = manifest.parent
    for group, parsed in filters:
        for _, name, argument in parsed.predicates():
            if name == "package" and argument not in packages:
                findings.append(f"group `{group}`: package `{argument}` does not exist")
        findings += binding_findings(group, parsed, packages)
    return findings


def binding_findings(group: str, parsed: Filter, packages: dict[str, Path]) -> list[str]:
    """Each conjunction of a term must name things that exist together."""
    findings = []
    for term in conjunctions(parsed.tree):
        named = {name: argument for _, name, argument in term}
        package = named.get("package")
        if package is None or package not in packages:
            if package is None:
                findings.append(f"group `{group}`: a term without package(): {parsed.text.strip()}")
            continue
        directory = packages[package]
        binary = named.get("binary")
        if binary and not ((directory / "tests" / f"{binary}.rs").is_file()
                           or (directory / "tests" / binary / "main.rs").is_file()):
            findings.append(f"group `{group}`: package `{package}` has no test binary `{binary}`")
        module = named.get("test")
        if module and binary == MERGED_BINARY and (directory / "tests" / binary / "main.rs").is_file():
            # The merged form: the module is a module of the `it` binary, not of `src/`.
            if not module_exists(directory / "tests" / binary, module):
                findings.append(f"group `{group}`: package `{package}` binary `{binary}` has no module `{module}`")
        elif module and not module_exists(directory / "src", module):
            findings.append(f"group `{group}`: package `{package}` has no module `{module}`")
    return findings


def conjunctions(node) -> list[list]:
    """The conjunctions of a tree in disjunctive normal form (each a list of predicates)."""
    if node[0] == "predicate":
        return [[node]]
    left, right = conjunctions(node[1]), conjunctions(node[2])
    if node[0] == "or":
        return left + right
    return [a + b for a in left for b in right]


def module_exists(source: Path, module: str) -> bool:
    parts = module.split("::")
    base = source.joinpath(*parts)
    return base.with_suffix(".rs").is_file() or (base / "mod.rs").is_file() or inline_module_exists(source, parts)


def inline_module_exists(source: Path, parts: list[str]) -> bool:
    """`a::b::tests` where `a::b` is a file and `tests` an inline module of it."""
    if len(parts) < 2:
        return False
    parent = source.joinpath(*parts[:-1])
    for candidate in (parent.with_suffix(".rs"), parent / "mod.rs"):
        if candidate.is_file():
            return re.search(rf"\bmod\s+{re.escape(parts[-1])}\b", read(candidate)) is not None
    return False


def landing_group(unit: Unit, filters: list[tuple[str, Filter]]) -> str | None:
    for group, parsed in filters:
        if parsed.matches(unit):
            return group
    return None


def expected_group(unit: Unit) -> str:
    """The group a unit must land in: the first of REQUIRED_GROUPS it needs.

    A test is in one group only, so one that is both argon2-heavy and
    nested-cargo goes to the stricter nested-cargo group (max-threads 1).
    """
    return next(group for group in REQUIRED_GROUPS if group in unit.needs)


CRYPTO_PACKAGE = "pigeon-crypto"
# The feature that compiles the Argon2 group holder into a non-`cfg(test)` build
# of `pigeon-crypto` (PS-832).
HOLDER_FEATURE = "test-support"


def dev_dependency_tables(manifest: dict) -> list[dict]:
    """The `[dev-dependencies]` tables of a parsed Cargo.toml, target ones included."""
    tables = [manifest.get("dev-dependencies", {})]
    tables += [target.get("dev-dependencies", {}) for target in manifest.get("target", {}).values()]
    return tables


def normal_dependency_tables(manifest: dict) -> list[dict]:
    """The `[dependencies]` tables of a parsed Cargo.toml, target ones included."""
    tables = [manifest.get("dependencies", {})]
    tables += [target.get("dependencies", {}) for target in manifest.get("target", {}).values()]
    return tables


def real_name(key: str, specification, workspace_dependencies: dict) -> str:
    """The package a dependency entry names: `package =`, also through `workspace = true`."""
    if not isinstance(specification, dict):
        return key
    if specification.get("workspace") is True:
        inherited = workspace_dependencies.get(key, {})
        return inherited.get("package", key) if isinstance(inherited, dict) else key
    return specification.get("package", key)


def names_in(tables: list[dict], workspace_dependencies: dict) -> set[str]:
    return {real_name(key, spec, workspace_dependencies) for table in tables for key, spec in table.items()}


def enables_holder(manifest: dict, workspace_dependencies: dict) -> bool:
    """Whether a dev-dependency of this manifest turns on the holder feature of crypto."""
    for table in dev_dependency_tables(manifest):
        for key, specification in table.items():
            if not isinstance(specification, dict):
                continue
            if real_name(key, specification, workspace_dependencies) != CRYPTO_PACKAGE:
                continue
            features = specification.get("features", [])
            if isinstance(features, list) and HOLDER_FEATURE in features:
                return True
    return False


def reaches_crypto(package: str, manifests: dict, workspace_dependencies: dict) -> bool:
    """Whether a test build of `package` links `pigeon-crypto`.

    The test build links the package's own normal and dev dependencies, and the
    normal dependencies of every workspace member below them.
    """
    seen: set[str] = set()
    data = manifests[package]
    todo = sorted(names_in(normal_dependency_tables(data) + dev_dependency_tables(data), workspace_dependencies))
    if package == CRYPTO_PACKAGE:
        return True
    while todo:
        name = todo.pop()
        if name == CRYPTO_PACKAGE:
            return True
        if name in seen or name not in manifests:
            continue
        seen.add(name)
        todo += sorted(names_in(normal_dependency_tables(manifests[name]), workspace_dependencies))
    return False


def workspace_member_manifests(root: Path, workspace: dict) -> list[Path]:
    """The manifests of `[workspace].members`, expanded the way cargo does.

    A plain entry is one member directory, always a member (cargo lets an
    explicit member override `exclude`); an entry with `*`, `?` or `[` is a glob
    whose matching directories are members unless they sit below an `exclude`
    path. A member directory without `Cargo.toml`, a glob that matches nothing
    or a list that is missing or not strings is an error, never a smaller set.
    """
    members = workspace.get("members")
    if not isinstance(members, list) or not members or not all(isinstance(m, str) for m in members):
        raise CheckError(f"{root / 'Cargo.toml'}: no [workspace].members list of paths")
    excluded = workspace.get("exclude", [])
    if not isinstance(excluded, list) or not all(isinstance(e, str) for e in excluded):
        raise CheckError(f"{root / 'Cargo.toml'}: [workspace].exclude is not a list of paths")
    excluded_dirs = [(root / entry).resolve() for entry in excluded]
    manifests = []
    for entry in members:
        if any(character in entry for character in "*?["):
            directories = sorted(path for path in root.glob(entry) if path.is_dir())
            directories = [d for d in directories
                           if not any(d.resolve().is_relative_to(ex) for ex in excluded_dirs)]
            if not directories:
                raise CheckError(f"[workspace].members pattern `{entry}` matches no directory")
        else:
            directories = [root / entry]
        for directory in directories:
            manifest = directory / "Cargo.toml"
            if not manifest.is_file():
                raise CheckError(f"[workspace].members entry `{entry}`: {manifest} does not exist")
            manifests.append(manifest)
    return manifests


def holder_findings(root: Path) -> list[str]:
    """Every package whose test build links `pigeon-crypto` enables the holder feature itself.

    The packages are the members of the root `Cargo.toml` (`[workspace].members`),
    wherever they live, not the `crates/*` and `apps/*` folders the marker scan reads.
    """
    root_manifest = root / "Cargo.toml"
    if not root_manifest.is_file():
        raise CheckError(f"{root_manifest} does not exist: the holder check reads [workspace].members")
    workspace = tomllib.loads(read(root_manifest)).get("workspace")
    if not isinstance(workspace, dict):
        raise CheckError(f"{root_manifest}: no [workspace] table")
    manifests = {}
    for manifest in workspace_member_manifests(root, workspace):
        data = tomllib.loads(read(manifest))
        name = data.get("package", {}).get("name")
        if not isinstance(name, str):
            raise CheckError(f"{manifest}: no package name")
        manifests[name] = data
    crypto = manifests.get(CRYPTO_PACKAGE)
    if crypto is None:
        return []
    workspace_dependencies = workspace.get("dependencies", {})
    findings = []
    if HOLDER_FEATURE not in crypto.get("features", {}):
        findings.append(f"`{CRYPTO_PACKAGE}` has no feature `{HOLDER_FEATURE}`: the Argon2 group holder "
                        "(PS-832) would exist in its own unit tests only")
    for package in sorted(manifests):
        if reaches_crypto(package, manifests, workspace_dependencies) and not enables_holder(
                manifests[package], workspace_dependencies):
            findings.append(f"`{package}` links `{CRYPTO_PACKAGE}` in its tests but does not enable its feature "
                            f"`{HOLDER_FEATURE}` in its own [dev-dependencies]: `cargo nextest run -p {package}` "
                            "would compile the Argon2 group holder (PS-832) out of its tests (ADR 0004 section 9)")
    return findings


def check(root: Path) -> list[str]:
    config = load_config(root)
    findings = config_findings(config)
    filters = group_filters(config)
    findings += reachability_findings(root, filters)
    for unit in discover(root):
        group = landing_group(unit, filters)
        wanted = expected_group(unit)
        if group != wanted:
            where = f"is in group `{group}`" if group else "is in no group"
            findings.append(f"{unit.label()} needs group `{wanted}` but {where}")
    findings += holder_findings(root)
    return findings


def main(argv: list[str]) -> int:
    list_only = "--list" in argv
    arguments = [argument for argument in argv if argument != "--list"]
    if len(arguments) > 1:
        print(__doc__.split("\n\n")[0], file=sys.stderr)
        return 2
    root = Path(arguments[0]) if arguments else Path(__file__).resolve().parents[2]
    try:
        if list_only:
            for unit in discover(root):
                print(f"{','.join(sorted(unit.needs))}\t{unit.label()}")
            return 0
        findings = check(root)
    except CheckError as error:
        print(f"nextest-groups-check: {error}", file=sys.stderr)
        return 1
    for finding in findings:
        print(f"nextest-groups-check: {finding}", file=sys.stderr)
    if findings:
        return 1
    print("nextest-groups-check: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
