# SPDX-License-Identifier: AGPL-3.0-only
"""The decision of one scope (C1 skip, C2 narrow) and the check of a narrow run (I5)."""

import os
import posixpath
import re
import tarfile

from mutants_carry.base import check_base, compare_fields, load_fields
from mutants_carry.closure import closure_folders, sort_changes
from mutants_carry.common import MANIFEST_NAME, Full, read_text, sha256_file
from mutants_carry.manifest import changed_paths, read_manifest
from mutants_carry.product import product_set
from mutants_carry.scope_tar import check_tar_content, extract_tar, list_lines, scan_scope

TEST_NAME = re.compile(r"^[A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*$")
IDENTIFIER = re.compile(r"^[A-Za-z0-9_-]+$")
PACKAGE_LIST = re.compile(r"^pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*$")


def test_module_terms(paths):
    """The nextest terms of changed test files: `binary(<name>)` under `tests/`, `test(/^<module>::/)` for a `src/` module file."""
    terms = set()
    for path in paths:
        parts = path.split("/")
        if len(parts) < 4 or not path.endswith(".rs"):
            continue  # a fixture or a document: the recorded killers read it, nothing to select
        if parts[2] == "tests" and IDENTIFIER.match(posixpath.splitext(parts[3])[0]):
            terms.add("binary(%s)" % posixpath.splitext(parts[3])[0])
        elif parts[2] == "src":
            module = [posixpath.splitext(part)[0] for part in parts[3:]]
            if module[-1] in ("mod", "lib", "main"):
                module = module[:-1]
            if module and all(re.match(r"^[A-Za-z0-9_]+$", part) for part in module):
                terms.add("test(/^%s::/)" % "::".join(module))
    return sorted(terms)


def narrow_filter(killers, modules, scope_filter, scope_packages):
    """`(killers|modules)&(<scope filter>)&(packages)`: never wider than the filter the card declared and its scope check proved (I5)."""
    if not scope_filter or scope_filter != scope_filter.strip() or "\n" in scope_filter:
        raise Full("I5: the scope filter is empty or not one line: the full scope runs")
    for name in killers:
        if not TEST_NAME.match(name):
            raise Full("I5: the recorded killer %r cannot be written as test(=name): the full scope runs" % name)
    terms = ["test(=%s)" % name for name in killers] + modules
    if not terms:
        raise Full("I5: the union of recorded killers and added test modules is empty: the full scope runs")
    return "(%s)&(%s)&(%s)" % ("|".join(terms), scope_filter, "|".join("package(%s)" % name for name in scope_packages))


def decide(args):
    """Return `(kind, detail)` for the scope: kind is FULL, SKIP, NARROW or NEED-UNITS; the narrow filter is written to `--filter-out`."""
    if args.kind != "scope":
        raise Full("I7: a hand row and an acceptance row never carry: they run in every final run")
    if not PACKAGE_LIST.match(args.pkgs) or not PACKAGE_LIST.match(args.testpkgs):
        raise Full("I1: pkgs and testpkgs are comma lists of pigeon-<dir>: the full scope runs")
    record = check_base(args.base_run, args.card, args.id)
    compare_fields(record, load_fields(args.fields))
    scope_packages = sorted(set(args.pkgs.split(",")) | set(args.testpkgs.split(",")))
    try:
        base_manifest = read_manifest(os.path.join(args.base_run, MANIFEST_NAME))
        final_manifest = read_manifest(args.final_manifest)
        normal, all_features = read_text(args.tree_normal), read_text(args.tree_all)
    except (OSError, ValueError) as error:
        raise Full("I1: a manifest or a cargo tree file is unreadable (%s): the full scope runs" % error) from error
    root = args.root.rstrip("/")
    folders = closure_folders(normal, all_features, root, scope_packages)
    member_folders = args.member_dirs.split()
    inside = sort_changes(changed_paths(base_manifest, final_manifest), folders, member_folders, scope_packages, args.always_on_packages.split(), root)
    with_folder = os.path.join(args.work, "tar-%s-%s" % (args.card, args.id))
    os.makedirs(with_folder, exist_ok=True)
    try:
        extract_tar(os.path.join(args.base_run, "%s-%s.tar" % (args.card, args.id)), with_folder, args.card)
    except (OSError, ValueError, tarfile.TarError) as error:
        raise Full("I2: the base tar cannot be unpacked (%s): the full scope runs" % error) from error
    killers, caught, _ = check_tar_content(with_folder, args.card, record)
    base_name = record["run"]
    if not inside:
        return "SKIP", "base %s kills %d rerun 0" % (base_name, caught)
    if not args.units:
        return "NEED-UNITS", "%d changed path(s) lie in the closure, for example %s" % (len(inside), inside[0])
    product = product_set(args.units, root, folders, args)
    for path in inside:
        if product.contains(path):
            raise Full("I6: %s is read by a non-test unit of the closure (product code): the full scope runs" % path)
    modules = test_module_terms(inside)
    with open(args.filter_out, "w", encoding="utf-8") as handle:
        handle.write(narrow_filter(killers, modules, args.scope_filter, scope_packages) + "\n")
    return "NARROW", "base %s union %d modules %s" % (base_name, len(killers), ",".join(modules) or "none")


def accept_narrow(args):
    """I5: the narrow run is accepted only when every row is a fresh verified kill or the same unviable row, and the list is the same."""
    record = check_base(args.base_run, args.card, args.id)
    folder = os.path.join(args.work, "tar-%s-%s" % (args.card, args.id))
    os.makedirs(folder, exist_ok=True)
    extract_tar(os.path.join(args.base_run, "%s-%s.tar" % (args.card, args.id)), folder, args.card)
    _, _, base_unviable, base_problems = scan_scope(os.path.join(folder, args.card, "mutants.out"))
    if base_problems:
        return "the base has rows that are no verified kill"
    if sha256_file(args.list) != record["list_sha256"]:
        return "I3: the mutant list of the narrow run differs from the base list"
    killers, caught, unviable, problems = scan_scope(args.out)
    if problems:
        return "I5: %s" % problems[0]
    if unviable != base_unviable:
        return "I5: the unviable rows differ from the base (a mutant is viable now, or no longer): the full scope runs"
    if caught + len(unviable) != len(list_lines(args.list)) or not killers:
        return "I5: the narrow outcomes do not cover the listed mutants, or no test failed"
    return None
