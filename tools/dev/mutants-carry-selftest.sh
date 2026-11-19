#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/mutants-carry.py, the decision that carries the mutant verdicts of an earlier green group
# run or re-kills with its recorded killers (card PS-1399; the killing tests cy01 to cy21 of the holder note SL-P1-PS1381).
# Run: bash tools/dev/mutants-carry-selftest.sh   (needs bash, git and python3)
#
# Each case builds a small workspace in a temporary folder (a git repository with its tree manifest), an earlier run folder with its
# record, ledger, summary and scope tar, and the cargo outputs the recipe would write (cargo tree twice, the cargo JSON units with
# their dep-info and build-script output). It then runs the script and compares its one-line answer with what the case demands.
# The fixtures are built here and not stored, as in mutants-evidence-selftest.sh.
# After the cases, each rule is broken in a copy of the script (a planted bug) and the case that guards it must turn red:
# a case that stays green under its planted bug proves nothing, and the run fails.
# The last part reads the live text of the justfile (the wiring): the recipe calls the decision, falls back to the full scope,
# and never builds a forbidden cargo-mutants flag.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)

work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/mutants-carry-selftest.XXXXXX")" && pwd -P)
completed=0
cleanup() {
    rm -rf "$work"
    if [[ $completed -ne 1 ]]; then
        echo "selftest FAIL: stopped before its last case" >&2
        exit 1
    fi
}
trap cleanup EXIT

failures=0
fail() {
    echo "selftest FAIL: $*" >&2
    failures=$((failures + 1))
}

# The unit tests live in Python (the fixtures are trees, tars and JSON); this file runs them against the real script and against
# each planted copy. `harness.py <folder with the script> <case>`: exit 0 the case holds, 1 it does not (a red case), 3 the case crashed.
cat >"$work/harness.py" <<'PY'
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

FOLDER, CASE = sys.argv[1], sys.argv[2]
SCRIPT = os.path.join(FOLDER, "mutants-carry.py")
CARD, SCOPE, PKGS, TESTPKGS = "PS-1", "ctl", "pigeon-core", "pigeon-sdk"
STAMP = "PS-1-20261119T100000Z"
MEMBERS = "crates/proto crates/core crates/sdk crates/node crates/cli crates/gen crates/support crates/feat"
KILLER_ONE, KILLER_TWO = "tests::kills_one", "tests::kills_two"
SCOPE_FILTER = "not test(=cross_namespace)"
COMPILING = "   Compiling pigeon-core v0.0.0 (/tmp/cargo-mutants-w.tmp/crates/core)"
LISTED = [
    "crates/core/src/inner.rs:3:5: replace one -> u8 with 0",
    "crates/core/src/inner.rs:7:5: replace two -> u8 with 1",
    "crates/core/src/inner.rs:9:5: replace three -> Vec<u8> with Default::default()",
]
BASE_FILES = {
    "Cargo.toml": "[workspace]\n",
    "Cargo.lock": "lock 1\n",
    "justfile": "default:\n",
    ".config/nextest.toml": "threads 8\n",
    "crates/core/Cargo.toml": "[package]\n",
    "crates/core/src/lib.rs": "mod inner;\n",
    "crates/core/src/inner.rs": "fn one() {}\n",
    "crates/core/src/inline.rs": "fn two() {}\n#[cfg(test)] mod t {}\n",
    "crates/core/src/inner_tests.rs": "#[test] fn a() {}\n",
    "crates/core/data/words.txt": "one\n",
    "crates/core/tests/it.rs": "#[test] fn b() {}\n",
    "crates/core/tests/vectors/a.json": "{}\n",
    "crates/core/examples/demo.rs": "fn main() {}\n",
    "crates/core/src/bin/tool.rs": "fn main() {}\n",
    "crates/core/README.md": "core\n",
    "crates/proto/Cargo.toml": "[package]\n",
    "crates/proto/build.rs": "fn main() {}\n",
    "crates/proto/proto/mailbox.proto": "message A {}\n",
    "crates/proto/src/lib.rs": "pub fn p() {}\n",
    "crates/gen/Cargo.toml": "[package]\n",
    "crates/gen/build.rs": "fn main() {}\n",
    "crates/gen/src/lib.rs": "pub fn g() {}\n",
    "crates/gen/tests/g.rs": "#[test] fn g() {}\n",
    "crates/support/Cargo.toml": "[package]\n",
    "crates/support/src/lib.rs": "pub fn s() {}\n",
    "crates/feat/Cargo.toml": "[package]\n",
    "crates/feat/src/lib.rs": "pub fn f() {}\n",
    "crates/sdk/Cargo.toml": "[package]\n",
    "crates/sdk/src/lib.rs": "pub fn k() {}\n",
    "crates/sdk/tests/node_wire.rs": "#[test] fn w() {}\n",
    "crates/node/Cargo.toml": "[package]\n",
    "crates/node/src/main.rs": "fn main() {}\n",
    "crates/node/src/reply.rs": "fn reply() {}\n",
    "crates/cli/src/main.rs": "fn main() {}\n",
    "vendor/yamux/Cargo.toml": "[package]\n",
    "vendor/yamux/src/lib.rs": "pub fn y() {}\n",
    "vendor/other/src/lib.rs": "pub fn o() {}\n",
    "docs/note.md": "a note\n",
    "docs/adr/vectors/v.json": "[1]\n",
    "tools/guards/keylint/suppression-sites.txt": "none\n",
    "tools/dev/x.sh": "echo\n",
    "e2e/run.sh": "echo\n",
}


GOOD = {"m1": ("CaughtMutant", [COMPILING, "        FAIL [   0.1s] (  1/9) pigeon-core " + KILLER_ONE]),
        "m2": ("CaughtMutant", [COMPILING, "        FAIL [   0.1s] (  2/9) pigeon-core " + KILLER_TWO]),
        "m3": ("Unviable", [COMPILING, "error[E0308]: mismatched types"])}


class Failed(AssertionError):
    pass


def check(condition, message):
    if not condition:
        raise Failed(message)


def run(*arguments, text=True):
    return subprocess.run(["python3", "-I", SCRIPT, *arguments], capture_output=True, text=text, check=False)


class World:
    """One scenario: a base tree and run, a final tree, and the cargo outputs of the final run."""

    def __init__(self, rows=None, listed=None, base_edit=None, always_on=""):
        self.tmp = tempfile.mkdtemp(prefix="cy-")
        self.rows = rows if rows is not None else GOOD
        self.listed = listed if listed is not None else LISTED
        self.always_on = always_on
        self.base_tree = self.tree("base", {})
        self.base_manifest = self.manifest(self.base_tree)
        self.base_run = self.make_run(base_edit or {})

    def tree(self, name, edits):
        files = dict(BASE_FILES)
        for path, text in edits.items():
            if text is None:
                files.pop(path, None)
            else:
                files[path] = text
        folder = os.path.join(self.tmp, name)
        for path, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(folder, path)), exist_ok=True)
            with open(os.path.join(folder, path), "w", encoding="utf-8") as handle:
                handle.write(text)
        subprocess.run(["git", "-C", folder, "init", "-q"], check=True)
        return folder

    def manifest(self, folder):
        out = os.path.join(folder, "..", os.path.basename(folder) + ".manifest")
        done = run("manifest", folder, out)
        check(done.returncode == 0 and len(done.stdout.strip()) == 64, "manifest failed: " + done.stderr)
        return out, done.stdout.strip()

    def scope_out(self, root_dir, rows, listed, extra_files=None):
        """A `<card>/mutants.out` folder, `<card>.list` and `<card>.diff` under root_dir; returns the list file path."""
        out = os.path.join(root_dir, CARD, "mutants.out")
        os.makedirs(os.path.join(out, "log"))
        with open(os.path.join(out, "log", "baseline.log"), "w", encoding="utf-8") as handle:
            handle.write(COMPILING + "\n        PASS [   0.1s] pigeon-core tests::kills_one\n")
        outcomes = [{"scenario": "Baseline", "summary": "Success", "log_path": "log/baseline.log"}]
        names = {"CaughtMutant": [], "Unviable": [], "MissedMutant": [], "Timeout": []}
        for index, (key, (summary, lines)) in enumerate(sorted(rows.items())):
            log = "log/%s.log" % key
            with open(os.path.join(out, log), "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
            name = listed[index] if index < len(listed) else key
            outcomes.append({"scenario": {"Mutant": {"name": name}}, "summary": summary, "log_path": log})
            names[summary].append(name)
        with open(os.path.join(out, "outcomes.json"), "w", encoding="utf-8") as handle:
            json.dump({"outcomes": outcomes}, handle)
        for summary, file in (("CaughtMutant", "caught.txt"), ("Unviable", "unviable.txt"), ("MissedMutant", "missed.txt"), ("Timeout", "timeout.txt")):
            with open(os.path.join(out, file), "w", encoding="utf-8") as handle:
                handle.write("".join(name + "\n" for name in names[summary]))
        list_path = os.path.join(root_dir, CARD + ".list")
        with open(list_path, "w", encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in listed))
        with open(os.path.join(root_dir, CARD + ".diff"), "w", encoding="utf-8") as handle:
            handle.write("diff\n")
        return list_path

    def fields(self, **changes):
        values = {"card": CARD, "id": SCOPE, "row_sha256": "a" * 64, "pigeon_base": "b" * 40, "diff_sha256": "c" * 64,
                  "list_sha256": hashlib.sha256("".join(line + "\n" for line in self.listed).encode()).hexdigest(),
                  "cargo_mutants": "cargo-mutants 27.1.0", "nextest": "cargo-nextest 0.9.149", "rustc": "rustc 1.99.1",
                  "mutants_jobs": "1", "nextest_test_threads": "default", "fail_fast": "on"}
        values.update(changes)
        return values

    def make_run(self, edit):
        run_dir = os.path.join(self.tmp, "runs", STAMP)
        os.makedirs(run_dir)
        manifest_path, manifest_sha = self.base_manifest
        shutil.copy(manifest_path, os.path.join(run_dir, "tree-manifest.txt"))
        scope_dir = os.path.join(self.tmp, "scope-base")
        os.makedirs(scope_dir)
        self.scope_out(scope_dir, self.rows, self.listed)
        tar_path = os.path.join(run_dir, "%s-%s.tar" % (CARD, SCOPE))
        with tarfile.open(tar_path, "w") as archive:
            for name in (CARD, CARD + ".list", CARD + ".diff"):
                archive.add(os.path.join(scope_dir, name), arcname=name)
        self.base_fields = self.fields(**edit.get("fields", {}))
        fields_path = os.path.join(self.tmp, "base-fields.json")
        with open(fields_path, "w", encoding="utf-8") as handle:
            json.dump(self.base_fields, handle)
        record_path = os.path.join(run_dir, "carry-%s-%s.json" % (CARD, SCOPE))
        done = run("record", "--fields", fields_path, "--run", STAMP, "--mode", "full", "--manifest-sha256", manifest_sha, "--tar", tar_path, "--out", record_path)
        check(done.returncode == 0, "record failed: " + done.stderr)
        digest = "0" * 64
        ledger = ["gate\tpreflight\t0\t0", "gate\tcard-review\t0\t9", "mutant\tsweep-%s-%s\t0\t1" % (CARD, SCOPE),
                  "mutant\tdiff-%s-%s\t0\t1" % (CARD, SCOPE), "mutant\tmutants-%s-%s\t0\t5" % (CARD, SCOPE),
                  "mutant\ttar-%s-%s\t0\t1" % (CARD, SCOPE), "end\tclosing-sweep\t0\t1"]
        summary = ["group-run: %s; run directory /runs/%s" % (CARD, STAMP), "tree hash at start: " + digest,
                   "tree manifest sha256: " + manifest_sha, "tree hash at end:   " + digest, "group-run: GREEN"]
        edit.get("ledger", lambda lines: lines)(ledger)
        edit.get("summary", lambda lines: lines)(summary)
        with open(os.path.join(run_dir, "ledger.tsv"), "w", encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in ledger))
        with open(os.path.join(run_dir, "summary.txt"), "w", encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in summary))
        for name in edit.get("remove", []):
            os.remove(os.path.join(run_dir, name))
        return run_dir

    # --- the cargo outputs of the final run -----------------------------------------------------------------------------

    def cargo_tree(self, final, with_feat):
        lines = []
        for name, path in (("pigeon-core", "crates/core"), ("pigeon-proto", "crates/proto"), ("pigeon-gen", "crates/gen"),
                           ("pigeon-support", "crates/support"), ("pigeon-sdk", "crates/sdk"), ("yamux", "vendor/yamux")):
            lines.append("%s v0.0.0 (%s/%s)" % (name, final, path))
        lines += ["pigeon-proto v0.0.0 (%s/crates/proto) (*)" % final, "serde v1.0.0", "serde v1.0.0 (*)"]
        if with_feat:
            lines.append("pigeon-feat v0.0.0 (%s/crates/feat)" % final)
        return "\n".join(lines) + "\n"

    def units(self, final, core_deps=None, core_env=("CARGO", "CARGO_MANIFEST_DIR", "CARGO_PKG_VERSION"), omit_d=False,
              proto_rerun=True, gen_rerun=False, no_filenames=False):
        target = os.path.join(self.tmp, "target", "debug")
        os.makedirs(os.path.join(target, "deps"), exist_ok=True)
        messages, counter = [], [0]

        def library(name, folder, dependencies, env=()):
            counter[0] += 1
            tag = "%016x" % counter[0]
            artifact = {"reason": "compiler-artifact", "package_id": "path+file://%s/%s#%s@0.0.0" % (final, folder, name),
                        "target": {"kind": ["lib"], "name": name}, "profile": {"test": False},
                        "filenames": [] if no_filenames else ["%s/deps/lib%s-%s.rlib" % (target, name.replace("-", "_"), tag)]}
            messages.append(artifact)
            if not omit_d:
                body = "%s/deps/%s-%s.d: %s\n\n" % (target, name.replace("-", "_"), tag, " ".join(dependencies))
                body += "".join("%s:\n" % item for item in dependencies) + "".join("# env-dep:%s=x\n" % item for item in env)
                with open("%s/deps/%s-%s.d" % (target, name.replace("-", "_"), tag), "w", encoding="utf-8") as handle:
                    handle.write(body)

        core = core_deps if core_deps is not None else ["crates/core/src/lib.rs", "crates/core/src/inner.rs", "crates/core/src/inline.rs", "crates/core/data/words.txt"]
        library("pigeon-core", "crates/core", core, core_env)
        library("pigeon-proto", "crates/proto", ["crates/proto/src/lib.rs", "/cargo/registry/src/x/lib.rs"])
        library("pigeon-gen", "crates/gen", ["crates/gen/src/lib.rs"])
        library("pigeon-support", "crates/support", ["crates/support/src/lib.rs"])
        library("pigeon-sdk", "crates/sdk", ["crates/sdk/src/lib.rs"])
        library("yamux", "vendor/yamux", ["vendor/yamux/src/lib.rs"])
        messages.append({"reason": "compiler-artifact", "package_id": "path+file://%s/crates/core#pigeon-core@0.0.0" % final,
                         "target": {"kind": ["lib"], "name": "pigeon-core"}, "profile": {"test": True},
                         "filenames": ["%s/deps/pigeon_core-test" % target]})
        messages.append({"reason": "compiler-artifact", "package_id": "path+file://%s/crates/core#pigeon-core@0.0.0" % final,
                         "target": {"kind": ["example"], "name": "demo"}, "profile": {"test": False},
                         "filenames": ["%s/examples/demo" % target]})
        for name, folder, rerun in (("pigeon-proto", "crates/proto", proto_rerun), ("pigeon-gen", "crates/gen", gen_rerun)):
            build = "%s/build/%s-aa11" % (target, name)
            executed = "%s/build/%s-bb22" % (target, name)
            os.makedirs(build, exist_ok=True)
            os.makedirs(executed + "/out", exist_ok=True)
            with open("%s/build_script_build-aa11.d" % build, "w", encoding="utf-8") as handle:
                handle.write("%s/build_script_build-aa11.d: %s/build.rs\n" % (build, folder))
            messages.append({"reason": "compiler-artifact", "package_id": "path+file://%s/%s#%s@0.0.0" % (final, folder, name),
                             "target": {"kind": ["custom-build"], "name": "build-script-build"}, "profile": {"test": False},
                             "filenames": [build + "/build-script-build"]})
            with open(executed + "/output", "w", encoding="utf-8") as handle:
                handle.write(("cargo:rerun-if-changed=proto/mailbox.proto\n" if name == "pigeon-proto" else "cargo:rerun-if-changed=build.rs\n") if rerun else "cargo:rustc-cfg=x\n")
            messages.append({"reason": "build-script-executed", "package_id": "path+file://%s/%s#%s@0.0.0" % (final, folder, name),
                             "out_dir": executed + "/out"})
        path = os.path.join(self.tmp, "units.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("".join(json.dumps(message) + "\n" for message in messages))
        return path

    def decide(self, final_edits, units=False, kind="scope", fields=None, tree_normal=None, tree_all=None, always_on=None, testpkgs=TESTPKGS, scope_filter=SCOPE_FILTER, **unit_options):
        final = self.tree("final", final_edits)
        manifest_path, _ = self.manifest(final)
        fields_path = os.path.join(self.tmp, "final-fields.json")
        with open(fields_path, "w", encoding="utf-8") as handle:
            json.dump(fields if fields is not None else self.base_fields, handle)
        normal = os.path.join(self.tmp, "tree-normal.txt")
        every = os.path.join(self.tmp, "tree-all.txt")
        with open(normal, "w", encoding="utf-8") as handle:
            handle.write(tree_normal if tree_normal is not None else self.cargo_tree(final, False))
        with open(every, "w", encoding="utf-8") as handle:
            handle.write(tree_all if tree_all is not None else self.cargo_tree(final, True))
        self.filter_path = os.path.join(self.tmp, "narrow-filter.txt")
        arguments = ["decide", "--card", CARD, "--id", SCOPE, "--base-run", self.base_run, "--work", os.path.join(self.tmp, "work"),
                     "--kind", kind, "--fields", fields_path, "--final-manifest", manifest_path, "--root", final,
                     "--tree-normal", normal, "--tree-all", every, "--pkgs", PKGS, "--testpkgs", testpkgs, "--member-dirs", MEMBERS,
                     "--always-on-packages", self.always_on if always_on is None else always_on, "--scope-filter", scope_filter, "--filter-out", self.filter_path,
                     "--cargo-home", "/cargo", "--target-dir", os.path.join(self.tmp, "target")]
        if units:
            arguments += ["--units", self.units(final, **unit_options)]
        done = run(*arguments)
        if done.returncode != 0:
            raise RuntimeError("decide exited %d: %s" % (done.returncode, done.stderr))
        line = done.stdout.strip()
        check(line.startswith("carry %s %s: " % (CARD, SCOPE)), "unexpected line: " + line)
        return line.split(": ", 1)[1]

    def narrow(self, rows, listed=None, fields_list=None):
        listed = listed if listed is not None else self.listed
        folder = os.path.join(self.tmp, "narrow")
        shutil.rmtree(folder, ignore_errors=True)
        os.makedirs(folder)
        list_path = self.scope_out(folder, rows, listed)
        done = run("accept-narrow", "--card", CARD, "--id", SCOPE, "--base-run", self.base_run, "--work", os.path.join(self.tmp, "work2"),
                   "--out", os.path.join(folder, CARD, "mutants.out"), "--list", list_path)
        return done.returncode, done.stdout.strip()

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def kind_of(answer):
    return answer.split(" ", 1)[0]


def expect(answer, kind, needle=""):
    check(kind_of(answer) == kind and needle in answer, "wanted %s %s, got: %s" % (kind, needle, answer))


def with_row(key, summary, lines):
    rows = dict(GOOD)
    rows[key] = (summary, lines)
    return rows


def case_control_an_unchanged_tree_skips_and_a_test_only_change_narrows():
    world = World()
    expect(world.decide({}), "SKIP", "base %s kills 2 rerun 0" % STAMP)
    answer = world.decide({"crates/core/src/inner_tests.rs": "#[test] fn a() { assert!(true); }\n", "crates/core/tests/it.rs": "#[test] fn b() { }\n"}, units=True)
    expect(answer, "NARROW", "union 2 modules binary(it),test(/^inner_tests::/)")
    check(open(world.filter_path, encoding="utf-8").read() == "(test(=tests::kills_one)|test(=tests::kills_two)|binary(it)|test(/^inner_tests::/))&(not test(=cross_namespace))&(package(pigeon-core)|package(pigeon-sdk))\n", "the narrow filter is wrong")


def cy01_a_changed_byte_in_a_dependency_member_runs_the_full_scope():
    for path in ("crates/proto/src/lib.rs", "vendor/yamux/src/lib.rs", "crates/sdk/src/lib.rs"):
        world = World()
        change = {path: "changed\n"}
        expect(world.decide(change), "NEED-UNITS")
        expect(world.decide(change, units=True), "FULL", "is read by a non-test unit")
        world.close()


def cy02_a_feature_only_dependency_change_runs_the_full_scope():
    world = World()
    change = {"crates/feat/src/lib.rs": "changed\n"}
    expect(world.decide(change), "NEED-UNITS")


def cy03_a_changed_function_outside_the_card_diff_inside_the_closure_runs_the_full_scope():
    world = World()
    expect(world.decide({"crates/core/src/inner.rs": "fn one() { 1; }\n"}, units=True), "FULL", "is read by a non-test unit")


def cy04_cargo_lock_nextest_config_a_build_shape_the_justfile_or_the_card_list_row_changed_runs_the_full_scope():
    for path in ("Cargo.lock", ".config/nextest.toml", "justfile", "Cargo.toml"):
        expect(World().decide({path: "changed\n"}), "FULL", "the full scope runs")
    for path in ("crates/core/Cargo.toml", "crates/node/Cargo.toml", "crates/proto/build.rs"):
        expect(World().decide({path: "changed\n"}), "FULL", "build shape")
    world = World()
    expect(world.decide({}, fields=dict(world.base_fields, row_sha256="d" * 64)), "FULL", "row_sha256 differs")


def cy05_a_test_input_outside_the_members_changed_runs_the_full_scope():
    for path in ("docs/adr/vectors/v.json", "tools/guards/keylint/suppression-sites.txt", "vendor/other/src/lib.rs", "tools/dev/x.sh", "e2e/run.sh"):
        expect(World().decide({path: "changed\n"}), "FULL", "neither in the cargo closure")
    expect(World(always_on="pigeon-sdk").decide({"docs/note.md": "changed\n"}), "FULL", "reads documents")
    expect(World().decide({"docs/note.md": "changed\n"}), "SKIP")


def cy06_a_stale_or_unrecorded_base_is_refused():
    def red_gate(lines):
        lines[1] = "gate\tcard-review\t1\t9"

    def skipped(lines):
        lines[1] = "gate\tcard-review\tSKIPPED\t0"

    def no_tar(lines):
        del lines[5]

    def not_finished(lines):
        lines[4] = "mutant\tmutants-%s-%s\t4\t5" % (CARD, SCOPE)

    def hash_differs(lines):
        lines[3] = "tree hash at end:   " + "1" * 64

    def manifest_line_differs(lines):
        lines[2] = "tree manifest sha256: " + "2" * 64

    def no_manifest_line(lines):
        del lines[2]

    variants = [({"remove": ["carry-%s-%s.json" % (CARD, SCOPE)]}, "base record"), ({"ledger": red_gate}, "gate card-review"), ({"ledger": skipped}, "SKIPPED"),
                ({"ledger": no_tar}, "no tar stage"), ({"ledger": not_finished}, "was not clean"), ({"summary": hash_differs}, "tree hash at the end"),
                ({"summary": manifest_line_differs}, "manifest sha256"), ({"summary": no_manifest_line}, "manifest sha256"),
                ({"remove": ["tree-manifest.txt"]}, "lacks a file")]
    for edit, needle in variants:
        world = World(base_edit=edit)
        expect(world.decide({}), "FULL", needle)
        world.close()
    world = World()
    with open(os.path.join(world.base_run, "%s-%s.tar" % (CARD, SCOPE)), "ab") as handle:
        handle.write(b"tampered")
    expect(world.decide({}), "FULL", "tar of the base differs")
    world = World()
    path = os.path.join(world.base_run, "carry-%s-%s.json" % (CARD, SCOPE))
    record = json.load(open(path, encoding="utf-8"))
    for key, value in (("card", "PS-2"), ("id", "other"), ("run", "PS-1-20261119T110000Z")):
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(dict(record, **{key: value}), handle)
        expect(world.decide({}), "FULL", "names another run")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(dict(record, manifest_sha256="3" * 64), handle)
    expect(world.decide({}), "FULL", "manifest sha256 of the base differs")


def cy07_only_log_verified_kills_are_carried():
    timeout = "     TIMEOUT [ 120.000s] pigeon-core tests::the_hang"
    fail = "        FAIL [   0.1s] (  1/9) pigeon-core " + KILLER_ONE
    abort = "     SIGABRT [   0.5s] pigeon-core tests::abort"
    for rows, needle in ((with_row("m1", "CaughtMutant", [COMPILING, timeout]), "no verified kill"),
                         (with_row("m1", "CaughtMutant", [COMPILING, fail, timeout]), "no verified kill"),
                         (with_row("m1", "CaughtMutant", [COMPILING, abort]), "no verified kill"),
                         (with_row("m1", "CaughtMutant", [fail]), "no verified kill"),
                         (with_row("m1", "CaughtMutant", [COMPILING, fail, "write: No space left on device"]), "no verified kill"),
                         (with_row("m1", "MissedMutant", [COMPILING, "        PASS [   0.1s] pigeon-core tests::x"]), "no verified kill"),
                         (with_row("m1", "Timeout", [COMPILING, timeout]), "no verified kill")):
        world = World(rows=rows)
        expect(world.decide({}), "FULL", needle)
        world.close()
    expect(World(rows={"m1": ("Unviable", [COMPILING, "error"]), "m2": ("Unviable", [COMPILING, "error"]), "m3": ("Unviable", [COMPILING, "error"])}).decide({}), "SKIP", "kills 0")


def cy08_a_moved_base_a_changed_diff_or_a_list_one_row_longer_runs_the_full_scope():
    world = World()
    base = world.base_fields
    longer = hashlib.sha256(("".join(line + "\n" for line in LISTED) + "extra\n").encode()).hexdigest()
    swapped = hashlib.sha256(("".join(line + "\n" for line in reversed(LISTED))).encode()).hexdigest()
    for changes, needle in (({"pigeon_base": "e" * 40}, "pigeon_base"), ({"diff_sha256": "f" * 64}, "diff_sha256"), ({"list_sha256": longer}, "list_sha256"), ({"list_sha256": swapped}, "list_sha256")):
        expect(world.decide({}, fields=dict(base, **changes)), "FULL", needle)
    stale = World(base_edit={"fields": {"list_sha256": "9" * 64}})
    expect(stale.decide({}), "FULL", "list in the base tar differs")


def cy09_a_changed_tool_version_thread_count_job_count_or_fail_fast_mode_runs_the_full_scope():
    world = World()
    for key, value in (("cargo_mutants", "cargo-mutants 27.2.0"), ("nextest", "cargo-nextest 0.9.150"), ("rustc", "rustc 1.99.2"), ("mutants_jobs", "2"),
                       ("nextest_test_threads", "16"), ("fail_fast", "off (named)")):
        expect(world.decide({}, fields=dict(world.base_fields, **{key: value})), "FULL", key)


def cy10_hand_and_accept_rows_never_carry():
    world = World()
    for kind in ("hand", "accept"):
        expect(world.decide({}, kind=kind), "FULL", "never carry")


def cy11_a_test_only_change_narrows_to_recorded_killers_plus_added_modules():
    world = World()
    expect(world.decide({"crates/core/src/inner_tests.rs": "changed\n"}, units=True), "NARROW", "modules test(/^inner_tests::/)")
    filter_text = open(world.filter_path, encoding="utf-8").read()
    check("test(=tests::kills_one)" in filter_text, "the recorded killers are not in the filter")
    check(filter_text.endswith("&(not test(=cross_namespace))&(package(pigeon-core)|package(pigeon-sdk))\n"), "the scope filter and the package set are not in the filter: " + filter_text)
    expect(World().decide({"crates/core/src/inner_tests.rs": "changed\n"}, units=True, scope_filter=""), "FULL", "I5")
    expect(world.decide({"crates/core/tests/vectors/a.json": "[]\n"}, units=True), "NARROW", "modules none")
    expect(World().decide({"crates/core/README.md": "x\n"}, units=True), "NARROW")


def cy12_a_missed_timeout_or_newly_viable_mutant_on_the_narrow_path_runs_the_full_scope():
    world = World()
    status, text = world.narrow(GOOD)
    check(status == 0 and text == "accept", "the clean narrow run is rejected: " + text)
    for rows in (with_row("m1", "MissedMutant", [COMPILING, "        PASS [   0.1s] pigeon-core tests::x"]),
                 with_row("m1", "Timeout", [COMPILING, "     TIMEOUT [ 120.000s] pigeon-core tests::x"]),
                 with_row("m3", "CaughtMutant", [COMPILING, "        FAIL [   0.1s] pigeon-core tests::new_one"]),
                 with_row("m1", "Unviable", [COMPILING, "error"]),
                 with_row("m1", "CaughtMutant", [COMPILING, "        PASS [   0.1s] pigeon-core tests::x"])):
        status, text = world.narrow(rows)
        check(status == 1 and text.startswith("reject "), "a bad narrow run is accepted: " + text)
    status, text = world.narrow(GOOD, listed=LISTED + ["crates/core/src/inner.rs:11:5: replace four -> u8 with 0"])
    check(status == 1 and "list" in text or "cover" in text, "a list one row longer is accepted: " + text)
    status, text = world.narrow(GOOD, listed=LISTED[:2] + ["crates/core/src/inner.rs:9:5: replace three -> Vec<u8> with vec![]"])
    check(status == 1 and "differs from the base list" in text, "a list of the same count with another row is accepted: " + text)


def cy13_a_zero_test_union_or_a_failing_narrow_baseline_runs_the_full_scope():
    rows = {"m1": ("Unviable", [COMPILING, "error"]), "m2": ("Unviable", [COMPILING, "error"]), "m3": ("Unviable", [COMPILING, "error"])}
    world = World(rows=rows)
    expect(world.decide({"crates/core/tests/vectors/a.json": "[]\n"}, units=True), "FULL", "union")
    expect(world.decide({"crates/core/tests/it.rs": "changed\n"}, units=True), "NARROW", "modules binary(it)")


def cy14_a_file_in_the_dep_info_of_a_non_test_unit_is_product():
    for path in ("crates/core/src/inline.rs", "crates/core/data/words.txt", "crates/proto/proto/mailbox.proto", "crates/support/src/lib.rs"):
        expect(World().decide({path: "changed\n"}, units=True), "FULL", "is read by a non-test unit")


def cy15_missing_unreadable_or_stale_dep_info_makes_every_file_product():
    expect(World().decide({"crates/core/src/inner_tests.rs": "x\n"}, units=True, omit_d=True), "FULL", "dep-info")
    expect(World().decide({"crates/core/src/inner_tests.rs": "x\n"}, units=True, no_filenames=True), "FULL", "no dep-info path")
    world = World()
    decoy = os.path.join(world.tmp, "target", "debug", "deps")
    os.makedirs(decoy, exist_ok=True)
    with open(os.path.join(decoy, "pigeon_core-deadbeef.d"), "w", encoding="utf-8") as handle:
        handle.write("x.d: crates/core/src/inner_tests.rs\n")
    expect(world.decide({"crates/core/src/inner_tests.rs": "x\n"}, units=True), "NARROW")
    broken = World()
    expect(broken.decide({"crates/core/src/inner_tests.rs": "x\n"}, units=True, core_deps=["crates/core/src/lib.rs", "/etc/passwd"]), "FULL", "outside the workspace")


def cy16_no_forbidden_cargo_mutants_flag_is_ever_built():
    flag = re.compile(r"(?<![\w-])--(iterate|re|exclude|exclude-re|file|in-place|timeout|baseline=skip)(?![\w-])|--baseline skip")
    lines = open(os.environ["JUSTFILE_UNDER_TEST"], encoding="utf-8").read().split("\n")
    start = next(index for index, line in enumerate(lines) if re.match(r"^mutants card pkgs testpkgs filter.*:$", line))
    body = []
    for line in lines[start + 1:]:
        if line and not line[0].isspace():
            break
        body.append(line)
    check(len(body) > 20, "the mutants recipe was not found")
    for line in body:
        check(line.strip().startswith("#") or not flag.search(line), "the mutants recipe builds a forbidden cargo-mutants flag: " + line.strip()[:100])


def cy17_a_changed_member_outside_the_closure_read_by_a_testpkgs_test_runs_the_full_scope():
    expect(World(always_on="pigeon-sdk pigeon-proto").decide({"crates/node/src/reply.rs": "changed\n"}), "FULL", "reads documents or other members")
    expect(World(always_on="pigeon-core").decide({"crates/cli/src/main.rs": "changed\n"}), "FULL", "reads documents or other members")
    expect(World(always_on="pigeon-cli").decide({"crates/node/src/reply.rs": "changed\n"}), "SKIP")
    expect(World().decide({"crates/node/src/reply.rs": "changed\n"}), "SKIP")


def cy18_an_unnormalized_dep_info_path_is_resolved_before_the_compare():
    deps = ["crates/core/src/lib.rs", "crates/core/src/../data/words.txt", "crates/core/src/inner.rs"]
    expect(World().decide({"crates/core/data/words.txt": "changed\n"}, units=True, core_deps=deps), "FULL", "is read by a non-test unit")
    expect(World().decide({"crates/core/src/inner_tests.rs": "x\n"}, units=True, core_deps=deps + ["crates/core/../../../etc/x"]), "FULL", "outside the workspace")


def cy19_a_rerun_if_changed_input_or_a_build_script_without_one_is_product():
    expect(World().decide({"crates/proto/proto/mailbox.proto": "message B {}\n"}, units=True), "FULL", "is read by a non-test unit")
    expect(World().decide({"crates/gen/tests/g.rs": "changed\n"}, units=True), "FULL", "is read by a non-test unit")
    expect(World().decide({"crates/gen/tests/g.rs": "changed\n"}, units=True, gen_rerun=True), "NARROW")


def cy20_an_example_or_bin_source_is_product():
    for path in ("crates/core/examples/demo.rs", "crates/core/src/bin/tool.rs", "crates/core/src/main.rs"):
        expect(World().decide({path: "changed\n"}, units=True), "FULL", "is read by a non-test unit")


def cy21_an_unknown_env_dep_var_runs_the_full_scope():
    change = {"crates/core/src/inner_tests.rs": "x\n"}
    expect(World().decide(change, units=True, core_env=("CARGO", "HOME")), "FULL", "environment variable HOME")
    expect(World().decide(change, units=True, core_env=("OUT_DIR", "CARGO_PKG_NAME")), "NARROW")


def main():
    function = globals()[CASE]
    try:
        function()
    except Failed as failure:
        print("RED: %s" % failure, file=sys.stderr)
        return 1
    except Exception as crash:  # a crash is no red case: the planted bug must be seen by an assertion
        print("CRASH: %r" % (crash,), file=sys.stderr)
        return 3
    return 0


sys.exit(main())
PY

cases=(
    case_control_an_unchanged_tree_skips_and_a_test_only_change_narrows
    cy01_a_changed_byte_in_a_dependency_member_runs_the_full_scope
    cy02_a_feature_only_dependency_change_runs_the_full_scope
    cy03_a_changed_function_outside_the_card_diff_inside_the_closure_runs_the_full_scope
    cy04_cargo_lock_nextest_config_a_build_shape_the_justfile_or_the_card_list_row_changed_runs_the_full_scope
    cy05_a_test_input_outside_the_members_changed_runs_the_full_scope
    cy06_a_stale_or_unrecorded_base_is_refused
    cy07_only_log_verified_kills_are_carried
    cy08_a_moved_base_a_changed_diff_or_a_list_one_row_longer_runs_the_full_scope
    cy09_a_changed_tool_version_thread_count_job_count_or_fail_fast_mode_runs_the_full_scope
    cy10_hand_and_accept_rows_never_carry
    cy11_a_test_only_change_narrows_to_recorded_killers_plus_added_modules
    cy12_a_missed_timeout_or_newly_viable_mutant_on_the_narrow_path_runs_the_full_scope
    cy13_a_zero_test_union_or_a_failing_narrow_baseline_runs_the_full_scope
    cy14_a_file_in_the_dep_info_of_a_non_test_unit_is_product
    cy15_missing_unreadable_or_stale_dep_info_makes_every_file_product
    cy17_a_changed_member_outside_the_closure_read_by_a_testpkgs_test_runs_the_full_scope
    cy18_an_unnormalized_dep_info_path_is_resolved_before_the_compare
    cy19_a_rerun_if_changed_input_or_a_build_script_without_one_is_product
    cy20_an_example_or_bin_source_is_product
    cy21_an_unknown_env_dep_var_runs_the_full_scope
)

# run_case <folder with the script> <case>: status 0 the case holds, 1 it is red, anything else it crashed.
run_case() {
    local status=0
    JUSTFILE_UNDER_TEST=${JUSTFILE_UNDER_TEST:-$root/justfile} python3 -I "$work/harness.py" "$1" "$2" 2>"$work/case.err" || status=$?
    # A crash (status 3) is shown whole; a red case says why only on the real script (the caller prints it), never for a planted bug.
    [[ $status -ne 3 ]] || sed -n '1,8p' "$work/case.err" >&2
    return "$status"
}

# the real script: every case must hold
for case_name in "${cases[@]}"; do
    status=0
    run_case "$here" "$case_name" || status=$?
    [[ $status -eq 0 ]] || { sed -n '1,3p' "$work/case.err" >&2; fail "$case_name does not hold on the real script (status $status)"; }
done

# plant <name> <case> <old> <new>: the script and its package with one rule broken, in a folder of its own with its sibling files; the case must turn red (status 1).
plant() {
    local name=$1 case_name=$2 old=$3 new=$4 old2=${5:-} new2=${6:-} folder=$work/plant-$1 status=0
    mkdir -p "$folder"
    cp "$here/mutants-evidence.py" "$here/guards-select.sh" "$here/guards-select-keylint.sh" "$here/mutants-carry.py" "$folder/"
    cp -r "$here/guards-select" "$folder/guards-select"
    cp -r "$here/mutants_carry" "$folder/mutants_carry"
    if ! python3 -I - "$folder" "$old" "$new" "$old2" "$new2" <<'PY'
import glob
import os
import sys

folder = sys.argv[1]
files = [os.path.join(folder, "mutants-carry.py")] + sorted(glob.glob(os.path.join(folder, "mutants_carry", "*.py")))
texts = {path: open(path, encoding="utf-8").read() for path in files}
pairs = [(sys.argv[2], sys.argv[3])] + ([(sys.argv[4], sys.argv[5])] if sys.argv[4] else [])
for old, new in pairs:
    holders = [path for path in files if old in texts[path]]
    if sum(texts[path].count(old) for path in files) != 1:
        sys.exit("selftest: planted-bug anchor found %d times in the script and its package: %s" % (sum(texts[path].count(old) for path in files), old))
    texts[holders[0]] = texts[holders[0]].replace(old, new)
for path in files:
    open(path, "w", encoding="utf-8").write(texts[path])
PY
    then
        fail "planted bug $name: its anchor is not in the script or its package exactly once"
        return 0
    fi
    run_case "$folder" "$case_name" || status=$?
    [[ $status -eq 1 ]] || fail "planted bug $name: $case_name ended with status $status, not red (1)"
}

plant closure-is-the-scope-packages-only cy01_a_changed_byte_in_a_dependency_member_runs_the_full_scope \
    '        folders.update(packages)' '        folders.update({name: folder for name, folder in packages.items() if name in scope_packages})'
plant closure-reads-the-normal-tree-only cy02_a_feature_only_dependency_change_runs_the_full_scope \
    'for text, what in ((normal_text, "the cargo tree"), (all_features_text, "the cargo tree --all-features")):' 'for text, what in ((normal_text, "the cargo tree"),):'
plant a-closure-change-is-not-collected cy03_a_changed_function_outside_the_card_diff_inside_the_closure_runs_the_full_scope \
    '            inside.append(path)' '            pass'
plant the-build-shape-check-is-dropped cy04_cargo_lock_nextest_config_a_build_shape_the_justfile_or_the_card_list_row_changed_runs_the_full_scope \
    '        if shape:' '        if False:'
plant an-unknown-path-is-excused cy04_cargo_lock_nextest_config_a_build_shape_the_justfile_or_the_card_list_row_changed_runs_the_full_scope \
    '        else:
            raise Full("I1: %s is neither' '        elif False:
            raise Full("I1: %s is neither'
plant the-card-list-row-is-not-compared cy04_cargo_lock_nextest_config_a_build_shape_the_justfile_or_the_card_list_row_changed_runs_the_full_scope \
    '    for key in FIELD_KEYS:
        if record[key] != fields[key]:' '    for key in FIELD_KEYS[:2] + FIELD_KEYS[3:]:
        if record[key] != fields[key]:'
plant an-unknown-path-is-excused-vectors cy05_a_test_input_outside_the_members_changed_runs_the_full_scope \
    '        else:
            raise Full("I1: %s is neither' '        elif False:
            raise Full("I1: %s is neither'
plant documents-never-read-at-run-time cy05_a_test_input_outside_the_members_changed_runs_the_full_scope \
    '            if reads_documents:' '            if False:'
plant a-member-outside-the-closure-is-always-harmless cy17_a_changed_member_outside_the_closure_read_by_a_testpkgs_test_runs_the_full_scope \
    '            if reads_documents:' '            if False:'
plant the-end-hash-is-not-compared cy06_a_stale_or_unrecorded_base_is_refused \
    'if len(start) != 1 or start != end:' 'if len(start) != 1:'
plant the-manifest-sha-is-not-compared cy06_a_stale_or_unrecorded_base_is_refused \
    'if printed != [manifest_sha] or record["manifest_sha256"] != manifest_sha:' 'if False:'
plant the-tar-sha-is-not-compared cy06_a_stale_or_unrecorded_base_is_refused \
    'if record["tar_sha256"] != tar_sha:' 'if False:'
plant the-run-card-and-scope-are-not-compared cy06_a_stale_or_unrecorded_base_is_refused \
    'if record["run"] != os.path.basename(base_run.rstrip("/")) or record["card"] != card or record["id"] != scope_id:' 'if False:'
plant a-red-gate-is-no-problem cy06_a_stale_or_unrecorded_base_is_refused \
    '        if kind == "gate" and code != "0":' '        if False:'
plant a-skipped-stage-is-no-problem cy06_a_stale_or_unrecorded_base_is_refused \
    '        if code == "SKIPPED":' '        if False:'
plant an-unfinished-scope-is-a-base cy06_a_stale_or_unrecorded_base_is_refused \
    '        if stage.endswith("-" + key) and code != "0"' '        if False and code != "0"'
plant a-scope-without-tar-is-a-base cy06_a_stale_or_unrecorded_base_is_refused \
    '    if "tar-" + key not in stages:' '    if False:'
plant caught-txt-is-carried cy07_only_log_verified_kills_are_carried \
    '        if item["summary"] == EVIDENCE.CAUGHT and item["log_path"] not in unverified:' '        if item["summary"] == EVIDENCE.CAUGHT:'
plant a-missed-row-is-ignored cy07_only_log_verified_kills_are_carried \
    '            problems.append("%s is %s (a missed, timeout or unverified row)" % (name, item["summary"]))' '            pass'
plant a-disk-full-mark-is-ignored cy07_only_log_verified_kills_are_carried \
    '    if EVIDENCE.logs_with_disk_full(out):' '    if False:'
plant the-diff-and-base-are-not-compared cy08_a_moved_base_a_changed_diff_or_a_list_one_row_longer_runs_the_full_scope \
    '    for key in FIELD_KEYS:
        if record[key] != fields[key]:' '    for key in FIELD_KEYS[:1] + FIELD_KEYS[6:]:
        if record[key] != fields[key]:'
plant the-list-is-compared-by-count cy08_a_moved_base_a_changed_diff_or_a_list_one_row_longer_runs_the_full_scope \
    '    for key in FIELD_KEYS:
        if record[key] != fields[key]:' '    for key in FIELD_KEYS[:5] + FIELD_KEYS[6:]:
        if record[key] != fields[key]:'
plant the-tar-list-is-not-checked cy08_a_moved_base_a_changed_diff_or_a_list_one_row_longer_runs_the_full_scope \
    '    if sha256_file(list_path) != record["list_sha256"]:' '    if False:'
plant the-tool-fields-are-not-compared cy09_a_changed_tool_version_thread_count_job_count_or_fail_fast_mode_runs_the_full_scope \
    '    for key in FIELD_KEYS:
        if record[key] != fields[key]:' '    for key in FIELD_KEYS[:6]:
        if record[key] != fields[key]:'
plant a-hand-row-carries cy10_hand_and_accept_rows_never_carry \
    '    if args.kind != "scope":' '    if False:'
plant added-modules-are-dropped cy11_a_test_only_change_narrows_to_recorded_killers_plus_added_modules \
    '    modules = test_module_terms(inside)' '    modules = []'
plant the-package-set-is-dropped cy11_a_test_only_change_narrows_to_recorded_killers_plus_added_modules \
    '    return "(%s)&(%s)&(%s)" % ("|".join(terms), scope_filter, "|".join("package(%s)" % name for name in scope_packages))' '    return "(%s)&(%s)" % ("|".join(terms), scope_filter)'
plant scope-filter-dropped cy11_a_test_only_change_narrows_to_recorded_killers_plus_added_modules \
    '    return "(%s)&(%s)&(%s)" % ("|".join(terms), scope_filter, "|".join("package(%s)" % name for name in scope_packages))' '    return "(%s)&(%s)" % ("|".join(terms), "|".join("package(%s)" % name for name in scope_packages))'
plant an-empty-scope-filter-is-accepted cy11_a_test_only_change_narrows_to_recorded_killers_plus_added_modules \
    '    if not scope_filter or scope_filter != scope_filter.strip() or "\n" in scope_filter:' '    if False:'
plant a-missed-row-is-ignored-on-the-narrow-path cy12_a_missed_timeout_or_newly_viable_mutant_on_the_narrow_path_runs_the_full_scope \
    '            problems.append("%s is %s (a missed, timeout or unverified row)" % (name, item["summary"]))' '            pass' \
    '    if caught + len(unviable) != len(list_lines(args.list)) or not killers:' '    if not killers:'
plant the-unviable-set-is-not-compared cy12_a_missed_timeout_or_newly_viable_mutant_on_the_narrow_path_runs_the_full_scope \
    '    if unviable != base_unviable:' '    if False:'
plant the-narrow-list-is-not-compared cy12_a_missed_timeout_or_newly_viable_mutant_on_the_narrow_path_runs_the_full_scope \
    '    if sha256_file(args.list) != record["list_sha256"]:' '    if False:'
plant an-empty-union-is-run cy13_a_zero_test_union_or_a_failing_narrow_baseline_runs_the_full_scope \
    '    if not terms:' '    if False:'
plant product-is-classified-by-path cy14_a_file_in_the_dep_info_of_a_non_test_unit_is_product \
    '        if product.contains(path):' '        if "/src/" in path and not path.endswith("tests.rs"):'
plant an-unreadable-dep-info-is-skipped cy15_missing_unreadable_or_stale_dep_info_makes_every_file_product \
    '        raise Full("I6: the dep-info %s of a non-test unit is unreadable (%s), so every file is product: the full scope runs" % (d_path, error)) from error' '        return'
plant a-missing-dep-info-path-is-skipped cy15_missing_unreadable_or_stale_dep_info_makes_every_file_product \
    '        if d_path is None:
            raise Full("I6: a non-test unit of %s has no dep-info path, so every file is product: the full scope runs" % folder)' '        if d_path is None:
            continue'
plant a-path-outside-the-workspace-is-skipped cy15_missing_unreadable_or_stale_dep_info_makes_every_file_product \
    '            raise Full("I6b: the dep-info %s names %s, outside' '            continue
            raise Full("I6b: the dep-info %s names %s, outside'
plant dep-info-paths-are-not-normalized cy18_an_unnormalized_dep_info_path_is_resolved_before_the_compare \
    '        normal = posixpath.normpath(dependency if dependency.startswith("/") else posixpath.join(product.root, dependency))' '        normal = dependency if dependency.startswith("/") else posixpath.join(product.root, dependency)'
plant build-script-inputs-are-ignored cy19_a_rerun_if_changed_input_or_a_build_script_without_one_is_product \
    '            add_build_script_inputs(product, message)' '            pass'
plant a-build-script-without-a-rerun-line-is-test-code cy19_a_rerun_if_changed_input_or_a_build_script_without_one_is_product \
    '    if not reruns:
        product.whole_folders.add(folder)' '    if False:
        product.whole_folders.add(folder)'
plant example-and-bin-sources-are-test-code cy20_an_example_or_bin_source_is_product \
    '        self.prefixes = tuple(folder + "/" + part for folder in folders for part in ("examples/", "benches/", "src/bin/"))' '        self.prefixes = ()'
plant main-rs-is-test-code cy20_an_example_or_bin_source_is_product \
    '        self.exact = {folder + "/src/main.rs" for folder in folders}' '        self.exact = set()'
plant env-dep-lines-are-ignored cy21_an_unknown_env_dep_var_runs_the_full_scope \
    '        if not ALLOWED_ENV_DEP.match(variable):' '        if False:'

# --- the wiring: the live text of the recipe (never a comment line) ---------------------------------------------------
JUSTFILE_UNDER_TEST=${JUSTFILE_UNDER_TEST:-$root/justfile}
# shellcheck disable=SC2016 # the needles are the literal text of the recipe: nothing in them may expand here
wiring_needles=(
    'python3 -I tools/dev/mutants-carry.py decide --card'
    'python3 -I tools/dev/mutants-carry.py accept-narrow'
    'python3 -I tools/dev/mutants-carry.py manifest /w'
    'python3 -I tools/dev/mutants-carry.py record --fields'
    'cargo tree --locked --offline "${pkg_flags[@]}" -e normal,dev,build --target all --prefix none --format'
    'cargo tree --locked --offline "${pkg_flags[@]}" -e normal,dev,build --target all --all-features --prefix none --format'
    'cargo test --locked --offline "${pkg_flags[@]}" --no-run --message-format=json'
    'attempt "carry-diff-$key" -- "${just_cmd[@]}" mutants-diff'
    'if [[ $attempt_code -eq 0 ]]; then attempt "carry-list-$key"'
    '--kind scope --base-run'
    'if [[ $scope_how == full ]]; then run_stage mutant "mutants-$card-$id"'
    'if [[ $attempt_code -eq 0 ]]; then'
    '--scope-filter "$filter" --filter-out'
    'if [[ $rerun -eq 0 && $mutants_code == 0 && $last_code == 0 ]] && scope_fields'
    'if narrow_verdict=$(clean python3 -I tools/dev/mutants-carry.py accept-narrow'
    'if [[ ${carry_kind[$key]:-FULL} == SKIP && -z $mutants_blocked ]]; then carry_skip'
    'if [[ ${carry_kind[$key]:-FULL} == NARROW && $last_code == 0 && -z $mutants_blocked ]]; then'
    'SKIP | NARROW) carry_kind[$key]=${decision%% *} ;;'
)
# wiring_problems <justfile>: the needles that no live line holds (a comment never counts), and the ci-selftest line.
wiring_problems() {
    local live needle recipe_lines
    live=$(grep -vE '^[[:space:]]*(#|$)' "$1" || true)
    for needle in "${wiring_needles[@]}"; do
        grep -qF -- "$needle" <<<"$live" || echo "no live line holds: $needle"
    done
    recipe_lines=$(awk '$0 ~ "^ci-selftest:" { inside = 1; next } inside && /^[^ \t#]/ { inside = 0 } inside { print }' "$1")
    grep -qxF '    bash tools/dev/mutants-carry-selftest.sh' <<<"$recipe_lines" \
        || echo "the ci-selftest recipe does not run mutants-carry-selftest.sh"
}
problems=$(wiring_problems "$JUSTFILE_UNDER_TEST")
[[ -z $problems ]] || fail "wiring: $problems"
# Each needle is proved by a planted copy of the justfile that drops it (the needle becomes a comment): the wiring check must name it.
for needle in "${wiring_needles[@]}"; do
    python3 -I - "$JUSTFILE_UNDER_TEST" "$work/wiring.justfile" "$needle" <<'PY'
import sys

text = open(sys.argv[1], encoding="utf-8").read()
needle = sys.argv[3]
lines = [("    # " + line.strip() if needle in line and not line.strip().startswith("#") else line) for line in text.split("\n")]
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(lines))
PY
    [[ -n $(wiring_problems "$work/wiring.justfile") ]] || fail "a planted justfile without the line '$needle' passes the wiring check"
done
sed 's/^    bash tools\/dev\/mutants-carry-selftest.sh$//' "$JUSTFILE_UNDER_TEST" >"$work/wiring.justfile"
[[ -n $(wiring_problems "$work/wiring.justfile") ]] || fail "a planted justfile without the ci-selftest line passes the wiring check"
# cy16: no forbidden cargo-mutants flag is built, on the real justfile and on a planted one.
status=0; run_case "$here" cy16_no_forbidden_cargo_mutants_flag_is_ever_built || status=$?
[[ $status -eq 0 ]] || fail "cy16: the justfile builds a forbidden cargo-mutants flag"
python3 -I - "$JUSTFILE_UNDER_TEST" "$work/planted.justfile" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
header = re.search(r"^mutants card pkgs testpkgs filter.*:\n", text, re.M)
if not header:
    sys.exit("selftest: the mutants recipe header was not found")
open(sys.argv[2], "w", encoding="utf-8").write(text[: header.end()] + "    cargo_mutants mutants --iterate\n" + text[header.end():])
PY
status=0; JUSTFILE_UNDER_TEST=$work/planted.justfile run_case "$here" cy16_no_forbidden_cargo_mutants_flag_is_ever_built || status=$?
[[ $status -eq 1 ]] || fail "cy16: a planted --iterate in the recipe stayed green (status $status)"

if [[ $failures -ne 0 ]]; then
    echo "selftest: $failures failure(s)" >&2
    exit 1
fi
completed=1
echo "selftest: mutants-carry.py ok"
