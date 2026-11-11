#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the mutant generator (tools/dev/mutants-gen-lib.sh and
# tools/dev/mutants-gen.sh), with planted-bug controls.
#
#   bash tools/dev/mutants-gen-selftest.sh                 every case, then every planted bug
#   bash tools/dev/mutants-gen-selftest.sh --cases <dir> [--quiet] [case ...]
#                                                          the cases against the library in <dir>
#
# The library is tools/dev/mutants-gen-lib.sh plus its two Python files, mutants-gen-snapshot.py and
# mutants-gen-plan.py, which sit next to it (a library directory holds all of them).
#
# Each case builds a git fixture in a temp directory (a main repository, a card worktree on
# `card/PS-1` whose base commit is in `branch.card/PS-1.pigeonBase`, a committed change since the
# base, an uncommitted edit, an untracked file hidden by `.git/info/exclude`, an ignored file, a
# deleted tracked file) and a fake `./dev` that runs the real container script text of the library
# with a fake cargo-mutants and a fake cargo (`cargo metadata` of the fixture workspace). The fakes
# never run the real tools: they log their argv and their environment and print canned output, so the cases test the generator's own checks, not
# cargo-mutants. It is not a probe of cargo-mutants (SL-PROBE-998-992 did that; the real-tool run is
# an acceptance command, docs/dev.md, "Generated mutants").
#
# Canned output. The raw JSON of the probe run was not kept, only its key list, a per-mutant
# summary and one diff. So: the diff of the first mutant (`replace added -> bool with true`) is
# VERBATIM from the probe (scratch/SL-PROBE-998-992/g2-rewrite.sh and g-probes.log, m0); the key
# set (diff, file, function, genre, name, package, replacement, span), the `function_name` field
# and the three INFO lines are the probed facts; every other diff and entry value is DERIVED from
# those by changing a replacement text, a count or a path, and the sub-fields of `span` and
# `function` other than `function_name` are plain guesses that the generator never reads.
#
# Planted bugs (mutation control, `ci-crate-mutants.sh` pattern): the library is copied, one exact
# text of one of its three files is replaced (it must occur once, else the self-test exits 2), and the
# cases that guard that line must turn red. Plant M0 replaces a text by itself and must stay green.
# Exit: 0 all green and every planted bug caught; 1 a case is red or a planted bug survived;
# 2 the self-test itself is broken.
set -u

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# The plants: <name> <old text> <new text>, applied to a copy of the library.
# shellcheck disable=SC2016
PLANT_PY='
import os, sys
folder, name = sys.argv[1], sys.argv[2]
LIB, SNAP, PLAN = "mutants-gen-lib.sh", "mutants-gen-snapshot.py", "mutants-gen-plan.py"
P = {
 "M0 no-op copy": (LIB, "mg_say() {", "mg_say() {"),
 "--exclude-standard in the diff": (SNAP, "\"--exclude-per-directory=.gitignore\"", "\"--exclude-standard\""),
 "no-index exit ignored": (SNAP, "    refuse(4, \"git diff --no-index of %s failed", "    return b\"\"  # "),
 "ancestry check dropped": (LIB, "  mg_git merge-base --is-ancestor \"$_mg_cfg\" HEAD 2>\"$MG_WORK/git.err\" ||", "  true ||"),
 "--base compare dropped": (LIB, "  if [ -n \"$MG_BASE_ARG\" ] && [ \"$MG_BASE_ARG\" != \"$_mg_cfg\" ]; then", "  if false; then"),
 "expect check dropped": (PLAN, "        fail(25, \"EXPECT-MISSING\"", "        continue  # \"EXPECT-MISSING\""),
 "narrowing allowed at 60 mutants or fewer": (PLAN, "narrow = bool(scope) and total > LIMIT", "narrow = bool(scope)"),
 "--no-config dropped": (LIB, "\"$cm\" mutants --no-config --list", "\"$cm\" mutants --list"),
 "unknown JSON key accepted": (PLAN, "        if set(entry) != KEYS:", "        if not KEYS <= set(entry):"),
 "NO-MUTANTS mapped to a pass": (LIB, "MG_EX_NO_MUTANTS=117", "MG_EX_NO_MUTANTS=0"),
 "env -i dropped": (LIB, "  env -i PATH=/usr/local", "  env PATH=/usr/local"),
 "patch apply check dropped": (LIB, "    mg_git apply --check -- \"$_mg_staged\" 2>\"$MG_WORK/apply.err\" ||", "    true ||"),
 "patch header rule dropped": (PLAN, "    if len(lines) < 3 or lines[0] != \"--- \" + name or not lines[1].startswith(\"+++ \"):", "    if len(lines) < 3:"),
 "network not disabled": (LIB, "DEV_DOCKER_ARGS=\x27--network none\x27", "DEV_DOCKER_ARGS=\x27\x27"),
 "post-run tree compare dropped": (LIB, "  cmp -s \"$MG_WORK/snap1.txt\" \"$MG_WORK/snap2.txt\" ||", "  true ||"),
 "zero-mutant stderr unchecked": (PLAN, "        if text(err).strip() in INFO:", "        if True:"),
 "index tag check dropped": (SNAP, "    if entry and not entry.startswith(b\"H \"):", "    if False:"),
 "no-hunk check dropped": (SNAP, "    if not has_hunk(section) and not hunkless_is_fine(section):", "    if False:"),
 "git environment inherited (python)": (SNAP, "ENV = {\"PATH\": os.environ.get(\"PATH\", \"/usr/bin:/bin\"), \"LC_ALL\": \"C\",", "ENV = {**os.environ, \"LC_ALL\": \"C\","),
 "git environment inherited (shell)": (LIB, "  env -i PATH=\"$PATH\" LC_ALL=C GIT_CONFIG_NOSYSTEM=1", "  env PATH=\"$PATH\" LC_ALL=C GIT_CONFIG_NOSYSTEM=1"),
 "GIT_* refusal narrowed to GIT_CONFIG_*": (LIB, "  for _mg_var in $(compgen -v GIT_); do", "  for _mg_var in $(compgen -v GIT_CONFIG_); do"),
 "copy file set check dropped": (LIB, "if ! cmp -s \"$run/expect.list\" \"$run/have.list\"; then", "if false; then"),
 "copy byte check dropped": (LIB, "  elif ! cmp -s \"$src/$rel\" \"$run/src/$rel\"; then", "  elif false; then"),
 "workspace membership check dropped": (PLAN, "if unnamed:", "if False:"),
 "hand-patched path outside the carve-out accepted": (PLAN, "    if path not in outside:", "    if False:"),
 "nearest manifest rule dropped": (PLAN, "if owner_dir(path, manifests) not in members]", "if owner_dir(path, members) not in members]"),
 "null function rejected": (PLAN, "    if function is not None and (not isinstance(function, dict)", "    if (not isinstance(function, dict)"),
 "function check dropped for objects": (PLAN, "    if function is not None and (not isinstance(function, dict)", "    if function is not None and False and (not isinstance(function, dict)"),
 "null function selected by a scope function": (PLAN, "    return entry[\"function\"] is not None and entry[\"function\"][\"function_name\"] == value", "    return entry[\"function\"] is None or entry[\"function\"][\"function_name\"] == value"),
 "stale outputs kept": (LIB, "  mg_clear_outdir\n  mg_read_base", "  mg_read_base"),
}
filename, old, new = P[name]
path = os.path.join(folder, filename)
text = open(path).read()
if text.count(old) != 1:
    sys.stderr.write("plant %r: the text occurs %d times in %s, wanted once\n" % (name, text.count(old), filename))
    sys.exit(2)
open(path, "w").write(text.replace(old, new))
'

PLANTS=(
  "M0 no-op copy"
  "--exclude-standard in the diff"
  "no-index exit ignored"
  "ancestry check dropped"
  "--base compare dropped"
  "expect check dropped"
  "narrowing allowed at 60 mutants or fewer"
  "--no-config dropped"
  "unknown JSON key accepted"
  "NO-MUTANTS mapped to a pass"
  "env -i dropped"
  "patch apply check dropped"
  "patch header rule dropped"
  "network not disabled"
  "post-run tree compare dropped"
  "zero-mutant stderr unchecked"
  "index tag check dropped"
  "no-hunk check dropped"
  "git environment inherited (python)"
  "git environment inherited (shell)"
  "GIT_* refusal narrowed to GIT_CONFIG_*"
  "copy file set check dropped"
  "copy byte check dropped"
  "workspace membership check dropped"
  "hand-patched path outside the carve-out accepted"
  "nearest manifest rule dropped"
  "null function rejected"
  "function check dropped for objects"
  "null function selected by a scope function"
  "stale outputs kept"
)
# plant name -> the cases that guard it.
plant_cases() {
  case "$1" in
    "--exclude-standard in the diff") echo info_exclude_does_not_hide_a_new_file ;;
    "no-index exit ignored") echo no_index_failure_is_refused ;;
    "ancestry check dropped" | "--base compare dropped") echo base_refusals ;;
    "expect check dropped") echo scope_rule ;;
    "narrowing allowed at 60 mutants or fewer") echo scope_rule ;;
    "--no-config dropped" | "env -i dropped") echo cargo_mutants_argv_and_env_are_pinned ;;
    "unknown JSON key accepted") echo strict_json ;;
    "NO-MUTANTS mapped to a pass" | "zero-mutant stderr unchecked") echo zero_mutants ;;
    "patch apply check dropped") echo a_patch_git_refuses_is_refused ;;
    "patch header rule dropped") echo patch_header_rule ;;
    "network not disabled") echo the_container_call_is_networkless ;;
    "post-run tree compare dropped") echo tree_changed_during_the_run ;;
    "index tag check dropped") echo index_refused ;;
    "no-hunk check dropped") echo diff_refusals ;;
    "git environment inherited (python)" | "git environment inherited (shell)") echo git_environment_is_built ;;
    "GIT_* refusal narrowed to GIT_CONFIG_*") echo worktree_and_env_refusals ;;
    "copy file set check dropped" | "copy byte check dropped") echo copy_fidelity_is_checked ;;
    "workspace membership check dropped" | "hand-patched path outside the carve-out accepted" | "nearest manifest rule dropped") echo outside_workspace_is_refused ;;
    "null function rejected" | "null function selected by a scope function") echo null_function_entry ;;
    "function check dropped for objects") echo strict_json ;;
    "stale outputs kept") echo stale_patches_are_cleared ;;
    *) echo '' ;;
  esac
}

ALL_CASES=(
  generates_patches_and_records copy_holds_uncommitted_and_untracked_but_not_ignored
  info_exclude_does_not_hide_a_new_file cargo_mutants_argv_and_env_are_pinned
  the_container_call_is_networkless scope_flags_reach_cargo_mutants base_refusals worktree_and_env_refusals
  index_refused diff_refusals no_index_failure_is_refused strict_json zero_mutants scope_rule
  patch_header_rule a_patch_git_refuses_is_refused tree_changed_during_the_run disk_refusals
  usage_refusals an_empty_diff_starts_no_container git_environment_is_built copy_fidelity_is_checked
  outside_workspace_is_refused stale_patches_are_cleared null_function_entry
)

# --- the harness ------------------------------------------------------------------------------

QUIET=0
CASES_RUN=0
CASES_FAIL=0
CASE_BAD=0
CUR=''

note() { if [ "$QUIET" = 0 ]; then echo "$*"; fi; }
fail() {
  CASE_BAD=1
  if [ "$QUIET" = 0 ]; then
    echo "  FAIL [$CUR]: $*"
    if [ -f "${FX-/nonexistent}/run.out" ]; then tail -n 12 "$FX/run.out" | sed 's/^/    | /'; fi
  fi
}
expect_rc() { [ "$RC" = "$1" ] || fail "exit $RC, wanted $1"; }
expect_out() { grep -qF -- "$1" "$FX/run.out" || fail "the output lacks: $1"; }
expect_tree() { [ "$(th)" = "$H0" ] || fail "the tree differs from its state before the run"; }
expect_no_container() { if grep -q '^container' "$FKD/calls.log"; then fail "a container was started"; fi; }
count_patches() { find "$OUTD" -maxdepth 1 -name 'PS-1-gen-*.patch' | wc -l | tr -d ' '; }
expect_no_patch() { [ "$(count_patches)" = 0 ] || fail "a patch was written"; }

run_case() {
  CUR=$1
  CASE_BAD=0
  case "$1" in
    generates_patches_and_records) case_generates_patches_and_records ;;
    copy_holds_uncommitted_and_untracked_but_not_ignored) case_copy_holds_uncommitted_and_untracked_but_not_ignored ;;
    info_exclude_does_not_hide_a_new_file) case_info_exclude_does_not_hide_a_new_file ;;
    cargo_mutants_argv_and_env_are_pinned) case_cargo_mutants_argv_and_env_are_pinned ;;
    the_container_call_is_networkless) case_the_container_call_is_networkless ;;
    scope_flags_reach_cargo_mutants) case_scope_flags_reach_cargo_mutants ;;
    base_refusals) case_base_refusals ;;
    worktree_and_env_refusals) case_worktree_and_env_refusals ;;
    index_refused) case_index_refused ;;
    diff_refusals) case_diff_refusals ;;
    no_index_failure_is_refused) case_no_index_failure_is_refused ;;
    strict_json) case_strict_json ;;
    zero_mutants) case_zero_mutants ;;
    scope_rule) case_scope_rule ;;
    patch_header_rule) case_patch_header_rule ;;
    a_patch_git_refuses_is_refused) case_a_patch_git_refuses_is_refused ;;
    tree_changed_during_the_run) case_tree_changed_during_the_run ;;
    disk_refusals) case_disk_refusals ;;
    usage_refusals) case_usage_refusals ;;
    an_empty_diff_starts_no_container) case_an_empty_diff_starts_no_container ;;
    git_environment_is_built) case_git_environment_is_built ;;
    copy_fidelity_is_checked) case_copy_fidelity_is_checked ;;
    outside_workspace_is_refused) case_outside_workspace_is_refused ;;
    stale_patches_are_cleared) case_stale_patches_are_cleared ;;
    null_function_entry) case_null_function_entry ;;
    *) echo "unknown case: $1" >&2; exit 2 ;;
  esac
  if [ "$CASE_BAD" = 0 ]; then note "ok   $1"; else CASES_FAIL=$((CASES_FAIL + 1)); echo "FAIL $1"; fi
  CASES_RUN=$((CASES_RUN + 1))
}

# --- canned cargo-mutants output ---------------------------------------------------------------

# Python: a JSON list of cargo-mutants entries from specs `<kind>:<value>[~<mod>...]`.
#   lib:<replacement>   a mutant of `added` in pa/src/lib.rs (the first, `true`, has the verbatim diff)
#   fresh:<replacement> a mutant of `untracked_fn` in the untracked file pa/src/fresh.rs (derived)
#   many:<n>            n mutants of `added` (derived: the replacement is `x > <i>`)
# Mods change one entry: extra (an unknown key), nospan (a missing key), pkgint (a number where a
# string belongs), fnstr (`function` is a string), fnnull (`function` is null, a mutant outside any
# function, PS-1154), fnnoname (`function` is an object without `function_name`), fnempty (an empty
# `function_name`), hdr (the first header line names another file),
# nopluses (no +++ line), twofiles (a second file header after the hunk), truncated (a hunk cut
# short), extraline (a stray line after the hunk), ctx (the context does not match the tree).
# shellcheck disable=SC2016
MKJSON='
import json, sys
LIB_CONTEXT = " pub mod fresh;\n pub fn old(x: u32) -> u32 {\n     x + 1\n }\n pub fn added(x: u32) -> bool {\n"
def lib_diff(label, replacement):
    return ("--- pa/src/lib.rs\n+++ replace added -> bool with %s\n@@ -1,7 +1,7 @@\n" % label) + LIB_CONTEXT + \
           "-    x > 3 && x < 10\n+    %s /* ~ changed by cargo-mutants ~ */\n }\n" % replacement
def fresh_diff(replacement):
    return ("--- pa/src/fresh.rs\n+++ replace * with %s in untracked_fn\n@@ -1,3 +1,3 @@\n" % replacement) + \
           " pub fn untracked_fn(a: i64, b: i64) -> i64 {\n-    a * b\n+    a %s b /* ~ changed by cargo-mutants ~ */\n }\n" % replacement
def entry(file, function, genre, replacement, diff):
    return {"diff": diff, "file": file,
            "function": {"function_name": function, "return_type": "-> bool", "span": {"start": {"line": 5, "column": 1}, "end": {"line": 7, "column": 2}}},
            "genre": genre, "name": "%s:6:5: replace %s with %s" % (file, function, replacement),
            "package": "pa", "replacement": replacement,
            "span": {"start": {"line": 6, "column": 5}, "end": {"line": 6, "column": 20}}}
def apply_mod(item, mod):
    diff = item["diff"]
    if mod == "extra": item["extra"] = 1
    elif mod == "nospan": del item["span"]
    elif mod == "pkgint": item["package"] = 5
    elif mod == "fnstr": item["function"] = "added"
    elif mod == "fnnull": item["function"] = None
    elif mod == "fnnoname": item["function"] = {"return_type": "-> bool"}
    elif mod == "fnempty": item["function"]["function_name"] = ""
    elif mod == "hdr": item["diff"] = diff.replace("--- pa/src/lib.rs", "--- other/path.rs", 1)
    elif mod == "nopluses":
        lines = diff.split("\n"); lines[1] = "replace nothing"; item["diff"] = "\n".join(lines)
    elif mod == "twofiles":
        item["diff"] = diff + "--- a/pb/src/lib.rs\n+++ b/pb/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn other(x: u32) -> bool {\n-    x == 7\n+    x == 8\n }\n"
    elif mod == "truncated": item["diff"] = "".join(diff.splitlines(True)[:-2])
    elif mod == "extraline": item["diff"] = diff + "stray line\n"
    elif mod == "ctx": item["diff"] = diff.replace(" pub fn old(x: u32) -> u32 {", " pub fn old(y: u32) -> u32 {", 1)
    else: sys.exit("unknown mod " + mod)
out = []
for spec in sys.argv[1:]:
    head, *mods = spec.split("~")
    kind, _, value = head.partition(":")
    if kind == "many":
        for i in range(int(value)):
            replacement = "x > %d" % (i + 100)
            out.append(entry("pa/src/lib.rs", "added", "BinaryOperator", replacement, lib_diff(replacement, replacement)))
        continue
    if kind == "lib":
        item = entry("pa/src/lib.rs", "added", "FnValue", value, lib_diff(value, value))
    elif kind == "fresh":
        item = entry("pa/src/fresh.rs", "untracked_fn", "FnValue", value, fresh_diff(value))
    else:
        sys.exit("unknown kind " + kind)
    for mod in mods:
        apply_mod(item, mod)
    out.append(item)
print(json.dumps(out))
'

# --- the fakes --------------------------------------------------------------------------------

# The fake ./dev. `df -Pk /target` answers from $FKD/disk. `bash -c <script> mg ...` is the
# generation container: the call is logged (scratch directory, cache switch, extra docker arguments,
# arguments), the literal container paths are checked and translated to the fixture, and the real
# container script runs with the fake cargo-mutants. After the run it can edit the tree or leave a
# mutants.out folder, to play a tool that writes where it must not.
emit_fake_dev() {
  {
    printf '#!/usr/bin/env bash\nFKD=%q\nWT=%q\nOUTD=%q\nRUN=%q\nCM=%q\nCARGO=%q\n' "$FKD" "$WT" "$OUTD" "$RUN" "$BIN/cargo-mutants" "$BIN/cargo"
    cat <<'FAKE'
set -u
if [ "$*" = "df -Pk /target" ]; then
  echo "df" >>"$FKD/calls.log"
  avail=$(cat "$FKD/disk" 2>/dev/null || echo 104857600)
  printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 209715200 104857600 %s 50%% /target\n' "$avail"
  exit 0
fi
if [ "${1-}" != bash ] || [ "${2-}" != -c ]; then echo "fake dev: unknown call: $*" >&2; exit 99; fi
script=$3
shift 3
printf 'container scratch=%s sccache=%s dargs=%s args=%s\n' "${DEV_SCRATCH-}" "${DEV_SCCACHE-}" "${DEV_DOCKER_ARGS-}" "$*" >>"$FKD/calls.log"
if [ "$2" != /w ] || [ "$3" != /opt/cargo-mutants/bin/cargo-mutants ] || [ "$4" != /usr/local/cargo/bin/cargo ] || [ "$5" != /tmp/mutants-gen ]; then
  echo "fake dev: unexpected container arguments: $*" >&2
  exit 98
fi
bash -c "$script" mg "$WT" "$CM" "$CARGO" "$RUN" "$OUTD/${6#/scratch/}" "$OUTD/${7#/scratch/}" "${@:8}"
rc=$?
if [ -e "$FKD/edit-during-run" ]; then echo 'pub fn sneaky() {}' >>"$WT/pa/src/lib.rs"; fi
if [ -e "$FKD/litter" ]; then mkdir "$WT/mutants.out"; fi
exit "$rc"
FAKE
  } >"$1"
  chmod +x "$1"
}

# The fake cargo: answers `cargo metadata` for the fixture workspace (members pa and pb, under the
# container's run directory /tmp/mutants-gen), logs its argv and its environment, and takes the
# answer from $RUN/canned/meta.{out,err,rc} when one exists.
emit_fake_cargo() {
  cat >"$1" <<'FAKE'
#!/bin/sh
manifest=
prev=
for arg in "$@"; do
  if [ "$prev" = --manifest-path ]; then manifest=$arg; fi
  prev=$arg
done
run=$(dirname "$(dirname "$manifest")")
{
  echo "call: $*"
  echo "env: $(env | sort | tr '\n' ' ')"
} >>"$run/cargo-calls.log"
if [ -f "$run/canned/meta.err" ]; then cat "$run/canned/meta.err" >&2; fi
if [ -f "$run/canned/meta.out" ]; then cat "$run/canned/meta.out"; fi
if [ -f "$run/canned/meta.rc" ]; then exit "$(cat "$run/canned/meta.rc")"; fi
if [ -f "$run/canned/meta.out" ]; then exit 0; fi
# The paths a real cargo prints are the container's own (/tmp/mutants-gen), not the fixture's.
src=/tmp/mutants-gen/src
printf '{"packages":[{"id":"pa 0.1.0 (path+file://%s/pa)","manifest_path":"%s/pa/Cargo.toml"},{"id":"pb 0.1.0 (path+file://%s/pb)","manifest_path":"%s/pb/Cargo.toml"}],"workspace_members":["pa 0.1.0 (path+file://%s/pa)","pb 0.1.0 (path+file://%s/pb)"],"workspace_root":"%s"}\n' "$src" "$src" "$src" "$src" "$src" "$src" "$src"
exit 0
FAKE
  chmod +x "$1"
}

# The fake cargo-mutants: logs argv and the sorted environment (names and values), and answers from
# $RUN/canned/<call number>.{out,err,rc}. A missing file is empty (rc 0).
emit_fake_cargo_mutants() {
  cat >"$1" <<'FAKE'
#!/bin/sh
dir=
prev=
for arg in "$@"; do
  if [ "$prev" = --dir ]; then dir=$arg; fi
  prev=$arg
done
run=$(dirname "$dir")
n=$(cat "$run/fk-n" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" >"$run/fk-n"
{
  echo "call $n: $*"
  echo "env $n: $(env | sort | tr '\n' ' ')"
} >>"$run/cm-calls.log"
if [ -f "$run/canned/$n.err" ]; then cat "$run/canned/$n.err" >&2; fi
if [ -f "$run/canned/$n.out" ]; then cat "$run/canned/$n.out"; fi
if [ -f "$run/canned/$n.rc" ]; then exit "$(cat "$run/canned/$n.rc")"; fi
exit 0
FAKE
  chmod +x "$1"
}

# A git in front of the real one, for the cases that need git to fail or to say something it never
# says by itself. Each switch is a file in $FKD; without one it is the real git.
emit_git_shim() {
  {
    printf '#!/usr/bin/env bash\nREAL=%q\nFKD=%q\n' "$(command -v git)" "$FKD"
    cat <<'FAKE'
args=" $* "
# A call of the generator itself carries GIT_CONFIG_NOSYSTEM (its built environment): log the names
# and HOME, so a case can prove nothing of the caller's environment reached git.
if [ "${GIT_CONFIG_NOSYSTEM-}" = 1 ]; then
  names=$(env | sed 's/=.*//' | grep -v -e '^PWD$' -e '^OLDPWD$' -e '^SHLVL$' -e '^_$' | LC_ALL=C sort | tr '\n' ' ')
  printf 'git names=%s home=%s\n' "$names" "$HOME" >>"$FKD/git-env.log"
fi
case "$args" in
  *" --no-index "*)
    if [ -e "$FKD/shim-noindex-fail" ]; then echo "fatal: planted failure" >&2; exit 128; fi
    ;;
  *" diff "*)
    case "$args" in
      *" --raw "*) ;;
      *)
        if [ -e "$FKD/shim-hunkless" ]; then
          printf 'diff --git a/pa/src/lib.rs b/pa/src/lib.rs\nindex 1111111..2222222 100644\n--- a/pa/src/lib.rs\n+++ b/pa/src/lib.rs\ndiff --git a/pb/src/lib.rs b/pb/src/lib.rs\nindex 1111111..2222222 100644\n--- a/pb/src/lib.rs\n+++ b/pb/src/lib.rs\n'
          exit 0
        fi
        if [ -e "$FKD/shim-nosection" ]; then exit 0; fi
        if [ -e "$FKD/shim-binary" ]; then
          "$REAL" "$@"
          rc=$?
          printf 'Binary files a/pb/src/lib.rs and b/pb/src/lib.rs differ\n'
          exit "$rc"
        fi
        ;;
    esac
    ;;
esac
exec "$REAL" "$@"
FAKE
  } >"$1"
  chmod +x "$1"
}

# --- the fixture ------------------------------------------------------------------------------

th() {
  python3 -I -c 'import hashlib, os, sys
root = sys.argv[1]
digest = hashlib.sha256()
for folder, names, files in os.walk(root):
    names[:] = sorted(n for n in names if not n.startswith(".git"))
    for name in sorted(files):
        if name.startswith(".git"):
            continue
        full = os.path.join(folder, name)
        digest.update(os.path.relpath(full, root).encode() + b"\0")
        digest.update(os.readlink(full).encode() if os.path.islink(full) else open(full, "rb").read())
        digest.update(b"\0")
print(digest.hexdigest())' "$WT"
}

sha256_of() { python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"; }

# The identity goes by option: the generator refuses every GIT_* variable, GIT_AUTHOR_NAME included.
fxgit() { git -C "$MAIN" -c user.name=selftest -c user.email=selftest@example.invalid "$@"; }

fx_new() {
  FX=$T/$1
  FKD=$FX/fk
  OUTD=$FX/out
  MAIN=$FX/main
  WT=$FX/wt
  RUN=$FX/run
  BIN=$FX/bin
  mkdir -p "$FKD" "$OUTD" "$MAIN" "$RUN/canned" "$BIN"
  : >"$FKD/calls.log"
  git -C "$MAIN" init -q -b main || exit 2
  mkdir -p "$MAIN/pa/src" "$MAIN/pb/src" "$MAIN/docs"
  printf '[workspace]\nmembers = ["pa", "pb"]\nresolver = "2"\n' >"$MAIN/Cargo.toml"
  for p in pa pb; do printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "$p" >"$MAIN/$p/Cargo.toml"; done
  printf 'pub fn old(x: u32) -> u32 {\n    x + 1\n}\n' >"$MAIN/pa/src/lib.rs"
  printf 'pub fn other(x: u32) -> bool {\n    x == 7\n}\n' >"$MAIN/pb/src/lib.rs"
  printf 'pub fn gone() {}\n' >"$MAIN/pb/src/gone.rs"
  printf 'readme\n' >"$MAIN/docs/readme.md"
  printf 'target/\nignored.txt\n' >"$MAIN/.gitignore"
  git -C "$MAIN" add -A || exit 2
  fxgit commit -q -m base || exit 2
  BASE=$(git -C "$MAIN" rev-parse HEAD)
  printf 'pub fn other(x: u32) -> bool {\n    x == 7 || x == 9\n}\n' >"$MAIN/pb/src/lib.rs"
  fxgit commit -q -am second || exit 2
  git -C "$MAIN" worktree add -q -b card/PS-1 "$WT" || exit 2
  git -C "$MAIN" config branch.card/PS-1.pigeonBase "$BASE" || exit 2
  printf 'pa/src/fresh.rs\n' >>"$MAIN/.git/info/exclude"
  WT=$(cd "$WT" && pwd -P)
  # The group tree: the edit of the probe fixture (uncommitted), an untracked file that
  # .git/info/exclude hides, an ignored file, and a tracked file deleted.
  printf 'pub mod fresh;\npub fn old(x: u32) -> u32 {\n    x + 1\n}\npub fn added(x: u32) -> bool {\n    x > 3 && x < 10\n}\n' >"$WT/pa/src/lib.rs"
  printf 'pub fn untracked_fn(a: i64, b: i64) -> i64 {\n    a * b\n}\n' >"$WT/pa/src/fresh.rs"
  printf 'x\n' >"$WT/ignored.txt"
  rm "$WT/pb/src/gone.rs"
  emit_fake_dev "$BIN/dev"
  emit_fake_cargo_mutants "$BIN/cargo-mutants"
  emit_fake_cargo "$BIN/cargo"
  emit_git_shim "$BIN/git"
  EXTRA_ENV=()
  H0=$(th)
  RC=''
}

put_list() { # <call number> <specs...>
  _n=$1
  shift
  python3 -I -c "$MKJSON" "$@" >"$RUN/canned/$_n.out" || exit 2
}
put_raw() { printf '%s' "$2" >"$RUN/canned/$1.out"; }
put_err() { printf '%s' "$2" >"$RUN/canned/$1.err"; }
put_rc() { printf '%s' "$2" >"$RUN/canned/$1.rc"; }

# run_gen_in <directory> <arguments>: mg_main in a subshell from that directory, the fakes bound.
# shellcheck disable=SC2030,SC2031 # PATH and MG_DEV are meant to change in the subshell only
run_gen_in() {
  _dir=$1
  shift
  (
    cd "$_dir" || exit 2
    export PATH="$BIN:$PATH"
    for _kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do export "${_kv?}"; done
    MG_DEV=$BIN/dev
    mg_main "$@"
  ) </dev/null >"$FX/run.out" 2>&1
  RC=$?
}
run_gen() { run_gen_in "$WT" "$@"; }
# gen_std [more arguments]: the usual arguments of a run over the whole fixture.
gen_std() {
  run_gen --card PS-1 --outdir "$OUTD" --path pa --path pb --pkg pa --pkg pb --filter 'binary(x)' "$@"
}

# --- the cases --------------------------------------------------------------------------------

case_generates_patches_and_records() {
  fx_new gen
  put_list 1 lib:true lib:false fresh:0
  gen_std
  expect_rc 0
  expect_tree
  local count=0 patch name want got
  for patch in "$OUTD"/PS-1-gen-*.patch; do
    count=$((count + 1))
    name=${patch##*/}
    want=$(sha256_of "$patch")
    [ "$name" = "PS-1-gen-$want.patch" ] || fail "a patch is not named by its sha256: $name"
    [ "$(sed -n 1,2p "$patch" | tr '\n' '|')" = "--- a/pa/src/lib.rs|+++ b/pa/src/lib.rs|" ] || [ "$(sed -n 1,2p "$patch" | tr '\n' '|')" = "--- a/pa/src/fresh.rs|+++ b/pa/src/fresh.rs|" ] ||
      fail "the header of $name is not rewritten to a/ and b/"
    # The runner's own patch check (tools/dev/group-mutants-lib.sh) accepts every generated patch,
    # the one of the untracked, not ignored new file included (the Q1 state), and names its file.
    got=$(. "$here/group-mutants-lib.sh" && gm_py "$GM_PY_PATCH_FILES" "$WT" "$patch" 2>"$FX/patch-files.err") || fail "the runner refuses $name: $(cat "$FX/patch-files.err")"
    case "$got" in pa/src/lib.rs | pa/src/fresh.rs) ;; *) fail "the runner names another file for $name: $got" ;; esac
    git -C "$WT" apply --check -- "$patch" || fail "$name does not apply"
    git -C "$WT" apply -- "$patch" || fail "$name could not be applied"
    [ "$(th)" != "$H0" ] || fail "$name changes nothing"
    git -C "$WT" apply -R -- "$patch" || fail "$name could not be reverted"
    [ "$(th)" = "$H0" ] || fail "the revert of $name is not byte for byte"
  done
  [ "$count" = 3 ] || fail "wanted 3 patches, found $count"
  local records=$OUTD/PS-1-gen.manifest-lines
  [ "$(grep -c '^mutant id=PS-1-gen-[0-9a-f]\{16\} card=PS-1 patch=' "$records")" = 3 ] || fail "wanted 3 mutant records"
  [ "$(grep -c ' kind=generated pkg=pa pkg=pb filter=binary(x) repeat=1$' "$records")" = 3 ] || fail "the records lack kind, selection or filter"
  # The group runner reads the records: a manifest with them and the head records parses.
  {
    printf 'worktree %s\noutdir %s\nvolume pigeon-target-ps-1\ncrates pigeon-core\n' "$WT" "$OUTD"
    cat "$records"
  } >"$FX/wrapper.manifest"
  (. "$here/group-mutants-lib.sh" && gm_py "$GM_PY_MANIFEST" "$FX/wrapper.manifest") >"$FX/wrapper.out" 2>&1 || fail "the group runner refuses the records: $(cat "$FX/wrapper.out")"
  [ "$(grep -c "generated" "$FX/wrapper.out")" = 3 ] || fail "the group runner did not read 3 generated mutants"
  local report=$OUTD/PS-1-gen-report.txt
  grep -q "^base $BASE " "$report" || fail "the report lacks the base"
  grep -q '^pathspecs pa pb$' "$report" || fail "the report lacks the pathspecs"
  grep -q '^diff-sha256 [0-9a-f]\{64\}$' "$report" || fail "the report lacks the full diff sha256"
  grep -q '^changed-path pa/src/fresh.rs$' "$report" || fail "the report lacks the untracked file in the changed paths"
  grep -q '^changed-path pb/src/lib.rs$' "$report" || fail "the report lacks the committed change since the base"
  grep -q '^changed-path pb/src/gone.rs$' "$report" || fail "the report lacks the deleted file"
  grep -q '^listed 3$' "$report" || fail "the report lacks the listed count"
  grep -q ' untracked-file$' "$report" || fail "the report does not flag the mutant of the untracked file"
  expect_out 'note: 1 selected mutants are in untracked new files'
  [ ! -e "$WT/mutants.out" ] || fail "mutants.out is in the tree"
}

case_copy_holds_uncommitted_and_untracked_but_not_ignored() {
  fx_new copy
  put_list 1 lib:true
  gen_std
  expect_rc 0
  [ -f "$RUN/src/pa/src/fresh.rs" ] || fail "the untracked file is not in the copy"
  grep -q 'fn added' "$RUN/src/pa/src/lib.rs" || fail "the uncommitted edit is not in the copy"
  grep -q 'x == 7 || x == 9' "$RUN/src/pb/src/lib.rs" || fail "the committed change is not in the copy"
  [ ! -e "$RUN/src/ignored.txt" ] || fail "an ignored file is in the copy"
  [ ! -e "$RUN/src/pb/src/gone.rs" ] || fail "a file deleted in the tree is in the copy"
  [ ! -e "$RUN/src/.git" ] || fail "git metadata is in the copy"
  expect_tree
}

case_info_exclude_does_not_hide_a_new_file() {
  fx_new exclude
  put_list 1 lib:true fresh:0
  gen_std
  expect_rc 0
  # The fixture's .git/info/exclude names pa/src/fresh.rs; --exclude-standard would drop it from the diff.
  grep -q '^+++ b/pa/src/fresh.rs$' "$OUTD/PS-1-gen-input.diff" || fail "the new file is not in the diff"
  grep -q '^changed-path pa/src/fresh.rs$' "$OUTD/PS-1-gen-report.txt" || fail "the new file is not in the changed paths"
  tr '\0' '\n' <"$OUTD/PS-1-gen-input.overlay" >"$FX/overlay.txt"
  grep -qxF 'pa/src/fresh.rs' "$FX/overlay.txt" || fail "the new file is not in the copy list"
}

case_cargo_mutants_argv_and_env_are_pinned() {
  fx_new argv
  put_list 1 lib:true
  EXTRA_ENV=(CARGO_MUTANTS_OUTPUT=/w/x RUSTFLAGS=-Dwarnings RUSTC_WRAPPER=sccache CARGO_TARGET_DIR=/w/target SCCACHE_DIR=/x CARGO_BUILD_JOBS=9)
  gen_std
  expect_rc 0
  local log=$RUN/cm-calls.log
  [ "$(grep -c '^call ' "$log")" = 1 ] || fail "cargo-mutants was started more than once without a scope"
  [ "$(grep '^call 1: ' "$log")" = "call 1: mutants --no-config --list --json --diff --in-diff $RUN/in.diff --dir $RUN/src" ] ||
    fail "the argv is not the pinned one: $(grep '^call 1: ' "$log")"
  local names
  names=$(grep '^env 1: ' "$log" | sed 's/^env 1: //' | tr ' ' '\n' | sed 's/=.*//' | grep -v -e '^$' -e '^PWD$' -e '^OLDPWD$' -e '^SHLVL$' -e '^_$' | LC_ALL=C sort | tr '\n' ' ')
  [ "$names" = "CARGO_HOME CARGO_INCREMENTAL CARGO_NET_OFFLINE CARGO_TARGET_DIR CARGO_TERM_COLOR HOME LC_ALL PATH RUSTUP_AUTO_INSTALL RUSTUP_HOME TMPDIR " ] ||
    fail "the environment of cargo-mutants is not the allowlist: $names"
  grep -q ' PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin ' "$log" || fail "PATH is not the image literal"
  grep -q " CARGO_TARGET_DIR=$RUN/target " "$log" || fail "the target directory is not the throwaway one in the run directory"
  grep -q ' CARGO_INCREMENTAL=0 ' "$log" || fail "CARGO_INCREMENTAL is not 0"
  # cargo metadata runs once, offline, without dependencies, in the same allowlisted environment.
  local clog=$RUN/cargo-calls.log
  [ "$(grep -c '^call: ' "$clog")" = 1 ] || fail "cargo was not started exactly once"
  [ "$(grep '^call: ' "$clog")" = "call: metadata --no-deps --offline --format-version 1 --manifest-path $RUN/src/Cargo.toml" ] ||
    fail "the cargo argv is not the pinned one: $(grep '^call: ' "$clog")"
  names=$(grep '^env: ' "$clog" | sed 's/^env: //' | tr ' ' '\n' | sed 's/=.*//' | grep -v -e '^$' -e '^PWD$' -e '^OLDPWD$' -e '^SHLVL$' -e '^_$' | LC_ALL=C sort | tr '\n' ' ')
  [ "$names" = "CARGO_HOME CARGO_INCREMENTAL CARGO_NET_OFFLINE CARGO_TARGET_DIR CARGO_TERM_COLOR HOME LC_ALL PATH RUSTUP_AUTO_INSTALL RUSTUP_HOME TMPDIR " ] ||
    fail "the environment of cargo is not the allowlist: $names"
  if grep -q -e CARGO_MUTANTS_OUTPUT -e RUSTFLAGS -e RUSTC_WRAPPER -e SCCACHE -e CARGO_BUILD_JOBS "$log"; then fail "the caller environment reached cargo-mutants"; fi
  expect_tree
}

case_the_container_call_is_networkless() {
  fx_new net
  put_list 1 lib:true
  EXTRA_ENV=(DEV_DOCKER_ARGS=--privileged DEV_SCCACHE=1 DEV_SCRATCH=/elsewhere)
  gen_std
  expect_rc 0
  grep -qxF "container scratch=$OUTD sccache=0 dargs=--network none args=mg /w /opt/cargo-mutants/bin/cargo-mutants /usr/local/cargo/bin/cargo /tmp/mutants-gen /scratch/PS-1-gen-input.diff /scratch/PS-1-gen-input.overlay" "$FKD/calls.log" ||
    fail "the container call is not the pinned one: $(grep '^container' "$FKD/calls.log")"
  [ "$(grep -c '^container' "$FKD/calls.log")" = 1 ] || fail "wanted one container run"
}

case_scope_flags_reach_cargo_mutants() {
  fx_new flags
  put_list 1 lib:true lib:false fresh:0
  put_list 2 fresh:0
  put_list 3 lib:true lib:false
  gen_std --scope-file pa/src/fresh.rs --scope-fn added
  expect_rc 0
  local log=$RUN/cm-calls.log
  [ "$(grep -c '^call ' "$log")" = 3 ] || fail "wanted the whole list and one list per scope item"
  grep -q "^call 2: mutants --no-config --list --json --diff --in-diff $RUN/in.diff --dir $RUN/src --file pa/src/fresh.rs\$" "$log" || fail "no --file call"
  grep -q "^call 3: mutants --no-config --list --json --diff --in-diff $RUN/in.diff --dir $RUN/src --re added\$" "$log" || fail "no --re call"
}

case_base_refusals() {
  local mode
  for mode in absent uppercase short differs notancestor ok_equal ok_unset; do
    fx_new "base-$mode"
    put_list 1 lib:true
    case "$mode" in
      absent) git -C "$MAIN" config --unset branch.card/PS-1.pigeonBase || exit 2; gen_std ;;
      uppercase) git -C "$MAIN" config branch.card/PS-1.pigeonBase "$(printf '%s' "$BASE" | tr 'a-f' 'A-F')"; gen_std ;;
      short) git -C "$MAIN" config branch.card/PS-1.pigeonBase "${BASE%????????}"; gen_std ;;
      differs) gen_std --base "$(git -C "$MAIN" rev-parse HEAD)" ;;
      notancestor)
        git -C "$MAIN" config branch.card/PS-1.pigeonBase "$(fxgit commit-tree -m orphan "$(git -C "$MAIN" rev-parse 'HEAD^{tree}')")"
        gen_std
        ;;
      ok_equal) gen_std --base "$BASE" ;;
      ok_unset) gen_std ;;
    esac
    case "$mode" in
      ok_equal | ok_unset) expect_rc 0 ;;
      *) expect_rc 110; expect_out 'BASE-REFUSED'; expect_no_container; expect_no_patch ;;
    esac
  done
}

case_worktree_and_env_refusals() {
  fx_new wt
  put_list 1 lib:true
  # The main tree is no card worktree.
  run_gen_in "$MAIN" --card PS-1 --outdir "$OUTD" --path pa --pkg pa --filter 'binary(x)'
  expect_rc 111
  expect_out 'is the main tree'
  # A branch that is not card/PS-<number>.
  git -C "$MAIN" worktree add -q -b feature/x "$FX/wt2" || exit 2
  run_gen_in "$FX/wt2" --card PS-1 --outdir "$OUTD" --path pa --pkg pa --filter 'binary(x)'
  expect_rc 111
  expect_out "is not card/PS-<number>"
  # The outdir inside the tree, and one that does not exist.
  mkdir "$WT/inside"
  run_gen --card PS-1 --outdir "$WT/inside" --path pa --pkg pa --filter 'binary(x)'
  expect_rc 111
  expect_out 'outdir is inside the worktree'
  rmdir "$WT/inside"
  run_gen --card PS-1 --outdir "$FX/missing" --path pa --pkg pa --filter 'binary(x)'
  expect_rc 111
  # Environment that aims git elsewhere or adds configuration.
  EXTRA_ENV=(GIT_DIR=/nonexistent)
  gen_std
  expect_rc 112
  EXTRA_ENV=(GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/w GIT_CONFIG_KEY_1=core.pager GIT_CONFIG_VALUE_1=x)
  gen_std
  expect_rc 112
  EXTRA_ENV=(GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=x)
  gen_std
  expect_rc 112
  # The class is refused, not a list of names (a file for `git config --get`, the options and the
  # external program of the diff, the entries the library sets itself, a pager).
  local var
  for var in GIT_CONFIG=/x GIT_DIFF_OPTS=--unified=0 GIT_EXTERNAL_DIFF=/bin/true GIT_CONFIG_NOSYSTEM=0 GIT_CONFIG_GLOBAL=/x GIT_PAGER=cat GIT_OPTIONAL_LOCKS=1; do
    EXTRA_ENV=("$var")
    gen_std
    expect_rc 112
    expect_out 'ENV-REFUSED'
  done
  # The three entries ./dev sets in its containers are allowed.
  EXTRA_ENV=(GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/w)
  gen_std
  expect_rc 0
  expect_no_container_before_refusals
}
# The refusals above ran before any container: only the last (green) run started one.
expect_no_container_before_refusals() {
  [ "$(grep -c '^container' "$FKD/calls.log")" = 1 ] || fail "a refused run started a container"
}

case_index_refused() {
  local flag
  for flag in --assume-unchanged --skip-worktree; do
    fx_new "index$flag"
    put_list 1 lib:true
    git -C "$WT" update-index "$flag" pb/src/lib.rs || exit 2
    gen_std
    expect_rc 113
    expect_out 'INDEX-REFUSED'
    expect_no_container
    expect_no_patch
  done
}

case_diff_refusals() {
  # A path git must quote (an untracked file with a non-ASCII name).
  fx_new quoted
  put_list 1 lib:true
  python3 -I -c 'import sys; open(sys.argv[1] + "/pa/src/café.rs", "w").write("pub fn f() {}\n")' "$WT" || exit 2
  gen_std
  expect_rc 114
  expect_out 'a path that git must quote'
  expect_no_container
  # A changed .rs file with a section but no hunk (git said so through a shim).
  fx_new hunkless
  put_list 1 lib:true
  : >"$FKD/shim-hunkless"
  gen_std
  expect_rc 114
  expect_out 'has no hunk in the diff'
  expect_no_container
  # A changed .rs file that has no section at all.
  fx_new nosection
  put_list 1 lib:true
  : >"$FKD/shim-nosection"
  gen_std
  expect_rc 114
  expect_out 'has no section in the diff'
  # A binary marker.
  fx_new binary
  put_list 1 lib:true
  : >"$FKD/shim-binary"
  gen_std
  expect_rc 114
  expect_out 'a binary change in the diff'
  # An untracked symlink.
  fx_new symlink
  put_list 1 lib:true
  ln -s lib.rs "$WT/pa/src/link.rs"
  gen_std
  expect_rc 114
  expect_out 'an untracked symlink'
  expect_no_container
}

case_no_index_failure_is_refused() {
  fx_new noindex
  put_list 1 lib:true
  : >"$FKD/shim-noindex-fail"
  # A non-Rust untracked file: the changed-.rs hunk check does not cover it, only the exit code of git does.
  printf 'text\n' >"$WT/pa/notes.md"
  gen_std
  expect_rc 114
  expect_out 'failed (exit 128)'
  expect_no_container
  expect_no_patch
}

case_strict_json() {
  local label
  while IFS='|' read -r label kind payload; do
    fx_new "json-$label"
    # shellcheck disable=SC2086 # the payload of a spec line is a list of specs
    case "$kind" in
      raw) put_raw 1 "$payload" ;;
      spec) put_list 1 $payload ;;
    esac
    gen_std
    expect_rc 122
    expect_out 'GEN-ERROR'
    expect_no_patch
  done <<'EOF'
not-json|raw|{
object|raw|{}
trailing-text|raw|[] x
nan|raw|[NaN]
entry-not-object|raw|[1]
missing-key|spec|lib:true~nospan
unknown-key|spec|lib:true~extra
package-number|spec|lib:true~pkgint
function-string|spec|lib:true~fnstr
function-no-name|spec|lib:true~fnnoname
function-empty-name|spec|lib:true~fnempty
EOF
  fx_new json-duplicate-key
  put_raw 1 '[{"diff":"x","diff":"y","file":"pa/src/lib.rs","function":{"function_name":"added"},"genre":"FnValue","name":"n","package":"pa","replacement":"true","span":{}}]'
  gen_std
  expect_rc 122
  expect_out 'a duplicate key'
}

case_zero_mutants() {
  local label
  for label in no-rust empty-diff no-filter; do
    fx_new "zero-$label"
    case "$label" in
      no-rust) put_err 1 ' INFO Diff changes no Rust source files
' ;;
      empty-diff) put_err 1 ' INFO Diff file is empty
' ;;
      no-filter) put_err 1 ' INFO No mutants to filter
' ;;
    esac
    gen_std
    expect_rc 117
    expect_out 'NO-MUTANTS'
    expect_no_patch
  done
  fx_new zero-empty-list
  put_raw 1 '[]'
  gen_std
  expect_rc 117
  # Empty output with another message, with none, a diff mismatch, and a failure are not a zero.
  fx_new zero-other-message
  put_err 1 ' INFO something else
'
  gen_std
  expect_rc 122
  fx_new zero-silent
  gen_std
  expect_rc 122
  fx_new zero-mismatch
  put_err 1 "ERROR Diff content doesn't match source file: pa/src/lib.rs line 6
"
  put_rc 1 5
  gen_std
  expect_rc 116
  expect_out 'DIFF-MISMATCH'
  fx_new zero-failure
  put_rc 1 1
  gen_std
  expect_rc 122
}

case_scope_rule() {
  # 60 mutants run, 61 need a scope.
  fx_new scope-60
  put_list 1 many:59 fresh:0
  gen_std
  expect_rc 0
  [ "$(count_patches)" = 60 ] || fail "60 listed mutants must give 60 patches"
  fx_new scope-61
  put_list 1 many:60 fresh:0
  gen_std
  expect_rc 118
  expect_out 'SCOPE-REQUIRED'
  expect_out 'pa/src/lib.rs=60'
  expect_no_patch
  # More than 60, scoped: only the scope's mutants run; the scoped list of cargo-mutants must agree.
  fx_new scope-narrow
  put_list 1 many:60 fresh:0
  put_list 2 fresh:0
  gen_std --scope-fn untracked_fn
  expect_rc 0
  [ "$(count_patches)" = 1 ] || fail "a scope over 60 mutants must narrow to its own"
  fx_new scope-flag-drops-one
  put_list 1 many:60 fresh:0
  put_err 2 ' INFO No mutants to filter
'
  gen_std --scope-fn untracked_fn
  expect_rc 122
  expect_out 'differ'
  # Up to 60 the scope never narrows: every listed mutant runs.
  fx_new scope-small
  put_list 1 lib:true lib:false fresh:0
  put_list 2 fresh:0
  gen_std --scope-fn untracked_fn
  expect_rc 0
  [ "$(count_patches)" = 3 ] || fail "a scope up to 60 mutants must not narrow"
  # A scope function with no listed mutant (skipped, gated or absent) and a scope file with none.
  fx_new scope-expect
  put_list 1 lib:true lib:false
  gen_std --scope-fn untracked_fn
  expect_rc 120
  expect_out 'EXPECT-MISSING'
  expect_no_patch
  fx_new scope-file-empty
  put_list 1 lib:true
  gen_std --scope-file pa/src/fresh.rs
  expect_rc 119
  expect_out 'SCOPE-ITEM-EMPTY'
  fx_new scope-61-empty-item
  put_list 1 many:61
  gen_std --scope-fn untracked_fn
  expect_rc 119
  expect_out 'SCOPE-ITEM-EMPTY'
  expect_no_patch
}

# A mutant outside any function (cargo-mutants 27.1.0: `function` null) runs like any other; a scope
# file selects it, a scope function never does (PS-1154).
case_null_function_entry() {
  local report
  fx_new null-fn-listed
  report=$OUTD/PS-1-gen-report.txt
  put_list 1 lib:true~fnnull lib:false
  gen_std
  expect_rc 0
  [ "$(count_patches)" = 2 ] || fail "a null-function entry must make its patch, wanted 2 patches"
  grep -q '^mutant PS-1-gen-[0-9a-f]\{16\} pa/src/lib.rs <no-function> FnValue "true"' "$report" || fail "the report does not name the null-function mutant with the fixed word"
  grep -q ' pa/src/lib.rs added FnValue "false"' "$report" || fail "the report lost the function name of the other mutant"
  local patch
  for patch in "$OUTD"/PS-1-gen-*.patch; do
    git -C "$WT" apply --check -- "$patch" || fail "${patch##*/} does not apply"
  done
  expect_tree
  fx_new null-fn-scope-fn
  put_list 1 lib:true~fnnull
  gen_std --scope-fn added
  expect_rc 120
  expect_out 'EXPECT-MISSING'
  expect_no_patch
  fx_new null-fn-scope-file
  put_list 1 lib:true~fnnull
  gen_std --scope-file pa/src/lib.rs
  expect_rc 0
  [ "$(count_patches)" = 1 ] || fail "a scope file must select the null-function mutant"
  fx_new null-fn-narrow-by-file
  put_list 1 many:60 fresh:0~fnnull
  put_list 2 fresh:0~fnnull
  gen_std --scope-file pa/src/fresh.rs
  expect_rc 0
  [ "$(count_patches)" = 1 ] || fail "over 60 mutants a scope file must narrow to the null-function mutant"
  fx_new null-fn-narrow-by-fn
  put_list 1 many:60 fresh:0~fnnull
  put_list 2 fresh:0~fnnull
  gen_std --scope-fn untracked_fn
  expect_rc 119
  expect_out 'SCOPE-ITEM-EMPTY'
  expect_no_patch
}

case_patch_header_rule() {
  local mod
  for mod in hdr nopluses twofiles truncated extraline; do
    fx_new "header-$mod"
    put_list 1 "lib:true~$mod"
    gen_std
    expect_rc 121
    expect_out 'GEN-PATCH-REFUSED'
    expect_no_patch
  done
}

case_a_patch_git_refuses_is_refused() {
  fx_new ctx
  put_list 1 lib:true lib:false~ctx
  gen_std
  expect_rc 121
  expect_out 'git apply --check'
  expect_no_patch
  [ ! -e "$OUTD/PS-1-gen.manifest-lines" ] || fail "records were written for a refused run"
}

case_tree_changed_during_the_run() {
  fx_new changed
  put_list 1 lib:true
  : >"$FKD/edit-during-run"
  gen_std
  expect_rc 115
  expect_out 'TREE-CHANGED'
  expect_no_patch
  fx_new litter
  put_list 1 lib:true
  : >"$FKD/litter"
  gen_std
  expect_rc 115
  expect_no_patch
}

case_disk_refusals() {
  fx_new disk
  put_list 1 lib:true
  EXTRA_ENV=(DEV_MIN_FREE_GB=5)
  gen_std
  expect_rc 123
  expect_out 'never lowered'
  EXTRA_ENV=(DEV_MIN_FREE_GB=0)
  gen_std
  expect_rc 123
  EXTRA_ENV=(DEV_MIN_FREE_GB=ten)
  gen_std
  expect_rc 123
  EXTRA_ENV=()
  echo 3145728 >"$FKD/disk"
  gen_std
  expect_rc 123
  expect_out 'DISK-REFUSED'
  expect_no_container
  echo 104857600 >"$FKD/disk"
  gen_std
  expect_rc 0
}

case_usage_refusals() {
  fx_new usage
  local args
  while IFS= read -r args; do
    # shellcheck disable=SC2086 # the lines are words
    run_gen $args
    expect_rc 2
  done <<EOF
--bogus x
--card PS-1 --outdir $OUTD --path pa --pkg pa
--card PS-1 --outdir $OUTD --filter x --pkg pa
--card PS-1 --filter x --path pa --pkg pa
--outdir $OUTD --filter x --path pa --pkg pa
--card PS-1 --outdir $OUTD --filter x --path pa
--card PS-1 --outdir $OUTD --filter x --path pa --pkg pa --manifest pa/Cargo.toml
--card PS-1x --outdir $OUTD --filter x --path pa --pkg pa
--card PS-1 --card PS-2 --outdir $OUTD --filter x --path pa --pkg pa
--card PS-1 --outdir relative --filter x --path pa --pkg pa
--card PS-1 --outdir $OUTD --filter x --path /abs --pkg pa
--card PS-1 --outdir $OUTD --filter x --path ../pa --pkg pa
--card PS-1 --outdir $OUTD --filter x --path pa --pkg pa --scope-fn 1bad
--card PS-1 --outdir $OUTD --filter x;y --path pa --pkg pa
--card PS-1 --outdir $OUTD --filter x --path pa --pkg pa --hand-patched ../x
--card PS-1 --outdir $OUTD --filter x --path pa --pkg pa --hand-patched
--card PS-1 --outdir
EOF
  expect_no_container
}

case_an_empty_diff_starts_no_container() {
  fx_new empty
  put_list 1 lib:true
  run_gen --card PS-1 --outdir "$OUTD" --path docs --pkg pa --filter 'binary(x)'
  expect_rc 117
  expect_out 'is empty (never a pass)'
  expect_no_container
}

case_git_environment_is_built() {
  fx_new gitenv
  put_list 1 lib:true
  # Variables git reads without a GIT_ prefix, and a HOME with a config of its own.
  mkdir -p "$FX/home"
  printf '[core]\n\texcludesFile = /nonexistent\n[diff]\n\texternal = /bin/false\n' >"$FX/home/.gitconfig"
  EXTRA_ENV=("HOME=$FX/home" XDG_CONFIG_HOME="$FX/home" PAGER=false LESS=x FOO_PLANT=1 EDITOR=false)
  gen_std
  expect_rc 0
  expect_tree
  local log=$FKD/git-env.log allowed='GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM GIT_NO_REPLACE_OBJECTS GIT_OPTIONAL_LOCKS HOME LC_ALL PATH ' line names calls=0
  [ -s "$log" ] || fail "no git call of the generator was logged"
  while IFS= read -r line; do
    calls=$((calls + 1))
    names=${line#git names=}
    names=${names%% home=*}
    [ "$names" = "$allowed" ] || fail "a git call has the environment [$names], wanted [$allowed]"
    case "$line" in *" home=$FX/home") fail "a git call kept the caller HOME" ;; esac
  done <"$log"
  [ "$calls" -ge 6 ] || fail "wanted at least 6 logged git calls of the generator, saw $calls"
  # The python side (diff, ls-files) and the shell side (config, rev-parse, apply) both log.
  grep -q 'names=' "$log" || fail "no names in the git log"
}

case_copy_fidelity_is_checked() {
  fx_new attrs-ignore
  put_list 1 lib:true
  # git archive honors $GIT_COMMON_DIR/info/attributes: an unchanged file that export-ignore drops
  # would make a module unreachable for cargo-mutants, which skips it without a word.
  printf 'pa/Cargo.toml export-ignore\n' >"$MAIN/.git/info/attributes"
  gen_std
  expect_rc 122
  expect_out 'the copy is not the tree'
  expect_no_patch
  fx_new attrs-eol
  put_list 1 lib:true
  printf 'docs/readme.md text eol=crlf\n' >"$MAIN/.git/info/attributes"
  gen_std
  expect_rc 122
  expect_out 'is not byte-equal to the tree'
  expect_no_patch
  # No attribute: the same fixture is green (the other cases run the copy check on every start).
  fx_new attrs-none
  put_list 1 lib:true
  gen_std
  expect_rc 0
}

case_outside_workspace_is_refused() {
  # A changed .rs file under tools/ (its own workspace, outside the members of the root manifest).
  fx_new outside
  put_list 1 lib:true
  mkdir -p "$WT/tools/g/src"
  printf '[workspace]\n[package]\nname = "g"\nversion = "0.1.0"\nedition = "2021"\n' >"$WT/tools/g/Cargo.toml"
  printf 'pub fn g(x: u32) -> u32 {\n    x + 1\n}\n' >"$WT/tools/g/src/x.rs"
  H0=$(th)
  gen_std --path tools
  expect_rc 124
  expect_out 'OUTSIDE-WORKSPACE'
  expect_out 'tools/g/src/x.rs'
  expect_no_patch
  expect_tree
  # The carve-out names the exact path; the report says so and the other mutants still run.
  rm -f "$RUN/fk-n"
  gen_std --path tools --hand-patched tools/g/src/x.rs
  expect_rc 0
  [ "$(count_patches)" = 1 ] || fail "the carve-out must leave the mutants of the workspace members"
  grep -qxF 'hand-patched tools/g/src/x.rs' "$OUTD/PS-1-gen-report.txt" || fail "the report lacks the hand-patched line"
  # A carve-out that names a path outside the diff, a member file, or a path that is not exact is refused.
  local named
  for named in pa/src/lib.rs tools/g/src/missing.rs tools/g/src; do
    rm -f "$RUN/fk-n"
    gen_std --path tools --hand-patched "$named"
    expect_rc 124
    expect_out 'is not a changed .rs file outside the root workspace members'
  done
  # A crate with its own manifest inside a member directory is outside too (the nearest Cargo.toml counts).
  fx_new outside-nested
  put_list 1 lib:true
  mkdir -p "$WT/pa/fuzz/src"
  printf '[workspace]\n[package]\nname = "fz"\nversion = "0.1.0"\nedition = "2021"\n' >"$WT/pa/fuzz/Cargo.toml"
  printf 'pub fn t() {}\n' >"$WT/pa/fuzz/src/t.rs"
  H0=$(th)
  gen_std
  expect_rc 124
  expect_out 'pa/fuzz/src/t.rs'
  expect_no_patch
  # cargo metadata that fails is no answer.
  fx_new outside-metadata
  put_list 1 lib:true
  put_rc meta 1
  printf '%s' 'error: could not read the manifest' >"$RUN/canned/meta.err"
  gen_std
  expect_rc 122
  expect_out 'cargo metadata exited 1'
  expect_no_patch
}

case_stale_patches_are_cleared() {
  fx_new stale
  put_list 1 lib:true
  local old_one old_other
  old_one=$OUTD/PS-1-gen-$(printf 'a%.0s' $(seq 64)).patch
  old_other=$OUTD/PS-2-gen-$(printf 'b%.0s' $(seq 64)).patch
  printf 'old\n' >"$old_one"
  printf 'other card\n' >"$old_other"
  printf 'old records\n' >"$OUTD/PS-1-gen.manifest-lines"
  printf 'old report\n' >"$OUTD/PS-1-gen-report.txt"
  printf 'notes\n' >"$OUTD/PS-1-gen-notes.txt"
  gen_std
  expect_rc 0
  [ ! -e "$old_one" ] || fail "a patch of an earlier run is still in the outdir"
  [ -e "$old_other" ] || fail "the patch of another card was removed"
  [ -e "$OUTD/PS-1-gen-notes.txt" ] || fail "a file that is no output was removed"
  [ "$(count_patches)" = 1 ] || fail "the outdir must hold this run's patch only"
  ! grep -q 'old records' "$OUTD/PS-1-gen.manifest-lines" || fail "the records of an earlier run were kept"
  ! grep -q 'old report' "$OUTD/PS-1-gen-report.txt" || fail "the report of an earlier run was kept"
  # A refused run (a patch git refuses) leaves none of the three kinds of an earlier run.
  fx_new stale-refused
  put_list 1 lib:true lib:false~ctx
  printf 'old\n' >"$OUTD/PS-1-gen-$(printf 'c%.0s' $(seq 64)).patch"
  printf 'old records\n' >"$OUTD/PS-1-gen.manifest-lines"
  printf 'old report\n' >"$OUTD/PS-1-gen-report.txt"
  printf 'other card\n' >"$OUTD/PS-2-gen-report.txt"
  gen_std
  expect_rc 121
  [ "$(count_patches)" = 0 ] || fail "a refused run left a patch of an earlier run"
  [ ! -e "$OUTD/PS-1-gen.manifest-lines" ] || fail "a refused run left the records of an earlier run"
  [ ! -e "$OUTD/PS-1-gen-report.txt" ] || fail "a refused run left the report of an earlier run"
  [ -e "$OUTD/PS-2-gen-report.txt" ] || fail "the report of another card was removed"
  # A run refused before any work (usage-valid, but not a card worktree) clears nothing it has no right to:
  # the clearing follows the worktree check, so a main-tree start leaves the files alone.
  fx_new stale-main
  printf 'old report\n' >"$OUTD/PS-1-gen-report.txt"
  run_gen_in "$MAIN" --card PS-1 --outdir "$OUTD" --path pa --pkg pa --filter 'binary(x)'
  expect_rc 111
  [ -e "$OUTD/PS-1-gen-report.txt" ] || fail "a run refused by the worktree check cleared the outdir"
}

# --- modes ------------------------------------------------------------------------------------

cases_mode() {
  libdir=$1
  shift
  if [ "${1-}" = --quiet ]; then QUIET=1; shift; fi
  # shellcheck source=tools/dev/mutants-gen-lib.sh
  . "$libdir/mutants-gen-lib.sh"
  unset DEV_MIN_FREE_GB DEV_SCCACHE DEV_DOCKER_ARGS DEV_VOL_TARGET DEV_SCRATCH
  # No GIT_* variable may reach a run (the generator refuses them); ./dev sets three inside its containers.
  for _gv in $(compgen -v GIT_); do unset "$_gv"; done
  T=$(mktemp -d "${TMPDIR:-/tmp}/mutants-gen-selftest.XXXXXX") || exit 2
  T=$(cd "$T" && pwd -P)
  trap 'rm -rf "$T"' EXIT
  if [ "$#" -eq 0 ]; then set -- "${ALL_CASES[@]}"; fi
  for c in "$@"; do run_case "$c"; done
  note "cases: $CASES_RUN, red: $CASES_FAIL"
  [ "$CASES_FAIL" = 0 ]
}

full_mode() {
  work=$(mktemp -d "${TMPDIR:-/tmp}/mutants-gen-plants.XXXXXX") || exit 2
  trap 'rm -rf "$work"' EXIT
  caught=0
  planted=0
  bad=0
  echo "== every case against the library as it is"
  bash "$0" --cases "$here" || bad=1
  for name in "${PLANTS[@]}"; do
    dir=$work/$(printf '%s' "$name" | tr -c 'A-Za-z0-9' '_')
    mkdir -p "$dir"
    cp "$here/mutants-gen-lib.sh" "$here/mutants-gen-snapshot.py" "$here/mutants-gen-plan.py" "$here/disk-guard.sh" "$dir/"
    python3 -I -c "$PLANT_PY" "$dir" "$name" || { echo "self-test broken: plant '$name' does not apply"; exit 2; }
    if [ "${name%% *}" = M0 ]; then
      if bash "$0" --cases "$dir" --quiet >"$dir/out" 2>&1; then
        echo "plant M0 (no-op copy): green, as it must be"
      else
        echo "plant M0 (no-op copy): RED, the copy itself is broken"
        cat "$dir/out"
        exit 2
      fi
      continue
    fi
    planted=$((planted + 1))
    # shellcheck disable=SC2046 # the case names are words
    if bash "$0" --cases "$dir" --quiet $(plant_cases "$name") >"$dir/out" 2>&1; then
      echo "plant '$name': SURVIVED (the cases $(plant_cases "$name") stayed green)"
      bad=1
    else
      echo "plant '$name': caught by $(plant_cases "$name")"
      caught=$((caught + 1))
    fi
  done
  echo "planted bugs: $planted, caught: $caught"
  [ "$bad" = 0 ] && [ "$caught" = "$planted" ]
}

case "${1-}" in
  --cases)
    shift
    [ "$#" -ge 1 ] || { echo "usage: --cases <library dir> [--quiet] [case ...]" >&2; exit 2; }
    cases_mode "$@"
    exit $?
    ;;
  '')
    full_mode
    exit $?
    ;;
  *)
    echo "usage: mutants-gen-selftest.sh [--cases <library dir> [--quiet] [case ...]]" >&2
    exit 2
    ;;
esac
