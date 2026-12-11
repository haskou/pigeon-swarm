#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/prebuilt-node.sh, the rule that decides whether a generated mutant scope keeps the prebuilt
# node and that proves the kept node unchanged (a harness check lives in
# a sourced file with a planted-bug control). Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
#
# Each case runs on the real file and must pass. Then every case that holds a rule runs once more against a copy of the file with
# that one rule broken (a planted bug: one expression replaced); the case must then fail, which proves the case is held by that
# rule and by nothing else. The planted bugs, by the rule each one breaks:
#   P1 substring match       P2 testpkgs instead of pkgs (the wiring below)   P3 only the first package checked
#   P4 suffix not stripped   P5 empty closure, no node line or tree exit 1 accepted   P6 jobs 2 keeps
#   P7 a diff file in the dep-info keeps   P8 a changed byte, a symlink, a missing file or a second link passes the compare
#   P9 exit 67 lost
# The last part reads the live text of the justfile (the wiring: a comment never counts) and plants a copy without each line.
# The fixtures are built here, not stored.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
source_file=${PRN_FILE_UNDER_TEST:-$here/prebuilt-node.sh}
JUSTFILE_UNDER_TEST=${JUSTFILE_UNDER_TEST:-$root/justfile}
# shellcheck source=tools/dev/prebuilt-node.sh
source "$source_file"

work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/prebuilt-node-selftest.XXXXXX")" && pwd -P)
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
fail() { echo "selftest FAIL: $*" >&2; failures=$((failures + 1)); }

workspace=$work/ws
tree_file=$work/tree.txt
diff_file=$work/scope.diff
depinfo=$work/pigeon-node.d
builds=$work/builds
# What `cargo tree -p pigeon-node -e normal,build --prefix none --format '{p}'` prints: a path package, a repeated subtree `(*)`, a
# proc-macro, a third-party package and a package whose name only starts like a closure package.
write_tree() {
    cat >"$tree_file" <<'TREE'
pigeon-node v0.0.0 (/w/crates/node)
libp2p-yamux v0.48.0
yamux v0.14.1 (/w/vendor/yamux)
pigeon-crypto v0.0.0 (/w/crates/crypto)
pigeon-proto v0.0.0 (/w/crates/proto) (*)
serde_derive v1.0.200 (proc-macro) (*)
pigeon-macros v0.0.0 (proc-macro) (/w/crates/macros)
pigeon-netx v0.0.0 (/w/crates/netx)
TREE
}
# The dep-info of a built node: one line, absolute paths, the files of every path package of the closure.
write_depinfo() {
    printf '%s/debug/pigeon-node: %s/crates/node/src/main.rs %s/crates/net/src/lib.rs %s/crates/cli/src/x.rs.bak\n' "$workspace" "$workspace" "$workspace" "$workspace" >"$depinfo"
}
write_diff() { # <path>...: a unified diff that touches these files
    local path; : >"$diff_file"
    for path in "$@"; do printf -- '--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-a\n+b\n' "$path" "$path" >>"$diff_file"; done
}
fake_build() { echo built >>"$builds"; write_depinfo; }
failing_build() { echo built >>"$builds"; write_depinfo; return 1; }
build_count() { if [[ -f $builds ]]; then wc -l <"$builds" | tr -d ' '; else echo 0; fi; }

# decide <pkgs> <jobs> <tree status> [build function]: sets out and code (the function runs in a subshell: no state of its own).
decide() {
    rm -f "$builds" "$depinfo"; code=0
    out=$(pn_decide "$1" "$2" "$3" "$tree_file" "$diff_file" "$depinfo" "$workspace" "${4:-fake_build}" 2>"$work/err.txt") || code=$?
    err=$(<"$work/err.txt")
}
# The workspace holds the files that the realpath cases need: a file of another crate, and (per case) symlinks to it.
fresh() {
    rm -rf "$workspace"; mkdir -p "$workspace/crates/cli/src" "$workspace/crates/net/src" "$workspace/crates/node/src"
    : >"$workspace/crates/cli/src/lib.rs"; : >"$workspace/crates/net/src/lib.rs"
    write_tree; write_diff crates/cli/src/lib.rs
}
# depinfo_build <token>...: a build function whose dep-info lists the node's own file and these tokens, as cargo writes the line.
depinfo_with() { echo built >>"$builds"; printf '%s/debug/pigeon-node: %s/crates/node/src/main.rs %s\n' "$workspace" "$workspace" "$*" >"$depinfo"; }

# --- the cases: each returns 0 when the rule holds ---------------------------------------------------------------------------
c01_a_package_that_only_starts_like_a_closure_package_keeps() {
    fresh; decide pigeon-net 1 0
    [[ $code -eq 0 && $out == *"prebuilt node: KEEP"* && $(build_count) -eq 1 && $out == *"node closure: pigeon-crypto pigeon-macros pigeon-netx pigeon-node pigeon-proto (8 packages"* ]]
}
c02_a_package_of_the_closure_removes_and_builds_nothing() {
    fresh; decide pigeon-proto 1 0
    [[ $code -eq 1 && $out == *"prebuilt node: REMOVE (pigeon-proto inside)"* && $out == *"not read"* && $(build_count) -eq 0 ]]
}
c03_one_closure_package_among_the_scope_packages_removes() {
    fresh; decide pigeon-cli,pigeon-proto 1 0; [[ $code -eq 1 && $out == *"REMOVE (pigeon-proto inside)"* ]] || return 1
    decide pigeon-proto,pigeon-cli 1 0; [[ $code -eq 1 ]] || return 1
    decide pigeon-cli,pigeon-sdk 1 0; [[ $code -eq 0 ]]
}
c04_a_line_with_a_repeat_or_proc_macro_suffix_is_its_package() {
    fresh; decide pigeon-macros 1 0; [[ $code -eq 1 && $out == *"REMOVE (pigeon-macros inside)"* ]] || return 1
    decide pigeon-crypto 1 0; [[ $code -eq 1 ]] || return 1
    # pigeon-proto appears only in a `(*)` line of the fixture
    decide pigeon-proto 1 0; [[ $code -eq 1 ]]
}
c05_a_failed_cargo_tree_is_refused_with_66() {
    fresh; decide pigeon-cli 1 1; [[ $code -eq 66 && $err == *"exited 1"* && $(build_count) -eq 0 ]]
}
c06_a_closure_without_the_node_line_is_refused_with_66() {
    fresh; : >"$tree_file"; decide pigeon-cli 1 0; [[ $code -eq 66 && $err == *"no pigeon-node line"* ]] || return 1
    printf 'pigeon-proto v0.0.0 (/w/crates/proto)\n' >"$tree_file"; decide pigeon-cli 1 0; [[ $code -eq 66 ]]
}
c07_more_than_one_job_removes_and_one_or_none_keeps() {
    fresh; decide pigeon-cli 2 0; [[ $code -eq 1 && $out == *"REMOVE (jobs 2)"* && $(build_count) -eq 0 ]] || return 1
    decide pigeon-cli 6 0; [[ $code -eq 1 ]] || return 1
    decide pigeon-cli 1 0; [[ $code -eq 0 ]] || return 1
    decide pigeon-cli "" 0; [[ $code -eq 0 ]]
}
c08_a_diff_file_in_the_dep_info_removes() {
    fresh; write_diff crates/cli/src/lib.rs crates/net/src/lib.rs; decide pigeon-cli 1 0
    [[ $code -eq 1 && $out == *"REMOVE (diff file in the node dep-info: crates/net/src/lib.rs)"* ]]
}
c09_a_diff_file_that_is_no_exact_entry_of_the_dep_info_keeps() {
    # crates/cli/src/x.rs is a prefix of the entry crates/cli/src/x.rs.bak: no match
    fresh; write_diff crates/cli/src/x.rs; decide pigeon-cli 1 0; [[ $code -eq 0 && $out == *"diff files in the node dep-info: none (3 workspace files read)"* ]]
}
c10_a_missing_empty_or_escaped_dep_info_is_refused_with_66() {
    fresh; decide pigeon-cli 1 0 no_depinfo_build; [[ $code -eq 66 && $err == *"missing or empty"* ]] || return 1
    decide pigeon-cli 1 0 empty_depinfo_build; [[ $code -eq 66 && $err == *"missing or empty"* ]] || return 1
    decide pigeon-cli 1 0 escaped_depinfo_build; [[ $code -eq 66 && $err == *"backslash"* ]]
}
no_depinfo_build() { echo built >>"$builds"; }
empty_depinfo_build() { echo built >>"$builds"; : >"$depinfo"; }
escaped_depinfo_build() { echo built >>"$builds"; printf '%s/debug/pigeon-node: %s/crates/a\\ b/src/lib.rs\n' "$workspace" "$workspace" >"$depinfo"; }
c11_a_node_that_does_not_build_is_refused_with_66() {
    fresh; decide pigeon-cli 1 0 failing_build; [[ $code -eq 66 && $err == *"did not build"* ]]
}
dotdot_build() { depinfo_with "$workspace/crates/net/src/../../cli/src/lib.rs"; }
c18_a_dotdot_path_of_a_file_of_another_crate_is_that_file() {
    # rustc lists a file pulled in by `#[path = "../../cli/src/lib.rs"]` in pigeon-net as it joined it
    fresh; decide pigeon-cli 1 0 dotdot_build
    [[ $code -eq 1 && $out == *"REMOVE (diff file in the node dep-info: crates/cli/src/lib.rs)"* ]]
}
symlink_build() { ln -s ../../cli/src/lib.rs "$workspace/crates/net/src/shared.rs"; depinfo_with "$workspace/crates/net/src/shared.rs"; }
c19_a_symlink_to_a_diff_file_in_the_dep_info_is_that_file() {
    fresh; decide pigeon-cli 1 0 symlink_build
    [[ $code -eq 1 && $out == *"REMOVE (diff file in the node dep-info: crates/cli/src/lib.rs)"* ]]
}
c20_a_diff_file_that_is_a_symlink_to_a_listed_file_is_that_file() {
    fresh; ln -s ../../net/src/lib.rs "$workspace/crates/cli/src/alias.rs"; write_diff crates/cli/src/alias.rs; decide pigeon-cli 1 0
    [[ $code -eq 1 && $out == *"REMOVE (diff file in the node dep-info: crates/cli/src/alias.rs)"* ]]
}
foreign_root_build() { echo built >>"$builds"; printf '/elsewhere/debug/pigeon-node: /elsewhere/crates/node/src/main.rs\n' >"$depinfo"; }
c21_a_dep_info_with_no_file_under_the_node_package_is_refused_with_66() {
    fresh; decide pigeon-cli 1 0 foreign_root_build; [[ $code -eq 66 && $err == *"not in the form read"* ]]
}
relative_build() { echo built >>"$builds"; printf '%s/debug/pigeon-node: crates/node/src/main.rs crates/net/src/lib.rs\n' "$workspace" >"$depinfo"; }
c22_a_relative_path_in_the_dep_info_is_refused_with_66() {
    fresh; decide pigeon-cli 1 0 relative_build; [[ $code -eq 66 && $err == *"relative path"* ]]
}
two_lines_build() { depinfo_with "$workspace/crates/net/src/lib.rs"; printf '%s/crates/cli/src/lib.rs:\n' "$workspace" >>"$depinfo"; }
c23_a_dep_info_of_two_lines_is_refused_with_66() {
    fresh; decide pigeon-cli 1 0 two_lines_build; [[ $code -eq 66 && $err == *"not one line"* ]]
}
no_target_build() { echo built >>"$builds"; printf '%s/crates/node/src/main.rs %s/crates/net/src/lib.rs\n' "$workspace" "$workspace" >"$depinfo"; }
c24_a_dep_info_without_the_target_and_colon_is_refused_with_66() {
    fresh; decide pigeon-cli 1 0 no_target_build; [[ $code -eq 66 && $err == *"does not start with an absolute target path and a colon"* ]]
}

prebuilt=$work/prebuilt
fresh_node() { # the recorded node: a regular file with one link in a plain directory
    rm -rf "$prebuilt" "$prebuilt.real"; mkdir -p "$prebuilt"; printf 'node bytes\n' >"$prebuilt/pigeon-node"
    recorded=$(pn_node_hash "$prebuilt")
}
check() { code=0; out=$(pn_check_unchanged "$recorded" "$prebuilt" "the scope" 2>"$work/err.txt") || code=$?; err=$(<"$work/err.txt"); }
c12_the_recorded_node_passes_the_compare() {
    fresh_node; [[ $recorded =~ ^[0-9a-f]{64}$ ]] || return 1
    check; [[ $code -eq 0 && $out == *"unchanged after the scope: sha256 $recorded"* ]]
}
c13_a_changed_byte_is_exit_67() {
    fresh_node; printf 'node bytez\n' >"$prebuilt/pigeon-node"; check
    [[ $code -eq 67 && $err == "PREBUILT-CHANGED $recorded "* ]]
}
c14_a_symlink_with_the_same_bytes_is_exit_67() {
    fresh_node; cp "$prebuilt/pigeon-node" "$work/other-node"; rm "$prebuilt/pigeon-node"; ln -s "$work/other-node" "$prebuilt/pigeon-node"; check
    [[ $code -eq 67 && $err == *"not a regular file"* ]]
}
c15_a_missing_node_is_exit_67() {
    fresh_node; rm "$prebuilt/pigeon-node"; check; [[ $code -eq 67 && $err == *"PREBUILT-CHANGED $recorded unreadable"* ]]
}
c16_a_second_link_to_the_node_is_exit_67() {
    fresh_node; ln "$prebuilt/pigeon-node" "$prebuilt/second-name"; check
    [[ $code -eq 67 && $err == *"more than one link"* ]]
}
c17_a_symlinked_prebuilt_directory_is_exit_67() {
    fresh_node; mv "$prebuilt" "$prebuilt.real"; ln -s "$prebuilt.real" "$prebuilt"; check
    [[ $code -eq 67 && $err == *"not a plain directory"* ]]
}

cases=(c01_a_package_that_only_starts_like_a_closure_package_keeps c02_a_package_of_the_closure_removes_and_builds_nothing
    c03_one_closure_package_among_the_scope_packages_removes c04_a_line_with_a_repeat_or_proc_macro_suffix_is_its_package
    c05_a_failed_cargo_tree_is_refused_with_66 c06_a_closure_without_the_node_line_is_refused_with_66
    c07_more_than_one_job_removes_and_one_or_none_keeps c08_a_diff_file_in_the_dep_info_removes
    c09_a_diff_file_that_is_no_exact_entry_of_the_dep_info_keeps c10_a_missing_empty_or_escaped_dep_info_is_refused_with_66
    c11_a_node_that_does_not_build_is_refused_with_66 c12_the_recorded_node_passes_the_compare c13_a_changed_byte_is_exit_67
    c14_a_symlink_with_the_same_bytes_is_exit_67 c15_a_missing_node_is_exit_67 c16_a_second_link_to_the_node_is_exit_67
    c17_a_symlinked_prebuilt_directory_is_exit_67 c18_a_dotdot_path_of_a_file_of_another_crate_is_that_file
    c19_a_symlink_to_a_diff_file_in_the_dep_info_is_that_file c20_a_diff_file_that_is_a_symlink_to_a_listed_file_is_that_file
    c21_a_dep_info_with_no_file_under_the_node_package_is_refused_with_66 c22_a_relative_path_in_the_dep_info_is_refused_with_66
    c23_a_dep_info_of_two_lines_is_refused_with_66 c24_a_dep_info_without_the_target_and_colon_is_refused_with_66)

# run_case <source file> <case>: the case runs in a subshell that has sourced that file, so a planted copy overrides the rule.
run_case() {
    # shellcheck disable=SC1090 # the file is the real script or its planted copy
    ( source "$1"; "$2" )
}
for case_name in "${cases[@]}"; do
    status=0; run_case "$source_file" "$case_name" || status=$?
    [[ $status -eq 0 ]] || fail "$case_name does not pass on the real file (status $status)"
done

# plant <name> <case> <old text> <new text>: the case must fail against a copy of the file with one occurrence of <old> replaced.
plant() {
    local name=$1 case_name=$2 copy=$work/planted-$1.sh status=0
    python3 -I - "$source_file" "$copy" "$3" "$4" <<'PY' || { fail "plant $name: its text is not (once) in the file"; return 0; }
import sys

text = open(sys.argv[1], encoding="utf-8").read()
if text.count(sys.argv[3]) != 1:
    sys.exit(1)
open(sys.argv[2], "w", encoding="utf-8").write(text.replace(sys.argv[3], sys.argv[4]))
PY
    run_case "$copy" "$case_name" || status=$?
    [[ $status -ne 0 ]] || fail "plant $name: the case $case_name still passes with the rule broken"
}
# shellcheck disable=SC2016 # the planted texts are the literal source text of the rule: nothing in them may expand here
plant_every_bug() {
    plant P1-substring-match c01_a_package_that_only_starts_like_a_closure_package_keeps \
        'if [[ -n ${closure[$package]:-} ]]; then inside+=("$package"); fi' 'if grep -q -- "$package" "$tree_file"; then inside+=("$package"); fi'
    plant P3-only-the-first-package-is-checked c03_one_closure_package_among_the_scope_packages_removes \
        'for package in "${scope[@]}"; do' 'for package in "${scope[0]}"; do'
    plant P4-the-suffix-is-not-stripped c04_a_line_with_a_repeat_or_proc_macro_suffix_is_its_package \
        "awk 'NF { print \$1 }'" "awk 'NF { print }'"
    plant P5a-a-failed-cargo-tree-is-accepted c05_a_failed_cargo_tree_is_refused_with_66 \
        'if [[ $tree_status -ne 0 ]]; then' 'if false; then'
    plant P5b-a-closure-without-the-node-is-accepted c06_a_closure_without_the_node_line_is_refused_with_66 \
        'if [[ -z ${closure[$pn_node_package]:-} ]]; then' 'if false; then'
    plant P6-jobs-2-keeps c07_more_than_one_job_removes_and_one_or_none_keeps \
        'elif [[ -n $jobs && $jobs != 1 ]]; then' 'elif false; then'
    plant P7-a-diff-file-in-the-dep-info-keeps c08_a_diff_file_in_the_dep_info_removes \
        'listing=$(pn_depinfo_hits "$diff" "$depinfo" "$root") || return 66' 'listing=0'
    plant P7b-the-match-is-a-prefix c09_a_diff_file_that_is_no_exact_entry_of_the_dep_info_keeps \
        '[[ -z ${seen[$resolved]:-} ]] || echo "$file"' 'grep -qF -- "$resolved" "$2" && echo "$file" || true'
    plant P13-raw-tokens-are-compared c18_a_dotdot_path_of_a_file_of_another_crate_is_that_file \
        "resolved=\$(printf '%s\\0' \"\${tokens[@]}\" | xargs -0 realpath -m --) ||" "resolved=\$(printf '%s\\n' \"\${tokens[@]}\") ||"
    plant P14-symlinks-are-not-resolved c19_a_symlink_to_a_diff_file_in_the_dep_info_is_that_file \
        'xargs -0 realpath -m --' 'xargs -0 realpath -m -s --'
    plant P15-the-diff-file-is-compared-raw c20_a_diff_file_that_is_a_symlink_to_a_listed_file_is_that_file \
        'resolved=$(realpath -m -- "$root/$file") ||' 'resolved=$(echo "$root/$file") ||'
    plant P16-no-anchor-on-the-node-package c21_a_dep_info_with_no_file_under_the_node_package_is_refused_with_66 \
        'if [[ $under_node -ne 1 ]]; then' 'if false; then'
    plant P17-a-relative-path-is-read c22_a_relative_path_in_the_dep_info_is_refused_with_66 \
        'if [[ $token != /* ]]; then' 'if false; then'
    plant P18-a-second-line-is-ignored c23_a_dep_info_of_two_lines_is_refused_with_66 \
        'if [[ ${#lines[@]} -ne 1 ]]; then' 'if false; then'
    plant P19-no-target-token-is-read c24_a_dep_info_without_the_target_and_colon_is_refused_with_66 \
        'if [[ ${tokens[0]} != /*: ]]; then' 'if false; then'
    plant P20-the-workspace-count-is-not-kept c09_a_diff_file_that_is_no_exact_entry_of_the_dep_info_keeps \
        'if [[ $token == "$root/"* ]]; then count=$((count + 1)); fi' ':'
    plant P5c-a-missing-dep-info-is-read-as-empty c10_a_missing_empty_or_escaped_dep_info_is_refused_with_66 \
        'if [[ ! -s $2 ]]; then' 'if false; then'
    plant P5d-an-escaped-dep-info-is-read c10_a_missing_empty_or_escaped_dep_info_is_refused_with_66 \
        "if grep -qF -- \$'\\\\' \"\$2\"; then" 'if false; then'
    plant P11-a-failed-node-build-is-ignored c11_a_node_that_does_not_build_is_refused_with_66 \
        '"$build" || { pn_refuse "the node did not build from the swept tree"; return 66; }' '"$build" || true'
    plant P12-the-node-is-built-for-a-scope-that-removes c02_a_package_of_the_closure_removes_and_builds_nothing \
        '        echo "prebuilt node: REMOVE ($reason)"
        return 1
' '        echo "prebuilt node: REMOVE ($reason)"
'
    plant P8a-a-changed-byte-passes c13_a_changed_byte_is_exit_67 \
        'if [[ $after != "$before" ]]; then' 'if false; then'
    plant P8b-a-symlink-passes c14_a_symlink_with_the_same_bytes_is_exit_67 \
        'if [[ -L $file || ! -f $file ]]; then' 'if [[ ! -f $file ]]; then'
    plant P8c-a-missing-file-passes c15_a_missing_node_is_exit_67 \
        'after=$(pn_node_hash "$2") || after=unreadable' 'after=$(pn_node_hash "$2") || after=$before'
    plant P8d-a-second-link-passes c16_a_second_link_to_the_node_is_exit_67 \
        'if [[ $(stat -c %h -- "$file") != 1 ]]; then' 'if false; then'
    plant P8e-a-symlinked-directory-passes c17_a_symlinked_prebuilt_directory_is_exit_67 \
        'if [[ -L $dir || ! -d $dir ]]; then' 'if [[ ! -d $dir ]]; then'
    plant P9-exit-67-is-lost c13_a_changed_byte_is_exit_67 'return 67' 'return 0'
}
plant_every_bug

# --- the wiring: the live text of the recipes (a comment line never counts) ---------------------------------------------------
# shellcheck disable=SC2016 # the needles are the literal text of the recipes: nothing in them may expand here
wiring_needles=(
    'source tools/dev/prebuilt-node.sh'
    "cargo tree --locked --offline -p pigeon-node -e normal,build --all-features --target all --prefix none --format '{p}'"
    'pn_decide "$package" "${MUTANTS_JOBS:-1}" "$tree_status" "$tree_file"'
    '[[ $node_kept -eq 0 ]] || pn_check_unchanged "$node_sha" "$prebuilt_dir" "the node step" || exit $?'
    '[[ $node_kept -eq 0 ]] || pn_check_unchanged "$node_sha" "$prebuilt_dir" "cargo-mutants" || exit $?'
    'exit "$mutants_status"'
)
# wiring_problems <justfile>: the needles that no live line holds, and the ci-selftest line.
wiring_problems() {
    local live needle recipe_lines
    live=$(grep -vE '^[[:space:]]*(#|$)' "$1" || true)
    for needle in "${wiring_needles[@]}"; do
        grep -qF -- "$needle" <<<"$live" || echo "no live line holds: $needle"
    done
    recipe_lines=$(awk '$0 ~ "^ci-selftest:" { inside = 1; next } inside && /^[^ \t#]/ { inside = 0 } inside { print }' "$1")
    grep -qxF '    bash tools/dev/prebuilt-node-selftest.sh' <<<"$recipe_lines" \
        || echo "the ci-selftest recipe does not run prebuilt-node-selftest.sh"
}
problems=$(wiring_problems "$JUSTFILE_UNDER_TEST")
[[ -z $problems ]] || fail "wiring: $problems"
# Each needle is proved by a planted copy that drops it (the line becomes a comment): the wiring check must name it.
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
# P2: the decision reads testpkgs instead of pkgs.
# shellcheck disable=SC2016 # sed program, nothing expands
sed 's/pn_decide "\$package"/pn_decide "$testpkgs"/' "$JUSTFILE_UNDER_TEST" >"$work/wiring.justfile"
[[ -n $(wiring_problems "$work/wiring.justfile") ]] || fail "P2: a recipe that decides on testpkgs passes the wiring check"
sed 's/^    bash tools\/dev\/prebuilt-node-selftest.sh$//' "$JUSTFILE_UNDER_TEST" >"$work/wiring.justfile"
[[ -n $(wiring_problems "$work/wiring.justfile") ]] || fail "a planted justfile without the ci-selftest line passes the wiring check"

if [[ $failures -ne 0 ]]; then
    echo "selftest: $failures failure(s)" >&2
    exit 1
fi
completed=1
echo "selftest: prebuilt-node.sh ok"
