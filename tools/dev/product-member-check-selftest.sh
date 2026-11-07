#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/product-member-check.sh (card PS-782).
# Run: bash tools/dev/product-member-check-selftest.sh
#
# A stub `cargo` first on PATH stands in for the toolchain: it answers
# `cargo metadata` with a fixture workspace and records every other call, so the
# test sees exactly which cargo command lines the script starts. The rules shown,
# each with a clean case and a planted bad one:
#   - one cargo invocation per member, never two `-p` in one line (unified features);
#   - only `--locked --lib/--bins`: no dev targets, no feature switch, no workspace flag;
#   - target flags follow the member's targets (cdylib counts as a library; a member
#     without a library or a binary is skipped with a reason);
#   - every failing member is reported, the run goes on after a failure, exit 1;
#   - an empty run, unusable metadata and an unknown member name never pass.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
checker=$here/product-member-check.sh

work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/product-member-selftest.XXXXXX")" && pwd -P)
# A shell error in the middle of the run must not end the self-test with status
# 0: it counts as passed only after its last case.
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

# A fixture workspace: a library, a binary, a library plus a binary, a cdylib, a
# proc-macro, a member with neither (a test-only package) and one package that
# is not a workspace member.
write_metadata() { # write_metadata <file>
    python3 -I - "$1" <<'PY'
import json
import sys


def package(name, kinds):
    return {
        "name": name,
        "id": "path+file:///w/%s#%s@0.0.0" % (name, name),
        "targets": [{"name": name, "kind": [kind]} for kind in kinds],
    }


packages = [
    package("pigeon-libonly", ["lib"]),
    package("pigeon-bin", ["bin"]),
    package("pigeon-both", ["lib", "bin"]),
    package("pigeon-addon", ["cdylib"]),
    package("pigeon-macro", ["proc-macro"]),
    package("pigeon-testsonly", ["test", "example"]),
    package("external", ["lib"]),
]
members = [item["id"] for item in packages if item["name"] != "external"]
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({"packages": packages, "workspace_members": members}, handle)
PY
}

mkdir -p "$work/bin"
write_metadata "$work/metadata.json"
cat >"$work/bin/cargo" <<'STUB'
#!/usr/bin/env bash
# Stub cargo of product-member-check-selftest.sh.
if [[ ${1:-} == metadata ]]; then
    if [[ -n ${STUB_METADATA_FAILS:-} ]]; then
        exit 101
    fi
    cat "$STUB_METADATA"
    exit 0
fi
printf '%s\n' "$*" >>"$STUB_LOG"
if [[ -n ${STUB_DRAIN_STDIN:-} ]]; then
    cat >/dev/null
fi
for name in ${STUB_FAIL:-}; do
    if [[ " $* " == *" -p $name "* ]]; then
        echo "error[E0425]: stub compile error in $name"
        exit 101
    fi
done
exit 0
STUB
chmod +x "$work/bin/cargo"

# run_checker <name> <failing members> [member...]: runs the script under the stub;
# the output is $work/<name>.out, the calls $work/<name>.log, the status in `code`.
run_checker() {
    local name=$1 failing=$2
    shift 2
    : >"$work/$name.log"
    code=0
    PATH="$work/bin:$PATH" STUB_METADATA="$work/metadata.json" STUB_LOG="$work/$name.log" \
        STUB_FAIL="$failing" bash "$checker" "$@" >"$work/$name.out" 2>&1 || code=$?
}

# --- every member, one cargo call each -------------------------------------------
run_checker all ""
[[ $code -eq 0 ]] || fail "all members clean: exit $code: $(cat "$work/all.out")"
want=$(printf '%s\n' \
    'check -p pigeon-addon --locked --lib' \
    'check -p pigeon-bin --locked --bins' \
    'check -p pigeon-both --locked --lib --bins' \
    'check -p pigeon-libonly --locked --lib' \
    'check -p pigeon-macro --locked --lib')
if [[ $(cat "$work/all.log") != "$want" ]]; then
    fail "all members: the cargo calls differ (want '<' then the real log):
$(diff <(printf '%s\n' "$want") "$work/all.log" || true)"
fi
grep -qF 'SKIP pigeon-testsonly: has no library and no binary target' "$work/all.out" \
    || fail "a member without a library or a binary was not skipped with a reason: $(cat "$work/all.out")"
if grep -q 'external' "$work/all.log" "$work/all.out"; then
    fail "a package that is not a workspace member was checked"
fi
grep -qF 'all 5 members passed alone' "$work/all.out" || fail "summary line missing: $(cat "$work/all.out")"

# --- the shape of every call -------------------------------------------------------
while IFS= read -r line; do
    [[ $line == "check -p "* ]] || {
        fail "call is not 'cargo check -p ...': $line"
        continue
    }
    [[ $(grep -o -- ' -p ' <<<" $line" | wc -l) -eq 1 ]] || fail "more than one -p in one call (unified features): $line"
    [[ $line == *" --locked"* ]] || fail "call without --locked: $line"
    for banned in --all-targets --tests --test --bin --benches --bench --examples --example --workspace --all --features --all-features --no-default-features --release; do
        [[ " $line " != *" $banned "* ]] || fail "call carries $banned: $line"
    done
done <"$work/all.log"
[[ $(wc -l <"$work/all.log") -eq 5 ]] || fail "want 5 cargo calls, one per checkable member: $(cat "$work/all.log")"

# --- failures: all reported, the run goes on ---------------------------------------
run_checker fail2 "pigeon-addon pigeon-macro"
[[ $code -eq 1 ]] || fail "two failing members: exit $code, want 1"
for member in pigeon-addon pigeon-macro; do
    grep -qF "FAIL $member" "$work/fail2.out" || fail "failing member $member not reported: $(cat "$work/fail2.out")"
done
grep -qF 'FAILED: 2 of 5 members: pigeon-addon pigeon-macro' "$work/fail2.out" \
    || fail "failure summary lacks the failing members: $(cat "$work/fail2.out")"
grep -qF 'PASS pigeon-libonly' "$work/fail2.out" || fail "a member after the first failure was not reported as checked"
[[ $(wc -l <"$work/fail2.log") -eq 5 ]] || fail "the run stopped after the first failure: $(cat "$work/fail2.log")"
grep -qF 'stub compile error in pigeon-addon' "$work/fail2.out" \
    || fail "cargo's own output of a failing member was swallowed"

run_checker fail-last "pigeon-macro"
[[ $code -eq 1 ]] || fail "the last member failing alone: exit $code, want 1"

# --- a cargo that drains stdin must not end the run early (review LOW 1) -------------
# The plan is read from stdin by the loop; cargo gets /dev/null, so every member is
# still checked and the summary counts them all.
: >"$work/drain.log"
code=0
PATH="$work/bin:$PATH" STUB_METADATA="$work/metadata.json" STUB_LOG="$work/drain.log" STUB_DRAIN_STDIN=1 \
    bash "$checker" >"$work/drain.out" 2>&1 || code=$?
[[ $code -eq 0 ]] || fail "stdin-draining cargo: exit $code: $(cat "$work/drain.out")"
[[ $(wc -l <"$work/drain.log") -eq 5 ]] || fail "stdin-draining cargo: members were skipped: $(cat "$work/drain.log")"
grep -qF 'all 5 members passed alone' "$work/drain.out" || fail "stdin-draining cargo: wrong summary: $(cat "$work/drain.out")"

# --- named members ------------------------------------------------------------------
run_checker named "" pigeon-libonly pigeon-both
[[ $code -eq 0 ]] || fail "named members: exit $code: $(cat "$work/named.out")"
want=$(printf '%s\n' 'check -p pigeon-both --locked --lib --bins' 'check -p pigeon-libonly --locked --lib')
[[ $(cat "$work/named.log") == "$want" ]] || fail "named members: wrong calls: $(cat "$work/named.log")"

run_checker typo "" pigeon-libonly pigeon-nodee
[[ $code -eq 2 ]] || fail "unknown member name: exit $code, want 2"
grep -qF 'not a workspace member: pigeon-nodee' "$work/typo.out" || fail "unknown member: no message: $(cat "$work/typo.out")"
[[ ! -s $work/typo.log ]] || fail "unknown member: cargo check ran anyway"

run_checker external "" external
[[ $code -eq 2 ]] || fail "a dependency named as a member: exit $code, want 2"

run_checker named-skipped "" pigeon-testsonly
[[ $code -eq 1 ]] || fail "only a member without targets named: exit $code, want 1 (nothing checked)"
grep -qF 'no member was checked' "$work/named-skipped.out" || fail "nothing checked: no message: $(cat "$work/named-skipped.out")"

# --- unusable metadata never passes ---------------------------------------------------
code=0
PATH="$work/bin:$PATH" STUB_METADATA="$work/metadata.json" STUB_METADATA_FAILS=1 STUB_LOG="$work/meta-fails.log" \
    bash "$checker" >"$work/meta-fails.out" 2>&1 || code=$?
[[ $code -eq 2 ]] || fail "cargo metadata failing: exit $code, want 2"

for broken in '' 'not json' '[]' '{"packages":[],"workspace_members":[]}' '{"packages":[{"name":"a","id":"x","targets":[]}],"workspace_members":["y"]}'; do
    printf '%s' "$broken" >"$work/broken.json"
    code=0
    PATH="$work/bin:$PATH" STUB_METADATA="$work/broken.json" STUB_LOG="$work/broken.log" \
        bash "$checker" >"$work/broken.out" 2>&1 || code=$?
    [[ $code -eq 2 ]] || fail "metadata '$broken': exit $code, want 2: $(cat "$work/broken.out")"
done

# A workspace whose members all lack a checkable target is an empty run.
python3 -I - "$work/empty-targets.json" <<'PY'
import json
import sys

package = {"name": "only", "id": "p#only@0", "targets": [{"name": "t", "kind": ["test"]}]}
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({"packages": [package], "workspace_members": ["p#only@0"]}, handle)
PY
code=0
PATH="$work/bin:$PATH" STUB_METADATA="$work/empty-targets.json" STUB_LOG="$work/empty-targets.log" \
    bash "$checker" >"$work/empty-targets.out" 2>&1 || code=$?
[[ $code -eq 1 ]] || fail "a workspace with nothing to check: exit $code, want 1"

# --- the wiring: the recipes run the check and its self-test -----------------------------
# `product` runs the real check (and `product-artifact-check.sh wiring` keeps it
# there); `ci-selftest` runs this file. A recipe that dropped either would leave
# the check unrun while every other stage stays green.
recipe_body() { # recipe_body <name>: the indented lines of a justfile recipe
    awk -v name="$1" '
        $0 ~ "^" name ":" { inside = 1; next }
        inside && /^[^ \t#]/ { inside = 0 }
        inside && /^[ \t]+[^ \t#]/ { print }
    ' "$root/justfile"
}
recipe_body product | grep -xF '    bash tools/dev/product-member-check.sh' >/dev/null \
    || fail "the product recipe does not run product-member-check.sh alone on a line"
recipe_body product | grep -xF '    bash tools/dev/product-member-check-selftest.sh' >/dev/null \
    || fail "the product recipe does not run the self-test of product-member-check.sh"
recipe_body ci-selftest | grep -xF '    bash tools/dev/product-member-check-selftest.sh' >/dev/null \
    || fail "the ci-selftest recipe does not run product-member-check-selftest.sh"

if [[ $failures -ne 0 ]]; then
    echo "selftest: $failures failure(s)" >&2
    exit 1
fi
completed=1
echo "selftest: product-member-check.sh ok"
