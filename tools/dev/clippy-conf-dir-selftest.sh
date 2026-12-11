#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test checks for the clippy configuration directory variable. Why not a standard tool: plain bash with planted-bug
# copies of the script under test; bats is the candidate framework but is not in the ./dev image.
#
# Run by `just ci-selftest` (see below). It is the only
# file under tools/ that may spell the variable: the guard (tools/guards,
# `Rule::ClippyBans`) pins this file by the SHA-256 of its bytes, so an edit is a
# reviewed change that updates the digest in tools/guards/src/clippybans/member/conf_dir.rs.
# The guard also fails when the file is missing. Rust sources and the guard fixtures are the
# other places that spell it.
#
# Clippy reads the variable from the environment, so a value exported by a shell or a
# setup script would lint every stage against another clippy.toml and drop the ban
# list. The justfile removes it with its one `unexport` line; this file proves it takes effect in every recipe
# that runs clippy, the card-tier ones included.
#
# Named exception: the audit clippy pass of `just guards` points clippy at a
# generated configuration directory on purpose. It does that in one place, the Rust helper
# tools/guards/keylint/support/src/audit.rs (a Rust source, which the guard does not scan), by one
# `.env("CLIPPY_CONF_DIR", ...)` on the one `cargo clippy` command it starts; no script, recipe or
# other source names the variable for a run. `audit_pass_exception_checks` below proves that.
#
# This file holds that one job only. The clippy rows of `just clippy` (the reviewed list, its comparison
# with the justfile, the probe workspace) are proved by tools/dev/clippy-rows-selftest.sh, which does not
# spell the variable; this file sources it for `CLIPPY_ROWS` and `plant_clippy_env`.
# The entry point is `bash tools/dev/clippy-conf-dir-selftest.sh`, a step of
# `just ci-selftest`, which needs cargo and just: run it through ./dev. Sourced, only the functions are defined.
#
# The compiler oracle (tools/dev/lint-oracle.sh, ADR 0029) runs in the environment it inherited,
# so `clippy_oracle_environment_checks` (real cargo, a variable exported to an empty directory) proves that it
# names the case the variable breaks and that its recipe drops the variable.
#
# Uses from the caller: $here, $work, fail.

# shellcheck source=tools/dev/clippy-rows-selftest.sh
source "$(dirname "${BASH_SOURCE[0]}")/clippy-rows-selftest.sh"

# ---------------------------------------------------------------------------
# The docker-free part. A fake `cargo` records the variable of every `cargo clippy`
# call; every justfile recipe that runs clippy is driven with the variable exported to an
# empty clippy.toml, and must record none. The same checks run against planted copies that
# keep the variable, and must fail. The live proof of the card-tier clippy under an exported
# variable (a planted banned call is still refused) is a one-time proof, not a test.
# ---------------------------------------------------------------------------
# clippy_calls_unset <log> <want calls> <label>: every recorded call saw no variable.
clippy_calls_unset() {
    local log=$1 want=$2 label=$3 line count
    count=$(grep -c . "$log" || true)
    if [[ $count -ne $want ]]; then
        echo "$label: $count clippy calls recorded, want $want"
        return 1
    fi
    while IFS= read -r line; do
        if [[ ${line%%|*} != unset ]]; then
            echo "$label: a clippy call saw CLIPPY_CONF_DIR=${line%%|*} ($line)"
            return 1
        fi
    done <"$log"
}

# assert_clippy_recipes <justfile copy>: every recipe that runs clippy (with `--no-deps`: the oracle that
# `clippy` depends on is not the subject here, see `assert_oracle_stops_clippy`).
assert_clippy_recipes() {
    local justfile=$1 log=$clippy_env_dir/recipes.log recipe expected ran=0 found arguments
    : >"$log"
    # The count is the reviewed list plus the other rows (the `guards-self-tests` row and the two card-tier
    # recipes `card-clippy` and `card-clippy-wasm`), not the number of lines the file has: a row deleted
    # from the justfile would lower both sides of such a comparison and pass.
    expected=$((${#CLIPPY_ROWS[@]} + 3))
    found=$(grep -cE '^    [^#]*cargo clippy ' "$justfile" || true)
    [[ $found -eq $expected ]] || { echo "the justfile runs clippy on $found lines, the reviewed rows make $expected"; return 1; }
    for recipe in $(just --justfile "$justfile" --summary); do
        if just --justfile "$justfile" --show "$recipe" | grep -E '^    [^#]*cargo clippy ' >/dev/null; then
            ran=$((ran + 1))
            # `card-clippy` takes the crates it lints; any two names do for the fake cargo.
            arguments=(); if [[ $recipe == card-clippy ]]; then arguments=(pigeon-a pigeon-b); fi
            env PATH="$clippy_env_dir/bin:$PATH" CLIPPY_ENV_LOG="$log" CLIPPY_CONF_DIR="$clippy_env_dir/conf" \
                just --justfile "$justfile" --working-directory "$clippy_env_dir" --no-deps "$recipe" "${arguments[@]}" \
                >"$clippy_env_dir/recipe.out" 2>&1 \
                || { echo "recipe $recipe failed with the fake cargo: $(head -n 5 "$clippy_env_dir/recipe.out")"; return 1; }
        fi
    done
    [[ $ran -ge 1 && $expected -ge 1 ]] || { echo "no justfile recipe runs clippy (found $ran recipes, $expected lines)"; return 1; }
    clippy_calls_unset "$log" "$expected" "justfile clippy recipes"
}

# The named exception for the audit pass. assert_audit_pass_exception <keylint folder>: the folder holds
# exactly one line that names the variable, in audit.rs, as the `.env(...)` of the pass, and no shell
# script, justfile line or other Rust source of the folder names it.
assert_audit_pass_exception() {
    local folder=$1 hits
    hits=$(grep -rn 'CLIPPY_CONF_DIR' "$folder" --exclude-dir=fixtures --exclude-dir=target || true)
    if [[ $(printf '%s\n' "$hits" | grep -c .) -ne 1 ]]; then
        echo "the key-type lint folder must name the variable exactly once, found: ${hits:-nothing}"
        return 1
    fi
    case $hits in
        */support/src/audit.rs:*'.env("CLIPPY_CONF_DIR", configuration)'*) ;;
        *) echo "the one mention must be the .env(...) of the audit pass in support/src/audit.rs: $hits"; return 1 ;;
    esac
}

# plant_audit_exception <name> <file relative to the keylint folder> <text to append>: the copy of the
# keylint folder with the text appended must be refused.
plant_audit_exception() {
    local name=$1 file=$2 text=$3 copy
    copy=$clippy_env_dir/planted-audit-$name
    mkdir -p "$copy"
    # The checks run from the repository root (see clippy_conf_dir_selftest_main).
    (cd tools/guards/keylint && tar --exclude=target --exclude=fixtures -cf - .) | (cd "$copy" && tar -xf -)
    printf '%s\n' "$text" >>"$copy/$file"
    if assert_audit_pass_exception "$copy" >/dev/null 2>&1; then
        fail "planted audit-exception bug '$name' NOT caught (the check is vacuous)"
    else
        echo "ok: planted bug caught: audit-exception-$name"
    fi
}

audit_pass_exception_checks() {
    local folder=tools/guards/keylint
    if out=$(assert_audit_pass_exception "$folder" 2>&1); then
        echo "ok: only the audit pass helper names the clippy configuration variable in the key-type lint folder"
    else
        fail "$out"
    fi
    plant_audit_exception second-mention-in-a-stage-script lib-stages.sh 'export CLIPPY_CONF_DIR=/tmp/other'
    plant_audit_exception second-mention-in-the-helper support/src/audit.rs '// .env("CLIPPY_CONF_DIR", configuration)'
    plant_audit_exception mention-in-another-source support/src/main.rs '// CLIPPY_CONF_DIR'
}

# Writes the fake cargo of the docker-free checks into `$clippy_env_dir/bin`: every `cargo clippy` call writes
# "<variable or unset>|<arguments>" to `$CLIPPY_ENV_LOG`.
clippy_fake_cargo() {
    mkdir -p "$clippy_env_dir/bin"
    cat >"$clippy_env_dir/bin/cargo" <<'SH'
#!/usr/bin/env bash
# Fake cargo: every `cargo clippy` call writes "<variable or unset>|<arguments>".
if [ "${1:-}" = clippy ]; then
    printf '%s|%s\n' "${CLIPPY_CONF_DIR-unset}" "$*" >>"$CLIPPY_ENV_LOG"
fi
exit 0
SH
    chmod +x "$clippy_env_dir/bin/cargo"
}

# Runs the docker-free checks; the caller defines $work, $here and fail. `just` is required: a missing tool is a
# failure, never a skipped check.
clippy_conf_dir_fake_checks() {
    # shellcheck disable=SC2154
    clippy_env_dir=$work/clippy-env
    mkdir -p "$clippy_env_dir/bin" "$clippy_env_dir/conf"
    : >"$clippy_env_dir/conf/clippy.toml"
    # The `guards` recipe ends with the key-type lint (`guards-keylint`, whose stages are the `keylint-*` recipes): a no-op stand-in for
    # the library that the recipes source, `tools/guards/keylint/lib.sh`.
    mkdir -p "$clippy_env_dir/tools/guards/keylint"
    : >"$clippy_env_dir/tools/guards/keylint/lib.sh"
    # The recipes that build the guard tool clean it first: a no-op stand-in for that script.
    mkdir -p "$clippy_env_dir/tools/dev"
    : >"$clippy_env_dir/tools/dev/guards-clean.sh"
    clippy_fake_cargo

    # The recorder itself works: a call that keeps the variable is seen.
    : >"$clippy_env_dir/recorder.log"
    CLIPPY_ENV_LOG="$clippy_env_dir/recorder.log" CLIPPY_CONF_DIR=/x "$clippy_env_dir/bin/cargo" clippy
    [[ $(<"$clippy_env_dir/recorder.log") == "/x|clippy" ]] || fail "clippy env recorder does not record the variable"

    audit_pass_exception_checks
    if command -v just >/dev/null; then
        if out=$(assert_clippy_recipes "$here/../../justfile" 2>&1); then
            echo "ok: every justfile recipe that runs clippy does it without the variable"
        else
            fail "$out"
        fi
        plant_clippy_env recipes-keep-the-variable assert_clippy_recipes "$here/../../justfile" 'unexport CLIPPY_CONF_DIR' ''
        plant_clippy_env recipes-lose-a-row assert_clippy_recipes "$here/../../justfile" '    cargo clippy -p pigeon-node --release --locked -- -D warnings
' ''
    else
        fail "just is not installed: the justfile clippy recipes cannot be checked (run it through ./dev)"
    fi
}

# The oracle inherits the whole environment (case P7): a clippy configuration directory
# exported to an empty folder drops the ban list of the planted crate, and the oracle must name it. Run
# through the recipe (`just lint-oracle`), the one `unexport` line of the justfile removes the variable and the
# oracle is green: the same control the rows have.
clippy_oracle_environment_checks() {
    local empty=$work/oracle-empty-conf status=0 output
    mkdir -p "$empty"
    : >"$empty/clippy.toml"
    output=$(CLIPPY_CONF_DIR=$empty bash tools/dev/lint-oracle.sh 2>&1) || status=$?
    if [[ $status -ne 0 && $output == *"case ban did not refuse the planted code"* ]]; then
        echo "ok: the oracle names the ban case when the variable points clippy at an empty directory"
    else
        fail "oracle, variable exported to an empty directory: status $status, output: $(printf '%s\n' "$output" | head -n 5)"
    fi
    status=0
    output=$(CLIPPY_CONF_DIR=$empty just lint-oracle 2>&1) || status=$?
    if [[ $status -eq 0 ]]; then
        echo "ok: the lint-oracle recipe drops the variable, so the oracle is green with it exported"
    else
        fail "oracle recipe, variable exported to an empty directory: status $status, output: $(printf '%s\n' "$output" | head -n 5)"
    fi
}

# The entry point: `bash tools/dev/clippy-conf-dir-selftest.sh`, run through ./dev (needs cargo, just and the
# target components of the image). A missing tool is a failure, never a skipped check.
clippy_conf_dir_selftest_main() {
    local root tool
    root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
    here=$root/tools/dev
    failures=0
    fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }
    for tool in cargo just python3; do
        command -v "$tool" >/dev/null || { echo "clippy configuration directory self-test: $tool is not installed (run it through ./dev)" >&2; exit 2; }
    done
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    clippy_env_dir=$work/clippy-env
    mkdir -p "$clippy_env_dir"
    cd "$root"
    clippy_conf_dir_fake_checks
    clippy_oracle_environment_checks
    [[ $failures -eq 0 ]] || { echo "clippy configuration directory self-test: $failures failure(s)" >&2; exit 1; }
    echo "clippy configuration directory self-test: ok"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    clippy_conf_dir_selftest_main
fi
