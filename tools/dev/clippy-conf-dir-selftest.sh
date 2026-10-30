#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test checks for the clippy configuration directory variable (PS-791, PS-789).
#
# Sourced by tools/dev/ci-crate-selftest.sh; not meant to run alone. It is the only
# file under tools/ that may spell the variable: the guard (tools/guards,
# `Rule::ClippyBans`) pins this file by the SHA-256 of its bytes, so an edit is a
# reviewed change that updates the digest in member.rs. Rust sources and the guard
# fixtures are the other places that spell it.
#
# Clippy reads the variable from the environment, so a value exported by a shell or a
# setup script would lint every stage against another clippy.toml and drop the ban
# list. The justfile removes it with its one `unexport` line, ci-crate.sh with its
# one `unset` line; this file proves both take effect.
#
# Named exception (PS-796 criterion 12): the audit clippy pass of `just guards` points clippy at a
# generated configuration directory on purpose. It does that in one place, the Rust helper
# tools/guards/keylint/support/src/audit.rs (a Rust source, which the guard does not scan), by one
# `.env("CLIPPY_CONF_DIR", ...)` on the one `cargo clippy` command it starts; no script, recipe or
# other source names the variable for a run. `audit_pass_exception_checks` below proves that.
#
# Uses from the caller: $here, $work, fail, live_* helpers, cc_* functions.

# The stage with the variable exported to an empty clippy.toml (it must drop it).
live_clippy_with_empty_conf() {
    # shellcheck disable=SC2154
    CLIPPY_CONF_DIR=$live_scratch/empty-conf cc_stage_clippy
}

# The same clippy command without the removal: the empty clippy.toml replaces the member's.
live_clippy_keeping_empty_conf() {
    cc_collect_packages
    CLIPPY_CONF_DIR=$live_scratch/empty-conf cargo clippy --locked --all-targets "${CC_P_ARGS[@]}" -- -D warnings
}

# The live part, run inside the live scratch workspace of the live mode (real cargo
# and clippy). A ban in a member's clippy.toml must hold when the environment points
# clippy at another file. The variable is exported to an empty clippy.toml; the
# stage drops it, so the planted call is still refused. The control runs the same
# clippy command with the variable kept: it passes, which shows the ban is only
# seen because the stage removed the variable.
clippy_conf_dir_live_checks() {
    mkdir -p "$live_scratch/empty-conf"
    : >"$live_scratch/empty-conf/clippy.toml"
    # shellcheck disable=SC2154
    printf 'disallowed-methods = [{ path = "std::process::exit", reason = "planted ban" }]\n' >"$live_ws/c/clippy.toml"
    cat >>"$live_ws/c/src/lib.rs" <<'RS'

/// Calls the function the member's clippy.toml bans.
pub fn quit() {
    std::process::exit(0)
}
RS
    live_stage "planted banned call, no variable" fail cc_stage_clippy
    grep -qF 'planted ban' "$live_scratch/stage.log" || live_fail "planted banned call: clippy did not name the ban"
    live_stage "planted banned call, variable exported to an empty clippy.toml" fail live_clippy_with_empty_conf
    grep -qF 'planted ban' "$live_scratch/stage.log" || live_fail "planted banned call with the variable exported: the ban was not applied"
    live_stage "control: the same clippy run keeping the variable misses the ban" pass live_clippy_keeping_empty_conf
    rm -f "$live_ws/c/clippy.toml"
    live_write_good
}

# ---------------------------------------------------------------------------
# The docker-free part. A fake `cargo` records the variable of every `cargo clippy`
# call; the stage (ci-crate.sh) and every justfile recipe that runs clippy are driven
# with the variable exported to an empty clippy.toml, and must record none. The same
# checks run against planted copies that keep the variable, and must fail.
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

# assert_clippy_stage <ci-crate.sh copy>: the card-tier clippy stage, host and wasm run.
assert_clippy_stage() {
    local script=$1 calls_log=$clippy_env_dir/stage.log
    : >"$calls_log"
    (
        # shellcheck source=tools/dev/ci-crate.sh
        source "$script"
        # shellcheck disable=SC2034
        CC_PLAN=0
        # shellcheck disable=SC2034
        CC_CLOSURE=(pigeon-platform pigeon-crypto)
        PATH="$clippy_env_dir/bin:$PATH" CLIPPY_ENV_LOG="$calls_log" CLIPPY_CONF_DIR="$clippy_env_dir/conf" cc_stage_clippy
    ) || { echo "the clippy stage failed with the fake cargo"; return 1; }
    clippy_calls_unset "$calls_log" 2 "ci-crate clippy stage"
}

# assert_clippy_recipes <justfile copy>: every recipe that runs clippy.
assert_clippy_recipes() {
    local justfile=$1 log=$clippy_env_dir/recipes.log recipe expected ran=0
    : >"$log"
    expected=$(grep -cE '^    [^#]*cargo clippy ' "$justfile" || true)
    for recipe in $(just --justfile "$justfile" --summary); do
        if just --justfile "$justfile" --show "$recipe" | grep -qE '^    [^#]*cargo clippy '; then
            ran=$((ran + 1))
            env PATH="$clippy_env_dir/bin:$PATH" CLIPPY_ENV_LOG="$log" CLIPPY_CONF_DIR="$clippy_env_dir/conf" \
                just --justfile "$justfile" --working-directory "$clippy_env_dir" "$recipe" \
                >"$clippy_env_dir/recipe.out" 2>&1 \
                || { echo "recipe $recipe failed with the fake cargo: $(head -n 5 "$clippy_env_dir/recipe.out")"; return 1; }
        fi
    done
    [[ $ran -ge 1 && $expected -ge 1 ]] || { echo "no justfile recipe runs clippy (found $ran recipes, $expected lines)"; return 1; }
    clippy_calls_unset "$log" "$expected" "justfile clippy recipes"
}

# plant_clippy_env <name> <kind: stage|recipes> <file> <exact text> <replacement>: the
# checks must reject the copy. The text must exist exactly once.
plant_clippy_env() {
    local name=$1 kind=$2 source_file=$3 needle=$4 replacement=$5 check copy
    # ci-crate.sh sources ci-stages.sh from its own directory.
    mkdir -p "$clippy_env_dir/planted-$name"
    # shellcheck disable=SC2154
    cp "$here/ci-stages.sh" "$clippy_env_dir/planted-$name/"
    copy=$clippy_env_dir/planted-$name/$(basename "$source_file")
    python3 -I -c '
import sys

source, target, needle, replacement = sys.argv[1:]
text = open(source, encoding="utf-8").read()
if text.count(needle) != 1:
    sys.exit("planted bug: %d matches of %r in %s" % (text.count(needle), needle, source))
open(target, "w", encoding="utf-8").write(text.replace(needle, replacement))
' "$source_file" "$copy" "$needle" "$replacement" || { fail "planted clippy-env bug '$name' did not change its file"; return 0; }
    if [[ $kind == stage ]]; then check=assert_clippy_stage; else check=assert_clippy_recipes; fi
    if "$check" "$copy" >/dev/null 2>&1; then
        fail "planted clippy-env bug '$name' NOT caught (the checks are vacuous)"
    else
        echo "ok: planted bug caught: clippy-env-$name"
    fi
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
    # The checks run from the repository root (see ci-crate-selftest.sh).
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
    plant_audit_exception second-mention-in-run-script run.sh 'export CLIPPY_CONF_DIR=/tmp/other'
    plant_audit_exception second-mention-in-the-helper support/src/audit.rs '// .env("CLIPPY_CONF_DIR", configuration)'
    plant_audit_exception mention-in-another-source support/src/main.rs '// CLIPPY_CONF_DIR'
}

# Runs the docker-free checks; the caller defines $work, $here and fail.
clippy_conf_dir_fake_checks() {
    # shellcheck disable=SC2154
    clippy_env_dir=$work/clippy-env
    mkdir -p "$clippy_env_dir/bin" "$clippy_env_dir/conf"
    : >"$clippy_env_dir/conf/clippy.toml"
    # The `guards` recipe ends with the key-type lint (PS-796): a no-op stand-in for its script.
    mkdir -p "$clippy_env_dir/tools/guards/keylint"
    : >"$clippy_env_dir/tools/guards/keylint/run.sh"
    cat >"$clippy_env_dir/bin/cargo" <<'SH'
#!/usr/bin/env bash
# Fake cargo: every `cargo clippy` call writes "<variable or unset>|<arguments>".
if [ "${1:-}" = clippy ]; then
    printf '%s|%s\n' "${CLIPPY_CONF_DIR-unset}" "$*" >>"$CLIPPY_ENV_LOG"
fi
exit 0
SH
    chmod +x "$clippy_env_dir/bin/cargo"

    # The recorder itself works: a call that keeps the variable is seen.
    : >"$clippy_env_dir/recorder.log"
    CLIPPY_ENV_LOG="$clippy_env_dir/recorder.log" CLIPPY_CONF_DIR=/x "$clippy_env_dir/bin/cargo" clippy
    [[ $(<"$clippy_env_dir/recorder.log") == "/x|clippy" ]] || fail "clippy env recorder does not record the variable"

    if out=$(assert_clippy_stage "$here/ci-crate.sh" 2>&1); then
        echo "ok: the card-tier clippy stage runs both clippy calls without the variable"
    else
        fail "$out"
    fi
    plant_clippy_env stage-keeps-the-variable stage "$here/ci-crate.sh" '        unset CLIPPY_CONF_DIR
' ''
    plant_clippy_env stage-skips-the-subshell stage "$here/ci-crate.sh" '    (
        unset CLIPPY_CONF_DIR
        cc_run_clippy
    )' '    cc_run_clippy'
    audit_pass_exception_checks
    if command -v just >/dev/null; then
        if out=$(assert_clippy_recipes "$here/../../justfile" 2>&1); then
            echo "ok: every justfile recipe that runs clippy does it without the variable"
        else
            fail "$out"
        fi
        plant_clippy_env recipes-keep-the-variable recipes "$here/../../justfile" 'unexport CLIPPY_CONF_DIR' ''
    else
        echo "skip: justfile clippy recipes (just is not installed; ./dev just ci-selftest runs them)"
    fi
}
