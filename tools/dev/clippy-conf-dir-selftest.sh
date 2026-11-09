#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test checks for the clippy configuration directory variable (PS-791, PS-789).
#
# Sourced by tools/dev/ci-crate-selftest.sh (its second half is also an entry point, see below). It is the only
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
# The clippy rows of `just clippy` (PS-912) live in the second half of this file: the reviewed list of
# rows, its comparison with the justfile, and the probe workspace that runs every row against planted
# code. That half is also an entry point (`bash tools/dev/clippy-conf-dir-selftest.sh`, the last step of
# `just ci-selftest`, which needs cargo: run it through ./dev). Sourced, only the docker-free
# checks of the first half run.
#
# The compiler oracle (tools/dev/lint-oracle.sh, ADR 0004 section 10) is a dependency of the `clippy` recipe and
# sources `CLIPPY_ROWS` from this file. It cannot judge its own recipe (a shebang line on `lint-oracle` swallows
# its red), so what ties it to `clippy` is proved here: `oracle_checks` (docker-free, a stub oracle and planted
# recipes) and `clippy_oracle_environment_checks` (real cargo, a variable exported to an empty directory).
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

# assert_clippy_recipes <justfile copy>: every recipe that runs clippy (with `--no-deps`: the oracle that
# `clippy` depends on is not the subject here, see `assert_oracle_stops_clippy`).
assert_clippy_recipes() {
    local justfile=$1 log=$clippy_env_dir/recipes.log recipe expected ran=0 found
    : >"$log"
    # The count is the reviewed list plus the one `guards` row, not the number of lines the file has: a
    # row deleted from the justfile would lower both sides of such a comparison and pass.
    expected=$((${#CLIPPY_ROWS[@]} + 1))
    found=$(grep -cE '^    [^#]*cargo clippy ' "$justfile" || true)
    [[ $found -eq $expected ]] || { echo "the justfile runs clippy on $found lines, the reviewed rows make $expected"; return 1; }
    for recipe in $(just --justfile "$justfile" --summary); do
        if just --justfile "$justfile" --show "$recipe" | grep -E '^    [^#]*cargo clippy ' >/dev/null; then
            ran=$((ran + 1))
            env PATH="$clippy_env_dir/bin:$PATH" CLIPPY_ENV_LOG="$log" CLIPPY_CONF_DIR="$clippy_env_dir/conf" \
                just --justfile "$justfile" --working-directory "$clippy_env_dir" --no-deps "$recipe" \
                >"$clippy_env_dir/recipe.out" 2>&1 \
                || { echo "recipe $recipe failed with the fake cargo: $(head -n 5 "$clippy_env_dir/recipe.out")"; return 1; }
        fi
    done
    [[ $ran -ge 1 && $expected -ge 1 ]] || { echo "no justfile recipe runs clippy (found $ran recipes, $expected lines)"; return 1; }
    clippy_calls_unset "$log" "$expected" "justfile clippy recipes"
}

# assert_clippy_rows_fail_the_recipe <justfile copy>: a red row turns `just clippy` red, whatever shape the
# recipe has. The text of the rows cannot show this: a shebang line (or a `[script(...)]` attribute) makes
# just run the whole body as one script without `-e`, and only the last row's status would count. A fake
# cargo exits 101 for one row at a time; the recipe must exit non-zero for each of the reviewed rows, and
# must have run that row. With every row green it must exit 0 (a recipe that always fails proves nothing).
# `--no-deps`: the dependency `lint-oracle` is the subject of `assert_oracle_stops_clippy`, and its script is
# not in this folder.
assert_clippy_rows_fail_the_recipe() {
    local justfile=$1 entry label row log=$clippy_env_dir/red.log
    mkdir -p "$clippy_env_dir/redbin"
    cat >"$clippy_env_dir/redbin/cargo" <<'SH'
#!/usr/bin/env bash
# Fake cargo: records every `cargo clippy` call and exits 101 for the one whose arguments are CLIPPY_RED_ARGS.
if [ "${1:-}" = clippy ]; then
    printf '%s\n' "$*" >>"$CLIPPY_RED_LOG"
    if [ "$*" = "${CLIPPY_RED_ARGS:-}" ]; then
        echo "fake cargo: red row" >&2
        exit 101
    fi
fi
exit 0
SH
    chmod +x "$clippy_env_dir/redbin/cargo"
    : >"$log"
    env PATH="$clippy_env_dir/redbin:$PATH" CLIPPY_RED_ARGS= CLIPPY_RED_LOG="$log" \
        just --justfile "$justfile" --working-directory "$clippy_env_dir" --no-deps clippy >"$clippy_env_dir/red.out" 2>&1 \
        || { echo "the clippy recipe fails with every row green: $(head -n 5 "$clippy_env_dir/red.out")"; return 1; }
    for entry in "${CLIPPY_ROWS[@]}"; do
        label=${entry%%|*}
        row=${entry#*|}
        row=${row#cargo }
        : >"$log"
        if env PATH="$clippy_env_dir/redbin:$PATH" CLIPPY_RED_ARGS="$row" CLIPPY_RED_LOG="$log" \
            just --justfile "$justfile" --working-directory "$clippy_env_dir" --no-deps clippy >"$clippy_env_dir/red.out" 2>&1; then
            echo "a red '$label' row does not turn the clippy recipe red"
            return 1
        fi
        grep -qxF -- "$row" "$log" || { echo "the clippy recipe never ran the '$label' row"; return 1; }
    done
}

# assert_oracle_stops_clippy <justfile copy>: `just clippy` runs the oracle first, and a red oracle stops it
# before any row. A stub oracle (the recipe runs `bash tools/dev/lint-oracle.sh` in the working directory)
# records that it ran and exits 101; a fake cargo records every clippy call. The recipe must exit non-zero
# with the stub having run and no clippy call made. The text of the recipe cannot show this: the oracle cannot
# judge its own recipe (a shebang line on `lint-oracle` swallows its red), so it is proved by running.
# The control, a green stub, must let the recipe run every reviewed row.
assert_oracle_stops_clippy() {
    local justfile=$1 folder=$clippy_env_dir/oracle-stop log=$clippy_env_dir/oracle-stop.log
    rm -rf "$folder"
    mkdir -p "$folder/tools/dev"
    cat >"$folder/tools/dev/lint-oracle.sh" <<'SH'
#!/usr/bin/env bash
# Stub oracle: records that it ran and exits with the code the test asks for.
touch oracle-ran
exit "${ORACLE_STUB_EXIT:-0}"
SH
    : >"$log"
    if ORACLE_STUB_EXIT=0 PATH="$clippy_env_dir/bin:$PATH" CLIPPY_ENV_LOG="$log" \
        just --justfile "$justfile" --working-directory "$folder" clippy >"$folder/green.out" 2>&1; then
        :
    else
        echo "the clippy recipe fails with a green oracle: $(head -n 5 "$folder/green.out")"
        return 1
    fi
    [[ -e $folder/oracle-ran ]] || { echo "the clippy recipe never ran the oracle"; return 1; }
    [[ $(grep -c . "$log" || true) -eq ${#CLIPPY_ROWS[@]} ]] \
        || { echo "with a green oracle the recipe ran $(grep -c . "$log" || true) rows, want ${#CLIPPY_ROWS[@]}"; return 1; }
    rm -f "$folder/oracle-ran"
    : >"$log"
    if ORACLE_STUB_EXIT=101 PATH="$clippy_env_dir/bin:$PATH" CLIPPY_ENV_LOG="$log" \
        just --justfile "$justfile" --working-directory "$folder" clippy >"$folder/red.out" 2>&1; then
        echo "a red oracle does not turn the clippy recipe red"
        return 1
    fi
    [[ -e $folder/oracle-ran ]] || { echo "the clippy recipe never ran the oracle (red run)"; return 1; }
    [[ $(grep -c . "$log" || true) -eq 0 ]] || { echo "a red oracle did not stop the rows: $(grep -c . "$log" || true) clippy calls"; return 1; }
}

# assert_ci_stages_keep_clippy <justfile copy>: the stage list of `just ci` holds the word `clippy`, so the
# stage that depends on the oracle runs at all.
assert_ci_stages_keep_clippy() {
    local stages
    stages=$(just --justfile "$1" --evaluate ci_stages) || { echo "the justfile has no ci_stages"; return 1; }
    case " $stages " in
        *" clippy "*) ;;
        *) echo "ci_stages has no clippy stage: $stages"; return 1 ;;
    esac
}

# plant_clippy_env <name> <kind: stage|recipes|rows|redrows|oracle|stages> <file> <exact text> <replacement>: the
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
    case $kind in
        stage) check=assert_clippy_stage ;;
        recipes) check=assert_clippy_recipes ;;
        rows) check=assert_clippy_rows_listed ;;
        redrows) check=assert_clippy_rows_fail_the_recipe ;;
        oracle) check=assert_oracle_stops_clippy ;;
        stages) check=assert_ci_stages_keep_clippy ;;
        *) fail "planted clippy-env bug '$name': unknown kind $kind"; return 0 ;;
    esac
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

# The oracle is the dependency of `clippy` and its red stops every row (SL-HOLD-PS956). The oracle cannot
# check its own recipe, so these controls live here, next to the rows check.
oracle_checks() {
    local justfile="$here/../../justfile" oracle_recipe=$'\nlint-oracle:\n    bash tools/dev/lint-oracle.sh\n'
    if out=$(assert_oracle_stops_clippy "$justfile" 2>&1); then
        echo "ok: a red oracle stops the clippy recipe before any row, a green one lets the ${#CLIPPY_ROWS[@]} rows run"
    else
        fail "$out"
    fi
    if out=$(assert_ci_stages_keep_clippy "$justfile" 2>&1); then
        echo "ok: the stage list of just ci keeps the clippy stage"
    else
        fail "$out"
    fi
    plant_clippy_env oracle-dependency-removed oracle "$justfile" $'\nclippy: lint-oracle\n' $'\nclippy:\n'
    plant_clippy_env oracle-recipe-with-a-shebang oracle "$justfile" "$oracle_recipe" $'\nlint-oracle:\n    #!/usr/bin/env bash\n    bash tools/dev/lint-oracle.sh\n    true\n'
    plant_clippy_env oracle-recipe-with-a-script-attribute oracle "$justfile" "$oracle_recipe" $'\n[script("bash")]\nlint-oracle:\n    bash tools/dev/lint-oracle.sh\n    true\n'
    plant_clippy_env oracle-recipe-defined-twice oracle "$justfile" "$oracle_recipe" "$oracle_recipe"$'\nset allow-duplicate-recipes\n\nlint-oracle:\n    true\n'
    plant_clippy_env stage-list-loses-clippy stages "$justfile" 'ci_stages := "fmt clippy deny' 'ci_stages := "fmt deny'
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
# failure, never a skipped check (SL-PS956-REV finding 6).
clippy_conf_dir_fake_checks() {
    # shellcheck disable=SC2154
    clippy_env_dir=$work/clippy-env
    mkdir -p "$clippy_env_dir/bin" "$clippy_env_dir/conf"
    : >"$clippy_env_dir/conf/clippy.toml"
    # The `guards` recipe ends with the key-type lint (PS-796): a no-op stand-in for its script.
    mkdir -p "$clippy_env_dir/tools/guards/keylint"
    : >"$clippy_env_dir/tools/guards/keylint/run.sh"
    # The recipes that build the guard tool clean it first (PS-953): a no-op stand-in for that script.
    mkdir -p "$clippy_env_dir/tools/dev"
    : >"$clippy_env_dir/tools/dev/guards-clean.sh"
    clippy_fake_cargo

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
        plant_clippy_env recipes-lose-a-row recipes "$here/../../justfile" '    cargo clippy -p pigeon-node --release --locked -- -D warnings
' ''
        if out=$(assert_clippy_rows_fail_the_recipe "$here/../../justfile" 2>&1); then
            echo "ok: a red row turns the clippy recipe red, for each of the ${#CLIPPY_ROWS[@]} reviewed rows"
        else
            fail "$out"
        fi
        plant_clippy_env recipe-with-a-shebang redrows "$here/../../justfile" $'\nclippy: lint-oracle\n' $'\nclippy: lint-oracle\n    #!/usr/bin/env bash\n'
        plant_clippy_env recipe-with-a-script-attribute redrows "$here/../../justfile" $'\nclippy: lint-oracle\n' $'\n[script("bash")]\nclippy: lint-oracle\n'
    else
        fail "just is not installed: the justfile clippy recipes cannot be checked (run it through ./dev)"
    fi
}

# ---------------------------------------------------------------------------
# The clippy rows of `just clippy` (PS-912, spec section 2.2).
#
# `--workspace --all-targets` is one cargo invocation: it unifies the dev-dependency features (so code
# under `cfg(not(feature = "test-support"))` is compiled out of it), it compiles the dev profile only
# (so `cfg(not(debug_assertions))` is never seen) and the host target only (so `cfg(windows)` and
# `cfg(target_os = "macos")` are never seen). Each row below reads code that the others cannot reach.
# The list is the reviewed one: the recipe must run exactly these lines (`assert_clippy_rows_listed`),
# and the probe workspace runs each of them against code planted where only that row can see it.
# ---------------------------------------------------------------------------
# label|text, in the order of the recipe.
CLIPPY_ROWS=(
    'workspace|cargo clippy --workspace --all-targets --locked -- -D warnings'
    'wasm|cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --locked --no-deps -- -D warnings'
    'node|cargo clippy -p pigeon-node --locked -- -D warnings'
    'cli|cargo clippy -p pigeon-cli --locked -- -D warnings'
    'node-release|cargo clippy -p pigeon-node --release --locked -- -D warnings'
    'cli-release|cargo clippy -p pigeon-cli --release --locked -- -D warnings'
    'windows|cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --locked --no-deps -- -D warnings'
    'macos|cargo clippy -p pigeon-platform --target aarch64-apple-darwin --locked --no-deps -- -D warnings'
    'win32|cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings'
)

# assert_clippy_rows_listed <justfile copy>: the `clippy` recipe runs exactly the reviewed rows, each once.
assert_clippy_rows_listed() {
    local justfile=$1 actual wanted
    actual=$(just --justfile "$justfile" --show clippy | grep -E '^    cargo clippy ' | sed 's/^    //' | sort)
    wanted=$(printf '%s\n' "${CLIPPY_ROWS[@]#*|}" | sort)
    if [[ $actual != "$wanted" ]]; then
        printf 'the clippy recipe does not run exactly the reviewed rows.\nrecipe:\n%s\nreviewed:\n%s\n' "$actual" "$wanted"
        return 1
    fi
}

# rows_probe_write <probe workspace> <clean copy of its crates> <repository root>: members named like the
# real ones, so that the `-p` arguments of the rows resolve unchanged. node and cli carry a dev-dependency
# on themselves that switches `test-support` on, the way the real dev-dependencies do; platform is plain;
# win32 is the real crate (its lints table, its `cfg(windows)` half), resolved offline from the image.
rows_probe_write() {
    local probe=$1 clean=$2 root=$3 crate
    mkdir -p "$probe/crates"
    {
        printf '[workspace]\nresolver = "3"\nmembers = ["crates/node", "crates/cli", "crates/platform", "crates/win32"]\n\n'
        awk '/^\[workspace.package\]/ { inside = 1 } inside && /^$/ { exit } inside' "$root/Cargo.toml"
        printf '\n[workspace.lints.rust]\nunsafe_code = "forbid"\n'
        printf '\n[workspace.dependencies]\n'
        grep -E '^(tempfile|zeroize) = ' "$root/Cargo.toml"
    } >"$probe/Cargo.toml"
    for crate in node cli platform; do
        mkdir -p "$probe/crates/$crate/src"
        printf '//! Probe crate of the clippy rows self-test.\npub const PROBE: u8 = 1;\n' >"$probe/crates/$crate/src/lib.rs"
        printf 'disallowed-methods = [{ path = "std::process::exit", reason = "planted ban" }]\n' >"$probe/crates/$crate/clippy.toml"
        printf '[package]\nname = "pigeon-%s"\nversion.workspace = true\nedition.workspace = true\npublish.workspace = true\n\n[lints]\nworkspace = true\n' "$crate" >"$probe/crates/$crate/Cargo.toml"
    done
    for crate in node cli; do
        printf '\n[dependencies]\npigeon-platform = { path = "../platform" }\n\n[features]\ntest-support = []\n\n[dev-dependencies]\npigeon-%s = { path = ".", features = ["test-support"] }\n' "$crate" >>"$probe/crates/$crate/Cargo.toml"
    done
    cp -R "$root/crates/win32" "$probe/crates/win32"
    (cd "$probe" && cargo generate-lockfile --offline) || return 1
    cp -R "$probe/crates" "$clean"
}

# rows_plant_call <crate> <attribute>: a call the crate's clippy.toml bans, under the attribute.
rows_plant_call() {
    printf '\n%s\npub fn planted() {\n    std::process::exit(0)\n}\n' "$2" >>"$rows_ws/crates/$1/src/lib.rs"
}

# An `unsafe` block without a `// SAFETY:` comment in the Windows half of the real crate.
rows_plant_win32_unsafe() {
    local sys=$rows_ws/crates/win32/src/sys
    printf '\nmod planted;\n' >>"$sys/mod.rs"
    printf '//! An unsafe block with no safety comment.\n#[allow(dead_code)]\npub(crate) fn planted(pointer: *const u8) -> u8 {\n    unsafe { *pointer }\n}\n' >"$sys/planted.rs"
}

# A source `allow(unsafe_code)` under the inherited workspace `forbid`: only a cap can lift the
# E0453 refusal, so every row that builds the probe platform is the compiler oracle of row 7.
rows_plant_platform_allow_unsafe() {
    printf '\nstatic PLANTED_ZERO: u8 = 0;\n\n/// Reads a byte.\n#[allow(unsafe_code)]\npub fn planted() -> u8 {\n    // SAFETY: planted; reads a static through a raw pointer.\n    unsafe { core::ptr::read(&raw const PLANTED_ZERO) }\n}\n' >>"$rows_ws/crates/platform/src/lib.rs"
}

# rows_probe_run_row <row text>: sets rows_status and rows_output. Its own target folder and no compiler
# wrapper: nothing of a planted build reaches the shared target volume or the shared cache. The inherited
# environment is kept, so a cap exported by the caller reaches every row (the negative control of row 7).
rows_probe_run_row() {
    rows_status=0
    rows_output=$(cd "$rows_ws" && env -u CLIPPY_CONF_DIR RUSTC_WRAPPER= CARGO_TARGET_DIR="$rows_target" bash -c "$1" 2>&1) || rows_status=$?
}

# rows_probe_case <name> <labels that must be red> <text the red output must hold> <plant command...>:
# plants into a fresh copy of the crates, then every row is red exactly when its label is listed. A red
# row without the marker (a missing target, an unresolved dependency) is a failure, not a catch.
rows_probe_case() {
    local name=$1 red=$2 marker=$3 entry label bad=0
    shift 3
    rm -rf "$rows_ws/crates"
    cp -R "$rows_clean" "$rows_ws/crates"
    "$@"
    for entry in "${CLIPPY_ROWS[@]}"; do
        label=${entry%%|*}
        rows_probe_run_row "${entry#*|}"
        if [[ " $red " == *" $label "* ]]; then
            if [[ $rows_status -eq 0 ]]; then
                fail "clippy rows, $name: row '$label' is green, it must be red"
                bad=1
            elif [[ $rows_output != *"$marker"* ]]; then
                fail "clippy rows, $name: row '$label' failed without '$marker': $(printf '%s\n' "$rows_output" | head -n 5)"
                bad=1
            fi
        elif [[ $rows_status -ne 0 ]]; then
            fail "clippy rows, $name: row '$label' is red, it must be green: $(printf '%s\n' "$rows_output" | head -n 5)"
            bad=1
        fi
    done
    [[ $bad -eq 1 ]] || echo "ok: clippy rows, $name: red on [${red:-none}], green on every other row"
}

# rows_cap_control <name> <RUSTFLAGS value>: the negative control of the cap oracle. The planted source
# `allow(unsafe_code)` is built by the `workspace` row with the cap exported in RUSTFLAGS; the row must go
# green, which proves the oracle sees the cap: with such a cap exported to the whole self-test, the oracle
# case above fails on that row. A cap that no longer lifts the forbid makes this control fail instead.
rows_cap_control() {
    local name=$1 flags=$2
    rm -rf "$rows_ws/crates"
    cp -R "$rows_clean" "$rows_ws/crates"
    rows_plant_platform_allow_unsafe
    RUSTFLAGS=$flags rows_probe_run_row "${CLIPPY_ROWS[0]#*|}"
    if [[ $rows_status -eq 0 ]]; then
        echo "ok: clippy rows, $name: the workspace row is green under the exported cap, so the oracle case fails on it"
    else
        fail "clippy rows, $name: the workspace row is red under the exported cap, the oracle has nothing to catch: $(printf '%s\n' "$rows_output" | head -n 5)"
    fi
}

clippy_rows_probe_checks() {
    local root=$1 cap_flag
    rows_ws=$work/rows/ws
    rows_clean=$work/rows/clean
    rows_target=$work/rows/target
    mkdir -p "$rows_ws"
    rows_probe_write "$rows_ws" "$rows_clean" "$root" || { fail "clippy rows: the probe workspace does not resolve offline"; return 0; }
    rows_probe_case "clean probe" "" "" true
    rows_probe_case "node: banned call outside test-support (the dev-dependency feature hides it from --all-targets)" \
        "node node-release" "planted ban" rows_plant_call node '#[cfg(not(feature = "test-support"))]'
    rows_probe_case "cli: banned call outside test-support" \
        "cli cli-release" "planted ban" rows_plant_call cli '#[cfg(not(feature = "test-support"))]'
    rows_probe_case "node: banned call in release-only code" \
        "node-release" "planted ban" rows_plant_call node '#[cfg(not(debug_assertions))]'
    rows_probe_case "cli: banned call in release-only code" \
        "cli-release" "planted ban" rows_plant_call cli '#[cfg(not(debug_assertions))]'
    rows_probe_case "platform: banned call under cfg(windows)" \
        "windows" "planted ban" rows_plant_call platform '#[cfg(windows)]'
    rows_probe_case "platform: banned call under cfg(target_os = macos)" \
        "macos" "planted ban" rows_plant_call platform '#[cfg(target_os = "macos")]'
    rows_probe_case "win32: unsafe block without a SAFETY comment in src/sys" \
        "win32" "undocumented_unsafe_blocks" rows_plant_win32_unsafe
    # The cap oracle of ADR 0004 section 10 row 7: the inherited forbid refuses the source
    # `allow(unsafe_code)` with E0453. A lint cap exported by the caller (at level deny in RUSTFLAGS, or an
    # `@argfile` in RUSTFLAGS that holds it) turns a row green, and rows_probe_case then fails: that is
    # the negative control, not a second way to pass.
    rows_probe_case "platform: a source allow(unsafe_code) under the inherited forbid" \
        "workspace wasm node cli node-release cli-release windows macos" "E0453" rows_plant_platform_allow_unsafe
    # The flag is assembled at run time: the lint-suppression rule reads this file as a build file and would
    # take the written flag for a cap of the build (ADR 0004 section 10, row 6: a flag assembled at run time).
    cap_flag="--cap-$(printf '%s' lints)"
    printf '%s\n' "$cap_flag=allow" >"$work/rows/cap.args"
    rows_cap_control "negative control, RUSTFLAGS with the cap at level deny" "$cap_flag deny"
    rows_cap_control "negative control, RUSTFLAGS=@argfile holding the cap" "@$work/rows/cap.args"
}

# The oracle inherits the whole environment (SL-HOLD-PS956, case P7): a clippy configuration directory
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
# target components of the image). A missing tool is a failure, never a skipped row.
clippy_rows_selftest_main() {
    local root tool
    root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
    here=$root/tools/dev
    failures=0
    fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }
    for tool in cargo just python3; do
        command -v "$tool" >/dev/null || { echo "clippy rows self-test: $tool is not installed (run it through ./dev)" >&2; exit 2; }
    done
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    clippy_env_dir=$work/clippy-env
    mkdir -p "$clippy_env_dir"
    cd "$root"
    if out=$(assert_clippy_rows_listed "$root/justfile" 2>&1); then
        echo "ok: the clippy recipe runs exactly the ${#CLIPPY_ROWS[@]} reviewed rows"
    else
        fail "$out"
    fi
    plant_clippy_env rows-lose-the-windows-row rows "$root/justfile" '    cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --locked --no-deps -- -D warnings
' ''
    plant_clippy_env rows-lose-the-release-flag rows "$root/justfile" 'cargo clippy -p pigeon-cli --release --locked' 'cargo clippy -p pigeon-cli --locked'
    plant_clippy_env rows-gain-all-targets rows "$root/justfile" '    cargo clippy -p pigeon-node --locked -- -D warnings' '    cargo clippy -p pigeon-node --all-targets --locked -- -D warnings'
    plant_clippy_env rows-lint-the-wrong-package rows "$root/justfile" 'cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets' 'cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --no-deps'
    clippy_rows_probe_checks "$root"
    clippy_fake_cargo
    oracle_checks
    clippy_oracle_environment_checks
    [[ $failures -eq 0 ]] || { echo "clippy rows self-test: $failures failure(s)" >&2; exit 1; }
    echo "clippy rows self-test: ok"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    clippy_rows_selftest_main
fi
