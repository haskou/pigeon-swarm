#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of the clippy rows of `just clippy` (spec section 2.2, ADR 0004 section 8): the one reviewed
# table of the twelve rows (`CLIPPY_ROWS`), its comparison with the justfile, the red-row and oracle-order
# checks of the recipe, and the probe workspace that runs every row against code planted where only that
# row can see it.
#
# It is one of the two files that hold the clippy proofs, one job each. The other,
# tools/dev/clippy-conf-dir-selftest.sh, proves that the clippy configuration directory variable never
# reaches a row; it is pinned by digest because it spells that variable, and this file never does.
#
# `CLIPPY_ROWS` is the only place the rows are written as data. The compiler oracle
# (tools/dev/lint-oracle.sh) sources it and derives its passes from it; `assert_clippy_rows_listed` compares
# `just --show clippy` with it; the test
# `every_recipe_row_has_no_unexpected_configuration_warning` of tools/guards/tests/clippy_bans reads the
# rows from `just --show clippy` itself; docs/dev.md and the CI probe point at the recipe.
#
# Run: `bash tools/dev/clippy-rows-selftest.sh` through ./dev (needs cargo, just and the target components
# of the image); `bash tools/dev/lint-oracle-selftest.sh`, a step of `just ci-selftest`, runs it as its last
# step. Sourced (by tools/dev/lint-oracle.sh, its self-test and the configuration directory self-test),
# only the functions and `CLIPPY_ROWS` are defined.
#
# The compiler oracle is a dependency of the `clippy` recipe. It cannot judge its own recipe (a shebang
# line on `lint-oracle` swallows its red), so what ties it to `clippy` is proved here:
# `assert_oracle_stops_clippy` and `assert_ci_stages_keep_clippy`.
#
# Uses from the caller: $here, $work, $clippy_env_dir, fail.

# ---------------------------------------------------------------------------
# The clippy rows of `just clippy` (spec section 2.2).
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
    'workspace-release|cargo clippy --workspace --all-targets --release --locked -- -D warnings'
    'wasm-release|cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --release --locked --no-deps -- -D warnings'
    'windows|cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --all-targets --locked --no-deps -- -D warnings'
    'macos|cargo clippy -p pigeon-platform --target aarch64-apple-darwin --all-targets --locked --no-deps -- -D warnings'
    'win32|cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings'
    'darwin|cargo clippy -p pigeon-darwin --target aarch64-apple-darwin --all-targets --locked -- -D warnings'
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

# plant_clippy_env <name> <check function> <file> <exact text> <replacement>: the check must reject the
# copy of the file with the text replaced. The text must exist exactly once.
plant_clippy_env() {
    local name=$1 check=$2 source_file=$3 needle=$4 replacement=$5 copy
    declare -F "$check" >/dev/null || { fail "planted clippy-env bug '$name': no check function $check"; return 0; }
    mkdir -p "$clippy_env_dir/planted-$name"
    copy=$clippy_env_dir/planted-$name/$(basename "$source_file")
    python3 -I -c '
import sys

source, target, needle, replacement = sys.argv[1:]
text = open(source, encoding="utf-8").read()
if text.count(needle) != 1:
    sys.exit("planted bug: %d matches of %r in %s" % (text.count(needle), needle, source))
open(target, "w", encoding="utf-8").write(text.replace(needle, replacement))
' "$source_file" "$copy" "$needle" "$replacement" || { fail "planted clippy-env bug '$name' did not change its file"; return 0; }
    if "$check" "$copy" >/dev/null 2>&1; then
        fail "planted clippy-env bug '$name' NOT caught (the checks are vacuous)"
    else
        echo "ok: planted bug caught: clippy-env-$name"
    fi
}

# The oracle is the dependency of `clippy` and its red stops every row. The oracle cannot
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
    plant_clippy_env oracle-dependency-removed assert_oracle_stops_clippy "$justfile" $'\nclippy: lint-oracle\n' $'\nclippy:\n'
    plant_clippy_env oracle-recipe-with-a-shebang assert_oracle_stops_clippy "$justfile" "$oracle_recipe" $'\nlint-oracle:\n    #!/usr/bin/env bash\n    bash tools/dev/lint-oracle.sh\n    true\n'
    plant_clippy_env oracle-recipe-with-a-script-attribute assert_oracle_stops_clippy "$justfile" "$oracle_recipe" $'\n[script("bash")]\nlint-oracle:\n    bash tools/dev/lint-oracle.sh\n    true\n'
    plant_clippy_env oracle-recipe-defined-twice assert_oracle_stops_clippy "$justfile" "$oracle_recipe" "$oracle_recipe"$'\nset allow-duplicate-recipes\n\nlint-oracle:\n    true\n'
    plant_clippy_env stage-list-loses-clippy assert_ci_stages_keep_clippy "$justfile" 'ci_stages := "fmt clippy deny' 'ci_stages := "fmt deny'
}

# Writes the fake cargo of the oracle-order check into `$clippy_env_dir/bin`: every `cargo clippy` call
# writes its arguments to `$CLIPPY_ENV_LOG`.
clippy_rows_fake_cargo() {
    mkdir -p "$clippy_env_dir/bin"
    cat >"$clippy_env_dir/bin/cargo" <<'SH'
#!/usr/bin/env bash
# Fake cargo: every `cargo clippy` call writes its arguments.
if [ "${1:-}" = clippy ]; then
    printf '%s\n' "$*" >>"$CLIPPY_ENV_LOG"
fi
exit 0
SH
    chmod +x "$clippy_env_dir/bin/cargo"
}

# A red row turns the recipe red, whatever shape the recipe has; a shebang or a script attribute on the
# recipe hides it.
clippy_recipe_shape_checks() {
    local justfile="$here/../../justfile"
    if out=$(assert_clippy_rows_fail_the_recipe "$justfile" 2>&1); then
        echo "ok: a red row turns the clippy recipe red, for each of the ${#CLIPPY_ROWS[@]} reviewed rows"
    else
        fail "$out"
    fi
    plant_clippy_env recipe-with-a-shebang assert_clippy_rows_fail_the_recipe "$justfile" $'\nclippy: lint-oracle\n' $'\nclippy: lint-oracle\n    #!/usr/bin/env bash\n'
    plant_clippy_env recipe-with-a-script-attribute assert_clippy_rows_fail_the_recipe "$justfile" $'\nclippy: lint-oracle\n' $'\n[script("bash")]\nclippy: lint-oracle\n'
}

# rows_probe_write <probe workspace> <clean copy of its crates> <repository root>: members named like the
# real ones, so that the `-p` arguments of the rows resolve unchanged. node and cli carry a dev-dependency
# on themselves that switches `test-support` on, the way the real dev-dependencies do; platform is plain;
# win32 and darwin are the real crates (their lints tables, their `cfg(windows)` and
# `cfg(target_os = "macos")` halves), resolved offline from the image.
rows_probe_write() {
    local probe=$1 clean=$2 root=$3 crate
    mkdir -p "$probe/crates"
    {
        printf '[workspace]\nresolver = "3"\nmembers = ["crates/node", "crates/cli", "crates/platform", "crates/win32", "crates/darwin"]\n\n'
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
    cp -R "$root/crates/darwin" "$probe/crates/darwin"
    (cd "$probe" && cargo generate-lockfile --offline) || return 1
    cp -R "$probe/crates" "$clean"
}

# rows_plant_call <crate> <attribute>: a call the crate's clippy.toml bans, under the attribute.
rows_plant_call() {
    printf '\n%s\npub fn planted() {\n    std::process::exit(0)\n}\n' "$2" >>"$rows_ws/crates/$1/src/lib.rs"
}

# rows_plant_test_error <crate> <attribute>: a type error in a test module of the crate, under the attribute.
# Only a row that builds test code (`--all-targets`) for the cfg of the attribute can see it.
rows_plant_test_error() {
    printf '\n%s\nmod planted_tests {\n    #[test]\n    fn planted() {\n        let _: u8 = "planted type error";\n    }\n}\n' "$2" >>"$rows_ws/crates/$1/src/lib.rs"
}

# An `unsafe` block without a `// SAFETY:` comment in the Windows half of the real crate.
rows_plant_win32_unsafe() {
    local sys=$rows_ws/crates/win32/src/sys
    printf '\nmod planted;\n' >>"$sys/mod.rs"
    printf '//! An unsafe block with no safety comment.\n#[allow(dead_code)]\npub(crate) fn planted(pointer: *const u8) -> u8 {\n    unsafe { *pointer }\n}\n' >"$sys/planted.rs"
}

# An `unsafe` block without a `// SAFETY:` comment in a family module of the macOS half of the real crate.
rows_plant_darwin_unsafe() {
    printf '\n#[allow(dead_code)]\npub(crate) fn planted(pointer: *const u8) -> u8 {\n    unsafe { *pointer }\n}\n' >>"$rows_ws/crates/darwin/src/sys/acl.rs"
}

# rows_plant_darwin_os_random <statement>: a call of an operating-system generator of `libc` in a family
# module of the macOS half; one case per crate-specific entry of crates/darwin/clippy.toml, which refuse
# them (ADR 0013 section 3.1 rule 4). These cases are also what holds the four entries on the Apple row:
# the `[[unreachable]]` rows of tools/guards/clippy-bans.toml that excuse them on a Linux host are keyed
# by member and unit, not by target.
rows_plant_darwin_os_random() {
    printf '\n#[allow(dead_code)]\npub(crate) fn planted(buffer: &mut [u8; 4]) {\n    // SAFETY: planted; the buffer holds four writable bytes.\n    %s\n}\n' "$1" >>"$rows_ws/crates/darwin/src/sys/ptrace.rs"
}

# A new file of the macOS half without its own reviewed `allow(unsafe_code)` line: the lint stays `deny`.
rows_plant_darwin_unreviewed_module() {
    local sys=$rows_ws/crates/darwin/src/sys
    printf '\npub(crate) mod planted;\n' >>"$sys/mod.rs"
    printf '//! A family module without its allow.\n#[allow(dead_code)]\npub(crate) fn planted(pointer: *const u8) -> u8 {\n    // SAFETY: planted.\n    unsafe { *pointer }\n}\n' >"$sys/planted.rs"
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
    rows_output=$(cd "$rows_ws" && env RUSTC_WRAPPER= CARGO_TARGET_DIR="$rows_target" bash -c "$1" 2>&1) || rows_status=$?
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
        "node-release workspace-release" "planted ban" rows_plant_call node '#[cfg(not(debug_assertions))]'
    rows_probe_case "cli: banned call in release-only code" \
        "cli-release workspace-release" "planted ban" rows_plant_call cli '#[cfg(not(debug_assertions))]'
    rows_probe_case "platform: banned call in release-only code (every release row that builds the platform)" \
        "node-release cli-release workspace-release wasm-release" "planted ban" rows_plant_call platform '#[cfg(not(debug_assertions))]'
    rows_probe_case "platform: banned call in release-only code of the wasm target: the wasm release row alone" \
        "wasm-release" "planted ban" rows_plant_call platform '#[cfg(all(target_family = "wasm", not(debug_assertions)))]'
    rows_probe_case "platform: banned call under cfg(windows)" \
        "windows" "planted ban" rows_plant_call platform '#[cfg(windows)]'
    rows_probe_case "platform: banned call under cfg(target_os = macos)" \
        "macos" "planted ban" rows_plant_call platform '#[cfg(target_os = "macos")]'
    rows_probe_case "platform: type error in a test under cfg(all(test, windows)): the Windows row alone reads it" \
        "windows" "E0308" rows_plant_test_error platform '#[cfg(all(test, windows))]'
    rows_probe_case "platform: type error in a test under cfg(all(test, target_os = macos)): the macOS row alone reads it" \
        "macos" "E0308" rows_plant_test_error platform '#[cfg(all(test, target_os = "macos"))]'
    rows_probe_case "platform: type error in a test under cfg(test): every row with --all-targets reads it" \
        "workspace workspace-release windows macos" "E0308" rows_plant_test_error platform '#[cfg(test)]'
    rows_probe_case "win32: unsafe block without a SAFETY comment in src/sys" \
        "win32" "undocumented_unsafe_blocks" rows_plant_win32_unsafe
    rows_probe_case "darwin: unsafe block without a SAFETY comment in src/sys" \
        "darwin" "undocumented_unsafe_blocks" rows_plant_darwin_unsafe
    rows_probe_case "darwin: libc::arc4random_buf in a src/sys module" \
        "darwin" "\`libc::arc4random_buf\`" rows_plant_darwin_os_random \
        'unsafe { libc::arc4random_buf(buffer.as_mut_ptr().cast(), 4) }'
    rows_probe_case "darwin: libc::arc4random in a src/sys module" \
        "darwin" "\`libc::arc4random\`" rows_plant_darwin_os_random \
        'buffer[0] = unsafe { libc::arc4random() }.to_le_bytes()[0];'
    rows_probe_case "darwin: libc::arc4random_uniform in a src/sys module" \
        "darwin" "\`libc::arc4random_uniform\`" rows_plant_darwin_os_random \
        'buffer[0] = unsafe { libc::arc4random_uniform(4) }.to_le_bytes()[0];'
    rows_probe_case "darwin: libc::CCRandomGenerateBytes in a src/sys module" \
        "darwin" "\`libc::CCRandomGenerateBytes\`" rows_plant_darwin_os_random \
        'let _status: i32 = unsafe { libc::CCRandomGenerateBytes(buffer.as_mut_ptr().cast(), 4) };'
    rows_probe_case "darwin: unsafe block in a src/sys module without its own allow line" \
        "darwin" "usage of an \`unsafe\` block" rows_plant_darwin_unreviewed_module
    # The cap oracle of ADR 0029 row 7: the inherited forbid refuses the source
    # `allow(unsafe_code)` with E0453. A lint cap exported by the caller (at level deny in RUSTFLAGS, or an
    # `@argfile` in RUSTFLAGS that holds it) turns a row green, and rows_probe_case then fails: that is
    # the negative control, not a second way to pass.
    rows_probe_case "platform: a source allow(unsafe_code) under the inherited forbid" \
        "workspace wasm node cli node-release cli-release workspace-release wasm-release windows macos" "E0453" rows_plant_platform_allow_unsafe
    # The flag is assembled at run time, so this file never spells a cap that a reader could take for a cap of
    # the build (ADR 0029, row 6: a flag assembled at run time).
    cap_flag="--cap-$(printf '%s' lints)"
    printf '%s\n' "$cap_flag=allow" >"$work/rows/cap.args"
    rows_cap_control "negative control, RUSTFLAGS with the cap at level deny" "$cap_flag deny"
    rows_cap_control "negative control, RUSTFLAGS=@argfile holding the cap" "@$work/rows/cap.args"
}

# The entry point: `bash tools/dev/clippy-rows-selftest.sh`, run through ./dev (needs cargo, just and the
# target components of the image). A missing tool is a failure, never a skipped row.
clippy_rows_selftest_main() {
    local root tool name
    root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
    here=$root/tools/dev
    failures=0
    fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }
    for tool in cargo just python3; do
        command -v "$tool" >/dev/null || { echo "clippy rows self-test: $tool is not installed (run it through ./dev)" >&2; exit 2; }
    done
    # The probe runs the rows with the inherited environment (a cap exported by the caller must reach
    # every row, the negative control of the cap oracle), so a variable that points clippy at another
    # configuration would turn every planted case green. The configuration directory self-test proves the
    # recipes never pass it; here the run refuses to start when any clippy variable is exported.
    for name in $(compgen -e); do
        if [[ $name == CLIPPY_* ]]; then
            echo "clippy rows self-test: $name is exported; unset it (the probe needs the ban list of its own clippy.toml)" >&2
            exit 2
        fi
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
    plant_clippy_env rows-lose-the-windows-row assert_clippy_rows_listed "$root/justfile" '    cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --all-targets --locked --no-deps -- -D warnings
' ''
    plant_clippy_env rows-lose-the-release-flag assert_clippy_rows_listed "$root/justfile" 'cargo clippy -p pigeon-cli --release --locked' 'cargo clippy -p pigeon-cli --locked'
    plant_clippy_env rows-lose-the-release-flag-of-the-workspace-row assert_clippy_rows_listed "$root/justfile" 'cargo clippy --workspace --all-targets --release --locked' 'cargo clippy --workspace --all-targets --locked'
    plant_clippy_env rows-lose-the-release-flag-of-the-wasm-row assert_clippy_rows_listed "$root/justfile" 'wasm32-unknown-unknown --release --locked' 'wasm32-unknown-unknown --locked'
    plant_clippy_env rows-gain-all-targets assert_clippy_rows_listed "$root/justfile" '    cargo clippy -p pigeon-node --locked -- -D warnings' '    cargo clippy -p pigeon-node --all-targets --locked -- -D warnings'
    plant_clippy_env rows-lint-the-wrong-package assert_clippy_rows_listed "$root/justfile" 'cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets' 'cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --all-targets'
    plant_clippy_env rows-lose-all-targets-of-the-macos-row assert_clippy_rows_listed "$root/justfile" '-p pigeon-platform --target aarch64-apple-darwin --all-targets --locked' '-p pigeon-platform --target aarch64-apple-darwin --locked'
    plant_clippy_env rows-lose-all-targets-of-the-windows-row assert_clippy_rows_listed "$root/justfile" 'cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --all-targets' 'cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc'
    clippy_rows_probe_checks "$root"
    clippy_rows_fake_cargo
    oracle_checks
    clippy_recipe_shape_checks
    [[ $failures -eq 0 ]] || { echo "clippy rows self-test: $failures failure(s)" >&2; exit 1; }
    echo "clippy rows self-test: ok"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    clippy_rows_selftest_main
fi
