#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The wiring checks: what the text of run.sh (the entry and its parts) must contain, each check taking that text as an argument.
# Sourced by tools/guards/keylint/lib.sh (split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# The unstable-gate holder of run.sh (PS-845). The keylint workspace is nightly code, and a `macro_attr`
# or `macro_derive` rule in it receives an item together with its allowed lint attribute and can split
# the clippy atom out of it; the text rule of tools/guards cannot see a gate that a build flag, a cargo
# config or the environment switches on. So every nightly compile of that workspace goes through one
# function, `held_cargo`, whose elements are pinned here (each has a planted crate that fails without it,
# fixtures/unstable-features/cases.tsv, probed on the pinned nightly), and these checks read the text of
# run.sh. They take the text as an argument like the others.

# The planted-crate run, the canary, the cargo-configuration stage and the two real clippy rows are called from
# the stages, each on a line of its own that is not a comment, and every verdict is the shared one.
declare -a KEYLINT_CANARY_CALLS=([0]="^[[:space:]]+check_unstable_features\$" [1]="^[[:space:]]+check_stable_canary\$" [2]="^[[:space:]]+check_cargo_config \"\\\$root\"\$" [3]="^[[:space:]]+check_cargo_config_controls\$" [4]="keylint_refusal_verdict \"\\\$name \\(\\\$subcommand\\)\" \"\\\$status\" \"\\\$output\" \"\\\$expected\"" [5]="keylint_refusal_verdict \"\\\$name\" \"\\\$status\" \"\\\$output\" \"\\\$expected\"" [6]="keylint_cargo_config_verdict \"\\\$channel\" \"\\\$status\" \"\\\$output\" \"\\\$cargo_config_reviewed\"" [7]="keylint_config_control_verdict \"\\\$name\" \"\\\$status\" \"\\\$output\" \"\\\$key\" \"\\\$cargo_config_marker\"" [8]="^cargo_config_reviewed='\\{\\}'\$" [9]="target_flags=\\(--target \"\\\$target\"\\)" [10]="held_stable_clippy \"\\\$cell\" \"\\\$held_target\" --release \"\\\$\\{target_flags\\[@\\]\\}\" 2>&1" [11]="canary_plain_clippy plain \"\\\$cell\" \"\\\$invoke_dir\" \"\\\$held_target\" RUSTC_BOOTSTRAP=1 \"\\\$\\{target_flags\\[@\\]\\}\"" [12]="canary_plain_clippy plain \"\\\$cell\" \"\\\$invoke_dir\" \"\\\$held_target\" \"\\\$hostile\" \"\\\$\\{target_flags\\[@\\]\\}\"" [13]="canary_plain_clippy \"\\\$proof\" \"\\\$cell\" \"\\\$invoke_dir\" \"\\\$proof_target\" \"\\\$hostile\" \"\\\$\\{target_flags\\[@\\]\\}\"")

# The elements of `held_cargo`, as they stand in its body once line breaks are joined. Each was kept because a
# planted crate fails without it (docs/dev.md, "the unstable gates"); `CARGO_ENCODED_RUSTFLAGS` and the cargo
# command-line `-Zallow-features` are not here because no planted crate fails without them.
declare -a KEYLINT_HOLDER_ELEMENTS=([0]=" RUSTC_WRAPPER=\"\$here/rustc-held.sh\" " [1]=" KEYLINT_ALLOWED_FEATURES=\"\$allowed_features\" " [2]=" RUSTC_WORKSPACE_WRAPPER= " [3]=" RUSTC=rustc " [4]=" RUSTUP_TOOLCHAIN=\"\$nightly\" " [5]=" CARGO=\"\$(RUSTUP_TOOLCHAIN=\"\$nightly\" rustup which cargo)\" " [6]=" [ \"\$subcommand\" != clippy ] || program=cargo-clippy " [7]=" \"\$program\" \"\$subcommand\" \"\$@\"")

# The release-profile runs of run.sh (PS-796 criterion 15): code under cfg(not(debug_assertions)) is
# compiled by no dev run, so the type lint (both feature sets) and the workspace and wasm clippy rows
# each need a run with --release (the node and cli rows of the recipe carry their own --release rows).
# Every one of the four must be in the text of run.sh on a line that is not a comment (a commented-out
# run would leave the text in the file and run nothing).
declare -a KEYLINT_RELEASE_RUNS=([0]="check_workspace all --all-features --release" [1]="check_workspace default \"\" --release" [2]="held_stable_clippy \"\$root\" \"\$stable_target\" --workspace --all-targets --release --locked" [3]="held_stable_clippy \"\$root\" \"\$stable_target\" -p pigeon-platform --target wasm32-unknown-unknown --release --locked")

# The elements of `held_stable_clippy` (PS-845, H5) as they stand in its body once line breaks are joined.
declare -a KEYLINT_STABLE_HOLDER_ELEMENTS=([0]=" cd \"\$config_root\" || exit 1 " [1]=" cargo_path=\$(rustup which cargo) " [2]=" > \"\$target_dir/CACHEDIR.TAG\" " [3]=" cargo clean --quiet --package \"\$package\" --release --target-dir \"\$target_dir\" " [4]=" cargo clean --quiet --package \"\$package\" --release --target \"\$triple\" --target-dir \"\$target_dir\" " [5]=" env RUSTC_BOOTSTRAP=-1 RUSTC_WRAPPER= CARGO=\"\$cargo_path\" cargo-clippy clippy --target-dir \"\$target_dir\" \"\$@\"")

# The suppression-site rule (PS-833) needs the table in every driver run, the wasm32 run of
# pigeon-platform (A10) and the judgement over all five runs; each must be in run.sh on a line that is
# not a comment. A driver run without the table fails closed on its own; this guards the other two.
# The needles are the literal text of run.sh lines, so the `$` in them must not expand.
declare -a KEYLINT_SUPPRESSION_RUNS=([0]="check_wasm_platform" [1]="cargo check -p pigeon-platform --target wasm32-unknown-unknown" [2]="\"\$helper\" suppression-sites --rows \"\$suppression_rows\"" [3]="--wasm-reports \"\$wasm_reports\"" [4]="KEYLINT_SUPPRESSION_ROWS=\"\$suppression_rows\"")

keylint_canary_present () 
{ 
    local text=$1 code pattern proof_calls missing=0;
    code=$(keylint_code_of "$text");
    for pattern in "${KEYLINT_CANARY_CALLS[@]}";
    do
        if ! grep -qE -- "$pattern" <<< "$code"; then
            echo "keylint: run.sh lacks the planted-crate, canary or cargo-configuration line matching '$pattern'" 1>&2;
            missing=1;
        fi;
    done;
    # The proof of a canary cell is judged at two places (the primed cells before the clean slate, every other
    # cell after the held run): both must stay.
    # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
    proof_calls=$(printf '%s\n' "$code" | grep -cE -- 'keylint_refusal_verdict "\$name \(the channel is open without the holder\)" "\$status" "\$output" OK' || true);
    if [ "$proof_calls" -ne 2 ]; then
        echo "keylint: run.sh judges the proof of a canary cell at $proof_calls places, not 2" 1>&2;
        missing=1;
    fi;
    [ "$missing" -eq 0 ]
}

# The cargo-configuration stage (PS-845, H4a): it runs from the root, asks cargo itself with both cargos, compares
# only stdout, never redirects stderr, and stands between the toolchain stage and the first compile.
keylint_cargo_config_stage_present () 
{ 
    local text=$1 code body missing=0 toolchain_line stage_line build_line needle;
    code=$(keylint_code_of "$text");
    body=$(keylint_function_code "$text" cargo_config_get);
    # shellcheck disable=SC2016 # the needles are literal run.sh text, `$` must not expand
    for needle in 'cd "$1" || exit 1' '[ "$2" = stable ] || export RUSTUP_TOOLCHAIN="$nightly"' 'RUSTC_BOOTSTRAP=1 cargo -Zunstable-options config get "$@"';
    do
        if ! grep -qF -- "$needle" <<< "$body"; then
            echo "keylint: cargo_config_get of run.sh lacks '$needle'" 1>&2;
            missing=1;
        fi;
    done;
    body="$body
$(keylint_function_code "$text" check_cargo_config)";
    # shellcheck disable=SC2016 # the needles are literal run.sh text, `$` must not expand
    for needle in 'for channel in stable pinned; do' 'cargo_config_get "$config_root" "$channel" --format json' 'cargo_config_get "$config_root" "$channel" --show-origin | keylint_config_offenders';
    do
        if ! grep -qF -- "$needle" <<< "$body"; then
            echo "keylint: check_cargo_config of run.sh lacks '$needle'" 1>&2;
            missing=1;
        fi;
    done;
    if grep -qE '2>|&>' <<< "$body"; then
        echo "keylint: the cargo-configuration check of run.sh redirects stderr: cargo's own messages must stay visible" 1>&2;
        missing=1;
    fi;
    toolchain_line=$(printf '%s\n' "$code" | grep -n '^if stage_enabled toolchain; then' | head -n 1 | cut -d: -f1);
    stage_line=$(printf '%s\n' "$code" | grep -n '^if stage_enabled cargo-config; then' | head -n 1 | cut -d: -f1);
    build_line=$(printf '%s\n' "$code" | grep -n '^if stage_enabled build; then' | head -n 1 | cut -d: -f1);
    if [ -z "$stage_line" ] || [ -z "$toolchain_line" ] || [ -z "$build_line" ] || [ "$stage_line" -le "$toolchain_line" ] || [ "$stage_line" -ge "$build_line" ]; then
        echo "keylint: the cargo-config stage of run.sh must stand after the toolchain stage and before the build stage" 1>&2;
        missing=1;
    fi;
    [ "$missing" -eq 0 ]
}

# The lines of a text that are not comments.
keylint_code_of () 
{ 
    printf '%s\n' "$1" | grep -v '^[[:space:]]*#' || true
}

# The code of a run.sh text without the bodies of the named shell functions (each from its first line to its
# closing line, `}` or `)`).
keylint_code_without_functions () 
{ 
    local text=$1 name code;
    shift;
    code=$(keylint_code_of "$text");
    for name in "$@";
    do
        code=$(printf '%s\n' "$code" | awk -v name="$name" '
      $0 ~ "^" name "\\(\\) [{(]" { skipping = 1 }
      !skipping { print }
      skipping && /^[})]/ { skipping = 0 }');
    done;
    printf '%s\n' "$code"
}

# The code of the shell function `name` in a run.sh text, from its first line to the closing brace.
keylint_function_code () 
{ 
    printf '%s\n' "$1" | awk -v name="$2" '$0 ~ "^" name "\\(\\) [{(]" { found = 1 } found { print } found && /^[})]/ { exit }' | grep -v '^[[:space:]]*#' || true
}

keylint_holder_function_present () 
{ 
    local text=$1 body flat needle missing=0 code;
    body=$(keylint_function_code "$text" held_cargo);
    if [ -z "$body" ]; then
        echo "keylint: run.sh has no held_cargo function" 1>&2;
        return 1;
    fi;
    flat=" $(printf '%s' "$body" | tr '\n' ' ' | sed 's/\\//g' | tr -s ' ') ";
    for needle in "${KEYLINT_HOLDER_ELEMENTS[@]}";
    do
        if ! grep -qF -- "$needle" <<< "$flat"; then
            echo "keylint: held_cargo of run.sh lacks '${needle# }'" 1>&2;
            missing=1;
        fi;
    done;
    code=$(keylint_code_of "$text");
    if ! grep -q '^allowed_features=-Zallow-features=[a-z_,]\{1,\}$' <<< "$code"; then
        echo "keylint: run.sh has no allowed_features=-Zallow-features=<gates> line" 1>&2;
        missing=1;
    fi;
    [ "$missing" -eq 0 ]
}

# Every compile of the keylint workspace (a line with `--manifest-path "$manifest"` that is not cargo fmt)
# is a `held_cargo` call into the one target folder, and a clippy line covers --all-targets (a gate in an
# integration test or an example is compiled by that run only); the test step is the one exception: it
# is a plain `nightly_cargo test` into a target folder of its own, which differs from the held one, so
# the driver the later stages run is never the product of the test build.
keylint_nightly_compiles_held () 
{ 
    local text=$1 code line problems=0 builds=0 clippies=0 tests=0 held_default test_default;
    code=$(keylint_code_of "$text");
    while IFS= read -r line; do
        # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
        case $line in 
            *'--manifest-path "$manifest"'*)

            ;;
            *)
                continue
            ;;
        esac;
        case $line in 
            *' fmt '*)
                continue
            ;;
            *' test '*)
                tests=$((tests + 1));
                case $line in 
                    *held_cargo*)
                        echo "keylint: the test step of run.sh must not run under held_cargo: '$line'" 1>&2;
                        problems=1
                    ;;
                esac;
                # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
                case $line in 
                    *nightly_cargo\ test*'--target-dir "$test_target"'*)

                    ;;
                    *)
                        echo "keylint: the test step of run.sh must be 'nightly_cargo test' into \"\$test_target\": '$line'" 1>&2;
                        problems=1
                    ;;
                esac
            ;;
            *)
                # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
                case $line in 
                    *held_cargo\ *'--target-dir "$target"'*)

                    ;;
                    *)
                        echo "keylint: a nightly compile of the keylint workspace in run.sh does not go through held_cargo into \"\$target\": '$line'" 1>&2;
                        problems=1
                    ;;
                esac;
                case $line in 
                    *' build '*)
                        builds=$((builds + 1))
                    ;;
                    *' clippy '*)
                        clippies=$((clippies + 1));
                        case $line in 
                            *' --all-targets '*)

                            ;;
                            *)
                                echo "keylint: the held clippy line of run.sh lacks --all-targets: '$line'" 1>&2;
                                problems=1
                            ;;
                        esac
                    ;;
                esac
            ;;
        esac;
    done <<< "$code";
    if [ "$builds" -lt 1 ] || [ "$clippies" -lt 1 ] || [ "$tests" -lt 1 ]; then
        echo "keylint: run.sh must have a held build, a held clippy and a test line for the keylint workspace (found $builds, $clippies, $tests)" 1>&2;
        problems=1;
    fi;
    # shellcheck disable=SC2016 # the sed program is literal run.sh text, `$` must not expand
    held_default=$(printf '%s\n' "$code" | sed -n 's/^target=\${KEYLINT_TARGET:-\(.*\)}$/\1/p');
    # shellcheck disable=SC2016 # the sed program is literal run.sh text, `$` must not expand
    test_default=$(printf '%s\n' "$code" | sed -n 's/^test_target=\${KEYLINT_TEST_TARGET:-\(.*\)}$/\1/p');
    if [ -z "$held_default" ] || [ -z "$test_default" ] || [ "$held_default" = "$test_default" ]; then
        echo "keylint: run.sh must default the test target ('$test_default') to a folder other than the held target ('$held_default')" 1>&2;
        problems=1;
    fi;
    [ "$problems" -eq 0 ]
}

keylint_release_runs_present () 
{ 
    local text=$1 needle missing=0 code;
    code=$(printf '%s\n' "$text" | grep -v '^[[:space:]]*#' || true);
    for needle in "${KEYLINT_RELEASE_RUNS[@]}";
    do
        if ! grep -qF -- "$needle" <<< "$code"; then
            echo "keylint: run.sh has no release-profile run '$needle'" 1>&2;
            missing=1;
        fi;
    done;
    [ "$missing" -eq 0 ]
}

# Every cargo command of run.sh runs from the repository root (PS-845, H4): one top-level `cd "$root"` after the
# root is set, and no other directory change except into the named places (the root itself, the planted
# folders of the harnesses, the argument of the two subshell functions that take a root).
keylint_runs_from_root () 
{ 
    local text=$1 code line problems=0 root_line first_stage;
    code=$(keylint_code_of "$text");
    # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
    if [ "$(printf '%s\n' "$code" | grep -c '^cd "\$root"$')" -ne 1 ]; then
        echo "keylint: run.sh must have exactly one top-level 'cd \"\$root\"'" 1>&2;
        problems=1;
    fi;
    root_line=$(printf '%s\n' "$code" | grep -n '^root=' | head -n 1 | cut -d: -f1);
    first_stage=$(printf '%s\n' "$code" | grep -n '^if stage_enabled ' | head -n 1 | cut -d: -f1);
    # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
    if [ -z "$root_line" ] || [ "$(printf '%s\n' "$code" | grep -n '^cd "\$root"$' | head -n 1 | cut -d: -f1)" -le "$root_line" ]; then
        echo "keylint: the 'cd \"\$root\"' of run.sh must come after the root is set" 1>&2;
        problems=1;
    fi;
    # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
    if [ -n "$first_stage" ] && [ "$(printf '%s\n' "$code" | grep -n '^cd "\$root"$' | head -n 1 | cut -d: -f1)" -gt "$first_stage" ]; then
        echo "keylint: the 'cd \"\$root\"' of run.sh must come before the first stage" 1>&2;
        problems=1;
    fi;
    while IFS= read -r line; do
        # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
        case $line in 
            here=* | root=* | *'cd "$root"'* | *'cd "$1" || exit 1'* | *'cd "$config_root" || exit 1'* | *'cd "$scratch/$crate"'* | *'cd "$invoke_dir"'* | *'cd "$starting_folder" || exit 1'*)

            ;;
            *)
                echo "keylint: run.sh changes directory away from the root: '$line'" 1>&2;
                problems=1
            ;;
        esac;
    done < <(printf '%s\n' "$code" | grep -E '(^|[^a-z_])cd ' || true);
    [ "$problems" -eq 0 ]
}

keylint_stable_holder_present () 
{ 
    local text=$1 body flat needle missing=0 code;
    body=$(keylint_function_code "$text" held_stable_clippy);
    if [ -z "$body" ]; then
        echo "keylint: run.sh has no held_stable_clippy function" 1>&2;
        return 1;
    fi;
    flat=" $(printf '%s' "$body" | tr '\n' ' ' | sed 's/\\//g' | tr -s ' ') ";
    for needle in "${KEYLINT_STABLE_HOLDER_ELEMENTS[@]}";
    do
        if ! grep -qF -- "$needle" <<< "$flat"; then
            echo "keylint: held_stable_clippy of run.sh lacks '${needle# }'" 1>&2;
            missing=1;
        fi;
    done;
    # No other clippy call outside the holders and the canary's proof: a plain `cargo clippy` of the stage would
    # run whatever an alias names and accept whatever the environment opens.
    code=$(keylint_code_without_functions "$text" held_cargo held_stable_clippy canary_plain_clippy | sed 's/held_cargo clippy//g');
    if grep -qE 'cargo[ -]clippy' <<< "$code"; then
        echo "keylint: run.sh runs clippy outside held_cargo, held_stable_clippy and canary_plain_clippy: $(printf '%s\n' "$code" | grep -E 'cargo[ -]clippy' | head -n 1)" 1>&2;
        missing=1;
    fi;
    [ "$missing" -eq 0 ]
}

keylint_suppression_runs_present () 
{ 
    local text=$1 needle missing=0 code;
    code=$(printf '%s\n' "$text" | grep -v '^[[:space:]]*#' || true);
    for needle in "${KEYLINT_SUPPRESSION_RUNS[@]}";
    do
        if ! grep -qF -- "$needle" <<< "$code"; then
            echo "keylint: run.sh has no suppression-site run '$needle'" 1>&2;
            missing=1;
        fi;
    done;
    [ "$missing" -eq 0 ]
}

# The wrapper script of `held_cargo` (rustc-held.sh): its one command must be the exec that puts the allowed-features
# row after every argument the compiler command carries; rustc keeps the last `-Zallow-features` it is given.
keylint_wrapper_script_present () 
{ 
    local code;
    code=$(printf '%s\n' "$1" | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' || true);
    # shellcheck disable=SC2016 # the expected line is literal wrapper text, `$` must not expand
    if [ "$code" != 'exec "$@" "$KEYLINT_ALLOWED_FEATURES"' ]; then
        echo "keylint: rustc-held.sh is not the one line 'exec \"\$@\" \"\$KEYLINT_ALLOWED_FEATURES\"'" 1>&2;
        return 1;
    fi
}
