#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The verdicts on planted crates and cargo configurations, the macro-origin run list and the text helpers of the keylint parts.
# Sourced by tools/guards/keylint/lib.sh (split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# The lines the `product` recipe of the justfile may hold, each an extended regular expression for a whole line: a line that matches none is
# refused (`keylint_macro_runs_classified`), because it could build something that no row of macro-origin-runs.tsv covers. The self-tests of
# the two checks, the scan, the sync and the notices check build nothing; the `build` line and the member check are the rows the list derives.
declare -a KEYLINT_PRODUCT_LINES=([0]="bash tools/dev/product-artifact-check-selftest[.]sh" [1]="bash tools/dev/product-member-check-selftest[.]sh" [2]="bash tools/dev/product-artifact-check[.]sh scan [A-Za-z0-9_./ -]+" [3]="bash tools/dev/product-artifact-check[.]sh sync" [4]="bash tools/dev/product-artifact-check[.]sh notices check" [5]="bash tools/dev/product-artifact-check[.]sh build( -p [a-z0-9-]+)+" [6]="bash tools/dev/product-member-check[.]sh")

# The lines the `wasm` recipe of the justfile may hold: the self-test of the checks and the script whose build rows the list derives.
declare -a KEYLINT_WASM_RECIPE_LINES=([0]="bash tools/dev/wasm/selftest[.]sh" [1]="bash tools/dev/wasm/wasm-test[.]sh")

# The reviewed SHA-256 of the three files that the wasm stage runs, in the format of `sha256sum --check` (paths from the repository root).
# They are pinned instead of read line by line: the stage is shell, and a rule over shell lines cannot see what a quoted command word, a
# `;` or `&&` chain, an environment variable for cargo or a sourced file builds, while a changed byte moves the digest. A change of one of
# the files is therefore a reviewed change of this list (`sha256sum tools/dev/wasm/wasm-test.sh tools/dev/wasm/checks.sh
# tools/dev/wasm/image.sh`), and the build rows of macro-origin-runs.tsv that are derived from wasm-test.sh stay the rows it builds.
declare -a KEYLINT_WASM_SCRIPT_SHA256=([0]="64bd7bbccafa019cb4a7b6aa09b2eb06ee839c191f0e2fe81bdb3fcbab2048d9  tools/dev/wasm/wasm-test.sh" [1]="f65636f8e85de4caaad79a243af1644775e7b4b7b6fde16356e94a70ffc44ea8  tools/dev/wasm/checks.sh" [2]="72678839aecd0853987c12f732d573155e562c96e4a52c7f8cac085ecf7affc1  tools/dev/wasm/image.sh")

# The verdict on the verbose cargo log (`-v`) of one build run of the build stage: `keylint_build_log_verdict <label> <log> <command prefix>
# <needle>...`. Every compile line of the log (`Running `<command> --crate-name ...`) starts with the command prefix: the wrapper
# `rustc-held.sh` of the holder, or plain `rustc` for the run that has no holder, so no unit is compiled around it. Every needle (a piece
# of a compile line: the crate of the driver, of the helper, a test target) is in a compile line: a unit that cargo held fresh prints no
# compile line, so a run that skipped the clean, or that was another command, does not hold. A passing verdict counts itself (`judged_builds`).
keylint_build_log_verdict () 
{ 
    local label=$1 log=$2 prefix=$3 compile_lines line needle problems=0;
    shift 3;
    compile_lines=$(grep -F -e ' --crate-name ' <<< "$log" | grep -F -e 'Running `' || true);
    if [ -z "$compile_lines" ]; then
        echo "keylint: the cargo log of $label has no compile line (a build that compiled nothing is not judged)" 1>&2;
        return 1;
    fi;
    while IFS= read -r line; do
        case $line in 
            *"Running \`$prefix"*)

            ;;
            *)
                echo "keylint: $label compiled a unit around its holder (the compile line does not start with '$prefix'): ${line:0:160}" 1>&2;
                problems=1
            ;;
        esac;
    done <<< "$compile_lines";
    for needle in "$@";
    do
        if ! grep -qF -- "$needle" <<< "$compile_lines"; then
            echo "keylint: $label did not compile '$needle' (no compile line holds it)" 1>&2;
            problems=1;
        fi;
    done;
    [ "$problems" -eq 0 ] || return 1;
    judged_builds=$((${judged_builds:-0} + 1))
}

# The cargo-config stage (PS-845, H4a). Cargo's own decoding of the configuration at the
# repository root must be the reviewed value, `{}`: the stage compares only stdout, never prints a value,
# and lists the offending key paths with the files they come from.

# The verdict on one `cargo config get --format json` run: `status` is its exit code, `output` its stdout. A passing verdict counts itself
# (`judged_config_channels`): the stage reports how many channels it judged, and the merge stage compares that with the two channels it must judge.
keylint_cargo_config_verdict () 
{ 
    local channel=$1 status=$2 output=$3 reviewed=$4;
    if [ "$status" -ne 0 ]; then
        echo "keylint: 'cargo config get' failed (exit $status) with the $channel cargo" 1>&2;
        return 1;
    fi;
    if [ "$output" != "$reviewed" ]; then
        echo "keylint: the $channel cargo decodes a cargo configuration that is not the reviewed value $reviewed" 1>&2;
        return 1;
    fi;
    judged_config_channels=$((${judged_config_channels:-0} + 1))
}

# The lines of a text that are not comments.
keylint_code_of () 
{ 
    printf '%s\n' "$1" | grep -v '^[[:space:]]*#' || true
}

# The verdict on one planted cargo configuration: the clean root (`key` is `-`) must pass; every other must
# fail, name its key and print no value (`marker` is the text its values carry). A passing verdict counts itself (`judged_config_controls`).
keylint_config_control_verdict () 
{ 
    local name=$1 status=$2 output=$3 key=$4 marker=$5;
    if [ "$key" = - ]; then
        if [ "$status" -ne 0 ]; then
            echo "keylint: the clean planted cargo configuration '$name' was refused (exit $status)" 1>&2;
            printf '%s\n' "$output" 1>&2;
            return 1;
        fi;
        judged_config_controls=$((${judged_config_controls:-0} + 1));
        return 0;
    fi;
    if [ "$status" -eq 0 ]; then
        echo "keylint: the planted cargo configuration '$name' passed: cargo decodes '$key' there and the stage does not refuse it" 1>&2;
        return 1;
    fi;
    if ! grep -qF -- "$key" <<< "$output"; then
        echo "keylint: the planted cargo configuration '$name' failed without naming the key '$key'" 1>&2;
        printf '%s\n' "$output" 1>&2;
        return 1;
    fi;
    if grep -qF -- "$marker" <<< "$output"; then
        echo "keylint: the planted cargo configuration '$name' printed a value (the text '$marker')" 1>&2;
        return 1;
    fi;
    judged_config_controls=$((${judged_config_controls:-0} + 1))
}

# Reads the stdout of `cargo config get --show-origin` and prints `key<TAB>file`, one line per key, without any
# value: a key line is `key = value # file` (one line) or `key = [` followed by element lines `value, # file`.
# The key is what stands before the first ` = `, the file what follows the last ` # `. Comment lines (the
# note about environment variables) are dropped.
keylint_config_offenders () 
{ 
    awk '
    /^#/ { next }
    /^[^[:space:]\]\}].* = / {
      split_at = index($0, " = ")
      key = substr($0, 1, split_at - 1)
      rest = substr($0, split_at + 3)
      if (rest ~ /[\[{]$/) { pending = key; printed = 0; next }
      count = split(rest, parts, " # ")
      print key "\t" (count > 1 ? parts[count] : "(no file)")
      next
    }
    pending != "" && /^[[:space:]]+.* # / {
      if (!printed) { count = split($0, parts, " # "); print pending "\t" parts[count]; printed = 1 }
      next
    }
    /^[\]\}]/ { pending = ""; printed = 0 }
  '
}

# The code of the shell function `name` in a script text, from its first line to the closing brace.
keylint_function_code () 
{ 
    printf '%s\n' "$1" | awk -v name="$2" '$0 ~ "^" name "\\(\\) [{(]" { found = 1 } found { print } found && /^[})]/ { exit }' | grep -v '^[[:space:]]*#' || true
}

# Every line of the `product` and `wasm` recipes of the justfile is one the run list knows: `keylint_macro_runs_classified <justfile text>`.
# A line of another shape (an added cargo build, a renamed script, a feature switch that no row names) is refused, so a build that the driver
# never judges cannot join a recipe. The scripts that the `wasm` recipe runs are pinned by digest (`keylint_wasm_scripts_pinned`).
keylint_macro_runs_classified () 
{ 
    local recipe problems=0;
    recipe=$(keylint_recipe_body "$1" product) || return 1;
    keylint_unclassified_lines "$recipe" "${KEYLINT_PRODUCT_LINES[@]}" || problems=1;
    recipe=$(keylint_recipe_body "$1" wasm) || return 1;
    keylint_unclassified_lines "$recipe" "${KEYLINT_WASM_RECIPE_LINES[@]}" || problems=1;
    [ "$problems" -eq 0 ]
}

# The product and wasm build rows of the macro-origin check (PS-855, holder H-MO, criterion C4).
# Cargo unifies features per invocation, so a macro crate that the workspace runs never enable can still
# expand in a product build (fixture f10-feature-off-in-product). Every build the product and wasm
# recipes make is therefore also a driver run, and the rows of macro-origin-runs.tsv
# (`kind<TAB>name<TAB>cargo arguments`) are compared with what the recipes say:
#   artifact  the arguments of `product-artifact-check.sh build` in the justfile `product` recipe
#   members   the justfile `product` recipe calls `product-member-check.sh` (one run per member, the
#             plan of `pmc_plan`: `--lib` and `--bins`, no feature switch)
#   wasm      one row per `run_target <test> <mode>` of tools/dev/wasm/wasm-test.sh, for the package
#             of its `cargo test --target wasm32-unknown-unknown` line
# A row that the recipes do not have, and a recipe row that the file does not have, both fail; and so does a line of those recipes and of that
# recipe that builds or runs something the rows are not derived from (`keylint_macro_runs_classified`); the wasm script is the pinned one.
#
# Prints the rows the product and wasm recipes imply, from the text of the justfile and of
# tools/dev/wasm/wasm-test.sh (`kind<TAB>name<TAB>arguments`, sorted). Fails when a line of the recipes is not classified, or when the recipes have
# no build row at all or no unique wasm package: an empty derivation must not match an empty list.
keylint_macro_runs_expected () 
{ 
    local product_body wasm_code arguments test package rows="";
    keylint_macro_runs_classified "$1" || return 1;
    product_body=$(keylint_recipe_body "$1" product) || return 1;
    wasm_code=$(keylint_code_of "$2");
    while IFS= read -r arguments; do
        [ -z "$arguments" ] || rows+=$(printf 'artifact\tproduct-binaries\t%s' "$arguments")'
';
    done < <(printf '%s\n' "$product_body" | sed -n -E 's/^bash tools\/dev\/product-artifact-check\.sh build (.+)$/\1/p');
    if grep -qxF 'bash tools/dev/product-member-check.sh' <<< "$product_body"; then
        rows+=$(printf 'members\teach-member-alone\t--lib --bins')'
';
    fi;
    # shellcheck disable=SC2016 # `$test_file` is literal wasm-test.sh text
    package=$(printf '%s\n' "$wasm_code" | sed -n -E 's/.*cargo test --locked --target wasm32-unknown-unknown -p ([a-z0-9-]+) --test "\$test_file".*/\1/p');
    if [ "$(printf '%s\n' "$package" | grep -c .)" -ne 1 ]; then
        echo "keylint: tools/dev/wasm/wasm-test.sh has no single 'cargo test --target wasm32-unknown-unknown -p <package> --test \"\$test_file\"' line" 1>&2;
        return 1;
    fi;
    while IFS= read -r test; do
        [ -z "$test" ] || rows+=$(printf 'wasm\t%s\t-p %s --test %s' "${test//_/-}" "$package" "$test")'
';
    done < <(printf '%s\n' "$wasm_code" | sed -n -E 's/^run_target ([a-z_]+) (node|browser)$/\1/p');
    if ! grep -q '^artifact' <<< "$rows"; then
        echo "keylint: the justfile has no 'product-artifact-check.sh build' line, so no product artifact row is derived" 1>&2;
        return 1;
    fi;
    if ! grep -q '^wasm' <<< "$rows"; then
        echo "keylint: tools/dev/wasm/wasm-test.sh has no 'run_target <test> <mode>' line, so no wasm row is derived" 1>&2;
        return 1;
    fi;
    printf '%s' "$rows" | LC_ALL=C sort
}

# The verdict on a run list: `keylint_macro_runs_verdict <macro-origin-runs.tsv text> <justfile text>
# <wasm-test.sh text>`. Prints every row the list lacks and every row the recipes do not have.
keylint_macro_runs_verdict () 
{ 
    local declared expected missing extra problems=0;
    declared=$(printf '%s\n' "$1" | grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' | LC_ALL=C sort || true);
    expected=$(keylint_macro_runs_expected "$2" "$3") || return 1;
    missing=$(LC_ALL=C comm -13 <(printf '%s\n' "$declared") <(printf '%s\n' "$expected"));
    extra=$(LC_ALL=C comm -23 <(printf '%s\n' "$declared") <(printf '%s\n' "$expected"));
    if [ -n "$missing" ]; then
        echo "keylint: macro-origin-runs.tsv lacks the build rows the recipes make (the driver would not judge them):" 1>&2;
        printf '%s\n' "$missing" | sed 's/^/  /' 1>&2;
        problems=1;
    fi;
    if [ -n "$extra" ]; then
        echo "keylint: macro-origin-runs.tsv has rows no product or wasm recipe makes (drift):" 1>&2;
        printf '%s\n' "$extra" | sed 's/^/  /' 1>&2;
        problems=1;
    fi;
    [ "$problems" -eq 0 ]
}

# The body of the recipe `<name>:` of a justfile text, one line each, without the leading blanks, the comments and the blank lines.
# Fails when the text has no recipe of that name without parameters and without dependencies (a header that changed is not read as empty).
keylint_recipe_body () 
{ 
    local text=$1 name=$2 body;
    if ! grep -qxF -- "$name:" <<< "$text"; then
        echo "keylint: the justfile has no recipe '$name:' (without parameters or dependencies): its lines cannot be classified" 1>&2;
        return 1;
    fi;
    body=$(printf '%s\n' "$text" | awk -v header="$name:" '$0 == header { found = 1; next } found && /^[^[:space:]]/ { exit } found { print }');
    printf '%s\n' "$body" | sed -E 's/^[[:space:]]+//' | grep -v -e '^#' -e '^$' || true
}

# The verdict on one planted crate: `expected` is OK (the crate must build) or the exact text of the
# refusal. A crate that builds when it must be refused, or that fails with another error, fails the run:
# the canary of the stable clippy run and the planted crates of the holder both end here. A passing verdict counts itself
# (`judged_refusals`): the stage reports how many it judged and the merge stage compares that with its table.
keylint_refusal_verdict () 
{ 
    local name=$1 status=$2 output=$3 expected=$4;
    if [ "$expected" = OK ]; then
        if [ "$status" -ne 0 ]; then
            echo "keylint: planted crate '$name' must build and failed (exit $status): the holder refuses an allowed gate" 1>&2;
            printf '%s\n' "$output" 1>&2;
            return 1;
        fi;
        judged_refusals=$((${judged_refusals:-0} + 1));
        return 0;
    fi;
    if [ "$status" -eq 0 ]; then
        echo "keylint: planted crate '$name' compiled (exit 0): a gate outside the allowed row is not refused" 1>&2;
        return 1;
    fi;
    if ! grep -qF -- "$expected" <<< "$output"; then
        echo "keylint: planted crate '$name' failed, but not with the expected text '$expected'" 1>&2;
        printf '%s\n' "$output" 1>&2;
        return 1;
    fi;
    judged_refusals=$((${judged_refusals:-0} + 1))
}

# The verdict on the cargo log of one row of the release-clippy stage: the row ran over the release profile (cargo ends it with the line
# `Finished `release` profile`), so a row that lost its `--release` is not judged as the release row it stands for.
# `keylint_release_row_verdict <label> <cargo log>`. A passing verdict counts itself (`judged_release_rows`).
keylint_release_row_verdict () 
{ 
    local label=$1 log=$2;
    if ! grep -qF -- "Finished \`release\` profile" <<< "$log"; then
        echo "keylint: the release row '$label' did not run over the release profile (its cargo log has no 'Finished \`release\` profile' line)" 1>&2;
        return 1;
    fi;
    judged_release_rows=$((${judged_release_rows:-0} + 1))
}

# `keylint_unclassified_lines <lines> <regex>...`: fails, naming each line, for a line that matches none of the regular expressions (each is
# matched against the whole line).
keylint_unclassified_lines () 
{ 
    local lines=$1 line pattern matched problems=0;
    shift;
    while IFS= read -r line; do
        [ -n "$line" ] || continue;
        matched=0;
        for pattern in "$@";
        do
            if [[ $line =~ ^($pattern)$ ]]; then
                matched=1;
                break;
            fi;
        done;
        if [ "$matched" -eq 0 ]; then
            echo "keylint: the line '$line' is not one the recipe may hold: it could build what no row of macro-origin-runs.tsv covers" 1>&2;
            problems=1;
        fi;
    done <<< "$lines";
    [ "$problems" -eq 0 ]
}

# The files of the wasm stage are the reviewed ones (`keylint_wasm_scripts_pinned <repository root>`): the digest of each file of
# KEYLINT_WASM_SCRIPT_SHA256 matches, and a file that is missing fails too. It prints each file that differs.
keylint_wasm_scripts_pinned () 
{ 
    local root=$1 out;
    out=$(cd "$root" && printf '%s\n' "${KEYLINT_WASM_SCRIPT_SHA256[@]}" | sha256sum --check --strict 2>&1) || { 
        echo "keylint: a script of the wasm stage is not the reviewed one, so it could build what no row of macro-origin-runs.tsv covers:" 1>&2;
        printf '%s\n' "$out" | grep -v ': OK$' 1>&2 || true;
        return 1
    }
}
