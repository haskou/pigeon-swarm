#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The verdicts on planted crates and cargo configurations, the macro-origin run list and the driver runs of run.sh.
# Sourced by tools/guards/keylint/lib.sh (split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# The cargo configuration stage of run.sh (PS-845, H4a). Cargo's own decoding of the configuration at the
# repository root must be the reviewed value, `{}`: the stage compares only stdout, never prints a value,
# and lists the offending key paths with the files they come from.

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
# A row that the recipes do not have, and a recipe row that the file does not have, both fail.

# The verdict on one `cargo config get --format json` run: `status` is its exit code, `output` its stdout.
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
    fi
}

# The verdict on one planted cargo configuration: the clean root (`key` is `-`) must pass; every other must
# fail, name its key and print no value (`marker` is the text its values carry).
keylint_config_control_verdict () 
{ 
    local name=$1 status=$2 output=$3 key=$4 marker=$5;
    if [ "$key" = - ]; then
        if [ "$status" -ne 0 ]; then
            echo "keylint: the clean planted cargo configuration '$name' was refused (exit $status)" 1>&2;
            printf '%s\n' "$output" 1>&2;
            return 1;
        fi;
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
    fi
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

# Every driver run of run.sh is a judging run (PS-855): a logical line (continuations joined) that sets
# the driver as the workspace wrapper, or passes it to rustdoc as the test builder, also sets
# KEYLINT_MACRO_ORIGIN to `judge` or `judge-product`, because the driver refuses to start without the
# variable and a `collect` run never passes the helper. `judge-product` (the macro-origin rule and the key
# rule, no suppression-site rule) is for the product and wasm build rows only, whose feature sets no
# workspace run compiles (the workspace runs all build a dev unit and so unify `test-support` on): exactly
# one driver line has it, the one of `product_run`, which passes the row's cargo arguments as "$@". Run.sh
# must have at least the workspace, wasm platform, product and
# doctest runs, call the run-list comparison and the product rows, and call the helper that judges the
# union of every run's reports.
keylint_macro_origin_wired () 
{ 
    local code logical line runs=0 only=0 problems=0;
    code=$(keylint_code_of "$1");
    logical=$(printf '%s\n' "$code" | awk '{ if (sub(/\\$/, "")) { printf "%s", $0 } else { print } }');
    while IFS= read -r line; do
        # shellcheck disable=SC2016 # the patterns are literal run.sh text
        case $line in 
            *'RUSTC_WORKSPACE_WRAPPER="$driver"'* | *'--test-builder $driver'*)
                runs=$((runs + 1));
                if [[ $line =~ KEYLINT_MACRO_ORIGIN=(judge|judge-product)([[:space:]]|$) ]]; then
                    if [ "${BASH_REMATCH[1]}" = judge-product ]; then
                        only=$((only + 1));
                        case $line in 
                            *'cargo check --locked "$@"'*)

                            ;;
                            *)
                                echo "keylint: run.sh uses KEYLINT_MACRO_ORIGIN=judge-product outside the product rows: '${line:0:120}'" 1>&2;
                                problems=1
                            ;;
                        esac;
                    fi;
                else
                    echo "keylint: run.sh starts the driver without KEYLINT_MACRO_ORIGIN=judge: '${line:0:120}'" 1>&2;
                    problems=1;
                fi
            ;;
        esac;
    done <<< "$logical";
    if [ "$runs" -lt 4 ]; then
        echo "keylint: run.sh has $runs driver runs; the workspace, wasm platform, product and doctest runs make at least 4" 1>&2;
        problems=1;
    fi;
    if [ "$only" -ne 1 ]; then
        echo "keylint: run.sh has $only judge-product driver runs; the product rows are exactly one" 1>&2;
        problems=1;
    fi;
    # shellcheck disable=SC2016 # the needles are literal run.sh text
    for needle in 'check_product_rows' '"$helper" macro-origin --root "$root"' 'keylint_macro_runs_verdict';
    do
        if ! grep -qF -- "$needle" <<< "$code"; then
            echo "keylint: run.sh has no '$needle'" 1>&2;
            problems=1;
        fi;
    done;
    [ "$problems" -eq 0 ]
}

# Prints the rows the product and wasm recipes imply, from the text of the justfile and of
# tools/dev/wasm/wasm-test.sh (`kind<TAB>name<TAB>arguments`, sorted). Fails when the recipes have
# no build row at all or no unique wasm package: an empty derivation must not match an empty list.
keylint_macro_runs_expected () 
{ 
    local justfile_code wasm_code arguments test package rows="";
    justfile_code=$(keylint_code_of "$1");
    wasm_code=$(keylint_code_of "$2");
    while IFS= read -r arguments; do
        [ -z "$arguments" ] || rows+=$(printf 'artifact\tproduct-binaries\t%s' "$arguments")'
';
    done < <(printf '%s\n' "$justfile_code" | sed -n -E 's/^[[:space:]]+bash tools\/dev\/product-artifact-check\.sh build (.+)$/\1/p');
    if grep -qE '^[[:space:]]+bash tools/dev/product-member-check\.sh$' <<< "$justfile_code"; then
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

# The verdict on one planted crate: `expected` is OK (the crate must build) or the exact text of the
# refusal. A crate that builds when it must be refused, or that fails with another error, fails the run:
# the canary of the stable clippy run and the planted crates of the holder both end here.
keylint_refusal_verdict () 
{ 
    local name=$1 status=$2 output=$3 expected=$4;
    if [ "$expected" = OK ]; then
        if [ "$status" -ne 0 ]; then
            echo "keylint: planted crate '$name' must build and failed (exit $status): the holder refuses an allowed gate" 1>&2;
            printf '%s\n' "$output" 1>&2;
            return 1;
        fi;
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
    fi
}
