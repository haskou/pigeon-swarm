# SPDX-License-Identifier: AGPL-3.0-only
# `just ci` is what CI runs (spec §7.4). Run it through the toolchain
# container: `./dev just ci`. Later cards add steps (fuzz, coverage, e2e, ...).

set shell := ["bash", "-euo", "pipefail", "-c"]

# List recipes.
default:
    @just --list

# Clippy reads its configuration directory from the environment: a value exported by a
# shell or a setup script would make every clippy stage lint against another
# clippy.toml and drop the ban list every member carries (PS-791, ADR 0004 section 8).
# The next line makes no recipe, and no command a recipe starts, see it. The guard
# allows exactly this line and no other text that names the variable (PS-789);
# tools/dev/clippy-conf-dir-selftest.sh runs the clippy recipes with a fake cargo that
# records the variable and fails on a value.
unexport CLIPPY_CONF_DIR

# Stages `just ci` runs, in spec §7.4 order. Adding a stage is one word here.
ci_stages := "fmt clippy deny reuse guards flows doc test product wasm secret-service shellcheck fuzz-check"

# Unlike a dependency chain it keeps going after a red stage and streams every stage's output.
# Each stage runs as a fresh `just` under `env -i` with only the names of the list below (values from
# this process, an unset name stays unset), so no `JUST_` variable, `RUSTFLAGS` or `BASH_ENV` of the outer
# process reaches a stage (ADR 0004 section 10, row 6). `/usr/bin/env` and `just` are absolute paths.
# Everything CI checks; one FAIL line per red stage, fails if any failed.
ci:
    #!/usr/bin/env bash
    set -u
    kept=(); for name in PATH HOME CARGO_HOME RUSTUP_HOME CARGO_TARGET_DIR RUSTUP_AUTO_INSTALL CARGO_INCREMENTAL CARGO_TERM_COLOR CARGO_BUILD_JOBS CARGO_PROFILE_DEV_DEBUG CARGO_PROFILE_TEST_DEBUG GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 RUSTC_WRAPPER SCCACHE_DIR SCCACHE_CACHE_SIZE RUST_BACKTRACE RUST_LOG; do [[ -v $name ]] && kept+=("$name=${!name}"); done
    red_stages=(); for stage in {{ ci_stages }}; do
        printf '\n== stage: %s ==\n' "$stage"
        /usr/bin/env -i "${kept[@]}" {{ quote(just_executable()) }} --justfile {{ quote(justfile()) }} "$stage" || { echo "FAIL  $stage" >&2; red_stages+=("$stage"); }
    done
    [[ ${#red_stages[@]} -eq 0 ]] && echo "ci: all stages passed" || { echo "ci: FAILED: ${red_stages[*]}" >&2; exit 1; }

# Self-tests of the tooling around the gate, with planted-bug controls. Every step
# but the last two is docker-free: `lint-oracle-selftest.sh` runs the compiler oracle of the clippy stage
# against every route of a flag file and, as its last step, `clippy-rows-selftest.sh`, which runs each clippy
# row of `just clippy` against planted code (PS-912); `clippy-conf-dir-selftest.sh` runs the recipes and the
# oracle with the clippy configuration directory variable exported; all with the real cargo, so run the
# recipe through the toolchain container.
ci-selftest:
    bash tools/dev/scratch-mount-selftest.sh
    bash tools/dev/disk-guard-selftest.sh
    bash tools/dev/wasm/selftest.sh
    bash tools/dev/secret-service/selftest.sh
    bash tools/dev/fuzz/selftest.sh
    bash tools/dev/keylint-image-selftest.sh
    bash tools/dev/guards-select-selftest.sh
    bash tools/dev/hand-rows-selftest.sh
    bash tools/dev/nextest-threads-selftest.sh
    bash tools/dev/sccache-selftest.sh
    bash tools/dev/product-artifact-check-selftest.sh
    bash tools/dev/product-member-check-selftest.sh
    bash tools/dev/nextest-groups-selftest.sh
    bash tools/dev/lint-oracle-selftest.sh
    bash tools/dev/clippy-conf-dir-selftest.sh
    bash tools/dev/mutants-evidence-selftest.sh
    bash tools/dev/mutants-carry-selftest.sh
    bash tools/dev/prebuilt-node-selftest.sh

# ---------------------------------------------------------------------------------------------
# Card tier (PS-624, PS-953, PS-1188): what a card is checked with, in place of the full `ci`.
# Standard commands only: `cargo fmt`, `cargo clippy`, `cargo doc` and `cargo nextest` on the set of
# crates the card names plus every crate that depends on them, chosen from the cargo dependency tree.
# A change in one crate is seen by its reverse dependencies, so that closure is what is checked; dev
# and build edges count (test-support features travel through them) and so do optional and
# target-specific ones (`--all-features`, `--target all`): the closure is a superset of nextest's
# `rdeps()` set, on purpose.
# ---------------------------------------------------------------------------------------------

# Tests that depend on files outside their own crate (PS-670, SL-PS652R1, SL-PS670R1): a change somewhere
# else can turn them red whatever crates the card names, and `rdeps(<given>)` skips them when their
# crate is not a dependent of the given one (`ci-crate pigeon-crypto` once skipped the pigeon-proto
# registry test of the signing domains). The union goes into every card-tier nextest expression, in this
# one place. It is part of the `-E` expression and never of a profile `default-filter`: nextest
# intersects a command-line `-E` with the profile filter, which would silently run only these tests
# inside `rdeps(<given>)` (SL-HOLD-PS1188 K3). Members (audited 2026-10-28):
#   1. Tests that walk the sources of the whole workspace: pigeon-proto `signing_domains::` (the registry of
#      `pigeon.` literals scans every .rs file of crates/ and apps/).
#   2. Tests that run ANOTHER crate's binary: pigeon-sdk `node_wire` starts the real `pigeon-node` (the sdk
#      cannot depend on node, ADR 0004) and `f06_link_device` builds and runs the real `pigeon-cli`; pigeon-cli
#      `notices` starts the real node. Always on, not "when the other crate is in the closure".
#   3. Tests that read a document: the rows of `card_doc_readers` below. A docs-only group runs only those.
# A new test of these categories goes into this union in the same card, and the reviewer of a card that adds a
# test reading outside its crate checks it (ADR 0004 section 10, row 5: no completeness guard reads it). The rows
# are one filterset each, joined by `;` (no row holds one); `_filter-rows-check` lists every row before a run and
# fails when one lists no test, so a renamed test cannot leave the union silently smaller (SL-HOLD-PS1228 D2).
#
# The tests that read a document (SL-HOLD-PS1228 D2, rows R1 to R6; probe P1 listed 59, 12, 1, 42, 1 and 1 tests):
#   R1 pigeon-proto `signing_domains::`: the registry and `spec_identity_domains` read docs/architecture/v1-design.md.
#   R2 pigeon-cli `guide_tests::`: docs/guide/cli.md.
#   R3 pigeon-cli `profile::tests::the_t1_notice_is_the_adr_text`: docs/adr/0008-keystore-second-factor.md.
#   R4 pigeon-node `guide_tests::`: docs/guide/node.md, v1-design.md, security/threat-model.md, security/M1-review.md, ADR 0021.
#   R5 pigeon-node `request_limiter::tests::the_stated_prefix_count_...`: v1-design.md.
#   R6 pigeon-crypto `it` `factor_vectors::adr_0008_prints_the_same_vectors_as_the_file`: ADR 0008.
# The frozen vectors of docs/adr/vectors are read by pigeon-crypto tests too; a group that changes them runs the
# pigeon-crypto card tier (tools/dev/guards-select.sh, `gs_group_document_row`), not these rows.
card_doc_readers := "(package(pigeon-proto) & test(signing_domains::));(package(pigeon-cli) & test(guide_tests::));(package(pigeon-cli) & test(=profile::tests::the_t1_notice_is_the_adr_text));(package(pigeon-node) & test(guide_tests::));(package(pigeon-node) & test(=request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits));(package(pigeon-crypto) & binary(it) & test(=factor_vectors::adr_0008_prints_the_same_vectors_as_the_file))"
# The packages of those rows: `card-doc-readers` builds only these (never `--workspace`); a row of another package
# lists no test under these flags and turns the stage red.
card_doc_reader_packages := "pigeon-proto pigeon-cli pigeon-node pigeon-crypto"
card_always_on_rows := card_doc_readers + ";(package(pigeon-sdk) & binary(node_wire));(package(pigeon-sdk) & binary(f06_link_device));(package(pigeon-cli) & binary(notices))"
card_always_on := replace(card_always_on_rows, ";", " | ")

# The compile-fail run of the secret types (spec section 3.4.3), which `ci-crate-review-crypto-ui` adds to `rdeps(<given>)`.
# `rdeps()` selects it only for `pigeon-crypto` and the members it depends on, so the group run adds it when a path of
# `gs_crypto_ui_for_path` in tools/dev/guards-select.sh changed, or when everything is selected (SL-HOLD-M14-A, card
# PS-1280; docs/dev.md "What the diff selects"). The row only adds a binary: no expression of the card tier or the gate
# subtracts it.
card_crypto_ui := "(package(pigeon-crypto) & binary(secret_types_ui))"

# Card tier, owner mode: fmt and clippy of the named packages and all their reverse dependents (clippy on that
# set covers the `cargo check` of the handbook), a standalone `cargo check` of each of those crates (`members`,
# PS-782), the tests of the NAMED packages plus the always-on ones, doc, then the cheap global stages (guards,
# reuse, flows); `product`, `wasm` and `secret-service` when a package they cover is in that set (the table is
# in `_card-tier`). Keeps going after a red stage and exits non-zero when any was red. The tests of the
# dependents are the reviewer's run, `ci-crate-review`. The full `just ci` is the milestone gate. Example:
# `./dev just ci-crate pigeon-sdk`. With crypto or platform in the set run it as `DEV_WASM=1 ./dev just ci-crate ...`
# (the wasm image); without it the wasm stage stops the run before the first stage, it never skips.
ci-crate +packages: (_card-tier "owner" packages)

# Prints the crates, the stages and the command of each stage that `ci-crate` would run, runs nothing.
ci-crate-plan +packages: (_card-tier "plan" packages)

# Card tier, group mode (PS-1268): the stages `group-run` runs for the crates of the diff, with no `test` stage, because
# `ci-crate-review` of the same run runs a superset of it: `rdeps(<package>)` contains `package(<package>)`, and both
# expressions carry `card_always_on` (docs/dev.md "Order, gates and the mutants", item 4). `ci-crate-group-no-guards` is the
# same without the `guards` stage, for a run whose full `guards` and `ci-selftest` stages run too (the keylint of
# `guards-card` is the keylint of `guards`). Direct `ci-crate` runs both, as before; only `group-run` calls these two.
ci-crate-group +packages: (_card-tier "group" packages)

ci-crate-group-no-guards +packages: (_card-tier "group-no-guards" packages)

# Card tier, review mode (PS-953): the dependents' tests, once, by the reviewer, on a forced rebuild: the clean of
# `ci-crate-clean-only` (every package whose source is null, with a post-check), then nextest `rdeps(<package>)`
# plus the always-on tests with --no-fail-fast and --no-tests=fail, then clippy on the named packages. Name every
# crate the diff changes. The result binds one tree: a source edit after the run means a rerun. Example:
# `./dev just ci-crate-review pigeon-store pigeon-sdk`.
ci-crate-review +packages: (_card-tier "review" packages)

# The same run with the secret-type compile-fail binary (`card_crypto_ui`) added to the tests: the group run calls it when
# its diff selects that binary (`crypto-ui=1` on the `select` line), so a manifest of a member outside the closure of
# `pigeon-crypto` still compiles the cases on the final group tree.
ci-crate-review-crypto-ui +packages: (_card-tier "review-crypto-ui" packages)

# The runner behind the recipes above (SL-HOLD-PS1188 K5, K6, K8). `mode` is owner, review, review-crypto-ui (review mode
# whose tests add `card_crypto_ui`), plan, group or group-no-guards
# (the last two: owner mode without the `test` stage, and the second also without `guards`; `group-run` only). The
# packages are checked against the workspace members and their closure is read from `cargo tree` before any stage
# starts: no package, an unknown name or a failing `cargo tree` exits 2 with no stage started, never with fewer
# stages. The stages come from the closure and never from an argument: `product` when crypto, platform, node or cli
# is in it, `wasm` for crypto or platform, `secret-service` for crypto, platform, sdk or cli (PS-959 H14, PS-994).
# Each stage runs as a fresh `just` under `env -i` with only the names of the list below (values from this process,
# an unset name stays unset), so no `JUST_` variable, `RUSTFLAGS` or `BASH_ENV` of the outer process reaches a stage
# (ADR 0004 section 10, row 6; the same list as the `ci` recipe). Stages keep going after a red one and keep their
# output; one PASS or FAIL line per stage at the end.
_card-tier mode packages:
    #!/usr/bin/env bash
    set -euo pipefail
    mode={{ quote(mode) }}
    read -r -a given <<<{{ quote(packages) }}
    just_bin={{ quote(just_executable()) }}
    justfile={{ quote(justfile()) }}
    fail() { echo "ci-crate: $*" >&2; exit 2; }
    review_tests=rdeps
    if [[ $mode == review-crypto-ui ]]; then mode=review review_tests=rdeps-crypto-ui; fi
    [[ ${#given[@]} -gt 0 ]] || fail "no package given: no stage started"
    declare -A is_member=() in_closure=()
    members=$(cargo tree --locked --workspace --depth 0 --prefix none --format '{p}') || fail "cargo tree failed: no stage started"
    while read -r name _; do
        if [[ -n $name ]]; then is_member[$name]=1; fi
    done <<<"$members"
    [[ ${#is_member[@]} -gt 0 ]] || fail "cargo tree lists no workspace member: no stage started"
    roots=()
    for name in "${given[@]}"; do
        [[ $name =~ ^[a-z0-9][a-z0-9_-]*$ && -n ${is_member[$name]:-} ]] \
            || fail "not a workspace member: $name (members: $(printf '%s\n' "${!is_member[@]}" | sort | tr '\n' ' ')); tools/guards is its own workspace: run just guards"
        roots+=(-i "$name")
    done
    tree=$(cargo tree --locked --workspace "${roots[@]}" -e normal,build,dev --target all --all-features --prefix none --format '{p}') \
        || fail "cargo tree failed: no stage started"
    while read -r name _; do
        if [[ -n $name && -n ${is_member[$name]:-} ]]; then in_closure[$name]=1; fi
    done <<<"$tree"
    for name in "${given[@]}"; do
        [[ -n ${in_closure[$name]:-} ]] || fail "$name is not in its own dependency closure: no stage started"
    done
    mapfile -t closure < <(printf '%s\n' "${!in_closure[@]}" | sort)
    has_any() { local name; for name in "$@"; do if [[ -n ${in_closure[$name]:-} ]]; then return 0; fi; done; return 1; }
    listed() { local name=$1; shift; local item; for item in "$@"; do if [[ $item == "$name" ]]; then return 0; fi; done; return 1; }
    if [[ $mode == review ]]; then
        clippy_set=("${given[@]}")
        stages=(clean test clippy)
    else
        clippy_set=("${closure[@]}")
        stages=(fmt clippy)
    fi
    if listed pigeon-platform "${clippy_set[@]}"; then stages+=(clippy-wasm); fi
    if [[ $mode != review ]]; then
        stages+=(members)
        if [[ $mode != group* ]]; then stages+=(test); fi
        stages+=(doc)
        if [[ $mode != group-no-guards ]]; then stages+=(guards); fi
        stages+=(reuse flows)
        if has_any pigeon-crypto pigeon-platform pigeon-node pigeon-cli; then stages+=(product); fi
        if has_any pigeon-crypto pigeon-platform; then stages+=(wasm); fi
        if has_any pigeon-crypto pigeon-platform pigeon-sdk pigeon-cli; then stages+=(secret-service); fi
    fi
    stage_command() {
        case $1 in
            clean) cmd=(ci-crate-clean-only "${CARGO_TARGET_DIR:?CARGO_TARGET_DIR must name the target directory}") ;;
            fmt) cmd=(card-fmt "${closure[@]}") ;;
            clippy) cmd=(card-clippy "${clippy_set[@]}") ;;
            clippy-wasm) cmd=(card-clippy-wasm) ;;
            members) cmd=(card-members "${closure[@]}") ;;
            test) if [[ $mode == review ]]; then cmd=(card-test "$review_tests" "${given[@]}"); else cmd=(card-test package "${given[@]}"); fi ;;
            doc) cmd=(card-doc "${closure[@]}") ;;
            guards) cmd=(guards-card) ;;
            reuse | flows | product | wasm | secret-service) cmd=("$1") ;;
            *) fail "unknown stage $1" ;;
        esac
    }
    if [[ $mode == plan ]]; then
        printf 'crates: %s\nstages: %s\n' "${closure[*]}" "${stages[*]}"
        for stage in "${stages[@]}"; do stage_command "$stage"; printf '+ just %s\n' "${cmd[*]}"; done
        exit 0
    fi
    # Before the first stage: a missing tool is a stop, not a late red stage, and no stage is skipped.
    if [[ $mode != review ]]; then
        missing=0
        for stage in "${stages[@]}"; do
            case $stage in
                wasm) tool=node what='the wasm image' ;;
                secret-service) tool=dbus-run-session what='the test daemons' ;;
                *) continue ;;
            esac
            if ! command -v "$tool" >/dev/null; then
                echo "$stage stage needs $what: run DEV_WASM=1 ./dev just ci-crate <packages>" >&2
                missing=1
            fi
        done
        [[ $missing -eq 0 ]] || exit 2
    fi
    # An absolute path, the same one the `ci` recipe uses; spelled through a variable so the lint-oracle self-test
    # plants its routes in the one `env -i` line of `ci` alone.
    env_bin=/usr/bin/env
    kept=(); for name in PATH HOME CARGO_HOME RUSTUP_HOME CARGO_TARGET_DIR RUSTUP_AUTO_INSTALL CARGO_INCREMENTAL CARGO_TERM_COLOR CARGO_BUILD_JOBS CARGO_PROFILE_DEV_DEBUG CARGO_PROFILE_TEST_DEBUG GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 RUSTC_WRAPPER SCCACHE_DIR SCCACHE_CACHE_SIZE RUST_BACKTRACE RUST_LOG; do
        if [[ -v $name ]]; then kept+=("$name=${!name}"); fi
    done
    echo "ci-crate: crates: ${closure[*]}"
    echo "ci-crate: stages: ${stages[*]}"
    if [[ $mode == review ]]; then
        echo "ci-crate-review: given: ${given[*]}; the clean removes the build output and fingerprints of every package first, then the dependents' tests and clippy on the given crates; the result binds this tree: a source edit after this run means a rerun"
        if [[ $review_tests == rdeps-crypto-ui ]]; then echo "ci-crate-review: the tests add the secret-type compile-fail binary {{ card_crypto_ui }}"; fi
    elif [[ $mode == group* ]]; then
        echo "ci-crate: group mode: no test stage (the stage card-review of the same group run runs the tests of the named packages and their dependents)"
        if [[ $mode == group-no-guards ]]; then echo "ci-crate: group mode: no guards stage (the stage guards of the same group run is the full one)"; fi
    else
        echo "ci-crate: owner mode: the tests of the dependents are NOT run and this is not review evidence (the reviewer runs just ci-crate-review)"
    fi
    declare -A stage_code=() stage_secs=()
    run_stage() {
        local started=$SECONDS code=0
        printf '\n== stage: %s ==\n' "$1"
        stage_command "$1"
        "$env_bin" -i "${kept[@]}" "$just_bin" --justfile "$justfile" "${cmd[@]}" || code=$?
        stage_code[$1]=$code; stage_secs[$1]=$((SECONDS - started))
        return "$code"
    }
    # A test that runs after a failed clean would be a stale green: the clean stops the run.
    if [[ $mode == review ]]; then
        run_stage clean || { echo "FAIL  clean ${stage_secs[clean]}s exit=${stage_code[clean]}"; echo "ci-crate-review: the clean or its post-check failed: no test ran" >&2; exit 1; }
    fi
    # The stages run one after the other, never beside each other: the key-type lint of `guards` runs
    # `cargo clean -p pigeon-crypto` on this target directory, and cargo removes the files of a package by the names
    # of its targets (`deps/it-*`, `deps/clippy_disallowed-*`), so it deletes the same-named test binaries of
    # other packages that a test stage is about to run (seen on `ci-crate pigeon-sdk` with the guards beside the tests).
    for stage in "${stages[@]}"; do
        if [[ $stage != clean ]]; then run_stage "$stage" || true; fi
    done
    red=()
    printf '\n== ci-crate summary ==\n'
    for stage in "${stages[@]}"; do
        if [[ ${stage_code[$stage]} -eq 0 ]]; then
            printf 'PASS  %-12s %5ss\n' "$stage" "${stage_secs[$stage]}"
        else
            printf 'FAIL  %-12s %5ss  exit=%s\n' "$stage" "${stage_secs[$stage]}" "${stage_code[$stage]}"
            red+=("$stage")
        fi
    done
    if [[ ${#red[@]} -eq 0 ]]; then echo "ci-crate: all stages passed"; else echo "ci-crate: FAILED: ${red[*]}" >&2; exit 1; fi

# The stages of the card tier, one recipe each, called by `_card-tier` with the closure (or the given packages) as
# arguments. The `-p` flags come from the argument words; `_card-tier` has checked them against the workspace members.
card-fmt +crates:
    cargo fmt {{ replace_regex(crates, '([^ ]+)', '-p $1') }} --check

# Clippy of the closure with the compiler oracle first (ADR 0004 section 10, row 7: the dependency closes the item
# that the card-tier clippy was not covered by the oracle). the `unexport` line at the top of this file applies; the
# rows of `clippy` are the gate, this is the card's own set.
card-clippy +crates: lint-oracle
    cargo clippy --locked --all-targets {{ replace_regex(crates, '([^ ]+)', '-p $1') }} -- -D warnings

# The wasm row, only when pigeon-platform is in the clippy set: it compiles cfg(not(unix)) code that the host
# target never sees. It has no `lint-oracle` dependency of its own: inside `ci-crate` it runs after `card-clippy`
# in the same stage environment, so a red oracle already makes the run red; called directly it is not behind the
# oracle.
card-clippy-wasm:
    cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --locked --no-deps -- -D warnings

# Every crate of the closure checked ALONE (`cargo check -p <crate> --lib --bins` each, PS-782), so a name gated
# behind a feature that only another crate enables cannot compile in a crate that never enables it.
# The path starts with `./` on purpose: the self-test of `product` pins that its own line is the only one that reads
# `bash tools/dev/product-member-check.sh`.
card-members +crates:
    bash ./tools/dev/product-member-check.sh {{ crates }}

# Rustdoc of the closure, warnings are errors.
card-doc +crates:
    RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked {{ replace_regex(crates, '([^ ]+)', '-p $1') }}

# Test temp dirs (user 2026-11-14, SL-HOLD-PS1227 L0): `./dev` mounts a tmpfs at /tmp-tests and the card-tier
# nextest runs with TMPDIR there (fsync on the disk was most of the test time: 83.6 s -> 22.1 s for 730 tests).
# Only these two recipes use it: mutant copies, target dirs and the milestone gate (`just test`) stay on disk.
# The heavy-test group check and the prebuilt node come first, like `just test`; then nextest on `kind(<package>)`
# for each package plus the always-on union. `kind` is `package` (owner: the named crates only), `rdeps` (review:
# their dependents too, with --no-fail-fast and --no-tests=fail: one red test must not hide the rest and a filter
# that selects nothing must not pass) or `rdeps-crypto-ui` (review, plus the row `card_crypto_ui`). The expression is one
# `-E`, see `card_always_on`; each of its rows, `card_crypto_ui` included when it is added, is listed first, so a renamed
# binary turns the stage red instead of selecting no test.
card-test kind +packages: _groups-check node-prebuild (_filter-rows-check (card_always_on_rows + if kind == "rdeps-crypto-ui" { ";" + card_crypto_ui } else { "" }) "--workspace")
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -d /tmp-tests ]; then export TMPDIR=/tmp-tests; fi
    # The test threads are the lowest value of the table over every crate whose tests the -E below can run (card PS-1436, review
    # SL-REV-1436): the given crates, the packages named by the always-on rows and the row `card_crypto_ui` (counted for every kind) and, for
    # the rdeps kinds, the dependents of the given crates. One crate that is not adopted puts the whole run at 8.
    read -r -a given <<<{{ quote(packages) }}
    counted=$({ printf '%s\n' "${given[@]}"
        grep -oE 'package\(pigeon-[a-z0-9-]+\)' <<<{{ quote(card_always_on + " | " + card_crypto_ui) }} | sed -e 's/^package(//' -e 's/)$//'
        if [[ {{ quote(kind) }} == rdeps* ]]; then
            for name in "${given[@]}"; do
                cargo tree --locked --workspace -i "$name" -e normal,build,dev --target all --all-features --prefix none --format '{p}' | awk '{ print $1 }' | grep -E '^pigeon-[a-z0-9-]+$' || true
            done
        fi; } | LC_ALL=C sort -u | paste -sd, -)
    threads=$(bash tools/dev/nextest-threads.sh default "$counted")
    echo "card-test: nextest --test-threads $threads, the lowest value over $counted (tools/dev/nextest-threads.conf)"
    cargo nextest run --locked --test-threads "$threads" --workspace {{ if kind == "package" { "--no-tests=pass" } else { "--no-fail-fast --no-tests=fail" } }} -E {{ quote(replace(replace_regex(packages, '([^ ]+)', trim_end_match(kind, "-crypto-ui") + "($1)"), " ", " | ") + " | " + card_always_on + if kind == "rdeps-crypto-ui" { " | " + card_crypto_ui } else { "" }) }}

# The always-on union alone (`card_always_on`), for a group whose diff touches no crate and is not documents only (a `tools/` or
# `fuzz/` group, SL-REV-PS1204 finding 3). Used by `just group-run`; same flags as the review mode, every row listed first.
card-always-on: _groups-check node-prebuild (_filter-rows-check card_always_on_rows "--workspace")
    if [ -d /tmp-tests ]; then export TMPDIR=/tmp-tests; fi; cargo nextest run --locked --workspace --no-fail-fast --no-tests=fail -E {{ quote(card_always_on) }}

# The tests that read a document (`card_doc_readers`), for a group whose every changed path is a document (SL-HOLD-PS1228 D2;
# docs/dev.md "What the diff selects"): the packages of `card_doc_reader_packages` only, never `--workspace`, and no node build
# (no row starts the node). Every row is listed first under the same flags; the log of this stage is the evidence.
card-doc-readers: _groups-check (_filter-rows-check card_doc_readers replace_regex(card_doc_reader_packages, '([^ ]+)', '-p $1'))
    if [ -d /tmp-tests ]; then export TMPDIR=/tmp-tests; fi; cargo nextest run --locked {{ replace_regex(card_doc_reader_packages, '([^ ]+)', '-p $1') }} --no-fail-fast --no-tests=fail -E {{ quote(replace(card_doc_readers, ";", " | ")) }}

# _filter-rows-check <rows> <flags>: `cargo nextest list` of each `;`-separated row under the cargo flags of the run that follows
# (`--workspace`, or `-p` words), one line per row with its count; red when a row lists no test or a list fails, after every row
# was listed (SL-HOLD-PS1228 D2: the per-row check of `card_doc_readers` and `card_always_on_rows`).
_filter-rows-check rows flags:
    #!/usr/bin/env bash
    set -uo pipefail
    IFS=';' read -r -a rows <<<{{ quote(rows) }}
    read -r -a flags <<<{{ quote(flags) }}
    [[ ${#rows[@]} -gt 0 && ${#flags[@]} -gt 0 ]] || { echo "filter-rows-check: no row or no cargo flag" >&2; exit 2; }
    red=0
    for row in "${rows[@]}"; do
        if ! listed=$(cargo nextest list --locked "${flags[@]}" --message-format oneline -E "$row"); then
            echo "filter-rows-check: FAIL the list of the row failed: $row" >&2; red=1; continue
        fi
        count=$(grep -c . <<<"$listed")
        printf 'filter-rows-check: %5d tests  %s\n' "$count" "$row"
        if [[ $count -eq 0 ]]; then echo "filter-rows-check: FAIL the row lists no test (renamed or moved?): $row" >&2; red=1; fi
    done
    exit "$red"

_groups-check:
    python3 -I tools/dev/nextest-groups-check.py

# The forced rebuild of the review mode, and the sweep of the producer's group run (tools/dev/warm-target.sh).
# Why this is code and not a standard command: cargo decides that a unit is fresh from the mtime of its sources
# against the build time it recorded, so an edit with an old mtime (rsync -a, touch -d, a restored copy) leaves a
# stale green on a reused target volume, and no standard tool forces a rebuild of the path packages only
# (SL-HOLD-PS1188 K1; ADR 0004 section 10, row 5). It runs `cargo clean -p` of EVERY package of the metadata whose
# source is null (the members and path dependencies outside the workspace; a new member needs no edit here), then
# removes `<package>-*` from every `.fingerprint` folder under the target directory (`cargo clean -p` reaches only
# the main folders; trybuild keeps its own build in `<target>/tests/trybuild`, where its generated `<member>-tests`
# packages are not in the metadata and only this sweep removes them), then checks that none is left: the exit status of `cargo clean` proves nothing, it
# can remove nothing and exit 0. With `prebuilt` the prebuilt node goes too, checked afterwards. The third-party
# output of the volume stays. It refuses BEFORE removing anything, with exit 3, when `cargo metadata` fails or is
# unsafe (not absolute, the root, a `..` part, an unsafe package name) or when `target` is not the target
# directory of the metadata. Exit 0 swept and checked, 1 a step failed, 2 a bad argument.
ci-crate-clean-only target prebuilt="":
    #!/usr/bin/env bash
    set -euo pipefail
    target={{ quote(target) }} prebuilt={{ quote(prebuilt) }}
    refuse() { echo "ci-crate-clean-only: $*: nothing was removed" >&2; exit 3; }
    [[ -z $prebuilt || $prebuilt == prebuilt ]] || { echo "ci-crate-clean-only: the second argument is empty or exactly 'prebuilt'" >&2; exit 2; }
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cargo metadata --format-version 1 --locked --all-features >"$work/metadata.json" || refuse "cargo metadata failed"
    python3 -I - "$work/metadata.json" >"$work/inputs" <<'PY' || refuse "the cargo metadata is not safe to sweep on"
    import json
    import re
    import sys


    def die(message):
        sys.stderr.write("ci-crate-clean-only: %s\n" % message)
        sys.exit(2)


    try:
        with open(sys.argv[1], encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        die("cannot read the cargo metadata: %s" % exc)
    if not isinstance(data, dict):
        die("the cargo metadata is not a JSON object")
    members, packages, target = data.get("workspace_members"), data.get("packages"), data.get("target_directory")
    if not isinstance(members, list) or not members or not isinstance(packages, list) or not packages:
        die("the cargo metadata has no workspace_members or no packages")
    if not isinstance(target, str) or not target.startswith("/") or target.rstrip("/") == "" or ".." in target.split("/") or "\n" in target:
        die("unsafe target_directory %r (want an absolute path, not the root, no .. part)" % (target,))
    safe_name = re.compile(r"^[a-z0-9_][a-z0-9_-]*$")
    member_ids, found, names = set(members), set(), set()
    for package in packages:
        if not isinstance(package, dict) or not isinstance(package.get("name"), str) or "source" not in package:
            die("a package entry without a name or a source key")
        is_member = package.get("id") in member_ids
        if is_member:
            found.add(package["id"])
        if package["source"] is None or is_member:
            if not safe_name.match(package["name"]):
                die("unsafe package name %r" % package["name"])
            names.add(package["name"])
    if found != member_ids:
        die("workspace_members without a package entry")
    print(target.rstrip("/"))
    print("\n".join(sorted(names)))
    PY
    mapfile -t inputs <"$work/inputs"
    metadata_target=${inputs[0]}
    names=("${inputs[@]:1}")
    [[ $metadata_target == "$target" ]] || refuse "$target is not the target directory of the metadata ($metadata_target)"
    [[ ${#names[@]} -gt 0 ]] || refuse "the cargo metadata names no package to clean"
    echo "ci-crate-clean-only: ${#names[@]} packages under $target"
    # The root of a docker volume has no cache directory tag and `cargo clean` refuses it: write cargo's own.
    mkdir -p "$target"
    [[ -e $target/CACHEDIR.TAG ]] || printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' >"$target/CACHEDIR.TAG"
    clean=(); for name in "${names[@]}"; do clean+=(-p "$name"); done
    cargo clean --locked "${clean[@]}"
    find "$target" -type d -name .fingerprint -prune -print0 >"$work/folders"
    mapfile -d '' folders <"$work/folders"
    match=(); for name in "${names[@]}"; do match+=(-o -name "$name-*"); done
    match=("${match[@]:1}")
    if [[ ${#folders[@]} -gt 0 ]]; then
        find "${folders[@]}" -mindepth 1 -maxdepth 1 \( "${match[@]}" \) -prune -exec rm -rf -- {} +
        left=$(find "${folders[@]}" -mindepth 1 -maxdepth 1 \( "${match[@]}" \) -print)
        [[ -z $left ]] || { printf 'ci-crate-clean-only: a package fingerprint survived the sweep: %s\n' "$left" >&2; exit 1; }
    fi
    echo "ci-crate-clean-only: ${#folders[@]} .fingerprint folders swept and checked"
    if [[ -n $prebuilt ]]; then
        rm -rf -- "$target/prebuilt"
        if [[ -e $target/prebuilt || -L $target/prebuilt ]]; then echo "ci-crate-clean-only: $target/prebuilt is still there after its removal" >&2; exit 1; fi
        echo "ci-crate-clean-only: $target/prebuilt removed"
    fi

# Group-run mutants, generated rows (docs/dev.md, "Group-run mutants"): cargo-mutants 27.1.0 is the tool; the
# only own code is the diff it reads. Both recipes run through ./dev on the group volume, from the group worktree:
#   DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-psNNN \
#     ./dev just mutants-diff PS-NNN crates/crypto crates/proto
# The base is `branch.<branch>.pigeonBase` and never an argument: a later base would shrink the diff in silence.
# The diff flags are the pinned set of the old generator (hunk boundaries decide which lines are in the diff).
# Each argument enters the script once, through quote(); a path is checked and then used only inside an array.
# An empty diff is exit 65 NO-MUTANTS, never a pass (65 is no cargo-mutants outcome code).
mutants-diff card +paths:
    #!/usr/bin/env bash
    set -euo pipefail
    card={{ quote(card) }}
    read -r -a paths <<<{{ quote(paths) }}
    export GIT_OPTIONAL_LOCKS=0
    fail() { echo "mutants-diff: $*" >&2; exit 2; }
    [[ $card =~ ^PS-[0-9]+$ ]] || fail "the card must be PS-<number>"
    for path in "${paths[@]}"; do
        [[ $path =~ ^[A-Za-z0-9._/-]+$ && $path != /* && /$path/ != */../* ]] || fail "unsafe path: $path"
    done
    branch=$(git symbolic-ref --short HEAD)
    base=$(git config --get "branch.$branch.pigeonBase") || fail "branch.$branch.pigeonBase is not set"
    [[ $base =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || fail "branch.$branch.pigeonBase is not 40 or 64 lowercase hex digits"
    git merge-base --is-ancestor "$base" HEAD || fail "the card base $base is not an ancestor of HEAD"
    flags=(--no-color --no-ext-diff --no-textconv --no-renames --text --src-prefix=a/ --dst-prefix=b/
        --no-relative --diff-algorithm=myers --no-indent-heuristic -U3 --ignore-submodules=none)
    specs=(); for path in "${paths[@]}"; do specs+=(":(top,literal)$path"); done
    out=/target/mut/$card.diff
    mkdir -p /target/mut; rm -f "$out" "$out.tmp" "$out.untracked"
    # A plain command, not a process substitution: a failing `git ls-files` must stop the recipe, never drop files from the diff.
    git ls-files -z --others --exclude-per-directory=.gitignore -- "${specs[@]}" >"$out.untracked"
    {
        git diff "${flags[@]}" "$base" -- "${specs[@]}"
        while IFS= read -r -d '' file; do
            status=0; git diff --no-index "${flags[@]}" -- /dev/null "$file" || status=$?
            [[ $status -le 1 ]] || fail "git diff --no-index of $file exited $status"
        done <"$out.untracked"
    } >"$out.tmp"
    rm -f "$out.untracked"
    [[ -s $out.tmp ]] || { rm -f "$out.tmp"; echo "mutants-diff: NO-MUTANTS: the diff of $card against $base is empty" >&2; exit 65; }
    mv "$out.tmp" "$out"
    echo "mutants-diff: base $base"
    echo "mutants-diff: $out sha256 $(sha256sum <"$out" | cut -d' ' -f1)"

# Runs cargo-mutants on that diff, in copy mode (the host tree is only read; `--in-place` is forbidden), with the
# target directory of the volume (`--copy-target=false`), `--no-config` (a .cargo/mutants.toml of the card cannot
# shrink the scope), nextest and `MUTANTS_JOBS` jobs (1 to 6, default 1). `pkgs` are the mutated packages, `testpkgs` the packages whose tests
# may kill (a store mutant killed by an sdk test), `filter` one nextest filterset for the baseline and every mutant,
# with `--fail-fast`: a generated row stops at its first killing test. `named` as the fifth argument (empty or exactly `named`,
# else exit 2) keeps `--no-fail-fast` for a scope whose holder note names a killer, so its log lists every killer
# (`mutation-controls.md`, "What counts as a kill"). No `--timeout`, `--exclude`, `--file` or `--re`: the timeout comes
# from the baseline, and a narrower scope is a narrower path list for `mutants-diff`. Verdicts are the files of
# /target/mut/<card>/mutants.out (caught.txt, missed.txt, timeout.txt, unviable.txt, outcomes.json, log/*); the exit
# code of cargo-mutants passes through (0 all caught, 2 missed, 3 timeout, 4 baseline failed). It refuses a compiler
# wrapper and a scope with 0 mutants (exit 65). The binary is off PATH: this absolute path is its only caller.
# The prebuilt node: kept (built from the swept tree, its sha256 checked after the baseline and after cargo-mutants) only for a scope
# outside the node closure at one job, removed otherwise; exit 66 the decision could not be made, 67 the kept node changed
# (tools/dev/prebuilt-node.sh, docs/dev.md "Group-run mutants").
# Daemon killers: `MUTANTS_RUN_IGNORED=only` (empty or exactly `only`, nothing else) appends `--run-ignored only` after `--`;
# `MUTANTS_JOBS` (empty or an integer 1-6, else exit 2) is the cargo-mutants `-j`; the test threads and the target runner
# are environment (docs/dev.md, "Group-run mutants"). The output folder is one per card:
# copy `mutants.out` out after each scope, before the next call for the same card (a second scope renames it).
# `list` as the sixth argument (empty or exactly `list`, else exit 2) lists the mutants of the scope and stops: no baseline, no build,
# `/target/mut/<card>.list` written, its sha256 printed (card PS-1399: the group run compares that list, byte by byte, with the
# list of its base run before it decides to carry a verdict, docs/dev.md "Carry and narrow").
mutants card pkgs testpkgs filter named='' list_only='':
    #!/usr/bin/env bash
    set -euo pipefail
    card={{ quote(card) }} pkgs={{ quote(pkgs) }} testpkgs={{ quote(testpkgs) }} filter={{ quote(filter) }} named={{ quote(named) }}
    fail() { echo "mutants: $*" >&2; exit 2; }
    package_list='^pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*$'
    [[ $card =~ ^PS-[0-9]+$ ]] || fail "the card must be PS-<number>"
    [[ -z $named || $named == named ]] || fail "named is empty or exactly 'named'"
    list_only={{ quote(list_only) }}
    [[ -z $list_only || $list_only == list ]] || fail "the sixth argument is empty or exactly 'list'"
    [[ $pkgs =~ $package_list && $testpkgs =~ $package_list ]] || fail "pkgs and testpkgs are comma lists of pigeon-<dir>"
    [[ -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || fail "a compiler wrapper is set: run with DEV_SCCACHE=0"
    [[ -s /target/mut/$card.diff ]] || fail "/target/mut/$card.diff is missing or empty: run mutants-diff first"
    [[ -z ${MUTANTS_RUN_IGNORED:-} || $MUTANTS_RUN_IGNORED == only ]] || fail "MUTANTS_RUN_IGNORED is empty or exactly 'only'"
    [[ -z ${MUTANTS_JOBS:-} || $MUTANTS_JOBS =~ ^[1-6]$ ]] || fail "MUTANTS_JOBS is empty or an integer from 1 to 6"
    [[ ${MUTANTS_JOBS:-1} -eq 1 || -z ${MUTANTS_RUN_IGNORED:-} ]] || fail "MUTANTS_JOBS above 1 is refused with MUTANTS_RUN_IGNORED=only: daemon tests run one at a time per container"
    extra=(); [[ -z ${MUTANTS_RUN_IGNORED:-} ]] || extra=(--run-ignored only)
    # The kill rule is the same either way (docs/dev.md, "Group-run mutants"); only the number of killers in a log changes.
    fail_fast=(--fail-fast); [[ $named != named ]] || fail_fast=(--no-fail-fast)
    export CARGO_INCREMENTAL=0
    cargo_mutants=/opt/cargo-mutants/bin/cargo-mutants
    # cargo-mutants 27.1.0 takes one package per flag: `--package a,b` is read as one name, finds no package and lists
    # 0 mutants (probe T6), so each comma list becomes a repeated flag.
    packages=(); IFS=, read -r -a mutated <<<"$pkgs"; IFS=, read -r -a testers <<<"$testpkgs"
    for item in "${mutated[@]}"; do packages+=(--package "$item"); done
    for item in "${testers[@]}"; do packages+=(--test-package "$item"); done
    scope=(--no-config --in-diff "/target/mut/$card.diff" "${packages[@]}" --test-tool nextest -j "${MUTANTS_JOBS:-1}" --copy-target=false)
    # The one list command: the list-only mode below and the run of this recipe read the same bytes.
    list_mutants() { "$cargo_mutants" mutants "${scope[@]}" --list --output "/target/mut/$card-list" | tee "/target/mut/$card.list" | wc -l; }
    if [[ $list_only == list ]]; then
        count=$(list_mutants)
        [[ $count -gt 0 ]] || { echo "mutants: NO-MUTANTS: the scope of $card lists 0 mutants" >&2; exit 65; }
        echo "mutants: $count mutants listed; list sha256 $(sha256sum <"/target/mut/$card.list" | cut -d' ' -f1)"
        exit 0
    fi
    # The prebuilt node (docs/dev.md, "Group-run mutants"). The rule is tools/dev/prebuilt-node.sh, the one place of it: a scope that the
    # node cannot link keeps a node built here from the swept tree and proves its sha256 unchanged below; every other scope has no
    # node, so a killer that starts it fails the baseline, never a false kill against a node of /w.
    source tools/dev/prebuilt-node.sh
    target_dir=${CARGO_TARGET_DIR:?} workspace=$(pwd -P) tree_file=$(mktemp)
    trap 'rm -f "$tree_file"' EXIT
    prebuilt_dir=$target_dir/prebuilt
    rm -rfv "$prebuilt_dir"
    tree_status=0
    cargo tree --locked --offline -p pigeon-node -e normal,build --all-features --target all --prefix none --format '{p}' >"$tree_file" || tree_status=$?
    build_node() { {{ quote(just_executable()) }} --justfile {{ quote(justfile()) }} node-prebuild; }
    node_kept=0 decision=0
    pn_decide "$pkgs" "${MUTANTS_JOBS:-1}" "$tree_status" "$tree_file" "/target/mut/$card.diff" "$target_dir/debug/pigeon-node.d" "$workspace" build_node || decision=$?
    case $decision in
        0) node_sha=$(pn_node_hash "$prebuilt_dir") || exit 66; node_kept=1; echo "prebuilt node kept: sha256 $node_sha" ;;
        1) rm -rfv "$prebuilt_dir" ;;
        *) exit "$decision" ;;
    esac
    # cargo-mutants 27.1.0 builds its own baseline from the mutated packages only and ignores `--test-package` there: a killer
    # in another package would never run unmutated, and a failing one would then "catch" every mutant. So the baseline is
    # run here, unmutated, over every mutated and test package with the filter of the mutant runs; no test selected
    # (`--no-tests=fail`) or any failure (a missing prebuilt node included) stops the recipe before cargo-mutants starts.
    baseline=(); for item in $(printf '%s\n' "${mutated[@]}" "${testers[@]}" | sort -u); do baseline+=(-p "$item"); done
    echo "mutants: baseline over ${baseline[*]} with filter $filter"
    baseline_status=0
    cargo nextest run --locked "${baseline[@]}" -E "$filter" --no-fail-fast --no-tests=fail "${extra[@]}" || baseline_status=$?
    # A changed node (exit 67) is reported before a failed baseline: it voids the scope, whatever the baseline says.
    [[ $node_kept -eq 0 ]] || pn_check_unchanged "$node_sha" "$prebuilt_dir" "the baseline" || exit $?
    [[ $baseline_status -eq 0 ]] || { echo "mutants: BASELINE-FAILED: the unmutated tree fails the filter (no test, or a failing test) for $card" >&2; exit 4; }
    count=$(list_mutants)
    [[ $count -gt 0 ]] || { echo "mutants: NO-MUTANTS: the scope of $card lists 0 mutants" >&2; exit 65; }
    echo "mutants: fail-fast: $([[ $named == named ]] && echo 'off (named)' || echo on)"
    echo "mutants: $count mutants in scope; the diff read has sha256 $(sha256sum <"/target/mut/$card.diff" | cut -d' ' -f1)"
    # One job builds in the shared /target; with more jobs each copy builds in its own `target` folder (docs/dev.md,
    # "Group-run mutants": jobs that share /target overwrite each other's mutant binaries and the verdicts are wrong).
    isolate=(); [[ ${MUTANTS_JOBS:-1} == 1 ]] || isolate=(env -u CARGO_TARGET_DIR)
    # No `exec`: the node is checked after the run, and 67 beats any cargo-mutants status, so no evidence is written for it.
    mutants_status=0
    "${isolate[@]}" "$cargo_mutants" mutants "${scope[@]}" --output "/target/mut/$card" -- -E "$filter" "${fail_fast[@]}" "${extra[@]}" || mutants_status=$?
    [[ $node_kept -eq 0 ]] || pn_check_unchanged "$node_sha" "$prebuilt_dir" "cargo-mutants" || exit $?
    exit "$mutants_status"

# ---------------------------------------------------------------------------------------------
# Group run (PS-1204, docs/dev.md "Group run"): the producer's one test run of a group, as ONE recipe in place of a
# hand-written script per run. It runs through one fixed `./dev` call (network none, wasm and key-type-lint image,
# compiler cache off), because there is no `just` on the host. Standard tools only: the stages are the recipes above,
# `just mutants-diff`, `just mutants` and `tools/dev/mutants-hand.sh`; this recipe adds the order, the gates, the
# evidence and the refusals, never a verdict of its own (no new check). What a card brings is its own folder
# `<scratch>/mutants/<card>/` (docs/dev.md "Per-card input").
# ---------------------------------------------------------------------------------------------

# The acceptance rows of a card (an `accept` row of its `card.list`): nextest only, as a gate stage. For what the
# `rdeps()` tier does not select: an ignored test, a release build, an end-to-end test. The node comes first, like `card-test`.
_group-accept pkgs filter mode: node-prebuild
    #!/usr/bin/env bash
    set -euo pipefail
    pkgs={{ quote(pkgs) }} filter={{ quote(filter) }} mode={{ quote(mode) }}
    [[ $pkgs =~ ^pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*$ ]] || { echo "group-accept: pkgs is a comma list of pigeon-<dir>" >&2; exit 2; }
    flags=(); IFS=, read -r -a items <<<"$pkgs"; for item in "${items[@]}"; do flags+=(-p "$item"); done
    # The test threads come from tools/dev/nextest-threads.conf alone (card PS-1436): printed here, passed as the nextest flag.
    threads=$(bash tools/dev/nextest-threads.sh "$mode" "$pkgs")
    echo "group-accept: nextest --test-threads $threads (mode $mode, packages $pkgs; tools/dev/nextest-threads.conf)"
    flags+=(--test-threads "$threads")
    case $mode in
        default) ;;
        ignored) flags+=(--run-ignored only) ;;
        release-ignored) flags+=(--release --run-ignored only) ;;
        *) echo "group-accept: the mode is default, ignored or release-ignored" >&2; exit 2 ;;
    esac
    exec cargo nextest run --locked "${flags[@]}" -E "$filter" --no-fail-fast --no-tests=fail

# One group run of PS-<number> cards, keep-going (but a red fast stage stops it: no heavy stage starts), exit non-zero on any red, skipped or pending stage. Call it only through
# the fixed `./dev` line of docs/dev.md: the recipe refuses a container with a network, a compiler wrapper, a missing
# `DEV_MIN_FREE_GB`, no `/runs` or an existing run directory, before any stage. Order (docs/dev.md "Stage order and
# the group volume"): tree hash; preflight of the per-card input; the selection, which refuses a tree whose diff against
# `pigeonBase` is untrusted or leaves the cards' `paths.list`; the sweep; the fast stage (the mutant inputs `mutants-diff` and `mutants ... list`,
# `card-fmt`, `card-clippy`, and `guards-self-tests` when the full `guards` runs: the first red one halts the run); the gates (card tier
# of the crates the diff touches without its `test` stage (`ci-crate-group`; `ci-crate-review` runs a superset of it) and, when the
# full `guards` and `ci-selftest` run too, without its `guards` stage (`ci-crate-group-no-guards`), the extras its paths select,
# the acceptance rows, `ci-crate-review`,
# with `deny` and `shellcheck` beside them; for a diff of documents only, `reuse`, `flows` and `card-doc-readers`); the scope check, one gate
# stage per generated scope, last of the gates so that it reuses the build of `ci-crate-review`; then,
# only when every gate is green and the disk holds the floor, the
# generated scopes and the hand lists, a sweep before each; the closing sweep; tree hash. A diff that selects every member
# also runs `just clippy` (the nine rows). Every stage runs as a fresh
# process under `env -i` with only the names of the list below (the same list as `ci`, without the compiler-cache names), so
# no `TRYBUILD`, `GIT_*` (but the `safe.directory` pair), `JUST_*` or wrapper variable reaches a stage. Mutant stages never
# run beside another stage: they share `/target` with the build of `/w`, and the sweep before each purges the last one.
group-run +cards: (_group-body "0" cards)

# The rerun mode of `group-run` (card PS-1381, docs/dev.md "Rerun mode"): for a red card while its owner iterates. The same call
# line, the same refusals, the same preflight and selection; then only the touched crates' tests and the mutant rows that the
# newest earlier run of these cards did not pass. Never approve evidence: the run directory name has `-rerun-`, the summary has
# the line `RERUN: not approve evidence` and never `group-run: GREEN`, and the exit status is never 0.
group-rerun +cards: (_group-body "1" cards)

_group-body rerun +cards:
    #!/usr/bin/env bash
    set -uo pipefail
    read -r -a cards <<<{{ quote(cards) }}
    rerun={{ quote(rerun) }}
    env_bin=/usr/bin/env just_bin={{ quote(just_executable()) }} justfile={{ quote(justfile()) }}
    just_cmd=("$just_bin" --justfile "$justfile")
    runs=/runs input_root=/scratch advisory_source=/advisory-db target=${CARGO_TARGET_DIR:-}
    host_only_tests=cross_namespace # tests of the host-only step, never a mutant killer (docs/dev.md "The cross-namespace test")
    refuse() { echo "group-run: $*: no stage started" >&2; exit 2; }
    # The names of a rerun (run directory, summary line, verdict) and its source run are those of guards-select.sh: one list, no drift.
    # shellcheck source=tools/dev/guards-select.sh
    source tools/dev/guards-select.sh || refuse "cannot read tools/dev/guards-select.sh"
    # The hand-row rule (why line, class H1-H9, 10 rows per card) is the one implementation of tools/dev/hand-rows.sh, sourced here.
    # shellcheck source=tools/dev/hand-rows.sh
    source tools/dev/hand-rows.sh || refuse "cannot read tools/dev/hand-rows.sh"
    declare -F hand_rows_check >/dev/null || refuse "tools/dev/hand-rows.sh does not define hand_rows_check"
    # The test threads of a scope come from the one table tools/dev/nextest-threads.conf (card PS-1436), validated here before any stage; no
    # outside variable reaches them (`clean` keeps no NEXTEST_TEST_THREADS) and the recipe holds no thread number.
    threads_of() { bash tools/dev/nextest-threads.sh "$1" "${2:-}"; } # <mode> <package,package...>
    threads_of check || refuse "tools/dev/nextest-threads.conf is not a valid table"
    for function in gs_group_changed_set gs_group_select gs_e2e_parse_tree gs_group_verdict gs_group_run_name gs_rerun_pick_source gs_rerun_failed_keys gs_rerun_keep_rows gs_rerun_gates gs_carry_pick_base; do
        declare -F "$function" >/dev/null || refuse "tools/dev/guards-select.sh does not define $function"
    done
    # --- refusals before the first stage ---
    declare -A card_seen=()
    for card in "${cards[@]}"; do
        [[ $card =~ ^PS-[0-9]+$ && -z ${card_seen[$card]:-} ]] || refuse "the cards are distinct PS-<number> words, got $card"
        card_seen[$card]=1
    done
    [[ $target == /target ]] || refuse "CARGO_TARGET_DIR must be /target (the group volume)"
    [[ ${DEV_MIN_FREE_GB:-} =~ ^[0-9]+$ ]] || refuse "DEV_MIN_FREE_GB must be a whole number: pass -e DEV_MIN_FREE_GB in DEV_DOCKER_ARGS"
    [[ -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || refuse "a compiler wrapper is set: run with DEV_SCCACHE=0"
    [[ -z ${MUTANTS_JOBS:-} || $MUTANTS_JOBS =~ ^[1-6]$ ]] || refuse "MUTANTS_JOBS is empty or an integer from 1 to 6"
    mapfile -t interfaces < <(ls /sys/class/net)
    [[ ${#interfaces[@]} -eq 1 && ${interfaces[0]} == lo ]] || refuse "the container has a network (${interfaces[*]}): run with DEV_DOCKER_ARGS containing --network none"
    [[ -d $runs && -w $runs ]] || refuse "$runs is not a writable folder: mount the run folder with -v <scratch>/group-runs:/runs"
    [[ -n $(command -v node) && -n $(command -v dbus-run-session) ]] || refuse "the wasm image is missing: run with DEV_WASM=1"
    kept=(); for name in PATH HOME CARGO_HOME RUSTUP_HOME CARGO_TARGET_DIR RUSTUP_AUTO_INSTALL CARGO_INCREMENTAL CARGO_TERM_COLOR CARGO_BUILD_JOBS CARGO_PROFILE_DEV_DEBUG CARGO_PROFILE_TEST_DEBUG GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 RUST_BACKTRACE RUST_LOG MUTANTS_JOBS; do
        if [[ -v $name ]]; then kept+=("$name=${!name}"); fi
    done
    clean() { "$env_bin" -i "${kept[@]}" "$@"; }
    # --- the advisory database: the stamp that the host call writes right after its fetch (docs/dev.md "Group run"), and the age of
    # the newest commit (user ruling on SL-REV-PS1204 round 2, item C). Refused: no stamp, a stamp that is not a number, a stamp older
    # than 3600 s or more than 300 s in the future, a database whose newest commit is older than 604800 s. Only advisory-db-* is copied.
    [[ -d $advisory_source ]] || refuse "no advisory database at $advisory_source: run the host fetch step of docs/dev.md first"
    now=$(date -u +%s) stamp="" databases=() db_lines=()
    [[ -f $advisory_source/fetched-at ]] || refuse "no fetch stamp $advisory_source/fetched-at: the host call of docs/dev.md writes it right after the fetch"
    read -r stamp <"$advisory_source/fetched-at" || true
    [[ $stamp =~ ^[0-9]{1,12}$ ]] || refuse "the fetch stamp is not a number of seconds"
    stamp=$((10#$stamp)) # decimal, a leading zero is not octal
    [[ $((now - stamp)) -le 3600 ]] || refuse "the fetch stamp is $((now - stamp)) s old, more than 3600 s: fetch again"
    [[ $((stamp - now)) -le 300 ]] || refuse "the fetch stamp is $((stamp - now)) s in the future, more than 300 s"
    for database in "$advisory_source"/advisory-db-*; do [[ -d $database ]] && databases+=("$database"); done
    [[ ${#databases[@]} -gt 0 ]] || refuse "$advisory_source holds no advisory-db-* folder: run the host fetch step of docs/dev.md"
    for database in "${databases[@]}"; do
        committed=$(clean git -C "$database" log -1 --format=%ct 2>/dev/null) && [[ $committed =~ ^[0-9]{1,12}$ ]] || refuse "cannot read the newest commit of $database"
        [[ $((now - committed)) -le 604800 ]] || refuse "the newest commit of $database is $(((now - committed) / 3600)) h old, more than 604800 s: the database is stale"
        db_lines+=("advisory database: $(clean git -C "$database" log -1 --format='%H committed %cI' 2>&1); commit age $(((now - committed) / 3600)) h $(((now - committed) % 3600 / 60)) min; fetch stamp age $((now - stamp)) s")
    done
    # A rerun reads the newest earlier run of exactly these cards; none, a writable one (running or killed) or one without a ledger is refused.
    joined=$(IFS=_; echo "${cards[*]}") run_mode=full
    if [[ $rerun -eq 1 ]]; then run_mode=rerun; fi
    if [[ $rerun -eq 1 ]] && ! gs_rerun_pick_source "$runs" "$joined"; then refuse "rerun: $GS_RERUN_REASON"; fi
    # A full run may carry mutant verdicts from the newest green run of exactly these cards (card PS-1399, docs/dev.md "Carry and narrow"):
    # none is no error, only the full scopes. A rerun carries nothing and leaves no record.
    GS_CARRY_BASE="" GS_CARRY_REASON="a rerun carries nothing"
    if [[ $rerun -eq 0 ]]; then gs_carry_pick_base "$runs" "$joined" || :; fi
    # The run directory is new and never reused: a second run in the same second, or a stray folder, is refused.
    started_total=$SECONDS
    run=$runs/$(gs_group_run_name "$joined" "$run_mode" "$(date -u +%Y%m%dT%H%M%SZ)")
    mkdir "$run" || refuse "cannot create the new run directory $run"
    # Read-only on every way out of the recipe, a refusal after this line included (user ruling on SL-REV-PS1204 round 2, item B).
    trap 'chmod -R a-w "$run"' EXIT
    mkdir "$run/logs" "$run/input"
    : >"$run/ledger.tsv"
    say() { printf '%s\n' "$*" | tee -a "$run/summary.txt"; }
    die() { say "group-run: $*"; exit 2; }
    say "group-run: ${cards[*]}; run directory $run; the container has no network and no compiler wrapper"
    [[ -z ${TRYBUILD:-} ]] || say "group-run: TRYBUILD is set in the container and is dropped from every stage"
    if [[ $rerun -eq 1 ]]; then
        say "$GS_RERUN_LINE"
        say "rerun: reads the ledger of $GS_RERUN_SOURCE; runs the tests of the touched crates, ci-selftest when the guards are selected, the acceptance rows and the mutant rows that run did not pass; never GREEN, exit status 3 when no stage is red"
    fi
    # --- the tree hash at the start (the end value must equal it), the advisory database, the base of the diff ---
    tree_hash() { clean python3 -I tools/dev/tree-hash.py /w "$1"; }
    hash_start=$(tree_hash "$run/snapshot-start.txt") || die "the tree hash failed"
    say "tree hash at start: $hash_start"
    # The tree manifest of a full run (PS-1399): every file with its mode and sha256, the base record of this run's scopes. A run that
    # cannot write it is still a run: it carries nothing and is no base.
    carry_manifest="" carry_dir=$run/carry
    if [[ $rerun -eq 0 ]]; then
        mkdir "$carry_dir" || die "cannot create $carry_dir"
        if carry_manifest=$(clean python3 -I tools/dev/mutants-carry.py manifest /w "$run/tree-manifest.txt" 2>"$run/logs/carry-manifest.log"); then
            say "tree manifest sha256: $carry_manifest"
        else
            carry_manifest=""; rm -f "$run/tree-manifest.txt"
            say "carry: no tree manifest (logs/carry-manifest.log): every scope runs in full and this run is no base"
        fi
        if [[ -n $GS_CARRY_BASE ]]; then say "carry: base run $GS_CARRY_BASE (record, manifest, tar and ledger are checked scope by scope)"; else say "carry: no base run: $GS_CARRY_REASON"; fi
    fi
    mkdir -p "$CARGO_HOME/advisory-dbs" || die "cannot create the advisory database folder"
    for database in "${databases[@]}"; do
        rm -rf "${CARGO_HOME:?}/advisory-dbs/${database##*/}"
        cp -a "$database" "$CARGO_HOME/advisory-dbs/" || die "cannot copy the advisory database $database"
    done
    for line in "${db_lines[@]}"; do say "$line"; done
    # --- the ledger and the stage runner ---
    # One line per stage: kind (gate, mutant, end), name, exit code or SKIPPED, seconds. A line that is not exit 0 is red.
    halted="" mutants_blocked="" last_code=0
    record() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >>"$run/ledger.tsv"; }
    # run_stage <kind> <name> [NAME=value ...] -- <command ...>: logs/<name>.log is new for every stage, never overwritten.
    run_stage() {
        local kind=$1 name=$2; shift 2
        local extra=(); while [[ $1 != -- ]]; do extra+=("$1"); shift; done; shift
        local started=$SECONDS code=0 log=$run/logs/$name.log
        if [[ -n $halted || ( $kind == mutant && -n $mutants_blocked ) ]]; then
            record "$kind" "$name" SKIPPED 0; last_code=SKIPPED; say "$(printf 'SKIP  %-44s %s' "$name" "${halted:-$mutants_blocked}")"; return 0
        fi
        [[ ! -e $log ]] || die "$log exists: evidence is never overwritten"
        clean "${extra[@]}" "$@" >"$log" 2>&1 || code=$?
        record "$kind" "$name" "$code" "$((SECONDS - started))"
        if grep -qE 'No space left on device|os error 28|ENOSPC' "$log"; then record "$kind" "$name:disk-full" 28 0; fi
        last_code=$code
        say "$(printf '%-5s %-44s %5ss  exit=%s' "$([[ $code -eq 0 ]] && echo PASS || echo FAIL)" "$name" "$((SECONDS - started))" "$code")"
    }
    gate_red() { awk -F'\t' '$1 == "gate" && $3 != 0 { found = 1 } END { exit !found }' "$run/ledger.tsv"; }
    # --- the per-card input: copied once, read only as that copy (docs/dev.md "Per-card input") ---
    scope_re='^scope ([A-Za-z0-9._-]{1,64}) ([A-Za-z0-9._/-]+(,[A-Za-z0-9._/-]+)*) (pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*) (pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*) ([^[:space:]]+) (default|daemon)( named)?$'
    accept_re='^accept ([A-Za-z0-9._-]{1,64}) (pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*) ([^[:space:]]+) (default|ignored|release-ignored)$'
    hand_re='^[A-Za-z0-9._-]{1,64} [0-9a-f]{64} [A-Za-z0-9._/-]+ pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)* [^[:space:]]+ [13]$'
    plan_scopes=() plan_hands=() plan_accepts=() preflight_bad=0
    bad() { say "preflight: $*"; preflight_bad=1; }
    dry_tree=/tmp/group-run-dry-tree
    # A hand list is checked here, before the tier: the grammar, the sha256 of each patch and `patch -F0` on a copy of the tree.
    # `mutants-hand.sh` refuses the same at its own start, after the gates; this is the same refusal in seconds (SL-HOLD-PS1204 P6).
    check_hand_list() {
        local card=$1 list=$2 line id sha patch rows=(); local -A seen=()
        mapfile -t rows < <(grep -Ev '^(#.*)?$' "$list" || true)
        [[ ${#rows[@]} -gt 0 ]] || { bad "$list holds no row"; return; }
        if [[ ! -d $dry_tree ]]; then rm -rf "$dry_tree"; cp -a /w "$dry_tree"; fi
        for line in "${rows[@]}"; do
            if ! [[ $line =~ $hand_re ]]; then bad "$list: not a row: $line"; continue; fi
            read -r id sha patch _ <<<"$line"
            if [[ -n ${seen[$id]:-} ]]; then bad "$list: duplicate id $id"; fi
            seen[$id]=1
            if [[ $patch == /* || /$patch/ == */../* || $patch != "$card"/* ]]; then bad "$id: the patch path is $card/<path> without .. (got $patch)"; continue; fi
            if [[ ! -f $run/input/$patch ]]; then bad "$id: no patch file $patch in the per-card input"; continue; fi
            if [[ $(sha256sum <"$run/input/$patch") != "$sha  -" ]]; then bad "$id: the patch bytes differ from the sha256 of the row"; continue; fi
            patch -u -p1 --dry-run -F0 --no-backup-if-mismatch -d "$dry_tree" <"$run/input/$patch" >/dev/null || bad "$id: the patch does not apply with -F0"
        done
    }
    none_re='^none$'
    for card in "${cards[@]}"; do
        if [[ ! -d $input_root/$card ]]; then bad "$card has no per-card folder $input_root/$card (a card without mutants carries a card.list with the one row none)"; continue; fi
        cp -a "$input_root/$card" "$run/input/$card" || die "cannot copy the per-card input of $card"
        if [[ -n $(find "$run/input/$card" ! -type f ! -type d -print -quit) ]]; then bad "$card: the per-card folder holds a link or a special file"; continue; fi
        if [[ ! -f $run/input/$card/card.list ]]; then bad "$card has no card.list (its generated scopes, or the one row none)"; continue; fi
        local_ids=" " scope_rows=0 accept_rows=0 none_rows=0 hand_lists=0
        while IFS= read -r line; do
            if [[ $line =~ $scope_re ]]; then
                read -r _ id paths pkgs testpkgs filter mode named <<<"$line"; plan_scopes+=("$card $id $paths $pkgs $testpkgs $filter $mode $named"); scope_rows=$((scope_rows + 1))
                [[ $local_ids != *" $id "* ]] || bad "$card/card.list: the id $id is used twice (its logs and tar are named after it)"; local_ids+="$id "
                IFS=, read -r -a scope_paths <<<"$paths"
                for path in "${scope_paths[@]}"; do [[ $path != /* && /$path/ != */../* ]] || bad "$card scope $id: unsafe path $path"; done
            elif [[ $line =~ $accept_re ]]; then
                read -r _ id pkgs filter mode <<<"$line"; plan_accepts+=("$card $id $pkgs $filter $mode"); accept_rows=$((accept_rows + 1))
                [[ $local_ids != *" $id "* ]] || bad "$card/card.list: the id $id is used twice (its logs and tar are named after it)"; local_ids+="$id "
            elif [[ $line =~ $none_re ]]; then none_rows=$((none_rows + 1))
            else bad "$card/card.list: not a row: $line"; fi
        done < <(grep -Ev '^(#.*)?$' "$run/input/$card/card.list" || true)
        # A card names its generated scope or says `none`, never both and never neither: a forgotten file is not "no mutants".
        if [[ $none_rows -gt 1 || ( $none_rows -eq 1 && $scope_rows -gt 0 ) ]]; then bad "$card/card.list: the row none stands alone, without scope rows"
        elif [[ $none_rows -eq 0 && $scope_rows -eq 0 ]]; then bad "$card/card.list names no generated scope: add its scope rows, or the one row none"; fi
        if [[ -f $run/input/$card/hand.list ]]; then plan_hands+=("$card hand.list default"); hand_lists=$((hand_lists + 1)); check_hand_list "$card" "$run/input/$card/hand.list"; fi
        if [[ -f $run/input/$card/hand-daemon.list ]]; then plan_hands+=("$card hand-daemon.list daemon"); hand_lists=$((hand_lists + 1)); check_hand_list "$card" "$run/input/$card/hand-daemon.list"; fi
        # The hand-row rule over both copied lists of the card, once per card (tools/dev/hand-rows.sh; refusals go through `bad`).
        if [[ $hand_lists -gt 0 ]]; then hand_rows_check "$card" "$run/input"; fi
        say "input: $card: $scope_rows generated scopes ($([[ $none_rows -eq 1 ]] && echo 'none: no generated scope' || echo listed)), $accept_rows acceptance rows, $hand_lists hand lists"
    done
    rm -rf "$dry_tree"
    say "input: sha256 of every per-card file read"; (cd "$run/input" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum) | tee -a "$run/summary.txt"
    say "input: ${#plan_scopes[@]} generated scopes, ${#plan_hands[@]} hand lists, ${#plan_accepts[@]} acceptance rows"
    if [[ $preflight_bad -ne 0 ]]; then record gate preflight 1 0; halted="preflight refused"; else record gate preflight 0 0; fi
    # --- what the diff selects (docs/dev.md "What the diff selects"; SL-HOLD-PS1228 D1, D2) ---
    # The changed set, the card base, the card paths and the path table are those of tools/dev/guards-select.sh, sourced here
    # (`gs_group_changed_set`, `gs_group_select`; the host-step list is its signed `gs_cross_ns_for_path`, sourced at the top): one list, no drift.
    # The tree is refused, never widened: any doubt about the changed set against pigeonBase (an empty set included), a refused
    # paths.list or a changed path outside the card paths is a red select stage that halts the run before the sweep, so the
    # tree tested is always the base plus the cards' own diff.
    packages=() select_all=0 guards_full=0 shell_check=0 fuzz_check=0 crypto_ui=0 crypto_ui_path="" cross_ns=0 dockerfile_card=0 docs_only=0 e2e=0 e2e_path="" e2e_members=0 select_failed=""
    path_lists=(); for card in "${cards[@]}"; do path_lists+=("$run/input/$card/paths.list"); done
    GS_ROOT=$(pwd -P) GS_WORK=$(mktemp -d) || die "cannot create the folder of the changed set"
    gs_group_changed_set "${path_lists[@]}"
    rm -rf "$GS_WORK"
    if [[ -n $GS_REFUSAL ]]; then
        for path in "${GS_FOREIGN[@]+"${GS_FOREIGN[@]}"}"; do say "$(printf 'select: foreign path %q' "$path")"; done
        select_failed="REFUSED: $GS_REFUSAL"
    else
        printf '%s\0' "${GS_PATHS[@]}" >"$run/changed.z"
        say "select: ${#GS_PATHS[@]} paths differ from the base $GS_BASE, all inside the card paths (${#GS_ADMITTED[@]} entries)"
        # The closure of the Docker flows, from `cargo tree` on this run (no typed crate list, `gs_e2e_parse_tree`): a failing or
        # empty `cargo tree` leaves it unknown, which selects the e2e host step (never a select failure: the run stays complete).
        GS_E2E_CLOSURE=() GS_E2E_CLOSURE_KNOWN=0
        if closure_out=$(clean cargo tree --locked --offline -p pigeon-node -p pigeon-cli -p pigeon-sdk -e normal,build,dev --target all --prefix none --format '{p}'); then
            gs_e2e_parse_tree <<<"$closure_out"
        else say "select: cargo tree of the e2e closure failed: the closure is unknown"; fi
        gs_group_select
        e2e=$GS_GROUP_E2E e2e_path=$GS_GROUP_E2E_PATH e2e_members=$GS_GROUP_E2E_MEMBERS
        select_all=$GS_GROUP_EVERY guards_full=$GS_GROUP_GUARDS shell_check=$GS_GROUP_SHELL fuzz_check=$GS_GROUP_FUZZ
        crypto_ui=$GS_GROUP_CRYPTO_UI crypto_ui_path=$GS_GROUP_CRYPTO_UI_PATH
        cross_ns=$GS_GROUP_CROSS_NS dockerfile_card=$GS_GROUP_DOCKERFILE docs_only=$GS_GROUP_DOCS_ONLY
        if [[ $select_all -eq 1 ]]; then
            # A failing `cargo tree` is red here: with no package the card tier would be silently replaced by reuse and flows.
            if tree_out=$(clean cargo tree --locked --workspace --depth 0 --prefix none --format '{p}'); then mapfile -t packages < <(awk 'NF { print $1 }' <<<"$tree_out"); fi
            [[ ${#packages[@]} -gt 0 ]] || select_failed="cargo tree failed or lists no workspace member"
        else
            packages=("${GS_GROUP_PACKAGES[@]+"${GS_GROUP_PACKAGES[@]}"}")
        fi
    fi
    say "select: packages: ${packages[*]:-none}; docs-only=$docs_only guards+ci-selftest=$guards_full shellcheck=$shell_check fuzz-check=$fuzz_check crypto-ui=$crypto_ui${crypto_ui_path:+ ($crypto_ui_path)} clippy=$select_all cross-ns=$cross_ns dockerfile-card=$dockerfile_card e2e=$e2e${e2e_path:+ ($e2e_path)} closure-members=$e2e_members"
    if [[ $e2e -eq 1 && $rerun -eq 0 ]]; then say "select: the e2e host step is required: start it now, beside this run, on the tree of hash $hash_start (docs/dev.md \"Group run\", host steps)"; fi
    if [[ -n $select_failed ]]; then say "select: $select_failed"; record gate select 1 0; halted="the selection failed"; else record gate select 0 0; fi
    # --- the sweep: a forced rebuild before any test evidence. A red sweep or preflight stops every stage after it. ---
    # Rerun mode: the rows to rerun are the mutant rows of the source run that did not pass (a SKIPPED row never ran), by their key
    # `<card>-<id>` (`gs_rerun_failed_keys`); the first sweep is not run (nothing here is evidence), each scope keeps its own sweep.
    if [[ $rerun -eq 1 ]]; then
        failed_text=$(gs_rerun_failed_keys "$runs/$GS_RERUN_SOURCE/ledger.tsv") || die "cannot read the ledger of $GS_RERUN_SOURCE"
        gs_rerun_keep_rows "$failed_text"
        for key in "${GS_RERUN_UNMATCHED[@]+"${GS_RERUN_UNMATCHED[@]}"}"; do
            say "rerun: the failed row $key of $GS_RERUN_SOURCE is no row of the current per-card input: nothing to rerun for it"
        done
        plan_scopes=("${GS_RERUN_SCOPES[@]+"${GS_RERUN_SCOPES[@]}"}") plan_hands=("${GS_RERUN_HANDS[@]+"${GS_RERUN_HANDS[@]}"}")
        say "rerun: ${#plan_scopes[@]} generated scopes and ${#plan_hands[@]} hand lists to rerun: $(tr '\n' ' ' <<<"${failed_text:-none failed}")"
    else
        run_stage gate sweep -- "${just_cmd[@]}" ci-crate-clean-only "$target"
        [[ $last_code == 0 || -n $halted ]] || halted="the sweep is not green"
    fi
    # --- the fast stage (card PS-1442, docs/dev.md "Order, gates and the mutants" item 2): the cheap checks of the card's packages, run
    # before any heavy stage, in the same mode of every run. It adds no check: each step is a recipe that a later stage runs again
    # (`mutants-diff` and `mutants ... list` as in the carry block, `card-fmt` and `card-clippy` as in the card tier, `guards-self-tests`
    # as in `guards`). The first red step sets `halted`, the existing stop of the preflight and the sweep: every later stage is SKIPPED
    # and red, the mutants are blocked, the closing sweep and the tree hash still run. Its lines are never approve evidence. It starts
    # after the sweep, so no step reads a build older than the sweep; the outputs of the card in /target/mut are removed around each pair.
    fast_mut_clear() { rm -rf "/target/mut/$1" "/target/mut/$1.list" "/target/mut/$1-list" "/target/mut/$1.diff"; } # <card>
    fast_stop() { # <stage>: the step that just ran (or was skipped) ended red => the run stops here
        [[ $last_code == 0 || -n $halted ]] && return 0
        halted="the fast stage is red: $1"
        say "group-run: STOPPED at $1 after $((SECONDS - started_total)) s: no later stage starts"
    }
    for scope in "${plan_scopes[@]}"; do
        read -r card id paths pkgs testpkgs filter mode named <<<"$scope"
        IFS=, read -r -a scope_paths <<<"$paths"
        fast_mut_clear "$card"
        run_stage gate "fast-diff-$card-$id" -- "${just_cmd[@]}" mutants-diff "$card" "${scope_paths[@]}"
        fast_stop "fast-diff-$card-$id"
        run_stage gate "fast-list-$card-$id" -- "${just_cmd[@]}" mutants "$card" "$pkgs" "$testpkgs" "$filter" "$named" list
        fast_stop "fast-list-$card-$id"
        fast_mut_clear "$card"
    done
    if [[ ${#packages[@]} -gt 0 ]]; then
        run_stage gate fast-fmt -- "${just_cmd[@]}" card-fmt "${packages[@]}"
        fast_stop fast-fmt
        run_stage gate fast-clippy -- "${just_cmd[@]}" card-clippy "${packages[@]}"
        fast_stop fast-clippy
    fi
    if [[ $guards_full -eq 1 ]]; then
        run_stage gate fast-guards-self-tests -- "${just_cmd[@]}" guards-self-tests
        fast_stop fast-guards-self-tests
    fi
    # --- the gates; deny and shellcheck read no build output and run beside the heavy chain ---
    wave=() wave_names=()
    run_accept_rows() {
        local accept card id pkgs filter mode
        for accept in "${plan_accepts[@]}"; do
            read -r card id pkgs filter mode <<<"$accept"
            run_stage gate "accept-$card-$id" -- "${just_cmd[@]}" _group-accept "$pkgs" "$filter" "$mode"
        done
    }
    if [[ $rerun -eq 1 ]]; then
        # Rerun mode: the test stages of `gs_rerun_gates` and nothing else: nextest of the touched crates (`packages` of the selection,
        # never their dependents), `ci-selftest` when the guards are selected (a tools-only diff has its tests there) and every
        # acceptance row (the ignored and release tests only they run). No deny, shellcheck, card tier, guards, clippy or review stage:
        # the final group run runs them (docs/dev.md "Rerun mode").
        rerun_gates=$(gs_rerun_gates "${#packages[@]}" "$guards_full" "${#plan_accepts[@]}") || die "gs_rerun_gates refused its arguments"
        for gate in $rerun_gates; do
            case $gate in
                tests) run_stage gate rerun-tests -- "${just_cmd[@]}" _group-accept "$(IFS=,; echo "${packages[*]}")" 'all()' default ;;
                selftest) run_stage gate rerun-ci-selftest -- "${just_cmd[@]}" ci-selftest ;;
                accepts) run_accept_rows ;;
            esac
        done
        if [[ -z $rerun_gates && -z $halted ]]; then say "rerun: no crate, no guards and no acceptance row in the diff: no test stage"; fi
    else
        if [[ -z $halted ]]; then
            run_stage gate deny -- "${just_cmd[@]}" deny offline &
            wave+=($!) wave_names+=(deny)
            if [[ $shell_check -eq 1 ]]; then
                run_stage gate shellcheck -- "${just_cmd[@]}" shellcheck &
                wave+=($!) wave_names+=(shellcheck)
            fi
        fi
        if [[ ${#packages[@]} -gt 0 ]]; then
            # No `test` stage: `card-review` below runs a superset of it. No `guards` stage when the full `guards` and `ci-selftest` run
            # below (`guards_full`): the keylint is the slow part of both, and the full `guards` holds every check of `guards-card`.
            if [[ $guards_full -eq 1 ]]; then card_tier=ci-crate-group-no-guards; else card_tier=ci-crate-group; fi
            run_stage gate card-tier -- "${just_cmd[@]}" "$card_tier" "${packages[@]}"
        elif [[ $docs_only -eq 1 ]]; then
            # Every changed path is a document (SL-HOLD-PS1228 D2): the document checks and the tests that read a document. No crate
            # changed and no guard reads a document (a doc path that the guard-family table sends to self-tests or keylint, today
            # ADR 0004, is no document and takes the branch below), so no guards-card, no crate tier, no node build.
            run_stage gate reuse -- "${just_cmd[@]}" reuse
            run_stage gate flows -- "${just_cmd[@]}" flows
            run_stage gate doc-readers -- "${just_cmd[@]}" card-doc-readers
        else
            # No crate in the diff (a tools/ or fuzz/ path): the always-on tests (they read the spec and the guides) and the guards still run.
            run_stage gate reuse -- "${just_cmd[@]}" reuse
            run_stage gate flows -- "${just_cmd[@]}" flows
            run_stage gate always-on -- "${just_cmd[@]}" card-always-on
            if [[ $guards_full -eq 0 ]]; then run_stage gate guards-card -- "${just_cmd[@]}" guards-card; fi
        fi
        # Every member selected: the nine rows of `just clippy` too (producer ruling on SL-REV-PS1204 Q1).
        if [[ $select_all -eq 1 ]]; then run_stage gate clippy -- "${just_cmd[@]}" clippy; fi
        if [[ $guards_full -eq 1 ]]; then
            run_stage gate guards -- "${just_cmd[@]}" guards
            run_stage gate ci-selftest -- "${just_cmd[@]}" ci-selftest
        fi
        if [[ $fuzz_check -eq 1 ]]; then run_stage gate fuzz-check -- "${just_cmd[@]}" fuzz-check full offline; fi
        run_accept_rows
        # `crypto-ui=1` adds the secret-type compile-fail binary to the tests of the stage (`ci-crate-review-crypto-ui`); it never
        # removes one, so `rdeps(<package>)` still selects it for `pigeon-crypto` and its dependencies.
        if [[ $crypto_ui -eq 1 ]]; then review_recipe=ci-crate-review-crypto-ui; else review_recipe=ci-crate-review; fi
        if [[ ${#packages[@]} -gt 0 ]]; then run_stage gate card-review -- "${just_cmd[@]}" "$review_recipe" "${packages[@]}"; fi
    fi
    # A wave stage that died before its ledger line, or whose process failed, is red: one ledger line per launched stage.
    for index in "${!wave[@]}"; do
        wait "${wave[$index]}" || record gate "${wave_names[$index]}:process" 1 0
        awk -F'\t' -v name="${wave_names[$index]}" '$1 == "gate" && $2 == name { found = 1 } END { exit !found }' "$run/ledger.tsv" || record gate "${wave_names[$index]}" 1 0
    done
    # The scope check (card PS-1398, SL-HOLD-SPEED1 O1 to O4): each generated scope is listed in its own mode, after the gates and
    # before the mutant decision below, so that `nextest list` reuses the build of `card-review` (about 40 s per scope) and nothing
    # between the review and here writes /target or /w. It must list at least one test and no host-only one (the filter of G-M13-9 6d
    # selected cross_namespace and failed its baseline after 1 h 45). A stage of the gate kind, one per generated scope, run also when
    # no crate is selected and when a gate before it is red; a red one blocks every mutant stage through `gate_red` below, like any
    # red gate. Accepted cost: a bad filter is found after the gates, no longer before them; no mutant runs on it.
    # shellcheck disable=SC2016 # the script is the text of `bash -c`: its variables expand in that shell
    scope_check='tests=$(cargo nextest list --workspace --locked --message-format oneline -E "$1" "${@:2}") || exit 1
        [[ -n $tests ]] || { echo "the scope selects no test" >&2; exit 1; }
        ! grep -q -- "$HOST_ONLY" <<<"$tests" || { echo "the scope selects the host-only test $HOST_ONLY" >&2; exit 1; }
        wc -l <<<"$tests"'
    for scope in "${plan_scopes[@]}"; do
        read -r card id paths pkgs testpkgs filter mode named <<<"$scope"
        names=(); IFS=, read -r -a names <<<"$pkgs,$testpkgs"; expression=""
        for name in "${names[@]}"; do expression+="${expression:+ | }package($name)"; done
        expression="($filter) & ($expression)"
        mode_flags=(); [[ $mode == daemon ]] && mode_flags=(--run-ignored only)
        run_stage gate "scope-check-$card-$id" HOST_ONLY="$host_only_tests" -- bash -c "$scope_check" _ "$expression" "${mode_flags[@]}"
    done
    # --- the mutants: only after a green gate and with room on the disk (the `./dev` guard checks at start only) ---
    scopes_total=$((${#plan_scopes[@]} + ${#plan_hands[@]}))
    free_gb=$(df -P -BG "$target" | awk 'NR == 2 { gsub(/G/, "", $4); print $4 }')
    # With 2 to 6 jobs each copy builds its own target in /tmp, one scope at a time: 2 GB per job when jobs > 1 (measured 0.6 GB for pigeon-net
    # and 1.6 GB for pigeon-node, the largest dependency set of a scope; docs/dev.md "Group-run mutants").
    need_gb=$((DEV_MIN_FREE_GB + 2 * scopes_total)); [[ ${MUTANTS_JOBS:-1} -eq 1 ]] || need_gb=$((need_gb + 2 * MUTANTS_JOBS))
    if [[ -z $halted ]] && gate_red; then mutants_blocked="a gate is red"
    elif [[ -n $halted ]]; then mutants_blocked="$halted"
    elif [[ $scopes_total -gt 0 && ${free_gb:-0} -lt $need_gb ]]; then
        mutants_blocked="disk: ${free_gb:-?} GB free, floor $DEV_MIN_FREE_GB + 2 per scope + 2 per job when jobs > 1 = $need_gb"; record gate disk-floor 1 0
    fi
    if [[ -n $mutants_blocked ]]; then say "mutants: skipped (red): $mutants_blocked"; fi
    # The settings of a daemon killer (docs/dev.md "Group-run mutants"): a fixed literal, never from a card; its one test at a time is the
    # `daemon` row of the thread table (threads_of daemon). MUTANTS_JOBS=1 comes after the kept names in `clean`, so it wins: the daemon tests (session.sh, /tmp/pigeon-foreign-uid) run one at a time per container.
    host_triple=$(clean rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
    daemon_env=(MUTANTS_RUN_IGNORED=only MUTANTS_JOBS=1 "CARGO_TARGET_${host_triple}_RUNNER=/w/tools/dev/secret-service/session.sh")
    # The stage itself proves what the mutants need: no wrapper in its environment and no network. Printed, then run.
    prove_mutant_environment() { # <label> [NAME=value ...]
        local label=$1 wrapper; shift
        wrapper=$(clean "$@" printenv RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER)
        mapfile -t interfaces < <(ls /sys/class/net)
        [[ -z $wrapper && ${#interfaces[@]} -eq 1 && ${interfaces[0]} == lo ]] || { record mutant "$label:environment" 1 0; mutants_blocked="the mutant environment of $label is not clean"; }
    }
    # After a scope: what the log of each mutant shows, printed only (docs/dev.md "Group-run mutants"; no verdict here). The kill rule
    # is the one in tools/dev/mutants-evidence.py, here and in every later caller; its exit status says what to record: 0 read
    # and clean, 28 a disk-full mark, anything else (1 unreadable, an uncaught error) a red `evidence` row.
    kill_evidence() { # <card> <scope id> <named|empty> [folder of <card>/mutants.out, <card>.list and <card>.diff, default /target/mut]
        local card=$1 id=$2 named=$3 root=${4:-/target/mut} file=$run/logs/evidence-$1-$2.txt evidence_status=0 out
        out=$root/$card/mutants.out
        {
            [[ $root == /target/mut ]] || echo "carried from the base run $GS_CARRY_BASE: the logs below are those of that run"
            echo "mutants listed: $(wc -l <"$root/$card.list")"; echo "diff sha256: $(sha256sum <"$root/$card.diff" | cut -d' ' -f1)"
            echo "fail-fast: $([[ $named == named ]] && echo 'off (named)' || echo on)"
            clean python3 -I tools/dev/mutants-evidence.py "$out" || evidence_status=$?
        } >"$file" 2>&1
        cat "$file" | tee -a "$run/summary.txt"
        case $evidence_status in
            0) ;;
            28) record mutant "$card-$id:disk-full" 28 0 ;;
            *) record mutant "$card-$id:evidence" "$evidence_status" 0 ;;
        esac
    }
    # --- carry and narrow (card PS-1399, docs/dev.md "Carry and narrow"): which scope runs in full, which carries the verified kills of the
    # base run and which re-kills on this tree with the recorded killers. The rule is tools/dev/mutants-carry.py (the decision, the record,
    # the check of a narrow run); this block calls it and acts on its one line. A hand row and an acceptance row never carry. Every
    # doubt, and every failure of a step of this block, is the full scope. No cargo-mutants flag is added here: the narrow run is the
    # same `just mutants` with a smaller filter, and a missed or timeout mutant is a full scope, never a subset run.
    # attempt <name> [NAME=value ...] -- <command ...>: like run_stage, with no ledger line: its failure only means "the full scope runs".
    attempt() {
        local name=$1; shift
        local extra=(); while [[ $1 != -- ]]; do extra+=("$1"); shift; done; shift
        local started=$SECONDS log=$run/logs/$name.log
        attempt_code=0
        [[ ! -e $log ]] || die "$log exists: evidence is never overwritten"
        clean "${extra[@]}" "$@" >"$log" 2>&1 || attempt_code=$?
        say "$(printf 'TRY   %-44s %5ss  exit=%s' "$name" "$((SECONDS - started))" "$attempt_code")"
    }
    # The versions are part of what a carried verdict was proved with (I2); a tool that does not answer leaves its version empty, and no scope is carried.
    cargo_mutants_version=$(clean /opt/cargo-mutants/bin/cargo-mutants mutants --version 2>&1) || cargo_mutants_version=""
    nextest_version=$(clean cargo nextest --version 2>&1) || nextest_version=""
    rustc_version=$(clean rustc -vV 2>&1) || rustc_version=""
    cargo_mutants_version=${cargo_mutants_version%%$'\n'*} nextest_version=${nextest_version%%$'\n'*} rustc_version=${rustc_version//$'\n'/ }
    always_on_rows={{ quote(card_always_on_rows) }}
    always_on_packages=$(grep -oE 'package\(pigeon-[a-z0-9-]+\)' <<<"$always_on_rows" | sed -e 's/^package(//' -e 's/)$//' | LC_ALL=C sort -u | paste -sd' ' -)
    # scope_fields <card> <id> <row> <mode> <named> <threads>: the values the decision compares between two runs, from the list and the diff of the card in /target/mut.
    scope_fields() {
        local card=$1 id=$2 row=$3 mode=$4 named=$5 threads=$6 jobs=${MUTANTS_JOBS:-1} fast=on
        if [[ $mode == daemon ]]; then jobs=1; fi
        if [[ $named == named ]]; then fast="off (named)"; fi
        [[ -n ${GS_BASE:-} && -n $cargo_mutants_version && -n $nextest_version && -n $rustc_version ]] || return 1
        clean python3 -I tools/dev/mutants-carry.py fields --card "$card" --id "$id" --row-sha256 "$(printf '%s\n' "$row" | sha256sum | cut -d' ' -f1)" \
            --pigeon-base "$GS_BASE" --cargo-mutants "$cargo_mutants_version" --nextest "$nextest_version" --rustc "$rustc_version" --mutants-jobs "$jobs" \
            --nextest-test-threads "$threads" --fail-fast "$fast" --list "/target/mut/$card.list" --diff "/target/mut/$card.diff" --out "$carry_dir/$card-$id.fields.json"
    }
    # carry_ask [--units <file>]: the one line of `mutants-carry.py decide` for the scope of the loop (it reads card, id, pkgs, testpkgs and work
    # from its caller). A script that fails answers FULL.
    carry_ask() {
        clean python3 -I tools/dev/mutants-carry.py decide --card "$card" --id "$id" --kind scope --base-run "$runs/$GS_CARRY_BASE" --work "$work/decide" \
            --fields "$carry_dir/$card-$id.fields.json" --final-manifest "$run/tree-manifest.txt" --root /w --tree-normal "$work/tree-normal.txt" \
            --tree-all "$work/tree-all.txt" --pkgs "$pkgs" --testpkgs "$testpkgs" --member-dirs "$GS_MEMBER_DIRS" \
            --always-on-packages "$always_on_packages" --scope-filter "$filter" --filter-out "$work/narrow-filter.txt" --cargo-home "$CARGO_HOME" --target-dir "$target" "$@" \
            || echo "carry $card $id: FULL the decision script failed (exit $?): the full scope runs"
    }
    # carry_record <card> <id> <full|narrow|skip>: the base record of a finished scope (no record is no harm: the scope is not carried next time).
    carry_record() {
        local key=$1-$2
        if [[ -z $carry_manifest || ! -s $carry_dir/$key.fields.json || ! -f $run/$key.tar ]]; then say "carry: no record for $1 $2: this scope is no base"; return 0; fi
        clean python3 -I tools/dev/mutants-carry.py record --fields "$carry_dir/$key.fields.json" --run "${run##*/}" --mode "$3" --manifest-sha256 "$carry_manifest" \
            --tar "$run/$key.tar" --out "$run/carry-$key.json" || say "carry: the record of $1 $2 could not be written: this scope is no base"
    }
    # carry_skip: nothing a killer can see has changed since the base run: copy its tar, print its evidence, record the two stages (reads card, id, named).
    carry_skip() {
        local key=$card-$id started=$SECONDS code=0 root=$carry_dir/$card-$id.skip
        mkdir -p "$root"
        cp -- "$runs/$GS_CARRY_BASE/$key.tar" "$run/$key.tar" && clean python3 -I tools/dev/mutants-carry.py extract "$run/$key.tar" "$root" --card "$card" || code=$?
        cmp -s "$runs/$GS_CARRY_BASE/$key.tar" "$run/$key.tar" || code=1
        record mutant "carry-$key" "$code" "$((SECONDS - started))"; record mutant "tar-$key" "$code" "$((SECONDS - started))"
        say "$(printf '%-5s %-44s %5ss  exit=%s' "$([[ $code -eq 0 ]] && echo PASS || echo FAIL)" "carry-$key" "$((SECONDS - started))" "$code")"
        say "carry $card $id: the tar of the base run $GS_CARRY_BASE is copied here, sha256 $(sha256sum <"$run/$key.tar" | cut -d' ' -f1)"
        if [[ $code -eq 0 ]]; then kill_evidence "$card" "$id" "$named" "$root"; fi
    }
    declare -A carry_kind=() carry_filter=()
    if [[ $rerun -eq 0 && -z $mutants_blocked ]]; then
        for scope in "${plan_scopes[@]}"; do
            read -r card id paths pkgs testpkgs filter mode named <<<"$scope"
            key=$card-$id work=$carry_dir/$card-$id.work
            carry_kind[$key]=FULL
            if [[ -z $carry_manifest || -z $GS_CARRY_BASE ]]; then say "carry $card $id: FULL no base run or no tree manifest: ${GS_CARRY_REASON:-this run has no tree manifest}"; continue; fi
            mkdir -p "$work"
            names=(); IFS=, read -r -a names <<<"$pkgs,$testpkgs"; mapfile -t names < <(printf '%s\n' "${names[@]}" | LC_ALL=C sort -u)
            pkg_flags=(); for name in "${names[@]}"; do pkg_flags+=(-p "$name"); done
            IFS=, read -r -a scope_paths <<<"$paths"
            row="scope $id $paths $pkgs $testpkgs $filter $mode${named:+ $named}"
            rm -rf "/target/mut/$card" "/target/mut/$card.list" "/target/mut/$card-list" "/target/mut/$card.diff"
            attempt "carry-diff-$key" -- "${just_cmd[@]}" mutants-diff "$card" "${scope_paths[@]}"
            if [[ $attempt_code -eq 0 ]]; then attempt "carry-list-$key" -- "${just_cmd[@]}" mutants "$card" "$pkgs" "$testpkgs" "$filter" "$named" list; fi
            threads=$(threads_of "$mode" "$pkgs,$testpkgs") || die "the test threads of $card $id: tools/dev/nextest-threads.sh refused"
            if [[ $attempt_code -ne 0 ]] || ! scope_fields "$card" "$id" "$row" "$mode" "$named" "$threads"; then
                line="carry $card $id: FULL the diff or the list of the scope on this tree could not be read: the full scope runs"
            else
                clean cargo tree --locked --offline "${pkg_flags[@]}" -e normal,dev,build --target all --prefix none --format '{p}' >"$work/tree-normal.txt" 2>>"$run/logs/carry-tree-$key.log" || : >"$work/tree-normal.txt"
                clean cargo tree --locked --offline "${pkg_flags[@]}" -e normal,dev,build --target all --all-features --prefix none --format '{p}' >"$work/tree-all.txt" 2>>"$run/logs/carry-tree-$key.log" || : >"$work/tree-all.txt"
                line=$(carry_ask)
                if [[ $line == *": NEED-UNITS "* ]]; then
                    if clean cargo test --locked --offline "${pkg_flags[@]}" --no-run --message-format=json >"$work/units.json" 2>"$run/logs/carry-units-$key.log"; then
                        line=$(carry_ask --units "$work/units.json")
                    else line="carry $card $id: FULL the cargo units of this run could not be listed (I6): the full scope runs"; fi
                fi
            fi
            say "$line"
            decision=${line#*: }
            case ${decision%% *} in
                SKIP | NARROW) carry_kind[$key]=${decision%% *} ;;
            esac
            if [[ ${carry_kind[$key]} == NARROW ]]; then carry_filter[$key]=$(<"$work/narrow-filter.txt"); fi
            rm -rf "/target/mut/$card" "/target/mut/$card.list" "/target/mut/$card-list" "/target/mut/$card.diff"
        done
    fi
    # Generated scopes of every card first, then the hand lists (a sweep before each: a mutant build never reaches the next scope).
    for scope in "${plan_scopes[@]}"; do
        read -r card id paths pkgs testpkgs filter mode named <<<"$scope"
        key=$card-$id
        if [[ ${carry_kind[$key]:-FULL} == SKIP && -z $mutants_blocked ]]; then carry_skip; carry_record "$card" "$id" skip; continue; fi
        threads=$(threads_of "$mode" "$pkgs,$testpkgs") || die "the test threads of $card $id: tools/dev/nextest-threads.sh refused"
        say "threads $card $id: $threads (mode $mode, packages $pkgs,$testpkgs; tools/dev/nextest-threads.conf)"
        scope_env=("NEXTEST_TEST_THREADS=$threads"); [[ $mode == daemon ]] && scope_env+=("${daemon_env[@]}")
        # Nothing of an earlier scope or run stays to be read: the outputs of this card are removed before and after each scope.
        mut_files=("/target/mut/$card" "/target/mut/$card.list" "/target/mut/$card-list" "/target/mut/$card.diff")
        if [[ -z $mutants_blocked ]]; then rm -rf "${mut_files[@]}"; fi
        run_stage mutant "sweep-$card-$id" -- "${just_cmd[@]}" ci-crate-clean-only "$target"
        [[ $last_code == 0 ]] || mutants_blocked="${mutants_blocked:-the sweep before $card $id is not green}"
        [[ -n $mutants_blocked ]] || prove_mutant_environment "$card-$id" "${scope_env[@]}"
        IFS=, read -r -a scope_paths <<<"$paths"
        run_stage mutant "diff-$card-$id" -- "${just_cmd[@]}" mutants-diff "$card" "${scope_paths[@]}"
        scope_how=full
        if [[ ${carry_kind[$key]:-FULL} == NARROW && $last_code == 0 && -z $mutants_blocked ]]; then
            # Re-kill on this tree with the recorded killers (and the changed test modules) only. A run that does not end clean, a baseline
            # that fails or selects no test (exit 4), a missed or timeout mutant, another list or other unviable rows: the full scope runs below.
            narrow_started=$SECONDS narrow_ok=0
            attempt "narrow-$key" "${scope_env[@]}" -- "${just_cmd[@]}" mutants "$card" "$pkgs" "$testpkgs" "${carry_filter[$key]}" "$named"
            narrow_verdict="the narrow run ended with exit $attempt_code"
            # `attempt` writes no ledger line, so a changed prebuilt node (exit 67) gets its own red row: the full scope below must not hide it.
            if [[ $attempt_code -eq 67 ]]; then record mutant "narrow-$key:prebuilt" 67 0; fi
            if [[ $attempt_code -eq 0 ]]; then
                if narrow_verdict=$(clean python3 -I tools/dev/mutants-carry.py accept-narrow --card "$card" --id "$id" --base-run "$runs/$GS_CARRY_BASE" \
                    --work "$carry_dir/$key.accept" --out "/target/mut/$card/mutants.out" --list "/target/mut/$card.list"); then narrow_ok=1; fi
            fi
            if [[ $narrow_ok -eq 1 ]]; then
                say "carry $card $id: NARROW accepted: every row is a fresh verified kill or the same unviable row, on the list of the base run"
                record mutant "mutants-$key" 0 "$((SECONDS - narrow_started))"; last_code=0 scope_how=narrow
                say "$(printf '%-5s %-44s %5ss  exit=%s' PASS "mutants-$key (narrow)" "$((SECONDS - narrow_started))" 0)"
            else
                say "carry $card $id: NARROW rejected (${narrow_verdict:-the check of the narrow run failed}): the full scope runs"
                rm -rf "/target/mut/$card" "/target/mut/$card.list" "/target/mut/$card-list"
                run_stage mutant "sweep-$key-again" -- "${just_cmd[@]}" ci-crate-clean-only "$target"
                [[ $last_code == 0 ]] || mutants_blocked="${mutants_blocked:-the sweep before the full scope of $card $id is not green}"
                [[ -n $mutants_blocked ]] || prove_mutant_environment "$card-$id" "${scope_env[@]}"
            fi
        fi
        if [[ $scope_how == full ]]; then run_stage mutant "mutants-$card-$id" "${scope_env[@]}" -- "${just_cmd[@]}" mutants "$card" "$pkgs" "$testpkgs" "$filter" "$named"; fi
        mutants_code=$last_code
        # Evidence and tar only of a finished run of cargo-mutants (exit 0 all caught, 2 missed, 3 timeout), never of a
        # baseline failure (4), a refusal or a skip: those would read the leftovers of another scope.
        case $last_code in
            0 | 2 | 3)
                kill_evidence "$card" "$id" "$named"
                run_stage mutant "tar-$card-$id" -- tar -C /target/mut -cf "$run/$card-$id.tar" "$card" "$card.list" "$card.diff"
                if [[ $rerun -eq 0 && $mutants_code == 0 && $last_code == 0 ]] && scope_fields "$card" "$id" "scope $id $paths $pkgs $testpkgs $filter $mode${named:+ $named}" "$mode" "$named" "$threads"; then carry_record "$card" "$id" "$scope_how"; fi ;;
        esac
        if [[ -z $mutants_blocked ]]; then rm -rf "${mut_files[@]}"; fi
    done
    for hand in "${plan_hands[@]}"; do
        read -r card file mode <<<"$hand"
        hand_pkgs=$(grep -Ev '^(#.*)?$' "$run/input/$card/$file" | awk '{ print $4 }' | paste -sd, -)
        threads=$(threads_of "$mode" "$hand_pkgs") || die "the test threads of the hand list $card $file: tools/dev/nextest-threads.sh refused"
        say "threads $card ${file%.list}: $threads (mode $mode, packages $hand_pkgs; tools/dev/nextest-threads.conf)"
        hand_env=("NEXTEST_TEST_THREADS=$threads"); [[ $mode == daemon ]] && hand_env+=("${daemon_env[@]}")
        run_stage mutant "sweep-$card-${file%.list}" -- "${just_cmd[@]}" ci-crate-clean-only "$target"
        [[ $last_code == 0 ]] || mutants_blocked="${mutants_blocked:-the sweep before $card $file is not green}"
        [[ -n $mutants_blocked ]] || prove_mutant_environment "$card-${file%.list}" "${hand_env[@]}"
        rm -rf /tmp/hp /tmp/hw
        run_stage mutant "hand-$card-${file%.list}" "${hand_env[@]}" -- bash tools/dev/mutants-hand.sh "$run/input/$card/$file"
    done
    # --- the end: the sweep that purges every mutant artifact, the tree hash, the summary ---
    halted=""
    run_stage end closing-sweep -- "${just_cmd[@]}" ci-crate-clean-only "$target" prebuilt
    hash_end=$(tree_hash "$run/snapshot-end.txt") || hash_end="the tree hash failed"
    say "tree hash at end:   $hash_end"
    if [[ $hash_start != "$hash_end" ]]; then record end tree-hash-differs 1 0; fi
    if [[ $rerun -eq 1 ]]; then say "rerun: the host steps (cross-namespace, e2e, the Dockerfile card) are not part of a rerun; the final group run names them"; fi
    if [[ $cross_ns -eq 1 && $rerun -eq 0 ]]; then say "HOST-STEP-PENDING: the cross-namespace Secret Service test runs on the host (docs/dev.md \"Group run\", host steps), on the tree of hash $hash_start; this run is not green until it has"; fi
    if [[ $e2e -eq 1 && $rerun -eq 0 ]]; then say "HOST-STEP-PENDING: e2e, every runner of e2e/harness/run.sh and e2e/flows/*/run.sh, on the tree of hash $hash_start: the e2e host step of docs/dev.md \"Group run\", host steps (HASH=$hash_start); this run is not green until it has exited 0 with the tree hash at its start and end equal to this one"; fi
    if [[ $dockerfile_card -eq 1 && $rerun -eq 0 ]]; then say "DOCKERFILE-CARD: tools/dev/Dockerfile changed: the full just ci and just ci-selftest on a volume created empty for that run are the producer's step (.studio/producer.md, Tiers); this run is not green until they have run"; fi
    say "== group-run summary: seconds per stage and in total =="
    awk -F'\t' '{ printf "%-7s %-44s %-8s %6ss\n", $1, $2, ($3 == 0 ? "PASS" : ($3 == "SKIPPED" ? "SKIPPED" : "FAIL(" $3 ")")), $4 }' "$run/ledger.tsv" | tee -a "$run/summary.txt"
    red=$(awk -F'\t' '$3 != 0 { print $2 }' "$run/ledger.tsv" | paste -sd' ' -)
    say "total: $((SECONDS - started_total)) s; run directory $run"
    # The run directory turns read-only in the EXIT trap above: a later stage of another run in this container cannot rewrite it (the
    # deliberate writer, a process of the same uid that runs chmod, is the residual of SL-REV-PS1204 finding 11).
    # The verdict is the pure `gs_group_verdict` of guards-select.sh: green only with no red stage and no pending host step.
    if [[ -n $red ]]; then say "group-run: RED: $red"; fi
    if gs_group_verdict "$red" "$cross_ns" "$dockerfile_card" "$e2e" "$rerun"; then say "$GS_GREEN_LINE"; verdict=0; else verdict=1; fi
    # A rerun is never green and never exits 0: exit status 0 is the green group run. Exit 3 is "no stage was red", 1 is red.
    if [[ $rerun -eq 1 ]]; then
        say "group-run: RERUN ended: not a green run and not approve evidence; the final group run is still to run"
        if [[ -z $red ]]; then verdict=3; fi
    fi
    exit "$verdict"

# Rustdoc for the whole workspace, warnings are errors (broken or private intra-doc links).
doc:
    RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --no-deps --locked

# Formatting check (no rewrite).
fmt:
    cargo fmt --all --check

# Lints, warnings are errors. Each row reads code that another row cannot reach (PS-912):
# - `--workspace --all-targets` unifies the dev-dependency features (`test-support`), so code under
#   `cfg(not(feature = "test-support"))` is compiled out of it: the `-p pigeon-node` and `-p pigeon-cli`
#   rows lint each product alone, the way `product` and the Dockerfiles build it (no dev targets).
# - No dev profile compiles `cfg(not(debug_assertions))`: the same two rows again with `--release`.
# - `cfg(not(unix))` and `cfg(windows)` code of `pigeon-platform` is not compiled on the host target:
#   the wasm row, the Windows row and the macOS row (`--no-deps`: only `pigeon-platform` itself). The
#   Windows and macOS rows add `--all-targets`: the `cfg(all(test, windows))` and macOS test code is
#   type-checked too (nothing links, nothing runs).
# - The Windows half of `pigeon-win32` (every `unsafe` block, `undocumented_unsafe_blocks`) is
#   `cfg(windows)`: its own row, all targets. `tools/dev/clippy-rows-selftest.sh` holds these rows
#   (`CLIPPY_ROWS`) and runs each one against planted code (`just ci-selftest`, the last step of
#   `tools/dev/lint-oracle-selftest.sh`).
# - The dependency `lint-oracle` runs first: no row starts when it is red (below).
clippy: lint-oracle
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-node --locked -- -D warnings
    cargo clippy -p pigeon-cli --locked -- -D warnings
    cargo clippy -p pigeon-node --release --locked -- -D warnings
    cargo clippy -p pigeon-cli --release --locked -- -D warnings
    cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --all-targets --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-platform --target aarch64-apple-darwin --all-targets --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings

# The compiler oracle of the clippy rows (ADR 0004 section 10, rows 6 and 7). It runs four planted
# crates per (target, profile, all-targets) tuple of the rows above, in the environment it inherited,
# and requires the compiler to refuse a source `allow(unsafe_code)` under the inherited forbid and a
# disallowed method and type, to report no compiler flag at all, and to refuse an `unsafe` block with
# no safety comment in a leaf; then it compares the text of `clippy` and of this recipe with the
# reviewed one. It is a dependency of `clippy`, not a line of it: the rows stay plain `cargo clippy`
# lines, and a shebang or a script recipe would hide its red. tools/dev/lint-oracle.sh is the oracle,
# tools/dev/lint-oracle-selftest.sh proves it per route, tools/dev/clippy-rows-selftest.sh proves
# that this recipe is the dependency of `clippy` and that its red stops the rows.
lint-oracle:
    bash tools/dev/lint-oracle.sh

# The two passes of `just test` (.config/nextest.toml, "The two passes"): one filterset
# and its negation, so they are exact complements.
ci_filter := "not group(nested-cargo)"
ui_filter := "group(nested-cargo)"

# The prebuilt node the node-spawn tests run (PS-1126, `.config/nextest.toml`,
# "Prebuilt node"): a copy under the target directory, outside cargo's own output
# folders, so a test build that links the node with the `test-support` features
# cannot replace it. The tests accept only this exact path, `$CARGO_TARGET_DIR/prebuilt/pigeon-node`.
export PIGEON_NODE_BIN := env_var_or_default("CARGO_TARGET_DIR", "target") + "/prebuilt/pigeon-node"

# Builds the node the tests spawn, with a build of its own: `cargo build --locked
# -p pigeon-node` never shares an invocation with the test build, so the
# `test-support` features of the dev-dependencies do not unify into it (PS-614). The
# old copy goes first: a failed build leaves none, never a stale one.
node-prebuild:
    #!/usr/bin/env bash
    set -euo pipefail
    target="${CARGO_TARGET_DIR:?CARGO_TARGET_DIR must name the target directory}"
    rm -f "$target/prebuilt/pigeon-node"
    cargo build --locked -p pigeon-node
    mkdir -p "$target/prebuilt"
    install -m 0755 "$target/debug/pigeon-node" "$target/prebuilt/pigeon-node"

# The two passes of `just test` are exact complements: the tests outside the
# `nested-cargo` group (`ci`) plus the tests inside it (`ui`) are every test of the
# workspace, and neither is empty (a misspelled group name must not pass with zero).
# Counted from `nextest list`; the filtersets are `.config/nextest.toml`, "The two passes".
test-split-check:
    #!/usr/bin/env bash
    set -euo pipefail
    count() { cargo nextest list --workspace --locked --message-format oneline "$@" | wc -l | tr -d ' '; }
    every=$(count)
    ci=$(count -E '{{ ci_filter }}')
    ui=$(count -E '{{ ui_filter }}')
    echo "test-split-check: every=$every ci=$ci ui=$ui"
    if [ "$ci" -eq 0 ] || [ "$ui" -eq 0 ] || [ $((ci + ui)) -ne "$every" ]; then
        echo "test-split-check: ci ($ci) + ui ($ui) is not every test ($every), or one is empty" >&2
        exit 1
    fi

# Unit and integration tests; an empty workspace passes. The thread cap and the caps of the
# test groups (the real-Argon2id tests, the nested-cargo tests) are the values of
# `.config/nextest.toml` (PS-633), the only place that holds them. The checker first fails when a heavy test is not
# in its group; its own tests are in `ci-selftest`. The node is built first, then
# the pass `ci` runs every test outside the `nested-cargo` group and `ui` the
# ones inside it (PS-1126): together they are the whole workspace, which the split
# check asserts.
test:
    python3 -I tools/dev/nextest-groups-check.py
    {{ quote(just_executable()) }} node-prebuild
    {{ quote(just_executable()) }} test-split-check
    cargo nextest run --workspace --locked --no-tests=pass -E '{{ ci_filter }}'
    cargo nextest run --workspace --locked --no-tests=pass -E '{{ ui_filter }}'

# The product binaries (node, cli) are built the way the images build them, without
# tests, benches or examples, so the `test-support` features of `pigeon-crypto` and
# `pigeon-platform` (switched on by dev-dependencies) cannot be unified into them
# (PS-614, SL-PS611 F1/F2). Proves it on the cargo log and on the built files; the
# checker's own tests, the scan of the recipes (justfile, Dockerfiles) and the
# comparison of its marker list with the test-support items of the source run first.
# Negative control: `bash tools/dev/product-artifact-check.sh build --all-targets -p pigeon-node` must fail.
# Then every workspace member is checked ALONE, one `cargo check -p <member> --locked
# --lib --bins` each, no dev targets and no feature switch: cargo unifies features per
# invocation, so a name gated behind a feature that only another member (or a
# dev-dependency) enables would otherwise compile in a product crate unseen
# (PS-782, SL-PS743 finding 3). The check's own tests run first.
# `notices check` is the `notices-check` recipe below, spelled as the checker call that `wiring` reads:
# the third-party notices files of the two binaries are what cargo-about generates now.
product:
    bash tools/dev/product-artifact-check-selftest.sh
    bash tools/dev/product-member-check-selftest.sh
    bash tools/dev/product-artifact-check.sh scan justfile Dockerfile e2e/cli/Dockerfile
    bash tools/dev/product-artifact-check.sh sync
    bash tools/dev/product-artifact-check.sh notices check
    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli
    bash tools/dev/product-member-check.sh

# Regenerates the third-party notices of the Linux binaries (notices/pigeon-node.txt and
# notices/pigeon-cli.txt) with cargo-about, offline and locked (about.toml, about.hbs). Run it after every
# Cargo.lock change and commit the files (docs/dev.md, "Third-party notices").
notices:
    bash tools/dev/product-artifact-check.sh notices write

# The same regeneration into a temporary folder: exit 1, naming the file, when a notices file is stale or
# lacks a required text, or when about.toml `accepted` differs from deny.toml. Runs in `product`.
notices-check:
    bash tools/dev/product-artifact-check.sh notices check

# Crypto tests on wasm32-unknown-unknown in Node 22 or later and in headless
# Chromium (ADR 0005 section 2.2 gate G1, PS-068). Needs the wasm image: `./dev`
# picks it for `just ci` and `just wasm` (docs/dev.md, "The wasm stage"). The
# checks' own tests run first, so a broken check cannot pass.
wasm:
    bash tools/dev/wasm/selftest.sh
    bash tools/dev/wasm/wasm-test.sh

# The Linux T1 adapter against a real `dbus-daemon` and `gnome-keyring-daemon`, and the negative control of
# its bans (ADR 0008 section 2.3 rule 5 (d), PS-839). Needs the wasm image, which carries the test daemons
# and a listener of another uid: `./dev` picks it for this recipe (docs/dev.md, "The secret-service stage").
# Fails without the daemons and never skips. The checks' own tests run first. Two of its tests start the
# real node (`os_keychain_profile_daemon`, `recover_key_store`), so the prebuilt node comes first (PS-1126).
secret-service: node-prebuild
    bash tools/dev/secret-service/selftest.sh
    bash tools/dev/secret-service/run.sh

# The fuzz harness (docs/security/fuzzing.md): format, lints, licences, the parity of its lock and its
# features with the product (the product closure of the lock, the same features of every shared package
# apart from the listed product-only pairs, one zbus) and the harness tests, on stable in the toolchain
# container (tools/dev/fuzz/check.sh). `mode` is `full` (the ci stage: the tests run) or `build` (the
# tests are compiled and linked, not run). `offline` is the group run's form: `cargo deny --offline` over the advisory
# database fetched before (docs/dev.md, "Group run"). It runs no fuzzer: that is `fuzz-run`.
fuzz-check mode="full" offline="":
    bash tools/dev/fuzz/check.sh {{ quote(mode) }} {{ quote(offline) }}

# Fuzzes each named target for <seconds> (no default), one after the other in one container, after the
# parity check (docs/security/fuzzing.md, "Running"). HOST ONLY: it builds and starts the derived image
# tools/dev/fuzz/Dockerfile. Targets: FUZZ_TARGETS of tools/dev/fuzz/checks.sh (the T1 adapter's two, the
# ten decoder targets of network input, `key_files` for the profile files, and canary, the control, which
# must fail). Runs in parallel take one container name each, `FUZZ_RUN_NAME=<name>`. Without just: `bash
# tools/dev/fuzz/run.sh <seconds> <target>...`.
fuzz-run seconds +targets:
    bash tools/dev/fuzz/run.sh {{ quote(seconds) }} {{ targets }}

# Flow registry (spec section 7.4), no generated output in the tree, Markdown and HTML links resolve (site/ included), no Spanish left in docs and design, no card ids in public docs, landing-page static checks.
# Checkers' own tests first, so a broken checker cannot pass. Closed milestones
# come from `closed:` in docs/flows.yaml (the board is not reachable from ./dev).
flows:
    python3 -B -m unittest discover -s tools/flows
    python3 -B tools/flows/check_flows.py
    python3 -B tools/flows/check_generated.py
    python3 -B tools/flows/links_gate.py
    python3 -B tools/flows/check_language.py
    python3 -B tools/flows/check_card_ids.py
    python3 -B tools/flows/check_studio_paths.py
    python3 -B site/check_site.py
    python3 -B -m unittest discover -s tools/refactor

# Same flow-registry check with the live board: closed milestones are those whose
# Gate card is Done. Run on the host (`just flows-board`, not through ./dev): the
# board server is at http://127.0.0.1:4748. Without `just`:
# `./kw list --json | python3 -B tools/flows/check_flows.py --kw-json -`
flows-board:
    ./kw list --json | python3 -B tools/flows/check_flows.py --kw-json -

# Builds a clean clone (git ls-files --cached --others --exclude-standard, so ignored
# and studio-only files are absent) in /tmp, runs `./dev just ci` there, removes it.
# HOST ONLY: inside ./dev git cannot see the worktree and the script stops with a
# message (tools/dev/clean-clone-ci.sh). Without just on the host: `bash tools/dev/clean-clone-ci.sh`.
clean-clone-ci:
    bash tools/dev/clean-clone-ci.sh

# Public API of one crate, sorted, for a before/after diff of a refactor (PS-138):
# `just public-api pigeon-crypto > before.txt`. HOST ONLY (starts a derived Docker image,
# tools/refactor/Dockerfile). Without just: `bash tools/refactor/public-api.sh <package>`.
public-api package:
    bash tools/refactor/public-api.sh {{ quote(package) }}

# Non-test lines per Rust file under crates/ and apps/; files over 400 are flagged
# (loc ... --strict fails on them). Extra arguments pass through: `just loc --strict`.
loc *args:
    python3 -B tools/refactor/loc.py {{ args }}

# Multi-node e2e: build the node image, bring up nodes + DHT + tcpdump, check, collect the pcap, tear down.
# Needs Docker: from the host run e2e/harness/run.sh, or through ./dev with the
# opt-in passthrough (docs/dev.md, "Docker from ./dev").
e2e:
    e2e/harness/run.sh

# Licences compatible with AGPL-3.0-only, advisories (RustSec, fetched
# read-only), duplicate versions, sources. Policy: deny.toml, for the product
# workspace, for the guard tool and for the key-type lint (each its own workspace and lockfile).
# `deny offline` is the group run's form (`group-run` has no network, docs/dev.md "Group run"):
# the same three checks over the advisory database that the host fetched before the run.
deny offline="":
    # Unmatched skips/git allowances are an error: stale exceptions must go.
    cargo deny --locked {{ if offline == "offline" { "--offline" } else if offline == "" { "" } else { error("deny: the argument is empty or exactly offline") } }} check -D unmatched-skip -D unmatched-source
    # The guard workspace has its own config without the product-only skips and
    # git allowances (they would warn as unmatched there). Its [licenses]
    # section must equal the root one: diff fails on drift.
    diff <(sed -n '/^\[licenses\]/,/^\[bans\]/p' deny.toml | sed '$d') <(sed -n '/^\[licenses\]/,/^\[bans\]/p' tools/guards/deny.toml | sed '$d')
    cargo deny --manifest-path tools/guards/Cargo.toml --config tools/guards/deny.toml --locked {{ if offline == "offline" { "--offline" } else if offline == "" { "" } else { error("deny: the argument is empty or exactly offline") } }} check -D unmatched-skip -D unmatched-source
    # The key-type lint workspace (PS-796, tools/guards/keylint, own lockfile) under the same config.
    cargo deny --manifest-path tools/guards/keylint/Cargo.toml --config tools/guards/deny.toml --locked {{ if offline == "offline" { "--offline" } else if offline == "" { "" } else { error("deny: the argument is empty or exactly offline") } }} check -D unmatched-skip -D unmatched-source

# REUSE 3.3 compliance of the repository minus studio tooling and build
# output, with negative controls (see tools/guards/reuse-lint.sh).
reuse:
    bash tools/guards/reuse-lint.sh

# Architecture rules of spec §2.2, the gate: the three families below in this order and nothing
# else, so a broken guard cannot pass and nothing selects or skips here (PS-917: no selector,
# variable or environment read on this path; `ci_stages` keeps `guards`). The card tier runs
# `guards-card` instead.
guards: guards-self-tests guards-scan guards-keylint

# Clean first (PS-953, SL-HOLD-PS953 A2): cargo decides that a unit is fresh from the mtime of its sources
# against the build time it recorded, so an edit with an old mtime (rsync -a, touch -d, a restored copy)
# would leave a stale guard tool on a reused target volume. The recipes that build the guard tool depend on
# this one. `cargo clean` refuses a target root without cargo's cache directory tag, and the root of a
# docker volume has none: the script writes it (tools/dev/guards-clean.sh; one line, so case 40 of
# the guards-select self-test keeps its variable-free pin). The guard tool is one package with no nested build.
_guards-clean:
    bash tools/dev/guards-clean.sh

# The guard tool's own checks and fixture tests, first, so a broken guard cannot pass.
guards-self-tests: _guards-clean
    cargo fmt --manifest-path tools/guards/Cargo.toml --check
    cargo clippy --manifest-path tools/guards/Cargo.toml --all-targets --locked -- -D warnings
    cargo nextest run --manifest-path tools/guards/Cargo.toml --locked

# The guard tool over the real workspace (spec §2.2, ADR 0004), then the file-size limit: loc.py counts non-test lines
# (no standard tool does) and fails over 400; its negative controls are tools/refactor/test_loc.py, run by `just flows`.
guards-scan: _guards-clean
    cargo run --quiet --locked --manifest-path tools/guards/Cargo.toml -- --manifest-path Cargo.toml --require-all-members
    python3 -B tools/refactor/loc.py --strict --limit 400 crates apps

# The key-type lint (PS-796): a rustc driver on the pinned analysis nightly that refuses libsignal key
# types outside crates/crypto/src/keys over every unit of every member. It runs only in the derived
# analysis image, which `./dev just guards` and `./dev just guards-keylint` select by themselves
# (docs/dev.md "Key-type lint"), and FAILS in any other image: a lint that cannot run never passes.
guards-keylint:
    bash tools/guards/keylint/run.sh

# The guards of the card tier (PS-917, stage `guards` of `ci-crate`, no parameters): the selector's
# own self-test first, then the families the changed files can turn red, chosen by a closed path
# table (tools/dev/guards-select.sh; a path that matches no row, and any doubt about the changed
# set, select every family). `guards-scan` runs on every card. The gate is `guards`, all three.
guards-card:
    bash tools/dev/guards-select-selftest.sh
    bash tools/dev/guards-select.sh

# Shell lint (shellcheck, pinned in the ./dev image) over `dev` and every script
# under e2e/ and tools/ (PS-070; scope and exclusions: tools/dev/shellcheck.sh).
# The stage's own tests run first, with planted bad scripts, so a broken stage
# cannot pass.
shellcheck:
    bash tools/dev/shellcheck-selftest.sh
    bash tools/dev/shellcheck.sh
