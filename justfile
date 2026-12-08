# SPDX-License-Identifier: AGPL-3.0-only
# `just ci` is what CI runs (spec §7.4). Run it through the toolchain
# container: `./dev just ci`. Later cards add steps (fuzz, coverage, e2e, ...).

set shell := ["bash", "-euo", "pipefail", "-c"]

# List recipes.
default:
    @just --list

# Clippy reads its configuration directory from the environment: a value exported by a
# shell or a setup script would make every clippy stage lint against another
# clippy.toml and drop the ban list every member carries (ADR 0004 section 8).
# The next line makes no recipe, and no command a recipe starts, see it. The guard
# allows exactly this line and no other text that names the variable;
# tools/dev/clippy-conf-dir-selftest.sh runs the clippy recipes with a fake cargo that
# records the variable and fails on a value.
unexport CLIPPY_CONF_DIR

# Stages `just ci` runs, in spec §7.4 order. Adding a stage is one word here.
ci_stages := "fmt clippy deny reuse guards flows doc test product wasm secret-service shellcheck fuzz-check"

# Unlike a dependency chain it keeps going after a red stage and streams every stage's output.
# Each stage runs as a fresh `just` under `env -i` with only the names of the list below (values from
# this process, an unset name stays unset), so no `JUST_` variable, `RUSTFLAGS` or `BASH_ENV` of the outer
# process reaches a stage (ADR 0029, row 6). `/usr/bin/env` and `just` are absolute paths.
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

# Self-tests of the tooling around the gate, with planted-bug controls. Every step is docker-free; two run
# the real cargo, so run the recipe through the toolchain container: `lint-oracle-selftest.sh` (the compiler
# oracle of the clippy stage; its last step runs `clippy-rows-selftest.sh`, each clippy row of `just clippy` against planted
# code) and `clippy-conf-dir-selftest.sh` (the recipes and the oracle with the clippy configuration
# directory variable exported). This recipe is the one place that runs the self-tests of `wasm` and of
# `product-member-check.sh`; the stage recipes run the checks themselves.
ci-selftest:
    bash tools/dev/scratch-mount-selftest.sh
    bash tools/dev/disk-guard-selftest.sh
    bash tools/dev/wasm/selftest.sh
    bash tools/dev/secret-service/selftest.sh
    bash tools/dev/fuzz/selftest.sh
    bash tools/dev/keylint-image-selftest.sh
    bash tools/dev/guards-select-selftest.sh
    bash tools/dev/nextest-threads-selftest.sh
    bash tools/dev/mutants-scope-selftest.sh
    bash tools/dev/sccache-selftest.sh
    bash tools/dev/product-artifact-check-selftest.sh
    bash tools/dev/product-member-check-selftest.sh
    bash tools/dev/nextest-groups-selftest.sh
    bash tools/dev/lint-oracle-selftest.sh
    bash tools/dev/clippy-conf-dir-selftest.sh
    bash tools/dev/mutants-evidence-selftest.sh
    bash tools/dev/prebuilt-node-selftest.sh
    bash tools/dev/ci-submit-selftest.sh
    bash .forgejo/scripts/advisory-db-selftest.sh

# ---------------------------------------------------------------------------------------------
# Card tier: what a card is checked with, in place of the full `ci`.
# Standard commands only: `cargo fmt`, `cargo clippy`, `cargo doc` and `cargo nextest` on the set of
# crates the card names plus every crate that depends on them, chosen from the cargo dependency tree.
# A change in one crate is seen by its reverse dependencies, so that closure is what is checked; dev
# and build edges count (test-support features travel through them) and so do optional and
# target-specific ones (`--all-features`, `--target all`): the closure is a superset of nextest's
# `rdeps()` set, on purpose.
# ---------------------------------------------------------------------------------------------

# Tests that depend on files outside their own crate: a change somewhere
# else can turn them red whatever crates the card names, and `rdeps(<given>)` skips them when their
# crate is not a dependent of the given one (`ci-crate pigeon-crypto` once skipped the pigeon-proto
# registry test of the signing domains). The union goes into every card-tier nextest expression, in this
# one place. It is part of the `-E` expression and never of a profile `default-filter`: nextest
# intersects a command-line `-E` with the profile filter, which would silently run only these tests
# inside `rdeps(<given>)`. Members (audited 2026-10-28):
#   1. Tests that walk the sources of the whole workspace: pigeon-proto `signing_domains::` (the registry of
#      `pigeon.` literals scans every .rs file of crates/ and apps/).
#   2. Tests that run ANOTHER crate's binary: pigeon-libp2p-client `node_wire` starts the real `pigeon-node` (it
#      cannot depend on node, ADR 0004) and `f06_link_device` builds and runs the real `pigeon-cli`; pigeon-cli
#      `notices` starts the real node. Always on, not "when the other crate is in the closure".
#   3. Tests that read a document: the rows of `card_doc_readers` below. A change of documents alone runs only those.
# A new test of these categories goes into this union in the same card, and a review of a change that adds a
# test reading outside its crate checks it (ADR 0029, row 5: no completeness guard reads it). The rows
# are one filterset each, joined by `;` (no row holds one); `_filter-rows-check` lists every row before a run and
# fails when one lists no test, so a renamed test cannot leave the union silently smaller.
#
# The tests that read a document:
#   R1 pigeon-proto `signing_domains::`: the registry tests read docs/adr/0001-seed-and-identity-derivation.md section 2.3.1 (`REGISTRY_PATH` of crates/proto/src/signing_domains.rs); `spec_identity_domains` reads docs/adr/0011-identity-signing-domains.md section 2.2 (`TABLE_PATH` of crates/proto/src/signing_domains/spec_identity_domains.rs).
#   R2 pigeon-cli `guide_tests::`: docs/guide/cli.md.
#   R3 pigeon-cli `profile::tests::the_t1_notice_is_the_adr_text`: docs/adr/0008-keystore-second-factor.md.
#   R4 pigeon-node `guide_tests::`: docs/guide/node.md and docs/security/threat-model.md (the two homes of the signed QUIC residual), ADR 0021.
#   R5 pigeon-node `request_limiter::tests::the_stated_prefix_count_...`: docs/guide/node.md.
#   R6 pigeon-crypto `it` `factor_vectors::adr_0008_prints_the_same_vectors_as_the_file`: ADR 0008.
# The frozen vectors of docs/adr/vectors are read by pigeon-crypto tests too; a group that changes them runs the
# pigeon-crypto card tier (tools/dev/guards-select.sh, `gs_group_document_row`), not these rows.
card_doc_readers := "(package(pigeon-proto) & test(signing_domains::));(package(pigeon-cli) & test(guide_tests::));(package(pigeon-cli) & test(=profile::tests::the_t1_notice_is_the_adr_text));(package(pigeon-node) & test(guide_tests::));(package(pigeon-node) & test(=request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits));(package(pigeon-crypto) & binary(it) & test(=factor_vectors::adr_0008_prints_the_same_vectors_as_the_file))"
# The packages of those rows: `card-doc-readers` builds only these (never `--workspace`); a row of another package
# lists no test under these flags and turns the stage red.
card_doc_reader_packages := "pigeon-proto pigeon-cli pigeon-node pigeon-crypto"
card_always_on_rows := card_doc_readers + ";(package(pigeon-libp2p-client) & binary(node_wire));(package(pigeon-libp2p-client) & binary(f06_link_device));(package(pigeon-cli) & binary(notices))"
card_always_on := replace(card_always_on_rows, ";", " | ")

# The compile-fail run of the secret types (spec section 3.4.3), which `ci-crate-review-crypto-ui` adds to `rdeps(<given>)`.
# `rdeps()` selects it only for `pigeon-crypto` and the members it depends on, so the gate run adds it when a path of
# `gs_crypto_ui_for_path` in tools/dev/guards-select.sh changed, or when everything is selected
# (docs/dev.md "What the diff selects"). The row only adds a binary: no expression of the card tier or the gate
# subtracts it.
card_crypto_ui := "(package(pigeon-crypto) & binary(secret_types_ui))"

# Card tier, owner mode: fmt and clippy of the named packages and all their reverse dependents (clippy on that
# set covers the `cargo check` of the workspace), a standalone `cargo check` of each of those crates (`members`),
# the tests of the NAMED packages plus the always-on ones, doc, then the cheap global stages (guards,
# reuse, flows); `product`, `wasm` and `secret-service` when a package they cover is in that set (the table is
# in `_card-tier`). Keeps going after a red stage and exits non-zero when any was red. The tests of the
# dependents are the reviewer's run, `ci-crate-review`. The full `just ci` is the milestone gate. Example:
# `./dev just ci-crate pigeon-sdk`. With crypto or platform in the set run it as `DEV_WASM=1 ./dev just ci-crate ...`
# (the wasm image); without it the wasm stage stops the run before the first stage, it never skips.
ci-crate +packages: (_card-tier "owner" packages)

# Prints the crates, the stages and the command of each stage that `ci-crate` would run, runs nothing.
ci-crate-plan +packages: (_card-tier "plan" packages)

# Card tier, group mode: the card-tier stages that build in /target on the main chain of `group-run`; the others (`test`, `guards`,
# `reuse`, `flows`, `secret-service`) are stages of the run itself (docs/dev.md "Order, gates and the mutants" item 3). Only `group-run` calls it.
ci-crate-group +packages: (_card-tier "group" packages)

# Card tier, review mode: the dependents' tests, once, on a forced rebuild: the clean of
# `ci-crate-clean-only` (every package whose source is null, with a post-check), then nextest `rdeps(<package>)`
# plus the always-on tests with --no-fail-fast and --no-tests=fail, then clippy on the named packages. Name every
# crate the diff changes. The result binds one tree: a source edit after the run means running it again. Example:
# `./dev just ci-crate-review pigeon-store pigeon-sdk`.
ci-crate-review +packages: (_card-tier "review" packages)

# The same run with the secret-type compile-fail binary (`card_crypto_ui`) added to the tests: the gate run calls it when
# its diff selects that binary (`crypto-ui=1` on the `select` line), so a manifest of a member outside the closure of
# `pigeon-crypto` still compiles the cases on the final group tree.
ci-crate-review-crypto-ui +packages: (_card-tier "review-crypto-ui" packages)

# The runner behind the recipes above. `mode` is owner, review, review-crypto-ui (review mode
# whose tests add `card_crypto_ui`), plan or group
# (the last: owner mode without the `test`, `guards`, `reuse`, `flows` and `secret-service` stages, which `group-run` runs itself; `group-run` only). The
# packages are checked against the workspace members and their closure is read from `cargo tree` before any stage
# starts: no package, an unknown name or a failing `cargo tree` exits 2 with no stage started, never with fewer
# stages. The stages come from the closure and never from an argument: `product` when crypto, platform, node or cli
# is in it, `wasm` for crypto or platform, `secret-service` for crypto, platform, sdk or cli.
# Each stage runs as a fresh `just` under `env -i` with only the names of the list below (values from this process,
# an unset name stays unset), so no `JUST_` variable, `RUSTFLAGS` or `BASH_ENV` of the outer process reaches a stage
# (ADR 0029, row 6; the same list as the `ci` recipe). Stages keep going after a red one and keep their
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
        if [[ $mode != group ]]; then stages+=(test); fi
        stages+=(doc)
        if [[ $mode != group ]]; then stages+=(guards reuse flows); fi
        if has_any pigeon-crypto pigeon-platform pigeon-node pigeon-cli; then stages+=(product); fi
        if has_any pigeon-crypto pigeon-platform; then stages+=(wasm); fi
        if [[ $mode != group ]] && has_any pigeon-crypto pigeon-platform pigeon-sdk pigeon-cli; then stages+=(secret-service); fi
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
        echo "ci-crate-review: given: ${given[*]}; the clean removes the build output and fingerprints of every package first, then the dependents' tests and clippy on the given crates; the result binds this tree: a source edit after this run means running it again"
        if [[ $review_tests == rdeps-crypto-ui ]]; then echo "ci-crate-review: the tests add the secret-type compile-fail binary {{ card_crypto_ui }}"; fi
    elif [[ $mode == group ]]; then
        echo "ci-crate: group mode: the stages test, guards, reuse, flows and secret-service are stages of the same gate run (the tests of the named packages and their dependents are its stage card-review)"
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

# Clippy of the closure with the compiler oracle first (ADR 0029, row 7: the dependency closes the item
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

# Every crate of the closure checked ALONE (`cargo check -p <crate> --lib --bins` each), so a name gated
# behind a feature that only another crate enables cannot compile in a crate that never enables it.
# The path starts with `./` on purpose: the self-test of `product` pins that its own line is the only one that reads
# `bash tools/dev/product-member-check.sh`.
card-members +crates:
    bash ./tools/dev/product-member-check.sh {{ crates }}

# Rustdoc of the closure, warnings are errors.
card-doc +crates:
    RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked {{ replace_regex(crates, '([^ ]+)', '-p $1') }}

# Test temp dirs: `./dev` mounts a tmpfs at /tmp-tests and the card-tier
# nextest runs with TMPDIR there (fsync on the disk was most of the test time: 83.6 s -> 22.1 s for 730 tests).
# Only these two recipes use it: mutant copies, target dirs and the milestone gate (`just test`) stay on disk.
# The heavy-test group check and the prebuilt node come first, like `just test`; then nextest on `kind(<package>)`
# for each package plus the always-on union. `kind` is `package` (owner: the named crates only), `rdeps` (review:
# their dependents too, with --no-fail-fast and --no-tests=fail: one red test must not hide the rest and a filter
# that selects nothing must not pass) or `rdeps-crypto-ui` (review, plus the row `card_crypto_ui`). The expression is one
# `-E`, see `card_always_on`; each of its rows, `card_crypto_ui` included when it is added, is listed first, so a renamed
# binary turns the stage red instead of selecting no test.
card-test kind +packages: _groups-check node-prebuild (_card-test-rows kind) (_card-test-run kind packages)

# Every row of the always-on union (and the row `card_crypto_ui` for `rdeps-crypto-ui`) listed under the flags of the run, so a renamed
# test turns the stage red; the first listing also builds every test binary of the workspace.
_card-test-rows kind: (_filter-rows-check (card_always_on_rows + if kind == "rdeps-crypto-ui" { ";" + card_crypto_ui } else { "" }) "--workspace")

# The nextest run of `card-test` alone, with none of its dependencies: the gate run starts the groups check, the node build and the
# listing of every row as stages of their own (docs/dev.md "Order, gates and the mutants"), and this is its test pass.
# `--no-tests=pass` is for the `package` kind only (owner mode of `ci-crate`): a card may name a package that has no test. Every other kind
# fails on an empty selection.
_card-test-run kind +packages:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -d /tmp-tests ]; then export TMPDIR=/tmp-tests; fi
    # The test threads are the one default of the table tools/dev/nextest-threads.conf.
    threads=$(bash tools/dev/nextest-threads.sh default)
    echo "card-test: nextest --test-threads $threads (tools/dev/nextest-threads.conf)"
    cargo nextest run --locked --test-threads "$threads" --workspace {{ if kind == "package" { "--no-tests=pass" } else { "--no-fail-fast --no-tests=fail" } }} -E {{ quote(replace(replace_regex(packages, '([^ ]+)', trim_end_match(kind, "-crypto-ui") + "($1)"), " ", " | ") + " | " + card_always_on + if kind == "rdeps-crypto-ui" { " | " + card_crypto_ui } else { "" }) }}

# The always-on union alone (`card_always_on`), for a group whose diff touches no crate and is not documents only (a `tools/` or
# `fuzz/` group). Used by `just group-run`; same flags as the review mode, every row listed first.
card-always-on: _groups-check node-prebuild (_filter-rows-check card_always_on_rows "--workspace")
    if [ -d /tmp-tests ]; then export TMPDIR=/tmp-tests; fi; cargo nextest run --locked --workspace --no-fail-fast --no-tests=fail -E {{ quote(card_always_on) }}

# The tests that read a document (`card_doc_readers`), for a group whose every changed path is a document
# (docs/dev.md "What the diff selects"): the packages of `card_doc_reader_packages` only, never `--workspace`, and no node build
# (no row starts the node). Every row is listed first under the same flags; the log of this stage is the evidence.
card-doc-readers: _groups-check (_filter-rows-check card_doc_readers replace_regex(card_doc_reader_packages, '([^ ]+)', '-p $1'))
    if [ -d /tmp-tests ]; then export TMPDIR=/tmp-tests; fi; cargo nextest run --locked {{ replace_regex(card_doc_reader_packages, '([^ ]+)', '-p $1') }} --no-fail-fast --no-tests=fail -E {{ quote(replace(card_doc_readers, ";", " | ")) }}

# _filter-rows-check <rows> <flags>: `cargo nextest list` of each `;`-separated row under the cargo flags of the run that follows
# (`--workspace`, or `-p` words), one line per row with its count; red when a row lists no test or a list fails, after every row
# was listed.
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

# The forced rebuild of the review mode, and the sweep of the gate run (tools/dev/warm-target.sh).
# Why this is code and not a standard command: cargo decides that a unit is fresh from the mtime of its sources
# against the build time it recorded, so an edit with an old mtime (rsync -a, touch -d, a restored copy) leaves a
# stale green on a reused target volume, and no standard tool forces a rebuild of the path packages only (ADR 0029, row 5). It runs `cargo clean -p` of EVERY package of the metadata whose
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

# Group-run mutants, generated rows (docs/dev.md, "Group-run mutants"): cargo-mutants 27.1.0 is the tool; the only own code is the small
# join of tools/dev/mutants-scope.sh (git diff, cargo tree and the config check). The scope is computed, never chosen: `mutants-scopes`
# lists the packages that own a changed `.rs` file of the diff against `branch.<branch>.pigeonBase`, each with its test package (the
# package itself: a mutant is tested by the tests of the mutated package only); `mutants-diff <package>` writes the diff of that package; `mutants <package> <mode>` runs
# cargo-mutants on it with no nextest filter. They run through ./dev on the group volume, from the group worktree:
#   DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-psNNN ./dev just mutants-scopes
# The base is `branch.<branch>.pigeonBase` and never an argument: a later base would shrink the diff in silence.

# `<package> <test package>,<test package>...` per line, sorted; nothing when no changed `.rs` file belongs to a workspace member.
# The one test package is the package itself: a mutant is tested by the tests of the mutated package only (`mutants` below), so the second field
# repeats the first, and the scope check and the daemon-pass choice of a gate run read the same set as the pass.
mutants-scopes:
    #!/usr/bin/env bash
    set -euo pipefail
    source tools/dev/mutants-scope.sh
    fail() { echo "mutants-scopes: $*" >&2; exit 2; }
    base=$(ms_base) || exit 2
    members=$(mktemp) changed=$(mktemp) owners=$(mktemp)
    trap 'rm -f "$members" "$changed" "$owners"' EXIT
    tree=$(cargo tree --locked --offline --workspace --depth 0 --prefix none --format '{p}') || fail "cargo tree failed"
    ms_members "$(pwd -P)" <<<"$tree" >"$members" || exit 2
    [[ -s $members ]] || fail "cargo tree lists no workspace member"
    ms_changed_rs "$base" >"$changed" || fail "cannot read the changed files against $base"
    # A file, not a process substitution: a failing `ms_scope_packages` must stop the recipe, never read as "no scope".
    ms_scope_packages "$members" <"$changed" >"$owners" || fail "cannot map the changed files to packages"
    mapfile -t packages <"$owners"
    for package in "${packages[@]}"; do
        printf '%s %s\n' "$package" "$package"
    done

# Writes `/target/mut/<package>.diff`, the diff that cargo-mutants reads (`--in-diff`): every changed `.rs` file of that package against
# the card base, and prints the base and the sha256 of the file. The diff flags are the pinned set of the old generator (hunk boundaries
# decide which lines are in the diff). An untracked `.rs` file of the package is added as a diff against /dev/null. The directory comes
# from `cargo tree` and is used only inside an array. An empty diff is exit 65 NO-MUTANTS, never a pass (65 is no cargo-mutants code).
mutants-diff package:
    #!/usr/bin/env bash
    set -euo pipefail
    source tools/dev/mutants-scope.sh
    package={{ quote(package) }}
    export GIT_OPTIONAL_LOCKS=0
    fail() { echo "mutants-diff: $*" >&2; exit 2; }
    [[ $package =~ ^pigeon-[a-z0-9-]+$ ]] || fail "the package must be pigeon-<dir>"
    base=$(ms_base) || exit 2
    members=$(mktemp)
    trap 'rm -f "$members"' EXIT
    tree=$(cargo tree --locked --offline --workspace --depth 0 --prefix none --format '{p}') || fail "cargo tree failed"
    ms_members "$(pwd -P)" <<<"$tree" >"$members" || exit 2
    dir=$(ms_package_dir "$members" "$package") || exit 2
    [[ $dir =~ ^[A-Za-z0-9._/-]+$ && $dir != /* && /$dir/ != */../* ]] || fail "unsafe directory: $dir"
    flags=(--no-color --no-ext-diff --no-textconv --no-renames --text --src-prefix=a/ --dst-prefix=b/
        --no-relative --diff-algorithm=myers --no-indent-heuristic -U3 --ignore-submodules=none)
    specs=(":(top,glob)$dir/**/*.rs")
    out=/target/mut/$package.diff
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
    [[ -s $out.tmp ]] || { rm -f "$out.tmp"; echo "mutants-diff: NO-MUTANTS: the diff of $package against $base is empty" >&2; exit 65; }
    mv "$out.tmp" "$out"
    echo "mutants-diff: base $base"
    echo "mutants-diff: $out sha256 $(sha256sum <"$out" | cut -d' ' -f1)"

# Runs cargo-mutants on that diff, in copy mode (the host tree is only read; `--in-place` is forbidden), with the target directory of the
# volume (`--copy-target=false`), the exclusions of tools/dev/mutants.toml (checked first by `ms_config_check`, passed as `--config`; the recipe never passes
# `--no-config` or any flag that overrides the config or narrows the scope: `--exclude`, `--exclude-re`, `--file`, `--re`, `--timeout`), nextest and `MUTANTS_JOBS` jobs (1 to 6, default 1).
# `--package` is the mutated package and no `--test-package` is passed (the cargo-mutants default): a mutant is tested by the tests of the mutated package only, never by
# those of its dependents, with no nextest filter, and a MISSED or TIMEOUT row is red (exit 2 or 3), with `--fail-fast`: a row stops at its first killing test.
# A row that only a dependent's test kills is MISSED: the fix is a test in the package, never an `exclude_re` entry. The tests of the modules of the mutated files
# run first, then the rest of the mutated package, and the tests that drive the node run after every other test (nextest priority overrides, the node
# set from tools/dev/mutants-node-tests.txt, `ms_node_priority`, `ms_mutated_modules`), so a kill by a fast test of the mutated module comes before
# a test that aborts, or a slow or hanging one, starts.
# The one unmutated baseline is the one of cargo-mutants, in its copy of the tree: it runs the same tests with the same arguments (after the `--`: `--no-tests=fail`, the
# node-set filter, the priority file) as every mutant, so a copy that does not build, a test that fails only in the copy or no selected test is exit 4 before a mutant runs.
# The test timeout is the one of cargo-mutants: the greater of 20 s and 5 times the seconds of that baseline; no timeout flag is passed. The copy does not take `.git`
# (`--copy-vcs=false`) and a set `CARGO_MUTANTS_*` variable is refused (exit 2). With /tmp-tests (every ./dev container: a tmpfs of root, mode 1777, refused with exit 2 and no
# cargo-mutants call when it is not) `TMPDIR` is /tmp-tests itself, for the tests and for the copy of cargo-mutants (one job); its contents are emptied before and after cargo-mutants,
# the folder stays. A folder of the recipe user in it would be an ancestor that the data-directory test of pigeon-platform refuses (it trusts only root or the node user). Bytes that
# stay after cargo-mutants and were not there before it are exit 28 when cargo-mutants itself returned 0 (docs/dev.md, "Group-run mutants").
# `mode` is the pass: `default` (every non-ignored test) or `daemon`
# (`MUTANTS_RUN_IGNORED=only` is then required and `--run-ignored only` with the daemon filter of `ms_daemon_filter` is the test set: only the
# tests of the Secret Service stage). A gate run runs both passes of a daemon card on the same diff and joins them per mutant (`ms_join`).
# Verdicts are the files of /target/mut/<package>/<mode>/mutants.out (caught.txt, missed.txt, timeout.txt, unviable.txt,
# outcomes.json, log/*); the exit code of cargo-mutants passes through (0 all caught, 2 missed, 3 timeout, 4 baseline failed); 28 test files kept after a green
# cargo-mutants, a mutant build ended by a signal (`ms_signal_deaths`), or a cgroup `oom_kill` counter (`ms_oom_kills`) that cannot be read or rose over the pass, and 1 outcomes
# that cannot be read after a finished one. It refuses a compiler wrapper (exit 2) and a scope with 0 mutants (exit 65). The binary is off PATH: this absolute path is its only caller.
# The prebuilt node: kept (built from the swept tree, its sha256 checked after the node step and after cargo-mutants) only for a scope
# outside the node closure at one job, removed otherwise; exit 66 the decision could not be made, 67 the kept node changed
# (tools/dev/prebuilt-node.sh, docs/dev.md "Group-run mutants").
# `MUTANTS_JOBS` (empty or an integer 1-6, else exit 2) is the cargo-mutants `-j`; the test threads and the target runner are environment
# (docs/dev.md, "Group-run mutants"). The output folder is one per package and pass: copy `mutants.out` out after each pass.
# `MUTANTS_TMP_SHARED=1` (empty or 1, else exit 2) is set by the gate run for scopes that run beside each other: they share /tmp-tests, so this call neither empties it nor counts its bytes.
# The third argument is empty, `list` or `iterate` (else exit 2).
# `iterate` adds `--iterate` to the one cargo-mutants call: it skips the
# mutants that the earlier mutants.out of this package and pass (the output
# folder below) caught or found unviable. Before that call the recipe reads
# that folder with the kill rule (tools/dev/mutants-evidence.py,
# `ms_signal_deaths`): a missing or unreadable folder, a disk-full mark, a log
# with no Compiling line, a caught row with no FAIL line or with a TIMEOUT line,
# or an unviable row whose build a signal ended is exit 2, run the full scope,
# because cargo-mutants would skip a mutant that no test killed. It is the owner's second round of
# the pre-check after the tests for the survivors, and never evidence:
# `group-run` never passes it (the recipe self-test refuses a group-run line
# that does). The list and the count stay the full scope.
# Every pass builds with CARGO_INCREMENTAL=1: rustc keeps its incremental cache in the target directory of the pass and reuses it from one mutant to the next.
# The recipe sets it itself, the environment never decides (docs/dev.md, "Group-run mutants", says why the verdicts stay sound).
# `list` as the third argument lists the mutants of the scope and stops: no baseline, no build, no
# test-set environment (the list reads no test set, in either mode), `/target/mut/<package>.list` written, the count and its sha256 printed. A count of 0 is a plain line there (the `fast-list-<package>`
# stage of the gate run drops such a package: its diff has no mutable code); a run with 0 mutants is exit 65.
mutants package mode option='':
    #!/usr/bin/env bash
    set -euo pipefail
    package={{ quote(package) }} mode={{ quote(mode) }} option={{ quote(option) }}
    fail() { echo "mutants: $*" >&2; exit 2; }
    source tools/dev/mutants-scope.sh
    [[ $package =~ ^pigeon-[a-z0-9-]+$ ]] || fail "the package must be pigeon-<dir>"
    [[ $mode == default || $mode == daemon ]] || fail "the mode is default or daemon"
    [[ -z $option || $option == list || $option == iterate ]] || fail "the third argument is empty, 'list' or 'iterate'"
    [[ -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || fail "a compiler wrapper is set: run with DEV_SCCACHE=0"
    [[ -z $(compgen -e | grep -E '^CARGO_MUTANTS_' || true) ]] || fail "a CARGO_MUTANTS_* variable is set: cargo-mutants reads its flags from it, and the recipe passes every flag itself"
    [[ -s /target/mut/$package.diff ]] || fail "/target/mut/$package.diff is missing or empty: run mutants-diff first"
    [[ -z ${MUTANTS_JOBS:-} || $MUTANTS_JOBS =~ ^[1-6]$ ]] || fail "MUTANTS_JOBS is empty or an integer from 1 to 6"
    [[ -z ${MUTANTS_TMP_SHARED:-} || $MUTANTS_TMP_SHARED == 1 ]] || fail "MUTANTS_TMP_SHARED is empty or 1"
    ms_config_check tools/dev/mutants.toml || fail "tools/dev/mutants.toml is refused"
    if [[ $option == iterate ]]; then
        previous=/target/mut/$package/$mode/mutants.out
        evidence=$(python3 -I -B tools/dev/mutants-evidence.py "$previous") || fail "cannot read $previous or it holds a disk-full mark: run the full scope"
        [[ $evidence == "logs without a Compiling line: "$'\ncaught logs with no FAIL line, then logs with a TIMEOUT line:\n  no FAIL: []\n  TIMEOUT: []\n'* ]] || fail "$previous holds a row that no kill rule counts: run the full scope"
        dead=$(ms_signal_deaths "$previous") || fail "$previous holds an unviable row that a signal ended, or cannot be read: run the full scope (${dead//$'\n'/ })"
    fi
    export CARGO_INCREMENTAL=1
    cargo_mutants=/opt/cargo-mutants/bin/cargo-mutants
    # Each mutant, and the baseline of cargo-mutants in its copy, runs the tests of the mutated package only (the cargo-mutants default: no `--test-package`).
    packages=(--package "$package")
    scope=(--config tools/dev/mutants.toml --in-diff "/target/mut/$package.diff" "${packages[@]}" --test-tool nextest -j "${MUTANTS_JOBS:-1}" --copy-target=false --copy-vcs=false)
    # The one list command: the list-only mode below and the run of this recipe read the same bytes.
    list_mutants() { "$cargo_mutants" mutants "${scope[@]}" --list --output "/target/mut/$package-list" | tee "/target/mut/$package.list" | wc -l; }
    # The list reads no test set, so it comes before the checks of the test-set environment: the list of the daemon mode needs none.
    if [[ $option == list ]]; then
        count=$(list_mutants)
        echo "mutants: $count mutants listed; list sha256 $(sha256sum <"/target/mut/$package.list" | cut -d' ' -f1)"
        exit 0
    fi
    # A test that the OOM killer ended fails like a killer and no mutant caused it: the oom_kill counter of the cgroup (the container's) must not rise over the pass,
    # and a counter that cannot be read refuses the pass.
    oom_before=$(ms_oom_kills /sys/fs/cgroup/memory.events) || { echo "mutants: the OOM-kill counter of the cgroup cannot be read: no pass without it" >&2; exit 28; }
    # The daemon mode is the Secret Service stage's test set, one job (docs/dev.md, "Group-run mutants"); the default mode has no filter.
    extra=() filter_args=()
    if [[ $mode == daemon ]]; then
        [[ ${MUTANTS_RUN_IGNORED:-} == only ]] || fail "the daemon mode needs MUTANTS_RUN_IGNORED=only (the daemon settings of the gate run)"
        [[ ${MUTANTS_JOBS:-1} -eq 1 ]] || fail "MUTANTS_JOBS above 1 is refused in the daemon mode: daemon tests run one at a time per container"
        filter=$(ms_daemon_filter) || fail "cannot read the daemon filter"
        extra=(--run-ignored only) filter_args=(-E "$filter")
    else
        [[ -z ${MUTANTS_RUN_IGNORED:-} ]] || fail "MUTANTS_RUN_IGNORED is set in the default mode"
    fi
    # The prebuilt node (docs/dev.md, "Group-run mutants"). The rule is tools/dev/prebuilt-node.sh, the one place of it: a scope that the
    # node cannot link keeps a node built here from the swept tree and proves its sha256 unchanged below; every other scope has no
    # node, so a killer that starts it fails the baseline, never a false kill against a node of /w.
    source tools/dev/prebuilt-node.sh
    target_dir=${CARGO_TARGET_DIR:?} workspace=$(pwd -P) tree_file=$(mktemp) tmpdir="" tmp_used=0
    trap 'rm -f "$tree_file"; [[ -z $tmpdir ]] || find "$tmpdir" -mindepth 1 -delete || true' EXIT
    prebuilt_dir=$target_dir/prebuilt
    rm -rfv "$prebuilt_dir"
    tree_status=0
    cargo tree --locked --offline -p pigeon-node -e normal,build --all-features --target all --prefix none --format '{p}' >"$tree_file" || tree_status=$?
    build_node() { {{ quote(just_executable()) }} --justfile {{ quote(justfile()) }} node-prebuild; }
    node_kept=0 decision=0 node_set=""
    pn_decide "$package" "${MUTANTS_JOBS:-1}" "$tree_status" "$tree_file" "/target/mut/$package.diff" "$target_dir/debug/pigeon-node.d" "$workspace" build_node || decision=$?
    case $decision in
        0) node_sha=$(pn_node_hash "$prebuilt_dir") || exit 66; node_kept=1; echo "prebuilt node kept: sha256 $node_sha" ;;
        1) rm -rfv "$prebuilt_dir"; node_set=$(ms_node_filter tools/dev/mutants-node-tests.txt) || fail "cannot read the node-driving tests of tools/dev/mutants-node-tests.txt" ;;
        *) exit "$decision" ;;
    esac
    # The tests of the modules of the mutated files run first, then those of the mutated package, and the node-driving tests last in every mutant
    # pass, never excluded by this: overrides, as a tool configuration file. The modules come from the changed files of the diff in the package's src.
    workspace_tree=$(cargo tree --locked --offline --workspace --depth 0 --prefix none --format '{p}') || fail "cargo tree failed"
    package_dir=$(ms_package_dir <(ms_members "$(pwd -P)" <<<"$workspace_tree") "$package") || fail "cannot find the directory of $package"
    mutated_modules=$(ms_mutated_modules "/target/mut/$package.diff" "$package_dir") || fail "cannot read the modules of the changed files of /target/mut/$package.diff"
    mkdir -p "/target/mut/$package/$mode"
    priority_file=/target/mut/$package/$mode/priority.toml
    ms_node_priority tools/dev/mutants-node-tests.txt "$package" "$mutated_modules" >"$priority_file" || fail "cannot write the node-test priority of tools/dev/mutants-node-tests.txt"
    order_args=(--tool-config-file "pigeon-mutants:$priority_file")
    # The node is removed: no test that drives it can run (against an unmutated node it would fail on a version skew and count as a false kill),
    # so the baseline and the mutant run of this pass leave them out, through the one set of tools/dev/mutants-node-tests.txt.
    if [[ -n $node_set ]]; then
        if [[ $mode == daemon ]]; then filter_args=(-E "($filter) & not ($node_set)"); else filter_args=(-E "not ($node_set)"); fi
    fi
    # The one baseline is the one of cargo-mutants: it runs the tests of the mutated package, unmutated, in its copy of the tree, with the arguments of every
    # mutant run (after the `--`), so a copy that does not build or a test that fails only in the copy ends it with exit 4 before a mutant runs. The test files go
    # to the tmpfs of ./dev (fsync on the container disk was most of the test time of a pass) and the copy of cargo-mutants with them, so a second job is refused
    # (each job of more builds its own target under TMPDIR).
    if [[ -d /tmp-tests ]]; then
        [[ ${MUTANTS_JOBS:-1} -eq 1 ]] || fail "MUTANTS_JOBS above 1 is refused while the copy of cargo-mutants sits on /tmp-tests"
        ms_tmp_mount_check /tmp-tests || fail "/tmp-tests is not the tmpfs mount of ./dev (tmpfs, owned by root, mode 1777)"
        if [[ ${MUTANTS_TMP_SHARED:-} == 1 ]]; then
            # Scopes that run beside each other share the mount: `group-run` empties it before them and checks it after them, this call neither empties nor counts.
            export TMPDIR=/tmp-tests
        else
            find /tmp-tests -mindepth 1 -delete || fail "cannot empty /tmp-tests"
            tmpdir=/tmp-tests
            export TMPDIR=$tmpdir
        fi
    fi
    tmp_report() { [[ -z $tmpdir ]] || { tmp_used=$(find "$tmpdir" -type f -printf '%s\n' | awk '{ n += $1 } END { print n + 0 }'); echo "mutants: $1: $(df -B1 --output=avail /tmp-tests | tail -n 1) bytes free in /tmp-tests, $tmp_used bytes in the files of $tmpdir"; }; }
    if [[ -n $node_set ]]; then
        excluded=$(cargo nextest list --locked -p "$package" --message-format oneline -E "$node_set") || fail "cannot list the node-driving tests"
        echo "mutants: node removed: $(grep -c . <<<"$excluded" || true) node-driving tests of $package are left out (tools/dev/mutants-node-tests.txt)"
    fi
    [[ $node_kept -eq 0 ]] || pn_check_unchanged "$node_sha" "$prebuilt_dir" "the node step" || exit $?
    tmp_report "before cargo-mutants"
    tmp_before=$tmp_used
    count=$(list_mutants)
    [[ $count -gt 0 ]] || { echo "mutants: NO-MUTANTS: the scope of $package lists 0 mutants" >&2; exit 65; }
    echo "mutants: fail-fast: on"
    iterate=(); [[ $option != iterate ]] || { iterate=(--iterate); echo "mutants: iterate: on (owner pre-check only, never evidence)"; }
    echo "mutants: $count mutants in scope; the diff read has sha256 $(sha256sum <"/target/mut/$package.diff" | cut -d' ' -f1)"
    # One job builds in the shared /target; with more jobs each copy builds in its own `target` folder (docs/dev.md,
    # "Group-run mutants": jobs that share /target overwrite each other's mutant binaries and the verdicts are wrong).
    isolate=(); [[ ${MUTANTS_JOBS:-1} == 1 ]] || isolate=(env -u CARGO_TARGET_DIR)
    # No `exec`: the node is checked after the run, and 67 beats any cargo-mutants status, so no evidence is written for it.
    mutants_status=0
    "${isolate[@]}" "$cargo_mutants" mutants "${scope[@]}" "${iterate[@]}" --output "/target/mut/$package/$mode" -- "${filter_args[@]}" "${order_args[@]}" --no-tests=fail --fail-fast "${extra[@]}" || mutants_status=$?
    [[ $node_kept -eq 0 ]] || pn_check_unchanged "$node_sha" "$prebuilt_dir" "cargo-mutants" || exit $?
    tmp_report "after cargo-mutants"
    if [[ $tmp_used -gt $tmp_before ]]; then
        echo "mutants: DISK-FULL-RISK: $tmp_used file bytes stay in $tmpdir after cargo-mutants, $tmp_before before it: tests keep files; run again after a cleanup" >&2
        kept=$(find "$tmpdir" -type f -printf '%s %P\n' | LC_ALL=C sort -k2) || kept="the files cannot be listed"
        printf '%s\n' "$kept" | sed -n '1,20p' >&2
        [[ $mutants_status -ne 0 ]] || exit 28
    fi
    oom_after=$(ms_oom_kills /sys/fs/cgroup/memory.events) || exit 28
    [[ $oom_after -eq $oom_before ]] || { echo "mutants: OOM-KILL: oom_kill rose from $oom_before to $oom_after during the pass: no verdict; run again" >&2; exit 28; }
    # A mutant build that a signal ended (rustc, its linker or cargo killed: out of memory, signal 9) or that crashed rustc (an internal compiler error) is exit 101 for cargo, so cargo-mutants
    # lists the mutant as Unviable and the join drops it as no row: the pass has no verdict, the same exit 28 as a disk-full mark (mutants-evidence.py: run again after a cleanup, never a kill or an unviable mutant).
    if [[ $mutants_status -eq 0 || $mutants_status -eq 2 || $mutants_status -eq 3 ]]; then
        signal_status=0
        signal_logs=$(ms_signal_deaths "/target/mut/$package/$mode/mutants.out") || signal_status=$?
        case $signal_status in
            0) ;;
            1) echo "mutants: SIGNAL-DEATH: the build of a mutant ended by a signal (out of memory?) or crashed the compiler (internal compiler error): no verdict; run again. Logs of mutants.out:" >&2; sed 's/^/  /' <<<"$signal_logs" >&2; exit 28 ;;
            *) echo "mutants: cannot read the outcomes of /target/mut/$package/$mode/mutants.out" >&2; exit 1 ;;
        esac
    fi
    exit "$mutants_status"

# ---------------------------------------------------------------------------------------------
# Gate run (docs/dev.md "Group run"): the one test run of a group, as ONE recipe in place of a
# hand-written script per run. It runs through one fixed `./dev` call (network none, wasm and key-type-lint image,
# compiler cache off), because there is no `just` on the host. Standard tools only: the stages are the recipes above,
# `just mutants-diff` and `just mutants`; this recipe adds the order, the gates, the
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
    # The test threads come from tools/dev/nextest-threads.conf alone: printed here, passed as the nextest flag.
    threads=$(bash tools/dev/nextest-threads.sh default)
    echo "group-accept: nextest --test-threads $threads (mode $mode, packages $pkgs; tools/dev/nextest-threads.conf)"
    flags+=(--test-threads "$threads")
    case $mode in
        default) ;;
        ignored) flags+=(--run-ignored only) ;;
        release-ignored) flags+=(--release --run-ignored only) ;;
        *) echo "group-accept: the mode is default, ignored or release-ignored" >&2; exit 2 ;;
    esac
    exec cargo nextest run --locked "${flags[@]}" -E "$filter" --no-fail-fast --no-tests=fail

# One gate run of PS-<number> cards, keep-going (but a red fast stage stops it: no heavy stage starts), exit non-zero on any red, skipped or pending stage. Call it only through
# the fixed `./dev` line of docs/dev.md: the recipe refuses a container with a network, a compiler wrapper, a missing
# `DEV_MIN_FREE_GB`, no `/runs` or an existing run directory, before any stage. Order (docs/dev.md "Stage order and
# the group volume"): tree hash; preflight of the per-card input; the selection, which refuses a tree whose diff against
# `pigeonBase` is untrusted or leaves the cards' `paths.list`; the sweep; the fast stage (`deny`, the mutant inputs `mutants-diff` and
# `mutants ... list`, `card-fmt`, `card-clippy`, and `guards-self-tests` when the full `guards` runs: the first red one halts the run); the gates: the chain
# of the stages that build in `/target` (the card tier of the crates the diff touches, `ci-crate-group`, then the extras its paths select,
# the acceptance rows, the node build, the one test build `card-rows` and the one test pass `card-review`) and, beside it, the lanes
# (`shellcheck`, `groups-check`, `reuse`, `flows`, the selector's self-test, the guards in `/target/guards-lane`, the Secret Service
# tests; for a diff of documents only, `reuse`, `flows` and `card-doc-readers`); the scope check, one gate
# stage per generated scope, last of the gates so that it reuses the build of `card-review`; then,
# only when every gate is green and the disk holds the floor, the
# generated scopes, a sweep before each (a stage that ends red with no verdict stops the later scopes); the closing sweep; tree hash. A diff that selects every member
# also runs `just clippy` (the nine rows). Every stage runs as a fresh
# process under `env -i` with only the names of the list below (the same list as `ci`, without the compiler-cache names), so
# no `TRYBUILD`, `GIT_*` (but the `safe.directory` pair), `JUST_*` or wrapper variable reaches a stage. Mutant stages never
# run beside another stage: they share `/target` with the build of `/w`, and the sweep before each purges the last one. The generated scopes of
# a diff that have no daemon pass run beside each other, each in its own copy of `/target/debug` (`/target/mut-<package>`, docs/dev.md "Group-run mutants").
group-run +cards: (_group-body cards)

_group-body +cards:
    #!/usr/bin/env bash
    set -uo pipefail
    read -r -a cards <<<{{ quote(cards) }}
    env_bin=/usr/bin/env just_bin={{ quote(just_executable()) }} justfile={{ quote(justfile()) }}
    just_cmd=("$just_bin" --justfile "$justfile")
    runs=/runs input_root=/scratch advisory_source=/advisory-db target=${CARGO_TARGET_DIR:-}
    host_only_tests=cross_namespace # tests of the host-only step, never a mutant killer (docs/dev.md "The cross-namespace test")
    refuse() { echo "group-run: $*: no stage started" >&2; exit 2; }
    # The names of a run (run directory, summary line, verdict) are those of guards-select.sh: one list, no drift.
    # shellcheck source=tools/dev/guards-select.sh
    source tools/dev/guards-select.sh || refuse "cannot read tools/dev/guards-select.sh"
    # The scope of the mutants (packages of the diff, the config check, the daemon filter, the join of the passes, the skip count) is tools/dev/mutants-scope.sh.
    # shellcheck source=tools/dev/mutants-scope.sh
    source tools/dev/mutants-scope.sh || refuse "cannot read tools/dev/mutants-scope.sh"
    for function in ms_config_check ms_daemon_filter ms_join ms_signal_deaths ms_tmp_mount_check ms_diff_skips ms_node_filter ms_mutated_modules ms_node_priority; do
        declare -F "$function" >/dev/null || refuse "tools/dev/mutants-scope.sh does not define $function"
    done
    ms_config_check tools/dev/mutants.toml || refuse "tools/dev/mutants.toml is refused"
    node_filter=$(ms_node_filter tools/dev/mutants-node-tests.txt) || refuse "tools/dev/mutants-node-tests.txt is refused"
    # shellcheck source=tools/dev/prebuilt-node.sh
    source tools/dev/prebuilt-node.sh || refuse "cannot read tools/dev/prebuilt-node.sh"
    declare -F pn_closure_names >/dev/null || refuse "tools/dev/prebuilt-node.sh does not define pn_closure_names"
    # The test threads of a stage come from the one table tools/dev/nextest-threads.conf, validated here before any stage; no
    # outside variable reaches them (`clean` keeps no NEXTEST_TEST_THREADS) and the recipe holds no thread number.
    threads_of() { bash tools/dev/nextest-threads.sh "$1"; } # <default|daemon>
    threads_of check || refuse "tools/dev/nextest-threads.conf is not a valid table"
    for function in gs_group_changed_set gs_group_select gs_e2e_parse_tree gs_group_verdict gs_group_run_name; do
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
    # --- the advisory database: the stamp that the host step writes when it copies the pinned database (docs/dev.md "Advisory database pin"), the time that the pin
    # was last verified, and the age of the newest commit. Refused: no stamp, a stamp that is not a number, a stamp older
    # than 3600 s or more than 300 s in the future, a database whose newest commit is older than 604800 s. Only advisory-db-* is copied.
    [[ -d $advisory_source ]] || refuse "no advisory database at $advisory_source: run the host fetch step of docs/dev.md first"
    now=$(date -u +%s) stamp="" pin_verified="" databases=() db_lines=()
    [[ -f $advisory_source/fetched-at ]] || refuse "no copy stamp $advisory_source/fetched-at: the host step of docs/dev.md writes it when it copies the pin"
    read -r stamp <"$advisory_source/fetched-at" || true
    read -r pin_verified <"$advisory_source/pin-verified-at" || true
    [[ $pin_verified =~ ^[0-9]{1,12}$ ]] || refuse "no verification time of the pin in $advisory_source/pin-verified-at: the host step of docs/dev.md writes it"
    pin_verified=$((10#$pin_verified))
    [[ $stamp =~ ^[0-9]{1,12}$ ]] || refuse "the copy stamp is not a number of seconds"
    stamp=$((10#$stamp)) # decimal, a leading zero is not octal
    [[ $((now - stamp)) -le 3600 ]] || refuse "the copy stamp is $((now - stamp)) s old, more than 3600 s: copy the pin again"
    [[ $((stamp - now)) -le 300 ]] || refuse "the copy stamp is $((stamp - now)) s in the future, more than 300 s"
    for database in "$advisory_source"/advisory-db-*; do [[ -d $database ]] && databases+=("$database"); done
    [[ ${#databases[@]} -gt 0 ]] || refuse "$advisory_source holds no advisory-db-* folder: run the host fetch step of docs/dev.md"
    for database in "${databases[@]}"; do
        committed=$(clean git -C "$database" log -1 --format=%ct 2>/dev/null) && [[ $committed =~ ^[0-9]{1,12}$ ]] || refuse "cannot read the newest commit of $database"
        [[ $((now - committed)) -le 604800 ]] || refuse "the newest commit of $database is $(((now - committed) / 3600)) h old, more than 604800 s: the database is stale"
        db_lines+=("advisory database: $(clean git -C "$database" log -1 --format='%H committed %cI' 2>&1); commit age $(((now - committed) / 3600)) h $(((now - committed) % 3600 / 60)) min; pin copied $((now - stamp)) s ago; pin verified $(((now - pin_verified) / 3600)) h $(((now - pin_verified) % 3600 / 60)) min ago")
    done
    if [[ -f $advisory_source/refresh-red ]]; then db_lines+=("advisory refresh: $(tr -cd '[:print:]' <"$advisory_source/refresh-red" | cut -c1-400)"); fi
    joined=$(IFS=_; echo "${cards[*]}")
    # The run directory is new and never reused: a second run in the same second, or a stray folder, is refused.
    started_total=$SECONDS
    run=$runs/$(gs_group_run_name "$joined" "$(date -u +%Y%m%dT%H%M%SZ)")
    mkdir "$run" || refuse "cannot create the new run directory $run"
    # Read-only on every way out of the recipe, a refusal after this line included.
    trap 'chmod -R a-w "$run"' EXIT
    mkdir "$run/logs" "$run/input"
    : >"$run/ledger.tsv"
    say() { printf '%s\n' "$*" | tee -a "$run/summary.txt"; }
    die() { say "group-run: $*"; exit 2; }
    say "group-run: ${cards[*]}; run directory $run; the container has no network and no compiler wrapper"
    [[ -z ${TRYBUILD:-} ]] || say "group-run: TRYBUILD is set in the container and is dropped from every stage"
    # --- the tree hash at the start (the end value must equal it), the advisory database, the base of the diff ---
    tree_hash() { clean python3 -I tools/dev/tree-hash.py /w "$1"; }
    hash_start=$(tree_hash "$run/snapshot-start.txt") || die "the tree hash failed"
    say "tree hash at start: $hash_start"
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
    accept_re='^accept ([A-Za-z0-9._-]{1,64}) (pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*) ([^[:space:]]+) (default|ignored|release-ignored)$'
    plan_scopes=() plan_accepts=() daemon_cards=() preflight_bad=0
    bad() { say "preflight: $*"; preflight_bad=1; }
    none_re='^none$' daemon_re='^daemon$'
    for card in "${cards[@]}"; do
        if [[ ! -d $input_root/$card ]]; then bad "$card has no per-card folder $input_root/$card (a card carries a card.list with the one row none or daemon)"; continue; fi
        cp -a "$input_root/$card" "$run/input/$card" || die "cannot copy the per-card input of $card"
        if [[ -n $(find "$run/input/$card" ! -type f ! -type d -print -quit) ]]; then bad "$card: the per-card folder holds a link or a special file"; continue; fi
        # Hand mutant inputs are refused, never run: the run has no hand stage (`gs_group_hand_inputs`, tools/dev/guards-select/group.sh).
        hand_refusal=$(gs_group_hand_inputs "$card" "$run/input/$card") || bad "$hand_refusal"
        if [[ ! -f $run/input/$card/card.list ]]; then bad "$card has no card.list (the one row none or daemon)"; continue; fi
        local_ids=" " accept_rows=0 none_rows=0 daemon_rows=0
        while IFS= read -r line; do
            if [[ $line =~ $accept_re ]]; then
                read -r _ id pkgs filter mode <<<"$line"; plan_accepts+=("$card $id $pkgs $filter $mode"); accept_rows=$((accept_rows + 1))
                [[ $local_ids != *" $id "* ]] || bad "$card/card.list: the id $id is used twice (its logs and tar are named after it)"; local_ids+="$id "
            elif [[ $line =~ $none_re ]]; then none_rows=$((none_rows + 1))
            elif [[ $line =~ $daemon_re ]]; then daemon_rows=$((daemon_rows + 1)); daemon_cards+=("$card")
            else bad "$card/card.list: not a row (the rows are none, daemon and accept; the generated scopes come from the diff): $line"; fi
        done < <(grep -Ev '^(#.*)?$' "$run/input/$card/card.list" || true)
        # A card says `none` (no product code that needs the Secret Service) or `daemon`, exactly one of them: a forgotten file is not "no daemon".
        if [[ $((none_rows + daemon_rows)) -ne 1 ]]; then bad "$card/card.list: exactly one row none or daemon (found $none_rows none and $daemon_rows daemon)"; fi
        say "input: $card: $([[ $daemon_rows -eq 1 ]] && echo 'daemon (the pigeon-platform scope runs the daemon tests)' || echo 'none (no daemon scope)'), $accept_rows acceptance rows"
    done
    say "input: sha256 of every per-card file read"; (cd "$run/input" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum) | tee -a "$run/summary.txt"
    say "input: ${#daemon_cards[@]} daemon cards, ${#plan_accepts[@]} acceptance rows"
    if [[ $preflight_bad -ne 0 ]]; then record gate preflight 1 0; halted="preflight refused"; else record gate preflight 0 0; fi
    # --- what the diff selects (docs/dev.md "What the diff selects") ---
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
        if closure_out=$(clean cargo tree --locked --offline -p pigeon-node -p pigeon-cli -p pigeon-libp2p-client -e normal,build,dev --target all --prefix none --format '{p}'); then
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
    # Each card's closure (the packages its own paths select, and their dependents) decides which cards a red test implicates.
    if [[ ${#cards[@]} -gt 1 && -z $select_failed ]]; then
        group_paths=("${GS_PATHS[@]}")
        : >"$run/closure.tsv"
        for card in "${cards[@]}"; do
            GS_ADMITTED=() GS_GROUP_PACKAGES=() plan_out=""
            if gs_paths_list_read "$run/input/$card/paths.list"; then
                gs_foreign_paths
                declare -A foreign=()
                for path in "${GS_FOREIGN[@]+"${GS_FOREIGN[@]}"}"; do foreign[$path]=1; done
                GS_PATHS=()
                for path in "${group_paths[@]}"; do [[ -n ${foreign[$path]:-} ]] || GS_PATHS+=("$path"); done
                unset foreign
                gs_group_select
                # Every member selected, or no package at all: the closure is `*`, and so is a failing `ci-crate-plan`.
                if [[ $GS_GROUP_EVERY -eq 0 && ${#GS_GROUP_PACKAGES[@]} -gt 0 ]]; then
                    plan_out=$(clean "${just_cmd[@]}" ci-crate-plan "${GS_GROUP_PACKAGES[@]}" | sed -n 's/^crates: //p') || plan_out=""
                fi
            fi
            printf '%s\t%s\n' "$card" "$(gs_group_verdict_closure "${#GS_GROUP_PACKAGES[@]}" "$plan_out")" >>"$run/closure.tsv"
        done
        GS_PATHS=("${group_paths[@]}")
    fi
    # --- the generated mutant scopes: computed from the diff, never chosen (docs/dev.md "Group-run mutants") ---
    # One scope per package that owns a changed `.rs` file, with the package itself as test package (`just mutants-scopes`); each runs
    # the default pass. A card that says `daemon` adds a daemon pass to every scope whose test packages hold a daemon test (listed after the
    # card review, below): the two passes run on the same diff and a mutant is red only when neither killed it (`ms_join`).
    daemon_filter=""
    if [[ -z $select_failed ]]; then
        if scopes_out=$(clean "${just_cmd[@]}" mutants-scopes 2>"$run/logs/mutants-scopes.err"); then
            while read -r package testpkgs; do
                [[ -n $package ]] || continue
                plan_scopes+=("$package $testpkgs")
                say "scope: $package test packages $testpkgs pass default"
            done <<<"$scopes_out"
            [[ ${#plan_scopes[@]} -gt 0 ]] || say "scope: no changed .rs file of a workspace crate: no generated mutant scope"
            if [[ ${#daemon_cards[@]} -gt 0 && ${#plan_scopes[@]} -eq 0 ]]; then select_failed="${daemon_cards[*]} says daemon, but the diff has no changed .rs file of a workspace crate"; fi
            if [[ ${#daemon_cards[@]} -gt 0 && -z $select_failed ]]; then daemon_filter=$(ms_daemon_filter) || select_failed="cannot read the daemon filter of tools/dev/secret-service/run.sh"; fi
        else select_failed="mutants-scopes failed: $(tr '\n' ' ' <"$run/logs/mutants-scopes.err")"; fi
    fi
    say "select: packages: ${packages[*]:-none}; docs-only=$docs_only guards+ci-selftest=$guards_full shellcheck=$shell_check fuzz-check=$fuzz_check crypto-ui=$crypto_ui${crypto_ui_path:+ ($crypto_ui_path)} clippy=$select_all cross-ns=$cross_ns dockerfile-card=$dockerfile_card e2e=$e2e${e2e_path:+ ($e2e_path)} closure-members=$e2e_members"
    if [[ $e2e -eq 1 ]]; then say "select: the e2e host step is required: start it now, beside this run, on the tree of hash $hash_start (docs/dev.md \"Group run\", host steps)"; fi
    if [[ -n $select_failed ]]; then say "select: $select_failed"; record gate select 1 0; halted="the selection failed"; else record gate select 0 0; fi
    # --- the sweep: a forced rebuild before any test evidence. A red sweep or preflight stops every stage after it. ---
    run_stage gate sweep -- "${just_cmd[@]}" ci-crate-clean-only "$target"
    [[ $last_code == 0 || -n $halted ]] || halted="the sweep is not green"
    # --- the fast stage (docs/dev.md "Order, gates and the mutants" item 2): the cheap checks, run before any heavy stage, in the same mode
    # of every run. The card-package steps add no check: each is a recipe that a later stage runs again (`mutants-diff` and `mutants ... list`
    # as in the mutant stages `diff-` and `mutants-`, `card-fmt` and `card-clippy` as in the card tier, `guards-self-tests` as in `guards`),
    # and their lines are never approve evidence; the `deny` step below is the gate stage itself. The first red
    # step sets `halted`, the existing stop of the preflight and the sweep: every later stage is SKIPPED
    # and red, the mutants are blocked, the closing sweep and the tree hash still run. It starts
    # after the sweep, so no step reads a build older than the sweep; the outputs of the card in /target/mut are removed around each pair.
    fast_mut_clear() { rm -rf "/target/mut/$1" "/target/mut/$1.list" "/target/mut/$1-list" "/target/mut/$1.diff"; } # <card>
    fast_stop() { # <stage>: the step that just ran (or was skipped) ended red => the run stops here
        [[ $last_code == 0 || -n $halted ]] && return 0
        halted="the fast stage is red: $1"
        say "group-run: STOPPED at $1 after $((SECONDS - started_total)) s: no later stage starts"
    }
    # `deny` comes first (docs/dev.md "Order, gates and the mutants" item 2): a red `deny` stops the run here, before the mutant inputs and every heavy
    # stage. It is the gate stage itself (its ledger row is the evidence), not a copy of a later one. `just ci` and the milestone gate keep going after
    # a red stage and run it too.
    run_stage gate deny -- "${just_cmd[@]}" deny offline
    fast_stop deny
    declare -A diff_skips=()
    for scope in "${plan_scopes[@]}"; do
        read -r package testpkgs <<<"$scope"
        fast_mut_clear "$package"
        run_stage gate "fast-diff-$package" -- "${just_cmd[@]}" mutants-diff "$package"
        fast_stop "fast-diff-$package"
        run_stage gate "fast-list-$package" -- "${just_cmd[@]}" mutants "$package" default list
        fast_stop "fast-list-$package"
        # The diff is removed below: the count of its `mutants::skip` lines is read now, for the drop rule after this loop.
        diff_skips[$package]=unread
        if [[ -f /target/mut/$package.diff ]]; then diff_skips[$package]=$(ms_diff_skips "/target/mut/$package.diff") || diff_skips[$package]=unread; fi
        fast_mut_clear "$package"
    done
    # A package whose changed `.rs` files hold no mutable code (only tests, `cfg(test)` modules, deletions) lists 0 mutants: it has no mutant stage
    # and the summary says so, unless its diff adds a `mutants::skip` line (a card that skips what it changed is a red row, never a quiet drop). A
    # package whose list was not read (the stage did not run) stays: its red stage is already in the ledger.
    live_scopes=()
    for scope in "${plan_scopes[@]}"; do
        read -r package testpkgs <<<"$scope"
        listed="" list_log=$run/logs/fast-list-$package.log
        if [[ -f $list_log ]]; then listed=$(sed -n 's/^mutants: \([0-9][0-9]*\) mutants listed.*/\1/p' "$list_log"); fi
        if [[ $listed == 0 ]]; then
            if [[ ${diff_skips[$package]:-unread} == 0 ]]; then say "scope: $package lists 0 mutants: its diff holds no mutable code, no mutant stage"
            else say "scope: $package lists 0 mutants and its diff adds ${diff_skips[$package]:-unread} mutants::skip line(s): red"; record gate "$package:skip-attribute" 1 0; fi
        else live_scopes+=("$scope"); fi
    done
    plan_scopes=("${live_scopes[@]+"${live_scopes[@]}"}")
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
    # The chain is every stage that builds in /target, one after the other; the lanes run beside it, each a ledger stage of its own (docs/dev.md
    # "Order, gates and the mutants" item 3). The guards lane builds in its own folder, so its `cargo clean -p pigeon-guards` reaches no test binary.
    wave=() wave_names=() guards_target=/target/guards-lane
    stage_red() { awk -F'\t' -v name="$1" '$1 == "gate" && $2 == name && $3 != 0 { found = 1 } END { exit !found }' "$run/ledger.tsv"; } # <stage>
    skip_stage() { record gate "$1" SKIPPED 0; say "$(printf 'SKIP  %-44s %s' "$1" "$2")"; } # <stage> <reason>
    lane() { local name=$1; shift; run_stage gate "$name" "$@" & wave+=($!) wave_names+=("$name"); } # <stage> [NAME=value ...] -- <command ...>
    run_accept_rows() {
        local accept card id pkgs filter mode
        for accept in "${plan_accepts[@]}"; do
            read -r card id pkgs filter mode <<<"$accept"
            run_stage gate "accept-$card-$id" -- "${just_cmd[@]}" _group-accept "$pkgs" "$filter" "$mode"
        done
    }
    # The guards lane: its own sweep, then the full `guards` or the families the diff selects; a red sweep skips what follows it.
    # `ci-selftest` is a lane of its own: its self-tests build no workspace crate, and any cargo call of them lands in the guards folder.
    guards_lane() {
        run_stage gate sweep-guards-lane CARGO_TARGET_DIR=$guards_target -- "${just_cmd[@]}" ci-crate-clean-only "$guards_target"
        if stage_red sweep-guards-lane; then
            if [[ $guards_full -eq 1 ]]; then skip_stage guards "the sweep of the guards lane is red"
            else skip_stage guards-card "the sweep of the guards lane is red"; fi
        elif [[ $guards_full -eq 1 ]]; then
            run_stage gate guards CARGO_TARGET_DIR=$guards_target -- "${just_cmd[@]}" guards
        else
            run_stage gate guards-card CARGO_TARGET_DIR=$guards_target -- "${just_cmd[@]}" guards-card-families
        fi
    }
    if [[ -z $halted && $shell_check -eq 1 ]]; then lane shellcheck -- "${just_cmd[@]}" shellcheck; fi
    if [[ $docs_only -eq 0 && -z $halted ]]; then
        # `ci-selftest` runs the selector's self-test itself, so `guards-card-selftest` is a lane only when it does not run.
        lane reuse -- "${just_cmd[@]}" reuse
        lane flows -- "${just_cmd[@]}" flows
        if [[ $guards_full -eq 0 ]]; then lane guards-card-selftest -- "${just_cmd[@]}" guards-card-selftest; else lane ci-selftest CARGO_TARGET_DIR=$guards_target -- "${just_cmd[@]}" ci-selftest; fi
        guards_lane &
        wave+=($!) wave_names+=("sweep-guards-lane $([[ $guards_full -eq 1 ]] && echo guards || echo guards-card)")
    fi
    secret_service=0 review_kind=rdeps groups_pid=""
    if [[ ${#packages[@]} -gt 0 ]]; then
        if [[ $crypto_ui -eq 1 ]]; then review_kind=rdeps-crypto-ui; fi
        # A plan that fails is read as every stage, never as fewer.
        plan_stages=$(clean "${just_cmd[@]}" ci-crate-plan "${packages[@]}" | sed -n 's/^stages: //p') || plan_stages="secret-service"
        [[ -n $plan_stages ]] || plan_stages="secret-service"
        case " $plan_stages " in *" secret-service "*) secret_service=1 ;; esac
        # The groups check reads source files only: it runs beside the card tier, and the test pass waits for it.
        if [[ -z $halted ]]; then run_stage gate groups-check -- "${just_cmd[@]}" _groups-check & groups_pid=$!; fi
        # No `test` stage and no `guards`, `reuse`, `flows` or `secret-service` stage in the card tier: they are the stages around it.
        run_stage gate card-tier -- "${just_cmd[@]}" ci-crate-group "${packages[@]}"
    elif [[ $docs_only -eq 1 ]]; then
        # Every changed path is a document: the document checks and the tests that read a document. No crate
        # changed and no guard reads a document (a doc path that the guard-family table sends to self-tests or keylint, today
        # ADR 0004, is no document and takes the branch below), so no guards-card, no crate tier, no node build.
        run_stage gate reuse -- "${just_cmd[@]}" reuse
        run_stage gate flows -- "${just_cmd[@]}" flows
        run_stage gate doc-readers -- "${just_cmd[@]}" card-doc-readers
    else
        # No crate in the diff (a tools/ or fuzz/ path): the always-on tests (they read the spec and the guides) and the guards still run.
        run_stage gate always-on -- "${just_cmd[@]}" card-always-on
    fi
    # Every member selected: the nine rows of `just clippy` too.
    if [[ $select_all -eq 1 ]]; then run_stage gate clippy -- "${just_cmd[@]}" clippy; fi
    if [[ $fuzz_check -eq 1 ]]; then run_stage gate fuzz-check -- "${just_cmd[@]}" fuzz-check full offline; fi
    run_accept_rows
    if [[ ${#packages[@]} -gt 0 ]]; then
        # The node first (the tests accept only its prebuilt file), then every row listed (the first listing builds each test binary), then the
        # test pass; it does not start when the groups check, the node build or a row is red. `fast-clippy` and the card tier replace the review's clippy.
        run_stage gate node-prebuild -- "${just_cmd[@]}" node-prebuild
        run_stage gate card-rows -- "${just_cmd[@]}" _card-test-rows "$review_kind"
        if [[ -n $groups_pid ]]; then wait "$groups_pid" || record gate "groups-check:process" 1 0; fi
        if [[ -z $halted ]] && { stage_red groups-check || stage_red node-prebuild || stage_red card-rows; }; then
            skip_stage card-review "the groups check, the node build or a row listing is red"
            if [[ $secret_service -eq 1 ]]; then skip_stage secret-service "the groups check, the node build or a row listing is red"; fi
        else
            if [[ $secret_service -eq 1 ]]; then lane secret-service -- "${just_cmd[@]}" secret-service-run; fi
            run_stage gate card-review -- "${just_cmd[@]}" _card-test-run "$review_kind" "${packages[@]}"
        fi
    fi
    # The cards that a red test pass implicates; any doubt, an unlistable always-on set included, is all of them.
    review_implicated=all
    if [[ ${#cards[@]} -gt 1 && -z $halted ]] && stage_red card-review; then
        if clean cargo nextest list --workspace --locked --message-format oneline -E {{ quote(card_always_on) }} >"$run/always-on.list"; then
            review_implicated=$(gs_group_verdict_review "$run/logs/card-review.log" "$run/always-on.list" "$run/closure.tsv" "${cards[@]}")
        fi
        say "review: the failing tests implicate: $review_implicated"
    fi
    # A scope that removes the prebuilt node (its package inside the node closure, or more than one job: the decision of `just mutants`, tools/dev/prebuilt-node.sh)
    # leaves the node-driving tests out of its baseline and passes (tools/dev/mutants-node-tests.txt); its scope check lists the same tests. A closure that cannot
    # be read counts every scope as removing the node: fewer tests, never more.
    node_closure=" " closure_failed=0
    if closure_tree=$(clean cargo tree --locked --offline -p pigeon-node -e normal,build --all-features --target all --prefix none --format '{p}'); then
        node_closure=" $(pn_closure_names <(printf '%s\n' "$closure_tree") | tr '\n' ' ')"
    else closure_failed=1; say "scope: cargo tree of the node closure failed: every scope is checked without the node-driving tests"; fi
    removes_node() { [[ $closure_failed -eq 1 || ${MUTANTS_JOBS:-1} != 1 || $node_closure == *" $1 "* ]]; } # <package>
    # The scope check: each generated scope is listed in its own mode, after the gates and
    # before the mutant decision below, so that `nextest list` reuses the build of `card-review` (about 40 s per scope) and nothing
    # between the review and here writes /target or /w. It must list at least one test and no host-only one (a filter that
    # selected cross_namespace failed its baseline after 1 h 45). A stage of the gate kind, one per generated scope, run also when
    # no crate is selected and when a gate before it is red; a red one blocks every mutant stage through `gate_red` below, like any
    # red gate. Accepted cost: a bad filter is found after the gates, no longer before them; no mutant runs on it.
    # shellcheck disable=SC2016 # the script is the text of `bash -c`: its variables expand in that shell
    scope_check='tests=$(cargo nextest list --workspace --locked --message-format oneline -E "$1" "${@:2}") || exit 1
        [[ -n $tests ]] || { echo "the scope selects no test" >&2; exit 1; }
        ! grep -q -- "$HOST_ONLY" <<<"$tests" || { echo "the scope selects the host-only test $HOST_ONLY" >&2; exit 1; }
        wc -l <<<"$tests"'
    for scope in "${plan_scopes[@]}"; do
        read -r package testpkgs <<<"$scope"
        names=(); IFS=, read -r -a names <<<"$testpkgs"; expression=""
        for name in "${names[@]}"; do expression+="${expression:+ | }package($name)"; done
        if removes_node "$package"; then expression="($expression) & not ($node_filter)"; fi
        run_stage gate "scope-check-$package" HOST_ONLY="$host_only_tests" -- bash -c "$scope_check" _ "$expression"
    done
    # The daemon passes of a card that says `daemon`: every scope whose test packages hold at least one daemon test (the filter of the Secret
    # Service stage, `--run-ignored only`) gets a second pass on the same diff, checked like the default pass. A scope with no daemon test has
    # none: the default pass decides it. A card that says `daemon` and gets no daemon pass at all is red (nothing ran what it asked for).
    declare -A has_daemon=()
    if [[ ${#daemon_cards[@]} -gt 0 && -z $halted ]]; then
        for scope in "${plan_scopes[@]}"; do
            read -r package testpkgs <<<"$scope"
            names=(); IFS=, read -r -a names <<<"$testpkgs"; expression=""
            for name in "${names[@]}"; do expression+="${expression:+ | }package($name)"; done
            expression="($daemon_filter) & ($expression)"
            if removes_node "$package"; then expression="$expression & not ($node_filter)"; fi
            if daemon_tests=$(clean cargo nextest list --workspace --locked --message-format oneline --run-ignored only -E "$expression" 2>"$run/logs/daemon-list-$package.err"); then
                if [[ -z $daemon_tests ]]; then say "scope: $package has no daemon test among its test packages: the default pass decides it"; continue; fi
                has_daemon[$package]=1
                say "scope: $package test packages $testpkgs pass daemon"
                run_stage gate "scope-check-$package-daemon" HOST_ONLY="$host_only_tests" -- bash -c "$scope_check" _ "$expression" --run-ignored only
            else
                say "scope: the daemon test list of $package failed: $(tr '\n' ' ' <"$run/logs/daemon-list-$package.err")"; record gate "daemon-list-$package" 1 0
            fi
        done
        if [[ ${#has_daemon[@]} -eq 0 ]]; then say "scope: a card says daemon, but no scope holds a daemon test: red"; record gate daemon-pass 1 0; fi
    fi
    # A lane that died before its ledger line, or whose process failed, is red; every lane has ended before the mutant decision.
    for index in "${!wave[@]}"; do
        wait "${wave[$index]}" || record gate "${wave_names[$index]%% *}:process" 1 0
        for name in ${wave_names[$index]}; do
            awk -F'\t' -v name="$name" '$1 == "gate" && $2 == name { found = 1 } END { exit !found }' "$run/ledger.tsv" || record gate "$name" 1 0
        done
    done
    # A bare wait: whatever the registration above, no background stage is still running when the mutant decision reads the ledger.
    wait
    # --- the mutants: only after a green gate and with room on the disk (the `./dev` guard checks at start only) ---
    scopes_total=${#plan_scopes[@]}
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
    # MUTANTS_RUN_IGNORED=only is what `just mutants <package> daemon` requires.
    host_triple=$(clean rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
    daemon_env=(MUTANTS_RUN_IGNORED=only MUTANTS_JOBS=1 "CARGO_TARGET_${host_triple}_RUNNER=/w/tools/dev/secret-service/session.sh")
    # The stage itself proves what the mutants need: no wrapper in its environment and no network. Printed, then run.
    prove_mutant_environment() { # <label> [NAME=value ...]
        local label=$1 wrapper; shift
        wrapper=$(clean "$@" printenv RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER)
        mapfile -t interfaces < <(ls /sys/class/net)
        [[ -z $wrapper && ${#interfaces[@]} -eq 1 && ${interfaces[0]} == lo ]] || { record mutant "$label:environment" 1 0; mutants_blocked="the mutant environment of $label is not clean"; }
    }
    # A mutant stage that ends red with no verdict stops every later scope: a failed sweep, diff or tar, a pass with a status other than 0, 2 or 3 (a baseline that failed, 28, a
    # signal), an evidence row that is red, a join that could not read its passes. Each later stage is then a SKIPPED row, red, with the reason printed; the closing sweep and
    # the summary still run. A finished pass with survivors is no such stage (its join is red with the verdict, the code 1 below), so later scopes still run and one run shows every survivor.
    no_verdict_stop() { [[ $2 == 0 || $2 == SKIPPED || " ${*:3} " == *" $2 "* ]] || mutants_blocked="${mutants_blocked:-$1 ended with no verdict (exit $2)}"; } # <stage> <code> [<code of a verdict> ...]
    # After a pass: what the log of each mutant shows, printed only (docs/dev.md "Group-run mutants"; no verdict here). The kill rule is the one
    # in tools/dev/mutants-evidence.py, here and in `ms_join` (which imports it); its exit status says what to record: 0 read and clean, 28 a
    # disk-full mark, anything else (1 unreadable, an uncaught error) a red `evidence` row. The verdict is the join below, never this print.
    kill_evidence() { # <package> <mode>
        local package=$1 mode=$2 root=/target/mut tag=$1 evidence_status=0 file out
        [[ $mode == default ]] || tag=$1-$mode
        file=$run/logs/evidence-$tag.txt out=$root/$package/$mode/mutants.out
        {
            echo "mutants listed: $(wc -l <"$root/$package.list")"; echo "diff sha256: $(sha256sum <"$root/$package.diff" | cut -d' ' -f1)"
            echo "pass: $mode"; echo "fail-fast: on"
            clean python3 -I tools/dev/mutants-evidence.py "$out" || evidence_status=$?
        } >"$file" 2>&1
        cat "$file" | tee -a "$run/summary.txt"
        case $evidence_status in
            0) ;;
            28) record mutant "$tag:disk-full" 28 0 ;;
            *) record mutant "$tag:evidence" "$evidence_status" 0 ;;
        esac
        no_verdict_stop "evidence-$tag" "$evidence_status"
    }
    # A pass is finished when cargo-mutants ends 0 (all caught), 2 (a missed row) or 3 (a timeout): the ledger row `pass-<tag>` is then green and
    # the red is the join's, per mutant, over every pass of the package. Any other status (4 baseline failed, 28, 65 no mutants, 66, 67)
    # stays as it is, red, the package has no verdict and no later scope runs (`no_verdict_stop`). A refusal of the recipe is exit 2, a finished pass whose missing folder turns the `evidence` row red.
    # Red means red: nothing here marks a row killed by inspection or by another row.
    # shellcheck disable=SC2016 # the script is the text of `bash -c`: its variables expand in that shell
    pass_script='status=0; "$@" || status=$?; echo "mutants: cargo-mutants status $status"
        case $status in 0 | 2 | 3) exit 0 ;; *) exit "$status" ;; esac'
    # The join: `ms_join` over the mutants.out folder of each finished pass; red when a mutant has no kill in any pass. <expected passes> <survivors file> <list file> <folder>...
    # shellcheck disable=SC2016 # the script is the text of `bash -c`: its variables expand in that shell
    join_script='source tools/dev/mutants-scope.sh; expected=$1; survivors=$2; list=$3; shift 3
        [[ $# -eq $expected ]] || { echo "mutants: $# of $expected passes finished: no verdict" >&2; exit 1; }
        join_status=0; ms_join "$list" "$@" >"$survivors" || join_status=$?
        cat "$survivors"; exit "$join_status"'
    # Generated scopes of the diff (a sweep before each pass: a mutant build never reaches the next one). `run_scope` is the whole sequence of one scope:
    # the seed of its build directory (only a scope that runs beside others), the sweep, the diff, the passes, the join and the tar.
    # <package> <test packages> <target directory of the scope> <number of scopes that run beside each other in its batch, itself included; 0 when it runs alone>
    run_scope() {
        local package=$1 testpkgs=$2 scope_target=$3 beside=$4 modes mut_files finished mode tag threads scope_env
        modes=(default); [[ -z ${has_daemon[$package]:-} ]] || modes+=(daemon)
        # Nothing of an earlier scope or run stays to be read: the outputs of this package are removed before and after its passes.
        mut_files=("/target/mut/$package" "/target/mut/$package.list" "/target/mut/$package-list" "/target/mut/$package.diff")
        if [[ -z $mutants_blocked ]]; then rm -rf "${mut_files[@]}"; fi
        # A scope beside others builds in its own directory: a reflink copy of the debug folder of /target (the third-party output, no space until it is written), never a file shared with another scope.
        if [[ $beside -gt 0 ]]; then
            # shellcheck disable=SC2016 # the script is the text of `bash -c`: its variables expand in that shell
            run_stage mutant "seed-$package" -- bash -c 'rm -rf "$2" && mkdir "$2" && cp -a --reflink=always "$1/debug" "$2/debug"' _ "$target" "$scope_target"
            no_verdict_stop "seed-$package" "$last_code"
        fi
        finished=()
        for mode in "${modes[@]}"; do
            tag=$package; [[ $mode == default ]] || tag=$package-$mode
            threads=$(threads_of "$mode") || die "the test threads of $tag: tools/dev/nextest-threads.sh refused"
            # Scopes beside each other share the table value between them, so the load of the host stays the one that the table was probed at (a test with a time bound must not fail from starvation).
            if [[ $beside -gt 0 ]]; then threads=$((threads / beside > 0 ? threads / beside : 1)); fi
            say "threads $tag: $threads (mode $mode, test packages $testpkgs; tools/dev/nextest-threads.conf)"
            scope_env=("NEXTEST_TEST_THREADS=$threads"); [[ $mode == daemon ]] && scope_env+=("${daemon_env[@]}")
            scope_env+=("CARGO_TARGET_DIR=$scope_target"); [[ $beside -eq 0 ]] || scope_env+=(MUTANTS_TMP_SHARED=1)
            run_stage mutant "sweep-$tag" "CARGO_TARGET_DIR=$scope_target" -- "${just_cmd[@]}" ci-crate-clean-only "$scope_target"
            no_verdict_stop "sweep-$tag" "$last_code"
            [[ -n $mutants_blocked ]] || prove_mutant_environment "$tag" "${scope_env[@]}"
            run_stage mutant "diff-$tag" -- "${just_cmd[@]}" mutants-diff "$package"
            no_verdict_stop "diff-$tag" "$last_code"
            run_stage mutant "pass-$tag" "${scope_env[@]}" -- bash -c "$pass_script" _ "${just_cmd[@]}" mutants "$package" "$mode"
            # Evidence only of a pass that `pass_script` read as finished, never of a baseline failure: that would read the leftovers of another scope. A refusal with exit 2 reads as finished too, and its missing folder turns the `evidence` row red.
            if [[ $last_code == 0 ]]; then kill_evidence "$package" "$mode"; finished+=("/target/mut/$package/$mode/mutants.out"); fi
            no_verdict_stop "pass-$tag" "$last_code"
        done
        run_stage mutant "mutants-$package" -- bash -c "$join_script" _ "${#modes[@]}" "/target/mut/$package/survivors.txt" "/target/mut/$package.list" "${finished[@]+"${finished[@]}"}"
        no_verdict_stop "mutants-$package" "$last_code" 1
        # The tar of a package whose every pass finished, green or red.
        if [[ ${#finished[@]} -eq ${#modes[@]} && ( $last_code == 0 || $last_code == 1 ) ]]; then
            run_stage mutant "tar-$package" -- tar -C /target/mut -cf "$run/$package.tar" "$package" "$package.list" "$package.diff"
            no_verdict_stop "tar-$package" "$last_code"
        fi
        if [[ -z $mutants_blocked ]]; then rm -rf "${mut_files[@]}"; fi
        if [[ $beside -gt 0 ]]; then rm -rf "$scope_target"; fi
    }
    # The scopes with no daemon pass run beside each other, at most `scopes_parallel` at a time (the daemon tests of the Secret Service run one at a time per
    # container, so a daemon scope runs alone, after them). They share /tmp-tests, which the stages around them empty and check once. With fewer than two such
    # scopes, a red gate or a filesystem with no reflink copy, every scope runs alone, one after another, in /target as before (docs/dev.md, "Group-run mutants").
    scopes_parallel=3 together=() alone=()
    for scope in "${plan_scopes[@]}"; do
        read -r package testpkgs <<<"$scope"
        if [[ -z ${has_daemon[$package]:-} ]]; then together+=("$scope"); else alone+=("$scope"); fi
    done
    # shellcheck disable=SC2016 # the script is the text of `bash -c`: its variables expand in that shell
    tmp_after='kept=$(find /tmp-tests -type f -size +0c -printf "%s %P\n" | LC_ALL=C sort -k2); find /tmp-tests -mindepth 1 -delete || exit 1
        [[ -z $kept ]] || { echo "mutants: DISK-FULL-RISK: file bytes stay in /tmp-tests after the scopes that ran beside each other: run again after a cleanup" >&2; sed -n 1,20p <<<"$kept" >&2; exit 28; }'
    if [[ ${#together[@]} -lt 2 || -n $mutants_blocked ]]; then
        alone=("${plan_scopes[@]}") together=()
    elif ! clean cp --reflink=always "$target/CACHEDIR.TAG" "$target/.reflink-probe" 2>/dev/null; then
        say "scope: $target takes no reflink copy: the scopes run one after another"
        alone=("${plan_scopes[@]}") together=()
    fi
    rm -f "$target/.reflink-probe"
    if [[ ${#together[@]} -gt 0 ]]; then
        say "scope: ${#together[@]} scopes run beside each other, at most $scopes_parallel at a time, each in $target/mut-<package>"
        # shellcheck disable=SC2016 # the script is the text of `bash -c`: its variables expand in that shell
        run_stage mutant tmp-tests-before -- bash -c 'find /tmp-tests -mindepth 1 -delete && rm -rf "$1"/mut-*' _ "$target"
        no_verdict_stop tmp-tests-before "$last_code"
        for ((first = 0; first < ${#together[@]}; first += scopes_parallel)); do
            pids=() names=() batch=("${together[@]:first:scopes_parallel}")
            for scope in "${batch[@]}"; do
                read -r package testpkgs <<<"$scope"
                run_scope "$package" "$testpkgs" "$target/mut-$package" "${#batch[@]}" &
                pids+=("$!") names+=("$package")
            done
            for index in "${!pids[@]}"; do wait "${pids[$index]}" || record mutant "${names[$index]}:process" 1 0; done
        done
        run_stage mutant tmp-tests-after -- bash -c "$tmp_after"
        no_verdict_stop tmp-tests-after "$last_code"
    fi
    for scope in "${alone[@]+"${alone[@]}"}"; do
        read -r package testpkgs <<<"$scope"
        run_scope "$package" "$testpkgs" "$target" 0
    done
    # --- the end: the sweep that purges every mutant artifact, the tree hash, the summary ---
    halted=""
    run_stage end closing-sweep -- "${just_cmd[@]}" ci-crate-clean-only "$target" prebuilt
    hash_end=$(tree_hash "$run/snapshot-end.txt") || hash_end="the tree hash failed"
    say "tree hash at end:   $hash_end"
    if [[ $hash_start != "$hash_end" ]]; then record end tree-hash-differs 1 0; fi
    if [[ $cross_ns -eq 1 ]]; then say "HOST-STEP-PENDING: the cross-namespace Secret Service test runs on the host (docs/dev.md \"Group run\", host steps), on the tree of hash $hash_start; this run is not green until it has"; fi
    if [[ $e2e -eq 1 ]]; then say "HOST-STEP-PENDING: e2e, every runner of e2e/harness/run.sh and e2e/flows/*/run.sh, on the tree of hash $hash_start: the e2e host step of docs/dev.md \"Group run\", host steps (HASH=$hash_start); this run is not green until it has exited 0 with the tree hash at its start and end equal to this one"; fi
    if [[ $dockerfile_card -eq 1 ]]; then say "DOCKERFILE-CARD: tools/dev/Dockerfile changed: the full just ci and just ci-selftest on a volume created empty for that run must be run separately; this run is not green until they have run"; fi
    say "== group-run summary: seconds per stage and in total =="
    awk -F'\t' '{ printf "%-7s %-44s %-8s %6ss\n", $1, $2, ($3 == 0 ? "PASS" : ($3 == "SKIPPED" ? "SKIPPED" : "FAIL(" $3 ")")), $4 }' "$run/ledger.tsv" | tee -a "$run/summary.txt"
    red=$(awk -F'\t' '$3 != 0 { print $2 }' "$run/ledger.tsv" | paste -sd' ' -)
    say "total: $((SECONDS - started_total)) s; run directory $run"
    # One line per card, an index into the ledger (pure: `gs_group_verdict_cards`); the verdict of the run is `gs_group_verdict` below.
    pending=0; if [[ $cross_ns -eq 1 || $dockerfile_card -eq 1 || $e2e -eq 1 ]]; then pending=1; fi
    while IFS= read -r line; do say "$line"; done < <(gs_group_verdict_cards "$run/ledger.tsv" "$review_implicated" "$pending" "${cards[@]}")
    # The run directory turns read-only in the EXIT trap above: a later stage of another run in this container cannot rewrite it (the
    # deliberate writer, a process of the same uid that runs chmod, is a residual: docs/dev.md "Group run").
    # The verdict is the pure `gs_group_verdict` of guards-select.sh: green only with no red stage and no pending host step.
    if [[ -n $red ]]; then say "group-run: RED: $red"; fi
    if gs_group_verdict "$red" "$cross_ns" "$dockerfile_card" "$e2e"; then say "$GS_GREEN_LINE"; verdict=0; else verdict=1; fi
    exit "$verdict"

# Rustdoc for the whole workspace, warnings are errors (broken or private intra-doc links).
doc:
    RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --no-deps --locked

# Formatting check (no rewrite).
fmt:
    cargo fmt --all --check

# Lints, warnings are errors. Each row reads code that another row cannot reach:
# - `--workspace --all-targets` unifies the dev-dependency features (`test-support`), so code under
#   `cfg(not(feature = "test-support"))` is compiled out of it: the `-p pigeon-node` and `-p pigeon-cli`
#   rows lint each product alone, the way `product` and the Dockerfiles build it (no dev targets).
# - No dev profile compiles `cfg(not(debug_assertions))`: the node and cli rows, the workspace row and the wasm row
#   again with `--release` (`cfg(not(debug_assertions))` code meets every clippy row, key-type rows of `clippy.toml` included).
# - `cfg(not(unix))` and `cfg(windows)` code of `pigeon-platform` is not compiled on the host target:
#   the wasm row, the Windows row and the macOS row (`--no-deps`: only `pigeon-platform` itself). The
#   Windows and macOS rows add `--all-targets`: the `cfg(all(test, windows))` and macOS test code is
#   type-checked too (nothing links, nothing runs).
# - The Windows half of `pigeon-win32` (every `unsafe` block, `undocumented_unsafe_blocks`) is
#   `cfg(windows)`: its own row, all targets. `tools/dev/clippy-rows-selftest.sh` holds these rows
#   (`CLIPPY_ROWS`) and runs each one against planted code (`just ci-selftest`).
# - The dependency `lint-oracle` runs first: no row starts when it is red (below).
clippy: lint-oracle
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-node --locked -- -D warnings
    cargo clippy -p pigeon-cli --locked -- -D warnings
    cargo clippy -p pigeon-node --release --locked -- -D warnings
    cargo clippy -p pigeon-cli --release --locked -- -D warnings
    cargo clippy --workspace --all-targets --release --locked -- -D warnings
    cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --release --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --all-targets --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-platform --target aarch64-apple-darwin --all-targets --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings

# The compiler oracle of the clippy rows (ADR 0029, rows 6 and 7). Per (target, profile, all-targets)
# tuple of the rows above it runs real cargo, in the environment it inherited, on small planted crates
# and requires the compiler to refuse what a row must refuse: any compiler flag (a build script requires
# `CARGO_ENCODED_RUSTFLAGS` to be empty), a source `allow(unsafe_code)` under the inherited forbid, and a
# disallowed method and type of the crate's own clippy.toml. Once per run it also requires cargo to
# refuse an unstable manifest feature, which closes the profile-flag route. It compares no recipe text:
# the recipes are gate files. It is a dependency of `clippy`, not a line of it: the rows stay plain
# `cargo clippy` lines, and a shebang or a script recipe would hide its red. tools/dev/lint-oracle.sh is
# the oracle, tools/dev/lint-oracle-selftest.sh holds its negative controls, tools/dev/clippy-rows-selftest.sh
# proves that this recipe is the dependency of `clippy` and that its red stops the rows.
lint-oracle:
    bash tools/dev/lint-oracle.sh

# The two passes of `just test` (.config/nextest.toml, "The two passes"): one filterset
# and its negation, so they are exact complements.
ci_filter := "not group(nested-cargo)"
ui_filter := "group(nested-cargo)"

# The prebuilt node the node-spawn tests run (`.config/nextest.toml`,
# "Prebuilt node"): a copy under the target directory, outside cargo's own output
# folders, so a test build that links the node with the `test-support` features
# cannot replace it. The tests accept only this exact path, `$CARGO_TARGET_DIR/prebuilt/pigeon-node`.
export PIGEON_NODE_BIN := env_var_or_default("CARGO_TARGET_DIR", "target") + "/prebuilt/pigeon-node"

# Builds the node the tests spawn, with a build of its own: `cargo build --locked
# -p pigeon-node` never shares an invocation with the test build, so the
# `test-support` features of the dev-dependencies do not unify into it. The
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

# Unit and integration tests. `--no-tests=pass` is inert here: `test-split-check` runs first and fails when either pass is empty. The thread cap and the caps of the
# test groups (the real-Argon2id tests, the nested-cargo tests) are the values of
# `.config/nextest.toml`, the only place that holds them. The checker first fails when a heavy test is not
# in its group; its own tests are in `ci-selftest`. The node is built first, then
# the pass `ci` runs every test outside the `nested-cargo` group and `ui` the
# ones inside it: together they are the whole workspace, which the split
# check asserts.
test:
    python3 -I tools/dev/nextest-groups-check.py
    {{ quote(just_executable()) }} node-prebuild
    {{ quote(just_executable()) }} test-split-check
    cargo nextest run --workspace --locked --no-tests=pass -E '{{ ci_filter }}'
    cargo nextest run --workspace --locked --no-tests=pass -E '{{ ui_filter }}'

# The product binaries (node, cli) are built the way the images build them, without
# tests, benches or examples, so the `test-support` features of `pigeon-crypto` and
# `pigeon-platform` (switched on by dev-dependencies) cannot be unified into them.
# Proves it on the cargo log and on the built files; the
# checker's own tests, the scan of the recipes (justfile, Dockerfiles) and the
# comparison of its marker list with the test-support items of the source run first.
# Negative control: `bash tools/dev/product-artifact-check.sh build --all-targets -p pigeon-node` must fail.
# Then every workspace member is checked ALONE, one `cargo check -p <member> --locked
# --lib --bins` each, no dev targets and no feature switch: cargo unifies features per
# invocation, so a name gated behind a feature that only another member (or a
# dev-dependency) enables would otherwise compile in a product crate unseen.
# The member check's own tests are a step of `ci-selftest`
# (they read only the justfile); the checker's own tests run first here, because they read
# the real recipes, the notices and the source that a crate diff changes.
# `notices check` is the `notices-check` recipe below, spelled as the checker call that `wiring` reads:
# the third-party notices files of the two binaries are what cargo-about generates now.
product:
    bash tools/dev/product-artifact-check-selftest.sh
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
# Chromium (ADR 0005 section 2.2 gate G1). Needs the wasm image: `./dev`
# picks it for `just ci` and `just wasm` (docs/dev.md, "The wasm stage"). The
# checks' own tests are a step of `ci-selftest`: they read only tools/dev/wasm.
wasm:
    bash tools/dev/wasm/wasm-test.sh

# The Linux T1 adapter against a real `dbus-daemon` and `gnome-keyring-daemon`, and the negative control of
# its bans (ADR 0008 section 2.3 rule 5 (d)). Needs the wasm image, which carries the test daemons
# and a listener of another uid: `./dev` picks it for this recipe (docs/dev.md, "The secret-service stage").
# Fails without the daemons and never skips. The checks' own tests run first. Two of its tests start the
# real node (`os_keychain_profile_daemon`, `recover_key_store`), so the prebuilt node comes first.
secret-service: node-prebuild secret-service-run

# The stage without the node build: the gate run builds the node once and runs this beside the review's test pass, which uses the same
# prebuilt file (a second `node-prebuild` would delete it under the running tests).
secret-service-run:
    bash tools/dev/secret-service/selftest.sh
    bash tools/dev/secret-service/run.sh

# The fuzz harness (docs/security/fuzzing.md): format, lints, licences, the parity of its lock and its
# features with the product (the product closure of the lock, the same features of every shared package
# apart from the listed product-only pairs, one zbus) and the harness tests, on stable in the toolchain
# container (tools/dev/fuzz/check.sh). `mode` is `full` (the ci stage: the tests run) or `build` (the
# tests are compiled and linked, not run). `offline` is the gate run's form: `cargo deny --offline` over the advisory
# database fetched before (docs/dev.md, "Group run"). It runs no fuzzer: that is `fuzz-run`.
fuzz-check mode="full" offline="":
    bash tools/dev/fuzz/check.sh {{ quote(mode) }} {{ quote(offline) }}

# Fuzzes each named target for <seconds> (no default), one after the other in one container, after the
# parity check (docs/security/fuzzing.md, "Running"). HOST ONLY: it builds and starts the derived image
# tools/dev/fuzz/Dockerfile. Targets: FUZZ_TARGETS of tools/dev/fuzz/checks.sh (the T1 adapter's targets, every
# decoder target of network input, `key_files` for the profile files, and canary, the control, which
# must fail). Runs in parallel take one container name each, `FUZZ_RUN_NAME=<name>`. Without just: `bash
# tools/dev/fuzz/run.sh <seconds> <target>...`.
fuzz-run seconds +targets:
    bash tools/dev/fuzz/run.sh {{ quote(seconds) }} {{ targets }}

# Flow registry (e2e/flows.yaml against e2e/flows/ and the flow table of e2e/README.md), no generated output in the tree, Markdown and HTML links resolve, no Spanish left in docs and design, no card ids, team role names, approval wording or private paths in any tracked text file.
# Checkers' own tests first, so a broken checker cannot pass. Closed milestones
# come from `closed:` in e2e/flows.yaml (the board is not reachable from ./dev).
flows:
    python3 -B -m unittest discover -s tools/flows
    python3 -B tools/flows/check_flows.py
    python3 -B tools/flows/check_generated.py
    python3 -B tools/flows/links_gate.py
    python3 -B tools/flows/check_language.py
    python3 -B tools/flows/check_card_ids.py
    python3 -B tools/flows/check_studio_paths.py
    python3 -B -m unittest discover -s tools/refactor
    python3 -B design/client/_nest/test_tokens.py

# Same flow-registry check with the live board: closed milestones are those whose
# Gate card is Done. Run on the host (`just flows-board`, not through ./dev): the
# board server is at http://127.0.0.1:4748. Without `just`:
# `./kw list --json | python3 -B tools/flows/check_flows.py --kw-json -`
flows-board:
    ./kw list --json | python3 -B tools/flows/check_flows.py --kw-json -

# Public API of one crate, sorted, for a before/after diff of a refactor:
# `just public-api pigeon-crypto > before.txt`. HOST ONLY (starts a derived Docker image,
# tools/refactor/Dockerfile). Without just: `bash tools/refactor/public-api.sh <package>`.
public-api package:
    bash tools/refactor/public-api.sh {{ quote(package) }}

# The key recipes (spec 2.2.1): the key rows of crates/crypto/clippy.toml against the rustdoc JSON of the locked
# libsignal, read with jq. HOST ONLY like `public-api` (they start the derived image of tools/refactor/Dockerfile,
# never the keylint image). `key-currency`: key rows + exclusions == the public types of the key modules, and the
# reviewed revision is the locked one. `key-recipes-selftest`: its planted controls. `key-recipes <base>`: the selftest
# and currency, when Cargo.lock, a Cargo.toml, deny.toml, clippy-bans.toml, the crypto clippy.toml, tools/refactor/Dockerfile,
# tools/refactor/public-api.sh, this justfile, tools/guards/key-bans or tools/guards/fixtures/key-recipes differs from <base>.
key-currency:
    bash tools/guards/key-bans/recipe.sh currency

key-recipes-selftest:
    bash tools/guards/key-bans/recipe.sh selftest

key-recipes base:
    #!/usr/bin/env bash
    set -euo pipefail
    bash tools/guards/key-bans/recipe.sh due {{ quote(base) }} || { echo "key recipes: no trigger differs from {{ base }}"; exit 0; }
    bash tools/guards/key-bans/recipe.sh selftest
    bash tools/guards/key-bans/recipe.sh currency

# The census (macro-export packages, `[bans] allow` rows and generator types): `just census [run|selftest|due <base>]`,
# the script tools/guards/key-bans/census.sh states what it judges. HOST ONLY like `key-recipes`.
census mode="run" base="-":
    bash tools/guards/key-bans/census.sh {{ quote(mode) }} {{ quote(base) }}

# Non-test lines per Rust file under crates/ and apps/, largest first; a file over the limit prints a WARNING
# and never fails. Extra arguments pass through: `just loc --limit 300`.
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
# `deny offline` is the gate run's form (`group-run` has no network, docs/dev.md "Group run"):
# the same three checks over the advisory database that the host fetched before the run.
deny offline="":
    # Unmatched skips/git allowances are an error: stale exceptions must go.
    cargo deny --locked {{ if offline == "offline" { "--offline" } else if offline == "" { "" } else { error("deny: the argument is empty or exactly offline") } }} check -D unmatched-skip -D unmatched-source
    # The guard workspace has its own config without the product-only skips and
    # git allowances (they would warn as unmatched there). Its [licenses]
    # section must equal the root one: diff fails on drift.
    diff <(sed -n '/^\[licenses\]/,/^\[bans\]/p' deny.toml | sed '$d') <(sed -n '/^\[licenses\]/,/^\[bans\]/p' tools/guards/deny.toml | sed '$d')
    cargo deny --manifest-path tools/guards/Cargo.toml --config tools/guards/deny.toml --locked {{ if offline == "offline" { "--offline" } else if offline == "" { "" } else { error("deny: the argument is empty or exactly offline") } }} check -D unmatched-skip -D unmatched-source
    # The key-type lint workspace (tools/guards/keylint, own lockfile) under the same config.
    cargo deny --manifest-path tools/guards/keylint/Cargo.toml --config tools/guards/deny.toml --locked {{ if offline == "offline" { "--offline" } else if offline == "" { "" } else { error("deny: the argument is empty or exactly offline") } }} check -D unmatched-skip -D unmatched-source

# REUSE 3.3 compliance of the repository minus maintainer tooling and build
# output, with negative controls (see tools/guards/reuse-lint.sh).
reuse:
    bash tools/guards/reuse-lint.sh

# Architecture rules of spec §2.2, the gate: the three families below in this order and nothing
# else, so a broken guard cannot pass and nothing selects or skips here (no selector,
# variable or environment read on this path; `ci_stages` keeps `guards`). The card tier runs
# `guards-card` instead.
guards: guards-self-tests guards-scan guards-keylint

# Clean first: cargo decides that a unit is fresh from the mtime of its sources
# against the build time it recorded, so an edit with an old mtime (rsync -a, touch -d, a restored copy)
# would leave a stale guard tool on a reused target volume. The recipes that build the guard tool depend on
# this one. `cargo clean` refuses a target root without cargo's cache directory tag, and the root of a
# docker volume has none: the script writes it (tools/dev/guards-clean.sh; one line, so case 40 of
# the guards-select self-test keeps its variable-free pin). The guard tool is one package with no nested build.
_guards-clean:
    bash tools/dev/guards-clean.sh

# The guard tool's own checks and fixture tests, first, so a broken guard cannot pass. The compiler oracle runs
# before the guard tool's clippy row, as it does before every row of `clippy`: a lint cap in the environment would
# otherwise turn that row green (ADR 0029 row 7). A dependency, not a line, for the reason `clippy` states.
guards-self-tests: _guards-clean lint-oracle
    cargo fmt --manifest-path tools/guards/Cargo.toml --check
    cargo clippy --manifest-path tools/guards/Cargo.toml --all-targets --locked -- -D warnings
    cargo nextest run --manifest-path tools/guards/Cargo.toml --locked

# The guard tool over the real workspace (spec §2.2, ADR 0004), then the file-size count: loc.py counts non-test lines
# (no standard tool does); its negative controls are tools/refactor/test_loc.py, run by `just flows`.
guards-scan: _guards-clean
    cargo run --quiet --locked --manifest-path tools/guards/Cargo.toml -- --manifest-path Cargo.toml --require-all-members
    python3 -B tools/refactor/loc.py --limit 400 crates apps

# The key-type lint: a rustc driver on the pinned analysis nightly that refuses libsignal key
# types outside crates/crypto/src/keys over every unit of every member. It runs only in the derived
# analysis image, which `./dev just guards` and `./dev just guards-keylint` select by themselves
# (the keylint image), and FAILS in any other image: a lint that cannot run never passes.
# The run is the stages below in the order of KEYLINT_ALL_STAGES (tools/guards/keylint/lib.sh), each the recipe
# `keylint-<stage>`; `keylint_sequence` owns the token of the run, the folder of the passes and the PARTIAL exit of a
# subset (KEYLINT_STAGES, KEYLINT_PACKAGES, KEYLINT_RESULT). The logic of every stage is
# in the library, where its self-test is; a stage recipe only names the stage. `keylint-merge` judges every pass once.
guards-keylint:
    #!/usr/bin/env bash
    set -euo pipefail
    source tools/guards/keylint/lib.sh
    keylint_sequence keylint_just_stage

keylint-selftest: (_keylint-stage "selftest")

keylint-toolchain: (_keylint-stage "toolchain")

keylint-cargo-config: (_keylint-stage "cargo-config")

keylint-build: (_keylint-stage "build")

keylint-workspace: (_keylint-stage "workspace")

keylint-audit: (_keylint-stage "audit")

keylint-doctests: (_keylint-stage "doctests")

keylint-merge: (_keylint-stage "merge")

# One stage of the lint inside a run of `guards-keylint` (a stage alone is refused: it needs the token of a run).
_keylint-stage stage:
    #!/usr/bin/env bash
    set -euo pipefail
    source tools/guards/keylint/lib.sh
    keylint_stage {{stage}}

# The guards of the card tier (stage `guards` of `ci-crate`, no parameters): the selector's
# own self-test first, then the families the changed files can turn red, chosen by a closed path
# table (tools/dev/guards-select.sh; a path that matches no row, and any doubt about the changed
# set, select every family). `guards-scan` runs on every card. The gate is `guards`, all three.
guards-card: guards-card-selftest guards-card-families

# The two halves of `guards-card` as recipes of their own: the gate run runs them on separate lanes (the selector self-test reads
# no build output), and `guards-card` runs them in this order.
guards-card-selftest:
    bash tools/dev/guards-select-selftest.sh

guards-card-families:
    bash tools/dev/guards-select.sh

# Shell lint (shellcheck, pinned in the ./dev image) over `dev` and every script under e2e/ and tools/.
# The stage's own tests run first, with planted bad scripts, so a broken scan cannot pass. Then the scan, then the
# scan of the shell scripts of tools/ for a reader that stops early under `pipefail` (tools/dev/shell-pipes.sh,
# its self-test first).
shellcheck:
    bash tools/dev/shellcheck-selftest.sh
    {{ quote(just_executable()) }} shellcheck-scan
    bash tools/dev/shell-pipes-selftest.sh
    bash tools/dev/shell-pipes.sh

# The scan of `shellcheck`: the files git lists (tracked, and untracked but not ignored, so a new script is scanned
# before it is added; `node_modules` and `target` are ignored by git) under `dev`, `e2e` and `tools`, except the
# fixtures that other checkers read as test data (tools/flows/fixtures, tools/guards/fixtures), the maintainer tooling
# that is not part of the product (tools/kanban, tools/studio, the list of tools/guards/reuse-lint.sh) and the
# output of the e2e runs (e2e/artifacts, e2e/.cache). A shell script is a `*.sh` or `*.bash` file or a file whose
# first line is a shell shebang. A `# shellcheck disable=` before the first command would silence the whole file:
# the scan refuses it. A failing git call or an empty list is red. Its self-test is tools/dev/shellcheck-selftest.sh.
shellcheck-scan:
    #!/usr/bin/env bash
    set -euo pipefail
    list=$(mktemp)
    trap 'rm -f "$list"' EXIT
    git ls-files -z --cached --others --exclude-standard -- dev e2e tools ':(exclude)tools/flows/fixtures' ':(exclude)tools/guards/fixtures' ':(exclude)tools/kanban' ':(exclude)tools/studio' ':(exclude)e2e/artifacts' ':(exclude)e2e/.cache' >"$list"
    scripts=()
    while IFS= read -r -d '' file; do
        [[ -f $file && ! -L $file ]] || continue
        first=""
        IFS= read -r first <"$file" || true
        if [[ $file == *.sh || $file == *.bash || $first =~ ^#!.*[[:space:]/](ba|da|k)?sh([[:space:]]|$) ]]; then scripts+=("$file"); fi
    done <"$list"
    [[ ${#scripts[@]} -gt 0 ]] || { echo "shellcheck: no shell script found; an empty scope cannot pass" >&2; exit 1; }
    awk 'FNR == 1 { open = 1 }
        open && /^[[:space:]]*#[[:space:]]*shellcheck[[:space:]]+([a-z-]+=[^[:space:]]+[[:space:]]+)*disable=/ { print FILENAME ": file-wide shellcheck disable before the first command; put it directly above the line it covers" > "/dev/stderr"; bad = 1; open = 0 }
        open && !/^[[:space:]]*(#.*)?$/ { open = 0 }
        END { exit bad }' "${scripts[@]}"
    echo "shellcheck $(shellcheck --version | sed -n 's/^version: //p'): ${#scripts[@]} scripts"
    shellcheck --external-sources --source-path=SCRIPTDIR --severity=style "${scripts[@]}"
