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
# against every route of a flag file, and `clippy-conf-dir-selftest.sh` runs each clippy row of
# `just clippy` against planted code (PS-912), both with the real cargo, so run the recipe through the
# toolchain container.
ci-selftest:
    bash tools/dev/scratch-mount-selftest.sh
    bash tools/dev/disk-guard-selftest.sh
    bash tools/dev/wasm/selftest.sh
    bash tools/dev/secret-service/selftest.sh
    bash tools/dev/fuzz/selftest.sh
    bash tools/dev/keylint-image-selftest.sh
    bash tools/dev/guards-select-selftest.sh
    bash tools/dev/sccache-selftest.sh
    bash tools/dev/product-artifact-check-selftest.sh
    bash tools/dev/product-member-check-selftest.sh
    bash tools/dev/nextest-groups-selftest.sh
    bash tools/dev/lint-oracle-selftest.sh
    bash tools/dev/clippy-conf-dir-selftest.sh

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
#      `pigeon.` literals scans every .rs file of crates/ and apps/); pigeon-crypto `trusted_revocations`
#      (only the allowed product files may name the unsigned revocation function).
#   2. Tests that run ANOTHER crate's binary: pigeon-sdk `node_wire` starts the real `pigeon-node` (the sdk
#      cannot depend on node, ADR 0004) and `f06_link_device` builds and runs the real `pigeon-cli`; pigeon-cli
#      `notices` starts the real node. Always on, not "when the other crate is in the closure".
#   3. Tests that read a document: pigeon-cli and pigeon-node `guide_tests::` compare docs/guide/{cli,node}.md
#      with the program; pigeon-node `request_limiter::tests::the_stated_prefix_count_...` reads
#      docs/architecture/v1-design.md. A docs-only card is checked.
# A new test of these categories goes into this union in the same card, and the reviewer of a card that adds a
# test reading outside its crate checks it (ADR 0004 section 10, row 5: no completeness guard reads it).
card_always_on := "(package(pigeon-proto) & test(signing_domains::)) | (package(pigeon-crypto) & binary(trusted_revocations)) | (package(pigeon-sdk) & binary(node_wire)) | (package(pigeon-sdk) & binary(f06_link_device)) | (package(pigeon-cli) & binary(notices)) | (package(pigeon-cli) & test(guide_tests::)) | (package(pigeon-node) & test(guide_tests::)) | (package(pigeon-node) & test(request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits))"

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

# Card tier, review mode (PS-953): the dependents' tests, once, by the reviewer, on a forced rebuild: the clean of
# `ci-crate-clean-only` (every package whose source is null, with a post-check), then nextest `rdeps(<package>)`
# plus the always-on tests with --no-fail-fast and --no-tests=fail, then clippy on the named packages. Name every
# crate the diff changes. The result binds one tree: a source edit after the run means a rerun. Example:
# `./dev just ci-crate-review pigeon-store pigeon-sdk`.
ci-crate-review +packages: (_card-tier "review" packages)

# The runner behind the three recipes above (SL-HOLD-PS1188 K5, K6, K8). `mode` is owner, review or plan. The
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
        stages+=(members test doc guards reuse flows)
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
            test) if [[ $mode == review ]]; then cmd=(card-test rdeps "${given[@]}"); else cmd=(card-test package "${given[@]}"); fi ;;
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
    if [[ $mode == owner ]]; then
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

# The heavy-test group check and the prebuilt node come first, like `just test`; then nextest on `kind(<package>)`
# for each package plus the always-on union. `kind` is `package` (owner: the named crates only) or `rdeps` (review:
# their dependents too, with --no-fail-fast and --no-tests=fail: one red test must not hide the rest and a filter
# that selects nothing must not pass). The expression is one `-E`, see `card_always_on`.
card-test kind +packages: _groups-check node-prebuild
    cargo nextest run --locked --workspace {{ if kind == "rdeps" { "--no-fail-fast --no-tests=fail" } else { "--no-tests=pass" } }} -E {{ quote(replace(replace_regex(packages, '([^ ]+)', kind + "($1)"), " ", " | ") + " | " + card_always_on) }}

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
# shrink the scope), nextest and one job. `pkgs` are the mutated packages, `testpkgs` the packages whose tests
# may kill (a store mutant killed by an sdk test), `filter` one nextest filterset for the baseline and every mutant,
# with `--no-fail-fast` so each log names every killer. No `--timeout`, `--exclude`, `--file` or `--re`: the timeout comes
# from the baseline, and a narrower scope is a narrower path list for `mutants-diff`. Verdicts are the files of
# /target/mut/<card>/mutants.out (caught.txt, missed.txt, timeout.txt, unviable.txt, outcomes.json, log/*); the exit
# code of cargo-mutants passes through (0 all caught, 2 missed, 3 timeout, 4 baseline failed). It refuses a compiler
# wrapper and a scope with 0 mutants (exit 65). The binary is off PATH: this absolute path is its only caller.
# Daemon killers: `MUTANTS_RUN_IGNORED=only` (empty or exactly `only`, nothing else) appends `--run-ignored only` after `--`;
# the thread count and the target runner are environment (docs/dev.md, "Group-run mutants"). The output folder is one per
# card: copy `mutants.out` out after each scope, before the next call for the same card (a second scope renames it).
mutants card pkgs testpkgs filter:
    #!/usr/bin/env bash
    set -euo pipefail
    card={{ quote(card) }} pkgs={{ quote(pkgs) }} testpkgs={{ quote(testpkgs) }} filter={{ quote(filter) }}
    fail() { echo "mutants: $*" >&2; exit 2; }
    package_list='^pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*$'
    [[ $card =~ ^PS-[0-9]+$ ]] || fail "the card must be PS-<number>"
    [[ $pkgs =~ $package_list && $testpkgs =~ $package_list ]] || fail "pkgs and testpkgs are comma lists of pigeon-<dir>"
    [[ -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || fail "a compiler wrapper is set: run with DEV_SCCACHE=0"
    [[ -s /target/mut/$card.diff ]] || fail "/target/mut/$card.diff is missing or empty: run mutants-diff first"
    [[ -z ${MUTANTS_RUN_IGNORED:-} || $MUTANTS_RUN_IGNORED == only ]] || fail "MUTANTS_RUN_IGNORED is empty or exactly 'only'"
    extra=(); [[ -z ${MUTANTS_RUN_IGNORED:-} ]] || extra=(--run-ignored only)
    export CARGO_INCREMENTAL=0
    cargo_mutants=/opt/cargo-mutants/bin/cargo-mutants
    # cargo-mutants 27.1.0 takes one package per flag: `--package a,b` is read as one name, finds no package and lists
    # 0 mutants (probe T6), so each comma list becomes a repeated flag.
    packages=(); IFS=, read -r -a mutated <<<"$pkgs"; IFS=, read -r -a testers <<<"$testpkgs"
    for item in "${mutated[@]}"; do packages+=(--package "$item"); done
    for item in "${testers[@]}"; do packages+=(--test-package "$item"); done
    scope=(--no-config --in-diff "/target/mut/$card.diff" "${packages[@]}" --test-tool nextest -j 1 --copy-target=false)
    # No prebuilt node: a killer that starts the node fails the baseline below, never a false kill against a node of /w.
    rm -rfv "${CARGO_TARGET_DIR:?}/prebuilt"
    # cargo-mutants 27.1.0 builds its own baseline from the mutated packages only and ignores `--test-package` there: a killer
    # in another package would never run unmutated, and a failing one would then "catch" every mutant. So the baseline is
    # run here, unmutated, over every mutated and test package with the filter of the mutant runs; no test selected
    # (`--no-tests=fail`) or any failure (a missing prebuilt node included) stops the recipe before cargo-mutants starts.
    baseline=(); for item in $(printf '%s\n' "${mutated[@]}" "${testers[@]}" | sort -u); do baseline+=(-p "$item"); done
    echo "mutants: baseline over ${baseline[*]} with filter $filter"
    cargo nextest run --locked "${baseline[@]}" -E "$filter" --no-fail-fast --no-tests=fail "${extra[@]}" \
        || { echo "mutants: BASELINE-FAILED: the unmutated tree fails the filter (no test, or a failing test) for $card" >&2; exit 4; }
    count=$("$cargo_mutants" mutants "${scope[@]}" --list --output "/target/mut/$card-list" | tee "/target/mut/$card.list" | wc -l)
    [[ $count -gt 0 ]] || { echo "mutants: NO-MUTANTS: the scope of $card lists 0 mutants" >&2; exit 65; }
    echo "mutants: $count mutants in scope; the diff read has sha256 $(sha256sum <"/target/mut/$card.diff" | cut -d' ' -f1)"
    exec "$cargo_mutants" mutants "${scope[@]}" --output "/target/mut/$card" -- -E "$filter" --no-fail-fast "${extra[@]}"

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
#   the wasm row, the Windows row and the macOS row (`--no-deps`: only `pigeon-platform` itself).
# - The Windows half of `pigeon-win32` (every `unsafe` block, `undocumented_unsafe_blocks`) is
#   `cfg(windows)`: its own row, all targets. `tools/dev/clippy-conf-dir-selftest.sh` counts these rows
#   and runs each one against planted code (`just ci-selftest`).
# - The dependency `lint-oracle` runs first: no row starts when it is red (below).
clippy: lint-oracle
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-node --locked -- -D warnings
    cargo clippy -p pigeon-cli --locked -- -D warnings
    cargo clippy -p pigeon-node --release --locked -- -D warnings
    cargo clippy -p pigeon-cli --release --locked -- -D warnings
    cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-platform --target aarch64-apple-darwin --locked --no-deps -- -D warnings
    cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings

# The compiler oracle of the clippy rows (ADR 0004 section 10, rows 6 and 7). It runs four planted
# crates per (target, profile, all-targets) tuple of the rows above, in the environment it inherited,
# and requires the compiler to refuse a source `allow(unsafe_code)` under the inherited forbid and a
# disallowed method and type, to report no compiler flag at all, and to refuse an `unsafe` block with
# no safety comment in a leaf; then it compares the text of `clippy` and of this recipe with the
# reviewed one. It is a dependency of `clippy`, not a line of it: the rows stay plain `cargo clippy`
# lines, and a shebang or a script recipe would hide its red. tools/dev/lint-oracle.sh is the oracle,
# tools/dev/lint-oracle-selftest.sh proves it per route, tools/dev/clippy-conf-dir-selftest.sh proves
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

# Unit and integration tests; an empty workspace passes. nextest runs 4 tests at a
# time, with at most 2 real-Argon2id tests and 1 nested-cargo test among them
# (.config/nextest.toml, PS-633). The checker first fails when a heavy test is not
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
product:
    bash tools/dev/product-artifact-check-selftest.sh
    bash tools/dev/product-member-check-selftest.sh
    bash tools/dev/product-artifact-check.sh scan justfile Dockerfile e2e/cli/Dockerfile
    bash tools/dev/product-artifact-check.sh sync
    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli
    bash tools/dev/product-member-check.sh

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

# The fuzz harness of the Secret Service reply path (docs/security/fuzzing.md): format, lints, licences,
# the parity of its zbus closure with the product and the harness tests, on stable in the toolchain
# container (tools/dev/fuzz/check.sh). `mode` is `full` (the ci stage: the tests run) or `build` (the
# tests are compiled and linked, not run). It runs no fuzzer: that is `fuzz-run`.
fuzz-check mode="full":
    bash tools/dev/fuzz/check.sh {{ quote(mode) }}

# Fuzzes each named target for <seconds> (no default), one after the other in one container, after the
# parity check (docs/security/fuzzing.md, "Running"). HOST ONLY: it builds and starts the derived image
# tools/dev/fuzz/Dockerfile. Targets: zbus_message, secret_service_reply, canary (the control, which must
# fail). Without just: `bash tools/dev/fuzz/run.sh <seconds> <target>...`.
fuzz-run seconds +targets:
    bash tools/dev/fuzz/run.sh {{ quote(seconds) }} {{ targets }}

# Flow registry (spec section 7.4), no generated output in the tree, Markdown and HTML links resolve (site/ included), no Spanish left in docs and design, no card ids in public docs, landing-page static checks.
# Checkers' own tests first, so a broken checker cannot pass. Closed milestones
# come from `closed:` in docs/flows.yaml (the board is not reachable from ./dev).
flows:
    python3 -B -m unittest discover -s tools/flows
    python3 -B tools/flows/check_flows.py
    python3 -B tools/flows/check_generated.py
    python3 -B tools/flows/check_links.py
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
deny:
    # Unmatched skips/git allowances are an error: stale exceptions must go.
    cargo deny --locked check -D unmatched-skip -D unmatched-source
    # The guard workspace has its own config without the product-only skips and
    # git allowances (they would warn as unmatched there). Its [licenses]
    # section must equal the root one: diff fails on drift.
    diff <(sed -n '/^\[licenses\]/,/^\[bans\]/p' deny.toml | sed '$d') <(sed -n '/^\[licenses\]/,/^\[bans\]/p' tools/guards/deny.toml | sed '$d')
    cargo deny --manifest-path tools/guards/Cargo.toml --config tools/guards/deny.toml --locked check -D unmatched-skip -D unmatched-source
    # The key-type lint workspace (PS-796, tools/guards/keylint, own lockfile) under the same config.
    cargo deny --manifest-path tools/guards/keylint/Cargo.toml --config tools/guards/deny.toml --locked check -D unmatched-skip -D unmatched-source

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

# The guard tool over the real workspace (spec §2.2, ADR 0004).
guards-scan: _guards-clean
    cargo run --quiet --locked --manifest-path tools/guards/Cargo.toml -- --manifest-path Cargo.toml --require-all-members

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
