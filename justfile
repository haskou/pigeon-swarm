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
# tools/dev/ci-crate-selftest.sh runs the clippy recipes with a fake cargo that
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
    bash tools/dev/ci-crate-selftest.sh
    bash tools/dev/lint-oracle-selftest.sh
    bash tools/dev/clippy-conf-dir-selftest.sh

# Card tier, owner mode (PS-624, PS-953): fmt and clippy of the named packages and all their
# reverse dependents (`cargo metadata --all-features`, a superset of the nextest
# `rdeps()` set; clippy on that set covers the `cargo check` of the handbook), a standalone
# `cargo check` of each of those crates (`members`, PS-782), the tests of the NAMED packages
# plus the workspace-scanning ones, doc, then the cheap global stages (guards, reuse, flows);
# `product`, `wasm` and `secret-service` only when a package they cover is in that set. Keeps going after a red
# stage. The tests of the dependents are the reviewer's run, `ci-crate-review`. The full
# `just ci` is unchanged and stays the release tier. Example: `./dev just ci-crate pigeon-sdk`.
# With crypto or platform in the set run `DEV_WASM=1 ./dev just ci-crate ...` (wasm image).
# It first runs the docker-free `ci-crate` self-test (about 15 s, PS-790) and stops when it
# fails: marker-file drift fails on the card that causes it. `ci-crate-plan` does not.
ci-crate +packages:
    bash tools/dev/ci-crate.sh {{ packages }}

# Prints the crates and commands `ci-crate` would run, runs nothing.
ci-crate-plan +packages:
    bash tools/dev/ci-crate.sh --plan {{ packages }}

# Card tier, review mode (PS-953): the dependents' tests, once, by the reviewer, on a forced rebuild.
# Runs the self-test, then `cargo clean -p` of every package of the metadata whose source is null
# (the members, the generated `<member>-tests` packages and path dependencies) with a sweep of their
# fingerprints in every `.fingerprint` folder under the target directory (trybuild keeps its own
# build there) and a check that none is left, then nextest `rdeps(<package>)` plus the workspace-scanning
# tests with --no-fail-fast, then clippy on the named packages. Name every crate the diff changes. The
# result binds one tree: a source edit after the run means a rerun. Example:
# `./dev just ci-crate-review pigeon-store pigeon-sdk`.
ci-crate-review +packages:
    bash tools/dev/ci-crate.sh --review {{ packages }}

# Prints the commands `ci-crate-review` would run, runs nothing.
ci-crate-review-plan +packages:
    bash tools/dev/ci-crate.sh --plan --review {{ packages }}

# The card tier against a scratch workspace with the real toolchain: a planted failing
# dependent test and a planted clippy warning in a dependent must be caught, and the
# nextest `rdeps()` set must be inside the crate set for the scratch workspace (with
# an optional dependent) and for crypto, sdk and node.
# Run it through the container: `./dev just ci-crate-live-selftest`.
ci-crate-live-selftest:
    bash tools/dev/ci-crate-selftest.sh --live

# Mutation control of the card tier (docker-free): plants one bug at a time in a copy
# of `tools/dev/ci-crate.sh`; the docker-free self-test must fail for each. Exit 1
# lists the mutants that survived.
ci-crate-mutants:
    bash tools/dev/ci-crate-mutants.sh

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
