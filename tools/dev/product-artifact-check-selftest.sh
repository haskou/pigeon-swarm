#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/product-artifact-check.sh. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
#
# Every rule of the checker is shown twice: a clean input passes, and a planted
# bad input fails with the message of that rule (a rule that names something
# unreachable would forbid nothing). Each known escape shape is a permanent
# fixture here: a build command spelled `cargo b`, `cargo +stable build`,
# `cargo --locked build` or with `--all-features`, the checker named only in a
# comment, a cargo log whose format changed, and a marker that no test planted.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/product-artifact-check.sh
source "$here/product-artifact-check.sh"
root=$(cd "$here/../.." && pwd -P)

work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/product-artifact-selftest.XXXXXX")" && pwd -P)
# A shell error in the middle of the run (an unset variable under `set -u`) must
# not end the self-test with status 0: it counts as passed only after its last case.
completed=0
cleanup() {
    rm -rf "$work"
    if [[ $completed -ne 1 ]]; then
        echo "selftest FAIL: stopped before its last case" >&2
        exit 1
    fi
}
trap cleanup EXIT

failures=0
fail() {
    echo "selftest FAIL: $*" >&2
    failures=$((failures + 1))
}

# expect_pass <label> <command...>
expect_pass() {
    local label=$1
    shift
    if ! "$@" >"$work/out" 2>&1; then
        fail "$label: expected pass, got: $(cat "$work/out")"
    fi
}
# expect_fail <label> <expected-message-fragment> <command...>
expect_fail() {
    local label=$1 fragment=$2
    shift 2
    if "$@" >"$work/out" 2>&1; then
        fail "$label: expected failure, it passed"
    elif ! grep -qF -- "$fragment" "$work/out"; then
        fail "$label: failed without '$fragment': $(cat "$work/out")"
    fi
}

# artifact_line <package> <features-json-array> <filenames-json-array>: one
# `compiler-artifact` line as cargo prints it with --message-format=json.
artifact_line() {
    printf '{"reason":"compiler-artifact","package_id":"path+file:///build/crates/%s#pigeon-%s@0.1.0","manifest_path":"/build/crates/%s/Cargo.toml","target":{"kind":["lib"],"crate_types":["lib"],"name":"pigeon_%s"},"profile":{"opt_level":"3"},"features":%s,"filenames":%s,"executable":null,"fresh":false}\n' \
        "$1" "$1" "$1" "$1" "$2" "$3"
}

# stream <name> <crypto-line> [platform-line]: writes a log and prints its path.
stream() {
    local path="$work/$1.json"
    {
        printf '%s\n' "$2"
        printf '%s\n' "${3:-$(artifact_line platform '[]' '[]')}"
    } >"$path"
    printf '%s\n' "$path"
}

required=(pigeon-crypto pigeon-platform)

# stream_pass|stream_fail <label> [fragment] <name> <crypto line>: the stream check on a one-line log.
stream_pass() { expect_pass "$1" pac_check_stream "$(stream "$2" "$3")" "${required[@]}"; }
stream_fail() { expect_fail "$1" "$2" pac_check_stream "$(stream "$3" "$4")" "${required[@]}"; }

# --- the feature rule, on a cargo JSON stream ----------------------------------
clean=$(stream clean "$(artifact_line crypto '["default"]' '[]')")
expect_pass "clean stream" pac_check_stream "$clean" "${required[@]}"

# The feature sits in first, middle and last position of the array.
for features in '["test-support"]' '["a","test-support"]' '["test-support","b"]' '["a","test-support","b"]'; do
    stream_fail "feature $features" "test-support" feature "$(artifact_line crypto "$features" '[]')"
done

# A look-alike feature name is not the feature.
expect_pass "look-alike feature names" pac_check_stream "$(stream lookalike "$(artifact_line crypto '["test-support-extra","fast-test-support"]' '[]')")" "${required[@]}"

# --- malformed cargo output must fail, never pass ---------------------------------
printf '' >"$work/empty.json"
expect_fail "empty stream" "no compiler-artifact" pac_check_stream "$work/empty.json" pigeon-crypto
expect_fail "missing file" "cannot read" pac_check_stream "$work/absent.json" pigeon-crypto
artifact_line crypto '[]' '[]' >"$work/only-crypto.json"
expect_fail "required package absent" "pigeon-platform" pac_check_stream "$work/only-crypto.json" pigeon-crypto pigeon-platform
expect_fail "no required package given" "usage" pac_check_stream "$clean"
{
    artifact_line crypto '[]' '[]'
    echo 'warning: unused variable'
    artifact_line platform '[]' '[]'
} >"$work/malformed.json"
expect_fail "non-JSON line" "not a JSON object" pac_check_stream "$work/malformed.json" "${required[@]}"

stream_fail "line without a features key" "no readable features array" no-features '{"reason":"compiler-artifact","package_id":"path+file:///build/crates/crypto#pigeon-crypto@0.1.0","filenames":[],"executable":null}'
stream_fail "features is not an array" "no readable features array" odd-features '{"reason":"compiler-artifact","package_id":"path+file:///build/crates/crypto#pigeon-crypto@0.1.0","features":"test-support","filenames":[]}'
stream_fail "features holds a non-string" "not a list of strings" object-features '{"reason":"compiler-artifact","package_id":"path+file:///build/crates/crypto#pigeon-crypto@0.1.0","features":[1,2],"filenames":[]}'
expect_fail "line without a package_id" "no package_id" pac_check_stream "$(stream no-id '{"reason":"compiler-artifact","features":["test-support"],"filenames":[]}')" "${required[@]}"

stream_fail "non-compact JSON with the feature" "test-support" spaced '{ "reason": "compiler-artifact", "package_id": "path+file:///build/crates/crypto#pigeon-crypto@0.1.0", "features": [ "a", "test-support" ], "filenames": [], "executable": null }'
stream_pass "non-compact JSON without the feature" spaced-clean '{ "reason": "compiler-artifact", "package_id": "path+file:///build/crates/crypto#pigeon-crypto@0.1.0", "features": [ "a" ], "filenames": [], "executable": null }'
stream_fail "unknown package_id format with the feature" "unrecognised package_id" new-scheme '{"reason":"compiler-artifact","package_id":"workspace-member:pigeon-crypto@0.1.0","features":["test-support"],"filenames":[],"executable":null}'
# A required package under a format the checker cannot classify is not counted as
# built, whatever its features say.
{
    artifact_line platform '[]' '[]'
    printf '%s\n' '{"reason":"compiler-artifact","package_id":"future+scheme:///x#pigeon-crypto@0.1.0","features":[],"filenames":[],"executable":null}'
} >"$work/only-unknown.json"
expect_fail "required package under an unknown format" "unrecognised package_id" pac_check_stream "$work/only-unknown.json" "${required[@]}"

# --- the marker scan on the built files ------------------------------------------
object="$work/libpigeon_crypto-clean.rlib"
printf 'rlib bytes without any test only name\n' >"$object"
expect_pass "clean object" pac_check_stream "$(stream with-files "$(artifact_line crypto '[]' "[\"$object\"]")")" "${required[@]}"

# The markers this self-test requires, written out here so that dropping one from
# PAC_MARKERS fails (a loop over the list alone would shrink with the list).
for expected in generate_with_registration_id permission_bits permission_bits_of widen_permission_bits at_unix_secs FixedClock ManualClock ManualMonotonicClock work_count kdf_timing argon2_group generate_for_tests for_tests permits_out_for_tests queued_for_tests conflicting_signer conflicting_identity_doc_for_tests conflicting_device_list_for_tests dual_sign_unpaired device_key_for_test intro_signer_for_test mailbox_for_test create_mailbox_for_test rotate_mailbox_for_test registered_version_for_test mark_registered_for_test send_permit_for_test received_grants_for_test rows_for_test plant_row_for_a_test for_a_store_double; do
    if ! pac_in_list "$expected" "${PAC_MARKERS[@]}"; then
        fail "PAC_MARKERS lost '$expected'"
    fi
done

# EVERY marker is planted, in the mangled form of legacy and v0 symbols.
for marker in "${PAC_MARKERS[@]}"; do
    for shape in "_ZN14pigeon_crypto4x${#marker}${marker}17h0123E" "RNvCs1_14pigeon_crypto${#marker}${marker}"; do
        tainted="$work/libpigeon_crypto-tainted.rlib"
        printf 'bytes %s more\n' "$shape" >"$tainted"
        stream_fail "marker $marker ($shape)" "'$marker'" marker "$(artifact_line crypto '[]' "[\"$tainted\"]")"
    done
done

# The test-only signers of a conflicting record, each by its
# mangled name written out here (not derived from the list), in a legacy symbol
# under `identity_records`: an artifact that carries one fails.
for shape in 34conflicting_identity_doc_for_tests 33conflicting_device_list_for_tests 18dual_sign_unpaired 18conflicting_signer; do
    tainted="$work/libpigeon_crypto-signer.rlib"
    printf 'bytes _ZN14pigeon_crypto16identity_records%s17h0123E more\n' "$shape" >"$tainted"
    stream_fail "conflicting signer symbol $shape" "'${shape#[0-9][0-9]}'" signer "$(artifact_line crypto '[]' "[\"$tainted\"]")"
done

# A binary is scanned through `executable`, not only `filenames`.
binary="$work/pigeon-node"
printf 'ELF 29generate_with_registration_id\n' >"$binary"
exe_line=$(printf '{"reason":"compiler-artifact","package_id":"path+file:///build/crates/node#pigeon-node@0.1.0","target":{"kind":["bin"]},"features":[],"filenames":[],"executable":"%s","fresh":false}' "$binary")
exe_stream=$(stream exe "$(artifact_line crypto '[]' '[]')")
printf '%s\n' "$exe_line" >>"$exe_stream"
expect_fail "marker in the executable" "generate_with_registration_id" pac_check_stream "$exe_stream" "${required[@]}"

# The metadata of a clean build lists the names of the items that cfg removed,
# length-prefixed in binary and not in decimal: that is not compiled code.
metadata="$work/libpigeon_platform-meta.rlib"
printf 'rmeta \x15widen_permission_bits\x0ctest-support \x0bManualClock \x0aFixedClock at_unix_secs generate_with_registration_id permission_bits\n' >"$metadata"
expect_pass "plain names in the metadata of a clean build" pac_check_stream "$(stream metadata "$(artifact_line crypto '[]' '[]')" "$(artifact_line platform '[]' "[\"$metadata\"]")")" "${required[@]}"

# A listed file that is not there must not pass as clean.
expect_fail "listed file is absent" "not-built.rlib" pac_check_stream "$(stream vanished "$(artifact_line crypto '[]' "[\"$work/not-built.rlib\"]")")" "${required[@]}"

# The marker only inside a path is not a hit: only file contents are scanned.
decoy="$work/dir-29generate_with_registration_id"
mkdir "$decoy"
printf 'harmless\n' >"$decoy/libpigeon_crypto-x.rlib"
expect_pass "marker in a path only" pac_check_stream "$(stream decoy "$(artifact_line crypto '[]' "[\"$decoy/libpigeon_crypto-x.rlib\"]")")" "${required[@]}"

# Registry crates are not scanned (large, and not ours), and may have the feature.
registry_line=$(printf '{"reason":"compiler-artifact","package_id":"registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0","target":{"kind":["lib"]},"features":["test-support"],"filenames":["%s"],"executable":null,"fresh":true}' "$work/libpigeon_crypto-tainted.rlib")
registry_stream=$(stream registry "$(artifact_line crypto '[]' '[]')")
printf '%s\n' "$registry_line" >>"$registry_stream"
expect_pass "registry crate with the name is out of scope" pac_check_stream "$registry_stream" "${required[@]}"

# --- the recipe scan ---------------------------------------------------------------
recipes="$work/recipes"
mkdir "$recipes"
cat >"$recipes/Dockerfile" <<'EOF'
RUN cargo build --locked --release -p pigeon-node \
 && install -D -m 0755 target/release/pigeon-node /out/pigeon-node
EOF
cat >"$recipes/justfile" <<'EOF'
clippy:
    cargo clippy --workspace --all-targets --locked -- -D warnings
test:
    cargo nextest run --workspace --locked
guards:
    cargo run --quiet --locked --manifest-path tools/guards/Cargo.toml -- --manifest-path Cargo.toml
EOF
expect_pass "clean recipes (clippy, test and guards may use their own flags)" \
    pac_scan_recipes "$recipes/Dockerfile" "$recipes/justfile"

# planted_recipe <name> <text> <expected-fragment>: a recipe the scan must refuse.
planted_recipe() {
    printf '%b\n' "$2" >"$recipes/$1"
    expect_fail "$1" "$3" pac_scan_recipes "$recipes/$1"
}
planted_recipe bad-all-targets 'RUN cargo build --locked --release --all-targets -p pigeon-node' --all-targets
planted_recipe bad-tests 'RUN cargo build --release --tests' --tests
planted_recipe bad-test 'cargo build --test foo' --test
planted_recipe bad-install '    cargo install --path crates/node --examples' --examples
planted_recipe bad-feature 'RUN cargo build --release -p pigeon-crypto --features test-support' test-support
planted_recipe bad-feature-forward 'RUN cargo build --release --features pigeon-platform/test-support' test-support
planted_recipe bad-continued 'RUN cargo build --locked --release \\\n    -p pigeon-node \\\n    --all-targets' --all-targets
planted_recipe bad-spaced 'RUN cargo   build --release\t--tests' --tests
# Escape shapes: the subcommand is not `build`, or a global option comes first.
planted_recipe bad-short-b 'RUN cargo b --release --all-targets -p pigeon-node' --all-targets
planted_recipe bad-toolchain 'RUN cargo +stable build --release --all-targets' --all-targets
planted_recipe bad-locked-first 'RUN cargo --locked build --release --tests' --tests
planted_recipe bad-option-with-value 'RUN cargo -Z unstable-options build --all-targets' --all-targets
planted_recipe bad-all-features 'RUN cargo build --release --all-features -p pigeon-node' --all-features
planted_recipe bad-run 'RUN cargo run --release --all-targets' --all-targets
planted_recipe bad-short-r 'RUN cargo r --release --examples' --examples
planted_recipe bad-rustc 'RUN cargo rustc --release --tests' --tests
planted_recipe bad-absolute-cargo 'RUN /usr/local/cargo/bin/cargo build --release --all-targets' --all-targets
planted_recipe bad-after-and 'RUN true && cargo build --release --all-targets' --all-targets
planted_recipe bad-via-checker 'RUN bash tools/dev/product-artifact-check.sh build --release --all-targets -p pigeon-node' --all-targets
planted_recipe bad-via-checker-features 'RUN bash tools/dev/product-artifact-check.sh build --release --all-features -p pigeon-node' --all-features
printf '# fine\nRUN cargo build --release --tests\n' >"$recipes/bad-after-comment"
expect_fail "command after a comment" "--tests" pac_scan_recipes "$recipes/bad-after-comment"
printf 'RUN cargo build --release \\\n# a comment inside the continued command\n    --all-targets\n' >"$recipes/bad-comment-inside"
expect_fail "comment inside a continued command" "--all-targets" pac_scan_recipes "$recipes/bad-comment-inside"

# A comment may name a build command and the flags it must not have.
printf '# cargo build --release is run without --tests on purpose\nRUN cargo build --release -p pigeon-node\n' >"$recipes/ok-comment"
expect_pass "comment line naming the flags" pac_scan_recipes "$recipes/ok-comment"
printf 'RUN echo "cargo test --all-targets is for tests"\n' >"$recipes/ok-echo"
expect_pass "unrelated line" pac_scan_recipes "$recipes/ok-echo"
expect_fail "missing recipe file" "cannot read" pac_scan_recipes "$recipes/absent"
expect_fail "no file given" "usage" pac_scan_recipes

# The real recipes of the repository pass (the corpus for no false positives).
real_files=()
for candidate in justfile Dockerfile e2e/cli/Dockerfile; do
    [[ -f $root/$candidate ]] && real_files+=("$root/$candidate")
done
if [[ ${#real_files[@]} -lt 3 ]]; then
    fail "the repository recipes are missing: ${real_files[*]}"
else
    expect_pass "the real recipes" pac_scan_recipes "${real_files[@]}"
fi

# --- the wiring: the recipes really call the checker -------------------------------
expect_pass "the real wiring" pac_check_wiring "$root"
expect_fail "wiring without a root" "usage" pac_check_wiring

copy_wiring_tree() { # copy_wiring_tree <name>: a tree with the wired files
    local tree="$work/$1"
    mkdir -p "$tree/e2e/cli"
    cp "$root/justfile" "$root/Dockerfile" "$root/.dockerignore" "$tree/"
    cp "$root/e2e/cli/Dockerfile" "$tree/e2e/cli/Dockerfile"
    printf '%s\n' "$tree"
}
# wiring_fail <label> <message-fragment> <file> <old> <new>: the wiring check on a copy (left in $last_tree) with one anchor planted must fail.
wiring_fail() {
    last_tree=$(copy_wiring_tree "wiring-case-$((++wiring_cases))")
    plant "$last_tree" "$3" "$4" "$5"
    expect_fail "$1" "$2" pac_check_wiring "$last_tree"
}
wiring_cases=0
# plant <tree> <file> <old> <new>: replaces one anchor, refuses a no-op.
plant() {
    python3 -I -c '
import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
if text.count(old) != 1:
    sys.exit("selftest: anchor found %d times in %s: %s" % (text.count(old), path, old))
open(path, "w").write(text.replace(old, new))
' "$1/$2" "$3" "$4"
}

wiring_fail "product missing from ci_stages" "ci_stages" justfile ' test product wasm' ' test wasm'

for subcommand in build scan sync; do
    wiring_fail "recipe body without $subcommand" "'product-artifact-check.sh $subcommand'" justfile "    bash tools/dev/product-artifact-check.sh $subcommand" "    bash tools/dev/product-artifact-check.sh nothing-$subcommand"
done

# The member-by-member check must stay in the recipe, alone on its line and without arguments.
anchor="    bash tools/dev/product-member-check.sh"
wiring_fail "recipe body without product-member-check" "'product-member-check.sh' alone" justfile "$anchor" "    bash tools/dev/nothing-product-member-check.sh"
wiring_fail "product-member-check followed by '|| true'" "'product-member-check.sh' alone" justfile "$anchor" "${anchor} || true"
wiring_fail "product-member-check only in a comment" "'product-member-check.sh' alone" justfile "$anchor" "    # bash tools/dev/product-member-check.sh"
wiring_fail "member check limited to one member by an argument" "'product-member-check.sh' alone" justfile "    bash tools/dev/product-member-check.sh" "    bash tools/dev/product-member-check.sh pigeon-node"

# The checker only in a comment of the recipe body, or in another recipe, does not count.
wiring_fail "build only in a comment of the recipe" "'product-artifact-check.sh build'" justfile '    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli' '    # bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli'
tree=$(copy_wiring_tree wiring-recipe-elsewhere)
plant "$tree" justfile '    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli' '    true'
printf '\nother:\n    bash tools/dev/product-artifact-check.sh build -p pigeon-node\n' >>"$tree/justfile"
expect_fail "build in another recipe" "'product-artifact-check.sh build'" pac_check_wiring "$tree"

# The full escape: a Dockerfile builds with `cargo b --all-targets` and
# names the checker only in a comment.
wiring_fail "node Dockerfile: cargo b and the checker in a comment" "cargo command outside the checker" Dockerfile 'bash tools/dev/product-artifact-check.sh build --release -p pigeon-node' $'# bash tools/dev/product-artifact-check.sh build --release -p pigeon-node\n    cargo b --release --all-targets -p pigeon-node'
expect_fail "the same Dockerfile fails the scan" "--all-targets" pac_scan_recipes "$last_tree/Dockerfile"

wiring_fail "node Dockerfile skips the checker" "cargo command outside the checker" Dockerfile 'bash tools/dev/product-artifact-check.sh build --release -p pigeon-node' 'cargo build --locked --release -p pigeon-node'

wiring_fail "extra cargo test --no-run line" "cargo command outside the checker" Dockerfile 'WORKDIR /data' $'WORKDIR /data\nRUN cargo test --no-run'

wiring_fail "cargo with a toolchain after the checker" "cargo command outside the checker" e2e/cli/Dockerfile 'bash tools/dev/product-artifact-check.sh build --release -p pigeon-cli' $'bash tools/dev/product-artifact-check.sh build --release -p pigeon-cli \\\n && cargo +stable build --all-features'

# Review 2, bypass A: a build step in a shape that the cargo-word rule cannot read.
# Each shape is planted after the last instruction of the node Dockerfile's builder
# stage (`WORKDIR /data` is in the runtime stage; the planted line still counts).
plant_run() { # plant_run <name> <line> <expected message> <description>
    wiring_fail "$4" "$3" Dockerfile 'WORKDIR /data' "WORKDIR /data"$'\n'"$2"
}
plant_run exec-form 'RUN ["cargo","build","--all-targets","-p","pigeon-node"]' "exec-form RUN" "exec-form RUN with cargo"
plant_run exec-form-mount 'RUN --mount=type=cache,target=/x,id=y ["cargo", "b"]' "exec-form RUN" "exec-form RUN after a mount option"
plant_run exec-form-checker 'RUN ["bash","tools/dev/product-artifact-check.sh","build","--all-targets"]' "exec-form RUN" "exec-form RUN of the checker itself"
plant_run variable $'RUN c=cargo; $c b --all-targets -p pigeon-node' "cargo command outside the checker" "program name in a variable"
plant_run variable-only $'RUN $BUILDER b --all-targets -p pigeon-node' "outside the closed list" "RUN with an unknown shape (variable program)"
plant_run substitution $'RUN $(command -v cargo) build --all-targets' "cargo command outside the checker" "command substitution of cargo"
plant_run backtick $'RUN `which cargo` build --all-targets' "cargo command outside the checker" "backtick substitution of cargo"
plant_run absolute 'RUN /usr/local/cargo/bin/cargo b --all-targets' "cargo command outside the checker" "absolute path of cargo"
plant_run quoted 'RUN sh -c "cargo b --all-targets"' "cargo command outside the checker" "cargo inside sh -c"
plant_run lowercase 'run cargo build --all-targets' "cargo command outside the checker" "lowercase instruction"
plant_run heredoc $'RUN <<EOF\nc=car\nEOF' "does not use" "heredoc RUN script lines"
plant_run add 'ADD https://example.invalid/build.sh /build.sh' "does not use" "ADD instruction"
plant_run shell 'SHELL ["/bin/sh","-c"]' "does not use" "SHELL instruction"
plant_run env-cargo 'ENV BUILD_COMMAND="cargo build --all-targets"' "cargo command outside the checker" "cargo command in an ENV"
plant_run unknown-run 'RUN make all' "outside the closed list" "RUN not on the closed list"
# What must stay clean: the remap flags and the cache mounts name `/cargo`.
tree=$(copy_wiring_tree wiring-a-clean)
plant "$tree" Dockerfile 'WORKDIR /data' $'ENV EXTRA_REMAP="--remap-path-prefix=/usr/local/cargo=/cargo"\nWORKDIR /data'
expect_pass "a /cargo path in an ENV is not a cargo command" pac_check_wiring "$tree"

# Review 2, bypass B: the checker line is followed by something that skips it or
# adds flags, in a Dockerfile and in the justfile.
checker_node='bash tools/dev/product-artifact-check.sh build --release -p pigeon-node'
for tail in ' || true' '; true' $' $EXTRA' ' --all-targets' ' | cat' ' & wait' ' || exit 0'; do
    wiring_fail "Dockerfile checker line followed by '$tail'" "checker line that is not" Dockerfile "$checker_node" "$checker_node$tail"
done
checker_build='    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli'
for tail in ' || true' '; true' $' $EXTRA' ' && true || true' ' | cat'; do
    wiring_fail "justfile build line followed by '$tail'" "'product-artifact-check.sh build' alone" justfile "$checker_build" "$checker_build$tail"
done
for subcommand in scan sync; do
    wiring_fail "justfile $subcommand line followed by '|| true'" "'product-artifact-check.sh $subcommand' alone" justfile "    bash tools/dev/product-artifact-check.sh $subcommand" "    bash tools/dev/product-artifact-check.sh $subcommand || true"
done
wiring_fail "Dockerfile install followed by '|| true'" "checker line that is not" Dockerfile 'target/release/pigeon-node /out/pigeon-node' 'target/release/pigeon-node /out/pigeon-node || true'
# A recipe line before the checker that cancels it, or a continuation that hides the tail.
wiring_fail "justfile product body with a foreign line" "not a checker call" justfile "$checker_build" $'    true\n'"$checker_build"
wiring_fail "justfile build line continued into '|| true'" "not a checker call" justfile "$checker_build" "$checker_build \\"$'\n    || true'
wiring_fail "justfile build line with the ignore-error prefix" "'product-artifact-check.sh build' alone" justfile "$checker_build" "    -bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli"

# The checker phrase on a line that is not a RUN does not count.
tree=$(copy_wiring_tree wiring-not-run)
plant "$tree" Dockerfile 'RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pigeon-node-registry' $'ENV BUILD_STEP="bash tools/dev/product-artifact-check.sh build --release -p pigeon-node"\nRUN --mount=type=cache,target=/usr/local/cargo/registry,id=pigeon-node-registry'
continuation=$'\\'
plant "$tree" Dockerfile "bash tools/dev/product-artifact-check.sh build --release -p pigeon-node $continuation" "true $continuation"
expect_fail "checker phrase only in an ENV" "no RUN that builds" pac_check_wiring "$tree"

wiring_fail "cli Dockerfile does not copy the checker" "does not copy" e2e/cli/Dockerfile 'COPY tools/dev/product-artifact-check.sh ' 'COPY tools/dev/other.sh '
wiring_fail ".dockerignore hides the checker" ".dockerignore" .dockerignore '!tools/dev/product-artifact-check.sh' '!tools/dev/other.sh'

# The notices check: `notices check` stays in the recipe body, alone on its line, and nothing
# else of `notices` runs there (a `notices write` before it would make the comparison always green).
notices_line='    bash tools/dev/product-artifact-check.sh notices check'
notices_anchor=$'    bash tools/dev/product-artifact-check.sh sync\n'"$notices_line"
sync_line='    bash tools/dev/product-artifact-check.sh sync'
wiring_fail "recipe body without notices check" "'product-artifact-check.sh notices check' alone" justfile "$notices_anchor" "$sync_line"
wiring_fail "notices check only in a comment of the recipe" "'product-artifact-check.sh notices check' alone" justfile "$notices_anchor" "$sync_line"$'\n    # bash tools/dev/product-artifact-check.sh notices check'
for tail in ' || true' '; true' ' /tmp/elsewhere' ' write'; do
    wiring_fail "notices check followed by '$tail'" "'product-artifact-check.sh notices check' alone" justfile "$notices_anchor" "$notices_anchor$tail"
done
wiring_fail "notices write before notices check" "more than one 'product-artifact-check.sh notices' line" justfile "$notices_anchor" "$sync_line"$'\n    bash tools/dev/product-artifact-check.sh notices write\n'"$notices_line"
wiring_fail "notices check twice" "more than one 'product-artifact-check.sh notices' line" justfile "$notices_anchor" "$notices_anchor"$'\n'"$notices_line"

# The attacker class of a text check (a comment, odd whitespace, a second flag, an empty form): each form
# of the line is red, never a pass.
for tail in $'\r' $'\v' ' --frozen' '  ' ; do
    wiring_fail "notices check line ending in '$(printf '%q' "$tail")'" "'product-artifact-check.sh notices check' alone" justfile "$notices_anchor" "$notices_anchor$tail"
done
wiring_fail "notices check with two spaces inside" "'product-artifact-check.sh notices check' alone" justfile "$notices_anchor" $'    bash tools/dev/product-artifact-check.sh sync\n    bash tools/dev/product-artifact-check.sh notices  check'
wiring_fail "the notices subcommand without a mode" "'product-artifact-check.sh notices check' alone" justfile "$notices_anchor" $'    bash tools/dev/product-artifact-check.sh sync\n    bash tools/dev/product-artifact-check.sh notices'

# --- the third-party notices ---------------------------------------------------------
# The real files are the clean input: the committed notices must pass every rule, and each planted copy
# breaks exactly one of them.
notices_tree() { # notices_tree <name>: about.toml, deny.toml and the committed notices files of the repository
    local tree="$work/$1"
    mkdir -p "$tree/notices"
    cp "$root/about.toml" "$root/deny.toml" "$tree/"
    cp "$root"/notices/*.txt "$tree/notices/"
    printf '%s\n' "$tree"
}
# replace_all <tree> <file> <old> <new>: every occurrence, refuses a no-op.
replace_all() {
    python3 -I -c '
import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
if old not in text:
    sys.exit("selftest: anchor not found in %s: %s" % (path, old))
open(path, "w").write(text.replace(old, new))
' "$1/$2" "$3" "$4"
}

# The policy: about.toml equals deny.toml.
expect_pass "the real about.toml equals the real deny.toml" pac_notices_policy "$root/about.toml" "$root/deny.toml"
expect_fail "policy without arguments" "usage" pac_notices_policy
policy_case() { # policy_case <label> <description> <file> <old> <new> <fragment>: one drift in a copy of both files
    local tree
    tree=$(notices_tree "policy-$1")
    plant "$tree" "$3" "$4" "$5"
    expect_fail "$2" "$6" pac_notices_policy "$tree/about.toml" "$tree/deny.toml"
}
policy_case extra-licence "a licence only in about.toml accepted" about.toml $'    "AGPL-3.0-only",\n]' $'    "AGPL-3.0-only",\n    "GPL-2.0-only",\n]' "only in about.toml accepted: ['GPL-2.0-only']"
policy_case missing-licence "a licence missing from about.toml accepted" about.toml $'    "Unlicense",\n' '' "only in deny.toml allow: ['Unlicense']"
policy_case global-blessing "blessing made global in about.toml" about.toml $'accepted = [\n    "MIT",' $'accepted = [\n    "blessing",\n    "MIT",' "only in about.toml accepted: ['blessing']"
policy_case scoped-short "the sqlcipher-src licences cut down" about.toml 'accepted = ["blessing", "WTFPL"]' 'accepted = ["blessing"]' "only in deny.toml exception of sqlcipher-src: ['WTFPL']"
policy_case scoped-wide "a licence added to the sqlcipher-src table" about.toml 'accepted = ["blessing", "WTFPL"]' 'accepted = ["blessing", "WTFPL", "OpenSSL"]' "only in about.toml [sqlcipher-src]: ['OpenSSL']"
policy_case scoped-gone "the sqlcipher-src table removed" about.toml $'[sqlcipher-src]\naccepted = ["blessing", "WTFPL"]\n\n' '' "deny.toml excepts sqlcipher-src, about.toml has no [sqlcipher-src] accepted table"
policy_case scoped-extra "a table for a crate deny.toml does not except" about.toml $'[openssl-src.clarify]' $'[ring]\naccepted = ["ISC"]\n\n[openssl-src.clarify]' "about.toml accepts ['ISC'] for ring only, deny.toml has no exception for it"
policy_case deny-exception-gone "the deny.toml exception removed" deny.toml '    { crate = "sqlcipher-src", allow = ["blessing", "WTFPL"] },' '' "about.toml accepts ['blessing', 'WTFPL'] for sqlcipher-src only, deny.toml has no exception for it"
policy_case deny-new-licence "a licence added to deny.toml allow" deny.toml $'    "CDLA-Permissive-2.0",\n]' $'    "CDLA-Permissive-2.0",\n    "EPL-2.0",\n]' "only in deny.toml allow: ['EPL-2.0']"
policy_case deny-exception-widened "a licence added to the deny.toml exception" deny.toml 'allow = ["blessing", "WTFPL"]' 'allow = ["blessing", "WTFPL", "CC-BY-4.0"]' "only in deny.toml exception of sqlcipher-src: ['CC-BY-4.0']"
policy_case duplicate "a licence listed twice in about.toml" about.toml $'    "MIT",\n    "BSD-3-Clause",' $'    "MIT",\n    "MIT",\n    "BSD-3-Clause",' "about.toml accepted lists a licence twice"
policy_case empty "an empty accepted list" about.toml $'accepted = [\n    "MIT",' $'accepted = [\n]\nunused = [\n    "MIT",' "about.toml accepted is not a non-empty list of strings"
policy_case not-a-list "accepted as a string" about.toml $'accepted = [\n    "MIT",' $'accepted = "MIT"\nunused = [\n    "MIT",' "about.toml accepted is not a non-empty list of strings"
policy_case odd-exception "a deny.toml exception with another key" deny.toml '{ crate = "sqlcipher-src", allow = ["blessing", "WTFPL"] }' '{ crate = "sqlcipher-src", allow = ["blessing", "WTFPL"], reason = "x" }' "is not exactly { crate, allow }"
policy_case unparsable "an unparsable about.toml" about.toml 'targets = [' 'targets = (' "cannot read"
# The order of `accepted` is cargo-about's priority, never compared: this one must pass.
tree=$(notices_tree policy-order)
plant "$tree" about.toml $'    "MIT",\n    "BSD-3-Clause",' $'    "BSD-3-Clause",\n    "MIT",'
expect_pass "a swapped order of accepted" pac_notices_policy "$tree/about.toml" "$tree/deny.toml"
expect_fail "a missing about.toml" "cannot read" pac_notices_policy "$work/no-such-file.toml" "$root/deny.toml"

# The comparison with what cargo-about generates now: a clean copy passes, a changed line, a section for
# a crate added to Cargo.lock and a missing file each fail, naming the file.
expect_pass "committed notices equal themselves" pac_notices_compare "$root" "$root"
tree=$(notices_tree compare-changed-line)
plant "$tree" notices/pigeon-cli.txt $'Third-party notices\n\nThis file lists' $'Third-party notices\n\nThis file lisTs'
expect_fail "one changed line of the CLI file" "notices/pigeon-cli.txt is stale" pac_notices_compare "$tree" "$root"
named=$(pac_notices_compare "$tree" "$root" 2>&1 || true)
[[ $named != *"pigeon-node.txt"* ]] || fail "one changed line of the CLI file: the node file is named too"
tree=$(notices_tree compare-new-crate)
generated="$work/compare-new-crate-generated"
mkdir -p "$generated/notices"
cp "$root"/notices/*.txt "$generated/notices/"
printf '\n%s\nMIT License (MIT)\n\nUsed by:\n  - a-crate-added-to-cargo-lock 1.0.0\n' "$PAC_NOTICES_RULE" >>"$generated/notices/pigeon-node.txt"
expect_fail "a crate added to Cargo.lock, files not regenerated" "notices/pigeon-node.txt is stale" pac_notices_compare "$tree" "$generated"
tree=$(notices_tree compare-missing)
rm "$tree/notices/pigeon-node.txt"
expect_fail "a missing committed file" "notices/pigeon-node.txt is missing" pac_notices_compare "$tree" "$root"

# The required texts: a section must list the crate AND hold the text.
required_fail() { # required_fail <name> <label> <fragment> <file> <old> <new>: the text check on a copy with one text changed must fail
    local tree
    tree=$(notices_tree "required-$1")
    replace_all "$tree" "$4" "$5" "$6"
    expect_fail "$2" "$3" pac_notices_required "$tree"
}
expect_pass "the real notices hold the required texts" pac_notices_required "$root"
required_fail zetetic "the Zetetic text missing from the CLI file" "notices/pigeon-cli.txt has no section that lists sqlcipher-src and holds the required text 'ZETETIC LLC'" notices/pigeon-cli.txt 'ZETETIC LLC' 'Z3TETIC LLC'
required_fail crate-unlisted "the Zetetic text kept, sqlcipher-src not listed with it" "lists sqlcipher-src and holds the required text 'ZETETIC LLC'" notices/pigeon-cli.txt '  - sqlcipher-src ' '  - sqlcipher-srx '
required_fail openssl "the OpenSSL text missing from the CLI file" "lists openssl-src and holds the required text 'https://www.apache.org/licenses/'" notices/pigeon-cli.txt 'https://www.apache.org/licenses/' 'http://www.apache.org/licenses/'
required_fail aws-lc-node "the AWS-LC text missing from the node file" "notices/pigeon-node.txt has no section that lists aws-lc-sys" notices/pigeon-node.txt 'AWS Libcrypto (AWS-LC)' 'AWS Libcrypto'
required_fail macos "the macOS crates missing from the client file" "notices/pigeon-client.txt has no section that lists objc2-app-kit" notices/pigeon-client.txt '  - objc2-app-kit ' '  - objc2-app-kix '
tree=$(notices_tree required-file-gone)
rm "$tree/notices/pigeon-cli.txt"
expect_fail "a required text of a missing file" "notices/pigeon-cli.txt is missing" pac_notices_required "$tree"
# The section boundary: the crate in one section and the text in the next is not a hit.
two_sections="$work/two-sections.txt"
printf '%s\nMIT License (MIT)\n\nUsed by:\n  - sqlcipher-src 1.0.0\n\nsome text\n%s\nBSD 3-Clause (BSD-3-Clause)\n\nUsed by:\n  - another 1.0.0\n\nZETETIC LLC\n' "$PAC_NOTICES_RULE" "$PAC_NOTICES_RULE" >"$two_sections"
! pac_notices_section_has "$two_sections" sqlcipher-src 'ZETETIC LLC' || fail "the crate and the text in two sections count as a hit"
printf '%s\nBSD 3-Clause (BSD-3-Clause)\n\nUsed by:\n  - sqlcipher-src 1.0.0\n\nZETETIC LLC\n' "$PAC_NOTICES_RULE" >"$two_sections"
expect_pass "the crate and the text in one section" pac_notices_section_has "$two_sections" sqlcipher-src 'ZETETIC LLC'
printf '%s\nBSD 3-Clause (BSD-3-Clause)\n\nUsed by:\n  - sqlcipher-src-extra 1.0.0\n\nZETETIC LLC\n' "$PAC_NOTICES_RULE" >"$two_sections"
! pac_notices_section_has "$two_sections" sqlcipher-src 'ZETETIC LLC' || fail "a crate whose name only starts with the required one counts as a hit"

# `notices check` and `notices write` end to end with a stand-in `cargo about generate`, which fails
# unless it gets the flags that keep the run offline and locked, and prints the planted file.
stub="$work/stub-bin"
mkdir -p "$stub"
cat >"$stub/cargo" <<'STUB'
#!/usr/bin/env bash
# Stand-in for `cargo about generate`: prints the planted file of the package whose manifest it gets.
[[ ${1:-} == about && ${2:-} == generate ]] || { echo "stub cargo: unexpected command: $*" >&2; exit 2; }
shift 2
frozen=0 config="" manifest="" template="" targets=""
while [[ $# -gt 0 ]]; do
    case $1 in
        --frozen) frozen=1 ;;
        --config) config=$2; shift ;;
        --manifest-path) manifest=$2; shift ;;
        --target) targets+=" $2"; shift ;;
        *) template=$1 ;;
    esac
    shift
done
[[ $frozen -eq 1 && $config == about.toml && $template == about.hbs ]] || { echo "stub cargo: not run offline and locked with about.toml and about.hbs: $config $template frozen=$frozen" >&2; exit 2; }
package=$(basename "$(dirname "$manifest")")
[[ $package != client || $targets == " x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin x86_64-apple-darwin" ]] || { echo "stub cargo: the client without its four targets:$targets" >&2; exit 2; }
[[ ${STUB_FAIL_FOR:-} != "$package" ]] || { echo "stub cargo: planted failure for $package" >&2; exit 1; }
cat "$STUB_OUTPUT_DIR/$package.txt"
STUB
chmod +x "$stub/cargo"
mkdir -p "$work/stub-output"
for p in node cli client; do cp "$root/notices/pigeon-$p.txt" "$work/stub-output/$p.txt"; done
notices_cli() { # notices_cli <tree> <mode> [env...]: the script itself, with the stand-in cargo first on PATH
    local tree=$1 mode=$2
    shift 2
    env PATH="$stub:$PATH" STUB_OUTPUT_DIR="$work/stub-output" "$@" bash "$here/product-artifact-check.sh" notices "$mode" "$tree"
}
tree=$(notices_tree e2e-clean)
expect_pass "notices check on the committed files" notices_cli "$tree" check
tree=$(notices_tree e2e-stale)
plant "$tree" notices/pigeon-node.txt $'Third-party notices\n\nThis file lists' $'Third-party notices\n\nThis file lisTs'
expect_fail "notices check on a stale node file" "notices/pigeon-node.txt is stale" notices_cli "$tree" check
tree=$(notices_tree e2e-generator-fails)
expect_fail "notices check when cargo about fails" "cargo about generate failed for pigeon-cli" notices_cli "$tree" check STUB_FAIL_FOR=cli
tree=$(notices_tree e2e-policy)
plant "$tree" about.toml 'accepted = ["blessing", "WTFPL"]' 'accepted = ["blessing"]'
expect_fail "notices check with about.toml drifted from deny.toml" "only in deny.toml exception of sqlcipher-src" notices_cli "$tree" check
# The generator prints the same file as the committed one, so only the required text is missing.
tree=$(notices_tree e2e-required)
replace_all "$tree" notices/pigeon-cli.txt 'ZETETIC LLC' 'Z3TETIC LLC'
mkdir -p "$work/stub-output-no-zetetic"
cp "$work"/stub-output/*.txt "$work/stub-output-no-zetetic/"
cp "$tree/notices/pigeon-cli.txt" "$work/stub-output-no-zetetic/cli.txt"
expect_fail "notices check when the Zetetic text is missing" "notices/pigeon-cli.txt has no section that lists sqlcipher-src" notices_cli "$tree" check STUB_OUTPUT_DIR="$work/stub-output-no-zetetic"
expect_fail "notices without a mode" "usage: notices write|check" bash "$here/product-artifact-check.sh" notices
tree="$work/e2e-write"
mkdir -p "$tree"
expect_pass "notices write into a tree without the folder" notices_cli "$tree" write
for p in node cli client; do cmp -s "$tree/notices/pigeon-$p.txt" "$work/stub-output/$p.txt" || fail "notices write: the $p file differs from the generated one"; done
# A generator that fails for the second package replaces nothing.
tree=$(notices_tree e2e-write-fails)
printf 'old node file\n' >"$tree/notices/pigeon-node.txt"
expect_fail "notices write when cargo about fails for the CLI" "cargo about generate failed for pigeon-cli" notices_cli "$tree" write STUB_FAIL_FOR=cli
[[ $(cat "$tree/notices/pigeon-node.txt") == 'old node file' ]] || fail "notices write replaced the node file although the CLI file failed"

# --- the marker sync ---------------------------------------------------------------
sync_tree() { # sync_tree <name> <rust source of crypto> [platform source] [sdk source] [store source] [core source]: a tree to compare
    local tree="$work/$1"
    mkdir -p "$tree/crates/core/src" "$tree/crates/crypto/src" "$tree/crates/crypto-primitives/src" "$tree/crates/crypto-base/src" "$tree/crates/fsio/src" "$tree/crates/key-protection/src" "$tree/crates/keys/src" "$tree/crates/platform/src" "$tree/crates/sdk/src" "$tree/crates/secret-bus/src" "$tree/crates/sqlcipher/src" "$tree/crates/store/src"
    printf '%s\n' "$2" >"$tree/crates/crypto/src/lib.rs"
    printf '%s\n' "${3:-}" >"$tree/crates/platform/src/lib.rs"
    printf '%s\n' "${4:-}" >"$tree/crates/sdk/src/lib.rs"
    printf '%s\n' "${5:-}" >"$tree/crates/store/src/lib.rs"
    printf '%s\n' "${6:-}" >"$tree/crates/core/src/lib.rs"
    printf '%s\n' "$tree"
}
sync_fail() { # sync_fail <name> <label> <fragment> <crypto source> [platform source] [sdk source] [store source] [core source]: the sync check on this tree must fail
    expect_fail "$2" "$3" pac_sync_markers "$(sync_tree "sync-$1" "${@:4}")"
}
gated_fn='pub fn generate_with_registration_id() {}'
real_sync=$(sync_tree sync-real "#[cfg(feature = \"test-support\")]
$gated_fn")
expect_pass "a gated marked function" pac_sync_markers "$real_sync"
expect_pass "the real source" pac_sync_markers "$root"
# The real source gates the module `conflicting_signer`, `dual_sign_unpaired` and
# the `_for_test` accessors of the SDK, so `sync` on the real tree turns red without
# any of these markers.
sync_without() { # sync_without <marker> <args>: the comparison with <marker> left out of PAC_MARKERS
    local drop=$1 marker
    shift
    local -a kept=()
    for marker in "${PAC_MARKERS[@]}"; do
        [[ $marker == "$drop" ]] || kept+=("$marker")
    done
    local -a PAC_MARKERS=("${kept[@]}")
    pac_sync_markers "$@"
}
for dropped in conflicting_signer dual_sign_unpaired device_key_for_test mailbox_for_test create_mailbox_for_test rotate_mailbox_for_test registered_version_for_test mark_registered_for_test send_permit_for_test received_grants_for_test rows_for_test plant_row_for_a_test for_a_store_double test_files test_signer create_for_tests first_records_for_tests plant_bytes_for_a_test remove_row_for_a_test PlantedRow; do
    expect_fail "the real source without the marker $dropped" "'$dropped'" sync_without "$dropped" "$root"
done

new_item=$(sync_tree sync-new "#[cfg(feature = \"test-support\")]
pub fn brand_new_helper() {}")
expect_fail "a new gated function" "'brand_new_helper'" pac_sync_markers "$new_item"
sync_fail sdk-new "a new gated function of the sdk" "'another_sdk_accessor'" "$gated_fn" "" "#[cfg(feature = \"test-support\")]
pub fn another_sdk_accessor() {}"
sync_fail store-new "a new gated function of the store" "'another_store_hook'" "$gated_fn" "" "" "#[cfg(feature = \"test-support\")]
pub fn another_store_hook() {}"
sync_fail core-new "a new gated function of the core" "'another_core_hook'" "$gated_fn" "" "" "" "#[cfg(feature = \"test-support\")]
pub fn another_core_hook() {}"
sync_fail doc "gate, docs, attributes, then the item" "'another_new_one'" "#[cfg(feature = \"test-support\")]
/// Docs between the gate and the item.
#[must_use]
#[allow(
    clippy::x,
    reason = \"a multi-line attribute\"
)]
pub const fn another_new_one() {}"
sync_fail line "item on the line of the gate" "'SameLine'" '#[cfg(feature = "test-support")] pub struct SameLine;'
sync_fail any "any(test, feature)" "'Hidden'" '#[cfg(any(test, feature = "test-support"))]
impl Hidden {}'
sync_fail impl "impl Trait for Type names the type" "'Hidden2'" '#[cfg(all(unix, feature = "test-support"))]
impl Clock for Hidden2 {}'
sync_fail nospace "feature written without spaces" "'nospace'" '#[cfg(feature="test-support")]
fn nospace() {}'

# A gated statement is read only in one shape, the one-line call of a hook of a closed list of
# modules (`work_count`, `argon2_group`, `kdf_timing`); it counts as its marked module.
hook_source() { # hook_source <cfg> <module> <gated statement line>: a crypto source with the module and one gated statement
    printf '%s\n' "#[cfg($1)]
pub mod $2;
fn host() -> bool {
    #[cfg($1)]
    $3
    true
}"
}
feature='feature = "test-support"'
work_calls=$(sync_tree sync-work-calls "$(hook_source "$feature" work_count 'crate::work_count::record_classical_signature_check();')
fn hash(key: &[u8]) {
    #[cfg(feature = \"test-support\")]
    crate::work_count::record_hashed_bytes(PREFIX.len() + key.len());
    #[cfg(feature = \"test-support\")] crate::work_count::record_canonical_key_check();
}")
expect_pass "one-line work_count calls" pac_sync_markers "$work_calls"
calls_only=$(sync_tree sync-work-calls-only "#[cfg(feature = \"test-support\")]
$gated_fn
fn verify() {
    #[cfg(feature = \"test-support\")]
    crate::work_count::record_canonical_key_check();
}")
expect_pass "a work_count call with the marker" pac_sync_markers "$calls_only"
expect_fail "a work_count call counts as the work_count marker" "'work_count'" sync_without work_count "$calls_only"
holder_call=$(sync_tree sync-holder-call "$(hook_source "any(test, $feature)" argon2_group 'crate::argon2_group::refuse_outside_group();')
fn other() {
    #[cfg(feature = \"test-support\")] crate::argon2_group::refuse_outside_group();
}")
expect_pass "a no-argument argon2_group call with the marker" pac_sync_markers "$holder_call"
expect_fail "an argon2_group call counts as the argon2_group marker" "'argon2_group'" sync_without argon2_group "$holder_call"
timing_call=$(sync_tree sync-timing-call "$(hook_source "$feature" kdf_timing 'crate::kdf_timing::record_unlock_elapsed(elapsed);')
fn other() {
    #[cfg(feature = \"test-support\")] crate::kdf_timing::record_unlock_elapsed(elapsed);
}")
expect_pass "a kdf_timing call with the marker" pac_sync_markers "$timing_call"
expect_fail "a kdf_timing call counts as the kdf_timing marker" "'kdf_timing'" sync_without kdf_timing "$timing_call"
plant_source() { # plant_source <statement>: the gated overwrite of the fresh R and its host
    printf '%s\n' "#[cfg(feature = \"test-support\")]
fn plant_r() {}
fn host() {
    #[cfg(feature = \"test-support\")]
    $1
}"
}
plant_call=$(sync_tree sync-plant-call "$(plant_source 'crate::random::hedge::plant_r(r);')")
expect_pass "the plant_r call with the marker" pac_sync_markers "$plant_call"
expect_fail "the plant_r call counts as the plant_r marker" "'plant_r'" sync_without plant_r "$plant_call"
expect_fail "the plant_r call with another argument" "cannot read the gated item" pac_sync_markers "$(sync_tree sync-plant-arg "$(plant_source 'crate::random::hedge::plant_r(other);')")"

# refuse_calls <cfg> <module> <hook> <arguments> [noargs]: each shape of the statement that is not the plain call is refused.
refuse_calls() {
    local cfg=$1 m=$2 hook=$3 call="$3($4)" row tree
    local -a rows=(
        "closure argument|crate::$m::$hook((|| 3)());" "string argument|crate::$m::$hook(\"x\");"
        "call in the argument|crate::$m::$hook(helper(3));" "multi-line call|crate::$m::$hook("
        "another module|crate::other_module::$call;" "lookalike module|crate::${m}s::$call;" "module suffix|crate::${m}_extra::$call;"
        "no crate prefix|$m::$call;" "nested module|crate::$m::inner::$call;" "spaced path|crate :: $m :: $call;"
        "let binding|let _ = crate::$m::$call;" "two statements|crate::$m::$call; leak();" "block|{ crate::$m::$call; }"
        "macro|crate::$m::record!(3);" "turbofish|crate::$m::$hook::<u8>($4);"
        "no semicolon|crate::$m::$call" "trailing comment|crate::$m::$call; // counted"
    )
    if [[ -n ${5:-} ]]; then rows+=("an argument|crate::$m::$hook(3);" "a name argument|crate::$m::$hook(key);"); fi
    for row in "${rows[@]}"; do
        tree=$(sync_tree "sync-$m-${row%%|*}" "$(hook_source "$cfg" "$m" "${row#*|}")")
        expect_fail "gated statement of $m: ${row%%|*}" "cannot read the gated item" pac_sync_markers "$tree"
    done
}
refuse_calls "$feature" work_count record_canonical_key_check ''
refuse_calls "any(test, $feature)" argon2_group refuse_outside_group '' noargs
refuse_calls "$feature" kdf_timing record_unlock_elapsed elapsed

# Gates that do not need the feature are not items of it; comments are not gates.
not_gated=$(sync_tree sync-plain "#[cfg(feature = \"test-support\")]
$gated_fn
#[cfg(any(unix, feature = \"test-support\"))]
const OWNER_ONLY_MODE: u32 = 0o600;
// #[cfg(feature = \"test-support\")]
fn commented_out() {}
/// #[cfg(feature = \"test-support\")]
fn documented() {}
#[cfg(test)]
fn test_only() {}")
expect_pass "any(unix, feature), comments and cfg(test) are not gated items" pac_sync_markers "$not_gated"

# What the scanner cannot judge fails loudly.
sync_fail macro "gated macro" "cannot read the gated item" '#[cfg(feature = "test-support")]
macro_rules! m { () => {} }'
sync_fail inner "inner cfg attribute" "inner cfg attribute" '#![cfg(feature = "test-support")]'
sync_fail not "not(feature)" "cannot judge the cfg expression" '#[cfg(not(feature = "test-support"))]
fn negated() {}'
sync_fail nested "feature nested inside all" "cannot judge the cfg expression" '#[cfg(all(unix, any(test, feature = "test-support")))]
fn nested() {}'
sync_fail cfg-attr "cfg_attr" "cfg_attr" '#[cfg_attr(feature = "test-support", derive(Debug))]
struct S;'
sync_fail trailing "gate at the end of the file" "last line" "$gated_fn
#[cfg(feature = \"test-support\")]"
sync_fail nothing "no gated item at all" "reads nothing" 'pub fn nothing_gated() {}'
expect_fail "missing source directory" "does not exist" pac_sync_markers "$work/no-such-tree"

# Another crate defining the feature, and an exclusion without a reason.
other_crate=$(sync_tree sync-other "#[cfg(feature = \"test-support\")]
$gated_fn")
mkdir -p "$other_crate/crates/net"
printf '[features]\ntest-support = []\n' >"$other_crate/crates/net/Cargo.toml"
expect_fail "a third crate defines the feature" "crates/net defines the feature" pac_sync_markers "$other_crate"
(
    PAC_SYNC_EXCLUDED=("no_reason:")
    expect_fail "exclusion without a reason" "has no reason" pac_sync_markers "$real_sync"
    exit "$failures"
) || failures=$?
(
    PAC_SYNC_EXCLUDED=("brand_new_helper:a reviewed test-only constant")
    expect_pass "an excluded item with a reason" pac_sync_markers "$new_item"
    exit "$failures"
) || failures=$?

# --- the clippy-driver build: real cargo builds of fixture crates in the work folder -----------
unset RUSTC_WRAPPER
# guard_of <main.rs>: the release guard of a binary (its attribute and the compile_error! line after it).
guard_of() {
    local text
    text=$(grep -x -F -A1 '#[cfg(all(not(clippy), not(debug_assertions)))]' "$1") || text=
    [[ $text == *$'\ncompile_error!('* ]] || { echo "no release guard in $1" >&2; return 1; }
    printf '%s\n' "$text"
}
# has_marker <binary>: the symbol of the cfg(not(clippy)) code is in the file (no pipe: `grep -q` would end `nm` early).
has_marker() { nm -C "$1" >"$work/nm" && grep -q leaked_marker "$work/nm"; }
# fixture <name> <main.rs> [clippy.toml]: a one-package workspace, its lock file made offline.
fixture() {
    local dir="$work/fx-$1"
    mkdir -p "$dir/src"
    printf '[package]\nname = "pacfix"\nversion = "0.0.0"\nedition = "2024"\n[workspace]\n[dependencies]\nmacrodep = { path = "../fx-macrodep" }\n' >"$dir/Cargo.toml"
    printf '%b\n' "$2" >"$dir/src/main.rs"
    [[ -z ${3:-} ]] || printf '%b\n' "$3" >"$dir/clippy.toml"
    (cd "$dir" && CARGO_TARGET_DIR="$dir/target" cargo generate-lockfile --offline) >"$work/out" 2>&1 || fail "fixture $1: no lock file: $(cat "$work/out")"
    printf '%s\n' "$dir"
}
# in_fixture <dir> <command...>: the command inside the fixture, with a target folder of its own.
in_fixture() { local dir=$1; shift; (cd "$dir" && PAC_REQUIRED=pacfix CARGO_TARGET_DIR="$dir/target" "$@"); }
mkdir -p "$work/fx-macrodep/src"
printf '[package]\nname = "macrodep"\nversion = "0.0.0"\nedition = "2024"\n' >"$work/fx-macrodep/Cargo.toml"
cat >"$work/fx-macrodep/src/lib.rs" <<'RUST'
/// Emits code that exists only when the program is not built by clippy-driver.
#[macro_export]
macro_rules! split { () => {
    #[cfg(not(clippy))] #[inline(never)] pub fn leaked_marker() { let _ = std::fs::write("x", "y"); }
    #[cfg(not(clippy))] pub fn run() { leaked_marker() }
    #[cfg(clippy)] pub fn run() {}
}; }
RUST
guard=$(guard_of "$root/apps/client/src/main.rs") || guard=
for main in crates/node crates/cli; do
    [[ -n $guard && $guard == "$(guard_of "$root/$main/src/main.rs" || true)" ]] || fail "$main/src/main.rs and apps/client/src/main.rs do not carry the same release guard"
done
expect_fail "a file without the release guard" "no release guard" guard_of "$work/fx-macrodep/src/lib.rs"

# A plain release build of a binary with the guard (the client's text) is red; wrapped, and plain in debug, it is green.
dir=$(fixture guard "$guard\nfn main() {}")
expect_fail "plain release build hits the guard" "release build without clippy-driver" in_fixture "$dir" cargo build --release --offline --locked
expect_fail "plain release test build hits the guard" "tools/dev/product-artifact-check.sh" in_fixture "$dir" cargo test --release --offline --locked
expect_pass "release test build through wrap" in_fixture "$dir" pac_wrap cargo test --release --offline --locked
expect_fail "wrap without a command" "usage: wrap" pac_wrap
expect_pass "plain debug build needs no wrapper" in_fixture "$dir" cargo build --offline --locked
expect_pass "release build through the checker" in_fixture "$dir" pac_run_build --offline --release
# The Dockerfiles run `build ... && install`: a red plain build installs nothing and leaves the old binary.
expect_fail "plain release build under &&" "release build without clippy-driver" in_fixture "$dir" bash -c 'cargo build --release --offline --locked && touch installed'
[[ ! -e $dir/installed && -x $dir/target/release/pacfix ]] || fail "a red build installed a file or removed the old binary"

# A warn-level clippy lint is green with the wrapper alone and red through the checker (CLIPPY_ARGS=-Dwarnings).
dir=$(fixture flag 'fn lint() -> u8 { return 1; }\nfn main() { let _ = lint(); }')
expect_pass "warn lint, wrapper without the flag" in_fixture "$dir" env RUSTC_WORKSPACE_WRAPPER=clippy-driver cargo build --offline --locked
expect_fail "warn lint, build through the checker" "needless_return" in_fixture "$dir" pac_run_build --offline

# A banned call under cfg(not(debug_assertions)) is red in the release build through the checker only.
dir=$(fixture release-only "$guard"'\n#[cfg(not(debug_assertions))]\nfn banned() { let _ = std::fs::write("x", "y"); }\nfn main() {\n    #[cfg(not(debug_assertions))]\n    banned();\n}' \
    'disallowed-methods = ["std::fs::write"]')
expect_fail "release-only banned call, release build" "disallowed" in_fixture "$dir" pac_run_build --offline --release
expect_fail "release-only banned call, release test build through wrap" "disallowed" in_fixture "$dir" pac_wrap cargo test --release --offline --locked
expect_pass "release-only banned call, debug build" in_fixture "$dir" pac_run_build --offline

# Code that a dependency macro gates on cfg(not(clippy)) is in a plain build (nm sees it) and not in the build through the checker.
dir=$(fixture split 'macrodep::split!();\nfn main() { run(); }')
expect_pass "split fixture, plain build" in_fixture "$dir" env CARGO_TARGET_DIR="$dir/plain" cargo build --offline --locked
has_marker "$dir/plain/debug/pacfix" || fail "split fixture: nm does not see the marker in the plain build"
expect_pass "split fixture, build through the checker" in_fixture "$dir" pac_run_build --offline
[[ -x $dir/target/debug/pacfix ]] || fail "split fixture: the build through the checker made no binary"
! has_marker "$dir/target/debug/pacfix" || fail "split fixture: the cfg(not(clippy)) code is in the build through the checker"

if [[ $failures -ne 0 ]]; then
    echo "product-artifact-check selftest: $failures case(s) FAILED" >&2
    exit 1
fi
completed=1
echo "product-artifact-check selftest: all cases passed"
