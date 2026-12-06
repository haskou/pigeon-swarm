#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/product-artifact-check.sh.
# Run: bash tools/dev/product-artifact-check-selftest.sh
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

# --- the feature rule, on a cargo JSON stream ----------------------------------
clean=$(stream clean "$(artifact_line crypto '["default"]' '[]')")
expect_pass "clean stream" pac_check_stream "$clean" "${required[@]}"

# The feature sits in first, middle and last position of the array.
for features in '["test-support"]' '["a","test-support"]' '["test-support","b"]' '["a","test-support","b"]'; do
    planted=$(stream feature "$(artifact_line crypto "$features" '[]')")
    expect_fail "feature $features" "test-support" pac_check_stream "$planted" "${required[@]}"
done

# A look-alike feature name is not the feature.
lookalike=$(stream lookalike "$(artifact_line crypto '["test-support-extra","fast-test-support"]' '[]')")
expect_pass "look-alike feature names" pac_check_stream "$lookalike" "${required[@]}"

# --- malformed cargo output must fail, never pass ---------------------------------
printf '' >"$work/empty.json"
expect_fail "empty stream" "no compiler-artifact" pac_check_stream "$work/empty.json" pigeon-crypto
expect_fail "missing file" "cannot read" pac_check_stream "$work/absent.json" pigeon-crypto
only_crypto="$work/only-crypto.json"
artifact_line crypto '[]' '[]' >"$only_crypto"
expect_fail "required package absent" "pigeon-platform" pac_check_stream "$only_crypto" pigeon-crypto pigeon-platform
expect_fail "no required package given" "usage" pac_check_stream "$clean"
malformed="$work/malformed.json"
{
    artifact_line crypto '[]' '[]'
    echo 'warning: unused variable'
    artifact_line platform '[]' '[]'
} >"$malformed"
expect_fail "non-JSON line" "not a JSON object" pac_check_stream "$malformed" "${required[@]}"

no_features=$(stream no-features \
    '{"reason":"compiler-artifact","package_id":"path+file:///build/crates/crypto#pigeon-crypto@0.1.0","filenames":[],"executable":null}')
expect_fail "line without a features key" "no readable features array" pac_check_stream "$no_features" "${required[@]}"

odd_features=$(stream odd-features \
    '{"reason":"compiler-artifact","package_id":"path+file:///build/crates/crypto#pigeon-crypto@0.1.0","features":"test-support","filenames":[]}')
expect_fail "features is not an array" "no readable features array" pac_check_stream "$odd_features" "${required[@]}"

object_features=$(stream object-features \
    '{"reason":"compiler-artifact","package_id":"path+file:///build/crates/crypto#pigeon-crypto@0.1.0","features":[1,2],"filenames":[]}')
expect_fail "features holds a non-string" "not a list of strings" pac_check_stream "$object_features" "${required[@]}"

no_id=$(stream no-id '{"reason":"compiler-artifact","features":["test-support"],"filenames":[]}')
expect_fail "line without a package_id" "no package_id" pac_check_stream "$no_id" "${required[@]}"

spaced=$(stream spaced \
    '{ "reason": "compiler-artifact", "package_id": "path+file:///build/crates/crypto#pigeon-crypto@0.1.0", "features": [ "a", "test-support" ], "filenames": [], "executable": null }')
expect_fail "non-compact JSON with the feature" "test-support" pac_check_stream "$spaced" "${required[@]}"

spaced_clean=$(stream spaced-clean \
    '{ "reason": "compiler-artifact", "package_id": "path+file:///build/crates/crypto#pigeon-crypto@0.1.0", "features": [ "a" ], "filenames": [], "executable": null }')
expect_pass "non-compact JSON without the feature" pac_check_stream "$spaced_clean" "${required[@]}"

new_scheme=$(stream new-scheme \
    '{"reason":"compiler-artifact","package_id":"workspace-member:pigeon-crypto@0.1.0","features":["test-support"],"filenames":[],"executable":null}')
expect_fail "unknown package_id format with the feature" "unrecognised package_id" pac_check_stream "$new_scheme" "${required[@]}"

# A required package under a format the checker cannot classify is not counted as
# built, whatever its features say.
only_unknown="$work/only-unknown.json"
{
    artifact_line platform '[]' '[]'
    printf '%s\n' '{"reason":"compiler-artifact","package_id":"future+scheme:///x#pigeon-crypto@0.1.0","features":[],"filenames":[],"executable":null}'
} >"$only_unknown"
expect_fail "required package under an unknown format" "unrecognised package_id" pac_check_stream "$only_unknown" "${required[@]}"

old_format=$(stream old-format \
    '{"reason":"compiler-artifact","package_id":"pigeon-crypto 0.1.0 (path+file:///build/crates/crypto)","features":["test-support"],"filenames":[],"executable":null}')
expect_fail "pre-1.77 package id with the feature" "test-support" pac_check_stream "$old_format" "${required[@]}"
old_clean=$(stream old-clean \
    '{"reason":"compiler-artifact","package_id":"pigeon-crypto 0.1.0 (path+file:///build/crates/crypto)","features":[],"filenames":[],"executable":null}')
expect_pass "pre-1.77 package id without it" pac_check_stream "$old_clean" "${required[@]}"

# --- the marker scan on the built files ------------------------------------------
object="$work/libpigeon_crypto-clean.rlib"
printf 'rlib bytes without any test only name\n' >"$object"
with_files=$(stream with-files "$(artifact_line crypto '[]' "[\"$object\"]")")
expect_pass "clean object" pac_check_stream "$with_files" "${required[@]}"

# The markers this self-test requires, written out here so that dropping one from
# PAC_MARKERS fails (a loop over the list alone would shrink with the list).
for expected in violate_a_port_guard attach_and_detach generate_with_registration_id permission_bits permission_bits_of widen_permission_bits at_unix_secs FixedClock ManualClock ManualMonotonicClock work_count kdf_timing argon2_group generate_for_tests for_tests permits_out_for_tests queued_for_tests conflicting_signer conflicting_identity_doc_for_tests conflicting_device_list_for_tests dual_sign_unpaired device_key_for_test intro_signer_for_test mailbox_for_test create_mailbox_for_test rotate_mailbox_for_test registered_version_for_test mark_registered_for_test send_permit_for_test received_grants_for_test rows_for_test; do
    if ! pac_in_list "$expected" "${PAC_MARKERS[@]}"; then
        fail "PAC_MARKERS lost '$expected'"
    fi
done

# EVERY marker is planted, in the mangled form of legacy and v0 symbols.
for marker in "${PAC_MARKERS[@]}"; do
    for shape in "_ZN14pigeon_crypto4x${#marker}${marker}17h0123E" "RNvCs1_14pigeon_crypto${#marker}${marker}"; do
        tainted="$work/libpigeon_crypto-tainted.rlib"
        printf 'bytes %s more\n' "$shape" >"$tainted"
        planted=$(stream marker "$(artifact_line crypto '[]' "[\"$tainted\"]")")
        expect_fail "marker $marker ($shape)" "'$marker'" pac_check_stream "$planted" "${required[@]}"
    done
done

# The test-only signers of a conflicting record, each by its
# mangled name written out here (not derived from the list), in a legacy symbol
# under `identity_records`: an artifact that carries one fails.
for shape in 34conflicting_identity_doc_for_tests 33conflicting_device_list_for_tests 18dual_sign_unpaired 18conflicting_signer; do
    tainted="$work/libpigeon_crypto-signer.rlib"
    printf 'bytes _ZN14pigeon_crypto16identity_records%s17h0123E more\n' "$shape" >"$tainted"
    planted=$(stream signer "$(artifact_line crypto '[]' "[\"$tainted\"]")")
    expect_fail "conflicting signer symbol $shape" "'${shape#[0-9][0-9]}'" pac_check_stream "$planted" "${required[@]}"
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
metadata_stream=$(stream metadata "$(artifact_line crypto '[]' '[]')" "$(artifact_line platform '[]' "[\"$metadata\"]")")
expect_pass "plain names in the metadata of a clean build" pac_check_stream "$metadata_stream" "${required[@]}"

# A listed file that is not there must not pass as clean.
vanished=$(stream vanished "$(artifact_line crypto '[]' "[\"$work/not-built.rlib\"]")")
expect_fail "listed file is absent" "not-built.rlib" pac_check_stream "$vanished" "${required[@]}"

# The marker only inside a path is not a hit: only file contents are scanned.
decoy="$work/dir-29generate_with_registration_id"
mkdir "$decoy"
printf 'harmless\n' >"$decoy/libpigeon_crypto-x.rlib"
decoy_stream=$(stream decoy "$(artifact_line crypto '[]' "[\"$decoy/libpigeon_crypto-x.rlib\"]")")
expect_pass "marker in a path only" pac_check_stream "$decoy_stream" "${required[@]}"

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

tree=$(copy_wiring_tree wiring-stage)
plant "$tree" justfile ' test product wasm' ' test wasm'
expect_fail "product missing from ci_stages" "ci_stages" pac_check_wiring "$tree"

for subcommand in build scan sync; do
    tree=$(copy_wiring_tree "wiring-recipe-$subcommand")
    plant "$tree" justfile "    bash tools/dev/product-artifact-check.sh $subcommand" "    bash tools/dev/product-artifact-check.sh nothing-$subcommand"
    expect_fail "recipe body without $subcommand" "'product-artifact-check.sh $subcommand'" pac_check_wiring "$tree"
done

# The member-by-member check must stay in the recipe, alone on its line and without arguments.
anchor="    bash tools/dev/product-member-check.sh"
tree=$(copy_wiring_tree wiring-member-check)
plant "$tree" justfile "$anchor" "    bash tools/dev/nothing-product-member-check.sh"
expect_fail "recipe body without product-member-check" "'product-member-check.sh' alone" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-member-tail)
plant "$tree" justfile "$anchor" "${anchor} || true"
expect_fail "product-member-check followed by '|| true'" "'product-member-check.sh' alone" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-member-comment)
plant "$tree" justfile "$anchor" "    # bash tools/dev/product-member-check.sh"
expect_fail "product-member-check only in a comment" "'product-member-check.sh' alone" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-member-args)
plant "$tree" justfile "    bash tools/dev/product-member-check.sh" "    bash tools/dev/product-member-check.sh pigeon-node"
expect_fail "member check limited to one member by an argument" "'product-member-check.sh' alone" pac_check_wiring "$tree"

# The checker only in a comment of the recipe body, or in another recipe, does not count.
tree=$(copy_wiring_tree wiring-recipe-comment)
plant "$tree" justfile '    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli' '    # bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli'
expect_fail "build only in a comment of the recipe" "'product-artifact-check.sh build'" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-recipe-elsewhere)
plant "$tree" justfile '    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli' '    true'
printf '\nother:\n    bash tools/dev/product-artifact-check.sh build -p pigeon-node\n' >>"$tree/justfile"
expect_fail "build in another recipe" "'product-artifact-check.sh build'" pac_check_wiring "$tree"

# The full escape: a Dockerfile builds with `cargo b --all-targets` and
# names the checker only in a comment.
tree=$(copy_wiring_tree wiring-node-exploit)
plant "$tree" Dockerfile 'bash tools/dev/product-artifact-check.sh build --release -p pigeon-node' $'# bash tools/dev/product-artifact-check.sh build --release -p pigeon-node\n    cargo b --release --all-targets -p pigeon-node'
expect_fail "node Dockerfile: cargo b and the checker in a comment" "cargo command outside the checker" pac_check_wiring "$tree"
expect_fail "the same Dockerfile fails the scan" "--all-targets" pac_scan_recipes "$tree/Dockerfile"

tree=$(copy_wiring_tree wiring-node-skips)
plant "$tree" Dockerfile 'bash tools/dev/product-artifact-check.sh build --release -p pigeon-node' 'cargo build --locked --release -p pigeon-node'
expect_fail "node Dockerfile skips the checker" "cargo command outside the checker" pac_check_wiring "$tree"

tree=$(copy_wiring_tree wiring-cargo-test)
plant "$tree" Dockerfile 'WORKDIR /data' $'WORKDIR /data\nRUN cargo test --no-run'
expect_fail "extra cargo test --no-run line" "cargo command outside the checker" pac_check_wiring "$tree"

tree=$(copy_wiring_tree wiring-cargo-global)
plant "$tree" e2e/cli/Dockerfile 'bash tools/dev/product-artifact-check.sh build --release -p pigeon-cli' $'bash tools/dev/product-artifact-check.sh build --release -p pigeon-cli \\\n && cargo +stable build --all-features'
expect_fail "cargo with a toolchain after the checker" "cargo command outside the checker" pac_check_wiring "$tree"

# Review 2, bypass A: a build step in a shape that the cargo-word rule cannot read.
# Each shape is planted after the last instruction of the node Dockerfile's builder
# stage (`WORKDIR /data` is in the runtime stage; the planted line still counts).
plant_run() { # plant_run <name> <line> <expected message> <description>
    tree=$(copy_wiring_tree "wiring-a-$1")
    plant "$tree" Dockerfile 'WORKDIR /data' "WORKDIR /data"$'\n'"$2"
    expect_fail "$4" "$3" pac_check_wiring "$tree"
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
    tree=$(copy_wiring_tree "wiring-b-docker")
    plant "$tree" Dockerfile "$checker_node" "$checker_node$tail"
    expect_fail "Dockerfile checker line followed by '$tail'" "checker line that is not" pac_check_wiring "$tree"
done
checker_build='    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli'
for tail in ' || true' '; true' $' $EXTRA' ' && true || true' ' | cat'; do
    tree=$(copy_wiring_tree "wiring-b-just")
    plant "$tree" justfile "$checker_build" "$checker_build$tail"
    expect_fail "justfile build line followed by '$tail'" "'product-artifact-check.sh build' alone" pac_check_wiring "$tree"
done
for subcommand in scan sync; do
    tree=$(copy_wiring_tree "wiring-b-just-$subcommand")
    plant "$tree" justfile "    bash tools/dev/product-artifact-check.sh $subcommand" "    bash tools/dev/product-artifact-check.sh $subcommand || true"
    expect_fail "justfile $subcommand line followed by '|| true'" "'product-artifact-check.sh $subcommand' alone" pac_check_wiring "$tree"
done
tree=$(copy_wiring_tree wiring-b-docker-install-tail)
plant "$tree" Dockerfile 'target/release/pigeon-node /out/pigeon-node' 'target/release/pigeon-node /out/pigeon-node || true'
expect_fail "Dockerfile install followed by '|| true'" "checker line that is not" pac_check_wiring "$tree"
# A recipe line before the checker that cancels it, or a continuation that hides the tail.
tree=$(copy_wiring_tree wiring-b-just-true)
plant "$tree" justfile "$checker_build" $'    true\n'"$checker_build"
expect_fail "justfile product body with a foreign line" "not a checker call" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-b-just-continuation)
plant "$tree" justfile "$checker_build" "$checker_build \\"$'\n    || true'
expect_fail "justfile build line continued into '|| true'" "not a checker call" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-b-just-prefix)
plant "$tree" justfile "$checker_build" "    -bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli"
expect_fail "justfile build line with the ignore-error prefix" "'product-artifact-check.sh build' alone" pac_check_wiring "$tree"

# The checker phrase on a line that is not a RUN does not count.
tree=$(copy_wiring_tree wiring-not-run)
plant "$tree" Dockerfile 'RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pigeon-node-registry' $'ENV BUILD_STEP="bash tools/dev/product-artifact-check.sh build --release -p pigeon-node"\nRUN --mount=type=cache,target=/usr/local/cargo/registry,id=pigeon-node-registry'
continuation=$'\\'
plant "$tree" Dockerfile "bash tools/dev/product-artifact-check.sh build --release -p pigeon-node $continuation" "true $continuation"
expect_fail "checker phrase only in an ENV" "no RUN that builds" pac_check_wiring "$tree"

tree=$(copy_wiring_tree wiring-cli-copy)
plant "$tree" e2e/cli/Dockerfile 'COPY tools/dev/product-artifact-check.sh ' 'COPY tools/dev/other.sh '
expect_fail "cli Dockerfile does not copy the checker" "does not copy" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-ignore)
plant "$tree" .dockerignore '!tools/dev/product-artifact-check.sh' '!tools/dev/other.sh'
expect_fail ".dockerignore hides the checker" ".dockerignore" pac_check_wiring "$tree"

# The notices check: `notices check` stays in the recipe body, alone on its line, and nothing
# else of `notices` runs there (a `notices write` before it would make the comparison always green).
notices_line='    bash tools/dev/product-artifact-check.sh notices check'
notices_anchor=$'    bash tools/dev/product-artifact-check.sh sync\n'"$notices_line"
sync_line='    bash tools/dev/product-artifact-check.sh sync'
tree=$(copy_wiring_tree wiring-notices-absent)
plant "$tree" justfile "$notices_anchor" "$sync_line"
expect_fail "recipe body without notices check" "'product-artifact-check.sh notices check' alone" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-notices-comment)
plant "$tree" justfile "$notices_anchor" "$sync_line"$'\n    # bash tools/dev/product-artifact-check.sh notices check'
expect_fail "notices check only in a comment of the recipe" "'product-artifact-check.sh notices check' alone" pac_check_wiring "$tree"
for tail in ' || true' '; true' ' /tmp/elsewhere' ' write'; do
    tree=$(copy_wiring_tree wiring-notices-tail)
    plant "$tree" justfile "$notices_anchor" "$notices_anchor$tail"
    expect_fail "notices check followed by '$tail'" "'product-artifact-check.sh notices check' alone" pac_check_wiring "$tree"
done
tree=$(copy_wiring_tree wiring-notices-write)
plant "$tree" justfile "$notices_anchor" "$sync_line"$'\n    bash tools/dev/product-artifact-check.sh notices write\n'"$notices_line"
expect_fail "notices write before notices check" "more than one 'product-artifact-check.sh notices' line" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-notices-twice)
plant "$tree" justfile "$notices_anchor" "$notices_anchor"$'\n'"$notices_line"
expect_fail "notices check twice" "more than one 'product-artifact-check.sh notices' line" pac_check_wiring "$tree"

# The attacker class of a text check (a comment, odd whitespace, a second flag, an empty form): each form
# of the line is red, never a pass.
for tail in $'\r' $'\v' ' --frozen' '  ' ; do
    tree=$(copy_wiring_tree wiring-notices-form)
    plant "$tree" justfile "$notices_anchor" "$notices_anchor$tail"
    expect_fail "notices check line ending in '$(printf '%q' "$tail")'" "'product-artifact-check.sh notices check' alone" pac_check_wiring "$tree"
done
tree=$(copy_wiring_tree wiring-notices-double-space)
plant "$tree" justfile "$notices_anchor" $'    bash tools/dev/product-artifact-check.sh sync\n    bash tools/dev/product-artifact-check.sh notices  check'
expect_fail "notices check with two spaces inside" "'product-artifact-check.sh notices check' alone" pac_check_wiring "$tree"
tree=$(copy_wiring_tree wiring-notices-empty-form)
plant "$tree" justfile "$notices_anchor" $'    bash tools/dev/product-artifact-check.sh sync\n    bash tools/dev/product-artifact-check.sh notices'
expect_fail "the notices subcommand without a mode" "'product-artifact-check.sh notices check' alone" pac_check_wiring "$tree"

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
if [[ $named == *"pigeon-node.txt"* ]]; then
    fail "one changed line of the CLI file: the node file is named too"
fi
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
expect_pass "the real notices hold the required texts" pac_notices_required "$root"
tree=$(notices_tree required-zetetic)
replace_all "$tree" notices/pigeon-cli.txt 'ZETETIC LLC' 'Z3TETIC LLC'
expect_fail "the Zetetic text missing from the CLI file" "notices/pigeon-cli.txt has no section that lists sqlcipher-src and holds the required text 'ZETETIC LLC'" pac_notices_required "$tree"
tree=$(notices_tree required-crate-unlisted)
replace_all "$tree" notices/pigeon-cli.txt '  - sqlcipher-src ' '  - sqlcipher-srx '
expect_fail "the Zetetic text kept, sqlcipher-src not listed with it" "lists sqlcipher-src and holds the required text 'ZETETIC LLC'" pac_notices_required "$tree"
tree=$(notices_tree required-openssl)
replace_all "$tree" notices/pigeon-cli.txt 'https://www.apache.org/licenses/' 'http://www.apache.org/licenses/'
expect_fail "the OpenSSL text missing from the CLI file" "lists openssl-src and holds the required text 'https://www.apache.org/licenses/'" pac_notices_required "$tree"
tree=$(notices_tree required-aws-lc-node)
replace_all "$tree" notices/pigeon-node.txt 'AWS Libcrypto (AWS-LC)' 'AWS Libcrypto'
expect_fail "the AWS-LC text missing from the node file" "notices/pigeon-node.txt has no section that lists aws-lc-sys" pac_notices_required "$tree"
tree=$(notices_tree required-file-gone)
rm "$tree/notices/pigeon-cli.txt"
expect_fail "a required text of a missing file" "notices/pigeon-cli.txt is missing" pac_notices_required "$tree"
# The section boundary: the crate in one section and the text in the next is not a hit.
two_sections="$work/two-sections.txt"
printf '%s\nMIT License (MIT)\n\nUsed by:\n  - sqlcipher-src 1.0.0\n\nsome text\n%s\nBSD 3-Clause (BSD-3-Clause)\n\nUsed by:\n  - another 1.0.0\n\nZETETIC LLC\n' "$PAC_NOTICES_RULE" "$PAC_NOTICES_RULE" >"$two_sections"
if pac_notices_section_has "$two_sections" sqlcipher-src 'ZETETIC LLC'; then
    fail "the crate and the text in two sections count as a hit"
fi
printf '%s\nBSD 3-Clause (BSD-3-Clause)\n\nUsed by:\n  - sqlcipher-src 1.0.0\n\nZETETIC LLC\n' "$PAC_NOTICES_RULE" >"$two_sections"
expect_pass "the crate and the text in one section" pac_notices_section_has "$two_sections" sqlcipher-src 'ZETETIC LLC'
printf '%s\nBSD 3-Clause (BSD-3-Clause)\n\nUsed by:\n  - sqlcipher-src-extra 1.0.0\n\nZETETIC LLC\n' "$PAC_NOTICES_RULE" >"$two_sections"
if pac_notices_section_has "$two_sections" sqlcipher-src 'ZETETIC LLC'; then
    fail "a crate whose name only starts with the required one counts as a hit"
fi

# `notices check` and `notices write` end to end with a stand-in `cargo about generate`, which fails
# unless it gets the flags that keep the run offline and locked, and prints the planted file.
stub="$work/stub-bin"
mkdir -p "$stub"
cat >"$stub/cargo" <<'STUB'
#!/usr/bin/env bash
# Stand-in for `cargo about generate`: prints the planted file of the package whose manifest it gets.
[[ ${1:-} == about && ${2:-} == generate ]] || { echo "stub cargo: unexpected command: $*" >&2; exit 2; }
shift 2
frozen=0 config="" manifest="" template=""
while [[ $# -gt 0 ]]; do
    case $1 in
        --frozen) frozen=1 ;;
        --config) config=$2; shift ;;
        --manifest-path) manifest=$2; shift ;;
        *) template=$1 ;;
    esac
    shift
done
[[ $frozen -eq 1 && $config == about.toml && $template == about.hbs ]] || { echo "stub cargo: not run offline and locked with about.toml and about.hbs: $config $template frozen=$frozen" >&2; exit 2; }
package=$(basename "$(dirname "$manifest")")
[[ ${STUB_FAIL_FOR:-} != "$package" ]] || { echo "stub cargo: planted failure for $package" >&2; exit 1; }
cat "$STUB_OUTPUT_DIR/$package.txt"
STUB
chmod +x "$stub/cargo"
mkdir -p "$work/stub-output"
cp "$root/notices/pigeon-node.txt" "$work/stub-output/node.txt"
cp "$root/notices/pigeon-cli.txt" "$work/stub-output/cli.txt"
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
cp "$work/stub-output/node.txt" "$work/stub-output-no-zetetic/node.txt"
cp "$tree/notices/pigeon-cli.txt" "$work/stub-output-no-zetetic/cli.txt"
expect_fail "notices check when the Zetetic text is missing" "notices/pigeon-cli.txt has no section that lists sqlcipher-src" notices_cli "$tree" check STUB_OUTPUT_DIR="$work/stub-output-no-zetetic"
expect_fail "notices without a mode" "usage: notices write|check" bash "$here/product-artifact-check.sh" notices
tree="$work/e2e-write"
mkdir -p "$tree"
expect_pass "notices write into a tree without the folder" notices_cli "$tree" write
cmp -s "$tree/notices/pigeon-node.txt" "$work/stub-output/node.txt" || fail "notices write: the node file differs from the generated one"
cmp -s "$tree/notices/pigeon-cli.txt" "$work/stub-output/cli.txt" || fail "notices write: the CLI file differs from the generated one"
# A generator that fails for the second package replaces nothing.
tree=$(notices_tree e2e-write-fails)
printf 'old node file\n' >"$tree/notices/pigeon-node.txt"
expect_fail "notices write when cargo about fails for the CLI" "cargo about generate failed for pigeon-cli" notices_cli "$tree" write STUB_FAIL_FOR=cli
[[ $(cat "$tree/notices/pigeon-node.txt") == 'old node file' ]] || fail "notices write replaced the node file although the CLI file failed"

# --- the marker sync ---------------------------------------------------------------
sync_tree() { # sync_tree <name> <rust source of crypto> [platform source] [sdk source] [darwin source]: a tree to compare
    local tree="$work/$1"
    mkdir -p "$tree/crates/crypto/src" "$tree/crates/darwin/src" "$tree/crates/platform/src" "$tree/crates/sdk/src"
    printf '%s\n' "$2" >"$tree/crates/crypto/src/lib.rs"
    printf '%s\n' "${3:-}" >"$tree/crates/platform/src/lib.rs"
    printf '%s\n' "${4:-}" >"$tree/crates/sdk/src/lib.rs"
    printf '%s\n' "${5:-}" >"$tree/crates/darwin/src/lib.rs"
    printf '%s\n' "$tree"
}
gated_fn='pub fn generate_with_registration_id() {}'
real_sync=$(sync_tree sync-real "#[cfg(feature = \"test-support\")]
$gated_fn")
expect_pass "a gated marked function" pac_sync_markers "$real_sync"
expect_pass "the real source" pac_sync_markers "$root"
# The real source gates the module `conflicting_signer`, `dual_sign_unpaired`,
# the `_for_test` accessors of the SDK and the two test bodies of `pigeon-darwin`,
# so `sync` on the real tree turns red without any of these markers.
for dropped in violate_a_port_guard attach_and_detach conflicting_signer dual_sign_unpaired device_key_for_test mailbox_for_test create_mailbox_for_test rotate_mailbox_for_test registered_version_for_test mark_registered_for_test send_permit_for_test received_grants_for_test rows_for_test; do
    (
        kept=()
        for marker in "${PAC_MARKERS[@]}"; do
            [[ $marker == "$dropped" ]] || kept+=("$marker")
        done
        PAC_MARKERS=("${kept[@]}")
        expect_fail "the real source without the marker $dropped" "'$dropped'" pac_sync_markers "$root"
        exit "$failures"
    ) || failures=$?
done

new_item=$(sync_tree sync-new "#[cfg(feature = \"test-support\")]
pub fn brand_new_helper() {}")
expect_fail "a new gated function" "'brand_new_helper'" pac_sync_markers "$new_item"
sdk_item=$(sync_tree sync-sdk-new "$gated_fn" "" "#[cfg(feature = \"test-support\")]
pub fn another_sdk_accessor() {}")
expect_fail "a new gated function of the sdk" "'another_sdk_accessor'" pac_sync_markers "$sdk_item"
darwin_item=$(sync_tree sync-darwin-new "$gated_fn" "" "" "#[cfg(any(test, feature = \"test-support\"))]
pub fn another_darwin_helper() {}")
expect_fail "a new gated function of pigeon-darwin" "'another_darwin_helper'" pac_sync_markers "$darwin_item"
doc_between=$(sync_tree sync-doc "#[cfg(feature = \"test-support\")]
/// Docs between the gate and the item.
#[must_use]
#[allow(
    clippy::x,
    reason = \"a multi-line attribute\"
)]
pub const fn another_new_one() {}")
expect_fail "gate, docs, attributes, then the item" "'another_new_one'" pac_sync_markers "$doc_between"
same_line=$(sync_tree sync-line '#[cfg(feature = "test-support")] pub struct SameLine;')
expect_fail "item on the line of the gate" "'SameLine'" pac_sync_markers "$same_line"
any_gate=$(sync_tree sync-any '#[cfg(any(test, feature = "test-support"))]
impl Hidden {}')
expect_fail "any(test, feature)" "'Hidden'" pac_sync_markers "$any_gate"
trait_impl=$(sync_tree sync-impl '#[cfg(all(unix, feature = "test-support"))]
impl Clock for Hidden2 {}')
expect_fail "impl Trait for Type names the type" "'Hidden2'" pac_sync_markers "$trait_impl"
no_space=$(sync_tree sync-nospace '#[cfg(feature="test-support")]
fn nospace() {}')
expect_fail "feature written without spaces" "'nospace'" pac_sync_markers "$no_space"

# A gated statement is read only in one shape, a one-line call of a
# `work_count` hook, and it counts as the marked module `work_count`.
work_source() { # work_source <gated statement line>: a crypto source with one gated call
    printf '%s\n' "#[cfg(feature = \"test-support\")]
pub mod work_count;
fn verify(key: &[u8]) -> bool {
    #[cfg(feature = \"test-support\")]
    $1
    key.is_empty()
}"
}
work_calls=$(sync_tree sync-work-calls "$(work_source 'crate::work_count::record_classical_signature_check();')
fn hash(key: &[u8]) {
    #[cfg(feature = \"test-support\")]
    crate::work_count::record_hashed_bytes(PREFIX.len() + key.len());
    #[cfg(feature = \"test-support\")] crate::work_count::record_canonical_key_check();
}")
expect_pass "one-line work_count calls" pac_sync_markers "$work_calls"
sync_without_work_count() { # the same comparison with `work_count` left out of PAC_MARKERS
    local -a PAC_MARKERS=(generate_with_registration_id)
    pac_sync_markers "$@"
}
calls_only=$(sync_tree sync-work-calls-only "#[cfg(feature = \"test-support\")]
$gated_fn
fn verify() {
    #[cfg(feature = \"test-support\")]
    crate::work_count::record_canonical_key_check();
}")
expect_pass "a work_count call with the marker" pac_sync_markers "$calls_only"
expect_fail "a work_count call counts as the work_count marker" "'work_count'" sync_without_work_count "$calls_only"
refused_calls=(
    "closure argument|crate::work_count::record_hashed_bytes((|| 3)());"
    "another module|crate::other_module::record_hashed_bytes(3);"
    "no crate:: prefix|work_count::record_hashed_bytes(3);"
    "nested module|crate::work_count::inner::record(3);"
    "let binding|let _ = crate::work_count::take();"
    "multi-line call|crate::work_count::record_hashed_bytes("
    "two statements on one line|crate::work_count::record_canonical_key_check(); leak();"
    "call in the argument|crate::work_count::record_hashed_bytes(helper(3));"
    "macro|crate::work_count::record!(3);"
    "turbofish|crate::work_count::record::<u8>(3);"
    "block|{ crate::work_count::record_canonical_key_check(); }"
    "string argument|crate::work_count::record_hashed_bytes(\"x\");"
    "no semicolon|crate::work_count::record_canonical_key_check()"
    "trailing comment|crate::work_count::record_canonical_key_check(); // counted"
    "spaced path|crate :: work_count :: record_canonical_key_check();"
)
for refused in "${refused_calls[@]}"; do
    label=${refused%%|*}
    tree=$(sync_tree "sync-work-${label// /-}" "$(work_source "${refused#*|}")")
    expect_fail "gated statement: $label" "cannot read the gated item" pac_sync_markers "$tree"
done

# The closed list has a second entry, a call with no argument of an
# `argon2_group` hook, which counts as the marked module `argon2_group`.
holder_source() { # holder_source <gated statement line>: a crypto source with one gated holder call
    printf '%s\n' "#[cfg(any(test, feature = \"test-support\"))]
mod argon2_group;
fn derive(key: &[u8]) -> bool {
    #[cfg(any(test, feature = \"test-support\"))]
    $1
    key.is_empty()
}"
}
holder_call=$(sync_tree sync-holder-call "$(holder_source 'crate::argon2_group::refuse_outside_group();')
fn other() {
    #[cfg(feature = \"test-support\")] crate::argon2_group::refuse_outside_group();
}")
expect_pass "a no-argument argon2_group call with the marker" pac_sync_markers "$holder_call"
sync_without_argon2_group() { # the same comparison with `argon2_group` left out of PAC_MARKERS
    local -a PAC_MARKERS=(generate_with_registration_id work_count kdf_timing)
    pac_sync_markers "$@"
}
expect_fail "an argon2_group call counts as the argon2_group marker" "'argon2_group'" sync_without_argon2_group "$holder_call"
refused_holder_calls=(
    "holder call with an argument|crate::argon2_group::refuse_outside_group(3);"
    "holder call with a name argument|crate::argon2_group::refuse_outside_group(key);"
    "holder nested module|crate::argon2_group::inner::refuse();"
    "holder let binding|let _ = crate::argon2_group::refuse_outside_group();"
    "holder without crate prefix|argon2_group::refuse_outside_group();"
    "holder lookalike module|crate::argon2_groups::refuse_outside_group();"
    "holder module suffix|crate::argon2_group_extra::refuse_outside_group();"
    "holder macro|crate::argon2_group::refuse!();"
    "holder turbofish|crate::argon2_group::refuse::<u8>();"
    "holder no semicolon|crate::argon2_group::refuse_outside_group()"
    "holder two statements|crate::argon2_group::refuse_outside_group(); leak();"
    "holder trailing comment|crate::argon2_group::refuse_outside_group(); // held"
    "holder block|{ crate::argon2_group::refuse_outside_group(); }"
)
for refused in "${refused_holder_calls[@]}"; do
    label=${refused%%|*}
    tree=$(sync_tree "sync-${label// /-}" "$(holder_source "${refused#*|}")")
    expect_fail "gated statement: $label" "cannot read the gated item" pac_sync_markers "$tree"
done

# The closed list has a third entry, a one-line call of a
# `kdf_timing` hook with plain arguments, which counts as the marked module
# `kdf_timing`.
timing_source() { # timing_source <gated statement line>: a crypto source with one gated timing call
    printf '%s\n' "#[cfg(feature = \"test-support\")]
pub mod kdf_timing;
fn unlock(elapsed: u8) -> bool {
    #[cfg(feature = \"test-support\")]
    $1
    elapsed == 0
}"
}
timing_call=$(sync_tree sync-timing-call "$(timing_source 'crate::kdf_timing::record_unlock_elapsed(elapsed);')
fn other() {
    #[cfg(feature = \"test-support\")] crate::kdf_timing::record_unlock_elapsed(elapsed);
}")
expect_pass "a kdf_timing call with the marker" pac_sync_markers "$timing_call"
sync_without_kdf_timing() { # the same comparison with `kdf_timing` left out of PAC_MARKERS
    local -a PAC_MARKERS=(generate_with_registration_id work_count argon2_group)
    pac_sync_markers "$@"
}
expect_fail "a kdf_timing call counts as the kdf_timing marker" "'kdf_timing'" sync_without_kdf_timing "$timing_call"
refused_timing_calls=(
    "timing closure argument|crate::kdf_timing::record_unlock_elapsed((|| 3)());"
    "timing another module|crate::other_timing::record_unlock_elapsed(elapsed);"
    "timing lookalike module|crate::kdf_timing_extra::record_unlock_elapsed(elapsed);"
    "timing without crate prefix|kdf_timing::record_unlock_elapsed(elapsed);"
    "timing nested module|crate::kdf_timing::inner::record(elapsed);"
    "timing let binding|let _ = crate::kdf_timing::take_unlock_elapsed();"
    "timing multi-line call|crate::kdf_timing::record_unlock_elapsed("
    "timing two statements|crate::kdf_timing::record_unlock_elapsed(elapsed); leak();"
    "timing call in the argument|crate::kdf_timing::record_unlock_elapsed(helper(elapsed));"
    "timing macro|crate::kdf_timing::record!(elapsed);"
    "timing turbofish|crate::kdf_timing::record::<u8>(elapsed);"
    "timing block|{ crate::kdf_timing::record_unlock_elapsed(elapsed); }"
    "timing string argument|crate::kdf_timing::record_unlock_elapsed(\"x\");"
    "timing no semicolon|crate::kdf_timing::record_unlock_elapsed(elapsed)"
    "timing trailing comment|crate::kdf_timing::record_unlock_elapsed(elapsed); // timed"
    "timing spaced path|crate :: kdf_timing :: record_unlock_elapsed(elapsed);"
)
for refused in "${refused_timing_calls[@]}"; do
    label=${refused%%|*}
    tree=$(sync_tree "sync-${label// /-}" "$(timing_source "${refused#*|}")")
    expect_fail "gated statement: $label" "cannot read the gated item" pac_sync_markers "$tree"
done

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
macro_item=$(sync_tree sync-macro '#[cfg(feature = "test-support")]
macro_rules! m { () => {} }')
expect_fail "gated macro" "cannot read the gated item" pac_sync_markers "$macro_item"
inner=$(sync_tree sync-inner '#![cfg(feature = "test-support")]')
expect_fail "inner cfg attribute" "inner cfg attribute" pac_sync_markers "$inner"
negated=$(sync_tree sync-not '#[cfg(not(feature = "test-support"))]
fn negated() {}')
expect_fail "not(feature)" "cannot judge the cfg expression" pac_sync_markers "$negated"
nested=$(sync_tree sync-nested '#[cfg(all(unix, any(test, feature = "test-support")))]
fn nested() {}')
expect_fail "feature nested inside all" "cannot judge the cfg expression" pac_sync_markers "$nested"
cfg_attr=$(sync_tree sync-cfg-attr '#[cfg_attr(feature = "test-support", derive(Debug))]
struct S;')
expect_fail "cfg_attr" "cfg_attr" pac_sync_markers "$cfg_attr"
trailing=$(sync_tree sync-trailing "$gated_fn
#[cfg(feature = \"test-support\")]")
expect_fail "gate at the end of the file" "last line" pac_sync_markers "$trailing"
nothing=$(sync_tree sync-nothing 'pub fn nothing_gated() {}')
expect_fail "no gated item at all" "reads nothing" pac_sync_markers "$nothing"
expect_fail "missing source directory" "does not exist" pac_sync_markers "$work/no-such-tree"

# Another crate defining the feature, and an exclusion without a reason.
other_crate=$(sync_tree sync-other "#[cfg(feature = \"test-support\")]
$gated_fn")
mkdir -p "$other_crate/crates/store"
printf '[features]\ntest-support = []\n' >"$other_crate/crates/store/Cargo.toml"
expect_fail "a third crate defines the feature" "crates/store defines the feature" pac_sync_markers "$other_crate"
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

if [[ $failures -ne 0 ]]; then
    echo "product-artifact-check selftest: $failures case(s) FAILED" >&2
    exit 1
fi
completed=1
echo "product-artifact-check selftest: all cases passed"
