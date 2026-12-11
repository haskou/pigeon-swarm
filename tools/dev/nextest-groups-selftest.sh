#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/nextest-groups-check.py, with
# one planted-bug control per way a heavy test can slip out of its nextest group
# and per way the nextest config can be loosened. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
#
# A small fixture workspace is built in a temporary directory. The good tree must
# pass; each planted copy must fail with the message that names the culprit.
# A corpus of shapes that look heavy but are not (a definition, a string, a
# comment) must pass, so the scan has no false positives. The real repository
# must pass too.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
checker="$here/nextest-groups-check.py"

work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/nextest-groups-selftest.XXXXXX")" && pwd -P)
# A shell error in the middle of the run (an unset variable under `set -u`) must
# not end the self-test with status 0: it counts as passed only after its last case.
completed=0
cleanup() {
    rm -rf "$work"
    if [[ $completed -ne 1 ]]; then
        echo "nextest-groups selftest FAIL: stopped before its last case" >&2
        exit 1
    fi
}
trap cleanup EXIT

failures=0
cases=0
fail() {
    echo "selftest FAIL: $*" >&2
    failures=$((failures + 1))
}

run_checker() { python3 -I "$checker" "$1"; }

# expect_pass <label> <tree>
expect_pass() {
    local label=$1 tree=$2
    cases=$((cases + 1))
    if ! run_checker "$tree" >"$work/out" 2>&1; then
        fail "$label: expected pass, got: $(cat "$work/out")"
    fi
}
# expect_fail <label> <expected-message-fragment> <tree>
expect_fail() {
    local label=$1 fragment=$2 tree=$3
    cases=$((cases + 1))
    if run_checker "$tree" >"$work/out" 2>&1; then
        fail "$label: expected failure, it passed"
    elif ! grep -qF -- "$fragment" "$work/out"; then
        fail "$label: failed without '$fragment': $(cat "$work/out")"
    fi
}

# make_tree <name>: a copy of the good fixture workspace to plant bugs in.
make_tree() {
    cp -R "$work/good" "$work/$1"
    printf '%s\n' "$work/$1"
}

# replace_in <file> <old> <new>: plants a bug; refuses a no-op so a planted copy
# can never silently equal the good file.
replace_in() {
    python3 -I -c '
import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
if text.count(old) != 1:
    sys.exit("selftest: planted-bug anchor found %d times in %s: %s" % (text.count(old), path, old))
open(path, "w").write(text.replace(old, new))
' "$1" "$2" "$3"
}

plant_override() { # plant_override <tree> <toml appended to nextest.toml>
    printf '%s\n' "$2" >>"$1/.config/nextest.toml"
}

# --- the good fixture workspace -----------------------------------------------
mkdir -p "$work/good/.config" "$work/good/crates/alpha/src" "$work/good/crates/alpha/tests/support"
# The holder check reads the packages from the root `[workspace].members`.
printf '[workspace]\nresolver = "3"\nmembers = ["crates/*"]\n' >"$work/good/Cargo.toml"
cat >"$work/good/.config/nextest.toml" <<'EOF'
[test-groups]
cli-kdf = { max-threads = 2 }
nested-cargo = { max-threads = 1 }
argon2-heavy = { max-threads = 6 }

[profile.default]
test-threads = 8
slow-timeout = { period = "30s", terminate-after = 4 }

[[profile.default.overrides]]
filter = "package(pigeon-cli) & binary(notices)"
test-group = "cli-kdf"

[[profile.default.overrides]]
filter = "package(pigeon-alpha) & binary(nested_it)"
test-group = "nested-cargo"
slow-timeout = { period = "60s", terminate-after = 12 }

[[profile.default.overrides]]
filter = """
package(pigeon-alpha) & (
  binary(argon_it) | test(/^wrap::tests::/) | test(/^vectors::/)
)
"""
test-group = "argon2-heavy"
EOF
printf '[package]\nname = "pigeon-alpha"\nversion = "0.0.0"\n' >"$work/good/crates/alpha/Cargo.toml"
cat >"$work/good/crates/alpha/src/lib.rs" <<'EOF'
pub mod wrap;
#[cfg(test)]
mod vectors;
#[cfg(test)]
mod test_support {
    pub(crate) fn exclusive_memory_lock() {}
}
// Modules that are not unit-test modules may name heavy calls: they are not scanned.
#[cfg(not(test))]
mod production_only {
    pub fn go() { create_password_only(); }
}
#[cfg(all(not(test), unix))]
mod production_unix {
    pub fn go() { create_password_only(); }
}
#[cfg(feature = "test-support")]
mod support_feature {
    pub fn go() { create_password_only(); }
}
#[cfg(feature = "test")]
mod feature_named_test {
    pub fn go() { create_password_only(); }
}
EOF
cat >"$work/good/crates/alpha/src/wrap.rs" <<'EOF'
pub fn create_password_only() {}

#[cfg(test)]
mod tests {
    #[test]
    fn a_wrap_with_the_real_cost() {
        let _lock = exclusive_memory_lock();
    }
}
EOF
printf '#[test]\nfn the_vector() { create_password_only(); }\n' >"$work/good/crates/alpha/src/vectors.rs"
printf '#[test]\nfn heavy() { unlock_password_only(); }\n' >"$work/good/crates/alpha/tests/argon_it.rs"
printf '#[test]\nfn ui() { let _ = trybuild::TestCases::new(); }\n' >"$work/good/crates/alpha/tests/nested_it.rs"
printf '#[test]\nfn constant() {}\n' >"$work/good/crates/alpha/tests/slow_probe.rs"
# A light binary with a light helper, and a corpus of shapes that only look heavy.
cat >"$work/good/crates/alpha/tests/plain.rs" <<'EOF'
mod support;

// mod ghost;   (a comment is not a declaration)
const FIXTURE: &str = "mod ghost;\n";
// Strings that only look like compiler tools or run a built binary.
const MANIFEST: &str = "Cargo.toml";
const OTHER_TOOLS: [&str; 3] = ["cargo-deny", "cargo_home", "my cargo tool"];
fn runs_a_built_binary() {
    let _ = std::process::Command::new(env!("CARGO_BIN_EXE_alpha"));
    let _ = std::process::Command::new("openssl");
    let _ = env!("CARGO_MANIFEST_DIR");
}
const RAW: &str = r#"
pub mod ghost;
"#;
/* mod ghost; */

#[test]
fn light() {}
EOF
cat >"$work/good/crates/alpha/tests/support/mod.rs" <<'EOF'
pub fn definition_only() {}
pub fn exclusive_memory_lock() {}
pub fn take_slot() {}
EOF
# Crates for the markers that hold in some packages only: one named like the sdk, and
# its dependents, which the checker finds in their Cargo.toml (a normal dependency
# for cli, a renamed dev-dependency for viaalias, a target table for viatarget); a
# crate that does not depend on the sdk is `alpha`.
mkdir -p "$work/good/crates/sdk/src" "$work/good/crates/sdk/tests"
make_dependent() {
    local name=$1 dependencies=$2
    mkdir -p "$work/good/crates/$name/src" "$work/good/crates/$name/tests"
    printf '[package]\nname = "pigeon-%s"\nversion = "0.0.0"\n\n%s\n' "$name" "$dependencies" >"$work/good/crates/$name/Cargo.toml"
    printf 'pub struct ProfileError;\n' >"$work/good/crates/$name/src/lib.rs"
    printf '#[test]\nfn constant() {}\n' >"$work/good/crates/$name/tests/light.rs"
}
make_dependent cli $'[dependencies]\npigeon-sdk = { workspace = true }'
printf '#[test]\nfn spawns_the_binary() {}\n' >"$work/good/crates/cli/tests/notices.rs"
make_dependent viaalias $'[dev-dependencies]\nsdk_under_another_name = { package = "pigeon-sdk", path = "../sdk" }'
make_dependent viatarget $'[target."cfg(unix)".build-dependencies]\npigeon-sdk = { path = "../sdk" }'
printf '[package]\nname = "pigeon-sdk"\nversion = "0.0.0"\n' >"$work/good/crates/sdk/Cargo.toml"
printf 'pub struct ProfileError;\n' >"$work/good/crates/sdk/src/lib.rs"
printf '#[test]\nfn constant() {}\n' >"$work/good/crates/sdk/tests/light.rs"
expect_pass "the good fixture workspace" "$work/good"

# --- planted heavy tests outside a group -----------------------------------------
tree=$(make_tree plant-binary)
printf '#[test]\nfn planted() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/planted.rs"
expect_fail "a real-Argon2 binary outside the group" "pigeon-alpha binary planted" "$tree"
expect_fail "its message names the group" "needs group \`nested-cargo\` but is in no group" "$tree"

tree=$(make_tree plant-helper)
printf 'pub fn root() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/support/mod.rs"
expect_fail "a heavy helper module of a light binary" "pigeon-alpha binary plain" "$tree"

tree=$(make_tree plant-helper-nested-mod)
mkdir -p "$tree/crates/alpha/tests/deep"
printf 'mod inner;\n' >"$tree/crates/alpha/tests/deep/mod.rs"
printf 'pub fn root() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/deep/inner.rs"
printf 'mod deep;\n#[test]\nfn x() {}\n' >"$tree/crates/alpha/tests/viadeep.rs"
expect_fail "a heavy module two levels below a binary" "pigeon-alpha binary viadeep" "$tree"

tree=$(make_tree plant-main-rs-binary)
mkdir -p "$tree/crates/alpha/tests/folder"
printf '#[test]\nfn x() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/folder/main.rs"
expect_fail "a tests/<dir>/main.rs binary" "pigeon-alpha binary folder" "$tree"

# pigeon-node's integration tests are modules of one `tests/<dir>/main.rs`
# binary. A heavy marker in any module file or helper directory that `main.rs`
# declares puts the whole binary in a group; the same layout without a marker
# passes (no group wanted).
tree=$(make_tree plant-main-rs-module-file)
mkdir -p "$tree/crates/alpha/tests/merged/helper"
printf 'mod light;\nmod heavy;\nmod helper;\n' >"$tree/crates/alpha/tests/merged/main.rs"
printf '#[test]\nfn x() {}\n' >"$tree/crates/alpha/tests/merged/light.rs"
printf '#[test]\nfn y() { let _ = 1; }\n' >"$tree/crates/alpha/tests/merged/heavy.rs"
printf 'pub fn root() {}\n' >"$tree/crates/alpha/tests/merged/helper/mod.rs"
expect_pass "a merged main.rs binary of light modules" "$tree"
printf 'pub fn root() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/merged/helper/mod.rs"
expect_fail "a heavy helper directory of a merged main.rs binary" "pigeon-alpha binary merged" "$tree"
printf 'pub fn root() {}\n' >"$tree/crates/alpha/tests/merged/helper/mod.rs"
printf '#[test]\nfn y() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/merged/heavy.rs"
expect_fail "a heavy module file of a merged main.rs binary" "pigeon-alpha binary merged" "$tree"

# There are no argon2 text markers. A test names the production Argon2id (or a
# `Profile` constructor) only by choosing the production cost; which tests do is the
# `argon2-heavy` filter, and the runtime holder in `pigeon-crypto` refuses one outside it.
# A source scan cannot tell the test cost from the production cost, so none of these shapes
# is a finding here.
tree=$(make_tree argon2-calls-are-not-markers)
cat >"$tree/crates/alpha/tests/unmarked.rs" <<'RUST'
#[test]
fn production_names() {
    create_password_only();
    unlock_password_only();
    change_password();
    let _slot = take_slot();
    let _lock = exclusive_memory_lock();
    let _ = Profile::open_or_create(path, b"pw", seed);
    let _ = Profile::open(path, b"pw");
}
RUST
printf 'pub fn root() { pw_key(); strengthen_now(); }\n' >"$tree/crates/sdk/tests/light.rs"
expect_pass "calls of the Argon2id entries and of Profile constructors are not heavy markers" "$tree"

tree=$(make_tree plant-unit-file)
mkdir -p "$tree/crates/alpha/src/ledger"
printf '#[test]\nfn x() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/src/ledger/tests.rs"
expect_fail "a unit-test file outside the group" "module 'ledger::tests'" "$tree"

tree=$(make_tree plant-inline-module)
printf '\n#[cfg(test)]\nmod more_tests {\n    #[test]\n    fn x() { let _ = trybuild::TestCases::new(); }\n}\n' >>"$tree/crates/alpha/src/wrap.rs"
expect_fail "a second inline test module outside the group" "module 'wrap::more_tests'" "$tree"

tree=$(make_tree plant-cfg-test-file)
printf '#[test]\nfn x() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/src/hidden_vectors.rs"
printf '#[cfg(test)]\nmod hidden_vectors;\n' >>"$tree/crates/alpha/src/lib.rs"
expect_fail "a #[cfg(test)] mod file with a plain name" "module 'hidden_vectors'" "$tree"

tree=$(make_tree plant-cfg-test-child)
mkdir -p "$tree/crates/alpha/src/hidden_dir"
printf 'mod child;\n' >"$tree/crates/alpha/src/hidden_dir/mod.rs"
printf '#[test]\nfn x() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/src/hidden_dir/child.rs"
printf '#[cfg(test)]\nmod hidden_dir;\n' >>"$tree/crates/alpha/src/lib.rs"
expect_fail "a child of a #[cfg(test)] module" "module 'hidden_dir::child'" "$tree"

tree=$(make_tree plant-nested-cargo)
printf '#[test]\nfn x() { let _ = std::env::var_os("CARGO"); }\n' >"$tree/crates/alpha/tests/spawns_cargo.rs"
expect_fail "a nested-cargo binary outside the group" "needs group \`nested-cargo\`" "$tree"

tree=$(make_tree plant-env-cargo)
printf '#[test]\nfn x() { let _ = env!("CARGO"); }\n' >"$tree/crates/alpha/tests/env_cargo.rs"
expect_fail "env!(CARGO) outside the group" "binary env_cargo" "$tree"

tree=$(make_tree plant-wrong-group)
replace_in "$tree/.config/nextest.toml" 'package(pigeon-alpha) & binary(nested_it)' 'package(pigeon-alpha) & binary(nested_it_other)'
printf '#[test]\nfn x() {}\n' >"$tree/crates/alpha/tests/nested_it_other.rs"
replace_in "$tree/.config/nextest.toml" '  binary(argon_it) |' '  binary(argon_it) | binary(nested_it) |'
expect_fail "a nested-cargo test caught by the argon group" "needs group \`nested-cargo\` but is in group \`argon2-heavy\`" "$tree"


# --- nested cargo spawned by name (a literal spawn, not only env!("CARGO")) ---------
tree=$(make_tree plant-spawn-cargo)
printf '#[test]\nfn x() { std::process::Command::new("cargo").arg("build"); }\n' >"$tree/crates/alpha/tests/zzcargo.rs"
expect_fail "Command::new(\"cargo\") in a binary" "pigeon-alpha binary zzcargo" "$tree"
expect_fail "its message names the nested-cargo group" "needs group \`nested-cargo\` but is in no group" "$tree"

for tool in cargo rustc cargo-clippy clippy-driver; do
    tree=$(make_tree "plant-spawn-$cases")
    printf '#[test]\nfn x() { Command::new("%s"); }\n' "$tool" >"$tree/crates/alpha/tests/spawn_tool.rs"
    expect_fail "Command::new(\"$tool\") in a binary" "pigeon-alpha binary spawn_tool" "$tree"
done

tree=$(make_tree plant-spawn-raw-string)
printf '#[test]\nfn x() { Command::new(r"cargo"); Command::new(r#"rustc"#); }\n' >"$tree/crates/alpha/tests/raw_spawn.rs"
expect_fail "a raw-string tool name" "pigeon-alpha binary raw_spawn" "$tree"

tree=$(make_tree plant-spawn-fallback)
printf '#[test]\nfn x() { let tool = std::env::var_os("TOOL").unwrap_or_else(|| "cargo".into()); Command::new(tool); }\n' >"$tree/crates/alpha/tests/fallback.rs"
expect_fail "a \"cargo\".into() fallback" "pigeon-alpha binary fallback" "$tree"

tree=$(make_tree plant-spawn-const)
printf 'const TOOL: &str = "cargo";\n#[test]\nfn x() { Command::new(TOOL); }\n' >"$tree/crates/alpha/tests/const_tool.rs"
expect_fail "a const tool name" "pigeon-alpha binary const_tool" "$tree"

tree=$(make_tree plant-spawn-helper)
printf 'pub fn build() { std::process::Command::new("cargo").arg("build"); }\n' >"$tree/crates/alpha/tests/support/mod.rs"
expect_fail "a helper module that spawns cargo, under a light binary" "pigeon-alpha binary plain" "$tree"

tree=$(make_tree plant-option-env-rustc)
printf '#[test]\nfn x() { let _ = option_env!("RUSTC"); let _ = std::env::var("RUSTC"); }\n' >"$tree/crates/alpha/tests/rustc_env.rs"
expect_fail "the RUSTC variable" "pigeon-alpha binary rustc_env" "$tree"

tree=$(make_tree plant-spawn-unit-module)
printf '\n#[cfg(test)]\nmod spawn_tests {\n    #[test]\n    fn x() { Command::new("cargo"); }\n}\n' >>"$tree/crates/alpha/src/wrap.rs"
expect_fail "a unit-test module that spawns cargo" "module 'wrap::spawn_tests'" "$tree"

tree=$(make_tree plant-trybuild-extern-crate)
printf 'extern crate trybuild;\n#[test]\nfn x() {}\n' >"$tree/crates/alpha/tests/uses_trybuild.rs"
expect_fail "trybuild named without a path (extern crate)" "pigeon-alpha binary uses_trybuild" "$tree"

# --- unit-test modules gated by a cfg that is not exactly cfg(test) -------------------
for gate in 'all(test, unix)' 'any(test, target_os = "linux")' 'any(test, feature = "test-support")' \
    'all(test, any(unix, windows))' 'any(unix, not(test))' 'all(unix, test,)'; do
    tree=$(make_tree "plant-cfg-inline-$cases")
    printf '\n#[cfg(%s)]\nmod probe_tests {\n    #[test]\n    fn x() { let _ = trybuild::TestCases::new(); }\n}\n' "$gate" >>"$tree/crates/alpha/src/wrap.rs"
    expect_fail "an inline test module gated by cfg($gate)" "module 'wrap::probe_tests'" "$tree"
done

tree=$(make_tree plant-cfg-inline-extra-attribute)
printf '\n#[cfg(all(test, unix))]\n#[allow(dead_code)]\npub(crate) mod probe_tests {\n    #[test]\n    fn x() { let _ = trybuild::TestCases::new(); }\n}\n' >>"$tree/crates/alpha/src/wrap.rs"
expect_fail "a pub(crate) gated module with another attribute" "module 'wrap::probe_tests'" "$tree"

for gate in 'all(test, unix)' 'any(test, feature = "test-support")' 'any(unix, not(test))'; do
    tree=$(make_tree "plant-cfg-file-$cases")
    printf '#[test]\nfn x() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/src/hidden_vectors.rs"
    printf '#[cfg(%s)]\nmod hidden_vectors;\n' "$gate" >>"$tree/crates/alpha/src/lib.rs"
    expect_fail "a file module gated by cfg($gate)" "module 'hidden_vectors'" "$tree"
done

tree=$(make_tree plant-cfg-file-child)
mkdir -p "$tree/crates/alpha/src/hidden_dir"
printf 'mod child;\n' >"$tree/crates/alpha/src/hidden_dir/mod.rs"
printf '#[test]\nfn x() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/src/hidden_dir/child.rs"
printf '#[cfg(all(test, unix))]\nmod hidden_dir;\n' >>"$tree/crates/alpha/src/lib.rs"
expect_fail "a child of a module gated by cfg(all(test, unix))" "module 'hidden_dir::child'" "$tree"

tree=$(make_tree plant-cfg-inline-spawns-cargo)
printf '\n#[cfg(all(test, unix))]\nmod spawn_probe_tests {\n    #[test]\n    fn x() { Command::new("cargo"); }\n}\n' >>"$tree/crates/alpha/src/wrap.rs"
expect_fail "a gated module that spawns cargo" "module 'wrap::spawn_probe_tests'" "$tree"

for broken in 'all(test unix)' 'all(test, unix' 'maybe(test)' 'all(test, unix))' 'not(test, unix)' 'test = '; do
    tree=$(make_tree "cfg-unparseable-$cases")
    printf '\n#[cfg(%s)]\nmod broken_tests {}\n' "$broken" >>"$tree/crates/alpha/src/wrap.rs"
    expect_fail "an unparseable cfg that names test: $broken" "cannot parse the cfg attribute" "$tree"
done

# --- a group entry that names something unreachable ---------------------------
tree=$(make_tree ghost-binary)
replace_in "$tree/.config/nextest.toml" 'binary(argon_it)' 'binary(argon_it) | binary(no_such_binary)'
expect_fail "a filter naming a missing binary" "has no test binary \`no_such_binary\`" "$tree"

tree=$(make_tree ghost-module)
replace_in "$tree/.config/nextest.toml" 'test(/^vectors::/)' 'test(/^vectors::/) | test(/^no_such_module::/)'
expect_fail "a filter naming a missing module" "has no module \`no_such_module\`" "$tree"

tree=$(make_tree ghost-package)
replace_in "$tree/.config/nextest.toml" 'package(pigeon-alpha) & binary(nested_it)' 'package(pigeon-beta) & binary(nested_it)'
expect_fail "a filter naming a missing package" "package \`pigeon-beta\` does not exist" "$tree"

tree=$(make_tree no-package)
replace_in "$tree/.config/nextest.toml" 'package(pigeon-alpha) & binary(nested_it)' 'binary(nested_it)'
expect_fail "a term without package()" "a term without package()" "$tree"

# --- the config loosened --------------------------------------------------------
tree=$(make_tree no-thread-cap)
replace_in "$tree/.config/nextest.toml" 'test-threads = 8' '# test-threads = 8'
expect_fail "no test-threads" "test-threads must be 8" "$tree"

tree=$(make_tree wide-thread-cap)
replace_in "$tree/.config/nextest.toml" 'test-threads = 8' 'test-threads = 16'
expect_fail "test-threads 16" "test-threads must be 8, is 16" "$tree"

tree=$(make_tree wide-argon-group)
replace_in "$tree/.config/nextest.toml" 'argon2-heavy = { max-threads = 6 }' 'argon2-heavy = { max-threads = 7 }'
expect_fail "argon2-heavy widened to 7" "argon2-heavy\` max-threads must be 6, is 7" "$tree"

tree=$(make_tree wide-nested-group)
replace_in "$tree/.config/nextest.toml" 'nested-cargo = { max-threads = 1 }' 'nested-cargo = { max-threads = 2 }'
expect_fail "nested-cargo widened to 2" "nested-cargo\` max-threads must be 1, is 2" "$tree"

# The cli-kdf group (the cohort of the `notices` binary behind the 2-slot KDF lock): each piece of it is pinned.
tree=$(make_tree wide-cli-kdf-group)
replace_in "$tree/.config/nextest.toml" 'cli-kdf = { max-threads = 2 }' 'cli-kdf = { max-threads = 3 }'
expect_fail "cli-kdf widened to 3" "cli-kdf\` max-threads must be 2, is 3" "$tree"

tree=$(make_tree missing-cli-kdf-group)
replace_in "$tree/.config/nextest.toml" 'cli-kdf = { max-threads = 2 }' ''
expect_fail "the cli-kdf group removed" "has no \`cli-kdf\` group" "$tree"

tree=$(make_tree missing-cli-kdf-override)
replace_in "$tree/.config/nextest.toml" 'filter = "package(pigeon-cli) & binary(notices)"
test-group = "cli-kdf"' 'filter = "package(pigeon-cli) & binary(notices)"
test-group = "argon2-heavy"'
expect_fail "the cli-kdf override moved to another group" "exactly one override must use the group \`cli-kdf\`, found 0" "$tree"

tree=$(make_tree two-cli-kdf-overrides)
plant_override "$tree" '
[[profile.default.overrides]]
filter = "package(pigeon-cli) & binary(notices)"
test-group = "cli-kdf"'
expect_fail "a second cli-kdf override" "exactly one override must use the group \`cli-kdf\`, found 2" "$tree"

tree=$(make_tree cli-kdf-filter-widened)
replace_in "$tree/.config/nextest.toml" 'filter = "package(pigeon-cli) & binary(notices)"' 'filter = "package(pigeon-cli) & (binary(notices) | binary(light))"'
expect_fail "the cli-kdf filter widened" "the filter of group \`cli-kdf\` must be" "$tree"

tree=$(make_tree cli-kdf-filter-narrowed)
replace_in "$tree/.config/nextest.toml" 'filter = "package(pigeon-cli) & binary(notices)"' 'filter = "package(pigeon-cli) & binary(light)"'
expect_fail "the cli-kdf filter pointed at another binary" "the filter of group \`cli-kdf\` must be" "$tree"

tree=$(make_tree cli-kdf-not-first)
replace_in "$tree/.config/nextest.toml" 'filter = "package(pigeon-cli) & binary(notices)"
test-group = "cli-kdf"' 'filter = "package(pigeon-alpha) & binary(slow_probe)"
test-group = "argon2-heavy"'
plant_override "$tree" '
[[profile.default.overrides]]
filter = "package(pigeon-cli) & binary(notices)"
test-group = "cli-kdf"'
expect_fail "the cli-kdf override behind another" "the override of group \`cli-kdf\` must be the first override" "$tree"

tree=$(make_tree cli-kdf-with-slow-timeout)
replace_in "$tree/.config/nextest.toml" 'test-group = "cli-kdf"' 'test-group = "cli-kdf"
slow-timeout = { period = "10m", terminate-after = 100 }'
expect_fail "a long slow-timeout on the cli-kdf override" "keep it to filter and test-group" "$tree"

tree=$(make_tree nested-cargo-test-in-notices)
printf '#[test]\nfn ui() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/cli/tests/notices.rs"
expect_fail "a nested-cargo test inside the cli-kdf binary" "needs group \`nested-cargo\` but is in group \`cli-kdf\`" "$tree"

tree=$(make_tree missing-group)
replace_in "$tree/.config/nextest.toml" 'nested-cargo = { max-threads = 1 }' ''
expect_fail "the nested-cargo group removed" "has no \`nested-cargo\` group" "$tree"

tree=$(make_tree extra-group)
replace_in "$tree/.config/nextest.toml" '[profile.default]' 'other = { max-threads = 9 }
[profile.default]'
expect_fail "an unknown group" "test group \`other\` is not one of" "$tree"

tree=$(make_tree hidden-skip)
replace_in "$tree/.config/nextest.toml" 'test-threads = 8' 'test-threads = 8
default-filter = "not binary(argon_it)"'
expect_fail "a default-filter that hides tests" "default-filter hides tests" "$tree"

tree=$(make_tree group-with-retries)
replace_in "$tree/.config/nextest.toml" 'test-group = "nested-cargo"' 'test-group = "nested-cargo"
retries = 5'
expect_fail "a retry added to a group override" "keep it to filter and test-group" "$tree"

# A hung test must end. Each plant removes or loosens one piece of the timeout.
tree=$(make_tree no-slow-timeout)
replace_in "$tree/.config/nextest.toml" 'slow-timeout = { period = "30s", terminate-after = 4 }' ''
expect_fail "the default slow-timeout removed" "[profile.default] slow-timeout must be" "$tree"

tree=$(make_tree slow-timeout-without-termination)
replace_in "$tree/.config/nextest.toml" 'slow-timeout = { period = "30s", terminate-after = 4 }' 'slow-timeout = { period = "30s" }'
expect_fail "a slow-timeout that never terminates" "[profile.default] slow-timeout must be" "$tree"

tree=$(make_tree slow-timeout-too-long)
replace_in "$tree/.config/nextest.toml" 'slow-timeout = { period = "30s", terminate-after = 4 }' 'slow-timeout = { period = "30s", terminate-after = 400 }'
expect_fail "a slow-timeout of hours" "[profile.default] slow-timeout must be" "$tree"

tree=$(make_tree nested-without-slow-timeout)
replace_in "$tree/.config/nextest.toml" 'slow-timeout = { period = "60s", terminate-after = 12 }' ''
expect_fail "the nested-cargo override without its slow-timeout" "override of group \`nested-cargo\` must set slow-timeout" "$tree"

tree=$(make_tree nested-slow-timeout-loosened)
replace_in "$tree/.config/nextest.toml" 'slow-timeout = { period = "60s", terminate-after = 12 }' 'slow-timeout = { period = "60s", terminate-after = 1000 }'
expect_fail "the nested-cargo slow-timeout loosened" "override of group \`nested-cargo\` must set slow-timeout" "$tree"

tree=$(make_tree argon-with-slow-timeout)
replace_in "$tree/.config/nextest.toml" 'test-group = "argon2-heavy"' 'test-group = "argon2-heavy"
slow-timeout = { period = "10m", terminate-after = 100 }'
expect_fail "a long slow-timeout on the argon2-heavy override" "keep it to filter and test-group" "$tree"

# Time bounds and retries are a closed allowlist. Each escape
# below passed an earlier checker; each is a permanent fixture so no change reopens it.
tree=$(make_tree groupless-slow-timeout)
plant_override "$tree" '
[[profile.default.overrides]]
filter = "all()"
slow-timeout = { period = "30s" }'
expect_fail "a groupless override that sets slow-timeout without terminate-after" "has no test-group" "$tree"

tree=$(make_tree groupless-retries)
plant_override "$tree" '
[[profile.default.overrides]]
filter = "package(pigeon-alpha) & binary(slow_probe)"
retries = 2'
expect_fail "a groupless override that adds retries" "has no test-group" "$tree"

tree=$(make_tree groupless-harmless-key)
plant_override "$tree" '
[[profile.default.overrides]]
filter = "package(pigeon-alpha) & binary(slow_probe)"
threads-required = "num-cpus"'
expect_fail "a groupless override with an unrelated key (closed list)" "has no test-group" "$tree"

tree=$(make_tree other-profile-slow-timeout)
plant_override "$tree" '
[profile.mutation]
slow-timeout = { period = "1h" }'
expect_fail "another profile that widens slow-timeout" "[profile.mutation] sets \`slow-timeout\`" "$tree"

tree=$(make_tree other-profile-retries)
plant_override "$tree" '
[profile.mutation]
retries = 3'
expect_fail "another profile that adds retries" "[profile.mutation] sets \`retries\`" "$tree"

tree=$(make_tree other-profile-override-timeout)
plant_override "$tree" '
[[profile.mutation.overrides]]
filter = "all()"
slow-timeout = { period = "1h" }'
expect_fail "an override of another profile that sets slow-timeout" "[profile.mutation] has an override that sets \`slow-timeout\`" "$tree"

tree=$(make_tree default-profile-retries)
replace_in "$tree/.config/nextest.toml" 'test-threads = 8' 'test-threads = 8
retries = 3'
expect_fail "the default profile that adds retries" "[profile.default] sets \`retries\`" "$tree"

tree=$(make_tree other-profile-harmless)
plant_override "$tree" '
[profile.ci]
fail-fast = false
[[profile.ci.overrides]]
filter = "all()"
test-group = "argon2-heavy"'
expect_pass "another profile with keys that are no time bound or retry" "$tree"

# --- the filter grammar fails loudly on anything it does not model -----------------
for unsupported in 'test(~vectors)' 'not binary(argon_it)' 'test(/^(a|b)::/)' 'rdeps(pigeon-alpha)' 'binary(argon_it) &'; do
    tree=$(make_tree "grammar-$cases")
    replace_in "$tree/.config/nextest.toml" 'binary(argon_it) |' "binary(argon_it) | $unsupported |"
    expect_fail "unsupported filter syntax: $unsupported" "nextest-groups-check: filter" "$tree"
done

# --- unusable input is an error, never a pass --------------------------------------
tree=$(make_tree unresolved-mod)
printf 'mod missing_helper;\n#[test]\nfn x() {}\n' >"$tree/crates/alpha/tests/unresolved.rs"
expect_fail "a mod declaration that resolves to no file" "cannot resolve \`mod missing_helper;\`" "$tree"

tree=$(make_tree broken-toml)
printf 'this is = = not toml\n' >"$tree/.config/nextest.toml"
expect_fail "an unparseable nextest.toml" "nextest.toml" "$tree"

tree=$(make_tree no-config)
rm "$tree/.config/nextest.toml"
expect_fail "no nextest.toml" "cannot read" "$tree"

mkdir -p "$work/empty/.config"
cp "$work/good/.config/nextest.toml" "$work/empty/.config/nextest.toml"
expect_fail "a tree with no crate" "no crate under" "$work/empty"

tree=$(make_tree custom-test-path)
printf '[[test]]\nname = "x"\npath = "elsewhere/x.rs"\n' >>"$tree/crates/alpha/Cargo.toml"
expect_fail "a [[test]] with a custom path" "custom path is not supported" "$tree"

# --- every package whose tests link pigeon-crypto enables its holder feature ---
# The Argon2 group holder of pigeon-crypto is compiled only under `cfg(test)` or
# its `test-support` feature, so each package that links crypto in its tests must
# enable the feature in its own [dev-dependencies] (a `-p` run unifies nothing
# else); crypto itself through a self dev-dependency (ADR 0004 section 9).
holder_feature=$'[features]\ntest-support = []'
self_edge=$'[dev-dependencies]\npigeon-crypto = { path = ".", features = ["test-support"] }'
make_crypto() { # make_crypto <tree> <manifest tail>: a crate named like the crypto crate
    mkdir -p "$1/crates/crypto/src"
    printf '[package]\nname = "pigeon-crypto"\nversion = "0.0.0"\n\n%s\n' "$2" >"$1/crates/crypto/Cargo.toml"
    printf 'pub fn light() {}\n' >"$1/crates/crypto/src/lib.rs"
}
make_beta() { # make_beta <tree> <manifest tail>: a crate that reaches crypto through alpha only
    mkdir -p "$1/crates/beta/src"
    printf '[package]\nname = "pigeon-beta"\nversion = "0.0.0"\n\n%s\n' "$2" >"$1/crates/beta/Cargo.toml"
    printf 'pub fn light() {}\n' >"$1/crates/beta/src/lib.rs"
}
alpha_edge() { printf '\n%s\n' "$2" >>"$1/crates/alpha/Cargo.toml"; }
dev_edge=$'[dev-dependencies]\npigeon-crypto = { path = "../crypto", features = ["test-support"] }'
alpha_links="\`pigeon-alpha\` links \`pigeon-crypto\` in its tests but does not enable its feature \`test-support\`"

tree=$(make_tree holder-no-self-edge)
make_crypto "$tree" "$holder_feature"
expect_fail "crypto without its self dev-dependency" "\`pigeon-crypto\` links \`pigeon-crypto\` in its tests" "$tree"
tree=$(make_tree holder-no-feature)
make_crypto "$tree" "$self_edge"
expect_fail "the crypto crate lost the holder feature" "has no feature \`test-support\`" "$tree"
tree=$(make_tree holder-dev-edge-no-feature)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" $'[dev-dependencies]\npigeon-crypto = { path = "../crypto" }'
expect_fail "a dev-dependency without the feature" "$alpha_links" "$tree"
tree=$(make_tree holder-normal-edge)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" $'[dependencies]\npigeon-crypto = { path = "../crypto", features = ["test-support"] }'
expect_fail "a normal dependency does not count as the dev edge" "$alpha_links" "$tree"
tree=$(make_tree holder-other-feature)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" $'[dev-dependencies]\npigeon-crypto = { path = "../crypto", features = ["other"] }'
expect_fail "a dev-dependency with another feature does not count" "$alpha_links" "$tree"
tree=$(make_tree holder-string-features)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" $'[dev-dependencies]\npigeon-crypto = { path = "../crypto", features = "test-support" }'
expect_fail "features written as a string are not a list" "$alpha_links" "$tree"
tree=$(make_tree holder-transitive-missing)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" $'[dependencies]\npigeon-crypto = { path = "../crypto" }\n\n'"$dev_edge"
make_beta "$tree" $'[dependencies]\npigeon-alpha = { path = "../alpha" }'
expect_fail "a package that reaches crypto through another member" "\`pigeon-beta\` links \`pigeon-crypto\`" "$tree"
tree=$(make_tree holder-dev-only-reach)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" $'[dependencies]\npigeon-crypto = { path = "../crypto" }\n\n'"$dev_edge"
make_beta "$tree" $'[dev-dependencies]\npigeon-alpha = { path = "../alpha" }'
expect_fail "a package that reaches crypto through a dev-dependency" "\`pigeon-beta\` links \`pigeon-crypto\`" "$tree"

tree=$(make_tree holder-dev-edges)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" "$dev_edge"
expect_pass "crypto and a dependent each enable the holder feature" "$tree"
tree=$(make_tree holder-transitive-edges)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" $'[dependencies]\npigeon-crypto = { path = "../crypto" }\n\n'"$dev_edge"
make_beta "$tree" $'[dependencies]\npigeon-alpha = { path = "../alpha" }\n\n'"$dev_edge"
expect_pass "a transitive dependent with its own dev edge" "$tree"
tree=$(make_tree holder-renamed-target-edge)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
alpha_edge "$tree" $'[target."cfg(unix)".dev-dependencies]\ncrypto_alias = { package = "pigeon-crypto", path = "../crypto", features = ["test-support"] }'
expect_pass "a renamed target dev-dependency enables the holder feature" "$tree"
tree=$(make_tree holder-inherited-rename)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
printf '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\ncrypto_alias = { package = "pigeon-crypto", path = "crates/crypto" }\n' >"$tree/Cargo.toml"
alpha_edge "$tree" $'[dev-dependencies]\ncrypto_alias = { workspace = true, features = ["test-support"] }'
expect_pass "an inherited renamed dev-dependency enables the holder feature" "$tree"
tree=$(make_tree holder-inherited-rename-missing)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
printf '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\ncrypto_alias = { package = "pigeon-crypto", path = "crates/crypto" }\n' >"$tree/Cargo.toml"
alpha_edge "$tree" $'[dependencies]\ncrypto_alias = { workspace = true }'
expect_fail "an inherited renamed normal dependency reaches crypto" "$alpha_links" "$tree"

# The packages come from `[workspace].members`, not from a folder glob: a member
# outside crates/ and apps/ is checked too, and a member list the check cannot
# read is an error, never a smaller set.
make_extra() { # make_extra <tree> <dir> <manifest tail>: a member outside crates/ and apps/
    mkdir -p "$1/$2/src"
    printf '[package]\nname = "pigeon-extra"\nversion = "0.0.0"\n\n%s\n' "$3" >"$1/$2/Cargo.toml"
    printf 'pub fn light() {}\n' >"$1/$2/src/lib.rs"
}
extra_reach=$'[dependencies]\npigeon-crypto = { path = "../../crates/crypto" }'
extra_edge=$'[dev-dependencies]\npigeon-crypto = { path = "../../crates/crypto", features = ["test-support"] }'
tree=$(make_tree holder-member-outside)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
make_extra "$tree" tools/extra "$extra_reach"
printf '[workspace]\nmembers = ["crates/*", "tools/extra"]\n' >"$tree/Cargo.toml"
expect_fail "a member outside crates and apps that reaches crypto without the edge" "\`pigeon-extra\` links \`pigeon-crypto\`" "$tree"
tree=$(make_tree holder-member-outside-glob)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
make_extra "$tree" tools/extra "$extra_reach"
printf '[workspace]\nmembers = ["crates/*", "tools/*"]\n' >"$tree/Cargo.toml"
expect_fail "a globbed member outside crates and apps without the edge" "\`pigeon-extra\` links \`pigeon-crypto\`" "$tree"
tree=$(make_tree holder-member-outside-edge)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
make_extra "$tree" tools/extra "$extra_reach"$'\n\n'"$extra_edge"
printf '[workspace]\nmembers = ["crates/*", "tools/extra"]\n' >"$tree/Cargo.toml"
expect_pass "a member outside crates and apps with its own edge" "$tree"
tree=$(make_tree holder-glob-excluded)
make_crypto "$tree" "$holder_feature"$'\n\n'"$self_edge"
make_extra "$tree" tools/extra "$extra_reach"
printf '[workspace]\nmembers = ["crates/*", "tools/*"]\nexclude = ["tools/extra"]\nresolver = "3"\n' >"$tree/Cargo.toml"
mkdir -p "$tree/tools/kept/src"
printf '[package]\nname = "pigeon-kept"\nversion = "0.0.0"\n' >"$tree/tools/kept/Cargo.toml"
expect_pass "a globbed directory below exclude is not a member" "$tree"
tree=$(make_tree holder-no-root-manifest)
rm "$tree/Cargo.toml"
expect_fail "no root Cargo.toml" "does not exist: the holder check reads [workspace].members" "$tree"
tree=$(make_tree holder-no-members)
printf '[workspace]\nresolver = "3"\n' >"$tree/Cargo.toml"
expect_fail "no members list" "no [workspace].members list of paths" "$tree"
tree=$(make_tree holder-member-without-manifest)
printf '[workspace]\nmembers = ["crates/*", "tools/missing"]\n' >"$tree/Cargo.toml"
expect_fail "a member without Cargo.toml" "tools/missing/Cargo.toml does not exist" "$tree"
tree=$(make_tree holder-glob-matches-nothing)
printf '[workspace]\nmembers = ["crates/*", "nowhere/*"]\n' >"$tree/Cargo.toml"
expect_fail "a member glob that matches nothing" "pattern \`nowhere/*\` matches no directory" "$tree"

# --- the merged form `binary(it) & test(/^x::/)` ----------------
# A per-crate test merge turns the integration binaries of a crate into the modules of
# one `tests/it/main.rs` binary. nextest refuses a `binary()` term that names no binary,
# so each merge rewrites its crate terms in one change; the checker reads the merged form
# before any crate has it. The merged fixture is its own tree, so no copy of `good` changes.
make_merged_tree() { # make_merged_tree <name>: the good tree plus a merged `it` binary and its terms
    local tree
    tree=$(make_tree "$1")
    mkdir -p "$tree/crates/alpha/tests/it"
    printf 'mod support;\nmod argon_module;\nmod ui_module;\nmod light_module;\n' >"$tree/crates/alpha/tests/it/main.rs"
    printf 'pub fn definition_only() {}\n' >"$tree/crates/alpha/tests/it/support.rs"
    printf '#[test]\nfn heavy() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/it/argon_module.rs"
    printf '#[test]\nfn ui() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/it/ui_module.rs"
    printf '#[test]\nfn light() {}\n' >"$tree/crates/alpha/tests/it/light_module.rs"
    replace_in "$tree/.config/nextest.toml" 'package(pigeon-alpha) & binary(nested_it)' \
        'package(pigeon-alpha) & (binary(nested_it) | (binary(it) & test(/^argon_module::/)) | (binary(it) & test(/^ui_module::/)))'
    printf '%s\n' "$tree"
}
# The module that plays the heavy one; it starts a nested cargo (`trybuild`), the only marker left.
merged_argon_term='(binary(it) & test(/^argon_module::/))'

merged=$(make_merged_tree merged-good)
expect_pass "a merged it binary whose modules sit in their groups" "$merged"

# A merged module that needs a group and has none.
tree=$(make_merged_tree merged-plant-outside)
printf 'mod planted;\n' >>"$tree/crates/alpha/tests/it/main.rs"
printf '#[test]\nfn planted() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/it/planted.rs"
expect_fail "a heavy module of the merged binary outside every group" "pigeon-alpha binary it, module 'planted'" "$tree"
expect_fail "its message names the group" "needs group \`nested-cargo\` but is in no group" "$tree"
printf '#[test]\nfn planted() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/it/planted.rs"
expect_fail "a nested-cargo module of the merged binary outside every group" "needs group \`nested-cargo\` but is in no group" "$tree"

# One module in the group does not cover another one: a term names its module, not the binary.
tree=$(make_merged_tree merged-sibling-uncovered)
replace_in "$tree/.config/nextest.toml" " | $merged_argon_term" ''
expect_fail "a module whose term was dropped, with a sibling still grouped" "binary it, module 'argon_module'" "$tree"

# A merged term that names a module the binary does not have is refused, also when the
# module exists under src/ (the binary is the place the term reads).
tree=$(make_merged_tree merged-ghost-module)
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" "$merged_argon_term | (binary(it) & test(/^no_such_module::/))"
expect_fail "a merged term naming a missing module" "package \`pigeon-alpha\` binary \`it\` has no module \`no_such_module\`" "$tree"
tree=$(make_merged_tree merged-module-only-in-src)
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" "$merged_argon_term | (binary(it) & test(/^wrap::/))"
expect_fail "a merged term naming a module that is in src/ only" "binary \`it\` has no module \`wrap\`" "$tree"
tree=$(make_merged_tree merged-ghost-binary-after-merge)
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" "binary(argon_module)"
expect_fail "an old per-file binary term after the merge" "has no test binary \`argon_module\`" "$tree"

# A whole-binary term covers every module; a nested module term covers only that module.
tree=$(make_merged_tree merged-whole-binary)
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" 'binary(it)'
expect_pass "binary(it) alone covers the modules (the nested-cargo one is caught earlier)" "$tree"
tree=$(make_merged_tree merged-nested-term)
mkdir -p "$tree/crates/alpha/tests/it/argon_module"
printf 'mod inner;\n#[test]\nfn heavy() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/it/argon_module.rs"
printf '#[test]\nfn inner() {}\n' >"$tree/crates/alpha/tests/it/argon_module/inner.rs"
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" '(binary(it) & test(/^argon_module::inner::/))'
expect_fail "test(/^x::y::/) does not cover the tests of x itself" "binary it, module 'argon_module'" "$tree"
replace_in "$tree/.config/nextest.toml" '(binary(it) & test(/^argon_module::inner::/))' '(binary(it) & test(/^argon_module::/))'
expect_pass "test(/^x::/) covers x and the modules below it" "$tree"

# Markers in the root of the binary belong to no module: only a whole-binary term covers them.
tree=$(make_merged_tree merged-root-marker)
printf 'fn root_helper() { let _ = trybuild::TestCases::new(); }\n' >>"$tree/crates/alpha/tests/it/main.rs"
expect_fail "a heavy marker in the root of the merged binary" "binary it, module '' " "$tree"
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" 'binary(it)'
expect_pass "the same root marker with a whole-binary term" "$tree"

# A helper at the root of the merged binary: before the merge each binary declared its
# own helper, so its markers counted for it; now the module that names it is marked.
make_helper_tree() { # make_helper_tree <name> <caller source>: heavy support, one caller module
    local tree
    tree=$(make_merged_tree "$1")
    printf 'mod caller;\n' >>"$tree/crates/alpha/tests/it/main.rs"
    printf 'pub fn open() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/it/support.rs"
    printf '%s\n#[test]\nfn x() { open(); }\n' "$2" >"$tree/crates/alpha/tests/it/caller.rs"
    printf '%s\n' "$tree"
}
tree=$(make_helper_tree merged-helper-crate-path 'use crate::support::open;')
expect_fail "a light-looking module that calls a heavy root helper by crate::" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-super-path 'use super::support::open;')
expect_fail "a light-looking module that calls a heavy root helper by super::" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-braces 'use crate::{light_module, support::open};')
expect_fail "a module that names the helper inside crate::{..}" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-covered 'use crate::support::open;')
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" "$merged_argon_term | (binary(it) & test(/^caller::/)) | (binary(it) & test(/^support::/))"
expect_pass "the helper and its caller inside the group" "$tree"
tree=$(make_helper_tree merged-helper-not-named 'use crate::light_module;')
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" "$merged_argon_term | (binary(it) & test(/^support::/))"
expect_pass "a module that does not name the heavy helper is not marked by it" "$tree"
tree=$(make_helper_tree merged-helper-in-comment '// crate::support::open() is the heavy one')
replace_in "$tree/.config/nextest.toml" "$merged_argon_term" "$merged_argon_term | (binary(it) & test(/^support::/))"
expect_pass "a comment that names the helper marks nothing" "$tree"
tree=$(make_helper_tree merged-helper-through-helper 'use crate::middle::forward;')
printf 'mod middle;\n' >>"$tree/crates/alpha/tests/it/main.rs"
printf 'pub fn forward() { crate::support::open(); }\n' >"$tree/crates/alpha/tests/it/middle.rs"
expect_fail "a module that reaches the heavy helper through another helper" "binary it, module 'caller'" "$tree"

# Every other way a module reaches a helper over-groups or is read, never a miss: a glob of
# the root names every module, a use list is read at any depth, and the root of the binary
# (a `use` that re-exports the helper, a macro or a function that names it) reaches all.
tree=$(make_helper_tree merged-helper-super-glob 'use super::*;')
expect_fail "a module that globs the binary root reaches the heavy helper" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-crate-glob 'use crate::*;')
expect_fail "a module that globs the crate root reaches the heavy helper" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-glob-in-list 'use crate::{light_module, *};')
expect_fail "a glob inside a use list reaches the heavy helper" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-nested-list 'use crate::{light_module::{self}, support::{open}};')
expect_fail "a nested use list that holds the helper" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-super-list 'use super::{light_module, support};')
expect_fail "a super:: use list that holds the helper" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-self-path 'fn go() { self::support::open(); }')
expect_fail "a self:: path to the helper" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-root-reexport 'use crate::open;')
printf 'pub use support::open;\n' >>"$tree/crates/alpha/tests/it/main.rs"
expect_fail "a module that calls a helper function re-exported by the root" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-root-macro 'fn go() { heavy!(); }')
cat >>"$tree/crates/alpha/tests/it/main.rs" <<'RUST'
macro_rules! heavy { () => { $crate::support::open() }; }
RUST
expect_fail "a module that calls a root macro that names the helper" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-root-fn 'fn go() { crate::run_heavy(); }')
printf 'pub fn run_heavy() { support::open(); }\n' >>"$tree/crates/alpha/tests/it/main.rs"
expect_fail "a module that calls a root function that names the helper by a root-relative path" "binary it, module 'caller'" "$tree"

# A path root bound to another name hides every path through it: read as a glob.
tree=$(make_helper_tree merged-helper-renamed-crate $'use crate as root;\nfn go() { root::support::open(); }')
expect_fail "a module that renames the crate root and calls the helper through it" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-renamed-super $'use super as up;\nfn go() { up::support::open(); }')
expect_fail "a module that renames super and calls the helper through it" "binary it, module 'caller'" "$tree"
tree=$(make_helper_tree merged-helper-renamed-self $'extern crate self as me;\nfn go() { me::support::open(); }')
expect_fail "a module that binds extern crate self and calls the helper through it" "binary it, module 'caller'" "$tree"

# Macros reach a module with no path: a helper that exports macros is reached by all.
make_macro_tree() { # make_macro_tree <name> <attribute lines before mod support;> <attribute before the macro> <call>
    local tree
    tree=$(make_merged_tree "$1")
    replace_in "$tree/crates/alpha/tests/it/main.rs" 'mod support;' "$2mod support;"
    printf 'mod caller;\n' >>"$tree/crates/alpha/tests/it/main.rs"
    printf '%smacro_rules! build { () => { trybuild::TestCases::new() }; }\n' "$3" >"$tree/crates/alpha/tests/it/support.rs"
    printf '#[test]\nfn x() { %s }\n' "$4" >"$tree/crates/alpha/tests/it/caller.rs"
    printf '%s\n' "$tree"
}
tree=$(make_macro_tree merged-macro-use '#[macro_use]'$'\n' '' 'build!();')
expect_fail "a #[macro_use] helper whose macro starts a nested cargo, called by its bare name" "binary it, module 'caller'" "$tree"
tree=$(make_macro_tree merged-macro-use-second-attribute $'#[allow(unused_macros)]\n#[macro_use]\n' '' 'build!();')
expect_fail "#[macro_use] after another attribute of the module" "binary it, module 'caller'" "$tree"
tree=$(make_macro_tree merged-macro-export '' $'#[macro_export]\n' 'crate::build!();')
expect_fail "a #[macro_export] macro called as crate::name!()" "binary it, module 'caller'" "$tree"
tree=$(make_macro_tree merged-macro-grouped '#[macro_use]'$'\n' '' 'build!();')
# Every module may expand the macro, so every module of the binary needs nested-cargo.
replace_in "$tree/.config/nextest.toml" 'test(/^ui_module::/)))' 'test(/^ui_module::/)) | binary(it))'
expect_pass "every module of the binary inside nested-cargo, the macro helper included" "$tree"
tree=$(make_macro_tree merged-macro-partly-grouped '#[macro_use]'$'\n' '' 'build!();')
replace_in "$tree/.config/nextest.toml" 'test(/^ui_module::/)))' \
    'test(/^ui_module::/)) | (binary(it) & test(/^caller::/)) | (binary(it) & test(/^support::/)))'
expect_fail "a module that is not grouped while another one is, under a macro helper" "binary it, module 'light_module'" "$tree"
tree=$(make_macro_tree merged-macro-private '' '' 'let _ = 1;')
replace_in "$tree/.config/nextest.toml" 'test(/^ui_module::/)))' 'test(/^ui_module::/)) | (binary(it) & test(/^support::/)))'
expect_pass "a macro that is neither exported nor #[macro_use] reaches no module" "$tree"

# Other `tests/<dir>/main.rs` binaries are not split: the `tests/<dir>/main.rs` cases above keep one unit.
# A `tests/it.rs` file is not the merged layout (its modules would be separate binaries).
tree=$(make_tree it-as-a-file)
printf '#[test]\nfn x() { let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/it.rs"
expect_fail "tests/it.rs is an ordinary binary" "pigeon-alpha binary it (" "$tree"

# --- the real repository --------------------------------------------------------------
expect_pass "the real repository" "$root"

if [[ $failures -ne 0 ]]; then
    echo "nextest-groups selftest: $failures of $cases case(s) FAILED" >&2
    completed=1
    exit 1
fi
completed=1
echo "nextest-groups selftest: all $cases cases passed"
