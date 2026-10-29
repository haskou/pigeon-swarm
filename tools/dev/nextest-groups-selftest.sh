#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/nextest-groups-check.py (card PS-633), with
# one planted-bug control per way a heavy test can slip out of its nextest group
# and per way the nextest config can be loosened.
# Run: bash tools/dev/nextest-groups-selftest.sh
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

# --- the good fixture workspace -----------------------------------------------
mkdir -p "$work/good/.config" "$work/good/crates/alpha/src" "$work/good/crates/alpha/tests/support"
cat >"$work/good/.config/nextest.toml" <<'EOF'
[test-groups]
nested-cargo = { max-threads = 1 }
argon2-heavy = { max-threads = 2 }

[profile.default]
test-threads = 4
slow-timeout = { period = "30s", terminate-after = 4 }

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
expect_pass "the good fixture workspace" "$work/good"

# --- planted heavy tests outside a group -----------------------------------------
tree=$(make_tree plant-binary)
printf '#[test]\nfn planted() { create_password_only(); }\n' >"$tree/crates/alpha/tests/planted.rs"
expect_fail "a real-Argon2 binary outside the group" "pigeon-alpha binary planted" "$tree"
expect_fail "its message names the group" "needs group \`argon2-heavy\` but is in no group" "$tree"

tree=$(make_tree plant-helper)
printf 'pub fn root() { let _l = exclusive_memory_lock(); }\n' >"$tree/crates/alpha/tests/support/mod.rs"
expect_fail "a heavy helper module of a light binary" "pigeon-alpha binary plain" "$tree"

tree=$(make_tree plant-helper-nested-mod)
mkdir -p "$tree/crates/alpha/tests/deep"
printf 'mod inner;\n' >"$tree/crates/alpha/tests/deep/mod.rs"
printf 'pub fn root() { strengthen_now(); }\n' >"$tree/crates/alpha/tests/deep/inner.rs"
printf 'mod deep;\n#[test]\nfn x() {}\n' >"$tree/crates/alpha/tests/viadeep.rs"
expect_fail "a heavy module two levels below a binary" "pigeon-alpha binary viadeep" "$tree"

tree=$(make_tree plant-main-rs-binary)
mkdir -p "$tree/crates/alpha/tests/folder"
printf '#[test]\nfn x() { pw_key(); }\n' >"$tree/crates/alpha/tests/folder/main.rs"
expect_fail "a tests/<dir>/main.rs binary" "pigeon-alpha binary folder" "$tree"

# PS-678: pigeon-node's integration tests are modules of one `tests/<dir>/main.rs`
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
printf 'pub fn root() { pw_key(); }\n' >"$tree/crates/alpha/tests/merged/helper/mod.rs"
expect_fail "a heavy helper directory of a merged main.rs binary" "pigeon-alpha binary merged" "$tree"
printf 'pub fn root() {}\n' >"$tree/crates/alpha/tests/merged/helper/mod.rs"
printf '#[test]\nfn y() { strengthen_now(); }\n' >"$tree/crates/alpha/tests/merged/heavy.rs"
expect_fail "a heavy module file of a merged main.rs binary" "pigeon-alpha binary merged" "$tree"

# PS-658 / SE-PS657 F1: the `kdf_slots` copies of store, cli and sdk expose
# `take_slot`; a test that takes a slot runs a derivation (256 MiB).
tree=$(make_tree plant-take-slot)
printf '#[test]\nfn planted() { let _slot = take_slot(); }\n' >"$tree/crates/alpha/tests/slot_user.rs"
expect_fail "a binary that calls take_slot outside the group" "pigeon-alpha binary slot_user" "$tree"
expect_fail "its message names the group (take_slot)" "needs group \`argon2-heavy\` but is in no group" "$tree"

tree=$(make_tree plant-unit-file)
mkdir -p "$tree/crates/alpha/src/ledger"
printf '#[test]\nfn x() { reduce_memory_use(); }\n' >"$tree/crates/alpha/src/ledger/tests.rs"
expect_fail "a unit-test file outside the group" "module 'ledger::tests'" "$tree"

tree=$(make_tree plant-inline-module)
printf '\n#[cfg(test)]\nmod more_tests {\n    #[test]\n    fn x() { change_password(); }\n}\n' >>"$tree/crates/alpha/src/wrap.rs"
expect_fail "a second inline test module outside the group" "module 'wrap::more_tests'" "$tree"

tree=$(make_tree plant-cfg-test-file)
printf '#[test]\nfn x() { unlock_password_only(); }\n' >"$tree/crates/alpha/src/hidden_vectors.rs"
printf '#[cfg(test)]\nmod hidden_vectors;\n' >>"$tree/crates/alpha/src/lib.rs"
expect_fail "a #[cfg(test)] mod file with a plain name" "module 'hidden_vectors'" "$tree"

tree=$(make_tree plant-cfg-test-child)
mkdir -p "$tree/crates/alpha/src/hidden_dir"
printf 'mod child;\n' >"$tree/crates/alpha/src/hidden_dir/mod.rs"
printf '#[test]\nfn x() { unlock_password_only(); }\n' >"$tree/crates/alpha/src/hidden_dir/child.rs"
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

tree=$(make_tree plant-both)
printf '#[test]\nfn x() { create_password_only(); let _ = trybuild::TestCases::new(); }\n' >"$tree/crates/alpha/tests/both.rs"
replace_in "$tree/.config/nextest.toml" '  binary(argon_it) |' '  binary(argon_it) | binary(both) |'
expect_fail "a test that is both must be in nested-cargo" "binary both" "$tree"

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
    printf '\n#[cfg(%s)]\nmod probe_tests {\n    #[test]\n    fn x() { create_password_only(); }\n}\n' "$gate" >>"$tree/crates/alpha/src/wrap.rs"
    expect_fail "an inline test module gated by cfg($gate)" "module 'wrap::probe_tests'" "$tree"
done

tree=$(make_tree plant-cfg-inline-extra-attribute)
printf '\n#[cfg(all(test, unix))]\n#[allow(dead_code)]\npub(crate) mod probe_tests {\n    #[test]\n    fn x() { create_password_only(); }\n}\n' >>"$tree/crates/alpha/src/wrap.rs"
expect_fail "a pub(crate) gated module with another attribute" "module 'wrap::probe_tests'" "$tree"

for gate in 'all(test, unix)' 'any(test, feature = "test-support")' 'any(unix, not(test))'; do
    tree=$(make_tree "plant-cfg-file-$cases")
    printf '#[test]\nfn x() { unlock_password_only(); }\n' >"$tree/crates/alpha/src/hidden_vectors.rs"
    printf '#[cfg(%s)]\nmod hidden_vectors;\n' "$gate" >>"$tree/crates/alpha/src/lib.rs"
    expect_fail "a file module gated by cfg($gate)" "module 'hidden_vectors'" "$tree"
done

tree=$(make_tree plant-cfg-file-child)
mkdir -p "$tree/crates/alpha/src/hidden_dir"
printf 'mod child;\n' >"$tree/crates/alpha/src/hidden_dir/mod.rs"
printf '#[test]\nfn x() { unlock_password_only(); }\n' >"$tree/crates/alpha/src/hidden_dir/child.rs"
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
replace_in "$tree/.config/nextest.toml" 'test-threads = 4' '# test-threads = 4'
expect_fail "no test-threads" "test-threads must be 4" "$tree"

tree=$(make_tree wide-thread-cap)
replace_in "$tree/.config/nextest.toml" 'test-threads = 4' 'test-threads = 8'
expect_fail "test-threads 8" "test-threads must be 4, is 8" "$tree"

tree=$(make_tree wide-argon-group)
replace_in "$tree/.config/nextest.toml" 'argon2-heavy = { max-threads = 2 }' 'argon2-heavy = { max-threads = 3 }'
expect_fail "argon2-heavy widened to 3" "argon2-heavy\` max-threads must be 2, is 3" "$tree"

tree=$(make_tree wide-nested-group)
replace_in "$tree/.config/nextest.toml" 'nested-cargo = { max-threads = 1 }' 'nested-cargo = { max-threads = 2 }'
expect_fail "nested-cargo widened to 2" "nested-cargo\` max-threads must be 1, is 2" "$tree"

tree=$(make_tree missing-group)
replace_in "$tree/.config/nextest.toml" 'nested-cargo = { max-threads = 1 }' ''
expect_fail "the nested-cargo group removed" "has no \`nested-cargo\` group" "$tree"

tree=$(make_tree extra-group)
replace_in "$tree/.config/nextest.toml" '[profile.default]' 'other = { max-threads = 9 }
[profile.default]'
expect_fail "an unknown group" "test group \`other\` is not one of" "$tree"

tree=$(make_tree hidden-skip)
replace_in "$tree/.config/nextest.toml" 'test-threads = 4' 'test-threads = 4
default-filter = "not binary(argon_it)"'
expect_fail "a default-filter that hides tests" "default-filter hides tests" "$tree"

tree=$(make_tree group-with-retries)
replace_in "$tree/.config/nextest.toml" 'test-group = "nested-cargo"' 'test-group = "nested-cargo"
retries = 5'
expect_fail "a retry added to a group override" "keep it to filter and test-group" "$tree"

# PS-713: a hung test must end. Each plant removes or loosens one piece of the timeout.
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

# PS-713 review round 2: time bounds and retries are a closed allowlist. Each escape
# below passed the first checker; each is a permanent fixture so no change reopens it.
plant_override() { # plant_override <tree> <toml appended to nextest.toml>
    printf '%s\n' "$2" >>"$1/.config/nextest.toml"
}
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
replace_in "$tree/.config/nextest.toml" 'test-threads = 4' 'test-threads = 4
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

# --- the real repository --------------------------------------------------------------
expect_pass "the real repository" "$root"

if [[ $failures -ne 0 ]]; then
    echo "nextest-groups selftest: $failures of $cases case(s) FAILED" >&2
    completed=1
    exit 1
fi
completed=1
echo "nextest-groups selftest: all $cases cases passed"
