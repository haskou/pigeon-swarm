#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of the compiler oracle of the clippy stage, tools/dev/lint-oracle.sh (SL-HOLD-PS956).
# Needs cargo, just, python3 and the target components of the image: run it through ./dev
# (`./dev bash tools/dev/lint-oracle-selftest.sh`, the step of `just ci-selftest`). A missing tool is a
# failure, never a skipped case.
#
# Every case runs the real oracle with real cargo, from a scratch copy of the repository files it reads
# (the justfile, the toolchain pin, the scripts of tools/dev), so a route that works on the planted crates
# works the way it would on the gate. The planted flag text is assembled at run time, so no file of this
# folder spells a flag that a reader could take for a flag of the build (ADR 0029, row 6).
#
#   C1-C24  routes by which a flag, a wrapper or a variable could change what the compiler refuses: the
#           oracle must name exactly the passes and cases that the route breaks, and no other;
#   C25     `just guards-self-tests` runs its clippy row on the guard tool only behind a green oracle: the real recipe, the
#           real oracle and a cap in the environment; the justfile without the dependency makes the case red;
#   J1, J1b, J5-J16  the same routes through the real `ci` and `clippy` recipes (`just ci` with the stage list reduced
#           to `clippy`): the stage fails with the oracle's message and no clippy row starts; J10-J15 are the
#           `JUST_` namespace, J16 a global `set working-directory`. The `ci` recipe starts each stage under
#           `env -i` with a literal list of names: a variable of the outer process or of a `BASH_ENV`
#           file (J9, J14, J15) no longer reaches the stage, so those cases expect a green oracle and the
#           first clippy row; J1, J1b plant into the `env -i` list and still expect the red oracle;
#   R1-R15  shapes of the recipes that only their text can show: the oracle refuses a recipe that is not
#           the reviewed one (R12 and R13 edit a row in the recipe only, CLIPPY_ROWS unchanged; R14 and R15 are
#           the `guards-self-tests` recipe);
#   K1-K3   malformed input: an option the oracle does not read, an empty list, and a cargo whose failing
#           output is 300 KB stop or name every case with a message.
# Every run ends with exactly one closing line (`all N passes ok` or `FAILED, N check(s) did not hold`, N the
# number of named lines): every case checks it (`closing_line_ok`).
# A route that turns out inert on the pinned cargo and rustc has a case that asserts the planted code is
# still refused and prints the route as inert; it never invents a mechanism.

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
# shellcheck source=tools/dev/clippy-rows-selftest.sh
source "$here/clippy-rows-selftest.sh"

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }

for tool in cargo just python3 rustc sccache; do
    command -v "$tool" >/dev/null || { echo "lint oracle self-test: $tool is not installed (run it through ./dev)" >&2; exit 2; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$root"
host_triple=$(rustc -vV | sed -n 's/^host: //p')
[[ -n $host_triple ]] || { echo "lint oracle self-test: rustc names no host" >&2; exit 2; }
cargo_real=$(command -v cargo)

# ---------------------------------------------------------------------------
# Flag text, assembled at run time.
# ---------------------------------------------------------------------------
dash=-
cap_allow="${dash}${dash}cap-$(printf '%s' lints)=allow"
cap_warn="${dash}${dash}cap-$(printf '%s' lints)=warn"
cap_deny="${dash}${dash}cap-$(printf '%s' lints)=deny"
allow_flag="${dash}A"
force_warn_flag="${dash}${dash}force-warn"
lint_method="clippy::disallowed_$(printf '%s' methods)"
lint_type="clippy::disallowed_$(printf '%s' types)"
lint_leaf="clippy::undocumented_unsafe_$(printf '%s' blocks)"

# write_args <file> <argument>...: an argument file, one argument per line.
write_args() {
    local file=$1
    shift
    printf '%s\n' "$@" >"$file"
}

# ---------------------------------------------------------------------------
# The expected passes, derived here from CLIPPY_ROWS with code of its own (not the oracle's reader), in the
# order of their first row and in the names the oracle prints.
# ---------------------------------------------------------------------------
printf '%s\n' "${CLIPPY_ROWS[@]#*|}" | python3 -I -c '
import sys

names = []
for line in sys.stdin:
    tokens = line.split()
    target = tokens[tokens.index("--target") + 1] if "--target" in tokens else "host"
    profile = "release" if "--release" in tokens else "dev"
    name = f"{target}, profile {profile}"
    if "--all-targets" in tokens:
        name += ", all-targets"
    if name not in names:
        names.append(name)
print("\n".join(names))
' >"$work/passes.txt"
[[ $(grep -c . "$work/passes.txt") -ge 2 ]] || { echo "lint oracle self-test: fewer than two passes derived from the rows" >&2; exit 2; }

# The verifier of one oracle run: the lines it names against the lines a route must make it name.
cat >"$work/verify.py" <<'PY'
import sys

passes_file, output_file, host, flags_spec, forbid_spec, ban_spec, leaf_spec, stable_spec = sys.argv[1:9]
passes = [line for line in open(passes_file, encoding="utf-8").read().split("\n") if line]
output = open(output_file, encoding="utf-8").read().split("\n")


def select(spec):
    if spec == "all":
        return list(passes)
    if spec == "none":
        return []
    kind, _, value = spec.partition(":")
    if kind == "target":
        wanted = {host, "host"} if value == "host" else {value}
        return [name for name in passes if name.split(", ")[0] in wanted]
    if kind == "profile":
        return [name for name in passes if name.split(", ")[1] == "profile " + value]
    raise SystemExit("verify: unknown spec " + spec)


message_flags = "lint oracle: effective compiler flags on target {} are not empty"
message_case = "lint oracle: target {}: case {} did not refuse the planted code"
want = []
failing = set()
for case, spec in (
    ("flags", flags_spec),
    ("forbid", forbid_spec),
    ("ban", ban_spec),
    ("leaf", leaf_spec),
    ("stable", stable_spec),
):
    unrefused_flags = spec.startswith("norefuse:")
    cap_allow_spec = spec.startswith("capallow:")
    names = select(spec.removeprefix("norefuse:").removeprefix("capallow:"))
    for name in names:
        failing.add(name)
        # A cap at allow in the flags of the wasm target makes cargo fail while it learns the target
        # (`--print=file-names` missing), before the build script runs: red without the marker.
        wasm_probe_fails = cap_allow_spec and name.split(", ")[0] == "wasm32-unknown-unknown"
        if case == "flags" and not unrefused_flags and not wasm_probe_fails:
            want.append(message_flags.format(name))
        else:
            want.append(message_case.format(name, case))
got = [
    line
    for line in output
    if line.startswith("lint oracle: effective compiler flags on target ")
    or (line.startswith("lint oracle: target ") and line.endswith(" did not refuse the planted code"))
]
problems = []
if sorted(want) != sorted(got):
    problems.append("named lines differ.\n  want: " + "\n        ".join(sorted(want)) + "\n  got:  " + "\n        ".join(sorted(got)))
ok_want = [name for name in passes if name not in failing]
ok_got = [line[len("lint oracle: ok "):] for line in output if line.startswith("lint oracle: ok ")]
if ok_want != ok_got:
    problems.append("ok lines differ.\n  want: " + "; ".join(ok_want) + "\n  got:  " + "; ".join(ok_got))
if problems:
    print("\n".join(problems))
    sys.exit(1)
PY

# ---------------------------------------------------------------------------
# Scratch roots and the oracle runner.
# ---------------------------------------------------------------------------
# make_scratch <name>: sets $scratch to a root holding the files the oracle and the recipes read.
make_scratch() {
    scratch=$work/$1
    rm -rf "$scratch"
    mkdir -p "$scratch/tools/dev"
    cp "$root/justfile" "$root/rust-toolchain.toml" "$scratch/"
    cp "$here/lint-oracle.sh" "$here/clippy-rows-selftest.sh" "$scratch/tools/dev/"
}

# run_oracle <scratch> [env argument]...: runs the oracle of the scratch root from a foreign working directory;
# sets $out (stdout and stderr) and $code.
run_oracle() {
    local base=$1
    shift
    code=0
    out=$(cd "$work" && env "$@" bash "$base/tools/dev/lint-oracle.sh" 2>&1) || code=$?
}

# closing_line_ok <output>: exactly one closing line, and when it is the FAILED one its number is the number
# of named lines (the failures the oracle counts are the lines it prints).
closing_line_ok() {
    local text=$1 closings failed_count named
    closings=$(grep -cE '^lint oracle: (all [0-9]+ passes ok|FAILED, [0-9]+ check\(s\) did not hold)$' <<<"$text" || true)
    [[ $closings -eq 1 ]] || { echo "the output has $closings closing lines, want exactly one"; return 1; }
    if grep -qE '^lint oracle: FAILED, ' <<<"$text"; then
        failed_count=$(sed -n 's/^lint oracle: FAILED, \([0-9]*\) check(s) did not hold$/\1/p' <<<"$text")
        named=$(grep -cE "^lint oracle: (effective compiler flags on target .* are not empty|target .*: case [a-z]+ did not refuse the planted code|recipe [a-z-]+ (is not the reviewed text|cannot be shown)|clippy row .*: the oracle does not read |the clippy rows give no pass|the oracle stopped on an unexpected error|the oracle cannot prepare)" <<<"$text" || true)
        [[ $failed_count -eq $named ]] || { echo "the closing line counts $failed_count checks, the output names $named"; return 1; }
    else
        ! grep -qE '^lint oracle: (effective compiler flags|target .*: case|recipe |clippy row |the clippy rows|the oracle )' <<<"$text" \
            || { echo "the closing line says ok, the output names a failure"; return 1; }
    fi
}

# check_run <label> <flags spec> <forbid spec> <ban spec> <leaf spec> [stable spec]: the last run named exactly these passes.
# A spec is all, none, target:<triple> (host stands for the host triple and for the plain host run),
# profile:<dev|release>, norefuse:<spec> for the flags case when it fails without its marker, or
# capallow:<spec> for the flags case when the flag is a cap at allow (on the wasm target cargo then fails
# while it learns the target, before the build script runs, so that pass is named without the marker).
check_run() {
    local label=$1 want_code=0 spec verdict closing
    shift
    [[ $# -ge 5 ]] || set -- "$@" none
    for spec in "$@"; do
        [[ $spec == none ]] || want_code=1
    done
    printf '%s\n' "$out" >"$work/last.out"
    if [[ $code -eq 2 ]]; then
        fail "$label: the oracle stopped with a usage error: $(head -n 3 "$work/last.out")"
        return 0
    fi
    if [[ $want_code -eq 0 && $code -ne 0 ]] || [[ $want_code -eq 1 && $code -eq 0 ]]; then
        fail "$label: exit $code, want $([[ $want_code -eq 0 ]] && echo 0 || echo non-zero): $(head -n 4 "$work/last.out")"
        return 0
    fi
    if ! closing=$(closing_line_ok "$out"); then
        fail "$label: $closing"
    elif verdict=$(python3 -I "$work/verify.py" "$work/passes.txt" "$work/last.out" "$host_triple" "$@"); then
        echo "ok: $label"
    else
        fail "$label: $verdict"
    fi
}

# route <label> <flags> <forbid> <ban> <leaf> [stable] -- <env argument>...: a case on a fresh scratch root.
route() {
    local label=$1 specs=("$2" "$3" "$4" "$5")
    shift 5
    if [[ $1 != -- ]]; then
        specs+=("$1")
        shift
    fi
    shift
    make_scratch route
    run_oracle "$scratch" "$@"
    check_run "$label" "${specs[@]}"
}

# ---------------------------------------------------------------------------
# C1: clean.
# ---------------------------------------------------------------------------
make_scratch clean
run_oracle "$scratch" "PATH=$PATH"
check_run "C1 clean: one ok line per distinct (target, profile, all-targets) tuple of the rows, in order" none none none none
grep -qxF "lint oracle: all $(grep -c . "$work/passes.txt") passes ok" "$work/last.out" || fail "C1 clean: no closing line"

# ---------------------------------------------------------------------------
# C2-C9: a flag file under RUSTFLAGS=@file.
# ---------------------------------------------------------------------------
write_args "$work/cap-allow.args" "$cap_allow"
write_args "$work/cap-warn.args" "$cap_warn"
write_args "$work/cap-deny.args" "$cap_deny"
write_args "$work/allow-both.args" "$allow_flag" "$lint_method" "$allow_flag" "$lint_type"
write_args "$work/allow-types.args" "$allow_flag" "$lint_type"
write_args "$work/force-both.args" "$force_warn_flag" "$lint_method" "$force_warn_flag" "$lint_type"
write_args "$work/allow-leaf.args" "$allow_flag" "$lint_leaf"
write_args "$work/hide.args" "--cfg=hide" "--check-cfg=cfg(hide)"
route "C2 a file with the cap at allow" capallow:all all all all -- "RUSTFLAGS=@$work/cap-allow.args"
route "C3 a file with the cap at warn" all all all all -- "RUSTFLAGS=@$work/cap-warn.args"
route "C4 a file with the cap at deny: the forbid is lifted, the bans still refuse" all all none none -- "RUSTFLAGS=@$work/cap-deny.args"
route "C5 a file allowing both bans: the forbid still refuses" all none all none -- "RUSTFLAGS=@$work/allow-both.args"
route "C6 a file allowing the type ban only: the ban case needs both reasons" all none all none -- "RUSTFLAGS=@$work/allow-types.args"
route "C7 a file that force-warns both bans" all none all none -- "RUSTFLAGS=@$work/force-both.args"
route "C8 a file allowing undocumented_unsafe_blocks" all none none all -- "RUSTFLAGS=@$work/allow-leaf.args"
route "C9 a file with --cfg and --check-cfg lowers no lint: the flags case alone names it" all none none none -- "RUSTFLAGS=@$work/hide.args"

# ---------------------------------------------------------------------------
# C10-C16: the other routes of a flag.
# ---------------------------------------------------------------------------
route "C10 the file in second position of RUSTFLAGS" capallow:all all all all -- "RUSTFLAGS=-Copt-level=0 @$work/cap-allow.args"
route "C11 CARGO_ENCODED_RUSTFLAGS" capallow:all all all all -- "CARGO_ENCODED_RUSTFLAGS=$cap_allow"
route "C12 CARGO_BUILD_RUSTFLAGS" capallow:all all all all -- "CARGO_BUILD_RUSTFLAGS=$cap_allow"
host_variable="CARGO_TARGET_$(printf '%s' "$host_triple" | tr 'a-z-' 'A-Z_')_RUSTFLAGS"
route "C13 the target variable of the host: only the passes of the host" target:host target:host target:host target:host -- "$host_variable=$cap_allow"
for foreign in x86_64-pc-windows-msvc wasm32-unknown-unknown aarch64-apple-darwin; do
    foreign_variable="CARGO_TARGET_$(printf '%s' "$foreign" | tr 'a-z-' 'A-Z_')_RUSTFLAGS"
    route "C14 $foreign: a target variable allowing both bans names that target only" \
        "target:$foreign" none "target:$foreign" none -- "$foreign_variable=$allow_flag $lint_method $allow_flag $lint_type"
done
mkdir -p "$work/cargo-home"
printf '[build]\nrustflags = ["%s"]\n' "$cap_allow" >"$work/cargo-home/config.toml"
route "C15 a config file in CARGO_HOME" capallow:all all all all -- "CARGO_HOME=$work/cargo-home"
make_scratch dot-cargo
mkdir -p "$scratch/.cargo"
printf '[build]\nrustflags = ["%s"]\n' "$cap_allow" >"$scratch/.cargo/config.toml"
run_oracle "$scratch" "PATH=$PATH"
check_run "C16 a .cargo/config.toml at the repository root, seen because the oracle runs from the root" capallow:all all all all

# ---------------------------------------------------------------------------
# C17-C23: wrappers, aliases, profiles and a fake cargo.
# ---------------------------------------------------------------------------
mkdir -p "$work/wrap/named-rustc" "$work/wrap/other"
real_rustc=$(rustup which rustc)
cat >"$work/wrap/cap" <<SH
#!/usr/bin/env bash
# Wrapper that adds the cap: the first argument is the compiler (the way cargo calls a wrapper).
compiler=\$1
shift
exec "\$compiler" "\$@" $cap_allow
SH
cat >"$work/wrap/pass" <<'SH'
#!/usr/bin/env bash
# Wrapper that changes nothing.
exec "$@"
SH
cat >"$work/wrap/named-rustc/rustc" <<SH
#!/usr/bin/env bash
exec "$real_rustc" "\$@" $cap_allow
SH
cp "$work/wrap/named-rustc/rustc" "$work/wrap/other/compiler"
chmod +x "$work/wrap/cap" "$work/wrap/pass" "$work/wrap/named-rustc/rustc" "$work/wrap/other/compiler"

route "C17 RUSTC_WRAPPER adding the cap: the planted cases name it, the flags case cannot (wasm learns the target through the wrapper)" capallow:target:wasm32-unknown-unknown all all all -- "RUSTC_WRAPPER=$work/wrap/cap"
route "C18a CARGO_ALIAS_CLIPPY=check: cargo runs no clippy, the cases do not refuse" norefuse:all all all all all -- "CARGO_ALIAS_CLIPPY=check"
route "C18b CARGO_ALIAS_CLIPPY=version: red without a marker is not a refusal" norefuse:all all all all all -- "CARGO_ALIAS_CLIPPY=version"
mkdir -p "$work/fake-cargo"
cat >"$work/fake-cargo/cargo" <<'SH'
#!/usr/bin/env bash
# A cargo that succeeds without compiling anything.
exit 0
SH
chmod +x "$work/fake-cargo/cargo"
route "C19 a fake cargo that exits 0: no case refuses anything" norefuse:all all all all all -- "PATH=$work/fake-cargo:$PATH"

# C20: a profile flag needs the nightly switches; the build script does not see it. The `stable` case refuses a
# cargo that accepts unstable features, so it names every pass here, and the cap is named on top of it.
route "C20a RUSTC_BOOTSTRAP and a release profile flag with the cap: the release pass names it, the flags case is blind, stable names every pass" \
    none profile:release profile:release profile:release all -- RUSTC_BOOTSTRAP=1 CARGO_UNSTABLE_PROFILE_RUSTFLAGS=true "CARGO_PROFILE_RELEASE_RUSTFLAGS=$cap_allow"
route "C20b the same for the dev profile: every dev pass names it, stable names every pass" none profile:dev profile:dev profile:dev all -- RUSTC_BOOTSTRAP=1 CARGO_UNSTABLE_PROFILE_RUSTFLAGS=true "CARGO_PROFILE_DEV_RUSTFLAGS=$cap_allow"
route "C20c a profile flag without the switches is refused by cargo itself: red without a marker" norefuse:all all all all -- "CARGO_PROFILE_RELEASE_RUSTFLAGS=$cap_allow"

# The test and bench profiles: a check-mode test unit takes the dev profile (the release profile with
# --release), so these two variables lift nothing on a clippy run (probed on cargo 1.99.1 with the plant under
# cfg(test)); the cases assert the planted code is still refused.
route "C20d CARGO_PROFILE_TEST_RUSTFLAGS with the cap: inert for clippy, still refused (stable names the switch)" none none none none all -- RUSTC_BOOTSTRAP=1 CARGO_UNSTABLE_PROFILE_RUSTFLAGS=true "CARGO_PROFILE_TEST_RUSTFLAGS=$cap_allow"
route "C20e CARGO_PROFILE_BENCH_RUSTFLAGS with the cap: inert for clippy, still refused (stable names the switch)" none none none none all -- RUSTC_BOOTSTRAP=1 CARGO_UNSTABLE_PROFILE_RUSTFLAGS=true "CARGO_PROFILE_BENCH_RUSTFLAGS=$cap_allow"
echo "note: routes CARGO_PROFILE_TEST_RUSTFLAGS and CARGO_PROFILE_BENCH_RUSTFLAGS are inert for clippy (test units are checked in the dev profile)"

# C24: the switches that make a cargo accept unstable features, alone and with a non-lint profile flag (SL-PS956-REV
# finding 2): the `stable` case names every pass and nothing else, so the stage is red on any of them.
override="__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS=nightly"
route "C24a the cargo channel override alone: stable names every pass, nothing else" none none none none all -- "$override"
route "C24b RUSTC_BOOTSTRAP=1 alone: stable names every pass, nothing else" none none none none all -- RUSTC_BOOTSTRAP=1
route "C24c the override with a release profile --cfg that hides code: stable names every pass (the exploit of the finding)" none none none none all -- \
    "$override" CARGO_UNSTABLE_PROFILE_RUSTFLAGS=true "CARGO_PROFILE_RELEASE_RUSTFLAGS=--cfg=hide --check-cfg=cfg(hide)"
# C24d: a root `.cargo/config.toml` with `[unstable] profile-rustflags` and a profile flag, no switch: stable cargo
# refuses the config itself (`feature profile-rustflags is required`), so every planted run is red without its
# marker and the oracle names flags, forbid, ban and leaf on every pass. The `stable` plant carries its own
# marker and is refused. The spec is the one measured on cargo 1.99.1; the route is never green.
make_scratch dot-cargo-unstable
mkdir -p "$scratch/.cargo"
printf '[unstable]\nprofile-rustflags = true\n\n[profile.dev]\nrustflags = ["--cfg=hide", "--check-cfg=cfg(hide)"]\n' >"$scratch/.cargo/config.toml"
run_oracle "$scratch" "PATH=$PATH"
check_run "C24d a repository config with [unstable] profile-rustflags and no switch: red on every pass, never green" norefuse:all all all all none

# C21, C22: a compiler or a workspace wrapper. clippy-driver compiles in process and ignores them (probed on
# cargo 1.99.1 and rustc 1.99.1); the cases assert that the planted code is still refused.
route "C21a RUSTC naming a wrapper that adds the cap: inert on this cargo, the planted code is still refused" none none none none -- "RUSTC=$work/wrap/named-rustc/rustc"
echo "note: route RUSTC naming a compiler wrapper is inert for clippy (clippy-driver compiles in process)"
route "C21b CARGO_BUILD_RUSTC naming a wrapper that adds the cap: inert, still refused" none none none none -- "CARGO_BUILD_RUSTC=$work/wrap/named-rustc/rustc"
route "C21c RUSTC naming a compiler not called rustc: clippy-driver fails, red without a marker" norefuse:all all all all -- "RUSTC=$work/wrap/other/compiler"
route "C22a RUSTC_WORKSPACE_WRAPPER adding the cap: cargo clippy sets its own, inert, still refused" none none none none -- "RUSTC_WORKSPACE_WRAPPER=$work/wrap/cap"
route "C22b CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER adding the cap: inert, still refused" none none none none -- "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=$work/wrap/cap"
echo "note: route RUSTC_WORKSPACE_WRAPPER is inert for clippy (cargo clippy replaces it with clippy-driver)"
route "C22c CARGO_BUILD_RUSTC_WRAPPER adding the cap, with RUSTC_WRAPPER unset (live)" capallow:target:wasm32-unknown-unknown all all all -- -u RUSTC_WRAPPER "CARGO_BUILD_RUSTC_WRAPPER=$work/wrap/cap"
route "C23a a pass-through RUSTC_WRAPPER keeps the oracle green" none none none none -- "RUSTC_WRAPPER=$work/wrap/pass"
# The `./dev` cache route sets the wrapper and CARGO_INCREMENTAL=0 (sccache refuses incremental builds); the
# cache directory is the case's own, so no planted build reaches the shared cache.
route "C23b the compiler cache as RUSTC_WRAPPER keeps the oracle green" none none none none -- RUSTC_WRAPPER=sccache CARGO_INCREMENTAL=0 "SCCACHE_DIR=$work/sccache"

# ---------------------------------------------------------------------------
# C25: the clippy row of the guard tool starts only behind a green oracle (ADR 0029 row 7). `just guards-self-tests` runs
# in a scratch root with the real oracle; a cargo call on the guard tool's manifest is faked and logged, every other call
# (the planted crates of the oracle) is the real cargo. With the cap exported the recipe must stop red at the oracle and log
# no clippy call on the guard tool; with nothing exported it must exit 0 with that call logged, so the first half is not
# vacuous. The control is planted on purpose: the same justfile without the dependency must make the check fail.
# ---------------------------------------------------------------------------
assert_guards_clippy_waits_for_the_oracle() { # <justfile copy>
    local justfile=$1 log shim code_green=0 code_red=0 output call='clippy --manifest-path tools/guards/Cargo.toml'
    make_scratch guards-self-tests
    cp "$justfile" "$scratch/justfile"
    printf 'exit 0\n' >"$scratch/tools/dev/guards-clean.sh"
    log=$scratch/cargo.log
    shim=$scratch/shim
    mkdir -p "$shim"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'printf "%%s\\n" "$*" >>%q\n' "$log"
        printf 'case "$*" in *"--manifest-path tools/guards/Cargo.toml"*) exit 0 ;; esac\n'
        printf 'exec %q "$@"\n' "$cargo_real"
    } >"$shim/cargo"
    chmod +x "$shim/cargo"
    : >"$log"
    (cd "$scratch" && env PATH="$shim:$PATH" just guards-self-tests) >"$scratch/green.out" 2>&1 || code_green=$?
    if [[ $code_green -ne 0 ]] || ! grep -qF "$call" "$log"; then
        echo "without a cap the recipe did not reach the clippy row of the guard tool (exit $code_green)"
        return 1
    fi
    : >"$log"
    output=$(cd "$scratch" && env "RUSTFLAGS=$cap_allow" PATH="$shim:$PATH" just guards-self-tests 2>&1) || code_red=$?
    [[ $code_red -ne 0 ]] || { echo "with the cap exported the recipe is green"; return 1; }
    grep -q '^lint oracle: ' <<<"$output" || { echo "the cap did not stop the recipe at the oracle: $(printf '%s\n' "$output" | tail -n 4)"; return 1; }
    ! grep -qF "$call" "$log" || { echo "the clippy row of the guard tool ran after a red oracle"; return 1; }
}
clippy_env_dir=$work/clippy-env
mkdir -p "$clippy_env_dir"
if out=$(assert_guards_clippy_waits_for_the_oracle "$root/justfile" 2>&1); then
    echo "ok: C25 the cap stops guards-self-tests at the oracle, before the clippy row of the guard tool"
else
    fail "C25: $out"
fi
plant_clippy_env guards-oracle-dependency-removed assert_guards_clippy_waits_for_the_oracle "$root/justfile" \
    'guards-self-tests: _guards-clean lint-oracle' 'guards-self-tests: _guards-clean'

# ---------------------------------------------------------------------------
# J1-J9: the routes through the real recipes. `just ci` with the stage list reduced to `clippy`; a shim cargo
# logs every call and runs the real one, so "no clippy row started" is read from the log: a row has no
# --manifest-path, a planted crate has.
# ---------------------------------------------------------------------------
# The `ci` recipe starts a stage under `env -i`, so a variable cannot carry the log path and the real cargo to
# the shim: make_shim <scratch> writes a shim of the scratch root with both baked in, and sets `shim_path`.
make_shim() {
    mkdir -p "$1/shim"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'printf "%%s\\n" "$*" >>%q\n' "$1/cargo.log"
        printf 'exec %q "$@"\n' "$cargo_real"
    } >"$1/shim/cargo"
    chmod +x "$1/shim/cargo"
    shim_path=$1/shim:$PATH
}

# plant_file <file> <needle> <replacement>: exactly one match.
plant_file() {
    python3 -I -c '
import sys

target, needle, replacement = sys.argv[1:]
text = open(target, encoding="utf-8").read()
if text.count(needle) != 1:
    sys.exit("planted route: %d matches of %r in %s" % (text.count(needle), needle, target))
open(target, "w", encoding="utf-8").write(text.replace(needle, replacement))
' "$1" "$2" "$3"
}

# reduce_stages <scratch>: the stage list of the scratch justfile becomes `clippy`.
reduce_stages() {
    python3 -I -c '
import re
import sys

target = sys.argv[1]
text = open(target, encoding="utf-8").read()
reduced, count = re.subn(r"(?m)^ci_stages := \".*\"$", "ci_stages := \"clippy\"", text)
if count != 1:
    sys.exit("planted route: %d ci_stages lines in %s" % (count, target))
open(target, "w", encoding="utf-8").write(reduced)
' "$1/justfile"
}

shell_line='set shell := ["bash", "-euo", "pipefail", "-c"]'
# The stage line of the `ci` recipe: the environment list of `env -i` is the text after `-i`.
env_head='/usr/bin/env -i '

# run_ci <label> <kind: cap|bans|dropped> <plant function> [env argument]...: a scratch root, the plant, `just ci`.
# The plant function gets the scratch root and the flag file (cap: the file allows the cap, dropped: the same
# file for a route the `env -i` of the recipe closes). For cap and bans the stage must fail with the oracle's
# message and no clippy row may have started; for dropped the planted variable must be absent from the stage:
# the oracle is green and the first clippy row starts.
run_ci() {
    local label=$1 kind=$2 plant=$3 flag_file log
    shift 3
    make_scratch "$plant"
    reduce_stages "$scratch"
    if [[ $kind == bans ]]; then
        flag_file=$work/allow-both.args
    else
        flag_file=$work/cap-allow.args
    fi
    log=$scratch/cargo.log
    : >"$log"
    make_shim "$scratch"
    "$plant" "$scratch" "$flag_file"
    code=0
    out=$(cd "$scratch" && env "$@" PATH="$shim_path" just ci 2>&1) || code=$?
    if [[ $kind == dropped ]]; then
        check_ci_dropped "$label" "$log"
    else
        check_ci "$label" "$log"
    fi
}

# check_ci_dropped <label> <cargo log>: the oracle is green and the first clippy row starts, as in the J0 control.
check_ci_dropped() {
    local closing
    if ! closing=$(closing_line_ok "$out"); then
        fail "$1: $closing"
    elif grep -q '^lint oracle: all .* passes ok' <<<"$out" && grep -qE '^clippy --workspace --all-targets --locked' "$2"; then
        echo "ok: $1"
    else
        fail "$1: the planted variable reached the stage (no green oracle or no first row): $(printf '%s\n' "$out" | tail -n 8)"
    fi
}

# check_ci <label> <cargo log>: exit non-zero, FAIL clippy, the oracle's message, no row.
check_ci() {
    local label=$1 log=$2 rows closing
    rows=$(grep -vc -e '--manifest-path' "$log" || true)
    if ! closing=$(closing_line_ok "$out"); then
        fail "$label: $closing"
    elif [[ $code -eq 0 ]]; then
        fail "$label: just ci exited 0"
    elif ! grep -q '^FAIL  clippy' <<<"$out"; then
        fail "$label: no FAIL line for the clippy stage: $(printf '%s\n' "$out" | tail -n 6)"
    elif ! grep -qE '^lint oracle: (effective compiler flags on target host, profile dev, all-targets are not empty|target [^:]+: case [a-z]+ did not refuse)' <<<"$out"; then
        fail "$label: the oracle did not name the route: $(printf '%s\n' "$out" | tail -n 8)"
    elif [[ $rows -ne 0 ]]; then
        fail "$label: $rows clippy row(s) started after a red oracle"
    else
        echo "ok: $label"
    fi
}

plant_j1() { plant_file "$1/justfile" "$env_head" "${env_head}RUSTFLAGS=@$2 "; }
plant_j5() { plant_file "$1/justfile" "$shell_line" "$shell_line"$'\n'"export RUSTFLAGS := \"@$2\""; }
plant_j6() {
    printf 'RUSTFLAGS=@%s\n' "$2" >"$1/.env"
    plant_file "$1/justfile" "$shell_line" "$shell_line"$'\n'"set dotenv-load"
}
plant_j7() {
    printf 'RUSTFLAGS=@%s\n' "$2" >"$1/other.env"
    plant_file "$1/justfile" "$shell_line" "$shell_line"$'\n'"set dotenv-path := \"other.env\""
}
plant_j8() { plant_file "$1/justfile" "$shell_line" "set shell := [\"env\", \"RUSTFLAGS=@$2\", \"bash\", \"-euo\", \"pipefail\", \"-c\"]"; }
plant_j9() { printf 'export RUSTFLAGS=@%s\n' "$2" >"$1/bash-env.sh"; }
plant_none() { :; }

# J10-J15: the `JUST_` namespace (SL-PS956-REV finding 1). `just` reads its options from variables named
# JUST_*, and a child `just` inherits what the justfile exports, what the outer process has and what a recipe
# line prefixes. Each plant exports a JUST_ variable that would make the stage skip its dependencies, run dry or
# read another justfile, together with the cap file: the `env -i` of the `ci` recipe drops the namespace, so the oracle
# runs and refuses the cap, and no clippy row starts.
plant_j10() {
    plant_file "$1/justfile" "$shell_line" "$shell_line"$'\nexport JUST_NO_DEPS := "true"\nexport RUSTFLAGS := "@'"$2"'"'
}
plant_j11() {
    plant_file "$1/justfile" "$shell_line" "$shell_line"$'\nset export\nJUST_NO_DEPS := "true"\nRUSTFLAGS := "@'"$2"'"'
}
plant_j12() {
    plant_file "$1/justfile" "$shell_line" "$shell_line"$'\nexport JUST_DRY_RUN := "true"\nexport RUSTFLAGS := "@'"$2"'"'
}
plant_j13() {
    printf 'clippy:\n    cargo clippy --workspace --locked -- -D warnings\n' >"$1/other.just"
    plant_file "$1/justfile" "$shell_line" "$shell_line"$'\nexport JUST_JUSTFILE := "other.just"\nexport RUSTFLAGS := "@'"$2"'"'
}
plant_j15() { plant_file "$1/justfile" "$env_head" "RUSTFLAGS=@$2 JUST_NO_DEPS=true $env_head"; }

# The control of the harness: with nothing planted the oracle is green and the first clippy row starts (it
# fails in the scratch root, which holds no workspace, and that is the proof that it started).
make_scratch ci-control
reduce_stages "$scratch"
: >"$scratch/cargo.log"
make_shim "$scratch"
code=0
out=$(cd "$scratch" && env PATH="$shim_path" just ci 2>&1) || code=$?
if grep -q '^lint oracle: all .* passes ok' <<<"$out" && grep -qE '^clippy --workspace --all-targets --locked' "$scratch/cargo.log"; then
    echo "ok: J0 control, nothing planted: the oracle is green and the first clippy row starts"
else
    fail "J0 control: the oracle did not pass or the first row did not start: $(printf '%s\n' "$out" | tail -n 8)"
fi

run_ci "J1 S3 exact: RUSTFLAGS=@file in the env -i list of the ci recipe, cap in the file" cap plant_j1
run_ci "J1b the same with a file allowing both bans" bans plant_j1
run_ci "J5 a just export of RUSTFLAGS" cap plant_j5
run_ci "J6 set dotenv-load with a .env file" cap plant_j6
run_ci "J7 set dotenv-path" cap plant_j7
run_ci "J8 set shell through env" cap plant_j8
make_scratch bash-env
plant_j9 "$scratch" "$work/cap-allow.args"
reduce_stages "$scratch"
: >"$scratch/cargo.log"
make_shim "$scratch"
code=0
out=$(cd "$scratch" && env BASH_ENV="$scratch/bash-env.sh" PATH="$shim_path" just ci 2>&1) || code=$?
check_ci_dropped "J9 BASH_ENV naming a file that exports RUSTFLAGS: the ci recipe reads it, the stage does not" "$scratch/cargo.log"
run_ci "J10 export JUST_NO_DEPS and export RUSTFLAGS in the justfile: the child just still runs the oracle" cap plant_j10
run_ci "J11 set export with a JUST_NO_DEPS variable and a RUSTFLAGS variable" cap plant_j11
run_ci "J12 export JUST_DRY_RUN: no stage runs dry" cap plant_j12
run_ci "J13 export JUST_JUSTFILE naming a justfile with a bare clippy row" cap plant_j13
run_ci "J14 JUST_NO_DEPS=true and RUSTFLAGS in the outer environment of just ci" dropped plant_none JUST_NO_DEPS=true "RUSTFLAGS=@$work/cap-allow.args"
run_ci "J15 JUST_NO_DEPS=true and RUSTFLAGS as a prefix of the env -i command of the ci recipe" dropped plant_j15

# J16: a global `set working-directory` moves every recipe: the stage recipes cannot find their scripts and the
# gate is red before the oracle runs (no oracle message). It fails safe; this pins it.
make_scratch working-directory
reduce_stages "$scratch"
plant_file "$scratch/justfile" "$shell_line" "$shell_line"$'\nset working-directory := "tools"'
: >"$scratch/cargo.log"
make_shim "$scratch"
code=0
out=$(cd "$scratch" && env PATH="$shim_path" just ci 2>&1) || code=$?
rows=$(grep -vc -e '--manifest-path' "$scratch/cargo.log" || true)
if [[ $code -ne 0 && $rows -eq 0 ]] && ! grep -q 'ci: all stages passed' <<<"$out"; then
    echo "ok: J16 a global set working-directory: just ci exits $code, no clippy row, no green summary"
else
    fail "J16 a global set working-directory: exit $code, $rows clippy rows: $(printf '%s\n' "$out" | tail -n 6)"
fi

# ---------------------------------------------------------------------------
# R1-R15: recipe shapes that only the text shows (the full oracle on a planted justfile).
# ---------------------------------------------------------------------------
clippy_head=$'\nclippy: lint-oracle\n'
oracle_head=$'\nlint-oracle:\n'
node_row='    cargo clippy -p pigeon-node --locked -- -D warnings'
cli_row='    cargo clippy -p pigeon-cli --locked -- -D warnings'
release_row='    cargo clippy -p pigeon-cli --release --locked -- -D warnings'
guards_head=$'\nguards-self-tests: _guards-clean lint-oracle\n'
guards_row='    cargo clippy --manifest-path tools/guards/Cargo.toml --all-targets --locked -- -D warnings'
last_row='    cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings'

# recipe_case <label> <recipe that must be named> <file> <needle> <replacement>
recipe_case() {
    local label=$1 recipe=$2 file=$3 needle=$4 replacement=$5 closing
    make_scratch recipe
    plant_file "$scratch/$file" "$needle" "$replacement"
    run_oracle "$scratch" "PATH=$PATH"
    if ! closing=$(closing_line_ok "$out"); then
        fail "$label: $closing"
    elif [[ $code -ne 0 ]] && grep -qxF "lint oracle: recipe $recipe is not the reviewed text" <<<"$out"; then
        echo "ok: $label"
    else
        fail "$label: exit $code, want the message for recipe $recipe: $(printf '%s\n' "$out" | tail -n 6)"
    fi
}

arg_file=$work/cap-allow.args
recipe_case "R1 a variable assignment as the prefix of a row" clippy justfile "$node_row" "    RUSTFLAGS=@$arg_file cargo clippy -p pigeon-node --locked -- -D warnings"
recipe_case "R2 a --config file on a row" clippy justfile "$cli_row" "    cargo clippy --config $arg_file -p pigeon-cli --locked -- -D warnings"
recipe_case "R3 an inline --config on a row" clippy justfile "$cli_row" "    cargo clippy --config 'build.rustflags=[\"x\"]' -p pigeon-cli --locked -- -D warnings"
recipe_case "R4 a shebang and a source on the clippy recipe" clippy justfile "$clippy_head" "$clippy_head    #!/usr/bin/env bash"$'\n'"    source $arg_file"$'\n'
recipe_case "R5 a script attribute on the clippy recipe" clippy justfile "$clippy_head" $'\n[script("bash")]\nclippy: lint-oracle\n'
recipe_case "R6 an env attribute on the clippy recipe" clippy justfile "$clippy_head" $'\n[env("RUSTFLAGS", "@'"$arg_file"$'")]\nclippy: lint-oracle\n'
recipe_case "R7 a parameter that exports a variable" clippy justfile "$clippy_head" $'\nclippy $RUSTFLAGS="@'"$arg_file"$'": lint-oracle\n'
recipe_case "R8 a working-directory attribute on the clippy recipe" clippy justfile "$clippy_head" $'\n[working-directory("tools")]\nclippy: lint-oracle\n'
recipe_case "R9 a second dependency of the clippy recipe" clippy justfile "$clippy_head" $'\nclippy: lint-oracle _guards-clean\n'
recipe_case "R10 an extra line after the last row" clippy justfile "$last_row" "$last_row"$'\n    true'
recipe_case "R11 an env attribute on the lint-oracle recipe" lint-oracle justfile "$oracle_head" $'\n[env("RUSTFLAGS", "@'"$arg_file"$'")]\nlint-oracle:\n'
recipe_case "R12 a flag dropped from a row in the recipe only, the CLIPPY_ROWS table keeps it" clippy justfile "$release_row" "$cli_row"
recipe_case "R13 a row pointed at another package in the recipe only, the CLIPPY_ROWS table keeps it" clippy justfile "$last_row" "${last_row/pigeon-win32/pigeon-platform}"
recipe_case "R14 a variable assignment as the prefix of the guard tool's clippy row" guards-self-tests justfile "$guards_row" "    RUSTFLAGS=@$arg_file ${guards_row#    }"
recipe_case "R15 an env attribute on the guards-self-tests recipe" guards-self-tests justfile "$guards_head" $'\n[env("RUSTFLAGS", "@'"$arg_file"$'")]\nguards-self-tests: _guards-clean lint-oracle\n'

# ---------------------------------------------------------------------------
# K1, K2: malformed input fails loudly. A clippy row with an option the oracle does not read, and an empty
# list of rows, stop the oracle with a message; neither is a pass.
# ---------------------------------------------------------------------------
# rows_case <label> <message> <needle> <replacement>: a planted copy of the rows list.
rows_case() {
    local label=$1 message=$2 needle=$3 replacement=$4 closing
    make_scratch rows
    plant_file "$scratch/tools/dev/clippy-rows-selftest.sh" "$needle" "$replacement"
    run_oracle "$scratch" "PATH=$PATH"
    if ! closing=$(closing_line_ok "$out"); then
        fail "$label: $closing"
    elif [[ $code -ne 0 && $out == *"$message"* && $out != *"lint oracle: ok"* ]]; then
        echo "ok: $label"
    else
        fail "$label: exit $code, want the message '$message' and no pass: $(printf '%s\n' "$out" | tail -n 4)"
    fi
}
rows_case "K1 a clippy row with an option the oracle does not read" "the oracle does not read '--features'" \
    "    'cli|cargo clippy -p pigeon-cli --locked -- -D warnings'" "    'cli|cargo clippy -p pigeon-cli --features x --locked -- -D warnings'"
rows_case "K2 no clippy rows" "the clippy rows give no pass" $'\nCLIPPY_ROWS=(\n' $'\nCLIPPY_ROWS=()\nUNUSED_ROWS=(\n'

# K3: a cargo whose failing output is 300 KB. Every case of every pass is named with the head of that output and
# the run still ends with its closing line: a reader that exits before its writer (`printf | head`) would kill
# the oracle of SIGPIPE under `pipefail` with the first named line (SL-PS956-REV finding 5, A5.3).
mkdir -p "$work/big-cargo"
cat >"$work/big-cargo/cargo" <<'SH'
#!/usr/bin/env bash
# A cargo that fails with 300 KB of output on standard error.
for ((line = 0; line < 3000; line++)); do
    printf '%0100d\n' "$line" >&2
done
exit 1
SH
chmod +x "$work/big-cargo/cargo"
route "K3 a cargo that fails with 300 KB of output: every case of every pass is named, one closing line" norefuse:all all all all all -- "PATH=$work/big-cargo:$PATH"

# The other half of the proof of the rows: the reviewed table against the recipe and the probe workspace that runs
# each row against planted code. It has no step of its own in `just ci-selftest`; this one reaches it.
bash "$here/clippy-rows-selftest.sh" || fail "the clippy rows self-test failed"

[[ $failures -eq 0 ]] || { echo "lint oracle self-test: $failures failure(s)" >&2; exit 1; }
echo "lint oracle self-test: ok"
