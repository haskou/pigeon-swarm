#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of the compiler oracle of the clippy stage, tools/dev/lint-oracle.sh (ADR 0029, rows 6 and 7). Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# Needs cargo, just, python3 and the target components of the image: run it through ./dev
# (`./dev bash tools/dev/lint-oracle-selftest.sh`, the step of `just ci-selftest`). A missing tool is a
# failure, never a skipped case.
#
# Every case runs the real oracle with real cargo, from a scratch copy of the repository files it reads
# (the justfile, the toolchain pin, the scripts of tools/dev), so a route that works on the planted crates
# works the way it would on the gate. The planted flag text is assembled at run time, so no file of this
# folder spells a flag that a reader could take for a flag of the build (ADR 0029, row 6).
#
#   C1          clean: one ok line per tuple of the rows, in order;
#   C2-C4       the cap at allow, warn and deny in a flag file under `RUSTFLAGS=@file`: the oracle must name exactly
#               the passes and cases that the route breaks, and no other;
#   C11-C16     the other routes of a flag: `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, the target variable
#               of the host and of each foreign target, a config file in `CARGO_HOME` and in the repository root;
#   C18b, C19, K3  fail closed: a red run without its marker is not a refusal, and a cargo that exits 0 or fails
#               with 300 KB of output gets every case of every pass named, with one closing line;
#   C24b        `RUSTC_BOOTSTRAP=1` alone: the `stable` case names it, once, and nothing else;
#   C25         `just guards-self-tests` runs its clippy row on the guard tool only behind a green oracle;
#   K1, K2, K4  the rows: an option the oracle does not read and an empty list stop it, a tuple that the rows gain
#               gets its own pass.
# Every run ends with exactly one closing line (`all N passes ok` or `FAILED, N check(s) did not hold`, N the
# number of named lines): every case checks it (`closing_line_ok`).

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
# shellcheck source=tools/dev/clippy-rows-selftest.sh
source "$here/clippy-rows-selftest.sh"

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }

for tool in cargo just python3 rustc; do
    command -v "$tool" >/dev/null || { echo "lint oracle self-test: $tool is not installed (run it through ./dev)" >&2; exit 2; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$root"
host_triple=$(rustc -vV | sed -n 's/^host: //p')
[[ -n $host_triple ]] || { echo "lint oracle self-test: rustc names no host" >&2; exit 2; }
cargo_real=$(command -v cargo)

# Flag text, assembled at run time.
dash=-
cap_allow="${dash}${dash}cap-$(printf '%s' lints)=allow"
cap_warn="${dash}${dash}cap-$(printf '%s' lints)=warn"
cap_deny="${dash}${dash}cap-$(printf '%s' lints)=deny"
allow_flag="${dash}A"
lint_type="clippy::disallowed_$(printf '%s' types)"

# write_args <file> <argument>...: an argument file, one argument per line.
write_args() {
    local file=$1
    shift
    printf '%s\n' "$@" >"$file"
}

# The expected passes, derived here from CLIPPY_ROWS with code of its own (not the oracle's reader), in the
# order of their first row and in the names the oracle prints.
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

passes_file, output_file, host, flags_spec, forbid_spec, ban_spec, stable_spec = sys.argv[1:8]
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
    raise SystemExit("verify: unknown spec " + spec)


message_flags = "lint oracle: effective compiler flags on target {} are not empty"
message_case = "lint oracle: target {}: case {} did not refuse the planted code"
message_stable = "lint oracle: case stable did not refuse the planted code"
want = []
failing = set()
for case, spec in (("flags", flags_spec), ("forbid", forbid_spec), ("ban", ban_spec)):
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
if stable_spec == "stable":
    want.append(message_stable)
got = [
    line
    for line in output
    if line.startswith("lint oracle: effective compiler flags on target ")
    or (line.startswith("lint oracle: target ") and line.endswith(" did not refuse the planted code"))
    or line == message_stable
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
    local named_line='^lint oracle: (effective compiler flags on target .* are not empty|target .*: case [a-z]+ did not refuse the planted code|case stable did not refuse the planted code|clippy row .*: the oracle does not read |the clippy rows give no pass|the oracle stopped on an unexpected error|the oracle cannot prepare)'
    closings=$(grep -cE '^lint oracle: (all [0-9]+ passes ok|FAILED, [0-9]+ check\(s\) did not hold)$' <<<"$text" || true)
    [[ $closings -eq 1 ]] || { echo "the output has $closings closing lines, want exactly one"; return 1; }
    named=$(grep -cE "$named_line" <<<"$text" || true)
    if grep -qE '^lint oracle: FAILED, ' <<<"$text"; then
        failed_count=$(sed -n 's/^lint oracle: FAILED, \([0-9]*\) check(s) did not hold$/\1/p' <<<"$text")
        [[ $failed_count -eq $named ]] || { echo "the closing line counts $failed_count checks, the output names $named"; return 1; }
    else
        [[ $named -eq 0 ]] || { echo "the closing line says ok, the output names a failure"; return 1; }
    fi
}

# check_run <label> <flags spec> <forbid spec> <ban spec> [stable]: the last run named exactly these passes.
# A spec is all, none, target:<triple> (host stands for the host triple and for the plain host run),
# norefuse:<spec> for the flags case when it fails without its marker, or capallow:<spec> for the flags case
# when the flag is a cap at allow (on the wasm target cargo then fails while it learns the target, before the
# build script runs, so that pass is named without the marker). The last spec is `stable` when the run must
# name the `stable` case (once per run), else none.
check_run() {
    local label=$1 want_code=0 spec verdict closing
    shift
    [[ $# -ge 4 ]] || set -- "$@" none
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

# route <label> <flags> <forbid> <ban> [stable] -- <env argument>...: a case on a fresh scratch root.
route() {
    local label=$1 specs=("$2" "$3" "$4")
    shift 4
    if [[ $1 != -- ]]; then
        specs+=("$1")
        shift
    fi
    shift
    make_scratch route
    run_oracle "$scratch" "$@"
    check_run "$label" "${specs[@]}"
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

# C1: clean.
make_scratch clean
run_oracle "$scratch" "PATH=$PATH"
check_run "C1 clean: one ok line per distinct (target, profile, all-targets) tuple of the rows, in order" none none none
grep -qxF "lint oracle: all $(grep -c . "$work/passes.txt") passes ok" "$work/last.out" || fail "C1 clean: no closing line"

# C2-C4: a flag file under RUSTFLAGS=@file.
write_args "$work/cap-allow.args" "$cap_allow"
write_args "$work/cap-warn.args" "$cap_warn"
write_args "$work/cap-deny.args" "$cap_deny"
route "C2 a file with the cap at allow" capallow:all all all -- "RUSTFLAGS=@$work/cap-allow.args"
route "C3 a file with the cap at warn" all all all -- "RUSTFLAGS=@$work/cap-warn.args"
route "C4 a file with the cap at deny: the forbid is lifted, the bans still refuse" all all none -- "RUSTFLAGS=@$work/cap-deny.args"

# C11-C16: the other routes of a flag.
route "C11 CARGO_ENCODED_RUSTFLAGS" capallow:all all all -- "CARGO_ENCODED_RUSTFLAGS=$cap_allow"
route "C12 CARGO_BUILD_RUSTFLAGS" capallow:all all all -- "CARGO_BUILD_RUSTFLAGS=$cap_allow"
host_variable="CARGO_TARGET_$(printf '%s' "$host_triple" | tr 'a-z-' 'A-Z_')_RUSTFLAGS"
route "C13 the target variable of the host: only the passes of the host" target:host target:host target:host -- "$host_variable=$cap_allow"
for foreign in x86_64-pc-windows-msvc wasm32-unknown-unknown aarch64-apple-darwin; do
    foreign_variable="CARGO_TARGET_$(printf '%s' "$foreign" | tr 'a-z-' 'A-Z_')_RUSTFLAGS"
    route "C14 $foreign: a target variable allowing the type ban only names that target only, the ban case needs both reasons" \
        "target:$foreign" none "target:$foreign" -- "$foreign_variable=$allow_flag $lint_type"
done
mkdir -p "$work/cargo-home"
printf '[build]\nrustflags = ["%s"]\n' "$cap_allow" >"$work/cargo-home/config.toml"
route "C15 a config file in CARGO_HOME" capallow:all all all -- "CARGO_HOME=$work/cargo-home"
make_scratch dot-cargo
mkdir -p "$scratch/.cargo"
printf '[build]\nrustflags = ["%s"]\n' "$cap_allow" >"$scratch/.cargo/config.toml"
run_oracle "$scratch" "PATH=$PATH"
check_run "C16 a .cargo/config.toml at the repository root, seen because the oracle runs from the root" capallow:all all all

# C18b, C19, K3: a run that fails without a marker, a cargo that exits 0 and a cargo with 300 KB of output.
route "C18b CARGO_ALIAS_CLIPPY=version: red without a marker is not a refusal" norefuse:all all all stable -- "CARGO_ALIAS_CLIPPY=version"
mkdir -p "$work/fake-cargo"
cat >"$work/fake-cargo/cargo" <<'SH'
#!/usr/bin/env bash
# A cargo that succeeds without compiling anything.
exit 0
SH
chmod +x "$work/fake-cargo/cargo"
route "C19 a fake cargo that exits 0: no case refuses anything" norefuse:all all all stable -- "PATH=$work/fake-cargo:$PATH"
# The `stable` case refuses a cargo that accepts unstable features, which every profile flag needs: it names
# itself once for the whole run, and nothing else.
route "C24b RUSTC_BOOTSTRAP=1 alone: stable names itself once, nothing else" none none none stable -- RUSTC_BOOTSTRAP=1
# K3: every case of every pass is named with the head of that output and the run still ends with its closing
# line: a reader that exits before its writer (`printf | head`) would kill the oracle of SIGPIPE under `pipefail`.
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
route "K3 a cargo that fails with 300 KB of output: every case of every pass is named, one closing line" norefuse:all all all stable -- "PATH=$work/big-cargo:$PATH"

# C25: the clippy row of the guard tool starts only behind a green oracle (ADR 0029 row 7). `just guards-self-tests` runs
# in a scratch root with the real oracle; a cargo call on the guard tool's manifest is faked and logged, every other call
# (the planted crates of the oracle) is the real cargo. With the cap exported the recipe must stop red at the oracle and log
# no clippy call on the guard tool; with nothing exported it must exit 0 with that call logged, so the first half is not
# vacuous. The control is planted on purpose: the same justfile without the dependency must make the check fail.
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

# K1, K2: malformed rows fail loudly. A clippy row with an option the oracle does not read, and an empty list of
# rows, stop the oracle with a message; neither is a pass.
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

# K4: a tuple that the rows gain is covered by its own pass: the oracle follows the rows, no table of its own
# can miss a new target or profile. The pass is named here as a literal, not read from the rows.
make_scratch rows-gain
plant_file "$scratch/tools/dev/clippy-rows-selftest.sh" $'\nCLIPPY_ROWS=(\n' \
    $'\nCLIPPY_ROWS=(\n    \'gained|cargo clippy -p pigeon-cli --target wasm32-unknown-unknown --release --all-targets --locked -- -D warnings\'\n'
run_oracle "$scratch" "PATH=$PATH"
if closing=$(closing_line_ok "$out") && [[ $code -eq 0 ]] \
    && grep -qxF "lint oracle: ok wasm32-unknown-unknown, profile release, all-targets" <<<"$out" \
    && grep -qxF "lint oracle: all $(($(grep -c . "$work/passes.txt") + 1)) passes ok" <<<"$out"; then
    echo "ok: K4 a row on a new tuple gets its own pass"
else
    fail "K4 a row on a new tuple: exit $code, ${closing:-} $(printf '%s\n' "$out" | tail -n 4)"
fi

# The other half of the proof of the rows: the reviewed table against the recipe and the probe workspace that runs
# each row against planted code. It has no step of its own in `just ci-selftest`; this one reaches it.
bash "$here/clippy-rows-selftest.sh" || fail "the clippy rows self-test failed"

[[ $failures -eq 0 ]] || { echo "lint oracle self-test: $failures failure(s)" >&2; exit 1; }
echo "lint oracle self-test: ok"
