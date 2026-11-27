#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free control of the package-subset wiring of the keylint passes (card PS-1396, SL-HOLD-SPEED2 items 3 to 6; the debt of the
# review SL-PS1396-REV r1: the wiring had no planted control; ported to the stage recipes by PS-1137). The sequence of lib.sh runs
# the `workspace` stage and the `merge` stage here against a fake `cargo` and a fake helper that only log their command lines, and the
# log is judged. The controls of the merge (`keylint_merge_controls`) need the real helper and are the merge stage's own: here they are
# a stub, and so are the stages that build or lint, which are not asked for.
#   A  a subset run whose parity holds: the real `cargo check` of each workspace pass gets exactly the arguments of its subset unit
#      graph (`-p`, profile, feature unification: one list), the parity helper is asked, the clean and the coverage read the
#      subset graph, the rows of an unselected package are not planned, the judgements get the package scope
#   B  the same run when the parity helper says no: every workspace pass checks the whole workspace, without `-p` and without
#      the feature unification, and the coverage reads the metadata of the whole workspace
#   C  a subset that selects the platform, the crypto and the node packages: their wasm run, product rows, release row and adapter
#      check run
#   D  a run of the whole workspace (no KEYLINT_PACKAGES): nothing is deferred, no scope is given, every pass of the plan runs
#   E  a subset that names a package that is no workspace member: the run is refused before any check
# Each scenario is then run against copies of the library with one planted bug (`plants` below); every plant must turn the
# scenarios red for the reason its row names, so a green run proves that these checks fire (guards-and-source-rules.md).
# The Rust test driver/tests/subset_wiring.rs runs this script under the keylint build stage. Needs python3 (the member plan
# of tools/dev/product-member-check.sh), nothing else beyond bash and coreutils.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/guards/keylint/lib.sh
source "$here/lib.sh"
repo=$(cd "$here/../../.." && pwd -P)
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/keylint-subset-wiring.XXXXXX")
trap 'rm -rf "$sandbox"' EXIT

# The fake repository root: the files the stages read, copied from this repository.
fake_root=$sandbox/root
mkdir -p "$fake_root/tools/dev/wasm" "$sandbox/bin" "$sandbox/target/debug"
cp "$repo/justfile" "$fake_root/justfile"
cp "$repo/tools/dev/product-member-check.sh" "$fake_root/tools/dev/"
cp "$repo/tools/dev/wasm/wasm-test.sh" "$repo/tools/dev/wasm/checks.sh" "$repo/tools/dev/wasm/image.sh" "$fake_root/tools/dev/wasm/"

cat > "$sandbox/metadata.json" << 'JSON'
{"workspace_members":["a","b","c","d"],"packages":[
{"id":"a","name":"pigeon-crypto","targets":[{"kind":["lib"]}]},
{"id":"b","name":"pigeon-node","targets":[{"kind":["lib"]},{"kind":["bin"]}]},
{"id":"c","name":"pigeon-platform","targets":[{"kind":["lib"]}]},
{"id":"d","name":"pigeon-store","targets":[{"kind":["lib"]}]}]}
JSON

# The fake cargo logs its command line, answers `metadata`, prints an empty unit graph and files one report for a real check.
cat > "$sandbox/bin/cargo" << 'SH'
#!/usr/bin/env bash
printf 'cargo %s\n' "$*" >> "$FAKE_LOG"
case "$1" in
  metadata) cat "$FAKE_METADATA" ;;
  check)
    case " $* " in
      *" --unit-graph "*) echo '{}' ;;
      *) [ -z "${KEYLINT_REPORT_DIR:-}" ] || echo report > "$KEYLINT_REPORT_DIR/unit.json" ;;
    esac
    ;;
esac
SH
# The fake helper logs its command line; `members --graph` names the selected package and one dependency member,
# `unit-parity` answers FAKE_PARITY_RC.
cat > "$sandbox/target/debug/pigeon-keylint" << 'SH'
#!/usr/bin/env bash
printf 'helper %s\n' "$*" >> "$FAKE_LOG"
case "$1" in
  members)
    if [[ " $* " == *" --graph "* ]]; then printf 'pigeon-store\npigeon-crypto\n'; else printf 'pigeon-crypto\npigeon-node\npigeon-platform\npigeon-store\n'; fi
    ;;
  unit-parity) exit "${FAKE_PARITY_RC:-0}" ;;
esac
SH
chmod +x "$sandbox/bin/cargo" "$sandbox/target/debug/pigeon-keylint"

# The runner of the sequence: every stage in a bash of its own, as a justfile recipe runs it. The merge stage runs with its controls stubbed
# (they run the real helper on planted trees: selftest.sh runs their `plan` half, the merge stage of a real run runs them all).
cat > "$sandbox/runner.sh" << 'SH'
#!/usr/bin/env bash
set -euo pipefail
source "$1/lib.sh"
keylint_merge_controls() { merge_controls=$(keylint_merge_controls_expected "$1"); }
keylint_stage "$2"
SH
cat > "$sandbox/driver.sh" << 'SH'
#!/usr/bin/env bash
set -euo pipefail
source "$1/lib.sh"
keylint_runner() { bash "$(dirname "${BASH_SOURCE[0]}")/runner.sh" "$1" "$2"; }
keylint_stage_runner() { keylint_runner "$KEYLINT_LIB_DIR" "$1"; }
keylint_sequence keylint_stage_runner
SH

# `install_lib <folder>`: lib.sh and every part its source lines name (keylint_copy_files), and what the stages read next to it.
install_lib() {
  mkdir -p "$1"
  keylint_copy_files "$here" "$1" lib
  cp "$here/pin.env" "$here/suppression-sites.txt" "$here/macro-origin-runs.tsv" "$here/passes.tsv" "$1/"
}

failures=0
failure_text=
# `expect <name> <expected> <actual>`: records a mismatch under the name, which a plant row matches.
expect() {
  [ "$2" = "$3" ] || { failures=$((failures + 1)); failure_text+="FAIL $1 (expected '$2', got '$3')"$'\n'; }
}

# `run_workspace <library folder> <packages or -> <parity exit status>`: one run of the workspace and merge stages; sets `log` and `status`.
log=
status=0
passes_dir=$sandbox/keylint-passes
run_workspace() {
  local folder=$1 packages=$2 parity=$3
  log=$sandbox/log.$RANDOM
  : > "$log"
  local selection=()
  [ "$packages" = - ] || selection=(KEYLINT_PACKAGES="$packages")
  status=0
  env -u KEYLINT_PACKAGES -u KEYLINT_RESULT -u KEYLINT_SCOPE -u KEYLINT_RUN -u KEYLINT_REQUESTED PATH="$sandbox/bin:$PATH" FAKE_LOG="$log" \
    FAKE_METADATA="$sandbox/metadata.json" FAKE_PARITY_RC="$parity" KEYLINT_ROOT="$fake_root" KEYLINT_TARGET="$sandbox/target" \
    KEYLINT_WS_TARGET="$sandbox/ws-target" KEYLINT_PASSES="$passes_dir" KEYLINT_STAGES="workspace merge" \
    "${selection[@]}" bash "$sandbox/driver.sh" "$folder" > "$log.out" 2>&1 || status=$?
}

# Counts of log lines: `lines <fixed text>` (lines containing it), `real_lines <fixed text>` (the same without the unit-graph reads) and
# the tails of the checks of the workspace passes.
lines() { grep -cF -- "$1" "$log" || true; }
real_lines() { grep -F -- "$1" "$log" | grep -cvF -- '--unit-graph' || true; }
# `check_tails <graph|real>`: the arguments after `--locked` of the workspace passes, one per line, sorted. A graph line has
# `--unit-graph -Zunstable-options` there, which is dropped, so a graph and the real check of the same pass compare equal.
check_tails() {
  local kind=$1
  case $kind in
    graph) grep -F -- 'cargo check --all-targets --keep-going --locked --unit-graph -Zunstable-options ' "$log" | sed 's/^.*-Zunstable-options //' | LC_ALL=C sort || true ;;
    real) grep -F -- 'cargo check --all-targets --keep-going --locked ' "$log" | grep -vF -- '--unit-graph' | sed 's/^.*--locked //' | LC_ALL=C sort || true ;;
  esac
}
subset_tails() { check_tails graph | grep -F -- '-p pigeon-' || true; }
full_tails() { check_tails graph | grep -F -- '--workspace' || true; }
# The product and wasm rows of the plan: the real `cargo check --locked ...` lines (a unit-graph read of a row has the same words).
product_rows() { real_lines 'cargo check --locked '; }
# The helper lines of one subcommand that hold a flag.
helper_with() { grep -F -- "helper $1" "$log" | grep -cF -- "$2" || true; }
# The passes the run planned (the first column of the plan the workspace stage filed), in order, on one line.
planned() { cut -f1 "$passes_dir/plan.tsv" | paste -sd ' ' -; }
merged() { grep -c "$1" "$log.out" || true; }

scenarios() {
  local folder=$1 real
  # A: store alone, parity holds.
  run_workspace "$folder" pigeon-store 0
  real=$(check_tails real)
  expect "A exits PARTIAL with 3" 3 "$status"
  expect "A the plan has the four workspace passes and the member row of the selected package" "workspace-all workspace-default workspace-all-release workspace-default-release member-pigeon-store" "$(planned)"
  expect "A the real check of each subset pass runs the arguments of its unit graph" "$(subset_tails)" "$real"
  expect "A four subset passes ran" 4 "$(printf '%s\n' "$real" | grep -c . || true)"
  expect "A every real check names the package and unifies the features" 4 "$(printf '%s\n' "$real" | grep -F -- '-p pigeon-store' | grep -F -- '-Zfeature-unification' | grep -cF -- '--config resolver.feature-unification="workspace"' || true)"
  expect "A no real check of a subset pass is the whole workspace" 0 "$(printf '%s\n' "$real" | grep -cF -- '--workspace' || true)"
  expect "A the whole-workspace graph of each pass unifies the features too" 4 "$(full_tails | grep -cF -- '-Zfeature-unification' || true)"
  expect "A the parity helper is asked once per pass" 4 "$(lines 'helper unit-parity --full')"
  expect "A the clean reads the subset graph" 4 "$(helper_with members --graph)"
  expect "A the coverage reads the subset graph of every pass" 5 "$(helper_with coverage --graph)"
  expect "A the coverage never reads the whole workspace" 0 "$(helper_with coverage --mode)"
  expect "A the merge judged the five planned passes" 1 "$(merged 'rows=5 ')"
  expect "A the wasm run of the platform is deferred" 0 "$(lines 'cargo check -p pigeon-platform --target wasm32')"
  expect "A only the member row of the selected package runs" 1 "$(product_rows)"
  expect "A the artifact rows are deferred" 0 "$(real_lines 'cargo check --locked -p pigeon-node -p pigeon-cli')"
  expect "A the release rows of the shipped binaries are deferred" 0 "$(($(real_lines 'cargo check --locked -p pigeon-node --release') + $(real_lines 'cargo check --locked -p pigeon-cli --release')))"
  expect "A the wasm rows are deferred" 0 "$(lines 'cargo check --locked -p pigeon-crypto --test wasm_')"
  expect "A that row is the selected package" 1 "$(real_lines 'cargo check --locked -p pigeon-store --lib')"
  expect "A the adapter macro coverage is deferred" 0 "$(lines 'helper adapter-sites')"
  expect "A the macro-origin judgement gets the package scope" 1 "$(helper_with macro-origin '--package pigeon-store')"
  expect "A the suppression-site judgement gets the package scope" 1 "$(helper_with suppression-sites '--package pigeon-store')"
  # B: the same, parity fails.
  run_workspace "$folder" pigeon-store 1
  real=$(check_tails real)
  expect "B exits PARTIAL with 3" 3 "$status"
  expect "B a failed parity checks the whole workspace in every pass" 4 "$(printf '%s\n' "$real" | grep -cF -- '--workspace' || true)"
  expect "B a failed parity leaves no -p and no feature unification" 0 "$(printf '%s\n' "$real" | grep -cE -- '-p pigeon-|feature-unification' || true)"
  expect "B the flags of the passes are kept" 3 "$(printf '%s\n' "$real" | grep -cE -- '--all-features|--release' || true)"
  expect "B the coverage reads the metadata of the whole workspace for each workspace pass" 4 "$(helper_with coverage --mode)"
  expect "B the coverage reads a subset graph for the member row only" 1 "$(helper_with coverage --graph)"
  expect "B the rows are still gated by the selection" 1 "$(product_rows)"
  # C: platform, crypto, node.
  run_workspace "$folder" "pigeon-platform pigeon-crypto pigeon-node" 0
  expect "C the wasm run of the platform runs" 1 "$(real_lines 'cargo check -p pigeon-platform --target wasm32-unknown-unknown')"
  expect "C the artifact rows run in both profiles" 2 "$(real_lines 'cargo check --locked -p pigeon-node -p pigeon-cli')"
  expect "C the wasm rows of the crypto run" 2 "$(real_lines 'cargo check --locked -p pigeon-crypto --test wasm_')"
  expect "C the member rows of the selected packages run" 3 "$(grep -vF -- '--unit-graph' "$log" | grep -cE -- 'cargo check --locked -p pigeon-(crypto|node|platform) --(lib|bins)' || true)"
  expect "C the release row of the selected binary runs" 1 "$(real_lines 'cargo check --locked -p pigeon-node --release')"
  expect "C the release row of the binary that is not selected is deferred" 0 "$(real_lines 'cargo check --locked -p pigeon-cli --release')"
  expect "C the adapter macro coverage runs" 1 "$(lines 'helper adapter-sites')"
  # D: the whole workspace, as the gate runs it.
  run_workspace "$folder" - 0
  real=$(check_tails real)
  expect "D exits PARTIAL with 3 (two stages)" 3 "$status"
  expect "D the plan has every pass" 15 "$(planned | wc -w)"
  expect "D every workspace pass checks the whole workspace" 4 "$(printf '%s\n' "$real" | grep -cF -- '--workspace' || true)"
  expect "D no workspace unit graph is read" 0 "$(lines 'keep-going --locked --unit-graph')"
  expect "D no feature unification" 0 "$(lines 'feature-unification')"
  expect "D the workspace passes read the metadata for the coverage" 4 "$(helper_with coverage --mode)"
  expect "D every other pass reads the unit graph of its own arguments" 11 "$(helper_with coverage --graph)"
  expect "D the merge judged the fifteen planned passes" 1 "$(merged 'rows=15 ')"
  expect "D the wasm run of the platform runs" 1 "$(real_lines 'cargo check -p pigeon-platform --target wasm32-unknown-unknown')"
  expect "D every product, release and wasm row runs" 10 "$(product_rows)"
  expect "D both shipped binaries are built alone in the release profile" 2 "$(($(real_lines 'cargo check --locked -p pigeon-node --release') + $(real_lines 'cargo check --locked -p pigeon-cli --release')))"
  expect "D the adapter macro coverage runs" 1 "$(lines 'helper adapter-sites')"
  expect "D no package scope is given" 0 "$(grep -F 'helper' "$log" | grep -cF -- '--package' || true)"
  # E: a name that is no member selects nothing, so it is refused (a valid name next to it does not save the run).
  run_workspace "$folder" "pigeon-store pigeon-nosuch" 0
  expect "E an unknown package ends the run with exit 1" 1 "$status"
  expect "E the refusal names the package" 1 "$(grep -cF -- "'pigeon-nosuch', which is no member of the workspace" "$log.out" || true)"
  expect "E no check ran before the refusal" 0 "$(check_tails real | grep -c . || true)"
}

# The real library: every scenario must hold.
install_lib "$sandbox/real"
scenarios "$sandbox/real"
if [ "$failures" -ne 0 ]; then
  printf '%s' "$failure_text" >&2
  echo "keylint subset wiring selftest: the unplanted library fails $failures expectations" >&2
  exit 1
fi
echo "keylint subset wiring selftest: the scenarios hold on the stages"

# Planted bugs: `name<TAB>anchor<TAB>replacement<TAB>the expectation that must fail`. The anchor is one exact text of the
# parts of lib.sh (it must occur once over all of them: a library that moved it fails here, so the plant is re-anchored, never
# silently skipped). The parts are in canonical form, so an anchor in a part is the bash reprint of its line.
lib_files=$(keylint_files "$here" lib)
plants=$(cat << 'PLANTS'
real check without the feature unification of its graph	pass_arguments=("${subset_arguments[@]}");	pass_arguments=("${subset_arguments[@]:0:${#subset_arguments[@]}-3}");	A the real check of each subset pass runs the arguments of its unit graph
parity result ignored	if subset_parity "$subset_graph" "${subset_arguments[@]}"; then	if subset_parity "$subset_graph" "${subset_arguments[@]}" || true; then	B a failed parity checks the whole workspace in every pass
parity helper never asked	[ "$status" -ne 0 ] || "$helper" unit-parity --full "$full_graph" --subset "$subset_graph" || status=1;	true;	A the parity helper is asked once per pass
coverage keeps the whole-workspace basis	coverage_basis=(--graph "$subset_graph");	coverage_basis=(--mode "$mode");	A the coverage reads the subset graph of every pass
selection ignored (every package selected)	[ "$subset_run" -eq 0 ] && return 0;	return 0;	A only the member row of the selected package runs
selection inverted on the whole run	[ "$subset_run" -eq 0 ] && return 0;	[ "$subset_run" -eq 0 ] && return 1;	D every product, release and wasm row runs
member row not gated	keylint_gate_selected "$member" || continue;	true || continue;	A only the member row of the selected package runs
row gate of passes.tsv ignored	[ "$gate" != - ] || return 0;	return 0;	A the wasm run of the platform is deferred
adapter coverage not gated	if run_selected pigeon-crypto; then	if true; then	A the adapter macro coverage is deferred
artifact rows not gated	keylint_gate_selected pigeon-node,pigeon-cli || continue;	true || continue;	A the artifact rows are deferred
wasm rows not gated	keylint_gate_selected pigeon-crypto || continue;	true || continue;	A the wasm rows are deferred
clean not narrowed to the subset graph	members_basis=(--graph "$subset_graph");	members_basis=();	A the clean reads the subset graph
selected package never checked as a member	require_selected_members "$metadata";	true;	E an unknown package ends the run with exit 1
member check of the selected names ignores a miss	 || keylint_die "KEYLINT_PACKAGES names '$selected', which is no member of the workspace"	 || true	E an unknown package ends the run with exit 1
macro-origin scope dropped	"$helper" macro-origin --root "$root" "${origin_arguments[@]}" "${scope_arguments[@]}" || return 1;	"$helper" macro-origin --root "$root" "${origin_arguments[@]}" || return 1;	A the macro-origin judgement gets the package scope
suppression-site scope dropped	"${wasm_arguments[@]}" "${scope_arguments[@]}"	"${wasm_arguments[@]}"	A the suppression-site judgement gets the package scope
PLANTS
)
planted=0
while IFS=$'\t' read -r name anchor replacement expected; do
  [ -n "$name" ] || continue
  folder=$sandbox/plant-$planted
  install_lib "$folder"
  # The edit goes through python: an anchor that is not found exactly once over the parts is an error of this script, not a pass.
  # shellcheck disable=SC2086 # the names of lib_files are plain file names without blanks (keylint_files)
  python3 -I - "$folder" "$anchor" "$replacement" $lib_files << 'PY'
import sys
folder, anchor, replacement = sys.argv[1:4]
texts = {name: open(folder + "/" + name, encoding="utf-8").read() for name in sys.argv[4:]}
found = sum(text.count(anchor) for text in texts.values())
if found != 1:
    sys.exit("plant anchor found %d times over lib.sh and its parts: %r" % (found, anchor))
for name, text in texts.items():
    if anchor in text:
        open(folder + "/" + name, "w", encoding="utf-8").write(text.replace(anchor, replacement))
PY
  failures=0
  failure_text=
  scenarios "$folder"
  if [ "$failures" -eq 0 ]; then
    echo "keylint subset wiring selftest: the planted bug '$name' was not caught" >&2
    exit 1
  fi
  if ! grep -qF -- "FAIL $expected " <<< "$failure_text"; then
    echo "keylint subset wiring selftest: the planted bug '$name' was caught, but not by '$expected':" >&2
    printf '%s' "$failure_text" >&2
    exit 1
  fi
  planted=$((planted + 1))
done <<< "$plants"
echo "keylint subset wiring selftest: all checks passed ($planted planted bugs caught, each for its own expectation)"
