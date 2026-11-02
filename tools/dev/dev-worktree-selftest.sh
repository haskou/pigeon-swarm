#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of the card-worktree behaviour of ./dev (card PS-627, part a).
# Docker-free: a stub `docker` first in PATH records its arguments, so the test
# sees the exact `docker run` line ./dev would start and proves that no docker
# call happens when ./dev refuses.
#
# Checks (spec: AGENTS.md "Card worktrees", docs/dev.md "Card worktrees"):
#   1. the tree of ./dev is mounted at /w, in a worktree too (sccache keys match);
#   2. a card worktree gets its own default target volume, an explicit
#      DEV_VOL_TARGET still wins, the main tree keeps pigeon-target;
#   3. ./dev refuses to run when the current directory is in another tree of
#      the same repository (main or another card worktree), before docker. The
#      comparison is by tree identity, never by path spelling: the adversarial
#      path forms below are permanent fixtures (review R1 of PS-627, F1/F2):
#        A  other-case spelling of cwd or of the ./dev path (APFS)
#        B  <main>-wt is a symlink
#        C  a worktree of main outside <main>-wt
#        R  a worktree whose .git file holds a relative gitdir
#        U  a .git file ./dev cannot classify: refused, never a default volume
#        N  repositories nested in a tree (a clone, a submodule-style .git file):
#           the nearest .git is not the tree, so every enclosing tree is walked
#           (review R2 of PS-627, G1)
#        K  a tree in the worktrees folder without a gitdir file, or with a .git
#           symlink or .git directory: refused, never the main volume (review R2, I1)
#        Z  a directory the walk cannot resolve (a name that ends in a newline, a
#           folder it cannot enter): refused, never read as "no enclosing tree"
#           (review R3, F1)
#           The tree of ./dev itself and the folder around a tree are resolved the same
#           way: a root or a parent that cannot be read back exactly is refused (Z7, Z8)
#        X  a tree slot in <main>-wt that cannot be classified (no .git, a .git
#           symlink, an unreadable .git) and the -wt folder itself: refused for
#           every other ./dev (review R3, F2)
#   4. a card worktree mounts every linked studio path read-only at its host
#      path, so the absolute links resolve in the container (review R1, F4);
#   5. planted-bug controls: with a refusal or a resolution step broken, the
#      assertions of its fixture class fail.
# Run: bash tools/dev/dev-worktree-selftest.sh
#      DEV_SELFTEST_SH=/bin/dash bash tools/dev/dev-worktree-selftest.sh   (./dev under dash)
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
helper=$root/tools/dev/dev-worktree.sh

work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$work"' EXIT

mkdir "$work/bin"
cat >"$work/bin/docker" <<'STUB'
#!/bin/sh
# Stub: records every call (one line, and one "A <arg>" line per argument); every call succeeds.
printf '%s\n' "$*" >>"$DEV_SELFTEST_DOCKER_LOG"
for a in "$@"; do printf 'A %s\n' "$a" >>"$DEV_SELFTEST_DOCKER_ARGS"; done
exit 0
STUB
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH"
export DEV_SELFTEST_DOCKER_LOG="$work/docker.log"
export DEV_SELFTEST_DOCKER_ARGS="$work/docker.args"
# The caller's own overrides must not leak into the assertions.
unset DEV_VOL_TARGET DEV_SCRATCH DEV_DOCKER_ARGS DEV_PLATFORM DEV_WASM

# The ./dev that make_tree copies into every fixture tree (a planted-bug control swaps it).
dev_source=$root/dev

# Studio-held paths that a card worktree links to main (tools/studio/worktree.sh).
studio_files="AGENTS.md kw"
studio_dirs=".studio planning tools/kanban tools/studio"

# make_tree <dir> <kind> [mutant-helper]
# Builds a fake tree: the real ./dev, tools/dev as real files (a symlink to the
# directory, or a directory of symlinks when the helper is replaced).
#   kind main:       .git is a directory
#   kind none:       no .git at all
#   kind raw:<text>: .git is a file holding "gitdir: <text>"
#   kind <path>:     .git is a gitdir file pointing into <path>/.git/worktrees/
make_tree() {
  local dir=$1 kind=$2 mutant=${3:-} name f
  mkdir -p "$dir/tools"
  if [[ -n ${DEV_SELFTEST_SH:-} ]]; then
    # Run the whole test under another POSIX shell (for example DEV_SELFTEST_SH=/bin/dash).
    { printf '#!%s\n' "$DEV_SELFTEST_SH"; tail -n +2 "$dev_source"; } >"$dir/dev"
    chmod +x "$dir/dev"
  else
    cp "$dev_source" "$dir/dev"
    chmod +x "$dir/dev"
  fi
  if [[ -z $mutant ]]; then
    ln -s "$root/tools/dev" "$dir/tools/dev"
  else
    mkdir "$dir/tools/dev"
    for f in "$root"/tools/dev/*; do
      ln -s "$f" "$dir/tools/dev/$(basename "$f")"
    done
    rm "$dir/tools/dev/dev-worktree.sh"
    cp "$mutant" "$dir/tools/dev/dev-worktree.sh"
  fi
  case $kind in
    main) mkdir -p "$dir/.git" ;;
    none) ;;
    raw:*) printf 'gitdir: %s\n' "${kind#raw:}" >"$dir/.git" ;;
    *)
      name=$(basename "$dir")
      printf 'gitdir: %s/.git/worktrees/%s\n' "$kind" "$name" >"$dir/.git"
      ;;
  esac
}

# studio_in_main <main>: the studio-held files of a main tree.
studio_in_main() {
  local main=$1 p
  for p in $studio_dirs; do mkdir -p "$main/$p"; done
  for p in $studio_files; do printf 'studio\n' >"$main/$p"; done
}

# link_studio <worktree> <main>: the links tools/studio/worktree.sh makes.
link_studio() {
  local tree=$1 main=$2 p
  for p in $studio_files $studio_dirs; do
    mkdir -p "$(dirname "$tree/$p")"
    ln -s "$main/$p" "$tree/$p"
  done
}

# build_family <base> [mutant-helper]: base/main and base/main-wt/{ps-001,ps-002,ps-0010}
build_family() {
  local base=$1 mutant=${2:-} n
  make_tree "$base/main" main "$mutant"
  studio_in_main "$base/main"
  for n in ps-001 ps-002 ps-0010; do
    make_tree "$base/main-wt/$n" "$base/main" "$mutant"
    link_studio "$base/main-wt/$n" "$base/main"
  done
  mkdir -p "$base/elsewhere" "$base/main2" "$base/main/sub" "$base/main-wt/ps-001/sub"
}

# build_adversarial <base> [mutant-helper]: the fixture classes A, B, C, R, U (see the header).
build_adversarial() {
  local base=$1 mutant=${2:-}
  # A: names with capitals; the tests type them in lower case (only where the volume ignores case).
  make_tree "$base/Case/Main" main "$mutant"
  make_tree "$base/Case/Main-wt/ps-001" "$base/Case/Main" "$mutant"
  # B: <main>-wt is a symlink to another folder.
  mkdir -p "$base/b/elsewhere"
  make_tree "$base/b/main" main "$mutant"
  ln -s "$base/b/elsewhere" "$base/b/main-wt"
  make_tree "$base/b/elsewhere/ps-001" "$base/b/main" "$mutant"
  # C: a worktree of main that sits outside <main>-wt.
  make_tree "$base/c/main" main "$mutant"
  make_tree "$base/c/other/ps-001" "$base/c/main" "$mutant"
  # R: relative gitdir (git worktree.useRelativePaths=true).
  make_tree "$base/r/main" main "$mutant"
  make_tree "$base/r/main-wt/ps-001" "raw:../../main/.git/worktrees/ps-001" "$mutant"
  mkdir -p "$base/r/main/.git/worktrees/ps-001"
  # U: .git files that ./dev cannot classify.
  make_tree "$base/u/foreign" "raw:/somewhere/else/.git/modules/odd" "$mutant"
  make_tree "$base/u/dangling" "raw:../../nowhere/.git/worktrees/dangling" "$mutant"
  make_tree "$base/u/garbage" "raw:" "$mutant"
  printf 'not a gitdir line\n' >"$base/u/garbage/.git"
  make_tree "$base/u/nogit" none "$mutant"
  build_nested "$base" "$mutant"
  build_worktrees_folder_oddities "$base" "$mutant"
  build_resolution_failures "$base" "$mutant"
  build_unclassifiable_slots "$base" "$mutant"
}

# N: repositories nested in a tree (review R2 G1). The nearest .git above the cwd is the nested
# repository, not the tree that ./dev has to compare.
build_nested() {
  local base=$1 mutant=${2:-} n=$1/n
  make_tree "$n/main" main "$mutant"
  make_tree "$n/main-wt/ps-001" "$n/main" "$mutant"
  # N1: a clone (.git directory) inside the card worktree; N4: a clone inside that clone.
  mkdir -p "$n/main-wt/ps-001/spikes/s9/clone/.git" "$n/main-wt/ps-001/spikes/s9/clone/src"
  mkdir -p "$n/main-wt/ps-001/spikes/s9/clone/vendor/inner/.git"
  # N2: a submodule-style .git file (kind unknown) inside the card worktree, and inside main.
  mkdir -p "$n/main-wt/ps-001/vendor/sub" "$n/main/vendor/sub"
  printf 'gitdir: ../../.git/modules/sub\n' >"$n/main-wt/ps-001/vendor/sub/.git"
  printf 'gitdir: ../../.git/modules/sub\n' >"$n/main/vendor/sub/.git"
  # N3: a clone inside main.
  mkdir -p "$n/main/spikes/s9/clone/.git" "$n/main/spikes/s9/clone/src"
  # A clone outside every tree of the family.
  mkdir -p "$n/elsewhere/clone/.git" "$n/elsewhere/clone/src"
}

# K: trees in the worktrees folder that are not worktrees (review R2 I1): the .git was deleted,
# replaced by a symlink to a directory, or is a real directory.
build_worktrees_folder_oddities() {
  local base=$1 mutant=${2:-} k=$1/k
  make_tree "$k/main" main "$mutant"
  make_tree "$k/main-wt/ps-001" none "$mutant"
  make_tree "$k/main-wt/ps-002" none "$mutant"
  ln -s "$k/main/.git" "$k/main-wt/ps-002/.git"
  make_tree "$k/main-wt/ps-003" main "$mutant"
  # K5: the same .git symlink outside the worktrees folder (a link to a directory reads as a main tree).
  make_tree "$k/linked-git" main "$mutant"
  rmdir "$k/linked-git/.git"
  ln -s "$k/main/.git" "$k/linked-git/.git"
}

# Z: directories the walk cannot resolve (review R3 F1). $(...) strips trailing newlines, so a name
# that ends in a newline must not be read back as the name without it.
build_resolution_failures() {
  local base=$1 mutant=${2:-} z=$1/z nl w
  nl=$'\n'
  make_tree "$z/main" main "$mutant"
  make_tree "$z/main-wt/ps-001" "$z/main" "$mutant"
  w=$z/main-wt/ps-001
  mkdir -p "$w/z1/trail$nl" "$w/z1c/trail" "$w/z1c/trail$nl" "$z/main/z2/trail$nl" "$w/z3/mid${nl}dle/x"
  # Z1d: the name without the newline is a link that leaves the tree.
  mkdir -p "$w/z1d/trail$nl" "$z/outside/real"
  ln -s "$z/outside/real" "$w/z1d/trail"
  # Z5: a folder the walk cannot enter on its way up.
  mkdir -p "$w/z5/lock/in"
  # Z6: a plain folder whose way up fails in the walk (the test stubs the resolver for it).
  mkdir -p "$w/z6/plain/deep"
  # Z7: the tree of ./dev itself ends in a newline, and the name without it is another tree.
  make_tree "$z/root$nl" main "$mutant"
  make_tree "$z/root" main "$mutant"
  # Z8: a tree whose parent folder cannot be read back, so nobody can tell it is not in a -wt folder.
  make_tree "$z/parent$nl/main" main "$mutant"
}

# X: tree slots in <main>-wt that ./dev cannot classify, and the -wt folder itself (review R3 F2).
build_unclassifiable_slots() {
  local base=$1 mutant=${2:-} x=$1/x
  make_tree "$x/main" main "$mutant"
  make_tree "$x/main-wt/ps-001" "$x/main" "$mutant"
  make_tree "$x/main-wt/ps-003" none "$mutant"
  make_tree "$x/main-wt/ps-004" none "$mutant"
  ln -s "$x/main/.git" "$x/main-wt/ps-004/.git"
  make_tree "$x/main-wt/ps-005" "$x/main" "$mutant"
  mkdir -p "$x/main-wt/ps-003/sub"
}

failures=0
fail() { echo "FAIL $*"; failures=$((failures + 1)); }

# True when the volume under $work ignores case (APFS default); the A fixtures need it.
case_insensitive() {
  mkdir -p "$work/casecheck/Probe"
  [[ -d $work/casecheck/probe ]]
}

# lower <path>: the path typed in lower case.
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# run_dev <cwd> <dev script> args...: prints combined output, returns the status.
run_dev() {
  local cwd=$1 dev=$2
  shift 2
  (cd "$cwd" && "$dev" "$@" 2>&1)
}

reset_logs() { : >"$DEV_SELFTEST_DOCKER_LOG"; : >"$DEV_SELFTEST_DOCKER_ARGS"; }

# expect_ok <label> <cwd> <dev> args... ; output in $out
expect_ok() {
  local label=$1
  shift
  if ! out=$(run_dev "$@"); then
    fail "$label: refused or failed: $out"
    return 1
  fi
}

# expect_refused <label> <fragment> <cwd> <dev> args...
# Passes only when ./dev exits non-zero, names the reason, and never calls docker.
expect_refused() {
  local label=$1 fragment=$2
  shift 2
  reset_logs
  if out=$(run_dev "$@"); then
    fail "$label: accepted: $out"
    return 1
  fi
  if ! grep -qF -- "$fragment" <<<"$out"; then
    fail "$label: wrong message (wanted '$fragment'): $out"
    return 1
  fi
  if [[ -s $DEV_SELFTEST_DOCKER_LOG ]]; then
    fail "$label: docker was called before the refusal: $(cat "$DEV_SELFTEST_DOCKER_LOG")"
    return 1
  fi
}

expect_line() { # <label> <text> <line>
  if ! grep -qxF -- "$3" <<<"$2"; then
    fail "$1: missing line '$3' in: $2"
    return 1
  fi
}

# --- refusal groups (each also runs against a planted bug) ---------------------

# Basic: the cwd is in another tree of the plain layout.
assert_refusals() {
  local m=$1/main w=$1/main-wt
  set +e # every assertion runs; failures are counted by fail()
  expect_refused "worktree dev from another worktree" "another tree" \
    "$w/ps-002" "$w/ps-001/dev" @where
  expect_refused "worktree dev from main" "another tree" \
    "$m" "$w/ps-001/dev" @where
  expect_refused "main dev from a worktree" "another tree" \
    "$w/ps-001" "$m/dev" @where
  expect_refused "main dev from a worktree subdirectory" "another tree" \
    "$w/ps-001/sub" "$m/dev" echo hi
  expect_refused "sibling-prefix worktree is another tree" "another tree" \
    "$w/ps-0010" "$w/ps-001/dev" echo hi
  expect_refused "refusal also applies to a real command" "another tree" \
    "$w/ps-002" "$m/dev" cargo --version
  set -e
}

# A: other-case spellings reach the same tree on APFS (review R1 F1, probes A1 and A2).
assert_case_refusals() {
  local base=$1/Case
  set +e
  expect_refused "A1 main dev, cwd of the worktree typed in lower case" "another tree" \
    "$(lower "$base/Main-wt/ps-001")" "$base/Main/dev" @where
  expect_refused "A2 main dev typed in lower case, cwd in the worktree" "another tree" \
    "$base/Main-wt/ps-001" "$(lower "$base/Main/dev")" @where
  expect_refused "A3 worktree dev typed in lower case, cwd in main" "another tree" \
    "$base/Main" "$(lower "$base/Main-wt/ps-001/dev")" @where
  expect_refused "A4 worktree dev, cwd of main typed in lower case" "another tree" \
    "$(lower "$base/Main")" "$base/Main-wt/ps-001/dev" @where
  set -e
}

# B and C: layouts the folder name <main>-wt cannot describe (review R1 F1, probes B1 and C1).
assert_layout_refusals() {
  local base=$1
  set +e
  expect_refused "B1 -wt is a symlink: main dev from the worktree" "another tree" \
    "$base/b/main-wt/ps-001" "$base/b/main/dev" @where
  expect_refused "B2 -wt is a symlink: worktree dev from main" "another tree" \
    "$base/b/main" "$base/b/main-wt/ps-001/dev" @where
  expect_refused "C1 worktree outside -wt: main dev from the worktree" "another tree" \
    "$base/c/other/ps-001" "$base/c/main/dev" @where
  expect_refused "C2 worktree outside -wt: worktree dev from main" "another tree" \
    "$base/c/main" "$base/c/other/ps-001/dev" @where
  set -e
}

# R: relative gitdir (review R1 F2). Refusals here; the volume is asserted in assert_relative_gitdir.
assert_relative_refusals() {
  local base=$1/r
  set +e
  expect_refused "R2 relative gitdir: worktree dev from main" "another tree" \
    "$base/main" "$base/main-wt/ps-001/dev" @where
  expect_refused "R3 relative gitdir: main dev from the worktree" "another tree" \
    "$base/main-wt/ps-001" "$base/main/dev" @where
  set -e
}

# U: unclassifiable .git files are refused, never given the main volume (review R1 F2).
assert_unclassifiable() {
  local base=$1/u
  set +e
  expect_refused "U1 foreign gitdir" "cannot classify" "$base/foreign" "$base/foreign/dev" @where
  expect_refused "U2 relative gitdir to a main that is not there" "cannot classify" \
    "$base/dangling" "$base/dangling/dev" @where
  expect_refused "U3 .git file without a gitdir line" "cannot classify" "$base/garbage" "$base/garbage/dev" @where
  expect_refused "U4 unclassifiable root and a real command" "cannot classify" \
    "$base/foreign" "$base/foreign/dev" cargo --version
  set -e
}

# N: every enclosing tree is walked, not only the nearest one (review R2 G1, probes N1 to N3).
assert_nested_refusals() {
  local m=$1/n/main w=$1/n/main-wt/ps-001
  set +e
  expect_refused "N1 main dev, cwd in a clone nested in a card worktree" "another tree" \
    "$w/spikes/s9/clone/src" "$m/dev" @where
  expect_refused "N1b main dev, cwd at the root of the nested clone" "another tree" \
    "$w/spikes/s9/clone" "$m/dev" @where
  expect_refused "N2 main dev, cwd in a submodule-style .git file nested in a card worktree" "another tree" \
    "$w/vendor/sub" "$m/dev" @where
  expect_refused "N3 worktree dev, cwd in a clone nested in main" "another tree" \
    "$m/spikes/s9/clone/src" "$w/dev" @where
  expect_refused "N3b worktree dev, cwd in a submodule-style .git file nested in main" "another tree" \
    "$m/vendor/sub" "$w/dev" @where
  expect_refused "N4 main dev, cwd in a clone nested in a clone nested in a card worktree" "another tree" \
    "$w/spikes/s9/clone/vendor/inner" "$m/dev" @where
  expect_refused "N5 main dev and a real command, cwd in a nested clone" "another tree" \
    "$w/spikes/s9/clone/src" "$m/dev" cargo --version
  set -e
}

# N positive part: a nested repository of the own tree, or of no tree of the family, is not another tree.
assert_nested_accepts() {
  local m=$1/n/main w=$1/n/main-wt/ps-001
  set +e
  expect_ok "N6 own dev from a clone nested in the own card worktree" "$w/spikes/s9/clone/src" "$w/dev" @where &&
    expect_line "N6" "$out" "target_volume=pigeon-target-ps001"
  expect_ok "N7 own dev from a clone nested in main" "$m/spikes/s9/clone/src" "$m/dev" @where &&
    expect_line "N7" "$out" "target_volume=pigeon-target"
  expect_ok "N8 own dev from a submodule-style .git file nested in main" "$m/vendor/sub" "$m/dev" @where
  expect_ok "N9 own dev from a submodule-style .git file nested in the own worktree" "$w/vendor/sub" "$w/dev" @where
  expect_ok "N10 main dev from a clone outside the family" "$1/n/elsewhere/clone/src" "$m/dev" @where
  expect_ok "N11 worktree dev from a clone outside the family" "$1/n/elsewhere/clone/src" "$w/dev" @where
  set -e
}

# K: a tree in the worktrees folder must be a worktree (review R2 I1, probes K1 and K2).
assert_worktrees_folder_oddities() {
  local k=$1/k
  set +e
  expect_refused "K1 worktrees-folder tree whose .git is gone" "cannot classify" \
    "$k/main-wt/ps-001" "$k/main-wt/ps-001/dev" @where
  expect_refused "K2 worktrees-folder tree whose .git is a symlink to main's .git" "cannot classify" \
    "$k/main-wt/ps-002" "$k/main-wt/ps-002/dev" @where
  expect_refused "K3 worktrees-folder tree whose .git is a directory" "cannot classify" \
    "$k/main-wt/ps-003" "$k/main-wt/ps-003/dev" @where
  expect_refused "K5 a .git symlink to a directory outside the worktrees folder" "cannot classify" \
    "$k/linked-git" "$k/linked-git/dev" @where
  expect_refused "K4 a real command in the odd tree" "cannot classify" \
    "$k/main-wt/ps-001" "$k/main-wt/ps-001/dev" cargo --version
  set -e
}

# The two scripts the walk fixtures run under the shell of the run (written here, so their `$` is not
# shell-checked as an expansion of this file).
cat >"$work/walk.sh" <<'WALK'
. "$1"
dev_tree_refuse_foreign_cwd "$2" "$3"
WALK
cat >"$work/walk-failing-ascent.sh" <<'WALK'
. "$1"
failing_folder=$4
dev_tree_canon() { case $1 in "$failing_folder"/..) return 1 ;; esac; (cd -P -- "$1" && env -u PWD /bin/pwd -P); }
dev_tree_refuse_foreign_cwd "$2" "$3"
WALK

# run_walk <tree> <root> <cwd>: dev_tree_refuse_foreign_cwd of the helper of <tree>, called as a
# function with the cwd string given, under the shell of the run. The status is in $walk_status.
run_walk() {
  local tree=$1 root=$2 cwd=$3
  walk_status=0
  out=$(${DEV_SELFTEST_SH:-bash} "$work/walk.sh" "$tree/tools/dev/dev-worktree.sh" "$root" "$cwd" 2>&1) || walk_status=$?
}

# run_walk_failing_ascent <tree> <root> <cwd> <folder>: as run_walk, with a resolver that fails when
# the walk steps up from <folder>. The failure cannot be made with file modes (a folder that can be
# entered can be left), so the resolver is replaced for this one call.
run_walk_failing_ascent() {
  local tree=$1 root=$2 cwd=$3 folder=$4
  walk_status=0
  out=$(${DEV_SELFTEST_SH:-bash} "$work/walk-failing-ascent.sh" "$tree/tools/dev/dev-worktree.sh" "$root" "$cwd" "$folder" 2>&1) || walk_status=$?
}

# expect_walk_refused <label> <fragment> <tree> <root> <cwd>
expect_walk_refused() {
  local label=$1 fragment=$2
  shift 2
  run_walk "$@"
  if ((walk_status == 0)); then
    fail "$label: the walk accepted: $out"
  elif ! grep -qF -- "$fragment" <<<"$out"; then
    fail "$label: wrong message (wanted '$fragment'): $out"
  fi
}

# True when this user cannot be stopped by file modes (root); the chmod 000 fixtures need a normal user.
runs_as_root() { [[ $(id -u) == 0 ]]; }

# Z: a resolution failure refuses, it never ends the walk (review R3 F1, probes Z1 to Z5).
assert_resolution_refusals() {
  local z=$1/z m=$1/z/main w=$1/z/main-wt/ps-001 nl
  nl=$'\n'
  set +e
  # As ./dev is started: the cwd cannot be read back exactly.
  expect_refused "Z1 main dev, cwd wt/trail<newline>" "cannot resolve" "$w/z1/trail$nl" "$m/dev" @where
  expect_refused "Z1c same, with a sibling wt/trail" "cannot resolve" "$w/z1c/trail$nl" "$m/dev" @where
  expect_refused "Z1d same, the sibling name without the newline is a link out of the tree" "cannot resolve" \
    "$w/z1d/trail$nl" "$m/dev" @where
  expect_refused "Z1e own worktree dev, cwd wt/trail<newline>" "cannot resolve" "$w/z1/trail$nl" "$w/dev" @where
  expect_refused "Z2 worktree dev, cwd main/trail<newline>" "cannot resolve" "$m/z2/trail$nl" "$w/dev" @where
  # The walk itself, with the cwd string given (./dev refuses earlier, so these reach the walk alone).
  expect_walk_refused "Z1 walk, cwd wt/trail<newline>" "cannot resolve" "$z/main" "$m" "$w/z1/trail$nl"
  expect_walk_refused "Z1c walk, with a sibling wt/trail" "cannot resolve" "$z/main" "$m" "$w/z1c/trail$nl"
  expect_walk_refused "Z1d walk, the sibling is a link out of the tree" "cannot resolve" "$z/main" "$m" "$w/z1d/trail$nl"
  expect_walk_refused "Z2 walk, cwd main/trail<newline> from the worktree" "cannot resolve" "$z/main-wt/ps-001" "$w" "$m/z2/trail$nl"
  # A newline inside a name is read back exactly: an ordinary refusal for another tree.
  expect_refused "Z3 main dev, cwd wt/mid<newline>dle/x" "another tree" "$w/z3/mid${nl}dle/x" "$m/dev" @where
  expect_ok "Z3b own worktree dev, cwd wt/mid<newline>dle/x" "$w/z3/mid${nl}dle/x" "$w/dev" @where
  run_walk_failing_ascent "$z/main" "$m" "$w/z6/plain/deep" "$w/z6/plain/deep"
  if ((walk_status == 0)); then
    fail "Z6 walk, the way up from a plain folder fails: the walk accepted: $out"
  elif ! grep -qF -- "cannot resolve" <<<"$out"; then
    fail "Z6 walk, wrong message (wanted 'cannot resolve'): $out"
  fi
  if runs_as_root; then
    echo "skip: Z5 (chmod 000 does not stop root)"
  else
    chmod 000 "$w/z5/lock"
    expect_walk_refused "Z5 walk, a folder on the way up cannot be entered" "cannot resolve" "$z/main" "$m" "$w/z5/lock/in"
    chmod 755 "$w/z5/lock"
  fi
  set -e
}

# Z, ./dev side: the tree of ./dev itself cannot be read back exactly (the class of review R3 F1).
assert_root_resolution_refusals() {
  local z=$1/z nl
  nl=$'\n'
  set +e
  expect_refused "Z7 dev of a tree whose name ends in a newline, the name without it is another tree" \
    "cannot resolve the repository root" "$z" "$z/root$nl/dev" @where
  expect_refused "Z7b same, a real command" "cannot resolve the repository root" "$z" "$z/root$nl/dev" cargo --version
  expect_refused "Z8 dev of a tree whose parent folder cannot be read back" "cannot classify" \
    "$z" "$z/parent$nl/main/dev" @where
  # The plain sibling stays a normal main tree.
  expect_ok "Z7c the sibling without the newline" "$z" "$z/root/dev" @where &&
    expect_line "Z7c the sibling without the newline" "$out" "mount=$z/root:/w"
  set -e
}

# X: the cwd is in the worktrees folder but not in the tree of this ./dev (review R3 F2, probes X1 to X4).
assert_unclassifiable_slot_refusals() {
  local x=$1/x m=$1/x/main w=$1/x/main-wt
  set +e
  expect_refused "X1 main dev, cwd in a slot without a .git" "worktrees folder" "$w/ps-003" "$m/dev" @where
  expect_refused "X1b worktree dev, cwd in a slot without a .git" "worktrees folder" "$w/ps-003" "$w/ps-001/dev" @where
  expect_refused "X1c main dev, cwd in a subfolder of the slot" "worktrees folder" "$w/ps-003/sub" "$m/dev" echo hi
  expect_refused "X2 main dev, cwd in a slot whose .git is a symlink" "worktrees folder" "$w/ps-004" "$m/dev" @where
  if runs_as_root; then
    echo "skip: X3 (chmod 000 does not stop root)"
  else
    chmod 000 "$w/ps-005/.git"
    expect_refused "X3 main dev, cwd in a slot whose .git cannot be read" "worktrees folder" "$w/ps-005" "$m/dev" @where
    expect_refused "X3b worktree dev, cwd in a slot whose .git cannot be read" "worktrees folder" "$w/ps-005" "$w/ps-001/dev" @where
    chmod 644 "$w/ps-005/.git"
  fi
  expect_refused "X4 main dev, cwd is the worktrees folder" "worktrees folder" "$w" "$m/dev" @where
  expect_refused "X4b worktree dev, cwd is the worktrees folder" "worktrees folder" "$w" "$w/ps-001/dev" @where
  # The folder is a symlink (layout B): identity, not spelling.
  expect_refused "X5 main dev, cwd is the folder a symlinked -wt points to" "worktrees folder" \
    "$1/b/elsewhere" "$1/b/main/dev" @where
  expect_refused "X5b main dev, cwd reaches the folder through the symlinked -wt" "worktrees folder" \
    "$1/b/main-wt" "$1/b/main/dev" @where
  # What stays allowed: the own tree and its subfolders.
  expect_ok "X6 worktree dev, cwd in its own tree" "$w/ps-001" "$w/ps-001/dev" @where
  expect_ok "X6b main dev, cwd in main although main-wt exists" "$m" "$m/dev" @where
  set -e
}

# R positive part: the relative worktree is a card worktree with its own volume.
assert_relative_gitdir() {
  local base=$1/r
  set +e
  expect_ok "R1 relative gitdir @where" "$base/main-wt/ps-001" "$base/main-wt/ps-001/dev" @where &&
    expect_line "R1 relative gitdir @where" "$out" "tree=card-worktree" &&
    expect_line "R1 relative gitdir @where" "$out" "target_volume=pigeon-target-ps001"
  set -e
}

# Link targets that must never be mounted (review R1 F4): outside main, missing, not normalised.
assert_unsafe_links() {
  local base=$1 tree=$1/unsafe-links/main-wt/ps-005 main=$1/unsafe-links/main
  set +e
  expect_refused "link to /etc" "studio link" "$tree" "$tree/dev" @where
  rm "$tree/planning"
  ln -s "$main/missing-planning" "$tree/planning"
  expect_refused "dangling link" "does not exist" "$tree" "$tree/dev" @where
  rm "$tree/planning"
  ln -s "$main/sub/../planning" "$tree/planning"
  expect_refused "link with .." "not a plain absolute path" "$tree" "$tree/dev" @where
  rm "$tree/planning"
  ln -s "planning-relative" "$tree/planning"
  expect_refused "relative link" "not a plain absolute path" "$tree" "$tree/dev" @where
  rm "$tree/planning"
  ln -s "$main/planning" "$tree/planning"
  expect_ok "restored link" "$tree" "$tree/dev" @where
  set -e
}

# Mounts (review R1 F4): every linked studio path, read-only, at its host path, before the image.
assert_studio_mounts() {
  local base=$1 m=$1/main w=$1/main-wt p image_line mount_line run_line worktree_env="" main_env
  set +e
  reset_logs
  if run_dev "$w/ps-001/sub" "$w/ps-001/dev" echo hi >/dev/null; then
    for p in $studio_files $studio_dirs; do
      if ! grep -qxF -- "A $m/$p:$m/$p:ro" "$DEV_SELFTEST_DOCKER_ARGS"; then
        fail "docker run does not mount $p read-only at its host path: $(cat "$DEV_SELFTEST_DOCKER_ARGS")"
      fi
      mount_line=$(grep -nxF -- "A $m/$p:$m/$p:ro" "$DEV_SELFTEST_DOCKER_ARGS" | head -1 | cut -d: -f1)
      image_line=$(awk '/^A run$/ { r = 1 } r && /^A pigeon-dev:/ { print NR; exit }' "$DEV_SELFTEST_DOCKER_ARGS")
      if [[ -z $mount_line || -z $image_line ]] || ((mount_line >= image_line)); then
        fail "the mount of $p is not before the image (mount line '$mount_line', image line '$image_line')"
      fi
    done
    # PS-917 (case 47): the main tree's .git, read-only, at its host path, before the image: git works
    # in the container, which the card-tier guard selector needs.
    if ! grep -qxF -- "A $m/.git:$m/.git:ro" "$DEV_SELFTEST_DOCKER_ARGS"; then
      fail "docker run does not mount the main tree's .git read-only at its host path: $(cat "$DEV_SELFTEST_DOCKER_ARGS")"
    fi
    mount_line=$(grep -nxF -- "A $m/.git:$m/.git:ro" "$DEV_SELFTEST_DOCKER_ARGS" | head -1 | cut -d: -f1)
    image_line=$(awk '/^A run$/ { r = 1 } r && /^A pigeon-dev:/ { print NR; exit }' "$DEV_SELFTEST_DOCKER_ARGS")
    if [[ -z $mount_line || -z $image_line ]] || ((mount_line >= image_line)); then
      fail "the mount of the main .git is not before the image (mount line '$mount_line', image line '$image_line')"
    fi
    worktree_env=$(awk '/^A -e$/ { getline; sub(/=.*/, ""); print }' "$DEV_SELFTEST_DOCKER_ARGS" | LC_ALL=C sort -u | tr '\n' ' ')
    run_line=$(awk '/^A run$/ { r = 1 } r && $0 == "A echo" { print NR; exit }' "$DEV_SELFTEST_DOCKER_ARGS")
    image_line=$(awk '/^A run$/ { r = 1 } r && /^A pigeon-dev:/ { print NR; exit }' "$DEV_SELFTEST_DOCKER_ARGS")
    if [[ -z $run_line || -z $image_line ]] || ((run_line <= image_line)) || ! grep -qxF 'A hi' "$DEV_SELFTEST_DOCKER_ARGS"; then
      fail "the command is not passed after the image: $(cat "$DEV_SELFTEST_DOCKER_ARGS")"
    fi
  else
    fail "worktree run failed"
  fi
  reset_logs
  if run_dev "$m/sub" "$m/dev" echo hi >/dev/null; then
    if grep -q ':ro$' "$DEV_SELFTEST_DOCKER_ARGS"; then
      fail "the main tree mounts something read-only: $(grep ':ro$' "$DEV_SELFTEST_DOCKER_ARGS")"
    fi
    # No new environment variable for the card worktree: its -e names are the main tree's (PS-917).
    main_env=$(awk '/^A -e$/ { getline; sub(/=.*/, ""); print }' "$DEV_SELFTEST_DOCKER_ARGS" | LC_ALL=C sort -u | tr '\n' ' ')
    if [[ -z $main_env || $main_env != "${worktree_env:-}" ]]; then
      fail "the card worktree passes other environment variables than the main tree: worktree '${worktree_env:-}', main '$main_env'"
    fi
  else
    fail "main run failed"
  fi
  # A main path with a space still produces one argument per mount.
  reset_logs
  if run_dev "$base/sp ace/main-wt/ps-001" "$base/sp ace/main-wt/ps-001/dev" echo hi >/dev/null; then
    if ! grep -qxF -- "A $base/sp ace/main/planning:$base/sp ace/main/planning:ro" "$DEV_SELFTEST_DOCKER_ARGS"; then
      fail "a main path with a space is not mounted as one argument: $(cat "$DEV_SELFTEST_DOCKER_ARGS")"
    fi
  else
    fail "worktree run under a path with a space failed"
  fi
  # @where lists the mounts, so a human can see them.
  expect_ok "@where lists the studio mounts" "$w/ps-001" "$w/ps-001/dev" @where &&
    expect_line "@where studio mounts" "$out" "studio_mount=$m/planning:ro"
  set -e
}

assert_all() {
  local base=$1 m=$1/main w=$1/main-wt line
  set +e # every assertion runs; failures are counted by fail()

  # 1 + 2: mount and volume.
  expect_ok "main @where" "$m" "$m/dev" @where &&
    expect_line "main @where" "$out" "tree=main" &&
    expect_line "main @where" "$out" "mount=$m:/w" &&
    expect_line "main @where" "$out" "target_volume=pigeon-target"
  expect_ok "worktree @where" "$w/ps-001" "$w/ps-001/dev" @where &&
    expect_line "worktree @where" "$out" "tree=card-worktree" &&
    expect_line "worktree @where" "$out" "mount=$w/ps-001:/w" &&
    expect_line "worktree @where" "$out" "target_volume=pigeon-target-ps001"
  expect_ok "four-digit worktree @where" "$w/ps-0010" "$w/ps-0010/dev" @where &&
    expect_line "four-digit worktree @where" "$out" "target_volume=pigeon-target-ps0010"
  expect_ok "explicit volume wins" "$w/ps-001" env DEV_VOL_TARGET=pigeon-target-custom "$w/ps-001/dev" @where &&
    expect_line "explicit volume" "$out" "target_volume=pigeon-target-custom"

  # The real run line: worktree at /w, own volume, matching subdirectory.
  reset_logs
  if run_dev "$w/ps-001/sub" "$w/ps-001/dev" echo hi >/dev/null; then
    line=$(grep '^run ' "$DEV_SELFTEST_DOCKER_LOG" || true)
    case $line in
      *" -v $w/ps-001:/w "*) ;;
      *) fail "docker run does not mount the worktree at /w: $line" ;;
    esac
    case $line in
      *" -v pigeon-target-ps001:/target "*) ;;
      *) fail "docker run does not use the worktree volume: $line" ;;
    esac
    case $line in
      *" -w /w/sub "*) ;;
      *) fail "docker run workdir is not /w/sub: $line" ;;
    esac
    case $line in
      *"-v pigeon-target:/target"*) fail "docker run uses the main volume: $line" ;;
    esac
  else
    fail "worktree run failed"
  fi

  # Not a refusal: cwd inside the own tree, or outside the whole family.
  expect_ok "own subdirectory" "$m/sub" "$m/dev" @where
  expect_ok "outside the family" "$base/elsewhere" "$m/dev" @where
  expect_ok "sibling-prefix main2 is outside the family" "$base/main2" "$m/dev" @where
  expect_ok "worktree from outside the family" "$base/elsewhere" "$w/ps-001/dev" @where
  # Another repository, and a repository nested in main, are not this family.
  mkdir -p "$base/elsewhere/other-repo/.git" "$m/sub/nested/.git"
  expect_ok "an unrelated repository" "$base/elsewhere/other-repo" "$m/dev" @where
  expect_ok "a repository nested in main" "$m/sub/nested" "$m/dev" @where
  # A tree without a .git keeps the plain defaults.
  expect_ok "tree without .git" "$base/u/nogit" "$base/u/nogit/dev" @where &&
    expect_line "tree without .git" "$out" "target_volume=pigeon-target"
  # The same tree reached through a symlink is the same tree.
  ln -s "$m" "$base/link-to-main"
  expect_ok "main reached through a symlink" "$base/link-to-main" "$base/link-to-main/dev" @where &&
    expect_line "main through a symlink" "$out" "mount=$m:/w"

  assert_refusals "$base"
  assert_layout_refusals "$base"
  assert_relative_refusals "$base"
  assert_relative_gitdir "$base"
  assert_unclassifiable "$base"
  assert_nested_refusals "$base"
  assert_nested_accepts "$base"
  assert_worktrees_folder_oddities "$base"
  assert_resolution_refusals "$base"
  assert_root_resolution_refusals "$base"
  assert_unclassifiable_slot_refusals "$base"
  assert_studio_mounts "$base"
  assert_unsafe_links "$base"
  if case_insensitive; then
    assert_case_refusals "$base"
  else
    echo "skip: A fixtures (the volume under $work is case-sensitive)"
  fi
  set -e
}

# build_all <base> [mutant-helper]: every fixture of one run.
build_all() {
  local base=$1 mutant=${2:-}
  build_family "$base" "$mutant"
  build_adversarial "$base" "$mutant"
  # Space in the path: the mount argument must stay one argument.
  make_tree "$base/sp ace/main" main "$mutant"
  studio_in_main "$base/sp ace/main"
  make_tree "$base/sp ace/main-wt/ps-001" "$base/sp ace/main" "$mutant"
  link_studio "$base/sp ace/main-wt/ps-001" "$base/sp ace/main"
  # Unsafe link targets: a worktree whose planning link is changed by each case.
  make_tree "$base/unsafe-links/main" main "$mutant"
  studio_in_main "$base/unsafe-links/main"
  make_tree "$base/unsafe-links/main-wt/ps-005" "$base/unsafe-links/main" "$mutant"
  link_studio "$base/unsafe-links/main-wt/ps-005" "$base/unsafe-links/main"
  rm "$base/unsafe-links/main-wt/ps-005/planning"
  ln -s /etc "$base/unsafe-links/main-wt/ps-005/planning"
}

# Real helper.
base=$work/real
build_all "$base"
reset_logs
assert_all "$base"
if ((failures > 0)); then
  echo "selftest: real ./dev FAILED ($failures)"
  exit 1
fi
echo "ok: mount, per-worktree volume, identity-based cross-tree refusal and studio mounts hold"

# Wiring.
if ! grep -q 'dev-worktree.sh' "$root/dev"; then
  echo "FAIL ./dev does not source tools/dev/dev-worktree.sh"
  exit 1
fi
# shellcheck disable=SC2016 # the pattern is the literal source text of the mount flag
if ! grep -qF -- '-v "$ROOT":/w' "$root/dev"; then
  echo "FAIL ./dev no longer mounts its own tree at /w"
  exit 1
fi
echo "ok: ./dev wiring"

# The linked studio paths of ./dev and of tools/studio/worktree.sh are one list.
studio_list_of() { # <variable name in the given file>
  sed -n "s/^$1=\"\\(.*\\)\"\$/\\1/p" "$2" | tr ' ' '\n' | LC_ALL=C sort
}
studio_script=$root/tools/studio/worktree.sh
from_dev=$(studio_list_of DEV_TREE_LINKED_STUDIO_PATHS "$helper")
from_script=$( { studio_list_of LINKED_REQUIRED "$studio_script"; studio_list_of LINKED_OPTIONAL "$studio_script"; } | LC_ALL=C sort)
if [[ -z $from_dev || $from_dev != "$from_script" ]]; then
  echo "FAIL the linked studio paths of dev-worktree.sh and worktree.sh differ:"
  diff <(echo "$from_dev") <(echo "$from_script") || true
  exit 1
fi
echo "ok: the linked studio path lists agree"

# --- planted-bug controls --------------------------------------------------------

# mutate <name> <old> <new> [<old> <new>]...: a copy of the helper with the first occurrence of
# old replaced on every line (each pair in turn); a control that edits nothing is vacuous.
mutate() {
  local name=$1 old new
  shift
  cp "$helper" "$work/mutant-$name.sh"
  while (($# >= 2)); do
    old=$1 new=$2
    shift 2
    # shellcheck disable=SC2016 # awk source text
    awk -v old="$old" -v new="$new" '{ i = index($0, old); if (i) { $0 = substr($0, 1, i - 1) new substr($0, i + length(old)) } print }' \
      "$work/mutant-$name.sh" >"$work/mutant-$name.tmp"
    if cmp -s "$work/mutant-$name.sh" "$work/mutant-$name.tmp"; then
      echo "FAIL mutant $name: editing '$old' changed nothing (the control is vacuous)"
      exit 1
    fi
    mv "$work/mutant-$name.tmp" "$work/mutant-$name.sh"
  done
}

# mutate_dev <name> <old> <new>: a copy of ./dev with the first occurrence of old replaced, for a
# control that plants the bug in ./dev itself; the helper of that control is the real one.
mutate_dev() {
  local name=$1 old=$2 new=$3
  cp "$helper" "$work/mutant-$name.sh"
  # shellcheck disable=SC2016 # awk source text
  awk -v old="$old" -v new="$new" '{ i = index($0, old); if (i) { $0 = substr($0, 1, i - 1) new substr($0, i + length(old)) } print }' \
    "$root/dev" >"$work/mutant-dev-$name"
  if cmp -s "$root/dev" "$work/mutant-dev-$name"; then
    echo "FAIL mutant $name: editing '$old' in ./dev changed nothing (the control is vacuous)"
    exit 1
  fi
}

# control <name> <assertion group>...: build every fixture with the mutant helper; each named
# assertion group must report a failure on its own.
control() {
  local name=$1 group before
  shift
  local cbase=$work/mutant-run-$name
  build_all "$cbase" "$work/mutant-$name.sh"
  for group in "$@"; do
    before=$failures
    # The group runs in this shell: fail() raises $failures, and its FAIL lines go to the log.
    "$group" "$cbase" >"$work/mutant-$name.log" 2>&1 || true
    if ((failures == before)); then
      echo "selftest: planted-bug control '$name' NOT rejected by $group (the assertions are vacuous)"
      exit 1
    fi
    echo "ok: control $name: $group fires ($((failures - before)) assertions)"
    failures=$before
  done
}

if ! grep -q '^dev_tree_refuse_foreign_cwd() {$' "$helper"; then
  echo "FAIL helper has no dev_tree_refuse_foreign_cwd function to mutate"
  exit 1
fi

# 1. The refusal never fires.
mutate refuse-noop 'dev_tree_refuse_foreign_cwd() {' 'dev_tree_refuse_foreign_cwd() { return 0'
control refuse-noop assert_refusals assert_layout_refusals assert_relative_refusals

# 2. Spelling instead of identity: the comparison by -ef and the PWD-independent resolver are two
# layers of one defence, so the planted bug breaks both (review R1 F1: probes A1 and A2).
# The read-back check of dev_tree_canon (` -ef "$1"`) stays: it is a different defence (control 4f).
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate spelling '"$_dt_tree" -ef' '"$_dt_tree" =' '"$_dt_tree_main" -ef' '"$_dt_tree_main" =' '"$_dt_dir" -ef' '"$_dt_dir" =' 'env -u PWD /bin/pwd -P' 'pwd -P'
if [[ -n ${DEV_SELFTEST_SH:-} ]]; then
  # dash resolves `pwd -P` through the kernel, so the planted spelling bug is no bug there.
  echo "skip: control 'spelling' (DEV_SELFTEST_SH=$DEV_SELFTEST_SH keeps no typed spelling; bash 3.2 runs it)"
elif case_insensitive; then
  control spelling assert_case_refusals
else
  echo "skip: control 'spelling' (the volume under $work is case-sensitive)"
fi

# 3. The membership test of the first version: main, or <main>-wt/<name>, by spelling (B and C escaped it).
cp "$helper" "$work/mutant-prefix-membership.sh"
cat >>"$work/mutant-prefix-membership.sh" <<'LEGACY'

# planted bug: the membership test of the first version (spellings under <main>-wt).
dev_tree_refuse_foreign_cwd() {
  _dt_root=$1
  _dt_cwd=$2
  _dt_main=$(dev_tree_family_main "$_dt_root") || _dt_main=$_dt_root
  case "$_dt_cwd" in
    "$_dt_main" | "$_dt_main"/*) _dt_member=$_dt_main ;;
    "$_dt_main-wt"/*)
      _dt_rest=${_dt_cwd#"$_dt_main-wt"/}
      _dt_member=$_dt_main-wt/${_dt_rest%%/*} ;;
    *) return 0 ;;
  esac
  [ "$_dt_member" = "$_dt_root" ] && return 0
  echo "dev: this ./dev belongs to the tree $_dt_root, but the current directory is in another tree ($_dt_member); run the ./dev of the tree you are in" >&2
  return 1
}
LEGACY
control prefix-membership assert_layout_refusals

# 4. No ascent to the nearest .git: only the current directory itself is looked at.
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate no-ascent '_dt_dir=$(dev_tree_canon "$_dt_dir/..") || return 2' 'return 1'
control no-ascent assert_refusals

# 4b. The walk ends at the nearest repository (the escape of review R2, G1; probes N1 to N3).
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate nearest-only '[ "$_dt_tree" = / ] && return 0' 'return 0'
control nearest-only assert_nested_refusals

# 4c. A tree that is not of the family ends the walk (a nested clone hides the tree around it).
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate foreign-ends-walk '[ "$_dt_tree" = / ] && return 0' '[ "$_dt_tree" = / ] || [ -n "${_dt_tree_main:-}" ] && return 0'
control foreign-ends-walk assert_nested_refusals

# 4d. A tree without a classifiable .git (a submodule-style file) ends the walk.
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate unknown-ends-walk 'if _dt_tree_main=$(dev_tree_family_main "$_dt_tree") && [' '_dt_tree_main=$(dev_tree_family_main "$_dt_tree") || return 0; if ['
control unknown-ends-walk assert_nested_refusals

# 4e. Review R2, I1: a deleted .git in the worktrees folder, a clone there, a .git symlink.
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate wt-folder-none 'if [ "$_dt_in_folder" = 1 ]; then echo none; else echo unknown; fi' 'echo none'
control wt-folder-none assert_worktrees_folder_oddities
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate wt-folder-clone 'if [ "$_dt_in_folder" = 1 ]; then echo main; else echo unknown; fi' 'echo main'
control wt-folder-clone assert_worktrees_folder_oddities
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate git-symlink 'if [ -h "$_dt_root/.git" ]; then' 'if false; then'
control git-symlink assert_worktrees_folder_oddities

# 4f. Review R3 F1: a folder that cannot be resolved ends the walk with success (probes Z1 to Z5).
# Both walks are mutated at once (the same case arm), so the walk and the slot check each lose it.
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate resolve-ends-walk '1) return 0 ;;' '*) return 0 ;;'
control resolve-ends-walk assert_resolution_refusals
# 4g. The read-back check of dev_tree_canon is gone: "x<newline>" reads back as "x" (Z1, Z1c, Z1d).
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate canon-strips '[ "$_dt_canon_out" -ef "$1" ] ||' 'true ||'
control canon-strips assert_resolution_refusals
# 4h. A failed ascent in the root search is read as "no tree up to /" (status 1 instead of 2).
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate root-of-ascent-fails-open '_dt_dir=$(dev_tree_canon "$_dt_dir/..") || return 2' '_dt_dir=$(dev_tree_canon "$_dt_dir/..") || return 1'
control root-of-ascent-fails-open assert_resolution_refusals
# 4i. Review R3 F2: the slot check is gone, so a slot ./dev cannot classify and the -wt folder are stepped over.
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate slot-steps-over 'dev_tree_refuse_unclassified_slot "$_dt_root" "$_dt_root_main" "$_dt_cwd"' 'true'
control slot-steps-over assert_unclassifiable_slot_refusals
# 4j. The slot check compares by spelling instead of identity (the symlinked -wt of layout B escapes).
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate slot-by-spelling 'dev_tree_within "$3" "$_dt_slot_folder" || _dt_slot_status=$?' 'case "$3" in "$2-wt"|"$2-wt"/*) ;; *) _dt_slot_status=1 ;; esac'
control slot-by-spelling assert_unclassifiable_slot_refusals

# 4k. A parent folder that cannot be read back is taken for "not in a -wt folder" (Z8).
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate in-folder-fails-open '_dt_parent=$(dev_tree_canon "$1/..") || return 2' '_dt_parent=$(dev_tree_canon "$1/..") || return 1'
control in-folder-fails-open assert_root_resolution_refusals
# 4l. ./dev trusts the root that $(...) read back (a name that ends in a newline, Z7): the mutant is
# of ./dev itself, the helper stays real.
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate_dev dev-root-strips '[ "$ROOT/dev" -ef "$0" ] ||' 'true ||'
dev_source=$work/mutant-dev-dev-root-strips
control dev-root-strips assert_root_resolution_refusals
dev_source=$root/dev

# 5. A relative gitdir is not resolved.
mutate relative-gitdir '[!/]*/.git/worktrees/*)' 'NOTRELATIVE/.git/worktrees/*)'
control relative-gitdir assert_relative_gitdir assert_relative_refusals

# 6. An unclassifiable .git file falls back to the main defaults (fail-open).
mutate unknown-fails-open 'unknown) ' 'unknown) return 0 ;; XXunknown) '
control unknown-fails-open assert_unclassifiable

# 7. No studio mounts.
mutate no-studio-mounts 'dev_tree_studio_link_targets() {' 'dev_tree_studio_link_targets() { return 0'
control no-studio-mounts assert_studio_mounts

# 8. Any link target is mounted.
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate any-link-target '[ "$_dt_target" -ef "$_dt_main/$_dt_path" ] ||' 'true ||'
control any-link-target assert_unsafe_links

# 9. No git mount for a card worktree (PS-917): git fails in the container, the selector runs every family.
mutate no-git-mount 'dev_tree_git_mount() {' 'dev_tree_git_mount() { return 0'
control no-git-mount assert_studio_mounts

# 10. The git mount is writable: a container command could then change the main tree's repository.
# shellcheck disable=SC2016 # the mutation text is literal source with `$`
mutate_dev git-mount-writable '-v "$GIT_MOUNT:$GIT_MOUNT:ro"' '-v "$GIT_MOUNT:$GIT_MOUNT"'
dev_source=$work/mutant-dev-git-mount-writable
control git-mount-writable assert_studio_mounts
dev_source=$root/dev

echo "ok: planted-bug controls rejected"
echo "dev-worktree selftest: PASS"
