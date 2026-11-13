#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Hand-row mutants: applies each reviewed patch to a COPY of the tree, runs the named tests, prints a verdict per row. Why: cargo-mutants
# cannot apply an external patch, and most hand shapes (a deleted guard `if`, a reordering, a constant, endianness, a domain or label swap)
# are not its operators (docs/dev.md, "Group-run mutants").
# Row: <id> <sha256> <patch under /scratch> <pkg,...> <nextest filter, no spaces> <1|3>; `#` lines are comments.
# Exit 2 on any ERROR, else 1 on any row that is not KILLED, else 0. The call line and the daemon settings (MUTANTS_RUN_IGNORED): docs/dev.md.
set -eEuo pipefail; trap 'echo "mutants-hand: ERROR at line $LINENO" >&2; exit 2' ERR # any other failing command is an ERROR, never exit 1
hp=/tmp/hp hw=/tmp/hw status=0
row_re='^[A-Za-z0-9._-]{1,64} [0-9a-f]{64} [A-Za-z0-9._/-]+ pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)* [^[:space:]]+ [13]$'
die() { echo "mutants-hand: ERROR: $*" >&2; exit 2; }
touch_files() { local f; while read -r f; do [[ ! -e $hw/$f ]] || touch "$hw/$f"; done < <(awk '/^(---|\+\+\+) [ab]\//{ print substr($2, 3) }' "$hp/$1.patch"); }
compare() { diff -rq --no-dereference /w "$hw" || die "the copy differs from /w ($1)"; }
prebuild() { [[ ,$1, != *,pigeon-node,* ]] || (cd "$hw" && just node-prebuild) </dev/null; } # <pkgs>: the node, when they hold pigeon-node
run_tests() { # <pkgs> <filter>: the exit code of nextest goes to $rc
  local items=() pk=() item; IFS=, read -ra items <<<"$1"
  for item in "${items[@]}"; do pk+=(-p "$item"); done
  rc=0; (cd "$hw" && cargo nextest run --locked "${pk[@]}" -E "$2" --no-fail-fast --no-tests=fail --run-ignored "${MUTANTS_RUN_IGNORED:-default}") </dev/null || rc=$?
}
verdict() { # <log> <package of the patched files>: $v from $rc, in the order of docs/dev.md "Group-run mutants"
  if ! grep -Eq "Compiling $2 v[^ ]+ \($hw/" "$1"; then v=ERROR
  elif [[ $rc == 101 ]]; then v=UNVIABLE
  elif grep -Eq '^ *TIMEOUT ' "$1"; then v=TIMEOUT
  elif [[ $rc == 100 ]] && grep -Eq '^ *FAIL ' "$1"; then v=KILLED
  elif [[ $rc == 0 ]]; then v=SURVIVED
  else v=ERROR; fi
}
main() {
  [[ $# == 1 && -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || die "one list argument, and no compiler wrapper"
  [[ -z ${MUTANTS_RUN_IGNORED:-} || $MUTANTS_RUN_IGNORED == only ]] || die "MUTANTS_RUN_IGNORED is empty or exactly 'only'"
  export CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never PIGEON_NODE_BIN=/target/prebuilt/pigeon-node
  local rows=() line id sha patch pkgs filter repeat try log v rc killers bad=0
  local -A seen=()
  mkdir "$hp"; cp "$1" "$hp/list"; mapfile -t rows < <(grep -Ev '^(#.*)?$' "$hp/list" || true)
  [[ ${#rows[@]} -gt 0 ]] || die "the list holds no row"
  for line in "${rows[@]}"; do
    [[ $line =~ $row_re ]] || die "not a row: $line"
    read -r id _ patch _ <<<"$line"
    [[ -z ${seen[$id]:-} && $patch != /* && /$patch/ != */../* ]] || die "duplicate id or unsafe patch path: $line"
    seen[$id]=1
  done
  for line in "${rows[@]}"; do
    read -r id sha patch _ <<<"$line"
    cp "/scratch/$patch" "$hp/$id.patch"
    [[ $(sha256sum <"$hp/$id.patch") == "$sha  -" ]] || die "$id: the patch bytes differ from the sha256 of the row"
    awk '/^(rename|copy) (from|to) |^\*\*\* |^Index:/{ bad = 1 } /^(---|\+\+\+) /{ p = substr($0, 5); sub(/\t.*/, "", p)
      if ((p != "/dev/null" && p !~ /^[ab]\/[^\/]/) || p ~ /(^|\/)\.\.(\/|$)|[[:space:]]/) bad = 1 } END { exit bad }' "$hp/$id.patch" ||
      die "$id: a patch path is not /dev/null, a/<rel> or b/<rel>"
  done
  cp -a /w "$hw"; find "$hw" -type f -exec touch {} + # new mtimes: cargo must not reuse the artifact of an earlier mutant build on this volume
  for line in "${rows[@]}"; do
    read -r id _ <<<"$line"
    patch -u -p1 --dry-run -F0 --no-backup-if-mismatch -d "$hw" <"$hp/$id.patch" >/dev/null || { echo "does not apply with -F0: $id" >&2; bad=1; }
  done
  [[ $bad == 0 ]] || die "a patch does not apply"
  rm -rfv /target/prebuilt; trap 'rm -rf /target/prebuilt' EXIT; trap 'exit 130' INT TERM
  while read -r pkgs filter; do # the baseline: every distinct (pkgs, filter) on the unpatched copy, before row 1
    prebuild "$pkgs" || die "the unpatched node does not build"
    run_tests "$pkgs" "$filter"
    [[ $rc == 0 ]] || die "baseline of $pkgs $filter exited $rc"
    rm -rfv /target/prebuilt; compare baseline
  done < <(printf '%s\n' "${rows[@]}" | awk '!seen[$4 " " $5]++ { print $4, $5 }')
  for line in "${rows[@]}"; do
    read -r id _ _ pkgs filter repeat <<<"$line"
    for ((try = 1; try <= repeat; try++)); do
      log=$hp/$id.$try.log
      patch -u -p1 -F0 --no-backup-if-mismatch -d "$hw" <"$hp/$id.patch" >/dev/null || die "$id: the patch does not apply"
      touch_files "$id"; : >"$log" # the log is nextest's alone: its Compiling line must come from the test build, not the node build
      if ! prebuild "$pkgs" >"$log.prebuild" 2>&1; then v=UNVIABLE rc=prebuild # the node does not build: nextest does not run
      else run_tests "$pkgs" "$filter" >"$log" 2>&1; verdict "$log" "${pkgs%%,*}"; fi
      killers=$(awk '/^ *FAIL \[/{ sub(/^ *FAIL \[[^]]*\] +\( *[0-9]+\/[0-9]+\) +/, ""); gsub(/ /, ":"); print }' "$log" | sort -u | paste -sd, -)
      cat "$log.prebuild" "$log"; echo "row $id $try $v rc=$rc killers=$killers"
      case $v in KILLED) ;; ERROR) status=2 ;; *) [[ $status == 2 ]] || status=1 ;; esac
      patch -u -R -p1 -F0 --no-backup-if-mismatch -d "$hw" <"$hp/$id.patch" >/dev/null || die "$id: the revert failed"
      touch_files "$id"; rm -rfv /target/prebuilt; compare "after $id"
    done
  done
  exit "$status"
}
main "$@"
