#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The census (justfile `census`, run by .forgejo/scripts/ci-job.sh; plan 2.1 and 2.4 of the key-lint replacement): macro origin and generator types, over the package set
# of `cargo metadata --all-features` (every target and every locked version; a package with no source folder is red, never
# skipped). HOST ONLY like `key-recipes`: it starts the derived image of tools/refactor/Dockerfile (jq, python3, GNU grep).
#   rows        the `[bans] allow` rows of the deny.toml equal the packages, both ways (cargo-deny 0.20 has no unmatched-allow
#               lint); the workspace members are rows by name;
#   macros      the packages that export a macro (kind proc-macro, or `#[macro_export]` in the source text: a superset that never
#               misses one) equal the rows that carry a `reason`, both ways; a git package that exports a macro is red unless it
#               is the libsignal revision stamped in tools/guards/key-bans/key-type-exclusions.toml (a git source is pinned by
#               commit, not by the version of the row);
#   generators  the generator types (OsRng, SysRng, ThreadRng, StepRng) that a package of the graph defines equal the type
#               rows of crates/crypto/clippy.toml, both ways (a row names the defining item, whatever the re-export path), and
#               a rename or an alias of one is red: no clippy row and no scan (drawsite.rs) holds the value position of a new name.
# `just census` judges the product graph (deny.toml, the crypto rows) and the guard and key-lint graphs (tools/guards/deny.toml
# serves both, so its list is the union); `just census selftest` runs the planted controls of tools/guards/fixtures/census;
# `just census due <base>` exits 0 when Cargo.lock, a deny.toml, clippy-bans.toml, the crypto clippy.toml, the fixtures,
# the justfile or this script differs from <base>: the group run runs the census then (plan N6). Standard tools only: no standard tool lists
# the exporters or the unmatched rows, so this is `cargo metadata`, jq, GNU grep and comm over two sorted lists.
set -euo pipefail
mode=${1:-run}
base=${2:--}
root=$PWD
fixture=tools/guards/fixtures/census
stamp=tools/guards/key-bans/key-type-exclusions.toml
# collect <dir> <manifest>...: the external packages (name, version, folder, proc-macro 0/1, source) and the member names.
collect() {
  local d=$1 manifest
  shift
  : > "$d/packages.raw"; : > "$d/members.raw"
  for manifest in "$@"; do
    cargo metadata --locked --format-version 1 --all-features --manifest-path "$manifest" > "$d/meta.json"
    jq -r '.packages[] | select(.source != null) | [.name, .version, (.manifest_path | sub("/Cargo.toml$"; "")), (if any(.targets[].kind[]; . == "proc-macro") then 1 else 0 end), .source] | @tsv' "$d/meta.json" >> "$d/packages.raw"
    jq -r '.packages[] | select(.source == null) | .name' "$d/meta.json" >> "$d/members.raw"
  done
  sort -u "$d/packages.raw" > "$d/packages.tsv"
  sort -u "$d/members.raw" > "$d/members.txt"
}
red() { echo "census: red: $*" >&2; bad=1; }
# diff_sets <label of a line only in the first file> <label of one only in the second> <first> <second>
diff_sets() {
  local line
  while IFS= read -r line; do
    case $line in $'\t'*) red "$2: ${line#?}" ;; *) red "$1: $line" ;; esac
  done < <(comm -3 "$3" "$4")
}
# generators <dir> <crypto clippy.toml>: the generator types defined in the graph against the type rows, both ways.
generators() {
  local d=$1 name ver dir pm src
  : > "$d/defs.txt"
  while IFS=$'\t' read -r name ver dir pm src; do
    [ -d "$dir" ] || continue
    grep -rEoh --include='*.rs' 'pub (struct|enum) (OsRng|SysRng|ThreadRng|StepRng)\b' "$dir" | awk -v c="${name//-/_}" '{print c "::" $3}' >> "$d/defs.txt" || true
    # -z: the pattern may span lines (`pub type X =` newline `UnwrapErr<SysRng>;`); -l: one line per file.
    while IFS= read -r line; do red "$name $ver renames or aliases a generator type in $line"; done < <(grep -rlPz --include='*.rs' '\b(OsRng|SysRng|ThreadRng|StepRng)\s+as\s+[A-Za-z]|pub type\s+\w+(<[^>]*>)?\s*=[^;]*\b(OsRng|SysRng|ThreadRng|StepRng)\b' "$dir" | tr '\0' '\n' || true)
  done < "$d/packages.tsv"
  sort -u -o "$d/defs.txt" "$d/defs.txt"
  python3 -I -c 'import sys, tomllib; [print(p[0] + "::" + p[-1]) for p in (r["path"].split("::") for r in tomllib.load(open(sys.argv[1], "rb"))["disallowed-types"]) if p[-1] in ("OsRng", "SysRng", "ThreadRng", "StepRng")]' "$2" | sort -u > "$d/rows-gen.txt"
  diff_sets "generator type defined in the graph with no type row in crypto" "type row of crypto for a generator that no package of the graph defines" "$d/defs.txt" "$d/rows-gen.txt"
}
# judge <dir> <deny.toml> <crypto clippy.toml or empty> <stamp file>: prints every red line, returns 1 on any.
judge() {
  local d=$1 name ver dir pm src rev
  bad=0
  [ -s "$d/packages.tsv" ] && [ -s "$d/members.txt" ] || red "the package table or the member list is empty: the census read nothing"
  python3 -I -c 'import sys, tomllib; [print(r["name"], r.get("version", "-"), ("N" if not r.get("reason") else "F" if r["reason"].startswith("reviewed:") and r["name"] in ("paste", "pastey", "rustversion") else "R" if r["reason"].startswith("reviewed:") else "L" if r["reason"].startswith("listed-only:") else "X"), sep="\t") for r in tomllib.load(open(sys.argv[1], "rb"))["bans"]["allow"]]' "$2" | sort > "$d/rows.tsv"
  { awk -F'\t' '{print $1 "\t=" $2}' "$d/packages.tsv"; awk '{print $1 "\t-"}' "$d/members.txt"; } | sort > "$d/want.tsv"
  cut -f1,2 "$d/rows.tsv" | sort > "$d/have.tsv"
  diff_sets "package of the graph with no allow row" "allow row for no package of the graph (absent, or pinned to a version that is not locked)" "$d/want.tsv" "$d/have.tsv"
  rev=$(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["libsignal-rev"])' "$4")
  : > "$d/hits.tsv"
  while IFS=$'\t' read -r name ver dir pm src; do
    [ -d "$dir" ] || { red "$name $ver has no source folder, so it was not read"; continue; }
    if [ "$pm" = 1 ] || [ -n "$(grep -rlE --include='*.rs' 'macro_export' "$dir" || true)" ]; then
      printf '%s\t=%s\n' "$name" "$ver" >> "$d/hits.tsv"
      case $src in
        registry+*) ;;
        git+https://github.com/signalapp/libsignal\?*"#$rev") ;;
        *) red "$name $ver exports a macro from $src, a source that no reviewed revision pins" ;;
      esac
    fi
  done < "$d/packages.tsv"
  sort -o "$d/hits.tsv" "$d/hits.tsv"
  awk -F'\t' '$3 == "R" || $3 == "L" {print $1 "\t" $2}' "$d/rows.tsv" | sort > "$d/text.tsv"
  diff_sets "package that exports a macro with no row that carries a reason" "row with a reason for a package that exports no macro" "$d/hits.tsv" "$d/text.tsv"
  while IFS= read -r line; do red "the reason of the row $line starts with neither reviewed: nor listed-only:"; done < <(awk -F'\t' '$3 == "X" {print $1 " " $2}' "$d/rows.tsv")
  while IFS= read -r line; do red "the row $line carries reviewed text, and no review clears an identifier joiner or a toolchain discriminator: replace the dependency"; done < <(awk -F'\t' '$3 == "F" {print $1 " " $2}' "$d/rows.tsv")
  [ -z "$3" ] || generators "$d" "$3"
  return "$bad"
}
# expect <red|green> <label> <edit run in a copy of the fixture> [<text of the red line>]: the planted control must give that verdict, for that reason.
expect() {
  local want=$1 label=$2 work verdict=green out
  work=$(mktemp -d)
  cp -r "$fixture/." "$work"
  sed -i -e '/^#/d' "$work/members.txt" && sed -i -e '/^#/d' -e "s|@@|$work|" "$work/packages.tsv"
  (cd "$work" && eval "$3")
  out=$(judge "$work" "$work/deny.toml" "$work/generator-rows.toml" "$work/stamp.toml" 2>&1) || verdict=red
  [ "$verdict" = "$want" ] || { echo "census: control failed: $label was $verdict, wanted $want:" >&2; echo "$out" >&2; exit 2; }
  [[ $out == *"${4:-}"* ]] || { echo "census: control failed: $label was red for another reason than '$4':" >&2; echo "$out" >&2; exit 2; }
  echo "census selftest: $label: $verdict, as planted"
}
selftest() {
  expect green "the planted graph passes every check" true
  expect red "a package that exports a macro and has no row with a reason" "sed -i 's|, reason = \"reviewed: planted exporter\"||' deny.toml" "exports a macro with no row"
  expect red "a proc-macro package with no row that carries a reason" "sed -i 's|, reason = \"listed-only: planted proc-macro package\"||' deny.toml" "exports a macro with no row"
  expect red "a package that exports a macro through cfg_attr and has no row with a reason" "sed -i 's|, reason = \"listed-only: planted cfg_attr exporter\"||' deny.toml" "exports a macro with no row"
  expect red "a reason that is neither reviewed nor listed-only" "sed -i 's|listed-only: planted cfg_attr exporter|census row: planted|' deny.toml" "starts with neither"
  expect green "a listed-only row for an exporter is a row with a reason" true
  expect red "a reason on a package that exports nothing" "sed -i 's|name = \"plain\", version = \"=1.0.0\"|name = \"plain\", version = \"=1.0.0\", reason = \"reviewed: x\"|' deny.toml" "exports no macro"
  expect green "an identifier joiner as a listed-only row" "sed -i -e 's|name = \"procmacro\"|name = \"paste\"|' deny.toml && sed -i 's|^procmacro\t|paste\t|' packages.tsv"
  expect red "reviewed text on an identifier joiner" "sed -i -e 's|name = \"procmacro\", version = \"=1.0.0\", reason = \"listed-only: planted proc-macro package\"|name = \"paste\", version = \"=1.0.0\", reason = \"reviewed: planted\"|' deny.toml && sed -i 's|^procmacro\t|paste\t|' packages.tsv" "no review clears"
  expect red "a row for a package that is not in the graph" "sed -i 's|^]\$|    { name = \"ghost\", version = \"=1.0.0\" },\n]|' deny.toml" "allow row for no package"
  expect red "a row that pins a version that is not locked" "sed -i 's|name = \"plain\", version = \"=1.0.0\"|name = \"plain\", version = \"=1.0.1\"|' deny.toml" "allow row for no package"
  expect red "a package of the graph with no row" "sed -i '/name = \"plain\"/d' deny.toml" "package of the graph with no allow row"
  expect red "a workspace member with no row" "sed -i '/name = \"ours\"/d' deny.toml" "package of the graph with no allow row"
  expect red "a package with no source folder is not skipped" "sed -i 's|pkgs/plain|pkgs/missing|' packages.tsv" "has no source folder"
  expect red "an empty package table" ": > packages.tsv" "read nothing"
  expect red "a git package that exports a macro at another revision" "sed -i 's|#aaa|#bbb|' packages.tsv" "no reviewed revision pins"
  expect red "a git package of another repository that exports a macro" "sed -i 's|signalapp/libsignal|elsewhere/lib|' packages.tsv" "no reviewed revision pins"
  expect red "a defined generator type with no type row" "printf 'disallowed-types = []\n' > generator-rows.toml" "no type row in crypto"
  expect red "a type row for a generator that no package defines" "printf 'disallowed-types = [\n    { path = \"rng::OsRng\", reason = \"x\" },\n    { path = \"rng::ThreadRng\", reason = \"x\" },\n]\n' > generator-rows.toml" "no package of the graph defines"
  expect red "a renamed generator re-export" "printf 'pub use other::SysRng as Renamed;\n' >> pkgs/rng/src/lib.rs" "renames or aliases"
  expect red "an alias of a generator type" "printf 'pub type Alias = other::OsRng;\n' >> pkgs/rng/src/lib.rs" "renames or aliases"
  expect red "an alias of a generator type that spans two lines" "printf 'pub type Wrapped =\n    other::Wrap<OsRng>;\n' >> pkgs/rng/src/lib.rs" "renames or aliases"
  expect green "an anonymous import of a generator is no rename" "printf 'use other::OsRng as _;\n' >> pkgs/rng/src/lib.rs"
}
run_graphs() {
  local d rc=0
  d=$(mktemp -d)
  collect "$d" Cargo.toml
  judge "$d" deny.toml crates/crypto/clippy.toml "$stamp" || rc=1
  d=$(mktemp -d)
  collect "$d" tools/guards/Cargo.toml tools/guards/keylint/Cargo.toml
  judge "$d" tools/guards/deny.toml "" "$stamp" || rc=1
  return "$rc"
}
# due <base>: exit 0 when a file that the census reads differs from <base>, 1 when none does. A base that git cannot read
# is a difference (git exits 128, which is not 0): the census runs then, it is never skipped by a failure of this step.
due() {
  git diff --quiet "$1" -- Cargo.lock tools/guards/Cargo.lock tools/guards/keylint/Cargo.lock deny.toml tools/guards/deny.toml \
    tools/guards/clippy-bans.toml crates/crypto/clippy.toml tools/guards/fixtures/census justfile tools/guards/key-bans/census.sh \
    tools/guards/key-bans/key-type-exclusions.toml tools/refactor/public-api.sh tools/refactor/Dockerfile && return 1
  return 0
}
# due_controls: `due` in a throwaway repository: a changed trigger (the deny.toml, the image recipe of tools/refactor) is 0,
# an unchanged tree and a file that is no trigger are 1, an unreadable base is 0.
due_controls() {
  local work
  work=$(mktemp -d)
  (
    cd "$work"
    mkdir -p tools/refactor
    git init -q .
    printf 'a\n' > deny.toml; printf 'a\n' > tools/refactor/Dockerfile; printf 'a\n' > other.txt
    git add -A
    git -c user.name=census -c user.email=census@example.invalid commit -q -m planted
    ! due HEAD || { echo "census: control failed: an unchanged tree is due" >&2; exit 2; }
    printf 'b\n' > other.txt
    ! due HEAD || { echo "census: control failed: a file that is no trigger made it due" >&2; exit 2; }
    printf 'b\n' > deny.toml
    due HEAD || { echo "census: control failed: a changed deny.toml is not due" >&2; exit 2; }
    git checkout -q deny.toml
    printf 'b\n' > tools/refactor/Dockerfile
    due HEAD || { echo "census: control failed: a changed image recipe is not due" >&2; exit 2; }
    due no-such-base 2>/dev/null || { echo "census: control failed: an unreadable base is not due" >&2; exit 2; }
  ) || { rm -rf "$work"; exit 2; }
  rm -rf "$work"
  echo "census selftest: due: a changed trigger and an unreadable base are due, an unchanged tree and a non-trigger are not"
}
case $mode in
  due) due "$base"; exit $? ;;
  run) ;;
  selftest) due_controls ;;
  *) echo "census: usage: census.sh [run|selftest|due <base>]" >&2; exit 2 ;;
esac
source tools/refactor/public-api.sh
tag=$(refactor_image "$root")
entry=run_graphs
[ "$mode" = selftest ] && entry=selftest
exec docker run --rm --name "pigeon-${CENSUS_NAME:-census}-$mode" --security-opt no-new-privileges -i \
  -e DEV_UID="$(id -u)" -e DEV_GID="$(id -g)" \
  -v "$root":/w:ro \
  -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
  -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
  -w /w "$tag" bash -c "set -euo pipefail; $(declare -f collect red diff_sets generators judge expect selftest run_graphs); fixture=$fixture; stamp=$stamp; $entry"
