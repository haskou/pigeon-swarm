#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The census (justfile `census`, run by .forgejo/scripts/ci-job.sh): macro origin and generator types, over the package set
# of `cargo metadata --all-features` (every target and every locked version; a package with no source folder is red, never
# skipped). HOST ONLY like `public-api`: it starts the derived image of tools/refactor/Dockerfile (jq, python3, GNU grep).
#   rows        the `[bans] allow` rows of the deny.toml equal the packages, both ways (cargo-deny 0.20 has no unmatched-allow
#               lint); the workspace members are rows by name;
#   macros      the packages that export a macro (kind proc-macro, or `#[macro_export]` in the source text: a superset that never
#               misses one) equal the rows that carry a `reason`, both ways; a git package that exports a macro is red unless it
#               is the libsignal revision that the root Cargo.toml pins for `libsignal-protocol` (a git source is pinned by
#               commit, not by the version of the row; the root Cargo.toml is a gate path, so a bump is a reviewed change);
#   generators  the generator types (OsRng, SysRng, ThreadRng, StepRng) that a package of the graph defines equal the type
#               rows of crates/crypto/clippy.toml, both ways (a row names the defining item, whatever the re-export path), and
#               a rename or an alias of one is red: no clippy row and no scan (drawsite.rs) holds the value position of a new name.
#   reach       every macro that a direct dependency of a member makes reachable at a public path (reach.py states the rule) is
#               defined in a package with a reviewed row (a listed-only row is red). Product graph only, for each target the gate
#               builds members for: every member for the host, and the members of the wasm32-unknown-unknown rows of the justfile and wasm-test.sh.
# `just census` judges the product graph (deny.toml, the crypto rows) and the guard and key-lint graphs (tools/guards/deny.toml
# serves both, so its list is the union); `just census selftest` runs the planted controls of tools/guards/fixtures/census;
# `just census due <base>` exits 0 when Cargo.lock, the root Cargo.toml, a member Cargo.toml, a deny.toml, clippy-bans.toml, the crypto clippy.toml,
# the fixtures, the justfile or this folder differs from <base>: the gate run runs the census then. Standard tools only: no standard tool lists
# the exporters or the unmatched rows, so this is `cargo metadata`, jq, GNU grep and comm over two sorted lists.
set -euo pipefail
mode=${1:-run}
base=${2:--}
root=$PWD
fixture=tools/guards/fixtures/census
stamp=Cargo.toml
reach_py=tools/guards/key-bans/reach.py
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
  local d=$1 name ver dir
  : > "$d/defs.txt"
  while IFS=$'\t' read -r name ver dir _; do
    [ -d "$dir" ] || continue
    grep -rEoh --include='*.rs' 'pub (struct|enum) (OsRng|SysRng|ThreadRng|StepRng)\b' "$dir" | awk -v c="${name//-/_}" '{print c "::" $3}' >> "$d/defs.txt" || true
    # -z: the pattern may span lines (`pub type X =` newline `UnwrapErr<SysRng>;`); -l: one line per file.
    while IFS= read -r line; do red "$name $ver renames or aliases a generator type in $line"; done < <(grep -rlPz --include='*.rs' '\b(OsRng|SysRng|ThreadRng|StepRng)\s+as\s+[A-Za-z]|pub type\s+\w+(<[^>]*>)?\s*=[^;]*\b(OsRng|SysRng|ThreadRng|StepRng)\b' "$dir" | tr '\0' '\n' || true)
  done < "$d/packages.tsv"
  sort -u -o "$d/defs.txt" "$d/defs.txt"
  python3 -I -c 'import sys, tomllib; [print(p[0] + "::" + p[-1]) for p in (r["path"].split("::") for r in tomllib.load(open(sys.argv[1], "rb"))["disallowed-types"]) if p[-1] in ("OsRng", "SysRng", "ThreadRng", "StepRng")]' "$2" | sort -u > "$d/rows-gen.txt"
  diff_sets "generator type defined in the graph with no type row in crypto" "type row of crypto for a generator that no package of the graph defines" "$d/defs.txt" "$d/rows-gen.txt"
}
# reach_doc <probe dir> <target> <rustdoc flag or empty> <name@version> <json dir>: the rustdoc JSON of one package of the probe's graph, for
# one target. The extra `--cfg` is new on every call, so cargo documents again and never reuses a file that another version of the same
# crate name left in the shared output folder.
reach_doc() {
  local dir=$1 target=$2 flag=$3 spec=$4 out=$5 log found
  log=$(mktemp)
  mkdir -p "$CARGO_TARGET_DIR/doc" "$CARGO_TARGET_DIR/$target/doc"
  rm -f "$CARGO_TARGET_DIR"/doc/*.json "$CARGO_TARGET_DIR/$target"/doc/*.json
  # shellcheck disable=SC2086 # $flag is empty or one option
  (cd "$dir" && cargo +nightly rustdoc --offline --target "$target" -p "$spec" --lib -- -Zunstable-options --output-format json $flag --cfg "census_run=\"$RANDOM$RANDOM\"") > "$log" 2>&1 \
    || { red "reach: cargo rustdoc of $spec for $target failed: $(tail -n 3 "$log" | tr '\n' ' ')"; return 1; }
  found=$(find "$CARGO_TARGET_DIR/doc" "$CARGO_TARGET_DIR/$target/doc" -maxdepth 1 -name '*.json')
  [ "$(printf '%s' "$found" | grep -c . || true)" = 1 ] || { red "reach: cargo rustdoc of $spec for $target wrote no single JSON file: $found"; return 1; }
  cp "$found" "$out/$spec.json"
}
# reach_target <folder> <workspace> <deny.toml> <target> <rustdoc flag or empty> <members or empty>: the metadata, the probe and the JSON of
# one target, until reach.py has read every package that a direct dependency of the members makes reachable (it names the ones it still needs).
reach_target() {
  local dir=$1 ws=$2 deny=$3 target=$4 flag=$5 members=$6 need spec out rc line
  mkdir -p "$dir/json"
  (cd "$ws" && cargo metadata --locked --format-version 1 --filter-platform "$target") > "$dir/meta.json"
  python3 -I "$reach_py" probe "$dir/meta.json" "$dir/probe" "$members" > "$dir/direct.txt" || { red "reach: reach.py could not write the probe for $target"; return 0; }
  cp "$ws/Cargo.lock" "$dir/probe/Cargo.lock"
  echo "census: reach: target $target: $(wc -l < "$dir/direct.txt") direct dependency versions" >&2
  need=$(cat "$dir/direct.txt")
  while :; do
    for spec in $need; do reach_doc "$dir/probe" "$target" "$flag" "$spec" "$dir/json" || return 0; done
    rc=0
    out=$(python3 -I "$reach_py" judge "$dir/meta.json" "$deny" "$dir/json" "$members") || rc=$?
    case $rc in
      0) return 0 ;;
      1) while IFS= read -r line; do red "reach: $target: ${line#red: }"; done <<< "$out"; return 0 ;;
      10) need=$(sed -n 's/^need //p' <<< "$out"); echo "census: reach: target $target: $(wc -l <<< "$need") re-exported packages read too" >&2 ;;
      *) red "reach: reach.py exited $rc for $target"; return 0 ;;
    esac
  done
}
# reach <workspace> <deny.toml> <hidden-items 0|1> <target>[=<member>,<member>]...: the macros that a member of the workspace can invoke
# (reach.py), for each target (`host` is the triple of the toolchain); a target with a member list judges the dependencies of those members
# only (the members that the gate builds for that target). Hidden items are read unless the third argument is 0: a hidden `#[macro_export]`
# macro can be invoked.
reach() {
  local ws=$1 deny=$2 hidden=$3 d target flag="" members entry
  shift 3
  bad=0
  # reach_doc clears and reads the shared output folder of the target volume: one reach at a time per volume.
  mkdir -p "$CARGO_TARGET_DIR"
  exec 9> "$CARGO_TARGET_DIR/census.lock"
  flock 9
  [ "$hidden" = 1 ] && flag=--document-hidden-items
  d=$(mktemp -d)
  for entry in "$@"; do
    target=${entry%%=*}
    members=
    [[ $entry == *=* ]] && members=${entry#*=}
    [ "$target" = host ] && target=$(rustc +nightly -vV | sed -n 's/^host: //p')
    reach_target "$d/$target" "$ws" "$deny" "$target" "$flag" "$members"
  done
  exec 9>&-
  return "$bad"
}
# judge <dir> <deny.toml> <crypto clippy.toml or empty> <manifest that pins libsignal>: prints every red line, returns 1 on any.
judge() {
  local d=$1 name ver dir src rev
  bad=0
  [ -s "$d/packages.tsv" ] && [ -s "$d/members.txt" ] || red "the package table or the member list is empty: the census read nothing"
  python3 -I "$reach_py" rows "$2" | sort > "$d/rows.tsv"
  { awk -F'\t' '{print $1 "\t=" $2}' "$d/packages.tsv"; awk '{print $1 "\t-"}' "$d/members.txt"; } | sort > "$d/want.tsv"
  cut -f1,2 "$d/rows.tsv" | sort > "$d/have.tsv"
  diff_sets "package of the graph with no allow row" "allow row for no package of the graph (absent, or pinned to a version that is not locked)" "$d/want.tsv" "$d/have.tsv"
  rev=$(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["dependencies"]["libsignal-protocol"]["rev"])' "$4")
  while IFS=$'\t' read -r name ver dir _; do
    [ -d "$dir" ] || red "$name $ver has no source folder, so it was not read"
  done < "$d/packages.tsv"
  python3 -I "$reach_py" exporters "$d/packages.tsv" | sort > "$d/exporters.tsv" || red "reach.py could not list the exporters"
  cut -f1,2 "$d/exporters.tsv" > "$d/hits.tsv"
  while IFS=$'\t' read -r name ver src; do
    case $src in
      registry+*) ;;
      git+https://github.com/signalapp/libsignal\?*"#$rev") ;;
      *) red "$name ${ver#=} exports a macro from $src, a source that no reviewed revision pins" ;;
    esac
  done < "$d/exporters.tsv"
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
# expect_reach <red|green> <label> <edit run in a copy of the reachability fixture> <text of the red line> <hidden-items 0|1> <target>...: the same, for `reach`.
expect_reach() {
  local want=$1 label=$2 edit=$3 text=$4 hidden=$5 work verdict=green out
  shift 5
  work=$(mktemp -d)
  cp -r "$fixture/reach/." "$work"
  (cd "$work" && eval "$edit" && cargo generate-lockfile --offline --quiet)
  out=$(CARGO_TARGET_DIR=$work/target reach "$work" "$work/deny.toml" "$hidden" "$@" 2>&1) || verdict=red
  [ "$verdict" = "$want" ] || { echo "census: control failed: $label was $verdict, wanted $want:" >&2; echo "$out" >&2; exit 2; }
  [[ $out == *"$text"* ]] || { echo "census: control failed: $label was red for another reason than '$text':" >&2; echo "$out" >&2; exit 2; }
  echo "census selftest: $label: $verdict, as planted"
}
# doctor <json dir> <kind>: drop the `pub extern crate extern_target` item from the JSON of the planted `shapes` package, then plant what rustdoc
# does not show for it today: a foreign macro item in the index (`foreign`) or a `use` that it did not resolve (`unresolved`).
doctor() {
  python3 -I - "$1/shapes@1.0.0.json" "$2" <<'PY'
import json, sys
path, kind = sys.argv[1:]
document = json.load(open(path))
index = document["index"]
for key in [key for key, item in index.items() if "extern_crate" in item["inner"]]:
    del index[key]
item = {"name": "planted", "visibility": "public", "crate_id": 0, "inner": {"use": {"source": "extern_target::planted", "name": "planted", "id": None, "is_glob": False}}}
if kind == "foreign":
    document["external_crates"]["99"] = {"name": "extern_target"}
    item = {"name": "planted", "visibility": "public", "crate_id": 99, "inner": {"macro": "macro_rules! planted {}"}}
index["900"] = item
json.dump(document, open(path, "w"))
PY
}
# json_controls: doctored rustdoc JSON of the planted workspace: the JSON of another package is red; a foreign macro item and an unresolved `use` reach a package with no row.
json_controls() {
  local work d rc out
  work=$(mktemp -d)
  cp -r "$fixture/reach/." "$work"
  (cd "$work" && cargo generate-lockfile --offline --quiet)
  export CARGO_TARGET_DIR=$work/target
  d=$work/run
  bad=0
  reach_target "$d" "$work" "$work/deny.toml" "$(rustc +nightly -vV | sed -n 's/^host: //p')" --document-hidden-items ""
  [ "$bad" = 0 ] || { echo "census: control failed: the planted workspace was not green" >&2; exit 2; }
  sed '/name = "extern-target"/d' "$work/deny.toml" > "$work/deny-no-row.toml"
  judge_json() { rc=0; out=$(python3 -I "$reach_py" judge "$d/meta.json" "$1" "$d/json" 2>&1) || rc=$?; }
  control() { # <want rc> <text> <label>
    [ "$rc" = "$1" ] && [[ $out == *"$2"* ]] || { echo "census: control failed: $3 was rc $rc: $out" >&2; exit 2; }
    echo "census selftest: $3: rc $rc, as planted"
  }
  cp "$d/json/shapes@1.0.0.json" "$work/shapes.json"
  cp "$d/json/reviewed-macro@1.0.0.json" "$work/reviewed.json"
  cp "$d/json/unrev-macro@1.0.0.json" "$d/json/reviewed-macro@1.0.0.json"
  judge_json "$work/deny.toml"
  control 1 "reviewed-macro@1.0.0.json is the rustdoc JSON of another crate" "the rustdoc JSON of another package is red"
  cp "$work/reviewed.json" "$d/json/reviewed-macro@1.0.0.json"
  local kind
  for kind in foreign unresolved; do
    cp "$work/shapes.json" "$d/json/shapes@1.0.0.json"
    doctor "$d/json" "$kind"
    judge_json "$work/deny-no-row.toml"
    control 1 "defined in extern-target@1.0.0" "a $kind entry of the JSON that reaches a package with no row is red"
    judge_json "$work/deny.toml"
    control 0 "" "a $kind entry of the JSON that reaches a package with a reviewed row is green"
  done
}
# wasm_members <file>...: the members of the wasm32 rows. Every non-comment line (a `\` continuation joined) that names wasm32-unknown-unknown must read ` --target wasm32-unknown-unknown`
# and ` -p pigeon-<name>`; a form the extraction would miss (--package, -pNAME, --target=, --workspace, --all, a glob, a `$` or `{{` expansion left after the `"$name"` arguments of `--test`, `cd` and `tee`, a variable that holds the target) is red.
wasm_lines() { local f; for f; do [[ -r $f ]] || return 1; sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$f"; done; }
wasm_members() {
  local rows
  rows=$(wasm_lines "$@" | grep -vE '^[[:space:]]*#' | grep -E 'wasm32-unknown-unknown') || return 1
  ! { grep -qE -e ' -p ([^p]|p[^i]|pi[^g])| -p[^ ]|-p pigeon-([a-z0-9-]*[^a-z0-9 -]|( |$))|--package|--workspace|--all( |$)|--target=|\\$|\$|\{\{' <<< "$(sed -E 's/(--test|cd|tee) "?\$[a-z_]+"?//g' <<< "$rows")" ||
    grep -qvE -e ' --target wasm32-unknown-unknown( .*)? -p pigeon-| -p pigeon-.* --target wasm32-unknown-unknown( |$)' <<< "$rows"; } || return 1
  grep -oE -- ' -p pigeon-[a-z0-9-]+' <<< "$rows" | cut -d' ' -f3 | sort -u | paste -sd,
}
wasm_controls() {
  local w row c='cargo clippy -p pigeon-a --target wasm32-unknown-unknown'
  w=$(mktemp -d)
  printf 'r:\n    cargo clippy -p pigeon-a --target wasm32-unknown-unknown -p pigeon-b --test %s\ncargo test --target wasm32-unknown-unknown -p pigeon-c\ncargo clippy -p pigeon-host\ncargo clippy -p pigeon-d \\\n    --target wasm32-unknown-unknown\n# cargo clippy --package x --target wasm32-unknown-unknown\n' "\"\$t\"" > "$w/j"
  [[ $(wasm_members "$w/j") == pigeon-a,pigeon-b,pigeon-c,pigeon-d ]] || { echo "census: control failed: a wasm32 member was missed, a host row or a comment read" >&2; exit 2; }
  for row in "$c --package pigeon-b" "$c --package=pigeon-b" "$c -ppigeon-b" "$c --target=wasm32-unknown-unknown" "$c --workspace" "$c --all" "$c -p {{c}}" "$c {{ replace_regex(crates, '([^ ]+)', '-p \$1') }}" "$c \"\${extra[@]}\"" "$c \$pkgs" "$c {{ pkgs }}" "$c -p \$pkgs" "$c \\" "$c -p other" \
    "$c -p pigeon-*" 'WASM=wasm32-unknown-unknown' 'export CARGO_BUILD_TARGET=wasm32-unknown-unknown'; do
    { cat "$w/j"; printf '%s\n' "$row"; } > "$w/b"
    ! wasm_members "$w/b" > /dev/null || { echo "census: control failed: a wasm32 row the census cannot read was green: $row" >&2; exit 2; }
  done
  ! wasm_members /dev/null > /dev/null || { echo "census: control failed: no wasm32 row was not red" >&2; exit 2; }
  echo "census selftest: the wasm32 members are every -p of a strict wasm32 row, split rows included; a form the census cannot read, and no row, are red: as planted"
}
selftest() {
  local add_paste='sed -i "s|^unrev-macro = |paste = { path = \"../deps/paste\" }\nunrev-macro = |" member/Cargo.toml'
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
  # The reachability rule: one planted member depends on the packages of reach/deps, each with a reviewed row; a control weakens a row or adds a shape.
  expect_reach green "every macro that the planted member can reach is in a package with a reviewed row, a derive, a glob, a hidden-module, an inline and an extern-crate re-export included" true "" 1 host
  expect_reach red "f1: a macro package that the member names directly has a listed-only row, which no review backs" "sed -i 's|name = \"unrev-macro\", reason = \"reviewed:|name = \"unrev-macro\", reason = \"listed-only:|' deny.toml" "defined in unrev-macro@1.0.0 with a listed-only row" 1 host
  expect_reach red "f2: a proc macro that a dependency re-exports has a listed-only row" "sed -i 's|name = \"pm-unrev\", reason = \"reviewed:|name = \"pm-unrev\", reason = \"listed-only:|' deny.toml" "defined in pm-unrev@1.0.0 with a listed-only row" 1 host
  expect_reach red "a glob re-export of a proc-macro package with a listed-only row" "sed -i 's|name = \"pm-glob\", reason = \"reviewed:|name = \"pm-glob\", reason = \"listed-only:|' deny.toml" "defined in pm-glob@1.0.0 with a listed-only row" 1 host
  expect_reach red "f6: an identifier joiner that the member names has a listed-only row" "$add_paste; sed -i 's|^]\$|    { name = \"paste\", reason = \"listed-only: planted\" },\n]|' deny.toml" "defined in paste@1.0.0 with a listed-only row" 1 host
  expect_reach red "an identifier joiner with reviewed text is no review" "$add_paste; sed -i 's|^]\$|    { name = \"paste\", reason = \"reviewed: planted\" },\n]|' deny.toml" "defined in paste@1.0.0 with reviewed text on an identifier joiner" 1 host
  expect_reach red "f6: a toolchain discriminator with reviewed text is no review" "sed -i 's|^unrev-macro = |rustversion = { path = \"../deps/rustversion\" }\nunrev-macro = |' member/Cargo.toml; sed -i 's|^]\$|    { name = \"rustversion\", reason = \"reviewed: planted\" },\n]|' deny.toml" "defined in rustversion@1.0.0 with reviewed text on an identifier joiner" 1 host
  expect_reach red "a macro re-exported through a #[doc(hidden)] module, of a package with no row" "sed -i '/name = \"hidden-target\"/d' deny.toml" "defined in hidden-target@1.0.0 with no row in deny.toml" 1 host
  expect_reach red "a macro re-exported with #[doc(inline)], of a package with no row" "sed -i '/name = \"inline-target\"/d' deny.toml" "defined in inline-target@1.0.0" 1 host
  expect_reach red "a macro re-exported with pub extern crate, of a package with no row" "sed -i '/name = \"extern-target\"/d' deny.toml" "defined in extern-target@1.0.0" 1 host
  expect_reach red "a #[cfg(not(doc))] #[macro_export] macro that rustdoc does not show, of a package with no row" "sed -i '/name = \"undoc\"/d' deny.toml" "defined in undoc@1.0.0" 1 host
  expect_reach red "a dependency that does not compile under rustdoc is red, never skipped" "sed -i 's|^unrev-macro = |doc-fails = { path = \"../deps/doc-fails\" }\nunrev-macro = |' member/Cargo.toml; sed -i 's|^]\$|    { name = \"doc-fails\" },\n]|' deny.toml" "cargo rustdoc of doc-fails@1.0.0" 1 host
  expect_reach red "a direct dependency that exports a macro_rules! and has no row" "sed -i '/name = \"unrev-macro\"/d' deny.toml" "defined in unrev-macro@1.0.0 with no row in deny.toml" 1 host
  expect_reach red "a direct dependency that re-exports a derive of a package with no row" "sed -i '/name = \"pm-unrev\"/d' deny.toml" "defined in pm-unrev@1.0.0" 1 host
  expect_reach red "a hidden #[macro_export] macro of a package with no row" "sed -i '/name = \"hidden-macro\"/d' deny.toml" "the macros hidden reachable, defined in hidden-macro@1.0.0" 1 host
  expect_reach green "a macro that only a #[doc(hidden)] module re-exports is not reached without the hidden items" "sed -i '/name = \"hidden-target\"/d' deny.toml" "" 0 host
  expect_reach red "a glob re-export of a proc-macro package with no row" "sed -i '/name = \"pm-glob\"/d' deny.toml" "defined in pm-glob@1.0.0" 1 host
  expect_reach red "a macro of a package that only a dev-dependency names, read through the probe" "sed -i '/name = \"dev-only\"/d' deny.toml" "the macros devonly reachable, defined in dev-only@1.0.0" 1 host
  expect_reach green "a macro of a wasm32-only dependency is not on the host" "sed -i '/name = \"wasm-only\"/d' deny.toml" "" 1 host
  expect_reach red "a macro of a wasm32-only dependency is read for the wasm32 target" "sed -i '/name = \"wasm-only\"/d' deny.toml" "wasm32-unknown-unknown: wasm-only@1.0.0 makes" 1 host wasm32-unknown-unknown
  expect_reach red "a macro that a build script writes into OUT_DIR, of a package with no row" "sed -i '/name = \"outdir-macro\"/d' deny.toml" "defined in outdir-macro@1.0.0" 1 host
  expect_reach red "a row that pins a version for a path package: no registry row clears a path package" "sed -i 's|name = \"unrev-macro\", reason|name = \"unrev-macro\", version = \"=1.0.0\", reason|' deny.toml" "defined in unrev-macro@1.0.0" 1 host
  expect_reach green "a member that defines no macro may be a dependency of another member" "sed -i 's|^unrev-macro = |second = { path = \"../second\" }\nunrev-macro = |' member/Cargo.toml" "" 1 host
  expect_reach red "a macro of another workspace member" "sed -i 's|^unrev-macro = |second = { path = \"../second\" }\nunrev-macro = |' member/Cargo.toml && printf '#[macro_export]\nmacro_rules! shared { () => {}; }\n' >> second/src/lib.rs" "defined in the workspace member second@0.0.0" 1 host
  expect_reach red "a dependency of the second member that has no row" "sed -i '/name = \"second-only\"/d' deny.toml" "defined in second-only@1.0.0" 1 host
  expect_reach green "the dependency of a member that the target does not name is not judged for it" "sed -i '/name = \"second-only\"/d' deny.toml" "" 1 host=member
  expect_reach red "a member name that the workspace does not have is red, never an empty judgement" true "no workspace member named nobody" 1 host=nobody
  expect green "an anonymous import of a generator is no rename" "printf 'use other::OsRng as _;\n' >> pkgs/rng/src/lib.rs"
  json_controls
  wasm_controls
}
run_graphs() {
  local d rc=0 wasm
  d=$(mktemp -d)
  collect "$d" Cargo.toml
  judge "$d" deny.toml crates/crypto/clippy.toml "$stamp" || rc=1
  d=$(mktemp -d)
  collect "$d" tools/guards/Cargo.toml tools/guards/keylint/Cargo.toml
  judge "$d" tools/guards/deny.toml "" "$stamp" || rc=1
  # The members of the product workspace only (the guard and key-lint graphs are tooling that no product links); wasm32: the members of the justfile and wasm-test.sh rows.
  wasm=$(wasm_members justfile tools/dev/wasm/wasm-test.sh) || { echo "census: no member is built for wasm32-unknown-unknown in the justfile" >&2; return 1; }
  reach "$PWD" deny.toml 1 host "wasm32-unknown-unknown=$wasm" || rc=1
  return "$rc"
}
# due <base>: exit 0 when a file that the census reads differs from <base>, 1 when none does. A base that git cannot read
# is a difference (git exits 128, which is not 0): the census runs then, it is never skipped by a failure of this step.
due() {
  git diff --quiet "$1" -- Cargo.lock tools/guards/Cargo.lock tools/guards/keylint/Cargo.lock deny.toml tools/guards/deny.toml \
    tools/guards/clippy-bans.toml crates/crypto/clippy.toml tools/guards/fixtures/census justfile tools/dev/wasm/wasm-test.sh tools/guards/key-bans/census.sh tools/guards/key-bans/reach.py \
    Cargo.toml ":(glob)crates/*/Cargo.toml" ":(glob)apps/*/Cargo.toml" tools/refactor/public-api.sh tools/refactor/Dockerfile && return 1
  return 0
}
# due_controls: `due` in a throwaway repository: a changed trigger (the deny.toml, the image recipe of tools/refactor, a member
# manifest under crates/ or apps/, which can add a dependency and so a macro a member reaches) is 0,
# an unchanged tree and a file that is no trigger are 1, an unreadable base is 0.
due_controls() {
  local work
  work=$(mktemp -d)
  (
    cd "$work"
    mkdir -p tools/refactor crates/m apps/a
    git init -q .
    printf 'a\n' > deny.toml; printf 'a\n' > tools/refactor/Dockerfile; printf 'a\n' > other.txt
    printf 'a\n' > crates/m/Cargo.toml; printf 'a\n' > apps/a/Cargo.toml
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
    git checkout -q tools/refactor/Dockerfile
    printf 'b\n' > crates/m/Cargo.toml
    due HEAD || { echo "census: control failed: a changed member manifest is not due" >&2; exit 2; }
    git checkout -q crates/m/Cargo.toml
    printf 'b\n' > apps/a/Cargo.toml
    due HEAD || { echo "census: control failed: a changed member manifest of apps/ is not due" >&2; exit 2; }
    due no-such-base 2>/dev/null || { echo "census: control failed: an unreadable base is not due" >&2; exit 2; }
  ) || { rm -rf "$work"; exit 2; }
  rm -rf "$work"
  echo "census selftest: due: a changed trigger, a changed member manifest and an unreadable base are due, an unchanged tree and a non-trigger are not"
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
  -v "${CENSUS_VOL_TARGET:-pigeon-target-census}":/target \
  -w /w "$tag" bash -c "set -euo pipefail; $(declare -f collect red diff_sets generators reach_doc reach_target reach judge expect expect_reach doctor json_controls wasm_lines wasm_members wasm_controls selftest run_graphs); fixture=$fixture; stamp=$stamp; reach_py=$reach_py; $entry"
