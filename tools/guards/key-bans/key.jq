# SPDX-License-Identifier: AGPL-3.0-only
# The currency recipe of `recipe.sh`, in jq: the key rows of crates/crypto/clippy.toml against the public types of the key
# modules, in both directions. Input: the rustdoc JSON documents (`jq -s`). Argument `$in`, `{data, rows}`:
# key-type-exclusions.toml and the clippy rows. Output: `{info, red}`; a `red` line fails.
# A key row is a clippy row whose reason ends in "(libsignal key ban)". Names, not module paths, identify an item, so a
# re-export path of a clippy row and the defining path of rustdoc meet: `crate::Owner::name`, `crate::name`.

def marker: "(libsignal key ban)";

# Rustdoc path lines of the types in the covered modules of one document, as `full path`.
def covered($modules): . as $d | $d.paths | to_entries[]
  | select(.value.crate_id == 0 and (.value.kind | IN("struct", "enum", "union", "type_alias")) and $d.index[.key].visibility == "public")
  | .value.path | join("::") | select(. as $f | $modules | any(. as $m | $f | startswith($m + "::")));

# The key rows against the public types of the covered modules, in both directions.
$in.data as $data | $in.rows as $rows
  | ([$rows["disallowed-types"][] | select(.reason | endswith(marker)) | .path | split("::") | "\(.[0])::\(.[-1])"]) as $keys
  | [.[] | . as $d | $d.index[$d.root | tostring].name as $crate | {crate: $crate, types: [covered($data.modules)],
      names: ([$d.paths[] | select(.crate_id == 0 and (.kind | IN("struct", "enum", "union", "type_alias", "trait"))) | .path[-1]]
        + [$d.index[] | select(.crate_id == 0 and (.inner | has("assoc_type"))) | .name] | map("\($crate)::\(.)"))}] as $docs
  | ($docs | map(.types) | add // []) as $types | ($docs | map(.crate)) as $crates | ($docs | map(.names) | add // []) as $names
  | ($types | map(select(split("::") | "\(.[0])::\(.[-1])" | IN($keys[])))) as $key
  | {info: ["currency: \($types | length) public types in the key modules, \($key | length) key rows, \($data.excluded | length) excluded"],
     red: (($key | map(select(IN($data.excluded[]))) | map("both a key row and excluded: \(.)"))
        + ($types - $key - $data.excluded | map("public type of a key module that is neither a key row nor excluded: \(.)"))
        + ($key | unique | group_by(split("::") | "\(.[0])::\(.[-1])") | map(select(length > 1) | "a key row matches several public types: " + join(", ")))
        + (($data.excluded - $types) | map("excluded type that is not public in the key modules any more: \(.)"))
        + ($keys | map(select(split("::")[0] | IN($crates[])) | select(IN($names[]) | not)) | map("key row names no type: \(.)")))}
