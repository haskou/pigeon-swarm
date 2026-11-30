# SPDX-License-Identifier: AGPL-3.0-only
# The key recipes of `recipe.sh`, in jq. Input: the rustdoc JSON documents (`jq -s`). Arguments: `$mode` (`currency`
# or `census`) and `$in`, `{data, rows}`: key-type-exclusions.toml and the clippy rows. Output: `{info, red}`; a `red` line fails.
# A key row is a clippy row whose reason ends in "(libsignal key ban)". Names, not module paths, identify an item, so a
# re-export path of a clippy row and the defining path of rustdoc meet: `crate::Owner::name`, `crate::name`.

def marker: "(libsignal key ban)";
def named: ["PublicKey", "PrivateKey", "SecretKey", "KeyPair"];
# Traits that only read or compare a key value; any other trait impl on a key needs a reviewed row.
def views: ["Clone", "Copy", "PartialEq", "Eq", "Hash", "Debug", "Display", "AsRef", "Borrow", "ConstantTimeEq", "StructuralPartialEq"];
def render:
  if type == "string" then .
  elif has("resolved_path") then .resolved_path.path + (.resolved_path.args.angle_bracketed.args // [] | map(select(has("type")) | .type | render) | if length > 0 then "<" + join(",") + ">" else "" end)
  elif has("borrowed_ref") then "&" + (.borrowed_ref.type | render)
  elif has("slice") then "[" + (.slice | render) + "]"
  elif has("array") then "[" + (.array.type | render) + ";N]"
  elif has("primitive") then .primitive
  elif has("generic") then .generic
  elif has("qualified_path") then "<" + (.qualified_path.self_type | render) + ">::" + .qualified_path.name
  elif has("tuple") then "(" + (.tuple | map(render) | join(",")) + ")"
  else keys[0] end;

# The census lines of one document: every item that names a key type, a key alias or an associated key type, as
# `{l: line, i: id}`; `i` is the rustdoc id of the item that the line names, so two items that give one line are found.
def census($types):
  . as $d | $d.index[$d.root | tostring].name as $crate
  | ($d.paths | to_entries | map(select(.value.path | join("::") | IN($types[])) | {(.key): true}) | add) as $base
  | ($d.index | to_entries | map(select(.value.crate_id == 0 and (.value.inner | has("type_alias"))))) as $aliases
  | (reduce range(0; 4) as $i ($base; . as $k | . + ($aliases | map(select(.value.inner.type_alias.type | any(.. | objects; has("id") and (.path | type) == "string" and $k[.id | tostring] == true)) | {(.key): true}) | add // {}))) as $key
  | def hit: any(.. | objects; (has("id") and (.path | type) == "string" and $key[.id | tostring] == true) or (has("self_type") and (.name | IN(named[]))));
    def at($id): $d.index[$id | tostring];
    def sig: .inner.function | [.sig.inputs, .sig.output, .generics];
    def pub: .visibility == "public";
    def owner: [.resolved_path.id | tostring | recurse(at(.).inner.type_alias.type.resolved_path.id // empty | tostring)] | last;
    def args: .args.angle_bracketed.args // [] | map(select(has("type")) | .type | render) | if length > 0 then "<" + join(",") + ">" else "" end;
    def line($l; $id): {l: $l, i: ($id | tostring)};
    # The items a public path reaches: modules, glob and plain `use`, as rustdoc documents them.
    def kids($m): at($m).inner.module.items // [] | map(at(.)) | .[] | select(.visibility == "public")
      | if .inner.use == null then .id elif .inner.use.id == null then empty elif .inner.use.is_glob then kids(.inner.use.id) else .inner.use.id end;
    ({seen: {($d.root | tostring): true}, todo: [$d.root]} | until(.todo == []; . as $s | ([$s.todo[] | kids(.)] | unique | map(select($s.seen[tostring] | not))) as $new
      | {seen: ($s.seen + ($new | map({(tostring): true}) | add // {})), todo: $new}) | .seen) as $r
    | def reach: $r[.id | tostring] == true;
    def trait_lines: . as $t | .inner.trait.items | map(at(.)) | .[]
      | if (.inner | has("function")) and (sig | hit) then line("method \($crate)::\($t.name)::\(.name)"; $t.id)
        elif (.inner | has("assoc_type")) and ((.name | IN(named[])) or (.inner | hit)) then line("assoc \($crate)::\($t.name)::\(.name)"; $t.id), line("type \($crate)::\($t.name)"; $t.id)
        else empty end;
    def impl_lines: .inner.impl as $i
      | ($i.for | if has("resolved_path") then owner else null end) as $o
      | if $i.trait == null then
          ($i.items | map(at(.)) | .[] | select((.inner | has("function")) and pub and $o != null and $r[$o] == true and ($key[$o] == true or (sig | hit))) | line("method \($crate)::\(at($o).name)::\(.name)"; $o))
        elif ([$i.for, $i.trait, $i.generics] | hit) or ([$i.items | map(at(.)) | .[] | select(.inner | hit)] | length > 0) then
          select($i.trait.path | IN(views[]) | not) | line("impl \($crate) \($i.trait.path)\($i.trait | args) for \($i.for | render)"; "\($o)/\($i.trait.id)")
        else empty end;
    def fields($ids): $ids | map(select(. != null)) | map(at(.)) | .[] | select(.inner | hit);
    def variant_fields: .inner.variant.kind | if type == "object" then (.tuple // .struct.fields // []) else [] end;
    ($d.paths | to_entries[] | select(.value.crate_id == 0 and (.value.path | join("::") | IN($types[]))) | line("type \($crate)::\(.value.path[-1])"; .key)),
    ($d.index[] | select(.crate_id == 0)
      | if (.inner | has("function")) and pub and reach and (sig | hit) then line("fn \($crate)::\(.name)"; .id)
        elif (.inner | has("trait")) and pub and reach then trait_lines
        elif (.inner | has("impl")) and (.inner.impl.is_synthetic | not) and (.inner.impl.blanket_impl == null) then impl_lines
        elif (.inner | has("struct")) and pub and reach then .name as $n | .id as $id
          | .inner.struct.kind | (if type == "object" then .plain.fields // .tuple // [] else [] end) | fields(.) | select(pub)
          | line("field \($crate)::\($n).\(.name)"; $id), line("type \($crate)::\($n)"; $id)
        elif (.inner | has("enum")) and pub and reach then .name as $n | .id as $id
          | select([.inner.enum.variants[] | at(.) | fields(variant_fields)] | length > 0) | line("type \($crate)::\($n)"; $id)
        elif (.inner | has("type_alias")) and pub and reach and $key[.id | tostring] == true then line("type \($crate)::\(.name)"; .id)
        else empty end);

# One clippy row as a census line.
def rowline($kind): .path | split("::") as $s | ($s[-2] // "") as $p
  | if $kind == "field" then "field \($s[0])::\($p).\($s[-1])"
    elif ($p | test("^[A-Z]")) then (if $kind == "type" then "assoc" else "method" end) + " \($s[0])::\($p)::\($s[-1])"
    else (if $kind == "type" then "type \($s[0])::\($s[-1])" else "fn \($s[0])::\($s[-1])" end) end;

# Rustdoc path lines of the types in the covered modules of one document, as `full path`.
def covered($modules): . as $d | $d.paths | to_entries[]
  | select(.value.crate_id == 0 and (.value.kind | IN("struct", "enum", "union", "type_alias")) and $d.index[.key].visibility == "public")
  | .value.path | join("::") | select(. as $f | $modules | any(. as $m | $f | startswith($m + "::")));

def diff($a; $b): $a - $b;
def mode_census:
  $in.data as $data | $in.rows as $rows | [.[] | . as $d | $d.index[$d.root | tostring].name] as $crates
  | [.[] | census($data["key-types"])] as $census
  | ($census | map(.l) | unique) as $found
  | ([$found[] | select(startswith("impl "))]) as $impls
  | ([$found[] | select(startswith("impl ") | not)]) as $items
  | ([$rows["disallowed-methods"][] | {line: rowline("method"), key: (.reason | endswith(marker))}]
     + [$rows["disallowed-types"][] | {line: rowline("type"), key: (.reason | endswith(marker))}]
     + [($rows["disallowed-fields"] // [])[] | {line: rowline("field"), key: (.reason | endswith(marker))}]
     | map(select(.line | split(" ")[1] | split("::")[0] | IN($crates[])))) as $rs
  | ($rs | map(.line) | unique) as $all | ($rs | map(select(.key) | .line) | unique) as $keyed
  | ($data.impls | map(select(split(" ")[1] | IN($crates[]))) | unique) as $reviewed
  | ($census | group_by(.l) | map(select(([.[].i] | unique | length) > 1) | "one census line comes from several items: " + .[0].l)) as $dup
  | {info: ["census: \($items | length) items and \($impls | length) impl blocks naming a key; \($all | length) rows with a path in these packages, \($keyed | length) of them key rows"],
     red: ((diff($items; $all) | map("no row: \(.)")) + (diff($keyed; $items) | map("key row without a census hit: \(.)"))
        + (diff($impls; $reviewed) | map("impl block without a reviewed row: \(.)")) + (diff($reviewed; $impls) | map("impl row without a census hit: \(.)")) + $dup)};

# The key rows against the public types of the covered modules, in both directions.
def mode_currency:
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
        + (diff($data.excluded; $types) | map("excluded type that is not public in the key modules any more: \(.)"))
        + ($keys | map(select(split("::")[0] | IN($crates[])) | select(IN($names[]) | not)) | map("key row names no type: \(.)")))};

if $mode == "census" then mode_census elif $mode == "currency" then mode_currency else error("unknown mode \($mode)") end
