// SPDX-License-Identifier: AGPL-3.0-only
use super::{Kind, Lint, parse};

const ONE: &str = r#"
[[ban]]
path = "argon2::Argon2::fill_memory"
kind = "method"
package = "argon2"
reason = "matrix handling belongs to kdf"
source = "ADR 0002 section 2.4"
"#;

fn reason(text: &str) -> String {
    parse(text).expect_err("must be rejected").reason
}

#[test]
fn a_ban_is_read_with_its_kind_and_list() {
    let list = parse(ONE).unwrap();
    assert_eq!(list.bans.len(), 1);
    let ban = &list.bans[0];
    assert_eq!(ban.path, "argon2::Argon2::fill_memory");
    assert_eq!(ban.kind, Kind::Method);
    assert_eq!(ban.kind.lint(), Lint::Methods);
    assert_eq!(ban.version, None);
    assert!(!ban.pinned);
    assert_eq!(ban.line, 2);
}

#[test]
fn an_exempt_member_is_read_and_defaults_to_none() {
    assert_eq!(parse(ONE).unwrap().bans[0].exempt, None);
    let with = ONE.replace("source", "exempt = \"pigeon-crypto-primitives\"\nsource");
    assert_eq!(
        parse(&with).unwrap().bans[0].exempt.as_deref(),
        Some("pigeon-crypto-primitives")
    );
    let twice = with.replace("source", "exempt = \"other\"\nsource");
    assert!(reason(&twice).contains("key `exempt` given twice"));
}

#[test]
fn types_and_traits_go_to_the_types_list() {
    assert_eq!(Kind::Type.lint(), Lint::Types);
    assert_eq!(Kind::Trait.lint(), Lint::Types);
    assert_eq!(Kind::TraitMethod.lint(), Lint::Methods);
    assert_eq!(Kind::Function.lint(), Lint::Methods);
}

#[test]
fn a_version_prefix_and_pinned_are_read() {
    let text = ONE.replace("source =", "version = \"0.2\"\npinned = true\nsource =");
    let ban = parse(&text).unwrap().bans.remove(0);
    assert_eq!(ban.version.as_deref(), Some("0.2"));
    assert!(ban.pinned);
}

#[test]
fn hyphen_and_underscore_name_the_same_package() {
    let text = ONE
        .replace("argon2::Argon2::fill_memory", "ml_dsa::SigningKey::as_seed")
        .replace("package = \"argon2\"", "package = \"ml-dsa\"");
    assert!(parse(&text).is_ok());
}

#[test]
fn a_standard_library_path_needs_no_lock_entry() {
    let text = ONE
        .replace("argon2::Argon2::fill_memory", "std::time::SystemTime::now")
        .replace("package = \"argon2\"", "package = \"std\"");
    assert!(parse(&text).is_ok());
}

#[test]
fn a_type_alias_kind_is_refused_with_the_reason() {
    for kind in ["alias", "type-alias", "re-export"] {
        let text = ONE.replace("kind = \"method\"", &format!("kind = \"{kind}\""));
        assert!(reason(&text).contains("type alias"), "{kind}");
    }
}

#[test]
fn an_unknown_kind_is_refused() {
    let text = ONE.replace("kind = \"method\"", "kind = \"macro\"");
    assert!(reason(&text).contains("unknown kind"));
}

#[test]
fn a_cargo_rename_key_as_first_segment_is_refused() {
    let text = ONE
        .replace("argon2::Argon2::fill_memory", "rand09::rng")
        .replace("package = \"argon2\"", "package = \"rand\"");
    assert!(reason(&text).contains("rename key"));
}

#[test]
fn a_path_with_one_segment_or_a_hole_is_refused() {
    for path in [
        "argon2",
        "argon2::",
        "argon2::::x",
        "argon2::A rgon",
        "::argon2::x",
    ] {
        let text = ONE.replace("argon2::Argon2::fill_memory", path);
        assert!(reason(&text).contains("plain segments"), "{path}");
    }
}

#[test]
fn a_path_listed_twice_is_refused() {
    assert!(reason(&format!("{ONE}{ONE}")).contains("listed twice"));
}

#[test]
fn an_unknown_table_is_refused_and_names_the_known_ones() {
    let message = reason("[[mystery]]\nname = \"x\"\n");
    assert!(
        message.contains("unknown table `[[mystery]]`")
            && message.contains("known: [[ban]], [[unreachable]])")
    );
}

#[test]
fn a_leftover_generated_table_is_refused_as_an_unknown_table() {
    for header in [
        "[[generated]]",
        "[[generated-closure]]",
        "[[generated-stamp]]",
    ] {
        let message = reason(&format!("{ONE}\n{header}\nname = \"x\"\n"));
        assert!(
            message.contains(&format!("unknown table `{header}`")),
            "{header} must not read: {message:?}"
        );
    }
}

#[test]
fn an_unknown_key_is_refused() {
    let text = ONE.replace("source =", "replacement = \"x\"\nsource =");
    assert!(reason(&text).contains("unknown key"));
}

#[test]
fn a_key_given_twice_is_refused() {
    let text = ONE.replace("source =", "reason = \"again\"\nsource =");
    assert!(reason(&text).contains("given twice"));
}

#[test]
fn a_missing_key_is_refused() {
    let text = ONE.replace("source = \"ADR 0002 section 2.4\"\n", "");
    assert!(reason(&text).contains("missing or empty `source`"));
}

#[test]
fn an_empty_value_is_refused() {
    let text = ONE.replace(
        "reason = \"matrix handling belongs to kdf\"",
        "reason = \" \"",
    );
    assert!(reason(&text).contains("missing or empty `reason`"));
}

#[test]
fn a_key_outside_a_table_is_refused() {
    assert!(reason("path = \"a::b\"\n").contains("outside any table"));
}

#[test]
fn a_quote_or_backslash_in_a_string_is_refused() {
    let text = ONE.replace("belongs to kdf", "belongs to \\\"kdf");
    assert!(reason(&text).contains("plain string"));
}

#[test]
fn a_bad_version_prefix_is_refused() {
    for version in ["", "0.", "v3", "0.x", ">=3"] {
        let text = ONE.replace("source =", &format!("version = \"{version}\"\nsource ="));
        let message = reason(&text);
        assert!(
            message.contains("version prefix") || message.contains("missing or empty"),
            "{version}: {message}"
        );
    }
}

#[test]
fn pinned_false_is_refused() {
    let text = ONE.replace("source =", "pinned = false\nsource =");
    assert!(reason(&text).contains("pinned = false"));
}

fn unreachable_row(units: &str) -> String {
    format!(
        "{ONE}\n[[unreachable]]\nmember = \"pigeon-net\"\n{units}\npath = \"argon2::Argon2::fill_memory\"\nreason = \"the unit loads no argon2\"\n"
    )
}

#[test]
fn an_unreachable_row_is_read() {
    let list = parse(&unreachable_row("units = \"lib:pigeon_net\"")).unwrap();
    assert_eq!(list.unreachable.len(), 1);
    assert_eq!(list.unreachable[0].unit, "lib:pigeon_net");
}

#[test]
fn an_unreachable_row_with_two_units_is_two_triples_of_one_line() {
    let list = parse(&unreachable_row("units = \"lib:pigeon_net test:it\"")).unwrap();
    let units: Vec<_> = list
        .unreachable
        .iter()
        .map(|row| row.unit.as_str())
        .collect();
    assert_eq!(units, ["lib:pigeon_net", "test:it"]);
    assert_eq!(list.unreachable[0].line, list.unreachable[1].line);
    assert_eq!(list.unreachable[0].path, list.unreachable[1].path);
}

#[test]
fn an_empty_or_repeated_unit_and_the_old_key_are_refused() {
    assert!(reason(&unreachable_row("units = \"\"")).contains("missing or empty `units`"));
    for units in [
        "units = \" lib:pigeon_net\"",
        "units = \"lib:pigeon_net \"",
        "units = \"lib:pigeon_net  test:it\"",
        "units = \"lib:pigeon_net lib:pigeon_net\"",
    ] {
        assert!(
            reason(&unreachable_row(units)).contains("empty or repeated unit"),
            "{units}"
        );
    }
    assert!(reason(&unreachable_row("unit = \"lib:pigeon_net\"")).contains("unknown key `unit`"));
}

#[test]
fn a_line_without_equals_is_refused() {
    assert!(reason("[[ban]]\nthe path\n").contains("key = value"));
}

#[test]
fn an_unquoted_value_is_refused() {
    assert!(reason("[[ban]]\npath = argon2::x\n").contains("plain string"));
}
