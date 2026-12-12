// SPDX-License-Identifier: AGPL-3.0-only
//! Public key bytes are parsed in one place (`key_parse`).

use super::source_scan::key_parse;
use super::support::{
    KEY_PARSE_FIXTURES, assert_manifest_equals, fixtures_in, key_parse_uses_of, product_sources,
};

/// Ways to name `PublicKey::deserialize` outside the key adapter `pigeon-keys`
/// that the rule must report. Checked against the directory.
const KEY_PARSE_VIOLATIONS: &[&str] = &[
    "alias_of_an_alias",
    "alias_used_in_a_macro",
    "associated_type_alias",
    "call_after_a_cfg_test_module",
    "call_in_a_closure",
    "call_in_a_const_initializer",
    "call_in_a_macro_argument",
    "call_in_a_macro_with_a_lifetime_and_literal",
    "call_in_a_method",
    "call_in_a_nested_function",
    "call_in_a_nested_macro_group",
    "call_in_a_trait_default",
    "call_in_an_inline_module",
    "call_under_cfg_all_test_and_another_flag",
    "call_under_cfg_not_test",
    "full_path_call",
    "function_pointer_binding",
    "kem_path_call",
    "kem_try_from_call",
    "passed_to_map",
    "plain_call",
    "qualified_full_path_in_angle_brackets",
    "qualified_trait_call",
    "qualified_type_call",
    "raw_identifier_call",
    "self_deserialize_in_a_trait_impl",
    "self_try_from_in_a_macro_in_a_trait_impl",
    "spaced_path_call",
    "try_from_call",
    "try_from_in_a_macro_argument",
    "turbofish_call",
    "type_alias_call",
    "use_rename_call",
    "use_rename_in_a_group",
    "use_rename_of_self_in_a_group",
    "use_rename_to_a_raw_identifier",
];

/// Shapes the rule accepts.
const KEY_PARSE_CLEAN: &[&str] = &[
    "a_function_named_deserialize",
    "an_alias_of_another_type",
    "mentions_in_comments_and_strings",
    "other_types_named_deserialize",
    "other_types_named_try_from",
    "self_deserialize_in_an_impl_of_another_type",
    "string_inside_a_macro_argument",
    "test_function_with_the_parser",
    "test_impl_item_with_the_parser",
    "test_module_with_the_parser",
    "test_trait_item_with_the_parser",
    "the_public_key_type_without_the_parser",
];

/// Sources the rule cannot judge: each must be an error, not a pass.
const KEY_PARSE_REFUSED: &[&str] = &[
    "does_not_parse",
    "include_macro",
    "include_macro_in_a_macro_argument",
    "include_macro_inside_macro_rules",
    "include_macro_with_a_path_in_a_function",
    "module_with_a_path_attribute",
    "path_attribute_on_a_nested_module",
    "unclosed_macro_block",
];

/// ADR 0001 section 2.9: the canonical-form checks live in the key adapter
/// `pigeon-keys`; a caller of libsignal's parser elsewhere would skip them.
#[test]
fn public_key_bytes_are_parsed_only_by_the_key_adapter() {
    let sources = product_sources();
    let uses = key_parse::public_key_parse_uses(&sources).expect("the product source is judged");
    let mut parsers: Vec<&str> = uses.iter().map(|(file, _)| file.as_str()).collect();
    parsers.sort_unstable();
    parsers.dedup();
    assert_eq!(
        parsers,
        // `test_support.rs` (test builds only) reads an aliased key on purpose,
        // to show that libsignal alone accepts it.
        ["keys/curve.rs", "keys/kem.rs", "keys/test_support.rs"],
        "the rule sees both allowed parsers, so it is not vacuous"
    );
    assert_eq!(key_parse::outside_the_parser_modules(uses), []);
}

#[test]
fn the_key_parse_fixture_manifests_equal_their_directories() {
    assert_manifest_equals(KEY_PARSE_FIXTURES, "violations", KEY_PARSE_VIOLATIONS);
    assert_manifest_equals(KEY_PARSE_FIXTURES, "clean", KEY_PARSE_CLEAN);
    assert_manifest_equals(KEY_PARSE_FIXTURES, "refused", KEY_PARSE_REFUSED);
}

#[test]
fn every_planted_way_to_name_the_public_key_parser_is_reported_in_its_function() {
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, "violations") {
        let uses = key_parse_uses_of(&format!("{name}.rs"), &text)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(!uses.is_empty(), "{name}: not reported");
        let function = if name == "call_in_a_const_initializer" {
            ""
        } else {
            "other"
        };
        assert!(
            uses.iter().all(|(_, found)| found == function),
            "{name}: reported {uses:?}, expected the function `{function}`"
        );
    }
}

#[test]
fn the_accepted_shapes_of_the_public_key_parser_rule_are_not_reported() {
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, "clean") {
        let uses = key_parse_uses_of(&format!("{name}.rs"), &text)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(uses, [], "{name}");
    }
}

#[test]
fn a_source_the_public_key_parser_rule_cannot_judge_is_an_error_not_a_pass() {
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, "refused") {
        let found = key_parse_uses_of(&format!("{name}.rs"), &text);
        assert!(
            found.is_err(),
            "refused/{name}.rs.txt was judged: {found:?}"
        );
    }
    assert!(key_parse::public_key_parse_uses(&[]).is_err(), "no files");
}

#[test]
fn each_refusal_of_the_public_key_parser_rule_says_why() {
    let refusal = |name: &str| {
        let text = fixtures_in(KEY_PARSE_FIXTURES, "refused")
            .into_iter()
            .find(|(fixture, _)| fixture == name)
            .expect("fixture exists")
            .1;
        key_parse_uses_of("x.rs", &text).expect_err("refused")
    };
    assert!(refusal("does_not_parse").contains("does not parse"));
    assert!(refusal("unclosed_macro_block").contains("does not parse"));
    assert!(refusal("module_with_a_path_attribute").contains("#[path]"));
    assert!(refusal("path_attribute_on_a_nested_module").contains("#[path]"));
    for name in [
        "include_macro",
        "include_macro_in_a_macro_argument",
        "include_macro_inside_macro_rules",
        "include_macro_with_a_path_in_a_function",
    ] {
        assert!(refusal(name).contains("include!"), "{name}");
    }
}
