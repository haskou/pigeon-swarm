// SPDX-License-Identifier: AGPL-3.0-only
//! A key pair is assembled only by its adapter, and the rules of the pair and identity key parsers.

use super::source_scan::key_parse;
use super::source_scan::key_parse::{
    IDENTITY_KEY_PAIR_ASSEMBLY, IDENTITY_KEY_PARSER, KEY_PAIR_ASSEMBLY, Rule,
};
use super::support::{
    IDENTITY_KEY_CLEAN, IDENTITY_KEY_PAIR_ALLOWED, IDENTITY_KEY_PAIR_CLEAN,
    IDENTITY_KEY_PAIR_VIOLATIONS, IDENTITY_KEY_VIOLATIONS, KEY_PAIR_CLEAN, KEY_PAIR_VIOLATIONS,
    KEY_PARSE_FIXTURES, assert_manifest_equals, files, fixtures_in, product_sources,
};

/// PS-426: `KeyPair::from_public_and_private` pairs two keys without checking
/// that they belong together; only `keys/records.rs` (after the codec or
/// generation made the pair) may name it.
#[test]
fn a_key_pair_is_assembled_from_bytes_only_by_the_records_adapter() {
    let uses = key_parse::uses_of(&product_sources(), &KEY_PAIR_ASSEMBLY)
        .expect("the product source is judged");
    let mut files: Vec<&str> = uses.iter().map(|(file, _)| file.as_str()).collect();
    files.sort_unstable();
    files.dedup();
    assert_eq!(
        files,
        ["keys/records.rs"],
        "the rule sees the allowed file, so it is not vacuous"
    );
    assert_eq!(key_parse::outside(uses, &KEY_PAIR_ASSEMBLY), []);
}

/// PS-426: the crate parses identity keys through the validated `CurvePublicKey`;
/// libsignal's `IdentityKey::decode` is named nowhere.
#[test]
fn libsignals_identity_key_parser_is_named_nowhere_in_the_product_source() {
    let uses = key_parse::uses_of(&product_sources(), &IDENTITY_KEY_PARSER)
        .expect("the product source is judged");
    assert_eq!(uses, []);
}

/// PS-434: `IdentityKeyPair` is assembled in `keys/store.rs` alone, from the
/// stored scalar. A syntax scan cannot tell that scalar from the bytes of a
/// serialized pair (both go to `try_from`), so the rule allows the file, and
/// this test pins that it sees the file and the one derivation in it.
#[test]
fn an_identity_key_pair_is_assembled_only_by_the_store_adapter_in_one_place() {
    let uses = key_parse::uses_of(&product_sources(), &IDENTITY_KEY_PAIR_ASSEMBLY)
        .expect("the product source is judged");
    assert_eq!(
        uses,
        [("keys/store.rs".to_owned(), "identity_key_pair".to_owned())],
        "the rule sees the one derivation from the scalar, so it is not vacuous"
    );
    assert_eq!(key_parse::outside(uses, &IDENTITY_KEY_PAIR_ASSEMBLY), []);
}

#[test]
fn every_planted_way_to_assemble_an_identity_key_pair_is_reported_and_the_accepted_shapes_are_not()
{
    assert_rule_reports_and_accepts(
        &IDENTITY_KEY_PAIR_ASSEMBLY,
        "identity_pair_violations",
        "identity_pair_clean",
    );
}

/// The criterion of PS-434: outside `keys/` every planted shape is a
/// violation, and the derivation of the pair from a scalar is one too, while in
/// `keys/store.rs` it is allowed.
#[test]
fn an_identity_key_pair_assembly_is_a_violation_outside_the_key_adapter_and_allowed_in_it() {
    let rule = &IDENTITY_KEY_PAIR_ASSEMBLY;
    let planted = fixtures_in(KEY_PARSE_FIXTURES, "identity_pair_violations")
        .into_iter()
        .chain(fixtures_in(KEY_PARSE_FIXTURES, "identity_pair_allowed"));
    for (name, text) in planted {
        for file in ["identity.rs", "identity_records.rs", "lib.rs"] {
            let uses = key_parse::uses_of(&[(file.to_owned(), text.clone())], rule)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(!uses.is_empty(), "{name}: not reported");
            assert_eq!(key_parse::outside(uses.clone(), rule), uses, "{name}");
        }
        let uses = key_parse::uses_of(&[("keys/store.rs".to_owned(), text)], rule)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            key_parse::outside(uses, rule),
            [],
            "{name} in keys/store.rs"
        );
    }
}

#[test]
fn the_derivation_of_an_identity_key_pair_from_a_scalar_is_reported_in_its_function() {
    let (_, text) = fixtures_in(KEY_PARSE_FIXTURES, "identity_pair_allowed")
        .into_iter()
        .find(|(name, _)| name == "derivation_from_a_scalar")
        .expect("fixture exists");
    let uses = key_parse::uses_of(
        &[("keys/store.rs".to_owned(), text)],
        &IDENTITY_KEY_PAIR_ASSEMBLY,
    )
    .expect("judged");
    assert_eq!(
        uses,
        [("keys/store.rs".to_owned(), "libsignal_pair".to_owned())]
    );
}

/// An alias declared in one file reaches a use in another, also through a glob
/// import of the module that declares it.
#[test]
fn an_alias_of_the_identity_key_pair_in_another_file_is_followed() {
    let declares = "pub type Pair = libsignal_protocol::IdentityKeyPair;";
    let uses_by_glob = "use crate::aliases::*;\nfn other(b: &[u8]) { let _ = Pair::try_from(b); }";
    let uses = key_parse::uses_of(
        &files(&[("aliases.rs", declares), ("session.rs", uses_by_glob)]),
        &IDENTITY_KEY_PAIR_ASSEMBLY,
    )
    .expect("judged");
    assert_eq!(uses, [("session.rs".to_owned(), "other".to_owned())]);
}

/// `Vec::<IdentityKeyPair>::new()` in a macro argument is `Vec::new`, and a
/// qualified path closes at its own `>` only: nothing is reported for the
/// first, and the second is found after a closure with a return arrow.
#[test]
fn the_macro_scan_tells_generic_arguments_from_a_qualified_path() {
    let rule = &IDENTITY_KEY_PAIR_ASSEMBLY;
    let generic = "fn other() { assert!(Vec::<IdentityKeyPair>::new().is_empty()); }";
    let qualified = "fn other(b: &[u8]) { assert!(f(|x| -> u8 { x }) == 1 || <IdentityKeyPair>::try_from(b).is_ok()); }";
    let judge = |text: &str| {
        key_parse::uses_of(&[("x.rs".to_owned(), text.to_owned())], rule).expect("judged")
    };
    assert_eq!(judge(generic), []);
    assert_eq!(judge(qualified).len(), 1);
}

#[test]
fn the_allowed_files_of_each_key_parse_rule_are_exact() {
    let names = [
        "keys/records.rs",
        "keys/deeper/x.rs",
        "keys.rs.bak",
        "keys_other.rs",
        "x/keys/y.rs",
        "Keys/x.rs",
        "prekeys/secrets.rs",
        "identity.rs",
    ];
    let uses = || -> Vec<key_parse::Use> {
        names
            .iter()
            .map(|file| ((*file).to_owned(), String::new()))
            .collect()
    };
    let refused = |rule: &Rule| -> Vec<String> {
        key_parse::outside(uses(), rule)
            .into_iter()
            .map(|(file, _)| file)
            .collect()
    };
    // The pair, the parser and the identity-pair rules allow the key adapter
    // directory and nothing near its name.
    let expected = [
        "keys.rs.bak",
        "keys_other.rs",
        "x/keys/y.rs",
        "Keys/x.rs",
        "prekeys/secrets.rs",
        "identity.rs",
    ];
    assert_eq!(refused(&KEY_PAIR_ASSEMBLY), expected);
    assert_eq!(refused(&IDENTITY_KEY_PAIR_ASSEMBLY), expected);
    assert_eq!(refused(&key_parse::PUBLIC_KEY_PARSER), expected);
    // The identity key rule allows nothing.
    assert_eq!(refused(&IDENTITY_KEY_PARSER).len(), names.len());
}

#[test]
fn the_pair_and_identity_fixture_manifests_equal_their_directories() {
    assert_manifest_equals(KEY_PARSE_FIXTURES, "pair_violations", KEY_PAIR_VIOLATIONS);
    assert_manifest_equals(KEY_PARSE_FIXTURES, "pair_clean", KEY_PAIR_CLEAN);
    assert_manifest_equals(
        KEY_PARSE_FIXTURES,
        "identity_violations",
        IDENTITY_KEY_VIOLATIONS,
    );
    assert_manifest_equals(KEY_PARSE_FIXTURES, "identity_clean", IDENTITY_KEY_CLEAN);
    assert_manifest_equals(
        KEY_PARSE_FIXTURES,
        "identity_pair_violations",
        IDENTITY_KEY_PAIR_VIOLATIONS,
    );
    assert_manifest_equals(
        KEY_PARSE_FIXTURES,
        "identity_pair_clean",
        IDENTITY_KEY_PAIR_CLEAN,
    );
    assert_manifest_equals(
        KEY_PARSE_FIXTURES,
        "identity_pair_allowed",
        IDENTITY_KEY_PAIR_ALLOWED,
    );
}

fn assert_rule_reports_and_accepts(rule: &Rule, violations: &str, clean: &str) {
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, violations) {
        let uses = key_parse::uses_of(&[(format!("{name}.rs"), text)], rule)
            .unwrap_or_else(|error| panic!("{violations}/{name}: {error}"));
        assert!(!uses.is_empty(), "{violations}/{name}: not reported");
        assert!(
            uses.iter().all(|(_, function)| function == "other"),
            "{violations}/{name}: reported {uses:?}, expected the function `other`"
        );
    }
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, clean) {
        let uses = key_parse::uses_of(&[(format!("{name}.rs"), text)], rule)
            .unwrap_or_else(|error| panic!("{clean}/{name}: {error}"));
        assert_eq!(uses, [], "{clean}/{name}");
    }
}

#[test]
fn every_planted_way_to_assemble_a_key_pair_is_reported_and_the_accepted_shapes_are_not() {
    assert_rule_reports_and_accepts(&KEY_PAIR_ASSEMBLY, "pair_violations", "pair_clean");
}

#[test]
fn every_planted_way_to_name_the_identity_key_parser_is_reported_and_the_accepted_shapes_are_not() {
    assert_rule_reports_and_accepts(
        &IDENTITY_KEY_PARSER,
        "identity_violations",
        "identity_clean",
    );
}

/// The three rules guard different functions: a fixture of one is not found by
/// the others, so a copy-paste of a rule's constants shows up.
#[test]
fn each_key_parse_rule_ignores_the_functions_of_the_others() {
    let text = "fn other(b: &[u8]) { let _ = PublicKey::deserialize(b); let _ = KeyPair::from_public_and_private(b, b); let _ = IdentityKey::decode(b); let _ = IdentityKeyPair::try_from(b); }";
    for (rule, expected) in [
        (&key_parse::PUBLIC_KEY_PARSER, 1),
        (&KEY_PAIR_ASSEMBLY, 1),
        (&IDENTITY_KEY_PARSER, 1),
        (&IDENTITY_KEY_PAIR_ASSEMBLY, 1),
    ] {
        let uses =
            key_parse::uses_of(&[("x.rs".to_owned(), text.to_owned())], rule).expect("judged");
        assert_eq!(uses.len(), expected);
    }
}

/// PS-426: `new` and the struct literal belong to the pair rule alone; the
/// parser rules keep their own types' `new` and struct literals unreported (a
/// product type may be called `PublicKey`).
#[test]
fn the_pair_constructor_new_and_the_struct_literal_are_refused_for_key_pairs_only() {
    let text = "fn other(a: u8, b: u8) { \
        let _ = PublicKey::new(a); let _ = PublicKey { a, b }; \
        let _ = IdentityKey::new(a); let _ = IdentityKey { a, b }; }";
    for rule in [&key_parse::PUBLIC_KEY_PARSER, &IDENTITY_KEY_PARSER] {
        let uses =
            key_parse::uses_of(&[("x.rs".to_owned(), text.to_owned())], rule).expect("judged");
        assert_eq!(uses, []);
    }
    let pair = "fn other(a: u8, b: u8) { let _ = KeyPair::new(a, b); let _ = KeyPair { a, b }; }";
    let uses = key_parse::uses_of(&[("x.rs".to_owned(), pair.to_owned())], &KEY_PAIR_ASSEMBLY)
        .expect("judged");
    assert_eq!(uses.len(), 2, "the call and the literal are two uses");
}

/// PS-426: the token scan of macro arguments finds `KeyPair::new` (it reads
/// `<name> :: <function>`) even in a nested group.
#[test]
fn key_pair_new_in_a_macro_argument_is_reported() {
    let reported = "fn other(a: u8) { assert!(wrap(KeyPair::new(a, a)).is_ok()); }";
    let uses = key_parse::uses_of(
        &[("x.rs".to_owned(), reported.to_owned())],
        &KEY_PAIR_ASSEMBLY,
    )
    .expect("judged");
    assert_eq!(uses.len(), 1);
}
