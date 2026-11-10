// SPDX-License-Identifier: AGPL-3.0-only
//! The feature half of the padded-plaintext rule (ADR 0019 section 2.11 rule 1,
//! section 2.9 test 6), kept until PS-775 derives the feature list from the
//! manifest tags (guard-replacement plan, row C12).
//!
//! The construction half is the type: `PaddedPlaintext` holds an uninhabited
//! field in every non-test build (`src/history/padded.rs`), so no cargo feature
//! can switch a constructor on. What stays here is the manifest rule that no
//! feature forwards to another crate.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

const CARGO_MANIFEST: &str = include_str!("../../Cargo.toml");

/// The features the crate may have. None is on in a product build (the crate has
/// no `default` feature):
///
/// - `lint-negative-controls` only compiles examples that must not build clean;
/// - `test-support` only adds the PS-611 identity fixture constructor.
const ALLOWED_FEATURES: [&str; 2] = ["lint-negative-controls", "test-support"];

/// What the feature `name` of a manifest switches on: the strings of its list,
/// or `None` when the manifest has no such feature or its value is not a list
/// of strings.
fn feature_value(manifest: &str, name: &str) -> Option<Vec<String>> {
    let manifest: toml::Table = manifest.parse().expect("Cargo.toml parses");
    manifest
        .get("features")?
        .as_table()?
        .get(name)?
        .as_array()?
        .iter()
        .map(|entry| entry.as_str().map(str::to_owned))
        .collect()
}

/// `true` when `test-support` exists and is `test-support = []` (PS-614).
fn test_support_is_a_bare_flag(manifest: &str) -> bool {
    feature_value(manifest, "test-support").is_some_and(|value| value.is_empty())
}

#[test]
fn no_cargo_feature_can_switch_a_constructor_on() {
    let manifest: toml::Table = CARGO_MANIFEST.parse().expect("Cargo.toml parses");
    let features: Vec<&str> = manifest
        .get("features")
        .and_then(toml::Value::as_table)
        .map(|table| table.keys().map(String::as_str).collect())
        .unwrap_or_default();
    assert_eq!(features, ALLOWED_FEATURES);
    // The name is not enough: `test-support = ["x/test-support"]` would switch
    // code on in another crate (PS-614).
    assert!(
        test_support_is_a_bare_flag(CARGO_MANIFEST),
        "`test-support` must be `test-support = []`, got {:?}",
        feature_value(CARGO_MANIFEST, "test-support")
    );
}

// PS-614 (SL-PS611 F1/F2): `test-support` is a bare flag. A forward such as
// `test-support = ["argon2/alloc"]` would turn on code in another crate, which
// the marker names of `tools/dev/product-artifact-check.sh` do not cover.

#[test]
fn the_bare_flag_check_fires_on_a_forwarding_feature() {
    let forwards = "[features]\ntest-support = [\"argon2/alloc\"]\n";
    assert!(!test_support_is_a_bare_flag(forwards));
    let implies = "[features]\ntest-support = [\"other\"]\nother = []\n";
    assert!(!test_support_is_a_bare_flag(implies));
}

#[test]
fn the_bare_flag_check_fires_when_the_feature_is_missing_or_not_a_list() {
    assert!(!test_support_is_a_bare_flag("[features]\nother = []\n"));
    assert!(!test_support_is_a_bare_flag("[package]\nname = \"x\"\n"));
    assert!(!test_support_is_a_bare_flag(
        "[features]\ntest-support = true\n"
    ));
}

#[test]
fn the_bare_flag_check_accepts_an_empty_list() {
    assert!(test_support_is_a_bare_flag(
        "[features]\ntest-support = []\n"
    ));
}
