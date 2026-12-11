// SPDX-License-Identifier: AGPL-3.0-only
//! The feature half of the padded-plaintext rule (ADR 0019 section 2.11 rule 1,
//! section 2.9 test 6).
//!
//! The construction half is the type: `PaddedPlaintext` holds an uninhabited
//! field in every non-test build (`src/history/padded.rs`), so no cargo feature
//! can switch a constructor on. What stays here is the manifest rule that no
//! feature forwards to another crate except `test-support` to the same feature
//! of `pigeon-crypto-base`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

const CARGO_MANIFEST: &str = include_str!("../../Cargo.toml");

/// The features the crate may have. None is on in a product build (the crate has
/// no `default` feature):
///
/// - `lint-negative-controls` only compiles examples that must not build clean;
/// - `test-support` only adds the identity fixture constructor and turns on the
///   operation counts of `pigeon-crypto-base`.
const ALLOWED_FEATURES: [&str; 2] = ["lint-negative-controls", "test-support"];

/// The one entry `test-support` may hold: the same feature of the base crate,
/// whose gated items `tools/dev/product-artifact-check.sh` scans
/// (`PAC_SYNC_DIRS` names `crates/crypto-base/src`).
const TEST_SUPPORT_FORWARD: &str = "pigeon-crypto-base/test-support";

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

/// `true` when `test-support` exists and forwards to exactly
/// [`TEST_SUPPORT_FORWARD`] and to nothing else.
fn test_support_forwards_only_to_the_base(manifest: &str) -> bool {
    feature_value(manifest, "test-support").is_some_and(|value| value == [TEST_SUPPORT_FORWARD])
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
    // code on in another crate whose gated items no scan reads.
    assert!(
        test_support_forwards_only_to_the_base(CARGO_MANIFEST),
        "`test-support` must be `test-support = [\"{TEST_SUPPORT_FORWARD}\"]`, got {:?}",
        feature_value(CARGO_MANIFEST, "test-support")
    );
}

// `test-support` forwards only to the base crate. Any other forward, such as
// `test-support = ["argon2/alloc"]`, would turn on code in a crate that the
// marker names of `tools/dev/product-artifact-check.sh` do not cover.

#[test]
fn the_forward_check_fires_on_any_other_forward() {
    let forwards = "[features]\ntest-support = [\"argon2/alloc\"]\n";
    assert!(!test_support_forwards_only_to_the_base(forwards));
    let implies = "[features]\ntest-support = [\"other\"]\nother = []\n";
    assert!(!test_support_forwards_only_to_the_base(implies));
}

#[test]
fn the_forward_check_fires_on_a_bare_flag_or_a_second_entry() {
    assert!(!test_support_forwards_only_to_the_base(
        "[features]\ntest-support = []\n"
    ));
    let second =
        "[features]\ntest-support = [\"pigeon-crypto-base/test-support\", \"argon2/alloc\"]\n";
    assert!(!test_support_forwards_only_to_the_base(second));
    let reversed =
        "[features]\ntest-support = [\"argon2/alloc\", \"pigeon-crypto-base/test-support\"]\n";
    assert!(!test_support_forwards_only_to_the_base(reversed));
}

#[test]
fn the_forward_check_fires_when_the_feature_is_missing_or_not_a_list() {
    assert!(!test_support_forwards_only_to_the_base(
        "[features]\nother = []\n"
    ));
    assert!(!test_support_forwards_only_to_the_base(
        "[package]\nname = \"x\"\n"
    ));
    assert!(!test_support_forwards_only_to_the_base(
        "[features]\ntest-support = true\n"
    ));
}

#[test]
fn the_forward_check_accepts_the_one_forward() {
    assert!(test_support_forwards_only_to_the_base(
        "[features]\ntest-support = [\"pigeon-crypto-base/test-support\"]\n"
    ));
}
