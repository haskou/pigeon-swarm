// SPDX-License-Identifier: AGPL-3.0-only
//! The feature half of the padded-plaintext rule (ADR 0019 section 2.11 rule 1,
//! section 2.9 test 6).
//!
//! The construction half is the type: `PaddedPlaintext` holds an uninhabited
//! field in every non-test build (`src/history/padded.rs`), so no cargo feature
//! can switch a constructor on. What stays here is the manifest rule that no
//! feature forwards to another crate except `test-support` to the operation
//! counts (`pigeon-crypto-base/test-support` and `pigeon-keys/work-count`), that
//! the test helpers of the key adapter come from the dev-dependency on
//! `pigeon-keys` alone, and that the adapter's `work-count` feature forwards
//! nothing and gates the counting calls and nothing else.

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
///   operation counts of `pigeon-crypto-base` and of the key adapter, the one
///   decapsulation of the software chip in the key adapter, and the test items of
///   the primitive layer.
const ALLOWED_FEATURES: [&str; 2] = ["lint-negative-controls", "test-support"];

/// The entries `test-support` holds, in this order: the same feature of the base
/// crate and of the primitive layer, whose gated items
/// `tools/dev/product-artifact-check.sh` scans (`PAC_SYNC_DIRS` names
/// `crates/crypto-base/src` and `crates/crypto-primitives/src`), the module
/// `software_chip` of the key adapter, whose name that scan finds in a product
/// binary, and the counting calls of the key adapter, which add no item
/// ([`work_count_gates_only_the_counting_calls`]). Without the second, a test build of one
/// crate (`cargo test -p pigeon-node`) compiles the adapter without its counts and a zero count
/// reads as no work.
const TEST_SUPPORT_FORWARDS: [&str; 4] = [
    "pigeon-crypto-base/test-support",
    "pigeon-crypto-primitives/test-support",
    "pigeon-keys/software-chip",
    "pigeon-keys/work-count",
];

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
/// [`TEST_SUPPORT_FORWARDS`] and to nothing else.
fn test_support_forwards_only_to_the_counts(manifest: &str) -> bool {
    feature_value(manifest, "test-support").is_some_and(|value| value == TEST_SUPPORT_FORWARDS)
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
        test_support_forwards_only_to_the_counts(CARGO_MANIFEST),
        "`test-support` must be `test-support = {TEST_SUPPORT_FORWARDS:?}`, got {:?}",
        feature_value(CARGO_MANIFEST, "test-support")
    );
}

// `test-support` forwards only to the counts. Any other forward, such as
// `test-support = ["argon2/alloc"]`, would turn on code in a crate that the
// marker names of `tools/dev/product-artifact-check.sh` do not cover.

#[test]
fn the_forward_check_fires_on_any_other_forward() {
    let forwards = "[features]\ntest-support = [\"argon2/alloc\"]\n";
    assert!(!test_support_forwards_only_to_the_counts(forwards));
    let implies = "[features]\ntest-support = [\"other\"]\nother = []\n";
    assert!(!test_support_forwards_only_to_the_counts(implies));
}

#[test]
fn the_forward_check_fires_on_a_bare_flag_a_missing_count_or_another_entry() {
    assert!(!test_support_forwards_only_to_the_counts(
        "[features]\ntest-support = []\n"
    ));
    // The base counts alone leave the adapter uncounted in a one-crate build.
    let base_alone = "[features]\ntest-support = [\"pigeon-crypto-base/test-support\"]\n";
    assert!(!test_support_forwards_only_to_the_counts(base_alone));
    let helpers = "[features]\ntest-support = [\"pigeon-crypto-base/test-support\", \"pigeon-crypto-primitives/test-support\", \"pigeon-keys/test-support\"]\n";
    assert!(!test_support_forwards_only_to_the_counts(helpers));
    let third = "[features]\ntest-support = [\"pigeon-crypto-base/test-support\", \"pigeon-crypto-primitives/test-support\", \"pigeon-keys/software-chip\", \"pigeon-keys/work-count\", \"argon2/alloc\"]\n";
    assert!(!test_support_forwards_only_to_the_counts(third));
    let no_primitives = "[features]\ntest-support = [\"pigeon-crypto-base/test-support\", \"pigeon-keys/software-chip\", \"pigeon-keys/work-count\"]\n";
    assert!(!test_support_forwards_only_to_the_counts(no_primitives));
    let no_chip = "[features]\ntest-support = [\"pigeon-crypto-base/test-support\", \"pigeon-crypto-primitives/test-support\", \"pigeon-keys/work-count\"]\n";
    assert!(!test_support_forwards_only_to_the_counts(no_chip));
    assert!(!test_support_forwards_only_to_the_counts(third));
    let reversed = "[features]\ntest-support = [\"pigeon-keys/work-count\", \"pigeon-keys/software-chip\", \"pigeon-crypto-primitives/test-support\", \"pigeon-crypto-base/test-support\"]\n";
    assert!(!test_support_forwards_only_to_the_counts(reversed));
}

#[test]
fn the_forward_check_fires_when_the_feature_is_missing_or_not_a_list() {
    assert!(!test_support_forwards_only_to_the_counts(
        "[features]\nother = []\n"
    ));
    assert!(!test_support_forwards_only_to_the_counts(
        "[package]\nname = \"x\"\n"
    ));
    assert!(!test_support_forwards_only_to_the_counts(
        "[features]\ntest-support = true\n"
    ));
}

#[test]
fn the_forward_check_accepts_the_four_forwards() {
    assert!(test_support_forwards_only_to_the_counts(
        "[features]\ntest-support = [\"pigeon-crypto-base/test-support\", \"pigeon-crypto-primitives/test-support\", \"pigeon-keys/software-chip\", \"pigeon-keys/work-count\"]\n"
    ));
}

/// The manifest of the key adapter, whose `test-support` feature compiles
/// `pigeon_keys::test_support`: helpers that read key bytes and decrypt
/// without the session floor.
const KEYS_MANIFEST: &str = include_str!("../../../keys/Cargo.toml");

/// `true` when `crypto` (a manifest of this crate) reaches the adapter's
/// helpers only through its dev-dependency: the normal entry enables no
/// feature and keeps the adapter's defaults off the table, no build or
/// target-specific entry names the adapter, no feature of this crate forwards
/// to it but `test-support` to `pigeon-keys/work-count` and to
/// `pigeon-keys/software-chip`, and the dev entry enables exactly
/// `test-support`; and `keys` (the adapter's manifest) has no feature but
/// `software-chip`, `test-support` and `work-count`, the first and the last an
/// empty list, so no `default` feature turns the helpers on, the chip and the
/// counts cannot, and they never enable the test-only items of `pigeon-crypto-base` themselves
/// (only a `test-support` feature may, `tools/guards` rule `crypto-base-test-support`).
fn key_helpers_come_from_the_dev_dependency_alone(crypto: &str, keys: &str) -> bool {
    let crypto: toml::Table = crypto.parse().expect("the crypto manifest parses");
    let keys: toml::Table = keys.parse().expect("the adapter manifest parses");
    let entry = |table: &str| {
        crypto
            .get(table)
            .and_then(|dependencies| dependencies.get("pigeon-keys"))
            .and_then(toml::Value::as_table)
    };
    let features_of = |table: &toml::Table| -> Option<Vec<String>> {
        table
            .get("features")?
            .as_array()?
            .iter()
            .map(|feature| feature.as_str().map(str::to_owned))
            .collect()
    };
    let normal_is_plain =
        entry("dependencies").is_some_and(|normal| !normal.contains_key("features"));
    let dev_enables_the_helpers = entry("dev-dependencies")
        .and_then(features_of)
        .is_some_and(|features| features == ["test-support"]);
    let no_other_entry = entry("build-dependencies").is_none() && !crypto.contains_key("target");
    let no_forward = crypto
        .get("features")
        .and_then(toml::Value::as_table)
        .is_none_or(|features| {
            features.iter().all(|(name, value)| {
                value
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(toml::Value::as_str)
                    .all(|value| {
                        !value.starts_with("pigeon-keys")
                            || (name == "test-support"
                                && ["pigeon-keys/software-chip", "pigeon-keys/work-count"]
                                    .contains(&value))
                    })
            })
        });
    let turns_nothing_on = |feature: &str| {
        keys.get("features")
            .and_then(|features| features.get(feature))
            .and_then(toml::Value::as_array)
            .is_some_and(Vec::is_empty)
    };
    let adapter_features: Vec<&str> = keys
        .get("features")
        .and_then(toml::Value::as_table)
        .map(|features| features.keys().map(String::as_str).collect())
        .unwrap_or_default();
    normal_is_plain
        && dev_enables_the_helpers
        && no_other_entry
        && no_forward
        && turns_nothing_on("software-chip")
        && turns_nothing_on("work-count")
        && adapter_features == ["software-chip", "test-support", "work-count"]
}

#[test]
fn the_key_adapter_helpers_come_from_the_dev_dependency_alone() {
    assert!(key_helpers_come_from_the_dev_dependency_alone(
        CARGO_MANIFEST,
        KEYS_MANIFEST
    ));
}

#[test]
fn the_key_adapter_helper_check_fires_on_every_other_way_to_enable_them() {
    let normal = "pigeon-keys = { workspace = true }\n";
    let dev = "pigeon-keys = { workspace = true, features = [\"test-support\"] }\n";
    let keys = "[features]\nsoftware-chip = []\ntest-support = [\"work-count\", \"software-chip\", \"pigeon-crypto-base/test-support\"]\nwork-count = []\n";
    let crypto = |features: &str, dependencies: &str, dev_dependencies: &str| {
        format!(
            "[features]\n{features}\n[dependencies]\n{dependencies}\n[dev-dependencies]\n{dev_dependencies}"
        )
    };
    assert!(
        key_helpers_come_from_the_dev_dependency_alone(&crypto("", normal, dev), keys),
        "control"
    );
    for (case, manifest, adapter) in [
        ("normal entry", crypto("", dev, dev), keys.to_owned()),
        ("no dev entry", crypto("", normal, ""), keys.to_owned()),
        (
            "forward",
            crypto("x = [\"pigeon-keys/test-support\"]", normal, dev),
            keys.to_owned(),
        ),
        (
            "build entry",
            format!("{}[build-dependencies]\n{normal}", crypto("", normal, dev)),
            keys.to_owned(),
        ),
        (
            "target entry",
            format!(
                "{}[target.'cfg(unix)'.dependencies]\n{dev}",
                crypto("", normal, dev)
            ),
            keys.to_owned(),
        ),
        (
            "adapter default",
            crypto("", normal, dev),
            format!("{keys}default = [\"test-support\"]\n"),
        ),
        (
            "helpers forwarded from test-support",
            crypto("test-support = [\"pigeon-keys/test-support\"]", normal, dev),
            keys.to_owned(),
        ),
        (
            "counts forwarded from another feature",
            crypto("x = [\"pigeon-keys/work-count\"]", normal, dev),
            keys.to_owned(),
        ),
        (
            "chip forwarded from another feature",
            crypto("x = [\"pigeon-keys/software-chip\"]", normal, dev),
            keys.to_owned(),
        ),
        (
            "chip that switches on more",
            crypto("", normal, dev),
            keys.replace("software-chip = []", "software-chip = [\"test-support\"]"),
        ),
        (
            "counts that switch on more",
            crypto("", normal, dev),
            keys.replace("work-count = []", "work-count = [\"test-support\"]"),
        ),
        (
            "counts that forward to the base items",
            crypto("", normal, dev),
            keys.replace(
                "work-count = []",
                "work-count = [\"pigeon-crypto-base/test-support\"]",
            ),
        ),
    ] {
        assert!(
            !key_helpers_come_from_the_dev_dependency_alone(&manifest, &adapter),
            "{case}"
        );
    }
}

/// The lines of `source` that gate code on the adapter's `work-count` feature,
/// each with the first non-empty line after it: every gated statement must be a
/// call into `pigeon_crypto_base::work_count`, so the feature adds no item and
/// no other behaviour.
fn work_count_gates_off_a_counting_call(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut wrong = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if !line.contains("feature = \"work-count\"") {
            continue;
        }
        let next = lines[index + 1..]
            .iter()
            .find(|next| !next.trim().is_empty());
        let counted = next.is_some_and(|next| {
            let next = next.trim();
            next.starts_with("pigeon_crypto_base::work_count::record_") && next.ends_with(");")
        });
        if !line.trim().starts_with("#[cfg(feature = \"work-count\")]") || !counted {
            wrong.push(format!("{}: {line}", index + 1));
        }
    }
    wrong
}

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("the folder reads") {
        let path = entry.expect("the entry reads").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn work_count_gates_only_the_counting_calls() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../keys/src");
    let mut files = Vec::new();
    rust_files(&source, &mut files);
    let mut gates = 0;
    for file in files {
        let text = std::fs::read_to_string(&file).expect("the source reads");
        gates += text.matches("feature = \"work-count\"").count();
        let wrong = work_count_gates_off_a_counting_call(&text);
        assert!(wrong.is_empty(), "{}: {wrong:?}", file.display());
    }
    // The canonical key parse and the classical signature check.
    assert_eq!(
        gates, 2,
        "the counting calls of the adapter moved or vanished"
    );
}

#[test]
fn the_work_count_gate_check_fires_on_anything_but_a_counting_call() {
    let counted = "#[cfg(feature = \"work-count\")]\npigeon_crypto_base::work_count::record_canonical_key_check();\n";
    assert!(
        work_count_gates_off_a_counting_call(counted).is_empty(),
        "control"
    );
    for planted in [
        "#[cfg(feature = \"work-count\")]\npub fn helper() {}\n",
        "#[cfg(feature = \"work-count\")]\nmod helpers;\n",
        "#[cfg(any(test, feature = \"work-count\"))]\npigeon_crypto_base::work_count::record_canonical_key_check();\n",
        "#[cfg(feature = \"work-count\")]\n{ pigeon_crypto_base::work_count::record_canonical_key_check(); skip(); }\n",
        "#[cfg(feature = \"work-count\")]\n",
    ] {
        assert!(
            !work_count_gates_off_a_counting_call(planted).is_empty(),
            "{planted}"
        );
    }
}
