// SPDX-License-Identifier: AGPL-3.0-only
//! Every product suppression row names a digested file.

use super::source_scan;
use super::support::{CAPABILITY_FILES, CAPABILITY_MANIFEST};

/// The reviewed sites of a banned AEAD, KDF, Argon2 or raw-output item, read at
/// run time as a data file outside the crate, as `factor_vectors.rs` reads ADR 0008: the
/// source-scope guard keeps it out of the compile inputs of this crate.
fn suppression_sites() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/guards/keylint/suppression-sites.txt"),
    )
    .expect("the suppression table is checked in")
}

/// The row files of this crate that compile into tests only, so a digest would hold
/// no product code; `the_exempt_rows_are_test_modules` keeps them test-only.
const TEST_ONLY_ROW_FILES: [(&str, &str); 4] = [
    ("src/kdf/vectors.rs", "#[cfg(test)]\nmod vectors;"),
    (
        "src/history/vector_tests.rs",
        "#[cfg(test)]\nmod vector_tests;",
    ),
    (
        "src/factor/test_source.rs",
        "#[cfg(test)]\npub(crate) mod test_source;",
    ),
    // The control that decrypts on a plain store, in the tests of the floor.
    ("src/session/floor/tests.rs", "#[cfg(test)]\nmod tests;"),
];

/// The product files with a suppression row of this crate that the digest manifest
/// does not list. A file under `tests/` is a test target of its own.
fn product_rows_without_a_digest(table: &str, manifest: &str) -> Vec<String> {
    table
        .lines()
        .filter_map(|line| line.strip_prefix("row pigeon-crypto "))
        .filter_map(|row| row.split_whitespace().next())
        .filter(|file| {
            !file.starts_with("tests/")
                && !TEST_ONLY_ROW_FILES.iter().any(|(exempt, _)| exempt == file)
                && !manifest
                    .lines()
                    .any(|line| line.ends_with(&format!("  {file}")))
        })
        .map(str::to_owned)
        .collect()
}

/// A suppression of a banned item sits only in a file
/// whose content is reviewed by digest.
#[test]
fn every_product_suppression_row_of_this_crate_is_a_digested_file() {
    assert_eq!(
        product_rows_without_a_digest(&suppression_sites(), CAPABILITY_MANIFEST),
        Vec::<String>::new()
    );
}

/// The planted control of the rule above: a new row on an undigested file is found,
/// and so is a row on a digested file whose digest line is removed (no product
/// row of this crate is checked in, so both are planted).
#[test]
fn a_planted_suppression_row_on_an_undigested_file_is_found() {
    let planted = format!(
        "{}\nrow pigeon-crypto src/planted.rs disallowed_types\n",
        suppression_sites()
    );
    assert_eq!(
        product_rows_without_a_digest(&planted, CAPABILITY_MANIFEST),
        vec!["src/planted.rs".to_owned()]
    );
    let digested = format!(
        "{}\nrow pigeon-crypto src/local_protection/seal.rs disallowed_methods\n",
        suppression_sites()
    );
    let without_seal = CAPABILITY_MANIFEST
        .lines()
        .filter(|line| !line.ends_with("  src/local_protection/seal.rs"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        product_rows_without_a_digest(&digested, CAPABILITY_MANIFEST),
        Vec::<String>::new(),
        "a row on a digested file passes"
    );
    assert_eq!(
        product_rows_without_a_digest(&digested, &without_seal),
        vec!["src/local_protection/seal.rs".to_owned()]
    );
}

/// The exemption above names modules declared for tests only.
#[test]
fn the_exempt_rows_are_test_modules() {
    let kdf = include_str!("../../../src/kdf.rs");
    let history = include_str!("../../../src/history.rs");
    let factor = include_str!("../../../src/factor.rs");
    let floor = include_str!("../../../src/session/floor.rs");
    assert!(kdf.contains(TEST_ONLY_ROW_FILES[0].1));
    assert!(history.contains(TEST_ONLY_ROW_FILES[1].1));
    assert!(factor.contains(TEST_ONLY_ROW_FILES[2].1));
    assert!(floor.contains(TEST_ONLY_ROW_FILES[3].1));
}

#[test]
fn the_digest_manifest_is_judged_for_every_malformed_shape() {
    let good = CAPABILITY_MANIFEST;
    let files = CAPABILITY_FILES;
    assert_eq!(
        source_scan::capability::check_digests(good, &files),
        Vec::<String>::new()
    );
    let one_line = good
        .lines()
        .find(|line| line.ends_with("src/creation.rs"))
        .expect("a creation.rs line");
    let cases: [(&str, String); 5] = [
        ("an empty manifest", String::new()),
        ("a file listed twice", format!("{good}\n{one_line}\n")),
        (
            "a path that is not a capability file",
            format!("{good}\n{}  src/other.rs\n", "0".repeat(64)),
        ),
        ("a short digest", format!("{good}\nabcd  src/other.rs\n")),
        (
            "an upper-case digest",
            good.replace(&one_line[..64], &one_line[..64].to_uppercase()),
        ),
    ];
    for (label, manifest) in &cases {
        assert!(
            !source_scan::capability::check_digests(manifest, &files).is_empty(),
            "not found: {label}"
        );
    }
}
