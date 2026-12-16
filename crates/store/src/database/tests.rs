// SPDX-License-Identifier: AGPL-3.0-only
//! The one computation of the end of a name range (`range_of_prefix`).

use super::{Database, prefix_end, range_of_prefix};
use crate::error::StoreError;
use crate::test_fixture::real_keys;

/// The end of a prefix is the first string after every string under it.
#[test]
fn the_end_of_a_prefix_is_its_last_character_one_higher() {
    assert_eq!(prefix_end("outbox.q.v1.").as_deref(), Some("outbox.q.v1/"));
    assert_eq!(prefix_end("a").as_deref(), Some("b"));
    assert_eq!(prefix_end("ab\u{10FFFF}").as_deref(), Some("ac"));
    assert_eq!(prefix_end("\u{D7FF}").as_deref(), Some("\u{E000}"));
    assert_eq!(prefix_end("\u{10FFFF}"), None);
    assert_eq!(prefix_end(""), None);
}

/// The one range helper of the store ends a dotted prefix at `/` and holds
/// exactly the names that start with the prefix.
#[test]
fn the_range_of_a_dotted_prefix_ends_at_the_slash_and_holds_only_its_names() {
    let (first, end) = range_of_prefix("grant.v1.ab.");
    assert_eq!(
        (first.as_str(), end.as_str()),
        ("grant.v1.ab.", "grant.v1.ab/")
    );
    for under in ["grant.v1.ab.", "grant.v1.ab.00", "grant.v1.ab.\u{10FFFF}"] {
        assert!(first.as_str() <= under && under < end.as_str(), "{under}");
    }
    for outside in [
        "grant.v1.ab",
        "grant.v1.ab/",
        "grant.v1.aba",
        "grant.v1.ac.",
    ] {
        assert!(
            outside < first.as_str() || outside >= end.as_str(),
            "{outside}"
        );
    }
}

/// A prefix with no end has an empty range, so nothing is read or removed.
#[test]
fn the_range_of_a_prefix_with_no_end_is_empty() {
    let (first, end) = range_of_prefix("");
    assert_eq!(first, end);
}

/// The test constructor is the exclusive create: a second one on the same path
/// finds the file and refuses, so it is not a forward to `open`.
#[test]
fn create_for_tests_is_the_exclusive_create_of_the_database_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys("create for tests unit test password");
    Database::create_for_tests(&path, &key).unwrap();
    assert!(matches!(
        Database::create_for_tests(&path, &key),
        Err(StoreError::StorageMissingOrPresent)
    ));
}
