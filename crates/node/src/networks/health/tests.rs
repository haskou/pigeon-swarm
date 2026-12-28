// SPDX-License-Identifier: AGPL-3.0-only
//! Which failures close a set, and that it stays closed.

use std::io;

use super::*;
use crate::{
    logging::{subscriber, test_support::Capture},
    networks::files::EMPTY_SET_FOLDER,
    storage_policy::StoragePolicyError,
    store::Corruption,
};

fn sqlite(code: rusqlite::ErrorCode) -> rusqlite::Error {
    let failure = rusqlite::ffi::Error {
        code,
        extended_code: 0,
    };
    rusqlite::Error::SqliteFailure(failure, None)
}

fn closes(error: &(impl StoreFailure + 'static)) -> bool {
    let health = SetHealth::of("01ba");
    assert!(!health.is_closed(), "a set starts open");
    health.note(error);
    health.is_closed()
}

#[test]
fn a_damaged_file_closes_the_set_and_a_failure_that_may_pass_does_not() {
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseCorrupt, DiskFull, NotADatabase};
    for (code, damage) in [
        (DatabaseCorrupt, true),
        (NotADatabase, true),
        (DatabaseBusy, false),
        (DiskFull, false),
    ] {
        assert_eq!(closes(&StoreError::from(sqlite(code))), damage, "{code:?}");
        assert_eq!(
            closes(&RecordStoreError::from(sqlite(code))),
            damage,
            "{code:?}"
        );
        assert_eq!(
            closes(&IntroStoreError::from(sqlite(code))),
            damage,
            "{code:?}"
        );
    }
}

#[test]
fn a_row_that_is_not_what_the_store_wrote_closes_the_set() {
    assert!(closes(&StoreError::from(Corruption::VersionLength)));
    assert!(closes(&StoreError::UnsupportedSchema {
        found: 1,
        supported: 2
    }));
    assert!(closes(&RecordStoreError::CorruptRecord));
    assert!(closes(&RecordStoreError::InconsistentRow));
    assert!(closes(&IntroStoreError::QueueKeyLength));
}

#[test]
fn a_failure_that_is_not_about_the_file_leaves_the_set_open() {
    assert!(!closes(&RecordStoreError::VerificationsBusy));
    assert!(!closes(&RecordStoreError::ImpossibleVerdict));
    assert!(!closes(&RecordStoreError::DeleteGuardOutsideTransaction));
    assert!(!closes(&RecordStoreError::Collaborator(Box::new(
        io::Error::other("x")
    ))));
    let policy = || StoragePolicyError::from(sqlite(rusqlite::ErrorCode::DatabaseBusy));
    assert!(!closes(&StoreError::from(policy())));
    assert!(!closes(&IntroStoreError::from(policy())));
}

#[test]
fn the_log_names_the_set_once_for_every_holder_of_its_health() {
    let capture = Capture::default();
    let health = SetHealth::of("01ba");
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), || {
        for holder in [health.clone(), health.clone()] {
            holder.note(&IntroStoreError::QueueKeyLength);
            let text = capture.text();
            assert_eq!(text.lines().count(), 1, "the first damage only: {text}");
        }
    });
    assert!(health.is_closed(), "the clones share the state");
    let text = capture.text();
    assert!(text.contains("network=01ba"), "{text}");
}

/// The empty set is no network, so the line is about stores.
#[test]
fn the_damage_line_of_the_empty_set_speaks_of_stores() {
    let capture = Capture::default();
    let health = SetHealth::of(EMPTY_SET_FOLDER);
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), || {
        health.note(&IntroStoreError::QueueKeyLength);
    });

    let text = capture.text();
    assert!(
        text.contains("a file of these stores is damaged; no client is served from them"),
        "{text}"
    );
    assert!(!text.contains("private network"), "{text}");
}
