// SPDX-License-Identifier: AGPL-3.0-only
//! The history writes of a profile on their own: the time of a row, and what a failed write
//! returns (the message is never lost to it, the error names no text, account or index, and the
//! next write is not shifted by the one that failed).

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::{account::AccountId as CryptoAccountId, mothers};
use pigeon_platform::clock::{Clock as _, ManualClock};
use pigeon_store::error::{HistoryError, StoreError};

use crate::profile::{HistoryWriteError, history::fault_hook};
use crate::{Profile, profile::environment::ProfileEnvironment};

fn peer() -> CryptoAccountId {
    *mothers::account_keys_b().unwrap().account_id()
}

/// A profile in a new folder whose wall clock is `clock`.
fn profile_on(clock: &ManualClock) -> (tempfile::TempDir, Profile) {
    let folder = tempfile::tempdir().unwrap();
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let profile = Profile::open_or_create_in(
        &folder.path().join("profile.db"),
        b"history test password",
        mothers::provisioning_a(),
        &environment,
    )
    .unwrap();
    (folder, profile)
}

/// The texts and times of the whole conversation with the peer, newest first.
fn rows(profile: &Profile) -> Vec<(String, u64)> {
    let page = profile.history_page(&peer(), None, 100).unwrap();
    page.messages()
        .iter()
        .map(|message| {
            (
                String::from_utf8(message.text().to_vec()).unwrap(),
                message.time_ms(),
            )
        })
        .collect()
}

#[test]
fn a_row_carries_the_wall_clock_of_the_profile_in_milliseconds() {
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    let (_folder, profile) = profile_on(&clock);
    assert_eq!(profile.record_sent_text(&peer(), b"first"), None);
    clock.advance(Duration::from_millis(1_234));

    assert_eq!(profile.record_sent_text(&peer(), b"second"), None);

    assert_eq!(
        rows(&profile),
        [
            ("second".to_owned(), 1_800_000_001_234),
            ("first".to_owned(), 1_800_000_000_000),
        ]
    );
}

#[test]
fn a_clock_before_1970_stores_the_row_with_the_time_zero() {
    // The profile cannot be created on such a clock (the key hedge reads it), so the clock is set
    // back after the open, as a device clock is.
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    let (_folder, profile) = profile_on(&clock);
    clock.set_back(Duration::from_secs(1_800_000_001));
    assert!(clock.wall_clock().now() < UNIX_EPOCH);

    assert_eq!(profile.record_sent_text(&peer(), b"early"), None);

    assert_eq!(rows(&profile), [("early".to_owned(), 0)]);
}

#[test]
fn a_failed_write_returns_a_typed_error_and_stores_nothing_and_the_next_write_takes_the_first_index()
 {
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    let (_folder, profile) = profile_on(&clock);
    {
        let _fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));
        assert_eq!(
            profile.record_sent_text(&peer(), b"lost to the store"),
            Some(HistoryWriteError::Unavailable)
        );
    }
    assert!(rows(&profile).is_empty(), "the failed write left no row");

    assert_eq!(profile.record_sent_text(&peer(), b"kept"), None);

    assert_eq!(
        rows(&profile),
        [("kept".to_owned(), 1_800_000_000_000)],
        "the failed write took no index"
    );
}

#[test]
fn a_damaged_conversation_is_reported_as_damaged_and_the_error_holds_no_content() {
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    let (_folder, profile) = profile_on(&clock);
    let _fault = fault_hook::set(|| Err(StoreError::History(HistoryError::HistoryDamaged)));

    let error = profile
        .record_sent_text(&peer(), b"secret words")
        .expect("the write failed");

    assert_eq!(error, HistoryWriteError::Damaged);
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("secret words"), "{shown}");
}
