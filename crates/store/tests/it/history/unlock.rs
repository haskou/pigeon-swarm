// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of a long history at the open of the profile: `Database::open` reads and checks
//! every row (ADR 0002 section 2.12), so the time of an unlock grows with the number of rows.
//! Two measurements for the record of ADR 0028 section 2.10, printed and never asserted (a wall
//! clock is not a test oracle); run by hand with `--run-ignored only --no-capture`. What they do
//! assert is that the history is whole and readable after the open that was timed.

use std::time::Instant;

use super::support::{account_a, read};
use crate::shared::Profile;
use pigeon_store::{error::StoreError, history};

const ROWS: u64 = 10_000;
const ROWS_PER_TRANSACTION: u64 = 500;

/// Writes `ROWS` messages of `text_bytes` bytes of text, reopens the database the way an unlock
/// does, and prints the time of the open next to the time of the same open with no history.
fn measure(text_bytes: usize) {
    let mut profile = Profile::new();
    let empty_started = Instant::now();
    profile.restart();
    let empty = empty_started.elapsed();
    let text = "a".repeat(text_bytes);
    let account = account_a();
    for first in (0..ROWS).step_by(usize::try_from(ROWS_PER_TRANSACTION).unwrap()) {
        profile
            .database
            .transaction(|transaction| {
                for index in first..first + ROWS_PER_TRANSACTION {
                    history::record_sent(transaction, &account, index, text.as_bytes())?;
                }
                Ok::<(), StoreError>(())
            })
            .unwrap();
    }
    let bytes = std::fs::metadata(&profile.path).unwrap().len();

    let started = Instant::now();
    profile.restart();
    let elapsed = started.elapsed();

    let page = read(&profile.database, &account, None, 50).unwrap();
    assert_eq!(page.messages().len(), 50);
    println!(
        "open of {ROWS} history rows of {text_bytes} B text: {elapsed:?} (the same open with no history: {empty:?}), file of {bytes} bytes"
    );
}

#[test]
#[ignore = "measurement of the open time, run by hand"]
fn measure_the_open_of_ten_thousand_messages_of_256_bytes() {
    measure(256);
}

#[test]
#[ignore = "measurement of the open time, run by hand"]
fn measure_the_open_of_ten_thousand_messages_of_4_kib() {
    measure(4096);
}
