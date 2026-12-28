// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of a full history at the open of the profile: `Database::open` reads and checks
//! every row (ADR 0002 section 2.12), so the time of an unlock grows with the charged bytes the
//! history holds. Three measurements for the record of ADR 0028 section 2.10, printed and never
//! asserted (a wall clock is not a test oracle); run by hand in the release profile with
//! `--release --run-ignored only --no-capture --test-threads=1`. A profile is filled to the
//! profile bound by two conversations, each at the conversation bound (texts of one length, then
//! one-byte texts until the bound refuses one more). What they do assert is that both are
//! readable after the opens that were timed.

use std::time::{Duration, Instant};

use pigeon_core::history::settings::HistorySettings;
use pigeon_crypto::account::AccountId;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_store::database::Database;
use pigeon_store::error::{HistoryError, StoreError};
use pigeon_store::history;

use super::support::{account_a, account_b, read};
use crate::shared::Profile;

const ROWS_PER_TRANSACTION: usize = 500;
const REOPENS: usize = 5;

/// Appends `text` to the conversation with `account` until the bound refuses one more row;
/// returns how many rows it wrote.
fn fill(database: &Database, account: &AccountId, text: &[u8]) -> u64 {
    let settings = HistorySettings::default();
    let mut written = 0;
    loop {
        let (rows, full) = database
            .transaction(|transaction| {
                for row in 0..ROWS_PER_TRANSACTION {
                    match history::record_sent(
                        transaction,
                        &settings,
                        account,
                        1,
                        text,
                        &pigeon_store::history::SentRow::to_one_device(),
                    ) {
                        Ok(_) => {}
                        Err(StoreError::History(HistoryError::HistoryFull(_))) => {
                            return Ok::<_, StoreError>((row, true));
                        }
                        Err(other) => return Err(other),
                    }
                }
                Ok((ROWS_PER_TRANSACTION, false))
            })
            .unwrap();
        written += rows as u64;
        if full {
            return written;
        }
    }
}

/// Fills two conversations to their bound with texts of `text_bytes` bytes, topped up with
/// one-byte texts so the profile reaches its bound, then reopens the database the way an unlock
/// does and prints the median of the opens next to the time of the same open with no history.
fn measure(text_bytes: usize) {
    let mut profile = Profile::new();
    let empty_started = Instant::now();
    profile.restart();
    let empty = empty_started.elapsed();
    let text = "a".repeat(text_bytes);
    let mut rows = 0;
    for account in [account_a(), account_b()] {
        rows += fill(&profile.database, &account, text.as_bytes());
        rows += fill(&profile.database, &account, b"a");
    }
    let bytes = std::fs::metadata(&profile.path).unwrap().len();

    let mut opens: Vec<Duration> = (0..REOPENS)
        .map(|_| {
            let started = Instant::now();
            profile.restart();
            started.elapsed()
        })
        .collect();
    opens.sort();

    for account in [account_a(), account_b()] {
        assert_eq!(
            read(&profile.database, &account, None, 50)
                .unwrap()
                .messages()
                .len(),
            50
        );
    }
    println!(
        "open of a full history, {rows} rows of {text_bytes} B text: median {:?} of {REOPENS} \
         (all {opens:?}; the same open with no history: {empty:?}), file of {bytes} bytes",
        opens[REOPENS / 2]
    );
}

#[test]
#[ignore = "measurement of the open time, run by hand in the release profile"]
fn measure_the_open_of_a_full_history_of_texts_of_one_byte() {
    measure(1);
}

#[test]
#[ignore = "measurement of the open time, run by hand in the release profile"]
fn measure_the_open_of_a_full_history_of_texts_of_4_kib() {
    measure(4096);
}

#[test]
#[ignore = "measurement of the open time, run by hand in the release profile"]
fn measure_the_open_of_a_full_history_of_texts_of_the_longest_text() {
    measure(MAX_TEXT_BYTES);
}
