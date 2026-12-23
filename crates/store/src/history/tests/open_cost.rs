// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of the open of the history with the most rows: texts of one byte that were received
//! (a received row has no pointer, so it is the smallest charge, 1 051 bytes, and the profile
//! bound holds the most rows of them). The shapes of sent rows are in
//! `tests/it/history/unlock.rs`; this one needs the token of a confirmed sender, which only a
//! unit test can mint. Printed and never asserted; run by hand in the release profile with
//! `--release --run-ignored only --no-capture --test-threads=1`.

use std::time::{Duration, Instant};

use super::*;

const ROWS_PER_TRANSACTION: usize = 500;
const REOPENS: usize = 5;

/// Appends received texts of one byte to the conversation of `sender` until the bound refuses
/// one more; returns how many rows it wrote.
fn fill(database: &Database, sender: &Account) -> u64 {
    let token = confirmed(sender);
    let mut written = 0;
    loop {
        let (rows, full) = database
            .transaction(|transaction| {
                for row in 0..ROWS_PER_TRANSACTION {
                    match record_received(transaction, &defaults(), &token, 1, RowId::fresh(), b"a")
                    {
                        Ok(()) => {}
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

#[test]
#[ignore = "measurement of the open time, run by hand in the release profile"]
fn measure_the_open_of_a_full_history_of_received_texts_of_one_byte() {
    let (_, key, _) = real_keys("history open cost password");
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let database = Database::create(&path, &key).unwrap();
    let rows = fill(&database, &account_a()) + fill(&database, &account_b());
    drop(database);

    let mut opens: Vec<Duration> = (0..REOPENS)
        .map(|_| {
            let started = Instant::now();
            let database = Database::open(&path, &key).unwrap();
            let elapsed = started.elapsed();
            drop(database);
            elapsed
        })
        .collect();
    opens.sort();

    let bytes = std::fs::metadata(&path).unwrap().len();
    println!(
        "open of a full history, {rows} received rows of 1 B text: median {:?} of {REOPENS} \
         (all {opens:?}), file of {bytes} bytes",
        opens[REOPENS / 2]
    );
}
