// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of two calls on a history of received texts at its bound. The open of the history with
//! the most rows: texts of one byte (a received row has no pointer, so it is the smallest charge,
//! and the profile bound holds the most rows of them). The mark of a conversation at its bound, of
//! the longest texts and of texts of one byte, up to three places. The shapes of sent rows are in
//! `tests/it/history/unlock.rs`; these need the token of a confirmed sender, which only a unit
//! test can mint. Printed and never asserted; run by hand in the release profile with
//! `--release --run-ignored only --no-capture --test-threads=1`.

use std::time::{Duration, Instant};

use super::*;

const ROWS_PER_TRANSACTION: usize = 500;
const REOPENS: usize = 5;

/// Appends received messages of `text` to the conversation of `sender` until the bound refuses one
/// more; returns how many rows it wrote.
fn fill(database: &Database, sender: &Account, text: &[u8]) -> u64 {
    let token = confirmed(sender);
    let mut written = 0;
    loop {
        let (rows, full) = database
            .transaction(|transaction| {
                for row in 0..ROWS_PER_TRANSACTION {
                    match record_received(transaction, &defaults(), &token, 1, RowId::fresh(), text)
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
    let rows = fill(&database, &account_a(), b"a") + fill(&database, &account_b(), b"a");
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

/// The median and every time of `REOPENS` marks of the unread conversation with `account` up to
/// its message at `index`: the counter is put back between two marks.
fn time_marks(database: &Database, account: &AccountId, index: u64) -> (Duration, Vec<Duration>) {
    let last = page(database, account, Some(Cursor::new(index + 1)), 1).unwrap();
    let place = last.messages()[0].place();
    let name = names::counter_name(account.as_bytes());
    let unread = stored(database, &name).unwrap();
    let mut marks: Vec<Duration> = (0..REOPENS)
        .map(|_| {
            plant(database, &name, &unread);
            let started = Instant::now();
            database
                .transaction(|transaction| mark_read_in(transaction, account, place))
                .unwrap();
            started.elapsed()
        })
        .collect();
    assert_ne!(stored(database, &name).unwrap(), unread);
    plant(database, &name, &unread);
    marks.sort();
    (marks[REOPENS / 2], marks)
}

#[test]
#[ignore = "measurement of the mark time, run by hand in the release profile"]
fn measure_a_mark_in_a_conversation_of_received_texts_at_its_bound() {
    for (label, text) in [
        ("the longest texts", vec![b'a'; MAX_TEXT_BYTES]),
        ("texts of one byte", b"a".to_vec()),
    ] {
        let fixture = fixture();
        let (database, sender) = (&fixture.database, account_a());
        let rows = fill(database, &sender, &text);
        for (place, index) in [
            ("the newest message", rows - 1),
            ("the newest but one", rows - 2),
            ("the middle", rows / 2),
        ] {
            let (median, marks) = time_marks(database, &id_of(&sender), index);
            println!("{label}, {rows} rows: a mark of {place}, median {median:?} (all {marks:?})");
        }
    }
}
