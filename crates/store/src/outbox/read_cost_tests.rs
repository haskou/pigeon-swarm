// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of the reads of a send and of a history page over a queue of large
//! copies (ADR 0021 section 2.6.2, "How the caps and the delivery states are
//! read"): the names of the queued range, the count caps, the sum of the stored
//! lengths and the delivery states of 50 copies, over 250 copies of 4 KiB and
//! 250 of 256 KiB; and the cost of the reads of the texts of kept messages at a
//! drain (section 2.6.2, "Pending"). Printed, never asserted (a wall clock is
//! not a test oracle); run by hand in the release profile:
//!
//! ```text
//! ./dev cargo test --release -p pigeon-store --lib -- --ignored --nocapture --test-threads=1 \
//!   outbox::read_cost_tests
//! ```

use std::time::{Duration, Instant};

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::Admission;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers;
use pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

use super::names::QUEUED_PREFIX;
use super::queue::counted_bytes;
use super::test_support::{Profile, address_of};
use super::{
    QueuedCopy, Route, SealedBlob, check_room, enqueue_in, state_of_copy, states_of_copies,
};
use crate::database::{Database, RawRecords};
use crate::error::{HistoryError, StoreError};
use crate::history;

/// Copies of each size.
const COPIES: u16 = 250;

/// The small blob: 4 KiB.
const SMALL_BLOB: usize = 4096;

/// The devices the copies are spread over, so no per-device cap refuses them.
const DEVICES: u8 = 4;

/// How many times each read is timed; the median is printed.
const RUNS: usize = 5;

/// The delivery states of a default history page.
const PAGE: usize = 50;

/// The id of copy `number`.
fn id_of(number: u16) -> MessageId {
    let mut bytes = [0xEE; 16];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

/// The median of `RUNS` runs of `read`.
fn median(mut read: impl FnMut()) -> Duration {
    let mut runs: Vec<Duration> = (0..RUNS)
        .map(|_| {
            let started = Instant::now();
            read();
            started.elapsed()
        })
        .collect();
    runs.sort();
    runs[RUNS / 2]
}

#[test]
#[ignore = "measurement of the reads over large queued copies, run by hand in the release profile"]
fn measure_the_reads_of_a_send_and_a_page_over_large_queued_copies() {
    let profile = Profile::new();
    let database = &profile.database;
    let settings = OutboxSettings::default();
    let devices: Vec<_> = (1..=DEVICES)
        .map(|device| address_of(device, mothers::device_auth_public_key()))
        .collect();
    for number in 0..2 * COPIES {
        let blob = if number % 2 == 0 {
            SMALL_BLOB
        } else {
            MAX_BLOB_BYTES
        };
        let copy = QueuedCopy::new(
            id_of(number),
            1_800_000_000,
            Route::Mailbox { network: vec![1] },
            Attempt::Control,
            SealedBlob::for_tests(&vec![0x5A; blob]),
        )
        .unwrap();
        let device = &devices[usize::from(number) % devices.len()];
        database
            .transaction(|transaction| {
                enqueue_in(transaction, &settings, device, &copy, Admission::Control)
            })
            .unwrap();
    }
    let sender = address_of(DEVICES + 1, mothers::device_auth_public_key());
    let page: Vec<MessageId> = (0..PAGE)
        .map(|n| id_of(u16::try_from(2 * n).unwrap()))
        .collect();

    let names = median(|| {
        assert_eq!(
            RawRecords::names_with_prefix(database, QUEUED_PREFIX)
                .unwrap()
                .len(),
            usize::from(2 * COPIES)
        );
    });
    let count = median(|| {
        check_room(database, &settings, &sender, Admission::Control).unwrap();
    });
    let sum = median(|| {
        assert!(counted_bytes(database).unwrap() > 0);
    });
    let one_by_one = median(|| {
        for id in &page {
            assert!(state_of_copy(database, id).unwrap().is_some());
        }
    });
    println!(
        "{COPIES} copies of {SMALL_BLOB} bytes and {COPIES} of {MAX_BLOB_BYTES} bytes, median of \
         {RUNS}: names of the queued range {names:?}, count caps (check_room) {count:?}, sum of \
         the stored lengths {sum:?}, {PAGE} delivery states one by one {one_by_one:?}"
    );
    let mut answered = 0;
    let batch = median(|| {
        answered = states_of_copies(database, &page).unwrap().len();
    });
    println!("{PAGE} delivery states in one batch {batch:?} ({answered} answered)");
}

/// The devices each kept text is kept for in the drain measurement: sixteen
/// rows for each text, about 17 000 for a full history of the longest texts, which is
/// more than the caps of the outbox let a profile hold.
const KEPT_DEVICES: usize = 16;

/// Appends texts of the longest length to the conversation with `account` until
/// its bound refuses one more; returns the history indexes.
fn fill_conversation(database: &Database, account: &AccountId) -> Vec<u64> {
    let settings = HistorySettings::default();
    let text = "a".repeat(MAX_TEXT_BYTES);
    let mut indexes = Vec::new();
    loop {
        let written = database.transaction(|transaction| {
            history::record_sent(
                transaction,
                &settings,
                account,
                1,
                text.as_bytes(),
                &crate::history::SentRow::to_one_device(),
            )
        });
        match written {
            Ok(index) => indexes.push(index),
            Err(StoreError::History(HistoryError::HistoryFull(_))) => return indexes,
            Err(other) => panic!("the fill failed: {other:?}"),
        }
    }
}

fn timed(read: impl FnOnce()) -> Duration {
    let started = Instant::now();
    read();
    started.elapsed()
}

/// The pass that settles the kept texts reads, for each kept row, the sent
/// message of its history index; a text kept for several devices of an account
/// has one kept row per device. Three passes over the history at its profile
/// bound in texts of the longest length, each kept for sixteen devices: every
/// kept row reads its whole message, device after device (the pass as it reads
/// today); each message is read once; and each kept row's message is read by
/// its name alone, which reads no value but cannot tell a sent message from a
/// received or a malformed row at that index.
#[test]
#[ignore = "measurement of the reads of the texts of kept messages, run by hand in the release profile"]
fn measure_the_reads_of_the_texts_of_kept_messages() {
    let profile = Profile::new();
    let database = &profile.database;
    let accounts = [
        *mothers::account_keys_a().unwrap().account_id(),
        *mothers::account_keys_b().unwrap().account_id(),
    ];
    let texts: Vec<(AccountId, u64)> = accounts
        .iter()
        .flat_map(|account| {
            fill_conversation(database, account)
                .into_iter()
                .map(move |index| (*account, index))
        })
        .collect();
    let names: Vec<String> = RawRecords::names_with_prefix(database, "history.v1.")
        .unwrap()
        .into_iter()
        .filter(|name| name.contains(".m."))
        .collect();
    assert_eq!(names.len(), texts.len());

    let every_row = timed(|| {
        for _ in 0..KEPT_DEVICES {
            for (account, index) in &texts {
                assert!(
                    history::sent_message(database, account, *index)
                        .unwrap()
                        .is_some()
                );
            }
        }
    });
    let once_each = timed(|| {
        for (account, index) in &texts {
            assert!(
                history::sent_message(database, account, *index)
                    .unwrap()
                    .is_some()
            );
        }
    });
    let by_name = timed(|| {
        for _ in 0..KEPT_DEVICES {
            for name in &names {
                assert_eq!(
                    RawRecords::names_with_prefix(database, name).unwrap().len(),
                    1
                );
            }
        }
    });
    println!(
        "{} texts of {MAX_TEXT_BYTES} bytes kept for {KEPT_DEVICES} devices ({} kept rows): every \
         kept row reads its message {every_row:?}, each message read once {once_each:?}, each kept \
         row's message read by its name alone {by_name:?}",
        texts.len(),
        texts.len() * KEPT_DEVICES
    );
}
