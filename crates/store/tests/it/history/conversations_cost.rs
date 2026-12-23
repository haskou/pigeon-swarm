// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of the first page of the list of conversations (ADR 0028 section 2.10, "Conversation
//! list"): one range read of the counters of every conversation, the order of the whole list,
//! and the contact and newest message of each of the 16 rows of the page. Two shapes of a
//! profile: 10 000 conversations of one row, and 16 conversations of 100 rows, and a third with
//! the first shape and a newest text of one byte, which leaves the cost of the order and the
//! contacts alone. Each contact of the page has the longest local name and the largest trust
//! record, whose two reads for each row are also timed alone. The 16 newest conversations are the
//! ones of real contacts (a signed document each) and their newest message is of the longest text;
//! the other conversations belong to accounts with no contact, which the page leaves out. Printed
//! and never asserted (a wall clock is not a test oracle): run by hand in the release profile with
//! `--ignored --nocapture --test-threads=1`. What the tests assert is what the fill built and what
//! the page returned.

use std::time::{Duration, Instant};

use pigeon_core::contacts::trust::{TrustRead, TrustState};
use pigeon_core::history::settings::HistorySettings;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_pq::PQ_PUBLIC_KEY_LEN;
use pigeon_crypto::mothers;
use pigeon_proto::identity_records::MAX_DISPLAY_NAME_BYTES;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_store::correspondents::trust;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::history::{self, CONVERSATION_PAGE_ROWS, SentRow};
use pigeon_store::local_names::{self, LocalName};

use super::support::{account_number, store_real_contact};
use crate::shared::Profile;

/// How many times the first page is read; the median is the figure.
const READS: usize = 5;
/// The contacts of the page: the newest conversations.
const PAGE: usize = CONVERSATION_PAGE_ROWS;
/// The conversations of the first shape.
const MANY: u32 = 10_000;
/// The rows of each conversation of the second shape.
const ROWS_EACH: u64 = 100;
/// The time of the oldest conversation, in milliseconds.
const BASE_MS: u64 = 1_800_000_000_000;

/// Stores `rows` sent messages to each of `accounts`, oldest first at the times `first_ms`,
/// `first_ms + 1`, and so on: one byte of text each, but the newest, which is the text given with
/// its account.
fn send(database: &Database, accounts: &[(AccountId, &[u8])], rows: u64, first_ms: u64) {
    for chunk in accounts.chunks(500) {
        database
            .transaction(|transaction| {
                for (account, newest) in chunk {
                    for row in 0..rows {
                        let text = if row + 1 == rows {
                            newest
                        } else {
                            b"a".as_slice()
                        };
                        history::record_sent(
                            transaction,
                            &HistorySettings::default(),
                            account,
                            first_ms + row,
                            text,
                            &SentRow::to_one_device(),
                        )?;
                    }
                }
                Ok::<(), StoreError>(())
            })
            .unwrap();
    }
}

/// Reads the first page of 16 rows `READS` times: the sorted times and the page of the last read.
fn read_first_page(profile: &Profile) -> (Vec<Duration>, history::ConversationList) {
    let mut times = Vec::new();
    let mut newest_read = None;
    for _ in 0..READS {
        let started = Instant::now();
        let page = profile
            .database
            .transaction(|transaction| history::conversations_in(transaction, 0, PAGE))
            .unwrap();
        times.push(started.elapsed());
        newest_read = Some(page);
    }
    times.sort();
    (times, newest_read.unwrap())
}

/// Gives the contact `account` the longest local name and the largest trust record: verified, a
/// changed key and an acknowledged one.
fn name_and_verify(database: &Database, account: &AccountId) {
    let name = LocalName::new(&"n".repeat(MAX_DISPLAY_NAME_BYTES)).unwrap();
    let (conflict, acknowledged) = ([1; PQ_PUBLIC_KEY_LEN], [2; PQ_PUBLIC_KEY_LEN]);
    let state = TrustState::new(true, Some(&conflict), Some(&acknowledged)).unwrap();
    database
        .transaction(|transaction| local_names::set_in(transaction, account, &name))
        .unwrap();
    let digits = pigeon_crypto::hex::encode(account.as_bytes());
    database
        .put(&format!("trust.v1.{digits}"), &trust::encode_state(&state))
        .unwrap();
}

/// The median time of the two reads that the name and the trust of the `accounts` of a page take.
fn time_names_and_trust(database: &Database, accounts: &[AccountId]) -> Duration {
    let mut times: Vec<Duration> = (0..READS)
        .map(|_| {
            let started = Instant::now();
            database
                .transaction(|transaction| {
                    for account in accounts {
                        assert!(local_names::load_in(transaction, account)?.is_some());
                        assert!(trust::load_in(transaction, account)?.is_stored());
                    }
                    Ok::<(), StoreError>(())
                })
                .unwrap();
            started.elapsed()
        })
        .collect();
    times.sort();
    times[READS / 2]
}

/// Fills `strangers` conversations of `rows_each` rows with no contact, then the `PAGE` real
/// ones, each with the newest message `newest`, and prints the cost of the first page.
fn measure(label: &str, strangers: u32, rows_each: u64, newest: &str) {
    let started = Instant::now();
    let profile = Profile::new();
    let pq_hash = *mothers::account_keys_a().unwrap().pq_key_hash();
    let older: Vec<(AccountId, &[u8])> = (0..strangers)
        .map(|number| (account_number(b's', number, &pq_hash), b"a".as_slice()))
        .collect();
    send(&profile.database, &older, rows_each, BASE_MS);
    let page_accounts: Vec<(AccountId, &[u8])> = (0..u32::try_from(PAGE).unwrap())
        .map(|number| {
            (
                store_real_contact(&profile.database, number),
                newest.as_bytes(),
            )
        })
        .collect();
    send(
        &profile.database,
        &page_accounts,
        rows_each,
        BASE_MS + 10_000,
    );
    let contacts: Vec<AccountId> = page_accounts.iter().map(|(account, _)| *account).collect();
    for account in &contacts {
        name_and_verify(&profile.database, account);
    }
    let filled = started.elapsed();
    let bytes = std::fs::metadata(&profile.path).unwrap().len();

    let (times, list) = read_first_page(&profile);
    let extra = time_names_and_trust(&profile.database, &contacts);

    assert_eq!(list.order().len(), PAGE + strangers as usize);
    assert_eq!(
        list.rows().len(),
        PAGE,
        "every row of the page is a real contact"
    );
    assert!(
        list.rows()
            .iter()
            .all(|row| row.newest().text().len() == newest.len()
                && row.local_name().is_some()
                && row.trust().is_some_and(TrustRead::changed))
    );
    println!(
        "{label}: first page of {PAGE} rows of {} conversations, median {:?} of {READS} (all \
         {times:?}), of it the local names and the trust records {extra:?}; filled in {filled:?}, file of {bytes} bytes",
        list.order().len(),
        times[READS / 2]
    );
}

#[test]
#[ignore = "measurement of the cost of the first page, run by hand in the release profile"]
fn measure_the_first_page_of_ten_thousand_conversations_of_one_row() {
    measure(
        "10000 conversations of 1 row, longest newest text",
        MANY - u32::try_from(PAGE).unwrap(),
        1,
        &"a".repeat(MAX_TEXT_BYTES),
    );
}

#[test]
#[ignore = "measurement of the cost of the first page, run by hand in the release profile"]
fn measure_the_first_page_of_sixteen_conversations_of_a_hundred_rows() {
    measure(
        "16 conversations of 100 rows, longest newest text",
        0,
        ROWS_EACH,
        &"a".repeat(MAX_TEXT_BYTES),
    );
}

#[test]
#[ignore = "measurement of the cost of the first page, run by hand in the release profile"]
fn measure_the_first_page_of_ten_thousand_conversations_of_one_row_of_one_byte() {
    measure(
        "10000 conversations of 1 row, newest text of 1 byte",
        MANY - u32::try_from(PAGE).unwrap(),
        1,
        "a",
    );
}
