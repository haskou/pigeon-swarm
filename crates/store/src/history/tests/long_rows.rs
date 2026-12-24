// SPDX-License-Identifier: AGPL-3.0-only
//! Rows with a text above the limit of a text, as a profile holds them when the limit was higher
//! at the time they were written: such a text does not read back any more, and it blocks no open,
//! no message of another chat and no delete, neither of its own chat nor of another.

use pigeon_core::message_requests::AccountBytes;
use pigeon_core::outbox::MessageId;
use pigeon_crypto::hex;

use super::*;
use crate::contact_removal::delete_contact_in;
use crate::contacts;
use crate::message_requests;
use crate::message_requests::tests::fixtures::{Stranger, plant_request, plant_text};
use crate::outbox::{NewUnsentText, store_unsent_in};
use crate::test_fixture::Profile;

/// The most bytes a text could have before the limit was lowered to `MAX_TEXT_BYTES`.
const LONG_TEXT: usize = 257_991;

/// What a row adds when its text of one byte becomes one of [`LONG_TEXT`] bytes.
const ADDED: u64 = LONG_TEXT as u64 - 1;

/// Writes the row `name`, whose value ends with the text `short`, again with a text of
/// [`LONG_TEXT`] bytes.
fn lengthen(database: &Database, name: &str, short: &[u8]) {
    let mut value = stored(database, name).unwrap();
    assert!(value.ends_with(short), "{name} ends with its text");
    value.truncate(value.len() - short.len());
    value.resize(value.len() + LONG_TEXT, b'x');
    plant(database, name, &value);
}

/// Adds `added` to the big-endian sum of value bytes at `at` in the row `name`.
fn add_to_sum(database: &Database, name: &str, at: usize, added: u64) {
    let mut value = stored(database, name).unwrap();
    let sum = u64::from_be_bytes(value[at..at + 8].try_into().unwrap());
    value[at..at + 8].copy_from_slice(&(sum + added).to_be_bytes());
    plant(database, name, &value);
}

/// Makes the one message of the chat with `account`, a text of one byte, a long one, with its
/// counter and the total of the profile as the writer of such a text left them.
fn lengthen_chat(database: &Database, account: &AccountId) {
    lengthen(database, &names::message_name(account, 0), b"a");
    add_to_sum(
        database,
        &names::counter_name(account.as_bytes()),
        17,
        ADDED,
    );
    add_to_sum(database, names::TOTAL_NAME, 9, ADDED);
}

/// A message of one byte to `account` that its send took to the most devices.
fn send_to_the_most_devices(database: &Database, account: &AccountId) {
    let row = SentRow {
        id: RowId::fresh(),
        devices: 127,
        copies: vec![(1, MessageId::fresh())],
    };
    database
        .transaction(|transaction| record_sent(transaction, &defaults(), account, 1, b"a", &row))
        .unwrap();
}

/// Stores a long unsent text for `account`.
fn plant_long_unsent(database: &Database, account: &AccountId) {
    let new = NewUnsentText {
        id: RowId::fresh(),
        time_ms: 1,
        network: b"public",
        text: b"a",
    };
    database
        .transaction(|transaction| {
            store_unsent_in(transaction, &OutboxSettings::default(), account, &new, None)
        })
        .unwrap();
    let [name] = <[String; 1]>::try_from(database.names_with_prefix("outbox.u.").unwrap()).unwrap();
    lengthen(database, &name, b"a");
    let mut value = stored(database, &name).unwrap();
    let length_at = value.len() - LONG_TEXT - 4;
    value[length_at..length_at + 4]
        .copy_from_slice(&u32::try_from(LONG_TEXT).unwrap().to_be_bytes());
    plant(database, &name, &value);
}

/// The rows that name `account`, without the tombstone of a contact, which stays on purpose.
fn rows_of(database: &Database, account: &AccountBytes) -> Vec<String> {
    let digits = hex::encode(account);
    database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .filter(|name| name.contains(&digits) && !name.starts_with("contact.tombstone."))
        .collect()
}

#[test]
fn a_row_longer_than_the_limit_blocks_no_open_and_no_delete() {
    let mut profile = Profile::new();
    let (sent, received, other) = (Stranger::new(5), account_a(), Stranger::new(2));
    let (contact, request) = (Stranger::new(3), Stranger::new(4));
    let received_id = id_of(&received);
    let database = &profile.database;
    send_to_the_most_devices(database, &sent.account);
    let token = confirmed(&received);
    database
        .transaction(|transaction| {
            record_received(transaction, &defaults(), &token, 1, RowId::fresh(), b"a")
        })
        .unwrap();
    contacts::replace(database, &contact.account, None, &contact.contact()).unwrap();
    send_to_the_most_devices(database, &contact.account);
    for account in [&sent.account, &received_id, &contact.account] {
        lengthen_chat(database, account);
    }
    plant_long_unsent(database, &contact.account);
    plant_request(database, &request, 1, false, &[]);
    plant_text(database, &request);
    let [text] =
        <[String; 1]>::try_from(database.names_with_prefix("message-request.v1.t.").unwrap())
            .unwrap();
    lengthen(database, &text, b"may I write to you?");

    profile.restart();
    let database = &profile.database;

    send(database, &other.account, "another chat").unwrap();
    // The delete of the other chat first: it counts the profile again from every long chat.
    for account in [&other.account, &sent.account, &received_id] {
        database
            .transaction(|transaction| delete(transaction, account))
            .unwrap();
        assert_eq!(
            rows_of(database, account.as_bytes())
                .iter()
                .filter(|name| name.starts_with("history."))
                .count(),
            0
        );
    }
    database
        .transaction(|transaction| {
            message_requests::delete_in(
                transaction,
                &OutboxSettings::default(),
                request.account.as_bytes(),
                1,
            )
        })
        .unwrap();
    assert_eq!(
        rows_of(database, request.account.as_bytes()),
        Vec::<String>::new()
    );
    database
        .transaction(|transaction| {
            delete_contact_in(transaction, &OutboxSettings::default(), &contact.account, 1)
        })
        .unwrap();
    assert_eq!(
        rows_of(database, contact.account.as_bytes()),
        Vec::<String>::new()
    );
    assert_eq!(
        database.names_with_prefix("history.").unwrap(),
        Vec::<String>::new(),
        "no message, pointer, counter or total is left"
    );
}
