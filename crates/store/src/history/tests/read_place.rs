// SPDX-License-Identifier: AGPL-3.0-only
//! The place up to which the user read a conversation, against a real keyed database: what a mark
//! leaves unread, what it refuses, and that it changes the counter of its conversation alone.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::state::Admission;

use super::*;
use crate::outbox::{QueuedCopy, Route, SealedBlob, enqueue_in};
use crate::seen_messages::{OwedAck, insert_owed_in, insert_shown_in};

/// Writes one row for each letter of `ways` to the conversation with `person`, oldest first: `s`
/// is a sent message and `r` a received one.
fn write(database: &Database, person: &Account, ways: &str) {
    let token = confirmed(person);
    database
        .transaction(|transaction| {
            for way in ways.chars() {
                if way == 'r' {
                    record_received(transaction, &defaults(), &token, 1, RowId::fresh(), b"text")?;
                } else {
                    let sent = SentRow::to_one_device();
                    record_sent(transaction, &defaults(), &id_of(person), 1, b"text", &sent)?;
                }
            }
            Ok::<_, StoreError>(())
        })
        .unwrap();
}

/// The place of the message at `index` of the conversation with `account`.
fn place_of(database: &Database, account: &AccountId, index: u64) -> MessagePlace {
    let page = page(database, account, Some(Cursor::new(index + 1)), 1).unwrap();
    page.messages()[0].place()
}

fn mark(database: &Database, account: &AccountId, place: MessagePlace) -> Result<(), StoreError> {
    database.transaction(|transaction| mark_read_in(transaction, account, place))
}

/// Marks the conversation with `account` as read up to its message at `index`.
fn mark_index(database: &Database, account: &AccountId, index: u64) {
    mark(database, account, place_of(database, account, index)).unwrap();
}

/// The first index not read yet of the conversation with `account` and its unread messages.
fn place_and_unread(database: &Database, account: &AccountId) -> (u64, u64) {
    let held = counter::read(database, account.as_bytes()).unwrap();
    (held.read(), held.unread())
}

/// Every record of the profile with its value, in name order.
fn records(database: &Database) -> Vec<(String, Option<Vec<u8>>)> {
    let names = database.names_with_prefix("").unwrap();
    names
        .into_iter()
        .map(|name| (name.clone(), stored(database, &name)))
        .collect()
}

fn unknown() -> StoreError {
    HistoryError::MessageUnknown.into()
}

#[test]
fn a_mark_leaves_the_received_messages_after_it() {
    let fixture = fixture();
    let (database, person) = (&fixture.database, account_a());
    let account = id_of(&person);
    write(database, &person, "rsrrsrsr");
    assert_eq!(place_and_unread(database, &account), (0, 5));

    mark_index(database, &account, 2);
    assert_eq!(place_and_unread(database, &account), (3, 3));

    mark_index(database, &account, 4);
    assert_eq!(place_and_unread(database, &account), (5, 2));
}

#[test]
fn a_message_that_is_written_after_a_mark_is_unread_when_it_was_received() {
    let fixture = fixture();
    let (database, person) = (&fixture.database, account_a());
    let account = id_of(&person);
    write(database, &person, "rr");
    mark_index(database, &account, 1);
    assert_eq!(place_and_unread(database, &account), (2, 0));

    write(database, &person, "sr");

    assert_eq!(place_and_unread(database, &account), (2, 1));
}

#[test]
fn a_mark_never_moves_the_place_back() {
    let fixture = fixture();
    let (database, person) = (&fixture.database, account_a());
    let account = id_of(&person);
    write(database, &person, "rrrr");
    mark_index(database, &account, 2);
    let before = records(database);

    for late in [0, 1, 2] {
        mark_index(database, &account, late);
        assert_eq!(records(database), before, "a mark up to message {late}");
    }
}

#[test]
fn a_mark_of_the_newest_message_reads_no_other_row() {
    let fixture = fixture();
    let (database, person) = (&fixture.database, account_a());
    let account = id_of(&person);
    write(database, &person, "rrrr");
    let newest = place_of(database, &account, 3);
    plant(database, &names::message_name(&account, 1), b"no row");

    mark(database, &account, newest).unwrap();

    assert_eq!(place_and_unread(database, &account), (4, 0));
}

#[test]
fn a_mark_in_the_middle_of_a_damaged_run_fails_and_writes_nothing() {
    for (what, error) in [
        ("a malformed row", malformed()),
        ("a missing row", damaged()),
    ] {
        let fixture = fixture();
        let (database, person) = (&fixture.database, account_a());
        let account = id_of(&person);
        write(database, &person, "rrrrrr");
        let middle = place_of(database, &account, 2);
        for index in [1, 4] {
            let name = names::message_name(&account, index);
            if error == malformed() {
                plant(database, &name, b"no row");
            } else {
                RawRecords::delete(database, &name).unwrap();
            }
        }
        let before = records(database);

        assert_eq!(mark(database, &account, middle), Err(error), "{what}");

        assert_eq!(records(database), before, "{what}");
    }
}

#[test]
fn a_named_message_that_is_damaged_marks_nothing() {
    let fixture = fixture();
    let (database, person) = (&fixture.database, account_a());
    let account = id_of(&person);
    write(database, &person, "rrr");
    let newest = place_of(database, &account, 2);
    let name = names::message_name(&account, 2);

    plant(database, &name, b"no row");
    assert_eq!(mark(database, &account, newest), Err(malformed()));
    RawRecords::delete(database, &name).unwrap();
    assert_eq!(mark(database, &account, newest), Err(damaged()));

    assert_eq!(place_and_unread(database, &account), (0, 3));
}

#[test]
fn marks_one_by_one_and_one_mark_give_the_same_count() {
    let fixture = fixture();
    let (database, stepped, at_once) = (&fixture.database, account_a(), account_b());
    let ways = "rrs".repeat(90);
    write(database, &stepped, &ways);
    write(database, &at_once, &ways);
    assert_eq!(place_and_unread(database, &id_of(&stepped)), (0, 180));

    for index in 0..240 {
        mark_index(database, &id_of(&stepped), index);
    }
    mark_index(database, &id_of(&at_once), 239);

    assert_eq!(place_and_unread(database, &id_of(&stepped)), (240, 20));
    assert_eq!(place_and_unread(database, &id_of(&at_once)), (240, 20));
}

#[test]
fn a_place_of_another_chat_of_a_deleted_chat_and_of_a_stray_row_is_unknown_and_writes_nothing() {
    let fixture = fixture();
    let (database, person, other) = (&fixture.database, account_a(), account_b());
    let account = id_of(&person);
    write(database, &person, "rrr");
    let deleted = place_of(database, &account, 1);
    database
        .transaction(|transaction| delete(transaction, &account))
        .unwrap();
    write(database, &person, "rrr");
    write(database, &other, "rrrr");
    let stray = RowId::fresh();
    let value = record::encode(Direction::Received, 1, &stray, b"stray").unwrap();
    plant(database, &names::message_name(&account, 3), &value);
    let before = records(database);

    for (what, place) in [
        ("another chat", place_of(database, &id_of(&other), 1)),
        (
            "another chat, past the end",
            place_of(database, &id_of(&other), 3),
        ),
        ("a deleted chat", deleted),
        ("a stray row", MessagePlace::new(3, stray)),
        ("the largest index", MessagePlace::new(u64::MAX, stray)),
    ] {
        assert_eq!(mark(database, &account, place), Err(unknown()), "{what}");
        assert_eq!(records(database), before, "{what}");
    }
}

#[test]
fn a_mark_on_an_empty_chat_creates_no_counter() {
    let fixture = fixture();
    let (database, person) = (&fixture.database, account_a());
    write(database, &person, "r");
    let place = place_of(database, &id_of(&person), 0);
    let empty = id_of(&account_b());

    assert_eq!(mark(database, &empty, place), Err(unknown()));

    assert_eq!(
        stored(database, &names::counter_name(empty.as_bytes())),
        None
    );
}

#[test]
fn a_mark_changes_the_counter_of_its_chat_and_no_other_record() {
    let fixture = fixture();
    let (database, person, other) = (&fixture.database, account_a(), account_b());
    let account = id_of(&person);
    write(database, &person, "rsrr");
    write(database, &other, "rr");
    let copy = QueuedCopy::new(
        MessageId::fresh(),
        5,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index: 1 },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    let address = SessionRecordAddress::of(&device_of(&person)).unwrap();
    database
        .transaction(|transaction| {
            let outbox = OutboxSettings::default();
            enqueue_in(transaction, &outbox, &address, &copy, Admission::Message)?;
            insert_shown_in(transaction, &account, &MessageId::fresh(), 5, 5_000)?;
            let owed = OwedAck::new(6, 6_000, [1; 32], DeviceId::new(1).unwrap(), vec![1]);
            insert_owed_in(transaction, &account, &MessageId::fresh(), &owed)
        })
        .unwrap();
    let place = place_of(database, &account, 2);
    let before = records(database);

    mark(database, &account, place).unwrap();

    let after = records(database);
    let changed: Vec<&str> = after
        .iter()
        .zip(&before)
        .filter(|(after, before)| after != before)
        .map(|((name, _), _)| name.as_str())
        .collect();
    assert_eq!(after.len(), before.len());
    assert_eq!(changed, [names::counter_name(account.as_bytes())]);
}

#[test]
fn the_place_and_the_count_are_the_same_after_a_reopen() {
    let (_, key, _) = real_keys("history read place password");
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let (person, account) = (account_a(), id_of(&account_a()));
    let database = Database::create(&path, &key).unwrap();
    write(&database, &person, "rrsrr");
    mark_index(&database, &account, 1);
    assert_eq!(place_and_unread(&database, &account), (2, 2));
    drop(database);

    let database = Database::open(&path, &key).unwrap();

    assert_eq!(place_and_unread(&database, &account), (2, 2));
}
