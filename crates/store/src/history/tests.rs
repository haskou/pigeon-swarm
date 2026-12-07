// SPDX-License-Identifier: AGPL-3.0-only
//! The history module against a real keyed database: what a damaged or planted
//! row does to a page, a write and a delete, and the rows a write leaves. Rows
//! the module would never write are planted through `RawRecords`; there is no
//! public plant function.

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::send::fetched_lists::{ConfirmedSender, ListsFetched};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::mothers::{self, Account};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

use super::*;
use crate::database::Transaction;
use crate::test_fixture::real_keys;

/// The proof type of the sender token in these tests: one address.
struct Proof(SessionRecordAddress);

impl From<Proof> for SessionRecordAddress {
    fn from(proof: Proof) -> Self {
        proof.0
    }
}

fn account_a() -> Account {
    Account::of(mothers::provisioning_a())
}

fn account_b() -> Account {
    Account::of(mothers::provisioning_b())
}

fn id_of(account: &Account) -> AccountId {
    *account.keys().account_id()
}

/// The device 1 of `account`, as its verified `DeviceList` names it.
fn device_of(account: &Account) -> RemoteDevice {
    let device_id = DeviceId::new(1).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(device_id, mothers::device_auth_public_key())
        .unwrap();
    let list = account.device_list(1, &devices);
    VerifiedDeviceList::verify(&list, account.keys(), None)
        .unwrap()
        .active_device(device_id)
        .unwrap()
}

/// The token of a message that `account` sent and a list served in this open
/// confirmed.
fn confirmed(account: &Account) -> ConfirmedSender<Proof> {
    let device = device_of(account);
    let lists = ListsFetched::default();
    lists.record(Proof(SessionRecordAddress::of(&device).unwrap()));
    lists.confirm(&device).unwrap()
}

struct Fixture {
    _directory: tempfile::TempDir,
    database: Database,
}

fn fixture() -> Fixture {
    let (_, key, _) = real_keys("history unit test password");
    let directory = tempfile::tempdir().unwrap();
    let database = Database::create(&directory.path().join("profile.db"), &key).unwrap();
    Fixture {
        _directory: directory,
        database,
    }
}

fn send(database: &Database, account: &AccountId, text: &str) -> Result<(), StoreError> {
    database
        .transaction(|transaction| record_sent(transaction, account, 1_000, text.as_bytes()))
        .map(drop)
}

fn delete(transaction: &Transaction<'_>, account: &AccountId) -> Result<(), StoreError> {
    delete_conversation(transaction, account, &OutboxSettings::default(), 5_000)
}

fn texts(page: &Page) -> Vec<String> {
    let text = |message: &StoredMessage| String::from_utf8(message.text().to_vec()).unwrap();
    page.messages().iter().map(text).collect()
}

fn plant(database: &Database, name: &str, value: &[u8]) {
    RawRecords::put(database, name, value).unwrap();
}

fn stored(database: &Database, name: &str) -> Option<Vec<u8>> {
    database.get(name).unwrap().map(|value| value.to_vec())
}

fn damaged() -> StoreError {
    HistoryError::HistoryDamaged.into()
}

fn malformed() -> StoreError {
    HistoryError::HistoryMalformed.into()
}

#[test]
fn the_text_of_a_message_can_be_taken_out_whole_and_is_the_text_that_was_written() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    send(database, &account, "taken out").unwrap();

    let (messages, next) = page(database, &account, None, 5).unwrap().into_parts();

    assert_eq!(next, None);
    let [message] = <[StoredMessage; 1]>::try_from(messages).ok().unwrap();
    assert_eq!(message.text(), b"taken out");
    assert_eq!(message.into_text().as_slice(), b"taken out");
}

#[test]
fn a_message_is_one_row_at_the_next_index_and_the_counter_moves_up() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));

    send(database, &account, "first").unwrap();
    send(database, &account, "second").unwrap();

    let mut row = vec![0x01, 0x01];
    row.extend_from_slice(&1_000_u64.to_be_bytes());
    row.extend_from_slice(b"second");
    assert_eq!(
        stored(database, &names::message_name(&account, 1)),
        Some(row)
    );
    assert_eq!(
        stored(database, &names::counter_name(&account)),
        Some(2_u64.to_be_bytes().to_vec())
    );
    assert_eq!(
        database.names_with_prefix("history.").unwrap(),
        [
            names::message_name(&account, 0),
            names::message_name(&account, 1),
            names::counter_name(&account),
        ]
    );
}

#[test]
fn a_received_message_lands_under_the_account_of_the_confirmed_sender_only() {
    let fixture = fixture();
    let database = &fixture.database;
    let (sender, other) = (account_a(), id_of(&account_b()));
    let token = confirmed(&sender);

    database
        .transaction(|transaction| record_received(transaction, &token, 7, b"hello"))
        .unwrap();

    let from_sender = page(database, &id_of(&sender), None, 10).unwrap();
    assert_eq!(texts(&from_sender), ["hello"]);
    assert_eq!(from_sender.messages()[0].direction(), Direction::Received);
    assert_eq!(from_sender.messages()[0].time_ms(), 7);
    assert!(
        page(database, &other, None, 10)
            .unwrap()
            .messages()
            .is_empty()
    );
    assert_eq!(
        database.names_with_prefix("history.").unwrap(),
        [
            names::message_name(&id_of(&sender), 0),
            names::counter_name(&id_of(&sender)),
        ]
    );
}

#[test]
fn a_received_row_is_not_a_sent_message_and_a_sent_row_is() {
    let fixture = fixture();
    let database = &fixture.database;
    let sender = account_a();
    let token = confirmed(&sender);
    let account = id_of(&sender);
    database
        .transaction(|transaction| record_received(transaction, &token, 7, b"hello"))
        .unwrap();
    send(database, &account, "mine").unwrap();

    assert!(sent_message(database, &account, 0).unwrap().is_none());
    let sent = sent_message(database, &account, 1).unwrap().unwrap();
    assert_eq!(sent.text(), b"mine");
    assert_eq!(sent.direction(), Direction::Sent);
}

#[test]
fn a_sent_row_is_read_inside_a_transaction_that_has_just_written_it() {
    let fixture = fixture();
    let database = &fixture.database;
    let sender = account_a();
    let token = confirmed(&sender);
    let account = id_of(&sender);
    database
        .transaction(|transaction| record_received(transaction, &token, 7, b"hello"))
        .unwrap();

    let (received, sent) = database
        .transaction(|transaction| {
            record_sent(transaction, &account, 1_000, b"mine")?;
            Ok::<_, StoreError>((
                sent_message_in(transaction, &account, 0)?,
                sent_message_in(transaction, &account, 1)?,
            ))
        })
        .unwrap();

    assert!(received.is_none(), "a received row is not a sent message");
    assert_eq!(sent.unwrap().text(), b"mine");
}

#[test]
fn a_row_already_at_the_next_index_is_damage_and_nothing_is_written() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    let planted = encode_for_plant(Direction::Sent, "planted");
    plant(database, &names::message_name(&account, 0), &planted);

    assert_eq!(send(database, &account, "new"), Err(damaged()));

    assert_eq!(
        stored(database, &names::message_name(&account, 0)),
        Some(planted)
    );
    assert_eq!(stored(database, &names::counter_name(&account)), None);
}

fn encode_for_plant(direction: Direction, text: &str) -> Vec<u8> {
    record::encode(direction, 1, text.as_bytes())
        .unwrap()
        .to_vec()
}

#[test]
fn a_counter_that_is_not_eight_bytes_is_malformed_for_a_write_and_a_read() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    plant(
        database,
        &names::counter_name(&account),
        &[0, 0, 0, 0, 0, 0, 1],
    );

    assert_eq!(send(database, &account, "new"), Err(malformed()));
    assert_eq!(page(database, &account, None, 5).err(), Some(malformed()));
    assert_eq!(
        stored(database, &names::message_name(&account, 0)),
        None,
        "no row after the refusal"
    );
}

#[test]
fn a_counter_at_the_largest_value_refuses_the_write_before_any_row_is_made() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    plant(
        database,
        &names::counter_name(&account),
        &u64::MAX.to_be_bytes(),
    );

    assert_eq!(
        send(database, &account, "last"),
        Err(HistoryError::HistoryCounterOverflow.into())
    );

    assert_eq!(
        stored(database, &names::message_name(&account, u64::MAX)),
        None
    );
    assert_eq!(
        stored(database, &names::counter_name(&account)),
        Some(u64::MAX.to_be_bytes().to_vec())
    );
}

#[test]
fn the_last_index_a_counter_can_count_is_still_written() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    let before = u64::MAX - 1;
    plant(
        database,
        &names::counter_name(&account),
        &before.to_be_bytes(),
    );

    send(database, &account, "last").unwrap();

    assert!(stored(database, &names::message_name(&account, before)).is_some());
    assert_eq!(
        stored(database, &names::counter_name(&account)),
        Some(u64::MAX.to_be_bytes().to_vec())
    );
}

#[test]
fn a_text_the_writer_refuses_leaves_the_conversation_as_it_was() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    send(database, &account, "kept").unwrap();
    let too_long = "x".repeat(MAX_TEXT_BYTES + 1);

    for refused in ["", too_long.as_str()] {
        assert_eq!(send(database, &account, refused), Err(malformed()));
    }
    let not_utf8 =
        database.transaction(|transaction| record_sent(transaction, &account, 1, &[0xff]));
    assert_eq!(not_utf8, Err(malformed()));

    assert_eq!(
        texts(&page(database, &account, None, 10).unwrap()),
        ["kept"]
    );
}

/// The values the loader refuses, each a way a stored row differs from what the
/// writer writes.
fn bad_values() -> Vec<(&'static str, Vec<u8>)> {
    let header = |format: u8, direction: u8| {
        let mut bytes = vec![format, direction];
        bytes.extend_from_slice(&1_u64.to_be_bytes());
        bytes
    };
    let with = |mut bytes: Vec<u8>, text: &[u8]| {
        bytes.extend_from_slice(text);
        bytes
    };
    vec![
        ("another format", with(header(0x02, 0x01), b"a")),
        ("another direction", with(header(0x01, 0x03), b"a")),
        ("no text", header(0x01, 0x01)),
        (
            "text that is not utf-8",
            with(header(0x01, 0x01), &[0xc3, 0x28]),
        ),
        (
            "text over the limit",
            with(header(0x01, 0x01), &vec![b'x'; MAX_TEXT_BYTES + 1]),
        ),
        ("a header that stops short", vec![0x01, 0x01, 0, 0]),
        ("no bytes", Vec::new()),
    ]
}

#[test]
fn a_planted_row_the_writer_would_not_write_fails_the_whole_page() {
    for (what, bad) in bad_values() {
        let fixture = fixture();
        let (database, account) = (&fixture.database, id_of(&account_a()));
        send(database, &account, "good one").unwrap();
        send(database, &account, "to be replaced").unwrap();
        send(database, &account, "good two").unwrap();
        plant(database, &names::message_name(&account, 1), &bad);

        assert_eq!(
            page(database, &account, None, 3).err(),
            Some(malformed()),
            "{what}"
        );
        assert_eq!(
            texts(&page(database, &account, Some(Cursor::new(1)), 3).unwrap()),
            ["good one"],
            "{what}: a page that does not reach the row still reads"
        );
    }
}

#[test]
fn a_missing_row_inside_the_window_is_damage_and_one_outside_is_not_read() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    for text in ["a", "b", "c", "d"] {
        send(database, &account, text).unwrap();
    }
    RawRecords::delete(database, &names::message_name(&account, 1)).unwrap();

    assert_eq!(page(database, &account, None, 4).err(), Some(damaged()));
    assert_eq!(
        page(database, &account, None, 2).map(|page| texts(&page)),
        Ok(vec!["d".into(), "c".into()])
    );
    assert_eq!(
        page(database, &account, Some(Cursor::new(1)), 2).map(|page| texts(&page)),
        Ok(vec!["a".into()])
    );
    assert_eq!(
        page(database, &account, Some(Cursor::new(2)), 2).err(),
        Some(damaged())
    );
}

#[test]
fn a_counter_above_the_rows_there_are_is_damage() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    send(database, &account, "only").unwrap();
    plant(
        database,
        &names::counter_name(&account),
        &5_u64.to_be_bytes(),
    );

    assert_eq!(page(database, &account, None, 5).err(), Some(damaged()));
}

#[test]
fn a_delete_removes_what_exists_of_a_conversation_with_a_gap_and_a_stray_row_at_the_counter() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    let other = id_of(&account_b());
    for text in ["a", "b", "c"] {
        send(database, &account, text).unwrap();
    }
    send(database, &other, "kept").unwrap();
    // A gap at 1 and a row where the next message would go, both planted raw.
    RawRecords::delete(database, &names::message_name(&account, 1)).unwrap();
    plant(
        database,
        &names::message_name(&account, 3),
        &record::encode(Direction::Sent, 9, b"stray").unwrap(),
    );
    assert_eq!(page(database, &account, None, 3).err(), Some(damaged()));

    database
        .transaction(|transaction| delete(transaction, &account))
        .unwrap();

    let names = database.names_with_prefix("history.").unwrap();
    let account_prefix = names::conversation_prefix(&account);
    assert!(
        names.iter().all(|name| !name.starts_with(&account_prefix)),
        "no row and no counter of the account is left: {names:?}"
    );
    assert_eq!(
        texts(&page(database, &other, None, 5).unwrap()),
        ["kept"],
        "the other conversation is whole"
    );
    assert_eq!(
        texts(&page(database, &account, None, 5).unwrap()),
        Vec::<String>::new(),
        "the account reads as an empty conversation again"
    );
    send(database, &account, "again").unwrap();
    assert_eq!(
        texts(&page(database, &account, None, 5).unwrap()),
        ["again"]
    );
}

#[test]
fn a_counter_that_is_not_eight_bytes_is_not_repaired_by_a_delete() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    send(database, &account, "a").unwrap();
    plant(database, &names::counter_name(&account), &[1, 2, 3]);
    let rows_before = database.names_with_prefix("history.").unwrap();

    let result = database.transaction(|transaction| delete(transaction, &account));

    assert_eq!(result, Err(malformed()));
    assert_eq!(database.names_with_prefix("history.").unwrap(), rows_before);
}

#[test]
fn a_delete_of_a_conversation_with_no_message_changes_nothing() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    send(database, &id_of(&account_b()), "other").unwrap();
    let rows_before = database.names_with_prefix("history.").unwrap();

    database
        .transaction(|transaction| delete(transaction, &account))
        .unwrap();

    assert_eq!(database.names_with_prefix("history.").unwrap(), rows_before);
}

#[test]
fn the_page_types_name_no_debug_display_or_clone() {
    assert!(!implements!(StoredMessage: std::fmt::Debug));
    assert!(!implements!(StoredMessage: std::fmt::Display));
    assert!(!implements!(StoredMessage: Clone));
    assert!(!implements!(Page: std::fmt::Debug));
    assert!(!implements!(Page: Clone));
    assert!(implements!(Cursor: std::fmt::Debug), "the probe works");
}
