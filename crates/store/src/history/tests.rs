// SPDX-License-Identifier: AGPL-3.0-only
//! The history module against a real keyed database: what a damaged or planted
//! row does to a page, a write and a delete, and the rows a write leaves. Rows
//! the module would never write are planted through `RawRecords`; there is no
//! public plant function.

use pigeon_core::history::charge::{Room, Scope, Usage};
use pigeon_core::history::settings::{HistorySettings, HistoryValues};
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::send::fetched_lists::{ConfirmedSender, ListsFetched};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::mothers::{self, Account};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

use super::counter::{Counter, Tallies};
use super::*;
use crate::database::Transaction;
use crate::test_fixture::real_keys;

/// The proof type of the sender token in these tests: one address.
pub(super) struct Proof(SessionRecordAddress);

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
pub(super) fn confirmed(account: &Account) -> ConfirmedSender<Proof> {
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

fn defaults() -> HistorySettings {
    HistorySettings::default()
}

fn send(database: &Database, account: &AccountId, text: &str) -> Result<(), StoreError> {
    send_under(database, &defaults(), account, text)
}

fn send_under(
    database: &Database,
    settings: &HistorySettings,
    account: &AccountId,
    text: &str,
) -> Result<(), StoreError> {
    database
        .transaction(|transaction| {
            record_sent(
                transaction,
                settings,
                account,
                1_000,
                text.as_bytes(),
                &crate::history::SentRow::to_one_device(),
            )
        })
        .map(drop)
}

/// The value bytes a sent row with a `text_len` byte text adds to its scopes when its send
/// reaches one device: the row and its pointer.
fn sent_bytes(text_len: usize) -> u64 {
    sent_row_bytes(record::value_len(text_len), 1)
}

/// The names of `history.` without the pointers of the rows, whose ids are random.
fn without_pointers(names: Vec<String>) -> Vec<String> {
    names
        .into_iter()
        .filter(|name| !name.starts_with(names::POINTER_PREFIX))
        .collect()
}

/// The value of a total of `rows` rows and `value_bytes` value bytes.
fn tally(rows: u64, value_bytes: u64) -> Vec<u8> {
    total::encode(Usage::new(rows, value_bytes)).to_vec()
}

/// The value of the counter of `account` for the sent rows `low..next` and `value_bytes` value
/// bytes, none of them read, the newest written at the time the `send` helper uses.
fn counter_of(account: &AccountId, low: u64, next: u64, value_bytes: u64) -> Vec<u8> {
    let tallies = Tallies {
        low,
        next,
        value_bytes,
        last_ms: 1_000,
        read: low,
        unread: 0,
    };
    Counter::checked(tallies, *account.as_bytes())
        .unwrap()
        .encode()
        .to_vec()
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

    let newest = page(database, &account, None, 1).unwrap();
    let mut row = vec![0x03, 0x01];
    row.extend_from_slice(&1_000_u64.to_be_bytes());
    row.extend_from_slice(newest.messages()[0].id().as_bytes());
    row.extend_from_slice(b"second");
    assert_eq!(
        stored(database, &names::message_name(&account, 1)),
        Some(row)
    );
    assert_eq!(
        stored(database, &names::counter_name(account.as_bytes())),
        Some(counter_of(&account, 0, 2, sent_bytes(5) + sent_bytes(6)))
    );
    assert_eq!(
        stored(database, names::TOTAL_NAME),
        Some(tally(2, sent_bytes(5) + sent_bytes(6)))
    );
    assert_eq!(
        without_pointers(database.names_with_prefix("history.").unwrap()),
        [
            names::message_name(&account, 0),
            names::message_name(&account, 1),
            names::counter_name(account.as_bytes()),
            names::TOTAL_NAME.to_owned(),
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
        .transaction(|transaction| {
            record_received(
                transaction,
                &defaults(),
                &token,
                7,
                pigeon_core::history::row_id::RowId::fresh(),
                b"hello",
            )
        })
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
            names::counter_name(id_of(&sender).as_bytes()),
            names::TOTAL_NAME.to_owned(),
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
        .transaction(|transaction| {
            record_received(
                transaction,
                &defaults(),
                &token,
                7,
                pigeon_core::history::row_id::RowId::fresh(),
                b"hello",
            )
        })
        .unwrap();
    send(database, &account, "mine").unwrap();

    assert!(sent_message(database, &account, 0).unwrap().is_none());
    let sent = sent_message(database, &account, 1).unwrap().unwrap();
    assert_eq!(sent.text(), b"mine");
    assert_eq!(sent.direction(), Direction::Sent);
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
    assert_eq!(
        stored(database, &names::counter_name(account.as_bytes())),
        None
    );
    assert_eq!(stored(database, names::TOTAL_NAME), None);
}

fn encode_for_plant(direction: Direction, text: &str) -> Vec<u8> {
    record::encode(direction, 1, &RowId::fresh(), text.as_bytes())
        .unwrap()
        .to_vec()
}

#[test]
fn a_counter_the_writer_would_not_write_is_malformed_for_a_write_and_a_read() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    plant(
        database,
        &names::counter_name(account.as_bytes()),
        &1_u64.to_be_bytes(),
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
fn a_text_the_writer_refuses_leaves_the_conversation_as_it_was() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    send(database, &account, "kept").unwrap();
    let too_long = "x".repeat(MAX_TEXT_BYTES + 1);

    for refused in ["", too_long.as_str()] {
        assert_eq!(send(database, &account, refused), Err(malformed()));
    }
    let not_utf8 = database.transaction(|transaction| {
        record_sent(
            transaction,
            &defaults(),
            &account,
            1,
            &[0xff],
            &crate::history::SentRow::to_one_device(),
        )
    });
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
        &names::counter_name(account.as_bytes()),
        &counter_of(&account, 0, 5, 5 * sent_bytes(5)),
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
        &record::encode(Direction::Sent, 9, &RowId::fresh(), b"stray").unwrap(),
    );
    assert_eq!(page(database, &account, None, 3).err(), Some(damaged()));

    database
        .transaction(|transaction| delete(transaction, &account))
        .unwrap();

    let names = database.names_with_prefix("history.").unwrap();
    let account_hex = pigeon_crypto::hex::encode(account.as_bytes());
    assert!(
        names.iter().all(|name| !name.contains(&account_hex)),
        "no row and no counter of the account is left: {names:?}"
    );
    assert_eq!(
        names
            .iter()
            .filter(|name| name.starts_with(names::POINTER_PREFIX))
            .count(),
        2,
        "the pointers of the rows that were there went with them; what stays is the pointer of the \
         conversation that was not deleted and the one of the row the test removed raw: {names:?}"
    );
    assert_eq!(
        stored(database, names::TOTAL_NAME),
        Some(tally(1, sent_bytes(4))),
        "the total counts the other conversation only"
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
fn a_counter_the_writer_would_not_write_is_not_repaired_by_a_delete() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    send(database, &account, "a").unwrap();
    plant(
        database,
        &names::counter_name(account.as_bytes()),
        &[1, 2, 3],
    );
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

/// Every name of the history with its value, in name order.
fn snapshot(database: &Database) -> Vec<(String, Option<Vec<u8>>)> {
    database
        .names_with_prefix("history.")
        .unwrap()
        .into_iter()
        .map(|name| {
            let value = stored(database, &name);
            (name, value)
        })
        .collect()
}

/// The bounds of the tests that plant a counter next to its bound: 4 MiB for the profile and
/// 1 MiB for one conversation.
fn small_bounds() -> HistorySettings {
    HistorySettings::new(HistoryValues {
        profile_bytes: 4 * 1024 * 1024,
        conversation_bytes: 1024 * 1024,
    })
    .unwrap()
}

/// The error of a row that would pass the bound of `scope`.
fn full(scope: Scope) -> StoreError {
    HistoryError::HistoryFull(scope).into()
}

/// Sends `text` in a transaction that commits whatever the write left, so a write that came
/// before the refusal would stay.
fn send_and_keep_whatever_was_written(
    database: &Database,
    settings: &HistorySettings,
    account: &AccountId,
    text: &str,
) -> Result<u64, StoreError> {
    database
        .transaction(|transaction| {
            Ok::<_, StoreError>(record_sent(
                transaction,
                settings,
                account,
                1,
                text.as_bytes(),
                &crate::history::SentRow::to_one_device(),
            ))
        })
        .unwrap()
}

#[test]
fn a_refused_append_writes_nothing_before_the_verdict_for_either_scope() {
    let (conversation_bound, profile_bound) = (1024 * 1024_u64, 4 * 1024 * 1024_u64);
    // A conversation 10 charged bytes below its bound, and a profile 10 below its bound.
    let nearly_full_bytes = conversation_bound - 5 * 1024 - 10;
    let nearly_full_profile = tally(20, profile_bound - 20 * 1024 - 10);
    for (scope, (next, counter_bytes), total) in [
        (
            Scope::Conversation,
            (5, nearly_full_bytes),
            &tally(5, nearly_full_bytes),
        ),
        (Scope::Profile, (1, 27), &nearly_full_profile),
    ] {
        let fixture = fixture();
        let (database, account) = (&fixture.database, id_of(&account_a()));
        let counter = counter_of(&account, 0, next, counter_bytes);
        plant(database, &names::counter_name(account.as_bytes()), &counter);
        plant(database, names::TOTAL_NAME, total);
        let before = snapshot(database);

        let outcome =
            send_and_keep_whatever_was_written(database, &small_bounds(), &account, "hello");

        assert_eq!(outcome, Err(full(scope)));
        assert_eq!(snapshot(database), before, "{scope:?}");
    }
}

#[test]
fn a_refused_append_does_not_write_a_total_that_was_missing() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    let counter = counter_of(&account, 0, 5, 1024 * 1024 - 5 * 1024 - 10);
    plant(database, &names::counter_name(account.as_bytes()), &counter);
    let before = snapshot(database);

    let outcome = send_and_keep_whatever_was_written(database, &small_bounds(), &account, "hello");

    assert_eq!(outcome, Err(full(Scope::Conversation)));
    assert_eq!(snapshot(database), before);
    assert_eq!(stored(database, names::TOTAL_NAME), None);
}

#[test]
fn a_missing_total_is_rebuilt_from_every_counter_in_the_append_that_finds_it() {
    let fixture = fixture();
    let (database, other) = (&fixture.database, id_of(&account_b()));
    plant(
        database,
        &names::counter_name(other.as_bytes()),
        &counter_of(&other, 0, 2, sent_bytes(5) + sent_bytes(6)),
    );

    send(database, &id_of(&account_a()), "hello").unwrap();

    assert_eq!(
        stored(database, names::TOTAL_NAME),
        Some(tally(3, 2 * sent_bytes(5) + sent_bytes(6)))
    );
}

#[test]
fn a_total_below_the_counter_being_written_is_rebuilt_in_the_append() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    plant(
        database,
        &names::counter_name(account.as_bytes()),
        &counter_of(&account, 0, 2, sent_bytes(5) + sent_bytes(6)),
    );
    plant(database, names::TOTAL_NAME, &tally(1, sent_bytes(5)));

    send(database, &account, "third").unwrap();

    assert_eq!(
        stored(database, names::TOTAL_NAME),
        Some(tally(3, 2 * sent_bytes(5) + sent_bytes(6)))
    );
}

#[test]
fn a_total_below_the_counter_in_value_bytes_alone_is_rebuilt_too() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    plant(
        database,
        &names::counter_name(account.as_bytes()),
        &counter_of(&account, 0, 2, sent_bytes(5) + sent_bytes(6)),
    );
    plant(
        database,
        names::TOTAL_NAME,
        &tally(2, sent_bytes(5) + sent_bytes(6) - 1),
    );

    send(database, &account, "third").unwrap();

    assert_eq!(
        stored(database, names::TOTAL_NAME),
        Some(tally(3, 2 * sent_bytes(5) + sent_bytes(6)))
    );
}

#[test]
fn a_consistent_total_is_trusted_and_not_rebuilt() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    plant(
        database,
        &names::counter_name(account.as_bytes()),
        &counter_of(&account, 0, 2, sent_bytes(5) + sent_bytes(6)),
    );
    plant(database, names::TOTAL_NAME, &tally(9, 50_000));

    send(database, &account, "third").unwrap();

    assert_eq!(
        stored(database, names::TOTAL_NAME),
        Some(tally(10, 50_000 + sent_bytes(5)))
    );
}

#[test]
fn a_malformed_total_refuses_a_write_a_pre_check_and_a_usage_and_writes_nothing() {
    for bad in [vec![0x01; 16], tally(0, 0), tally(1, 10), tally(1, 261_285)] {
        let fixture = fixture();
        let (database, account) = (&fixture.database, id_of(&account_a()));
        plant(database, names::TOTAL_NAME, &bad);
        let before = snapshot(database);

        assert_eq!(send(database, &account, "hello"), Err(malformed()));
        assert_eq!(
            room(
                database,
                &defaults(),
                account.as_bytes(),
                Usage::new(1, sent_bytes(5))
            ),
            Err(malformed())
        );
        assert_eq!(usage(database, &account), Err(malformed()));
        assert_eq!(snapshot(database), before);
    }
}

#[test]
fn a_delete_repairs_a_malformed_or_drifted_total_from_the_counters() {
    for planted in [Some(vec![0x01; 3]), Some(tally(40, 4_000)), None] {
        let fixture = fixture();
        let (database, account) = (&fixture.database, id_of(&account_a()));
        let other = id_of(&account_b());
        send(database, &account, "gone").unwrap();
        send(database, &other, "kept").unwrap();
        match &planted {
            Some(value) => plant(database, names::TOTAL_NAME, value),
            None => RawRecords::delete(database, names::TOTAL_NAME)
                .map(drop)
                .unwrap(),
        }

        database
            .transaction(|transaction| delete(transaction, &account))
            .unwrap();

        assert_eq!(
            stored(database, names::TOTAL_NAME),
            Some(tally(1, sent_bytes(4)))
        );
    }
}

#[test]
fn deleting_the_last_conversation_leaves_no_history_name() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    send(database, &account, "one").unwrap();
    send(database, &account, "two").unwrap();

    database
        .transaction(|transaction| delete(transaction, &account))
        .unwrap();

    assert_eq!(
        database.names_with_prefix("history.").unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn a_delete_fails_closed_on_a_malformed_counter_of_another_conversation() {
    let fixture = fixture();
    let (database, account, other) = (&fixture.database, id_of(&account_a()), id_of(&account_b()));
    send(database, &account, "mine").unwrap();
    plant(
        database,
        &names::counter_name(other.as_bytes()),
        &[0x01, 0x02],
    );
    let before = snapshot(database);

    let result = database.transaction(|transaction| delete(transaction, &account));

    assert_eq!(result, Err(malformed()));
    assert_eq!(snapshot(database), before);
}

#[test]
fn the_pre_check_and_the_usage_read_and_write_nothing_even_when_the_total_is_missing() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    plant(
        database,
        &names::counter_name(account.as_bytes()),
        &counter_of(&account, 0, 2, sent_bytes(5) + sent_bytes(6)),
    );
    let before = snapshot(database);

    assert_eq!(
        room(
            database,
            &defaults(),
            account.as_bytes(),
            Usage::new(1, sent_bytes(5))
        ),
        Ok(Room::Fits)
    );
    assert_eq!(
        usage(database, &account),
        Ok(HistoryUsage {
            conversation: Usage::new(2, sent_bytes(5) + sent_bytes(6)),
            profile: Usage::new(2, sent_bytes(5) + sent_bytes(6)),
        })
    );
    assert_eq!(snapshot(database), before);
}

#[test]
fn the_pre_check_gives_the_verdict_of_the_write_for_the_text_it_is_asked_about() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    // The conversation is charged 2 139 bytes below its bound: a 5-byte text (a 31-byte value, its
    // pointer and its row, 2 139 charged) brings it to the bound and a 6-byte text one above it.
    let value_bytes = 1024 * 1024 - 9 * 1024 - 2_139;
    plant(
        database,
        &names::counter_name(account.as_bytes()),
        &counter_of(&account, 0, 9, value_bytes),
    );
    let bounds = small_bounds();

    assert_eq!(
        room(
            database,
            &bounds,
            account.as_bytes(),
            Usage::new(1, sent_bytes(5))
        ),
        Ok(Room::Fits)
    );
    assert_eq!(
        room(
            database,
            &bounds,
            account.as_bytes(),
            Usage::new(1, sent_bytes(6))
        ),
        Ok(Room::Full(Scope::Conversation))
    );
}

#[test]
fn the_page_types_name_no_debug_display_or_clone() {
    assert!(!implements!(StoredMessage: std::fmt::Debug));
    assert!(!implements!(StoredMessage: std::fmt::Display));
    assert!(!implements!(StoredMessage: Clone));
    assert!(!implements!(Page: std::fmt::Debug));
    assert!(!implements!(Page: Clone));
    assert!(!implements!(ConversationList: std::fmt::Debug));
    assert!(!implements!(ConversationList: Clone));
    assert!(!implements!(ConversationRow: std::fmt::Debug));
    assert!(!implements!(ConversationRow: Clone));
    assert!(implements!(Cursor: std::fmt::Debug), "the probe works");
}

mod conversations;
mod heard_from;
mod long_rows;
mod open_cost;
mod read_place;
mod rows;
