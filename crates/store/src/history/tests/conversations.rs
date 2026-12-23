// SPDX-License-Identifier: AGPL-3.0-only
//! The list of the conversations over a real keyed database: the order by the newest row, the
//! window of a page, the open message requests left out, the conversations that a removal or a
//! delete takes out of the list, and the counters that the writer would not write. Contacts are
//! real: the account of a row is derived from the signed document of its contact record.

use pigeon_core::contacts::trust::TrustState;

use super::rows::gone_for_device_1;
use super::*;
use crate::contacts::replace as store_contact;
use crate::correspondents::trust;
use crate::error::ContactError;
use crate::history::pointer::Pointer;
use crate::history::states::{RowDelivery, states_of_rows};
use crate::local_names::{self, LocalName};
use crate::message_requests::RequestHead;
use crate::message_requests::tests::fixtures::Stranger;
use crate::outbox::PruneRun;
use crate::{contact_removal, correspondents, message_requests};

/// Stores the contact of `person` and accepts it as a correspondent: a conversation of the list.
fn store(database: &Database, person: &Stranger) {
    store_contact(database, &person.account, None, &person.contact()).unwrap();
    correspondents::add_for_a_test(database, &person.account).unwrap();
}

fn list(database: &Database, start: usize, size: usize) -> ConversationList {
    database
        .transaction(|transaction| conversations_in(transaction, start, size))
        .unwrap()
}

fn listing_error(database: &Database, start: usize, size: usize) -> StoreError {
    database
        .transaction(|transaction| conversations_in(transaction, start, size))
        .err()
        .unwrap()
}

/// Stores a sent message of `text` to `account` written at `time_ms`.
fn send_at(database: &Database, account: &AccountId, time_ms: u64, text: &str) {
    database
        .transaction(|transaction| {
            record_sent(
                transaction,
                &defaults(),
                account,
                time_ms,
                text.as_bytes(),
                &SentRow::to_one_device(),
            )
        })
        .unwrap();
}

/// Stores a message of `text` that the confirmed `sender` sent, written at `time_ms`.
fn receive_at(database: &Database, sender: &Account, time_ms: u64, text: &str) {
    database
        .transaction(|transaction| {
            record_received(
                transaction,
                &defaults(),
                &confirmed(sender),
                time_ms,
                RowId::fresh(),
                text.as_bytes(),
            )
        })
        .unwrap();
}

fn accounts(list: &ConversationList) -> Vec<AccountId> {
    list.rows().iter().map(|row| *row.account()).collect()
}

fn newest_texts(list: &ConversationList) -> Vec<String> {
    list.rows()
        .iter()
        .map(|row| String::from_utf8(row.newest().text().to_vec()).unwrap())
        .collect()
}

/// The accounts of `people` as bytes, ascending.
fn ascending(people: &[&Stranger]) -> Vec<[u8; ACCOUNT_ID_LEN]> {
    let mut bytes: Vec<_> = people
        .iter()
        .map(|person| *person.account.as_bytes())
        .collect();
    bytes.sort_unstable();
    bytes
}

#[test]
fn a_profile_with_no_history_lists_no_conversation() {
    let fixture = fixture();

    let listed = list(&fixture.database, 0, 16);

    assert!(listed.rows().is_empty());
    assert_eq!(listed.order(), Vec::<[u8; 32]>::new());
}

#[test]
fn one_conversation_is_one_row_with_its_newest_message_and_its_time() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    send_at(database, &person.account, 10, "older");
    send_at(database, &person.account, 20, "newest");

    let listed = list(database, 0, 16);

    assert_eq!(accounts(&listed), [person.account]);
    assert_eq!(newest_texts(&listed), ["newest"]);
    let row = &listed.rows()[0];
    assert_eq!(row.last_ms(), 20);
    assert_eq!(row.newest().time_ms(), 20);
    assert_eq!(row.newest().direction(), Direction::Sent);
    assert_eq!(listed.order(), [*person.account.as_bytes()]);
}

#[test]
fn a_list_taken_apart_gives_its_order_and_its_rows_and_the_row_gives_its_newest_message() {
    let fixture = fixture();
    let database = &fixture.database;
    let (first, second) = (Stranger::new(1), Stranger::new(2));
    store(database, &first);
    store(database, &second);
    send_at(database, &first.account, 10, "one");
    send_at(database, &second.account, 20, "two");

    let (order, rows) = list(database, 0, 1).into_parts();

    assert_eq!(
        order,
        [*second.account.as_bytes(), *first.account.as_bytes()]
    );
    let [row] = <[ConversationRow; 1]>::try_from(rows).ok().unwrap();
    assert_eq!(row.account(), &second.account);
    assert_eq!(row.into_newest().text(), b"two");
}

#[test]
fn the_newest_row_of_a_conversation_may_be_a_received_message() {
    let fixture = fixture();
    let database = &fixture.database;
    let friend = Stranger::new(1);
    store(database, &friend);
    send_at(database, &friend.account, 10, "hello");
    receive_at(
        database,
        &Account::of(friend.seed.as_slice().try_into().unwrap()),
        20,
        "hi back",
    );

    let listed = list(database, 0, 16);

    let row = &listed.rows()[0];
    assert_eq!(row.newest().direction(), Direction::Received);
    assert_eq!(row.newest().text(), b"hi back");
    assert_eq!(row.last_ms(), 20);
}

#[test]
fn the_conversations_are_ordered_by_the_time_of_their_newest_row_newest_first() {
    let fixture = fixture();
    let database = &fixture.database;
    let (first, second, third) = (Stranger::new(1), Stranger::new(2), Stranger::new(3));
    for person in [&first, &second, &third] {
        store(database, person);
    }
    send_at(database, &first.account, 30, "first");
    send_at(database, &second.account, 10, "second");
    send_at(database, &third.account, 20, "third");

    let listed = list(database, 0, 16);

    assert_eq!(newest_texts(&listed), ["first", "third", "second"]);
    assert_eq!(
        listed.order(),
        [
            *first.account.as_bytes(),
            *third.account.as_bytes(),
            *second.account.as_bytes()
        ]
    );
}

#[test]
fn a_message_moves_its_conversation_to_the_top_by_its_own_time_whatever_the_older_ones_say() {
    let fixture = fixture();
    let database = &fixture.database;
    let (low, high) = (Stranger::new(1), Stranger::new(2));
    store(database, &low);
    store(database, &high);
    send_at(database, &low.account, 100, "low old");
    send_at(database, &high.account, 200, "high");

    send_at(database, &low.account, 300, "low newest");

    assert_eq!(newest_texts(&list(database, 0, 16)), ["low newest", "high"]);
    send_at(
        database,
        &low.account,
        50,
        "low with a clock that went back",
    );
    assert_eq!(
        newest_texts(&list(database, 0, 16)),
        ["high", "low with a clock that went back"],
        "the time of the last row written, as the display time of that row says"
    );
}

#[test]
fn conversations_whose_newest_rows_share_a_time_go_by_ascending_account_bytes() {
    let fixture = fixture();
    let database = &fixture.database;
    let people = [Stranger::new(1), Stranger::new(2), Stranger::new(3)];
    for person in &people {
        store(database, person);
        send_at(database, &person.account, 500, "same time");
    }

    let listed = list(database, 0, 16);

    let expected = ascending(&[&people[0], &people[1], &people[2]]);
    assert_eq!(listed.order(), expected);
    let in_rows: Vec<[u8; ACCOUNT_ID_LEN]> = accounts(&listed)
        .iter()
        .map(|account| *account.as_bytes())
        .collect();
    assert_eq!(in_rows, expected);
}

#[test]
fn a_page_is_the_window_of_the_order_and_the_order_is_whole_whatever_the_window() {
    let fixture = fixture();
    let database = &fixture.database;
    let people: Vec<Stranger> = (1..=5).map(Stranger::new).collect();
    for (person, time) in people.iter().zip([50_u64, 40, 30, 20, 10]) {
        store(database, person);
        send_at(database, &person.account, time, &format!("t{time}"));
    }

    let first = list(database, 0, 2);
    let second = list(database, 2, 2);
    let third = list(database, 4, 2);

    assert_eq!(newest_texts(&first), ["t50", "t40"]);
    assert_eq!(newest_texts(&second), ["t30", "t20"]);
    assert_eq!(newest_texts(&third), ["t10"]);
    assert_eq!(first.order(), second.order());
    assert_eq!(second.order(), third.order());
    assert_eq!(first.order().len(), 5);
}

#[test]
fn a_start_past_the_end_is_an_empty_page_with_the_whole_order() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    send_at(database, &person.account, 10, "only");

    let listed = list(database, 7, 5);

    assert!(listed.rows().is_empty());
    assert_eq!(listed.order().len(), 1);
    assert!(list(database, usize::MAX, 16).rows().is_empty());
}

#[test]
fn a_page_of_0_or_over_16_conversations_is_refused_before_anything_is_read() {
    let fixture = fixture();
    let database = &fixture.database;
    plant(database, &names::counter_name(&[0; 32]), &[0x02]);
    let refused: StoreError = HistoryError::PageSizeOutOfRange.into();

    assert_eq!(listing_error(database, 0, 0), refused);
    assert_eq!(listing_error(database, 0, 17), refused);
    assert_eq!(
        listing_error(database, 0, CONVERSATION_PAGE_ROWS),
        malformed(),
        "16 is a size: the planted counter is read and refused"
    );
}

#[test]
fn an_open_message_request_is_not_listed_and_is_listed_once_it_is_accepted() {
    let fixture = fixture();
    let database = &fixture.database;
    let (friend, stranger) = (Stranger::new(1), Stranger::new(2));
    store(database, &friend);
    store_contact(database, &stranger.account, None, &stranger.contact()).unwrap();
    send_at(database, &friend.account, 10, "friend");
    send_at(database, &stranger.account, 20, "stranger");
    database
        .transaction(|transaction| {
            message_requests::write_head_in(
                transaction,
                stranger.account.as_bytes(),
                &RequestHead::new(5, false),
            )
        })
        .unwrap();

    let before = list(database, 0, 16);

    assert_eq!(accounts(&before), [friend.account]);
    assert_eq!(before.order(), [*friend.account.as_bytes()]);

    correspondents::add_for_a_test(database, &stranger.account).unwrap();

    let after = list(database, 0, 16);
    assert_eq!(accounts(&after), [stranger.account, friend.account]);
}

#[test]
fn a_request_record_that_does_not_read_back_puts_no_stranger_among_the_conversations() {
    let fixture = fixture();
    let database = &fixture.database;
    let (friend, stranger) = (Stranger::new(1), Stranger::new(2));
    store(database, &friend);
    store_contact(database, &stranger.account, None, &stranger.contact()).unwrap();
    send_at(database, &friend.account, 10, "friend");
    send_at(database, &stranger.account, 20, "stranger");
    let head = format!(
        "message-request.v1.a.{}",
        pigeon_crypto::hex::encode(stranger.account.as_bytes())
    );
    RawRecords::put(database, &head, &[0xFF; 3]).unwrap();

    let listed = list(database, 0, 16);

    assert_eq!(accounts(&listed), [friend.account]);
    assert_eq!(
        listed.order(),
        [*stranger.account.as_bytes(), *friend.account.as_bytes()],
        "the conversation stays in the order, so the cursors do not move"
    );
}

#[test]
fn a_correspondent_record_that_does_not_read_back_leaves_the_conversation_out() {
    let fixture = fixture();
    let database = &fixture.database;
    let (sound, damaged) = (Stranger::new(1), Stranger::new(2));
    store(database, &sound);
    store(database, &damaged);
    send_at(database, &sound.account, 10, "sound");
    send_at(database, &damaged.account, 20, "damaged");
    RawRecords::put(
        database,
        &correspondents::record_name(&damaged.account),
        &[9, 9],
    )
    .unwrap();

    let listed = list(database, 0, 16);

    assert_eq!(accounts(&listed), [sound.account]);
    assert_eq!(listed.order().len(), 2);
}

#[test]
fn a_contact_with_no_correspondent_record_is_no_conversation_of_the_list() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store_contact(database, &person.account, None, &person.contact()).unwrap();
    send_at(database, &person.account, 10, "hello");

    let listed = list(database, 0, 16);

    assert!(listed.rows().is_empty());
    assert_eq!(listed.order(), [*person.account.as_bytes()]);
}

#[test]
fn the_delivery_of_the_newest_own_row_is_read_with_the_list_and_a_received_row_has_none() {
    let fixture = fixture();
    let database = &fixture.database;
    let (own, theirs) = (Stranger::new(1), Stranger::new(2));
    store(database, &own);
    store(database, &theirs);
    send_at(database, &own.account, 10, "mine");
    send_at(database, &theirs.account, 5, "hello");
    receive_at(
        database,
        &Account::of(theirs.seed.as_slice().try_into().unwrap()),
        20,
        "reply",
    );

    let listed = list(database, 0, 16);

    let [received, sent] = listed.rows() else {
        panic!("two rows");
    };
    assert_eq!(received.account(), &theirs.account);
    assert!(
        received.delivery().is_none(),
        "a received row asks no delivery"
    );
    let delivery = sent.delivery().unwrap().as_ref().unwrap();
    let asked = states_of_rows(database, &[sent.newest().id()]).unwrap();
    assert_eq!(delivery, asked[0].as_ref().unwrap());
    assert_eq!(delivery, &gone_for_device_1());
}

#[test]
fn a_pointer_that_names_another_place_than_the_newest_row_answers_unknown_in_the_list() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    send_at(database, &person.account, 10, "first");
    send_at(database, &person.account, 20, "second");
    let newest = list(database, 0, 16)
        .into_parts()
        .1
        .remove(0)
        .into_newest()
        .id();
    let old = Pointer::new(
        person.account.as_bytes(),
        0,
        1,
        vec![(1, MessageId::from_bytes([7; 16]))],
    )
    .unwrap();
    plant(database, &names::pointer_name(&newest), &old.encode());

    let listed = list(database, 0, 16);

    assert_eq!(
        listed.rows()[0].delivery().unwrap().as_ref().unwrap(),
        &RowDelivery::Unknown
    );
}

#[test]
fn a_deleted_contact_is_no_conversation_of_the_list() {
    let fixture = fixture();
    let database = &fixture.database;
    let (kept, removed) = (Stranger::new(1), Stranger::new(2));
    store(database, &kept);
    store(database, &removed);
    send_at(database, &kept.account, 10, "kept");
    send_at(database, &removed.account, 20, "removed");

    database
        .transaction(|transaction| {
            contact_removal::delete_contact_in(
                transaction,
                &OutboxSettings::default(),
                &removed.account,
                5_000,
            )
        })
        .unwrap();

    let listed = list(database, 0, 16);
    assert_eq!(accounts(&listed), [kept.account]);
    assert_eq!(listed.order(), [*kept.account.as_bytes()]);
    assert_eq!(
        stored(database, &names::counter_name(removed.account.as_bytes())),
        None
    );
}

#[test]
fn a_deleted_conversation_is_gone_from_the_list_and_its_contact_stays() {
    let fixture = fixture();
    let database = &fixture.database;
    let (kept, emptied) = (Stranger::new(1), Stranger::new(2));
    store(database, &kept);
    store(database, &emptied);
    send_at(database, &kept.account, 10, "kept");
    send_at(database, &emptied.account, 20, "emptied");

    database
        .transaction(|transaction| delete(transaction, &emptied.account))
        .unwrap();

    assert_eq!(accounts(&list(database, 0, 16)), [kept.account]);
    assert!(
        crate::contacts::load(database, &emptied.account)
            .unwrap()
            .is_some()
    );
}

#[test]
fn a_conversation_with_no_contact_stays_in_the_order_and_has_no_row() {
    let fixture = fixture();
    let database = &fixture.database;
    let (known, unknown) = (Stranger::new(1), Stranger::new(2));
    store(database, &known);
    send_at(database, &known.account, 10, "known");
    send_at(database, &unknown.account, 20, "unknown");

    let listed = list(database, 0, 16);

    assert_eq!(accounts(&listed), [known.account]);
    assert_eq!(
        listed.order(),
        [*unknown.account.as_bytes(), *known.account.as_bytes()],
        "the order is the one of the counters"
    );
}

#[test]
fn a_contact_that_does_not_read_back_is_left_out_of_the_page_and_not_an_error() {
    let fixture = fixture();
    let database = &fixture.database;
    let (sound, broken) = (Stranger::new(1), Stranger::new(2));
    store(database, &sound);
    store(database, &broken);
    send_at(database, &sound.account, 10, "sound");
    send_at(database, &broken.account, 20, "broken");
    plant(
        database,
        &format!(
            "contact.v1.{}",
            pigeon_crypto::hex::encode(broken.account.as_bytes())
        ),
        b"not a contact",
    );
    assert_eq!(
        crate::contacts::load(database, &broken.account).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );

    assert_eq!(accounts(&list(database, 0, 16)), [sound.account]);
}

#[test]
fn a_prune_keeps_the_time_and_the_newest_row_of_the_conversation() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    for time in 0..130_u64 {
        send_at(database, &person.account, time, &format!("row {time}"));
    }
    database
        .transaction(|transaction| {
            retention::set_retention(
                transaction,
                Some(pigeon_core::history::retention::RetentionSetting::new(100).unwrap()),
            )
        })
        .unwrap();
    database
        .transaction(|transaction| {
            prune_chunk_in(
                transaction,
                &person.account,
                &mut PruneRun::new(OutboxSettings::default(), 1_800_000_000),
            )
        })
        .unwrap();

    let listed = list(database, 0, 16);

    assert_eq!(newest_texts(&listed), ["row 129"]);
    assert_eq!(listed.rows()[0].last_ms(), 129);
}

#[test]
fn a_counter_the_writer_would_not_write_fails_the_whole_list_closed() {
    let fixture = fixture();
    let database = &fixture.database;
    let (sound, damaged_counter) = (Stranger::new(1), Stranger::new(2));
    store(database, &sound);
    store(database, &damaged_counter);
    send_at(database, &sound.account, 10, "sound");
    send_at(database, &damaged_counter.account, 20, "damaged");
    let name = names::counter_name(damaged_counter.account.as_bytes());
    let good = stored(database, &name).unwrap();
    for bad in [
        good[..25].to_vec(),
        [good.clone(), vec![0]].concat(),
        [vec![0x01], good[1..].to_vec()].concat(),
        Vec::new(),
    ] {
        plant(database, &name, &bad);

        assert_eq!(listing_error(database, 0, 16), malformed(), "{bad:?}");
    }
}

#[test]
fn a_counter_that_holds_another_account_than_its_name_fails_the_list_closed() {
    let fixture = fixture();
    let database = &fixture.database;
    let (first, second) = (Stranger::new(1), Stranger::new(2));
    store(database, &first);
    store(database, &second);
    send_at(database, &first.account, 10, "first");
    send_at(database, &second.account, 20, "second");
    let first_counter = stored(database, &names::counter_name(first.account.as_bytes())).unwrap();
    plant(
        database,
        &names::counter_name(second.account.as_bytes()),
        &first_counter,
    );

    assert_eq!(listing_error(database, 0, 16), malformed());
}

#[test]
fn a_counter_whose_newest_row_is_missing_is_damage() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    send_at(database, &person.account, 10, "one");
    send_at(database, &person.account, 20, "two");
    RawRecords::delete(database, &names::message_name(&person.account, 1)).unwrap();

    assert_eq!(listing_error(database, 0, 16), damaged());
}

#[test]
fn a_newest_row_the_writer_would_not_write_fails_the_page_closed() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    send_at(database, &person.account, 10, "one");
    plant(
        database,
        &names::message_name(&person.account, 0),
        b"not a row",
    );

    assert_eq!(listing_error(database, 0, 16), malformed());
}

#[test]
fn the_listing_reads_and_writes_nothing_of_the_history() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    send_at(database, &person.account, 10, "one");
    let before = snapshot(database);

    drop(list(database, 0, 16));

    assert_eq!(snapshot(database), before);
}

/// The account behind `person`, as the sender of a received message needs it.
fn sender(person: &Stranger) -> Account {
    Account::of(person.seed.as_slice().try_into().unwrap())
}

/// Marks the conversation with `account` as read up to the message `back` places before its
/// newest one.
fn mark_read(database: &Database, account: &AccountId, back: usize) {
    let page = page(database, account, None, back + 1).unwrap();
    let place = page.messages()[back].place();
    database
        .transaction(|transaction| mark_read_in(transaction, account, place))
        .unwrap();
}

#[test]
fn a_row_gives_the_received_messages_after_the_place_and_reads_none_of_them() {
    let fixture = fixture();
    let database = &fixture.database;
    let (unread, read) = (Stranger::new(1), Stranger::new(2));
    for (person, time) in [(&unread, 100), (&read, 50)] {
        store(database, person);
        for text in ["one", "two", "three"] {
            receive_at(database, &sender(person), time, text);
        }
        send_at(database, &person.account, time, "mine");
    }
    mark_read(database, &unread.account, 3);
    mark_read(database, &read.account, 0);
    let older = names::message_name(&unread.account, 1);
    plant(database, &older, b"a row that does not read back");

    let listed = list(database, 0, 16);

    let counts: Vec<u64> = listed.rows().iter().map(ConversationRow::unread).collect();
    assert_eq!(accounts(&listed), [unread.account, read.account]);
    assert_eq!(counts, [2, 0]);
}

#[test]
fn a_mark_keeps_the_order_of_the_list() {
    let fixture = fixture();
    let database = &fixture.database;
    let (newer, older) = (Stranger::new(1), Stranger::new(2));
    for (person, time) in [(&newer, 20), (&older, 10)] {
        store(database, person);
        receive_at(database, &sender(person), time, "text");
    }
    let before = list(database, 0, 16);

    mark_read(database, &older.account, 0);

    let after = list(database, 0, 16);
    assert_eq!(after.order(), before.order());
    assert_eq!(accounts(&after), accounts(&before));
}

#[test]
fn a_deleted_contact_added_again_starts_with_nothing_unread() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    for text in ["one", "two", "three"] {
        receive_at(database, &sender(&person), 10, text);
    }
    mark_read(database, &person.account, 1);
    let old = page(database, &person.account, None, 3).unwrap();
    database
        .transaction(|transaction| {
            let outbox = OutboxSettings::default();
            contact_removal::delete_contact_in(transaction, &outbox, &person.account, 5_000)
        })
        .unwrap();
    store(database, &person);
    assert!(list(database, 0, 16).rows().is_empty());

    send_at(database, &person.account, 20, "hello again");
    assert_eq!(list(database, 0, 16).rows()[0].unread(), 0);
    receive_at(database, &sender(&person), 30, "hello");
    assert_eq!(list(database, 0, 16).rows()[0].unread(), 1);
    for place in old.messages().iter().map(StoredMessage::place) {
        let marked =
            database.transaction(|transaction| mark_read_in(transaction, &person.account, place));
        assert_eq!(marked, Err(HistoryError::MessageUnknown.into()));
    }
    assert_eq!(list(database, 0, 16).rows()[0].unread(), 1);
}

#[test]
fn a_row_carries_the_local_name_and_the_trust_record_of_its_contact() {
    let fixture = fixture();
    let database = &fixture.database;
    let (named, plain) = (Stranger::new(1), Stranger::new(2));
    for (person, time) in [(&named, 20), (&plain, 10)] {
        store(database, person);
        send_at(database, &person.account, time, "text");
    }
    let name = LocalName::new("Alex").unwrap();
    database
        .transaction(|transaction| local_names::set_in(transaction, &named.account, &name))
        .unwrap();
    let verified = trust::encode_state(&TrustState::new(true, None, None).unwrap());
    plant(database, &trust_name(&named), &verified);

    let listed = list(database, 0, 16);

    let [first, second] = listed.rows() else {
        panic!("two rows");
    };
    assert!(first.local_name() == Some(&name));
    assert!(second.local_name().is_none());
    assert!(first.trust().unwrap().verified());
    assert!(!second.trust().unwrap().is_stored());
}

#[test]
fn a_damaged_local_name_or_trust_record_is_none_and_keeps_the_row() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    store(database, &person);
    send_at(database, &person.account, 10, "text");
    plant(database, &trust_name(&person), b"no trust record");
    plant(
        database,
        &local_names::record_name(&person.account),
        b"no name",
    );

    let listed = list(database, 0, 16);

    assert_eq!(accounts(&listed), [person.account]);
    assert!(listed.rows()[0].trust().is_none(), "no claim either way");
    assert!(listed.rows()[0].local_name().is_none());
}

/// The name of the trust record of `person`.
fn trust_name(person: &Stranger) -> String {
    let digits = pigeon_crypto::hex::encode(person.account.as_bytes());
    format!("trust.v1.{digits}")
}
