// SPDX-License-Identifier: AGPL-3.0-only
//! The mark that a contact wrote (ADR 0011 section 2.6.7): the one write path of the history sets
//! it for the account of a received row, with that row or not at all, and only the removal of the
//! account takes it away.

use pigeon_core::history::retention::RetentionSetting;
use pigeon_core::history::settings::MIN_CONVERSATION_BYTES;

use super::*;
use crate::error::ContactError;
use crate::heard_from::{contains, plant_row_for_a_test};
use crate::message_requests::tests::fixtures::{
    Stranger, every_request_name, plant_request, plant_text,
};
use crate::message_requests::{delete_named_in, move_texts_in};
use crate::outbox::PruneRun;
use crate::{contact_removal, contacts};

/// Stores a text that the confirmed `sender` sent, under `settings`.
fn receive_under(
    database: &Database,
    settings: &HistorySettings,
    sender: &Account,
    text: &[u8],
) -> Result<(), StoreError> {
    let token = confirmed(sender);
    database
        .transaction(|transaction| {
            record_received(transaction, settings, &token, 7, RowId::fresh(), text)
        })
        .map(drop)
}

fn receive(database: &Database, sender: &Account) {
    receive_under(database, &defaults(), sender, b"hello").unwrap();
}

/// A contact with real keys, and the same account as a sender.
fn contact(database: &Database) -> (Stranger, Account) {
    let person = Stranger::new(1);
    contacts::replace(database, &person.account, None, &person.contact()).unwrap();
    let sender = Account::of(person.seed.as_slice().try_into().unwrap());
    (person, sender)
}

fn delete_contact(database: &Database, account: &AccountId) {
    database
        .transaction(|transaction| {
            let settings = OutboxSettings::default();
            contact_removal::delete_contact_in(transaction, &settings, account, 5_000)
        })
        .unwrap();
}

#[test]
fn a_received_row_marks_its_account_only() {
    let fixture = fixture();
    let database = &fixture.database;
    let (sender, other) = (account_a(), id_of(&account_b()));
    assert_eq!(contains(database, &id_of(&sender)), Ok(false));

    for _ in 0..2 {
        receive(database, &sender);

        assert_eq!(contains(database, &id_of(&sender)), Ok(true));
        assert_eq!(contains(database, &other), Ok(false));
    }
}

#[test]
fn a_sent_row_marks_nothing() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));

    send(database, &account, "mine").unwrap();

    assert_eq!(contains(database, &account), Ok(false));
}

#[test]
fn a_moved_text_of_a_request_marks_its_account_and_one_that_is_not_moved_does_not() {
    for moved in [true, false] {
        let fixture = fixture();
        let database = &fixture.database;
        let person = Stranger::new(1);
        plant_request(database, &person, 10, false, &[]);
        plant_text(database, &person);
        assert_eq!(
            contains(database, &person.account),
            Ok(false),
            "only a request"
        );

        database
            .transaction(|transaction| {
                move_texts_in(transaction, &defaults(), &person.account, |_| Ok(moved))
            })
            .unwrap();

        assert_eq!(contains(database, &person.account), Ok(moved));
    }
}

#[test]
fn a_deleted_request_leaves_no_mark() {
    let fixture = fixture();
    let database = &fixture.database;
    let person = Stranger::new(1);
    plant_request(database, &person, 10, false, &[]);
    plant_text(database, &person);
    let named = every_request_name(database);

    database
        .transaction(|transaction| {
            delete_named_in(
                transaction,
                &OutboxSettings::default(),
                &named,
                5_000,
                || false,
            )
        })
        .unwrap();

    assert_eq!(contains(database, &person.account), Ok(false));
}

#[test]
fn a_rolled_back_or_full_history_leaves_no_mark() {
    let fixture = fixture();
    let database = &fixture.database;
    let (sender, token) = (account_a(), confirmed(&account_a()));

    let rolled_back = database.transaction(|transaction| {
        record_received(
            transaction,
            &defaults(),
            &token,
            7,
            RowId::fresh(),
            b"hello",
        )?;
        Err::<(), _>(damaged())
    });
    assert_eq!(rolled_back, Err(damaged()));
    assert_eq!(contains(database, &id_of(&sender)), Ok(false));

    let small = HistorySettings::new(HistoryValues {
        conversation_bytes: MIN_CONVERSATION_BYTES,
        ..HistoryValues::default()
    })
    .unwrap();
    let longest = "x".repeat(MAX_TEXT_BYTES);
    while send_under(database, &small, &id_of(&sender), &longest).is_ok() {}

    let full = receive_under(database, &small, &sender, longest.as_bytes());
    assert_eq!(
        full,
        Err(HistoryError::HistoryFull(Scope::Conversation).into())
    );
    assert_eq!(contains(database, &id_of(&sender)), Ok(false));

    receive_under(database, &defaults(), &sender, longest.as_bytes()).unwrap();
    assert_eq!(contains(database, &id_of(&sender)), Ok(true), "with room");
}

#[test]
fn a_damaged_mark_does_not_stop_a_receive() {
    let fixture = fixture();
    let (database, sender) = (&fixture.database, account_a());
    let account = id_of(&sender);
    plant_row_for_a_test(database, &account, &[9]).unwrap();

    receive(database, &sender);

    assert_eq!(
        texts(&page(database, &account, None, 5).unwrap()),
        ["hello"]
    );
    assert_eq!(
        contains(database, &account),
        Err(ContactError::HeardFromMalformed.into()),
        "the damaged mark is not written over"
    );
}

#[test]
fn every_other_mark_value_is_malformed() {
    let fixture = fixture();
    let (database, account) = (&fixture.database, id_of(&account_a()));
    let damaged: [&[u8]; 4] = [&[], &[0], &[2], &[1, 1]];
    for value in damaged {
        plant_row_for_a_test(database, &account, value).unwrap();

        assert_eq!(
            contains(database, &account),
            Err(ContactError::HeardFromMalformed.into()),
            "{value:?}"
        );
    }

    plant_row_for_a_test(database, &account, &[1]).unwrap();
    assert_eq!(contains(database, &account), Ok(true));
}

#[test]
fn the_mark_outlives_the_history_and_a_prune_and_goes_with_the_contact() {
    let fixture = fixture();
    let database = &fixture.database;
    let (person, sender) = contact(database);
    let account = person.account;
    for _ in 0..101 {
        receive(database, &sender);
    }

    let pruned = database.transaction(|transaction| {
        set_retention(transaction, Some(RetentionSetting::new(100).unwrap()))?;
        let mut run = PruneRun::new(OutboxSettings::default(), 5_000);
        prune_chunk_in(transaction, &account, &mut run)
    });
    assert_eq!(pruned, Ok(PruneStep::Pruned { rows: 1 }));
    assert_eq!(contains(database, &account), Ok(true), "after a prune");

    database
        .transaction(|transaction| delete(transaction, &account))
        .unwrap();
    assert_eq!(contains(database, &account), Ok(true), "after the delete");

    delete_contact(database, &account);
    assert_eq!(contains(database, &account), Ok(false));
}

#[test]
fn a_damaged_mark_goes_with_the_contact() {
    let fixture = fixture();
    let database = &fixture.database;
    let (person, _) = contact(database);
    plant_row_for_a_test(database, &person.account, &[9]).unwrap();

    delete_contact(database, &person.account);

    assert_eq!(contains(database, &person.account), Ok(false));
}
