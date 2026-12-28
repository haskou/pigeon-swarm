// SPDX-License-Identifier: AGPL-3.0-only
//! What the id of a row answers when the records are not the ones the writer leaves: a pointer
//! planted back after its row was deleted, a pointer at a received row, a pointer the writer would
//! not write. The states of an honest history are in the integration tests of the crate.

use super::*;
use crate::history::pointer::Pointer;
use crate::history::states::{CopyOfRow, RowCopy, RowDelivery, states_of_rows};

/// A sent row of `account` with one copy, its id and its index.
fn sent_row(database: &Database, account: &AccountId) -> (RowId, u64) {
    let row = SentRow::to_one_device();
    let id = row.id;
    let index = database
        .transaction(|transaction| {
            record_sent(transaction, &defaults(), account, 1_000, b"mine", &row)
        })
        .unwrap();
    (id, index)
}

fn answers(database: &Database, ids: &[RowId]) -> Vec<Result<RowDelivery, StoreError>> {
    states_of_rows(database, ids).unwrap()
}

pub(super) fn gone_for_device_1() -> RowDelivery {
    RowDelivery::Copies {
        devices: 1,
        copies: vec![RowCopy {
            device: 1,
            copy: CopyOfRow::Gone,
        }],
    }
}

#[test]
fn a_pointer_planted_back_after_a_delete_answers_unknown_for_the_row_that_took_its_place() {
    let fixture = fixture();
    let database = &fixture.database;
    let account = id_of(&account_a());
    let (old, index) = sent_row(database, &account);
    let planted = stored(database, &names::pointer_name(&old)).unwrap();
    database
        .transaction(|transaction| delete(transaction, &account))
        .unwrap();
    assert_eq!(stored(database, &names::pointer_name(&old)), None);
    let (new, again) = sent_row(database, &account);
    assert_eq!(again, index, "the new message took the index of the old");

    plant(database, &names::pointer_name(&old), &planted);

    assert_eq!(
        answers(database, &[old, new]),
        [Ok(RowDelivery::Unknown), Ok(gone_for_device_1())]
    );
}

#[test]
fn a_received_row_has_no_pointer_and_answers_unknown_by_its_own_id() {
    let fixture = fixture();
    let database = &fixture.database;
    let sender = account_a();
    let token = confirmed(&sender);
    let id = RowId::fresh();
    database
        .transaction(|transaction| {
            record_received(transaction, &defaults(), &token, 7, id, b"hello")
        })
        .unwrap();

    assert_eq!(stored(database, &names::pointer_name(&id)), None);
    assert_eq!(answers(database, &[id]), [Ok(RowDelivery::Unknown)]);
}

#[test]
fn a_pointer_at_a_received_row_answers_unknown_even_with_the_id_of_that_row() {
    let fixture = fixture();
    let database = &fixture.database;
    let sender = account_a();
    let token = confirmed(&sender);
    let account = id_of(&sender);
    let id = RowId::fresh();
    database
        .transaction(|transaction| {
            record_received(transaction, &defaults(), &token, 7, id, b"hello")
        })
        .unwrap();
    let pointer = Pointer::new(
        account.as_bytes(),
        0,
        1,
        vec![(1, pigeon_core::outbox::MessageId::fresh())],
    )
    .unwrap();
    plant(database, &names::pointer_name(&id), &pointer.encode());

    assert_eq!(answers(database, &[id]), [Ok(RowDelivery::Unknown)]);
}

#[test]
fn a_pointer_at_a_row_that_is_not_there_answers_unknown() {
    let fixture = fixture();
    let database = &fixture.database;
    let account = id_of(&account_a());
    let id = RowId::fresh();
    let pointer = Pointer::new(
        account.as_bytes(),
        5,
        1,
        vec![(1, pigeon_core::outbox::MessageId::fresh())],
    )
    .unwrap();
    plant(database, &names::pointer_name(&id), &pointer.encode());

    assert_eq!(answers(database, &[id]), [Ok(RowDelivery::Unknown)]);
}

#[test]
fn a_pointer_the_writer_would_not_write_is_the_error_of_its_id_alone() {
    let fixture = fixture();
    let database = &fixture.database;
    let account = id_of(&account_a());
    let (good, _) = sent_row(database, &account);
    let broken = RowId::fresh();
    plant(database, &names::pointer_name(&broken), &[0x01, 0x02]);

    assert_eq!(
        answers(database, &[broken, good]),
        [Err(malformed()), Ok(gone_for_device_1())]
    );
}

#[test]
fn a_second_entry_for_the_same_device_is_damaged_and_changes_nothing() {
    let fixture = fixture();
    let database = &fixture.database;
    let account = id_of(&account_a());
    let row = SentRow {
        devices: 2,
        ..SentRow::to_one_device()
    };
    let index = database
        .transaction(|transaction| {
            record_sent(transaction, &defaults(), &account, 1, b"mine", &row)
        })
        .unwrap();
    let before = stored(database, &names::pointer_name(&row.id)).unwrap();

    let again = database.transaction(|transaction| {
        add_sent_copy_in(
            transaction,
            &account,
            index,
            &row.id,
            1,
            pigeon_core::outbox::MessageId::fresh(),
        )
    });

    assert_eq!(again, Err(damaged()));
    assert_eq!(
        stored(database, &names::pointer_name(&row.id)),
        Some(before)
    );
}

#[test]
fn a_later_copy_of_a_row_is_listed_by_device_and_adds_nothing_to_the_counted_bytes() {
    let fixture = fixture();
    let database = &fixture.database;
    let account = id_of(&account_a());
    let row = SentRow {
        devices: 3,
        ..SentRow::to_one_device()
    };
    let index = database
        .transaction(|transaction| {
            record_sent(transaction, &defaults(), &account, 1, b"mine", &row)
        })
        .unwrap();
    let before = usage(database, &account).unwrap();

    for device in [3, 2] {
        database
            .transaction(|transaction| {
                add_sent_copy_in(
                    transaction,
                    &account,
                    index,
                    &row.id,
                    device,
                    pigeon_core::outbox::MessageId::fresh(),
                )
            })
            .unwrap();
    }

    assert_eq!(usage(database, &account).unwrap(), before);
    let listed = match answers(database, &[row.id]).remove(0).unwrap() {
        RowDelivery::Copies { copies, .. } => {
            copies.iter().map(|copy| copy.device).collect::<Vec<_>>()
        }
        RowDelivery::Unknown => panic!("the row answers"),
    };
    assert_eq!(listed, [1, 2, 3]);
}

#[test]
fn a_sent_row_counts_its_value_its_overhead_and_its_pointer_at_the_size_of_the_send() {
    let fixture = fixture();
    let database = &fixture.database;
    let account = id_of(&account_a());
    let row = SentRow {
        devices: 4,
        ..SentRow::to_one_device()
    };
    database
        .transaction(|transaction| {
            record_sent(transaction, &defaults(), &account, 1, b"mine", &row)
        })
        .unwrap();

    let usage = usage(database, &account).unwrap();

    let value_len = 26 + 4;
    assert_eq!(usage.conversation.rows(), 1);
    assert_eq!(
        usage.conversation.value_bytes(),
        value_len + 1_024 + 43 + 17 * 4
    );
}

#[test]
fn a_later_copy_is_added_only_where_the_pointer_says_its_row_is() {
    let fixture = fixture();
    let database = &fixture.database;
    let (account, other) = (id_of(&account_a()), id_of(&account_b()));
    let row = SentRow {
        id: RowId::fresh(),
        devices: 2,
        copies: vec![(1, MessageId::fresh())],
    };
    let id = row.id;
    let index = database
        .transaction(|transaction| {
            record_sent(transaction, &defaults(), &account, 1_000, b"mine", &row)
        })
        .unwrap();
    let add = |account: &AccountId, index: u64| {
        database.transaction(|transaction| {
            add_sent_copy_in(transaction, account, index, &id, 2, MessageId::fresh())
        })
    };

    assert_eq!(
        add(&other, index),
        Err(damaged()),
        "the account of another conversation"
    );
    assert_eq!(
        add(&account, index + 1),
        Err(damaged()),
        "the index of another row"
    );
    assert_eq!(add(&account, index), Ok(()), "the place the pointer holds");
}

/// A sent row of `account` to two devices with one copy listed, its id and its index.
fn two_device_row(database: &Database, account: &AccountId) -> (RowId, u64) {
    let row = SentRow {
        devices: 2,
        ..SentRow::to_one_device()
    };
    let index = database
        .transaction(|transaction| record_sent(transaction, &defaults(), account, 1, b"mine", &row))
        .unwrap();
    (row.id, index)
}

fn add_second_copy(
    database: &Database,
    account: &AccountId,
    index: u64,
    id: &RowId,
) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        add_sent_copy_in(transaction, account, index, id, 2, MessageId::fresh())
    })
}

#[test]
fn a_later_copy_of_a_pointer_that_outlived_its_row_is_not_listed_for_the_row_at_its_place() {
    let fixture = fixture();
    let database = &fixture.database;
    let account = id_of(&account_a());
    let (old, index) = two_device_row(database, &account);
    let planted = stored(database, &names::pointer_name(&old)).unwrap();
    database
        .transaction(|transaction| delete(transaction, &account))
        .unwrap();
    let (new, again) = two_device_row(database, &account);
    assert_eq!(again, index, "the new message took the index of the old");
    plant(database, &names::pointer_name(&old), &planted);
    let new_pointer = stored(database, &names::pointer_name(&new));

    assert_eq!(
        add_second_copy(database, &account, index, &old),
        Err(damaged())
    );

    assert_eq!(stored(database, &names::pointer_name(&old)), Some(planted));
    assert_eq!(stored(database, &names::pointer_name(&new)), new_pointer);
    assert_eq!(
        add_second_copy(database, &account, index, &new),
        Ok(()),
        "the row that holds the id takes its copy"
    );
}

/// The pointer decides alone: a row that holds the id at another place, by its index or by its
/// account, takes no copy.
#[test]
fn a_later_copy_is_refused_at_another_place_that_holds_the_same_row_id() {
    let fixture = fixture();
    let database = &fixture.database;
    let (account, other) = (id_of(&account_a()), id_of(&account_b()));
    let (id, index) = two_device_row(database, &account);
    let row = stored(database, &names::message_name(&account, index)).unwrap();
    plant(database, &names::message_name(&account, index + 1), &row);
    plant(database, &names::message_name(&other, index), &row);
    let pointer = stored(database, &names::pointer_name(&id));

    assert_eq!(
        add_second_copy(database, &account, index + 1, &id),
        Err(damaged()),
        "the same account, another index"
    );
    assert_eq!(
        add_second_copy(database, &other, index, &id),
        Err(damaged()),
        "the same index, another account"
    );

    assert_eq!(stored(database, &names::pointer_name(&id)), pointer);
}

#[test]
fn a_later_copy_of_a_row_that_is_gone_is_damage_and_changes_nothing() {
    let fixture = fixture();
    let database = &fixture.database;
    let account = id_of(&account_a());
    let (id, index) = two_device_row(database, &account);
    RawRecords::delete(database, &names::message_name(&account, index)).unwrap();
    let pointer = stored(database, &names::pointer_name(&id));

    assert_eq!(
        add_second_copy(database, &account, index, &id),
        Err(damaged())
    );

    assert_eq!(stored(database, &names::pointer_name(&id)), pointer);
}
