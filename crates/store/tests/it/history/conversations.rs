// SPDX-License-Identifier: AGPL-3.0-only
//! The list of conversations through the public API of the store, on a real `SQLCipher` profile
//! that is reopened: the order, the newest message and the delivery of the own newest message
//! survive the open and give what the id of the row gives. The other cases of the list are in the
//! unit tests of `src/history/tests/conversations.rs`, which can plant what the writer would not
//! write.

use pigeon_crypto::account::AccountId;
use pigeon_store::database::Database;
use pigeon_store::history::{self, ConversationList, states_of_rows};

use super::states::{copy_id, sent};
use super::support::{send_all, store_real_contact};
use crate::outbox::support::{
    NOW, SEED_A, address, awaiting_first, enqueue, key, message_copy, settings,
};
use crate::shared::Profile;

fn list(database: &Database, start: usize, size: usize) -> ConversationList {
    database
        .transaction(|transaction| history::conversations_in(transaction, start, size))
        .unwrap()
}

fn accounts(list: &ConversationList) -> Vec<AccountId> {
    list.rows().iter().map(|row| *row.account()).collect()
}

#[test]
fn the_list_is_the_same_after_the_profile_is_opened_again() {
    let mut profile = Profile::new();
    let accounts_in_order: Vec<AccountId> = (0..3)
        .map(|number| store_real_contact(&profile.database, number))
        .collect();
    for (number, account) in accounts_in_order.iter().enumerate() {
        // Message times are the index in the slice of `send_all`, so a longer conversation
        // ends later: the third is the newest.
        let texts = vec!["x"; number + 1];
        send_all(&profile.database, account, &texts);
    }
    let before = list(&profile.database, 0, 16);

    profile.restart();
    let after = list(&profile.database, 0, 16);

    assert_eq!(accounts(&before), accounts(&after));
    assert_eq!(after.rows().len(), 3);
    assert_eq!(after.order(), before.order());
}

#[test]
fn the_delivery_of_each_own_newest_message_is_what_the_id_of_its_row_gives_after_a_reopen() {
    let mut profile = Profile::new();
    let first = store_real_contact(&profile.database, 0);
    let second = store_real_contact(&profile.database, 1);
    let all = settings(|_| {});
    let (queued_at, queued) = sent(&profile.database, &first, 2, 1, (1, copy_id(1)));
    enqueue(
        &profile.database,
        &all,
        &address(SEED_A, 1, key()),
        &message_copy(copy_id(1), NOW, queued_at),
    )
    .unwrap();
    let (waiting_at, awaiting) = sent(&profile.database, &second, 1, 1, (2, copy_id(2)));
    awaiting_first(
        &profile.database,
        &all,
        &address(SEED_A, 2, key()),
        copy_id(2),
        NOW + 1,
        waiting_at,
    );
    profile.restart();

    let listed = list(&profile.database, 0, 16);

    let asked = states_of_rows(&profile.database, &[queued, awaiting]).unwrap();
    assert_eq!(accounts(&listed), [first, second]);
    for (row, answer) in listed.rows().iter().zip(&asked) {
        assert_eq!(
            row.delivery().unwrap().as_ref().unwrap(),
            answer.as_ref().unwrap()
        );
    }
}
