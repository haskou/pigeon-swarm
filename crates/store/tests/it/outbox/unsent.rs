// SPDX-License-Identifier: AGPL-3.0-only
//! The unsent texts through the public API of the store: their order, the replacement and the
//! deletion, their end with a conversation and a contact, and every pass over the copies, which
//! leaves them as they are.

mod call_cost;
mod passes;
mod room;

use pigeon_core::history::row_id::RowId;
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::MAX_QUEUED_VALUE_BYTES;
use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_crypto::account::AccountId;
use pigeon_store::contact_removal::delete_contact_in;
use pigeon_store::database::Database;
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::history::{self, SentRow, record_sent};
use pigeon_store::outbox::{
    NewUnsentText, accounts_with_unsent, delete_unsent_in, end_unsent_in, store_unsent_in,
    unsent_of_account, unsent_of_claim,
};

use super::support::{NOW, settings};
use crate::contacts::support::{ALICE_SEED, BOB_SEED, account_of, record_name};
use crate::history::support::store_contact;
use crate::shared::{Profile, plant_contact_row};

/// The time of the first press of the tests, in milliseconds.
const PRESSED: u64 = NOW * 1000;

/// The row id whose bytes start with `high` and `low`.
const fn row(high: u8, low: u8) -> RowId {
    let mut bytes = [0xEE; 16];
    bytes[0] = high;
    bytes[1] = low;
    RowId::from_bytes(bytes)
}

/// Stores `text` as the unsent text `id` of `account` in a transaction of its own.
fn store(
    database: &Database,
    settings: &OutboxSettings,
    account: &AccountId,
    id: RowId,
    text: &[u8],
    replaces: Option<RowId>,
) -> Result<(), StoreError> {
    let new = NewUnsentText {
        id,
        time_ms: PRESSED,
        network: &[1],
        text,
    };
    database.transaction(|transaction| {
        store_unsent_in(transaction, settings, account, &new, replaces.as_ref())
    })
}

/// Stores a short unsent text under the default settings.
fn store_short(database: &Database, account: &AccountId, id: RowId, text: &str) {
    let settings = OutboxSettings::default();
    store(database, &settings, account, id, text.as_bytes(), None).unwrap();
}

/// The byte cap at its lowest, so unsent texts take the room of eight of the largest copies.
fn few_bytes() -> OutboxSettings {
    settings(|values| values.bytes = 16 * MAX_QUEUED_VALUE_BYTES as u64)
}

fn delete(database: &Database, id: RowId) -> Result<(), StoreError> {
    database.transaction(|transaction| delete_unsent_in(transaction, &id))
}

/// Every row whose name starts with `prefix`, with its value.
fn rows(database: &Database, prefix: &str) -> Vec<(String, Vec<u8>)> {
    let names = database.names_with_prefix(prefix).unwrap();
    names
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

/// The unsent texts of `account` that read back: the row and the text, in the order read.
fn texts(database: &Database, account: &AccountId) -> Vec<(RowId, String)> {
    let read = unsent_of_account(database, account).unwrap();
    assert_eq!(read.unreadable, 0);
    read.texts
        .into_iter()
        .map(|text| {
            let id = text.id();
            (id, String::from_utf8(text.into_text().to_vec()).unwrap())
        })
        .collect()
}

fn alice() -> AccountId {
    account_of(ALICE_SEED).0
}

fn bob() -> AccountId {
    account_of(BOB_SEED).0
}

#[test]
fn unsent_texts_are_read_in_the_order_they_were_stored_after_a_restart() {
    let mut profile = Profile::new();
    for (id, text) in [(9, "one"), (5, "two"), (7, "three")] {
        store_short(&profile.database, &alice(), row(id, 0), text);
    }
    store_short(&profile.database, &bob(), row(1, 0), "for bob");

    profile.restart();

    assert_eq!(
        texts(&profile.database, &alice()),
        [
            (row(9, 0), "one".to_owned()),
            (row(5, 0), "two".to_owned()),
            (row(7, 0), "three".to_owned())
        ]
    );
    let of_bob = unsent_of_account(&profile.database, &bob()).unwrap();
    assert_eq!(of_bob.texts.len(), 1);
    assert_eq!(of_bob.texts[0].time_ms(), PRESSED);
    assert_eq!(of_bob.texts[0].network(), [1]);
}

#[test]
fn a_text_or_a_network_that_the_layout_refuses_is_not_stored() {
    let profile = Profile::new();
    let longest = pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
    let attempt = |network: &[u8], text: &[u8]| {
        let new = NewUnsentText {
            id: row(1, 0),
            time_ms: PRESSED,
            network,
            text,
        };
        profile.database.transaction(|transaction| {
            store_unsent_in(
                transaction,
                &OutboxSettings::default(),
                &alice(),
                &new,
                None,
            )
        })
    };
    for (network, text) in [
        (vec![1], Vec::new()),
        (vec![1], vec![b'x'; longest + 1]),
        (vec![1], vec![0xFF]),
        (Vec::new(), b"text".to_vec()),
        (vec![1; 256], b"text".to_vec()),
    ] {
        assert_eq!(
            attempt(&network, &text),
            Err(OutboxError::CopyInvalid.into())
        );
    }
    assert_eq!(rows(&profile.database, "outbox."), []);
    attempt(&[1; 255], &vec![b'x'; longest]).unwrap();
    assert_eq!(texts(&profile.database, &alice())[0].1.len(), longest);
}

#[test]
fn a_replaced_text_goes_and_the_new_one_is_the_last() {
    let profile = Profile::new();
    store_short(&profile.database, &alice(), row(1, 0), "old");
    store_short(&profile.database, &alice(), row(2, 0), "other");

    store(
        &profile.database,
        &OutboxSettings::default(),
        &alice(),
        row(3, 0),
        b"new",
        Some(row(1, 0)),
    )
    .unwrap();

    assert_eq!(
        texts(&profile.database, &alice()),
        [
            (row(2, 0), "other".to_owned()),
            (row(3, 0), "new".to_owned())
        ]
    );
}

#[test]
fn the_text_that_replaces_the_last_one_takes_the_next_sequence() {
    let profile = Profile::new();
    store_short(&profile.database, &alice(), row(1, 0), "old");

    store(
        &profile.database,
        &OutboxSettings::default(),
        &alice(),
        row(2, 0),
        b"new",
        Some(row(1, 0)),
    )
    .unwrap();

    let names = profile.database.names_with_prefix("outbox.u.v1.").unwrap();
    assert_eq!(names.len(), 1);
    assert!(names[0].contains(".0000000000000001."), "{}", names[0]);
}

/// A replacement of `replaced` by a text of Alice that is refused with `refusal` and changes no
/// row of the profile.
fn assert_refused_with_nothing_changed(profile: &Profile, replaced: RowId, refusal: OutboxError) {
    let before = rows(&profile.database, "");
    let refused = store(
        &profile.database,
        &OutboxSettings::default(),
        &alice(),
        row(4, 0),
        b"new",
        Some(replaced),
    );
    assert_eq!(refused, Err(refusal.into()));
    assert_eq!(rows(&profile.database, ""), before);
}

#[test]
fn replacing_a_text_of_another_account_is_refused() {
    let profile = Profile::new();
    store_short(&profile.database, &alice(), row(1, 0), "for alice");
    store_short(&profile.database, &bob(), row(2, 0), "for bob");

    assert_refused_with_nothing_changed(&profile, row(2, 0), OutboxError::UnsentOfAnotherAccount);
}

#[test]
fn replacing_a_text_that_is_a_message_already_stores_nothing() {
    let profile = Profile::new();
    let message = row(3, 0);
    profile
        .database
        .transaction(|transaction| {
            let mut sent = SentRow::to_one_device();
            sent.id = message;
            record_sent(
                transaction,
                &HistorySettings::default(),
                &alice(),
                PRESSED,
                b"sent",
                &sent,
            )
        })
        .unwrap();

    assert_refused_with_nothing_changed(&profile, message, OutboxError::UnsentAlreadySent);
}

/// The two writes of a replacement are the delete of the old row and the write of the new one: a
/// caller that fails after both, and a room that refuses the new text after the delete, both
/// leave every row as it was.
#[test]
fn replacing_an_unsent_text_is_one_commit() {
    let profile = Profile::new();
    let old = row(1, 0);
    store_short(&profile.database, &alice(), old, "old");
    let before = rows(&profile.database, "");
    let longest = vec![b'x'; pigeon_proto::payload_envelope::MAX_TEXT_BYTES];
    let new = |text| NewUnsentText {
        id: row(2, 0),
        time_ms: PRESSED,
        network: &[1],
        text,
    };

    let after_both: Result<(), StoreError> = profile.database.transaction(|transaction| {
        let settings = OutboxSettings::default();
        store_unsent_in(transaction, &settings, &alice(), &new(b"new"), Some(&old))?;
        Err(StoreError::BackendFault(None))
    });
    assert_eq!(after_both, Err(StoreError::BackendFault(None)));
    assert_eq!(rows(&profile.database, ""), before);

    // The longest texts that fit and the old one leave no room for one more.
    let few = few_bytes();
    let stored = 38 + longest.len();
    let fit = usize::try_from(few.unsent_bytes()).unwrap() / stored;
    for number in 0..u8::try_from(fit).unwrap() {
        let id = row(3, number);
        store(&profile.database, &few, &alice(), id, &longest, None).unwrap();
    }
    let before = rows(&profile.database, "");
    let after_the_delete = profile.database.transaction(|transaction| {
        store_unsent_in(transaction, &few, &alice(), &new(&longest), Some(&old))
    });
    assert_eq!(
        after_the_delete,
        Err(OutboxError::OutboxFull(CapKind::Bytes).into())
    );
    assert_eq!(rows(&profile.database, ""), before);
}

#[test]
fn replacing_a_text_whose_chat_was_deleted_stores_the_new_one() {
    let profile = Profile::new();
    store_short(
        &profile.database,
        &alice(),
        row(1, 0),
        "deleted with its chat",
    );
    profile
        .database
        .transaction(|transaction| {
            history::delete_conversation(transaction, &alice(), &OutboxSettings::default(), NOW)
        })
        .unwrap();

    store(
        &profile.database,
        &OutboxSettings::default(),
        &alice(),
        row(2, 0),
        b"new",
        Some(row(1, 0)),
    )
    .unwrap();

    assert_eq!(
        texts(&profile.database, &alice()),
        [(row(2, 0), "new".to_owned())]
    );
}

#[test]
fn a_deletion_takes_one_text_and_a_second_one_finds_nothing() {
    let profile = Profile::new();
    store_short(&profile.database, &alice(), row(1, 0), "first");
    store_short(&profile.database, &bob(), row(2, 0), "second");

    delete(&profile.database, row(1, 0)).unwrap();

    assert_eq!(texts(&profile.database, &alice()), []);
    let before = rows(&profile.database, "");
    assert_eq!(
        delete(&profile.database, row(1, 0)),
        Err(OutboxError::UnsentNotThere.into())
    );
    assert_eq!(rows(&profile.database, ""), before);
    assert_eq!(texts(&profile.database, &bob()).len(), 1);
}

/// Ends the unsent text `id` of `account`, as the commit of its message does.
fn end(database: &Database, account: &AccountId, id: RowId) -> Result<(), StoreError> {
    database.transaction(|transaction| end_unsent_in(transaction, account, &id))
}

#[test]
fn the_commit_of_a_message_ends_the_unsent_text_of_its_own_account_and_no_other() {
    let profile = Profile::new();
    let database = &profile.database;
    store_short(database, &alice(), row(1, 1), "first");
    store_short(database, &alice(), row(1, 2), "second");
    store_short(database, &bob(), row(2, 1), "to bob");
    let not_there = Err(StoreError::Outbox(OutboxError::UnsentNotThere));
    let before = rows(database, "outbox.");

    assert_eq!(end(database, &bob(), row(1, 1)), not_there);
    assert_eq!(end(database, &alice(), row(9, 9)), not_there);
    assert_eq!(rows(database, "outbox."), before);
    end(database, &alice(), row(1, 1)).unwrap();

    assert_eq!(
        texts(database, &alice()),
        [(row(1, 2), "second".to_owned())]
    );
    assert_eq!(texts(database, &bob()).len(), 1);
    assert_eq!(end(database, &alice(), row(1, 1)), not_there);
}

#[test]
fn the_text_to_send_is_the_one_of_the_row_and_of_the_account() {
    let profile = Profile::new();
    let database = &profile.database;
    store_short(database, &alice(), row(1, 1), "first");
    store_short(database, &alice(), row(1, 2), "second");
    let read = |account: &AccountId, id| unsent_of_claim(database, account.as_bytes(), &id);

    let second = read(&alice(), row(1, 2)).unwrap();
    assert_eq!(second.id(), row(1, 2));
    assert_eq!(second.into_text().as_slice(), b"second");
    assert_eq!(
        read(&bob(), row(1, 2)).err(),
        Some(OutboxError::UnsentOfAnotherAccount.into())
    );
    assert_eq!(
        read(&alice(), row(9, 9)).err(),
        Some(OutboxError::UnsentNotThere.into())
    );
}

#[test]
fn the_accounts_are_the_contacts_that_read_back_and_the_others_are_counted() {
    let profile = Profile::new();
    store_contact(&profile.database, ALICE_SEED);
    store_short(&profile.database, &alice(), row(1, 0), "one");
    store_short(&profile.database, &alice(), row(2, 0), "two");
    store_short(&profile.database, &bob(), row(3, 0), "no contact");

    let found = accounts_with_unsent(&profile.database).unwrap();
    assert_eq!(found.accounts, [alice()]);
    assert_eq!(found.unreadable, 1);

    plant_contact_row(&profile.database, &record_name(&bob()), b"damaged");
    let found = accounts_with_unsent(&profile.database).unwrap();
    assert_eq!(found.accounts, [alice()]);
    assert_eq!(found.unreadable, 1);
}

#[test]
fn a_deleted_conversation_and_a_deleted_contact_leave_no_unsent_text() {
    let profile = Profile::new();
    store_contact(&profile.database, ALICE_SEED);
    let settings = OutboxSettings::default();
    for by_contact in [false, true] {
        store_short(&profile.database, &alice(), row(1, 0), "one");
        store_short(&profile.database, &alice(), row(2, 0), "two");
        let kept = row(3, u8::from(by_contact));
        store_short(&profile.database, &bob(), kept, "for bob");
        let of_bob = texts(&profile.database, &bob());
        assert_eq!(texts(&profile.database, &alice()).len(), 2);
        assert_eq!(of_bob.len(), 1 + usize::from(by_contact));

        profile
            .database
            .transaction(|transaction| {
                if by_contact {
                    delete_contact_in(transaction, &settings, &alice(), NOW)
                } else {
                    // The conversation has no history row.
                    history::delete_conversation(transaction, &alice(), &settings, NOW)
                }
            })
            .unwrap();

        assert_eq!(texts(&profile.database, &alice()), []);
        assert_eq!(texts(&profile.database, &bob()), of_bob);
        assert_eq!(rows(&profile.database, "outbox.t.v1."), []);
    }
}
