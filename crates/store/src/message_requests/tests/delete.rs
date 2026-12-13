// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a request the user chose, of one and of all (ADR 0021 section 2.7): it runs the
//! body of the eviction, so every family of the account goes in one transaction and a tombstone
//! comes back only where the head says the request removed one. What it refuses removes nothing,
//! and the acknowledgements owed for the account are settled by the three removals alike.

use pigeon_core::outbox::settings::OutboxSettings;

use super::fixtures::{
    NOW, Stranger, accepted_with_its_head_kept, entry, every_row_naming, message_id,
    plant_other_families, plant_owed, plant_request, seen_entry,
};
use crate::contact_removal::delete_contact_in;
use crate::database::{Database, RawRecords};
use crate::error::{MessageRequestError, StoreError};
use crate::message_requests::{DeletedRequests, delete_all_in, delete_in, names};
use crate::seen_messages::Seen;
use crate::test_fixture::Profile;
use crate::{contacts, seen_messages};

const LATER: u64 = NOW + 60;

fn delete(database: &Database, account: &Stranger) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        delete_in(
            transaction,
            &OutboxSettings::default(),
            &account.bytes(),
            LATER,
        )
    })
}

fn delete_all(database: &Database) -> Result<DeletedRequests, StoreError> {
    database
        .transaction(|transaction| delete_all_in(transaction, &OutboxSettings::default(), LATER))
}

fn refused_with(result: Result<(), StoreError>, error: MessageRequestError) -> bool {
    matches!(result, Err(StoreError::MessageRequest(found)) if found == error)
}

/// A profile with the requests of the strangers numbered `numbers`, each first seen at the time
/// 10 and holding a row of every family and two listed keys of its own.
fn requests(numbers: &[u8]) -> (Profile, Vec<Stranger>) {
    let profile = Profile::new();
    let strangers: Vec<Stranger> = numbers.iter().copied().map(Stranger::new).collect();
    for (stranger, number) in strangers.iter().zip(numbers) {
        let keys = [entry(number * 2), entry(number * 2 + 1)];
        plant_request(&profile.database, stranger, 10, false, &keys);
        plant_other_families(&profile, stranger, 0xA1);
    }
    (profile, strangers)
}

/// Every row of the database, by name and value.
fn everything(database: &Database) -> Vec<(String, Vec<u8>)> {
    every_row_naming(database, "")
}

/// What may stay under the hex of a removed account: its seen message ids and the finished records
/// of the copies the removal dropped.
fn may_stay(name: &str) -> bool {
    name.starts_with("seen-message.") || name.starts_with("outbox.t.v1.")
}

#[test]
fn a_delete_leaves_no_row_that_names_the_account_but_its_seen_ids_and_touches_no_other_account() {
    let (profile, strangers) = requests(&[1, 2]);
    let database = &profile.database;
    let (deleted, other) = (&strangers[0], &strangers[1]);
    plant_owed(database, deleted, 1);
    let before = every_row_naming(database, &deleted.digits());
    let other_before = every_row_naming(database, &other.digits());
    assert!(
        before.len() >= 12,
        "a row of every family is planted: {before:?}"
    );

    delete(database, deleted).unwrap();

    let after = every_row_naming(database, &deleted.digits());
    assert!(after.iter().all(|(name, _)| may_stay(name)), "{after:?}");
    assert!(
        after
            .iter()
            .any(|(name, _)| name.starts_with("seen-message.")),
        "the seen message ids stay: {after:?}"
    );
    assert_eq!(every_row_naming(database, &other.digits()), other_before);
}

#[test]
fn a_delete_writes_the_tombstone_only_where_the_head_says_the_request_removed_one() {
    let profile = Profile::new();
    let database = &profile.database;
    let (flagged, plain) = (Stranger::new(1), Stranger::new(2));
    plant_request(database, &flagged, 10, true, &[]);
    plant_request(database, &plain, 10, false, &[]);

    delete(database, &flagged).unwrap();
    delete(database, &plain).unwrap();

    let tombstone = |stranger: &Stranger| {
        contacts::load_tombstone(database, &stranger.account)
            .unwrap()
            .is_some()
    };
    assert!(tombstone(&flagged), "the request had removed a tombstone");
    assert!(
        !tombstone(&plain),
        "a stranger gets no permanent row by being deleted"
    );
}

#[test]
fn an_account_with_no_head_is_not_a_request_and_a_delete_changes_nothing() {
    let (profile, strangers) = requests(&[1]);
    let database = &profile.database;
    let held_contact_only = Stranger::new(2);
    contacts::replace(
        database,
        &held_contact_only.account,
        None,
        &held_contact_only.contact(),
    )
    .unwrap();
    let before = everything(database);

    for account in [&held_contact_only, &Stranger::new(3)] {
        assert!(refused_with(
            delete(database, account),
            MessageRequestError::NotARequest
        ));
    }

    assert_eq!(everything(database), before);
    delete(database, &strangers[0]).expect("an account with a head is deleted");
}

#[test]
fn an_accepted_account_is_never_deleted_whether_its_head_was_left_or_its_record_is_damaged() {
    let (profile, strangers) = requests(&[1, 2]);
    let database = &profile.database;
    accepted_with_its_head_kept(database, &strangers[0]);
    database
        .transaction(|transaction| {
            RawRecords::put(
                transaction,
                &crate::correspondents::record_name(&strangers[1].account),
                &[0xFF; 3],
            )
        })
        .unwrap();
    let before = everything(database);

    for account in &strangers {
        assert!(refused_with(
            delete(database, account),
            MessageRequestError::RequestAccepted
        ));
    }

    assert_eq!(everything(database), before);
}

#[test]
fn a_request_whose_head_or_contact_does_not_read_back_is_unreadable_and_kept_whole() {
    let (profile, strangers) = requests(&[1, 2]);
    let database = &profile.database;
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &names::head(&strangers[0].bytes()), &[0xFF; 3])?;
            RawRecords::delete(
                transaction,
                &format!("contact.v1.{}", strangers[1].digits()),
            )
            .map(drop)
        })
        .unwrap();
    let before = everything(database);

    for account in &strangers {
        assert!(refused_with(
            delete(database, account),
            MessageRequestError::RequestUnreadable
        ));
    }

    assert_eq!(everything(database), before);
}

#[test]
fn delete_all_removes_every_request_in_one_transaction_and_a_second_call_finds_none() {
    let (profile, strangers) = requests(&[1, 2, 3]);
    let database = &profile.database;
    let kept = Stranger::new(4);
    contacts::replace(database, &kept.account, None, &kept.contact()).unwrap();
    let kept_before = every_row_naming(database, &kept.digits());

    let report = delete_all(database).unwrap();

    assert_eq!(report.unreadable(), 0);
    let mut removed: Vec<_> = report.removed().iter().map(|id| *id.as_bytes()).collect();
    removed.sort_unstable();
    let mut expected: Vec<_> = strangers.iter().map(Stranger::bytes).collect();
    expected.sort_unstable();
    assert_eq!(removed, expected);
    for stranger in &strangers {
        let left = every_row_naming(database, &stranger.digits());
        assert!(left.iter().all(|(name, _)| may_stay(name)), "{left:?}");
    }
    assert_eq!(every_row_naming(database, &kept.digits()), kept_before);
    let again = delete_all(database).unwrap();
    assert_eq!(again.removed().len(), 0);
    assert_eq!(again.unreadable(), 0);
}

#[test]
fn delete_all_skips_an_accepted_account_and_counts_each_request_that_does_not_read_back() {
    let (profile, strangers) = requests(&[1, 2, 3, 4]);
    let database = &profile.database;
    let (good, accepted, damaged_head, contact_missing) =
        (&strangers[0], &strangers[1], &strangers[2], &strangers[3]);
    accepted_with_its_head_kept(database, accepted);
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &names::head(&damaged_head.bytes()), &[0xFF; 3])?;
            RawRecords::delete(
                transaction,
                &format!("contact.v1.{}", contact_missing.digits()),
            )?;
            // A head name that is not the one computed from an account has no account to remove.
            RawRecords::put(transaction, "message-request.v1.a.NOT-AN-ACCOUNT", &[1; 10])
        })
        .unwrap();
    let skipped_before: Vec<_> = [accepted, damaged_head, contact_missing]
        .map(|stranger| every_row_naming(database, &stranger.digits()))
        .into();

    let report = delete_all(database).unwrap();

    assert_eq!(report.removed(), [good.account]);
    assert_eq!(report.unreadable(), 3, "damaged head, no contact, bad name");
    let skipped_after: Vec<_> = [accepted, damaged_head, contact_missing]
        .map(|stranger| every_row_naming(database, &stranger.digits()))
        .into();
    assert_eq!(skipped_after, skipped_before, "a skipped request is whole");
    let left = every_row_naming(database, &good.digits());
    assert!(left.iter().all(|(name, _)| may_stay(name)), "{left:?}");
}

#[test]
fn a_failure_after_delete_all_rolls_every_removal_back() {
    let (profile, _strangers) = requests(&[1, 2]);
    let database = &profile.database;
    let before = everything(database);

    let failed: Result<(), StoreError> = database.transaction(|transaction| {
        let report = delete_all_in(transaction, &OutboxSettings::default(), LATER)?;
        assert_eq!(report.removed().len(), 2);
        Err(StoreError::ReservedRecordName)
    });

    assert!(failed.is_err());
    assert_eq!(everything(database), before, "all or none");
    assert_eq!(delete_all(database).unwrap().removed().len(), 2);
}

/// The three removals of an account, by the body each one runs.
type Removal = fn(&Database, &Stranger) -> Result<(), StoreError>;

#[test]
fn each_removal_settles_the_owed_acknowledgements_of_its_account_and_of_no_other() {
    let removals: [(&str, Removal); 3] = [
        ("delete of one request", delete),
        ("delete of a contact", |database, account| {
            database.transaction(|transaction| {
                delete_contact_in(
                    transaction,
                    &OutboxSettings::default(),
                    &account.account,
                    LATER,
                )
            })
        }),
        ("eviction", |database, account| {
            use pigeon_core::message_requests::{Admission, RequestCap, admit};
            let (count, heads) = database
                .transaction(|transaction| {
                    Ok::<_, StoreError>((
                        crate::message_requests::count_in(transaction)?,
                        crate::message_requests::heads_in(transaction)?,
                    ))
                })
                .unwrap();
            let cap = RequestCap::lowered(count).unwrap();
            let Ok(Admission::Evict(token)) = admit(cap, &[0xEE; 32], count, &heads) else {
                panic!("a victim was expected");
            };
            assert_eq!(*token.victim(), account.bytes(), "the oldest is evicted");
            database.transaction(|transaction| {
                crate::message_requests::evict_in(
                    transaction,
                    &OutboxSettings::default(),
                    token,
                    LATER,
                )
            })
        }),
    ];
    for (path, remove) in removals {
        let profile = Profile::new();
        let database = &profile.database;
        let (removed, other) = (Stranger::new(1), Stranger::new(2));
        plant_request(database, &removed, 10, false, &[entry(1)]);
        plant_request(database, &other, 20, false, &[entry(2)]);
        for number in [1, 2] {
            plant_owed(database, &removed, number);
            plant_owed(database, &other, number);
        }
        let other_before = every_row_naming(database, &other.digits());

        remove(database, &removed).unwrap();

        for number in [1, 2] {
            assert!(
                matches!(
                    seen_entry(database, &removed, number),
                    Some(Seen::Shown { .. })
                ),
                "{path}: the text {number} is no longer owed"
            );
        }
        assert_eq!(
            every_row_naming(database, &other.digits()),
            other_before,
            "{path}: the entries of another account stay owed"
        );
        assert!(matches!(
            seen_entry(database, &other, 1),
            Some(Seen::Owed(_))
        ));
    }
}

#[test]
fn settling_an_account_with_nothing_owed_changes_no_row() {
    let (profile, strangers) = requests(&[1]);
    let database = &profile.database;
    let before = everything(database);

    database
        .transaction(|transaction| {
            seen_messages::settle_account_in(transaction, &strangers[0].account, NOW * 1000)
        })
        .unwrap();

    assert_eq!(everything(database), before);
}

#[test]
fn an_id_held_in_both_forms_is_settled_to_its_shown_form_and_never_fails_the_removal() {
    let (profile, strangers) = requests(&[1]);
    let database = &profile.database;
    let account = &strangers[0];
    plant_owed(database, account, 5);
    // The same id also in the shown form: local damage that a look-up refuses as malformed.
    let shown = seen_messages::shown_row_name(&account.account, &message_id(5));
    database
        .transaction(|transaction| {
            seen_messages::insert_shown_in(
                transaction,
                &account.account,
                &message_id(6),
                NOW + 5,
                (NOW + 5) * 1000,
            )?;
            let value = RawRecords::get(
                transaction,
                &seen_messages::shown_row_name(&account.account, &message_id(6)),
            )?
            .unwrap();
            RawRecords::put(transaction, &shown, &value)
        })
        .unwrap();
    assert!(
        database
            .transaction(|transaction| {
                seen_messages::lookup_in(transaction, &account.account, &message_id(5))
            })
            .is_err(),
        "the damage is real: a look-up refuses the entry"
    );

    delete(database, account).unwrap();

    let owed_row = seen_messages::owed_row_name(&account.account, &message_id(5));
    assert!(database.get(&owed_row).unwrap().is_none(), "no owed form");
    assert!(
        matches!(
            seen_entry(database, account, 5),
            Some(Seen::Shown {
                first_seen: NOW,
                ..
            })
        ),
        "one shown entry with the times of the owed one, not of the damaged shown row"
    );
}
