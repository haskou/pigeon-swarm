// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a request the user chose, of one and of many (ADR 0021 section 2.7): it runs the
//! body of the eviction, so every family of the account goes in one transaction and a tombstone
//! comes back only where the head says the request removed one. What it refuses removes nothing,
//! and the acknowledgements owed for the account are settled by the three removals alike. Which
//! requests a delete of many takes is in `named`.

mod named;

use std::collections::BTreeSet;

use pigeon_core::message_requests::{AccountBytes, Admission, RequestCap, admit};
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::work_count;

use super::fixtures::{
    NOW, Stranger, accepted_with_its_head_kept, entry, every_request_name, every_row_naming,
    message_id, plant_bad_device_key, plant_other_families, plant_owed, plant_request,
    plant_revoked_keys, revoked_key, seen_entry,
};
use crate::contact_removal::delete_contact_in;
use crate::database::{Database, RawRecords};
use crate::error::{HistoryError, MessageRequestError, StoreError};
use crate::message_requests::{
    DeleteAllError, DeletedRequests, RequestName, count_in, delete_in, delete_named_in, evict_in,
    heads_in, names,
};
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

/// The delete of many requests that names all of them.
fn delete_all(database: &Database) -> Result<DeletedRequests, StoreError> {
    delete_named(database, &every_request_name(database))
}

fn delete_named(
    database: &Database,
    named: &BTreeSet<RequestName>,
) -> Result<DeletedRequests, StoreError> {
    match delete_asking(database, named, |_| false) {
        (Ok(report), _) => Ok(report),
        (Err(DeleteAllError::Store(error)), _) => Err(error),
        (Err(DeleteAllError::Stopped), _) => panic!("nothing asked for a stop"),
    }
}

/// [`delete_asking`] that names every request.
fn delete_all_asking(
    database: &Database,
    stops: impl FnMut(usize) -> bool,
) -> (Result<DeletedRequests, DeleteAllError>, usize) {
    delete_asking(database, &every_request_name(database), stops)
}

/// The delete of the requests `named` that stops when `stops` says so of the number of the
/// question, from 1 on: what it came to, and how many questions it asked.
fn delete_asking(
    database: &Database,
    named: &BTreeSet<RequestName>,
    mut stops: impl FnMut(usize) -> bool,
) -> (Result<DeletedRequests, DeleteAllError>, usize) {
    let mut asked = 0;
    let result = database.transaction(|transaction| {
        delete_named_in(
            transaction,
            &OutboxSettings::default(),
            named,
            LATER,
            || {
                asked += 1;
                stops(asked)
            },
        )
    });
    (result, asked)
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
fn a_request_whose_contact_does_not_read_back_is_unreadable_and_kept_whole() {
    let (profile, strangers) = requests(&[1]);
    let database = &profile.database;
    let contact = format!("contact.v1.{}", strangers[0].digits());
    database
        .transaction(|transaction| RawRecords::delete(transaction, &contact).map(drop))
        .unwrap();
    let before = everything(database);

    assert!(refused_with(
        delete(database, &strangers[0]),
        MessageRequestError::RequestUnreadable
    ));

    assert_eq!(everything(database), before);
}

fn damage_head(database: &Database, account: &Stranger) {
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &names::head(&account.bytes()), &[0xFF; 3])
        })
        .unwrap();
}

/// Nothing says any more whether the request had removed a tombstone, so the account keeps the
/// protection that the delete of a contact leaves: a tombstone and its seen base keys.
#[test]
fn a_request_with_a_damaged_head_is_deleted_as_a_contact_is_and_touches_no_other_account() {
    for all in [false, true] {
        let (profile, strangers) = requests(&[1, 2]);
        let database = &profile.database;
        let (damaged, other) = (&strangers[0], &strangers[1]);
        damage_head(database, damaged);
        plant_owed(database, damaged, 1);
        let base_keys = every_row_naming(database, "seen-base-key.v1.");
        let other_before = every_row_naming(database, &other.digits());

        if all {
            let report = delete_all(database).unwrap();
            assert_eq!((report.removed().len(), report.unreadable()), (2, 0));
        } else {
            delete(database, damaged).unwrap();
            assert_eq!(every_row_naming(database, &other.digits()), other_before);
            assert_eq!(every_row_naming(database, "seen-base-key.v1."), base_keys);
        }

        let tombstone = contacts::load_tombstone(database, &damaged.account).unwrap();
        assert!(tombstone.is_some(), "all: {all}");
        let left = every_row_naming(database, &damaged.digits());
        assert!(
            left.iter()
                .all(|(name, _)| may_stay(name) || name.starts_with("contact.tombstone.v1.")),
            "all: {all}: {left:?}"
        );
        let settled = seen_entry(database, damaged, 1);
        assert!(matches!(settled, Some(Seen::Shown { .. })), "all: {all}");
    }
}

/// A request whose contact holds a device key that is not canonical: `flagged` says that its head
/// asks for the tombstone, `head_damaged` that the head no longer says.
fn request_with_a_bad_key(flagged: bool, head_damaged: bool) -> (Profile, Stranger) {
    let profile = Profile::new();
    let request = Stranger::new(1);
    plant_request(&profile.database, &request, 10, flagged, &[entry(1)]);
    plant_other_families(&profile, &request, 0xA1);
    plant_bad_device_key(&profile.database, &request);
    if head_damaged {
        damage_head(&profile.database, &request);
    }
    (profile, request)
}

#[test]
fn a_request_with_a_bad_device_key_is_unreadable_where_its_delete_writes_a_tombstone() {
    for (flagged, head_damaged) in [(true, false), (false, true)] {
        let (profile, request) = request_with_a_bad_key(flagged, head_damaged);
        let before = everything(&profile.database);

        assert_eq!(
            delete(&profile.database, &request),
            Err(StoreError::MessageRequest(
                MessageRequestError::RequestUnreadable
            )),
            "flagged: {flagged}, head damaged: {head_damaged}"
        );

        assert_eq!(everything(&profile.database), before);
    }
    // Control: with no tombstone to write nothing reads the keys, and the request goes.
    let (profile, request) = request_with_a_bad_key(false, false);
    delete(&profile.database, &request).unwrap();
    let left = every_row_naming(&profile.database, &request.digits());
    assert!(left.iter().all(|(name, _)| may_stay(name)), "{left:?}");
}

/// Gives the stored contact of `stranger` the most revoked keys that a contact holds.
fn revoke_the_most_keys(database: &Database, stranger: &Stranger) {
    let mut revoked: Vec<_> = (1..=127_u8)
        .cycle()
        .take(contacts::MAX_REVOKED_KEYS)
        .map(revoked_key)
        .collect();
    revoked.sort_by_key(|(_, key)| key.serialize());
    plant_revoked_keys(database, stranger, revoked);
}

#[test]
fn a_request_with_1024_revoked_keys_is_deleted_with_no_device_key_check() {
    let checks_of_the_delete = |full: bool, tombstone_removed: bool| {
        let profile = Profile::new();
        let request = Stranger::new(1);
        plant_request(&profile.database, &request, 10, tombstone_removed, &[]);
        if full {
            revoke_the_most_keys(&profile.database, &request);
        }
        work_count::reset();

        delete(&profile.database, &request).unwrap();

        let checks = work_count::take().canonical_key_checks;
        assert!(
            contacts::load(&profile.database, &request.account)
                .unwrap()
                .is_none(),
            "the request is gone"
        );
        usize::try_from(checks).unwrap()
    };

    assert_eq!(contacts::MAX_REVOKED_KEYS, 1024);
    assert_eq!(checks_of_the_delete(false, false), 1, "the identity key");
    assert_eq!(checks_of_the_delete(true, false), 1, "and no revoked key");
    // Control: a delete that writes a tombstone keeps the revoked keys, so it reads each one.
    assert!(checks_of_the_delete(true, true) > contacts::MAX_REVOKED_KEYS);
}

#[test]
fn delete_all_counts_a_request_with_a_bad_device_key_and_removes_the_others() {
    let (profile, damaged) = request_with_a_bad_key(true, false);
    let database = &profile.database;
    let others = [Stranger::new(2), Stranger::new(3)];
    for (stranger, tag) in others.iter().zip([0xA2, 0xA3]) {
        plant_request(database, stranger, 20, true, &[]);
        plant_other_families(&profile, stranger, tag);
    }
    let damaged_before = every_row_naming(database, &damaged.digits());

    let report = delete_all(database).unwrap();

    assert_eq!(report.unreadable(), 1);
    let mut removed: Vec<_> = report.removed().iter().map(|id| *id.as_bytes()).collect();
    removed.sort_unstable();
    let mut expected = others.each_ref().map(Stranger::bytes);
    expected.sort_unstable();
    assert_eq!(removed, expected);
    assert_eq!(
        every_row_naming(database, &damaged.digits()),
        damaged_before
    );
}

fn damage_list(database: &Database, account: &Stranger) {
    let list = crate::seen_base_keys::list_name(&account.bytes());
    database
        .transaction(|transaction| RawRecords::put(transaction, &list, &[0xFF; 3]))
        .unwrap();
}

/// The list only names rows that go with the request, so without it they stay until their prekey
/// pair is wiped; the head still decides the tombstone, and a head that is damaged too leaves one.
#[test]
fn a_request_with_a_damaged_list_of_base_keys_is_deleted_and_its_seen_base_keys_stay() {
    for (flagged, head_damaged) in [(false, false), (true, false), (false, true)] {
        for all in [false, true] {
            let case = format!("flagged: {flagged}, head damaged: {head_damaged}, all: {all}");
            let profile = Profile::new();
            let database = &profile.database;
            let (damaged, contact) = (Stranger::new(1), Stranger::new(2));
            plant_request(database, &damaged, 10, flagged, &[entry(1), entry(2)]);
            plant_other_families(&profile, &damaged, 0xA1);
            contacts::replace(database, &contact.account, None, &contact.contact()).unwrap();
            plant_other_families(&profile, &contact, 0xA2);
            damage_list(database, &damaged);
            if head_damaged {
                damage_head(database, &damaged);
            }
            let base_keys = every_row_naming(database, "seen-base-key.v1.");
            assert_eq!(base_keys.len(), 2);
            let contact_before = every_row_naming(database, &contact.digits());

            if all {
                let report = delete_all(database).unwrap();
                assert_eq!(report.removed(), [damaged.account], "{case}");
                assert_eq!(report.unreadable(), 0, "{case}");
            } else {
                delete(database, &damaged).expect(&case);
            }

            let tombstone = contacts::load_tombstone(database, &damaged.account).unwrap();
            assert_eq!(tombstone.is_some(), flagged || head_damaged, "{case}");
            let left = every_row_naming(database, &damaged.digits());
            assert!(
                left.iter()
                    .all(|(name, _)| may_stay(name) || name.starts_with("contact.tombstone.v1.")),
                "{case}: {left:?}"
            );
            assert_eq!(
                every_row_naming(database, "seen-base-key.v1."),
                base_keys,
                "{case}"
            );
            assert_eq!(
                every_row_naming(database, &contact.digits()),
                contact_before,
                "{case}"
            );
        }
    }
}

#[test]
fn an_accepted_account_with_a_damaged_head_or_list_is_never_deleted() {
    for damage in [damage_head, damage_list] {
        let (profile, strangers) = requests(&[1]);
        let database = &profile.database;
        accepted_with_its_head_kept(database, &strangers[0]);
        damage(database, &strangers[0]);
        let before = everything(database);

        assert!(refused_with(
            delete(database, &strangers[0]),
            MessageRequestError::RequestAccepted
        ));

        assert_eq!(everything(database), before);
    }
}

/// Every removal rebuilds the total of the profile from the counter of each conversation, so a
/// malformed one, of a request or of a contact, stops the removal of every other account.
#[test]
fn a_malformed_history_counter_fails_the_delete_of_every_other_request_and_removes_nothing() {
    for damaged in 0..3 {
        let (profile, strangers) = requests(&[1, 2]);
        let database = &profile.database;
        let contact = Stranger::new(3);
        contacts::replace(database, &contact.account, None, &contact.contact()).unwrap();
        plant_other_families(&profile, &contact, 0xA2);
        let owner = [&strangers[0], &strangers[1], &contact][damaged];
        let counter = format!("history.v1.n.{}", owner.digits());
        assert!(database.get(&counter).unwrap().is_some());
        database
            .transaction(|transaction| RawRecords::put(transaction, &counter, &[0xFF; 3]))
            .unwrap();
        let before = everything(database);
        let malformed = |error: &StoreError| {
            matches!(error, StoreError::History(HistoryError::HistoryMalformed))
        };

        let all = delete_all(database).unwrap_err();
        assert!(malformed(&all), "counter of {damaged}: {all:?}");
        assert_eq!(everything(database), before, "counter of {damaged}");
        for (index, request) in strangers.iter().enumerate() {
            let error = delete(database, request).unwrap_err();
            if index == damaged {
                assert!(
                    refused_with(Err(error), MessageRequestError::RequestUnreadable),
                    "its own counter is read before the first write"
                );
            } else {
                assert!(malformed(&error), "counter of {damaged}: {error:?}");
            }
        }
        assert_eq!(everything(database), before, "counter of {damaged}");
    }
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
    let (profile, strangers) = requests(&[1, 2, 3]);
    let database = &profile.database;
    let named = every_request_name(database);
    let (good, accepted, contact_missing) = (&strangers[0], &strangers[1], &strangers[2]);
    accepted_with_its_head_kept(database, accepted);
    database
        .transaction(|transaction| {
            RawRecords::delete(
                transaction,
                &format!("contact.v1.{}", contact_missing.digits()),
            )?;
            // A head name that is not the one computed from an account is the name of no request.
            RawRecords::put(transaction, "message-request.v1.a.NOT-AN-ACCOUNT", &[1; 10])
        })
        .unwrap();
    let skipped_before: Vec<_> = [accepted, contact_missing]
        .map(|stranger| every_row_naming(database, &stranger.digits()))
        .into();

    let report = delete_named(database, &named).unwrap();

    assert_eq!(report.removed(), [good.account]);
    assert_eq!(
        (report.unreadable(), report.gone()),
        (1, 1),
        "no contact, accepted"
    );
    let skipped_after: Vec<_> = [accepted, contact_missing]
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
    let named = every_request_name(database);

    let failed: Result<(), DeleteAllError> = database.transaction(|transaction| {
        let settings = OutboxSettings::default();
        let report = delete_named_in(transaction, &settings, &named, LATER, || false)?;
        assert_eq!(report.removed().len(), 2);
        Err(StoreError::ReservedRecordName.into())
    });

    assert!(failed.is_err());
    assert_eq!(everything(database), before, "all or none");
    assert_eq!(delete_all(database).unwrap().removed().len(), 2);
}

#[test]
fn delete_all_asks_before_each_request_and_a_stop_at_any_question_leaves_every_row() {
    let (profile, _strangers) = requests(&[1, 2, 3]);
    let database = &profile.database;
    let before = everything(database);

    for stop_at in 1..=3 {
        let (stopped, asked) = delete_all_asking(database, |question| question == stop_at);

        assert_eq!(stopped, Err(DeleteAllError::Stopped), "stop at {stop_at}");
        assert_eq!(asked, stop_at, "no request is reached after the stop");
        assert_eq!(everything(database), before, "stop at {stop_at}");
    }

    let (deleted, asked) = delete_all_asking(database, |_| false);
    assert_eq!(deleted.unwrap().removed().len(), 3);
    assert_eq!(asked, 3, "not asked after the last request");
    let (none, asked) = delete_all_asking(database, |_| true);
    assert_eq!(none.unwrap().removed().len(), 0);
    assert_eq!(asked, 0, "with no request there is nothing to stop");
}

#[test]
fn delete_all_asks_before_a_request_that_it_skips_too() {
    let (profile, strangers) = requests(&[1, 2]);
    let database = &profile.database;
    accepted_with_its_head_kept(database, &strangers[0]);
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, "message-request.v1.a.NOT-AN-ACCOUNT", &[1; 10])
        })
        .unwrap();

    let (deleted, asked) = delete_all_asking(database, |_| false);

    let deleted = deleted.unwrap();
    assert_eq!((deleted.removed().len(), deleted.gone()), (1, 1));
    assert_eq!(asked, 3, "the accepted one, the bad name and the request");
}

/// Evicts the request first seen longest ago, as the arrival of a stranger does at the cap, and
/// gives its account.
fn evict_oldest(database: &Database) -> Result<AccountBytes, StoreError> {
    let (count, heads) = database.transaction(|transaction| {
        Ok::<_, StoreError>((count_in(transaction)?, heads_in(transaction)?))
    })?;
    let cap = RequestCap::lowered(count).unwrap();
    let Ok(Admission::Evict(token)) = admit(cap, &[0xEE; 32], count, &heads) else {
        panic!("a victim was expected");
    };
    let victim = *token.victim();
    database.transaction(|transaction| {
        evict_in(transaction, &OutboxSettings::default(), token, LATER)
    })?;
    Ok(victim)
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
            assert_eq!(evict_oldest(database)?, account.bytes());
            Ok(())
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
