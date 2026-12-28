// SPDX-License-Identifier: AGPL-3.0-only
//! The eviction of one request from a token: what it removes, what it keeps, when it refuses and
//! that a refusal removes nothing. Every account is real and every token comes from `admit`.

use pigeon_core::message_requests::{
    AccountBytes, Admission, EvictionToken, REQUEST_CAP, RequestCap, admit,
};
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::settings::OutboxSettings;

use super::fixtures::{
    FAMILIES, NOW, Stranger, accepted_with_its_head_kept, entries, entry, plant_bad_device_key,
    plant_other_families, plant_request, plant_seen_row, plant_text, plant_tombstone_beside,
    rows_of, seen_row_is_stored, session_bytes_of,
};
use crate::database::{Database, RawRecords};
use crate::error::{MessageRequestError, StoreError};
use crate::message_requests::{RequestHead, count_in, evict_in, heads_in, names, write_head_in};
use crate::test_fixture::Profile;
use crate::{contacts, seen_messages};

fn cap(requests: usize) -> RequestCap {
    RequestCap::lowered(requests).unwrap()
}

/// The token `admit` returns for a new request of `newcomer`.
fn token_for(database: &Database, cap: RequestCap, newcomer: &AccountBytes) -> EvictionToken {
    let (count, heads) = database
        .transaction(|transaction| {
            Ok::<_, StoreError>((count_in(transaction)?, heads_in(transaction)?))
        })
        .unwrap();
    match admit(cap, newcomer, count, &heads) {
        Ok(Admission::Evict(token)) => token,
        other => panic!("a victim was expected, got {other:?}"),
    }
}

fn evict(database: &Database, token: EvictionToken) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        evict_in(transaction, &OutboxSettings::default(), token, NOW + 60)
    })
}

fn refused_with(result: Result<(), StoreError>, error: MessageRequestError) -> bool {
    matches!(result, Err(StoreError::MessageRequest(found)) if found == error)
}

/// Every row of the database, by name and value, to prove a refusal changed nothing.
fn everything(database: &Database) -> Vec<(String, Vec<u8>)> {
    let mut rows = Vec::new();
    for prefix in FAMILIES
        .iter()
        .copied()
        .chain(["seen-base-key.", "seen-message."])
    {
        for name in database.names_with_prefix(prefix).unwrap() {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            rows.push((name, value));
        }
    }
    rows.sort();
    rows
}

/// A profile whose only request is `victim`, with a row of every family and two listed keys.
fn one_request(first_seen: u64, tombstone_removed: bool) -> (Profile, Stranger) {
    let profile = Profile::new();
    let victim = Stranger::new(1);
    plant_request(
        &profile.database,
        &victim,
        first_seen,
        tombstone_removed,
        &entries(2),
    );
    plant_other_families(&profile, &victim, 0xA1);
    (profile, victim)
}

/// The names of the rows of the account that the removal itself writes: the dropped copies.
fn written_by_the_removal(name: &str) -> bool {
    name.starts_with("outbox.t.")
}

#[test]
fn an_eviction_removes_every_family_of_the_victim_and_the_seen_rows_its_list_names() {
    let (profile, victim) = one_request(10, false);
    let database = &profile.database;
    plant_text(database, &victim);
    let unlisted = entry(9);
    plant_seen_row(database, &unlisted);
    assert!(session_bytes_of(database, &victim) > 0);
    let before = rows_of(database, &victim);
    let not_planted = [
        "session.v1.",
        "correspondent.v1.",
        "heard-from.v1.",
        "outbox.s.v1.",
        "outbox.t.v1.",
    ];
    for family in FAMILIES
        .iter()
        .filter(|family| !family.contains("tombstone"))
    {
        let planted = before.iter().any(|(name, _)| name.starts_with(family));
        assert!(planted || not_planted.contains(family), "a row of {family}");
    }
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());

    evict(database, token).unwrap();

    let after = rows_of(database, &victim);
    assert!(
        after.iter().all(|(name, _)| written_by_the_removal(name)),
        "{after:?}"
    );
    assert_eq!(session_bytes_of(database, &victim), 0);
    assert!(!seen_row_is_stored(database, &entry(1)));
    assert!(!seen_row_is_stored(database, &entry(2)));
    assert!(
        seen_row_is_stored(database, &unlisted),
        "an unlisted key stays"
    );
    assert!(
        contacts::load_tombstone(database, &victim.account)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_listed_seen_row_that_is_already_gone_is_nothing_to_remove() {
    let (profile, victim) = one_request(10, false);
    let database = &profile.database;
    database
        .transaction(|transaction| {
            crate::seen_base_keys::delete_listed_in(transaction, &[entry(1)]).map(|_| ())
        })
        .unwrap();
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());
    evict(database, token).unwrap();
    assert!(!seen_row_is_stored(database, &entry(2)));
    assert_eq!(
        count_in_database(database),
        0,
        "{:?}",
        rows_of(database, &victim)
    );
}

fn count_in_database(database: &Database) -> usize {
    database.transaction(count_in).unwrap()
}

#[test]
fn an_eviction_keeps_every_seen_message_id() {
    let (profile, victim) = one_request(10, false);
    let database = &profile.database;
    let id = MessageId::from_bytes([0x77; 16]);
    database
        .transaction(|transaction| {
            seen_messages::insert_shown_in(transaction, &victim.account, &id, NOW, 5_000)
        })
        .unwrap();
    let before = database.names_with_prefix("seen-message.").unwrap();
    assert_ne!(before.len(), 0);
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());
    evict(database, token).unwrap();
    assert_eq!(database.names_with_prefix("seen-message.").unwrap(), before);
}

#[test]
fn a_head_without_the_tombstone_flag_writes_no_tombstone_and_with_it_writes_one() {
    let (profile, victim) = one_request(10, true);
    let database = &profile.database;
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());
    evict(database, token).unwrap();
    assert!(
        contacts::load_tombstone(database, &victim.account)
            .unwrap()
            .is_some(),
        "the request removed a tombstone, so the eviction writes it back"
    );
    assert!(
        database
            .get(&names::head(&victim.bytes()))
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_token_for_one_request_evicts_it_and_leaves_another_with_the_same_head_bytes() {
    let profile = Profile::new();
    let database = &profile.database;
    let (older, newer) = (Stranger::new(1), Stranger::new(2));
    plant_request(database, &older, 50, false, &entries(1));
    plant_request(database, &newer, 50, false, &[entry(7)]);
    let newer_before = rows_of(database, &newer);
    assert_eq!(
        database.get(&names::head(&older.bytes())).unwrap(),
        database.get(&names::head(&newer.bytes())).unwrap(),
        "both heads hold the same bytes"
    );
    let first = older.bytes().min(newer.bytes());
    let token = token_for(database, cap(2), &Stranger::new(3).bytes());
    assert_eq!(*token.victim(), first);
    evict(database, token).unwrap();
    let older_goes = first == older.bytes();
    let (gone, kept) = if older_goes {
        (&older, &newer)
    } else {
        (&newer, &older)
    };
    assert!(database.get(&names::head(&gone.bytes())).unwrap().is_none());
    assert!(database.get(&names::head(&kept.bytes())).unwrap().is_some());
    if older_goes {
        assert_eq!(rows_of(database, &newer), newer_before);
    }
    assert_eq!(count_in_database(database), 1);
}

#[test]
fn a_token_applied_after_the_head_changed_is_refused_and_removes_nothing() {
    let (profile, victim) = one_request(10, false);
    let database = &profile.database;
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());
    database
        .transaction(|transaction| {
            RawRecords::delete(transaction, &names::head(&victim.bytes()))?;
            write_head_in(transaction, &victim.bytes(), &RequestHead::new(11, false))
        })
        .unwrap();
    let before = everything(database);
    assert!(refused_with(
        evict(database, token),
        MessageRequestError::RequestChanged
    ));
    assert_eq!(everything(database), before);
}

#[test]
fn a_token_applied_after_the_count_changed_is_refused_and_removes_nothing() {
    let (profile, _victim) = one_request(10, false);
    let database = &profile.database;
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());
    plant_request(database, &Stranger::new(3), 99, false, &[]);
    let before = everything(database);
    assert!(refused_with(
        evict(database, token),
        MessageRequestError::RequestChanged
    ));
    assert_eq!(everything(database), before);
}

#[test]
fn a_token_for_a_head_that_is_gone_is_refused() {
    let (profile, victim) = one_request(10, false);
    let database = &profile.database;
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());
    database
        .transaction(|transaction| RawRecords::delete(transaction, &names::head(&victim.bytes())))
        .unwrap();
    assert!(refused_with(
        evict(database, token),
        MessageRequestError::RequestChanged
    ));
}

#[test]
fn an_account_with_a_correspondent_record_is_refused_and_nothing_is_removed() {
    let (profile, victim) = one_request(10, false);
    let database = &profile.database;
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());
    accepted_with_its_head_kept(database, &victim);
    let before = everything(database);
    assert!(refused_with(
        evict(database, token),
        MessageRequestError::RequestAccepted
    ));
    assert_eq!(everything(database), before);
    assert!(contacts::load(database, &victim.account).unwrap().is_some());
}

#[test]
fn a_correspondent_record_that_does_not_read_back_counts_as_accepted() {
    let (profile, victim) = one_request(10, false);
    let database = &profile.database;
    let token = token_for(database, cap(1), &Stranger::new(2).bytes());
    database
        .transaction(|transaction| {
            RawRecords::put(
                transaction,
                &crate::correspondents::record_name(&victim.account),
                &[0xFF; 3],
            )
        })
        .unwrap();
    let before = everything(database);
    assert!(refused_with(
        evict(database, token),
        MessageRequestError::RequestAccepted
    ));
    assert_eq!(everything(database), before);
}

#[test]
fn a_victim_whose_list_contact_or_history_does_not_read_back_is_unreadable_and_kept_whole() {
    type Damage = fn(&Database, &Stranger);
    let damages: [(&str, Damage); 4] = [
        ("list", |database, victim| {
            database
                .transaction(|transaction| {
                    RawRecords::put(
                        transaction,
                        &crate::seen_base_keys::list_name(&victim.bytes()),
                        &[1, 9],
                    )
                })
                .unwrap();
        }),
        ("contact record", |database, victim| {
            database
                .transaction(|transaction| {
                    RawRecords::put(
                        transaction,
                        &format!("contact.v1.{}", victim.digits()),
                        &[0xFF; 9],
                    )
                })
                .unwrap();
        }),
        ("contact missing", |database, victim| {
            database
                .transaction(|transaction| {
                    RawRecords::delete(transaction, &format!("contact.v1.{}", victim.digits()))
                        .map(drop)
                })
                .unwrap();
        }),
        ("history counter", |database, victim| {
            let counters: Vec<String> = database
                .names_with_prefix("history.v1.")
                .unwrap()
                .into_iter()
                .filter(|name| name.contains(&victim.digits()) && !name.ends_with(".00000001"))
                .collect();
            assert_ne!(counters.len(), 0);
            let counter = counters.iter().min_by_key(|name| name.len()).unwrap();
            database
                .transaction(|transaction| RawRecords::put(transaction, counter, &[0xFF; 3]))
                .unwrap();
        }),
    ];
    for (what, damage) in damages {
        let (profile, victim) = one_request(10, false);
        let database = &profile.database;
        let token = token_for(database, cap(1), &Stranger::new(2).bytes());
        damage(database, &victim);
        let before = everything(database);
        let sessions_before = session_bytes_of(database, &victim);
        assert!(
            refused_with(
                evict(database, token),
                MessageRequestError::RequestUnreadable
            ),
            "{what}"
        );
        assert_eq!(everything(database), before, "{what}");
        assert_eq!(
            session_bytes_of(database, &victim),
            sessions_before,
            "{what}"
        );
    }
}

/// The tombstone is made from the whole record, so a record that a full read refuses is found
/// before the first write; the caller then takes the next victim. Where no tombstone comes back
/// nothing reads the keys, and the request goes.
#[test]
fn a_victim_that_only_a_full_read_refuses_is_unreadable_when_its_tombstone_comes_back() {
    for (what, damage) in [
        (
            "a bad device key",
            plant_bad_device_key as fn(&Database, &Stranger),
        ),
        ("a tombstone beside the contact", plant_tombstone_beside),
    ] {
        let (profile, victim) = one_request(10, true);
        let database = &profile.database;
        let token = token_for(database, cap(1), &Stranger::new(2).bytes());
        damage(database, &victim);
        let before = everything(database);

        let refused = evict(database, token);

        assert_eq!(
            refused,
            Err(StoreError::MessageRequest(
                MessageRequestError::RequestUnreadable
            )),
            "{what}"
        );
        assert_eq!(everything(database), before, "{what}");

        let (profile, victim) = one_request(10, false);
        let database = &profile.database;
        let token = token_for(database, cap(1), &Stranger::new(2).bytes());
        damage(database, &victim);
        evict(database, token).expect(what);
        assert_eq!(count_in_database(database), 0, "{what}");
    }
}

#[test]
fn one_past_the_cap_of_requests_leaves_the_cap_with_the_oldest_gone() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers: Vec<Stranger> = (0..=u8::try_from(REQUEST_CAP).unwrap())
        .map(Stranger::new)
        .collect();
    for (index, stranger) in strangers.iter().take(REQUEST_CAP).enumerate() {
        let first_seen = 1_000 + u64::try_from(REQUEST_CAP - index).unwrap();
        plant_request(database, stranger, first_seen, false, &[]);
    }
    assert_eq!(count_in_database(database), REQUEST_CAP);
    let newcomer = &strangers[REQUEST_CAP];
    let token = token_for(database, RequestCap::FULL, &newcomer.bytes());
    let oldest = &strangers[REQUEST_CAP - 1];
    assert_eq!(*token.victim(), oldest.bytes());
    database
        .transaction(|transaction| {
            evict_in(transaction, &OutboxSettings::default(), token, NOW)?;
            write_head_in(
                transaction,
                &newcomer.bytes(),
                &RequestHead::new(NOW, false),
            )
        })
        .unwrap();
    assert_eq!(count_in_database(database), REQUEST_CAP);
    assert!(
        database
            .get(&names::head(&oldest.bytes()))
            .unwrap()
            .is_none()
    );
    assert!(
        database
            .get(&names::head(&strangers[0].bytes()))
            .unwrap()
            .is_some()
    );
    assert!(
        database
            .get(&names::head(&newcomer.bytes()))
            .unwrap()
            .is_some()
    );
}
