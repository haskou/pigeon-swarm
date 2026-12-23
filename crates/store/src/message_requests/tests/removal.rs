// SPDX-License-Identifier: AGPL-3.0-only
//! The records of a request when the user acts: the delete of a contact removes the head and the
//! list and keeps the seen-base-key rows; adding a correspondent removes the head and keeps the
//! list and the rows.

use pigeon_core::outbox::settings::OutboxSettings;

use super::fixtures::{
    NOW, Stranger, entries, entry, listed_keys, plant_request, plant_seen_row, seen_row_is_stored,
};
use crate::contact_removal::delete_contact_in;
use crate::database::Database;
use crate::message_requests::{count_in, names};
use crate::test_fixture::Profile;
use crate::{contacts, correspondents};

/// Whether the head and the list of `stranger` are stored.
fn records_of(database: &Database, stranger: &Stranger) -> [bool; 2] {
    [
        database
            .get(&names::head(&stranger.bytes()))
            .unwrap()
            .is_some(),
        !listed_keys(database, &stranger.bytes()).is_empty(),
    ]
}

#[test]
fn the_delete_of_a_request_removes_its_head_and_list_keeps_its_seen_rows_and_writes_its_tombstone()
{
    let profile = Profile::new();
    let database = &profile.database;
    let (deleted, other) = (Stranger::new(1), Stranger::new(2));
    plant_request(database, &deleted, 10, false, &entries(2));
    plant_request(database, &other, 20, false, &[entry(9)]);
    assert_eq!(records_of(database, &deleted), [true, true]);

    database
        .transaction(|transaction| {
            delete_contact_in(
                transaction,
                &OutboxSettings::default(),
                &deleted.account,
                NOW,
            )
        })
        .unwrap();

    assert_eq!(records_of(database, &deleted), [false, false]);
    assert_eq!(records_of(database, &other), [true, true]);
    assert!(seen_row_is_stored(database, &entry(1)));
    assert!(seen_row_is_stored(database, &entry(2)));
    assert!(
        contacts::load_tombstone(database, &deleted.account)
            .unwrap()
            .is_some()
    );
    assert_eq!(database.transaction(count_in).unwrap(), 1);
}

#[test]
fn adding_a_correspondent_removes_the_request_head_by_each_door_and_keeps_the_list_and_the_rows() {
    type Add = fn(&Database, &Stranger);
    let doors: [(&str, Add); 3] = [
        ("add", |database, stranger| {
            correspondents::add_for_a_test(database, &stranger.account).unwrap();
        }),
        ("add_in", |database, stranger| {
            database
                .transaction(|transaction| correspondents::add_in(transaction, &stranger.account))
                .unwrap();
        }),
        ("add_carried_in", |database, stranger| {
            database
                .transaction(|transaction| {
                    correspondents::add_carried_in(transaction, stranger.account.as_bytes())
                })
                .unwrap();
        }),
    ];
    for (door, add) in doors {
        let profile = Profile::new();
        let database = &profile.database;
        let (accepted, other) = (Stranger::new(1), Stranger::new(2));
        plant_request(database, &accepted, 10, false, &entries(2));
        plant_request(database, &other, 20, false, &[]);
        plant_seen_row(database, &entry(9));

        add(database, &accepted);

        assert_eq!(records_of(database, &accepted), [false, true], "{door}");
        assert!(records_of(database, &other)[0], "{door}");
        assert!(correspondents::contains(database, &accepted.account).unwrap());
        assert!(seen_row_is_stored(database, &entry(1)), "{door}");
        assert!(seen_row_is_stored(database, &entry(2)), "{door}");
        assert_eq!(database.transaction(count_in).unwrap(), 1, "{door}");
    }
}

#[test]
fn adding_a_correspondent_that_has_no_request_head_still_succeeds() {
    let profile = Profile::new();
    let stranger = Stranger::new(1);
    correspondents::add_for_a_test(&profile.database, &stranger.account).unwrap();
    assert!(correspondents::contains(&profile.database, &stranger.account).unwrap());
}
