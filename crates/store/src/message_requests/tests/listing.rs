// SPDX-License-Identifier: AGPL-3.0-only
//! The list of the open requests: the heads that read back, apart from the accepted accounts and
//! from the accounts that hold a contact and no head, with a count of the heads it could not list.

use super::fixtures::{NOW, Stranger, accept, accepted_with_its_head_kept, plant_request};
use crate::contacts;
use crate::database::{Database, RawRecords};
use crate::message_requests::{RequestListing, listing_in, names, open_accounts_in};
use crate::test_fixture::Profile;

fn listed(database: &Database) -> RequestListing {
    database.transaction(listing_in).unwrap()
}

fn accounts(listing: &RequestListing) -> Vec<[u8; 32]> {
    listing
        .requests()
        .iter()
        .map(|row| *row.account().as_bytes())
        .collect()
}

#[test]
fn the_listing_holds_each_open_request_with_its_head_and_nothing_else() {
    let profile = Profile::new();
    let database = &profile.database;
    let (older, newer) = (Stranger::new(2), Stranger::new(1));
    plant_request(database, &older, 10, true, &[]);
    plant_request(database, &newer, 20, false, &[]);
    let held_contact_only = Stranger::new(3);
    contacts::replace(
        database,
        &held_contact_only.account,
        None,
        &held_contact_only.contact(),
    )
    .unwrap();

    let listing = listed(database);

    assert_eq!(listing.unreadable(), 0);
    let mut expected = [older.bytes(), newer.bytes()];
    expected.sort_unstable();
    assert_eq!(accounts(&listing), expected, "ascending by account");
    let head_of = |stranger: &Stranger| {
        *listing
            .requests()
            .iter()
            .find(|row| *row.account().as_bytes() == stranger.bytes())
            .unwrap()
            .head()
    };
    assert_eq!(head_of(&older).first_seen(), 10);
    assert!(head_of(&older).tombstone_removed());
    assert_eq!(head_of(&newer).first_seen(), 20);
    assert!(!head_of(&newer).tombstone_removed());
    assert_eq!(listing.clone().into_requests().len(), 2);
}

#[test]
fn an_account_that_was_accepted_is_no_request_even_when_its_head_was_left_behind() {
    let profile = Profile::new();
    let database = &profile.database;
    let (open, accepted, left_behind) = (Stranger::new(1), Stranger::new(2), Stranger::new(3));
    for (stranger, seen) in [(&open, 10), (&accepted, 20), (&left_behind, 30)] {
        plant_request(database, stranger, seen, false, &[]);
    }
    accept(database, &accepted);
    accepted_with_its_head_kept(database, &left_behind);

    let listing = listed(database);

    assert_eq!(accounts(&listing), [open.bytes()]);
    assert_eq!(listing.unreadable(), 0, "an accepted account is not damage");
}

#[test]
fn a_head_contact_or_correspondent_record_that_does_not_read_back_is_counted_and_never_listed() {
    let profile = Profile::new();
    let database = &profile.database;
    let (open, damaged_head, damaged_correspondent, no_contact) = (
        Stranger::new(1),
        Stranger::new(2),
        Stranger::new(3),
        Stranger::new(4),
    );
    for stranger in [&open, &damaged_head, &damaged_correspondent, &no_contact] {
        plant_request(database, stranger, NOW, false, &[]);
    }
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &names::head(&damaged_head.bytes()), &[0xFF; 3])?;
            RawRecords::put(
                transaction,
                &crate::correspondents::record_name(&damaged_correspondent.account),
                &[0xFF; 3],
            )?;
            RawRecords::delete(transaction, &format!("contact.v1.{}", no_contact.digits()))?;
            RawRecords::put(transaction, "message-request.v1.a.NOT-AN-ACCOUNT", &[1; 10])
        })
        .unwrap();

    let listing = listed(database);

    assert_eq!(accounts(&listing), [open.bytes()]);
    assert_eq!(listing.unreadable(), 4);
}

#[test]
fn the_open_accounts_are_the_readable_heads_with_no_correspondent_and_no_contact_is_read() {
    let profile = Profile::new();
    let database = &profile.database;
    let (open, accepted, no_contact, damaged_head, damaged_correspondent) = (
        Stranger::new(1),
        Stranger::new(2),
        Stranger::new(3),
        Stranger::new(4),
        Stranger::new(5),
    );
    for stranger in [
        &open,
        &accepted,
        &no_contact,
        &damaged_head,
        &damaged_correspondent,
    ] {
        plant_request(database, stranger, NOW, false, &[]);
    }
    accept(database, &accepted);
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &names::head(&damaged_head.bytes()), &[0xFF; 3])?;
            RawRecords::put(
                transaction,
                &crate::correspondents::record_name(&damaged_correspondent.account),
                &[0xFF; 3],
            )?;
            RawRecords::delete(transaction, &format!("contact.v1.{}", no_contact.digits()))
        })
        .unwrap();

    let open_accounts = database.transaction(open_accounts_in).unwrap();

    let mut expected = [open.bytes(), no_contact.bytes()];
    expected.sort_unstable();
    assert_eq!(
        open_accounts, expected,
        "ascending, a request with no contact included"
    );
    assert_eq!(
        accounts(&listed(database)),
        [open.bytes()],
        "the list reads the contact"
    );
}

#[test]
fn a_profile_with_no_request_has_no_open_account() {
    let profile = Profile::new();

    let open = profile.database.transaction(open_accounts_in).unwrap();

    assert_eq!(open.len(), 0);
}

#[test]
fn a_profile_with_no_request_lists_nothing() {
    let profile = Profile::new();

    let listing = listed(&profile.database);

    assert_eq!(listing.requests().len(), 0);
    assert_eq!(listing.unreadable(), 0);
}
