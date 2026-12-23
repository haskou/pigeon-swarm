// SPDX-License-Identifier: AGPL-3.0-only
//! The list across the owner states: accepting a request keeps it byte for byte (only the request
//! head goes), the user's delete of a contact removes it without decoding it and keeps every row,
//! and the eviction of a request removes it with the rows it names.

use pigeon_core::base_key_list::BaseKeyOwner;
use pigeon_core::message_requests::{Admission, RequestCap, admit};
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::mothers;

use super::*;
use crate::contact_removal::delete_contact_in;
use crate::message_requests::{self, RequestHead};
use crate::test_fixture::Profile;
use crate::{contacts, correspondents};

/// The clock of the tests, unix seconds.
const NOW: u64 = 1_800_000_000;

fn head_name(holder: &Holder) -> String {
    format!(
        "message-request.v1.a.{}",
        hex::encode(holder.account.as_bytes())
    )
}

/// The contact of `holder` stored as a request whose list holds `entries`, every row stored.
fn plant_request(database: &Database, holder: &Holder, first_seen: u64, entries: &[BaseKeyEntry]) {
    contacts::replace(database, &holder.account, None, &holder.contact).unwrap();
    database
        .transaction(|transaction| {
            message_requests::write_head_in(
                transaction,
                &holder.bytes(),
                &RequestHead::new(first_seen, false),
            )
        })
        .unwrap();
    plant_listed(database, holder, entries);
}

#[test]
fn accepting_a_request_by_each_door_removes_its_head_and_keeps_its_list_byte_for_byte() {
    type Add = fn(&Database, &Holder);
    let doors: [(&str, Add); 3] = [
        ("add", |database, holder| {
            correspondents::add_for_a_test(database, &holder.account).unwrap();
        }),
        ("add_in", |database, holder| {
            database
                .transaction(|transaction| correspondents::add_in(transaction, &holder.account))
                .unwrap();
        }),
        ("add_carried_in", |database, holder| {
            database
                .transaction(|transaction| {
                    correspondents::add_carried_in(transaction, holder.account.as_bytes())
                })
                .unwrap();
        }),
    ];
    for (door, add) in doors {
        let profile = Profile::new();
        let database = &profile.database;
        let holder = Holder::of(&mothers::seed_a().unwrap());
        let listed = entries(PAIR, 1..=3);
        plant_request(database, &holder, 10, &listed);

        add(database, &holder);

        assert_eq!(
            stored(database, &head_name(&holder)),
            None,
            "{door}: the head goes"
        );
        assert_eq!(
            stored(database, &list_name(&holder)),
            Some(layout(&listed)),
            "{door}: the list stays byte for byte"
        );
        let decided = read(database, &holder).unwrap();
        assert_eq!(
            (*decided.owner(), decided.live()),
            (BaseKeyOwner::Accepted(holder.bytes()), 3),
            "{door}: the accepted account keeps its entries"
        );
        for entry in &listed {
            assert_eq!(stored(database, &row_name(entry)), Some(vec![1]), "{door}");
        }
    }
}

fn delete_contact(database: &Database, holder: &Holder) {
    database
        .transaction(|transaction| {
            delete_contact_in(
                transaction,
                &OutboxSettings::default(),
                &holder.account,
                NOW,
            )
        })
        .unwrap();
}

#[test]
fn the_delete_of_an_accepted_contact_removes_its_list_and_keeps_every_row() {
    let profile = Profile::new();
    let database = &profile.database;
    let (deleted, other) = (
        Holder::of(&mothers::seed_a().unwrap()),
        Holder::of(&mothers::seed_b().unwrap()),
    );
    let (listed, others) = (entries(PAIR, 1..=4), entries((8, 10), 1..=2));
    for (holder, entries) in [(&deleted, &listed), (&other, &others)] {
        contacts::replace(database, &holder.account, None, &holder.contact).unwrap();
        correspondents::add_for_a_test(database, &holder.account).unwrap();
        plant_listed(database, holder, entries);
    }

    delete_contact(database, &deleted);

    assert_eq!(stored(database, &list_name(&deleted)), None);
    for entry in &listed {
        assert_eq!(
            stored(database, &row_name(entry)),
            Some(vec![1]),
            "the row stays"
        );
    }
    assert_eq!(stored(database, &list_name(&other)), Some(layout(&others)));
}

#[test]
fn the_delete_of_a_contact_removes_a_malformed_list_without_decoding_it() {
    let profile = Profile::new();
    let database = &profile.database;
    let holder = Holder::of(&mothers::seed_a().unwrap());
    contacts::replace(database, &holder.account, None, &holder.contact).unwrap();
    correspondents::add_for_a_test(database, &holder.account).unwrap();
    plant_list(database, &holder, &[0x01, 9]);

    delete_contact(database, &holder);

    assert_eq!(stored(database, &list_name(&holder)), None);
}

#[test]
fn the_eviction_of_a_request_removes_its_list_and_the_rows_it_names() {
    let profile = Profile::new();
    let database = &profile.database;
    let (victim, newcomer) = (
        Holder::of(&mothers::seed_a().unwrap()),
        Holder::of(&mothers::seed_b().unwrap()),
    );
    let listed = entries(PAIR, 1..=3);
    let unlisted = entries((8, 10), 1..=2);
    plant_request(database, &victim, 10, &listed);
    plant_rows(database, &unlisted);

    database
        .transaction(|transaction| {
            let count = message_requests::count_in(transaction)?;
            let heads = message_requests::heads_in(transaction)?;
            let cap = RequestCap::lowered(1).unwrap();
            let Ok(Admission::Evict(token)) = admit(cap, &newcomer.bytes(), count, &heads) else {
                panic!("the request of the victim is evicted");
            };
            message_requests::evict_in(transaction, &OutboxSettings::default(), token, NOW)
        })
        .unwrap();

    assert_eq!(stored(database, &list_name(&victim)), None);
    for entry in &listed {
        assert_eq!(
            stored(database, &row_name(entry)),
            None,
            "a listed row goes"
        );
    }
    for entry in &unlisted {
        assert_eq!(
            stored(database, &row_name(entry)),
            Some(vec![1]),
            "another row stays"
        );
    }
}
