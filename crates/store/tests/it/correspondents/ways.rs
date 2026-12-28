// SPDX-License-Identifier: AGPL-3.0-only
//! How an account was accepted (ADR 0021 section 2.5.3): the four ways and their stored values, the
//! first way that stays, and the way that an open message request or the linking gives.

use pigeon_core::message_requests::AccountBytes;
use pigeon_crypto::account::AccountId;
use pigeon_store::correspondents::{
    AcceptedBy, AddedFrom, accepted_by, add_carried_in, add_from_in, add_in, contains,
    plant_row_for_a_test,
};
use pigeon_store::database::{Database, Transaction};
use pigeon_store::error::{ContactError, StoreError};
use pigeon_store::message_requests::{RequestHead, has_head_in, write_head_in};

use super::{PASSWORD, SEED_ONE, SEED_TWO, account_of, record_name};
use crate::mailbox_common::{new_database, real_keys, reopen};
use crate::shared::Profile;

type Add = fn(&Transaction<'_>, &AccountId) -> Result<(), StoreError>;

/// Every door of the store that accepts an account, the way it keeps for an account with no
/// message request and the way it keeps for one with an open request.
const DOORS: [(Add, AcceptedBy, AcceptedBy); 4] = [
    (add_card, AcceptedBy::Card, AcceptedBy::Card),
    (add_username, AcceptedBy::Username, AcceptedBy::Username),
    (add_in, AcceptedBy::NotKnown, AcceptedBy::Request),
    (add_carried, AcceptedBy::NotKnown, AcceptedBy::NotKnown),
];

fn add_card(transaction: &Transaction<'_>, account: &AccountId) -> Result<(), StoreError> {
    add_from_in(transaction, account, AddedFrom::Card)
}

fn add_username(transaction: &Transaction<'_>, account: &AccountId) -> Result<(), StoreError> {
    add_from_in(transaction, account, AddedFrom::Username)
}

fn add_carried(transaction: &Transaction<'_>, account: &AccountId) -> Result<(), StoreError> {
    add_carried_in(transaction, account.as_bytes())
}

/// Opens a message request of `account`, with a head that reads back.
fn open_request(database: &Database, account: &AccountBytes) {
    database
        .transaction(|transaction| write_head_in(transaction, account, &RequestHead::new(1, false)))
        .unwrap();
}

fn stored(database: &Database, account: &AccountId) -> Option<Vec<u8>> {
    let value = database.get(&record_name(account)).unwrap();
    value.map(|value| value.to_vec())
}

#[test]
fn each_way_reads_back_after_a_reopen() {
    let ways = [
        (DOORS[0].0, false, AcceptedBy::Card, [2, 1]),
        (DOORS[1].0, false, AcceptedBy::Username, [2, 2]),
        (DOORS[2].0, true, AcceptedBy::Request, [2, 3]),
        (DOORS[2].0, false, AcceptedBy::NotKnown, [2, 4]),
    ];
    for (add, with_a_request, way, bytes) in ways {
        let (root_key, database_key, wrapped) = real_keys(PASSWORD);
        let directory = tempfile::tempdir().unwrap();
        let (path, database) = new_database(&directory, &database_key);
        let (account, other) = (account_of(SEED_ONE), account_of(SEED_TWO));
        if with_a_request {
            open_request(&database, account.as_bytes());
        }
        database
            .transaction(|transaction| add(transaction, &account))
            .unwrap();
        drop(database);

        let database = reopen(&path, &root_key, &wrapped);
        assert_eq!(accepted_by(&database, &account), Ok(Some(way)));
        assert_eq!(contains(&database, &account), Ok(true), "{way:?}");
        assert_eq!(stored(&database, &account), Some(bytes.to_vec()), "{way:?}");
        assert_eq!(accepted_by(&database, &other), Ok(None), "never added");
    }
}

#[test]
fn every_other_correspondent_value_is_refused() {
    let profile = Profile::new();
    let database = &profile.database;
    let account = account_of(SEED_ONE);
    let refused = StoreError::Contact(ContactError::CorrespondentMalformed);
    let damaged: [&[u8]; 9] = [
        &[],
        &[1],
        &[2],
        &[2, 0],
        &[2, 5],
        &[2, 0xFF],
        &[2, 1, 0],
        &[1, 1],
        &[3, 1],
    ];
    for value in damaged {
        plant_row_for_a_test(database, &account, value).unwrap();

        assert_eq!(accepted_by(database, &account), Err(refused), "{value:?}");
        assert_eq!(contains(database, &account), Err(refused), "{value:?}");
        for (add, ..) in DOORS {
            let added = database.transaction(|transaction| add(transaction, &account));
            assert_eq!(added, Err(refused), "{value:?}");
        }
        assert_eq!(stored(database, &account), Some(value.to_vec()), "it stays");
    }

    plant_row_for_a_test(database, &account, &[2, 1]).unwrap();
    assert_eq!(accepted_by(database, &account), Ok(Some(AcceptedBy::Card)));
}

#[test]
fn the_first_way_stays() {
    for (first, way, _) in DOORS {
        for (second, ..) in DOORS {
            let profile = Profile::new();
            let database = &profile.database;
            let account = account_of(SEED_ONE);
            for add in [first, second] {
                database
                    .transaction(|transaction| add(transaction, &account))
                    .unwrap();
            }

            assert_eq!(accepted_by(database, &account), Ok(Some(way)));
        }
    }
}

#[test]
fn an_open_request_gives_request() {
    for (add, without, with) in DOORS {
        let profile = Profile::new();
        let database = &profile.database;
        let (asking, silent) = (account_of(SEED_ONE), account_of(SEED_TWO));
        open_request(database, asking.as_bytes());
        for account in [&asking, &silent] {
            database
                .transaction(|transaction| add(transaction, account))
                .unwrap();
        }

        assert_eq!(accepted_by(database, &asking), Ok(Some(with)));
        assert_eq!(accepted_by(database, &silent), Ok(Some(without)));
        let head = database.transaction(|transaction| has_head_in(transaction, asking.as_bytes()));
        assert_eq!(head, Ok(false), "the head is gone with the acceptance");
    }
}

#[test]
fn a_carried_account_is_not_known() {
    let profile = Profile::new();
    let database = &profile.database;
    let (asking, silent) = (account_of(SEED_ONE), account_of(SEED_TWO));
    open_request(database, asking.as_bytes());

    for account in [&asking, &silent] {
        database
            .transaction(|transaction| add_carried(transaction, account))
            .unwrap();

        assert_eq!(
            accepted_by(database, account),
            Ok(Some(AcceptedBy::NotKnown))
        );
    }
}

/// The record that lets an account be a grantee has no door but the ones of its module: with the
/// exact bytes of a valid record no generic call makes an account accepted, and none removes one.
#[test]
fn the_generic_writer_is_refused() {
    let profile = Profile::new();
    let database = &profile.database;
    let (never_added, accepted) = (account_of(SEED_ONE), account_of(SEED_TWO));
    let refused = StoreError::ReservedRecordName;
    let name = record_name(&never_added);
    let valid: &[u8] = &[2, 1];

    assert_eq!(database.put(&name, valid), Err(refused));
    assert_eq!(database.put_if_absent(&name, valid), Err(refused));
    let in_transaction =
        database.transaction(|transaction| transaction.put_if_absent(&name, valid));
    assert_eq!(in_transaction, Err(refused));
    assert_eq!(contains(database, &never_added), Ok(false));

    database
        .transaction(|transaction| add_card(transaction, &accepted))
        .unwrap();
    let name = record_name(&accepted);
    assert_eq!(database.replace_if(&name, valid, &[2, 2]), Err(refused));
    assert_eq!(database.delete(&name), Err(refused));
    assert_eq!(accepted_by(database, &accepted), Ok(Some(AcceptedBy::Card)));

    plant_row_for_a_test(database, &never_added, valid).unwrap();
    assert_eq!(
        contains(database, &never_added),
        Ok(true),
        "the planter writes it"
    );
}
