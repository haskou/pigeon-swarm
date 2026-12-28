// SPDX-License-Identifier: AGPL-3.0-only
//! What the contact list reads of a contact: each record one time, counted by a backend that logs
//! every name it is asked for, and the refusals of a row. The contacts hold documents really
//! signed, because the account of a row is derived from them.

use std::sync::{Arc, PoisonError};

use pigeon_crypto::hex;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;

use super::*;
use crate::contacts::{SignedRecord, delete_in, load, plant_bytes_for_a_test, replace};
use crate::correspondents::{self, AcceptedBy};
use crate::database::Tables;
use crate::database::conformance::recording::{Call, CallLog, Recording};
use crate::database::conformance::{MemoryStore, Planting};
use crate::error::ContactError;
use crate::local_names::LocalName;

/// A database in memory over a backend that logs each call, and its log.
fn logged_database() -> (Database, CallLog) {
    let (_, key, _) = crate::test_fixture::real_keys("contact rows unit test password");
    let log = CallLog::default();
    let backend = Recording {
        inner: MemoryStore::new().handle(Tables::Create).unwrap(),
        log: Arc::clone(&log),
    };
    let database = Database::with_backend(Box::new(backend), &key, Tables::Create).unwrap();
    (database, log)
}

/// The calls since the last one of this function.
fn take(log: &CallLog) -> Vec<Call> {
    std::mem::take(&mut *log.lock().unwrap_or_else(PoisonError::into_inner))
}

/// The contact of the account of `seed`, labelled `username`, and its account.
fn contact(seed: &[u8; 64], username: Option<&str>) -> (AccountId, ContactRecord) {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let account = *signer.keys().account_id();
    let record = ContactRecord::new(
        &account,
        signer.keys().identity_pq_public_key().clone(),
        SignedRecord::new(1, signer.identity_doc(1, Vec::new(), None).unwrap()).unwrap(),
        SignedRecord::new(1, b"list".to_vec()).unwrap(),
    )
    .with_username(username.map(|name| HandleName::normalize(name).unwrap()));
    (account, record)
}

/// Stores the contact of `seed` and accepts it.
fn accepted(database: &Database, seed: &[u8; 64], username: Option<&str>) -> AccountId {
    let (account, record) = contact(seed, username);
    replace(database, &account, None, &record).unwrap();
    correspondents::add_for_a_test(database, &account).unwrap();
    account
}

fn name_under(prefix: &str, account: &AccountId) -> String {
    format!("{prefix}{}", hex::encode(account.as_bytes()))
}

fn give_local_name(database: &Database, account: &AccountId) {
    let name = LocalName::new("mum").unwrap();
    database
        .transaction(|transaction| local_names::set_in(transaction, account, &name))
        .unwrap();
}

const MALFORMED: StoreError = StoreError::Contact(ContactError::ContactMalformed);
const BESIDE: StoreError = StoreError::Contact(ContactError::ContactTombstoneMalformed);

#[test]
fn a_walk_of_the_accepted_contacts_reads_one_range_and_each_contact_record_once() {
    let (database, log) = logged_database();
    let mut expected = vec![
        accepted(&database, mothers::provisioning_d(), Some("dave")),
        accepted(&database, mothers::provisioning_b(), None),
        accepted(&database, mothers::provisioning_c(), None),
    ];
    expected.sort_by_key(|account| *account.as_bytes());
    let (stranger, record) = contact(mothers::provisioning_e(), None);
    replace(&database, &stranger, None, &record).unwrap();
    take(&log);

    let mut visited = Vec::new();
    let skipped = correspondents::visit_accepted_contacts(&database, |by, row| {
        assert!(matches!(by, AcceptedBy::NotKnown));
        visited.push(*row.account_id());
        Ok::<_, StoreError>(())
    })
    .unwrap();

    assert_eq!(visited, expected, "ascending by the bytes of the account");
    assert_eq!(skipped, 0);
    let mut calls = vec![("rows_in_range", "correspondent.v1.".to_owned())];
    calls.extend(
        expected
            .iter()
            .map(|account| ("read_row", name_under(RESERVED_PREFIX, account))),
    );
    assert_eq!(take(&log), calls, "the stranger is not read");
}

#[test]
fn an_error_of_the_visit_ends_the_walk_and_is_its_error() {
    let (database, _) = logged_database();
    accepted(&database, mothers::provisioning_b(), None);
    accepted(&database, mothers::provisioning_c(), None);
    let mut visits = 0;

    let ended = correspondents::visit_accepted_contacts(&database, |_, _| {
        visits += 1;
        Err(StoreError::BackendFault(None))
    });

    assert_eq!(ended, Err(StoreError::BackendFault(None)));
    assert_eq!(visits, 1);
}

#[test]
fn a_row_gives_the_account_the_username_and_the_record_of_one_read() {
    let (database, log) = logged_database();
    let named = accepted(&database, mothers::provisioning_b(), Some("bob.b"));
    let plain = accepted(&database, mothers::provisioning_c(), None);
    take(&log);

    let row = contact_row(&database, &named).unwrap().unwrap();
    let username = row.username().map(HandleName::as_str);
    let record = row.record().unwrap();

    assert_eq!(
        take(&log),
        [("read_row", name_under(RESERVED_PREFIX, &named))]
    );
    assert_eq!(row.account_id(), &named);
    assert_eq!(username, Some("bob.b"));
    assert!(record == load(&database, &named).unwrap().unwrap());
    let plain = contact_row(&database, &plain).unwrap().unwrap();
    assert!(plain.username().is_none());
    assert!(plain.bytes() != row.bytes());
    let again = contact_row(&database, &named).unwrap().unwrap();
    assert!(again.into_bytes() == *row.bytes());
}

#[test]
fn a_row_of_another_account_or_layout_is_refused_and_an_absent_one_is_none() {
    let (database, _) = logged_database();
    let bob = accepted(&database, mothers::provisioning_b(), None);
    let (carol, _) = contact(mothers::provisioning_c(), None);
    assert!(contact_row(&database, &carol).unwrap().is_none());

    let of_bob = database
        .get(&name_under(RESERVED_PREFIX, &bob))
        .unwrap()
        .unwrap();
    plant_bytes_for_a_test(&database, &name_under(RESERVED_PREFIX, &carol), &of_bob).unwrap();
    plant_bytes_for_a_test(&database, &name_under(RESERVED_PREFIX, &bob), b"damaged").unwrap();

    assert_eq!(contact_row(&database, &carol).err(), Some(MALFORMED));
    assert_eq!(contact_row(&database, &bob).err(), Some(MALFORMED));
}

#[test]
fn the_names_of_the_small_rows_cost_one_walk_a_family_and_say_which_contact_has_none() {
    let (database, log) = logged_database();
    let bob = accepted(&database, mothers::provisioning_b(), None);
    let carol = accepted(&database, mothers::provisioning_c(), None);
    trust::plant_row_for_a_test(&database, &bob, b"any").unwrap();
    heard_from::plant_row_for_a_test(&database, &carol, &[1]).unwrap();
    give_local_name(&database, &bob);
    take(&log);

    let names = ContactRowNames::stored(&database).unwrap();

    let walks = [
        tombstone::NAME_PREFIX,
        trust::NAME_PREFIX,
        heard_from::RESERVED_PREFIX,
        local_names::NAME_PREFIX,
    ];
    assert_eq!(
        take(&log),
        walks.map(|prefix| ("names_with_prefix", prefix.to_owned()))
    );
    let of = |account| {
        (
            names.may_have_trust(account),
            names.may_have_heard_from(account),
            names.may_have_local_name(account),
        )
    };
    assert_eq!(of(&bob), (true, false, true));
    assert_eq!(of(&carol), (false, true, false));
    names.refuse_beside_tombstone(&database, &bob).unwrap();
    assert_eq!(take(&log), [], "no tombstone is stored, so none is read");
}

#[test]
fn a_contact_beside_a_tombstone_is_refused_with_the_names_and_without_them() {
    let (database, _) = logged_database();
    let bob = accepted(&database, mothers::provisioning_b(), None);
    let carol = accepted(&database, mothers::provisioning_c(), None);
    let name = name_under(RESERVED_PREFIX, &bob);
    let stored = database.get(&name).unwrap().unwrap();
    database
        .transaction(|transaction| delete_in(transaction, &bob))
        .unwrap();
    plant_bytes_for_a_test(&database, &name, &stored).unwrap();

    for names in [
        ContactRowNames::stored(&database).unwrap(),
        ContactRowNames::not_read(),
    ] {
        assert_eq!(names.refuse_beside_tombstone(&database, &bob), Err(BESIDE));
        assert_eq!(names.refuse_beside_tombstone(&database, &carol), Ok(()));
    }
}

#[test]
fn without_the_names_every_small_row_may_be_there() {
    let (bob, _) = contact(mothers::provisioning_b(), None);
    let names = ContactRowNames::not_read();

    assert!(names.may_have_trust(&bob));
    assert!(names.may_have_heard_from(&bob));
    assert!(names.may_have_local_name(&bob));
}
