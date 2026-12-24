// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes kept with a contact: the bounds and the layout of the row, what a write reports, the
//! repair of a damaged row, and its delete. The addresses are opaque bytes here:
//! their form is checked by the `sdk`.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;

use super::{
    KeptNodes, KeptNodesWrite, MAX_KEPT_ADDRESS_BYTES, MAX_KEPT_NODES, delete_in, load,
    plant_row_for_a_test, record_name, set_in,
};
use crate::contacts::{self, ContactRecord, SignedRecord};
use crate::database::Database;
use crate::error::{ContactError, StoreError};
use crate::test_fixture::Profile;

const MALFORMED: StoreError = StoreError::Contact(ContactError::KeptNodesMalformed);
const UNKNOWN: StoreError = StoreError::Contact(ContactError::ContactUnknown);

/// The account of `number`, with real keys, and the contact record a first message of it stores.
fn contact_of(number: u8) -> (AccountId, ContactRecord) {
    let mut seed = mothers::provisioning_a().to_vec();
    seed[0] = b'a' + number;
    let parsed = Seed::from_provisioning(&seed).unwrap();
    let (identity, identity_pq) = (parsed.identity().unwrap(), parsed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let account = *signer.keys().account_id();
    let document = signer.identity_doc(1, Vec::new(), None).unwrap();
    let record = ContactRecord::new(
        &account,
        signer.keys().identity_pq_public_key().clone(),
        SignedRecord::new(1, document).unwrap(),
        SignedRecord::new(1, b"list".to_vec()).unwrap(),
    );
    (account, record)
}

/// Stores the contact of `number` and returns its account.
fn hold(database: &Database, number: u8) -> AccountId {
    let (account, record) = contact_of(number);
    contacts::replace(database, &account, None, &record).unwrap();
    account
}

fn nodes(addresses: &[&[u8]]) -> KeptNodes {
    KeptNodes::new(addresses.iter().map(|address| address.to_vec()).collect()).unwrap()
}

fn set(
    database: &Database,
    account: &AccountId,
    addresses: &[&[u8]],
) -> Result<KeptNodesWrite, StoreError> {
    let nodes = nodes(addresses);
    database.transaction(|transaction| set_in(transaction, account, &nodes))
}

/// The addresses kept with `account`; empty for none, which no row can hold.
fn kept(database: &Database, account: &AccountId) -> Vec<Vec<u8>> {
    load(database, account)
        .unwrap()
        .map(|nodes| nodes.addresses().map(<[u8]>::to_vec).collect())
        .unwrap_or_default()
}

fn raw(database: &Database, account: &AccountId) -> Option<Vec<u8>> {
    database
        .get(&record_name(account))
        .unwrap()
        .map(|stored| stored.to_vec())
}

#[test]
fn one_to_three_addresses_of_one_to_255_bytes_are_kept_nodes_and_no_others() {
    assert_eq!((MAX_KEPT_NODES, MAX_KEPT_ADDRESS_BYTES), (3, 255));
    for (count, length) in [(1, 1), (3, 1), (1, 255), (3, 255)] {
        assert!(
            KeptNodes::new(vec![vec![7; length]; count]).is_ok(),
            "{count} addresses of {length} bytes"
        );
    }
    for (count, length) in [(0, 1), (4, 1), (1, 0), (1, 256)] {
        assert_eq!(
            KeptNodes::new(vec![vec![7; length]; count]).err(),
            Some(MALFORMED),
            "{count} addresses of {length} bytes"
        );
    }
    assert_eq!(
        KeptNodes::new(vec![vec![7], vec![]]).err(),
        Some(MALFORMED),
        "every address is checked"
    );
}

#[test]
fn kept_nodes_read_back_after_a_reopen_and_have_the_documented_row() {
    let mut profile = Profile::new();
    let account = hold(&profile.database, 1);

    let written = set(&profile.database, &account, &[b"ab", b"c"]);
    profile.restart();

    assert_eq!(written, Ok(KeptNodesWrite::Stored));
    assert_eq!(
        kept(&profile.database, &account),
        [b"ab".to_vec(), b"c".to_vec()]
    );
    let name = format!("kept-nodes.v1.{}", hex::encode(account.as_bytes()));
    let row = profile.database.get(&name).unwrap().unwrap().to_vec();
    assert_eq!(row, [1, 2, 2, b'a', b'b', 1, b'c']);
}

#[test]
fn the_largest_row_is_770_bytes_and_reads_back() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    let address = [7; MAX_KEPT_ADDRESS_BYTES];

    set(
        &profile.database,
        &account,
        &[address.as_slice(); MAX_KEPT_NODES],
    )
    .unwrap();

    assert_eq!(
        raw(&profile.database, &account).map(|row| row.len()),
        Some(770)
    );
    assert_eq!(kept(&profile.database, &account), vec![address.to_vec(); 3]);
}

/// The stored forms that the encoder never writes, each with why.
fn damaged_rows() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("no bytes", vec![]),
        ("a format byte alone", vec![1]),
        ("a wrong format", vec![2, 1, 1, b'a']),
        ("a count of zero", vec![1, 0]),
        (
            "a count of four",
            vec![1, 4, 1, b'a', 1, b'b', 1, b'c', 1, b'd'],
        ),
        ("an address of no byte", vec![1, 1, 0]),
        ("an address with a byte missing", vec![1, 1, 2, b'a']),
        ("an address missing", vec![1, 2, 1, b'a']),
        ("a byte left over", vec![1, 1, 1, b'a', b'b']),
    ]
}

#[test]
fn a_damaged_row_is_malformed_and_never_read_as_no_kept_nodes() {
    let profile = Profile::new();
    let (database, account) = (&profile.database, hold(&profile.database, 1));
    for (case, row) in damaged_rows() {
        plant_row_for_a_test(database, &account, &row).unwrap();
        assert_eq!(load(database, &account).err(), Some(MALFORMED), "{case}");
    }
    // The control: a good row planted the same way reads.
    plant_row_for_a_test(database, &account, &[1, 1, 1, b'a']).unwrap();
    assert_eq!(kept(database, &account), [b"a".to_vec()]);
}

#[test]
fn a_write_reports_stored_then_unchanged_then_replaced_and_replaces_the_whole_row() {
    let profile = Profile::new();
    let (database, account) = (&profile.database, hold(&profile.database, 1));

    assert_eq!(
        set(database, &account, &[b"a", b"b"]),
        Ok(KeptNodesWrite::Stored)
    );
    assert_eq!(
        set(database, &account, &[b"a", b"b"]),
        Ok(KeptNodesWrite::Unchanged)
    );
    assert_eq!(kept(database, &account), [b"a".to_vec(), b"b".to_vec()]);
    assert_eq!(
        set(database, &account, &[b"b"]),
        Ok(KeptNodesWrite::Replaced)
    );
    assert_eq!(kept(database, &account), [b"b".to_vec()], "never merged");
}

#[test]
fn a_write_repairs_a_damaged_row_without_reading_it() {
    let profile = Profile::new();
    let (database, account) = (&profile.database, hold(&profile.database, 1));
    plant_row_for_a_test(database, &account, &[9, 9, 9]).unwrap();

    let written = set(database, &account, &[b"a"]);

    assert_eq!(written, Ok(KeptNodesWrite::Replaced));
    assert_eq!(kept(database, &account), [b"a".to_vec()]);
}

#[test]
fn a_write_for_an_account_with_no_contact_stores_nothing() {
    let profile = Profile::new();
    let (stranger, _) = contact_of(3);

    let refused = set(&profile.database, &stranger, &[b"a"]);

    assert_eq!(refused, Err(UNKNOWN));
    assert_eq!(raw(&profile.database, &stranger), None);
}

#[test]
fn a_write_in_a_transaction_that_fails_leaves_the_old_row() {
    let profile = Profile::new();
    let (database, account) = (&profile.database, hold(&profile.database, 1));
    set(database, &account, &[b"old"]).unwrap();
    let new = nodes(&[b"new"]);

    let failed: Result<(), StoreError> = database.transaction(|transaction| {
        set_in(transaction, &account, &new)?;
        Err(StoreError::Contact(ContactError::ContactChanged))
    });

    assert!(failed.is_err());
    assert_eq!(kept(database, &account), [b"old".to_vec()]);
}

#[test]
fn a_delete_removes_the_row_of_its_account_alone_damaged_or_not() {
    let profile = Profile::new();
    let database = &profile.database;
    let (deleted, kept_account) = (hold(database, 1), hold(database, 2));
    plant_row_for_a_test(database, &deleted, &[9, 9, 9]).unwrap();
    set(database, &kept_account, &[b"stays"]).unwrap();

    let delete = || database.transaction(|transaction| delete_in(transaction, &deleted));
    assert_eq!(delete(), Ok(true));
    assert_eq!(delete(), Ok(false), "no row is left");

    assert_eq!(raw(database, &deleted), None);
    assert_eq!(kept(database, &kept_account), [b"stays".to_vec()]);
}

#[test]
fn the_generic_writers_and_deleters_of_the_database_are_refused() {
    let profile = Profile::new();
    let (database, account) = (&profile.database, hold(&profile.database, 1));
    set(database, &account, &[b"a"]).unwrap();
    let name = record_name(&account);

    let put = database.put(&name, &[1, 1, 1, b'b']);
    let deleted = database.transaction(|transaction| transaction.delete(&name));

    assert_eq!(put, Err(StoreError::ReservedRecordName));
    assert_eq!(deleted.err(), Some(StoreError::ReservedRecordName));
    assert_eq!(kept(database, &account), [b"a".to_vec()]);
}
