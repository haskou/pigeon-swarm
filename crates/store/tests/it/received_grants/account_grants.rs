// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a grant of any device of an account is held, from names only: a grant of a sibling
//! device or of another network counts, an account whose hex shares a prefix does not, a name that
//! is not canonical is an error and never "no grant", and no value is read.

use std::collections::BTreeSet;

use super::support::{fresh_mailbox_id, record_name, sender, store, store_in};
use crate::mailbox_common::{error_of, network, new_database, real_keys, received_grant};
use pigeon_crypto::mothers;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::received_grants::{
    SenderAccountId, SenderDeviceAddress, SenderDeviceKeyHash, holds_any_of_account,
    holds_any_of_account_in, plant_row_for_a_test, remove_row_for_a_test, sender_key_hashes_of,
};

fn account_of(address: &SenderDeviceAddress) -> SenderAccountId {
    address.account_part()
}

#[test]
fn an_account_with_no_grant_of_any_device_holds_none() {
    let (_, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);

    assert!(!holds_any_of_account(&database, &account_of(&sender('a', 'b'))).unwrap());
}

#[test]
fn a_grant_of_a_sibling_device_counts_for_the_account() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    let sibling = sender('a', 'c');
    store(
        &database,
        &root_key,
        &sibling,
        &received_grant(&public, fresh_mailbox_id(&root_key), 1),
    )
    .unwrap();

    assert!(holds_any_of_account(&database, &account_of(&sender('a', 'b'))).unwrap());
}

#[test]
fn a_grant_in_another_network_counts_for_the_account() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let private = network(b"private");
    let from = sender('a', 'b');
    store(
        &database,
        &root_key,
        &from,
        &received_grant(&private, fresh_mailbox_id(&root_key), 1),
    )
    .unwrap();

    assert!(holds_any_of_account(&database, &account_of(&from)).unwrap());
}

#[test]
fn a_grant_of_another_account_whose_hex_shares_a_prefix_does_not_count() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    let mut near = [0xAA_u8; 32];
    near[31] = 0xAB;
    let neighbour = SenderDeviceAddress::from_parts(
        SenderAccountId(near),
        pigeon_store::received_grants::SenderDeviceKeyHash([0x0B; 32]),
    );
    store(
        &database,
        &root_key,
        &neighbour,
        &received_grant(&public, fresh_mailbox_id(&root_key), 1),
    )
    .unwrap();

    assert!(
        !holds_any_of_account(&database, &SenderAccountId([0xAA; 32])).unwrap(),
        "the 63 shared digits and the dot that ends the account keep the ranges apart"
    );
    assert!(holds_any_of_account(&database, &SenderAccountId(near)).unwrap());
}

#[test]
fn a_name_in_the_range_that_is_not_a_grant_name_is_an_error_and_never_no_grant() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let from = sender('a', 'b');
    let account = account_of(&from);
    for planted in [
        // No network part.
        format!("grant.v1.{}.", "a".repeat(64)),
        // A device part that is not 64 digits.
        format!("grant.v1.{}.zz", "a".repeat(64)),
        // Upper-case digits are another spelling.
        format!("grant.v1.{}.{}.70", "a".repeat(64), "B".repeat(64)),
    ] {
        plant_row_for_a_test(&database, &planted, b"x").unwrap();

        let error = error_of(holds_any_of_account(&database, &account));

        assert_eq!(
            error,
            StoreError::Mailbox(MailboxError::ReceivedGrantMalformed),
            "{planted}"
        );
        assert!(remove_row_for_a_test(&database, &planted).unwrap());
    }
    // The positive control: the same account with a real grant answers.
    store(
        &database,
        &root_key,
        &from,
        &received_grant(&network(b"public"), fresh_mailbox_id(&root_key), 1),
    )
    .unwrap();
    assert!(holds_any_of_account(&database, &account).unwrap());
}

#[test]
fn a_transaction_sees_the_grant_it_stores() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let from = sender('a', 'b');
    let grant = received_grant(&network(b"public"), fresh_mailbox_id(&root_key), 1);

    let (before, after) = database
        .transaction(|transaction| {
            let before = holds_any_of_account_in(transaction, &account_of(&from))?;
            store_in(transaction, &root_key, &from, &grant)?;
            Ok::<_, StoreError>((
                before,
                holds_any_of_account_in(transaction, &account_of(&from))?,
            ))
        })
        .unwrap();

    assert_eq!((before, after), (false, true));
}

#[test]
fn the_read_opens_no_key_and_reads_no_value() {
    let (_, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let from = sender('a', 'b');
    // A canonical name whose value is not a grant at all: only the name is read, so the answer
    // does not depend on any root key or on the record.
    plant_row_for_a_test(
        &database,
        &record_name(&from, b"public"),
        b"not a grant record",
    )
    .unwrap();

    assert!(holds_any_of_account(&database, &account_of(&from)).unwrap());
}

#[test]
fn the_devices_that_gave_a_grant_are_named_once_each_and_none_of_another_account() {
    let (_, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let account = *mothers::account_keys_a().unwrap().account_id();
    let device = |account: [u8; 32], hash: u8| {
        SenderDeviceAddress::from_parts(SenderAccountId(account), SenderDeviceKeyHash([hash; 32]))
    };
    assert_eq!(
        sender_key_hashes_of(&database, &account),
        Ok(BTreeSet::new())
    );
    let own = *account.as_bytes();
    let mut other = own;
    other[31] ^= 1;
    for (from, in_network) in [
        (device(own, 1), b"public".as_slice()),
        (device(own, 1), b"private"),
        (device(own, 2), b"public"),
        (device(other, 3), b"public"),
    ] {
        plant_row_for_a_test(
            &database,
            &record_name(&from, in_network),
            b"not a grant record",
        )
        .unwrap();
    }

    assert_eq!(
        sender_key_hashes_of(&database, &account),
        Ok(BTreeSet::from([[1; 32], [2; 32]])),
        "from the names alone"
    );
}
