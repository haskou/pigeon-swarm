// SPDX-License-Identifier: AGPL-3.0-only
//! The received write grants in the `SQLCipher` database (PS-500, ADR 0021
//! section 2.5): stored per sender device and network, replaced only by a higher
//! registration version of the same mailbox, loaded back after a restart with a
//! working key, and every tampered record refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod kdf_slots;
mod mailbox_common;

use mailbox_common::{
    error_of, file_contains, flipped, hex, mailbox_key, network, new_database, other_root_key,
    real_keys, reopen, write_key,
};
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox::MailboxId;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::received_grants::{
    GrantOutcome, SenderDeviceAddress, held, held_version, load, store,
};

fn sender(account_digit: char, device_digit: char) -> SenderDeviceAddress {
    let address = format!(
        "{}.{}",
        account_digit.to_string().repeat(64),
        device_digit.to_string().repeat(64)
    );
    SenderDeviceAddress::parse(&address).unwrap()
}

fn record_name(sender: &SenderDeviceAddress, network_bytes: &[u8]) -> String {
    format!("grant.v1.{}.{}", sender.as_str(), hex(network_bytes))
}

fn fresh_mailbox_id(root_key: &RootKey) -> MailboxId {
    mailbox_key(root_key).public_key().unwrap().mailbox_id()
}

fn grant(
    root_key: &RootKey,
    network: &NetworkId,
    mailbox_id: MailboxId,
    version: u64,
) -> WriteGrant {
    WriteGrant::new(network.clone(), mailbox_id, &write_key(root_key), version)
}

#[test]
fn an_account_without_grants_holds_none() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));

    assert!(
        load(&database, &root_key, &from, &public)
            .unwrap()
            .is_none()
    );
    assert_eq!(held_version(&database, &from, &public).unwrap(), None);
    assert_eq!(held(&database).unwrap().len(), 0);
}

#[test]
fn a_stored_grant_loads_back_after_a_restart_with_a_working_key() {
    let (root_key, database_key, wrapped) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    let received = grant(&root_key, &public, mailbox_id, 3);

    let outcome = store(&database, &root_key, &from, &received).unwrap();
    drop(database);

    assert_eq!(outcome, GrantOutcome::Stored);
    let database = reopen(&path, &root_key, &wrapped);
    let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
    assert_eq!(loaded.sender(), &from);
    assert_eq!(loaded.network(), &public);
    assert_eq!(loaded.mailbox_id(), &mailbox_id);
    assert_eq!(loaded.registration_version(), 3);
    assert_eq!(
        loaded.write_key().public_key().unwrap(),
        received.write_key().public_key().unwrap()
    );
    assert_eq!(held_version(&database, &from, &public).unwrap(), Some(3));
    assert_eq!(held(&database).unwrap(), vec![(from, public)]);
}

#[test]
fn the_record_follows_the_documented_layout_and_the_file_holds_it_only_encrypted() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    let received = grant(&root_key, &public, mailbox_id, 3);
    store(&database, &root_key, &from, &received).unwrap();

    let record = database
        .get(&record_name(&from, b"public"))
        .unwrap()
        .unwrap()
        .to_vec();
    drop(database);

    assert_eq!(record.len(), 135);
    assert_eq!(record[0], 1);
    assert_eq!(&record[1..33], mailbox_id.as_bytes());
    assert_eq!(&record[33..41], &3_u64.to_be_bytes());
    assert_eq!(
        &record[41..74],
        &received.write_key().public_key().unwrap().serialize()
    );
    assert!(
        !file_contains(&path, &record[74..]),
        "sealed WK in the file"
    );
    assert!(
        !file_contains(&path, from.as_str().as_bytes()),
        "sender address in the file"
    );
}

#[test]
fn a_higher_version_of_the_same_mailbox_replaces_the_grant() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    store(
        &database,
        &root_key,
        &from,
        &grant(&root_key, &public, mailbox_id, 1),
    )
    .unwrap();
    let rotated = grant(&root_key, &public, mailbox_id, 2);

    let outcome = store(&database, &root_key, &from, &rotated).unwrap();

    assert_eq!(outcome, GrantOutcome::Replaced);
    let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
    assert_eq!(loaded.registration_version(), 2);
    assert_eq!(
        loaded.write_key().public_key().unwrap(),
        rotated.write_key().public_key().unwrap()
    );
    assert_eq!(
        held(&database).unwrap().len(),
        1,
        "replaced in place, not added"
    );
}

#[test]
fn a_lower_version_is_ignored_and_the_held_grant_is_untouched() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    store(
        &database,
        &root_key,
        &from,
        &grant(&root_key, &public, mailbox_id, 5),
    )
    .unwrap();
    let before = database
        .get(&record_name(&from, b"public"))
        .unwrap()
        .unwrap()
        .to_vec();

    let outcome = store(
        &database,
        &root_key,
        &from,
        &grant(&root_key, &public, mailbox_id, 4),
    )
    .unwrap();

    assert_eq!(outcome, GrantOutcome::Ignored);
    assert_eq!(
        database
            .get(&record_name(&from, b"public"))
            .unwrap()
            .unwrap()
            .to_vec(),
        before
    );
}

#[test]
fn the_same_grant_again_is_ignored_and_another_key_at_the_same_version_is_a_conflict() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    let first = grant(&root_key, &public, mailbox_id, 2);
    store(&database, &root_key, &from, &first).unwrap();
    let before = database
        .get(&record_name(&from, b"public"))
        .unwrap()
        .unwrap()
        .to_vec();

    assert_eq!(
        store(&database, &root_key, &from, &first).unwrap(),
        GrantOutcome::Ignored
    );
    let conflict = error_of(store(
        &database,
        &root_key,
        &from,
        &grant(&root_key, &public, mailbox_id, 2),
    ));

    assert_eq!(conflict, StoreError::ReceivedGrantConflict);
    assert_eq!(
        database
            .get(&record_name(&from, b"public"))
            .unwrap()
            .unwrap()
            .to_vec(),
        before
    );
}

#[test]
fn a_grant_for_another_mailbox_of_the_same_sender_and_network_is_refused() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let held_id = fresh_mailbox_id(&root_key);
    store(
        &database,
        &root_key,
        &from,
        &grant(&root_key, &public, held_id, 1),
    )
    .unwrap();

    let refused = error_of(store(
        &database,
        &root_key,
        &from,
        &grant(&root_key, &public, fresh_mailbox_id(&root_key), 9),
    ));

    assert_eq!(refused, StoreError::ReceivedGrantMailboxChanged);
    let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
    assert_eq!(
        (loaded.mailbox_id(), loaded.registration_version()),
        (&held_id, 1)
    );
}

#[test]
fn grants_of_other_senders_and_other_networks_are_independent() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (first, second) = (sender('a', 'b'), sender('a', 'c'));
    let (public, private) = (network(b"public"), network(b"private-1"));
    for (from, net, version) in [
        (&first, &public, 1),
        (&first, &private, 2),
        (&second, &public, 3),
    ] {
        let outcome = store(
            &database,
            &root_key,
            from,
            &grant(&root_key, net, fresh_mailbox_id(&root_key), version),
        )
        .unwrap();
        assert_eq!(outcome, GrantOutcome::Stored);
    }

    assert_eq!(held_version(&database, &first, &public).unwrap(), Some(1));
    assert_eq!(held_version(&database, &first, &private).unwrap(), Some(2));
    assert_eq!(held_version(&database, &second, &public).unwrap(), Some(3));
    assert_eq!(held_version(&database, &second, &private).unwrap(), None);
    assert_eq!(held(&database).unwrap().len(), 3);
}

#[test]
fn a_sender_address_must_be_the_canonical_name() {
    let digits = "a".repeat(64);
    let good = format!("{digits}.{digits}");

    assert!(SenderDeviceAddress::parse(&good).is_ok());
    for bad in [
        String::new(),
        digits.clone(),
        format!("{digits}{digits}"),
        format!("{digits}.{}", "A".repeat(64)),
        format!("{digits}.{}", "g".repeat(64)),
        format!("{digits}-{digits}"),
        format!("{digits}.{digits}.{digits}"),
        format!("{}.{digits}", "a".repeat(63)),
        format!("{good} "),
    ] {
        assert_eq!(
            SenderDeviceAddress::parse(&bad).err(),
            Some(StoreError::SenderAddressInvalid),
            "{bad:?}"
        );
    }
}

fn stored_record(
    root_key: &RootKey,
    database: &Database,
) -> (SenderDeviceAddress, NetworkId, String, Vec<u8>) {
    let (from, public) = (sender('a', 'b'), network(b"public"));
    store(
        database,
        root_key,
        &from,
        &grant(root_key, &public, fresh_mailbox_id(root_key), 1),
    )
    .unwrap();
    let name = record_name(&from, b"public");
    let record = database.get(&name).unwrap().unwrap().to_vec();
    (from, public, name, record)
}

#[test]
fn a_grant_does_not_open_under_another_root_key() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, _, _) = stored_record(&root_key, &database);

    let refused = error_of(load(&database, &other_root_key(), &from, &public));

    assert_eq!(refused, StoreError::MailboxKeyDoesNotOpen);
}

#[test]
fn a_flipped_byte_in_the_sealed_key_or_the_bound_fields_is_refused() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, record) = stored_record(&root_key, &database);

    // 75..: the sealed key (nonce, ciphertext, tag); 5: the mailbox id the key
    // is bound to; 45: the public half it is bound to.
    for index in [75, 90, 134, 5, 45] {
        database.put(&name, &flipped(&record, index)).unwrap();
        let error = error_of(load(&database, &root_key, &from, &public));
        assert!(
            matches!(
                error,
                StoreError::MailboxKeyDoesNotOpen | StoreError::ReceivedGrantMalformed
            ),
            "byte {index}: {error:?}"
        );
    }
}

#[test]
fn a_swapped_mailbox_id_does_not_open() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, record) = stored_record(&root_key, &database);
    let mut swapped = record.clone();
    swapped[1..33].copy_from_slice(fresh_mailbox_id(&root_key).as_bytes());
    database.put(&name, &swapped).unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &from, &public)),
        StoreError::MailboxKeyDoesNotOpen
    );
}

#[test]
fn a_sealed_mailbox_key_in_the_write_key_slot_does_not_open() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, record) = stored_record(&root_key, &database);
    let sealed_mailbox_key = mailbox_key(&root_key).wrap(&root_key).unwrap().to_bytes();
    let mut wrong_kind = record.clone();
    wrong_kind[74..].copy_from_slice(&sealed_mailbox_key);
    database.put(&name, &wrong_kind).unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &from, &public)),
        StoreError::MailboxKeyDoesNotOpen
    );
}

#[test]
fn a_record_that_is_not_canonical_is_refused_before_anything_is_opened() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, record) = stored_record(&root_key, &database);
    let mut trailing = record.clone();
    trailing.push(0);
    let mut wrong_type_byte = record.clone();
    wrong_type_byte[41] = 0x06;
    let mut wrong_format = record.clone();
    wrong_format[0] = 2;

    for bad in [
        trailing,
        record[..134].to_vec(),
        Vec::new(),
        wrong_type_byte,
        wrong_format,
    ] {
        database.put(&name, &bad).unwrap();
        assert_eq!(
            error_of(load(&database, &root_key, &from, &public)),
            StoreError::ReceivedGrantMalformed
        );
        assert_eq!(
            held_version(&database, &from, &public).err(),
            Some(StoreError::ReceivedGrantMalformed)
        );
    }
}

#[test]
fn a_sealed_key_of_an_unknown_format_version_gets_the_version_error() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, record) = stored_record(&root_key, &database);
    let mut newer = record.clone();
    newer[74] = 2;
    database.put(&name, &newer).unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &from, &public)),
        StoreError::Protection(LocalProtectionError::FormatVersionUnknown)
    );
}

#[test]
fn a_held_record_that_is_malformed_is_not_overwritten_by_a_new_grant() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, _) = stored_record(&root_key, &database);
    database.put(&name, &[1, 2, 3]).unwrap();

    let refused = error_of(store(
        &database,
        &root_key,
        &from,
        &grant(&root_key, &public, fresh_mailbox_id(&root_key), 9),
    ));

    assert_eq!(refused, StoreError::ReceivedGrantMalformed);
    assert_eq!(
        database.get(&name).unwrap().unwrap().to_vec(),
        vec![1, 2, 3]
    );
}

#[test]
fn a_record_name_that_is_not_canonical_is_refused_in_the_listing() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    stored_record(&root_key, &database);
    let digits = "a".repeat(64);

    for bad_name in [
        "grant.v1.".to_owned(),
        "grant.v1.short.7075626c6963".to_owned(),
        format!("grant.v1.{digits}.{digits}"),
        format!("grant.v1.{digits}.{digits}.ABCD"),
        format!("grant.v1.{digits}.{digits}.abc"),
    ] {
        database.put(&bad_name, &[1]).unwrap();
        assert_eq!(
            error_of(held(&database)),
            StoreError::ReceivedGrantMalformed,
            "{bad_name}"
        );
        database.delete(&bad_name).unwrap();
    }
    assert_eq!(held(&database).unwrap().len(), 1);
}
