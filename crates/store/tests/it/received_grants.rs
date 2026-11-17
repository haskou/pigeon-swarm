// SPDX-License-Identifier: AGPL-3.0-only
//! The received write grants in the `SQLCipher` database (PS-500, ADR 0021
//! section 2.5): stored per sender device and network, replaced only by a higher
//! registration version of the same mailbox, loaded back after a restart with a
//! working key, and every tampered record refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::mailbox_common;

use mailbox_common::{
    error_of, file_contains, flipped, hex, mailbox_key, network, new_database, other_root_key,
    real_keys, received_grant, reopen, write_key,
};
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox::MailboxId;
use pigeon_store::database::Database;
use pigeon_store::error::{MailboxError, OwnRecordError, StoreError};
use pigeon_store::offered_keys::{self, OfferedKeys};
use pigeon_store::received_grants::{
    GrantOutcome, SenderDeviceAddress, held, held_version, load, store, store_in,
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
    let received = received_grant(&public, mailbox_id, 3);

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
    let received = received_grant(&public, mailbox_id, 3);
    store(&database, &root_key, &from, &received).unwrap();

    let record = database
        .get(&record_name(&from, b"public"))
        .unwrap()
        .unwrap()
        .to_vec();
    drop(database);

    assert_eq!(record.len(), 135);
    assert_eq!(
        record[0], 2,
        "the format of the received kind (ADR 0012 V20)"
    );
    assert_eq!(&record[1..33], mailbox_id.as_bytes());
    assert_eq!(&record[33..41], &3_u64.to_be_bytes());
    assert_eq!(
        &record[41..74],
        &received.write_key().public_key().unwrap().serialize()
    );
    assert!(
        !file_contains(&path, &record[74..]),
        "sealed received key in the file"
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
        &received_grant(&public, mailbox_id, 1),
    )
    .unwrap();
    let rotated = received_grant(&public, mailbox_id, 2);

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
        &received_grant(&public, mailbox_id, 5),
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
        &received_grant(&public, mailbox_id, 4),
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
    let first = received_grant(&public, mailbox_id, 2);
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
        &received_grant(&public, mailbox_id, 2),
    ));

    assert_eq!(
        conflict,
        StoreError::Mailbox(MailboxError::ReceivedGrantConflict)
    );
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
        &received_grant(&public, held_id, 1),
    )
    .unwrap();

    let refused = error_of(store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, fresh_mailbox_id(&root_key), 9),
    ));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::ReceivedGrantMailboxChanged)
    );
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
            &received_grant(net, fresh_mailbox_id(&root_key), version),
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
            Some(StoreError::Mailbox(MailboxError::SenderAddressInvalid)),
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
        &received_grant(&public, fresh_mailbox_id(root_key), 1),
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

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
    );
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
                StoreError::Mailbox(
                    MailboxError::MailboxKeyDoesNotOpen | MailboxError::ReceivedGrantMalformed
                )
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
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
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
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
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
    let mut before_the_card = record.clone();
    before_the_card[0] = 1;
    let mut unknown_format = record.clone();
    unknown_format[0] = 3;

    for bad in [
        trailing,
        record[..134].to_vec(),
        Vec::new(),
        wrong_type_byte,
        before_the_card,
        unknown_format,
    ] {
        database.put(&name, &bad).unwrap();
        assert_eq!(
            error_of(load(&database, &root_key, &from, &public)),
            StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)
        );
        assert_eq!(
            held_version(&database, &from, &public).err(),
            Some(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))
        );
    }
}

/// The value of a `grant.v1` record as the store wrote it before card PS-864:
/// format 1 and a received key sealed under the label of an own write key.
fn record_before_the_received_kind(root_key: &RootKey, version: u64) -> Vec<u8> {
    let mailbox_id = fresh_mailbox_id(root_key);
    let key = write_key(root_key);
    let mut value = vec![1];
    value.extend_from_slice(mailbox_id.as_bytes());
    value.extend_from_slice(&version.to_be_bytes());
    value.extend_from_slice(&key.public_key().unwrap().serialize());
    value.extend_from_slice(&key.wrap(root_key, &mailbox_id).unwrap().to_bytes());
    value
}

/// SL-ACCEPT864 A5: such a record holds a key under the own-key label. It is
/// refused on its format byte, before any AEAD: the error is the shape error,
/// not the failure of a tag.
#[test]
fn a_record_from_before_the_received_kind_is_refused_before_any_aead() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let name = record_name(&from, b"public");
    database
        .put(&name, &record_before_the_received_kind(&root_key, 3))
        .unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &from, &public)),
        StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)
    );
    assert_eq!(
        held_version(&database, &from, &public).err(),
        Some(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))
    );
}

/// The control of the refusal above: the same bytes with the current format
/// byte do reach the opener, and the label of the received kind refuses them
/// there. So the format byte is what stops the old record before the AEAD.
#[test]
fn the_same_record_under_the_current_format_reaches_the_opener_and_does_not_open() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mut relabelled = record_before_the_received_kind(&root_key, 3);
    relabelled[0] = 2;
    database
        .put(&record_name(&from, b"public"), &relabelled)
        .unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &from, &public)),
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
    );
}

/// SL-ACCEPT864 A5: `store` reads the held record first, so a record from before
/// the card is neither ignored as an equal version nor overwritten.
#[test]
fn a_record_from_before_the_received_kind_is_not_overwritten_and_not_ignored() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let name = record_name(&from, b"public");
    let old = record_before_the_received_kind(&root_key, 3);
    database.put(&name, &old).unwrap();

    let refused = error_of(store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, fresh_mailbox_id(&root_key), 3),
    ));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)
    );
    assert_eq!(database.get(&name).unwrap().unwrap().to_vec(), old);
}

/// SL-ACCEPT864 A1: what the store loads goes on as a received grant, and that
/// grant is stored again under another sender as the same key.
#[test]
fn a_loaded_grant_is_stored_again_through_typed_parts_as_the_same_key() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, _, _) = stored_record(&root_key, &database);
    let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
    let carried = ReceivedWriteGrant::new(
        loaded.network().clone(),
        *loaded.mailbox_id(),
        loaded.write_key(),
        loaded.registration_version(),
    );
    let other = sender('c', 'd');

    assert_eq!(
        store(&database, &root_key, &other, &carried).unwrap(),
        GrantOutcome::Stored
    );

    let again = load(&database, &root_key, &other, &public)
        .unwrap()
        .unwrap();
    assert_eq!(
        again.write_key().public_key().unwrap(),
        loaded.write_key().public_key().unwrap()
    );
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
        &received_grant(&public, fresh_mailbox_id(&root_key), 9),
    ));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)
    );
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
            StoreError::Mailbox(MailboxError::ReceivedGrantMalformed),
            "{bad_name}"
        );
        database.delete(&bad_name).unwrap();
    }
    assert_eq!(held(&database).unwrap().len(), 1);
}

// The record of the offered keys (PS-710) shares the transaction of the grants.

const OFFERED_RECORD: &str = "own.offered_keys.v1";

fn device_key() -> pigeon_crypto::device_auth::DeviceAuthPublicKey {
    pigeon_crypto::device_auth::DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

#[test]
fn the_offered_keys_follow_the_documented_layout_and_load_back_after_a_restart() {
    let (root_key, database_key, wrapped) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    assert!(offered_keys::load(&database).unwrap().is_none());
    let key = device_key();
    let set = OfferedKeys::new().with(key).unwrap();

    offered_keys::replace(&database, None, &set).unwrap();

    let stored = database.get(OFFERED_RECORD).unwrap().unwrap();
    assert_eq!(stored.len(), 1 + 2 + 33);
    assert_eq!(&stored[..3], &[1, 0, 1], "format 1, count 1 big endian");
    assert_eq!(&stored[3..], key.serialize().as_slice());
    drop(database);
    let reopened = reopen(&path, &root_key, &wrapped);
    assert_eq!(offered_keys::load(&reopened).unwrap(), Some(set));
}

#[test]
fn the_offered_keys_are_replaced_only_while_the_stored_value_is_the_expected_one() {
    let (_, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let first = OfferedKeys::new().with(device_key()).unwrap();
    let second = first.with(device_key()).unwrap();
    offered_keys::replace(&database, None, &first).unwrap();

    for expected in [None, Some(&second)] {
        let lost = offered_keys::replace(&database, expected, &second);
        assert!(matches!(
            lost,
            Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged))
        ));
    }

    assert_eq!(offered_keys::load(&database).unwrap(), Some(first.clone()));
    offered_keys::replace(&database, Some(&first), &second).unwrap();
    assert_eq!(offered_keys::load(&database).unwrap(), Some(second));
}

#[test]
fn an_edited_record_of_offered_keys_is_malformed_and_is_not_rewritten() {
    let (_, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let set = OfferedKeys::new().with(device_key()).unwrap();
    offered_keys::replace(&database, None, &set).unwrap();
    let mut edited = database.get(OFFERED_RECORD).unwrap().unwrap().to_vec();
    edited[3] ^= 0xFF;
    database.put(OFFERED_RECORD, &edited).unwrap();

    assert!(matches!(
        offered_keys::load(&database),
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed))
    ));
    let swap = offered_keys::replace(&database, Some(&set), &OfferedKeys::new());
    assert!(matches!(
        swap,
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged))
    ));
    assert_eq!(
        database.get(OFFERED_RECORD).unwrap().unwrap().to_vec(),
        edited
    );
}

#[test]
fn a_grant_and_the_removal_of_the_offered_key_commit_together() {
    let (root_key, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let key = device_key();
    let set = OfferedKeys::new().with(key).unwrap();
    offered_keys::replace(&database, None, &set).unwrap();
    let new_grant = received_grant(&public, fresh_mailbox_id(&root_key), 1);

    database
        .transaction(|writes| {
            store_in(writes, &root_key, &from, &new_grant)?;
            offered_keys::replace_in(writes, Some(&set), &set.without(&key))
        })
        .unwrap();

    assert!(
        load(&database, &root_key, &from, &public)
            .unwrap()
            .is_some()
    );
    assert!(offered_keys::load(&database).unwrap().unwrap().is_empty());
}

#[test]
fn store_in_reads_through_the_transaction_and_sees_its_earlier_writes() {
    let (root_key, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    let first = received_grant(&public, mailbox_id, 1);
    let second = received_grant(&public, mailbox_id, 2);

    // The second grant replaces the first only if the read sees the first write,
    // which the transaction has not committed yet.
    let outcomes = database
        .transaction(|writes| {
            Ok((
                store_in(writes, &root_key, &from, &first)?,
                store_in(writes, &root_key, &from, &second)?,
            ))
        })
        .unwrap();

    assert_eq!(
        (outcomes.0, outcomes.1),
        (GrantOutcome::Stored, GrantOutcome::Replaced)
    );
    assert_eq!(held_version(&database, &from, &public).unwrap(), Some(2));
}

#[test]
fn a_lost_swap_of_the_offered_keys_rolls_the_grant_back() {
    let (root_key, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let key = device_key();
    let set = OfferedKeys::new().with(key).unwrap();
    offered_keys::replace(&database, None, &set).unwrap();
    let new_grant = received_grant(&public, fresh_mailbox_id(&root_key), 1);
    let not_stored = OfferedKeys::new().with(device_key()).unwrap();

    let result = database.transaction(|writes| {
        store_in(writes, &root_key, &from, &new_grant)?;
        offered_keys::replace_in(writes, Some(&not_stored), &OfferedKeys::new())
    });

    assert!(matches!(
        result,
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged))
    ));
    assert!(
        load(&database, &root_key, &from, &public)
            .unwrap()
            .is_none()
    );
    assert_eq!(offered_keys::load(&database).unwrap(), Some(set));
}

#[test]
fn a_grant_that_conflicts_rolls_back_the_removal_of_the_offered_key() {
    let (root_key, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, mailbox_id, 1),
    )
    .unwrap();
    let key = device_key();
    let set = OfferedKeys::new().with(key).unwrap();
    offered_keys::replace(&database, None, &set).unwrap();
    let conflicting = received_grant(&public, mailbox_id, 1);

    let result = database.transaction(|writes| {
        offered_keys::replace_in(writes, Some(&set), &set.without(&key))?;
        store_in(writes, &root_key, &from, &conflicting).map(|_| ())
    });

    assert!(matches!(
        result,
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantConflict))
    ));
    assert_eq!(offered_keys::load(&database).unwrap(), Some(set));
}
