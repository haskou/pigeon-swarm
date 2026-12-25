// SPDX-License-Identifier: AGPL-3.0-only
//! A tampered, non-canonical or old-format record is refused before or by the opener, and never
//! overwritten.

use super::support::{fresh_mailbox_id, record_name, sender, store};
use crate::mailbox_common::{
    error_of, hex, mailbox_key, network, new_database, real_keys, received_grant, write_key,
};
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::mothers::flipped_byte;
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::database::Database;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::received_grants::{
    GrantOutcome, SenderDeviceAddress, held, held_version, held_with_nodes, load,
    plant_row_for_a_test, remove_row_for_a_test,
};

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
fn a_flipped_byte_in_the_sealed_key_or_the_bound_fields_is_refused() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, record) = stored_record(&root_key, &database);

    // 75..: the sealed key (nonce, ciphertext, tag); 5: the mailbox id the key
    // is bound to; 45: the public half it is bound to.
    for index in [75, 90, 134, 5, 45] {
        plant_row_for_a_test(&database, &name, &flipped_byte(&record, index)).unwrap();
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
    plant_row_for_a_test(&database, &name, &swapped).unwrap();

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
    wrong_kind[74..135].copy_from_slice(&sealed_mailbox_key);
    plant_row_for_a_test(&database, &name, &wrong_kind).unwrap();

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
    unknown_format[0] = 4;

    for bad in [
        trailing,
        record[..134].to_vec(),
        Vec::new(),
        wrong_type_byte,
        before_the_card,
        unknown_format,
    ] {
        plant_row_for_a_test(&database, &name, &bad).unwrap();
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

/// The value of a `grant.v1` record of format 1, a received key sealed under the
/// label of an own write key: the layout the store refuses.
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

/// Such a record holds a key under the own-key label. It is
/// refused on its format byte, before any AEAD: the error is the shape error,
/// not the failure of a tag.
#[test]
fn a_record_from_before_the_received_kind_is_refused_before_any_aead() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let name = record_name(&from, b"public");
    plant_row_for_a_test(
        &database,
        &name,
        &record_before_the_received_kind(&root_key, 3),
    )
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
    relabelled[0] = 3;
    relabelled.push(6);
    relabelled.extend_from_slice(b"node-a");
    plant_row_for_a_test(&database, &record_name(&from, b"public"), &relabelled).unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &from, &public)),
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
    );
}

/// `store` reads the held record first, so a held record of format 1 is neither ignored as an
/// equal version nor overwritten.
#[test]
fn a_record_from_before_the_received_kind_is_not_overwritten_and_not_ignored() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let name = record_name(&from, b"public");
    let old = record_before_the_received_kind(&root_key, 3);
    plant_row_for_a_test(&database, &name, &old).unwrap();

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

/// What the store loads goes on as a received grant, and that
/// grant is stored again under another sender as the same key. The loaded grant
/// is consumed: its opened key moves into the received grant with its mailbox,
/// network and registration version.
#[test]
fn a_loaded_grant_is_stored_again_through_typed_parts_as_the_same_key() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, _, _) = stored_record(&root_key, &database);
    let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
    let (mailbox_id, version) = (*loaded.mailbox_id(), loaded.registration_version());
    let write_public = loaded.write_key().public_key().unwrap();
    let carried: ReceivedWriteGrant = loaded.into_write_grant();
    assert_eq!(carried.network_id(), &public);
    assert_eq!(carried.mailbox_id(), &mailbox_id);
    assert_eq!(carried.registration_version(), version);
    assert_eq!(carried.write_key().public_key().unwrap(), write_public);
    let other = sender('c', 'd');

    assert_eq!(
        store(&database, &root_key, &other, &carried).unwrap(),
        GrantOutcome::Stored
    );

    let again = load(&database, &root_key, &other, &public)
        .unwrap()
        .unwrap();
    assert_eq!(again.write_key().public_key().unwrap(), write_public);
}

#[test]
fn a_sealed_key_of_an_unknown_format_version_gets_the_version_error() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, record) = stored_record(&root_key, &database);
    let mut newer = record.clone();
    newer[74] = 2;
    plant_row_for_a_test(&database, &name, &newer).unwrap();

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
    plant_row_for_a_test(&database, &name, &[1, 2, 3]).unwrap();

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
        plant_row_for_a_test(&database, &bad_name, &[1]).unwrap();
        assert_eq!(
            error_of(held_with_nodes(&database)),
            StoreError::Mailbox(MailboxError::ReceivedGrantMalformed),
            "{bad_name}"
        );
        assert_eq!(
            error_of(held(&database)),
            StoreError::Mailbox(MailboxError::ReceivedGrantMalformed),
            "{bad_name}"
        );
        assert!(remove_row_for_a_test(&database, &bad_name).unwrap());
    }
    assert_eq!(held_with_nodes(&database).unwrap().len(), 1);
}

/// A grant name of the right shape whose sender address is not 64 lower-case
/// hex digits, a dot and 64 more (a non-hex digit, an upper-case digit) is
/// refused by the address reader with `ReceivedGrantMalformed`, and the listing
/// gives no value. The same name with a canonical address lists.
#[test]
fn a_grant_name_with_a_non_hex_sender_address_is_malformed_in_the_listing() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    stored_record(&root_key, &database);
    let (device, network_hex) = ("b".repeat(64), hex(b"private-1"));

    for account in ["g".repeat(64), "A".repeat(64)] {
        let bad_name = format!("grant.v1.{account}.{device}.{network_hex}");
        plant_row_for_a_test(&database, &bad_name, &[1]).unwrap();
        assert_eq!(
            error_of(held_with_nodes(&database)),
            StoreError::Mailbox(MailboxError::ReceivedGrantMalformed),
            "{bad_name}"
        );
        assert_eq!(
            error_of(held(&database)),
            StoreError::Mailbox(MailboxError::ReceivedGrantMalformed),
            "{bad_name}"
        );
        assert!(remove_row_for_a_test(&database, &bad_name).unwrap());
    }
    let second = (sender('c', 'd'), network(b"private-1"));
    store(
        &database,
        &root_key,
        &second.0,
        &received_grant(&second.1, fresh_mailbox_id(&root_key), 1),
    )
    .unwrap();
    assert_eq!(held_with_nodes(&database).unwrap().len(), 2);
}

/// The listing the provisioning plans from reads the body of every record: a canonical name whose
/// body is not what the store writes (a stub, a record cut short, a record with a byte appended)
/// fails the whole listing, and no grant is left out. The names-only listing does not read bodies.
#[test]
fn a_canonical_name_with_a_body_that_is_not_a_grant_record_fails_the_whole_listing() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (_, _, name, record) = stored_record(&root_key, &database);
    let mut cut = record.clone();
    cut.pop();
    let mut longer = record.clone();
    longer.push(0);

    for body in [vec![1], Vec::new(), cut, longer] {
        plant_row_for_a_test(&database, &name, &body).unwrap();
        assert_eq!(
            error_of(held_with_nodes(&database)),
            StoreError::Mailbox(MailboxError::ReceivedGrantMalformed),
            "a body of {} bytes",
            body.len()
        );
        assert_eq!(held(&database).unwrap().len(), 1, "names only");
    }
    plant_row_for_a_test(&database, &name, &record).unwrap();
    assert_eq!(held_with_nodes(&database).unwrap().len(), 1);
}

/// The generic calls that would change or remove the row `name`, whose stored bytes are `stored`:
/// all are refused.
fn assert_no_generic_call_reaches(database: &Database, name: &str, stored: &[u8], edited: &[u8]) {
    let reserved = StoreError::ReservedRecordName;
    assert_eq!(database.put(name, edited), Err(reserved));
    assert_eq!(database.replace_if(name, stored, edited), Err(reserved));
    assert_eq!(
        database.transaction(|transaction| transaction.replace_if(name, stored, edited)),
        Err(reserved)
    );
    assert_eq!(database.delete(name), Err(reserved));
    assert_eq!(
        database.transaction(|transaction| transaction.delete(name)),
        Err(reserved)
    );
}

/// The node of a grant is not under the seal of its key, so an edited one would open and take the
/// text to another node. The control is the last step: the same bytes, planted, do open.
#[test]
fn a_generic_call_cannot_move_a_grant_to_another_node() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public, name, record) = stored_record(&root_key, &database);
    let mut elsewhere = record.clone();
    *elsewhere.last_mut().unwrap() = b'b';
    let node_of_the_grant = || {
        let grant = load(&database, &root_key, &from, &public).unwrap().unwrap();
        grant.node().as_bytes().to_vec()
    };

    assert_no_generic_call_reaches(&database, &name, &record, &elsewhere);

    assert_eq!(node_of_the_grant(), b"node-a");
    plant_row_for_a_test(&database, &name, &elsewhere).unwrap();
    assert_eq!(node_of_the_grant(), b"node-b");
}

/// The version of a grant is not under the seal of its key either, and a version set too high
/// would make this device ignore every later grant. The control is the last step: with the same
/// bytes, planted, the next grant is ignored.
#[test]
fn a_generic_call_cannot_set_a_version_that_blocks_the_next_grant() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox = fresh_mailbox_id(&root_key);
    let give = |version| {
        let grant = received_grant(&public, mailbox, version);
        store(&database, &root_key, &from, &grant).unwrap()
    };
    assert_eq!(give(1), GrantOutcome::Stored);
    let name = record_name(&from, b"public");
    let record = database.get(&name).unwrap().unwrap().to_vec();
    let mut too_high = record.clone();
    too_high[33..41].copy_from_slice(&u64::MAX.to_be_bytes());

    assert_no_generic_call_reaches(&database, &name, &record, &too_high);

    assert_eq!(give(2), GrantOutcome::Replaced);
    plant_row_for_a_test(&database, &name, &too_high).unwrap();
    assert_eq!(give(3), GrantOutcome::Ignored);
}

/// The planters of this module write and remove a grant row and take no name outside its prefix.
#[test]
fn the_planters_of_a_grant_row_take_no_other_name() {
    let (_, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let malformed = StoreError::Mailbox(MailboxError::ReceivedGrantMalformed);

    plant_row_for_a_test(&database, "grant.v1.x", b"row").unwrap();
    assert!(database.get("grant.v1.x").unwrap().is_some());
    assert_eq!(remove_row_for_a_test(&database, "grant.v1.x"), Ok(true));
    assert_eq!(remove_row_for_a_test(&database, "grant.v1.x"), Ok(false));
    assert!(database.get("grant.v1.x").unwrap().is_none());

    for other in ["grant.v10.x", "contact.v1.x", "trust.v1.x"] {
        assert_eq!(
            plant_row_for_a_test(&database, other, b"row"),
            Err(malformed),
            "{other}"
        );
        assert_eq!(
            remove_row_for_a_test(&database, other),
            Err(malformed),
            "{other}"
        );
    }
}

// The record of the offered keys shares the transaction of the grants.
