// SPDX-License-Identifier: AGPL-3.0-only
//! Every tampered own mailbox record is refused.

use super::support::{mailbox_record_name, write_key_record_name};
use crate::mailbox_common::{
    error_of, flipped, mailbox_key, network, new_database, other_root_key, real_keys, write_key,
};
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::mailbox_key_wrap::WrappedMailboxKey;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes::{create, load, load_write_key, networks};

#[test]
fn a_mailbox_that_does_not_open_under_another_root_key_is_damage_not_a_password_error() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();

    let refused = error_of(load(&database, &other_root_key(), &public));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
    );
}

#[test]
fn a_flipped_byte_in_a_sealed_key_is_refused_in_both_records() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    let id = create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let mailbox_name = mailbox_record_name(b"public");
    let write_name = write_key_record_name(id.as_bytes(), 1);
    let mailbox = database.get(&mailbox_name).unwrap().unwrap().to_vec();
    let write = database.get(&write_name).unwrap().unwrap().to_vec();

    for index in [43, 60, 102] {
        database
            .put(&mailbox_name, &flipped(&mailbox, index))
            .unwrap();
        assert_eq!(
            error_of(load(&database, &root_key, &public)),
            StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen),
            "mailbox byte {index}"
        );
    }
    database.put(&mailbox_name, &mailbox).unwrap();
    for index in [35, 60, 94] {
        database.put(&write_name, &flipped(&write, index)).unwrap();
        assert_eq!(
            error_of(load(&database, &root_key, &public)),
            StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen),
            "write key byte {index}"
        );
    }
}

#[test]
fn a_flipped_public_half_is_refused() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let name = mailbox_record_name(b"public");
    let stored = database.get(&name).unwrap().unwrap().to_vec();

    // A bit of the u coordinate: still a canonical key most of the time, but
    // not the key the seal was made for.
    database.put(&name, &flipped(&stored, 5)).unwrap();
    let error = error_of(load(&database, &root_key, &public));

    assert!(
        matches!(
            error,
            StoreError::Mailbox(
                MailboxError::MailboxKeyDoesNotOpen | MailboxError::OwnMailboxMalformed
            )
        ),
        "{error:?}"
    );
}

#[test]
fn a_sealed_write_key_in_the_mailbox_key_slot_does_not_open() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    let id = create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let name = mailbox_record_name(b"public");
    let mut mailbox = database.get(&name).unwrap().unwrap().to_vec();
    let write = database
        .get(&write_key_record_name(id.as_bytes(), 1))
        .unwrap()
        .unwrap();
    mailbox[42..].copy_from_slice(&write[34..]);
    database.put(&name, &mailbox).unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &public)),
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
    );
}

#[test]
fn a_sealed_mailbox_key_in_the_write_key_slot_does_not_open() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    let id = create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let mailbox = database
        .get(&mailbox_record_name(b"public"))
        .unwrap()
        .unwrap();
    let name = write_key_record_name(id.as_bytes(), 1);
    let mut write = database.get(&name).unwrap().unwrap().to_vec();
    write[34..].copy_from_slice(&mailbox[42..]);
    database.put(&name, &write).unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &public)),
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
    );
}

#[test]
fn a_write_key_record_moved_to_another_mailbox_does_not_open() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (public, private) = (network(b"public"), network(b"private-1"));
    let first = create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let second = create(
        &database,
        &root_key,
        &private,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let from_first = database
        .get(&write_key_record_name(first.as_bytes(), 1))
        .unwrap()
        .unwrap()
        .to_vec();

    // The write key of mailbox A, copied to the row of mailbox B (same version).
    database
        .put(&write_key_record_name(second.as_bytes(), 1), &from_first)
        .unwrap();
    assert_eq!(
        error_of(load(&database, &root_key, &private)),
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
    );
}

#[test]
fn a_record_that_is_not_canonical_is_refused_before_anything_is_opened() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let name = mailbox_record_name(b"public");
    let stored = database.get(&name).unwrap().unwrap().to_vec();
    let mut trailing = stored.clone();
    trailing.push(0);
    let mut wrong_type_byte = stored.clone();
    wrong_type_byte[1] = 0x06;
    let mut wrong_format = stored.clone();
    wrong_format[0] = 2;

    for bad in [
        trailing,
        stored[..stored.len() - 1].to_vec(),
        Vec::new(),
        wrong_type_byte,
        wrong_format,
    ] {
        database.put(&name, &bad).unwrap();
        assert_eq!(
            error_of(load(&database, &root_key, &public)),
            StoreError::Mailbox(MailboxError::OwnMailboxMalformed)
        );
    }
}

#[test]
fn a_sealed_key_of_an_unknown_format_version_gets_the_version_error() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let name = mailbox_record_name(b"public");
    let mut stored = database.get(&name).unwrap().unwrap().to_vec();
    stored[42] = 2;
    database.put(&name, &stored).unwrap();
    assert_eq!(WrappedMailboxKey::LEN, 61);

    assert_eq!(
        error_of(load(&database, &root_key, &public)),
        StoreError::Protection(LocalProtectionError::FormatVersionUnknown)
    );
}

#[test]
fn a_version_edited_in_the_mailbox_record_finds_no_write_key_and_is_malformed() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let name = mailbox_record_name(b"public");
    let stored = database.get(&name).unwrap().unwrap().to_vec();
    database.put(&name, &flipped(&stored, 41)).unwrap();

    assert_eq!(
        error_of(load(&database, &root_key, &public)),
        StoreError::Mailbox(MailboxError::OwnMailboxMalformed)
    );
}

#[test]
fn a_record_name_that_is_not_canonical_is_refused_in_the_listing() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    create(
        &database,
        &root_key,
        &network(b"public"),
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();

    for bad_name in [
        "mailbox.own.v1.",
        "mailbox.own.v1.ABCD",
        "mailbox.own.v1.abc",
    ] {
        database.put(bad_name, &[1]).unwrap();
        assert_eq!(
            error_of(networks(&database)),
            StoreError::Mailbox(MailboxError::OwnMailboxMalformed),
            "{bad_name}"
        );
        database.delete(bad_name).unwrap();
    }
    assert_eq!(networks(&database).unwrap().len(), 1);
}

/// A write key record whose public half is not canonical (bit 255 of `u` set,
/// the second encoding libsignal alone reads; or another type byte) is refused
/// by its decoder with `OwnMailboxMalformed` and gives no key. The record as
/// stored gives the key.
#[test]
fn a_write_key_record_with_a_non_canonical_public_half_is_malformed_and_gives_no_key() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let id = create(
        &database,
        &root_key,
        &network(b"public"),
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let name = write_key_record_name(id.as_bytes(), 1);
    let stored = database.get(&name).unwrap().unwrap().to_vec();
    // Byte 0 is the format, bytes 1 to 33 the public half: its type byte, then
    // the 32 bytes of `u` in little-endian order, so bit 255 is the top bit of
    // byte 33.
    let mut bit_255_set = stored.clone();
    bit_255_set[33] |= 0x80;
    let mut other_type_byte = stored.clone();
    other_type_byte[1] = 0x06;

    for (bad, case) in [
        (bit_255_set, "bit 255 set"),
        (other_type_byte, "type byte 0x06"),
    ] {
        database.put(&name, &bad).unwrap();
        assert_eq!(
            error_of(load_write_key(&database, &root_key, &id, 1)),
            StoreError::Mailbox(MailboxError::OwnMailboxMalformed),
            "{case}"
        );
    }
    database.put(&name, &stored).unwrap();
    assert!(
        load_write_key(&database, &root_key, &id, 1)
            .unwrap()
            .is_some()
    );
}
