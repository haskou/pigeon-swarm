// SPDX-License-Identifier: AGPL-3.0-only
//! An advance from a stale read, next to a stray record or over a changed record is refused and changes nothing.

use crate::mailbox_common::{error_of, mailbox_key, network, new_database, real_keys, write_key};
use crate::own_mailboxes::support::{mailbox_record_name, write_key_record_name};
use pigeon_crypto::mothers::flipped_byte;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes::{advance, create, load, load_write_key};

#[test]
fn a_stale_advance_is_refused_as_changed_and_leaves_version_1_key_1_and_no_key_2() {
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
    let stale = load(&database, &root_key, &public).unwrap().unwrap();
    let name = mailbox_record_name(b"public");
    let first_key_record = database
        .get(&write_key_record_name(id.as_bytes(), 1))
        .unwrap()
        .unwrap();
    // Another writer moved the mailbox record after the read, at the same version.
    let stored = database.get(&name).unwrap().unwrap().to_vec();
    let moved = flipped_byte(&stored, stored.len() - 1);
    database.put(&name, &moved).unwrap();

    let refused = error_of(advance(&database, &root_key, &stale, &write_key(&root_key)));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxChanged)
    );
    assert_eq!(database.get(&name).unwrap().unwrap().to_vec(), moved);
    assert_eq!(
        database
            .get(&write_key_record_name(id.as_bytes(), 1))
            .unwrap()
            .unwrap(),
        first_key_record
    );
    assert!(
        database
            .get(&write_key_record_name(id.as_bytes(), 2))
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_advance_next_to_a_stray_record_of_the_next_version_is_refused_and_changes_nothing() {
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
    let read = load(&database, &root_key, &public).unwrap().unwrap();
    let first_record = database
        .get(&write_key_record_name(id.as_bytes(), 1))
        .unwrap()
        .unwrap();
    database
        .put(&write_key_record_name(id.as_bytes(), 2), &first_record)
        .unwrap();

    let refused = error_of(advance(&database, &root_key, &read, &write_key(&root_key)));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxAlreadyExists)
    );
    let after = load(&database, &root_key, &public).unwrap().unwrap();
    assert_eq!(after.registration_version(), 1);
    assert_eq!(
        database
            .get(&write_key_record_name(id.as_bytes(), 2))
            .unwrap()
            .unwrap(),
        first_record
    );
}

#[test]
fn an_advance_over_a_mailbox_record_that_changed_is_refused_and_leaves_no_new_key() {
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
    let read = load(&database, &root_key, &public).unwrap().unwrap();
    database.delete(&mailbox_record_name(b"public")).unwrap();

    let refused = error_of(advance(&database, &root_key, &read, &write_key(&root_key)));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxChanged)
    );
    assert!(
        load_write_key(&database, &root_key, &id, 2)
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_advance_to_the_write_key_the_mailbox_already_has_is_refused() {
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
    let read = load(&database, &root_key, &public).unwrap().unwrap();
    let same_key = load_write_key(&database, &root_key, &id, 1)
        .unwrap()
        .unwrap();

    let refused = error_of(advance(&database, &root_key, &read, &same_key));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxWriteKeyNotNew)
    );
}

#[test]
fn the_highest_version_cannot_be_advanced() {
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
        u64::MAX,
    )
    .unwrap();
    let read = load(&database, &root_key, &public).unwrap().unwrap();

    let refused = error_of(advance(&database, &root_key, &read, &write_key(&root_key)));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxVersionExhausted)
    );
}
