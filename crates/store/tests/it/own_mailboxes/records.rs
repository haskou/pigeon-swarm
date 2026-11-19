// SPDX-License-Identifier: AGPL-3.0-only
//! Creating an own mailbox, loading it back after a restart and the documented layout of its records.

use super::support::{mailbox_record_name, write_key_record_name};
use crate::mailbox_common::{
    error_of, file_contains, mailbox_key, network, new_database, real_keys, reopen, write_key,
};
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes::{create, load, load_write_key, networks};

#[test]
fn a_device_without_a_mailbox_in_the_network_loads_none() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);

    assert!(
        load(&database, &root_key, &network(b"public"))
            .unwrap()
            .is_none()
    );
    assert_eq!(networks(&database).unwrap().len(), 0);
}

#[test]
fn a_created_mailbox_loads_back_after_a_restart_with_working_keys() {
    let (root_key, database_key, wrapped) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let (mailbox_key, write_key) = (mailbox_key(&root_key), write_key(&root_key));
    let public = network(b"public");
    let mailbox_id = create(&database, &root_key, &public, &mailbox_key, &write_key, 1).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let loaded = load(&database, &root_key, &public).unwrap().unwrap();

    assert_eq!(loaded.mailbox_id(), mailbox_id);
    assert_eq!(loaded.network(), &public);
    assert_eq!(loaded.registration_version(), 1);
    assert_eq!(
        loaded.mailbox_public_key(),
        &mailbox_key.public_key().unwrap()
    );
    assert_eq!(
        loaded.mailbox_key().public_key().unwrap(),
        mailbox_key.public_key().unwrap()
    );
    assert_eq!(
        loaded.write_key().public_key().unwrap(),
        write_key.public_key().unwrap()
    );
    assert_eq!(mailbox_id, mailbox_key.public_key().unwrap().mailbox_id());
}

#[test]
fn the_records_follow_the_documented_layout() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (mailbox_key, write_key) = (mailbox_key(&root_key), write_key(&root_key));
    let mailbox_id = create(
        &database,
        &root_key,
        &network(b"public"),
        &mailbox_key,
        &write_key,
        7,
    )
    .unwrap();

    let mailbox = database
        .get(&mailbox_record_name(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(mailbox.len(), 103);
    assert_eq!(mailbox[0], 1);
    assert_eq!(
        &mailbox[1..34],
        &mailbox_key.public_key().unwrap().serialize()
    );
    assert_eq!(&mailbox[34..42], &7_u64.to_be_bytes());
    assert_eq!(
        mailbox[42], 1,
        "the sealed key starts with its format version"
    );
    let write = database
        .get(&write_key_record_name(mailbox_id.as_bytes(), 7))
        .unwrap()
        .unwrap();
    assert_eq!(write.len(), 95);
    assert_eq!(write[0], 1);
    assert_eq!(&write[1..34], &write_key.public_key().unwrap().serialize());
}

#[test]
fn the_database_file_holds_no_record_in_the_clear() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    create(
        &database,
        &root_key,
        &network(b"public"),
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let mailbox = database
        .get(&mailbox_record_name(b"public"))
        .unwrap()
        .unwrap();
    drop(database);

    assert!(
        !file_contains(&path, &mailbox[42..]),
        "sealed MK in the file"
    );
    assert!(
        !file_contains(&path, &mailbox[1..34]),
        "MK_public in the file"
    );
    assert!(
        !file_contains(&path, b"mailbox.own.v1."),
        "record name in the file"
    );
}

#[test]
fn two_networks_hold_two_independent_mailboxes() {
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
        4,
    )
    .unwrap();

    assert_ne!(first, second);
    assert_eq!(
        networks(&database).unwrap(),
        vec![private.clone(), public.clone()]
    );
    assert_eq!(
        load(&database, &root_key, &public)
            .unwrap()
            .unwrap()
            .mailbox_id(),
        first
    );
    let loaded = load(&database, &root_key, &private).unwrap().unwrap();
    assert_eq!(
        (loaded.mailbox_id(), loaded.registration_version()),
        (second, 4)
    );
}

#[test]
fn a_second_mailbox_in_the_same_network_is_refused_and_leaves_no_record_behind() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    let first = create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let intruder = mailbox_key(&root_key);
    let intruder_id = intruder.public_key().unwrap().mailbox_id();

    let refused = error_of(create(
        &database,
        &root_key,
        &public,
        &intruder,
        &write_key(&root_key),
        1,
    ));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxAlreadyExists)
    );
    assert_eq!(
        load(&database, &root_key, &public)
            .unwrap()
            .unwrap()
            .mailbox_id(),
        first
    );
    assert!(
        load_write_key(&database, &root_key, &intruder_id, 1)
            .unwrap()
            .is_none()
    );
}
