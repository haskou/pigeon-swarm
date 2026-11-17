// SPDX-License-Identifier: AGPL-3.0-only
//! The own mailboxes in the `SQLCipher` database (PS-500, ADR 0021 sections
//! 2.1, 2.2 and 2.6): created once per network, loaded back after a restart
//! with working keys, advanced by a compare-and-swap together with the removal
//! of the superseded write key, and every tampered record refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::mailbox_common;

use mailbox_common::{
    error_of, file_contains, flipped, hex, mailbox_key, network, new_database, other_root_key,
    real_keys, reopen, write_key,
};
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::mailbox_key_wrap::WrappedMailboxKey;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes::{
    self, Advance, advance, advance_in, create, discard_stale_registrations_in,
    discard_superseded_write_key_in, load, load_write_key, mark_registered, networks,
    registered_version, stale_registrations,
};

fn mailbox_record_name(network_bytes: &[u8]) -> String {
    format!("mailbox.own.v1.{}", hex(network_bytes))
}

fn write_key_record_name(mailbox_id: &[u8], version: u64) -> String {
    format!("mailbox.write-key.v1.{}.{version:016x}", hex(mailbox_id))
}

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

/// One advance with its discard in a single transaction, the way PS-558 uses it.
fn advance_and_discard(
    database: &pigeon_store::database::Database,
    root_key: &pigeon_crypto::local_protection::RootKey,
    mailbox: &own_mailboxes::OwnMailbox,
) -> Advance {
    database
        .transaction(|transaction| {
            let step = advance_in(transaction, root_key, mailbox, &write_key(root_key))?;
            assert!(discard_superseded_write_key_in(transaction, &step)?);
            Ok(step)
        })
        .unwrap()
}

#[test]
fn an_advance_stores_the_next_version_and_removes_the_old_key() {
    let (root_key, database_key, wrapped) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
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
    let before = load(&database, &root_key, &public).unwrap().unwrap();
    let rotated = write_key(&root_key);

    let step = advance(&database, &root_key, &before, &rotated).unwrap();
    drop(database);

    assert_eq!((step.previous_version(), step.version()), (1, 2));
    let database = reopen(&path, &root_key, &wrapped);
    let after = load(&database, &root_key, &public).unwrap().unwrap();
    assert_eq!(after.registration_version(), 2);
    assert_eq!(after.mailbox_id(), id);
    assert_eq!(
        after.write_key().public_key().unwrap(),
        rotated.public_key().unwrap()
    );
    assert!(
        database
            .get(&write_key_record_name(id.as_bytes(), 1))
            .unwrap()
            .is_none()
    );
    assert!(
        load_write_key(&database, &root_key, &id, 1)
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_advance_inside_a_transaction_keeps_the_old_key_until_the_discard_is_called() {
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
    let before = load(&database, &root_key, &public).unwrap().unwrap();

    database
        .transaction(|transaction| {
            advance_in(transaction, &root_key, &before, &write_key(&root_key)).map(|_| ())
        })
        .unwrap();

    assert!(
        load_write_key(&database, &root_key, &id, 1)
            .unwrap()
            .is_some()
    );
}

#[test]
fn an_advance_with_a_discard_leaves_only_the_new_key_and_it_survives_a_restart() {
    let (root_key, database_key, wrapped) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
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
    let before = load(&database, &root_key, &public).unwrap().unwrap();

    advance_and_discard(&database, &root_key, &before);
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    assert!(
        database
            .get(&write_key_record_name(id.as_bytes(), 1))
            .unwrap()
            .is_none()
    );
    assert!(
        load_write_key(&database, &root_key, &id, 1)
            .unwrap()
            .is_none()
    );
    let after = load(&database, &root_key, &public).unwrap().unwrap();
    assert_eq!(after.registration_version(), 2);
}

#[test]
fn a_failure_after_the_advance_rolls_back_the_new_key_the_version_and_the_discard() {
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
    let before = load(&database, &root_key, &public).unwrap().unwrap();

    let result: Result<(), StoreError> = database.transaction(|transaction| {
        let step = advance_in(transaction, &root_key, &before, &write_key(&root_key))?;
        discard_superseded_write_key_in(transaction, &step)?;
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    });

    assert_eq!(
        result,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    );
    assert_eq!(
        load(&database, &root_key, &public)
            .unwrap()
            .unwrap()
            .registration_version(),
        1
    );
    assert!(
        load_write_key(&database, &root_key, &id, 1)
            .unwrap()
            .is_some()
    );
    assert!(
        load_write_key(&database, &root_key, &id, 2)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_discard_with_a_step_that_was_rolled_back_removes_nothing() {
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
    let before = load(&database, &root_key, &public).unwrap().unwrap();
    let mut stale_step = None;
    let _: Result<(), StoreError> = database.transaction(|transaction| {
        stale_step = Some(advance_in(
            transaction,
            &root_key,
            &before,
            &write_key(&root_key),
        )?);
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    });

    let removed = database
        .transaction(|transaction| {
            discard_superseded_write_key_in(transaction, &stale_step.unwrap())
        })
        .unwrap();

    assert!(
        !removed,
        "the successor is not stored, so the old key stays"
    );
    assert!(
        load_write_key(&database, &root_key, &id, 1)
            .unwrap()
            .is_some()
    );
}

#[test]
fn an_advance_from_a_stale_read_is_refused_and_changes_nothing() {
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
    let winner = write_key(&root_key);
    advance(&database, &root_key, &stale, &winner).unwrap();

    let refused = error_of(advance(&database, &root_key, &stale, &write_key(&root_key)));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxChanged)
    );
    let after = load(&database, &root_key, &public).unwrap().unwrap();
    assert_eq!(after.registration_version(), 2);
    assert_eq!(
        after.write_key().public_key().unwrap(),
        winner.public_key().unwrap()
    );
    assert!(
        load_write_key(&database, &root_key, &id, 3)
            .unwrap()
            .is_none()
    );
}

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
    let moved = flipped(&stored, stored.len() - 1);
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

// ---- the registered-version record (PS-569) ----

const NODE: &str =
    "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
const OTHER_NODE: &str = "/ip4/10.0.0.1/tcp/1";

fn registered_record_name(network_bytes: &[u8], node_address: &str) -> String {
    format!(
        "mailbox.registered.v1.{}.{}",
        hex(network_bytes),
        hex(node_address.as_bytes())
    )
}

/// A database with one mailbox in `public` at version 1.
struct Fixture {
    root_key: pigeon_crypto::local_protection::RootKey,
    database: pigeon_store::database::Database,
    mailbox: own_mailboxes::OwnMailbox,
    _directory: tempfile::TempDir,
}

fn fixture() -> Fixture {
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
    let mailbox = load(&database, &root_key, &public).unwrap().unwrap();
    Fixture {
        root_key,
        database,
        mailbox,
        _directory: directory,
    }
}

#[test]
fn nothing_is_registered_before_a_node_accepted_a_version() {
    let fixture = fixture();

    assert_eq!(
        registered_version(&fixture.database, &fixture.mailbox, NODE).unwrap(),
        None
    );
}

#[test]
fn the_registered_record_follows_the_documented_layout() {
    let fixture = fixture();

    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();

    let stored = fixture
        .database
        .get(&registered_record_name(b"public", NODE))
        .unwrap()
        .expect("the record is under its documented name");
    assert_eq!(stored.len(), 41);
    assert_eq!(stored[0], 1, "format byte");
    assert_eq!(&stored[1..33], fixture.mailbox.mailbox_id().as_bytes());
    assert_eq!(&stored[33..], &1_u64.to_be_bytes());
}

#[test]
fn an_accepted_version_is_recorded_for_that_node_and_network_only() {
    let fixture = fixture();
    let private = network(b"private");
    create(
        &fixture.database,
        &fixture.root_key,
        &private,
        &mailbox_key(&fixture.root_key),
        &write_key(&fixture.root_key),
        1,
    )
    .unwrap();
    let private_mailbox = load(&fixture.database, &fixture.root_key, &private)
        .unwrap()
        .unwrap();

    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();

    assert_eq!(
        registered_version(&fixture.database, &fixture.mailbox, NODE).unwrap(),
        Some(1)
    );
    assert_eq!(
        registered_version(&fixture.database, &fixture.mailbox, OTHER_NODE).unwrap(),
        None
    );
    assert_eq!(
        registered_version(&fixture.database, &private_mailbox, NODE).unwrap(),
        None
    );
}

#[test]
fn a_restart_finds_the_version_recorded_so_a_start_does_not_register_again() {
    let (root_key, database_key, wrapped) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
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
    let mailbox = load(&database, &root_key, &public).unwrap().unwrap();
    mark_registered(&database, &mailbox, NODE).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let reloaded = load(&database, &root_key, &public).unwrap().unwrap();

    assert_eq!(
        registered_version(&database, &reloaded, NODE).unwrap(),
        Some(reloaded.registration_version()),
        "the recorded version is the current one, so the start sends nothing"
    );
}

#[test]
fn a_registered_record_that_is_not_canonical_is_refused_whole() {
    let fixture = fixture();
    let name = registered_record_name(b"public", NODE);
    let valid = {
        mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
        fixture.database.get(&name).unwrap().unwrap().to_vec()
    };
    let mut other_mailbox = valid.clone();
    other_mailbox[1] ^= 0x01;
    let mut long = valid.clone();
    long.push(0);
    let cases: [(&str, Vec<u8>); 6] = [
        ("empty", Vec::new()),
        ("short", valid[..40].to_vec()),
        ("long", long),
        ("unknown format byte", flipped(&valid, 0)),
        ("another mailbox", other_mailbox),
        ("old layout without a format byte", valid[1..].to_vec()),
    ];

    for (label, value) in cases {
        fixture.database.put(&name, &value).unwrap();
        assert_eq!(
            registered_version(&fixture.database, &fixture.mailbox, NODE),
            Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed)),
            "{label}"
        );
    }
}

#[test]
fn an_advance_removes_the_registered_records_of_its_network_and_no_other() {
    let fixture = fixture();
    let private = network(b"private");
    create(
        &fixture.database,
        &fixture.root_key,
        &private,
        &mailbox_key(&fixture.root_key),
        &write_key(&fixture.root_key),
        1,
    )
    .unwrap();
    let private_mailbox = load(&fixture.database, &fixture.root_key, &private)
        .unwrap()
        .unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, OTHER_NODE).unwrap();
    mark_registered(&fixture.database, &private_mailbox, NODE).unwrap();

    advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();

    let rotated = load(&fixture.database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(rotated.registration_version(), 2);
    assert_eq!(
        registered_version(&fixture.database, &rotated, NODE).unwrap(),
        None
    );
    assert_eq!(
        registered_version(&fixture.database, &rotated, OTHER_NODE).unwrap(),
        None
    );
    assert_eq!(
        registered_version(&fixture.database, &private_mailbox, NODE).unwrap(),
        Some(1),
        "the other network keeps its record"
    );
}

#[test]
fn the_version_recorded_after_an_advance_is_the_new_one() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
    advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();
    let rotated = load(&fixture.database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();

    mark_registered(&fixture.database, &rotated, NODE).unwrap();

    assert_eq!(
        registered_version(&fixture.database, &rotated, NODE).unwrap(),
        Some(2)
    );
}

#[test]
fn a_failure_after_the_advance_keeps_the_registered_records_and_the_old_version() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, OTHER_NODE).unwrap();
    let stale = stale_registrations(&fixture.database, &fixture.mailbox).unwrap();
    assert_eq!(stale.len(), 2);

    let result: Result<(), StoreError> = fixture.database.transaction(|transaction| {
        let step = advance_in(
            transaction,
            &fixture.root_key,
            &fixture.mailbox,
            &write_key(&fixture.root_key),
        )?;
        discard_superseded_write_key_in(transaction, &step)?;
        assert_eq!(discard_stale_registrations_in(transaction, &stale)?, 2);
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    });

    assert_eq!(
        result,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    );
    let unchanged = load(&fixture.database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.registration_version(), 1);
    for node in [NODE, OTHER_NODE] {
        assert_eq!(
            registered_version(&fixture.database, &unchanged, node).unwrap(),
            Some(1),
            "{node}"
        );
    }
}

#[test]
fn an_advance_from_a_stale_read_removes_no_registered_record() {
    let fixture = fixture();
    advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();
    let current = load(&fixture.database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();
    mark_registered(&fixture.database, &current, NODE).unwrap();

    let refused = error_of(advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    ));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxChanged)
    );
    assert_eq!(
        registered_version(&fixture.database, &current, NODE).unwrap(),
        Some(2)
    );
}

#[test]
fn a_registered_record_whose_node_part_is_not_canonical_hex_is_refused_in_the_advance() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
    let bad_names = [
        format!("mailbox.registered.v1.{}.ABC", hex(b"public")),
        format!("mailbox.registered.v1.{}.0", hex(b"public")),
        format!("mailbox.registered.v1.{}.ff", hex(b"public")),
    ];

    for bad_name in bad_names {
        fixture.database.put(&bad_name, &[1]).unwrap();
        assert_eq!(
            error_of(advance(
                &fixture.database,
                &fixture.root_key,
                &fixture.mailbox,
                &write_key(&fixture.root_key),
            )),
            StoreError::Mailbox(MailboxError::OwnMailboxMalformed),
            "{bad_name}"
        );
        fixture.database.delete(&bad_name).unwrap();
    }
    assert_eq!(
        load(&fixture.database, &fixture.root_key, &network(b"public"))
            .unwrap()
            .unwrap()
            .registration_version(),
        1,
        "nothing was advanced"
    );
}

// --- A mailbox held in memory only (PS-719) ---

/// Real keys from the operating system generator, through the test-support
/// constructors (a product key is always hedged under the profile's root key,
/// card PS-741; the in-memory mailbox does not depend on how its keys were
/// made).
fn unhedged_keys() -> (
    pigeon_crypto::mailbox_key::MailboxKey,
    pigeon_crypto::mailbox_write_key::MailboxWriteKey,
) {
    (
        pigeon_crypto::mailbox_key::MailboxKey::generate_for_tests().unwrap(),
        pigeon_crypto::mailbox_write_key::MailboxWriteKey::generate_for_tests().unwrap(),
    )
}

/// Every record of the database whose name starts with `mailbox.`, name and
/// value, in name order.
fn mailbox_records(database: &pigeon_store::database::Database) -> Vec<(String, Vec<u8>)> {
    database
        .names_with_prefix("mailbox.")
        .unwrap()
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

/// Probe by method resolution: the inherent constant exists only for a type
/// that implements the trait, so a type without it reads `false`.
macro_rules! implements {
    ($type:ty, $bound:path) => {{
        struct Probe<T>(std::marker::PhantomData<T>);
        #[allow(
            dead_code,
            reason = "used only where the type does not implement the trait"
        )]
        trait Otherwise {
            const YES: bool = false;
        }
        impl<T> Otherwise for Probe<T> {}
        #[allow(
            dead_code,
            reason = "read only where the type implements the trait; the other expansions use the fallback"
        )]
        impl<T: $bound> Probe<T> {
            const YES: bool = true;
        }
        <Probe<$type>>::YES
    }};
}

#[test]
fn an_in_memory_mailbox_holds_the_given_keys_network_and_version() {
    let (mailbox_key, write_key) = unhedged_keys();
    let mailbox_public = mailbox_key.public_key().unwrap();
    let write_public = write_key.public_key().unwrap();

    let mailbox =
        own_mailboxes::OwnMailbox::in_memory(network(b"public"), mailbox_key, write_key, 7)
            .unwrap();

    assert_eq!(mailbox.network(), &network(b"public"));
    assert_eq!(mailbox.registration_version(), 7);
    assert_eq!(mailbox.mailbox_public_key(), &mailbox_public);
    assert_eq!(mailbox.mailbox_key().public_key().unwrap(), mailbox_public);
    assert_eq!(mailbox.write_key().public_key().unwrap(), write_public);
    assert_eq!(mailbox.mailbox_id(), mailbox_public.mailbox_id());
}

#[test]
fn an_in_memory_mailbox_keeps_its_public_halves_in_canonical_form() {
    let (mailbox_key, write_key) = unhedged_keys();
    let mailbox =
        own_mailboxes::OwnMailbox::in_memory(network(b"public"), mailbox_key, write_key, 1)
            .unwrap();

    // The parsers `load` applies to a stored record accept the halves byte for
    // byte: 33 bytes, type byte 0x05, canonical encoding.
    let mailbox_bytes = mailbox.mailbox_public_key().serialize();
    let write_bytes = mailbox.write_key().public_key().unwrap().serialize();
    assert_eq!(mailbox_bytes.len(), 33);
    assert_eq!(mailbox_bytes[0], 0x05);
    assert_eq!(
        &pigeon_crypto::mailbox_key::MailboxPublicKey::from_serialized(&mailbox_bytes).unwrap(),
        mailbox.mailbox_public_key()
    );
    assert_eq!(
        pigeon_crypto::mailbox_write_key::MailboxWritePublicKey::from_serialized(&write_bytes)
            .unwrap()
            .serialize(),
        write_bytes
    );
}

#[test]
fn an_in_memory_mailbox_cannot_be_copied_or_printed() {
    assert!(!implements!(own_mailboxes::OwnMailbox, Clone));
    assert!(!implements!(own_mailboxes::OwnMailbox, std::fmt::Debug));
    assert!(!implements!(own_mailboxes::OwnMailbox, std::fmt::Display));
    // The negative control of the probe: a type that has the traits reads true.
    assert!(implements!(own_mailboxes::Advance, Clone));
    assert!(implements!(own_mailboxes::Advance, std::fmt::Debug));
}

#[test]
fn advance_in_refuses_an_in_memory_mailbox_and_writes_nothing_over_a_stored_one() {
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
    let before = mailbox_records(&database);
    let (mailbox_key, write_key_in_memory) = unhedged_keys();
    let in_memory =
        own_mailboxes::OwnMailbox::in_memory(public.clone(), mailbox_key, write_key_in_memory, 1)
            .unwrap();

    let refused = error_of(database.transaction(|transaction| {
        advance_in(transaction, &root_key, &in_memory, &write_key(&root_key))
    }));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxNotStored)
    );
    assert_eq!(mailbox_records(&database), before, "nothing was written");
    assert_eq!(
        load(&database, &root_key, &public)
            .unwrap()
            .unwrap()
            .registration_version(),
        1
    );
}

#[test]
fn advance_refuses_an_in_memory_mailbox_and_leaves_an_empty_database_empty() {
    let (root_key, database_key, _) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (mailbox_key, write_key_in_memory) = unhedged_keys();
    let in_memory = own_mailboxes::OwnMailbox::in_memory(
        network(b"public"),
        mailbox_key,
        write_key_in_memory,
        1,
    )
    .unwrap();

    let refused = error_of(advance(
        &database,
        &root_key,
        &in_memory,
        &write_key(&root_key),
    ));

    // `advance` reads the registered records of the network first, and that read
    // refuses a mailbox that was never stored (PS-734).
    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxNotStored)
    );
    assert!(mailbox_records(&database).is_empty(), "nothing was written");
}

// --- No registration for a mailbox that was never stored (PS-734) ---

/// A mailbox held in memory in the network of the fixture's stored mailbox.
fn in_memory_in_public() -> own_mailboxes::OwnMailbox {
    let (mailbox_key, write_key_in_memory) = unhedged_keys();
    own_mailboxes::OwnMailbox::in_memory(network(b"public"), mailbox_key, write_key_in_memory, 1)
        .unwrap()
}

#[test]
fn mark_registered_refuses_an_in_memory_mailbox_and_writes_no_registered_record() {
    let fixture = fixture();
    let before = mailbox_records(&fixture.database);

    let refused = mark_registered(&fixture.database, &in_memory_in_public(), NODE).unwrap_err();

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxNotStored)
    );
    assert_eq!(
        mailbox_records(&fixture.database),
        before,
        "nothing was written"
    );
    assert_eq!(
        registered_version(&fixture.database, &fixture.mailbox, NODE).unwrap(),
        None
    );
}

#[test]
fn registered_version_refuses_an_in_memory_mailbox_even_where_a_record_exists() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();

    let refused = registered_version(&fixture.database, &in_memory_in_public(), NODE).unwrap_err();

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxNotStored)
    );
}

#[test]
fn registered_version_refuses_an_in_memory_mailbox_where_no_record_exists() {
    let fixture = fixture();

    let refused = registered_version(&fixture.database, &in_memory_in_public(), NODE).unwrap_err();

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxNotStored)
    );
}

#[test]
fn stale_registrations_refuses_an_in_memory_mailbox_of_a_network_with_records() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();

    let refused = stale_registrations(&fixture.database, &in_memory_in_public()).unwrap_err();

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxNotStored)
    );
}
