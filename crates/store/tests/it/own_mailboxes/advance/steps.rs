// SPDX-License-Identifier: AGPL-3.0-only
//! The advance stores the next version and removes the old write key, in a transaction and with a discard.

use crate::mailbox_common::{
    error_of, mailbox_key, network, new_database, real_keys, reopen, write_key,
};
use crate::own_mailboxes::support::write_key_record_name;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes;
use pigeon_store::own_mailboxes::{
    Advance, advance, advance_in, create, discard_superseded_write_key_in, load, load_write_key,
};

/// One advance with its discard in a single transaction, the way PS-558 uses it.
fn advance_and_discard(
    database: &pigeon_store::database::Database,
    root_key: &pigeon_crypto::local_protection::RootKey,
    mailbox: &own_mailboxes::OwnMailbox,
) -> Advance {
    database
        .transaction::<_, StoreError>(|transaction| {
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
