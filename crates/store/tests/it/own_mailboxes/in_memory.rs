// SPDX-License-Identifier: AGPL-3.0-only
//! A mailbox held in memory only (PS-719).

use super::support::{mailbox_records, unhedged_keys};
use crate::mailbox_common::{error_of, mailbox_key, network, new_database, real_keys, write_key};
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes;
use pigeon_store::own_mailboxes::{advance, advance_in, create, load};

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
