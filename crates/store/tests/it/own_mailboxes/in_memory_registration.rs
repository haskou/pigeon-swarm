// SPDX-License-Identifier: AGPL-3.0-only
//! No registration for a mailbox that was never stored.

use super::support::{NODE, address, fixture, mailbox_records, unhedged_keys, version_at};
use crate::mailbox_common::network;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes;
use pigeon_store::own_mailboxes::{
    mark_registered, move_registered_with, registered_version, stale_registrations,
};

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

    let refused =
        mark_registered(&fixture.database, &in_memory_in_public(), NODE, &address()).unwrap_err();

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxNotStored)
    );
    assert_eq!(
        mailbox_records(&fixture.database),
        before,
        "nothing was written"
    );
    assert_eq!(version_at(&fixture.database, &fixture.mailbox, NODE), None);
}

#[test]
fn registered_version_refuses_an_in_memory_mailbox_even_where_a_record_exists() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();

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
    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();

    let refused = stale_registrations(&fixture.database, &in_memory_in_public()).unwrap_err();

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxNotStored)
    );
}

#[test]
fn move_registered_refuses_an_in_memory_mailbox_and_keeps_the_record() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();
    let before = mailbox_records(&fixture.database);
    let in_memory = in_memory_in_public();

    let refused = move_registered_with(&fixture.database, &in_memory, NODE, &address(), |_| Ok(()));

    assert_eq!(
        refused,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxNotStored))
    );
    assert_eq!(mailbox_records(&fixture.database), before);
}
