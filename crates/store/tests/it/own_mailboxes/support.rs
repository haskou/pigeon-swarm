// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the own mailbox tests share.

use crate::mailbox_common::{hex, mailbox_key, network, new_database, real_keys, write_key};
use pigeon_crypto::write_grant::GrantNode;
use pigeon_store::own_mailboxes;
use pigeon_store::own_mailboxes::{create, load};

pub(super) fn mailbox_record_name(network_bytes: &[u8]) -> String {
    format!("mailbox.own.v1.{}", hex(network_bytes))
}

pub(super) fn write_key_record_name(mailbox_id: &[u8], version: u64) -> String {
    format!("mailbox.write-key.v1.{}.{version:016x}", hex(mailbox_id))
}

/// The bytes of the peer id of a node; its last bytes are no UTF-8.
pub(super) const NODE: &[u8] = &[
    0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f, 0x9f,
];
pub(super) const OTHER_NODE: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0x01];

/// The address the grants of a version accepted by [`NODE`] name.
pub(super) fn address() -> GrantNode {
    GrantNode::new(b"the address").unwrap()
}

/// The version recorded for the node of `peer_id`.
pub(super) fn version_at(
    database: &pigeon_store::database::Database,
    mailbox: &own_mailboxes::OwnMailbox,
    peer_id: &[u8],
) -> Option<u64> {
    own_mailboxes::registered_version(database, mailbox, peer_id)
        .unwrap()
        .map(|accepted| accepted.version())
}

/// A database with one mailbox in `public` at version 1.
pub(super) struct Fixture {
    pub(super) root_key: pigeon_crypto::local_protection::RootKey,
    pub(super) database: pigeon_store::database::Database,
    pub(super) mailbox: own_mailboxes::OwnMailbox,
    pub(super) _directory: tempfile::TempDir,
}

pub(super) fn fixture() -> Fixture {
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

/// Real keys from the operating system generator, through the test-support
/// constructors (a product key is always hedged under the profile's root key;
/// the in-memory mailbox does not depend on how its keys were
/// made).
pub(super) fn unhedged_keys() -> (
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
pub(super) fn mailbox_records(
    database: &pigeon_store::database::Database,
) -> Vec<(String, Vec<u8>)> {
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
