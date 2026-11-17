// SPDX-License-Identifier: AGPL-3.0-only
//! PS-501: the mailbox keys of a device in the sealed store. A real `SQLCipher`
//! database, the real root key and real key generation; nothing is a double.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::clock::Clock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{MailboxVault, mailbox_vault::FIRST_REGISTRATION_VERSION};
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes,
};

use crate::support;
use support::{TestProfile, root_key};

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

const NODE: &str =
    "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

#[test]
fn a_device_with_no_mailbox_in_a_network_loads_none() {
    let profile = TestProfile::new();

    assert!(profile.vault().load(&network(b"public")).unwrap().is_none());
}

#[test]
fn a_new_mailbox_starts_at_the_first_registration_version_with_its_two_keys() {
    let profile = TestProfile::new();
    let vault = profile.vault();

    let mailbox = vault.create(&network(b"public"), &TestClock).unwrap();

    assert_eq!(mailbox.registration_version(), FIRST_REGISTRATION_VERSION);
    assert_ne!(
        mailbox.mailbox_key().public_key().unwrap().serialize(),
        mailbox.write_key().public_key().unwrap().serialize(),
        "the mailbox key and the write key are two keys"
    );
}

#[test]
fn the_mailbox_key_is_not_the_device_authentication_key() {
    let profile = TestProfile::new();
    let device_key = profile
        .device_state()
        .auth_key()
        .public_key()
        .unwrap()
        .serialize();

    let mailbox = profile
        .vault()
        .create(&network(b"public"), &TestClock)
        .unwrap();

    assert_ne!(mailbox.mailbox_public_key().serialize(), device_key);
    assert_ne!(
        mailbox.write_key().public_key().unwrap().serialize(),
        device_key
    );
}

#[test]
fn the_mailbox_survives_a_restart_with_the_same_keys() {
    let profile = TestProfile::new();
    let created = profile
        .vault()
        .create(&network(b"public"), &TestClock)
        .unwrap();

    let reopened = profile.vault().load(&network(b"public")).unwrap().unwrap();

    assert_eq!(reopened.mailbox_id(), created.mailbox_id());
    assert_eq!(
        reopened.write_key().public_key().unwrap().serialize(),
        created.write_key().public_key().unwrap().serialize()
    );
}

#[test]
fn creating_twice_for_one_network_returns_the_mailbox_that_exists() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let first = vault.create(&network(b"public"), &TestClock).unwrap();

    let second = vault.create(&network(b"public"), &TestClock).unwrap();

    assert_eq!(second.mailbox_id(), first.mailbox_id());
}

#[test]
fn two_devices_make_two_unrelated_mailboxes() {
    let (first, second) = (TestProfile::new(), TestProfile::new());

    let a = first
        .vault()
        .create(&network(b"public"), &TestClock)
        .unwrap();
    let b = second
        .vault()
        .create(&network(b"public"), &TestClock)
        .unwrap();

    assert_ne!(a.mailbox_id(), b.mailbox_id());
}

#[test]
fn a_rotation_moves_one_version_up_with_a_new_write_key_and_keeps_the_mailbox_key() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let before = vault.create(&network(b"public"), &TestClock).unwrap();

    let after = vault.rotate(&before, &TestClock).unwrap();

    assert_eq!(
        after.registration_version(),
        before.registration_version() + 1
    );
    assert_eq!(after.mailbox_id(), before.mailbox_id());
    assert_ne!(
        after.write_key().public_key().unwrap().serialize(),
        before.write_key().public_key().unwrap().serialize()
    );
}

#[test]
fn a_rotation_drops_the_superseded_write_key_from_the_store() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let before = vault.create(&network(b"public"), &TestClock).unwrap();
    let id = before.mailbox_id();

    let after = vault.rotate(&before, &TestClock).unwrap();

    let database = profile.open_database();
    let first = own_mailboxes::load_write_key(&database, root_key(), &id, 1).unwrap();
    let second = own_mailboxes::load_write_key(&database, root_key(), &id, 2).unwrap();
    assert!(first.is_none(), "the write key of version 1 is gone");
    assert_eq!(
        second.unwrap().public_key().unwrap().serialize(),
        after.write_key().public_key().unwrap().serialize()
    );
}

#[test]
fn a_rotation_of_a_mailbox_that_was_read_before_another_rotation_is_refused() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let stale = vault.create(&network(b"public"), &TestClock).unwrap();
    vault.rotate(&stale, &TestClock).unwrap();

    let result = vault.rotate(&stale, &TestClock);

    assert!(matches!(
        result,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    ));
}

#[test]
fn nothing_is_recorded_as_registered_before_a_node_accepted_it() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let mailbox = vault.create(&network(b"public"), &TestClock).unwrap();

    assert_eq!(vault.registered_version(&mailbox, NODE).unwrap(), None);
}

#[test]
fn an_accepted_registration_is_recorded_for_that_node_only() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let mailbox = vault.create(&network(b"public"), &TestClock).unwrap();

    vault.mark_registered(&mailbox, NODE).unwrap();

    assert_eq!(vault.registered_version(&mailbox, NODE).unwrap(), Some(1));
    assert_eq!(
        vault
            .registered_version(&mailbox, "/ip4/10.0.0.1/tcp/1")
            .unwrap(),
        None
    );
}

#[test]
fn a_rotation_removes_the_record_of_the_older_version_so_the_new_one_is_registered_again() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let mailbox = vault.create(&network(b"public"), &TestClock).unwrap();
    vault.mark_registered(&mailbox, NODE).unwrap();

    let rotated = vault.rotate(&mailbox, &TestClock).unwrap();

    assert_eq!(
        vault.registered_version(&rotated, NODE).unwrap(),
        None,
        "the new version is not recorded until a node accepts it"
    );
    vault.mark_registered(&rotated, NODE).unwrap();
    assert_eq!(vault.registered_version(&rotated, NODE).unwrap(), Some(2));
}

#[test]
fn a_record_of_another_network_is_not_read_for_this_one() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let public = vault.create(&network(b"public"), &TestClock).unwrap();
    let private = vault.create(&network(b"private"), &TestClock).unwrap();

    vault.mark_registered(&public, NODE).unwrap();

    assert_eq!(vault.registered_version(&private, NODE).unwrap(), None);
}

/// The name the vault records an accepted registration under, spelled out here
/// so a test can plant a record the vault itself never writes.
fn registered_record_name(network: &[u8], node_address: &str) -> String {
    use std::fmt::Write as _;
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    };
    format!(
        "mailbox.registered.v1.{}.{}",
        hex(network),
        hex(node_address.as_bytes())
    )
}

#[test]
fn a_record_that_names_another_mailbox_is_refused() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let mailbox = vault.create(&network(b"public"), &TestClock).unwrap();
    let mut planted = vec![1, 0xAA];
    planted.extend_from_slice(&[0xAA; 31]);
    planted.extend_from_slice(&1_u64.to_be_bytes());
    profile
        .open_database()
        .put(&registered_record_name(b"public", NODE), &planted)
        .unwrap();

    assert!(matches!(
        vault.registered_version(&mailbox, NODE),
        Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
    ));
}

#[test]
fn a_record_of_the_wrong_length_is_refused() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let mailbox = vault.create(&network(b"public"), &TestClock).unwrap();
    profile
        .open_database()
        .put(&registered_record_name(b"public", NODE), &[1, 2, 3])
        .unwrap();

    assert!(matches!(
        vault.registered_version(&mailbox, NODE),
        Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
    ));
}

#[test]
fn a_record_written_by_the_vault_has_the_documented_name() {
    let profile = TestProfile::new();
    let vault = profile.vault();
    let mailbox = vault.create(&network(b"public"), &TestClock).unwrap();

    vault.mark_registered(&mailbox, NODE).unwrap();

    let stored = profile
        .open_database()
        .get(&registered_record_name(b"public", NODE))
        .unwrap()
        .expect("the record is under its documented name");
    assert_eq!(stored.len(), 41);
    assert_eq!(stored[0], 1, "format byte");
    assert_eq!(&stored[1..33], mailbox.mailbox_id().as_bytes());
    assert_eq!(&stored[33..], &1_u64.to_be_bytes());
}
