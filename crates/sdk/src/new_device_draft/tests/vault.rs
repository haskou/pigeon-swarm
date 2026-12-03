// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox keys of a draft behave like the sealed store's vault
//! ([`crate::mailbox_vault::MailboxVault`]), with real keys.

use crate::identifiers::NetworkId as SdkNetworkId;
use pigeon_platform::clock::SystemClock;
use pigeon_store::error::{MailboxError, StoreError};

use super::drafted;
use crate::mailbox_vault::{FIRST_REGISTRATION_VERSION, MailboxVault};
use crate::test_network::network;

const NODE: &str = "node-a";

#[test]
fn a_draft_has_no_mailbox_until_one_is_created() {
    let drafted = drafted();

    let loaded = drafted
        .draft
        .mailboxes()
        .vault()
        .load(&SdkNetworkId::from_proto(network(b"public")))
        .unwrap();

    assert!(loaded.is_none());
}

#[test]
fn a_created_mailbox_starts_at_the_first_registration_version() {
    let drafted = drafted();

    let mailbox = drafted
        .draft
        .mailboxes()
        .vault()
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    assert_eq!(mailbox.registration_version(), FIRST_REGISTRATION_VERSION);
    assert_eq!(mailbox.network(), &network(b"public"));
}

#[test]
fn a_created_mailbox_is_loaded_again_with_the_same_keys() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let created = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    let loaded = vault
        .load(&SdkNetworkId::from_proto(network(b"public")))
        .unwrap()
        .unwrap();

    assert_eq!(loaded.mailbox_id(), created.mailbox_id());
    assert_eq!(
        loaded.write_key().public_key().unwrap().serialize(),
        created.write_key().public_key().unwrap().serialize()
    );
}

#[test]
fn creating_twice_returns_the_mailbox_of_the_first_time() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let first = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    let second = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    assert_eq!(second.mailbox_id(), first.mailbox_id());
    assert_eq!(second.registration_version(), first.registration_version());
}

#[test]
fn each_network_has_its_own_mailbox() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();

    let public = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();
    let private = vault
        .create(&SdkNetworkId::from_proto(network(b"private")), &SystemClock)
        .unwrap();

    assert_ne!(public.mailbox_id(), private.mailbox_id());
}

#[test]
fn rotating_changes_the_write_key_and_advances_the_version() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let first = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    let rotated = vault.rotate(&first, &SystemClock).unwrap();

    assert_eq!(rotated.mailbox_id(), first.mailbox_id());
    assert_eq!(
        rotated.registration_version(),
        FIRST_REGISTRATION_VERSION + 1
    );
    assert_ne!(
        rotated.write_key().public_key().unwrap().serialize(),
        first.write_key().public_key().unwrap().serialize()
    );
    let loaded = vault
        .load(&SdkNetworkId::from_proto(network(b"public")))
        .unwrap()
        .unwrap();
    assert_eq!(
        loaded.registration_version(),
        rotated.registration_version()
    );
}

#[test]
fn rotating_a_mailbox_that_was_already_rotated_is_refused() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let first = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();
    vault.rotate(&first, &SystemClock).unwrap();

    let stale = vault.rotate(&first, &SystemClock);

    assert!(matches!(
        stale,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    ));
}

#[test]
fn a_node_has_no_registered_version_until_it_is_marked() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let mailbox = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    assert_eq!(vault.registered_version(&mailbox, NODE).unwrap(), None);
}

#[test]
fn a_marked_node_reports_the_version_it_accepted() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let mailbox = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    vault.mark_registered(&mailbox, NODE).unwrap();

    assert_eq!(
        vault.registered_version(&mailbox, NODE).unwrap(),
        Some(FIRST_REGISTRATION_VERSION)
    );
    assert_eq!(vault.registered_version(&mailbox, "node-b").unwrap(), None);
}

#[test]
fn rotating_drops_the_registrations_of_the_version_it_leaves() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let first = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();
    vault.mark_registered(&first, NODE).unwrap();

    let rotated = vault.rotate(&first, &SystemClock).unwrap();

    assert_eq!(vault.registered_version(&rotated, NODE).unwrap(), None);
}

#[test]
fn marking_a_stale_mailbox_is_refused() {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes().vault();
    let first = vault
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();
    vault.rotate(&first, &SystemClock).unwrap();

    let marked = vault.mark_registered(&first, NODE);

    assert!(matches!(
        marked,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    ));
}

#[test]
fn a_mailbox_of_another_draft_is_refused() {
    let ours = drafted();
    let theirs = drafted();
    let foreign = theirs
        .draft
        .mailboxes()
        .vault()
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();
    ours.draft
        .mailboxes()
        .vault()
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    let marked = ours
        .draft
        .mailboxes()
        .vault()
        .mark_registered(&foreign, NODE);
    let read = ours
        .draft
        .mailboxes()
        .vault()
        .registered_version(&foreign, NODE);

    assert!(matches!(
        marked,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    ));
    assert!(matches!(
        read,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    ));
}
