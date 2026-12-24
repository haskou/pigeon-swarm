// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of an address between two failed sends or before the first try of an
//! acknowledgement; the memory of the refused grants, by the device that gave them; the memory of
//! the devices whose grant-only message had its turn, per network and for one registration version.

use pigeon_crypto::{device_auth::DeviceAuthKey, mothers};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::received_grants::{SenderAccountId, SenderDeviceAddress, SenderDeviceKeyHash};

use super::{GrantGiver, GrantRecipient, GrantedMailbox, OutboxPacing, RotationPacing};
use crate::{grant_node::node_for_tests, identifiers::DeviceId, test_support::seed};

const LONGEST: u64 = 960_000;

#[test]
fn an_address_with_no_failure_is_due() {
    let pacing = OutboxPacing::new();

    assert!(pacing.is_due("a", 1_000, LONGEST));
    assert_eq!(pacing.failures("a"), 0);
}

#[test]
fn an_address_waits_until_its_due_time_and_not_longer() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 2, 61_000);

    assert!(!pacing.is_due("a", 60_999, LONGEST));
    assert!(pacing.is_due("a", 61_000, LONGEST));
    assert_eq!(pacing.failures("a"), 2);
}

#[test]
fn a_hold_delays_an_address_with_no_failure_and_keeps_its_count() {
    let pacing = OutboxPacing::new();
    pacing.hold_until("a", 31_000);

    assert!(!pacing.is_due("a", 30_999, LONGEST));
    assert!(pacing.is_due("a", 31_000, LONGEST));
    assert_eq!(pacing.failures("a"), 0);
}

#[test]
fn a_hold_never_shortens_a_later_wait_and_keeps_the_failures() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 3, 90_000);
    pacing.hold_until("a", 31_000);

    assert!(!pacing.is_due("a", 89_999, LONGEST));
    assert_eq!(pacing.failures("a"), 3);

    pacing.hold_until("a", 120_000);
    assert!(!pacing.is_due("a", 119_999, LONGEST));
    assert!(pacing.is_due("a", 120_000, LONGEST));
}

#[test]
fn the_wait_of_one_address_is_not_the_wait_of_another() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 1, 61_000);

    assert!(pacing.is_due("b", 1_000, LONGEST));
}

/// Who gave a grant: device `device` of the contact, in the network `network`.
fn giver(device: u8, network: &[u8]) -> GrantGiver {
    GrantGiver {
        sender: SenderDeviceAddress::from_parts(
            SenderAccountId([1; 32]),
            SenderDeviceKeyHash([device; 32]),
        ),
        network: NetworkId::new(network.to_vec()).unwrap(),
    }
}

fn granted(mailbox: u8, version: u64, node: u8) -> GrantedMailbox {
    GrantedMailbox {
        mailbox: MailboxId::new([mailbox; 32]),
        version,
        node: node_for_tests(node),
    }
}

#[test]
fn a_refused_grant_is_the_last_one_of_the_device_that_gave_it() {
    let pacing = OutboxPacing::new();
    let bob = giver(1, b"public");
    let first = granted(1, 3, 1);
    assert!(!pacing.is_grant_refused(&bob, &first));

    pacing.refuse_grant(bob.clone(), first.clone());

    assert!(pacing.is_grant_refused(&bob, &first));
    assert!(!pacing.is_grant_refused(&bob, &granted(1, 4, 1)), "version");
    assert!(!pacing.is_grant_refused(&bob, &granted(1, 3, 2)), "node");
    assert!(!pacing.is_grant_refused(&bob, &granted(2, 3, 1)), "mailbox");
    pacing.refuse_grant(bob.clone(), granted(1, 4, 1));
    assert!(pacing.is_grant_refused(&bob, &granted(1, 4, 1)));
    assert!(!pacing.is_grant_refused(&bob, &first), "the last one");
}

#[test]
fn a_refused_grant_counts_for_no_other_device_or_network_that_gave_the_same_mailbox() {
    let pacing = OutboxPacing::new();
    let mailbox = granted(1, 3, 1);
    let bob = giver(1, b"public");
    pacing.refuse_grant(bob.clone(), mailbox.clone());

    let (mallory, elsewhere) = (giver(2, b"public"), giver(1, b"private"));
    assert!(!pacing.is_grant_refused(&mallory, &mailbox), "device");
    assert!(!pacing.is_grant_refused(&elsewhere, &mailbox), "network");

    pacing.refuse_grant(mallory, granted(1, 9, 1));
    assert!(pacing.is_grant_refused(&bob, &mailbox), "not replaced");
}

#[test]
fn a_clock_that_moved_back_leaves_no_address_waiting_for_ever() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 9, 10_000_000);

    assert!(!pacing.is_due("a", 10_000_000 - LONGEST, LONGEST));
    assert!(pacing.is_due("a", 10_000_000 - LONGEST - 1, LONGEST));
}

#[test]
fn a_cleared_address_is_due_again() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 3, 61_000);
    pacing.cleared("a");

    assert!(pacing.is_due("a", 1_000, LONGEST));
    assert_eq!(pacing.failures("a"), 0);
}

#[test]
fn an_address_is_due_at_the_end_of_its_wait_and_at_now_when_it_has_none_or_it_is_over() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 2, 61_000);

    assert_eq!(pacing.due_at("a", 1_000, LONGEST), 61_000);
    assert_eq!(pacing.due_at("a", 60_999, LONGEST), 61_000);
    assert_eq!(
        pacing.due_at("a", 61_000, LONGEST),
        61_000,
        "over exactly now"
    );
    assert_eq!(pacing.due_at("a", 70_000, LONGEST), 70_000, "over: due now");
    assert_eq!(
        pacing.due_at("b", 1_000, LONGEST),
        1_000,
        "no wait: due now"
    );
}

#[test]
fn a_wait_further_away_than_the_longest_is_a_clock_that_moved_back_and_is_due_now() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 9, 10_000_000);

    assert_eq!(
        pacing.due_at("a", 10_000_000 - LONGEST, LONGEST),
        10_000_000
    );
    assert_eq!(
        pacing.due_at("a", 10_000_000 - LONGEST - 1, LONGEST),
        10_000_000 - LONGEST - 1
    );
}

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

/// Device `id` with a key of its own, of one account.
fn recipient(id: u8) -> GrantRecipient {
    let account = seed::account_id_of(mothers::provisioning_b());
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    GrantRecipient::new(
        &account,
        DeviceId::from_crypto(seed::device_id(id)),
        &key.public_key().unwrap(),
    )
}

#[test]
fn a_device_is_served_for_the_network_and_the_version_its_message_was_for() {
    let pacing = RotationPacing::new();
    let (first, second) = (recipient(1), recipient(2));
    pacing.serve(&network(b"a"), 2, first.clone());

    assert!(pacing.is_served(&network(b"a"), 2, &first));
    assert!(!pacing.is_served(&network(b"a"), 2, &second));
    assert!(!pacing.is_served(&network(b"b"), 2, &first));
    assert!(!pacing.is_served(&network(b"a"), 3, &first));
}

#[test]
fn a_new_device_with_the_id_of_a_served_one_is_not_served() {
    let pacing = RotationPacing::new();
    pacing.serve(&network(b"a"), 2, recipient(1));

    assert!(!pacing.is_served(&network(b"a"), 2, &recipient(1)));
}

#[test]
fn a_newer_version_empties_the_memory_and_an_older_one_leaves_it() {
    let pacing = RotationPacing::new();
    let (first, second) = (recipient(1), recipient(2));
    pacing.serve(&network(b"a"), 2, first.clone());
    pacing.serve(&network(b"a"), 3, second.clone());

    assert!(!pacing.is_served(&network(b"a"), 2, &first));
    assert!(!pacing.is_served(&network(b"a"), 3, &first));
    assert!(pacing.is_served(&network(b"a"), 3, &second));

    pacing.serve(&network(b"a"), 2, first.clone());

    assert!(!pacing.is_served(&network(b"a"), 2, &first));
    assert!(!pacing.is_served(&network(b"a"), 3, &first));
    assert!(pacing.is_served(&network(b"a"), 3, &second));
}
