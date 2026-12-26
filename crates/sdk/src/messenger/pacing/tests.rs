// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of an address between two failed sends or before the first try of an
//! acknowledgement; the memory of the refused grants, by the device that gave them.

use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::received_grants::{SenderAccountId, SenderDeviceAddress, SenderDeviceKeyHash};

use super::{GrantGiver, GrantedMailbox, OutboxPacing};
use crate::grant_node::node_for_tests;

const LONGEST: u64 = 960_000;

fn public() -> NetworkId {
    NetworkId::new(b"public".to_vec()).unwrap()
}

fn private() -> NetworkId {
    NetworkId::new(b"private".to_vec()).unwrap()
}

#[test]
fn an_address_with_no_failure_is_due() {
    let pacing = OutboxPacing::new();

    assert!(pacing.is_due("a", &public(), 1_000, LONGEST));
    assert_eq!(pacing.failures("a", &public()), 0);
}

#[test]
fn an_address_waits_until_its_due_time_and_not_longer() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", &public(), 2, 61_000);

    assert!(!pacing.is_due("a", &public(), 60_999, LONGEST));
    assert!(pacing.is_due("a", &public(), 61_000, LONGEST));
    assert_eq!(pacing.failures("a", &public()), 2);
}

#[test]
fn a_hold_delays_an_address_with_no_failure_and_keeps_its_count() {
    let pacing = OutboxPacing::new();
    pacing.hold_until("a", &public(), 31_000);

    assert!(!pacing.is_due("a", &public(), 30_999, LONGEST));
    assert!(pacing.is_due("a", &public(), 31_000, LONGEST));
    assert_eq!(pacing.failures("a", &public()), 0);
}

#[test]
fn a_hold_never_shortens_a_later_wait_and_keeps_the_failures() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", &public(), 3, 90_000);
    pacing.hold_until("a", &public(), 31_000);

    assert!(!pacing.is_due("a", &public(), 89_999, LONGEST));
    assert_eq!(pacing.failures("a", &public()), 3);

    pacing.hold_until("a", &public(), 120_000);
    assert!(!pacing.is_due("a", &public(), 119_999, LONGEST));
    assert!(pacing.is_due("a", &public(), 120_000, LONGEST));
}

#[test]
fn the_wait_of_one_address_is_not_the_wait_of_another() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", &public(), 1, 61_000);

    assert!(pacing.is_due("b", &public(), 1_000, LONGEST));
}

#[test]
fn the_wait_of_an_address_in_one_network_is_not_its_wait_in_another() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", &public(), 1, 61_000);
    pacing.hold_until("a", &private(), 31_000);

    assert!(pacing.is_due("a", &private(), 31_000, LONGEST));
    assert!(!pacing.is_due("a", &public(), 31_000, LONGEST));
    assert_eq!(pacing.failures("a", &public()), 1);
    assert_eq!(pacing.failures("a", &private()), 0);

    pacing.cleared("a", &private());
    assert!(pacing.is_due("a", &private(), 1_000, LONGEST));
    assert!(!pacing.is_due("a", &public(), 1_000, LONGEST), "it stays");
}

#[test]
fn a_forgotten_address_waits_in_no_network() {
    let pacing = OutboxPacing::new();
    for network in [public(), private()] {
        pacing.failed("a", &network, 1, 61_000);
        pacing.failed("b", &network, 1, 61_000);
    }

    pacing.forgotten("a");

    for network in [public(), private()] {
        assert!(pacing.is_due("a", &network, 1_000, LONGEST));
        assert!(!pacing.is_due("b", &network, 1_000, LONGEST));
    }
}

#[test]
fn the_earliest_wait_of_an_address_is_the_first_to_end_of_its_networks_and_now_with_none() {
    let pacing = OutboxPacing::new();
    assert_eq!(pacing.earliest_due_at("a", 1_000, LONGEST), 1_000);

    pacing.failed("a", &public(), 1, 61_000);
    assert_eq!(pacing.earliest_due_at("a", 1_000, LONGEST), 61_000);

    pacing.failed("a", &private(), 1, 31_000);
    assert_eq!(pacing.earliest_due_at("a", 1_000, LONGEST), 31_000);
    assert_eq!(pacing.earliest_due_at("a", 40_000, LONGEST), 40_000);
    assert_eq!(pacing.earliest_due_at("b", 1_000, LONGEST), 1_000);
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
fn a_forgotten_network_has_no_wait_and_no_refused_grant_and_the_other_one_keeps_its_own() {
    let pacing = OutboxPacing::new();
    let mailbox = granted(1, 3, 1);
    for network in [public(), private()] {
        pacing.failed("a", &network, 1, 61_000);
        pacing.refuse_grant(giver(1, network.as_bytes()), mailbox.clone());
    }

    pacing.forget_network(&public());

    let is_due = |network| pacing.is_due("a", &network, 1_000, LONGEST);
    assert_eq!((is_due(public()), is_due(private())), (true, false));
    let is_refused = |network| pacing.is_grant_refused(&giver(1, network), &mailbox);
    assert_eq!(
        (is_refused(b"public"), is_refused(b"private")),
        (false, true)
    );
}

#[test]
fn a_clock_that_moved_back_leaves_no_address_waiting_for_ever() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", &public(), 9, 10_000_000);

    assert!(!pacing.is_due("a", &public(), 10_000_000 - LONGEST, LONGEST));
    assert!(pacing.is_due("a", &public(), 10_000_000 - LONGEST - 1, LONGEST));
}

#[test]
fn a_cleared_address_is_due_again() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", &public(), 3, 61_000);
    pacing.cleared("a", &public());

    assert!(pacing.is_due("a", &public(), 1_000, LONGEST));
    assert_eq!(pacing.failures("a", &public()), 0);
}

#[test]
fn an_address_is_due_at_the_end_of_its_wait_and_at_now_when_it_has_none_or_it_is_over() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", &public(), 2, 61_000);

    assert_eq!(pacing.due_at("a", &public(), 1_000, LONGEST), 61_000);
    assert_eq!(pacing.due_at("a", &public(), 60_999, LONGEST), 61_000);
    assert_eq!(
        pacing.due_at("a", &public(), 61_000, LONGEST),
        61_000,
        "over exactly now"
    );
    assert_eq!(
        pacing.due_at("a", &public(), 70_000, LONGEST),
        70_000,
        "over: due now"
    );
    assert_eq!(
        pacing.due_at("b", &public(), 1_000, LONGEST),
        1_000,
        "no wait: due now"
    );
}

#[test]
fn a_wait_further_away_than_the_longest_is_a_clock_that_moved_back_and_is_due_now() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", &public(), 9, 10_000_000);

    assert_eq!(
        pacing.due_at("a", &public(), 10_000_000 - LONGEST, LONGEST),
        10_000_000
    );
    assert_eq!(
        pacing.due_at("a", &public(), 10_000_000 - LONGEST - 1, LONGEST),
        10_000_000 - LONGEST - 1
    );
}
