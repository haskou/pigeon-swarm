// SPDX-License-Identifier: AGPL-3.0-only
//! The share of the node's quota that the handle records of a network may take
//! (spec 3.6.4, "The value of the share"): a new key at the share is refused with
//! `ShareFull` before any signature, a replacement passes, and the order of step 8
//! is the per-key cap, the per-account bound, then the share.

use std::time::Duration;

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::work_count;
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, HandleKind};
use pigeon_proto::identity_records::NetworkId;

use super::HandlePublishOutcome;
use super::fixtures::{NOW, Node, alice, bob, entry, entry_in, share_floor_config};
use crate::records::fixtures::open_admission;

const NAME: IndexKind = IndexKind::Name;
/// 1 percent of the quota of `share_floor_config`: 184 records of 7 646 bytes.
const SHARE: usize = 184 * 7_646;
const FILLED_KEY: [u8; 32] = [1; 32];

fn node() -> Node {
    Node::with(open_admission(10, "net"), share_floor_config())
}

/// Takes all of the share but a few bytes, on a key of another account.
fn use_up_the_share(node: &Node) {
    node.fill_bytes(NAME, &FILLED_KEY, SHARE - 100, NOW);
}

#[test]
fn a_new_key_at_the_share_is_refused_with_share_full_and_stores_nothing() {
    let node = node();
    use_up_the_share(&node);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(node.publish(NAME, &record), HandlePublishOutcome::ShareFull);
    assert_eq!(node.rows_of(&alice()), 0);
}

#[test]
fn a_new_key_at_the_share_costs_no_signature() {
    let node = node();
    use_up_the_share(&node);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    work_count::reset();
    let outcome = node.publish(NAME, &record);
    let work = work_count::take();
    assert_eq!(outcome, HandlePublishOutcome::ShareFull);
    assert_eq!(work.classical_signature_checks, 0);
    assert_eq!(work.post_quantum_signature_checks, 0);
}

#[test]
fn a_record_that_fits_the_room_left_is_stored() {
    let node = node();
    node.fill_bytes(NAME, &FILLED_KEY, SHARE - 20_000, NOW);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { version: 1 }
    );
}

#[test]
fn a_record_that_takes_exactly_the_room_left_is_stored() {
    let node = node();
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    node.fill_bytes(NAME, &FILLED_KEY, SHARE - record.bytes(NAME).len(), NOW);
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { version: 1 }
    );
}

#[test]
fn a_replacement_under_the_same_key_is_accepted_at_the_share() {
    let node = node();
    let first = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &first),
        HandlePublishOutcome::Stored { version: 1 }
    );
    use_up_the_share(&node);
    let withdrawal = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW);
    assert_eq!(
        node.publish(NAME, &withdrawal),
        HandlePublishOutcome::Stored { version: 2 }
    );
}

#[test]
fn a_full_key_answers_key_full_before_the_share() {
    let node = node();
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    node.fill(NAME, &record.name_key, 32, NOW);
    node.fill_bytes(NAME, &FILLED_KEY, SHARE, NOW);
    assert_eq!(node.publish(NAME, &record), HandlePublishOutcome::KeyFull);
}

#[test]
fn an_account_at_its_bound_answers_account_cap_reached_before_the_share() {
    let node = node();
    node.fill_account(&alice(), 184, NOW);
    node.fill_bytes(NAME, &FILLED_KEY, SHARE, NOW);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::AccountCapReached
    );
}

#[test]
fn a_withdrawal_takes_room_of_the_share_like_an_entry() {
    let node = node();
    let withdrawal = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW);
    assert_eq!(
        node.publish(NAME, &withdrawal),
        HandlePublishOutcome::Stored { version: 2 }
    );
    let bob_record = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    // With the withdrawal counted the record is one byte over the share.
    let filler = SHARE - withdrawal.bytes(NAME).len() - bob_record.bytes(NAME).len() + 1;
    node.fill_bytes(NAME, &FILLED_KEY, filler, NOW);
    assert_eq!(
        node.publish(NAME, &bob_record),
        HandlePublishOutcome::ShareFull
    );
}

#[test]
fn the_records_of_both_index_kinds_count_against_the_share() {
    let node = node();
    let held = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(IndexKind::FullHandle, &held),
        HandlePublishOutcome::Stored { version: 1 }
    );
    assert_eq!(
        node.publish(NAME, &held),
        HandlePublishOutcome::Stored { version: 1 }
    );
    let bob_record = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    let of_alice = held.bytes(IndexKind::FullHandle).len() + held.bytes(NAME).len();
    let filler = SHARE - of_alice - bob_record.bytes(NAME).len() + 1;
    node.fill_bytes(NAME, &FILLED_KEY, filler, NOW);
    assert_eq!(
        node.publish(NAME, &bob_record),
        HandlePublishOutcome::ShareFull
    );
}

#[test]
fn the_records_of_another_network_leave_the_share_of_the_set_alone() {
    let other = NetworkId::new(b"other".to_vec()).unwrap();
    let node = Node::with(open_admission(10, "net"), share_floor_config());
    use_up_the_share(&node);
    let here = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(node.publish(NAME, &here), HandlePublishOutcome::ShareFull);
    let node = node.restarted(open_admission(10, "other"), share_floor_config());
    let there = entry_in(&other, &alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish_in(&other, NAME, &there),
        HandlePublishOutcome::Stored { version: 1 }
    );
}

#[test]
fn a_full_key_answers_key_full_before_the_account_bound() {
    let node = node();
    node.fill_account(&alice(), 184, NOW);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    node.fill(NAME, &record.name_key, 32, NOW);
    assert_eq!(node.publish(NAME, &record), HandlePublishOutcome::KeyFull);
}

#[test]
fn records_that_expired_leave_the_share() {
    let node = node();
    use_up_the_share(&node);
    node.advance(Duration::from_secs(HANDLE_ENTRY_LIFETIME_SECONDS + 1));
    let record = entry(
        &alice(),
        HandleKind::Entry,
        "alice",
        1,
        NOW + HANDLE_ENTRY_LIFETIME_SECONDS + 1,
    );
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { version: 1 }
    );
}
