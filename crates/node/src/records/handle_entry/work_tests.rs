// SPDX-License-Identifier: AGPL-3.0-only
//! The refusals of step 8 and before cost no signature: exact counts of the
//! signature checks of `pigeon_crypto::work_count`, not timings.

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::work_count::{self, WorkCounts};
use pigeon_proto::handle_entry::HandleKind;

use super::fixtures::{NOW, Node, alice, bob, default_config, entry};
use super::{HandlePublishOutcome, HandleRefusedStep};
use crate::records::identity_doc::IdentityAdmission;

const NAME: IndexKind = IndexKind::Name;

/// Runs `publish` and returns the outcome with the work it did.
fn counted(publish: impl FnOnce() -> HandlePublishOutcome) -> (HandlePublishOutcome, WorkCounts) {
    work_count::reset();
    let outcome = publish();
    (outcome, work_count::take())
}

fn no_signature_checked(work: &WorkCounts) {
    assert_eq!(work.classical_signature_checks, 0);
    assert_eq!(work.post_quantum_signature_checks, 0);
}

#[test]
fn an_accepted_record_checks_each_signature_once() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let (outcome, work) = counted(|| node.publish(NAME, &record));
    assert_eq!(outcome, HandlePublishOutcome::Stored { version: 1 });
    assert_eq!(work.classical_signature_checks, 1);
    assert_eq!(work.post_quantum_signature_checks, 1);
    assert_eq!(work.canonical_key_checks, 1);
}

#[test]
fn a_byte_equal_record_costs_no_signature() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let _ = node.publish(NAME, &record);
    let (outcome, work) = counted(|| node.publish(NAME, &record));
    assert_eq!(outcome, HandlePublishOutcome::AlreadyHeld { version: 1 });
    no_signature_checked(&work);
}

#[test]
fn a_stale_version_costs_no_signature() {
    let node = Node::open(10);
    let _ = node.publish(NAME, &entry(&alice(), HandleKind::Entry, "alice", 2, NOW));
    let older = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let (outcome, work) = counted(|| node.publish(NAME, &older));
    assert_eq!(outcome, HandlePublishOutcome::Stale { current: 2 });
    no_signature_checked(&work);
}

#[test]
fn an_older_published_at_costs_no_signature() {
    let node = Node::open(10);
    let _ = node.publish(NAME, &entry(&alice(), HandleKind::Entry, "alice", 1, NOW));
    let backdated = entry(&alice(), HandleKind::Entry, "alice", 2, NOW - 1);
    let (outcome, work) = counted(|| node.publish(NAME, &backdated));
    assert_eq!(outcome, HandlePublishOutcome::Stale { current: 1 });
    no_signature_checked(&work);
}

#[test]
fn a_held_record_at_the_clock_plus_the_skew_still_refuses_a_lower_time() {
    let node = Node::open(10);
    let held = entry(&alice(), HandleKind::Entry, "alice", 1, NOW + 300);
    assert_eq!(
        node.publish(NAME, &held),
        HandlePublishOutcome::Stored { version: 1 }
    );
    let lower = entry(&alice(), HandleKind::Entry, "alice", 2, NOW);
    let (outcome, work) = counted(|| node.publish(NAME, &lower));
    assert_eq!(outcome, HandlePublishOutcome::Stale { current: 1 });
    no_signature_checked(&work);
}

#[test]
fn a_full_key_costs_no_signature() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    node.fill(NAME, &record.name_key, 32, NOW);
    let (outcome, work) = counted(|| node.publish(NAME, &record));
    assert_eq!(outcome, HandlePublishOutcome::KeyFull);
    no_signature_checked(&work);
}

#[test]
fn an_account_at_its_bound_costs_no_signature() {
    let node = Node::open(10);
    node.fill_account(&alice(), 192, NOW);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let (outcome, work) = counted(|| node.publish(NAME, &record));
    assert_eq!(outcome, HandlePublishOutcome::AccountCapReached);
    no_signature_checked(&work);
}

#[test]
fn a_record_under_the_wrong_key_costs_no_signature() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let (outcome, work) =
        counted(|| node.publish_under(NAME, record.full_handle_key, record.bytes(NAME)));
    assert!(matches!(
        outcome,
        HandlePublishOutcome::Refused(HandleRefusedStep::IndexKey)
    ));
    no_signature_checked(&work);
}

/// A replacement passes every other check of the node, so what costs no signature is the index the
/// record is signed for.
#[test]
fn a_copy_under_the_right_key_of_the_other_index_costs_no_signature() {
    for kind in [HandleKind::Entry, HandleKind::Withdrawal] {
        for (signed_for, sent_under) in
            [(IndexKind::FullHandle, NAME), (NAME, IndexKind::FullHandle)]
        {
            let node = Node::open(10);
            let held = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
            let _ = node.publish(sent_under, &held);
            let newer = entry(&alice(), kind, "alice", 2, NOW + 1);
            let (outcome, work) = counted(|| node.publish_copy(signed_for, sent_under, &newer));
            assert_eq!(
                outcome,
                HandlePublishOutcome::Refused(HandleRefusedStep::IndexKey),
                "{kind:?} for {signed_for:?} under {sent_under:?}"
            );
            no_signature_checked(&work);
        }
    }
}

#[test]
fn a_closed_node_and_an_unserved_network_cost_no_signature() {
    let closed = Node::with(IdentityAdmission::Closed, default_config());
    let record = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    let (outcome, work) = counted(|| closed.publish(NAME, &record));
    assert!(matches!(
        outcome,
        HandlePublishOutcome::Refused(HandleRefusedStep::NotAdmitted)
    ));
    no_signature_checked(&work);
}
