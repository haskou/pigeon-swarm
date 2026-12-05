// SPDX-License-Identifier: AGPL-3.0-only
//! Accounts that hold handle records are identities of the node: they count
//! against `max_identities`, and a node at its limit takes no handle record of a
//! new account.

use std::time::Duration;

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::work_count;
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, HandleKind};

use super::HandlePublishOutcome;
use super::fixtures::{NOW, Node, alice, bob, default_config, entry};
use super::outcome::not_admitted as refused;
use crate::records::fixtures::open_admission;
use crate::records::identity_doc::{AdmissionRefusal, IdentityAdmission, IdentityDocStore as _};
use crate::records::versioned::RecordPublishOutcome;

const NAME: IndexKind = IndexKind::Name;
const LIFETIME: u64 = HANDLE_ENTRY_LIFETIME_SECONDS;

#[test]
fn a_node_at_its_identity_limit_refuses_a_handle_record_of_a_new_account_before_any_signature() {
    let node = Node::open(1);
    assert!(matches!(
        node.publish(NAME, &entry(&alice(), HandleKind::Entry, "alice", 1, NOW)),
        HandlePublishOutcome::Stored { .. }
    ));
    let newcomer = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    work_count::reset();
    let outcome = node.publish(NAME, &newcomer);
    let work = work_count::take();
    assert_eq!(outcome, refused(AdmissionRefusal::QuotaExceeded));
    assert_eq!(work.classical_signature_checks, 0);
    assert_eq!(work.post_quantum_signature_checks, 0);
    assert_eq!(node.rows_of(&bob()), 0);
}

#[test]
fn an_account_that_holds_a_place_adds_records_at_the_limit() {
    let node = Node::open(1);
    for (version, name) in [(1, "alice"), (1, "alicia")] {
        let record = entry(&alice(), HandleKind::Entry, name, version, NOW);
        assert!(matches!(
            node.publish(NAME, &record),
            HandlePublishOutcome::Stored { .. }
        ));
    }
    assert_eq!(node.rows_of(&alice()), 2);
}

#[test]
fn an_account_with_an_identity_doc_is_known_and_is_taken_at_the_limit() {
    let node = Node::open(1);
    let docs = node.docs();
    assert!(matches!(
        docs.publish_from_client(&bob().doc(1, &["net"])).unwrap(),
        RecordPublishOutcome::Accepted { .. }
    ));
    let record = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { .. }
    ));
    let newcomer = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &newcomer),
        refused(AdmissionRefusal::QuotaExceeded)
    );
}

#[test]
fn the_first_identity_doc_of_an_account_with_records_is_not_counted_twice() {
    let node = Node::open(1);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { .. }
    ));
    let docs = node.docs();
    assert!(matches!(
        docs.publish_from_client(&alice().doc(1, &["net"])).unwrap(),
        RecordPublishOutcome::Accepted { .. }
    ));
}

#[test]
fn removing_the_account_frees_its_place_and_its_records() {
    let node = Node::open(1);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { .. }
    ));
    let docs = node.docs();
    assert!(!docs.remove_account(&alice().account_id_bytes()).unwrap());
    assert_eq!(node.rows_of(&alice()), 0);
    let other = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &other),
        HandlePublishOutcome::Stored { .. }
    ));
}

#[test]
fn the_place_of_an_account_whose_records_all_expired_is_freed_when_the_limit_is_hit() {
    let node = Node::open(1);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { .. }
    ));
    node.advance(Duration::from_secs(LIFETIME + 1));
    let other = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW + LIFETIME + 1);
    assert!(matches!(
        node.publish(NAME, &other),
        HandlePublishOutcome::Stored { .. }
    ));
    assert_eq!(node.rows_of(&alice()), 0);
}

#[test]
fn a_closed_node_takes_no_handle_record_of_a_new_account() {
    let node = Node::with(IdentityAdmission::Closed, default_config());
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &record),
        refused(AdmissionRefusal::RegistrationClosed)
    );
}

#[test]
fn a_node_that_does_not_serve_the_network_takes_no_record_of_it() {
    let node = Node::with(open_admission(10, &["elsewhere"]), default_config());
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &record),
        refused(AdmissionRefusal::NetworkNotListed)
    );
}
