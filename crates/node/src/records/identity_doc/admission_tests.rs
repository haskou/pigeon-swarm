// SPDX-License-Identifier: AGPL-3.0-only
//! PS-371, ADR 0014 section 2.4: the first `IdentityDoc` that a client submits
//! is admitted only when the owner allows new identities, a place is free under
//! `max_identities`, and the document lists a network the node serves. Each
//! refusal stores nothing and removes nothing.

use super::{AdmissionRefusal, IdentityDocStore as _};
use crate::records::RecordPublishOutcome;
use crate::records::device_list::AccountKeyLookup as _;
use crate::records::fixtures::{Directory, Signature, doc_with_bad_signature, open_admission};

const SERVED: &str = "public";

fn refused(reason: AdmissionRefusal) -> RecordPublishOutcome {
    RecordPublishOutcome::Refused(reason)
}

/// A node that takes two identities that list the network `public`.
fn open_node() -> Directory {
    Directory::with_admission(open_admission(2, &[SERVED]))
}

fn admitted_count(node: &Directory) -> i64 {
    node.raw()
        .query_row("SELECT count(*) FROM admitted_identities", [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[test]
fn a_node_that_does_not_allow_new_identities_refuses_a_first_document_as_registration_closed() {
    let node = Directory::new();
    let alice = node.alice.account_bytes();

    let outcome = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(outcome, refused(AdmissionRefusal::RegistrationClosed));
    assert_eq!(node.docs.fetch(&alice).unwrap(), None);
    assert_eq!(node.docs.account_keys(&alice).unwrap(), None);
    assert_eq!(admitted_count(&node), 0);
}

#[test]
fn a_first_document_that_lists_a_served_network_is_admitted_and_served() {
    let node = open_node();
    let alice = node.alice.account_bytes();
    let doc = node.alice.doc(1, &["other", SERVED]);
    assert_eq!(node.docs.account_keys(&alice).unwrap(), None);

    let outcome = node.docs.publish_from_client(&doc).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(node.docs.fetch(&alice).unwrap(), Some(doc));
    assert!(node.docs.account_keys(&alice).unwrap().is_some());
    assert_eq!(admitted_count(&node), 1);
}

#[test]
fn a_first_document_that_lists_no_served_network_is_refused() {
    let node = open_node();
    let alice = node.alice.account_bytes();

    let outcome = node
        .docs
        .publish_from_client(&node.alice.doc(1, &["elsewhere"]))
        .unwrap();

    assert_eq!(outcome, refused(AdmissionRefusal::NetworkNotListed));
    assert_eq!(node.docs.fetch(&alice).unwrap(), None);
    assert_eq!(admitted_count(&node), 0);
}

#[test]
fn a_first_document_that_lists_no_network_at_all_is_refused() {
    let node = open_node();

    let outcome = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[]))
        .unwrap();

    assert_eq!(outcome, refused(AdmissionRefusal::NetworkNotListed));
    assert_eq!(node.docs.fetch(&node.alice.account_bytes()).unwrap(), None);
}

#[test]
fn a_first_document_over_max_identities_is_refused_and_nothing_is_removed() {
    let node = Directory::with_admission(open_admission(1, &[SERVED]));
    let alice_doc = node.alice.doc(1, &[SERVED]);
    let _ = node.docs.publish_from_client(&alice_doc).unwrap();

    let outcome = node
        .docs
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(outcome, refused(AdmissionRefusal::QuotaExceeded));
    assert_eq!(node.docs.fetch(&node.bob.account_bytes()).unwrap(), None);
    assert_eq!(
        node.docs.fetch(&node.alice.account_bytes()).unwrap(),
        Some(alice_doc)
    );
    assert_eq!(admitted_count(&node), 1);
}

#[test]
fn an_update_of_a_known_account_is_taken_whatever_networks_it_lists_and_at_the_quota() {
    let node = Directory::with_admission(open_admission(1, &[SERVED]));
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    let leave = node.alice.doc(2, &["elsewhere"]);

    let outcome = node.docs.publish_from_client(&leave).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 2 });
    assert_eq!(
        node.docs.fetch(&node.alice.account_bytes()).unwrap(),
        Some(leave)
    );
    assert_eq!(admitted_count(&node), 1);
}

#[test]
fn an_update_of_an_account_that_came_by_replication_is_taken_on_a_closed_node() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[SERVED])).unwrap();

    let outcome = node
        .docs
        .publish_from_client(&node.alice.doc(2, &[SERVED]))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 2 });
    assert_eq!(admitted_count(&node), 0);
}

#[test]
fn a_byte_identical_retry_of_an_admitted_document_is_answered_as_applied() {
    let node = Directory::with_admission(open_admission(1, &[SERVED]));
    let doc = node.alice.doc(1, &[SERVED]);
    let _ = node.docs.publish_from_client(&doc).unwrap();

    let outcome = node.docs.publish_from_client(&doc).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Identical { version: 1 });
    assert_eq!(admitted_count(&node), 1);
}

#[test]
fn replicated_and_bridged_documents_are_neither_refused_nor_counted() {
    let node = Directory::new();

    let outcome = node
        .docs
        .publish(&node.alice.doc(1, &["elsewhere"]))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(admitted_count(&node), 0);
}

#[test]
fn identities_that_arrived_by_replication_do_not_use_up_the_quota() {
    let node = Directory::with_admission(open_admission(1, &[SERVED]));
    let _ = node.docs.publish(&node.bob.doc(1, &[SERVED])).unwrap();

    let outcome = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
}

#[test]
fn removing_an_account_gives_its_place_back() {
    let node = Directory::with_admission(open_admission(1, &[SERVED]));
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    assert!(
        node.docs
            .remove_account(&node.alice.account_bytes())
            .unwrap()
    );

    let outcome = node
        .docs
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(admitted_count(&node), 1);
}

#[test]
fn the_count_survives_a_restart() {
    let node = Directory::with_admission(open_admission(1, &[SERVED]));
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    let restarted = super::SqliteIdentityDocStore::open_with_admission(
        &node.path,
        open_admission(1, &[SERVED]),
    )
    .unwrap();

    let outcome = restarted
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(outcome, refused(AdmissionRefusal::QuotaExceeded));
}

#[test]
fn the_switch_and_the_networks_are_checked_before_any_signature() {
    let closed = Directory::new();
    let open = open_node();
    let closed_doc =
        doc_with_bad_signature(&closed.alice.doc(1, &[SERVED]), Signature::PostQuantum);
    let unlisted = doc_with_bad_signature(&open.alice.doc(1, &["elsewhere"]), Signature::Classical);

    assert_eq!(
        closed.docs.publish_from_client(&closed_doc).unwrap(),
        refused(AdmissionRefusal::RegistrationClosed)
    );
    assert_eq!(
        open.docs.publish_from_client(&unlisted).unwrap(),
        refused(AdmissionRefusal::NetworkNotListed)
    );
}

#[test]
fn a_forged_first_document_is_invalid_not_admitted_and_not_counted() {
    let node = open_node();
    let forged = doc_with_bad_signature(&node.alice.doc(1, &[SERVED]), Signature::PostQuantum);

    let outcome = node.docs.publish_from_client(&forged).unwrap();

    assert!(
        matches!(outcome, RecordPublishOutcome::Invalid(_)),
        "{outcome:?}"
    );
    assert_eq!(admitted_count(&node), 0);
    assert_eq!(node.docs.fetch(&node.alice.account_bytes()).unwrap(), None);
}
