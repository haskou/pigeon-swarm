// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 section 2.4: the first `IdentityDoc` that a client submits
//! is admitted only when the owner allows new identities, a place is free under
//! `max_identities`, and the document lists a network the node serves. Each
//! refusal stores nothing and removes nothing.

use super::{AdmissionRefusal, IdentityAdmission, IdentityDocStore as _};
use crate::records::RecordPublishOutcome;
use crate::records::delete_guard;
use crate::records::fixtures::{
    Directory, SEED_CAROL, Signature, account_id_of, closed_serving, doc_claiming,
    doc_with_bad_signature, open_admission,
};
use crate::records::verification_gate::keys_of;
use pigeon_crypto::mothers::Account;
use pigeon_crypto::work_count;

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

/// The counter row that the quota is read from.
fn counter_row(node: &Directory) -> i64 {
    node.raw()
        .query_row(
            "SELECT admitted FROM admitted_identity_counter",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn counter_rows(node: &Directory) -> i64 {
    node.raw()
        .query_row(
            "SELECT count(*) FROM admitted_identity_counter",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn a_node_that_does_not_allow_new_identities_refuses_a_first_document_as_registration_closed() {
    let node = Directory::new();
    let alice = node.alice.account_id_bytes();

    let outcome = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(outcome, refused(AdmissionRefusal::RegistrationClosed));
    assert_eq!(node.docs.fetch(&alice).unwrap(), None);
    assert_eq!(keys_of(&*node.docs, &alice).unwrap(), None);
    assert_eq!(admitted_count(&node), 0);
}

#[test]
fn a_first_document_that_lists_a_served_network_is_admitted_and_served() {
    let node = open_node();
    let alice = node.alice.account_id_bytes();
    let doc = node.alice.doc(1, &["other", SERVED]);
    assert_eq!(keys_of(&*node.docs, &alice).unwrap(), None);

    let outcome = node.docs.publish_from_client(&doc).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(node.docs.fetch(&alice).unwrap(), Some(doc));
    assert!(keys_of(&*node.docs, &alice).unwrap().is_some());
    assert_eq!(admitted_count(&node), 1);
}

#[test]
fn a_first_document_that_lists_no_served_network_is_refused() {
    let node = open_node();
    let alice = node.alice.account_id_bytes();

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
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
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
    assert_eq!(node.docs.fetch(&node.bob.account_id_bytes()).unwrap(), None);
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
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
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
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
            .remove_account(&node.alice.account_id_bytes())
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
        node.gate.clone(),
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
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
}

#[test]
fn the_counter_row_equals_the_admitted_rows_after_admits_removals_and_retries() {
    let node = Directory::with_admission(open_admission(2, &[SERVED]));
    let carol = Account::of(SEED_CAROL);
    let alice_doc = node.alice.doc(1, &[SERVED]);
    let check = |step: &str| {
        assert_eq!(counter_row(&node), admitted_count(&node), "{step}");
        assert_eq!(counter_rows(&node), 1, "{step}");
    };
    check("empty");

    let _ = node.docs.publish_from_client(&alice_doc).unwrap();
    check("alice admitted");
    let _ = node.docs.publish_from_client(&alice_doc).unwrap();
    check("alice retried");
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(2, &[SERVED]))
        .unwrap();
    check("alice updated");
    let _ = node
        .docs
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();
    check("bob admitted");
    let refused_outcome = node
        .docs
        .publish_from_client(&carol.doc(1, &[SERVED]))
        .unwrap();
    assert_eq!(refused_outcome, refused(AdmissionRefusal::QuotaExceeded));
    check("carol refused");
    let _ = node.docs.publish(&carol.doc(1, &[SERVED])).unwrap();
    check("carol replicated");
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    check("alice removed");
    assert!(
        !node
            .docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    check("alice removed twice");
    assert!(node.docs.remove_account(&carol.account_id_bytes()).unwrap());
    check("carol removed");
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    check("alice re-added");
    assert_eq!(counter_row(&node), 2);
}

/// Deletes a row as a removal helper would: inside a transaction with the
/// delete flag set, cleared before the commit.
fn delete_as_helper(node: &Directory, sql: &str, account: &[u8; 32]) -> usize {
    let mut connection = node.raw();
    let transaction = connection.transaction().unwrap();
    let deleted = delete_guard::with_deletes(&transaction, || {
        Ok(transaction.execute(sql, [account.as_slice()])?)
    })
    .unwrap();
    transaction.commit().unwrap();
    deleted
}

#[test]
fn a_helper_delete_of_a_document_row_frees_its_place_and_the_counter() {
    let node = Directory::with_admission(open_admission(2, &[SERVED]));
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    let _ = node
        .docs
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();
    assert_eq!(counter_row(&node), 2);

    // A purge that does not go through `remove_account`.
    let deleted = delete_as_helper(
        &node,
        "DELETE FROM identity_docs WHERE account_id = ?1",
        &node.alice.account_id_bytes(),
    );

    assert_eq!(deleted, 1);
    assert_eq!(
        node.rows("admitted_identities", &node.alice.account_id_bytes()),
        0
    );
    assert_eq!(
        node.rows("admitted_identities", &node.bob.account_id_bytes()),
        1
    );
    assert_eq!((admitted_count(&node), counter_row(&node)), (1, 1));
}

#[test]
fn a_helper_delete_of_a_replicated_document_row_leaves_the_counter_alone() {
    let node = Directory::with_admission(open_admission(2, &[SERVED]));
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    let _ = node.docs.publish(&node.bob.doc(1, &[SERVED])).unwrap();

    let _ = delete_as_helper(
        &node,
        "DELETE FROM identity_docs WHERE account_id = ?1",
        &node.bob.account_id_bytes(),
    );

    assert_eq!((admitted_count(&node), counter_row(&node)), (1, 1));
}

#[test]
fn a_removed_account_that_is_added_again_on_a_full_node_takes_its_place_back_and_a_third_is_refused()
 {
    let node = open_node();
    let carol = Account::of(SEED_CAROL);
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    let _ = node
        .docs
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    assert_eq!(counter_row(&node), 1);

    let again = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    let third = node
        .docs
        .publish_from_client(&carol.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(again, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(third, refused(AdmissionRefusal::QuotaExceeded));
    assert_eq!(carol_stored(&node, &carol), None);
    assert_eq!((admitted_count(&node), counter_row(&node)), (2, 2));
}

#[test]
fn a_removed_account_is_gated_again_when_its_place_was_taken_meanwhile() {
    let node = open_node();
    let carol = Account::of(SEED_CAROL);
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    let _ = node
        .docs
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    let _ = node
        .docs
        .publish_from_client(&carol.doc(1, &[SERVED]))
        .unwrap();

    let again = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(again, refused(AdmissionRefusal::QuotaExceeded));
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
    assert_eq!((admitted_count(&node), counter_row(&node)), (2, 2));
}

#[test]
fn a_file_with_admitted_rows_and_no_counter_gets_the_counter_seeded_on_open() {
    let node = open_node();
    let _ = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();
    let _ = node
        .docs
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();
    // A file with the rows, without the counter or its triggers.
    node.raw()
        .execute_batch(
            "DROP TRIGGER admitted_identities_count_up;
             DROP TRIGGER admitted_identities_count_down;
             DROP TRIGGER identity_docs_free_the_admitted_place;
             DROP TABLE admitted_identity_counter;",
        )
        .unwrap();

    let reopened = super::SqliteIdentityDocStore::open_with_admission(
        &node.path,
        open_admission(2, &[SERVED]),
        node.gate.clone(),
    )
    .unwrap();

    assert_eq!((admitted_count(&node), counter_row(&node)), (2, 2));
    let carol = Account::of(SEED_CAROL);
    assert_eq!(
        reopened
            .publish_from_client(&carol.doc(1, &[SERVED]))
            .unwrap(),
        refused(AdmissionRefusal::QuotaExceeded)
    );
}

#[test]
fn the_quota_is_read_from_the_counter_row_and_not_counted_from_the_table() {
    let node = Directory::with_admission(open_admission(1, &[SERVED]));
    // A counter that says full, over a table that is empty: only a count read
    // from the counter row refuses, and it refuses before any signature check.
    let _ = node
        .raw()
        .execute("UPDATE admitted_identity_counter SET admitted = 1", [])
        .unwrap();
    let forged = doc_with_bad_signature(&node.alice.doc(1, &[SERVED]), Signature::PostQuantum);

    let outcome = node.docs.publish_from_client(&forged).unwrap();

    assert_eq!(outcome, refused(AdmissionRefusal::QuotaExceeded));
    assert_eq!(admitted_count(&node), 0);
}

fn carol_stored(node: &Directory, carol: &Account) -> Option<Vec<u8>> {
    node.docs.fetch(&carol.account_id_bytes()).unwrap()
}

/// A node with `admission` where Alice holds a place by a username record and has no document.
fn with_a_place_for_alice(admission: IdentityAdmission) -> Directory {
    let node = Directory::with_admission(admission);
    node.hold_place_by_username(&node.alice);
    assert_eq!((admitted_count(&node), counter_row(&node)), (1, 1));
    node
}

fn stored_documents(node: &Directory) -> i64 {
    node.raw()
        .query_row("SELECT count(*) FROM identity_docs", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn a_closed_node_takes_the_first_document_of_an_account_that_holds_a_place() {
    let node = with_a_place_for_alice(closed_serving(&[SERVED]));
    let doc = node.alice.doc(1, &["other", SERVED]);

    let outcome = node.docs.publish_from_client(&doc).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(doc)
    );
    assert_eq!((admitted_count(&node), counter_row(&node)), (1, 1));
}

#[test]
fn a_closed_node_refuses_a_document_of_a_place_holder_that_lists_no_served_network() {
    let node = with_a_place_for_alice(closed_serving(&[SERVED]));
    for listed in [&["elsewhere"][..], &[]] {
        let doc = node.alice.doc(1, listed);
        assert_eq!(
            node.docs.publish_from_client(&doc).unwrap(),
            refused(AdmissionRefusal::NetworkNotListed),
            "{listed:?}"
        );
    }
    assert_eq!(stored_documents(&node), 0);
}

#[test]
fn a_closed_node_refuses_a_first_document_without_a_place_whatever_it_lists() {
    let node = with_a_place_for_alice(closed_serving(&[SERVED]));
    for listed in [&[SERVED][..], &["elsewhere"], &[]] {
        let doc = node.bob.doc(1, listed);
        assert_eq!(
            node.docs.publish_from_client(&doc).unwrap(),
            refused(AdmissionRefusal::RegistrationClosed),
            "{listed:?}"
        );
    }
    assert_eq!((stored_documents(&node), admitted_count(&node)), (0, 1));
}

#[test]
fn a_closed_node_that_serves_no_network_refuses_a_first_document_with_or_without_a_place() {
    let node = with_a_place_for_alice(IdentityAdmission::Closed);
    for doc in [node.alice.doc(1, &[SERVED]), node.bob.doc(1, &[SERVED])] {
        assert_eq!(
            node.docs.publish_from_client(&doc).unwrap(),
            refused(AdmissionRefusal::RegistrationClosed)
        );
    }
    assert_eq!(stored_documents(&node), 0);
}

#[test]
fn a_document_that_claims_the_account_of_a_place_holder_with_other_keys_is_invalid() {
    let node = with_a_place_for_alice(closed_serving(&[SERVED]));
    let claiming = doc_claiming(&node.bob.doc(1, &[SERVED]), &account_id_of(&node.alice));

    work_count::reset();
    let outcome = node.docs.publish_from_client(&claiming).unwrap();
    let work = work_count::take();

    assert!(
        matches!(outcome, RecordPublishOutcome::Invalid(_)),
        "{outcome:?}"
    );
    assert_eq!(
        (
            work.classical_signature_checks,
            work.post_quantum_signature_checks
        ),
        (0, 0)
    );
    assert_eq!((stored_documents(&node), admitted_count(&node)), (0, 1));
}
