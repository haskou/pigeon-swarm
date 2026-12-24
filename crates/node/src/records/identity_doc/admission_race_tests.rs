// SPDX-License-Identifier: AGPL-3.0-only
//! Two first documents must not both take the last place under
//! `max_identities`. Each test reaches the window where both writes have found a
//! free place (the count read before the lock) and neither has the write lock;
//! the quota is decided again inside the write transaction.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use super::{AdmissionRefusal, IdentityDocStore as _};
use crate::records::RecordPublishOutcome;
use crate::records::fixtures::{Directory, SEED_CAROL, closed_serving, open_admission};
use crate::records::probe;
use pigeon_crypto::mothers::Account;

const SERVED: &str = "public";

fn admitted_count(node: &Directory) -> i64 {
    node.raw()
        .query_row("SELECT count(*) FROM admitted_identities", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// The exact counter row that the quota is read from, not the table.
fn admitted_counter_row(node: &Directory) -> i64 {
    node.raw()
        .query_row(
            "SELECT admitted FROM admitted_identity_counter WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn stored_documents(node: &Directory) -> i64 {
    node.raw()
        .query_row("SELECT count(*) FROM identity_docs", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn a_place_taken_between_the_decision_and_the_lock_is_not_given_twice() {
    let node = Directory::with_admission(open_admission(1, &[SERVED]));
    let alice_doc = node.alice.doc(1, &[SERVED]);
    // Bob decided on a free place; before he has the lock, Alice takes it.
    let _window = {
        let docs = node.docs.clone();
        probe::install_after_decision(move || {
            let outcome = docs.publish_from_client(&alice_doc).unwrap();
            assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
        })
    };

    let outcome = node
        .docs
        .publish_from_client(&node.bob.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Refused(AdmissionRefusal::QuotaExceeded)
    );
    assert_eq!(node.docs.fetch(&node.bob.account_id_bytes()).unwrap(), None);
    assert!(
        node.docs
            .fetch(&node.alice.account_id_bytes())
            .unwrap()
            .is_some()
    );
    assert_eq!(admitted_count(&node), 1);
}

#[test]
fn concurrent_first_documents_fill_exactly_max_identities() {
    for _ in 0..3 {
        let node = Directory::with_admission(open_admission(2, &[SERVED]));
        let carol = Account::of(SEED_CAROL);
        let documents = [
            node.alice.doc(1, &[SERVED]),
            node.bob.doc(1, &[SERVED]),
            carol.doc(1, &[SERVED]),
        ];
        // All three have decided on a free place before any of them has the lock.
        let at_the_window = Arc::new(Barrier::new(documents.len()));

        let outcomes: Vec<RecordPublishOutcome> = thread::scope(|scope| {
            let handles: Vec<_> = documents
                .iter()
                .map(|document| {
                    let (docs, at_the_window) = (node.docs.clone(), at_the_window.clone());
                    scope.spawn(move || {
                        let _window = probe::install_after_decision(move || {
                            let _ = at_the_window.wait();
                        });
                        docs.publish_from_client(document).unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });

        let accepted = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, RecordPublishOutcome::Accepted { .. }))
            .count();
        let over_quota = outcomes
            .iter()
            .filter(|outcome| {
                **outcome == RecordPublishOutcome::Refused(AdmissionRefusal::QuotaExceeded)
            })
            .count();
        assert_eq!((accepted, over_quota), (2, 1), "{outcomes:?}");
        assert_eq!(stored_documents(&node), 2);
        assert_eq!(admitted_count(&node), 2);
        // The quota is decided on the counter row, so it must equal the table
        // it counts after every interleaving.
        assert_eq!(admitted_counter_row(&node), admitted_count(&node));
    }
}

#[test]
fn an_account_removed_before_the_lock_is_admitted_again_only_under_the_policy() {
    // Alice's update was decided as an update of a known account; her account is
    // removed before the lock, so the write is a first document after all and
    // meets the switch, which is off.
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[SERVED])).unwrap();
    let docs = node.docs.clone();
    let alice = node.alice.account_id_bytes();
    let _window = probe::install_after_decision(move || {
        let _ = docs.remove_account(&alice).unwrap();
    });

    let outcome = node
        .docs
        .publish_from_client(&node.alice.doc(2, &[SERVED]))
        .unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Refused(AdmissionRefusal::RegistrationClosed)
    );
    assert_eq!(stored_documents(&node), 0);
}

#[test]
fn a_place_lost_between_the_decision_and_the_lock_keeps_a_first_document_out_of_a_closed_node() {
    let node = Directory::with_admission(closed_serving(&[SERVED]));
    node.hold_place_by_username(&node.alice);
    let decided = Arc::new(AtomicBool::new(false));
    let _window = {
        let (docs, decided) = (node.docs.clone(), Arc::clone(&decided));
        let alice = node.alice.account_id_bytes();
        probe::install_after_decision(move || {
            decided.store(true, Ordering::Relaxed);
            let _ = docs.remove_account(&alice).unwrap();
        })
    };

    let outcome = node
        .docs
        .publish_from_client(&node.alice.doc(1, &[SERVED]))
        .unwrap();

    assert_eq!(
        (decided.load(Ordering::Relaxed), outcome),
        (
            true,
            RecordPublishOutcome::Refused(AdmissionRefusal::RegistrationClosed)
        ),
        "decided to store, then refused"
    );
    assert_eq!((stored_documents(&node), admitted_count(&node)), (0, 0));
}
