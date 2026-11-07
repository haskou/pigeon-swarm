// SPDX-License-Identifier: AGPL-3.0-only
//! How long a request keeps its one permit (holder cases 35 to 39): through the
//! commit on path 1 (identity doc, profile, device list), where the re-decide
//! under the write lock reuses it and never waits; until just before the write
//! lock on path 2 (bundle, prekey batch); and never past the limit.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use pigeon_crypto::work_count;

use super::support::{
    HANG_GUARD, Saturated, gate_of, reset_counts, tiny_node, within_the_hang_guard,
};
use crate::records::RecordPublishOutcome;
use crate::records::bundle::test_support::{
    Device, Node, bundle_bytes, fresh_keys, set_of, users_limits,
};
use crate::records::bundle::{BundlePublishOutcome, BundleStore as _};
use crate::records::fixtures::{Signature, doc_with_bad_signature, profile_with_bad_signature};
use crate::records::identity_doc::IdentityDocStore as _;
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::probe;
use crate::records::profile::{ProfileStore as _, SqliteProfileStore};

/// The permits of the node of the overtaking test: the overtaken write holds
/// one, and the overtaking write takes the other while that is out.
const OVERTAKING_LIMIT: usize = 2;

/// Publishers at once in the test of the limit.
const PUBLISHERS: usize = 6;

/// The permits of the node of that test.
const PUBLISHING_LIMIT: usize = 2;

#[test]
fn an_overtaken_write_decides_again_without_waiting_for_a_permit() {
    let node = Node::with_gate(users_limits(), gate_of(OVERTAKING_LIMIT, 1));
    let profiles = Arc::new(
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap(),
    );
    let overtaken = node.alice.profile(5, "Overtaken");
    let overtaking = node.alice.profile(3, "Overtaking");
    let (keys, holder_record) = (node.alice.keys(), node.alice.profile(1, "holder"));
    let saturated = Arc::new(Mutex::new(None::<Saturated>));
    let (done, finished) = mpsc::channel();
    let publisher = thread::spawn({
        let (profiles, gate, saturated) = (profiles.clone(), node.gate.clone(), saturated.clone());
        move || {
            let once = AtomicBool::new(false);
            let _hook = probe::install_after_decision({
                let profiles = profiles.clone();
                move || {
                    if once.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    // The write that overtakes takes a permit of its own while
                    // the overtaken one holds its permit, and returns it with its
                    // commit.
                    assert_eq!(
                        profiles.publish(&overtaking).unwrap(),
                        RecordPublishOutcome::Accepted { version: 3 }
                    );
                    // Now fill the gate: a holder takes the last permit and one
                    // request waits. The overtaken write must still go on.
                    *saturated.lock().unwrap() =
                        Some(Saturated::of(&gate, 1, 1, &keys, &holder_record));
                }
            });
            work_count::reset();
            let outcome = profiles.publish(&overtaken);
            let _ = done.send((outcome, work_count::take()));
        }
    });

    let received = finished.recv_timeout(HANG_GUARD);
    // A re-decide that waited for a permit never ends on its own: release the
    // gate so that the thread can end, then report it.
    if received.is_err() {
        drop(saturated.lock().unwrap().take());
    }
    publisher.join().unwrap();
    let (outcome, counts) = received.expect("the overtaken write waited for a permit");

    assert_eq!(
        outcome.unwrap(),
        RecordPublishOutcome::Accepted { version: 5 }
    );
    // The overtaken write verified before the lock and again under it, and the
    // overtaking write once: three ML-DSA checks, and no permit was asked for
    // twice.
    assert_eq!(counts.post_quantum_signature_checks, 3);
    drop(saturated.lock().unwrap().take());
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}

#[test]
fn an_identity_doc_update_holds_one_permit_through_both_of_its_verifications() {
    // One permit only: a request that asked for a second one, for the stored
    // document and again for the received one, would wait for itself.
    let node = tiny_node();
    let update = node.alice.doc(2);
    let docs = node.docs.clone();

    let (outcome, counts) = within_the_hang_guard(move || {
        work_count::reset();
        let outcome = docs.publish(&update);
        (outcome, work_count::take())
    });

    assert_eq!(
        outcome.unwrap(),
        RecordPublishOutcome::Accepted { version: 2 }
    );
    assert_eq!(counts.post_quantum_signature_checks, 2);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}

/// The permits out each time a store holds the mutex of its write connection,
/// the last time: what the request still holds when it goes for the write lock.
fn permits_out_at_the_write_lock(node: &Node) -> (Arc<AtomicUsize>, probe::Installed) {
    let seen = Arc::new(AtomicUsize::new(usize::MAX));
    let hook = probe::install_when_writer_held({
        let (gate, seen) = (node.gate.clone(), seen.clone());
        move || seen.store(gate.permits_out_for_tests(), Ordering::SeqCst)
    });
    (seen, hook)
}

#[test]
fn a_bundle_gives_its_permit_back_before_the_write_lock() {
    let node = tiny_node();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let update = bundle_bytes(&node.alice, &device, 1);
    let (seen, _hook) = permits_out_at_the_write_lock(&node);

    let outcome = node.store.publish_bundle(&update).unwrap();

    assert_eq!(outcome, BundlePublishOutcome::Accepted { version: 1 });
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[test]
fn a_prekey_batch_gives_its_permit_back_before_the_write_lock() {
    let node = tiny_node();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    node.publish_bundle(&device, 1);
    let request = node.batch(&device, 1, fresh_keys(3));
    let (seen, _hook) = permits_out_at_the_write_lock(&node);

    let outcome = node.store.publish_prekeys(&request).unwrap();

    assert!(matches!(outcome, PrekeyPublishOutcome::Stored { .. }));
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[test]
fn a_profile_keeps_its_permit_until_it_is_stored() {
    let node = tiny_node();
    let profiles =
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap();
    let record = node.alice.profile(1, "Alice");
    let (seen, _hook) = permits_out_at_the_write_lock(&node);

    let outcome = profiles.publish(&record).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}

#[test]
fn a_forged_classical_signature_spends_no_ml_dsa_under_its_permit() {
    let node = tiny_node();
    let profiles =
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap();
    let forged = profile_with_bad_signature(&node.alice.profile(1, "Forged"), Signature::Classical);
    reset_counts();

    let outcome = profiles.publish(&forged).unwrap();

    let counts = work_count::take();
    assert!(matches!(outcome, RecordPublishOutcome::Invalid(_)));
    assert_eq!(counts.classical_signature_checks, 1);
    assert_eq!(counts.post_quantum_signature_checks, 0);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}

#[test]
fn a_forged_classical_signature_on_an_identity_doc_spends_no_ml_dsa_not_even_on_the_stored_document()
 {
    let node = tiny_node();
    let forged = doc_with_bad_signature(&node.alice.doc(2), Signature::Classical);
    let docs = node.docs.clone();

    // The same post-quantum key as the stored document, above its floor: the
    // received document is verified first, so the stored one is never reached.
    let (outcome, counts) = within_the_hang_guard(move || {
        work_count::reset();
        let outcome = docs.publish(&forged);
        (outcome, work_count::take())
    });

    assert!(matches!(outcome.unwrap(), RecordPublishOutcome::Invalid(_)));
    assert_eq!(counts.classical_signature_checks, 1);
    assert_eq!(counts.post_quantum_signature_checks, 0);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}

#[test]
fn permits_out_never_pass_the_limit_under_many_publishers() {
    let node = Node::with_gate(users_limits(), gate_of(PUBLISHING_LIMIT, PUBLISHERS));
    let profiles = Arc::new(
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap(),
    );
    let records: Vec<Vec<u8>> = (1..=6)
        .map(|version| node.alice.profile(version, "Alice"))
        .collect();
    assert_eq!(records.len(), PUBLISHERS);
    let finished = Arc::new(AtomicBool::new(false));
    let highest = Arc::new(AtomicUsize::new(0));
    let sampler = thread::spawn({
        let (gate, finished, highest) = (node.gate.clone(), finished.clone(), highest.clone());
        move || {
            while !finished.load(Ordering::SeqCst) {
                highest.fetch_max(gate.permits_out_for_tests(), Ordering::SeqCst);
                thread::yield_now();
            }
        }
    });

    let publishers: Vec<_> = records
        .into_iter()
        .map(|record| {
            let profiles = profiles.clone();
            thread::spawn(move || profiles.publish(&record).map(|_| ()))
        })
        .collect();
    for publisher in publishers {
        publisher.join().unwrap().unwrap();
    }
    finished.store(true, Ordering::SeqCst);
    sampler.join().unwrap();

    assert!(highest.load(Ordering::SeqCst) <= PUBLISHING_LIMIT);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}
