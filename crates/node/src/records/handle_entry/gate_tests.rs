// SPDX-License-Identifier: AGPL-3.0-only
//! A handle record that reaches the signatures takes a permit of the node's
//! verification gate; a full gate drops it with no signature checked and nothing
//! stored, and the same record is taken once the gate has room (ADR 0014 4.5).

use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_crypto::work_count;
use pigeon_proto::handle_entry::HandleKind;

use super::fixtures::{NOW, Node, alice, bob, default_config, entry, network};
use super::publication::HandlePublication;
use super::{HandlePublish, HandlePublishOutcome, HandleStore as _};
use crate::records::RecordStoreError;
use crate::records::fixtures::open_admission;

const HANG_GUARD: Duration = Duration::from_secs(30);

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + HANG_GUARD;
    while !condition() {
        assert!(Instant::now() < deadline, "hang guard: {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_full_gate_drops_a_handle_record_before_any_signature_and_the_same_record_is_taken_after() {
    let one = NonZeroUsize::MIN;
    let gate = std::sync::Arc::new(VerificationGate::for_tests(one, one));
    let node = Node::with_gate(open_admission(10, &["net"]), default_config(), gate.clone());
    let holders = [
        entry(&alice(), HandleKind::Entry, "holder_one", 1, NOW),
        entry(&bob(), HandleKind::Entry, "holder_two", 1, NOW),
    ];
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let network = network();

    let (release, released) = mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    thread::scope(|scope| {
        for held in &holders {
            let (gate, store, network, released) = (&gate, &node.store, &network, &released);
            scope.spawn(move || {
                let request = HandlePublish {
                    index_kind: IndexKind::Name,
                    network_id: network,
                    index_key: held.name_key,
                    record: held.bytes(IndexKind::Name),
                };
                let pending = HandlePublication::of(store, &request, NOW)
                    .expect("steps 1 to 8")
                    .pending()
                    .expect("pending");
                let mut slot = gate.slot();
                pending
                    .verify_signatures_gated(&mut slot)
                    .expect("a holder verifies");
                // Holds the permit until the sender is dropped.
                let _ = released.lock().expect("lock").recv();
            });
        }
        wait_until("one permit out and one place taken", || {
            gate.permits_out_for_tests() == 1 && gate.queued_for_tests() == 1
        });
        work_count::reset();
        let dropped = node.store.publish(&HandlePublish {
            index_kind: IndexKind::Name,
            network_id: &network,
            index_key: record.name_key,
            record: record.bytes(IndexKind::Name),
        });
        let work = work_count::take();
        assert!(matches!(dropped, Err(RecordStoreError::VerificationsBusy)));
        assert_eq!(work.classical_signature_checks, 0);
        assert_eq!(work.post_quantum_signature_checks, 0);
        drop(release);
    });

    assert_eq!(
        node.publish(IndexKind::Name, &record),
        HandlePublishOutcome::Stored { version: 1 }
    );
}
