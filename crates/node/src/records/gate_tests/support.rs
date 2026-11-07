// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures of the gate tests: a small gate, a way to fill it with real
//! verifications, and the assertions on what a refused request did.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::profile::VerifiedProfile;
use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_crypto::work_count;

use crate::records::RecordStoreError;
use crate::records::bundle::test_support::{Node, users_limits};
use crate::records::bundle::{BundlePurge, SqliteBundleStore};
use crate::records::device_list::SqliteDeviceListStore;
use crate::records::identity_doc::SqliteIdentityDocStore;
use crate::records::probe;

/// Permits of the small gate of these tests.
pub(super) const LIMIT: usize = 1;
/// Waiting places of the small gate of these tests.
pub(super) const QUEUE: usize = 1;

/// The longest a wait for the gate's counts lasts. The wait ends the moment the
/// count is reached, so this only stops a hang.
pub(super) const HANG_GUARD: Duration = Duration::from_secs(30);

/// A gate with `limit` permits and `queue` waiting places.
pub(crate) fn gate_of(limit: usize, queue: usize) -> Arc<VerificationGate> {
    let size = |count: usize| NonZeroUsize::new(count).unwrap();
    Arc::new(VerificationGate::for_tests(size(limit), size(queue)))
}

/// A node whose stores share a gate of [`LIMIT`] permits and [`QUEUE`] places.
pub(super) fn tiny_node() -> Node {
    Node::with_gate(users_limits(), gate_of(LIMIT, QUEUE))
}

/// Returns when `condition` holds; the only deadline is [`HANG_GUARD`].
pub(super) fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + HANG_GUARD;
    while !condition() {
        assert!(Instant::now() < deadline, "hang guard: {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// Verifications held on other threads until it is dropped: every permit of the
/// gate and every place of its queue. A request made on the test thread while
/// it is alive finds the gate full.
pub(crate) struct Saturated {
    releases: Vec<mpsc::Sender<()>>,
    threads: Vec<JoinHandle<()>>,
}

impl Saturated {
    /// Takes `permits` more permits of `gate`, then fills its `queue` places,
    /// with verifications of `record` (a valid `Profile` of the account of
    /// `keys`). Permits held by others when it starts stay held: the gate is
    /// full when `permits` is what is left of its limit.
    pub(crate) fn of(
        gate: &Arc<VerificationGate>,
        permits: usize,
        queue: usize,
        keys: &AccountKeys,
        record: &[u8],
    ) -> Self {
        let mut saturated = Self {
            releases: Vec::new(),
            threads: Vec::new(),
        };
        let permits_out_when_full = gate.permits_out_for_tests() + permits;
        for _ in 0..permits {
            saturated.hold(gate, keys, record);
        }
        wait_until("every permit is held", || {
            gate.permits_out_for_tests() == permits_out_when_full
        });
        for _ in 0..queue {
            saturated.hold(gate, keys, record);
        }
        wait_until("the queue is full", || gate.queued_for_tests() == queue);
        saturated
    }

    /// One more holder: it verifies `record` through its own slot, which takes a
    /// permit (or waits for one), and keeps the slot until the release.
    fn hold(&mut self, gate: &Arc<VerificationGate>, keys: &AccountKeys, record: &[u8]) {
        let (release, released) = mpsc::channel::<()>();
        let (gate, keys, record) = (gate.clone(), keys.clone(), record.to_vec());
        self.threads.push(thread::spawn(move || {
            let mut slot = gate.slot();
            VerifiedProfile::verify_gated(&record, &keys, None, &mut slot)
                .expect("the record of a holder verifies");
            // `recv` returns when the sender is dropped: the release.
            let _ = released.recv();
        }));
        self.releases.push(release);
    }
}

impl Drop for Saturated {
    fn drop(&mut self) {
        self.releases.clear();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Fills the gate of `node` (made by [`tiny_node`]).
pub(super) fn saturate(node: &Node) -> Saturated {
    Saturated::of(
        &node.gate,
        LIMIT,
        QUEUE,
        &node.alice.keys(),
        &node.alice.profile(1, "holder"),
    )
}

/// Forgets the signature counts of this thread: call it after the fixtures
/// signed and verified, right before the request under test.
pub(super) fn reset_counts() {
    work_count::reset();
}

/// The request under test checked no signature, neither classical nor
/// ML-DSA.
pub(super) fn assert_no_signature_checked() {
    let counts = work_count::take();
    assert_eq!(
        (
            counts.classical_signature_checks,
            counts.post_quantum_signature_checks
        ),
        (0, 0),
        "a signature was checked"
    );
}

/// `result` is the drop of a request by a full gate, not an answer and not a
/// failure of the node.
pub(super) fn assert_busy<T>(result: &Result<T, RecordStoreError>) {
    assert!(
        matches!(result, Err(RecordStoreError::VerificationsBusy)),
        "the gate was full, so the request must be dropped"
    );
}

/// Runs `work` on its own thread (the probe hooks and the signature counts
/// belong to a thread) and returns its result; fails when it has not finished
/// after [`HANG_GUARD`], as a request that waits for a permit it must not wait
/// for would never finish.
pub(super) fn within_the_hang_guard<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (done, finished) = mpsc::channel();
    let handle = thread::spawn(move || {
        let _ = done.send(work());
    });
    let result = finished
        .recv_timeout(HANG_GUARD)
        .expect("the request did not finish: it waits for a permit");
    handle.join().expect("the request thread panicked");
    result
}

/// The stores of a node that restarted: nothing is in memory, so a lookup of
/// keys would verify the stored document.
pub(super) struct ColdStores {
    pub(super) lists: Arc<SqliteDeviceListStore>,
    pub(super) bundles: SqliteBundleStore,
    pub(super) docs: Arc<SqliteIdentityDocStore>,
}

pub(super) fn cold_stores(node: &Node) -> ColdStores {
    let docs = Arc::new(SqliteIdentityDocStore::open(&node.path, node.gate.clone()).unwrap());
    let lists = Arc::new(
        SqliteDeviceListStore::open(
            &node.path,
            docs.clone(),
            Arc::new(BundlePurge),
            node.gate.clone(),
        )
        .unwrap(),
    );
    let bundles = SqliteBundleStore::open(
        &node.path,
        docs.clone(),
        lists.clone(),
        &node.peer,
        users_limits(),
        node.gate.clone(),
    )
    .unwrap();
    ColdStores {
        lists,
        bundles,
        docs,
    }
}

/// Runs `publish` on its own thread inside the hang guard, and reports with
/// its answer how many permits were out each time the store reached its
/// signature checks (the last time): one means the cold lookup of the keys and
/// the record verification share a permit, because two would wait for each
/// other on a gate of one permit and the guard would fail the test.
pub(super) fn publish_within_the_guard<T: Send + 'static>(
    gate: &Arc<VerificationGate>,
    publish: impl FnOnce() -> T + Send + 'static,
) -> (T, usize) {
    let gate = gate.clone();
    within_the_hang_guard(move || {
        let seen = Arc::new(AtomicUsize::new(usize::MAX));
        let _hook = probe::install({
            let (gate, seen) = (gate.clone(), seen.clone());
            move || seen.store(gate.permits_out_for_tests(), Ordering::SeqCst)
        });
        let outcome = publish();
        (outcome, seen.load(Ordering::SeqCst))
    })
}
