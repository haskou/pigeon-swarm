// SPDX-License-Identifier: AGPL-3.0-only
//! One publisher must not starve the others (PS-370; the PS-309 and PS-351
//! reviews): signature checks and busy waits of one write must not hold what
//! the work of other accounts needs.
//!
//! Two properties, each a test per store:
//!
//! - **Verification holds no lock.** At the point where a store checks the
//!   signatures of a record, another thread publishes for another account and
//!   fetches, through the same stores, and finishes within a bound
//!   ([`probe`](super::probe)). A store that verified under its mutex or under
//!   the database write lock would leave that thread waiting.
//! - **Reads do not queue behind a write.** A write that waits for the database
//!   write lock (held here by a writer on another handle, standing for a slow
//!   publisher or another process) leaves the fetches of every store free.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::bundle::test_support::{Device, Node, bundle_bytes, set_of, users_limits};
use super::bundle::{BundleFetchOutcome, BundlePublishOutcome, BundleStore as _};
use super::device_list::{DeviceListStore as _, PublishOutcome};
use super::identity_doc::IdentityDocStore as _;
use super::probe;
use super::profile::{ProfileStore as _, SqliteProfileStore};
use super::versioned::RecordPublishOutcome;
use pigeon_crypto::device::DeviceId;

/// How long the work of another account may take while a signature check is
/// running. A lock held through the check would never release it.
const OTHER_WORK_BOUND: Duration = Duration::from_secs(2);

/// How long a fetch may take while a write waits for the database lock; the
/// lock is held for [`WRITE_LOCK_HELD`].
const FETCH_BOUND: Duration = Duration::from_millis(750);

/// How long the write lock is held in the tests of the busy wait. Under the
/// busy timeout of the stores (5 seconds), so the waiting write still succeeds.
const WRITE_LOCK_HELD: Duration = Duration::from_millis(2500);

/// Runs `work` on another thread when the hook fires and records whether it
/// finished within [`OTHER_WORK_BOUND`].
struct OtherWork {
    finished_in_time: Arc<AtomicBool>,
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    _hook: probe::Installed,
}

impl OtherWork {
    fn when_a_signature_is_checked(work: impl FnOnce() + Send + 'static) -> Self {
        let finished_in_time = Arc::new(AtomicBool::new(false));
        let threads = Arc::new(Mutex::new(Vec::new()));
        let work = Mutex::new(Some(work));
        let hook = {
            let (finished_in_time, threads) = (finished_in_time.clone(), threads.clone());
            probe::install(move || {
                let Some(work) = work.lock().unwrap().take() else {
                    return;
                };
                let (done, waiting) = std::sync::mpsc::channel();
                let handle = thread::spawn(move || {
                    work();
                    let _ = done.send(());
                });
                threads.lock().unwrap().push(handle);
                if waiting.recv_timeout(OTHER_WORK_BOUND).is_ok() {
                    finished_in_time.store(true, Ordering::SeqCst);
                }
            })
        };
        Self {
            finished_in_time,
            threads,
            _hook: hook,
        }
    }

    /// Whether the other work finished while the check was running; waits for
    /// the other thread, so nothing outlives the test.
    fn finished_in_time(self) -> bool {
        let handles: Vec<_> = self.threads.lock().unwrap().drain(..).collect();
        for handle in handles {
            // A panic of the other thread (a lock timeout) is the same finding
            // as a timeout of the wait: the assertion that follows reports it.
            let _ = handle.join();
        }
        self.finished_in_time.load(Ordering::SeqCst)
    }
}

/// Bob's work: a `DeviceList` publish, `on_the_same_store` (Bob's publish on
/// the store that is checking Alice's signature), then a fetch of Alice's list,
/// bundle and document, all through the stores of `node`.
fn bobs_work<Same: FnOnce() + Send + 'static>(
    node: &Node,
    bobs_device: &Device,
    on_the_same_store: Same,
) -> impl FnOnce() + Send + use<Same> {
    let lists = node.lists.clone();
    let docs = node.docs.clone();
    let bundles = Arc::new(node.restarted_store(users_limits()));
    let bob_list = node.bob.list(1, &set_of(&[bobs_device]));
    let alice = node.alice.bytes();
    move || {
        assert!(matches!(
            lists.publish(&bob_list).unwrap(),
            PublishOutcome::Accepted { .. }
        ));
        on_the_same_store();
        let _ = lists.fetch(&alice).unwrap();
        let _ = docs.fetch(&alice).unwrap();
        let outcome = bundles
            .fetch_bundle(&alice, DeviceId::new(1).unwrap(), None, Instant::now())
            .unwrap();
        assert!(matches!(outcome, BundleFetchOutcome::NotFound));
    }
}

#[test]
fn a_device_list_is_verified_without_holding_any_lock() {
    let node = Node::new();
    let other = OtherWork::when_a_signature_is_checked(bobs_work(&node, &Device::new(1), || {}));

    let outcome = node
        .lists
        .publish(&node.alice.list(1, &set_of(&[&Device::new(1)])))
        .unwrap();

    assert!(matches!(outcome, PublishOutcome::Accepted { .. }));
    assert!(
        other.finished_in_time(),
        "Bob's publish and fetches waited for Alice's signature check"
    );
}

#[test]
fn a_profile_is_verified_without_holding_any_lock() {
    let node = Node::new();
    let profiles = Arc::new(SqliteProfileStore::open(&node.path, node.docs.clone()).unwrap());
    let bobs_profile = node.bob.profile(1, "Bob");
    let other = OtherWork::when_a_signature_is_checked(bobs_work(&node, &Device::new(1), {
        let profiles = profiles.clone();
        move || {
            assert_eq!(
                profiles.publish(&bobs_profile).unwrap(),
                RecordPublishOutcome::Accepted { version: 1 }
            );
        }
    }));

    let outcome = profiles.publish(&node.alice.profile(1, "Alice")).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert!(
        other.finished_in_time(),
        "Bob's publish and fetches waited for Alice's signature check"
    );
}

#[test]
fn an_identity_doc_is_verified_without_holding_any_lock() {
    let node = Node::new();
    let bobs_doc = node.bob.doc(2);
    let other = OtherWork::when_a_signature_is_checked(bobs_work(&node, &Device::new(1), {
        let docs = node.docs.clone();
        move || {
            assert_eq!(
                docs.publish(&bobs_doc).unwrap(),
                RecordPublishOutcome::Accepted { version: 2 }
            );
        }
    }));

    let outcome = node.docs.publish(&node.alice.doc(2)).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 2 });
    assert!(
        other.finished_in_time(),
        "Bob's publish and fetches waited for Alice's signature check"
    );
}

#[test]
fn a_bundle_is_verified_without_holding_any_lock() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let bundles = Arc::new(node.restarted_store(users_limits()));
    let bobs_device = Device::new(2);
    let bobs_bundle = bundle_bytes(&node.bob, &bobs_device, 1);
    let other = OtherWork::when_a_signature_is_checked(bobs_work(&node, &bobs_device, {
        let bundles = bundles.clone();
        move || {
            assert_eq!(
                bundles.publish_bundle(&bobs_bundle).unwrap(),
                BundlePublishOutcome::Accepted { version: 1 }
            );
        }
    }));

    let outcome = node
        .store
        .publish_bundle(&bundle_bytes(&node.alice, &device, 1))
        .unwrap();

    assert_eq!(outcome, BundlePublishOutcome::Accepted { version: 1 });
    assert!(
        other.finished_in_time(),
        "Bob's publish and fetches waited for Alice's signature check"
    );
}

/// A node that serves Alice's device 1, and a handle that holds the database
/// write lock for [`WRITE_LOCK_HELD`] while a write of Bob's waits for it.
#[test]
fn fetches_are_served_while_a_write_waits_for_the_database_lock() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    node.publish_bundle(&device, 1);
    let holder = node.raw();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let held_since = Instant::now();
    let lists = node.lists.clone();
    let bob_list = node.bob.list(1, &set_of(&[&Device::new(1)]));
    let waiting_write = thread::spawn(move || lists.publish(&bob_list).unwrap());
    // Long enough for the write to be past its checks and waiting for the lock.
    thread::sleep(Duration::from_millis(300));

    let started = Instant::now();
    let list = node.lists.fetch(&node.alice.bytes()).unwrap();
    let doc = node.docs.fetch(&node.alice.bytes()).unwrap();
    let bundle = node
        .store
        .fetch_bundle(
            &node.alice.bytes(),
            device.device_id(),
            None,
            Instant::now(),
        )
        .unwrap();
    let waited = started.elapsed();
    println!("three fetches took {waited:?} while a write waited for the lock");

    assert!(list.is_some() && doc.is_some());
    assert!(matches!(bundle, BundleFetchOutcome::Served { .. }));
    assert!(
        waited < FETCH_BOUND,
        "three fetches took {waited:?} while a write waited for the lock"
    );
    thread::sleep(WRITE_LOCK_HELD.saturating_sub(held_since.elapsed()));
    holder.execute_batch("COMMIT").unwrap();
    assert!(matches!(
        waiting_write.join().unwrap(),
        PublishOutcome::Accepted { .. }
    ));
}
