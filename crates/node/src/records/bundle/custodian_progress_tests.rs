// SPDX-License-Identifier: AGPL-3.0-only
//! The custodian lookup makes progress while writes wait for the database:
//! a lookup is asked for every `ReserveIntro`, `PutIntro` and
//! `ReadIntro`, inside the intro service's lock, so it must not queue behind a
//! write that holds the mutex of a store's write connection while it waits for
//! the database lock (up to the busy timeout).
//!
//! The test is a progress property, not a speed claim: it measures no
//! duration. It holds the database write lock on another handle, starts two
//! writes (a prekey batch and a `DeviceList`), and runs the lookup only after
//! both have signalled that they hold their store's write mutex
//! ([`probe::install_when_writer_held`]). A writer that is late therefore
//! delays the lookup instead of weakening the test.
//!
//! This lives in the crate and not in `tests/integration` because the signal is
//! a test-build hook: the product build has no call to it.

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use super::BundleStore as _;
use super::test_support::{Device, Node, batch_for, fresh_keys, set_of};
use crate::records::device_list::{DeviceListStore as _, PublishOutcome};
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::probe;

/// The longest the test waits for a writer to reach its mutex. The wait ends
/// the moment the signal arrives, so this only stops a hang.
const HANG_GUARD: Duration = Duration::from_secs(30);

#[test]
fn the_custodian_lookup_does_not_wait_for_a_write_that_waits_for_the_database() {
    let node = Node::new();
    let alice_device = Device::new(1);
    node.alice_list(1, &set_of(&[&alice_device]));
    node.fill_pool(&alice_device, 1, 5);
    let bob_device = Device::new(1);
    node.bob_list(1, &set_of(&[&bob_device]));
    let bobs_batch = batch_for(&node.peer, &node.bob, &bob_device, 1, fresh_keys(5));
    let bobs_list = node.bob.device_list(2, &set_of(&[&bob_device]));

    let blocker = node.raw();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (held, writer_held) = mpsc::channel::<()>();
    thread::scope(|scope| {
        let prekeys = scope.spawn({
            let held = held.clone();
            let node = &node;
            move || {
                let _signal = probe::install_when_writer_held(move || {
                    let _ = held.send(());
                });
                node.store.publish_prekeys(&bobs_batch)
            }
        });
        let device_list = scope.spawn({
            let node = &node;
            move || {
                let _signal = probe::install_when_writer_held(move || {
                    let _ = held.send(());
                });
                node.lists.publish(&bobs_list)
            }
        });
        for writer in ["prekey batch", "device list"] {
            writer_held
                .recv_timeout(HANG_GUARD)
                .unwrap_or_else(|_| panic!("the {writer} write never reached its write mutex"));
        }

        let custodian = node
            .store
            .custodian_key(&node.alice.account_id_bytes(), alice_device.device_id())
            .unwrap();

        assert_eq!(
            custodian.map(|key| key.serialize()),
            Some(alice_device.public.serialize())
        );
        // The writes really were stuck while the lookup was answered. The lock
        // is released only after the lookup returned, so a lookup that queued
        // behind a writer comes back only when the busy timeout (production, 5
        // s) ended that writer: it is finished here and the test fails.
        assert!(
            !prekeys.is_finished() && !device_list.is_finished(),
            "the lookup returned only after a writer gave up on the database lock"
        );
        blocker.execute_batch("ROLLBACK").unwrap();
        // With the lock free both writes are accepted: a writer that gave up on
        // it answers with an error whatever the speed of the machine.
        assert!(matches!(
            prekeys.join().unwrap().unwrap(),
            PrekeyPublishOutcome::Stored { .. }
        ));
        assert!(matches!(
            device_list.join().unwrap().unwrap(),
            PublishOutcome::Accepted { .. }
        ));
    });
}
