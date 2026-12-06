// SPDX-License-Identifier: AGPL-3.0-only
//! A write that was decided outside the locks and is overtaken before it takes
//! the write lock is decided again on the row it finds (ADR 0014 section 2.5
//! step 6). Without that, a decision made on an older row would overwrite the
//! newer record and lower the floor.
//!
//! The overtaking write is published from the probe hook, which runs after the
//! first write read its row and before it decides.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::bundle::test_support::{Device, Node, set_of};
use super::device_list::{DeviceListStore as _, PublishOutcome};
use super::identity_doc::IdentityDocStore as _;
use super::probe;
use super::profile::{ProfileStore as _, SqliteProfileStore};
use super::versioned::RecordPublishOutcome;

/// Runs `overtake` the first time a store on this thread reaches a decision.
fn once_when_deciding(overtake: impl Fn() + 'static) -> probe::Installed {
    let done = AtomicBool::new(false);
    probe::install(move || {
        if !done.swap(true, Ordering::SeqCst) {
            overtake();
        }
    })
}

#[test]
fn a_device_list_overtaken_before_the_lock_is_stale_and_does_not_lower_the_floor() {
    let node = Node::new();
    let (first, second) = (Device::new(1), Device::new(2));
    let overtaking = node.alice.device_list(2, &set_of(&[&first, &second]));
    let _hook = once_when_deciding({
        let (lists, overtaking) = (node.lists.clone(), overtaking.clone());
        move || {
            assert_eq!(
                lists.publish(&overtaking).unwrap(),
                PublishOutcome::Accepted { version: 2 }
            );
        }
    });

    let outcome = node
        .lists
        .publish(&node.alice.device_list(1, &set_of(&[&first])))
        .unwrap();

    assert_eq!(outcome, PublishOutcome::Stale { current: 2 });
    assert_eq!(
        node.lists.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(overtaking)
    );
}

#[test]
fn a_profile_overtaken_before_the_lock_is_stale_and_does_not_lower_the_floor() {
    let node = Node::new();
    let profiles = Arc::new(
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap(),
    );
    let overtaking = node.alice.profile(2, "Newer");
    let _hook = once_when_deciding({
        let (profiles, overtaking) = (profiles.clone(), overtaking.clone());
        move || {
            assert_eq!(
                profiles.publish(&overtaking).unwrap(),
                RecordPublishOutcome::Accepted { version: 2 }
            );
        }
    });

    let outcome = profiles.publish(&node.alice.profile(1, "Older")).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Stale { current: 2 });
    assert_eq!(
        profiles.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(overtaking)
    );
}

#[test]
fn an_identity_doc_overtaken_before_the_lock_is_stale_and_does_not_lower_the_floor() {
    let node = Node::new();
    let overtaking = node.alice.doc(3, &[]);
    let _hook = once_when_deciding({
        let (docs, overtaking) = (node.docs.clone(), overtaking.clone());
        move || {
            assert_eq!(
                docs.publish(&overtaking).unwrap(),
                RecordPublishOutcome::Accepted { version: 3 }
            );
        }
    });

    let outcome = node.docs.publish(&node.alice.doc(2, &[])).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Stale { current: 3 });
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(overtaking)
    );
}
