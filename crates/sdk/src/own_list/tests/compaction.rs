// SPDX-License-Identifier: AGPL-3.0-only
//! Every gated signer of the own list reaches the one compaction (spec
//! §3.10.4 point 7.4; `DeviceSet::add_compacting` through `sign_own_list`): at
//! the entry cap an addition (linking A9, a recovery listing) compacts with
//! the version of the base of its join as the floor, a revocation adds no
//! entry and never compacts, and a reconcile keeps the checkpoint it joins.
//! No signer path refuses an addition at the cap that a compaction can make
//! room for, and none signs a floor below the one it read.
//!
//! The lists at the cap hold 1 024 entries: the live devices and tombstones
//! first listed at v2 and above, below the served version 1 025.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::{Bench, Op, OwnListOperation, OwnListOutcome, publish_noting_the_keep};
use crate::{
    profile::own_observation::tests::{Scene, new_key},
    test_support::signing::{CheckpointEntry, live, tombstone},
};

/// The version of the lists at the cap.
const CAP_VERSION: u64 = 1_025;

/// `live_entries` and as many tombstones as fill the list to the cap, the
/// tombstones first listed at v2 and above (all below [`CAP_VERSION`]).
fn at_the_cap(scene: &Scene, live_entries: &[CheckpointEntry]) -> Vec<u8> {
    let mut entries = live_entries.to_vec();
    let tombstones = MAX_DEVICE_ENTRIES - live_entries.len();
    for index in 0..tombstones {
        let added_at = 2 + u64::try_from(index).unwrap();
        entries.push(tombstone(9, new_key(), added_at));
    }
    scene.checkpoint_list(CAP_VERSION, 0, 0, &entries)
}

/// This device's own entry, first listed at v1.
fn own_entry(scene: &Scene) -> CheckpointEntry {
    live(scene.own_id().get(), scene.own_key(), 1)
}

/// The last list the node was asked to take, verified.
fn last_published(bench: &Bench) -> pigeon_core::own_list::VerifiedOwnList {
    let bytes = bench
        .node
        .published()
        .pop()
        .expect("the operation published a list");
    bench.verified(bytes)
}

fn assert_published(outcome: &Result<OwnListOutcome, impl std::fmt::Debug>, what: &str) {
    assert!(
        matches!(outcome, Ok(OwnListOutcome::Published { .. })),
        "{what} must publish: {outcome:?}"
    );
}

#[tokio::test]
async fn a_linking_at_the_cap_compacts_with_the_base_version_as_floor() {
    let scene = Scene::new();
    scene.baseline();
    let served = at_the_cap(&scene, &[own_entry(&scene)]);
    let mut bench = Bench::around(scene, served);
    let linked: DeviceAuthPublicKey = new_key();

    let outcome = bench.link(linked).await;

    assert_published(&outcome, "an A9 at the cap");
    let published = last_published(&bench);
    let devices = published.devices();
    assert_eq!(
        devices.floor(),
        CAP_VERSION,
        "the floor is the base, not the new version"
    );
    assert_eq!(
        usize::try_from(devices.compacted_count()).unwrap(),
        MAX_DEVICE_ENTRIES - 1
    );
    assert!(devices.active().iter().any(|(_, key)| *key == linked));
    assert_eq!(published.list().held_entry_count(), 2);
}

#[tokio::test]
async fn a_recovery_listing_at_the_cap_compacts_with_the_base_version_as_floor() {
    let scene = Scene::new();
    let other = live(2, new_key(), 1);
    let served = at_the_cap(&scene, &[other]);
    let own_key = scene.own_key();
    let mut bench = Bench::around(scene, served);

    let outcome = bench.list_recovering().await;

    assert_published(&outcome, "a recovery listing at the cap");
    let published = last_published(&bench);
    let devices = published.devices();
    assert_eq!(devices.floor(), CAP_VERSION);
    assert_eq!(
        usize::try_from(devices.compacted_count()).unwrap(),
        MAX_DEVICE_ENTRIES - 1
    );
    assert!(devices.active().iter().any(|(_, key)| *key == own_key));
}

#[tokio::test]
async fn a_revocation_at_the_cap_never_compacts() {
    let scene = Scene::new();
    scene.baseline();
    let second = new_key();
    let served = at_the_cap(&scene, &[own_entry(&scene), live(2, second, 1)]);
    let mut bench = Bench::around(scene, served);
    bench.second = Some(second);

    let outcome = bench.run(Op::RevokeDevice).await;

    assert_published(&outcome, "a revocation at the cap");
    let published = last_published(&bench);
    assert_eq!(published.devices().floor(), 0, "a revocation adds no entry");
    assert_eq!(published.devices().compacted_count(), 0);
    assert_eq!(published.list().held_entry_count(), MAX_DEVICE_ENTRIES);
    assert!(published.devices().revoked().contains(&second));
}

#[tokio::test]
async fn a_reconcile_keeps_the_checkpoint_of_the_lists_it_joins() {
    let scene = Scene::new();
    scene.baseline();
    let (l, j) = (new_key(), new_key());
    let own = own_entry(&scene);
    let served = scene.checkpoint_list(20, 15, 1, &[own, live(2, l, 16)]);
    // A fork the node does not serve revoked J (first listed at v17, above
    // the floor): the reconcile must publish the join.
    let forked = scene.checkpoint_list(19, 0, 0, &[own, live(2, l, 16), tombstone(3, j, 17)]);
    let mut bench = Bench::around(scene, served);
    let received = vec![bench.verified(forked)];
    let spent = bench.spent();
    let subject = bench.fixture.subject();

    let outcome = publish_noting_the_keep(
        &mut bench.directory,
        &bench.scene.profile,
        &subject,
        OwnListOperation::Reconcile {
            spent,
            received: &received,
        },
    )
    .await;

    assert!(
        matches!(outcome, Ok(OwnListOutcome::Published { .. })),
        "the join differs from the served list: {:?}",
        outcome.err().map(|failure| failure.error)
    );
    let published = last_published(&bench);
    assert_eq!(published.devices().floor(), 15, "a floor is never lowered");
    assert_eq!(published.devices().compacted_count(), 1);
    assert!(published.devices().revoked().contains(&j));
}
