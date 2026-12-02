// SPDX-License-Identifier: AGPL-3.0-only
//! Refusals of the plan and of the endings that a node able to serve a valid
//! but different list would otherwise get past: a read-back of other bytes, a standby key that
//! revokes another device, a lost answer read from a standby entry, a removed device that asks
//! the node anything at all, and a `STALE` answer to the recovery listing that no served list
//! backs.

use pigeon_crypto::identity_records::device_list::{DeviceSet, DeviceStatus};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::{Bench, Op, Scene, device, new_key};
use crate::{
    error::SdkError, linking::Publish, own_list::OwnListError,
    profile::own_observation::tests::key_larger_than,
};

#[tokio::test]
async fn a_valid_list_other_than_the_one_published_is_not_the_listing_read_back() {
    let mut bench = Bench::recovering();
    // A sibling re-signed the same devices one version above what this device
    // published: valid, and it lists the own key alone under its id.
    let mut devices = bench.verified(bench.first.clone()).devices().clone();
    devices
        .add(bench.scene.own_id(), bench.scene.own_key())
        .unwrap();
    let other = bench.scene.list(3, &devices);
    assert_eq!(
        bench
            .verified(other.clone())
            .devices()
            .status(&bench.scene.own_key()),
        Some(DeviceStatus::Active(bench.scene.own_id())),
        "the other list would confirm the listing if it were believed"
    );
    bench.node.serve_after_publish(vec![other.clone()]);

    let result = bench.list_recovering().await;

    assert_ne!(
        bench.node.published()[0],
        other,
        "the node serves bytes that were not published"
    );
    assert!(
        matches!(result, Err(OwnListError::Sdk(SdkError::NotServedBack))),
        "{:?}",
        result.err()
    );
    assert_eq!(
        bench.scene.profile.listing_unconfirmed(),
        Ok(true),
        "the mark stays: the node did not serve this device's list back"
    );
}

/// The check of the taken id comes first: a served list that shows another key under the id of
/// this device and is as full as a list can be is refused for the taken id, not for the join of it
/// with the kept list that the full list breaks later.
#[tokio::test]
async fn the_taken_id_is_refused_before_the_base_is_joined() {
    let mut bench = Bench::recovering();
    bench.scene.baseline();
    let mut devices = DeviceSet::new();
    devices.add(bench.scene.own_id(), new_key()).unwrap();
    for _ in 1..MAX_DEVICE_ENTRIES {
        let gone = new_key();
        devices.add(device(3), gone).unwrap();
        devices.revoke(&gone).unwrap();
    }
    bench.first = bench.scene.list(2, &devices);
    bench.node.serve(bench.first.clone());
    let served = bench.verified(bench.first.clone());
    let joined = bench
        .scene
        .profile
        .next_list_base(&bench.fixture.account_id, &[&served], None);
    assert!(
        joined.is_err(),
        "the join of the kept list and the served one refuses too, with an error of its own"
    );
    let published = bench.node.published().len();

    let result = bench.list_recovering().await;

    assert!(
        matches!(result, Err(OwnListError::DeviceIdTaken)),
        "{:?}",
        result.err()
    );
    assert_eq!(bench.node.published().len(), published, "nothing was sent");
}

#[tokio::test]
async fn a_device_that_a_served_list_puts_on_standby_revokes_no_other_device() {
    let mut bench = Bench::with_second().await;
    let second = bench.second.unwrap();
    // A sibling took this device's id with a larger key: the join of the kept
    // list and this one puts the own key on standby.
    let mut devices = DeviceSet::new();
    devices
        .add(
            bench.scene.own_id(),
            key_larger_than(&bench.scene.own_key()),
        )
        .unwrap();
    devices.add(device(2), second).unwrap();
    bench.node.serve(bench.scene.list(3, &devices));
    let kept = bench.kept_bytes();
    let published = bench.node.published().len();

    let result = bench.run(Op::RevokeDevice).await;

    assert!(
        matches!(result, Err(OwnListError::Sdk(SdkError::OwnKeyStandby))),
        "{:?}",
        result.err()
    );
    assert_eq!(bench.node.published().len(), published, "nothing was sent");
    assert_eq!(bench.kept_bytes(), kept, "nothing was kept");
}

#[tokio::test]
async fn a_lost_answer_is_not_read_as_taken_when_a_larger_key_holds_the_chosen_id() {
    let mut bench = Bench::with_second().await;
    let second = bench.second.unwrap();
    let key = new_key();
    // The linking gives `key` the lowest free id, 3. A sibling listed a larger
    // key under the same id, so `key` is on standby in the list the node serves.
    let chosen = device(3);
    let mut with_usurper = DeviceSet::new();
    with_usurper
        .add(bench.scene.own_id(), bench.scene.own_key())
        .unwrap();
    with_usurper.add(device(2), second).unwrap();
    let mut with_key = with_usurper.clone();
    with_usurper.add(chosen, key_larger_than(&key)).unwrap();
    with_key.add(chosen, key).unwrap();
    let both = with_usurper.merge(&with_key).unwrap();
    assert_eq!(both.status(&key), Some(DeviceStatus::Standby(chosen)));
    bench.node.script(&[Publish::Lost { stored: false }]);
    bench
        .node
        .serve_after_publish(vec![bench.scene.list(4, &both)]);
    let published = bench.node.published().len();

    let result = bench.link(key).await;

    let sent = bench.node.published();
    assert_eq!(sent.len() - published, 1, "one request was sent");
    assert_eq!(
        bench
            .verified(sent[published].clone())
            .devices()
            .status(&key),
        Some(DeviceStatus::Active(chosen)),
        "the linking asked for the id the larger key holds"
    );
    assert!(
        matches!(result, Err(OwnListError::OutcomeUnknown)),
        "{:?}",
        result.err()
    );
}

#[tokio::test]
async fn a_removed_device_asks_the_node_nothing_before_it_refuses_a_revocation() {
    // One bench for both operations: a refused one asks the node nothing.
    let scene = Scene::new();
    scene.remove_this_device();
    let first = scene.list(1, &scene.first_devices());
    let mut bench = Bench::around(scene, first);
    bench.second = Some(new_key());
    for op in [Op::RevokeDevice, Op::RevokeOwn] {
        let result = bench.run(op).await;

        assert!(
            matches!(result, Err(OwnListError::Sdk(SdkError::OwnDeviceRemoved))),
            "{op:?}: {:?}",
            result.err()
        );
        assert!(
            bench.node.requests().is_empty(),
            "{op:?}: not even a fetch left"
        );
    }
}

/// A `STALE` answer to the listing of a recovery that no served list backs
/// ends it without a second signature, and the profile stays marked unconfirmed:
/// the number the node reports is never signed (ADR 0014 section 2.9).
#[tokio::test]
async fn a_stale_answer_to_the_recovery_listing_that_no_served_list_backs_signs_nothing_more() {
    let cases = [
        // The report is a version no list the node serves has.
        ("a report no served list has", u64::MAX - 1, None),
        // The report is above the version of the newer list the node serves.
        ("a report above the served list", 9, Some(3)),
        // The report is no newer than the floor the device holds.
        ("a report no newer than the floor", 1, None),
    ];
    for (name, reported, served_version) in cases {
        let mut bench = Bench::recovering();
        bench.node.script(&[Publish::Stale(reported)]);
        if let Some(version) = served_version {
            let served = bench.sibling(version, &[]);
            bench.node.serve_when_stale(vec![served]);
        }

        let result = bench.list_recovering().await;

        assert!(
            matches!(result, Err(OwnListError::StaleNotConfirmed)),
            "{name}: {:?}",
            result.err()
        );
        assert_eq!(bench.node.published().len(), 1, "{name}: one list signed");
        assert_eq!(
            bench.scene.profile.listing_unconfirmed(),
            Ok(true),
            "{name}: the mark stays"
        );
    }
}
