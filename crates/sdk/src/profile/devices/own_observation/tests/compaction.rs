// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice under a checkpoint floor (ADR 0027 section 2.10;
//! spec §3.10.8, rows D16 and D22): a floor-implied revocation raises its
//! notice like a tombstone; the commit that raises the floor drops the keys
//! below it from the observed set and from the anchor's T, deletes the
//! answered notices of those keys and folds their pending ones, those it
//! raises included, into the one pending aggregate `DeviceAddedAndRemoved` (a
//! count n, no key; one per key); a list whose `compacted_count` shows keys
//! this device never observed adds them to that aggregate, and a later one
//! adds to it again.
//!
//! This device's own key is first listed at v1 under its id; S, T, X and Y
//! are siblings that are added and revoked; Z is the key the compacting
//! device lists (id 3, at v8).

use std::collections::BTreeSet;

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{
        VerifiedDeviceList,
        observation::{
            notice::{NoticeAnswerState, OwnDeviceNoticeKind},
            observed_set::ObservedKeyState,
        },
    },
};
use pigeon_store::own_device_notices::{self, StoredNotice};

use super::{Scene, device, key_larger_than, new_key};
use crate::profile::devices::own_observation::{ChangeId, NoticeAnswer};
use crate::{
    error::SdkError,
    test_signing::{CheckpointEntry, live, tombstone},
};

impl Scene {
    /// This device's own entry, first listed at v1.
    fn own_entry(&self) -> CheckpointEntry {
        live(self.own_id().get(), self.own_key(), 1)
    }

    /// Receives `bytes`, which must be observed without an error.
    fn observe(&self, bytes: &[u8]) {
        let outcome = self.receive(bytes);
        assert!(outcome.is_ok(), "the list is observed: {outcome:?}");
    }

    /// Every stored notice, answered ones included.
    fn every_notice(&self) -> Vec<StoredNotice> {
        own_device_notices::notices(&self.profile.database).unwrap()
    }

    /// The aggregate notices (kind `DeviceAddedAndRemoved`, no key) still
    /// pending.
    fn pending_aggregates(&self) -> Vec<StoredNotice> {
        self.pending()
            .into_iter()
            .filter(|stored| {
                stored.notice().kind() == OwnDeviceNoticeKind::DeviceAddedAndRemoved
                    && stored.notice().key().is_none()
            })
            .collect()
    }

    /// The stored notices that name `key`.
    fn notices_of(&self, key: &DeviceAuthPublicKey) -> Vec<StoredNotice> {
        self.every_notice()
            .into_iter()
            .filter(|stored| {
                stored
                    .notice()
                    .key()
                    .is_some_and(|(_, named)| named == *key)
            })
            .collect()
    }

    /// Answers the one change whose notices name `key` with `kind`.
    fn answer_the_change_of(&self, key: &DeviceAuthPublicKey, kind: OwnDeviceNoticeKind) {
        let notice = self
            .notices_of(key)
            .into_iter()
            .find(|stored| stored.notice().kind() == kind)
            .expect("the notice was raised");
        self.profile
            .answer_own_device_list_change(
                ChangeId::from_store(notice.change_id()),
                NoticeAnswer::Mine,
            )
            .unwrap();
    }
}

/// The checkpoint v9: floor 8, `count` dropped tombstones, this device and Z.
fn compaction_v9(scene: &Scene, count: u32, z: DeviceAuthPublicKey) -> Vec<u8> {
    scene.checkpoint_list(9, (8, count), &[scene.own_entry(), live(3, z, 8)])
}

/// A device that saw S added (v2) and revoked (v3), then nothing until v9.
fn device_that_saw_s() -> (Scene, DeviceAuthPublicKey) {
    let scene = Scene::new();
    scene.baseline();
    let s = new_key();
    scene.observe(&scene.checkpoint_list(2, (0, 0), &[scene.own_entry(), live(2, s, 2)]));
    scene.observe(&scene.checkpoint_list(3, (0, 0), &[scene.own_entry(), tombstone(2, s, 2)]));
    (scene, s)
}

#[test]
fn an_own_device_away_during_a_compaction_raises_one_aggregate_device_added_and_removed() {
    let (scene, _s) = device_that_saw_s();
    let z = new_key();

    // Three tombstones were dropped: S's, which this device held, and X's and
    // Y's (added and revoked at v4 to v7), which it never saw: 3 - 0 - 1 = 2
    // from the count, plus S, whose two pending notices fold: n = 3.
    scene.observe(&compaction_v9(&scene, 3, z));

    let aggregates = scene.pending_aggregates();
    assert_eq!(aggregates.len(), 1, "one aggregate notice");
    assert_eq!(aggregates[0].removed_count(), Some(3));
    assert_eq!(aggregates[0].list_version(), 9);
    let counted: Vec<Option<u32>> = scene
        .profile
        .pending_own_device_notices()
        .unwrap()
        .iter()
        .filter_map(|notice| notice.removed_count().map(Some))
        .collect();
    assert_eq!(counted, [Some(3)], "the profile reports the count it holds");
    assert!(
        scene.pending().iter().any(|stored| {
            stored.notice().kind() == OwnDeviceNoticeKind::DeviceAdded
                && stored.notice().key() == Some((device(3), z))
        }),
        "Z raises its own notice"
    );
}

#[test]
fn a_device_that_held_every_dropped_tombstone_raises_no_aggregate_notice() {
    let (scene, s) = device_that_saw_s();
    let (x, y) = (new_key(), new_key());
    let own = scene.own_entry();
    scene.observe(&scene.checkpoint_list(
        5,
        (0, 0),
        &[own, tombstone(2, s, 2), tombstone(4, x, 4)],
    ));
    scene.observe(&scene.checkpoint_list(
        7,
        (0, 0),
        &[
            own,
            tombstone(2, s, 2),
            tombstone(4, x, 4),
            tombstone(5, y, 6),
        ],
    ));
    // Every change is answered, so no pending notice of S, X or Y folds and
    // the aggregate shows only the count.
    let changes: BTreeSet<_> = scene
        .pending()
        .iter()
        .map(pigeon_store::own_device_notices::StoredNotice::change_id)
        .collect();
    for change in changes {
        scene
            .profile
            .answer_own_device_list_change(ChangeId::from_store(change), NoticeAnswer::Mine)
            .unwrap();
    }

    scene.observe(&compaction_v9(&scene, 3, new_key()));

    assert_eq!(scene.pending_aggregates(), [], "n = 3 - 0 - 3 = 0");
}

#[test]
fn a_second_compaction_adds_to_the_one_pending_aggregate_notice() {
    let (scene, _s) = device_that_saw_s();
    let z = new_key();
    scene.observe(&compaction_v9(&scene, 3, z));

    // Two more tombstones this device never saw: 5 - 3 - 0 = 2, added to the
    // pending n = 3.
    scene.observe(&scene.checkpoint_list(12, (11, 5), &[scene.own_entry(), live(3, z, 8)]));

    let aggregates = scene.pending_aggregates();
    assert_eq!(aggregates.len(), 1, "at most one aggregate is pending");
    assert_eq!(
        aggregates[0].removed_count(),
        Some(5),
        "the new n adds to it"
    );
}

#[test]
fn the_answered_notices_of_the_keys_a_floor_drops_are_deleted_and_pending_ones_folded() {
    let (scene, s) = device_that_saw_s();
    let t = new_key();
    let own = scene.own_entry();
    scene.observe(&scene.checkpoint_list(4, (0, 0), &[own, tombstone(2, s, 2), live(4, t, 4)]));
    scene.observe(&scene.checkpoint_list(
        5,
        (0, 0),
        &[own, tombstone(2, s, 2), tombstone(4, t, 4)],
    ));
    scene.answer_the_change_of(&s, OwnDeviceNoticeKind::DeviceAdded);
    scene.answer_the_change_of(&s, OwnDeviceNoticeKind::SiblingRemoved);
    scene.answer_the_change_of(&t, OwnDeviceNoticeKind::DeviceAdded);

    scene.observe(&compaction_v9(&scene, 2, new_key()));

    assert_eq!(scene.notices_of(&s), [], "S's notices were all answered");
    assert_eq!(
        scene.notices_of(&t),
        [],
        "T's answered notice is deleted and its pending one folds"
    );
    let aggregates = scene.pending_aggregates();
    assert_eq!(aggregates.len(), 1, "one aggregate notice");
    assert_eq!(
        aggregates[0].removed_count(),
        Some(1),
        "2 - 0 - 2 = 0 from the count, plus T, whose pending notice folds"
    );
    assert_eq!(aggregates[0].answer(), NoticeAnswerState::Pending);
}

#[test]
fn the_observed_set_drops_the_keys_a_floor_covers_and_reads_back_after_a_restart() {
    let (scene, s) = device_that_saw_s();
    let z = new_key();
    scene.observe(&compaction_v9(&scene, 3, z));
    let account_id = scene.account_id();
    let observed = scene.profile.observed_device_set(&account_id).unwrap();
    assert_eq!(observed.status(&s), None, "S is absent (row D22)");

    let scene = scene.restart();

    let reopened = scene.profile.observed_device_set(&account_id);
    assert!(
        reopened.is_ok(),
        "the stored set reads back: {:?}",
        reopened.err()
    );
    let reopened = reopened.unwrap();
    assert_eq!(reopened.status(&s), None);
    assert_eq!(
        reopened.status(&z).map(|(_, state)| state),
        Some(ObservedKeyState::Listed)
    );
}

#[test]
fn a_sibling_omitted_below_the_floor_folds_its_removal_into_the_aggregate() {
    let scene = Scene::new();
    scene.baseline();
    let s = new_key();
    scene.observe(&scene.checkpoint_list(2, (0, 0), &[scene.own_entry(), live(2, s, 2)]));
    scene.answer_the_change_of(&s, OwnDeviceNoticeKind::DeviceAdded);

    // S was revoked and compacted while this device was away: the floor 8
    // revokes it (spec §3.10.4 point 7.2), and the same commit drops S, so its
    // `SiblingRemoved` folds at once.
    scene.observe(&compaction_v9(&scene, 1, new_key()));

    assert_eq!(scene.notices_of(&s), [], "no notice names S any more");
    let aggregates = scene.pending_aggregates();
    assert_eq!(
        aggregates.len(),
        1,
        "an implied revocation is evidence like a tombstone"
    );
    assert_eq!(
        aggregates[0].removed_count(),
        Some(1),
        "S was held: 1 - 0 - 1 = 0 from the count, plus S's removal"
    );
}

#[test]
fn this_device_omitted_below_the_floor_is_removed() {
    let scene = Scene::new();
    scene.baseline();
    let s = new_key();
    scene.observe(&scene.checkpoint_list(2, (0, 0), &[scene.own_entry(), live(2, s, 2)]));

    scene.observe(&scene.checkpoint_list(9, (8, 1), &[live(2, s, 2), live(3, new_key(), 8)]));

    assert!(
        scene
            .pending()
            .iter()
            .any(|stored| stored.notice().kind() == OwnDeviceNoticeKind::ThisDeviceRemoved),
        "the floor revokes the own key (row D16)"
    );
    assert!(matches!(
        scene.profile.refuse_sending_when_removed(),
        Err(SdkError::OwnDeviceRemoved)
    ));
}

#[test]
fn a_baseline_tombstone_the_floor_drops_leaves_the_anchor_in_the_same_commit() {
    let scene = Scene::new();
    let r = key_larger_than(&scene.own_key());
    let kept_bytes = scene.checkpoint_list(5, (0, 0), &[scene.own_entry(), tombstone(2, r, 2)]);
    let kept = VerifiedDeviceList::verify(&kept_bytes, &scene.keys(), None).unwrap();
    let account_id = scene.account_id();
    scene
        .profile
        .transact(|transaction| {
            scene
                .profile
                .write_recovery_baseline(transaction, &account_id, &kept)
        })
        .unwrap()
        .expect("the baseline is written");
    let anchor = scene
        .profile
        .observation_anchor(&account_id)
        .unwrap()
        .unwrap();
    assert_eq!(anchor.baseline_tombstones(), [r], "R is in T");

    scene.observe(&compaction_v9(&scene, 1, new_key()));

    let scene = scene.restart();
    let anchor = scene.profile.observation_anchor(&account_id);
    assert!(
        anchor.is_ok(),
        "T matches the observed set: {:?}",
        anchor.err()
    );
    assert_eq!(
        anchor.unwrap().expect("an anchor").baseline_tombstones(),
        [],
        "R left T with the observed set"
    );
    assert_eq!(
        scene
            .profile
            .observed_device_set(&account_id)
            .unwrap()
            .status(&r),
        None
    );
}
