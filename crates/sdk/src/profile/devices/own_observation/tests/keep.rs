// SPDX-License-Identifier: AGPL-3.0-only
//! The keep: the one writer of the observed set besides the received paths
//! (ADR 0027 section 2.3). Reconcile's signer records no intended change but
//! the failure-rule tombstones, so what it re-signs from another device raises
//! its notice once and is never absorbed; and a keep refuses a list whose
//! signer recorded a change its operation may not intend.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::linking::OfferedListing;
use pigeon_crypto::identity_records::device_list::observation::notice::OwnDeviceNoticeKind;

use super::{Scene, device, new_key};
use pigeon_crypto::error::RecordError;

use crate::error::{RecordCause, SdkError};

#[test]
fn account_creation_writes_the_baseline_and_raises_nothing() {
    let scene = Scene::new();

    scene.baseline();

    let observed = scene
        .profile
        .observed_device_set(&scene.account_id())
        .unwrap();
    assert_eq!(observed.len(), 1);
    assert!(observed.status(&scene.own_key()).is_some());
    assert_eq!(scene.pending(), []);
    let anchor = scene
        .profile
        .observation_anchor(&scene.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(anchor.own_key(), &scene.own_key());
    assert_eq!(anchor.listing_id(), scene.own_id());
    assert_eq!(anchor.baseline_tombstones(), []);
}

#[test]
fn reconcile_that_re_signs_another_devices_change_raises_it_once_and_never_absorbs_it() {
    let scene = Scene::new();
    scene.baseline();
    let other = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), other).unwrap();
    let received = scene.list(2, &devices);
    // The received input is observed first, as reconcile does ...
    scene.receive(&received).unwrap();

    // ... then the join it signs is kept with no intended change.
    scene
        .keep_joined(scene.joined_list(3, &devices, &[]))
        .unwrap();

    assert_eq!(scene.kinds(), vec![OwnDeviceNoticeKind::DeviceAdded]);
}

#[test]
fn a_change_the_keep_takes_from_a_list_nobody_observed_raises_a_notice_at_the_keep() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();

    scene.keep_plain(&scene.list(2, &devices)).unwrap();

    assert_eq!(
        scene.kinds(),
        vec![OwnDeviceNoticeKind::DeviceAdded],
        "an error on the outbound side yields a notice too many, never a silent change"
    );
}

#[test]
fn a_key_this_device_offers_at_linking_raises_nothing_when_it_is_listed() {
    let scene = Scene::new();
    scene.baseline();
    let offered = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), offered).unwrap();

    scene
        .profile
        .keep_offered_records(
            &scene.account_id(),
            &scene.identity_doc(),
            scene.offering_list(2, &devices, &offered, &[]),
            &OfferedListing::for_test(SdkDeviceAuthPublicKey::from_crypto(offered)),
        )
        .unwrap();

    assert_eq!(scene.pending(), []);
    let observed = scene
        .profile
        .observed_device_set(&scene.account_id())
        .unwrap();
    assert!(observed.status(&offered).is_some());
}

#[test]
fn a_key_listed_beside_the_offered_one_in_the_same_keep_still_raises_its_notice() {
    let scene = Scene::new();
    scene.baseline();
    let (offered, sneaked) = (new_key(), new_key());
    let mut devices = scene.first_devices();
    devices.add(device(2), offered).unwrap();
    devices.add(device(3), sneaked).unwrap();

    scene
        .profile
        .keep_offered_records(
            &scene.account_id(),
            &scene.identity_doc(),
            scene.offering_list(2, &devices, &offered, &[]),
            &OfferedListing::for_test(SdkDeviceAuthPublicKey::from_crypto(offered)),
        )
        .unwrap();

    let pending = scene.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].notice().key(), Some((device(3), sneaked)));
}

#[test]
fn a_removed_device_signs_nothing_and_keeps_its_data() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    let pending = scene.pending();
    assert!(
        pending
            .iter()
            .any(|stored| stored.notice().kind() == OwnDeviceNoticeKind::ThisDeviceRemoved)
    );

    let result = scene.keep_plain(&scene.list(3, &devices));

    assert_eq!(result, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(scene.pending(), pending, "the notices stay readable");
    assert!(
        !scene
            .profile
            .observed_device_set(&scene.account_id())
            .unwrap()
            .is_empty(),
        "nothing is wiped"
    );
}

// ---- the keep checks the change the signer recorded ----

/// The observed set and the pending notices, to show a refused keep wrote
/// nothing.
fn observed_state(scene: &Scene) -> (usize, usize) {
    let observed = scene
        .profile
        .observed_device_set(&scene.account_id())
        .unwrap();
    (observed.len(), scene.pending().len())
}

#[test]
fn a_join_whose_signer_recorded_a_listing_is_refused_and_nothing_is_kept() {
    let scene = Scene::new();
    scene.baseline();
    let listed = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), listed).unwrap();
    let before = observed_state(&scene);

    let result = scene.keep_joined(scene.offering_list(2, &devices, &listed, &[]));

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::UnknownDevice
        )))
    );
    assert_eq!(observed_state(&scene), before);
}

#[test]
fn a_join_whose_signer_recorded_the_revocation_of_a_key_never_offered_is_refused() {
    let scene = Scene::new();
    scene.baseline();
    let sibling = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), sibling).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    devices.revoke(&sibling).unwrap();
    let before = observed_state(&scene);

    let result = scene.keep_joined(scene.joined_list(3, &devices, &[sibling]));

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::UnknownDevice
        )))
    );
    assert_eq!(observed_state(&scene), before);
}

#[test]
fn an_offering_whose_signer_recorded_another_key_than_the_witness_is_refused() {
    let scene = Scene::new();
    scene.baseline();
    let (offered, recorded) = (new_key(), new_key());
    let mut devices = scene.first_devices();
    devices.add(device(2), offered).unwrap();
    devices.add(device(3), recorded).unwrap();
    let before = observed_state(&scene);

    let result = scene.profile.keep_offered_records(
        &scene.account_id(),
        &scene.identity_doc(),
        scene.offering_list(2, &devices, &recorded, &[]),
        &OfferedListing::for_test(SdkDeviceAuthPublicKey::from_crypto(offered)),
    );

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::UnknownDevice
        )))
    );
    assert_eq!(observed_state(&scene), before);
}

#[test]
fn the_failure_rule_tombstone_raises_nothing_and_a_sibling_revoked_in_the_same_join_raises_its_notice()
 {
    let scene = Scene::new();
    scene.baseline();
    let (offered, sibling) = (new_key(), new_key());
    let mut devices = scene.first_devices();
    devices.add(device(3), sibling).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    assert_eq!(scene.kinds(), vec![OwnDeviceNoticeKind::DeviceAdded]);
    devices.add(device(2), offered).unwrap();
    scene
        .profile
        .keep_offered_records(
            &scene.account_id(),
            &scene.identity_doc(),
            scene.offering_list(3, &devices, &offered, &[]),
            &OfferedListing::for_test(SdkDeviceAuthPublicKey::from_crypto(offered)),
        )
        .unwrap();
    devices.revoke(&offered).unwrap();
    devices.revoke(&sibling).unwrap();

    scene
        .keep_joined(scene.joined_list(4, &devices, &[offered]))
        .unwrap();

    let mut raised: Vec<_> = scene
        .pending()
        .iter()
        .map(|stored| (stored.notice().kind(), stored.notice().key()))
        .collect();
    raised.sort_by_key(|(kind, _)| kind.to_byte());
    let mut expected = vec![
        (OwnDeviceNoticeKind::DeviceAdded, Some((device(3), sibling))),
        (
            OwnDeviceNoticeKind::SiblingRemoved,
            Some((device(3), sibling)),
        ),
    ];
    expected.sort_by_key(|(kind, _)| kind.to_byte());
    assert_eq!(raised, expected, "nothing about the offered key");
}
