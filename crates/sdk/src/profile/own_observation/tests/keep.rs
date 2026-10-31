// SPDX-License-Identifier: AGPL-3.0-only
//! The keep: the one writer of the observed set besides the received paths
//! (ADR 0027 section 2.3). Reconcile passes no intended change, so what it
//! re-signs from another device raises its notice once and is never absorbed.

use crate::linking::OfferedListing;
use pigeon_crypto::identity_records::device_list::observation::notice::OwnDeviceNoticeKind;

use super::{Scene, device, new_key};
use crate::error::SdkError;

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
    scene.keep_plain(&scene.list(3, &devices)).unwrap();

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
            &scene.list(2, &devices),
            &OfferedListing::for_test(offered),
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
            &scene.list(2, &devices),
            &OfferedListing::for_test(offered),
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
