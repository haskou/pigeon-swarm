// SPDX-License-Identifier: AGPL-3.0-only
//! The keep of a revocation the user confirmed (ADR 0027 section 2.3, rows
//! "Revoking a device" and "A standby device revoking its own key"). The
//! revocation is the intended change of its operation, and the keep takes it
//! only with the revocation witness that the spent authorization makes: a keep
//! without it, or with a list whose signer recorded another change, is refused
//! and writes nothing. The removal of this device drops its waiting messages in
//! the same transaction, so a fault in the drop rolls the removal back too.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use pigeon_core::outbox::state::{CopyKind, DeliveryState, DropReason};
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{
        DeviceSet, DeviceStatus,
        observation::{notice::OwnDeviceNoticeKind, observed_set::ObservedKeyState},
    },
    mothers,
};
use pigeon_store::{error::StoreError, outbox::UnsentText};

use super::{super::rotation_join::drop_fault, Scene, device, new_key};
use crate::{
    error::{RecordCause, SdkError},
    linking::OfferedListing,
    own_list::RevocationWitness,
    profile::{CopyRoute, QueueCopy},
    test_network::sdk_network,
    test_profile_net::Peer,
};

/// A profile that kept version 2 of its account: this device and a sibling. The
/// sibling was learned from a received list, which raised its own notice.
fn with_a_sibling() -> (Scene, DeviceAuthPublicKey, DeviceSet) {
    let scene = Scene::new();
    scene.baseline();
    let sibling = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), sibling).unwrap();
    let list = scene.list(2, &devices);
    scene.receive(&list).unwrap();
    scene.keep_plain(&list).unwrap();
    assert_eq!(scene.kinds(), vec![OwnDeviceNoticeKind::DeviceAdded]);
    (scene, sibling, devices)
}

/// The version of the list the profile kept.
fn kept_version(scene: &Scene) -> u64 {
    scene
        .profile
        .published_records_crypto(&scene.account_id())
        .unwrap()
        .unwrap()
        .device_list_crypto()
        .version()
}

/// The profile still shows what it showed before a refused keep: version 2
/// kept, the sibling listed, one notice, no rotation.
fn assert_nothing_was_written(scene: &Scene, sibling: &DeviceAuthPublicKey) {
    assert_eq!(kept_version(scene), 2);
    let observed = scene
        .profile
        .observed_device_set(&scene.account_id())
        .unwrap();
    assert_eq!(
        observed.status(sibling).map(|(_, state)| state),
        Some(ObservedKeyState::Listed),
        "the observed set still lists the sibling"
    );
    assert_eq!(scene.kinds(), vec![OwnDeviceNoticeKind::DeviceAdded]);
    assert_eq!(scene.rotation_mark_keys(), None);
}

fn refused_as_a_signing_error(result: &Result<(), SdkError>) {
    assert!(
        matches!(
            result,
            Err(SdkError::OwnRecordInvalid(RecordCause(
                RecordError::UnknownDevice
            )))
        ),
        "got {result:?}"
    );
}

#[test]
fn a_confirmed_revocation_of_a_sibling_raises_no_notice_and_starts_the_rotation() {
    let (scene, sibling, mut devices) = with_a_sibling();
    devices.revoke(&sibling).unwrap();
    let signed = scene.joined_list(3, &devices, &[sibling]);

    scene
        .keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)))
        .unwrap();

    assert_eq!(
        scene.kinds(),
        vec![OwnDeviceNoticeKind::DeviceAdded],
        "no notice for what the user chose"
    );
    assert_eq!(kept_version(&scene), 3);
    assert_eq!(
        scene.rotation_mark_keys(),
        Some(vec![sibling.serialize().to_vec()]),
        "the keep transaction starts the rotation (ADR 0027 section 2.8, trigger b)"
    );
}

#[test]
fn the_same_revocation_kept_without_the_witness_raises_its_notice() {
    let (scene, sibling, mut devices) = with_a_sibling();
    devices.revoke(&sibling).unwrap();

    scene.keep_plain(&scene.list(3, &devices)).unwrap();

    assert_eq!(
        scene.kinds(),
        vec![
            OwnDeviceNoticeKind::DeviceAdded,
            OwnDeviceNoticeKind::SiblingRemoved
        ],
        "only the revocation keep exempts a revocation"
    );
}

/// What the user chose is exempt, and nothing beside it: a key another device
/// revoked in the same join raises its notice at the keep (ADR 0027 section
/// 2.3). Observed as listed first, so the notice is the keep's, not a fetch's.
#[test]
fn another_devices_removal_beside_the_users_revocation_raises_its_notice_at_the_keep() {
    let (scene, sibling, mut devices) = with_a_sibling();
    let other = new_key();
    devices.add(device(3), other).unwrap();
    let with_other = scene.list(3, &devices);
    scene.receive(&with_other).unwrap();
    scene.keep_plain(&with_other).unwrap();
    assert_eq!(
        scene.kinds(),
        vec![
            OwnDeviceNoticeKind::DeviceAdded,
            OwnDeviceNoticeKind::DeviceAdded
        ]
    );
    devices.revoke(&sibling).unwrap();
    devices.revoke(&other).unwrap();
    let signed = scene.joined_list(4, &devices, &[sibling]);

    scene
        .keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)))
        .unwrap();

    let pending = scene.pending();
    assert_eq!(
        pending
            .iter()
            .map(|stored| stored.notice().kind())
            .collect::<Vec<_>>(),
        vec![
            OwnDeviceNoticeKind::DeviceAdded,
            OwnDeviceNoticeKind::DeviceAdded,
            OwnDeviceNoticeKind::SiblingRemoved
        ],
        "the revocation of the sibling is quiet, the removal of the other key is not"
    );
    assert_eq!(
        pending[2].notice().key().map(|(_, key)| key),
        Some(other),
        "the one SiblingRemoved names the key the user did not choose"
    );
}

#[test]
fn the_keep_is_refused_when_the_signer_recorded_no_revocation() {
    let (scene, sibling, mut devices) = with_a_sibling();
    devices.revoke(&sibling).unwrap();
    let signed = scene.joined_list(3, &devices, &[]);

    let result = scene.keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)));

    refused_as_a_signing_error(&result);
    assert_nothing_was_written(&scene, &sibling);
}

#[test]
fn the_keep_is_refused_when_the_signer_recorded_another_key_than_the_witness_names() {
    let (scene, sibling, mut devices) = with_a_sibling();
    let other = new_key();
    devices.add(device(3), other).unwrap();
    devices.revoke(&sibling).unwrap();
    devices.revoke(&other).unwrap();
    let signed = scene.joined_list(3, &devices, &[other]);

    let result = scene.keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)));

    refused_as_a_signing_error(&result);
    assert_nothing_was_written(&scene, &sibling);
}

#[test]
fn the_keep_is_refused_when_the_signer_recorded_a_key_besides_the_witness_that_was_not_offered() {
    let (scene, sibling, mut devices) = with_a_sibling();
    let other = new_key();
    devices.add(device(3), other).unwrap();
    devices.revoke(&sibling).unwrap();
    devices.revoke(&other).unwrap();
    let signed = scene.joined_list(3, &devices, &[sibling, other]);

    let result = scene.keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)));

    refused_as_a_signing_error(&result);
    assert_nothing_was_written(&scene, &sibling);
}

#[test]
fn the_keep_is_refused_when_the_signer_recorded_a_listing() {
    let (scene, sibling, mut devices) = with_a_sibling();
    let listed = new_key();
    devices.add(device(3), listed).unwrap();
    devices.revoke(&sibling).unwrap();
    let signed = scene.offering_list(3, &devices, &listed, &[sibling]);

    let result = scene.keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)));

    refused_as_a_signing_error(&result);
    assert_nothing_was_written(&scene, &sibling);
}

#[test]
fn the_failure_rule_tombstone_of_an_offered_key_rides_with_the_revocation() {
    let (scene, sibling, mut devices) = with_a_sibling();
    let offered = new_key();
    devices.add(device(3), offered).unwrap();
    scene
        .profile
        .keep_offered_records(
            &scene.account_id(),
            &scene.identity_doc(),
            scene.offering_list(3, &devices, &offered, &[]),
            &OfferedListing::for_test(SdkDeviceAuthPublicKey::from_crypto(offered)),
        )
        .unwrap();
    devices.revoke(&sibling).unwrap();
    devices.revoke(&offered).unwrap();
    let signed = scene.joined_list(4, &devices, &[sibling, offered]);

    scene
        .keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)))
        .unwrap();

    assert_eq!(scene.kinds(), vec![OwnDeviceNoticeKind::DeviceAdded]);
    assert_eq!(kept_version(&scene), 4);
}

#[test]
fn a_confirmed_removal_of_this_device_raises_no_notice_and_draws_no_mark() {
    let (scene, _sibling, mut devices) = with_a_sibling();
    let own = scene.own_key();
    devices.revoke(&own).unwrap();
    let signed = scene.joined_list(3, &devices, &[own]);

    scene
        .keep_revoking(signed, &RevocationWitness::for_test(None))
        .unwrap();

    assert_eq!(
        scene.kinds(),
        vec![OwnDeviceNoticeKind::DeviceAdded],
        "the user removed this device: no ThisDeviceRemoved notice"
    );
    assert_eq!(
        scene.rotation_mark_keys(),
        None,
        "a removed device rotates nothing"
    );
    assert!(
        matches!(
            scene.profile.refuse_sending_when_removed(),
            Err(SdkError::OwnDeviceRemoved)
        ),
        "the device is a removed one from the keep on"
    );
}

#[test]
fn the_removal_of_this_device_is_refused_when_the_signer_recorded_another_key() {
    let (scene, sibling, mut devices) = with_a_sibling();
    devices.revoke(&scene.own_key()).unwrap();
    devices.revoke(&sibling).unwrap();
    let signed = scene.joined_list(3, &devices, &[sibling]);

    let result = scene.keep_revoking(signed, &RevocationWitness::for_test(None));

    refused_as_a_signing_error(&result);
    assert_nothing_was_written(&scene, &sibling);
}

#[test]
fn a_removed_device_keeps_no_revocation() {
    let scene = Scene::new();
    scene.remove_this_device();
    let sibling = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), sibling).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    devices.revoke(&sibling).unwrap();
    let signed = scene.joined_list(3, &devices, &[sibling]);

    let result = scene.keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)));

    assert!(
        matches!(result, Err(SdkError::OwnDeviceRemoved)),
        "got {result:?}"
    );
}

/// The revoked key is listed as revoked in the list the signer made, so the
/// witness stands for a change the list really carries.
#[test]
fn the_list_the_revocation_keep_stores_revokes_the_key_of_the_witness() {
    let (scene, sibling, mut devices) = with_a_sibling();
    devices.revoke(&sibling).unwrap();
    let signed = scene.joined_list(3, &devices, &[sibling]);
    scene
        .keep_revoking(signed, &RevocationWitness::for_test(Some(sibling)))
        .unwrap();

    let kept = scene
        .profile
        .published_records_crypto(&scene.account_id())
        .unwrap()
        .unwrap();

    assert!(matches!(
        kept.device_list_crypto().devices().status(&sibling),
        Some(DeviceStatus::Revoked(_))
    ));
}

/// The removal of this device and the drop of what waits to be sent are one transaction: when the
/// drop fails, the device has not learned that it was removed, and the next check learns both.
#[test]
fn a_fault_in_the_drop_rolls_the_removal_back_and_the_next_check_learns_and_drops() {
    let (scene, _sibling, mut devices) = with_a_sibling();
    let profile = &scene.profile;
    let sibling = profile
        .published_records_crypto(&scene.account_id())
        .unwrap()
        .unwrap()
        .device_list_crypto()
        .active_device(device(2))
        .unwrap();
    let copy = QueueCopy::fresh(CopyRoute::Mailbox {
        network: b"public".to_vec(),
    });
    let now = profile.outbox_now().unwrap();
    profile
        .queue_copy_for_tests(&sibling, &copy, &[7; 100], now)
        .unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    let list = scene.list(3, &devices);
    let before = Scene::every_record(profile);

    let fault = drop_fault::set(|| Err(StoreError::BackendFault(None)));
    let failed = scene.receive(&list);
    drop(fault);

    assert!(matches!(failed, Err(SdkError::Store(_))), "got {failed:?}");
    assert!(
        Scene::every_record(profile) == before,
        "neither the removal nor the drop is stored"
    );
    assert!(profile.refuse_sending_when_removed().is_ok());
    assert_eq!(
        profile.copy_state(&copy.id).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );

    scene.receive(&list).unwrap();

    assert!(matches!(
        profile.refuse_sending_when_removed(),
        Err(SdkError::OwnDeviceRemoved)
    ));
    assert_eq!(
        profile.copy_state(&copy.id).unwrap(),
        Some(DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued))
    );
}

/// The wipe of a removed device ends the copies and leaves the unsent texts: they are the words of
/// the person, no copy of them is on its way, and the person still reads them. No new one is taken.
#[test]
fn a_removed_device_keeps_its_unsent_texts_and_takes_no_new_one() {
    let scene = Scene::new();
    let profile = &scene.profile;
    let peer = Peer::new(mothers::provisioning_b());
    let (doc, list) = (
        peer.identity_doc(),
        peer.device_list(1, &peer.first_devices()),
    );
    let account = peer.account_id();
    profile
        .add_contact_from_answers(&account, &[(doc.as_slice(), list.as_slice())])
        .unwrap();
    let network = sdk_network(b"public");
    let row = profile
        .store_unsent(&account, &network, b"still mine", None)
        .unwrap();

    scene.remove_this_device();

    let read = profile.unsent_texts(&account).unwrap();
    assert_eq!(read.unreadable, 0);
    let rows: Vec<_> = read.texts.iter().map(UnsentText::id).collect();
    assert_eq!(rows, [row]);
    let before = Scene::every_record(profile);
    for replaces in [None, Some(&row)] {
        let refused = profile.store_unsent(&account, &network, b"one more", replaces);
        assert!(
            matches!(refused, Err(SdkError::OwnDeviceRemoved)),
            "{refused:?}"
        );
    }
    assert!(Scene::every_record(profile) == before, "nothing is written");
    profile.delete_unsent(&row).unwrap();
    assert!(profile.unsent_texts(&account).unwrap().texts.is_empty());
}
