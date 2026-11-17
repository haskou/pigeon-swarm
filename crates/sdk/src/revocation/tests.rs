// SPDX-License-Identifier: AGPL-3.0-only
//! The revocation of another device behind the password confirmation (spec
//! section 3.2; cards PS-401 and PS-816): a real profile, real signatures, a
//! scripted directory node.

use pigeon_core::account::Account;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
    registration_id::RegistrationId,
};

use super::RevocationError;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identity::publish_revocation,
    linking::ListNode,
    profile::{
        AuthorizationError, UserAuthorization,
        own_observation::tests::{Scene, device, new_key},
    },
};

/// Test account B of the shared mothers of `pigeon-crypto`: not the account
/// of the scene (account A).
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

/// A profile whose account lists this device and a second one (version 2,
/// kept), and a node that serves that list.
fn two_devices() -> (
    Scene,
    DeviceAuthPublicKey,
    DirectoryClient<ListNode>,
    ListNode,
) {
    let scene = Scene::new();
    scene.baseline();
    let second = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), second).unwrap();
    let bytes = scene.list(2, &devices);
    scene.keep_plain(&bytes).unwrap();
    let node = ListNode::serving(bytes);
    (scene, second, DirectoryClient::new(node.clone()), node)
}

fn account(scene: &Scene) -> Account {
    scene.profile.stored_account().unwrap()
}

fn authorization(scene: &Scene) -> UserAuthorization {
    UserAuthorization::for_test(&account(scene))
}

fn revoked_in(scene: &Scene, bytes: &[u8], key: &DeviceAuthPublicKey) -> bool {
    let list = VerifiedDeviceList::verify(bytes, &scene.keys(), None).unwrap();
    matches!(list.devices().status(key), Some(DeviceStatus::Revoked(_)))
}

#[tokio::test]
async fn a_confirmed_revocation_of_another_device_is_kept_and_published() {
    let (scene, second, mut directory, node) = two_devices();
    // The scene kept version 2 with the second device although nobody observed
    // it first, so that keep raised its own DeviceAdded notice; the revocation
    // must add none.
    let before = scene.kinds();

    let revoked = publish_revocation(
        &account(&scene),
        &scene.profile,
        authorization(&scene),
        &mut directory,
        Some(second),
    )
    .await
    .unwrap();

    assert!(revoked.published);
    assert_eq!(revoked.version, 3, "one above the kept version 2");
    let published = node.published();
    assert_eq!(published.len(), 1);
    assert!(revoked_in(&scene, &published[0], &second));
    assert_eq!(
        scene
            .profile
            .published_records(&scene.account_id())
            .unwrap()
            .unwrap()
            .device_list_bytes(),
        published[0],
        "the list that left is the list that was kept"
    );
    assert_eq!(
        scene.kinds(),
        before,
        "the revocation is the user's own change: it raises no notice (ADR 0027 section 2.3)"
    );
}

#[tokio::test]
async fn a_revocation_with_the_authorization_of_another_device_publishes_nothing() {
    let (scene, second, mut directory, node) = two_devices();
    let stranger = Account::from_seed_bytes(OTHER_SEED, RegistrationId::generate()).unwrap();

    let refused = publish_revocation(
        &account(&scene),
        &scene.profile,
        UserAuthorization::for_test(&stranger),
        &mut directory,
        Some(second),
    )
    .await;

    assert!(matches!(
        refused,
        Err(RevocationError::Authorization(
            AuthorizationError::ForAnotherDevice
        ))
    ));
    assert_eq!(node.requests(), [], "nothing was fetched or sent");
}

/// A kept list in which a larger key holds this device's id: the own key is
/// on standby.
fn standby() -> (
    Scene,
    DeviceAuthPublicKey,
    DirectoryClient<ListNode>,
    ListNode,
) {
    let scene = Scene::new();
    scene.baseline();
    let (other, mut larger) = (new_key(), new_key());
    while larger.serialize() <= scene.own_key().serialize() {
        larger = new_key();
    }
    let mut devices = scene.first_devices();
    devices.add(device(2), other).unwrap();
    let mut holder = DeviceSet::new();
    holder.add(scene.own_id(), larger).unwrap();
    let devices = devices.merge(&holder).unwrap();
    let bytes = scene.list(2, &devices);
    scene.keep_plain(&bytes).unwrap();
    let node = ListNode::serving(bytes);
    (scene, other, DirectoryClient::new(node.clone()), node)
}

#[tokio::test]
async fn a_standby_device_refuses_to_publish_a_revocation_of_another_device() {
    let (scene, other, mut directory, node) = standby();

    let refused = publish_revocation(
        &account(&scene),
        &scene.profile,
        authorization(&scene),
        &mut directory,
        Some(other),
    )
    .await;

    assert!(matches!(
        refused,
        Err(RevocationError::Sdk(SdkError::OwnKeyStandby))
    ));
    assert_eq!(
        node.requests(),
        [],
        "refused before anything left the device"
    );
}

#[tokio::test]
async fn a_removed_device_publishes_no_revocation() {
    let scene = Scene::new();
    scene.remove_this_device();
    let node = ListNode::serving(scene.list(1, &scene.first_devices()));
    let mut directory = DirectoryClient::new(node.clone());

    let refused = publish_revocation(
        &account(&scene),
        &scene.profile,
        authorization(&scene),
        &mut directory,
        Some(new_key()),
    )
    .await;

    assert!(matches!(
        refused,
        Err(RevocationError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert_eq!(node.published(), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn a_key_the_served_list_shows_revoked_publishes_nothing() {
    let (scene, second, mut directory, node) = two_devices();
    let mut devices = scene.first_devices();
    devices.add(device(2), second).unwrap();
    devices.revoke(&second).unwrap();
    node.serve(scene.list(3, &devices));

    let revoked = publish_revocation(
        &account(&scene),
        &scene.profile,
        authorization(&scene),
        &mut directory,
        Some(second),
    )
    .await
    .unwrap();

    assert!(!revoked.published);
    assert_eq!(revoked.version, 3);
    assert_eq!(node.published(), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn a_revocation_of_a_key_in_no_list_signs_nothing() {
    let (scene, _second, mut directory, node) = two_devices();

    let refused = publish_revocation(
        &account(&scene),
        &scene.profile,
        authorization(&scene),
        &mut directory,
        Some(new_key()),
    )
    .await;

    assert!(refused.is_err());
    assert_eq!(node.published(), Vec::<Vec<u8>>::new());
}
