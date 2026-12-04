// SPDX-License-Identifier: AGPL-3.0-only
//! The revocation of another device behind the password confirmation (spec
//! section 3.2): a real profile, real signatures, a
//! scripted directory node.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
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
        AuthorizationError, ProfileError, UserAuthorization,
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
            .published_records_crypto(&scene.account_id())
            .unwrap()
            .unwrap()
            .device_list_bytes(),
        published[0],
        "the list that left is the list that was kept"
    );
    assert_eq!(
        scene
            .profile
            .published_records(&crate::identifiers::AccountId::from_crypto(
                scene.account_id()
            ))
            .unwrap()
            .unwrap()
            .device_list_bytes(),
        published[0],
        "the sdk name of the read gives the same kept list"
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
    // The kept list's devices, each key under the `added_at` it has there, as a
    // sibling that read that list copies them, with `second` revoked.
    let kept = VerifiedDeviceList::verify(&kept_list(&scene), &scene.keys(), None).unwrap();
    let mut devices = kept.devices().clone();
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

/// The kept `DeviceList` of the scene, as the profile stored it.
fn kept_list(scene: &Scene) -> Vec<u8> {
    scene
        .profile
        .published_records_crypto(&scene.account_id())
        .unwrap()
        .unwrap()
        .device_list_bytes()
        .to_vec()
}

// The opened profile revokes another device through `Profile` itself, with no
// `DeviceIdentity` (spec section 3.2). Both entries share
// the body of `publish_revocation`, so these tests pin what the `Profile`
// receiver adds: the seed read from the profile and the unconfirmed-listing
// refusal.

#[tokio::test]
async fn a_profile_with_the_authorization_of_another_device_revokes_nothing() {
    let (scene, second, mut directory, node) = two_devices();
    let stranger = Account::from_seed_bytes(OTHER_SEED, RegistrationId::generate()).unwrap();

    let refused = scene
        .profile
        .publish_device_revocation(
            UserAuthorization::for_test(&stranger),
            &mut directory,
            &SdkDeviceAuthPublicKey::from_crypto(second),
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

#[tokio::test]
async fn a_standby_profile_revokes_no_other_device() {
    let (scene, other, mut directory, node) = standby();
    let kept = kept_list(&scene);

    let refused = scene
        .profile
        .publish_device_revocation(
            authorization(&scene),
            &mut directory,
            &SdkDeviceAuthPublicKey::from_crypto(other),
        )
        .await;

    assert!(matches!(
        refused,
        Err(RevocationError::Sdk(SdkError::OwnKeyStandby))
    ));
    assert_eq!(node.requests(), [], "refused before anything left");
    assert_eq!(kept_list(&scene), kept, "nothing was kept");
}

#[tokio::test]
async fn a_removed_profile_revokes_no_other_device() {
    let scene = Scene::new();
    scene.remove_this_device();
    let kept = kept_list(&scene);
    let node = ListNode::serving(kept.clone());
    let mut directory = DirectoryClient::new(node.clone());

    let refused = scene
        .profile
        .publish_device_revocation(
            authorization(&scene),
            &mut directory,
            &SdkDeviceAuthPublicKey::from_crypto(new_key()),
        )
        .await;

    assert!(matches!(
        refused,
        Err(RevocationError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert_eq!(node.requests(), [], "refused before anything left");
    assert_eq!(kept_list(&scene), kept, "nothing was kept");
}

#[tokio::test]
async fn a_profile_with_an_unconfirmed_listing_revokes_nothing_and_keeps_nothing() {
    let scene = Scene::new();
    let second = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), second).unwrap();
    let bytes = scene.list(2, &devices);
    scene
        .profile
        .keep_first_unconfirmed_records(&scene.account_id(), &scene.identity_doc(), &bytes)
        .unwrap();
    assert!(scene.profile.listing_unconfirmed().unwrap());
    let node = ListNode::serving(bytes.clone());
    let mut directory = DirectoryClient::new(node.clone());

    let refused = scene
        .profile
        .publish_device_revocation(
            authorization(&scene),
            &mut directory,
            &SdkDeviceAuthPublicKey::from_crypto(second),
        )
        .await;

    assert!(matches!(
        refused,
        Err(RevocationError::Profile(ProfileError::ListingUnconfirmed))
    ));
    assert_eq!(node.requests(), [], "refused before any network read");
    assert_eq!(kept_list(&scene), bytes, "nothing was kept");
}

#[tokio::test]
async fn a_profile_publishes_the_revocation_of_another_device_like_the_identity_does() {
    let (scene, second, mut directory, node) = two_devices();
    let before = scene.kinds();
    assert_eq!(scene.rotation_mark_keys(), None, "no rotation before");

    let revoked = scene
        .profile
        .publish_device_revocation(
            authorization(&scene),
            &mut directory,
            &SdkDeviceAuthPublicKey::from_crypto(second),
        )
        .await
        .unwrap();

    assert!(revoked.published);
    assert_eq!(revoked.version, 3, "one above the kept version 2");
    let published = node.published();
    assert_eq!(published.len(), 1);
    assert!(revoked_in(&scene, &published[0], &second));
    assert_eq!(
        node.served().as_deref(),
        Some(published[0].as_slice()),
        "the node serves the list with the tombstone"
    );
    assert_eq!(
        kept_list(&scene),
        published[0],
        "the list that left is the list that was kept"
    );
    assert_eq!(
        scene.kinds(),
        before,
        "the user's own change raises no notice"
    );
    assert_eq!(
        scene.rotation_mark_keys(),
        Some(vec![second.serialize().to_vec()]),
        "the keep starts the rotation of the write keys"
    );
}

#[tokio::test]
async fn a_second_call_of_the_profile_publishes_no_second_list() {
    let (scene, second, mut directory, node) = two_devices();
    scene
        .profile
        .publish_device_revocation(
            authorization(&scene),
            &mut directory,
            &SdkDeviceAuthPublicKey::from_crypto(second),
        )
        .await
        .unwrap();

    let again = scene
        .profile
        .publish_device_revocation(
            authorization(&scene),
            &mut directory,
            &SdkDeviceAuthPublicKey::from_crypto(second),
        )
        .await
        .unwrap();

    assert!(!again.published);
    assert_eq!(again.version, 3, "the version that holds the tombstone");
    assert_eq!(node.published().len(), 1, "no second list at one floor");
}

#[tokio::test]
async fn the_own_key_revocation_of_an_unconfirmed_profile_is_not_refused() {
    // The refusal of the unconfirmed listing belongs to the revocation of
    // another device's key; a recovery that does not settle may still give up
    // its own key (the own-key path is unchanged).
    let scene = Scene::new();
    let bytes = scene.list(1, &scene.first_devices());
    scene
        .profile
        .keep_first_unconfirmed_records(&scene.account_id(), &scene.identity_doc(), &bytes)
        .unwrap();
    let node = ListNode::serving(bytes);
    let mut directory = DirectoryClient::new(node.clone());

    let revoked = scene
        .profile
        .publish_own_key_revocation(authorization(&scene), &mut directory)
        .await
        .unwrap();

    assert!(revoked.published);
    assert!(revoked_in(&scene, &node.published()[0], &scene.own_key()));
}
