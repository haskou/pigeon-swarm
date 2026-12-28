// SPDX-License-Identifier: AGPL-3.0-only
//! The revocation behind the password confirmation (spec section 3.2) of an account in one
//! network: a real profile, real signatures, a scripted directory node. What several networks
//! change is told in `identity/revoke_in_networks/tests.rs`.

use pigeon_core::account::Account;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
    registration_id::RegistrationId,
};

use super::{RevocationError, RevocationReach};
use crate::{
    error::SdkError,
    identifiers::{AccountId, DeviceAuthPublicKey as SdkDeviceAuthPublicKey},
    linking::ListNode,
    profile::{
        AuthorizationError, ProfileError, UserAuthorization,
        own_observation::tests::{Scene, device, new_key},
        revocation_reach::tests::{Networks, PUBLIC, a_node_in, kept_list},
    },
};

/// Test account B of the shared mothers of `pigeon-crypto`: not the account
/// of the scene (account A).
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

/// The one network of the account, with a node that serves `list`.
fn serving(list: Vec<u8>) -> (Networks, ListNode) {
    let node = ListNode::serving(list);
    (Networks::of(&[(PUBLIC, &node)]), node)
}

/// A profile whose account lists this device and a second one (version 2,
/// kept), and a node that serves that list.
fn two_devices() -> (Scene, DeviceAuthPublicKey, Networks, ListNode) {
    let scene = Scene::new();
    scene.baseline();
    let second = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), second).unwrap();
    let bytes = scene.list(2, &devices);
    scene.keep_plain(&bytes).unwrap();
    let (networks, node) = serving(bytes);
    (scene, second, networks, node)
}

fn authorization(scene: &Scene) -> UserAuthorization {
    UserAuthorization::for_test(&scene.profile.stored_account().unwrap())
}

/// Revokes `key` in the one network of the account.
async fn revoke(
    scene: &Scene,
    authorization: UserAuthorization,
    networks: &Networks,
    key: DeviceAuthPublicKey,
) -> Result<RevocationReach, RevocationError> {
    let key = SdkDeviceAuthPublicKey::from_crypto(key);
    scene
        .profile
        .revoke_device_in_networks(authorization, networks, &a_node_in(&[PUBLIC]), &key)
        .await
}

fn revoked_in(scene: &Scene, bytes: &[u8], key: &DeviceAuthPublicKey) -> bool {
    let list = VerifiedDeviceList::verify(bytes, &scene.keys(), None).unwrap();
    matches!(list.devices().status(key), Some(DeviceStatus::Revoked(_)))
}

#[tokio::test]
async fn a_confirmed_revocation_of_another_device_is_kept_and_published() {
    let (scene, second, networks, node) = two_devices();
    // The scene kept version 2 with the second device although nobody observed
    // it first, so that keep raised its own DeviceAdded notice; the revocation
    // must add none.
    let before = scene.kinds();
    assert_eq!(scene.rotation_mark_keys(), None, "no rotation before");

    let reach = revoke(&scene, authorization(&scene), &networks, second)
        .await
        .unwrap();

    assert!(reach.revoked.published);
    assert_eq!(reach.revoked.version, 3, "one above the kept version 2");
    assert_eq!(reach.unreached, []);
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
        scene
            .profile
            .published_records(&AccountId::from_crypto(scene.account_id()))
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
    assert_eq!(
        scene.rotation_mark_keys(),
        Some(vec![second.serialize().to_vec()]),
        "the keep starts the rotation of the write keys"
    );
}

#[tokio::test]
async fn a_revocation_with_the_authorization_of_another_device_publishes_nothing() {
    let (scene, second, networks, _node) = two_devices();
    let stranger = Account::from_seed_bytes(OTHER_SEED, RegistrationId::generate()).unwrap();

    let refused = revoke(
        &scene,
        UserAuthorization::for_test(&stranger),
        &networks,
        second,
    )
    .await;

    assert!(matches!(
        refused,
        Err(RevocationError::Authorization(
            AuthorizationError::ForAnotherDevice
        ))
    ));
    assert!(networks.dialled().is_empty(), "nothing was fetched or sent");
}

/// A kept list in which a larger key holds this device's id: the own key is
/// on standby.
fn standby() -> (Scene, DeviceAuthPublicKey, Networks) {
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
    let (networks, _node) = serving(bytes);
    (scene, other, networks)
}

#[tokio::test]
async fn a_standby_device_refuses_to_publish_a_revocation_of_another_device() {
    let (scene, other, networks) = standby();
    let kept = kept_list(&scene);

    let refused = revoke(&scene, authorization(&scene), &networks, other).await;

    assert!(matches!(
        refused,
        Err(RevocationError::Sdk(SdkError::OwnKeyStandby))
    ));
    assert!(
        networks.dialled().is_empty(),
        "refused before anything left the device"
    );
    assert_eq!(kept_list(&scene), kept, "nothing was kept");
}

/// The node still lists this device, or shows it removed: either way the device refuses by itself.
#[tokio::test]
async fn a_removed_device_publishes_no_revocation() {
    let scene = Scene::new();
    scene.remove_this_device();
    let kept = kept_list(&scene);
    for served in [scene.list(1, &scene.first_devices()), kept.clone()] {
        let (networks, _node) = serving(served);

        let refused = revoke(&scene, authorization(&scene), &networks, new_key()).await;

        assert!(matches!(
            refused,
            Err(RevocationError::Sdk(SdkError::OwnDeviceRemoved))
        ));
        assert!(
            networks.dialled().is_empty(),
            "refused before anything left"
        );
        assert_eq!(kept_list(&scene), kept, "nothing was kept");
    }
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
    let (networks, _node) = serving(bytes.clone());

    let refused = revoke(&scene, authorization(&scene), &networks, second).await;

    assert!(matches!(
        refused,
        Err(RevocationError::Profile(ProfileError::ListingUnconfirmed))
    ));
    assert!(
        networks.dialled().is_empty(),
        "refused before any network read"
    );
    assert_eq!(kept_list(&scene), bytes, "nothing was kept");
}

#[tokio::test]
async fn a_second_call_of_the_profile_publishes_no_second_list() {
    let (scene, second, networks, node) = two_devices();
    revoke(&scene, authorization(&scene), &networks, second)
        .await
        .unwrap();

    let again = revoke(&scene, authorization(&scene), &networks, second)
        .await
        .unwrap();

    assert!(!again.revoked.published);
    assert_eq!(
        again.revoked.version, 3,
        "the version that holds the tombstone"
    );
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
    let (networks, node) = serving(bytes);

    let reach = scene
        .profile
        .revoke_own_key_in_networks(authorization(&scene), &networks, &a_node_in(&[PUBLIC]))
        .await
        .unwrap();

    assert!(reach.revoked.published);
    assert!(revoked_in(&scene, &node.published()[0], &scene.own_key()));
}
