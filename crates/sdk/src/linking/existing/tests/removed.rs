// SPDX-License-Identifier: AGPL-3.0-only
//! A device that its account removed sends no provisioning (ADR 0027 section
//! 2.4; review SL-PS804 M2): `send` runs the profile's one removed-state
//! refusal right after the authorization, before a ticket is reserved or a
//! blob put. A profile that is not the one of the sending device is refused
//! too, so a fresh profile cannot stand in for a removed one.

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthKey, identity_records::device_list::DeviceSet,
};

use super::*;

const OTHER_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// Makes the scene's device a removed one: its profile keeps the first
/// records of the account with its own key listed, then observes a received
/// list, signed by the account, that revokes that key and lists a second
/// device.
fn remove_the_existing_device(scene: &Scene) {
    let account_id = scene.existing.account.account_id().expect("account id");
    let own_key = scene
        .profile
        .device()
        .auth_key()
        .public_key()
        .expect("own key");
    let mut devices = DeviceSet::new();
    devices
        .add(scene.profile.device_id(), own_key)
        .expect("own key listed");
    let first = scene.existing.signed_list(1, &devices);
    scene
        .profile
        .keep_created_records(
            &account_id,
            &scene.existing.identity_doc,
            &first,
            &crate::identity::AccountCreation::for_tests(),
        )
        .expect("first records kept");
    let sibling = DeviceAuthKey::generate()
        .expect("sibling key")
        .public_key()
        .expect("sibling public key");
    devices
        .add(DeviceId::new(2).expect("device id"), sibling)
        .expect("sibling listed");
    devices.revoke(&own_key).expect("own key revoked");
    let removing = scene.existing.signed_list(2, &devices);
    scene
        .profile
        .observe_received_own_list(&account_id, scene.existing.doc.keys(), &removing)
        .expect("removing list observed");
}

#[tokio::test]
async fn a_removed_existing_device_puts_no_provisioning_and_reserves_no_ticket() {
    let mut scene = scene();
    remove_the_existing_device(&scene);

    let refused = scene.send(Vec::new()).await;

    assert_eq!(refused.err(), Some(LinkingError::OwnDeviceRemoved));
    assert_eq!(scene.connector.reserved(), 0);
    assert_eq!(scene.connector.put_blobs(), Vec::<Vec<u8>>::new());
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_device_that_was_not_removed_sends_through_the_refusal() {
    let mut scene = scene();

    scene.send(Vec::new()).await.expect("sent");

    assert_eq!(scene.connector.put_blobs().len(), 1);
}

#[tokio::test]
async fn a_profile_of_another_account_is_refused_and_nothing_is_put() {
    let mut scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let offer = scene.confirmed().await;

    let refused = scene
        .device
        .send(
            offer,
            UserAuthorization::for_test(&other.account),
            &scene.profile,
            &other.own(),
            Vec::new(),
        )
        .await;

    assert_eq!(refused.err(), Some(LinkingError::ProfileOfAnotherDevice));
    assert_eq!(scene.connector.reserved(), 0);
    assert_eq!(scene.connector.put_blobs(), Vec::<Vec<u8>>::new());
}
