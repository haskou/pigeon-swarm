// SPDX-License-Identifier: AGPL-3.0-only
//! A device whose own key is on standby sends no provisioning (spec section
//! 3.8.6, E7a: no seed is sent for a linking that cannot finish; ADR 0011
//! section 2.6, merge list, point 4): `send` asks the profile's one linking
//! rule on the lists it kept, before a ticket is reserved or a blob put. The
//! sender's own `DeviceList` of the scene lists the key as active, so the CB1
//! binding would not stop the send: the standby refusal is the only one here.

use pigeon_crypto::{device_auth::DeviceAuthKey, identity_records::device_list::DeviceSet};

use super::*;

/// Makes the scene's device a standby one: its profile keeps the join of its
/// own list and of a list in which a larger key holds its device id.
fn put_the_existing_device_on_standby(scene: &Scene) {
    let account_id = scene.existing.account.account_id().expect("account id");
    let own_key = scene
        .profile
        .device()
        .auth_key()
        .public_key()
        .expect("own key");
    let larger = loop {
        let candidate = DeviceAuthKey::generate_for_tests()
            .expect("key")
            .public_key()
            .expect("public key");
        if candidate.serialize() > own_key.serialize() {
            break candidate;
        }
    };
    let mut own = DeviceSet::new();
    own.add(scene.profile.device_id().to_crypto(), own_key)
        .expect("own key listed");
    let mut other = DeviceSet::new();
    other
        .add(scene.profile.device_id().to_crypto(), larger)
        .expect("larger key listed");
    let joined = own.merge(&other).expect("join");
    scene
        .profile
        .keep_published_records(
            &account_id,
            &scene.existing.identity_doc,
            &scene.existing.signed_list(2, &joined),
        )
        .expect("joined list kept");
}

#[tokio::test]
async fn a_standby_existing_device_puts_no_provisioning_and_reserves_no_ticket() {
    let mut scene = scene();
    put_the_existing_device_on_standby(&scene);

    let refused = scene.send(Vec::new()).await;

    assert_eq!(refused.err(), Some(SendError::OwnKeyStandby));
    assert_eq!(scene.connector.reserved(), 0);
    assert_eq!(scene.connector.put_blobs(), Vec::<Vec<u8>>::new());
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn an_active_existing_device_with_kept_records_still_sends() {
    let mut scene = scene();
    let account_id = scene.existing.account.account_id().expect("account id");
    let mut own = DeviceSet::new();
    own.add(
        scene.profile.device_id().to_crypto(),
        scene
            .profile
            .device()
            .auth_key()
            .public_key()
            .expect("own key"),
    )
    .expect("own key listed");
    scene
        .profile
        .keep_published_records(
            &account_id,
            &scene.existing.identity_doc,
            &scene.existing.signed_list(2, &own),
        )
        .expect("own list kept");

    scene.send(Vec::new()).await.expect("sent");

    assert_eq!(scene.connector.reserved(), 1);
}
