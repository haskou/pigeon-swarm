// SPDX-License-Identifier: AGPL-3.0-only
//! The refusals of the gated reconcile that come before any request: the
//! password confirmation of another account, and a listing that is unconfirmed
//! (a recovery that did not settle). A profile in the second state cannot be
//! opened through the public entries (every open refuses it,
//! `tests/it/recovery.rs` of `pigeon-libp2p-client`), so these are unit tests
//! over the crate's scene, as the ones of the revocation (`revocation::tests`).
//! Kills: either refusal dropped, or moved after the first fetch.

use pigeon_core::account::Account;
use pigeon_crypto::{
    identity_records::device_list::DeviceSet, mothers, registration_id::RegistrationId,
};

use super::ReconcileError;
use crate::{
    directory::DirectoryClient,
    linking::ListNode,
    profile::{
        AuthorizationError, ProfileError, UserAuthorization,
        own_observation::tests::{Scene, device, new_key},
    },
};

/// The control is the same reconcile behind the confirmation of the own
/// account: there is something to sign, and it is published.
#[tokio::test]
async fn a_reconcile_behind_the_authorization_of_another_account_sends_and_keeps_nothing() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    let kept = scene.list(2, &devices);
    scene.keep_plain(&kept).unwrap();
    let node = ListNode::serving(scene.list(1, &scene.first_devices()));
    let mut directory = DirectoryClient::new(node.clone());
    let stranger =
        Account::from_seed_bytes(mothers::provisioning_b(), RegistrationId::generate()).unwrap();
    let kept_bytes = || {
        let records = scene.profile.kept_own_records().unwrap().unwrap();
        records.device_list_bytes().to_vec()
    };

    let refused = scene
        .profile
        .reconcile_device_list(UserAuthorization::for_test(&stranger), &mut directory, &[])
        .await;

    assert!(
        matches!(
            refused,
            Err(ReconcileError::Authorization(
                AuthorizationError::ForAnotherDevice
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(node.requests(), [], "refused before any network read");
    assert_eq!(kept_bytes(), kept, "nothing was kept");

    let own = UserAuthorization::for_test(&scene.profile.stored_account().unwrap());
    let reconciled = scene
        .profile
        .reconcile_device_list(own, &mut directory, &[])
        .await
        .unwrap();
    assert_eq!((reconciled.version, reconciled.published), (3, true));
    assert_eq!(node.published(), [kept_bytes()]);
}

#[tokio::test]
async fn a_profile_with_an_unconfirmed_listing_reconciles_nothing_and_sends_nothing() {
    let scene = Scene::new();
    let mut devices: DeviceSet = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    let bytes = scene.list(2, &devices);
    scene
        .profile
        .keep_first_unconfirmed_records(&scene.account_id(), &scene.identity_doc(), &bytes)
        .unwrap();
    assert!(scene.profile.listing_unconfirmed().unwrap());
    let node = ListNode::serving(bytes.clone());
    let mut directory = DirectoryClient::new(node.clone());
    let authorization = UserAuthorization::for_test(&scene.profile.stored_account().unwrap());

    let result = scene
        .profile
        .reconcile_device_list(authorization, &mut directory, &[])
        .await;

    assert!(result.is_err(), "the listing is unconfirmed: {result:?}");
    let error = result.err().unwrap();
    assert!(
        matches!(
            error,
            ReconcileError::Profile(ProfileError::ListingUnconfirmed)
        ),
        "the cause is the unconfirmed listing: {error:?}"
    );
    assert!(!error.kept(), "nothing was kept by this call");
    assert_eq!(node.requests(), [], "refused before any network read");
    let kept = scene
        .profile
        .published_records_crypto(&scene.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(kept.device_list_bytes(), bytes, "nothing was kept");
}
