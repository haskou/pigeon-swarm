// SPDX-License-Identifier: AGPL-3.0-only
//! KR4 of holder SL-HOLD-1438 (card PS-1439, a T card of PS-1438): the gated
//! reconcile of a profile whose listing is unconfirmed (a recovery that did not
//! settle) is refused for that cause before any request. A profile in that
//! state cannot be opened through the public entries (every open refuses it,
//! `tests/it/recovery.rs`), so this is a unit test over the crate's scene, as
//! the one of the revocation entries (`revocation::tests`). Kills: the
//! unconfirmed-listing refusal dropped, or moved after the first fetch.

use pigeon_crypto::identity_records::device_list::DeviceSet;

use super::ReconcileError;
use crate::{
    directory::DirectoryClient,
    linking::ListNode,
    profile::{
        ProfileError, UserAuthorization,
        own_observation::tests::{Scene, device, new_key},
    },
};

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
        .published_records(&scene.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(kept.device_list_bytes(), bytes, "nothing was kept");
}
