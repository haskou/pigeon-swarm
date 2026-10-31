// SPDX-License-Identifier: AGPL-3.0-only
//! The password confirmation that `send` spends (spec section 3.2, card
//! PS-401): a confirmation made for another account or another device is
//! refused before anything is checked or sent, and the refusal leaves the
//! device as it was.

use pigeon_core::account::Account;
use pigeon_crypto::{device::DeviceId, registration_id::RegistrationId, seed::Seed};

use super::*;
use crate::profile::AuthorizationError;

const OTHER_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

async fn refused_with(scene: &mut Scene, authorization: UserAuthorization) {
    let offer = scene.confirmed().await;
    let refused = scene
        .device
        .send(
            offer,
            authorization,
            &scene.profile,
            &scene.existing.own(),
            Vec::new(),
        )
        .await;
    assert!(matches!(
        refused,
        Err(LinkingError::Authorization(
            AuthorizationError::ForAnotherDevice
        ))
    ));
    assert_eq!(scene.connector.put_blobs(), Vec::<Vec<u8>>::new());
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_confirmation_of_another_account_is_refused_and_nothing_is_put() {
    let mut scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let authorization = UserAuthorization::for_test(&other.account);
    refused_with(&mut scene, authorization).await;
}

#[tokio::test]
async fn a_confirmation_of_another_device_of_the_account_is_refused_and_nothing_is_put() {
    let mut scene = scene();
    let seed = Seed::from_provisioning(SEED).expect("seed");
    let second_device = Account::for_device(
        seed,
        DeviceId::new(2).expect("device id"),
        RegistrationId::generate(),
    );
    let authorization = UserAuthorization::for_test(&second_device);
    refused_with(&mut scene, authorization).await;
}

#[tokio::test]
async fn a_refused_confirmation_does_not_spend_the_code_the_next_send_provisions() {
    let mut scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let authorization = UserAuthorization::for_test(&other.account);
    refused_with(&mut scene, authorization).await;
    scene.send(Vec::new()).await.expect("sent");
    assert_eq!(scene.connector.put_blobs().len(), 1);
}
