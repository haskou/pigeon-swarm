// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of the existing device in the provisioning it
//! sends (ADR 0025 section 2.8.2): read by `send` from the profile, carried only
//! when they are accepted correspondents, counted in the receipt.

use super::{Existing, Scene, parse_bound, scene};
use crate::linking::test_support::manual_clock;

const FRIEND_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const STRANGER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_c();
const DAMAGED_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_d();

/// Makes the account of `seed` a contact of the scene's profile with its really
/// signed records, and returns its id.
fn contact(scene: &Scene, seed: &[u8; 64]) -> pigeon_crypto::account::AccountId {
    let clock = manual_clock();
    let other = Existing::with_seed(seed, clock.as_ref());
    let account_id = other.account.account_id().expect("account id");
    scene
        .profile
        .accept_contact_crypto(&account_id, &other.identity_doc, &other.device_list)
        .expect("contact");
    account_id
}

#[tokio::test]
async fn the_provisioning_carries_the_accepted_correspondents_and_the_receipt_counts_them() {
    let mut scene = scene();
    let friend = contact(&scene, FRIEND_SEED);
    let stranger = contact(&scene, STRANGER_SEED);
    scene
        .profile
        .add_correspondent_crypto(&friend)
        .expect("accepted");

    let receipt = scene.send(Vec::new()).await.expect("sent");

    assert_eq!(receipt.correspondents_sent, 1);
    assert_eq!(receipt.correspondents_not_carried, 0);
    let blobs = scene.connector.put_blobs();
    let bound = scene.new.receive(
        &scene.existing,
        &blobs[0],
        std::sync::Arc::clone(&scene.clock) as std::sync::Arc<dyn pigeon_crypto::clock::Clock>,
    );
    let parsed = parse_bound(&bound).expect("strict reader");
    assert_eq!(parsed.correspondents(), [*friend.as_bytes()].as_slice());
    assert!(!parsed.correspondents().contains(stranger.as_bytes()));
}

#[tokio::test]
async fn a_damaged_correspondent_is_left_out_and_counted_in_the_receipt() {
    let mut scene = scene();
    let friend = contact(&scene, FRIEND_SEED);
    let damaged = contact(&scene, DAMAGED_SEED);
    scene
        .profile
        .add_correspondent_crypto(&friend)
        .expect("accepted");
    scene
        .profile
        .add_correspondent_crypto(&damaged)
        .expect("accepted");
    scene
        .profile
        .damage_correspondent_record_for_tests(&damaged);

    let receipt = scene.send(Vec::new()).await.expect("sent");

    assert_eq!(receipt.correspondents_sent, 1);
    assert_eq!(receipt.correspondents_not_carried, 1);
}
