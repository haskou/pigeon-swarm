// SPDX-License-Identifier: AGPL-3.0-only
//! The grant gate on the receive side (spec section 4.5.5, "Rules for sending and accepting a
//! grant"; rows G1 and G2):
//! the grant-only message after a rotation to a device it has no session with starts
//! one, so the receiver opens it on a `0x01` record. The grant leaves the open
//! held, is kept once the receiver's one `DeviceList` fetch confirms the
//! sending device, and is dropped when the list a node serves does not.

use std::sync::Arc;

use pigeon_core::payload::BlobSource;
use pigeon_crypto::{clock::Clock, write_grant::ReceivedWriteGrant};

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, outcomes,
    scene::{Correspondent, Scene},
};
use crate::{
    identifiers::NetworkId as SdkNetworkId,
    mailbox_vault::MailboxVault as _,
    messenger::RoundOutcome,
    profile::{
        Received,
        devices::grants::{
            gate::{Held, HeldGrant},
            receive::{GrantKeeper as _, GrantTurn},
        },
    },
    scripted::serving,
};

/// The own list of the own device as a node serves it.
fn served_own_list(scene: &Scene) -> Vec<u8> {
    let own = scene.account.account_id().unwrap();
    let published = scene.profile.published_records_crypto(&own).unwrap();
    let published = published.unwrap();
    let (_, list) = published.records_to_hand_out().unwrap();
    list.to_vec()
}

/// `correspondent` accepted the own device as a correspondent, holds its records as they stand now
/// and has a mailbox in `public` (a grant is kept only for a network a device has a mailbox in, row
/// G2).
fn accept_the_own_device(scene: &Scene, correspondent: &Correspondent) {
    let network = SdkNetworkId::from_proto(scene.network.clone());
    let profile = &correspondent.profile;
    profile.create(&network, &scene.clock).unwrap();
    let own = scene.account.account_id().unwrap();
    let published = scene.profile.published_records_crypto(&own).unwrap();
    let published = published.unwrap();
    let (doc, list) = published.records_to_hand_out().unwrap();
    profile.accept_contact_crypto(&own, doc, list).unwrap();
    profile.add_correspondent_crypto(&own).unwrap();
}

/// A due round, one accepted correspondent of one device that accepted this
/// account too, and the one message the run left in its intro queue.
async fn a_rotation_message() -> (Scene, Vec<u8>) {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    accept_the_own_device(&scene, &scene.correspondents[0]);
    scene.advance(AFTER_EVERY_DEADLINE);
    let run = scene.run().await;
    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
    let blob = scene.delivered_to(0);
    (scene, blob)
}

fn clock_of(scene: &Scene) -> Arc<dyn Clock> {
    Arc::new(scene.clock.clone())
}

/// The correspondent opens `blob` the way its receiver does and gets the
/// grant it holds back for the fetch.
fn opened_holding(scene: &Scene, blob: &[u8]) -> HeldGrant {
    let correspondent = &scene.correspondents[0];
    let (received, held) = correspondent
        .profile
        .inbox(clock_of(scene))
        .open_from(&correspondent.account, blob, BlobSource::IntroQueue)
        .unwrap();
    assert!(
        matches!(received, Received::Control),
        "a grant-only message"
    );
    match held {
        Some(Held::Correspondent(held)) => held,
        Some(Held::Own(_)) => panic!("a correspondent's grant was held as a sibling's"),
        None => panic!("a grant on a 0x01 record leaves the open held"),
    }
}

/// The versions of the grants of the rotated mailbox the correspondent keeps.
fn kept_versions(scene: &Scene) -> Vec<u64> {
    let mailbox_id = scene.mailbox().mailbox_id();
    scene.correspondents[0]
        .profile
        .opened_received_grants()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.received_grant())
        .filter(|grant| *grant.mailbox_id() == mailbox_id)
        .map(ReceivedWriteGrant::registration_version)
        .collect()
}

#[tokio::test]
async fn a_session_starting_rotation_grant_is_kept_once_the_receivers_fetch_confirms_the_sender() {
    let (scene, blob) = a_rotation_message().await;
    let correspondent = &scene.correspondents[0];
    let held = opened_holding(&scene, &blob);
    assert_eq!(
        kept_versions(&scene),
        Vec::<u64>::new(),
        "nothing is kept before the fetch"
    );
    let mut directory = serving(served_own_list(&scene)).await;

    directory
        .confirm(
            &correspondent.profile,
            &correspondent.account,
            &clock_of(&scene),
            &mut GrantTurn::new(held),
        )
        .await;

    assert_eq!(kept_versions(&scene), vec![2]);
}

#[tokio::test]
async fn a_session_starting_rotation_grant_is_dropped_when_the_served_list_does_not_confirm_the_sender()
 {
    let (mut scene, blob) = a_rotation_message().await;
    let held = opened_holding(&scene, &blob);
    let mut directory = serving(scene.sign_the_removal_of_this_device()).await;
    let correspondent = &scene.correspondents[0];

    directory
        .confirm(
            &correspondent.profile,
            &correspondent.account,
            &clock_of(&scene),
            &mut GrantTurn::new(held),
        )
        .await;

    assert_eq!(kept_versions(&scene), Vec::<u64>::new());
}
