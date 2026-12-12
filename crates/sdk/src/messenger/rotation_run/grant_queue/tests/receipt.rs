// SPDX-License-Identifier: AGPL-3.0-only
//! The grant gate on the receive side (spec section 4.5.5, "Rules for sending and accepting a
//! grant"; rows G1 and G2):
//! the rotation's grant-only message to a device it has no session with starts
//! one, so the receiver opens it on a `0x01` record. The grant leaves the open
//! held, is kept once the receiver's one `DeviceList` fetch confirms the
//! sending device, and is dropped when the list a node serves does not.

use std::sync::Arc;

use pigeon_core::payload::BlobSource;
use pigeon_crypto::{clock::Clock, mothers, write_grant::ReceivedWriteGrant};

use super::{
    delivery::run_delivering,
    people::{Correspondent, PUBLIC, Rotating, outcomes},
};
use crate::{
    messenger::RoundOutcome,
    profile::{
        Received,
        devices::grants::{
            gate::{Held, HeldGrant},
            receive::GrantKeeper as _,
        },
    },
    scripted::serving,
};

/// A due round, one accepted correspondent of one device that accepted this
/// account too, and the one message the run delivered to its intro queue.
async fn a_rotation_message() -> (Rotating, Correspondent, Vec<u8>) {
    let mut rotating = Rotating::new();
    let correspondent = Correspondent::new(&rotating, mothers::provisioning_b(), 1);
    rotating.befriend(&correspondent);
    rotating.revoke_a_sibling();
    correspondent.accept(&rotating);
    rotating.pass_every_deadline();
    let report = run_delivering(&rotating).await;
    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    let peer = *correspondent.id().as_bytes();
    assert_eq!(rotating.nodes.intro_recipients(), vec![(peer, 1)]);
    let blob = rotating
        .nodes
        .intro_blob_for(peer, 1)
        .expect("the message reached the intro queue");
    (rotating, correspondent, blob)
}

fn clock_of(rotating: &Rotating) -> Arc<dyn Clock> {
    Arc::new(rotating.scene.clock.clone())
}

/// The correspondent opens `blob` the way its receiver does and gets the
/// grant it holds back for the fetch.
fn opened_holding(rotating: &Rotating, correspondent: &Correspondent, blob: &[u8]) -> HeldGrant {
    let (received, held) = correspondent
        .profile
        .inbox(clock_of(rotating))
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
fn kept_versions(rotating: &Rotating, correspondent: &Correspondent) -> Vec<u64> {
    let mailbox_id = rotating.mailbox(PUBLIC).mailbox_id();
    correspondent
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
    let (rotating, correspondent, blob) = a_rotation_message().await;
    let held = opened_holding(&rotating, &correspondent, &blob);
    assert_eq!(
        kept_versions(&rotating, &correspondent),
        Vec::<u64>::new(),
        "nothing is kept before the fetch"
    );
    let mut directory = serving(rotating.current_list()).await;

    directory
        .confirm(
            &correspondent.profile,
            &correspondent.account,
            &clock_of(&rotating),
            held,
        )
        .await;

    assert_eq!(kept_versions(&rotating, &correspondent), vec![2]);
}

#[tokio::test]
async fn a_session_starting_rotation_grant_is_dropped_when_the_served_list_does_not_confirm_the_sender()
 {
    let (rotating, correspondent, blob) = a_rotation_message().await;
    let held = opened_holding(&rotating, &correspondent, &blob);
    let mut directory = serving(rotating.list_revoking_this_device()).await;

    directory
        .confirm(
            &correspondent.profile,
            &correspondent.account,
            &clock_of(&rotating),
            held,
        )
        .await;

    assert_eq!(kept_versions(&rotating, &correspondent), Vec::<u64>::new());
}
