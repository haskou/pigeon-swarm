// SPDX-License-Identifier: AGPL-3.0-only
//! HS7, bind B2 of the holder of the grant gate to the receive-side R3 (spec
//! section 4.5.5, "Rules for sending and accepting a grant"; rows G1 and G2):
//! the rotation's grant-only message to a device it has no session with starts
//! one, so the receiver opens it on a `0x01` record. The grant leaves the open
//! held, is kept once the receiver's one `DeviceList` fetch confirms the
//! sending device, and is dropped when the list a node serves does not.

use std::sync::Arc;

use pigeon_core::payload::BlobSource;
use pigeon_crypto::{clock::Clock, mothers, write_grant::ReceivedWriteGrant};
use pigeon_net::directory::RecordKind;

use super::people::{Correspondent, PUBLIC, Rotating, TakingQueue, outcomes};
use crate::{
    directory::DirectoryClient,
    messenger::RoundOutcome,
    port::SendPermit,
    profile::devices::grants::{
        gate::{Held, HeldGrant},
        receive::{HeldGrantConfirmer as _, Received},
    },
    scripted::MemoryDirectory,
};

/// A due round, one accepted correspondent of one device that accepted this
/// account too, and the one message the run queued for it.
async fn a_rotation_message() -> (Rotating, Correspondent, Vec<u8>) {
    let mut rotating = Rotating::new();
    let correspondent = Correspondent::new(&rotating, mothers::provisioning_b(), 1);
    rotating.befriend(&correspondent);
    rotating.revoke_a_sibling();
    correspondent.accept(&rotating);
    rotating.pass_every_deadline();
    let queue = TakingQueue::default();
    let report = rotating.run_into(&queue).await;
    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    let mut taken = queue.taken();
    assert_eq!(taken.len(), 1);
    let message = taken.remove(0);
    assert_eq!((message.peer, message.device_id), (correspondent.id(), 1));
    (rotating, correspondent, message.blob)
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
        .open_from(&correspondent.account, blob, BlobSource::Mailbox)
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
        .received_grants()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.received_grant())
        .filter(|grant| *grant.mailbox_id() == mailbox_id)
        .map(ReceivedWriteGrant::registration_version)
        .collect()
}

/// A directory connection that serves `list` as the `DeviceList` asked for.
async fn serving(list: Vec<u8>) -> DirectoryClient<MemoryDirectory> {
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    directory
        .publish_record(RecordKind::DeviceList, list, SendPermit::for_test())
        .await
        .unwrap();
    directory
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
            (&correspondent.account, &clock_of(&rotating)),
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
            (&correspondent.account, &clock_of(&rotating)),
            held,
        )
        .await;

    assert_eq!(kept_versions(&rotating, &correspondent), Vec::<u64>::new());
}
