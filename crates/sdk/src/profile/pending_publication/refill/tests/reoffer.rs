// SPDX-License-Identifier: AGPL-3.0-only
//! The keys a refill offers again (ADR 0014 section 2.6.1): the keys of a refused
//! or `STALE` first request and the keys a valid report did not add are listed,
//! and the next batch for that node offers them first, once, to that node only
//! and only while nothing was signed since. A resend that is refused proves
//! nothing, so its keys are retired. Real profiles, real libsignal keys and real
//! signed batches; the double replaces the node.

use pigeon_core::registration::{FIRST_VERSION, network_ids, retired::KEEP_SECONDS};
use pigeon_crypto::{
    device::DeviceId,
    identity_records::{RecordSigner, device_list::DeviceSet},
};
use pigeon_proto::directory::ErrorCode;
use pigeon_proto::directory::OneTimePrekey;
use pigeon_store::batch_sequence;

use super::{
    Answer, Device, PEER, PUBLIC, PoolNode, RefillError, Refilled, START, ids_of, public, refill,
    seed_bytes, set_before_answer, sorted, spend,
};
use crate::profile::prekeys::planted::wipe_what_is_due;
use crate::{directory::PrekeyReceipt, error::SdkError, test_support::signing};

pub(super) const OTHER_NODE: &[u8] = b"another node";

fn refuses() -> PoolNode {
    PoolNode::answering(60, Answer::Refuse(ErrorCode::QuotaExceeded))
}

fn receipt(stored: u32, rejected: u32) -> PrekeyReceipt {
    PrekeyReceipt { stored, rejected }
}

/// A device of 60 keys whose first refill of 40 was refused: the 40 are listed.
pub(super) async fn with_forty_listed() -> (Device, Vec<u32>) {
    let device = Device::published(60);
    let (outcome, node) = refill(&device.profile, refuses()).await;
    assert!(outcome.is_err());
    let drawn = ids_of(&node.batches[0]);
    assert_eq!(device.listed(), Some((2, drawn.clone())));
    (device, drawn)
}

/// The device removed by a list its account signed without it (the first list
/// of the account is kept first, as the creation does).
pub(super) fn remove_this_device(device: &Device) {
    let profile = &device.profile;
    let seed = seed_bytes();
    let account = profile.account(seed).unwrap();
    let records = signing::first_records(
        &account,
        profile.device_key_for_test(),
        network_ids(&[PUBLIC.to_vec()]).unwrap(),
        &pigeon_platform::clock::SystemClock,
    )
    .unwrap();
    let id = account.account_id().unwrap();
    profile
        .keep_created_records(
            &id,
            &records.identity_doc,
            &records.device_list,
            &crate::identity::AccountCreation::for_tests(),
        )
        .unwrap();
    let own_key = profile.signer().public_key().unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(profile.device_id().to_crypto(), own_key)
        .unwrap();
    let sibling = pigeon_crypto::mothers::device_auth_public_key();
    devices.add(DeviceId::new(2).unwrap(), sibling).unwrap();
    devices.revoke(&own_key).unwrap();
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let removing = signing::device_list(
        &RecordSigner::new(&identity, &identity_pq).unwrap(),
        FIRST_VERSION + 1,
        &devices,
    )
    .unwrap();
    profile
        .observe_received_own_list(&id, account.keys().unwrap(), &removing)
        .unwrap();
}

// ---- P1, P2: the first request ----------------------------------------------------

#[tokio::test]
async fn the_keys_of_a_refused_first_request_are_the_first_keys_of_the_next_batch() {
    let device = Device::published(60);
    let (_, refused) = refill(&device.profile, refuses()).await;
    let offered = refused.batches[0].one_time_prekeys.clone();
    let used = device.used_ids();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(
        outcome.unwrap(),
        Refilled {
            keys: 40,
            receipt: receipt(100, 0)
        }
    );
    assert_eq!(node.batches.len(), 1);
    assert_eq!(
        node.batches[0].one_time_prekeys, offered,
        "the same ids and public keys, in the same order"
    );
    assert_eq!(node.batches[0].sequence, 3, "one above the highest signed");
    assert_eq!(device.used_ids(), used, "no id is drawn for them");
    assert_eq!(device.listed(), None);
    assert_eq!(device.retired(), [] as [(u32, u64); 0]);
    assert_eq!(sorted(device.ledger().all_ids()), device.held());
}

#[tokio::test]
async fn after_a_stale_floor_beyond_the_window_the_next_refill_offers_the_keys() {
    let device = Device::published(60);
    let node = PoolNode::scripted(60, &[Answer::Stale(2 + 1024 + 1)]);
    let (outcome, first) = refill(&device.profile, node).await;
    assert!(matches!(outcome, Err(RefillError::NodeFault(_))));
    let used = device.used_ids();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(outcome.unwrap().keys, 40);
    assert_eq!(
        node.batches[0].one_time_prekeys,
        first.batches[0].one_time_prekeys
    );
    assert_eq!(node.batches[0].sequence, 3);
    assert_eq!(device.used_ids(), used);
}

// ---- P3: the keys taken from the list ---------------------------------------------

#[tokio::test]
async fn listed_keys_answered_without_a_receipt_are_retired_at_the_time_of_the_answer() {
    let answers = [
        ("a refusal", Answer::Refuse(ErrorCode::QuotaExceeded)),
        ("STALE", Answer::Stale(7)),
        ("STALE with no floor", Answer::Refuse(ErrorCode::Stale)),
    ];
    for (name, answer) in answers {
        let (device, listed) = with_forty_listed().await;
        let device = device.reopened_at(START + 50);

        let (_, node) = refill(&device.profile, PoolNode::answering(60, answer)).await;

        assert_eq!(ids_of(&node.batches[0]), listed, "{name}: offered first");
        assert_eq!(
            device.retired_at(START + 50),
            sorted(listed.clone()),
            "{name}: retired when the answer came"
        );
        assert_eq!(device.listed(), None, "{name}: never listed again");
        assert_eq!(device.held().len(), 100, "{name}: still held, 30 days");

        let used = device.used_ids();
        let (outcome, next) = refill(&device.profile, PoolNode::holding(60)).await;

        assert_eq!(
            outcome.unwrap().keys,
            0,
            "{name}: nothing to offer, no room"
        );
        assert!(next.batches[0].one_time_prekeys.is_empty(), "{name}");
        assert_eq!(device.used_ids(), used, "{name}");
    }
}

#[tokio::test]
async fn listed_keys_stale_in_the_window_are_not_signed_again() {
    let (device, listed) = with_forty_listed().await;

    let (outcome, node) =
        refill(&device.profile, PoolNode::scripted(60, &[Answer::Stale(7)])).await;

    assert_eq!(outcome.unwrap().keys, 0, "the keys signed again: none");
    assert_eq!(node.batches.len(), 2);
    assert_eq!(ids_of(&node.batches[0]), listed);
    assert_eq!(node.batches[1].one_time_prekeys, [] as [OneTimePrekey; 0]);
    assert_eq!(node.batches[1].sequence, 8);
}

// ---- P4: the keys a report did not add ---------------------------------------------

#[tokio::test]
async fn keys_a_report_did_not_add_are_offered_at_the_next_refill() {
    let device = Device::published(20);
    let mut full = PoolNode::holding(20);
    full.max_pool = 30;
    let (_, first) = refill(&device.profile, full).await;
    let offered = first.batches[0].one_time_prekeys[10..].to_vec();
    let used = device.used_ids();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(30)).await;

    assert_eq!(outcome.unwrap().keys, 70);
    assert_eq!(node.batches[0].one_time_prekeys, offered);
    assert_eq!(node.batches[0].sequence, 3);
    assert_eq!(device.used_ids(), used);
    assert_eq!(device.listed(), None);
    assert_eq!(device.retired(), [] as [(u32, u64); 0]);
}

#[tokio::test]
async fn keys_the_report_of_a_publication_did_not_add_are_listed_and_offered() {
    let device = Device::published_answered(8, 3);
    assert_eq!(
        device.listed(),
        Some((1, device.first_batch[5..].to_vec())),
        "listed as of the first batch"
    );
    assert_eq!(device.held().len(), 8, "none is dropped");

    let (outcome, node) = refill(&device.profile, PoolNode::holding(5)).await;

    assert_eq!(
        outcome.unwrap().keys,
        3 + 92,
        "the listed keys, then the room"
    );
    assert_eq!(ids_of(&node.batches[0])[..3], device.first_batch[5..]);
    assert_eq!(node.batches[0].sequence, 2);
}

// ---- P5: bytes sent again ---------------------------------------------------------------

#[tokio::test]
async fn kept_bytes_refused_or_stale_are_retired_and_only_the_room_there_was_is_drawn() {
    for (name, answer) in [
        ("a refusal", Answer::Refuse(ErrorCode::QuotaExceeded)),
        ("STALE", Answer::Stale(5)),
    ] {
        let device = Device::published(60);
        let (_, lost) = refill(&device.profile, PoolNode::answering(60, Answer::TimedOut)).await;
        let lost = ids_of(&lost.batches[0]);
        spend(&device.profile, &device.first_batch[..30]);
        let used = device.used_ids();
        let device = device.reopened_at(START + 7);

        let node = PoolNode::scripted(60, &[answer, Answer::Store]);
        let (outcome, node) = refill(&device.profile, node).await;

        assert_eq!(
            outcome.unwrap().keys,
            30,
            "{name}: the room of the spent keys"
        );
        assert_eq!(
            ids_of(&node.batches[0]),
            lost,
            "{name}: the kept bytes first"
        );
        assert_eq!(
            device.retired_at(START + 7),
            sorted(lost),
            "{name}: retired when the answer came"
        );
        assert_eq!(device.listed(), None, "{name}");
        assert_eq!(device.used_ids() - used, 30, "{name}: nothing else drawn");
        assert_eq!(device.held().len(), 100, "{name}");
    }
}

// ---- P6: another handle -----------------------------------------------------------------

#[tokio::test]
async fn a_handle_that_marks_the_batch_before_the_answer_makes_the_signer_retire_it() {
    let device = Device::published(60);
    let other = device.restarted();
    let _hook = set_before_answer(move || {
        assert!(other.mark_resent(PEER).unwrap().is_some());
    });

    let (outcome, node) = refill(&device.profile, refuses()).await;

    assert!(outcome.is_err());
    assert_eq!(
        device.retired_at(START),
        sorted(ids_of(&node.batches[0])),
        "the refusal proves nothing about the bytes the other handle sent"
    );
    assert_eq!(device.listed(), None, "never listed");
    assert_eq!(device.held().len(), 100);
}

#[tokio::test]
async fn a_receipt_confirms_a_batch_another_handle_marked() {
    let device = Device::published(60);
    let other = device.restarted();
    let _hook = set_before_answer(move || {
        assert!(other.mark_resent(PEER).unwrap().is_some());
    });

    let (outcome, _) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(outcome.unwrap().receipt, receipt(100, 0));
    assert!(device.kept_unconfirmed().is_none());
    assert_eq!(device.retired(), [] as [(u32, u64); 0]);
}

#[tokio::test]
async fn a_batch_the_signer_listed_is_not_sent_again_by_another_handle() {
    let (device, listed) = with_forty_listed().await;
    let other = device.restarted();
    assert_eq!(other.mark_resent(PEER).unwrap(), None, "nothing is kept");

    let (outcome, node) = refill(&other, PoolNode::holding(60)).await;

    assert_eq!(outcome.unwrap().keys, 40);
    assert_eq!(node.batches.len(), 1, "no kept bytes are sent");
    assert_eq!(ids_of(&node.batches[0]), listed);
    assert_eq!(node.batches[0].sequence, 3);
}

// ---- P7, P8: the gap and the node -------------------------------------------------------

#[tokio::test]
async fn a_batch_signed_for_another_node_since_the_listing_retires_the_list() {
    let (device, listed) = with_forty_listed().await;
    let (outcome, elsewhere) = refill(&device.profile, PoolNode::at(OTHER_NODE, 0)).await;
    assert_eq!(outcome.unwrap().keys, 0, "room 0: a batch of no keys");
    assert_eq!(elsewhere.batches[0].sequence, 3);
    let device = device.reopened_at(START + 9);

    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(outcome.unwrap().keys, 0, "the list is not offered");
    assert_eq!(node.batches[0].sequence, 4);
    assert_eq!(device.retired_at(START + 9), sorted(listed));
    assert_eq!(device.listed(), None);
}

#[tokio::test]
async fn a_sequence_recorded_for_the_node_since_the_listing_retires_the_list() {
    let (device, listed) = with_forty_listed().await;
    batch_sequence::record_sent(&device.profile.database, PEER, 9).unwrap();
    let device = device.reopened_at(START + 9);

    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(outcome.unwrap().keys, 0);
    assert_eq!(node.batches[0].sequence, 10);
    assert_eq!(device.retired_at(START + 9), sorted(listed));
}

#[tokio::test]
async fn a_refill_at_another_node_never_carries_a_listed_key() {
    let (device, listed) = with_forty_listed().await;

    let (_, no_room) = refill(&device.profile, PoolNode::at(OTHER_NODE, 0)).await;
    assert!(no_room.batches[0].one_time_prekeys.is_empty(), "room 0");
    assert_eq!(device.listed(), Some((2, listed.clone())), "still listed");

    spend(&device.profile, &device.first_batch[..30]);
    let used = device.used_ids();
    let (outcome, room) = refill(&device.profile, PoolNode::at(OTHER_NODE, 0)).await;

    assert_eq!(outcome.unwrap().keys, 30, "room 30: fresh keys only");
    assert!(
        ids_of(&room.batches[0])
            .iter()
            .all(|id| !listed.contains(id)),
        "no listed id at another node"
    );
    assert_eq!(device.used_ids() - used, 30);
    assert_eq!(
        device.listed(),
        Some((2, listed)),
        "the list is not touched"
    );
}

// ---- P10: silence --------------------------------------------------------------------------

#[tokio::test]
async fn the_silent_step_stamps_the_listed_keys_and_they_leave_the_list() {
    let (device, _) = with_forty_listed().await;
    let device = device.reopened_at(START + KEEP_SECONDS);

    device
        .profile
        .settle_prekey_custody(&public(), true)
        .unwrap();

    assert_eq!(device.retired_at(START + KEEP_SECONDS).len(), 100);
    assert_eq!(device.listed(), None);
    assert_eq!(device.ledger().all_ids(), [] as [u32; 0]);
}

// ---- P11: the keys are the held ones -------------------------------------------------------

#[tokio::test]
async fn the_keys_offered_again_are_the_held_public_halves_and_the_sealed_set_is_not_rewritten() {
    let (device, listed) = with_forty_listed().await;
    let held = device.profile.held_for_refill().unwrap();
    let sealed_before = held.sealed.to_vec();
    let public_halves = held.prekeys.one_time_public_halves(&listed).unwrap();

    let (_, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(node.batches[0].one_time_prekeys, public_halves);
    assert_eq!(
        device.profile.held_for_refill().unwrap().sealed.to_vec(),
        sealed_before,
        "no key was made or moved"
    );
}

#[tokio::test]
async fn only_the_fresh_keys_of_a_batch_that_offers_listed_keys_are_drawn() {
    let (device, listed) = with_forty_listed().await;
    spend(&device.profile, &device.first_batch[..30]);
    let used = device.used_ids();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(30)).await;

    assert_eq!(outcome.unwrap().keys, 70, "40 listed, 30 fresh");
    assert_eq!(ids_of(&node.batches[0])[..40], listed);
    assert_eq!(
        device.used_ids() - used,
        30,
        "ids drawn for the fresh keys only"
    );
    assert_eq!(device.held().len(), 100);
    assert_eq!(sorted(device.ledger().all_ids()), device.held());
}

// ---- P12: a removed device ----------------------------------------------------------------

#[tokio::test]
async fn a_removed_device_offers_nothing_and_changes_nothing() {
    let (device, listed) = with_forty_listed().await;
    remove_this_device(&device);
    let sent = device.highest_sent(PEER);

    let mut directory = crate::directory::DirectoryClient::new(PoolNode::holding(60));
    let attempt = device
        .profile
        .refill_one_time_prekeys(&public(), &mut directory)
        .await;

    assert!(!attempt.reached);
    assert!(
        matches!(
            attempt.result,
            Err(RefillError::Sdk(SdkError::OwnDeviceRemoved))
        ),
        "{:?}",
        attempt.result
    );
    assert_eq!(directory.into_node().batches.len(), 0, "no request left");
    assert_eq!(device.listed(), Some((2, listed)));
    assert_eq!(device.highest_sent(PEER), sent);
}

// ---- P14: a clock that gives no time ---------------------------------------------------------

#[tokio::test]
async fn a_clock_with_no_time_retires_at_stamp_zero_and_nothing_is_offered_or_wiped() {
    let (device, listed) = with_forty_listed().await;
    let device = device.reopened_at(0);

    let (outcome, node) = refill(&device.profile, refuses()).await;
    assert!(outcome.is_err());
    assert_eq!(ids_of(&node.batches[0]), listed, "offered first");
    assert_eq!(
        device.retired(),
        sorted(listed.clone())
            .into_iter()
            .map(|id| (id, 0))
            .collect::<Vec<_>>(),
        "stamp 0: not yet published"
    );

    let device = device.reopened_at(START + 100 * KEEP_SECONDS);
    wipe_what_is_due(&device.profile);
    device
        .profile
        .settle_prekey_custody(&public(), true)
        .unwrap();
    assert_eq!(
        device.held().len(),
        100,
        "a key with no stamp is never wiped"
    );
    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;
    assert_eq!(outcome.unwrap().keys, 0);
    assert_eq!(node.batches[0].one_time_prekeys, [] as [OneTimePrekey; 0]);
}
