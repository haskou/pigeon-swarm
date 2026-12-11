// SPDX-License-Identifier: AGPL-3.0-only
//! What the node's answer to the kept bundle does (spec 3.2.1 rows P2 to P5):
//! only a `PublishBundle` answer of the kept version confirms, and the first
//! one stamps the retired pair at the time of the answer; an answer that does
//! not confirm keeps both pairs, the record and the counter, and the next step
//! sends the same bytes; a step at or after the rotation plus 30 days that sent
//! the bytes and got no confirmation stamps at its own time; the first step at
//! or after the stamp plus 30 days wipes the pair and its seen base keys, then
//! rotates, then sends the new bundle.

use pigeon_core::base_key_list::{AccountBaseKeyCap, base_key_room};
use pigeon_crypto::hex;
use pigeon_crypto::prekeys::StaticPrekeyIds;
use pigeon_crypto::session::seen_base_key::SeenBaseKey;
use pigeon_proto::directory::ErrorCode;
use pigeon_store::seen_base_keys::{self, BaseKeyEntry};

use super::{
    Answer, BundleNode, DAY, Device, GRACE, ROTATED, assert_rotated, remove_this_device,
    set_before_answer,
};

/// The name prefix of the seen base keys in the store (`seen_base_keys`).
const SEEN_PREFIX: &str = "seen-base-key.v1.";

/// The name of the seen-base-key row of `entry`, in the layout of the store's `seen_base_keys`
/// module: both ids in eight hex digits, then the 33-byte key.
fn seen_name(entry: &BaseKeyEntry) -> String {
    format!(
        "{SEEN_PREFIX}{:08x}.{:08x}.{}",
        entry.signed_prekey_id(),
        entry.kyber_prekey_id(),
        hex::encode(entry.base_key())
    )
}

/// Lists the key `number` of `pair` under an account of the test and stores its seen-base-key row
/// in the database of `device`, as a first message does; returns the name of the row.
fn plant_seen_row(device: &Device, pair: StaticPrekeyIds, number: u32) -> String {
    let key =
        SeenBaseKey::for_tests(pair.signed_prekey_id(), pair.kyber_prekey_id(), number).unwrap();
    let entry = BaseKeyEntry::of(&key);
    let (account, cap) = ([7; 32], AccountBaseKeyCap::FULL);
    device
        .profile
        .database
        .transaction(|transaction| {
            let read = seen_base_keys::read_list_in(transaction, &account, cap)?;
            let room = base_key_room(cap, read).expect("the list has room");
            seen_base_keys::insert_listed_in(transaction, room, &entry)
        })
        .unwrap();
    seen_name(&entry)
}

fn seen_rows(device: &Device) -> Vec<String> {
    let mut names = device
        .profile
        .database
        .names_with_prefix(SEEN_PREFIX)
        .unwrap();
    names.sort();
    names
}

/// A published device whose pair rotated at [`ROTATED`] in a step at a node
/// that gave `answer`, with the old pair's ids.
async fn rotated_answering(answer: Answer) -> (Device, StaticPrekeyIds) {
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::answering(answer)).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
    assert_eq!(node.bundles.len(), 1, "{answer:?}: one request, no re-sign");
    (device, old)
}

// ---- P2: an answer that does not confirm ---------------------------------------

#[tokio::test]
async fn every_answer_that_does_not_confirm_keeps_both_pairs_the_record_and_the_counter() {
    for answer in [
        Answer::Refuse(ErrorCode::QuotaExceeded),
        Answer::Refuse(ErrorCode::Invalid),
        Answer::Stale(7),
        Answer::TimedOut,
        Answer::OtherKind,
        Answer::Unreadable,
        Answer::Version(1),
        Answer::Version(3),
    ] {
        let (device, old) = rotated_answering(answer).await;
        let record = device.record();
        let current = device.current();

        device.at(ROTATED + DAY);
        let (_, node) = device.step(BundleNode::answering(answer)).await;

        let sent = node.only_bundle();
        assert_eq!(
            sent,
            &device.kept_bundle(),
            "{answer:?}: the kept bytes again"
        );
        assert_eq!(
            sent.encode().unwrap(),
            record.as_ref().unwrap()[9..],
            "{answer:?}: byte for byte"
        );
        assert_eq!(device.record(), record, "{answer:?}: the record stays");
        assert_eq!(device.signed_version(), 2, "{answer:?}: no re-sign");
        assert_eq!(device.current(), current, "{answer:?}: no new pair");
        assert_eq!(device.retired(), Some(old), "{answer:?}: both pairs kept");

        // Stamped by none of these answers: the step at the rotation plus 30
        // days finds no stamp to wipe by (it stamps at its own time, row P4).
        device.at(ROTATED + GRACE);
        let _ = device.step(BundleNode::answering(answer)).await;
        assert_eq!(device.retired(), Some(old), "{answer:?}: never stamped");
    }

    // The twin: a confirmation at the rotation stamps, and the same step at
    // the rotation plus 30 days wipes.
    let (device, old) = rotated_answering(Answer::Confirm).await;
    device.at(ROTATED + GRACE);
    let _ = device.step(BundleNode::confirming()).await;
    assert_ne!(device.retired(), Some(old), "the confirmed pair is wiped");
}

// ---- P3: the first confirmation stamps, at the time of the answer --------------

#[tokio::test]
async fn the_first_confirmation_stamps_at_the_time_of_its_answer_and_a_later_one_never_moves_it() {
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED);
    let clock = device.clock.clone();
    let armed = set_before_answer(move || clock.advance(std::time::Duration::from_secs(7)));
    let (_, node) = device.step(BundleNode::confirming()).await;
    drop(armed);
    assert_eq!(node.bundles.len(), 1);
    let answered_at = ROTATED + 7;

    // Not at the time of the step: the grace runs from the answer.
    device.at(ROTATED + GRACE);
    let (_, node) = device
        .step(BundleNode::at(
            b"the intro node of another network",
            Answer::Confirm,
        ))
        .await;
    assert_eq!(device.retired(), Some(old), "the grace is not over");
    assert_eq!(node.bundles.len(), 1, "a second confirmation");

    device.at(answered_at + GRACE - 1);
    let _ = device.step(BundleNode::confirming()).await;
    assert_eq!(device.retired(), Some(old), "one second short");

    device.at(answered_at + GRACE);
    let _ = device.step(BundleNode::confirming()).await;
    assert_ne!(
        device.retired(),
        Some(old),
        "the first answer's stamp: the second confirmation did not move it"
    );
}

// ---- P4: the silent bound ----------------------------------------------------------

#[tokio::test]
async fn a_step_at_the_rotation_plus_thirty_days_that_sent_and_got_no_confirmation_stamps_at_its_time()
 {
    let (device, old) = rotated_answering(Answer::TimedOut).await;

    device.at(ROTATED + GRACE - 1);
    let (_, node) = device.step(BundleNode::answering(Answer::TimedOut)).await;
    assert_eq!(node.bundles.len(), 1, "sent");
    device.at(ROTATED + GRACE);
    let (_, node) = device.step(BundleNode::answering(Answer::TimedOut)).await;
    assert_eq!(node.bundles.len(), 1, "sent at the bound");
    assert_eq!(device.retired(), Some(old), "stamped, not wiped");

    device.at(ROTATED + 2 * GRACE - 1);
    let _ = device.step(BundleNode::answering(Answer::TimedOut)).await;
    assert_eq!(
        device.retired(),
        Some(old),
        "the stamp is the bound step's, not the step one second before it"
    );

    device.at(ROTATED + 2 * GRACE);
    let _ = device.step(BundleNode::answering(Answer::TimedOut)).await;
    assert_ne!(device.retired(), Some(old), "wiped 30 days after the bound");
}

#[tokio::test]
async fn a_step_at_the_bound_that_sent_nothing_stamps_nothing() {
    let (device, old) = rotated_answering(Answer::TimedOut).await;
    remove_this_device(&device.profile);

    for at in [ROTATED + GRACE, ROTATED + 2 * GRACE, ROTATED + 3 * GRACE] {
        device.at(at);
        let (_, node) = device.step(BundleNode::answering(Answer::TimedOut)).await;
        assert!(node.saw_nothing(), "a removed device sends nothing");
    }

    assert_eq!(device.retired(), Some(old), "never stamped, never wiped");
}

// ---- P5: the wipe, then the rotation, then the send ---------------------------------

#[tokio::test]
async fn the_first_step_at_the_stamp_plus_thirty_days_wipes_the_pair_and_its_seen_keys_then_rotates()
 {
    let (device, old) = rotated_answering(Answer::Confirm).await;
    let second = device.current();
    let stamp_millis = ROTATED * 1000;
    let planted: Vec<String> = [(old, 1), (old, 2), (second, 3)]
        .into_iter()
        .map(|(pair, number)| plant_seen_row(&device, pair, number))
        .collect();

    device.at_millis(stamp_millis + GRACE * 1000 - 1);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_eq!(device.retired(), Some(old), "one millisecond short");
    assert_eq!(node.only_bundle().version, 2, "the kept bundle is sent");
    assert_eq!(seen_rows(&device).len(), 3);

    device.at(ROTATED + GRACE);
    let (_, node) = device.step(BundleNode::confirming()).await;

    assert_eq!(
        device.retired(),
        Some(second),
        "the old pair is gone and the second one is retired in the same step"
    );
    assert_ne!(device.current(), old);
    assert_ne!(device.current(), second);
    assert_eq!(
        seen_rows(&device),
        vec![planted[2].clone()],
        "only the seen keys of the wiped pair are deleted"
    );
    assert_eq!(device.signed_version(), 3);
    let sent = node.only_bundle();
    assert_eq!(
        sent.version, 3,
        "the new bundle, never the record of the wiped pair"
    );
    assert_eq!(sent, &device.kept_bundle());
}
