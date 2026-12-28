// SPDX-License-Identifier: AGPL-3.0-only
//! A blob whose text was shown already (`ReceiveError::AlreadyShown`) is confirmed and deleted
//! like a refused one, and the expiry sweep of the seen message ids runs from a receiver only
//! after every receiver of the profile has read the mailbox with nothing new left, then once a
//! day (ADR 0021 section 2.6.2, "Seen message ids (receiver)").

use pigeon_core::{account::Account, outbox::MessageId, payload::BlobSource};
use pigeon_crypto::{account::AccountId, registration_id::RegistrationId};

use super::doubles::{Fixture, Node, ScriptedOpens, Step, digest_of};
use crate::profile::ReceiveError;

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

/// An account that is not the profile's.
fn sender() -> AccountId {
    *Account::from_seed_bytes(SEED, RegistrationId::generate())
        .unwrap()
        .keys()
        .unwrap()
        .account_id()
}

fn id(number: u8) -> MessageId {
    MessageId::from_bytes([number; 16])
}

#[tokio::test]
async fn a_duplicate_is_confirmed_and_deleted_and_never_opened_again() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let fixture = Fixture::new();
        let node = Node::default();
        let blob = vec![9_u8; 120];
        node.put(source, blob.clone());
        let opens = ScriptedOpens::default();
        opens.script(&blob, &[Step::Refuses(|| ReceiveError::AlreadyShown)]);
        let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

        assert!(receiver.poll().await.unwrap().is_none(), "nothing is shown");
        assert!(receiver.poll().await.unwrap().is_none());

        let confirms = node.confirms();
        assert_eq!(confirms.len(), 1, "one confirm for the duplicate");
        assert_eq!(confirms[0].digests, vec![digest_of(&blob)]);
        assert!(node.held(source).is_empty(), "the node deleted the blob");
        assert_eq!(opens.times_given(&blob), 1, "opened once");
    }
}

#[tokio::test]
async fn a_copy_refused_by_its_sender_time_is_confirmed_and_deleted_and_never_opened_again() {
    for refusal in [
        || ReceiveError::SenderTimeAhead,
        || ReceiveError::AtOrBelowWatermark,
    ] {
        let fixture = Fixture::new();
        let node = Node::default();
        let blob = vec![9_u8; 120];
        node.put(BlobSource::Mailbox, blob.clone());
        let opens = ScriptedOpens::default();
        opens.script(&blob, &[Step::Refuses(refusal)]);
        let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

        assert!(receiver.poll().await.unwrap().is_none(), "nothing is shown");
        assert!(receiver.poll().await.unwrap().is_none());

        let confirms = node.confirms();
        assert_eq!(confirms.len(), 1, "one confirm for the refusal");
        assert_eq!(confirms[0].digests, vec![digest_of(&blob)]);
        assert!(
            node.held(BlobSource::Mailbox).is_empty(),
            "the node deleted the blob"
        );
        assert_eq!(opens.times_given(&blob), 1, "opened once");
    }
}

/// The profile of `fixture` holds an expired entry of `sender()` under `id(number)`.
pub(super) fn plant_expired(fixture: &Fixture, number: u8) {
    fixture
        .scene
        .profile
        .plant_shown_id_for_a_test(&sender(), &id(number), (0, 0));
}

pub(super) fn holds(fixture: &Fixture, number: u8) -> bool {
    fixture
        .scene
        .profile
        .holds_seen_id_for_a_test(&sender(), &id(number))
}

#[tokio::test]
async fn the_first_round_that_reads_the_mailbox_dry_sweeps_the_expired_ids() {
    let fixture = Fixture::new();
    plant_expired(&fixture, 1);
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);

    receiver.poll().await.unwrap();

    assert!(!holds(&fixture, 1), "the expired id was swept");
}

#[tokio::test]
async fn no_sweep_runs_while_a_blob_is_still_waiting_in_the_mailbox() {
    let fixture = Fixture::new();
    plant_expired(&fixture, 1);
    let node = Node::default();
    node.put(BlobSource::Mailbox, vec![5_u8; 40]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    let first = receiver.poll().await.unwrap();

    assert!(first.is_some(), "the blob opened");
    assert!(
        holds(&fixture, 1),
        "the round that opened a blob swept nothing"
    );
    receiver.poll().await.unwrap();
    assert!(!holds(&fixture, 1), "the next round read the mailbox dry");
}

/// The sender time the entry that expires in the next test carries.
const EXPIRED_SENDER_TIME_MS: u64 = 1_700_000_000_000;

#[tokio::test]
async fn a_waiting_blob_is_opened_before_the_expiry_of_an_entry_moves_the_floor() {
    let fixture = Fixture::new();
    fixture
        .scene
        .profile
        .plant_shown_id_for_a_test(&sender(), &id(1), (0, EXPIRED_SENDER_TIME_MS));
    let node = Node::default();
    node.put(BlobSource::Mailbox, vec![5_u8; 40]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    let floor = || fixture.scene.profile.marks_for_a_test(&sender()).floor();

    assert!(receiver.poll().await.unwrap().is_some(), "the blob opened");
    assert_eq!(
        floor(),
        None,
        "the waiting blob was read against the old floor"
    );

    receiver.poll().await.unwrap();
    assert_eq!(floor(), Some(EXPIRED_SENDER_TIME_MS), "the sweep raised it");
}

#[tokio::test]
async fn no_sweep_runs_before_every_receiver_of_the_profile_has_caught_up() {
    let fixture = Fixture::new();
    plant_expired(&fixture, 1);
    let (node_a, node_b) = (Node::default(), Node::default());
    node_b.put(BlobSource::Mailbox, vec![5_u8; 40]);
    let mut caught_up = fixture.receiver(&node_a);
    let mut behind = fixture.receiver_opening(&node_b, Box::new(ScriptedOpens::default()));

    caught_up.poll().await.unwrap();
    assert!(holds(&fixture, 1), "the other receiver has not caught up");

    behind.poll().await.unwrap();
    assert!(holds(&fixture, 1), "its round opened a blob");
    behind.poll().await.unwrap();
    assert!(!holds(&fixture, 1), "every receiver has caught up");
}

#[tokio::test]
async fn an_intro_read_that_fails_holds_the_sweep_back_until_the_intro_queue_is_read_dry() {
    let fixture = Fixture::new();
    plant_expired(&fixture, 1);
    let node = Node::default();
    node.fail_reads(BlobSource::IntroQueue, true);
    let mut receiver = fixture.receiver(&node);

    receiver.poll().await.unwrap();
    assert!(holds(&fixture, 1), "the intro pages were not read");

    node.fail_reads(BlobSource::IntroQueue, false);
    receiver.poll().await.unwrap();
    assert!(!holds(&fixture, 1), "both sources were read dry");
}

#[tokio::test]
async fn a_receiver_that_is_dropped_no_longer_holds_the_sweep_back() {
    let fixture = Fixture::new();
    plant_expired(&fixture, 1);
    let (node_a, node_b) = (Node::default(), Node::default());
    let mut caught_up = fixture.receiver(&node_a);
    let behind = fixture.receiver(&node_b);

    drop(behind);
    caught_up.poll().await.unwrap();

    assert!(!holds(&fixture, 1));
}

#[tokio::test]
async fn the_next_sweep_waits_a_day() {
    let fixture = Fixture::new();
    plant_expired(&fixture, 1);
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    receiver.poll().await.unwrap();
    assert!(!holds(&fixture, 1));

    plant_expired(&fixture, 2);
    receiver.poll().await.unwrap();

    assert!(holds(&fixture, 2), "a day has not passed since the sweep");
}

#[tokio::test]
async fn a_round_that_takes_only_linking_events_does_not_sweep() {
    let fixture = Fixture::new();
    plant_expired(&fixture, 1);
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);

    receiver.poll_linking().await.unwrap();

    assert!(holds(&fixture, 1));
}
