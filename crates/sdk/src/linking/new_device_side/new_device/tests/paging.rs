// SPDX-License-Identifier: AGPL-3.0-only
//! The new device pages a capped `ReadIntro` answer (ADR 0025 section 2.8.3,
//! N6, "Paging a capped answer" and "The confirm"). The provisionings are real: real seeds,
//! records, bundles and libsignal sessions, put by the real `ExistingDevice::send`. The node is
//! scripted with the window of a real one (64 blobs or 1 MiB, oldest first) and deletes by the
//! `SHA-256` of the bytes when it is told to; the junk is random-looking bytes that no check of N1
//! to N5 accepts.

use pigeon_crypto::mailbox_write_proof::BlobDigest;
use pigeon_proto::mailbox_v1::{
    ErrorCode, IntroBlobName,
    limits::{MAX_BLOB_BYTES, MAX_GET_BLOBS},
};

use super::*;
use crate::error::TransportError;

const OTHER_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// The name a test expects for `blob`: computed here, from the bytes.
fn name_of(blob: &[u8]) -> IntroBlobName {
    IntroBlobName::new(*BlobDigest::of(blob).as_bytes())
}

/// The names of `blobs`, ascending and without repeats, as a confirm lists
/// them.
fn names_of(blobs: &[Vec<u8>]) -> Vec<IntroBlobName> {
    let mut names: Vec<IntroBlobName> = blobs.iter().map(|blob| name_of(blob)).collect();
    names.sort();
    names.dedup();
    names
}

/// A blob of `length` bytes that is nothing a provisioning is; `index` keeps
/// the blobs apart.
fn junk(index: usize, length: usize) -> Vec<u8> {
    let mut blob = vec![0xA5_u8; length];
    blob[..8].copy_from_slice(&u64::try_from(index).expect("index").to_be_bytes());
    blob
}

impl Scene {
    /// Puts `count` junk blobs of `length` bytes into the queue, after what is
    /// there.
    fn queue_junk(&self, count: usize, length: usize) -> Vec<Vec<u8>> {
        let blobs: Vec<Vec<u8>> = (0..count).map(|index| junk(index, length)).collect();
        self.node
            .puts
            .lock()
            .expect("puts")
            .extend(blobs.iter().cloned());
        blobs
    }

    /// The account of `OTHER_SEED` provisions the new device too.
    async fn provision_from_another_account(&self) {
        let other = Existing::with_seed(OTHER_SEED, self.clock.as_ref());
        self.provision_from(&other).await;
    }
}

#[tokio::test]
async fn a_provisioning_behind_64_junk_blobs_is_accepted() {
    let mut scene = scene().await;
    let junk_blobs = scene.queue_junk(MAX_GET_BLOBS, 64);
    scene.provision_from(&scene.existing).await;

    assert_eq!(
        scene.linking.poll().await,
        Ok(Watch::Waiting),
        "a full page"
    );
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert_eq!(scene.node.confirms(), vec![names_of(&junk_blobs)]);
    assert_eq!(scene.node.queued(), 1, "only the provisioning is left");

    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
    assert!(scene.linking.holds_secrets());
}

#[tokio::test]
async fn a_second_account_behind_63_junk_blobs_gives_another_device_answered() {
    let mut scene = scene().await;
    scene.provision_from(&scene.existing).await;
    scene.queue_junk(MAX_GET_BLOBS - 1, 64);
    scene.provision_from_another_account().await;

    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));
    assert_eq!(scene.node.confirms()[0].len(), MAX_GET_BLOBS);
    assert_eq!(scene.linking.poll().await, Ok(Watch::AnotherDeviceAnswered));
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn a_second_account_behind_64_junk_blobs_gives_another_device_answered() {
    let mut scene = scene().await;
    scene.queue_junk(MAX_GET_BLOBS, 64);
    scene.provision_from(&scene.existing).await;
    scene.provision_from_another_account().await;

    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));
    assert_eq!(scene.linking.poll().await, Ok(Watch::AnotherDeviceAnswered));
    assert_eq!(scene.node.closed(), 1, "the invitation is withdrawn");
    assert!(scene.linking.accepted().is_none());
}

#[tokio::test]
async fn a_second_account_behind_a_byte_truncated_answer_gives_another_device_answered() {
    // The escape of ADR 0025 section 2.8.3: a provisioning and three blobs of
    // 256 KiB fill an answer to 1 MiB, the node leaves the second provisioning
    // out, and the answer holds 4 blobs, far below the count limit.
    let mut scene = scene().await;
    scene.provision_from(&scene.existing).await;
    scene.queue_junk(3, MAX_BLOB_BYTES);
    scene.provision_from_another_account().await;

    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));
    assert_eq!(scene.node.read_count(), 1);
    assert_eq!(scene.node.confirms()[0].len(), 4, "the answer held 4 blobs");
    assert_eq!(scene.node.queued(), 1, "the second provisioning is left");

    assert_eq!(scene.linking.poll().await, Ok(Watch::AnotherDeviceAnswered));
}

#[tokio::test]
async fn a_provisioning_with_a_few_small_blobs_is_accepted_at_once_and_confirms_nothing() {
    let mut scene = scene().await;
    scene.provision_from(&scene.existing).await;
    scene.queue_junk(3, 64);

    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
    assert_eq!(
        scene.node.confirms(),
        Vec::<Vec<IntroBlobName>>::new(),
        "the close follows"
    );
    assert_eq!(scene.node.closed(), 1);
}

#[tokio::test]
async fn two_identical_junk_blobs_are_confirmed_by_one_name() {
    let mut scene = scene().await;
    let blob = junk(1, 64);
    scene
        .node
        .puts
        .lock()
        .expect("puts")
        .extend([blob.clone(), blob.clone()]);

    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));

    assert_eq!(scene.node.confirms(), vec![vec![name_of(&blob)]]);
    assert_eq!(
        scene.node.queued(),
        0,
        "the node deletes both by their name"
    );
}

#[tokio::test]
async fn an_empty_queue_confirms_nothing() {
    let mut scene = scene().await;

    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));

    assert_eq!(scene.node.confirms(), Vec::<Vec<IntroBlobName>>::new());
}

#[tokio::test]
async fn a_failed_confirm_keeps_what_was_judged_and_the_next_round_confirms_the_same_blobs() {
    let mut scene = scene().await;
    let junk_blobs = scene.queue_junk(MAX_GET_BLOBS, 64);
    scene.provision_from(&scene.existing).await;
    scene.node.fail_next_confirms(1);

    let failed = scene.linking.poll().await;

    assert!(matches!(
        failed,
        Err(LinkingError::Transport(TransportError::Request(_)))
    ));
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert_eq!(
        scene.node.queued(),
        MAX_GET_BLOBS + 1,
        "nothing was deleted"
    );

    // The same 64 blobs come back: they are confirmed again, not skipped and
    // not judged again.
    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));
    let confirms = scene.node.confirms();
    assert_eq!(confirms, vec![names_of(&junk_blobs), names_of(&junk_blobs)]);
    assert_eq!(scene.node.queued(), 1);
    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
}

#[tokio::test]
async fn a_failed_confirm_does_not_lose_the_first_account_for_the_decision_of_n6() {
    let mut scene = scene().await;
    scene.provision_from(&scene.existing).await;
    scene.queue_junk(MAX_GET_BLOBS - 1, 64);
    scene.provision_from_another_account().await;
    scene.node.fail_next_confirms(1);

    assert!(scene.linking.poll().await.is_err());
    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));

    assert_eq!(scene.linking.poll().await, Ok(Watch::AnotherDeviceAnswered));
}

#[tokio::test]
async fn a_cancel_during_the_read_confirms_nothing() {
    let mut scene = scene().await;
    scene.queue_junk(MAX_GET_BLOBS, 64);
    let cancel = scene.linking.cancel_handle();
    scene.node.on_read(move || cancel.cancel());

    assert_eq!(
        scene.linking.poll().await,
        Ok(Watch::Cancelled(Withdrawal::Confirmed))
    );

    assert_eq!(scene.node.confirms(), Vec::<Vec<IntroBlobName>>::new());
    assert_eq!(scene.node.queued(), MAX_GET_BLOBS);
    assert_eq!(scene.linking.state(), LinkingState::Over);
}

#[tokio::test]
async fn a_read_that_fails_confirms_nothing_and_leaves_the_invitation_open() {
    let mut scene = scene().await;
    scene.queue_junk(MAX_GET_BLOBS, 64);
    scene.node.fail_next_reads(1);

    assert!(scene.linking.poll().await.is_err());

    assert_eq!(scene.node.confirms(), Vec::<Vec<IntroBlobName>>::new());
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));
}

#[tokio::test]
async fn a_read_that_ends_the_invitation_ends_the_linking_even_when_the_error_is_not_ended() {
    let mut scene = scene().await;
    // The node lost the binding, so the read restarts the invitation; the
    // clock then reads a time before 1970 and no new bundle can be stamped.
    // The invitation is over, but the error that says so is the bundle's and
    // not `Ended`.
    scene
        .node
        .fail_reads_with(vec![TransportError::Rejected(ErrorCode::Denied)]);
    scene
        .clock
        .set_back(std::time::Duration::from_hours(60 * 365 * 24));

    let error = scene.linking.poll().await.expect_err("the restart fails");
    assert!(matches!(error, LinkingError::Bundle(_)), "{error:?}");

    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert_eq!(
        scene.linking.poll().await,
        Err(LinkingError::NewDeviceOutOfOrder)
    );
}

#[tokio::test]
async fn paging_stops_at_the_end_of_the_grace() {
    let mut scene = scene().await;
    scene.queue_junk(MAX_GET_BLOBS, 64);
    // A node that never deletes keeps every answer full.
    scene.node.fail_next_confirms(usize::MAX);
    assert!(scene.linking.poll().await.is_err());
    assert_eq!(scene.node.read_count(), 1);

    scene
        .clock
        .advance(crate::linking::INVITATION_LIFETIME + crate::linking::DELIVERY_GRACE);

    assert_eq!(scene.linking.poll().await, Ok(Watch::Expired));
    assert_eq!(scene.node.read_count(), 1, "no read after the grace");
    assert_eq!(scene.linking.state(), LinkingState::Over);
}
