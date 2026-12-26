// SPDX-License-Identifier: AGPL-3.0-only
//! When the receiver confirms a blob and how: never in the poll that returns its
//! outcome, in batches of at most 64 strictly ascending digests, on the class of
//! connection the source belongs to, again after a lost confirm while the node
//! serves the blob, and once more at the node's time when the node refuses the
//! time.

use std::{slice, sync::Arc};

use pigeon_core::payload::BlobSource;
use pigeon_platform::clock::ManualClock;
use tokio::sync::watch;

use super::{
    super::cursor::{Digest, confirm_batches},
    doubles::{Class, Confirm, Fixture, Node, ScriptedOpens, Step, digest_of, text_of},
};
use crate::{
    closing::Closing,
    error::{SdkError, TransportError},
    profile::ReceiveError,
};

/// The digests of the confirm requests of `node`, in order.
fn confirmed_digests(node: &Node) -> Vec<Vec<Digest>> {
    node.confirms()
        .into_iter()
        .map(|confirm| confirm.digests)
        .collect()
}

#[tokio::test]
async fn a_returned_message_is_confirmed_only_after_the_caller_took_it() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let fixture = Fixture::new();
        let node = Node::default();
        let blob = b"an honest message".to_vec();
        node.put(source, blob.clone());
        let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

        let returned = receiver.poll().await.unwrap();

        assert_eq!(text_of(returned), blob);
        assert!(
            node.confirms().is_empty(),
            "no confirm in the poll that returns it"
        );
        assert_eq!(node.held(source), vec![blob.clone()]);

        receiver.confirm_delivered().await.unwrap();

        assert_eq!(confirmed_digests(&node), vec![vec![digest_of(&blob)]]);
        assert_eq!(node.held(source), Vec::<Vec<u8>>::new());
    }
}

#[tokio::test]
async fn the_next_poll_confirms_what_the_caller_of_the_last_one_took() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"an honest message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    receiver.poll().await.unwrap();

    let next = receiver.poll().await.unwrap();

    assert!(next.is_none());
    assert_eq!(confirmed_digests(&node), vec![vec![digest_of(&blob)]]);
    assert_eq!(node.held(BlobSource::Mailbox), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn a_control_message_is_confirmed_like_a_message_after_the_caller_took_it() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a grant-only message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Control]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    assert!(receiver.poll().await.unwrap().is_some());
    assert_eq!(node.confirms(), Vec::<Confirm>::new());
    receiver.confirm_delivered().await.unwrap();

    assert_eq!(confirmed_digests(&node), vec![vec![digest_of(&blob)]]);
}

#[tokio::test]
async fn a_message_opened_for_a_send_is_confirmed_only_after_poll_returns_it() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a message that arrived while a send read the mailbox".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    receiver.take_grants_from_mailbox().await.unwrap();
    assert!(
        node.confirms().is_empty(),
        "the send that read it did not confirm it"
    );
    // The caller has not been given the message: a confirm the caller sends
    // now must not name it, or a crash before the next poll would lose it.
    receiver.confirm_delivered().await.unwrap();
    assert_eq!(
        node.confirms(),
        Vec::<Confirm>::new(),
        "a message that poll has not returned is not confirmed"
    );

    let returned = receiver.poll().await.unwrap();
    assert_eq!(
        text_of(returned),
        blob,
        "the message is not lost to the send"
    );
    assert!(
        node.confirms().is_empty(),
        "nor in the poll that returns it"
    );

    receiver.confirm_delivered().await.unwrap();
    assert_eq!(confirmed_digests(&node), vec![vec![digest_of(&blob)]]);
}

/// The answer that a send read after its `Put` was refused, when the handle closes behind its first
/// blob: the error of a cut read, never an answer that was looked at whole.
#[tokio::test]
async fn a_close_between_two_blobs_read_for_a_send_is_a_lost_node_and_the_second_stays_there() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blobs = [b"first garbage".to_vec(), b"second garbage".to_vec()];
    let opens = ScriptedOpens::default();
    for blob in &blobs {
        node.put(BlobSource::Mailbox, blob.clone());
        opens.script(blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
    }
    let [first, second] = blobs.map(|blob| vec![digest_of(&blob)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));
    let (signal, requested) = watch::channel(false);
    receiver.closing = Closing::of(requested);

    // The read is polled first: the signal comes when it gives the thread back.
    let (read, ()) = tokio::join!(receiver.take_grants_from_mailbox(), async {
        signal.send(true).unwrap();
    });

    assert!(
        matches!(read, Err(SdkError::Transport(TransportError::Request(_)))),
        "{read:?}"
    );
    assert_eq!(confirmed_digests(&node), slice::from_ref(&first));
    receiver.closing = Closing::never();
    receiver.take_grants_from_mailbox().await.unwrap();
    assert_eq!(confirmed_digests(&node), [first, second]);
}

#[tokio::test]
async fn a_send_confirms_the_blobs_it_read_that_can_never_open() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"garbage".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    receiver.take_grants_from_mailbox().await.unwrap();

    assert_eq!(confirmed_digests(&node), vec![vec![digest_of(&blob)]]);
}

#[test]
fn a_confirm_of_more_than_64_blobs_goes_in_batches_of_at_most_64_strictly_ascending() {
    // 150 digests in no order, 20 of them twice.
    let mut digests: Vec<Digest> = (0..150_u8).rev().map(|byte| [byte; 32]).collect();
    digests.extend((0..20_u8).map(|byte| [byte * 3; 32]));

    let batches = confirm_batches(digests);

    let sizes: Vec<usize> = batches.iter().map(Vec::len).collect();
    assert_eq!(sizes, vec![64, 64, 22]);
    let flat: Vec<Digest> = batches.concat();
    assert!(
        flat.windows(2).all(|pair| pair[0] < pair[1]),
        "ascending, no repeat"
    );
    assert_eq!(flat.len(), 150);
}

#[test]
fn no_digest_makes_no_batch() {
    assert_eq!(confirm_batches(Vec::new()), Vec::<Vec<Digest>>::new());
}

#[tokio::test]
async fn a_poll_over_an_answer_of_more_than_64_blobs_confirms_in_batches_of_at_most_64() {
    let fixture = Fixture::new();
    let node = Node::default();
    node.serve_everything();
    let blobs: Vec<Vec<u8>> = (0..70_u8).map(|index| vec![index; 20]).collect();
    let opens = ScriptedOpens::default();
    for blob in &blobs {
        opens.script(blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
        node.put(BlobSource::Mailbox, blob.clone());
    }
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    receiver.poll().await.unwrap();

    let batches = confirmed_digests(&node);
    let sizes: Vec<usize> = batches.iter().map(Vec::len).collect();
    assert_eq!(sizes, vec![64, 6]);
    for batch in &batches {
        assert!(batch.windows(2).all(|pair| pair[0] < pair[1]));
    }
    assert_eq!(node.held(BlobSource::Mailbox), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn mailbox_confirms_go_on_class_u_and_intro_confirms_on_class_n() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (mailbox_blob, intro_blob) = (b"m".to_vec(), b"i".to_vec());
    node.put(BlobSource::Mailbox, mailbox_blob.clone());
    node.put(BlobSource::IntroQueue, intro_blob.clone());
    let opens = ScriptedOpens::default();
    for blob in [&mailbox_blob, &intro_blob] {
        opens.script(blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
    }
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    receiver.poll().await.unwrap();

    let classes: Vec<(Class, bool, Vec<Digest>)> = node
        .confirms()
        .into_iter()
        .map(|confirm| (confirm.class, confirm.time_ms.is_some(), confirm.digests))
        .collect();
    assert_eq!(
        classes,
        vec![
            (Class::Own, true, vec![digest_of(&mailbox_blob)]),
            (Class::Named, false, vec![digest_of(&intro_blob)]),
        ],
        "the mailbox signs a time, the intro queue a challenge"
    );
}

#[tokio::test]
async fn the_confirm_names_the_digest_of_the_bytes_read() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"abc".to_vec();
    node.put(BlobSource::IntroQueue, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    receiver.poll().await.unwrap();

    // The digest is the SHA-256 of the exact bytes (spec section 4.5.9): the
    // node deletes by it, so a confirm that named anything else deletes nothing.
    // The expected value is the published vector of SHA-256 over "abc".
    let sha256_of_abc: Digest = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(confirmed_digests(&node), vec![vec![sha256_of_abc]]);
    assert_eq!(node.held(BlobSource::IntroQueue), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn a_removed_device_sends_no_intro_confirm() {
    let fixture = Fixture::unbaselined();
    let node = Node::default();
    let blob = b"an honest first message".to_vec();
    node.put(BlobSource::IntroQueue, blob.clone());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    assert_eq!(text_of(receiver.poll().await.unwrap()), blob);

    fixture.scene.remove_this_device();
    let confirmed = receiver.confirm_delivered().await;

    assert_eq!(confirmed, Err(SdkError::OwnDeviceRemoved));
    assert!(
        node.confirms().is_empty(),
        "no intro confirm for a removed device"
    );
    assert_eq!(node.held(BlobSource::IntroQueue), vec![blob]);
}

#[tokio::test]
async fn a_removed_device_sends_no_mailbox_confirm() {
    let fixture = Fixture::unbaselined();
    let node = Node::default();
    let blob = b"an honest message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    assert_eq!(text_of(receiver.poll().await.unwrap()), blob);

    fixture.scene.remove_this_device();
    let confirmed = receiver.confirm_delivered().await;

    assert_eq!(confirmed, Err(SdkError::OwnDeviceRemoved));
    assert!(
        node.confirms().is_empty(),
        "no mailbox confirm for a removed device"
    );
    assert_eq!(node.held(BlobSource::Mailbox), vec![blob]);
}

#[tokio::test]
async fn a_lost_confirm_is_sent_again_while_the_node_still_serves_the_blob() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"garbage".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    node.answer_next_confirm(Err(TransportError::TimedOut));
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

    receiver.poll().await.unwrap();
    assert_eq!(
        node.held(BlobSource::Mailbox),
        vec![blob.clone()],
        "the confirm was lost"
    );
    receiver.poll().await.unwrap();

    assert_eq!(
        confirmed_digests(&node),
        vec![vec![digest_of(&blob)], vec![digest_of(&blob)]]
    );
    assert_eq!(node.held(BlobSource::Mailbox), Vec::<Vec<u8>>::new());
    assert_eq!(
        opens.times_given(&blob),
        1,
        "the blob is not opened again, only confirmed"
    );
}

#[tokio::test]
async fn a_lost_confirm_is_not_sent_again_once_the_node_stopped_serving_the_blob() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"garbage".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    node.answer_next_confirm(Err(TransportError::TimedOut));
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));
    receiver.poll().await.unwrap();

    node.drop_oldest(BlobSource::Mailbox);
    receiver.poll().await.unwrap();

    assert_eq!(node.confirms().len(), 1, "nothing is left to confirm");
}

/// A receiver over a node whose first confirm is refused for its time, on a
/// clock that shows `own_secs`.
async fn confirm_refused_for_its_time(
    own_secs: u64,
    node_time_ms: u64,
    refusals: usize,
) -> (Node, Result<(), SdkError>) {
    let fixture = Fixture::new();
    let node = Node::default();
    node.put(BlobSource::Mailbox, b"an honest message".to_vec());
    for _ in 0..refusals {
        node.answer_next_confirm(Err(TransportError::TimestampRefused { node_time_ms }));
    }
    let clock = Arc::new(ManualClock::at_unix_secs(own_secs));
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(ScriptedOpens::default()))
        .with_clock(clock);
    receiver.poll().await.unwrap();
    let confirmed = receiver.confirm_delivered().await;
    (node, confirmed)
}

fn confirm_times(node: &Node) -> Vec<Option<u64>> {
    node.confirms()
        .into_iter()
        .map(|confirm| confirm.time_ms)
        .collect()
}

#[tokio::test]
async fn a_confirm_refused_for_its_time_is_sent_once_more_at_the_node_time() {
    let (node, confirmed) = confirm_refused_for_its_time(5_000, 1_234_000, 1).await;

    assert_eq!(confirmed, Ok(()));
    assert_eq!(confirm_times(&node), vec![Some(5_000_000), Some(1_234_000)]);
    assert_eq!(node.held(BlobSource::Mailbox), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn a_node_that_names_a_time_above_the_own_clock_is_answered_at_the_own_clock() {
    let (node, confirmed) = confirm_refused_for_its_time(5_000, 9_000_000, 1).await;

    assert_eq!(confirmed, Ok(()));
    assert_eq!(confirm_times(&node), vec![Some(5_000_000), Some(5_000_000)]);
}

#[tokio::test]
async fn a_second_refusal_for_the_time_is_an_error_and_there_is_no_third_request() {
    let (node, confirmed) = confirm_refused_for_its_time(5_000, 1_234_000, 3).await;

    assert!(matches!(
        confirmed,
        Err(SdkError::Transport(TransportError::TimestampRefused { .. }))
    ));
    assert_eq!(node.confirms().len(), 2, "one correction, never a loop");
    assert_eq!(
        node.held(BlobSource::Mailbox).len(),
        1,
        "the blob stays for a later confirm"
    );
}
