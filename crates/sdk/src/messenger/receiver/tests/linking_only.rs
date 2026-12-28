// SPDX-License-Identifier: AGPL-3.0-only
//! The linking-only read of the receiver ([`Receiver::poll_linking`]) and its
//! wait ([`Receiver::receive_linking`]): what they leave alone and what they
//! refuse. No linking is pending in these tests, so every blob is one the
//! linking state leaves alone; the blobs the linking state takes have their
//! tests in `linking::existing_side::existing::route::tests::receiver`. The
//! handler is a spy that counts the blobs it is given.

use std::time::Duration;

use pigeon_core::payload::BlobSource;
use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::limits::{
    MAX_BLOB_BYTES, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES,
};

use super::doubles::{Fixture, Node, ScriptedOpens, digest_of, text_of};
use crate::{
    error::SdkError,
    linking::{InboxOutcome, ReplyEvent},
    messenger::{
        MIN_RECEIVE_POLL_INTERVAL,
        receiver::{Opened, cursor::Digest},
    },
};

/// `count` distinct blobs of `bytes` bytes each.
fn blobs(count: usize, bytes: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| vec![u8::try_from(index % 251).unwrap(); bytes])
        .collect()
}

#[tokio::test]
async fn a_blob_the_linking_state_leaves_alone_is_not_opened_or_confirmed_and_a_normal_poll_reads_it()
 {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"an ordinary message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

    for _ in 0..2 {
        assert_eq!(receiver.poll_linking().await.unwrap(), None);
    }

    assert_eq!(
        opens.times_given(&blob),
        0,
        "the handler never saw the blob"
    );
    assert!(node.confirms().is_empty(), "nothing was confirmed");
    assert_eq!(node.held(BlobSource::Mailbox), vec![blob.clone()]);

    let shown = receiver.poll().await.unwrap();

    assert_eq!(text_of(shown), blob, "the next normal poll opens it");
    assert_eq!(opens.times_given(&blob), 1);
}

#[tokio::test]
async fn a_blob_that_can_never_open_stays_for_the_normal_poll_to_confirm() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"garbage".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(
        &blob,
        &[super::doubles::Step::Refuses(|| {
            crate::profile::ReceiveError::NoActiveHolder
        })],
    );
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

    assert_eq!(receiver.poll_linking().await.unwrap(), None);

    assert_eq!(node.confirms().len(), 0, "nothing was confirmed");
    assert_eq!(opens.times_given(&blob), 0);

    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(
        node.confirms().len(),
        1,
        "the normal poll confirms what can never open"
    );
}

#[tokio::test]
async fn a_full_page_of_blobs_the_linking_state_leaves_alone_is_refused_and_nothing_is_confirmed() {
    let fixture = Fixture::new();
    let node = Node::default();
    let page = blobs(MAX_GET_BLOBS, 40);
    for blob in &page {
        node.put(BlobSource::Mailbox, blob.clone());
    }
    let opens = ScriptedOpens::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

    let refused = receiver.poll_linking().await;

    assert_eq!(refused, Err(SdkError::OwnMailboxPageFull));
    assert!(node.confirms().is_empty(), "nothing is confirmed or lost");
    assert_eq!(node.held(BlobSource::Mailbox), page);
    assert!(
        page.iter().all(|blob| opens.times_given(blob) == 0),
        "nothing was opened"
    );

    let first = receiver.poll().await.unwrap();

    assert_eq!(text_of(first), page[0], "a normal poll reads the page");
}

/// A cut in the confirm that is due does not turn the refusal into a page with nothing in it.
#[tokio::test(start_paused = true)]
async fn a_full_page_is_refused_by_the_next_call_when_the_confirm_before_the_refusal_was_cut() {
    let fixture = Fixture::new();
    let node = Node::default();
    for blob in blobs(MAX_GET_BLOBS + 1, 40) {
        node.put(BlobSource::Mailbox, blob);
    }
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    assert!(receiver.poll().await.unwrap().is_some(), "one is due");
    node.hold_confirms(BlobSource::Mailbox, true);
    let cut = timeout(&TokioTimer, SECOND, receiver.poll_linking()).await;
    assert!(cut.is_err(), "the confirm waits");
    node.hold_confirms(BlobSource::Mailbox, false);

    let refused = receiver.poll_linking().await;

    assert_eq!(refused, Err(SdkError::OwnMailboxPageFull));
}

#[tokio::test]
async fn a_page_one_blob_short_of_full_is_no_refusal() {
    let fixture = Fixture::new();
    let node = Node::default();
    for blob in blobs(MAX_GET_BLOBS - 1, 40) {
        node.put(BlobSource::Mailbox, blob);
    }
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    assert_eq!(receiver.poll_linking().await, Ok(None));
}

/// The byte test of the full answer: more than 768 KiB (the response cap less
/// the largest blob), so a truncated answer is always called full.
#[tokio::test]
async fn an_answer_of_more_than_768_kib_is_full_and_one_of_exactly_768_kib_is_not() {
    let full_bytes = MAX_GET_RESPONSE_BLOB_BYTES - MAX_BLOB_BYTES;
    for (blob_bytes, count, refused) in [
        (full_bytes / 3 + 1, 3, true),
        (full_bytes / 3, 3, false),
        (MAX_BLOB_BYTES, 4, true),
    ] {
        let fixture = Fixture::new();
        let node = Node::default();
        for blob in blobs(count, blob_bytes) {
            node.put(BlobSource::Mailbox, blob);
        }
        let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

        let read = receiver.poll_linking().await;

        let expected = if refused {
            Err(SdkError::OwnMailboxPageFull)
        } else {
            Ok(None)
        };
        assert_eq!(read, expected, "{count} blobs of {blob_bytes} bytes");
    }
}

/// The reply of the new device goes to the own mailbox: a full page of the
/// intro queue hides nothing of it and ends no wait.
#[tokio::test]
async fn a_full_page_of_the_intro_queue_is_no_refusal() {
    let fixture = Fixture::new();
    let node = Node::default();
    for blob in blobs(MAX_GET_BLOBS, 40) {
        node.put(BlobSource::IntroQueue, blob);
    }
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    assert_eq!(receiver.poll_linking().await, Ok(None));
    assert_eq!(node.confirms().len(), 0, "nothing was confirmed");
}

fn parked(outcome: InboxOutcome, digest: Digest) -> Opened {
    Opened {
        outcome,
        source: BlobSource::Mailbox,
        digest,
    }
}

fn message_text(outcome: Option<InboxOutcome>) -> Vec<u8> {
    text_of(outcome)
}

#[tokio::test]
async fn a_parked_linking_event_is_handed_out_first_and_parked_messages_keep_their_order() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    let unconfirmed =
        |text: &[u8]| InboxOutcome::UnconfirmedMessage(zeroize::Zeroizing::new(text.to_vec()));
    receiver.opened_early.extend([
        parked(unconfirmed(b"first"), digest_of(b"first")),
        parked(InboxOutcome::Linking(ReplyEvent::Held), digest_of(b"reply")),
        parked(unconfirmed(b"second"), digest_of(b"second")),
    ]);

    assert_eq!(
        receiver.poll_linking().await.unwrap(),
        Some(ReplyEvent::Held)
    );
    assert_eq!(
        receiver.poll_linking().await.unwrap(),
        None,
        "no other linking event is parked"
    );
    assert_eq!(message_text(receiver.poll().await.unwrap()), b"first");
    assert_eq!(message_text(receiver.poll().await.unwrap()), b"second");
}

// The wait of the linking-only read is the wait of `receive` (ADR 0036 section 2.3 item 4); the
// state table and the floor are proved in `notice`, so these prove the wiring: the same rounds
// and waits, the linking state's blobs only, and a refused interval.

const SECOND: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn the_linking_wait_returns_a_parked_linking_event_without_a_wait() {
    let fixture = Fixture::new();
    let node = Node::timed();
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    receiver.opened_early.push_back(parked(
        InboxOutcome::Linking(ReplyEvent::Held),
        digest_of(b"reply"),
    ));

    let event = receiver
        .receive_linking(Duration::from_secs(30), SECOND)
        .await;

    assert_eq!(event, Ok(ReplyEvent::Held));
}

#[tokio::test(start_paused = true)]
async fn the_linking_wait_leaves_a_message_at_the_node_and_reads_at_the_interval_until_its_timeout()
{
    let fixture = Fixture::new();
    let node = Node::timed();
    node.put(BlobSource::Mailbox, b"a message".to_vec());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    let ended = receiver
        .receive_linking(Duration::from_secs(10), SECOND)
        .await;

    assert_eq!(ended, Err(SdkError::NothingReceived));
    let reads = node.reads_of(BlobSource::Mailbox).len();
    assert!(
        (10..=11).contains(&reads),
        "one read each second of 10: {reads}"
    );
    assert_eq!(
        message_text(receiver.poll().await.unwrap()),
        b"a message",
        "a normal read still gets the message"
    );
}

#[tokio::test]
async fn the_linking_wait_refuses_an_interval_below_the_floor_before_it_reads() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);

    let refused = receiver
        .receive_linking(SECOND, MIN_RECEIVE_POLL_INTERVAL / 2)
        .await;

    assert_eq!(
        refused,
        Err(SdkError::PollIntervalBelowFloor {
            minimum: MIN_RECEIVE_POLL_INTERVAL
        })
    );
    assert_eq!(node.reads_of(BlobSource::Mailbox), []);
}

#[tokio::test(start_paused = true)]
async fn the_linking_wait_reads_only_at_a_notice_once_the_streams_are_up() {
    let fixture = Fixture::new();
    let node = Node::timed();
    node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
    node.script_subscribes(BlobSource::IntroQueue, &[Ok(())]);
    let mut receiver = fixture.receiver(&node);

    let ended = receiver
        .receive_linking(Duration::from_secs(100), SECOND)
        .await;

    assert_eq!(ended, Err(SdkError::NothingReceived));
    // The first round, and the one read after each of the two subscribes: a poll would have read
    // the mailbox a hundred times.
    assert_eq!(node.reads_of(BlobSource::Mailbox).len(), 3);
}
