// SPDX-License-Identifier: AGPL-3.0-only
//! A read that is dropped while it waits loses no message (ADR 0028 section 2.9, "Caller
//! cancels"), and an outcome handed to a caller that never reads it is not confirmed to the node.
//! A blob that opens moves the ratchet, so its plaintext is the only copy: the receiver parks it
//! before the first await that follows the open, and the tests cut the read at each of those awaits
//! (the confirm of the round, the keep of a grant) on a paused clock.

use std::{
    future::{Future, pending, ready},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;

use super::{
    doubles::{Fixture, Node, ScriptedOpens, digest_of, text_of},
    own_grant_keep::scene_holding,
};
use crate::{
    error::SdkError,
    linking::InboxOutcome,
    messenger::receiver::{Opened, cursor::SourceCursor},
    own_recheck::OwnListLearner,
    profile::{Profile, ReceiverDirectory},
};

/// Longer than any read of a double: a read that is still waiting then waits for ever.
const PATIENCE: Duration = Duration::from_secs(1);

/// Every digest the node was asked to confirm, in order.
fn confirmed(node: &Node) -> Vec<[u8; 32]> {
    node.confirms()
        .into_iter()
        .flat_map(|confirm| confirm.digests)
        .collect()
}

/// A directory whose fetch of the own list waits for ever while `hang` is set.
struct Hanging {
    hang: Arc<AtomicBool>,
}

impl OwnListLearner for Hanging {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        if self.hang.load(Ordering::SeqCst) {
            Box::pin(pending())
        } else {
            Box::pin(ready(Ok(())))
        }
    }
}

impl ReceiverDirectory for Hanging {}

#[tokio::test(start_paused = true)]
async fn a_poll_cut_while_it_confirms_returns_the_message_it_opened_on_the_next_poll() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (first, second) = (b"the first".to_vec(), b"the second".to_vec());
    node.put(BlobSource::Mailbox, first.clone());
    node.put(BlobSource::Mailbox, second.clone());
    let opens = ScriptedOpens::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));
    assert_eq!(text_of(receiver.poll().await.unwrap()), first);

    node.hold_confirms(BlobSource::Mailbox, true);
    assert!(
        timeout(&TokioTimer, PATIENCE, receiver.poll())
            .await
            .is_err(),
        "the confirm of the first waits for ever"
    );
    node.hold_confirms(BlobSource::Mailbox, false);

    assert_eq!(text_of(receiver.poll().await.unwrap()), second);
    assert_eq!(opens.times_given(&second), 1, "opened once, not again");
    assert!(
        !confirmed(&node).contains(&digest_of(&second)),
        "no confirm before the caller has it"
    );
    receiver.confirm_delivered().await.unwrap();
    assert!(confirmed(&node).contains(&digest_of(&second)));
}

#[tokio::test(start_paused = true)]
async fn a_receive_cut_by_its_timeout_while_it_confirms_returns_the_message_on_the_next_poll() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (first, second) = (b"the first".to_vec(), b"the second".to_vec());
    node.put(BlobSource::Mailbox, first.clone());
    node.put(BlobSource::Mailbox, second.clone());
    let opens = ScriptedOpens::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));
    let wait = (Duration::from_secs(5), Duration::from_secs(1));
    assert_eq!(
        text_of(Some(receiver.receive(wait.0, wait.1).await.unwrap())),
        first
    );

    node.hold_confirms(BlobSource::Mailbox, true);
    assert!(
        receiver.receive(wait.0, wait.1).await.is_err(),
        "the timeout ends the wait"
    );
    node.hold_confirms(BlobSource::Mailbox, false);

    assert_eq!(text_of(receiver.poll().await.unwrap()), second);
    assert_eq!(opens.times_given(&second), 1);
}

#[tokio::test(start_paused = true)]
async fn a_poll_cut_while_it_keeps_a_grant_returns_the_message_on_the_next_poll() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (blob, opens, _sender) = scene_holding(&fixture, &node, BlobSource::Mailbox);
    let hang = Arc::new(AtomicBool::new(true));
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(Box::new(Hanging {
            hang: Arc::clone(&hang),
        }));

    assert!(
        timeout(&TokioTimer, PATIENCE, receiver.poll())
            .await
            .is_err(),
        "the keep of the grant waits for ever"
    );
    hang.store(false, Ordering::SeqCst);

    let returned = receiver.poll().await.unwrap();
    assert!(
        matches!(returned, Some(InboxOutcome::Control)),
        "the message that opened is returned"
    );
    assert_eq!(opens.times_given(&blob), 1, "opened once, not again");
    assert!(receiver.poll().await.unwrap().is_none(), "returned once");
}

#[tokio::test(start_paused = true)]
async fn what_a_cut_read_parked_is_handed_out_to_a_waiting_caller_and_not_confirmed_yet() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (first, second) = (b"the first".to_vec(), b"the second".to_vec());
    node.put(BlobSource::Mailbox, first.clone());
    node.put(BlobSource::Mailbox, second.clone());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    assert_eq!(text_of(receiver.poll().await.unwrap()), first);
    node.hold_confirms(BlobSource::Mailbox, true);
    assert!(
        timeout(&TokioTimer, PATIENCE, receiver.poll_handing())
            .await
            .is_err()
    );
    node.hold_confirms(BlobSource::Mailbox, false);

    let (outcome, handout) = receiver
        .take_parked_handing()
        .expect("the second is parked");

    assert_eq!(text_of(Some(outcome)), second);
    assert!(receiver.take_parked_handing().is_none(), "handed out once");
    receiver.confirm_delivered().await.unwrap();
    assert!(
        !confirmed(&node).contains(&digest_of(&second)),
        "not confirmed while no caller has acknowledged it"
    );
    receiver.acknowledge(handout);
    receiver.confirm_delivered().await.unwrap();
    assert!(confirmed(&node).contains(&digest_of(&second)));
}

#[tokio::test]
async fn a_handed_out_outcome_is_confirmed_only_after_it_is_acknowledged() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"an honest message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    let (outcome, handout) = receiver.poll_handing().await.unwrap().unwrap();
    assert_eq!(text_of(Some(outcome)), blob);
    receiver.confirm_delivered().await.unwrap();
    assert!(confirmed(&node).is_empty(), "a handed out outcome waits");

    receiver.acknowledge(handout);
    receiver.confirm_delivered().await.unwrap();

    assert_eq!(confirmed(&node), vec![digest_of(&blob)]);
}

#[tokio::test]
async fn an_outcome_that_was_given_back_is_returned_again_once_and_confirmed_after_that() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"an honest message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));
    let (outcome, handout) = receiver.poll_handing().await.unwrap().unwrap();

    receiver.give_back(handout, outcome);
    receiver.confirm_delivered().await.unwrap();
    assert!(confirmed(&node).is_empty(), "nobody has it yet");
    let (again, handout) = receiver.poll_handing().await.unwrap().unwrap();

    assert_eq!(text_of(Some(again)), blob);
    assert_eq!(opens.times_given(&blob), 1, "opened once");
    receiver.acknowledge(handout);
    receiver.confirm_delivered().await.unwrap();
    assert_eq!(confirmed(&node), vec![digest_of(&blob)]);
    assert!(receiver.poll_handing().await.unwrap().is_none());
}

#[tokio::test]
async fn a_handing_receive_refuses_an_interval_below_the_floor_before_any_read() {
    let fixture = Fixture::new();
    let node = Node::default();
    node.put(BlobSource::Mailbox, b"never read".to_vec());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    let refused = receiver
        .receive_handing(Duration::from_secs(5), Duration::ZERO)
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::PollIntervalBelowFloor { .. })
    ));
    assert_eq!(node.held(BlobSource::Mailbox).len(), 1, "nothing was read");
}

fn parked_text(text: &[u8], source: BlobSource) -> Opened {
    Opened {
        outcome: InboxOutcome::UnconfirmedMessage(zeroize::Zeroizing::new(text.to_vec())),
        source,
        digest: digest_of(text),
    }
}

/// The round returns the outcome of the blob it opened, not an older one that waits for a caller:
/// the entry is found by its source and by its digest, both.
#[tokio::test]
async fn unpark_takes_the_outcome_of_that_source_and_that_digest_and_leaves_the_rest() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    receiver.opened_early.extend([
        parked_text(b"older", BlobSource::Mailbox),
        parked_text(b"wanted", BlobSource::IntroQueue),
        parked_text(b"wanted", BlobSource::Mailbox),
    ]);

    let taken = receiver.unpark(BlobSource::Mailbox, &digest_of(b"wanted"));

    let taken = taken.expect("the entry of that source and digest is parked");
    assert_eq!(taken.source, BlobSource::Mailbox);
    assert_eq!(text_of(Some(taken.outcome)), b"wanted");
    let left: Vec<_> = receiver
        .opened_early
        .iter()
        .map(|opened| (opened.source, opened.digest))
        .collect();
    assert_eq!(
        left,
        vec![
            (BlobSource::Mailbox, digest_of(b"older")),
            (BlobSource::IntroQueue, digest_of(b"wanted")),
        ]
    );
    assert!(
        receiver
            .unpark(BlobSource::Mailbox, &digest_of(b"absent"))
            .is_none()
    );
}

/// An outcome that was given back is no longer handed out: a late acknowledge of its digest makes
/// no confirm due.
#[test]
fn an_unhanded_digest_is_not_acknowledged_into_a_due_confirm() {
    let mut cursor = SourceCursor::default();
    let digest = digest_of(b"given back");
    cursor.hand_out(digest);
    cursor.unhand(&digest);

    cursor.acknowledge(digest);
    cursor.release_delivered();

    assert_eq!(cursor.due_batches().len(), 0, "no confirm is due");
}
