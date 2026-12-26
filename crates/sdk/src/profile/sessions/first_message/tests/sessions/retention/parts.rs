// SPDX-License-Identifier: AGPL-3.0-only
//! What may happen between two parts of a run of the prune, on real copies: a run with a change
//! after its first part is compared with a run that no change interrupts. No part deletes a text that
//! a copy may still be sealed from.

use pigeon_core::outbox::state::{CopyKind, DeliveryState as CoreState, Round};

use super::*;
use crate::{
    Profile,
    error::{IntroSendError, TransportError},
    messenger::MessageId,
    profile::HistoryPrune,
};

/// The wait before a copy that nothing acknowledged is sealed again.
const WAIT: Duration = Duration::from_hours(72);
/// The texts before the one that awaits its acknowledgement, and after it.
const BEFORE: usize = 150;
const AFTER: usize = 200;
/// The index of the text that awaits its acknowledgement.
const AWAITING: u64 = 150;

/// What happens after the first part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// A node takes the copy of a new text.
    Send,
    /// No node can be asked for the keys of a contact that no text went to yet: the text is kept.
    KeptText,
    /// The node of the contact is down: the copy of the new text stays queued.
    QueuedSend,
    /// The awaiting copy is sealed again, and stays queued.
    NewSeal,
    /// The awaiting copy is sealed again, and a node takes it.
    NewSealTaken,
    /// The awaiting copy is acknowledged.
    Acknowledgement,
    DeletedConversation,
    /// The contact is removed and added again, and gets a new text.
    ContactAddedAgain,
    /// The clock moves past the age limit of the awaiting text.
    ClockForward,
    /// The awaiting text is past its age limit at the start, and the clock moves back below it.
    ClockBack,
}

/// How many rows a run leaves, and whether the awaiting text is one of them.
type Left = (u64, bool);

/// Each change, what the run leaves when the change comes after its first part, and what a run with
/// no pause leaves beside the same change.
const CASES: [(Change, Left, Left); 10] = [
    // The older awaiting copy still holds its text and the rows after it.
    (Change::Send, (202, true), (202, true)),
    // An unfinished copy holds every row that is left.
    (Change::KeptText, (252, true), (352, true)),
    (Change::QueuedSend, (252, true), (352, true)),
    (Change::NewSeal, (251, true), (351, true)),
    // The copy reads its text no more.
    (Change::NewSealTaken, (100, false), (100, false)),
    (Change::Acknowledgement, (100, false), (100, false)),
    (Change::DeletedConversation, (0, false), (0, false)),
    (Change::ContactAddedAgain, (1, false), (1, false)),
    // The run keeps the time it began at, so it deletes less than a run that begins later.
    (Change::ClockForward, (201, true), (100, false)),
    // The copy held nothing when the run began, as in a run that ended before the clock moved.
    (Change::ClockBack, (100, false), (100, false)),
];

/// The run goes on to its end, in at most the parts that the rows can need.
fn finish(prune: &mut HistoryPrune<()>, profile: &Profile) {
    for _ in 0..10 {
        if !prune.is_open() {
            return;
        }
        prune.next_part(profile);
    }
    panic!("the run has no end");
}

fn a_run_with_no_pause(profile: &Profile) {
    let mut prune = HistoryPrune::<()>::none();
    prune.begin(profile);
    finish(&mut prune, profile);
}

fn awaiting_text(alice: &Party, bob: &Party) -> Option<Vec<u8>> {
    let message = alice
        .profile
        .sent_message(&bob.account_id(), AWAITING)
        .unwrap();
    message.map(|message| message.text().to_vec())
}

async fn make(change: Change, run: &mut Kept<'_>, bob: &Party, copy: Option<MessageId>) {
    let timed_out = || Err(IntroSendError::Transport(TransportError::TimedOut));
    let profile = &run.alice.profile;
    match change {
        Change::Send => {
            let sent = run.send(b"new").await.unwrap();
            assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
        }
        Change::KeptText => {
            run.down();
            run.send(b"new").await.unwrap();
            assert_eq!(run.pending_names().len(), 1);
        }
        Change::QueuedSend => {
            run.mesh.answer_intros([refusal()]);
            let sent = run.send(b"new").await.unwrap();
            assert!(
                matches!(sent.devices(), [(_, Delivery::Queued)]),
                "{sent:?}"
            );
        }
        Change::NewSeal | Change::NewSealTaken => {
            run.pass(WAIT);
            if change == Change::NewSeal {
                run.mesh.answer_intros([timed_out(), timed_out()]);
            }
            run.resend().await.unwrap();
            let state = if change == Change::NewSeal {
                CoreState::Queued(CopyKind::Message(Round::Reseal))
            } else {
                CoreState::AwaitingAck(Round::Reseal)
            };
            assert_eq!(run.core(&copy.unwrap()), Some(state));
        }
        Change::Acknowledgement => {
            profile
                .end_queued_copy(
                    &bob.remote(),
                    &copy.unwrap().to_core(),
                    Trigger::Acknowledged,
                )
                .unwrap();
            assert_eq!(run.core(&copy.unwrap()), Some(CoreState::Acknowledged));
        }
        Change::DeletedConversation => profile.delete_history_crypto(&bob.account_id()).unwrap(),
        Change::ContactAddedAgain => {
            profile.delete_contact(&bob.account_id()).unwrap();
            run.messenger
                .confirm_senders(&crate::NetworkId::public(), &run.card)
                .await
                .unwrap();
            profile.accept_request_for_a_test(&bob.account_id());
            assert_eq!(profile.record_sent_text(&bob.account_id(), b"new"), None);
        }
        Change::ClockForward => run.pass(DAY * 8),
        Change::ClockBack => run.clock.set_back(DAY * 2),
    }
}

/// What is left after a run that `change` comes into after its first part (`paused`), or that begins
/// after it.
async fn left_after(change: Change, paused: bool) -> Left {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    fill(&alice, &bob, BEFORE);
    let copy = if change == Change::KeptText {
        // A text with no copy left, so the first one with a copy is the one of the change.
        let text = b"awaiting text";
        assert_eq!(
            alice.profile.record_sent_text(&bob.account_id(), text),
            None
        );
        None
    } else {
        Some(run.send(b"awaiting text").await.unwrap().copies()[0].id)
    };
    fill(&alice, &bob, AFTER);
    alice
        .profile
        .write_history_retention(Some(setting(100)))
        .unwrap();
    if change == Change::ClockBack {
        run.pass(DAY * 8);
    }
    let mut prune = HistoryPrune::<()>::none();
    if paused {
        prune.begin(&alice.profile);
        prune.next_part(&alice.profile);
        assert_eq!(rows(&alice, &bob), 251, "{change:?}: one part");
        assert!(prune.is_open());
        make(change, &mut run, &bob, copy).await;
        finish(&mut prune, &alice.profile);
    } else if change == Change::ClockBack {
        a_run_with_no_pause(&alice.profile);
        make(change, &mut run, &bob, copy).await;
    } else {
        make(change, &mut run, &bob, copy).await;
        a_run_with_no_pause(&alice.profile);
    }
    let kept = awaiting_text(&alice, &bob);
    if let Some(text) = &kept {
        assert_eq!(text, b"awaiting text");
    }
    (rows(&alice, &bob), kept.is_some())
}

#[tokio::test]
async fn no_change_between_two_parts_has_a_later_part_delete_a_text_that_a_copy_still_needs() {
    for (change, after_a_part, with_no_pause) in CASES {
        let paused = Box::pin(left_after(change, true)).await;
        let whole = Box::pin(left_after(change, false)).await;

        assert_eq!(paused, after_a_part, "{change:?}, after a part");
        assert_eq!(whole, with_no_pause, "{change:?}, with no pause");
    }
}
