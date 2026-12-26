// SPDX-License-Identifier: AGPL-3.0-only
//! What the loop says of a node that serves the mailbox and not the queue for
//! first messages.

use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::error::TransportError;

use super::person::reading_since;
use super::silent::{gaps_of_reads, times_of_reads};
use super::*;

/// The end of a window in which a source failed with `error`.
fn failed(error: TransportError) -> Result<InboxOutcome, HandleError> {
    Err(HandleError::Sdk(SdkError::Transport(error)))
}

/// The error of a read that had no answer in its time.
pub(super) fn timed_out() -> HandleError {
    HandleError::Sdk(SdkError::Transport(TransportError::TimedOut))
}

impl Rig {
    /// The next event, when it is one of the link.
    pub(super) fn link_told(&mut self) -> Option<LinkState> {
        match self.events.try_recv() {
            Ok(ChatEvent::Link(state)) => Some(state),
            Ok(_) | Err(_) => None,
        }
    }
}

/// The error of each way to end a window: the node refuses, and it is silent.
/// Neither is told as a reason.
fn ways_to_fail() -> [fn() -> TransportError; 2] {
    [
        || TransportError::Rejected(ErrorCode::Denied),
        || TransportError::TimedOut,
    ]
}

#[test]
fn a_window_that_failed_for_the_first_messages_alone_is_told_once_and_has_no_pause() {
    run(async {
        for error in ways_to_fail() {
            let mut rig = Rig::new(Recording::answering(vec![failed(error()), failed(error())]));
            rig.double.fail_the_first_messages(true);
            assert!(rig.spawn(NO_TICK));
            until("the third read", || rig.count(&read()) == 3).await;
            let reads = rig.double.times_of(&read());
            assert_eq!([reads[1], reads[2]], [reads[0]; 2]);
            assert_eq!(rig.link_told(), Some(LinkState::Partly));
            assert!(rig.events.try_recv().is_err());
        }
    });
}

#[test]
fn a_window_that_failed_for_the_mailbox_is_an_outage_whatever_the_first_messages_did() {
    run(async {
        for first_messages in [false, true] {
            let error = || failed(TransportError::TimedOut);
            let mut rig = Rig::new(Recording::answering(vec![error(), error()]));
            rig.double.fail_the_mailbox(true);
            rig.double.fail_the_first_messages(first_messages);
            assert!(rig.spawn(NO_TICK));
            until("the third read", || rig.reads() == 3).await;
            let gaps = gaps_of_reads(&rig);
            assert_eq!(gaps[0], BACKOFF_START);
            // The second read waited for no message, so its window ends first.
            assert_eq!(gaps[1], RECEIVE_WINDOW + BACKOFF_START * 2);
            assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
            assert!(rig.events.try_recv().is_err());
        }
    });
}

#[test]
fn a_message_that_arrives_does_not_hide_that_the_first_messages_do_not() {
    run(async {
        let message = InboxOutcome::UnconfirmedMessage(Zeroizing::new(b"hi".to_vec()));
        let mut rig = Rig::new(Recording::answering(vec![Ok(message)]));
        rig.double.fail_the_first_messages(true);
        assert!(rig.spawn(NO_TICK));
        until("the second read", || rig.count(&read()) == 2).await;
        let reads = rig.double.times_of(&read());
        assert_eq!(reads[1], reads[0]);
        // The message is told first: nothing can lose it.
        let text = MessageText::new("hi".to_owned());
        assert_eq!(
            rig.events.try_recv().ok(),
            Some(ChatEvent::Unnamed { text })
        );
        assert_eq!(rig.link_told(), Some(LinkState::Partly));
        assert!(rig.events.try_recv().is_err());
    });
}

#[test]
fn an_empty_read_tells_the_part_and_a_mailbox_that_fails_later_is_an_outage() {
    run(async {
        let mut rig = reading_since(Duration::from_millis(100)).await;
        // The read after each command finds nothing.
        for (mailbox, first_messages, state) in [
            (false, true, LinkState::Partly),
            (true, true, LinkState::Unreachable),
            (false, true, LinkState::Partly),
            (false, false, LinkState::Connected),
        ] {
            let before = rig.reads();
            rig.double.fail_the_mailbox(mailbox);
            rig.double.fail_the_first_messages(first_messages);
            rig.command().await;
            until("the read after the command", || rig.reads() == before + 1).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(rig.link_told(), Some(state));
            // The read that follows finds what the read before it found.
            until("the next read", || rig.reads() == before + 2).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            // Only an outage adds a pause, and it does not grow over a part.
            let pause = if state == LinkState::Unreachable {
                BACKOFF_START
            } else {
                Duration::ZERO
            };
            let waited = gaps_of_reads(&rig)[before];
            assert_eq!(waited, RECEIVE_WINDOW + pause, "{state:?}");
            assert!(rig.events.try_recv().is_err());
        }
    });
}

#[test]
fn a_message_that_arrives_while_the_mailbox_cannot_be_read_never_says_connected() {
    run(async {
        for first_messages in [false, true] {
            let message = InboxOutcome::UnconfirmedMessage(Zeroizing::new(b"hi".to_vec()));
            let mut rig = Rig::new(Recording::answering(vec![Ok(message)]));
            rig.double.fail_the_mailbox(true);
            rig.double.fail_the_first_messages(first_messages);
            assert!(rig.spawn(NO_TICK));
            until("the second read", || rig.reads() == 2).await;
            // The next message may wait already: no pause.
            let reads = times_of_reads(&rig);
            assert_eq!(reads[1], reads[0]);
            let text = MessageText::new("hi".to_owned());
            assert_eq!(
                rig.events.try_recv().ok(),
                Some(ChatEvent::Unnamed { text })
            );
            assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
            assert!(rig.events.try_recv().is_err());
        }
    });
}

#[test]
fn a_library_too_busy_to_say_what_failed_changes_nothing_that_was_told() {
    run(async {
        let mut rig = reading_since(Duration::from_millis(100)).await;
        rig.double.fail_the_first_messages(true);
        rig.command().await;
        until("the read after the command", || rig.count(&Call::Poll) == 1).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(rig.link_told(), Some(LinkState::Partly));
        until("the next quiet read", || rig.count(&read()) == 2).await;
        // A message comes, and the question after it gets no answer.
        let message = InboxOutcome::UnconfirmedMessage(Zeroizing::new(b"hi".to_vec()));
        rig.double.poll_gives(vec![Ok(Some(message))]);
        rig.double.answer_no_question();
        rig.command().await;
        until("the read after the message", || rig.count(&Call::Poll) == 3).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        let text = MessageText::new("hi".to_owned());
        assert_eq!(
            rig.events.try_recv().ok(),
            Some(ChatEvent::Unnamed { text })
        );
        assert!(rig.events.try_recv().is_err());
    });
}
