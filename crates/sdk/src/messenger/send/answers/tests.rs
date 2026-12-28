// SPDX-License-Identifier: AGPL-3.0-only
//! The one reading of the answer of an intro queue.

use pigeon_proto::mailbox_v1::ErrorCode;

use super::*;

#[test]
fn an_accepted_blob_is_taken() {
    assert!(matches!(
        IntroQueueAnswer::from(Ok(())),
        IntroQueueAnswer::Taken
    ));
}

#[test]
fn no_ticket_and_no_room_say_not_now() {
    for refusal in [IntroSendError::TicketRefused, IntroSendError::QueueFull] {
        let shown = format!("{refusal:?}");
        assert!(
            matches!(
                IntroQueueAnswer::from(Err(refusal)),
                IntroQueueAnswer::NotNow
            ),
            "{shown}"
        );
    }
}

#[test]
fn a_refused_size_and_a_refused_put_are_refusals_for_good() {
    for refusal in [IntroSendError::BlobSizeRefused, IntroSendError::PutRefused] {
        let shown = format!("{refusal:?}");
        assert!(
            matches!(
                IntroQueueAnswer::from(Err(refusal)),
                IntroQueueAnswer::Refused
            ),
            "{shown}"
        );
    }
}

#[test]
fn a_transport_failure_refuses_nothing_and_keeps_its_cause() {
    let failure = TransportError::Rejected(ErrorCode::Denied);
    let answer = IntroQueueAnswer::from(Err(IntroSendError::Transport(failure.clone())));
    assert!(matches!(answer, IntroQueueAnswer::Unanswered(cause) if cause == failure));
}
