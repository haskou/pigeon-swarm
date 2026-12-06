// SPDX-License-Identifier: AGPL-3.0-only
//! The one reading of the answer of an intro queue.

use pigeon_proto::mailbox_v1::ErrorCode;

use super::*;

const REFUSALS: [IntroSendError; 4] = [
    IntroSendError::BlobSizeRefused,
    IntroSendError::TicketRefused,
    IntroSendError::PutRefused,
    IntroSendError::QueueFull,
];

#[test]
fn an_accepted_blob_is_taken() {
    assert!(matches!(
        IntroQueueAnswer::from(Ok(())),
        IntroQueueAnswer::Taken
    ));
}

#[test]
fn each_refusal_of_the_node_is_a_refusal_for_good() {
    for refusal in REFUSALS {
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
