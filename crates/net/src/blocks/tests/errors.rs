// SPDX-License-Identifier: AGPL-3.0-only
//! What the errors and a received block show in a log.

use std::{error::Error as _, io};

use libp2p::futures::FutureExt as _;
use pigeon_proto::block_protocol::RangeError;

use super::{
    super::{AnswerFault, AskError},
    memory_stream::{Then, stream},
    range, receive,
    stand_in::Object,
};

#[test]
fn every_error_names_its_reason_and_keeps_its_cause() {
    for (error, text, cause) in [
        (
            AskError::Range(RangeError::PastObject),
            "cannot be asked for",
            Some("the range ends after the last block"),
        ),
        (AskError::Busy { ended: true }, "no room now", None),
        (AskError::Unavailable, "does not serve the object", None),
        (
            AskError::Fault(AnswerFault::WrongBlock(7)),
            "breaks the protocol: WrongBlock(7)",
            None,
        ),
        (AskError::TimedOut, "did not come in time", None),
        (
            AskError::Interrupted(io::Error::other("a reset")),
            "ended inside an answer",
            Some("a reset"),
        ),
    ] {
        assert!(error.to_string().contains(text), "{error}");
        let source = error.source().map(ToString::to_string);
        assert_eq!(source.as_deref(), cause, "{error}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_received_block_shows_its_place_and_not_its_bytes() {
    let object = Object::new(1, 16, 3);
    let (mut stream, _other) = stream(object.answer(0, 1), Then::End);
    let received = receive(&mut stream, &object, range(0, 1)).now_or_never();
    let block = received.and_then(|mut received| received.blocks.pop());
    let text = format!("{:?}", block.expect("a block"));
    assert_eq!(
        text,
        "ReceivedBlock { index: 0, is_last: true, len: 3, .. }"
    );
}
