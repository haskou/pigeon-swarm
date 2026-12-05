// SPDX-License-Identifier: AGPL-3.0-only
//! What the answer does after its `Put`: only a `DENIED` falls to the intro queue.

use pigeon_proto::mailbox_v1::ErrorCode;

use super::*;
use crate::error::TransportError;

#[test]
fn a_put_a_node_took_is_the_end_of_the_answer() {
    assert_eq!(after_put(Ok(())), AfterPut::Stored);
}

#[test]
fn a_denied_put_falls_to_the_intro_queue() {
    let denied = SdkError::Transport(TransportError::Rejected(ErrorCode::Denied));

    assert_eq!(after_put(Err(denied)), AfterPut::IntroQueue);
}

#[test]
fn any_other_failure_of_the_put_drops_the_answer() {
    let failures = [
        SdkError::Transport(TransportError::TimedOut),
        SdkError::Transport(TransportError::Rejected(ErrorCode::QuotaExceeded)),
        SdkError::OwnDeviceRemoved,
    ];
    for failure in failures {
        let shown = format!("{failure:?}");
        assert_eq!(after_put(Err(failure)), AfterPut::Dropped, "{shown}");
    }
}
