// SPDX-License-Identifier: AGPL-3.0-only
//! What a node says about the account, from every kind of answer. An answer that
//! does not verify cannot be built outside the library: it has the arm of every
//! other error, and no value of its own.

use std::io;

use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::directory::AccountAtNode;
use pigeon_sdk::error::{SdkError, TransportError};
use pigeon_sdk::node_address::ConnectFailure;

use super::{NodeSays, says};

/// Every error of an ask that a test can make: the node is away, slow, another
/// one, refuses for any reason, or the address is of no use.
fn errors() -> Vec<SdkError> {
    let made = || io::Error::other("made by a test");
    let mut errors: Vec<SdkError> = [
        TransportError::build(made()),
        TransportError::connect(made()),
        TransportError::connect(ConnectFailure::NodeIdChanged),
        TransportError::request(made()),
        TransportError::TimedOut,
        TransportError::Rejected(ErrorCode::QuotaExceeded),
        TransportError::Rejected(ErrorCode::Denied),
        TransportError::Rejected(ErrorCode::Invalid),
        TransportError::Rejected(ErrorCode::Internal),
        TransportError::Rejected(ErrorCode::RegistrationClosed),
        TransportError::Rejected(ErrorCode::Unspecified),
    ]
    .into_iter()
    .map(SdkError::Transport)
    .collect();
    errors.extend([SdkError::NoNodeAddress, SdkError::RegistrationClosed]);
    errors
}

#[test]
fn no_error_says_that_the_node_does_not_have_the_account() {
    for error in errors() {
        let shown = format!("{error:?}");
        assert_eq!(says(&Err(error)), NodeSays::NoAnswer, "{shown}");
    }
}

#[test]
fn the_two_answers_of_a_node_are_told_apart() {
    assert_eq!(says(&Ok(AccountAtNode::Held)), NodeSays::Held);
    assert_eq!(says(&Ok(AccountAtNode::NotHeld)), NodeSays::NotHeld);
}
