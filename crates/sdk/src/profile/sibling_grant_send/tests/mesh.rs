// SPDX-License-Identifier: AGPL-3.0-only
//! What the node of the sibling-step tests answers to one intro send instead of
//! storing the blob, and how each answer reaches the shared in-memory network
//! (`crate::test_support::mesh`).

use crate::error::{IntroSendError, TransportError};
pub(super) use crate::test_support::mesh::Mesh;

/// What the node answers to one intro send.
#[derive(Clone, Copy, Debug)]
pub(super) enum Answer {
    /// The node refuses to give a ticket.
    Refused,
    /// No answer: the request is dropped.
    Dropped,
}

impl From<Answer> for Result<(), IntroSendError> {
    fn from(answer: Answer) -> Self {
        match answer {
            Answer::Refused => Err(IntroSendError::TicketRefused),
            Answer::Dropped => Err(IntroSendError::Transport(TransportError::TimedOut)),
        }
    }
}
