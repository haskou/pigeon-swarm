// SPDX-License-Identifier: AGPL-3.0-only
//! What a node of the fan-out tests answers to one `Put` or one intro send,
//! and how each answer reaches the shared in-memory network
//! (`crate::test_support::mesh`).

use pigeon_proto::mailbox_v1::ErrorCode as MailboxErrorCode;

use crate::error::{IntroSendError, TransportError};
pub(super) use crate::test_support::mesh::{Ask, Mesh, MeshDirectory, MeshOutbound};

/// What the node answers to one `Put` or one intro send.
#[derive(Clone, Copy, Debug)]
pub(super) enum Answer {
    /// The blob is stored.
    Stored,
    /// The node refuses with a mailbox error code (`DENIED`, `QUOTA_EXCEEDED`).
    Refused(MailboxErrorCode),
    /// The request itself fails with a mailbox error code: on an intro send a
    /// wire failure that carries the code (`IntroSendError::Transport`), where
    /// [`Answer::Refused`] is the refusal of the blob.
    Failed(MailboxErrorCode),
    /// No answer: the request is dropped (a node limit, a lost connection).
    Dropped,
}

impl From<Answer> for Result<(), TransportError> {
    fn from(answer: Answer) -> Self {
        match answer {
            Answer::Stored => Ok(()),
            Answer::Refused(code) | Answer::Failed(code) => Err(TransportError::Rejected(code)),
            Answer::Dropped => Err(TransportError::TimedOut),
        }
    }
}

impl From<Answer> for Result<(), IntroSendError> {
    fn from(answer: Answer) -> Self {
        match answer {
            Answer::Stored => Ok(()),
            Answer::Refused(_) => Err(IntroSendError::TicketRefused),
            Answer::Failed(code) => Err(IntroSendError::Transport(TransportError::Rejected(code))),
            Answer::Dropped => Err(IntroSendError::Transport(TransportError::TimedOut)),
        }
    }
}
