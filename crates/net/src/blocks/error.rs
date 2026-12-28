// SPDX-License-Identifier: AGPL-3.0-only
//! Why an answer of the block protocol is not whole (ADR 0009 section 2.9).

use std::{fmt, io};

use pigeon_proto::block_protocol::{AnswerCode, RangeError};

/// What an honest node never sends as the answer to a well formed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerFault {
    /// The node says that it does not understand the request.
    NotUnderstood,
    /// The node says that the object has no such range.
    BadRange,
    /// No code of the protocol.
    UnknownCode(u8),
    /// A manifest of no byte, or of more than any version may have.
    ManifestLength(u8),
    /// The block with this index did not pass its check.
    WrongBlock(u64),
}

/// Why an answer ended before it was whole. The blocks before it stay good.
#[derive(Debug)]
pub enum AskError {
    /// The object has no such range, or it is too long. Nothing was sent.
    Range(RangeError),
    /// The node has no room now. `ended` tells the end of the stream in front of
    /// the first byte of an answer from the code that says so.
    Busy {
        /// The stream ended without a byte.
        ended: bool,
    },
    /// The node does not serve the object.
    Unavailable,
    /// The node broke the protocol or sent a wrong block.
    Fault(AnswerFault),
    /// The first byte, or the next whole block, did not come in time.
    TimedOut,
    /// The stream ended or failed inside an answer.
    Interrupted(io::Error),
}

impl fmt::Display for AskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Range(_) => f.write_str("the range cannot be asked for"),
            Self::Busy { .. } => f.write_str("the node has no room now"),
            Self::Unavailable => f.write_str("the node does not serve the object"),
            Self::Fault(fault) => write!(f, "the answer breaks the protocol: {fault:?}"),
            Self::TimedOut => f.write_str("the answer did not come in time"),
            Self::Interrupted(_) => f.write_str("the stream ended inside an answer"),
        }
    }
}

impl std::error::Error for AskError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Range(error) => Some(error),
            Self::Interrupted(error) => Some(error),
            Self::Busy { .. } | Self::Unavailable | Self::Fault(_) | Self::TimedOut => None,
        }
    }
}

/// What the first byte of an answer, or of a block in it, says.
pub(super) fn follows(code: u8) -> Result<(), AskError> {
    let fault = match AnswerCode::from_byte(code) {
        Some(AnswerCode::Follows) => return Ok(()),
        Some(AnswerCode::Busy) => return Err(AskError::Busy { ended: false }),
        Some(AnswerCode::Unavailable) => return Err(AskError::Unavailable),
        Some(AnswerCode::NotUnderstood) => AnswerFault::NotUnderstood,
        Some(AnswerCode::BadRange) => AnswerFault::BadRange,
        None => AnswerFault::UnknownCode(code),
    };
    Err(AskError::Fault(fault))
}
