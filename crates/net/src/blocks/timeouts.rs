// SPDX-License-Identifier: AGPL-3.0-only
//! How long an answer of the block protocol may take (ADR 0009 section 2.9).

use std::{fmt, time::Duration};

const DEFAULT_FIRST_BYTE: Duration = Duration::from_secs(10);

const DEFAULT_BLOCK: Duration = Duration::from_secs(30);

/// The two timeouts of an answer. A value of this type is always inside the
/// ranges of ADR 0009 section 2.9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnswerTimeouts {
    first_byte: Duration,
    block: Duration,
}

/// Which timeout is out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerTimeoutsError {
    /// The wait for the first byte is not 5 to 30 seconds.
    FirstByte,
    /// The wait for a block is not 10 to 120 seconds.
    Block,
}

impl fmt::Display for AnswerTimeoutsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FirstByte => "the wait for the first byte of an answer is not 5 to 30 seconds",
            Self::Block => "the wait for a block is not 10 to 120 seconds",
        })
    }
}

impl std::error::Error for AnswerTimeoutsError {}

impl AnswerTimeouts {
    /// `first_byte` from the request to the first byte of its answer, then
    /// `block` for each whole block, or for the manifest.
    ///
    /// # Errors
    /// [`AnswerTimeoutsError`] names the first value that is out of its range.
    pub const fn new(first_byte: Duration, block: Duration) -> Result<Self, AnswerTimeoutsError> {
        if !is_from_to(first_byte, 5, 30) {
            return Err(AnswerTimeoutsError::FirstByte);
        }
        if !is_from_to(block, 10, 120) {
            return Err(AnswerTimeoutsError::Block);
        }
        Ok(Self { first_byte, block })
    }

    /// The wait for the first byte of an answer.
    #[must_use]
    pub const fn first_byte(&self) -> Duration {
        self.first_byte
    }

    /// The wait for a whole block, or for the manifest, after the first byte or
    /// after the block before.
    #[must_use]
    pub const fn block(&self) -> Duration {
        self.block
    }
}

/// 10 seconds for the first byte and 30 seconds for each block.
impl Default for AnswerTimeouts {
    fn default() -> Self {
        Self {
            first_byte: DEFAULT_FIRST_BYTE,
            block: DEFAULT_BLOCK,
        }
    }
}

/// Whether `time` is from `least` to `most` seconds, both included.
pub(super) const fn is_from_to(time: Duration, least: u64, most: u64) -> bool {
    let time = time.as_nanos();
    Duration::from_secs(least).as_nanos() <= time && time <= Duration::from_secs(most).as_nanos()
}
