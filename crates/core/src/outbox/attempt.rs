// SPDX-License-Identifier: AGPL-3.0-only
//! Which attempt of its message a queued copy is (ADR 0021 section 2.6.2): a
//! control copy, the first seal of a text or its one re-seal. The stored rows
//! of `pigeon-store` keep it as one byte, `0x00`, `0x01` or `0x02`; a text copy
//! also keeps the index of the history row that holds its plaintext. The
//! functions that match [`Attempt`] list every variant
//! (`wildcard_enum_match_arm` is denied on each).

use super::state::{CopyKind, Round};

/// The attempt of a queued copy, with the history row of a text copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    /// A control copy: a delivery acknowledgement or a grant-only answer. It
    /// has no message id and no history row.
    Control,
    /// The first seal of a text; its plaintext is history row `history_index`
    /// of the conversation.
    First {
        /// The index of the history row of the text.
        history_index: u64,
    },
    /// The one re-seal of a text that no acknowledgement answered, under the
    /// same message id; its plaintext is history row `history_index`.
    Reseal {
        /// The index of the history row of the text.
        history_index: u64,
    },
}

impl Attempt {
    /// The stored byte of the attempt.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Control => 0x00,
            Self::First { .. } => 0x01,
            Self::Reseal { .. } => 0x02,
        }
    }

    /// The attempt of a stored byte and history index, or `None` for a byte
    /// outside `0x00` to `0x02` and for a control copy whose index is not 0:
    /// one attempt has one encoding.
    #[must_use]
    pub const fn from_parts(byte: u8, history_index: u64) -> Option<Self> {
        match byte {
            0x00 if history_index == 0 => Some(Self::Control),
            0x01 => Some(Self::First { history_index }),
            0x02 => Some(Self::Reseal { history_index }),
            _ => None,
        }
    }

    /// The history index of a text copy; 0 for a control copy, as stored.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn history_index(self) -> u64 {
        match self {
            Self::Control => 0,
            Self::First { history_index } | Self::Reseal { history_index } => history_index,
        }
    }

    /// What the copy carries: a control copy or a message copy.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn kind(self) -> CopyKind {
        match self {
            Self::Control => CopyKind::Control,
            Self::First { .. } => CopyKind::Message(Round::First),
            Self::Reseal { .. } => CopyKind::Message(Round::Reseal),
        }
    }
}

#[cfg(test)]
mod tests;
