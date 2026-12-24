// SPDX-License-Identifier: AGPL-3.0-only
//! What the check of the paper copy of the recovery seed answers.
//!
//! An answer holds no part of the typed text. A group number says where a check
//! letter does not fit in that text alone: nothing was compared then. No answer
//! of the comparison says which group or character differs.

/// What a check that ran came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaperCopy {
    /// The typed seed is the one of this account.
    Match,
    /// The typed text is a seed, and not the one of this account.
    NoMatch,
    /// The check letter of these groups does not fit, counted from 1, at least
    /// one. Nothing was compared with the account.
    Groups(Vec<u8>),
    /// The typed text is no seed, for whatever cause: the client does not know
    /// which. Nothing was compared with the account.
    NotASeed,
}

/// Why a check gave no answer. None of them says anything about the typed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaperFault {
    /// The check did not run, or its answer is one the client does not know.
    NotChecked,
    /// The account is closed.
    Closed,
}
