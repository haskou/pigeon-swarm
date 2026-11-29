// SPDX-License-Identifier: AGPL-3.0-only
//! Why an observation step, or the read of a stored observed set or notice
//! field, failed. No variant carries a key, an account id, a signature or a
//! byte of the input.

use thiserror::Error;

use crate::error::RecordError;

/// Why an own `DeviceList` was not observed, or a stored observation value
/// was refused (ADR 0027 sections 2.2 and 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ObservationError {
    /// The received list was refused: its size, encoding, a key form, its
    /// account or, when it carried evidence, a signature (ADR 0027 section
    /// 2.2 steps 1 and 3). The list teaches nothing.
    #[error("the device list was refused")]
    Record(#[from] RecordError),
    /// The observed set and the list belong to two accounts.
    #[error("the observed set belongs to another account")]
    WrongAccount,
    /// A stored observed set is not in its one canonical form (format byte,
    /// account, checkpoint, count, length, key order, a key, id, state, mark
    /// or `added_at` that is not valid, an own key id set out of order, or an
    /// `ObservationFull` version for a set below the cap).
    #[error("the stored observed set is not valid")]
    InvalidObservedSet,
    /// A notice kind byte that is not one of the six kinds.
    #[error("unknown notice kind")]
    UnknownNoticeKind,
    /// An answer state byte that is not one of the three states.
    #[error("unknown notice answer state")]
    UnknownAnswerState,
    /// A notice whose kind and key disagree: every kind but `ObservationFull`
    /// names a key, and `ObservationFull` names none; or an aggregate
    /// `DeviceAddedAndRemoved` of no key (a count of 0).
    #[error("the notice kind and its key disagree")]
    NoticeKeyMismatch,
    /// A baseline list with no entry: there is nothing to start from.
    #[error("a baseline device list has no entry")]
    EmptyBaseline,
    /// The list that fixes the listing id (the first list of an account, a
    /// recovery's baseline, a linked device's activation list) does not list
    /// this device's own key as not revoked, or the observed set has no room
    /// for it (ADR 0027 section 2.6).
    #[error("the baseline does not list this device's own key")]
    OwnKeyNotListed,
    /// A stored anchor (own key, listing id, baseline tombstone set) is not in
    /// its one canonical form, or does not match the observed set it is read
    /// or used with (ADR 0027 section 2.6, "Stored form").
    #[error("the stored own-device anchor is not valid")]
    InvalidAnchor,
}
