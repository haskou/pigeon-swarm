// SPDX-License-Identifier: AGPL-3.0-only
//! The observed set of the own account, the own-device notices and the rotation mark.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The observed set of the own account, the own-device notices and the rotation mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OwnDeviceError {
    /// The stored observed set of the own account, or the anchor stored with it (own key, listing
    /// id, baseline tombstone set), is not in its canonical form, the two disagree or one is stored
    /// without the other, or the set disagrees with the `ObservationFull` record (ADR 0027 sections
    /// 2.4 and 2.6: local corruption, reported like an own record that does not verify). Nothing is
    /// written over it.
    #[error("the stored observed device set is malformed")]
    ObservedSetMalformed,
    /// The stored own-device notices are malformed (a field, the order of the ids, a second
    /// `ObservationFull` record, or two answer states in one change). Nothing is written over them.
    #[error("the stored own-device notices are malformed")]
    OwnDeviceNoticesMalformed,
    /// The stored observed set is no longer the starting point of the observation step being
    /// committed (a concurrent commit won). Nothing was written; observe again from a fresh read.
    #[error("the observed device set changed since it was read")]
    ObservedSetChanged,
    /// The notices record changed between the read and the write of an
    /// answer. Nothing was written; read again.
    #[error("the own-device notices changed since they were read")]
    OwnDeviceNoticesChanged,
    /// The notices would pass the bound of ADR 0027 section 2.4, which the
    /// observation step cannot reach. Nothing was written.
    #[error("the own-device notices are full")]
    OwnDeviceNoticesFull,
    /// The stored rotation mark (the schedule of the rotations a revocation asks
    /// for, ADR 0027 section 2.8, ADR 0021 section 2.6) is not in its canonical
    /// form. Nothing is written over it.
    #[error("the stored rotation mark is malformed")]
    RotationMarkMalformed,
    /// The stored rotation mark changed between the read and the write.
    /// Nothing was written; read again.
    #[error("the rotation mark changed since it was read")]
    RotationMarkChanged,
    /// The rotation mark would hold more keys in one mailbox than a
    /// `DeviceList` names, or schedules more mailboxes than the networks an
    /// identity lists (ADR 0027 section 2.8).
    #[error("the rotation mark would exceed what a device list names")]
    RotationMarkFull,
    /// The deadline drawn for a round is not later than the time the round is
    /// written at, which the delay of ADR 0021 Q12 (at least one hour) never
    /// gives. Nothing was written.
    #[error("the deadline of a rotation round is not later than its start")]
    RotationDeadlineInvalid,
    /// A completion names a round that the mailbox does not hold sealed: one
    /// already completed, or one that was never handed out as due. Nothing was
    /// written.
    #[error("no sealed rotation round covers these keys")]
    RotationRoundUnknown,
    /// The link of a sealed round to the registration version its rotation
    /// reached was refused: the round is linked already (the link is written
    /// once), or the version is below 2 (the first registration is version 1).
    /// Nothing was written.
    #[error("the link of the rotation round was refused")]
    RotationLinkRefused,
    /// An answer names a change that has no notice.
    #[error("no own-device notice has this change id")]
    NoticeChangeUnknown,
    /// An answer for a change that is already answered: an answer is given
    /// once and nothing changes.
    #[error("this own-device change is already answered")]
    NoticeChangeAnswered,
}
