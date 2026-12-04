// SPDX-License-Identifier: AGPL-3.0-only
//! The contact records, the notices of removed contact devices, the accepted
//! correspondents and the contact trust.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The contact records, the notices of removed contact devices, the accepted
/// correspondents and the contact trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ContactError {
    /// A stored contact record is not exactly what the store writes (format, lengths, trailing
    /// bytes), or a signed record handed to it is empty or over the cap. Nothing is
    /// rewritten over a stored one.
    #[error("the contact record is malformed")]
    ContactMalformed,
    /// A contact was offered with more revoked device keys than a contact keeps (the cap is
    /// `MAX_REVOKED_KEYS`). Dropping one would forget a revocation, so nothing is written.
    #[error("the contact would keep more revoked device keys than the cap allows")]
    ContactRevokedKeysFull,
    /// A contact was offered whose versions go below the stored ones, or whose
    /// record differs from the stored one at an equal version.
    #[error("the contact record is not newer than the stored one")]
    ContactNotNewer,
    /// A contact was offered pinned to another identity key than the stored one.
    #[error("the contact is pinned to another identity key")]
    ContactPinChanged,
    /// The stored contact is no longer the one the caller read: another handle or process wrote it
    /// in between. Nothing was written; read it again and decide again.
    #[error("the stored contact changed since it was read")]
    ContactChanged,
    /// The stored notices of removed contact devices are not canonical, or one
    /// belongs to no stored contact (ADR 0011 section 2.6, point 6.6).
    #[error("the stored contact device notices are malformed")]
    ContactDeviceNoticesMalformed,
    /// A contact would hold more notices than `MAX_REVOKED_KEYS`. Nothing was written.
    #[error("the contact would hold more device notices than the cap allows")]
    ContactDeviceNoticesFull,
    /// The stored notices changed since they were read. Nothing was written.
    #[error("the stored contact device notices changed since they were read")]
    ContactDeviceNoticesChanged,
    /// A stored contact profile is not exactly what the store writes (format byte, lengths,
    /// trailing bytes), or a signed record handed to it is empty or over the cap. Nothing is
    /// rewritten over a stored one.
    #[error("the contact profile record is malformed")]
    ContactProfileMalformed,
    /// A contact profile was offered whose version goes below the held one, or whose bytes differ
    /// from the held ones at an equal version.
    #[error("the contact profile is not newer than the held one")]
    ContactProfileNotNewer,
    /// The held contact profile is no longer the one the caller read: nothing was written.
    #[error("the held contact profile changed since it was read")]
    ContactProfileChanged,
    /// A stored accepted-correspondent record is not the one format byte the store writes. It is
    /// never read as "not a correspondent" nor overwritten: no grant goes out (ADR 0021 2.5).
    #[error("the accepted correspondent record is malformed")]
    CorrespondentMalformed,
    /// A stored trust record is not canonical (spec section 3.2): never read as "unverified" nor
    /// overwritten.
    #[error("the contact trust record is malformed")]
    TrustMalformed,
    /// The trust record moved between the read and the write of a compare-and-swap; nothing was
    /// written.
    #[error("the contact trust record changed since it was read")]
    TrustChanged,
    /// A stored fan-out record of the linked device is not canonical (spec section 3.8.10): refused
    /// whole, never overwritten nor deleted, and counted as pending by the fan-out.
    #[error("the fan-out record is malformed")]
    FanoutRecordMalformed,
    /// The fan-out record moved between the read and the write of a compare-and-swap, or is no
    /// longer stored; nothing was written.
    #[error("the fan-out record changed since it was read")]
    FanoutChanged,
}
