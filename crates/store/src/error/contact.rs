// SPDX-License-Identifier: AGPL-3.0-only
//! The contact records and their tombstones, the notices about the devices of a contact, the
//! accepted correspondents, the contact trust, the marks of the contacts that wrote, the local
//! names of contacts and the nodes kept with them.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The contact records, the notices about the devices of a contact, the accepted
/// correspondents and the contact trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ContactError {
    /// A stored contact record is not exactly what the store writes (format, lengths, trailing
    /// bytes), or a signed record handed to it is empty or over the cap. Nothing is
    /// rewritten over a stored one.
    #[error("the contact record is malformed")]
    ContactMalformed,
    /// A contact was offered whose versions go below the stored ones, or whose
    /// record differs from the stored one at an equal version; or, for an account the user
    /// deleted, whose versions, floor or revoked keys go below its tombstone.
    #[error("the contact record is not newer than the stored one")]
    ContactNotNewer,
    /// A contact was offered pinned to another identity key than the stored one.
    #[error("the contact is pinned to another identity key")]
    ContactPinChanged,
    /// The stored contact is no longer the one the caller read: another handle or process wrote it
    /// in between. Nothing was written; read it again and decide again.
    #[error("the stored contact changed since it was read")]
    ContactChanged,
    /// A contact was asked for by an account the profile holds no contact of: it was never added,
    /// or it was deleted and only its tombstone is left. Nothing was changed.
    #[error("the profile holds no contact for this account")]
    ContactUnknown,
    /// A stored contact tombstone is not exactly what the store writes (length, format, canonical
    /// keys, ascending order, the checkpoint rules), or an account holds a contact record and a
    /// tombstone together. Never read as "no tombstone" nor rewritten (ADR 0011 section 2.6.7,
    /// module notes of `contacts.rs`, "The tombstone").
    #[error("the contact tombstone is malformed")]
    ContactTombstoneMalformed,
    /// The stored notices about the devices of a contact are not canonical, or
    /// belong to no stored contact (ADR 0011 section 2.6, point 6.6).
    #[error("the stored contact device notices are malformed")]
    ContactDeviceNoticesMalformed,
    /// A contact would hold more notices that name a device than `MAX_REVOKED_KEYS`. Nothing was
    /// written.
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
    /// A stored accepted-correspondent record is not one of the values the store writes. It is
    /// never read as "not a correspondent" nor overwritten: no grant goes out (ADR 0021 2.5).
    #[error("the accepted correspondent record is malformed")]
    CorrespondentMalformed,
    /// The mark that a text of a contact was stored here is not the one value the store writes:
    /// never read as "no text", and removed with the contact.
    #[error("the mark that a contact wrote is malformed")]
    HeardFromMalformed,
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
    /// A stored local name is not exactly what the store writes (format, length, UTF-8, the name
    /// rule, trailing bytes): never read as "no name"; a set or a clear of the contact or the
    /// device replaces it.
    #[error("the stored local name is malformed")]
    LocalNameMalformed,
    /// The nodes kept with a contact are not what the store writes (format, count, lengths,
    /// trailing bytes), or an address is not a canonical node address or names a node twice.
    /// Never read as "no kept nodes"; an add or the delete of the contact replaces or removes
    /// them.
    #[error("the stored nodes of a contact are malformed")]
    KeptNodesMalformed,
}
