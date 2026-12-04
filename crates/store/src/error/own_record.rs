// SPDX-License-Identifier: AGPL-3.0-only
//! The own published records and the device keys this device offered.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The own published records and the device keys this device offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OwnRecordError {
    /// The stored record of the profile's own published `IdentityDoc` and `DeviceList` is not
    /// exactly what the store writes (format, lengths, trailing bytes), or a signed record handed
    /// to it is empty or over the cap. Nothing is rewritten over a stored one.
    #[error("the own published records are malformed")]
    OwnRecordsMalformed,
    /// Own records were offered whose versions go below the stored ones, or
    /// whose bytes differ from the stored ones at an equal version:
    /// a second signature of one version is a fork that every receiver reports.
    #[error("the own records are not newer than the stored ones")]
    OwnRecordsNotNewer,
    /// The stored own records are no longer the ones the caller read, or were already there when
    /// none were expected. Nothing was written; read them again and decide again.
    #[error("the stored own records changed since they were read")]
    OwnRecordsChanged,
    /// The stored own profile is not exactly what the store writes (format byte, lengths, trailing
    /// bytes), or a signed record handed to it is empty or over the cap. Nothing is rewritten over
    /// a stored one.
    #[error("the own profile record is malformed")]
    OwnProfileMalformed,
    /// An own profile was offered whose version goes below the kept one, whose bytes differ from
    /// the kept ones at an equal version (a second signature of one version), or that would take
    /// back the mark that a node accepted the bytes.
    #[error("the own profile is not newer than the kept one")]
    OwnProfileNotNewer,
    /// The kept own profile is no longer the one the caller read, or was already there when none
    /// was expected. Nothing was written; read it again and decide again.
    #[error("the kept own profile changed since it was read")]
    OwnProfileChanged,
    /// The stored record of the device keys this device offered in a published `DeviceList` is not
    /// exactly what the store writes (format byte, count, order, a key that is not a canonical
    /// device key, trailing bytes; ADR 0025 A9). Local corruption: nothing is rewritten
    /// over it and the next own `DeviceList` is not signed.
    #[error("the offered device keys record is malformed")]
    OfferedKeysMalformed,
    /// The set of offered device keys would hold more keys than a `DeviceList`
    /// names. No key is dropped to make room.
    #[error("the offered device keys would exceed what a device list names")]
    OfferedKeysFull,
    /// The stored offered device keys are no longer the ones the caller read,
    /// or were already there when none were expected. Nothing was
    /// written; read them again and decide again.
    #[error("the stored offered device keys changed since they were read")]
    OfferedKeysChanged,
    /// A write of the own records did not show the observation of its list (ADR 0027 section 2.2):
    /// the stored observed set is not the one the transition committed, a baseline-less write found
    /// an anchor, or a mark-only write changed the list. Nothing was written.
    #[error("the own records were written without their observation")]
    OwnRecordsUnobserved,
}
