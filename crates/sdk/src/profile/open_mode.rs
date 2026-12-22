// SPDX-License-Identifier: AGPL-3.0-only
//! What an open of a profile may do (`Profile::open_in_as`).

/// What an open asks for: the device id (`None`: the one the profile has, or
/// the first for a new profile) and what it may do at the path.
#[derive(Clone, Copy)]
pub(crate) struct OpenRequest {
    /// The device id the open asks for.
    pub(crate) device_id: Option<pigeon_crypto::device::DeviceId>,
    /// What the open may do at the path.
    pub(crate) mode: OpenMode,
}

/// What an open of a profile may do when a profile is, or is not, already at
/// the path (`Profile::open_in_as`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenMode {
    /// Open the profile that is there, or create one when there is none.
    OpenOrCreate,
    /// Create a profile and refuse a path that holds one: the caller decided
    /// from its own state that nothing is there, and must never end up holding
    /// a profile that another caller of the same path made.
    CreateNew,
    /// Open the profile that is there and never create one.
    OpenExisting,
    /// As `OpenExisting`, with the root-key derivation of this one open under
    /// `RamPolicy::Proceed`: the user chose Try anyway on a refusal for memory
    /// (ADR 0002 section 2.4.1 rules a to d). Made only by spending a
    /// [`TryAnyway`](super::TryAnyway).
    OpenExistingTryingAnyway,
    /// As `OpenExisting`, and also a profile whose listing is unconfirmed (the
    /// mark of `own_records::listing`) and one that a recovery made and that
    /// kept no list. Only the recovery that made such a profile uses it, to
    /// finish, give up or resume it; every other mode that opens an existing
    /// profile refuses it ([`ProfileError::ListingUnconfirmed`](super::ProfileError::ListingUnconfirmed)).
    OpenUnconfirmed,
}
