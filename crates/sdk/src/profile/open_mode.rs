// SPDX-License-Identifier: AGPL-3.0-only
//! What an open of a profile may do (`Profile::open_in_as`).

/// What an open of a profile may do when a profile is, or is not, already at
/// the path (`Profile::open_in_as`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenMode {
    /// Open the profile that is there, or create one when there is none.
    OpenOrCreate,
    /// Create a profile and refuse a path that holds one: the caller decided
    /// from its own state that nothing is there, and must never end up holding
    /// a profile that another caller of the same path made (PS-693).
    CreateNew,
    /// Open the profile that is there and never create one.
    OpenExisting,
    /// As `OpenExisting`, and also a profile whose listing is unconfirmed (the
    /// mark of `own_records::listing`). Only the recovery that made such a
    /// profile uses it, to finish or give it up; every other mode refuses
    /// it ([`ProfileError::ListingUnconfirmed`](super::ProfileError::ListingUnconfirmed)).
    OpenUnconfirmed,
}
