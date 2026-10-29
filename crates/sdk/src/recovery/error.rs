// SPDX-License-Identifier: AGPL-3.0-only
//! Why a recovery from the seed stopped. No variant carries the seed, the
//! password, a key or a record.

use pigeon_crypto::error::{RecordError, SeedError};

use crate::{
    error::{SdkError, TransportError},
    profile::ProfileError,
};

/// Why a recovery from the seed stopped.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// The typed seed is not 64 characters of the seed alphabet (ADR 0001
    /// section 2.2). The error names the position of the first refused
    /// character, never the character.
    #[error(transparent)]
    Seed(#[from] SeedError),
    /// The node holds no `IdentityDoc` for the account this seed derives: the
    /// seed has a typo, or the account lives on other nodes. Nothing was
    /// created on disk (spec section 3.5).
    #[error("the node holds no identity for this seed; nothing was created")]
    NoIdentity,
    /// The node holds the `IdentityDoc` of the account but not its
    /// `DeviceList`: it is behind or withholds the list. Without the list the
    /// lowest free device id cannot be chosen, so nothing was created and
    /// nothing was published; try another node.
    #[error("this node holds the identity but not its device list; try another node")]
    DeviceListMissing,
    /// The `IdentityDoc` the node served does not verify for the account of the
    /// seed, or carries a post-quantum key other than the one the seed derives.
    #[error("the identity record the node served does not verify: {0}")]
    IdentityDoc(RecordError),
    /// The `DeviceList` the node served does not verify under the keys of the
    /// `IdentityDoc`.
    #[error("the device list the node served does not verify: {0}")]
    DeviceList(RecordError),
    /// Another device took the device id this one had chosen while the
    /// recovery ran (ADR 0025 A9). Nothing was published, so the profile the
    /// recovery made was removed: recover again on the same path and the lowest
    /// free id is chosen anew.
    #[error("another device took the device id this device chose; recover again")]
    DeviceIdTaken,
    /// The node refused the new `DeviceList` as a conflict: it holds a
    /// revocation this device has not seen (ADR 0014 section 2.4). Nothing was
    /// published and the profile the recovery made was removed; recover again
    /// on the same path.
    #[error("the node refused the device list as a conflict with a revocation it holds")]
    DeviceListConflict,
    /// The node answered `STALE` to each of the [`MAX_LISTING_ATTEMPTS`]
    /// `DeviceList` versions this device signed, so other devices publish
    /// faster than this one can follow. The recovery raises its floor to the
    /// version of the verified list the node serves after each `STALE`, signs
    /// above it, and stops after the bound.
    /// Nothing was published and the profile the recovery made was removed;
    /// recover again on the same path.
    ///
    /// [`MAX_LISTING_ATTEMPTS`]: super::MAX_LISTING_ATTEMPTS
    #[error("the node kept reporting a newer device list; try again")]
    VersionFloorNotReached,
    /// The node refused the new `DeviceList` as `STALE`, but the list it serves
    /// does not confirm it: the version it reported is above the verified
    /// served list, the served list is no newer than the floor already known,
    /// or the node serves no list at all. The reported version is not signed,
    /// so nothing was signed, kept or sent above the served list (ADR 0011
    /// section 2.6: `u64::MAX` has no successor; review SL-PS697, PS-715).
    /// Nothing was published and the profile the recovery made was removed;
    /// recover again on the same path, on another node if it repeats.
    #[error("the node refused the device list as stale without a newer list to show")]
    StaleNotConfirmed,
    /// The profile could not be made or used. Nothing was published.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// A resume found that the `DeviceList` the node serves does not list the
    /// key of the profile as the only non-revoked holder of its device id: the
    /// recovery that made the profile never got its list taken (it stopped
    /// before the first request, or the node holds none of its lists), or
    /// another list since revoked the key, gave the id to a larger key, or
    /// lists a smaller key beside it under the same id (ADR 0025 2.8.4
    /// point 2, cases 1 and 3). The
    /// resume signs and publishes nothing; finishing or giving up such a
    /// profile is the gated operation of ADR 0025 (card PS-733).
    #[error("the node's device list does not list this device under its id; nothing was sent")]
    ListingNotConfirmed,
    /// The node connection failed or a record could not be built or kept; the
    /// node did not serve back a list it took (`SdkError::NotServedBack`).
    ///
    /// Whether the profile is still on disk depends on how far the recovery
    /// got. Before the node stored `DeviceList` v+1 (the connection, a refusal
    /// of the list, a record that could not be kept) the profile was removed
    /// and the same path can be used again. From the moment the list may be
    /// stored (an answer that was lost on the wire, a list the node does not
    /// serve back, then the bundle and the prekeys) **the profile stays**: the
    /// list already names its device id, and removing it would leave an id
    /// that no device holds. A new recovery on that path fails with
    /// `ProfileError::AlreadyExists`; the next start uses
    /// [`RecoveryCandidate::resume`](super::RecoveryCandidate::resume).
    #[error(transparent)]
    Sdk(#[from] SdkError),
}

impl From<TransportError> for RecoveryError {
    fn from(error: TransportError) -> Self {
        Self::Sdk(error.into())
    }
}

/// How a failure after the profile was made leaves the node, which decides
/// whether the profile is removed (`RecoveryCandidate::activate`).
pub(super) enum Failure {
    /// The node holds no `DeviceList` that names this device: nothing was
    /// published, and the profile is removed so the path can be used again.
    NotStored(RecoveryError),
    /// The node stored `DeviceList` v+1, or may have (the answer was lost):
    /// the list names the device id of the profile, so the profile stays.
    MaybeStored(RecoveryError),
}
