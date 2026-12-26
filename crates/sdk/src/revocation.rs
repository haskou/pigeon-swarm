// SPDX-License-Identifier: AGPL-3.0-only
//! Revoking a device behind the password confirmation (spec section 3.2, "Revoking a device").
//!
//! [`crate::DeviceIdentity::publish_device_revocation`],
//! [`crate::Profile::publish_device_revocation`] and [`crate::Profile::publish_own_key_revocation`]
//! sign and publish the `DeviceList` that revokes a key. They take the [`crate::UserAuthorization`]
//! by value, so a call without the confirmation does not compile, and return no signed bytes: the
//! list is kept and published in one call, so a front end cannot sign two lists at one floor (a
//! fork every holder reports). The keep takes it only with the witness of the spent authorization,
//! so this device raises no notice (ADR 0027 sections 2.3, 2.8). These calls reach the node of one
//! connection; [`crate::Profile::revoke_device_in_networks`] and
//! [`crate::Profile::revoke_own_key_in_networks`] reach every network of the account.
//!
//! A message of the removed device sent before a contact learns the list is accepted (ADR 0021
//! section 2.6, residuals 2 and 3). No front end can sign such a list: crypto `sign` is
//! `pub(crate)`, the SDK re-exports neither `RecordSigner` nor `ProvisioningPlaintext`, and
//! `clippy.toml` bans direct signers (ADR 0011 section 2.8). Three paths sign a tombstone under
//! their own gate: recovery (typed seed), unsettled linking (offered key), reconcile.

use crate::{
    error::SdkError,
    profile::{AuthorizationError, ProfileError, UnreachedNetwork},
};

/// What a revocation published: the version of the list that holds it.
/// Public data; it carries no signed bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Revoked {
    /// The version of the list that revokes the key: the one this call
    /// published, or the served one when it revoked the key already.
    pub version: u64,
    /// Whether the node took a list this call published.
    pub published: bool,
}

/// What a revocation in every network of the account did. Public data; it carries no signed bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RevocationReach {
    /// The list that revokes the key.
    pub revoked: Revoked,
    /// The networks that did not take it, in ascending order of the network id. Until one node of
    /// such a network takes the list, the revoked device can still read there what is for the
    /// members of the network, so a front end names them and never says that the device is removed
    /// everywhere.
    pub unreached: Vec<UnreachedNetwork>,
    /// Whether a node of the public network gave the newest identity document of the account. When
    /// false, another device may have joined a network that this device does not know, and
    /// `unreached` cannot name it: a front end says that the networks could not be checked, also
    /// when `unreached` is empty.
    pub networks_checked: bool,
}

/// Why a revocation was not published.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RevocationError {
    /// The password confirmation was made for another account or device.
    #[error(transparent)]
    Authorization(#[from] AuthorizationError),
    /// The node answered `STALE` and no newer verified list confirms it.
    #[error("the node refused the device list as stale without a newer list to show")]
    StaleNotConfirmed,
    /// The node answered `CONFLICT` and serves no newer list that explains it.
    #[error("the node refused the device list as conflicting and serves nothing to merge")]
    DeviceListConflict,
    /// The bound of lists signed in one publication was reached.
    #[error("the version floor of the node was not reached")]
    VersionFloorNotReached,
    /// The standing of this device forbids it (standby, removed), the
    /// directory failed before the revoking list was kept, or the key is not
    /// in the lists.
    #[error(transparent)]
    Sdk(#[from] SdkError),
    /// The revoking list is kept on this device and no node confirmed it: the
    /// directory failed or refused after the keep, and the served list shows
    /// no revocation of the key. The cause is the inner error (spec section
    /// 3.2, "A revocation that no node confirmed").
    #[error(transparent)]
    Kept(SdkError),
    /// The profile refused: its seed could not be opened, or its listing is
    /// unconfirmed ([`ProfileError::ListingUnconfirmed`]). Carries no key.
    #[error(transparent)]
    Profile(#[from] ProfileError),
}

impl RevocationError {
    /// Whether a keep of the failed call returned `Ok`: the revoking list is
    /// kept on this device whatever the node answered (spec section 3.2, "A
    /// revocation that no node confirmed"), and
    /// [`Profile::reconcile_device_list`](crate::Profile::reconcile_device_list)
    /// publishes it. The engine sets the fact right after the keep; before it
    /// every error means nothing was kept. The three typed ends of the rounds
    /// exist only after a keep, so they say it as well.
    #[must_use]
    pub const fn kept(&self) -> bool {
        match self {
            Self::Kept(_)
            | Self::StaleNotConfirmed
            | Self::DeviceListConflict
            | Self::VersionFloorNotReached => true,
            Self::Authorization(_) | Self::Sdk(_) | Self::Profile(_) => false,
        }
    }
}

#[cfg(test)]
mod tests;
