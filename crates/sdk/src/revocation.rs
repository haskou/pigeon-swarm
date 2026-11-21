// SPDX-License-Identifier: AGPL-3.0-only
//! Revoking a device behind the password confirmation (spec section 3.2,
//! "Revoking a device"; user decision 2026-10-23, card PS-226; cards PS-401
//! and PS-816).
//!
//! [`crate::DeviceIdentity::publish_device_revocation`],
//! [`crate::Profile::publish_device_revocation`] and
//! [`crate::Profile::publish_own_key_revocation`] are the three places that
//! sign and publish a `DeviceList` which revokes a key at the request of the
//! user. The first two revoke another device and are one body
//! (`crate::identity::publish_revocation`), the second for a front end that
//! holds an opened profile and no `DeviceIdentity`; the third revokes the own
//! key. They take the [`crate::UserAuthorization`] that [`crate::Profile::authorize`] makes,
//! by value, so a call without the confirmation does not compile; they sign
//! nothing for a standby device (it may only revoke its own key) or a removed
//! one, and they return no signed bytes: a list that is signed is kept in the
//! profile and published in the same call, so a front end cannot sign two lists
//! at one floor and publish both (a fork at one version, which every holder
//! reports as equivocation). The rotation of the mailbox write keys that
//! follows (ADR 0021 section 2.6) starts in the keep transaction of the list
//! (ADR 0027 section 2.8, trigger b).
//!
//! What the user chose is the intended change of the list (ADR 0027 section
//! 2.3, card PS-025): the signer records the revoked key with the list it
//! signs, and the keep takes it only with the revocation witness that the
//! spent authorization of the operation makes, so this device raises no notice
//! for a revocation it made, and raises one for every other change of a list
//! it keeps.
//!
//! A revocation does not promise that every message of the removed device is
//! refused: contacts drop its sessions and refuse what is labelled with its
//! key once they learn the list, and a message sent before they learn it is
//! accepted (ADR 0021 section 2.6, residuals 2 and 3; ADR 0011 section 2.6).
//! The words a front end shows say so (the notices of `pigeon-cli`).
//!
//! Who can sign a list that carries a revocation, and what holds each case:
//!
//! - A front end (`pigeon-client`, `pigeon-cli`, `pigeon-sdk-node`) cannot sign
//!   one at all. The crate graph allows these crates to depend on `pigeon-sdk`
//!   and `pigeon-platform` only (the allowlist in `tools/guards/src/rules.rs`,
//!   ADR 0004), `IdentityPrivateKey::sign` and `IdentityPqKey::sign` are
//!   `pub(crate)` in `pigeon-crypto`, and the SDK re-exports neither
//!   `RecordSigner` nor `ProvisioningPlaintext`. `Account::identity` is public
//!   and gives a front end the key objects, but nothing it can reach signs with
//!   them.
//! - Inside `pigeon-sdk`, `crates/sdk/clippy.toml` bans every function that
//!   signs a `DeviceList`: `RecordSigner::device_list`,
//!   `RecordSigner::device_list_with_intent` (which also mints the intended
//!   change that exempts the list from the own-device notice, ADR 0027
//!   section 2.3, card PS-829) and `pigeon_core::own_list::sign_own_list`. The
//!   one reviewed call is in `own_list::engine`, behind
//!   `crate::own_list::publish_own_device_list`, whose closed operation set
//!   carries the witness of each gate: the spent authorization of a
//!   revocation, the offered key of a linking, the typed-seed proof of a
//!   recovery. The lint-suppression guard accepts a mark only in the files its
//!   table lists, and `tests/clippy_disallowed.rs` proves that the ban fires
//!   for a direct call, a `use ... as` rename, a function value, a glob import
//!   and a fully qualified path.
//!
//! The lists that carry a tombstone without a confirmation of their own, on
//! purpose, go through the same publication: the recovery from the seed revokes
//! its own earlier key (the typed seed is its proof), the linking that did not
//! settle revokes the key it offered, and
//! [`crate::DeviceIdentity::reconcile_device_list`] publishes the join of lists
//! the account already signed, behind the password confirmation as well: it is
//! the finishing of a revocation that was kept and that no node confirmed
//! ([`RevocationError::kept`]).

use crate::{
    error::SdkError,
    profile::{AuthorizationError, ProfileError},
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
