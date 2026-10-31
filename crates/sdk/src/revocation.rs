// SPDX-License-Identifier: AGPL-3.0-only
//! Revoking a device behind the password confirmation (spec section 3.2,
//! "Revoking a device"; user decision 2026-10-23, card PS-226; card PS-401).
//!
//! [`sign_revocation`] is the one place that signs a `DeviceList` which revokes
//! a key at the request of the user. It takes the [`UserAuthorization`] that
//! [`crate::Profile::authorize`] makes, by value, so a call without the
//! confirmation does not compile. It signs and returns the record; publishing it
//! and the rotation of the mailbox write keys that follows (ADR 0021 section
//! 2.6) are the revocation flow of card PS-025.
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
//!   them. So a front end signs a user revocation only through
//!   [`sign_revocation`].
//! - Inside `pigeon-sdk`, `crates/sdk/clippy.toml` bans every function that
//!   signs a `DeviceList`: `RecordSigner::device_list`,
//!   `RecordSigner::device_list_with_intent` (which also mints the intended
//!   change that exempts the list from the own-device notice, ADR 0027
//!   section 2.3, card PS-829) and the `pigeon-core` builders
//!   `revoked_device_list`, `linked_device_list`, `recovery_device_list` and
//!   `sign_join`. A call is allowed only at a site
//!   marked `#[expect(clippy::disallowed_methods)]` with a reason, and the
//!   `lint-suppression` guard (`tools/guards`, `SUPPRESSION_EXCEPTIONS`)
//!   accepts such a mark only in the files it lists. A call of a banned
//!   function anywhere else fails `clippy -D warnings`, and there is no
//!   crate-wide wrapper to call instead: each listed file calls the banned
//!   function itself, so a new signing path needs its own reviewed `expect` and
//!   its own row.
//!
//! These reviewed sites sign a list that carries a revocation, or a tombstone,
//! without this call and need no confirmation, on purpose:
//!
//! - the recovery from the seed revokes its own earlier key (flow F08; the
//!   typed seed is its proof, and it revokes only this profile's key), in
//!   `recovery::listing`;
//! - the linking that did not settle revokes the key it offered
//!   (`Profile::next_list_base`, called only by step four of a linking behind
//!   the confirmed send; it revokes only keys that `keep_offered_records`
//!   wrote), in `linking::existing::step_four::listing`;
//! - [`crate::DeviceIdentity::reconcile_device_list`] and the recovery rounds
//!   that finish or give up publish the join of lists the account already
//!   signed (received lists are verified under the kept account keys first), so
//!   the tombstones in it are the account's own; the join also revokes the keys
//!   the profile recorded as offered, through `next_list_base` as above, and no
//!   other key. They call `pigeon_core::joined_list::sign_join` from
//!   `identity::reconcile` and `recovery::finish::rounds`, each under its own
//!   `expect`; the join is built there from the account's own signed lists,
//!   never taken from a caller.

pub use pigeon_core::revoked_list::RevokedDeviceList;
use pigeon_core::{account::Account, error::CoreError, revoked_list::revoked_device_list};
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet};

use crate::profile::{AuthorizationError, UserAuthorization};

/// Why a revocation could not be signed. No variant carries a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RevocationError {
    /// The confirmation was made for another account or device.
    #[error(transparent)]
    Authorization(#[from] AuthorizationError),
    /// The list could not be built: the key is not listed, the version is
    /// exhausted or a key of the account cannot be derived.
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// Signs `DeviceList` v+1 with `revoked_key` revoked, on top of `listed` (the
/// join of every list the caller holds), above `version_floor` (the highest
/// version known to exist).
///
/// `authorization` is spent first and must be the one of `account`'s account and
/// device; nothing is signed otherwise.
///
/// # Errors
/// [`RevocationError::Authorization`] for a confirmation of another account or
/// device; [`RevocationError::Core`] as in [`revoked_device_list`].
pub fn sign_revocation(
    authorization: UserAuthorization,
    account: &Account,
    revoked_key: &DeviceAuthPublicKey,
    listed: &DeviceSet,
    version_floor: u64,
) -> Result<RevokedDeviceList, RevocationError> {
    authorization.spend_for(account)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-401): the one signer of a user revocation, after the spent authorization above"
    )]
    let signed = revoked_device_list(account, revoked_key, listed, version_floor);
    Ok(signed?)
}

#[cfg(test)]
mod tests;
