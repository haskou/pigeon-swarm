// SPDX-License-Identifier: AGPL-3.0-only
//! Signing a `DeviceList` for a given join of lists, adding nothing (ADR 0025
//! section 2.8.4, the recovery paragraph, point 2: "the lists of these cases
//! are the join itself, signed again; nothing is added").
//!
//! [`crate::recovery::recovery_device_list`] adds the device's entry with
//! `DeviceSet::add`, which refuses a key that is already listed, so the lists
//! of a finished or given-up recovery need this signer of a given join. The
//! merge of an owner device that reconciles its list signs through it as well
//! (PS-593).
//!
//! Pure construction, like [`crate::linked_list`]: nothing is sent and nothing
//! is stored. The join is the caller's decision, so the caller must have built
//! it from lists the account signed (a received list is verified under the
//! account keys first); a tombstone that no signed list holds is a revocation
//! and belongs to [`crate::revoked_list`], behind the SDK's confirmation gate.
//!
//! The signer records the tombstones of the offered keys the caller names (the
//! A9 failure rule) as the one intended change of the list (ADR 0027 section
//! 2.3, card PS-829): every other change of the join, which another device may
//! have made, raises its notice when the list is kept.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{
            DeviceSet,
            observation::intended::{IntendedDeviceList, ListIntent},
        },
    },
};

use crate::{account::Account, error::CoreError};

/// Signs `devices`, the join the caller decided, as `DeviceList` one above
/// `version_floor`, and returns it with its intended change: the revocation of
/// `offered_revoked`, the offered keys whose tombstones the join carries (the
/// failure rule; empty when nothing was offered). Every call signs afresh, so
/// a caller keeps the bytes it publishes and does not call this again for one
/// version.
///
/// # Errors
/// [`CoreError::Record`] with `VersionExhausted` when `version_floor` is
/// `u64::MAX`, `UnknownDevice` when `devices` does not revoke a key of
/// `offered_revoked`, and the errors of the signer; [`CoreError::Crypto`] when
/// a key cannot be derived.
pub fn sign_join(
    account: &Account,
    devices: &DeviceSet,
    version_floor: u64,
    offered_revoked: &[DeviceAuthPublicKey],
) -> Result<IntendedDeviceList, CoreError> {
    let version = version_floor
        .checked_add(1)
        .ok_or(RecordError::VersionExhausted)?;
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-401): signs the caller's join as it is; the SDK calls it only from identity::reconcile and recovery::finish::rounds, each behind its own reviewed expect"
    )]
    let intended_list = signer.device_list_with_intent(
        version,
        devices,
        &ListIntent {
            listed: None,
            revoked: offered_revoked,
        },
    )?;
    Ok(intended_list)
}

#[cfg(test)]
mod tests;
