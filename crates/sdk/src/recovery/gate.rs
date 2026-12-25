// SPDX-License-Identifier: AGPL-3.0-only
//! The gate in front of every signature of a `DeviceList` (spec section 3.2:
//! the password or user presence is asked before any `DeviceList` is signed;
//! ADR 0025 section 2.8.4, the recovery paragraph, points 2 and 3).
//!
//! The operations that finish or give up a recovery sign a `DeviceList`, so
//! they take the result of the check and refuse a missing one: a client that
//! forgot to ask gets no signature out of the SDK.
//!
//! This value is **not** proof of anything. Any caller can build it, so it is
//! a reminder that stops a forgotten check, not a defence against a caller
//! that lies. The real check is the unlock of the profile with the password
//! inside each operation: a profile cannot be opened, and so no key can sign,
//! with a wrong password, whatever the gate says. In the no-password mode the
//! platform unlocks the profile key and presence is the only check there is.
//!
//! An exit that deletes a profile with data asks for one thing more, what the user confirmed:
//! [`require_confirmed`].

use super::error::RecoveryError;
use crate::profile::{Profile, RemovalPreview};

/// What the check in front of a signature of a `DeviceList` answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three answers of the recovery gate (password verified, presence confirmed, refused): a new one has to break every caller"
)]
pub enum GateResult {
    /// The client says the user typed the password. The operation unlocks the
    /// profile with the password again; this value proves nothing by itself.
    PasswordVerified,
    /// The platform confirmed user presence (spec section 3.2, no-password
    /// mode).
    PresenceConfirmed,
    /// The check was not made or failed. Nothing is signed or sent.
    Refused,
}

impl GateResult {
    /// Lets the operation go on only for a check that passed.
    ///
    /// # Errors
    /// [`RecoveryError::GateRefused`] for [`GateResult::Refused`].
    pub(super) const fn require(self) -> Result<(), RecoveryError> {
        match self {
            Self::PasswordVerified | Self::PresenceConfirmed => Ok(()),
            Self::Refused => Err(RecoveryError::GateRefused),
        }
    }
}

/// Lets a deletion go on only for a `preview` of `profile` that shows no less data than the
/// profile holds now. The counts of now are read here, so no caller can hand over old ones.
///
/// # Errors
/// In this order: [`RecoveryError::Sdk`] when the profile cannot be counted;
/// [`RecoveryError::PreviewForAnotherProfile`] for another account, device key or device id;
/// [`RecoveryError::PreviewOlderThanTheData`] when a family of data grew.
pub(super) fn require_confirmed(
    preview: &RemovalPreview,
    profile: &Profile,
) -> Result<(), RecoveryError> {
    let now = profile.removal_preview()?;
    if !preview.binds_to(&now) {
        return Err(RecoveryError::PreviewForAnotherProfile);
    }
    if !preview.covers(&now) {
        return Err(RecoveryError::PreviewOlderThanTheData);
    }
    Ok(())
}
