// SPDX-License-Identifier: AGPL-3.0-only
//! The state of the device key of the profile, and the only reads of it (ADR
//! 0028 section 2.5.2, holders H1 and H2 of section 2.5.5).
//!
//! [`DeviceSigner`] owns the [`DeviceState`] by value, so nobody holds a second
//! handle to the key. It has a registration id and a public key, which are
//! public data, and no signing method. No function of any visibility returns or
//! lends the state; the signing sites read the key through the one interim
//! accessor, [`DeviceSigner::interim_auth_key`].
//!
//! `DeviceSigner` has no `Debug`, `Display`, `Serialize`, `Deserialize`,
//! `Clone`, `Copy` or `Default`: it holds a private key.

use pigeon_crypto::{
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    error::CryptoError,
    registration_id::RegistrationId,
};
use pigeon_store::device_state::DeviceState;

use crate::profile::Profile;

/// The device key state of a profile, owned: its registration id and the public
/// half of its authentication key, no signing method. It lends the key itself
/// only through the interim accessor.
pub(crate) struct DeviceSigner {
    state: DeviceState,
}

impl DeviceSigner {
    /// The signer of `state`, made once when a profile opens.
    pub(in crate::profile) const fn new(state: DeviceState) -> Self {
        Self { state }
    }

    /// The registration id of this device: a public datum, no refusal.
    pub(crate) const fn registration_id(&self) -> RegistrationId {
        self.state.registration_id()
    }

    /// The public half of the authentication key: a public datum, no refusal.
    ///
    /// # Errors
    /// [`CryptoError`] when the derived key is not canonical.
    pub(crate) fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> {
        self.state.auth_key().public_key()
    }

    /// Interim: the key the signing sites read until the signing half of ADR
    /// 0028 section 2.5.7 (PS-1729) moves them behind a permitted signer, which
    /// deletes this method. It is visible at crate scope only, as the signing
    /// sites need it.
    pub(crate) const fn interim_auth_key(&self) -> &DeviceAuthKey {
        self.state.auth_key()
    }
}

impl Profile {
    /// The device key of this profile, for tests only; with `test-support`,
    /// which a product never enables (ADR 0004 section 9, ADR 0028 section
    /// 2.5.5).
    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn device_key_for_test(&self) -> &DeviceAuthKey {
        self.signer.state.auth_key()
    }
}

#[cfg(test)]
mod tests;
