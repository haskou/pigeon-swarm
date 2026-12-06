// SPDX-License-Identifier: AGPL-3.0-only
//! The public device key and its fingerprint (spec sections 3.2 and 3.13.8).

use std::fmt;

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey as CryptoDeviceAuthPublicKey,
    device_fingerprint::DeviceFingerprint as CryptoDeviceFingerprint,
};

use crate::error::IdentityKeyCause;

/// The serialized length of a device authentication public key.
pub const DEVICE_KEY_BYTES: usize = 33;

/// The public half of a device's signing key. Public data.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceAuthPublicKey(CryptoDeviceAuthPublicKey);

impl DeviceAuthPublicKey {
    /// The key of its 33 serialized bytes.
    ///
    /// # Errors
    /// [`IdentityKeyCause`] unless `bytes` are the canonical encoding of a key.
    pub fn from_serialized(bytes: &[u8]) -> Result<Self, IdentityKeyCause> {
        CryptoDeviceAuthPublicKey::from_serialized(bytes)
            .map(Self)
            .map_err(IdentityKeyCause)
    }

    /// The 33 serialized bytes of the key.
    #[must_use]
    pub fn serialize(&self) -> [u8; DEVICE_KEY_BYTES] {
        self.0.serialize()
    }

    /// The key as this crate holds it.
    pub(crate) const fn from_crypto(key: CryptoDeviceAuthPublicKey) -> Self {
        Self(key)
    }

    /// The key as the lower crates hold it.
    pub(crate) const fn to_crypto(self) -> CryptoDeviceAuthPublicKey {
        self.0
    }

    /// The key as the lower crates hold it, borrowed.
    pub(crate) const fn as_crypto(&self) -> &CryptoDeviceAuthPublicKey {
        &self.0
    }
}

impl fmt::Debug for DeviceAuthPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// The short fingerprint of one device key, for display only: it has no equality, ordering or
/// hash, so no caller matches or indexes devices by 80 bits (compare the keys instead).
#[derive(Clone, Copy)]
pub struct DeviceFingerprint(CryptoDeviceFingerprint);

impl DeviceFingerprint {
    /// The fingerprint of `device_key`.
    #[must_use]
    pub fn of(device_key: &DeviceAuthPublicKey) -> Self {
        Self(CryptoDeviceFingerprint::of(&device_key.0))
    }
}

impl fmt::Display for DeviceFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl fmt::Debug for DeviceFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests;
