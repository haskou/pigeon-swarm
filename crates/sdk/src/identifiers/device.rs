// SPDX-License-Identifier: AGPL-3.0-only
//! The id and the registration id of one device (spec section 3.2).

use std::fmt;

use pigeon_crypto::{
    device::{self, DeviceId as CryptoDeviceId},
    registration_id::RegistrationId as CryptoRegistrationId,
};

use crate::error::CryptoCause;

/// The id of one device of an account, in `1..=127`, ordered by number (the order of a
/// `DeviceList`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(CryptoDeviceId);

impl DeviceId {
    /// A device id from its number.
    ///
    /// # Errors
    /// [`CryptoCause`] unless `id` is in `1..=127`.
    pub const fn new(id: u8) -> Result<Self, CryptoCause> {
        match device::from_number(id) {
            Ok(inner) => Ok(Self(inner)),
            Err(error) => Err(CryptoCause(error)),
        }
    }

    /// The number of this device.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0.get()
    }

    /// The id as this crate holds it.
    pub(crate) const fn from_crypto(id: CryptoDeviceId) -> Self {
        Self(id)
    }

    /// The id as the lower crates hold it.
    pub(crate) const fn to_crypto(self) -> CryptoDeviceId {
        self.0
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// The registration id of one device, in `1..=0x3FFC`: the same value in every bundle and
/// session of the device (spec section 3.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegistrationId(CryptoRegistrationId);

impl RegistrationId {
    /// A new random registration id.
    #[must_use]
    pub fn generate() -> Self {
        Self(CryptoRegistrationId::generate())
    }

    /// A registration id read back from storage.
    ///
    /// # Errors
    /// [`CryptoCause`] unless `value` is in `1..=0x3FFC`.
    pub const fn new(value: u32) -> Result<Self, CryptoCause> {
        match CryptoRegistrationId::new(value) {
            Ok(inner) => Ok(Self(inner)),
            Err(error) => Err(CryptoCause(error)),
        }
    }

    /// The number, as it appears in a bundle.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// The id as this crate holds it.
    pub(crate) const fn from_crypto(id: CryptoRegistrationId) -> Self {
        Self(id)
    }

    /// The id as the lower crates hold it.
    pub(crate) const fn to_crypto(self) -> CryptoRegistrationId {
        self.0
    }
}

impl fmt::Debug for RegistrationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests;
