// SPDX-License-Identifier: AGPL-3.0-only
//! Device identifiers (spec §3.2).

use crate::error::CryptoError;

/// Highest valid device id; libsignal's `DeviceId` accepts `1..=127`.
const MAX_DEVICE_ID: u8 = 127;

/// The id of one device of an account, in `1..=127`.
///
/// libsignal's own `DeviceId` never appears in the public API; this type
/// converts to it inside the crate. Ordered by number, the order of a
/// `DeviceList` (PS-020).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(u8);

impl DeviceId {
    /// A device id from its number.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidDeviceId`] unless `id` is in `1..=127`.
    pub const fn new(id: u8) -> Result<Self, CryptoError> {
        match id {
            1..=MAX_DEVICE_ID => Ok(Self(id)),
            _ => Err(CryptoError::InvalidDeviceId),
        }
    }

    /// The number of this device.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The same id as libsignal's type.
    pub(crate) fn to_libsignal(self) -> Result<libsignal_protocol::DeviceId, CryptoError> {
        libsignal_protocol::DeviceId::new(self.0).map_err(|_| CryptoError::InvalidDeviceId)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_ids_between_1_and_127_are_accepted() {
        for id in [1, 2, 64, 127] {
            assert_eq!(DeviceId::new(id).map(DeviceId::get), Ok(id));
        }
    }

    #[test]
    fn device_id_zero_and_past_127_are_refused() {
        for id in [0, 128, 255] {
            assert_eq!(DeviceId::new(id), Err(CryptoError::InvalidDeviceId));
        }
    }

    #[test]
    fn every_valid_device_id_converts_to_libsignal() {
        for id in 1..=127 {
            assert!(DeviceId::new(id).expect("valid").to_libsignal().is_ok());
        }
    }
}
