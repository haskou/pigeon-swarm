// SPDX-License-Identifier: AGPL-3.0-only
//! Device identifiers (spec §3.2).
//!
//! [`DeviceId`] lives in `pigeon-crypto-base`, below the key adapter that
//! converts it to libsignal's own id (`keys::ids`); it keeps its public path
//! here. [`from_number`] is its constructor with [`CryptoError`], so a crate
//! above this one builds an id in a `const fn` or with `?`; `DeviceId::new`
//! answers [`crate::error::BaseError`] (ADR 0004 section 13.3).
// Module-wide because clippy refuses lint attributes on a `use` item
// (`useless_attribute`); `tests/it/public_inventory.rs` fails on any `pub use`
// that `public_items.txt` does not list.
#![expect(
    clippy::pub_use,
    reason = "ADR 0004 section 3: `DeviceId` lives in pigeon-crypto-base and keeps its \
              public path here; `public_items.txt` lists the re-export"
)]

pub use pigeon_crypto_base::device::DeviceId;

use crate::error::CryptoError;

/// The device id with the number `number`, refused with the error of this
/// crate.
///
/// # Errors
///
/// [`CryptoError::InvalidDeviceId`] unless `number` is in `1..=127`.
pub const fn from_number(number: u8) -> Result<DeviceId, CryptoError> {
    match DeviceId::new(number) {
        Ok(id) => Ok(id),
        Err(error) => Err(CryptoError::from_base(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_between_1_and_127_is_the_device_id_of_that_number() {
        for number in [1, 2, 64, 127] {
            assert_eq!(from_number(number).map(DeviceId::get), Ok(number));
        }
    }

    #[test]
    fn number_zero_and_numbers_past_127_are_an_invalid_device_id() {
        for number in [0, 128, 255] {
            assert_eq!(from_number(number), Err(CryptoError::InvalidDeviceId));
        }
    }
}
