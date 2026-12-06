// SPDX-License-Identifier: AGPL-3.0-only
//! The registration id of a device (spec §3.2).
//!
//! libsignal asks every device for a `registration_id` and puts it in the
//! prekey bundle the device publishes and in the first message of every
//! session it starts. The spec makes it a **per-device value created once**:
//! the device draws it when it is set up, stores it with its other device
//! state (`pigeon-store`), and hands the same value to every bundle and every
//! session afterwards. A value drawn again for each bundle or session would
//! give a peer several registration ids for one device.
//!
//! The value is public (it travels in the clear in the bundle), so this type
//! is `Copy` and printable; it is not a secret.

use rand09::Rng as _;

use crate::error::CryptoError;
use crate::random::AbortingRng;

/// Largest registration id; Signal clients draw a 14-bit value. libsignal itself
/// accepts any `u32`, so this is a convention, not a protocol limit.
const MAX_REGISTRATION_ID: u32 = 0x3FFC;

/// The registration id of one device, in `1..=0x3FFC`.
///
/// Draw it once with [`RegistrationId::generate`], keep it with the device
/// state, and pass the same value to
/// [`crate::prekeys::generate_static_prekeys_with_registration_id`],
/// [`crate::prekeys::generate_prekeys_with_registration_id`] and
/// [`crate::session::Session::initiate_to_device_with_registration_id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegistrationId(u32);

impl RegistrationId {
    /// A new random registration id, from the crate's aborting draw path
    /// (ADR 0013 section 3.6: a generator failure aborts the process).
    #[must_use]
    pub fn generate() -> Self {
        let mut rng = AbortingRng;
        Self(rng.random_range(1..=MAX_REGISTRATION_ID))
    }

    /// A registration id read back from storage.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidRegistrationId`] unless `value` is in
    /// `1..=0x3FFC`, so a stored value has one meaning and an edited record
    /// is refused rather than published.
    pub const fn new(value: u32) -> Result<Self, CryptoError> {
        match value {
            1..=MAX_REGISTRATION_ID => Ok(Self(value)),
            _ => Err(CryptoError::InvalidRegistrationId),
        }
    }

    /// The number, as it appears in a bundle.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_between_1_and_the_maximum_are_accepted() {
        for value in [1, 2, 0x2000, MAX_REGISTRATION_ID] {
            assert_eq!(
                RegistrationId::new(value).map(RegistrationId::get),
                Ok(value)
            );
        }
    }

    #[test]
    fn zero_and_values_past_the_maximum_are_refused() {
        for value in [0, MAX_REGISTRATION_ID + 1, u32::MAX] {
            assert_eq!(
                RegistrationId::new(value),
                Err(CryptoError::InvalidRegistrationId)
            );
        }
    }

    #[test]
    fn generated_ids_are_valid_and_not_all_the_same() {
        let drawn: Vec<RegistrationId> = (0..64).map(|_| RegistrationId::generate()).collect();
        assert!(
            drawn
                .iter()
                .all(|id| RegistrationId::new(id.get()) == Ok(*id))
        );
        // 64 draws from 16380 values: all equal has a probability below 2^-800.
        assert!(drawn.iter().any(|id| *id != drawn[0]));
    }
}
