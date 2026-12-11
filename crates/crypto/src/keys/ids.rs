// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey ids, the prekey creation time and the device id as the crate
//! holds them, and their conversion to libsignal's types, which only the
//! adapter calls. Public data: every value here is in a published bundle or a
//! prekey record, never a key byte.

use libsignal_protocol::{KyberPreKeyId, PreKeyId, SignedPreKeyId, Timestamp};
use pigeon_crypto_base::device::DeviceId;

use crate::error::CryptoError;

/// The id of a one-time prekey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OneTimePrekeyId(u32);

/// The id of a signed prekey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SignedPrekeyId(u32);

/// The id of a Kyber prekey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KyberPrekeyId(u32);

impl From<u32> for OneTimePrekeyId {
    fn from(id: u32) -> Self {
        Self(id)
    }
}

impl From<OneTimePrekeyId> for u32 {
    fn from(id: OneTimePrekeyId) -> Self {
        id.0
    }
}

impl From<u32> for SignedPrekeyId {
    fn from(id: u32) -> Self {
        Self(id)
    }
}

impl From<SignedPrekeyId> for u32 {
    fn from(id: SignedPrekeyId) -> Self {
        id.0
    }
}

impl From<u32> for KyberPrekeyId {
    fn from(id: u32) -> Self {
        Self(id)
    }
}

impl From<KyberPrekeyId> for u32 {
    fn from(id: KyberPrekeyId) -> Self {
        id.0
    }
}

impl OneTimePrekeyId {
    /// The same id as libsignal's type.
    pub(super) fn to_libsignal(self) -> PreKeyId {
        PreKeyId::from(self.0)
    }
}

impl SignedPrekeyId {
    /// The same id as libsignal's type.
    pub(super) fn to_libsignal(self) -> SignedPreKeyId {
        SignedPreKeyId::from(self.0)
    }
}

impl KyberPrekeyId {
    /// The same id as libsignal's type.
    pub(super) fn to_libsignal(self) -> KyberPreKeyId {
        KyberPreKeyId::from(self.0)
    }
}

/// The creation time of a signed or Kyber prekey, in milliseconds since the
/// Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PrekeyTimestamp(u64);

impl PrekeyTimestamp {
    /// The time `millis` milliseconds after the epoch.
    pub(crate) const fn from_epoch_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// The milliseconds since the epoch.
    pub(crate) const fn epoch_millis(self) -> u64 {
        self.0
    }

    /// The same time as libsignal's type.
    pub(super) fn to_libsignal(self) -> Timestamp {
        Timestamp::from_epoch_millis(self.0)
    }
}

/// `device` as libsignal's device id.
///
/// # Errors
///
/// [`CryptoError::InvalidDeviceId`] if libsignal refuses the number, which a
/// [`DeviceId`] in `1..=127` never is.
pub(super) fn libsignal_device_id(
    device: DeviceId,
) -> Result<libsignal_protocol::DeviceId, CryptoError> {
    libsignal_protocol::DeviceId::new(device.get()).map_err(|_| CryptoError::InvalidDeviceId)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_valid_device_id_converts_to_libsignal_with_its_number() {
        for id in 1..=127 {
            let device = DeviceId::new(id).expect("valid");
            let converted = libsignal_device_id(device).expect("converts");
            assert_eq!(u32::from(converted), u32::from(id));
        }
    }

    #[test]
    fn each_id_converts_to_libsignal_with_its_number() {
        assert_eq!(u32::from(OneTimePrekeyId::from(7).to_libsignal()), 7);
        assert_eq!(u32::from(SignedPrekeyId::from(8).to_libsignal()), 8);
        assert_eq!(u32::from(KyberPrekeyId::from(9).to_libsignal()), 9);
        assert_eq!(
            PrekeyTimestamp::from_epoch_millis(1_700_000_000_123)
                .to_libsignal()
                .epoch_millis(),
            1_700_000_000_123
        );
    }

    #[test]
    fn an_id_reads_back_the_number_it_was_made_from() {
        assert_eq!(u32::from(OneTimePrekeyId::from(0x00FF_FFFF)), 0x00FF_FFFF);
        assert_eq!(u32::from(SignedPrekeyId::from(1)), 1);
        assert_eq!(u32::from(KyberPrekeyId::from(2)), 2);
        assert_eq!(PrekeyTimestamp::from_epoch_millis(3).epoch_millis(), 3);
    }
}
