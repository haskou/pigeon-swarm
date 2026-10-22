// SPDX-License-Identifier: AGPL-3.0-only
//! The identity of one device: the recovery seed and the device id.
//!
//! The seed stays in its zeroizing box; the identity private key is derived
//! again for each use and dropped right after (ADR 0001 section 2.7 rule 3), so
//! no key outlives the call that needs it. The seed creation flow belongs to
//! `pigeon-crypto` and is not here yet: an account is opened from a seed the
//! caller already holds.

use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::CryptoError, identity::IdentityPrivateKey,
    seed::Seed,
};

use crate::error::CoreError;

/// The device id of the first (and, in the skeleton, only) device of an account.
pub const FIRST_DEVICE_ID: u8 = 1;

/// A device's identity: seed plus device id. No `Debug`, `Clone` or `Serialize`.
pub struct Account {
    seed: Seed,
    device_id: DeviceId,
}

impl Account {
    /// Opens the account of `seed_bytes` (64 characters of `[0-9a-z]`) as its
    /// first device.
    ///
    /// # Errors
    /// [`CoreError::InvalidSeed`] unless the seed is canonical; the error holds
    /// no seed byte.
    pub fn from_seed_bytes(seed_bytes: &[u8]) -> Result<Self, CoreError> {
        let seed = Seed::from_provisioning(seed_bytes).map_err(CoreError::InvalidSeed)?;
        let device_id = DeviceId::new(FIRST_DEVICE_ID)?;
        Ok(Self { seed, device_id })
    }

    /// This device's id.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Derives the identity private key; the caller drops it after use.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] if the derivation fails.
    pub fn identity(&self) -> Result<IdentityPrivateKey, CryptoError> {
        self.seed.identity()
    }

    /// The public id of the account.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] if the derivation fails.
    pub fn account_id(&self) -> Result<AccountId, CryptoError> {
        Ok(AccountId::of(&self.identity()?.public_key()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

    #[test]
    fn the_same_seed_gives_the_same_account() {
        let first = Account::from_seed_bytes(SEED).unwrap();
        let second = Account::from_seed_bytes(SEED).unwrap();
        assert_eq!(first.account_id().unwrap(), second.account_id().unwrap());
        assert_eq!(first.device_id().get(), FIRST_DEVICE_ID);
    }

    #[test]
    fn a_different_seed_gives_a_different_account() {
        let other = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
        let first = Account::from_seed_bytes(SEED).unwrap();
        let second = Account::from_seed_bytes(other).unwrap();
        assert_ne!(first.account_id().unwrap(), second.account_id().unwrap());
    }

    #[test]
    fn a_seed_that_is_not_canonical_is_refused_without_echoing_it() {
        let error = Account::from_seed_bytes(b"SECRETSEED").err().unwrap();
        assert!(matches!(error, CoreError::InvalidSeed(_)));
        assert!(!error.to_string().contains("SECRETSEED"));
    }
}
