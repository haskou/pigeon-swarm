// SPDX-License-Identifier: AGPL-3.0-only
//! The identity of one device: the recovery seed, the device id and the
//! device's `registration_id`.
//!
//! The seed stays in its zeroizing box; the identity private key is derived
//! again for each use and dropped right after (ADR 0001 section 2.7 rule 3), so
//! no key outlives the call that needs it. The seed creation flow belongs to
//! `pigeon-crypto` (`creation`); an account is opened from a seed the caller
//! already holds, or from the one that flow just confirmed.
//!
//! The `registration_id` is created once per device and kept with the device
//! state (spec §3.2, `pigeon_store::device_state::DeviceState`). `core` has no
//! storage, so the caller reads it from there and hands it in; every bundle
//! and every session this account starts then carries that one value.

use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::CryptoError, identity::IdentityPrivateKey,
    identity_pq::IdentityPqKey, registration_id::RegistrationId, seed::Seed,
};

use crate::error::CoreError;

/// The device id of the first device of an account. Every later device takes
/// the lowest free id of the account's `DeviceList` instead
/// ([`crate::device_id::lowest_free_device_id`], ADR 0025 A9).
pub const FIRST_DEVICE_ID: u8 = 1;

/// A device's identity: seed, device id and registration id. No `Debug`,
/// `Clone` or `Serialize`.
pub struct Account {
    seed: Seed,
    device_id: DeviceId,
    registration_id: RegistrationId,
}

impl Account {
    /// Opens the account of `seed_bytes` (64 characters of `[0-9a-z]`) as its
    /// first device, with the `registration_id` that device keeps (spec §3.2).
    ///
    /// # Errors
    /// [`CoreError::InvalidSeed`] unless the seed is canonical; the error holds
    /// no seed byte.
    pub fn from_seed_bytes(
        seed_bytes: &[u8],
        registration_id: RegistrationId,
    ) -> Result<Self, CoreError> {
        let seed = Seed::from_provisioning(seed_bytes).map_err(CoreError::InvalidSeed)?;
        Self::from_confirmed_seed(seed, registration_id)
    }

    /// Opens the account of a seed the creation flow just confirmed
    /// (`pigeon_crypto::creation::PendingSeed::confirm`) as its first device.
    /// The seed moves in; it is not copied.
    ///
    /// # Errors
    /// [`CoreError::Crypto`] if the first device id is refused, which it is not.
    pub fn from_confirmed_seed(
        seed: Seed,
        registration_id: RegistrationId,
    ) -> Result<Self, CoreError> {
        let device_id = DeviceId::new(FIRST_DEVICE_ID)?;
        Ok(Self::for_device(seed, device_id, registration_id))
    }

    /// Opens the account of `seed` as the device `device_id`, which is not
    /// necessarily the first: a device that recovers the account from the seed
    /// or is linked to it takes the lowest free id of the verified
    /// `DeviceList` ([`crate::device_id::lowest_free_device_id`]). The seed
    /// moves in; it is not copied.
    #[must_use]
    pub const fn for_device(
        seed: Seed,
        device_id: DeviceId,
        registration_id: RegistrationId,
    ) -> Self {
        Self {
            seed,
            device_id,
            registration_id,
        }
    }

    /// This device's id.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// This device's registration id: the same value in every bundle and
    /// session of the device (spec §3.2).
    #[must_use]
    pub const fn registration_id(&self) -> RegistrationId {
        self.registration_id
    }

    /// The seed of the account, borrowed: the account keeps the one owner of
    /// the secret, and the return type cannot be copied out of it (`Seed` has
    /// no `Clone`, `Debug`, `Display` or `Serialize`).
    ///
    /// This is for the one exit of the seed, the provisioning of a new device
    /// (ADR 0025 section 2.8.2, ADR 0001 section 2.5 exit A1): the writer of
    /// `pigeon_sdk::linking` reads it through `Seed::provision_into` straight
    /// into the secret plaintext. Everything else uses [`Self::identity`],
    /// [`Self::identity_pq`] and [`Self::account_id`].
    #[must_use]
    pub const fn seed(&self) -> &Seed {
        &self.seed
    }

    /// Derives the identity private key; the caller drops it after use.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] if the derivation fails.
    pub fn identity(&self) -> Result<IdentityPrivateKey, CryptoError> {
        self.seed.identity()
    }

    /// Derives the post-quantum identity key, which co-signs every identity
    /// record (ADR 0012 section 2.8); the caller drops it after use.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] if the derivation fails.
    pub fn identity_pq(&self) -> Result<IdentityPqKey, CryptoError> {
        self.seed.identity_pq()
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

    fn registration_id() -> RegistrationId {
        RegistrationId::generate()
    }

    const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

    #[test]
    fn the_same_seed_gives_the_same_account() {
        let first = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        let second = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        assert_eq!(first.account_id().unwrap(), second.account_id().unwrap());
        assert_eq!(first.device_id().get(), FIRST_DEVICE_ID);
    }

    #[test]
    fn a_device_other_than_the_first_carries_its_own_id() {
        let seed = Seed::from_provisioning(SEED).unwrap();
        let second = DeviceId::new(2).unwrap();
        let account = Account::for_device(seed, second, registration_id());
        assert_eq!(account.device_id(), second);
        let first = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        assert_eq!(account.account_id().unwrap(), first.account_id().unwrap());
    }

    #[test]
    fn the_account_keeps_the_registration_id_it_was_opened_with() {
        let id = registration_id();
        let account = Account::from_seed_bytes(SEED, id).unwrap();
        assert_eq!(account.registration_id(), id);
    }

    /// The accessor returns the account's own field, not a rebuilt value.
    #[test]
    fn the_seed_accessor_borrows_the_seed_the_account_holds() {
        let account = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        assert!(std::ptr::eq(account.seed(), &raw const account.seed));
    }

    /// The signature ties the returned seed to the borrow of the account: an
    /// owned `Seed`, or one with a longer life, would not coerce to this type.
    const _: for<'a> fn(&'a Account) -> &'a Seed = Account::seed;

    #[test]
    fn the_borrowed_seed_is_the_seed_of_the_account() {
        let account = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        let from_seed = account.seed().identity().unwrap().public_key().unwrap();
        let from_account = account.identity().unwrap().public_key().unwrap();
        assert_eq!(from_seed, from_account);
        let other = Account::from_seed_bytes(
            b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
            registration_id(),
        )
        .unwrap();
        let from_other = other.seed().identity().unwrap().public_key().unwrap();
        assert_ne!(from_seed, from_other);
    }

    /// Probe by method resolution: the inherent constant exists only for a
    /// type that implements the trait, so a type without it reads `false`.
    macro_rules! implements {
        ($type:ty, $bound:path) => {{
            struct Probe<T>(std::marker::PhantomData<T>);
            #[allow(
                dead_code,
                reason = "used only where the type does not implement the trait"
            )]
            trait Otherwise {
                const YES: bool = false;
            }
            impl<T> Otherwise for Probe<T> {}
            #[allow(
                dead_code,
                reason = "read only where the type implements the trait; the other expansions use the fallback"
            )]
            impl<T: $bound> Probe<T> {
                const YES: bool = true;
            }
            <Probe<$type>>::YES
        }};
    }

    #[test]
    fn the_seed_and_the_account_cannot_be_copied_or_printed() {
        assert!(!implements!(Seed, Clone));
        assert!(!implements!(Seed, std::fmt::Debug));
        assert!(!implements!(Seed, std::fmt::Display));
        assert!(!implements!(Account, Clone));
        assert!(!implements!(Account, std::fmt::Debug));
        assert!(!implements!(Account, std::fmt::Display));
    }

    #[test]
    fn the_probe_sees_a_type_that_does_implement_the_trait() {
        assert!(implements!(String, Clone));
        assert!(implements!(String, std::fmt::Debug));
    }

    #[test]
    fn a_different_seed_gives_a_different_account() {
        let other = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
        let first = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        let second = Account::from_seed_bytes(other, registration_id()).unwrap();
        assert_ne!(first.account_id().unwrap(), second.account_id().unwrap());
    }

    #[test]
    fn a_seed_that_is_not_canonical_is_refused_without_echoing_it() {
        let error = Account::from_seed_bytes(b"SECRETSEED", registration_id())
            .err()
            .unwrap();
        assert!(matches!(error, CoreError::InvalidSeed(_)));
        assert!(!error.to_string().contains("SECRETSEED"));
    }
}
