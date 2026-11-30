// SPDX-License-Identifier: AGPL-3.0-only
//! The identity of one device: the recovery seed, the device id and the device's `registration_id`.
//!
//! The seed stays in its zeroizing box; the identity private key is derived again for each use and
//! dropped right after (ADR 0001 section 2.7 rule 3), so no key outlives the call that needs it.
//! The seed creation flow belongs to `pigeon-crypto` (`creation`). The public keys (`AccountKeys`:
//! the identity key, the ML-DSA-87 key, its `pq_key_hash` and the `AccountId` of both) come from
//! one place, [`seed_account_keys`], which runs `RecordSigner::new` over the seed pair, so the
//! classical key is never paired with a PQ key from another source (ADR 0012 section 10.6). An
//! [`Account`] derives them once, on first use, and keeps them: they are public, and the ML-DSA-87
//! key expansion is the expensive step. The `registration_id` is created once per device and kept
//! with the device state (spec §3.2, `pigeon_store::device_state::DeviceState`); `core` has no
//! storage, so the caller hands it in. Notes: ADR 0001 section 2.7.3, `account.rs`.

use std::{borrow::Cow, sync::OnceLock};

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    error::CryptoError,
    identity::IdentityPrivateKey,
    identity_pq::IdentityPqKey,
    identity_records::{AccountKeys, RecordSigner},
    registration_id::RegistrationId,
    seed::Seed,
};

use crate::error::CoreError;

/// The device id of the first device of an account. Every later device takes
/// the lowest free id of the account's `DeviceList` instead
/// ([`crate::device_id::lowest_free_device_id`], ADR 0025 A9).
pub const FIRST_DEVICE_ID: u8 = 1;

/// The public keys of the account of `seed`: `RecordSigner::new` over the
/// seed's identity key and ML-DSA-87 key, which checks that the two are one
/// pair. The one source of the own `AccountKeys` outside `pigeon-crypto`; the
/// private keys are derived here and dropped (wiped) before it returns.
///
/// # Errors
/// [`CoreError::Crypto`] if a key cannot be derived; [`CoreError::Record`]
/// if the signer refuses the pair, which it does not for keys of one seed.
pub fn seed_account_keys(seed: &Seed) -> Result<AccountKeys, CoreError> {
    let identity = seed.identity()?;
    let identity_pq = seed.identity_pq()?;
    Ok(RecordSigner::new(&identity, &identity_pq)?.keys().clone())
}

/// A device's identity: seed, device id and registration id, and the public
/// keys of the account once they were derived. No `Debug`, `Clone` or
/// `Serialize`.
pub struct Account {
    seed: Seed,
    device_id: DeviceId,
    registration_id: RegistrationId,
    /// [`seed_account_keys`] of `seed`, derived on first use. Public keys only.
    keys: OnceLock<AccountKeys>,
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
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.5): the one parse of a seed in pigeon-core, over the bytes the caller of `from_seed_bytes` passes"
        )]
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
            keys: OnceLock::new(),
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
    /// [`Self::identity_pq`], [`Self::keys`] and [`Self::account_id`].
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

    /// The public keys of the account ([`seed_account_keys`] of its seed),
    /// derived on the first call and kept for every later one.
    ///
    /// # Errors
    /// The error of [`seed_account_keys`]; a failed derivation keeps nothing,
    /// so the next call derives again.
    pub fn keys(&self) -> Result<&AccountKeys, CoreError> {
        if let Some(keys) = self.keys.get() {
            return Ok(keys);
        }
        let derived = seed_account_keys(&self.seed)?;
        // Another thread may have stored the same keys first: both derived
        // them from the one seed, so either value is the account's.
        Ok(self.keys.get_or_init(|| derived))
    }

    /// The pieces of this device that sign its bundle and its prekey batches,
    /// with `device_key` as the signing key.
    ///
    /// # Errors
    /// The error of [`Self::keys`].
    pub fn signing_device<'a>(
        &'a self,
        device_key: &'a DeviceAuthKey,
    ) -> Result<SigningDevice<'a>, CoreError> {
        Ok(SigningDevice {
            seed: &self.seed,
            keys: Cow::Borrowed(self.keys()?),
            device_key,
            device_id: self.device_id,
            registration_id: self.registration_id,
        })
    }

    /// The pieces of this device that sign its prekey batches, with
    /// `device_key` as the signing key.
    ///
    /// # Errors
    /// The error of [`Self::keys`].
    pub fn batch_signer<'a>(
        &'a self,
        device_key: &'a DeviceAuthKey,
    ) -> Result<BatchSigner<'a>, CoreError> {
        Ok(BatchSigner::new(
            self.keys()?.account_id(),
            device_key,
            self.device_id,
        ))
    }

    /// The public id of the account: the `AccountId` of its two identity keys
    /// (spec section 3.13.7), from [`Self::keys`].
    ///
    /// # Errors
    /// [`CryptoError::Internal`] if the derivation fails.
    pub fn account_id(&self) -> Result<AccountId, CryptoError> {
        let keys = self.keys().map_err(|_| CryptoError::Internal)?;
        Ok(*keys.account_id())
    }
}

/// The pieces of one device that its signed bundle is built from: the seed
/// (borrowed, it stays with its owner), the own public keys of that seed and
/// the device key that signs. The keys always come from the seed
/// ([`seed_account_keys`]), never from a served document. An [`Account`] lends
/// them with [`Account::signing_device`]; a caller that holds the seed by
/// reference (a device being linked) uses [`SigningDevice::new`]. No `Debug`,
/// `Display`, `Clone` or `Serialize`: it points at the seed.
pub struct SigningDevice<'a> {
    pub(crate) seed: &'a Seed,
    pub(crate) keys: Cow<'a, AccountKeys>,
    pub(crate) device_key: &'a DeviceAuthKey,
    pub(crate) device_id: DeviceId,
    pub(crate) registration_id: RegistrationId,
}

impl<'a> SigningDevice<'a> {
    /// The pieces of the device `device_id` of the account of `seed`; the
    /// public keys are derived from `seed`.
    ///
    /// # Errors
    /// The error of [`seed_account_keys`].
    pub fn new(
        seed: &'a Seed,
        device_key: &'a DeviceAuthKey,
        device_id: DeviceId,
        registration_id: RegistrationId,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            seed,
            keys: Cow::Owned(seed_account_keys(seed)?),
            device_key,
            device_id,
            registration_id,
        })
    }
}

/// The pieces of one device that sign a batch of one-time prekeys, borrowed:
/// the account the batch belongs to, the device key that signs and the device
/// id. It holds no seed, so a profile that keeps none builds it from its own
/// fields ([`BatchSigner::new`]); an [`Account`] lends it with
/// [`Account::batch_signer`].
pub struct BatchSigner<'a> {
    pub(crate) account_id: &'a AccountId,
    pub(crate) device_key: &'a DeviceAuthKey,
    pub(crate) device_id: DeviceId,
}

impl<'a> BatchSigner<'a> {
    /// The signer of the batches of the device `device_id` of `account_id`.
    #[must_use]
    pub const fn new(
        account_id: &'a AccountId,
        device_key: &'a DeviceAuthKey,
        device_id: DeviceId,
    ) -> Self {
        Self {
            account_id,
            device_key,
            device_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::log_forms::{Watched, assert_no_leaks, every_print_of};

    use super::*;

    fn registration_id() -> RegistrationId {
        RegistrationId::generate()
    }

    const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

    /// A type has no `Debug`: with it, the call has two implementations to
    /// choose from and does not compile.
    trait NotDebug<Marker> {
        fn proven() {}
    }
    impl<T: ?Sized> NotDebug<()> for T {}
    impl<T: ?Sized + core::fmt::Debug> NotDebug<u8> for T {}

    /// The same for `Display`.
    trait NotDisplay<Marker> {
        fn proven() {}
    }
    impl<T: ?Sized> NotDisplay<()> for T {}
    impl<T: ?Sized + core::fmt::Display> NotDisplay<u8> for T {}

    #[test]
    fn the_pieces_that_borrow_the_seed_and_the_device_key_cannot_be_formatted() {
        <SigningDevice<'_> as NotDebug<_>>::proven();
        <SigningDevice<'_> as NotDisplay<_>>::proven();
        <BatchSigner<'_> as NotDebug<_>>::proven();
        <BatchSigner<'_> as NotDisplay<_>>::proven();
    }

    #[test]
    fn a_signing_device_over_a_borrowed_seed_has_the_keys_of_that_seed() {
        let account = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();

        let lent = account.signing_device(&device_key).unwrap();
        let derived = SigningDevice::new(
            crate::test_seed::borrowed_seed(&account),
            &device_key,
            account.device_id(),
            account.registration_id(),
        )
        .unwrap();

        assert_eq!(derived.keys.account_id(), lent.keys.account_id());
        assert_eq!(*derived.keys, *lent.keys);
    }

    #[test]
    fn the_same_seed_gives_the_same_account() {
        let first = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        let second = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        assert_eq!(first.account_id().unwrap(), second.account_id().unwrap());
        assert_eq!(first.device_id().get(), FIRST_DEVICE_ID);
    }

    #[test]
    fn a_device_other_than_the_first_carries_its_own_id() {
        let seed = crate::test_seed::from_provisioning(SEED).unwrap();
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
        assert!(std::ptr::eq(
            crate::test_seed::borrowed_seed(&account),
            &raw const account.seed
        ));
    }

    /// The signature ties the returned seed to the borrow of the account: an
    /// owned `Seed`, or one with a longer life, would not coerce to the type
    /// `seed_accessor` returns, and the function value reads the account's own field.
    #[test]
    fn the_seed_accessor_as_a_value_lends_the_seed_the_account_holds() {
        let account = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        let accessor: for<'a> fn(&'a Account) -> &'a Seed = crate::test_seed::seed_accessor();
        assert!(std::ptr::eq(accessor(&account), &raw const account.seed));
    }

    #[test]
    fn the_borrowed_seed_is_the_seed_of_the_account() {
        let account = Account::from_seed_bytes(SEED, registration_id()).unwrap();
        let from_seed = crate::test_seed::borrowed_seed(&account)
            .identity()
            .unwrap()
            .public_key()
            .unwrap();
        let from_account = account.identity().unwrap().public_key().unwrap();
        assert_eq!(from_seed, from_account);
        let other = Account::from_seed_bytes(
            b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
            registration_id(),
        )
        .unwrap();
        let from_other = crate::test_seed::borrowed_seed(&other)
            .identity()
            .unwrap()
            .public_key()
            .unwrap();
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

    /// The keys are the product signer's over the seed pair (`mothers` builds
    /// them the same way, `RecordSigner::new`), and the second call reads the
    /// cache: the 2 623-byte `pq_key_hash` input and the 86-byte `AccountId`
    /// input are hashed once over two calls (spec section 3.13.7).
    #[test]
    fn the_account_keys_are_the_keys_of_the_seed_pair_and_are_derived_once() {
        use pigeon_crypto::{mothers, work_count};

        let expected = mothers::account_keys_a().unwrap();
        let account =
            Account::from_seed_bytes(mothers::provisioning_a(), registration_id()).unwrap();
        work_count::reset();
        let keys = account.keys().unwrap().clone();
        let account_id = account.account_id().unwrap();
        let hashed = work_count::take().hashed_bytes;
        assert_eq!(keys, expected);
        assert_eq!(&account_id, expected.account_id());
        assert_eq!(hashed, 2_623 + 86);
        assert!(std::ptr::eq(
            account.keys().unwrap(),
            account.keys().unwrap()
        ));
        assert_eq!(work_count::take().hashed_bytes, 0);
    }

    /// The helper is the same derivation for any seed: B's keys are B's, not
    /// A's.
    #[test]
    fn the_seed_helper_gives_the_keys_of_its_own_seed() {
        use pigeon_crypto::mothers;

        let keys_b = seed_account_keys(&mothers::seed_b().unwrap()).unwrap();
        assert_eq!(keys_b, mothers::account_keys_b().unwrap());
        assert_ne!(keys_b, mothers::account_keys_a().unwrap());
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
        assert_no_leaks(
            &every_print_of(&error),
            &[Watched::bytes("the refused seed input", b"SECRETSEED")],
        );
    }
}
