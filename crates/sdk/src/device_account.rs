// SPDX-License-Identifier: AGPL-3.0-only
//! The handle a front end holds for the account of its device.
//!
//! The `pigeon_core` account holds the seed, so whoever holds one can derive the identity keys that
//! sign the own `DeviceList` and a revocation. Spec section 3.2 ("Revoking a device") puts the gate
//! for that in the SDK operation, and no front end may skip it, so the SDK never hands the core
//! account to a dependent. A dependent gets a [`DeviceAccount`], which says which account and
//! device it is, can be given back to the SDK operations that need the keys, and gives nothing else
//! out. The seed has one exit, the display of a new account (ADR 0001 section 2.7.2 item 3), and
//! it is not here.
//!
//! The handle has no `Debug`, `Clone`, `Display` or `Serialize` and no conversion to or from the
//! core account: the ways to the core account, the seed and the identity key are the `pub(crate)`
//! accessors `account`, `seed` and `identity`, which lend and never hand the account over by value,
//! so only code in this crate can reach the keys. The seed inside wipes on drop.

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, device::DeviceId as CryptoDeviceId, error::CryptoError,
    identity::IdentityPrivateKey, seed::Seed,
};

use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    error::SdkError,
    identifiers::{DeviceId, RegistrationId},
};

/// The account of this device as a front end may hold it: which account, which
/// device, and nothing that can sign.
///
/// Made by [`crate::Profile::device_account`] for a device with a profile, and
/// by [`DeviceAccount::from_seed_bytes`] for the first device of an account
/// over a vault that is not a profile. Pass it to [`crate::Messenger::new`] and
/// to the linking and send operations that take one.
pub struct DeviceAccount {
    account: Account,
}

impl DeviceAccount {
    /// The handle of `account`. Only the SDK makes one from a core account.
    pub(crate) const fn of(account: Account) -> Self {
        Self { account }
    }

    /// The core account, for the SDK operations that sign or derive with it.
    pub(crate) const fn account(&self) -> &Account {
        &self.account
    }

    /// The seed, borrowed, for the writer of the provisioning of a new device
    /// (spec section 3.2; ADR 0025 section 2.8.2), which is the one reader.
    pub(crate) const fn seed(&self) -> &Seed {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one reader of the seed of a core account in the sdk, lent to the provisioning writer only"
        )]
        let seed = self.account.seed();
        seed
    }

    /// The identity private key, derived for one use by the provisioning
    /// writer; the caller drops it after use.
    pub(crate) fn identity(&self) -> Result<IdentityPrivateKey, CryptoError> {
        self.account.identity()
    }

    /// Opens the first device of the account of `seed_bytes` (64 characters of
    /// `[0-9a-z]`) with the `registration_id` that device keeps (spec section
    /// 3.2): for a messenger over a vault that is not a profile. A device
    /// that has a profile uses [`crate::Profile::device_account`], which also
    /// carries the device id of the profile.
    ///
    /// # Errors
    /// [`SdkError::Core`] with `InvalidSeed` unless the seed is canonical; the
    /// error holds no seed byte.
    pub fn from_seed_bytes(
        seed_bytes: &[u8],
        registration_id: RegistrationId,
    ) -> Result<Self, SdkError> {
        Ok(Self::of(Account::from_seed_bytes(
            seed_bytes,
            registration_id.to_crypto(),
        )?))
    }

    /// The public id of the account.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] if the derivation fails.
    pub(crate) fn account_id_crypto(&self) -> Result<AccountId, SdkError> {
        Ok(self.account.account_id()?)
    }

    /// The public id of the account.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] if the derivation fails.
    pub fn account_id(&self) -> Result<SdkAccountId, SdkError> {
        self.account_id_crypto().map(SdkAccountId::from_crypto)
    }

    /// This device's id in the account (spec section 3.2).
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        DeviceId::from_crypto(self.account.device_id())
    }

    /// This device's id as the lower crates hold it.
    pub(crate) const fn crypto_device_id(&self) -> CryptoDeviceId {
        self.account.device_id()
    }

    /// This device's registration id: the same value in every bundle and
    /// session of the device (spec section 3.2).
    #[must_use]
    pub const fn registration_id(&self) -> RegistrationId {
        RegistrationId::from_crypto(self.account.registration_id())
    }
}

#[cfg(test)]
mod tests;
