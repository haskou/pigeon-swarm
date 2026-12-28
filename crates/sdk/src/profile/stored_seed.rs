// SPDX-License-Identifier: AGPL-3.0-only
//! The seed a profile keeps (spec section 3.13.10, A27): sealed under the root
//! key inside `SQLCipher` (spec section 3.4 invariant 2), so a profile reopens
//! with the password alone. The sealing, the opening and the checks of the stored
//! seed are operations of the root key handle (`pigeon_key_protection`); this
//! module keeps the choice of where an open takes the seed from and the account
//! checks that need no key. The profile never holds the opened seed:
//! `Vault::stored_account` opens it into a new account for each use.

use pigeon_core::account::Account;
use pigeon_crypto::{account::AccountId, seed::Seed};
use pigeon_key_protection::binding::check_account;

use super::{Profile, ProfileError};
use crate::{device_account::DeviceAccount, error::SdkError};

/// Where an open takes the seed from.
#[derive(Clone, Copy)]
pub(crate) enum SeedSource<'a> {
    /// The caller holds the seed (open or create, recovery). It
    /// must name the account the profile is bound to.
    Caller(&'a Seed),
    /// The profile's own sealed seed: the password-only open.
    Stored,
}

impl<'a> SeedSource<'a> {
    /// The caller's seed, if this open was given one.
    pub(super) const fn caller(self) -> Option<&'a Seed> {
        match self {
            Self::Caller(seed) => Some(seed),
            Self::Stored => None,
        }
    }
}

impl Profile {
    /// Checks that `account_id` is the account this profile is bound to; reads
    /// the binding, never writes it (every profile is bound at creation).
    /// Errors: [`ProfileError::AccountMismatch`], [`ProfileError::Store`] for a
    /// missing binding.
    pub(crate) fn check_account(&self, account_id: &AccountId) -> Result<(), ProfileError> {
        Ok(check_account(&self.database, account_id)?)
    }

    /// The account of this device from the kept seed, no seed from the caller;
    /// the device id and registration id are the profile's. Errors as
    /// [`Profile::open_existing_in`] for the sealed seed.
    pub(crate) fn stored_account(&self) -> Result<Account, ProfileError> {
        self.vault.stored_account(
            &self.database,
            self.device_id,
            self.signer.registration_id(),
        )
    }

    /// The handle of the account of this device, for a front end: it can be
    /// given to the operations that sign but gives no key, seed or core account
    /// out (spec section 3.2, "Revoking a device").
    ///
    /// # Errors
    /// As [`Profile::open_existing_in`] for the sealed seed.
    pub fn device_account(&self) -> Result<DeviceAccount, ProfileError> {
        self.stored_account().map(DeviceAccount::of)
    }

    /// As [`Profile::device_account`], for work that needs the account and says nothing of why it
    /// cannot be opened.
    ///
    /// # Errors
    /// [`SdkError::SeedUnreadable`] for any failure.
    pub(crate) fn unsealed_account(&self) -> Result<DeviceAccount, SdkError> {
        self.device_account().map_err(|_| SdkError::SeedUnreadable)
    }
}
