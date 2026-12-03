// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: it states why the proof cannot be forged.
//!
//! The password result that linking a device and revoking a device require
//! (spec section 3.2, "Linking" step 2 and "Revoking a device").
//!
//! [`UserAuthorization`] proves that the person at the device has just typed
//! the password of this profile. The only way to get one is
//! [`Profile::authorize`], which derives the key of the key file again
//! (Argon2id, ADR 0002): the root key held since the open is not a proof. Entry
//! points that act for the account take the proof by value, so a call without
//! it does not compile; it serves one operation (no `Clone`, `Copy`, `Default`,
//! public constructor or field) and is bound to the account and device id that
//! made it. This build is password-only (`PasswordRule::Mandatory`); a presence
//! result would be a second way to make the same type, behind ADR 0008 section
//! 2.5 D3.

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::CryptoError, kdf::RamPolicy, password::Password,
};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

use super::{
    Environment, Profile, ProfileError, key_protection::unlock_root_key, stored_seed::open_stored,
};
use crate::error::{CryptoCause, from_lower};

/// How the user proved to be present. Only the password exists in this build;
/// the enum leaves the place of the user presence result (see the module).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthorizationMethod {
    /// The password of the profile was typed and derived again.
    Password,
}

/// The proof that the user has just confirmed with the password (module
/// documentation). It holds no secret, only the account and the device id it
/// was made for. It has no `Debug`, `Clone`, `Copy`, `Default` or `Serialize`:
/// a proof that could be copied or rebuilt would serve a second operation.
#[must_use = "an authorization is spent by the operation it is given to"]
pub struct UserAuthorization {
    account_id: AccountId,
    device_id: DeviceId,
    method: AuthorizationMethod,
}

/// An authorization an operation has spent for one account and device: the
/// witness the publication of a revocation carries, so the shared own-list
/// publication cannot revoke a key without the password having been checked.
/// Only [`UserAuthorization::spend_for`] makes one; no `Debug`, `Clone`, `Copy`
/// or `Default`, so it serves one publication.
#[must_use = "a spent authorization is the witness of one publication"]
pub(crate) struct SpentAuthorization {
    account_id: AccountId,
    device_id: DeviceId,
}

impl SpentAuthorization {
    /// Consumes the witness for a publication of `account_id` by the device
    /// `device_id`: whether it was spent for exactly that account and device.
    pub(crate) fn consume_for(self, account_id: &AccountId, device_id: DeviceId) -> bool {
        self.account_id == *account_id && self.device_id == device_id
    }
}

/// Why an authorization could not serve an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuthorizationError {
    /// The authorization was made by a profile of another account or another
    /// device than the one the operation acts for.
    #[error("the authorization was made for another account or device")]
    ForAnotherDevice,
    /// The account of the operation cannot give its identifier.
    #[error(transparent)]
    Crypto(CryptoCause),
}

from_lower!(AuthorizationError {
    CryptoError => Crypto(CryptoCause),
});

impl UserAuthorization {
    fn new(account_id: AccountId, device_id: DeviceId, method: AuthorizationMethod) -> Self {
        Self {
            account_id,
            device_id,
            method,
        }
    }

    /// How the user confirmed.
    #[must_use]
    pub const fn method(&self) -> AuthorizationMethod {
        self.method
    }

    /// Spends the authorization for an operation of `account`: it must be the
    /// account and device id it was made for. Errors:
    /// [`AuthorizationError::ForAnotherDevice`],
    /// [`AuthorizationError::Crypto`].
    pub(crate) fn spend_for(
        self,
        account: &Account,
    ) -> Result<SpentAuthorization, AuthorizationError> {
        if account.account_id()? == self.account_id && account.device_id() == self.device_id {
            Ok(SpentAuthorization {
                account_id: self.account_id,
                device_id: self.device_id,
            })
        } else {
            Err(AuthorizationError::ForAnotherDevice)
        }
    }

    /// An authorization for `account`, for the unit tests of the operations
    /// that take one: the key derivation of [`Profile::authorize`] costs a
    /// second and 256 MiB, and its own tests cover it. The product has no such
    /// call.
    #[cfg(test)]
    pub(crate) fn for_test(account: &Account) -> Self {
        Self::new(
            account.account_id().expect("the test account has an id"),
            account.device_id(),
            AuthorizationMethod::Password,
        )
    }
}

impl Profile {
    /// Asks for the password again and, when right, gives the
    /// [`UserAuthorization`] that linking and revoking a device require (spec
    /// section 3.2). Blocking (Argon2id): a person who finds the app unlocked
    /// cannot link or revoke without it.
    ///
    /// # Errors
    /// `Protection`, `PasswordEncoding`, `Password`, `Store`, `RecordMissing`.
    pub fn authorize(&self, password: &[u8]) -> Result<UserAuthorization, ProfileError> {
        let typed = std::str::from_utf8(password).map_err(|_| ProfileError::PasswordEncoding)?;
        let password = Password::for_unlock(typed)?;
        // At the cost the profile was opened at, like every other read of its
        // key files (the profile keeps the cost of its environment).
        let environment = Environment::without_raise().with_kdf_cost(self.kdf_cost);
        let files =
            KeyFiles::with_kdf_cost(&self.database_path, &PlatformFiles, environment.kdf_cost())?;
        let (key_file, locator) = files.read_for_unlock()?;
        // By the kind of the key file, as at an open (ADR 0008 section 2.7 rule
        // 4): a T1 profile confirms with the password and the factor. Nothing is
        // cleaned up or removed here.
        let unlocked = unlock_root_key(
            &key_file,
            locator.as_ref(),
            &password,
            RamPolicy::Checked,
            &environment,
        )?;
        // The wrap that the password opened is the one of **this** profile only
        // if its root key opens the seed sealed in this profile's database. A
        // key file copied in from another profile, and a path that now leads to
        // another file, open with their own password and fail here, as a wrong
        // password does (ADR 0002: one error). The raised wrap, if any, is
        // dropped; the root key zeroizes on drop.
        #[expect(
            clippy::disallowed_methods,
            reason = "lifecycle set: the password confirmation takes the root key from the key file each time and checks it opens the seed (ADR 0028 section 2.5.5, holder 2)"
        )]
        let (root_key, _raised) = unlocked.into_parts();
        let seed = open_stored(&self.database, &root_key)?;
        let account = Account::for_device(seed, self.device_id, self.signer.registration_id());
        let account_id = account.account_id()?;
        Ok(UserAuthorization::new(
            account_id,
            self.device_id,
            AuthorizationMethod::Password,
        ))
    }
}
