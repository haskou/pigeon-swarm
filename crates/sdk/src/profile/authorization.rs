// SPDX-License-Identifier: AGPL-3.0-only
//! The password-or-presence result that linking a device and revoking a device
//! require (spec section 3.2, "Linking" step 2 and "Revoking a device"; user
//! decisions 2026-10-23, card PS-226; card PS-401).
//!
//! [`UserAuthorization`] is the proof that the person at the device has just
//! typed the password of this profile. The only way to get one is
//! [`Profile::authorize`], which derives the key of the profile's key file again
//! (Argon2id, ADR 0002) from the typed password: the root key that the profile
//! holds in memory since it opened is not a proof, because it stays in memory
//! for as long as the profile is open. The entry points that act on the
//! account's behalf take the proof **by value** (`ExistingDevice::send`,
//! [`crate::DeviceIdentity::publish_device_revocation`],
//! [`Profile::publish_device_revocation`] and
//! [`Profile::publish_own_key_revocation`]), so a call without it does not
//! compile, and a proof serves one operation: it is not `Clone`, `Copy` or
//! `Default`, and it has no public constructor or field.
//!
//! The proof is bound to the account and the device id of the profile that made
//! it. An operation on another account or another device refuses it
//! ([`AuthorizationError::ForAnotherDevice`]), so a proof cannot be carried from
//! one profile to another.
//!
//! This build is password-only (`PasswordRule::Mandatory`): the no-password
//! modes of ADR 0008 stay crate-private in `pigeon-crypto` until the factor
//! adapters exist (PS-210). When they do, the user presence result is a second
//! way to make the same type, behind the same rule of ADR 0008 section 2.5 D3
//! (presence replaces the password only where the key enforces it); no entry
//! point changes.

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::CryptoError, kdf::RamPolicy, password::Password,
};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

use super::{
    Environment, Profile, ProfileError, key_protection::unlock_root_key, stored_seed::open_stored,
};

/// How the user proved to be present. Only the password exists in this build;
/// the enum leaves the place of the user presence result (see the module).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthorizationMethod {
    /// The password of the profile was typed and derived again.
    Password,
}

/// The proof that the user has just confirmed with the password. See the
/// module documentation for what takes it and why it cannot be forged.
///
/// It holds no secret, only the account and the device id it was made for. It
/// has no `Debug`, `Clone`, `Copy`, `Default` or `Serialize` on purpose: a
/// proof that could be copied or rebuilt would serve a second operation.
#[must_use = "an authorization is spent by the operation it is given to"]
pub struct UserAuthorization {
    account_id: AccountId,
    device_id: DeviceId,
    method: AuthorizationMethod,
}

/// An authorization that an operation has spent for one account and device:
/// the witness the publication of a revocation carries
/// (`own_list::OwnListOperation`), so the one shared publication of the own
/// `DeviceList` cannot be asked to revoke a key without the password having
/// been checked (card PS-816, H3). Only [`UserAuthorization::spend_for`] makes
/// one (private constructor); it has no `Debug`, `Clone`, `Copy` or `Default`,
/// so it serves one publication.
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
pub enum AuthorizationError {
    /// The authorization was made by a profile of another account or another
    /// device than the one the operation acts for.
    #[error("the authorization was made for another account or device")]
    ForAnotherDevice,
    /// The account of the operation cannot give its identifier.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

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
    /// account and the device id the authorization was made for.
    ///
    /// # Errors
    /// [`AuthorizationError::ForAnotherDevice`] for another account or device id;
    /// [`AuthorizationError::Crypto`] when the account id cannot be derived.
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
    /// Asks the user for the password again and, when it is right, gives the
    /// [`UserAuthorization`] that linking a device and revoking a device
    /// require (spec section 3.2).
    ///
    /// The password opens the wrap in the profile's key file again (Argon2id,
    /// about a second and 256 MiB; on a T1 profile with the factor of the OS
    /// credential store too), so a person who finds the app unlocked
    /// cannot link or revoke without it. The wrap is not rewritten and its
    /// parameters are not raised here: that belongs to the unlock at open.
    /// Call it on a blocking thread, like [`Profile::open_existing_in`].
    ///
    /// # Errors
    /// [`ProfileError::Protection`] with `WrongPasswordOrFactor` for a wrong
    /// password, and the same error for a key file that is not this profile's
    /// (its root key does not open the seed sealed in the database);
    /// [`ProfileError::PasswordEncoding`] and [`ProfileError::Password`] for a
    /// password that cannot be used; [`ProfileError::Store`] when the key file
    /// cannot be read; [`ProfileError::SeedNotStored`] for a profile that keeps
    /// no sealed seed.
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
        // cleaned up or removed here (holder SL-HOLD-PS959-r3 P1).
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
        let (root_key, _raised) = unlocked.into_parts();
        let seed = open_stored(&self.database, &root_key)?;
        let account = Account::for_device(seed, self.device_id, self.device.registration_id());
        let account_id = account.account_id()?;
        Ok(UserAuthorization::new(
            account_id,
            self.device_id,
            AuthorizationMethod::Password,
        ))
    }
}
