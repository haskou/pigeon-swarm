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
    account::AccountId,
    device::DeviceId,
    error::CryptoError,
    identity_records::listing_grant::{ListingGrant, PasswordAct},
};
use pigeon_key_protection::confirm::confirm_password;

use super::{Profile, ProfileError};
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
/// was made for and the [`ListingGrant`] of the password it confirmed (the one
/// the signer of own lists needs, ADR 0028 section 2.2 rule 2). It has no
/// `Debug`, `Clone`, `Copy`, `Default` or `Serialize`: a proof that could be
/// copied or rebuilt would serve a second operation.
#[must_use = "an authorization is spent by the operation it is given to"]
pub struct UserAuthorization {
    account_id: AccountId,
    device_id: DeviceId,
    method: AuthorizationMethod,
    grant: ListingGrant<PasswordAct>,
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
    grant: ListingGrant<PasswordAct>,
}

impl SpentAuthorization {
    /// Consumes the witness for a publication of `account_id` by the device
    /// `device_id`: the grant of the confirmed password when it was spent for
    /// exactly that account and device, `None` otherwise.
    pub(crate) fn consume_for(
        self,
        account_id: &AccountId,
        device_id: DeviceId,
    ) -> Option<ListingGrant<PasswordAct>> {
        (self.account_id == *account_id && self.device_id == device_id).then_some(self.grant)
    }

    /// The grant of the confirmed password, for the operation that signs with
    /// it after its own checks (a linking keeps it until its step four).
    pub(crate) fn into_grant(self) -> ListingGrant<PasswordAct> {
        self.grant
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
    fn new(
        account_id: AccountId,
        device_id: DeviceId,
        method: AuthorizationMethod,
        grant: ListingGrant<PasswordAct>,
    ) -> Self {
        Self {
            account_id,
            device_id,
            method,
            grant,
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
                grant: self.grant,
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
            crate::test_support::signing::listing_grant(account),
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
    /// `Protection`, `PasswordEncoding`, `Password`, `Store`, `RecordMissing`,
    /// `LockPoisoned`.
    pub fn authorize(&self, password: &[u8]) -> Result<UserAuthorization, ProfileError> {
        // At the cost the profile was opened at, like every other read of its
        // key files (the profile keeps the cost of its environment).
        let environment = self.confirmation_environment();
        let mut lock = self.lock.lock().map_err(|_| ProfileError::LockPoisoned)?;
        let (account_id, grant) = confirm_password(
            &self.database_path,
            &self.database,
            password,
            &mut **lock,
            &environment.ports(),
        )?;
        Ok(UserAuthorization::new(
            account_id,
            self.device_id,
            AuthorizationMethod::Password,
            grant,
        ))
    }
}

#[cfg(test)]
mod tests;
