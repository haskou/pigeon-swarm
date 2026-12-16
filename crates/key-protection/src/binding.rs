// SPDX-License-Identifier: AGPL-3.0-only
//! The account binding of a profile (spec section 3.13.10, A27): the one
//! comparison of an account with the binding the profile was created with. It
//! reads the binding and never writes it (every profile is bound at creation),
//! and needs no root key.

use pigeon_core::account::seed_account_keys;
use pigeon_crypto::{account::AccountId, error::CryptoError, seed::Seed};
use pigeon_store::{
    account_binding,
    database::Database,
    error::{IdentityError, StoreError},
};

use crate::error::KeyProtectionError;

/// Checks that `account_id` is the stored binding of the profile in `database`,
/// without writing one: every reader of the profile's own records checks the
/// caller's account this way.
///
/// # Errors
/// [`IdentityError::AccountMismatch`] for another account;
/// [`IdentityError::AccountRecordMalformed`] for a profile without a binding.
pub fn check_bound(database: &Database, account_id: &AccountId) -> Result<(), StoreError> {
    let bound = account_binding::stored_account(database)?
        .ok_or(StoreError::Identity(IdentityError::AccountRecordMalformed))?;
    if &bound == account_id.as_bytes() {
        Ok(())
    } else {
        Err(StoreError::Identity(IdentityError::AccountMismatch))
    }
}

/// [`check_bound`] with the refusal as the error the callers match on:
/// `AccountMismatch` for another account, `Store` for a missing binding.
///
/// # Errors
/// [`KeyProtectionError::AccountMismatch`], [`KeyProtectionError::Store`].
pub fn check_account(
    database: &Database,
    account_id: &AccountId,
) -> Result<(), KeyProtectionError> {
    check_bound(database, account_id).map_err(account_error)
}

/// Checks that `seed` names the account the profile in `database` is bound to.
///
/// # Errors
/// As [`check_bound`].
pub fn check_bound_to(database: &Database, seed: &Seed) -> Result<(), StoreError> {
    check_bound(database, &account_of(seed)?)
}

/// The account id of `seed` (ADR 0001 section 2.9): the one of both its keys,
/// from `seed_account_keys`. A failed derivation is `CryptoError::Internal`,
/// the error a seed key derivation has; the signer never refuses one seed's pair.
pub(crate) fn account_of(seed: &Seed) -> Result<AccountId, StoreError> {
    let keys = seed_account_keys(seed).map_err(|_| CryptoError::Internal)?;
    Ok(*keys.account_id())
}

/// The binding refusal as the error the callers match on.
pub(crate) fn account_error(error: StoreError) -> KeyProtectionError {
    match error {
        StoreError::Identity(IdentityError::AccountMismatch) => KeyProtectionError::AccountMismatch,
        other => other.into(),
    }
}
