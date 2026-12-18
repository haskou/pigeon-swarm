// SPDX-License-Identifier: AGPL-3.0-only
//! The account binding of a profile as an error of this crate (spec section
//! 3.13.10, A27): the refusal of the stored binding, as the error the callers
//! match on. The comparison itself is `pigeon_store::account_binding`; it reads
//! the binding and never writes it, and needs no root key.

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    account_binding::check_bound,
    database::Database,
    error::{IdentityError, StoreError},
};

use crate::error::KeyProtectionError;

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

/// The binding refusal as the error the callers match on.
pub(crate) fn account_error(error: StoreError) -> KeyProtectionError {
    match error {
        StoreError::Identity(IdentityError::AccountMismatch) => KeyProtectionError::AccountMismatch,
        other => other.into(),
    }
}
