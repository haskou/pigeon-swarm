// SPDX-License-Identifier: AGPL-3.0-only
//! How a set-up of key files fails (spec section 3.15.7, "Order"): the class of
//! each failure of a tier's key set-up, which decides whether the password-only
//! choice may still fall to T2, and what a failure of the staged creation
//! ([`StagedFailure`]) counts as at a tier.

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_platform::keystore::FactorSourceError;
use pigeon_store::error::StoreError;

use crate::{
    class::SetUpRefusal,
    error::KeyProtectionError,
    staged::{Failed, FailedAt, Left, StagedFailure},
};

/// How a tier's creation failed: refused before anything but the attempt entry
/// (and, at the key-file write, the staging database) was written, so the
/// password-only choice may fall to T2; or failed, with no fallback.
pub(super) enum TierFailure {
    /// Nothing but the attempt entry and the staging database is written, and
    /// the staging database is removed.
    Refused(KeyProtectionError),
    /// No fallback: a step failed, or the key-file write began.
    Failed(KeyProtectionError),
}

/// What a failure of the staged creation is at a tier: a key-file write refused
/// before its first write whose undoing left nothing is the refusal the choice
/// falls back from; everything else is a failure, with the error of the step.
pub(super) fn tier_failure(failure: StagedFailure<TierFailure>) -> TierFailure {
    match failure {
        StagedFailure::Begin(failure) => failure,
        StagedFailure::Staged(failed) => failure_of_a_staged_step(failed),
    }
}

/// [`tier_failure`] of a step after the keys.
fn failure_of_a_staged_step(Failed { at, error, left }: Failed) -> TierFailure {
    match (at, left) {
        // The staging database of the refused keys is still there: no
        // fallback past a file that could not go.
        (FailedAt::KeyFileRefused, Left::Stuck(leftover)) => {
            TierFailure::Failed(KeyProtectionError::from(leftover))
        }
        (FailedAt::KeyFileRefused, Left::Nothing | Left::ProfileThere) => {
            TierFailure::Refused(refusal_of_the_key_file_write(error))
        }
        // Another creator's key file is theirs.
        (FailedAt::KeyFileLost, _) => TierFailure::Failed(KeyProtectionError::AlreadyExists),
        (FailedAt::BeforeTheKeyFile | FailedAt::KeyFileBegun, _) => {
            TierFailure::Failed(KeyProtectionError::from(error))
        }
    }
}

/// The error of a key-file write refused before its first write: the refusal of
/// the attempt list or of a stale locator, else the store's own error.
fn refusal_of_the_key_file_write(error: StoreError) -> KeyProtectionError {
    match SetUpRefusal::of_store_error(&error) {
        Some(refusal) => KeyProtectionError::KeyStoreSetUp(refusal),
        None => error.into(),
    }
}

/// The class of a failure of the store's prepare: only a temporary one is a
/// refusal the choice falls back from.
pub(super) fn failure_of_the_store(error: FactorSourceError) -> TierFailure {
    let error =
        KeyProtectionError::Protection(LocalProtectionError::Factor(FactorError::from(error)));
    match error {
        KeyProtectionError::Protection(LocalProtectionError::Factor(FactorError::Temporary(_))) => {
            TierFailure::Refused(error)
        }
        _ => TierFailure::Failed(error),
    }
}

/// The class of a failure of the record: the refusals of the list and of a
/// stale locator, with the list unchanged, or a failure to read or write.
pub(super) fn failure_of_the_record(error: StoreError) -> TierFailure {
    match SetUpRefusal::of_store_error(&error) {
        Some(refusal) => TierFailure::Refused(KeyProtectionError::KeyStoreSetUp(refusal)),
        None => TierFailure::Failed(error.into()),
    }
}

/// The class of a failure of the crypto set-up or re-wrap: a chip or a store that
/// cannot answer now is a refusal (the item of a store, if one landed, is named by
/// the entry); anything else is not.
pub(super) fn failure_of_the_crypto_call(error: LocalProtectionError) -> TierFailure {
    match error {
        LocalProtectionError::Factor(FactorError::Temporary(_)) => {
            TierFailure::Refused(KeyProtectionError::Protection(error))
        }
        other => TierFailure::Failed(KeyProtectionError::Protection(other)),
    }
}
