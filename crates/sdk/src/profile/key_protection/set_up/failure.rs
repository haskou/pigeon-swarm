// SPDX-License-Identifier: AGPL-3.0-only
//! How a set-up of key files fails (spec section 3.15.7, "Order"): the class of
//! each failure of a T1 step, which decides whether the password-only choice may
//! still fall to T2, and the class of a failed creation, which decides what the
//! caller undoes under the profile lock.

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_platform::keystore::FactorSourceError;
use pigeon_store::error::{KeyFileError, StoreError};

use super::super::{super::ProfileError, class::SetUpRefusal};

/// How a T1 step failed: refused before anything but the attempt entry (and, at
/// the key-file write, the staging database) was written, so the password-only
/// choice may fall to T2; failed with no key file of this creation begun; or
/// failed once the key-file write began.
pub(super) enum T1Failure {
    /// Nothing but the attempt entry and the staging database is written.
    Refused(ProfileError),
    /// No fallback, and no key file of this creation was begun.
    Failed(ProfileError),
    /// No fallback: the key-file write began, so the key file may be there.
    KeyFileFailed(ProfileError),
}

/// How the files of a new profile failed, by what the caller undoes under the
/// lock (spec section 3.15.7, "Order"): the staging database alone while no key
/// file of the creation was begun, the one clearing of an incomplete creation
/// once its key-file write began.
pub(crate) enum CreationFailure {
    /// No key file of this creation was begun; its staging database may be there.
    BeforeTheKeyFile(ProfileError),
    /// The key-file write began: the key file may be beside the staging database.
    KeyFileBegun(ProfileError),
}

/// The class of a failure of the store's prepare: only a temporary one is a
/// refusal the choice falls back from.
pub(super) fn failure_of_the_store(error: FactorSourceError) -> T1Failure {
    let error = ProfileError::Protection(LocalProtectionError::Factor(FactorError::from(error)));
    match error {
        ProfileError::Protection(LocalProtectionError::Factor(FactorError::Temporary(_))) => {
            T1Failure::Refused(error)
        }
        _ => T1Failure::Failed(error),
    }
}

/// The class of a failure of the record: the refusals of the list and of a
/// stale locator, with the list unchanged, or a failure to read or write.
pub(super) fn failure_of_the_record(error: StoreError) -> T1Failure {
    match SetUpRefusal::of_store_error(&error) {
        Some(refusal) => T1Failure::Refused(ProfileError::KeyStoreSetUp(refusal)),
        None => T1Failure::Failed(error.into()),
    }
}

/// The class of a failure of the crypto set-up or re-wrap: a store that cannot
/// answer now is a refusal (the item, if one landed, is named by the entry);
/// anything else is not.
pub(super) fn failure_of_the_crypto_call(error: LocalProtectionError) -> T1Failure {
    match error {
        LocalProtectionError::Factor(FactorError::Temporary(_)) => {
            T1Failure::Refused(ProfileError::Protection(error))
        }
        other => T1Failure::Failed(ProfileError::Protection(other)),
    }
}

/// The class of a failure of the T1 key-file write: the refusals before its
/// first write, another creator's key file (`AlreadyExists`: nothing of this
/// creation written), or a failure once the write began (`Io`).
pub(super) fn failure_of_the_key_file_write(error: StoreError) -> T1Failure {
    match (SetUpRefusal::of_store_error(&error), error) {
        (Some(refusal), _) => T1Failure::Refused(ProfileError::KeyStoreSetUp(refusal)),
        (
            None,
            error @ StoreError::KeyFile(
                KeyFileError::LockOfAnotherDatabase | KeyFileError::KindMismatch,
            ),
        ) => T1Failure::Refused(error.into()),
        (None, error @ StoreError::KeyFile(KeyFileError::AlreadyExists)) => {
            T1Failure::Failed(profile_error_of_a_write(error))
        }
        (None, error) => T1Failure::KeyFileFailed(error.into()),
    }
}

/// A store error of an exclusive key-file write: the lost race is
/// [`ProfileError::AlreadyExists`].
pub(super) fn profile_error_of_a_write(error: StoreError) -> ProfileError {
    match error {
        StoreError::KeyFile(KeyFileError::AlreadyExists) => ProfileError::AlreadyExists,
        other => ProfileError::from(other),
    }
}
