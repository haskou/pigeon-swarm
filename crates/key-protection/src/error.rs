// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the key protection ([`KeyProtectionError`]): why a key file
//! could not be set up, unlocked, changed or cleaned up.
//!
//! No variant carries the password, the seed or a key: each holds the error of
//! the lower crate whose operation failed, or nothing. The caller maps each
//! variant one to one onto its own error type.

use pigeon_core::error::CoreError;
use pigeon_crypto::{
    error::{CryptoError, LocalProtectionError, PasswordError, SeedError},
    factor::FactorError,
};
use pigeon_platform::{keystore::TemporaryReason, target_gate::TargetRefused};
use pigeon_store::error::StoreError;

use crate::class::SetUpRefusal;

/// Why a key protection operation failed. No variant carries the password, the
/// seed or a key.
#[derive(Debug, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the one dependent maps every variant onto its own error type, and the compiler must show a variant it does not map"
)]
pub enum KeyProtectionError {
    /// The password bytes are not UTF-8 text.
    #[error("the password is not valid UTF-8 text")]
    PasswordEncoding,
    /// The password cannot be used (empty, too long, or, for a new profile, a
    /// code point that is not assigned).
    #[error(transparent)]
    Password(#[from] PasswordError),
    /// The seed is not canonical.
    #[error(transparent)]
    Seed(#[from] SeedError),
    /// The key wraps refused: a wrong password, or an edited key file.
    #[error(transparent)]
    Protection(#[from] LocalProtectionError),
    /// The profile belongs to another account than the seed derives.
    #[error("the profile belongs to another account than this seed")]
    AccountMismatch,
    /// A profile already exists at this path: a new one is not made over it.
    #[error("a profile already exists at this path")]
    AlreadyExists,
    /// The files at the path are those of a profile creation or a device
    /// activation that did not finish, and this open never creates: nothing was
    /// removed and no key file was read.
    #[error(
        "the files at this path are of a profile creation or device activation that did not \
         finish; nothing was removed: create or link again at this path to clear them"
    )]
    IncompleteCreation,
    /// Another handle, in this process or in another one, has this profile
    /// open. The error carries no path.
    #[error("the profile is already open in another handle or process")]
    AlreadyOpen,
    /// This build runs on a native target the platform does not admit: no key
    /// file, lock or database was created or read.
    #[error(transparent)]
    TargetRefused(TargetRefused),
    /// The account of the seed could not be derived.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The account could not be opened on the device.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// The key file or the database could not be used.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The T1 set-up of a new profile was refused before it wrote anything but
    /// the record of its attempt (ADR 0008 section 2.10): temporary.
    #[error(transparent)]
    KeyStoreSetUp(SetUpRefusal),
    /// A record that every profile holds from its creation is missing: the
    /// account binding with the sealed seed. The profile is damaged, never
    /// repaired by an open.
    #[error("the profile is damaged: a record every profile holds is missing")]
    RecordMissing,
}

/// The temporary factor error of `reason`: the user retries (ADR 0008 section
/// 2.3 rule 1), nothing is sent to the seed.
pub(crate) const fn temporary(reason: TemporaryReason) -> KeyProtectionError {
    KeyProtectionError::Protection(LocalProtectionError::Factor(FactorError::Temporary(reason)))
}
