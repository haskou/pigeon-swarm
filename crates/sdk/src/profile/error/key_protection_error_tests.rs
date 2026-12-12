// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the key protection reaches the caller as the profile error of the
//! same meaning: one test arm per variant of `KeyProtectionError`.

use pigeon_core::error::CoreError;
use pigeon_crypto::error::{CryptoError, LocalProtectionError, PasswordError, SeedError};
use pigeon_key_protection::{class::SetUpRefusal, error::KeyProtectionError};
use pigeon_platform::target_gate::TargetRefused;
use pigeon_store::error::{KeyFileError, StoreError};

use super::ProfileError;

fn mapped(error: KeyProtectionError) -> ProfileError {
    ProfileError::from(error)
}

#[test]
fn the_variants_without_a_cause_keep_their_meaning() {
    assert!(matches!(
        mapped(KeyProtectionError::PasswordEncoding),
        ProfileError::PasswordEncoding
    ));
    assert!(matches!(
        mapped(KeyProtectionError::AccountMismatch),
        ProfileError::AccountMismatch
    ));
    assert!(matches!(
        mapped(KeyProtectionError::AlreadyExists),
        ProfileError::AlreadyExists
    ));
    assert!(matches!(
        mapped(KeyProtectionError::IncompleteCreation),
        ProfileError::IncompleteCreation
    ));
    assert!(matches!(
        mapped(KeyProtectionError::AlreadyOpen),
        ProfileError::AlreadyOpen
    ));
    assert!(matches!(
        mapped(KeyProtectionError::RecordMissing),
        ProfileError::RecordMissing
    ));
}

#[test]
fn the_variants_with_a_cause_keep_their_meaning() {
    assert!(matches!(
        mapped(KeyProtectionError::Password(PasswordError::Empty)),
        ProfileError::Password(_)
    ));
    assert!(matches!(
        mapped(KeyProtectionError::Seed(SeedError::WrongLength)),
        ProfileError::Seed(_)
    ));
    assert!(matches!(
        mapped(KeyProtectionError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        )),
        ProfileError::Protection(_)
    ));
    assert!(matches!(
        mapped(KeyProtectionError::TargetRefused(TargetRefused)),
        ProfileError::TargetRefused(_)
    ));
    assert!(matches!(
        mapped(KeyProtectionError::Crypto(CryptoError::Internal)),
        ProfileError::Crypto(_)
    ));
    assert!(matches!(
        mapped(KeyProtectionError::Core(CoreError::Crypto(
            CryptoError::Internal
        ))),
        ProfileError::Core(_)
    ));
    assert!(matches!(
        mapped(KeyProtectionError::Store(StoreError::KeyFile(
            KeyFileError::NoProfile
        ))),
        ProfileError::Store(_)
    ));
    assert!(matches!(
        mapped(KeyProtectionError::KeyStoreSetUp(
            SetUpRefusal::AttemptListMalformed
        )),
        ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListMalformed)
    ));
}
