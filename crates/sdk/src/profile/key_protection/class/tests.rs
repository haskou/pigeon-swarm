// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every lower error of an unlock, the key-store class read from
//! it, and the one class that gives a Try anyway token.

use pigeon_crypto::{
    error::LocalProtectionError,
    factor::FactorError,
    kdf::{HeaderError, KdfError},
};
use pigeon_key_protection::{class::SetUpRefusal, error::KeyProtectionError};
use pigeon_platform::keystore::{KeyLossReason, TemporaryReason};
use pigeon_store::error::{KeyFileError, StoreError};
use serde::{Serialize, de::DeserializeOwned};

use super::{KeyStoreClass, MemoryShortfall, ProfileError, TryAnyway, UnlockRefusal};

/// The sizes of the refusal for memory of [`every_lower_error`].
const SHORTFALL: MemoryShortfall = MemoryShortfall {
    needed: 300 << 20,
    available: 100 << 20,
};
use crate::{
    error::{ProtectionCause, StoreCause},
    test_type_probes::implements,
};

const REFUSALS: [SetUpRefusal; 5] = [
    SetUpRefusal::AttemptListFull,
    SetUpRefusal::AttemptListMalformed,
    SetUpRefusal::AttemptAlreadyListed,
    SetUpRefusal::AttemptNotListed,
    SetUpRefusal::StaleT1Locator,
];

/// Every temporary reason of the key store but the four with a class of their
/// own: the two of an adapter fault, `AnotherStore` and `PermissionDenied`.
const TEMPORARY: [TemporaryReason; 5] = [
    TemporaryReason::StoreLocked,
    TemporaryReason::Busy,
    TemporaryReason::ServiceUnavailable,
    TemporaryReason::ServiceInterrupted,
    TemporaryReason::Unclassified,
];

fn protection(error: LocalProtectionError) -> ProfileError {
    ProfileError::Protection(ProtectionCause(error))
}

fn factor(error: FactorError) -> ProfileError {
    protection(LocalProtectionError::Factor(error))
}

fn kdf(error: KdfError) -> ProfileError {
    protection(LocalProtectionError::Kdf(error))
}

fn key_file(error: KeyFileError) -> ProfileError {
    ProfileError::Store(StoreCause(StoreError::KeyFile(error)))
}

/// Every lower error of an unlock, built afresh at each call (an error is spent
/// by `try_anyway`), with the class it must have.
fn every_lower_error() -> Vec<(ProfileError, Option<UnlockRefusal>)> {
    let mut rows = vec![
        (
            protection(LocalProtectionError::WrongPasswordOrFactor),
            Some(UnlockRefusal::WrongPasswordOrFactor),
        ),
        (
            kdf(KdfError::NotEnoughMemory {
                needed: 300 << 20,
                available: 100 << 20,
            }),
            Some(UnlockRefusal::NotEnoughMemory(SHORTFALL)),
        ),
        (kdf(KdfError::AllocFailed), Some(UnlockRefusal::AllocFailed)),
        (
            factor(FactorError::Temporary(TemporaryReason::AdapterFault)),
            Some(UnlockRefusal::AdapterFault),
        ),
        (
            factor(FactorError::Temporary(TemporaryReason::WrongAdapter)),
            Some(UnlockRefusal::AdapterFault),
        ),
        (
            factor(FactorError::Temporary(TemporaryReason::AnotherStore)),
            Some(UnlockRefusal::AnotherKeyStore),
        ),
        (
            factor(FactorError::Temporary(TemporaryReason::PermissionDenied)),
            Some(UnlockRefusal::KeyOfAnotherBuild),
        ),
        (
            key_file(KeyFileError::KeyStoreNotReady),
            Some(UnlockRefusal::Temporary),
        ),
        (
            factor(FactorError::KeyLost(KeyLossReason::KeyMissing)),
            Some(UnlockRefusal::KeyLost),
        ),
        (
            factor(FactorError::KeyLost(KeyLossReason::KeyRejected)),
            Some(UnlockRefusal::KeyLost),
        ),
        (
            key_file(KeyFileError::LocatorUnusable),
            Some(UnlockRefusal::KeyLost),
        ),
        (kdf(KdfError::Header(HeaderError::Length)), None),
        (kdf(KdfError::Argon2), None),
        (kdf(KdfError::BudgetOutOfRange), None),
        (kdf(KdfError::Internal), None),
        (factor(FactorError::Internal), None),
        (protection(LocalProtectionError::Malformed), None),
        (protection(LocalProtectionError::ModeNotAllowed), None),
        (protection(LocalProtectionError::InputsDoNotMatchMode), None),
        (protection(LocalProtectionError::PasswordNotForSet), None),
        (key_file(KeyFileError::AttemptListFull), None),
        (key_file(KeyFileError::NoProfile), None),
        (ProfileError::AlreadyExists, None),
        (ProfileError::AlreadyOpen, None),
        (ProfileError::PasswordEncoding, None),
    ];
    for reason in TEMPORARY {
        rows.push((
            factor(FactorError::Temporary(reason)),
            Some(UnlockRefusal::Temporary),
        ));
    }
    for refusal in REFUSALS {
        rows.push((ProfileError::KeyStoreSetUp(refusal), None));
    }
    rows
}

/// The rows of `every_lower_error` whose class is `class`.
fn of_class(class: Option<UnlockRefusal>) -> Vec<ProfileError> {
    every_lower_error()
        .into_iter()
        .filter(|(_, expected)| *expected == class)
        .map(|(error, _)| error)
        .collect()
}

fn assert_class(class: Option<UnlockRefusal>, at_least: usize) {
    let errors = of_class(class);
    assert!(errors.len() >= at_least, "{class:?}: {errors:?}");
    for error in errors {
        assert_eq!(error.unlock_refusal(), class, "{error:?}");
    }
}

#[test]
fn a_wrong_password_and_a_wrong_factor_are_one_class() {
    assert_class(Some(UnlockRefusal::WrongPasswordOrFactor), 1);
}

#[test]
fn a_refusal_of_the_memory_check_is_not_enough_memory() {
    assert_class(Some(UnlockRefusal::NotEnoughMemory(SHORTFALL)), 1);
}

#[test]
fn a_failed_allocation_is_its_own_class() {
    assert_class(Some(UnlockRefusal::AllocFailed), 1);
}

/// An unclassified failure of the key store is temporary, never key loss (ADR
/// 0008 section 2.3 rule 1), and so is a key store that is not ready.
#[test]
fn every_temporary_reason_without_a_class_of_its_own_is_temporary() {
    assert_class(Some(UnlockRefusal::Temporary), TEMPORARY.len() + 1);
}

/// A store without the mark of the profile's store is told apart from a store
/// that cannot answer: retry first, never key loss and no Try anyway (ADR 0008
/// section 3).
#[test]
fn a_store_without_the_mark_of_the_profile_is_another_key_store() {
    assert_class(Some(UnlockRefusal::AnotherKeyStore), 1);
}

/// A key that the unlocked store refuses to this program is told apart from a
/// store that cannot answer: no "unlock it" is true for it.
#[test]
fn a_key_refused_to_this_program_is_the_key_of_another_build() {
    assert_class(Some(UnlockRefusal::KeyOfAnotherBuild), 1);
}

#[test]
fn an_adapter_fault_and_an_adapter_of_another_kind_are_an_adapter_fault() {
    assert_class(Some(UnlockRefusal::AdapterFault), 2);
}

#[test]
fn a_lost_key_and_an_unusable_locator_at_an_unlock_are_key_loss() {
    assert_class(Some(UnlockRefusal::KeyLost), 3);
}

#[test]
fn every_other_error_is_no_refusal_of_an_unlock() {
    assert_class(None, 18);
}

/// The key-store class is read from the refusal: temporary for `Temporary`,
/// `AnotherKeyStore`, `KeyOfAnotherBuild` and `AdapterFault`, key loss for `KeyLost`, none for
/// the rest; a T1 set-up refused before a write is temporary and no refusal of an unlock.
#[test]
fn the_key_store_class_agrees_with_the_refusal_for_every_lower_error() {
    for (error, refusal) in every_lower_error() {
        let expected = match (&error, refusal) {
            (ProfileError::KeyStoreSetUp(_), None)
            | (
                _,
                Some(
                    UnlockRefusal::Temporary
                    | UnlockRefusal::AnotherKeyStore
                    | UnlockRefusal::KeyOfAnotherBuild
                    | UnlockRefusal::AdapterFault,
                ),
            ) => Some(KeyStoreClass::Temporary),
            (_, Some(UnlockRefusal::KeyLost)) => Some(KeyStoreClass::KeyLost),
            (
                _,
                Some(
                    UnlockRefusal::WrongPasswordOrFactor
                    | UnlockRefusal::NotEnoughMemory(_)
                    | UnlockRefusal::AllocFailed,
                )
                | None,
            ) => None,
        };
        assert_eq!(error.key_store_class(), expected, "{error:?}");
    }
}

#[test]
fn only_a_refusal_for_memory_gives_a_try_anyway_token() {
    for (error, refusal) in every_lower_error() {
        let described = format!("{error:?}");
        let token = error.try_anyway();
        assert_eq!(
            token.is_some(),
            matches!(refusal, Some(UnlockRefusal::NotEnoughMemory(_))),
            "{described}"
        );
    }
}

/// The token cannot be copied, made by default or written anywhere, so the
/// choice lives only in the one value one refusal gives.
#[test]
fn a_try_anyway_token_is_not_clone_copy_default_or_serde() {
    assert!(implements!(UnlockRefusal: Copy), "the control of the probe");
    assert!(!implements!(TryAnyway: Clone));
    assert!(!implements!(TryAnyway: Copy));
    assert!(!implements!(TryAnyway: Default));
    assert!(!implements!(TryAnyway: Serialize));
    assert!(!implements!(TryAnyway: DeserializeOwned));
}

#[test]
fn every_refusal_before_a_write_is_temporary() {
    for refusal in REFUSALS {
        assert_eq!(
            ProfileError::KeyStoreSetUp(refusal).key_store_class(),
            Some(KeyStoreClass::Temporary),
            "{refusal:?}"
        );
    }
}

#[test]
fn an_unusable_locator_is_key_loss_at_an_unlock_and_temporary_as_a_refusal() {
    let at_an_unlock = ProfileError::from(KeyProtectionError::Store(StoreError::KeyFile(
        KeyFileError::LocatorUnusable,
    )))
    .key_store_class();
    let at_a_creation = ProfileError::from(KeyProtectionError::KeyStoreSetUp(
        SetUpRefusal::StaleT1Locator,
    ))
    .key_store_class();

    assert_eq!(at_an_unlock, Some(KeyStoreClass::KeyLost));
    assert_eq!(at_a_creation, Some(KeyStoreClass::Temporary));
}
