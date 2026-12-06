// SPDX-License-Identifier: AGPL-3.0-only
//! What the user is told about a key-store failure (ADR 0008 section 2.3 rule
//! 1): retry, or restore from the seed. Decided by the call site, not by the
//! variant alone: a store error of a creation is converted into a
//! [`SetUpRefusal`] here, so an unusable stale T1 locator met at a creation is
//! temporary (the choice still gives T2), while an unusable locator met at an
//! unlock stays key loss.

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_store::error::{KeyFileError, StoreError};

use super::super::ProfileError;
use crate::error::{ProtectionCause, StoreCause};

/// Whether a failure asks the user to retry or to restore from the seed (ADR
/// 0008 section 2.3 rule 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two classes of a key store that cannot answer (temporary, lost), which a caller words differently"
)]
pub enum KeyStoreClass {
    /// The key store cannot answer now, or a set-up was refused before it wrote
    /// anything: retry; nothing is sent to the seed and nothing changes.
    Temporary,
    /// The key is gone: restore from the seed.
    KeyLost,
}

/// Why a T1 set-up was refused before it wrote anything but the record of its
/// attempt. Data-free: it names no file and no item. Each one is temporary, and
/// the explicit password-only choice creates a T2 profile instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SetUpRefusal {
    /// The attempt list of this profile path holds its eight entries and the
    /// clean-up could not empty one (a store that cannot remove them now).
    #[error("the key store set-up list of this profile is full; try again later")]
    AttemptListFull,
    /// The attempt list of this profile path cannot be read as a list: nothing
    /// is written over it.
    #[error("the key store set-up list of this profile is damaged")]
    AttemptListMalformed,
    /// The name the store prepared is already listed.
    #[error("the key store set-up name is already recorded")]
    AttemptAlreadyListed,
    /// The record of the attempt is no longer listed when its key file is
    /// written.
    #[error("the key store set-up record is gone")]
    AttemptNotListed,
    /// A T1 locator left by an earlier attempt at this path cannot be used or
    /// listed, so no item is made over it.
    #[error("a key store locator left at this path cannot be used")]
    StaleT1Locator,
}

impl SetUpRefusal {
    /// The refusal a store error of the record or of the T1 key-file write
    /// stands for, or `None` for an error that is not a refusal before a write
    /// (`Io`, `AlreadyExists`: no fallback once the write began).
    pub(super) const fn of_store_error(error: &StoreError) -> Option<Self> {
        match error {
            StoreError::KeyFile(KeyFileError::AttemptListFull) => Some(Self::AttemptListFull),
            StoreError::KeyFile(KeyFileError::AttemptListMalformed) => {
                Some(Self::AttemptListMalformed)
            }
            StoreError::KeyFile(KeyFileError::AttemptAlreadyListed) => {
                Some(Self::AttemptAlreadyListed)
            }
            StoreError::KeyFile(KeyFileError::AttemptNotListed) => Some(Self::AttemptNotListed),
            StoreError::KeyFile(KeyFileError::LocatorUnusable) => Some(Self::StaleT1Locator),
            _ => None,
        }
    }
}

impl ProfileError {
    /// Whether this error asks the user to retry or to restore from the seed
    /// (ADR 0008 section 2.3 rule 1), or `None` when it is not a key-store
    /// failure. The client picks the retry text or the restore text of section
    /// 2.3 from it, never from the message.
    #[must_use]
    pub const fn key_store_class(&self) -> Option<KeyStoreClass> {
        match self {
            Self::KeyStoreSetUp(_)
            | Self::Store(StoreCause(StoreError::KeyFile(KeyFileError::KeyStoreNotReady)))
            | Self::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::Temporary(_),
            ))) => Some(KeyStoreClass::Temporary),
            Self::Store(StoreCause(StoreError::KeyFile(KeyFileError::LocatorUnusable)))
            | Self::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::KeyLost(_),
            ))) => Some(KeyStoreClass::KeyLost),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
    use pigeon_platform::keystore::{FactorKind, KeyLossReason, TemporaryReason};
    use pigeon_store::{
        error::{KeyFileError, StoreError},
        key_files::Locator,
    };

    use super::super::unlock::t1_locator;
    use super::{KeyStoreClass, ProfileError, SetUpRefusal};
    use crate::error::{ProtectionCause, StoreCause};

    const REFUSALS: [SetUpRefusal; 5] = [
        SetUpRefusal::AttemptListFull,
        SetUpRefusal::AttemptListMalformed,
        SetUpRefusal::AttemptAlreadyListed,
        SetUpRefusal::AttemptNotListed,
        SetUpRefusal::StaleT1Locator,
    ];

    fn factor(error: FactorError) -> ProfileError {
        ProfileError::Protection(ProtectionCause(LocalProtectionError::Factor(error)))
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
    fn the_store_errors_of_a_creation_become_their_refusal_and_a_write_failure_none() {
        let rows = [
            (
                StoreError::KeyFile(KeyFileError::AttemptListFull),
                Some(SetUpRefusal::AttemptListFull),
            ),
            (
                StoreError::KeyFile(KeyFileError::AttemptListMalformed),
                Some(SetUpRefusal::AttemptListMalformed),
            ),
            (
                StoreError::KeyFile(KeyFileError::AttemptAlreadyListed),
                Some(SetUpRefusal::AttemptAlreadyListed),
            ),
            (
                StoreError::KeyFile(KeyFileError::AttemptNotListed),
                Some(SetUpRefusal::AttemptNotListed),
            ),
            (
                StoreError::KeyFile(KeyFileError::LocatorUnusable),
                Some(SetUpRefusal::StaleT1Locator),
            ),
            (StoreError::KeyFile(KeyFileError::AlreadyExists), None),
            (StoreError::KeyFile(KeyFileError::KeyStoreNotReady), None),
        ];
        for (error, refusal) in rows {
            assert_eq!(SetUpRefusal::of_store_error(&error), refusal, "{error:?}");
        }
    }

    #[test]
    fn an_unusable_locator_is_temporary_at_a_creation_and_key_loss_at_an_unlock() {
        let at_a_creation =
            SetUpRefusal::of_store_error(&StoreError::KeyFile(KeyFileError::LocatorUnusable))
                .map(ProfileError::KeyStoreSetUp)
                .and_then(|error| error.key_store_class());
        let at_an_unlock = ProfileError::Store(StoreCause(StoreError::KeyFile(
            KeyFileError::LocatorUnusable,
        )))
        .key_store_class();

        assert_eq!(at_a_creation, Some(KeyStoreClass::Temporary));
        assert_eq!(at_an_unlock, Some(KeyStoreClass::KeyLost));
    }

    /// ADR 0008 section 2.10: the name of a T1 item is the payload of a locator of
    /// kind `os-keychain` and of no other kind; a missing locator or one of another
    /// kind is the unusable locator that an unlock reads as key loss.
    #[test]
    fn the_t1_locator_of_a_key_file_is_the_payload_of_a_locator_of_that_kind() {
        let own = Locator::new(FactorKind::OsKeychain.id(), b"a name".to_vec()).unwrap();
        let hardware = Locator::new(FactorKind::MacosSe.id(), b"a name".to_vec()).unwrap();

        assert_eq!(t1_locator(Some(&own)).unwrap().bytes(), b"a name");
        for locator in [None, Some(&hardware)] {
            let class = t1_locator(locator)
                .err()
                .and_then(|error| error.key_store_class());

            assert_eq!(class, Some(KeyStoreClass::KeyLost), "{locator:?}");
        }
    }

    #[test]
    fn the_key_store_class_of_every_profile_error() {
        let rows = [
            (
                factor(FactorError::Temporary(TemporaryReason::StoreLocked)),
                Some(KeyStoreClass::Temporary),
            ),
            // A Secret Service reached that did not finish: a retry, never key loss.
            (
                factor(FactorError::Temporary(TemporaryReason::ServiceInterrupted)),
                Some(KeyStoreClass::Temporary),
            ),
            (
                factor(FactorError::KeyLost(KeyLossReason::KeyMissing)),
                Some(KeyStoreClass::KeyLost),
            ),
            (
                ProfileError::Store(StoreCause(StoreError::KeyFile(
                    KeyFileError::KeyStoreNotReady,
                ))),
                Some(KeyStoreClass::Temporary),
            ),
            (
                ProfileError::Protection(ProtectionCause(
                    LocalProtectionError::WrongPasswordOrFactor,
                )),
                None,
            ),
            (
                ProfileError::Store(StoreCause(StoreError::KeyFile(
                    KeyFileError::AttemptListFull,
                ))),
                None,
            ),
            (ProfileError::AlreadyExists, None),
        ];
        for (error, class) in rows {
            assert_eq!(error.key_store_class(), class, "{error:?}");
        }
    }
}
