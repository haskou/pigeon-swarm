// SPDX-License-Identifier: AGPL-3.0-only
//! What the user is told about a key-store failure (ADR 0008 section 2.3 rule
//! 1): retry, or restore from the seed, read from the profile error by
//! [`ProfileError::key_store_class`].

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_key_protection::class::KeyStoreClass;
use pigeon_store::error::{KeyFileError, StoreError};

use crate::{
    error::{ProtectionCause, StoreCause},
    profile::ProfileError,
};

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
    use pigeon_key_protection::{class::SetUpRefusal, error::KeyProtectionError};
    use pigeon_platform::keystore::{KeyLossReason, TemporaryReason};
    use pigeon_store::error::{KeyFileError, StoreError};

    use super::{KeyStoreClass, ProfileError};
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
