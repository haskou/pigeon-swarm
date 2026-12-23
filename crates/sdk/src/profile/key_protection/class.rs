// SPDX-License-Identifier: AGPL-3.0-only
//! Why an unlock was refused, as the client tells it ([`UnlockRefusal`], read by
//! [`ProfileError::unlock_refusal`]), and what the user is told about a
//! key-store failure (ADR 0008 section 2.3 rule 1): retry, or restore from the
//! seed ([`ProfileError::key_store_class`]). The lower error is matched once,
//! in `unlock_refusal`; the key-store class is read from its class, so the two
//! cannot disagree.

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError, kdf::KdfError};
use pigeon_key_protection::class::KeyStoreClass;
use pigeon_platform::keystore::TemporaryReason;
use pigeon_store::error::{KeyFileError, StoreError};

use super::try_anyway::TryAnyway;
use crate::{
    error::{ProtectionCause, StoreCause},
    profile::ProfileError,
};

/// Why an unlock was refused, one class per screen of the client. No byte,
/// path or key: the one amount is the memory sizes of
/// [`UnlockRefusal::NotEnoughMemory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the classes of a refused unlock, each its own screen; the client must see a new one at compile time"
)]
pub enum UnlockRefusal {
    /// The tag of the wrap did not verify: a wrong password or a wrong factor,
    /// told as one (ADR 0002 section 2.6). Nothing was changed.
    WrongPasswordOrFactor,
    /// The memory check refused before anything was allocated (ADR 0002
    /// section 2.4.1 step 2): Retry, or Try anyway with the token of
    /// [`ProfileError::try_anyway`]. It carries the two sizes the screen
    /// names.
    NotEnoughMemory(MemoryShortfall),
    /// The working memory of the derivation could not be allocated: Retry.
    AllocFailed,
    /// The key store cannot answer now (an unclassified failure among them,
    /// never key loss, ADR 0008 section 2.3 rule 1): Retry; nothing changed.
    Temporary,
    /// The key store that answered lacks the mark of the store this profile was
    /// made with (ADR 0008 section 3): the key may still be in the other one.
    /// Retry, never key loss; nothing changed.
    AnotherKeyStore,
    /// The key store is unlocked and refused the stored key to this program
    /// (ADR 0008 section 2.3 rule 7 (b)): another build stored it, and that build
    /// still opens the profile. Never key loss; nothing changed.
    KeyOfAnotherBuild,
    /// The adapter of the key store is of another kind or gave output that
    /// cannot be a factor (ADR 0008 sections 2.7 rule 4 and 2.8 rule 2): the
    /// user is not told to unlock a key store.
    AdapterFault,
    /// The device key is gone: restore from the seed.
    KeyLost,
}

/// The two sizes of a refusal for memory (ADR 0002 section 2.4.1 step 2), in
/// bytes: sizes of this machine only, nothing of the password or the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryShortfall {
    needed: u64,
    available: u64,
}

impl MemoryShortfall {
    /// The bytes the check asked for: the memory of the derivation plus the
    /// headroom.
    #[must_use]
    pub const fn needed_bytes(self) -> u64 {
        self.needed
    }

    /// The bytes the memory reading found free.
    #[must_use]
    pub const fn available_bytes(self) -> u64 {
        self.available
    }
}

impl UnlockRefusal {
    /// The key-store class of this refusal, `None` for a refusal that is not
    /// a key-store failure.
    const fn key_store_class(self) -> Option<KeyStoreClass> {
        match self {
            Self::Temporary
            | Self::AnotherKeyStore
            | Self::KeyOfAnotherBuild
            | Self::AdapterFault => Some(KeyStoreClass::Temporary),
            Self::KeyLost => Some(KeyStoreClass::KeyLost),
            Self::WrongPasswordOrFactor | Self::NotEnoughMemory(_) | Self::AllocFailed => None,
        }
    }
}

impl ProfileError {
    /// Why an unlock was refused, or `None` when this error is no refusal of
    /// an unlock. The client picks its screen from it, never from the message.
    #[must_use]
    pub const fn unlock_refusal(&self) -> Option<UnlockRefusal> {
        match self {
            Self::Protection(ProtectionCause(LocalProtectionError::WrongPasswordOrFactor)) => {
                Some(UnlockRefusal::WrongPasswordOrFactor)
            }
            Self::Protection(ProtectionCause(LocalProtectionError::Kdf(
                KdfError::NotEnoughMemory { needed, available },
            ))) => Some(UnlockRefusal::NotEnoughMemory(MemoryShortfall {
                needed: *needed,
                available: *available,
            })),
            Self::Protection(ProtectionCause(LocalProtectionError::Kdf(KdfError::AllocFailed))) => {
                Some(UnlockRefusal::AllocFailed)
            }
            Self::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::Temporary(
                    TemporaryReason::AdapterFault | TemporaryReason::WrongAdapter,
                ),
            ))) => Some(UnlockRefusal::AdapterFault),
            Self::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::Temporary(TemporaryReason::AnotherStore),
            ))) => Some(UnlockRefusal::AnotherKeyStore),
            Self::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::Temporary(TemporaryReason::PermissionDenied),
            ))) => Some(UnlockRefusal::KeyOfAnotherBuild),
            Self::Store(StoreCause(StoreError::KeyFile(KeyFileError::KeyStoreNotReady)))
            | Self::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::Temporary(_),
            ))) => Some(UnlockRefusal::Temporary),
            // An unusable locator met at an unlock is key loss; at a creation it
            // is a `SetUpRefusal` (`pigeon_key_protection::class`).
            Self::Store(StoreCause(StoreError::KeyFile(KeyFileError::LocatorUnusable)))
            | Self::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::KeyLost(_),
            ))) => Some(UnlockRefusal::KeyLost),
            _ => None,
        }
    }

    /// Whether this error asks the user to retry or to restore from the seed
    /// (ADR 0008 section 2.3 rule 1), or `None` when it is not a key-store
    /// failure: the class of [`ProfileError::unlock_refusal`], and temporary
    /// for a T1 set-up refused before a write. The client picks the retry text
    /// or the restore text of section 2.3 from it, never from the message.
    #[must_use]
    pub const fn key_store_class(&self) -> Option<KeyStoreClass> {
        if let Self::KeyStoreSetUp(_) = self {
            return Some(KeyStoreClass::Temporary);
        }
        match self.unlock_refusal() {
            Some(refusal) => refusal.key_store_class(),
            None => None,
        }
    }

    /// The token of Try anyway, for a refusal for memory only
    /// ([`UnlockRefusal::NotEnoughMemory`], ADR 0002 section 2.4.1 rules a and
    /// b). The error is spent, so one refusal gives at most one token, and the
    /// token opens once ([`Profile::open_existing_anyway_in`](crate::Profile::open_existing_anyway_in)).
    #[must_use]
    pub fn try_anyway(self) -> Option<TryAnyway> {
        match self.unlock_refusal() {
            Some(UnlockRefusal::NotEnoughMemory(_)) => {
                Some(TryAnyway::after_a_refusal_for_memory())
            }
            Some(
                UnlockRefusal::WrongPasswordOrFactor
                | UnlockRefusal::AllocFailed
                | UnlockRefusal::Temporary
                | UnlockRefusal::AnotherKeyStore
                | UnlockRefusal::KeyOfAnotherBuild
                | UnlockRefusal::AdapterFault
                | UnlockRefusal::KeyLost,
            )
            | None => None,
        }
    }
}

#[cfg(test)]
mod tests;
