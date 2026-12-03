// SPDX-License-Identifier: AGPL-3.0-only
//! The causes an error of this crate carries: one struct per error type of a lower crate, so a
//! client reads the text and the chain of the cause and no lower type is part of this API.

use std::fmt;

use pigeon_core::error::CoreError;
use pigeon_crypto::{
    error::{
        AlreadyDisplayed, ConfirmError, CryptoError, DirectoryError, LocalProtectionError,
        MailboxRegistrationError, PasswordError, RecordError, SeedError,
    },
    identity_records::linking_bundle::error::LinkingBundleError,
    session::linking::error::ProvisioningError,
};
use pigeon_proto::directory::RecordKind;
use pigeon_store::error::StoreError;

/// The conversions of an error from the lower errors its variants carry, so a
/// `?` on a lower call keeps working; the cause struct stays the only payload.
macro_rules! from_lower {
    ($error:ident { $($lower:ty => $variant:ident($cause:ident)),+ $(,)? }) => {
        $(
            impl From<$lower> for $error {
                fn from(error: $lower) -> Self {
                    Self::$variant($cause(error))
                }
            }
        )+
    };
}
pub(crate) use from_lower;

/// Why the seed is not shown a second time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct AlreadyDisplayedCause(pub(crate) AlreadyDisplayed);

/// Why the confirmation of the seed was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct ConfirmCause(pub(crate) ConfirmError);

/// Why a rule of the domain layer refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct CoreCause(pub(crate) CoreError);

/// Why a cryptographic operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct CryptoCause(pub(crate) CryptoError);

/// Why the bundle of a new device was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct LinkingBundleCause(pub(crate) LinkingBundleError);

/// Why a password was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct PasswordCause(pub(crate) PasswordError);

/// Why the device bundle or a one-time prekey of a peer was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct PeerBundleCause(pub(crate) DirectoryError);

/// Why the keys of a profile could not be opened or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct ProtectionCause(pub(crate) LocalProtectionError);

/// Why the session of a linking failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct ProvisioningCause(pub(crate) ProvisioningError);

/// Why a signed record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct RecordCause(pub(crate) RecordError);

/// Why the registration record of a mailbox could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct RegistrationCause(pub(crate) MailboxRegistrationError);

/// Why a seed was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct SeedCause(pub(crate) SeedError);

/// Why the profile could not give or take its records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct StoreCause(pub(crate) StoreError);

/// The kind of a signed record: `IdentityDoc`, `DeviceList` or `Profile`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PeerRecordKind(pub(crate) RecordKind);

impl fmt::Debug for PeerRecordKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}
