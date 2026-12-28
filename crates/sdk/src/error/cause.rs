// SPDX-License-Identifier: AGPL-3.0-only
//! The causes an error of this crate carries: one struct per error type of a lower crate, so a
//! client reads the text and the chain of the cause and no lower type is part of this API.

use pigeon_core::{error::CoreError, profile_record::ProfileRecordError};
use pigeon_crypto::{
    error::{
        AlreadyDisplayed, ConfirmError, CryptoError, DirectoryError, IdentityKeyError,
        LocalProtectionError, MailboxRegistrationError, PasswordError, RecordError, SeedError,
    },
    identity_records::linking_bundle::error::LinkingBundleError,
    kdf::KdfError,
    session::linking::error::ProvisioningError,
};
use pigeon_proto::identity_records::RecordEncodingError;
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

/// Why the bytes of a key were refused: not the canonical encoding of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct IdentityKeyCause(pub(crate) IdentityKeyError);

/// Why a setting of the password derivation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct KdfCause(pub(crate) KdfError);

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

/// Why the profile a caller gave was refused before anything was signed or sent: a picture the
/// received-picture check refuses, a text rule or cap, a key that could not be made. It names the
/// slot or the rule and carries no name, bio or picture byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct ProfileRecordCause(pub(crate) ProfileRecordError);

/// Why the keys of a profile could not be opened or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct ProtectionCause(pub(crate) LocalProtectionError);

/// Why the session of a linking failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct ProvisioningCause(pub(crate) ProvisioningError);

/// Why a field of a record was refused before any cryptography.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct RecordEncodingCause(pub(crate) RecordEncodingError);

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

/// The kind of a refused seed, one text of the client each. It carries positions
/// and group numbers only, never a character of the typed text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the kinds of a refused seed, each its own text; the client must see a new one at compile time"
)]
pub enum SeedRefusalKind {
    /// Fewer than 64 seed characters.
    TooShort,
    /// More than 80 seed characters, or a text over the input limit.
    TooLong,
    /// More than 64 and fewer than 80 seed characters: neither the plain form
    /// nor the one with check letters.
    BetweenForms,
    /// The first character that a seed cannot hold.
    Character {
        /// Its position in the typed text, separators included, counted in
        /// characters from 0.
        index: usize,
    },
    /// The check letters fail in these groups, numbered from 1 as the paper
    /// shows them.
    Groups(Vec<usize>),
    /// A refusal that a typed seed never gives.
    Other,
}

impl SeedCause {
    /// The kind of this refusal. The client picks its text from it, never from
    /// the message.
    #[must_use]
    pub fn kind(&self) -> SeedRefusalKind {
        match self.0 {
            SeedError::TooShort => SeedRefusalKind::TooShort,
            SeedError::TooLong => SeedRefusalKind::TooLong,
            SeedError::BetweenForms => SeedRefusalKind::BetweenForms,
            SeedError::InvalidCharacter { index } => SeedRefusalKind::Character { index },
            SeedError::CheckMismatch { groups } => {
                SeedRefusalKind::Groups(groups.indexes().map(|index| index + 1).collect())
            }
            SeedError::WrongLength => SeedRefusalKind::Other,
        }
    }
}

/// Why the profile could not give or take its records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct StoreCause(pub(crate) StoreError);
