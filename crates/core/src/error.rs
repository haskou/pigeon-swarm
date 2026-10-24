// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the domain layer. No variant carries a key, a seed or a
//! plaintext (handbook security rules).

use pigeon_crypto::error::{CryptoError, DirectoryError, RecordError, SeedError};

use crate::{contact::ContactError, envelope::EnvelopeError, padding::PaddingError};

/// Everything the domain logic can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    /// The recovery seed is not canonical.
    #[error("invalid recovery seed: {0}")]
    InvalidSeed(SeedError),
    /// A cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The padded blob is not valid.
    #[error(transparent)]
    Padding(#[from] PaddingError),
    /// The envelope inside the blob is not valid.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// The contact card is not valid.
    #[error(transparent)]
    Contact(#[from] ContactError),
    /// An identity record (`IdentityDoc`, `DeviceList`) could not be built.
    #[error(transparent)]
    Record(#[from] RecordError),
    /// A device bundle or a prekey batch could not be built.
    #[error(transparent)]
    Directory(#[from] DirectoryError),
    /// The envelope names another sender than the verified device the caller
    /// opened it for.
    #[error("the envelope does not come from the device it was opened for")]
    SenderMismatch,
    /// A first message arrived but the prekeys were already used by a session.
    #[error("no unused prekeys are left to accept a new session")]
    NoPrekeysLeft,
}
