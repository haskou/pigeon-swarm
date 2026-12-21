// SPDX-License-Identifier: AGPL-3.0-only
//! Why a provisioning (ADR 0025 §2.8) was not written, sealed, opened or
//! answered. No variant carries a key, a seed byte, a grant or a plaintext
//! byte.

use thiserror::Error;

use crate::error::CryptoError;
use crate::secret_payload::SecretPayloadError;
use crate::session::binding::BindingError;

/// Why a provisioning step was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProvisioningError {
    /// The declared frame does not fit the 256 KiB padded size with its
    /// padding header.
    #[error("the provisioning frame does not fit the padded size")]
    FrameTooLarge,
    /// A write would pass the declared frame length, or the seal found fewer
    /// frame bytes than declared: nothing is sealed.
    #[error("the provisioning frame is not the declared length")]
    FrameLengthMismatch,
    /// This temporary session already sealed its one message: the
    /// provisioning on the existing device, the reply on the new device (ADR
    /// 0025 §2.8.1: one send on the temporary session).
    #[error("the one message of this temporary session is already sealed")]
    AlreadySealed,
    /// A reply was offered before the provisioning was sealed.
    #[error("no provisioning was sealed on this session")]
    NotSealed,
    /// This session already accepted its one reply (ADR 0025 §2.8.4, A4).
    #[error("the reply of this session was already accepted")]
    AlreadyAnswered,
    /// The decrypted plaintext is not exactly the 256 KiB padded size
    /// (258 048 bytes, the unpad floor of ADR 0025 §2.8.1).
    #[error("the provisioning plaintext is not the 256 KiB padded size")]
    WrongPlaintextSize,
    /// The padding version byte is unknown.
    #[error("the provisioning plaintext has an unknown padding version")]
    UnknownPaddingVersion,
    /// The declared frame length passes the end of the plaintext.
    #[error("the declared provisioning frame length passes the plaintext")]
    PaddingLengthOutOfRange,
    /// A byte after the frame is not zero.
    #[error("the provisioning padding is not all zero")]
    NonZeroPadding,
    /// R3 (ADR 0011 §2.6): the initiator's key is not the active holder of
    /// its id in the account's current `DeviceList`, so no reply is sent.
    #[error("the provisioning initiator is no longer an active device")]
    InitiatorNotActive,
    /// The refused reply was offered a padded plaintext that is not exactly the
    /// fixed refused body (ADR 0025 section 9.7): nothing is encrypted, so the
    /// seal without R3 never carries a key or a grant.
    #[error("the plaintext is not the refused reply")]
    NotTheRefusedReply,
    /// The seed exit already wrote the seed slot of this plaintext.
    #[error("the seed of this provisioning is already written")]
    SeedAlreadyWritten,
    /// The seed slot of a received provisioning does not hold the 64
    /// canonical seed characters (or the seed was already taken); no
    /// byte is named.
    #[error("the provisioning carries no canonical seed")]
    SeedNotCanonical,
    /// The seed of a received provisioning is not the seed of the account
    /// that sent it (ADR 0025 section 2.8.3, N5).
    #[error("the provisioning seed is not the sender's")]
    SeedNotTheSenders,
    /// The secret buffer refused a write.
    #[error(transparent)]
    Payload(#[from] SecretPayloadError),
    /// The CB1 binding was not made or not verified.
    #[error(transparent)]
    Binding(#[from] BindingError),
    /// A failure of the session itself (size, parse, libsignal).
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}
