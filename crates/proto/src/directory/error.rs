// SPDX-License-Identifier: AGPL-3.0-only
//! Why a directory message was refused by the structural checks. Never carries
//! message content (no key, no id, no signature byte).

use std::fmt;

use crate::one_body::OneBodyError;

/// The field a [`DirectoryEncodingError`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryField {
    /// `account_id`.
    AccountId,
    /// `identity_public_key`.
    IdentityPublicKey,
    /// `device_auth_public_key`.
    DeviceAuthPublicKey,
    /// `signed_prekey`.
    SignedPrekey,
    /// `kyber_prekey`.
    KyberPrekey,
    /// `public_key` of the signed prekey.
    SignedPrekeyPublicKey,
    /// `signature` of the signed prekey.
    SignedPrekeySignature,
    /// `public_key` of the Kyber prekey.
    KyberPrekeyPublicKey,
    /// `signature` of the Kyber prekey.
    KyberPrekeySignature,
    /// `public_key` of a one-time prekey.
    OneTimePrekeyPublicKey,
    /// The `one_time_prekeys` list.
    OneTimePrekeys,
    /// The device key's `signature` of a bundle or a batch.
    Signature,
    /// The node peer id a batch is bound to.
    NodePeerId,
}

impl fmt::Display for DirectoryField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::AccountId => "account_id",
            Self::IdentityPublicKey => "identity_public_key",
            Self::DeviceAuthPublicKey => "device_auth_public_key",
            Self::SignedPrekey => "signed_prekey",
            Self::KyberPrekey => "kyber_prekey",
            Self::SignedPrekeyPublicKey => "signed_prekey.public_key",
            Self::SignedPrekeySignature => "signed_prekey.signature",
            Self::KyberPrekeyPublicKey => "kyber_prekey.public_key",
            Self::KyberPrekeySignature => "kyber_prekey.signature",
            Self::OneTimePrekeyPublicKey => "one_time_prekey.public_key",
            Self::OneTimePrekeys => "one_time_prekeys",
            Self::Signature => "signature",
            Self::NodePeerId => "node_peer_id",
        };
        formatter.write_str(name)
    }
}

/// Why a directory message was refused before any cryptography.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DirectoryEncodingError {
    /// The encoded message is larger than its cap; nothing was decoded.
    #[error("encoded message of {len} bytes exceeds the limit of {max} bytes")]
    TooLarge {
        /// Observed encoded length.
        len: usize,
        /// Applicable limit.
        max: usize,
    },
    /// The bytes are not a protobuf encoding of the message.
    #[error("malformed protobuf message")]
    Malformed,
    /// The bytes decode, but are not the one canonical encoding of the values.
    #[error("message bytes are not in canonical form")]
    NotCanonical,
    /// A required sub-message is absent.
    #[error("field {0} is missing")]
    Missing(DirectoryField),
    /// A field has a length other than its exact one, or outside its range.
    #[error("field {field} has an invalid length of {len} bytes")]
    FieldLength {
        /// The field.
        field: DirectoryField,
        /// Observed length.
        len: usize,
    },
    /// A device id outside `1..=127`, refused as received, before any
    /// narrowing (ADR 0014 §2.5 step 2).
    #[error("device id {0} is outside 1..=127")]
    InvalidDeviceId(u32),
    /// A Kyber prekey whose type byte is not ML-KEM-1024 (`0x0A`; ADR 0012
    /// section 4 card PQ-15).
    #[error("the Kyber prekey type byte {0:#04x} is not ML-KEM-1024")]
    InvalidKyberKeyType(u8),
    /// A batch with more one-time prekeys than the wire cap.
    #[error("{count} one-time prekeys, more than {max}")]
    TooManyPrekeys {
        /// Observed count.
        count: usize,
        /// Applicable cap.
        max: usize,
    },
}

/// The one-length reader's refusals are the directory refusals of the same
/// kind: a field that cannot be read is [`DirectoryEncodingError::Malformed`],
/// one that is not in the one canonical form is
/// [`DirectoryEncodingError::NotCanonical`].
impl From<OneBodyError> for DirectoryEncodingError {
    fn from(error: OneBodyError) -> Self {
        match error {
            OneBodyError::Malformed => Self::Malformed,
            OneBodyError::NotCanonical => Self::NotCanonical,
        }
    }
}
