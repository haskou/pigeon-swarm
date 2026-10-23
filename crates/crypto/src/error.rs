// SPDX-License-Identifier: AGPL-3.0-only
//! Typed errors of the crate.
//!
//! No variant carries key bytes, plaintext, an input character or a libsignal
//! value (ADR 0001 section 2.7 rule 7), and no libsignal type appears here
//! (rule 1). The mapping from libsignal's own error is the crate-private
//! `map_protocol_error`, so the public surface does not mention it.

use libsignal_protocol::SignalProtocolError;
use thiserror::Error;

/// Why a curve public key was refused (ADR 0001 section 2.9).
///
/// Shared by [`crate::identity::IdentityPublicKey`] and
/// [`crate::device_auth::DeviceAuthPublicKey`], which obey the same canonical
/// form rule. It carries no key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdentityKeyError {
    /// The input is not exactly 33 bytes (libsignal alone tolerates trailing bytes).
    #[error("a public key is exactly 33 bytes")]
    BadLength,
    /// The first byte is not the `0x05` curve type byte.
    #[error("the public key type byte must be 0x05")]
    BadType,
    /// libsignal could not read the bytes as a curve public key.
    #[error("the bytes are not a curve public key")]
    NotACurvePoint,
    /// The key has a second encoding, is on the twist or has small order.
    #[error("the public key is not in canonical form")]
    NotCanonical,
}

/// Why a seed was refused (ADR 0001 sections 2.1 and 2.2).
///
/// Never carries the offending character (section 2.2 point 4); `index` is
/// only a position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SeedError {
    /// A provisioned seed is not exactly 64 bytes.
    #[error("a seed is exactly 64 characters")]
    WrongLength,
    /// The character at `index` is not accepted: outside `[0-9a-z]` for a
    /// provisioned seed, outside the classes of section 2.2 for a typed one.
    #[error("the seed has a character that is not accepted at position {index}")]
    InvalidCharacter {
        /// 0-based position in the input: a byte index for a provisioned
        /// seed, a character (Unicode scalar) index for a typed one.
        index: usize,
    },
    /// A typed seed has fewer than 64 seed characters once the separators are skipped.
    #[error("the typed seed has fewer than 64 seed characters")]
    TooShort,
    /// A typed seed has a 65th seed character; nothing is truncated.
    #[error("the typed seed has more than 64 seed characters")]
    TooLong,
}

/// A [`crate::creation::PendingSeed`] was already shown once (ADR 0001 section
/// 2.5): the seed is displayed at most once, and the closure was not called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the seed was already displayed")]
pub struct AlreadyDisplayed;

/// Why a seed confirmation failed (ADR 0001 section 2.5, spec §3.5).
///
/// Every variant means the [`crate::creation::PendingSeed`] was consumed and
/// its seed wiped: the creation restarts with [`crate::creation::begin`] and a
/// new seed. No variant says which character was wrong or carries any
/// character of the answer or the seed (section 2.2 point 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConfirmError {
    /// `confirm` was called before the seed was displayed.
    #[error("the seed was not displayed before the confirmation")]
    NotDisplayed,
    /// The answer is not the asked group (wrong characters, wrong number of
    /// characters, or a character outside the typed-seed classes).
    #[error("the answer does not match the asked group; start again with a new seed")]
    Mismatch,
}

/// Everything the session, bundle and signature functions can fail with.
///
/// The variants are coarse on purpose: a caller learns what class of failure
/// happened, never a key, a plaintext or a libsignal internal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// A device id outside `1..=127`.
    #[error("device id must be in 1..=127")]
    InvalidDeviceId,
    /// A prekey bundle is malformed, has a bad signature or a non-canonical key.
    #[error("the prekey bundle is invalid")]
    InvalidBundle,
    /// The remote identity key differs from the one first seen for that peer,
    /// or is not in canonical form.
    #[error("the remote identity key is not trusted")]
    UntrustedIdentity,
    /// The ciphertext is truncated, has an unknown type tag or does not parse.
    #[error("the ciphertext is malformed")]
    MalformedMessage,
    /// The ciphertext parsed but did not authenticate or match any session state.
    #[error("the ciphertext could not be decrypted")]
    DecryptionFailed,
    /// The message was already received (replay) or is too old to accept.
    #[error("the message was already received")]
    DuplicateMessage,
    /// A plaintext or ciphertext past the size limit; nothing was processed.
    #[error("the message is larger than the allowed size")]
    MessageTooLarge,
    /// An `XEdDSA` signature failed verification or has the wrong length.
    #[error("the signature is not valid")]
    InvalidSignature,
    /// The injected clock reports a time before the Unix epoch.
    #[error("the clock is before the Unix epoch")]
    ClockBeforeEpoch,
    /// Any other failure inside libsignal or the system random source.
    #[error("an internal cryptographic operation failed")]
    Internal,
}

/// Maps any lower-level failure that has no finer meaning to [`CryptoError::Internal`],
/// for `map_err(internal)`. The cause is dropped on purpose: it may name keys.
pub(crate) fn internal<E>(_cause: E) -> CryptoError {
    CryptoError::Internal
}

/// Maps libsignal's error to the crate's coarse [`CryptoError`], dropping its
/// payload (addresses, counters, strings).
pub(crate) fn map_protocol_error(error: &SignalProtocolError) -> CryptoError {
    match error {
        SignalProtocolError::UntrustedIdentity(_) => CryptoError::UntrustedIdentity,
        SignalProtocolError::DuplicatedMessage(_, _) => CryptoError::DuplicateMessage,
        SignalProtocolError::SignatureValidationFailed
        | SignalProtocolError::BadKeyType(_)
        | SignalProtocolError::BadKeyLength(_, _)
        | SignalProtocolError::NoKeyTypeIdentifier
        | SignalProtocolError::BadKEMKeyType(_)
        | SignalProtocolError::BadKEMKeyLength(_, _)
        | SignalProtocolError::InvalidSignedPreKeyId
        | SignalProtocolError::InvalidKyberPreKeyId => CryptoError::InvalidBundle,
        SignalProtocolError::InvalidProtobufEncoding
        | SignalProtocolError::CiphertextMessageTooShort(_)
        | SignalProtocolError::LegacyCiphertextVersion(_)
        | SignalProtocolError::UnrecognizedCiphertextVersion(_)
        | SignalProtocolError::UnrecognizedMessageVersion(_)
        | SignalProtocolError::BadKEMCiphertextLength(_, _) => CryptoError::MalformedMessage,
        SignalProtocolError::InvalidMessage(_, _)
        | SignalProtocolError::InvalidMacKeyLength(_)
        | SignalProtocolError::InvalidKeyAgreement
        | SignalProtocolError::InvalidPreKeyId
        | SignalProtocolError::SessionNotFound(_) => CryptoError::DecryptionFailed,
        _ => CryptoError::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replayed_messages_map_to_duplicate_message() {
        let error = SignalProtocolError::DuplicatedMessage(3, 2);
        assert_eq!(map_protocol_error(&error), CryptoError::DuplicateMessage);
    }

    #[test]
    fn a_bad_signature_maps_to_invalid_bundle() {
        let error = SignalProtocolError::SignatureValidationFailed;
        assert_eq!(map_protocol_error(&error), CryptoError::InvalidBundle);
    }

    #[test]
    fn unlisted_libsignal_failures_map_to_internal() {
        let error = SignalProtocolError::SealedSenderSelfSend;
        assert_eq!(map_protocol_error(&error), CryptoError::Internal);
    }

    #[test]
    fn error_messages_carry_no_input_data() {
        let text = SeedError::InvalidCharacter { index: 5 }.to_string();
        assert!(text.contains('5'), "only the position is reported");
        assert_ne!(CryptoError::InvalidSignature.to_string(), "");
    }
}
