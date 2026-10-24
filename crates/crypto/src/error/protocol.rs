// SPDX-License-Identifier: AGPL-3.0-only
//! The mapping from libsignal's error to the crate's errors (crate-private).
//!
//! Split from `error.rs` (card PS-481): the public error types stay there at
//! their `error::` paths; this file is the one place that names
//! [`SignalProtocolError`], so no libsignal type reaches a public signature
//! (ADR 0001 section 2.7 rule 1).

use libsignal_protocol::SignalProtocolError;

use super::CryptoError;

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
}
