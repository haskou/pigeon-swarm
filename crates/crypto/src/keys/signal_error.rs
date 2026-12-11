// SPDX-License-Identifier: AGPL-3.0-only
//! The mapping from libsignal's error to the crate's errors, and the error the
//! guarded session store hands libsignal for a record below the floor. No
//! libsignal type reaches a public signature (ADR 0001 section 2.7 rule 1).

use std::fmt;

use libsignal_protocol::SignalProtocolError;

use crate::error::CryptoError;

/// The cause the guarded session store hands libsignal for a record below the
/// floor. A private type of this crate with no data: libsignal returns it
/// unchanged inside `ApplicationCallbackError`, and [`map_protocol_error`]
/// finds it again by type, so no string or foreign error can be mistaken for
/// it. `Display` and `Error` are written out: no derive crate expands in the
/// adapter.
#[derive(Debug)]
struct BelowSessionFloor;

impl fmt::Display for BelowSessionFloor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the session record is below the session floor")
    }
}

impl std::error::Error for BelowSessionFloor {}

/// The error the guarded session store gives libsignal for a record below the
/// floor. It carries no record data; [`map_protocol_error`] reads it back as
/// [`CryptoError::SessionBelowFloor`].
pub(super) fn session_below_floor() -> SignalProtocolError {
    SignalProtocolError::for_application_callback("store_session")(BelowSessionFloor)
}

/// Maps libsignal's error to the crate's coarse [`CryptoError`], dropping its
/// payload (addresses, counters, strings).
pub(crate) fn map_protocol_error(error: &SignalProtocolError) -> CryptoError {
    match error {
        SignalProtocolError::UntrustedIdentity(_) => CryptoError::UntrustedIdentity,
        SignalProtocolError::ApplicationCallbackError(_, cause) if is_below_floor(&**cause) => {
            CryptoError::SessionBelowFloor
        }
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
        | SignalProtocolError::BadKEMCiphertextLength(_, _)
        | SignalProtocolError::WrongKEMKeyType(_, _) => CryptoError::MalformedMessage,
        SignalProtocolError::InvalidMessage(_, _)
        | SignalProtocolError::InvalidMacKeyLength(_)
        | SignalProtocolError::InvalidKeyAgreement
        | SignalProtocolError::InvalidPreKeyId
        | SignalProtocolError::SessionNotFound(_) => CryptoError::DecryptionFailed,
        _ => CryptoError::Internal,
    }
}

/// Whether `cause` is this crate's [`BelowSessionFloor`].
fn is_below_floor(cause: &(dyn std::error::Error + 'static)) -> bool {
    cause.is::<BelowSessionFloor>()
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
    fn a_wrong_kem_key_type_maps_to_malformed_message() {
        // A session-start ciphertext of the round-3 Kyber1024 type (0x08) against an
        // ML-KEM-1024 prekey (0x0A) is peer input, not a local failure.
        let error = SignalProtocolError::WrongKEMKeyType(0x08, 0x0A);
        assert_eq!(map_protocol_error(&error), CryptoError::MalformedMessage);
    }

    #[test]
    fn a_bad_signature_maps_to_invalid_bundle() {
        let error = SignalProtocolError::SignatureValidationFailed;
        assert_eq!(map_protocol_error(&error), CryptoError::InvalidBundle);
    }

    #[test]
    fn the_session_floor_refusal_maps_to_session_below_floor() {
        assert_eq!(
            map_protocol_error(&session_below_floor()),
            CryptoError::SessionBelowFloor
        );
    }

    #[test]
    fn the_session_floor_refusal_names_the_floor_and_no_record_data() {
        assert_eq!(
            BelowSessionFloor.to_string(),
            "the session record is below the session floor"
        );
    }

    #[test]
    fn another_application_callback_error_maps_to_internal() {
        let error = SignalProtocolError::for_application_callback("store_session")(std::fmt::Error);
        assert_eq!(map_protocol_error(&error), CryptoError::Internal);
    }

    #[test]
    fn another_invalid_state_maps_to_internal() {
        let error = SignalProtocolError::InvalidState("identity", "key pair".to_owned());
        assert_eq!(map_protocol_error(&error), CryptoError::Internal);
    }

    #[test]
    fn unlisted_libsignal_failures_map_to_internal() {
        let error = SignalProtocolError::SealedSenderSelfSend;
        assert_eq!(map_protocol_error(&error), CryptoError::Internal);
    }
}
