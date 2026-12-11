// SPDX-License-Identifier: AGPL-3.0-only
//! The mapping from libsignal's error to [`KeysError`], and the error the
//! guarded session store hands libsignal for a record below the floor. No
//! libsignal type reaches a public signature (ADR 0001 section 2.7 rule 1).

use std::fmt;

use libsignal_protocol::SignalProtocolError;

use crate::error::KeysError;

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
/// [`KeysError::SessionBelowFloor`].
pub(crate) fn session_below_floor() -> SignalProtocolError {
    SignalProtocolError::for_application_callback("store_session")(BelowSessionFloor)
}

/// Maps libsignal's error to the coarse [`KeysError`], dropping its
/// payload (addresses, counters, strings).
pub(crate) fn map_protocol_error(error: &SignalProtocolError) -> KeysError {
    match error {
        SignalProtocolError::UntrustedIdentity(_) => KeysError::UntrustedIdentity,
        SignalProtocolError::ApplicationCallbackError(_, cause) if is_below_floor(&**cause) => {
            KeysError::SessionBelowFloor
        }
        SignalProtocolError::DuplicatedMessage(_, _) => KeysError::DuplicateMessage,
        SignalProtocolError::SignatureValidationFailed
        | SignalProtocolError::BadKeyType(_)
        | SignalProtocolError::BadKeyLength(_, _)
        | SignalProtocolError::NoKeyTypeIdentifier
        | SignalProtocolError::BadKEMKeyType(_)
        | SignalProtocolError::BadKEMKeyLength(_, _)
        | SignalProtocolError::InvalidSignedPreKeyId
        | SignalProtocolError::InvalidKyberPreKeyId => KeysError::InvalidBundle,
        SignalProtocolError::InvalidProtobufEncoding
        | SignalProtocolError::CiphertextMessageTooShort(_)
        | SignalProtocolError::LegacyCiphertextVersion(_)
        | SignalProtocolError::UnrecognizedCiphertextVersion(_)
        | SignalProtocolError::UnrecognizedMessageVersion(_)
        | SignalProtocolError::BadKEMCiphertextLength(_, _)
        | SignalProtocolError::WrongKEMKeyType(_, _) => KeysError::MalformedMessage,
        SignalProtocolError::InvalidMessage(_, _)
        | SignalProtocolError::InvalidMacKeyLength(_)
        | SignalProtocolError::InvalidKeyAgreement
        | SignalProtocolError::InvalidPreKeyId
        | SignalProtocolError::SessionNotFound(_) => KeysError::DecryptionFailed,
        _ => KeysError::Internal,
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
        assert_eq!(map_protocol_error(&error), KeysError::DuplicateMessage);
    }

    #[test]
    fn a_wrong_kem_key_type_maps_to_malformed_message() {
        // A session-start ciphertext of the round-3 Kyber1024 type (0x08) against an
        // ML-KEM-1024 prekey (0x0A) is peer input, not a local failure.
        let error = SignalProtocolError::WrongKEMKeyType(0x08, 0x0A);
        assert_eq!(map_protocol_error(&error), KeysError::MalformedMessage);
    }

    #[test]
    fn an_untrusted_identity_maps_to_untrusted_identity() {
        let address = crate::session_pair::address('a', 1);
        let error = SignalProtocolError::UntrustedIdentity(address.as_libsignal().clone());
        assert_eq!(map_protocol_error(&error), KeysError::UntrustedIdentity);
    }

    #[test]
    fn a_failed_key_agreement_maps_to_decryption_failed() {
        let error = SignalProtocolError::InvalidKeyAgreement;
        assert_eq!(map_protocol_error(&error), KeysError::DecryptionFailed);
    }

    #[test]
    fn a_bad_signature_maps_to_invalid_bundle() {
        let error = SignalProtocolError::SignatureValidationFailed;
        assert_eq!(map_protocol_error(&error), KeysError::InvalidBundle);
    }

    #[test]
    fn the_session_floor_refusal_maps_to_session_below_floor() {
        assert_eq!(
            map_protocol_error(&session_below_floor()),
            KeysError::SessionBelowFloor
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
        assert_eq!(map_protocol_error(&error), KeysError::Internal);
    }

    #[test]
    fn another_invalid_state_maps_to_internal() {
        let error = SignalProtocolError::InvalidState("identity", "key pair".to_owned());
        assert_eq!(map_protocol_error(&error), KeysError::Internal);
    }

    #[test]
    fn unlisted_libsignal_failures_map_to_internal() {
        let error = SignalProtocolError::SealedSenderSelfSend;
        assert_eq!(map_protocol_error(&error), KeysError::Internal);
    }
}
