// SPDX-License-Identifier: AGPL-3.0-only
//! Wire framing of a session ciphertext (crate-private).
//!
//! libsignal's `SignalMessage` and `PreKeySignalMessage` start with the same
//! version byte, so the bytes alone do not say which one they are. A message
//! on the wire is therefore one type tag followed by libsignal's own
//! serialization:
//!
//! ```text
//! tag(1) | libsignal message bytes
//! tag 2 = SignalMessage (ratchet message)   tag 3 = PreKeySignalMessage (first message of a session)
//! ```
//!
//! The tags are libsignal's `CiphertextMessageType` numbers. Anything else is
//! refused, and the size limit is checked by the caller before this runs.

use libsignal_protocol::{CiphertextMessage, PreKeySignalMessage, SignalMessage};

use crate::error::CryptoError;

/// Tag of a ratchet message (libsignal `CiphertextMessageType::Whisper`).
const TAG_SIGNAL_MESSAGE: u8 = 2;
/// Tag of a session-starting message (libsignal `CiphertextMessageType::PreKey`).
const TAG_PREKEY_MESSAGE: u8 = 3;

/// Frames an outgoing message.
///
/// # Errors
///
/// [`CryptoError::Internal`] if libsignal produced a message type a session
/// never produces (sender key or plaintext content).
pub(crate) fn frame(message: &CiphertextMessage) -> Result<Vec<u8>, CryptoError> {
    let tag = match message {
        CiphertextMessage::SignalMessage(_) => TAG_SIGNAL_MESSAGE,
        CiphertextMessage::PreKeySignalMessage(_) => TAG_PREKEY_MESSAGE,
        _ => return Err(CryptoError::Internal),
    };
    let body = message.serialize();
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(tag);
    out.extend_from_slice(body);
    Ok(out)
}

/// Parses an incoming framed message.
///
/// # Errors
///
/// [`CryptoError::MalformedMessage`] for an empty input, an unknown tag or a
/// body libsignal cannot parse.
pub(crate) fn unframe(input: &[u8]) -> Result<CiphertextMessage, CryptoError> {
    let (tag, body) = input.split_first().ok_or(CryptoError::MalformedMessage)?;
    match *tag {
        TAG_SIGNAL_MESSAGE => SignalMessage::try_from(body)
            .map(CiphertextMessage::SignalMessage)
            .map_err(|_| CryptoError::MalformedMessage),
        TAG_PREKEY_MESSAGE => PreKeySignalMessage::try_from(body)
            .map(CiphertextMessage::PreKeySignalMessage)
            .map_err(|_| CryptoError::MalformedMessage),
        _ => Err(CryptoError::MalformedMessage),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::CiphertextMessageType;

    #[test]
    fn the_tags_are_libsignals_message_type_numbers() {
        assert_eq!(TAG_SIGNAL_MESSAGE, CiphertextMessageType::Whisper as u8);
        assert_eq!(TAG_PREKEY_MESSAGE, CiphertextMessageType::PreKey as u8);
    }

    #[test]
    fn empty_and_unknown_tag_inputs_are_malformed() {
        assert_eq!(unframe(&[]).err(), Some(CryptoError::MalformedMessage));
        for tag in [0_u8, 1, 4, 255] {
            assert_eq!(
                unframe(&[tag, 1, 2, 3]).err(),
                Some(CryptoError::MalformedMessage),
                "tag {tag}"
            );
        }
    }

    #[test]
    fn a_known_tag_with_a_garbage_body_is_malformed() {
        for tag in [TAG_SIGNAL_MESSAGE, TAG_PREKEY_MESSAGE] {
            assert_eq!(
                unframe(&[tag, 0, 0, 0]).err(),
                Some(CryptoError::MalformedMessage),
                "tag {tag}"
            );
        }
    }
}
