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
//! refused, and the size limit is checked by the caller before this runs. The
//! body is parsed and serialized by the key adapter (`keys::message`).

use crate::error::CryptoError;
use crate::error::keys_error;
use pigeon_keys::message::{CiphertextKind, SignalCiphertext};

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
pub(crate) fn frame(message: &SignalCiphertext) -> Result<Vec<u8>, CryptoError> {
    let tag = match message.kind() {
        Some(CiphertextKind::Ratchet) => TAG_SIGNAL_MESSAGE,
        Some(CiphertextKind::SessionStart) => TAG_PREKEY_MESSAGE,
        None => return Err(CryptoError::Internal),
    };
    let body = message.body();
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
pub(crate) fn unframe(input: &[u8]) -> Result<SignalCiphertext, CryptoError> {
    let (tag, body) = input.split_first().ok_or(CryptoError::MalformedMessage)?;
    let kind = match *tag {
        TAG_SIGNAL_MESSAGE => CiphertextKind::Ratchet,
        TAG_PREKEY_MESSAGE => CiphertextKind::SessionStart,
        _ => return Err(CryptoError::MalformedMessage),
    };
    SignalCiphertext::parse(kind, body).map_err(keys_error)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::clock::tests::clock_at_millis;
    use crate::device::DeviceId;
    use crate::prekeys::generate_prekeys_with_registration_id;
    use crate::registration_id::RegistrationId;
    use crate::session::Session;

    /// libsignal's `CiphertextMessageType` numbers, written out: a round trip
    /// reads the same constants it wrote, so only literals catch two swapped
    /// tags.
    const WHISPER: u8 = 2;
    const PRE_KEY: u8 = 3;

    /// A real session start from account A to account B and B's reply: the
    /// first message is libsignal's `PreKeySignalMessage` and starts with 3, the
    /// reply is a `SignalMessage` and starts with 2, and each tag unframes to
    /// the message it names.
    #[test]
    fn a_frame_starts_with_the_libsignal_type_number_of_its_message() {
        let alice = crate::mothers::seed_a()
            .expect("test seed")
            .identity()
            .expect("identity");
        let bob = crate::mothers::seed_b()
            .expect("test seed")
            .identity()
            .expect("identity");
        let alice_keys = crate::mothers::account_keys_a().expect("keys");
        let bob_keys = crate::mothers::account_keys_b().expect("keys");
        let (alice_device, bob_device) = (
            DeviceId::new(1).expect("valid id"),
            DeviceId::new(2).expect("valid id"),
        );
        let clock = || Arc::new(clock_at_millis(1_700_000_000_000));
        let (bob_bundle, bob_prekeys) = generate_prekeys_with_registration_id(
            &bob,
            bob_device,
            RegistrationId::generate(),
            clock().as_ref(),
        )
        .expect("prekeys");
        let mut at_alice = Session::initiate_unbound_for_test(
            &alice,
            &alice_keys,
            alice_device,
            RegistrationId::generate(),
            bob_keys.account_id().as_bytes(),
            &bob_bundle,
            clock(),
        );
        let first = at_alice.encrypt_unguarded_for_test(b"first");
        let mut at_bob = Session::accept_unbound_for_test(
            &bob,
            bob_keys.account_id().as_bytes(),
            &bob_prekeys,
            &alice_keys,
            alice_device,
            clock(),
        );
        assert_eq!(at_bob.decrypt_unguarded_for_test(&first), b"first");
        let reply = at_bob.encrypt_unguarded_for_test(b"reply");

        assert_eq!(first[0], PRE_KEY);
        let first_message = unframe(&first).expect("unframes");
        assert_eq!(first_message.kind(), Some(CiphertextKind::SessionStart));
        assert_eq!(frame(&first_message).expect("frames"), first);
        assert_eq!(reply[0], WHISPER);
        let reply_message = unframe(&reply).expect("unframes");
        assert_eq!(reply_message.kind(), Some(CiphertextKind::Ratchet));
        assert_eq!(frame(&reply_message).expect("frames"), reply);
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
