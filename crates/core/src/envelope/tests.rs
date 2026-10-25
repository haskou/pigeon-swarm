// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the envelope layout (moved out of `envelope.rs` by PS-482).

use pigeon_crypto::seed::Seed;

use super::*;

fn identity_key() -> IdentityPublicKey {
    Seed::from_provisioning(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01")
        .unwrap()
        .identity()
        .unwrap()
        .public_key()
        .unwrap()
}

fn envelope() -> Envelope {
    Envelope {
        sender_identity: identity_key(),
        sender_device: DeviceId::new(3).unwrap(),
        ciphertext: vec![9, 8, 7],
    }
}

#[test]
fn the_identity_key_length_matches_the_crypto_crate() {
    assert_eq!(identity_key().serialize().len(), IDENTITY_KEY_BYTES);
}

#[test]
fn an_envelope_survives_encoding() {
    let decoded = Envelope::decode(&envelope().encode()).unwrap();
    assert_eq!(decoded.sender_identity, identity_key());
    assert_eq!(decoded.sender_device.get(), 3);
    assert_eq!(decoded.ciphertext, [9, 8, 7]);
}

#[test]
fn every_truncation_of_the_header_is_refused() {
    let bytes = envelope().encode();
    for length in 0..=ENVELOPE_HEADER_BYTES {
        assert_eq!(
            Envelope::decode(&bytes[..length]).err(),
            Some(EnvelopeError::Truncated),
            "length {length}"
        );
    }
}

#[test]
fn an_unknown_version_is_refused() {
    let mut bytes = envelope().encode();
    bytes[0] = 2;
    assert_eq!(
        Envelope::decode(&bytes).err(),
        Some(EnvelopeError::UnknownVersion)
    );
}

#[test]
fn a_non_canonical_identity_key_is_refused() {
    let mut bytes = envelope().encode();
    bytes[1] = 0x06;
    assert_eq!(
        Envelope::decode(&bytes).err(),
        Some(EnvelopeError::InvalidIdentityKey)
    );
}

/// PS-490 F9: the initiator device id is refused outside `1..=127` before
/// anything is rebuilt from it. The bounds themselves are 0 and 128.
#[test]
fn a_device_id_of_zero_is_refused() {
    let mut bytes = envelope().encode();
    bytes[ENVELOPE_HEADER_BYTES - 1] = 0;
    assert_eq!(
        Envelope::decode(&bytes).err(),
        Some(EnvelopeError::InvalidDeviceId)
    );
}

#[test]
fn a_device_id_of_128_is_refused() {
    let mut bytes = envelope().encode();
    bytes[ENVELOPE_HEADER_BYTES - 1] = 128;
    assert_eq!(
        Envelope::decode(&bytes).err(),
        Some(EnvelopeError::InvalidDeviceId)
    );
}

#[test]
fn the_first_and_the_last_device_id_are_accepted() {
    for id in [1_u8, 127] {
        let mut bytes = envelope().encode();
        bytes[ENVELOPE_HEADER_BYTES - 1] = id;
        assert_eq!(Envelope::decode(&bytes).unwrap().sender_device.get(), id);
    }
}

#[test]
fn a_ciphertext_past_the_session_limit_is_refused() {
    let mut bytes = envelope().encode();
    bytes.resize(ENVELOPE_HEADER_BYTES + MAX_CIPHERTEXT_BYTES + 1, 0);
    assert_eq!(
        Envelope::decode(&bytes).err(),
        Some(EnvelopeError::CiphertextTooLarge)
    );
}
