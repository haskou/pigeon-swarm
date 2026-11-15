// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the envelope layout (moved out of `envelope.rs` by PS-482). The
//! keys and the claim are the ones of test account A (`pigeon_crypto::mothers`).

use pigeon_crypto::mothers;

use super::*;

fn identity_key() -> IdentityPublicKey {
    *mothers::account_keys_a().unwrap().identity_public_key()
}

/// The claim an honest sender A writes: its own `pq_key_hash`.
fn claim() -> ClaimedPqKeyHash {
    ClaimedPqKeyHash::from_bytes(*mothers::account_keys_a().unwrap().pq_key_hash().as_bytes())
}

fn envelope() -> Envelope {
    Envelope {
        sender_identity: identity_key(),
        sender_claim: claim(),
        sender_device: DeviceId::new(3).unwrap(),
        ciphertext: vec![9, 8, 7],
    }
}

#[test]
fn the_identity_key_length_matches_the_crypto_crate() {
    assert_eq!(identity_key().serialize().len(), IDENTITY_KEY_BYTES);
}

/// ADR 0011 section 2.6: `0x02` ‖ identity key 33 ‖ claim 32 ‖ device id 1 ‖
/// ciphertext, at fixed offsets.
#[test]
fn the_header_is_67_bytes_at_fixed_offsets() {
    assert_eq!(ENVELOPE_HEADER_BYTES, 67);
    let bytes = envelope().encode();
    assert_eq!(bytes.len(), 67 + 3);
    assert_eq!(bytes[0], 0x02);
    assert_eq!(bytes[1..34], identity_key().serialize());
    assert_eq!(&bytes[34..66], claim().as_bytes());
    assert_eq!(bytes[66], 3);
    assert_eq!(bytes[67..], [9, 8, 7]);
}

#[test]
fn an_envelope_survives_encoding() {
    let decoded = Envelope::decode(&envelope().encode()).unwrap();
    assert_eq!(decoded.sender_identity, identity_key());
    assert_eq!(decoded.sender_claim, claim());
    assert_eq!(decoded.sender_device.get(), 3);
    assert_eq!(decoded.ciphertext, [9, 8, 7]);
}

/// The claim is read from its own 32 bytes: a flip in any one of them is
/// another claim, and the identity key and the device id do not move.
#[test]
fn every_claim_byte_is_read_from_its_offset() {
    let honest = envelope().encode();
    for offset in CLAIM_OFFSET..DEVICE_OFFSET {
        let mut bytes = honest.clone();
        bytes[offset] ^= 0x01;
        let decoded = Envelope::decode(&bytes).unwrap();
        let mut expected = *claim().as_bytes();
        expected[offset - CLAIM_OFFSET] ^= 0x01;
        assert_eq!(
            decoded.sender_claim.as_bytes(),
            &expected,
            "offset {offset}"
        );
        assert_eq!(decoded.sender_identity, identity_key(), "offset {offset}");
        assert_eq!(decoded.sender_device.get(), 3, "offset {offset}");
    }
}

#[test]
fn every_header_shorter_than_67_bytes_is_truncated() {
    let bytes = envelope().encode();
    for length in 0..67 {
        assert_eq!(
            Envelope::decode(&bytes[..length]).err(),
            Some(EnvelopeError::Truncated),
            "length {length}"
        );
    }
}

#[test]
fn a_header_without_ciphertext_is_truncated() {
    let bytes = envelope().encode();
    assert_eq!(
        Envelope::decode(&bytes[..67]).err(),
        Some(EnvelopeError::Truncated)
    );
}

/// A real version 1 encoding (`0x01` ‖ identity key 33 ‖ device id 1 ‖
/// ciphertext, no claim), long enough to pass the length split, is refused by
/// its version byte and never read under the v2 layout, where its device id
/// and ciphertext would be taken for a claim. The byte the v2 layout would read
/// as a device id is a valid one, so only the version check refuses it.
#[test]
fn an_envelope_with_the_v1_layout_is_refused_with_unknown_version() {
    let mut v1 = vec![0x01];
    v1.extend_from_slice(&identity_key().serialize());
    v1.push(3);
    v1.extend_from_slice(&[5; 64]);
    assert!(v1.len() > ENVELOPE_HEADER_BYTES);
    assert_eq!(v1[DEVICE_OFFSET], 5);
    assert_eq!(
        Envelope::decode(&v1).err(),
        Some(EnvelopeError::UnknownVersion)
    );
}

#[test]
fn every_version_but_2_is_refused() {
    for version in [0_u8, 1, 3, 0xff] {
        let mut bytes = envelope().encode();
        bytes[0] = version;
        assert_eq!(
            Envelope::decode(&bytes).err(),
            Some(EnvelopeError::UnknownVersion),
            "version {version}"
        );
    }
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

#[test]
fn a_ciphertext_at_the_session_limit_is_accepted() {
    let mut bytes = envelope().encode();
    bytes.resize(ENVELOPE_HEADER_BYTES + MAX_CIPHERTEXT_BYTES, 0);
    assert_eq!(
        Envelope::decode(&bytes).unwrap().ciphertext.len(),
        MAX_CIPHERTEXT_BYTES
    );
}

/// The temporary linking sender's marker is the one all-zero claim (ADR 0025
/// section 2.8.4), and with A's identity key it names another account than A.
#[test]
fn the_temporary_sender_claim_is_32_zero_bytes_and_names_no_real_account() {
    assert_eq!(TEMPORARY_SENDER_CLAIM.as_bytes(), &[0; 32]);
    let keys = mothers::account_keys_a().unwrap();
    assert_ne!(
        &TEMPORARY_SENDER_CLAIM.claimed_account(keys.identity_public_key()),
        keys.account_id()
    );
}
