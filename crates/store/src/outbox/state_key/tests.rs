// SPDX-License-Identifier: AGPL-3.0-only
//! The strict parse of the base key of a state, and that it prints no byte.

use pigeon_crypto::mothers;

use super::*;

#[test]
fn a_canonical_key_reads_back_to_its_33_bytes() {
    let key = mothers::device_auth_public_key().serialize();

    let state = StateBaseKey::from_bytes(&key).unwrap();

    assert_eq!(state.as_bytes(), &key);
    assert_eq!(state.as_bytes()[0], 0x05);
}

#[test]
fn bytes_that_are_not_one_canonical_key_are_refused() {
    let key = mothers::device_auth_public_key().serialize();
    let mut other_type = key;
    other_type[0] = 0x06;
    let mut high_bit = key;
    high_bit[32] |= 0x80;
    let zero = [0; BASE_KEY_BYTES];
    let mut low_order = zero;
    low_order[0] = 0x05;
    let long = [key.as_slice(), &[0]].concat();
    for (what, bytes) in [
        ("empty", [].as_slice()),
        ("one byte short", &key[..32]),
        ("one byte long", &long),
        ("another type byte", &other_type),
        ("a second encoding of the same point", &high_bit),
        ("all bytes zero", &zero),
        ("the point zero", &low_order),
    ] {
        assert_eq!(
            StateBaseKey::from_bytes(bytes).err(),
            Some(OutboxError::CopyInvalid.into()),
            "{what}"
        );
    }
}

#[test]
fn the_key_of_the_test_blob_is_canonical() {
    let sealed = SealedBlob::for_tests(&[1, 2]);

    assert_eq!(sealed.bytes, [1, 2]);
    assert_eq!(
        StateBaseKey::from_bytes(sealed.state.as_bytes()),
        Ok(sealed.state)
    );
}

#[test]
fn the_debug_output_of_a_key_holds_no_byte_of_it() {
    let state = SealedBlob::for_tests(&[1]).state;

    assert_eq!(format!("{state:?}"), "StateBaseKey(..)");
    assert_eq!(format!("{state:#?}"), "StateBaseKey(..)");
}
