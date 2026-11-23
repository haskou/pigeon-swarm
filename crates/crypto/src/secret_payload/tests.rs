// SPDX-License-Identifier: AGPL-3.0-only
//! The payload buffer: bounds, padding and the two encrypting exits. The exits
//! run on real libsignal sessions in `tests/it/write_grant.rs`.

use super::*;

#[test]
fn a_new_payload_is_empty_with_the_requested_capacity() {
    let payload = SecretPayload::with_capacity(100).expect("payload");
    assert!(payload.is_empty());
    assert_eq!(payload.len(), 0);
    assert_eq!(payload.capacity(), 100);
}

#[test]
fn a_capacity_above_the_session_plaintext_limit_is_refused() {
    assert!(SecretPayload::with_capacity(MAX_PLAINTEXT_BYTES).is_ok());
    assert_eq!(
        SecretPayload::with_capacity(MAX_PLAINTEXT_BYTES + 1).err(),
        Some(SecretPayloadError::CapacityTooLarge)
    );
}

#[test]
fn bytes_are_appended_in_order() {
    let mut payload = SecretPayload::with_capacity(8).expect("payload");
    payload.extend_from_slice(&[1, 2]).expect("fits");
    payload.extend_from_slice(&[3]).expect("fits");
    assert_eq!(payload.plaintext_for_tests(), [1, 2, 3]);
    assert_eq!(payload.len(), 3);
}

#[test]
fn a_write_past_the_capacity_is_refused_and_changes_nothing() {
    let mut payload = SecretPayload::with_capacity(4).expect("payload");
    payload.extend_from_slice(&[1, 2, 3]).expect("fits");
    assert_eq!(
        payload.extend_from_slice(&[4, 5]),
        Err(SecretPayloadError::Full)
    );
    assert_eq!(payload.plaintext_for_tests(), [1, 2, 3]);
    payload.extend_from_slice(&[4]).expect("exactly full");
    assert_eq!(payload.plaintext_for_tests(), [1, 2, 3, 4]);
}

#[test]
fn the_buffer_never_reallocates() {
    let mut payload = SecretPayload::with_capacity(64).expect("payload");
    let address = payload.plaintext_for_tests().as_ptr();
    for _ in 0..64 {
        payload.extend_from_slice(&[7]).expect("fits");
    }
    assert_eq!(payload.plaintext_for_tests().as_ptr(), address);
}

#[test]
fn padding_fills_with_zeros_up_to_the_total_length() {
    let mut payload = SecretPayload::with_capacity(8).expect("payload");
    payload.extend_from_slice(&[9, 9]).expect("fits");
    payload.pad_with_zeros_to(6).expect("pads");
    assert_eq!(payload.plaintext_for_tests(), [9, 9, 0, 0, 0, 0]);
    payload.pad_with_zeros_to(6).expect("already that long");
    assert_eq!(payload.len(), 6);
}

#[test]
fn padding_below_the_length_or_above_the_capacity_is_refused() {
    let mut payload = SecretPayload::with_capacity(8).expect("payload");
    payload.extend_from_slice(&[9, 9, 9]).expect("fits");
    assert_eq!(
        payload.pad_with_zeros_to(2),
        Err(SecretPayloadError::PaddingBelowLength)
    );
    assert_eq!(payload.pad_with_zeros_to(9), Err(SecretPayloadError::Full));
    assert_eq!(payload.plaintext_for_tests(), [9, 9, 9]);
}

#[test]
fn the_payload_is_zeroize_on_drop_storage() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(SecretPayload) -> Zeroizing<Vec<u8>> = |SecretPayload { bytes, capacity: _ }| bytes;
    assert_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
    assert_zeroize_on_drop::<SecretPayload>();
}

#[test]
fn every_error_has_a_message() {
    for error in [
        SecretPayloadError::CapacityTooLarge,
        SecretPayloadError::Full,
        SecretPayloadError::PaddingBelowLength,
    ] {
        assert_ne!(error.to_string(), "");
    }
}

#[test]
fn a_padding_past_the_capacity_is_refused_in_every_build() {
    let mut payload = SecretPayload::with_capacity(4).expect("payload");
    payload.extend_from_slice(&[1]).expect("fits");
    assert_eq!(payload.pad_with_zeros_to(5), Err(SecretPayloadError::Full));
    assert_eq!(payload.plaintext_for_tests(), [1]);
}

#[test]
fn a_pushed_byte_past_the_capacity_is_refused() {
    let mut payload = SecretPayload::with_capacity(1).expect("payload");
    payload.push(1).expect("fits");
    assert_eq!(payload.push(2), Err(SecretPayloadError::Full));
    assert_eq!(payload.plaintext_for_tests(), [1]);
}

#[test]
fn a_refused_overrun_leaves_the_buffer_where_it_was() {
    let mut payload = SecretPayload::with_capacity(3).expect("payload");
    let address = payload.plaintext_for_tests().as_ptr();
    payload.extend_from_slice(&[1, 2]).expect("fits");
    assert_eq!(
        payload.extend_from_slice(&[3, 4, 5, 6, 7, 8, 9, 10]),
        Err(SecretPayloadError::Full)
    );
    assert_eq!(payload.plaintext_for_tests().as_ptr(), address);
    assert_eq!(payload.remaining(), 1);
}

#[test]
fn a_length_that_overflows_the_sum_is_refused() {
    let mut payload = SecretPayload::with_capacity(8).expect("payload");
    payload.extend_from_slice(&[1]).expect("fits");
    assert_eq!(
        payload.pad_with_zeros_to(usize::MAX),
        Err(SecretPayloadError::Full)
    );
}
