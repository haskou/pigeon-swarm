// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queue key with real SHA-256 (ADR 0021 section 2.7). The frozen
//! vectors, with an independent oracle, are in `tests/it/intro_queue_key_vectors.rs`.

use super::*;

const ACCOUNT: [u8; 32] = [0x42; 32];

#[test]
fn the_prefix_is_the_registered_25_ascii_bytes() {
    assert_eq!(INTRO_QUEUE_KEY_PREFIX, b"pigeon.intro-queue-key.v1");
    assert_eq!(INTRO_QUEUE_KEY_PREFIX.len(), 25);
}

#[test]
fn the_key_is_sha256_of_the_prefix_the_account_and_one_device_byte() {
    let mut input = b"pigeon.intro-queue-key.v1".to_vec();
    input.extend_from_slice(&ACCOUNT);
    input.push(3);
    assert_eq!(input.len(), 25 + 32 + 1);
    let expected: [u8; 32] = Sha256::digest(&input).into();
    assert_eq!(intro_queue_key(&ACCOUNT, 3).as_bytes(), &expected);
}

#[test]
fn the_same_inputs_give_the_same_key() {
    assert_eq!(intro_queue_key(&ACCOUNT, 1), intro_queue_key(&ACCOUNT, 1));
}

#[test]
fn another_device_id_gives_another_key() {
    assert_ne!(intro_queue_key(&ACCOUNT, 1), intro_queue_key(&ACCOUNT, 2));
    assert_ne!(intro_queue_key(&ACCOUNT, 0), intro_queue_key(&ACCOUNT, 255));
}

#[test]
fn every_account_bit_flip_gives_another_key() {
    let base = intro_queue_key(&ACCOUNT, 1);
    for bit in 0..256 {
        let mut account = ACCOUNT;
        account[bit / 8] ^= 1 << (bit % 8);
        assert_ne!(intro_queue_key(&account, 1), base, "bit {bit}");
    }
}

#[test]
fn the_key_differs_from_the_mailbox_id_hash_of_the_same_bytes() {
    // Domain separation: another registered prefix over the same tail is another value.
    let mut other = Sha256::new();
    other.update(b"pigeon.mailbox-id.v1");
    other.update(ACCOUNT);
    other.update([1_u8]);
    let other: [u8; 32] = other.finalize().into();
    assert_ne!(intro_queue_key(&ACCOUNT, 1).as_bytes(), &other);
}

#[test]
fn debug_shows_four_bytes_only() {
    let key = intro_queue_key(&ACCOUNT, 1);
    let bytes = key.as_bytes();
    let expected = format!(
        "IntroQueueKey({:02x}{:02x}{:02x}{:02x}..)",
        bytes[0], bytes[1], bytes[2], bytes[3]
    );
    assert_eq!(format!("{key:?}"), expected);
}
