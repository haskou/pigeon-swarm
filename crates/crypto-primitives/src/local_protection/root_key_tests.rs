// SPDX-License-Identifier: AGPL-3.0-only
//! The root key with real AES-256-GCM and real HKDF: the sealed layout, every
//! edited input refused, the AES key of the root key, the nonce of its wrap
//! against the OpenSSL row `wrap-nonce` of
//! `crates/crypto/tests/vectors/hedge_kat.txt`, and the root-key row.

use super::*;
use crate::random::hedge::planted;
use crate::test_support::{assert_zeroize_on_drop, unhex};

/// Bytes `start, start + 1, ..` (the vector inputs of `hedge_kat.txt`).
fn counting<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|index| start.wrapping_add(u8::try_from(index).expect("small")))
}

/// A row of `hedge_kat.txt`, computed by OpenSSL (`hedge_kat_openssl.sh`).
fn hedge_kat<const N: usize>(key: &str) -> [u8; N] {
    let text = include_str!("../../../crypto/tests/vectors/hedge_kat.txt");
    let prefix = format!("{key} = ");
    let mut rows = text.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    unhex(value)
}

/// An AES-256-GCM key of the given bytes.
fn wrap_key(bytes: [u8; ROOT_KEY_LEN]) -> WrapKey {
    let mut secret = Secret::<[u8; ROOT_KEY_LEN]>::zeroed();
    secret.fill_in_place().copy_from_slice(&bytes);
    WrapKey::new(secret)
}

/// The root key of the vectors, `20 21 .. 3f`.
fn vector_root_key() -> RootKey {
    RootKey::from_test_bytes(counting(0x20))
}

#[test]
fn a_sealed_root_key_opens_again_under_its_wrap_key_nonce_and_aad() {
    let root_key = vector_root_key();
    let key = wrap_key(counting(0x80));
    let nonce = counting::<NONCE_LEN>(0x40);
    let sealed = root_key.seal(&key, &nonce, b"wrap aad").expect("seal");
    assert_ne!(
        &sealed[..ROOT_KEY_LEN],
        root_key.test_bytes(),
        "the body is ciphertext"
    );
    let opened = RootKey::open(&key, &nonce, b"wrap aad", &sealed).expect("open");
    assert!(opened.same_as(&root_key));
    assert_eq!(opened.test_bytes(), &counting::<ROOT_KEY_LEN>(0x20));
}

#[test]
fn every_edited_input_of_a_sealed_root_key_is_refused() {
    let root_key = vector_root_key();
    let key = wrap_key(counting(0x80));
    let nonce = counting::<NONCE_LEN>(0x40);
    let sealed = root_key.seal(&key, &nonce, b"wrap aad").expect("seal");
    let refused =
        |key: &WrapKey, nonce: &[u8; NONCE_LEN], aad: &[u8], sealed: &[u8; SEALED_LEN]| {
            RootKey::open(key, nonce, aad, sealed).err()
        };
    let mut other_key = counting::<ROOT_KEY_LEN>(0x80);
    other_key[0] ^= 1;
    assert_eq!(
        refused(&wrap_key(other_key), &nonce, b"wrap aad", &sealed),
        Some(RootKeyError::TagMismatch),
        "key"
    );
    let mut other_nonce = nonce;
    other_nonce[11] ^= 1;
    assert_eq!(
        refused(&key, &other_nonce, b"wrap aad", &sealed),
        Some(RootKeyError::TagMismatch),
        "nonce"
    );
    assert_eq!(
        refused(&key, &nonce, b"wrap aae", &sealed),
        Some(RootKeyError::TagMismatch),
        "aad"
    );
    for at in [0, ROOT_KEY_LEN - 1, ROOT_KEY_LEN, SEALED_LEN - 1] {
        let mut edited = sealed;
        edited[at] ^= 1;
        assert_eq!(
            refused(&key, &nonce, b"wrap aad", &edited),
            Some(RootKeyError::TagMismatch),
            "byte {at}"
        );
    }
}

/// The AES key of a root key is the root key's own bytes: the seal of any
/// 32-byte body under it equals the seal under a key built from the same
/// bytes, and the root key sealed under its own AES key is that body.
#[test]
fn the_aead_key_of_a_root_key_is_made_of_its_own_bytes() {
    let root_key = vector_root_key();
    let nonce = counting::<NONCE_LEN>(0x40);
    let from_root = root_key
        .seal(&root_key.aead_key(), &nonce, b"aad")
        .expect("seal");
    let from_bytes = root_key
        .seal(&wrap_key(counting(0x20)), &nonce, b"aad")
        .expect("seal");
    assert_eq!(from_root, from_bytes);
    let other = RootKey::from_test_bytes(counting(0x21));
    assert_ne!(
        other.seal(&root_key.aead_key(), &nonce, b"aad"),
        Ok(from_root),
        "another body under the same key and nonce"
    );
}

/// ADR 0013 row 6: the nonce of a root-key wrap matches the OpenSSL row
/// `wrap-nonce`, for the planted `R` of the vectors.
#[test]
fn the_wrap_nonce_of_a_root_key_is_the_registered_derivation() {
    let preamble = [1_u8, 0x03, 0x20, 0x00];
    let mut header = vec![1_u8, 0x13];
    header.extend_from_slice(&262_144_u32.to_le_bytes());
    header.extend_from_slice(&3_u32.to_le_bytes());
    header.extend_from_slice(&4_u32.to_le_bytes());
    header.extend_from_slice(&counting::<16>(0));
    let wrap_aad = [header.as_slice(), &preamble].concat();
    let hedge_key = HedgeKey::from_test_bytes(counting(0x60));
    let nonce = planted(counting(0xa0), || {
        vector_root_key().wrap_nonce(&hedge_key, &wrap_aad)
    })
    .expect("shape");
    assert_eq!(nonce, hedge_kat("wrap-nonce"));
    let too_long = vec![0_u8; usize::from(u16::MAX) + 1];
    assert_eq!(
        vector_root_key().wrap_nonce(&hedge_key, &too_long),
        Err(ShapeError),
        "an AAD that its prefix cannot say is refused"
    );
}

/// ADR 0013 row 3: the hedged root key matches the OpenSSL row `root-key`, and
/// the unhedged one is a fresh draw that is not that value.
#[test]
fn the_root_key_rows_are_the_hedged_derivation_and_the_aborting_draw() {
    let seed = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
    let context: [u8; PROCESS_CONTEXT_LEN] = [
        &1_792_800_000_123_u64.to_be_bytes()[..],
        &5_u64.to_be_bytes()[..],
    ]
    .concat()
    .try_into()
    .expect("length");
    let hedged = planted(counting(0xa0), || RootKey::generate_hedged(seed, &context));
    assert_eq!(hedged.test_bytes(), &hedge_kat::<ROOT_KEY_LEN>("root-key"));
    let drawn = planted(counting(0xa0), RootKey::generate);
    assert!(!drawn.same_as(&hedged));
    assert!(!RootKey::generate().same_as(&RootKey::generate()));
}

#[test]
fn the_root_key_zeroizes_and_names_its_field() {
    const _: fn(RootKey) -> Secret<[u8; ROOT_KEY_LEN]> = |RootKey(secret)| secret;
    assert_zeroize_on_drop::<RootKey>();
    assert_eq!(size_of::<RootKey>(), size_of::<usize>());
    assert_eq!(
        RootKeyError::TagMismatch.to_string(),
        "the root key does not authenticate"
    );
    assert_eq!(
        RootKeyError::Internal.to_string(),
        "an internal root key step failed"
    );
}
