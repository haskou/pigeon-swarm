// SPDX-License-Identifier: AGPL-3.0-only
//! The two computations of the start-up self-test that only this crate can make
//! (ADR 0001 section 2.15): an X25519 agreement and an ML-KEM-1024
//! decapsulation, through the libsignal calls of a session.
//!
//! Neither function takes an argument, and the inputs are published test
//! vectors, so the outputs are public and no key of a user can enter. The
//! expected values and the verdict are in `pigeon_crypto::self_test`.

use libsignal_protocol::kem;
use pigeon_crypto_base::secret::Secret;

use crate::curve::{CurvePrivateKey, CurvePublicKey, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN};
use crate::kem::ML_KEM_1024_KEY_TYPE;

mod ml_kem_1024;

/// Length of a shared secret of both algorithms.
const SHARED_SECRET_LEN: usize = 32;

/// RFC 7748 section 6.1: the private key `a` of Alice.
const ALICE_PRIVATE_KEY: [u8; PRIVATE_KEY_LEN] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];

/// RFC 7748 section 6.1: the public key `K_B` of Bob, after the type byte.
const BOB_PUBLIC_KEY: [u8; PUBLIC_KEY_LEN] = [
    0x05, 0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35,
    0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b,
    0x4f,
];

/// The serialized public key of Alice and the shared secret of Alice and Bob
/// (RFC 7748 section 6.1). `None` when a step refuses its input, which is a
/// failed self-test.
#[must_use]
pub fn agreement() -> Option<([u8; PUBLIC_KEY_LEN], [u8; SHARED_SECRET_LEN])> {
    let mut scalar = Secret::zeroed();
    scalar.fill_in_place().copy_from_slice(&ALICE_PRIVATE_KEY);
    let private_key = CurvePrivateKey::new(scalar);
    let public_key = private_key.public_key().ok()?;
    let peer = CurvePublicKey::from_serialized(&BOB_PUBLIC_KEY).ok()?;
    let shared_secret = private_key
        .to_libsignal_key()
        .ok()?
        .calculate_agreement(&peer.to_libsignal_key().ok()?)
        .ok()?;
    Some((
        public_key.serialize(),
        shared_secret.as_ref().try_into().ok()?,
    ))
}

/// The shared secrets of the NIST ACVP decapsulation case: first of its
/// ciphertext, then of the same ciphertext with one bit changed, which ML-KEM
/// answers with another secret and no error (FIPS 203 algorithm 18). `None`
/// when a step refuses its input, which is a failed self-test.
#[must_use]
pub fn decapsulation() -> Option<[[u8; SHARED_SECRET_LEN]; 2]> {
    let key = kem::SecretKey::deserialize(&typed(&ml_kem_1024::DECAPSULATION_KEY)).ok()?;
    let mut ciphertext = typed(&ml_kem_1024::CIPHERTEXT).into_boxed_slice();
    let accepted = key.decapsulate(&ciphertext).ok()?;
    *ciphertext.last_mut()? ^= 0b10;
    let refused = key.decapsulate(&ciphertext).ok()?;
    Some([
        accepted.as_ref().try_into().ok()?,
        refused.as_ref().try_into().ok()?,
    ])
}

/// `body` after libsignal's type byte of ML-KEM-1024.
fn typed(body: &[u8]) -> Vec<u8> {
    [&[ML_KEM_1024_KEY_TYPE], body].concat()
}

#[cfg(test)]
mod tests;
