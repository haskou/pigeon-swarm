// SPDX-License-Identifier: AGPL-3.0-only
//! A software chip of a hybrid hardware key, as two functions: it makes a key and
//! gives the two results of one. It stands in for the hardware, not for
//! cryptography: each result is a real P-256 scalar multiplication or a real
//! ML-KEM-1024 decapsulation by libsignal. It keeps no key: each key file is the
//! software key itself, so a test can put the half of one key beside the half of
//! another. It is no factor source; each crate above puts its own around it.

use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::{NonZeroScalar, PublicKey};
use pigeon_keys::kem::generate_pair;
use pigeon_keys::software_chip::decapsulated_secret;
use pigeon_platform::keystore::RawOutput;
use pigeon_platform::keystore::hybrid::{HALF_LEN, HalvesWritten, HybridKey, HybridLocator};

use crate::random::{AbortingRng, fill};

/// A new key: its two key files and the ML-KEM-1024 public key.
///
/// # Panics
///
/// When libsignal makes no key pair.
#[must_use]
#[inline(never)]
#[expect(
    clippy::expect_used,
    reason = "test support only: a test without a key pair has nothing to go on with"
)]
pub fn new_key() -> HybridKey {
    let (public, secret) = generate_pair(&mut AbortingRng).expect("a key pair");
    let mut kem_public_key = Box::new([0; 1568]);
    kem_public_key.copy_from_slice(&public.as_bytes()[1..]);
    HybridKey {
        ecdh_key_file: new_scalar(),
        kem_key_file: secret.expose().to_vec(),
        kem_public_key,
    }
}

/// Writes the two results of the key of `locator` into `out`: `x(scalar * peer)`,
/// then the ML-KEM secret of its ciphertext. `None` for a key file that is no key.
///
/// # Panics
///
/// When `out` does not hold exactly the two halves.
#[must_use]
#[inline(never)]
pub fn write_halves(
    locator: &HybridLocator<'_>,
    peer: &[u8; 65],
    out: &mut RawOutput,
) -> Option<HalvesWritten> {
    let ecdh = software_ecdh(locator.ecdh_key_file(), peer)?;
    let kem = decapsulated_secret(locator.kem_key_file(), locator.ciphertext()).ok()?;
    let buffer = out.buffer_mut();
    assert_eq!(buffer.len(), 2 * HALF_LEN, "the buffer of the two halves");
    buffer[..HALF_LEN].copy_from_slice(&ecdh);
    buffer[HALF_LEN..].copy_from_slice(&kem);
    Some(HalvesWritten {
        ecdh: ecdh.len(),
        kem: kem.len(),
    })
}

/// The x coordinate of `scalar * peer`, 32 bytes big-endian; `None` for bytes
/// that are no P-256 scalar or no point.
pub(crate) fn software_ecdh(scalar: &[u8], peer: &[u8]) -> Option<Vec<u8>> {
    let scalar: &[u8; HALF_LEN] = scalar.try_into().ok()?;
    let scalar = NonZeroScalar::try_from(&scalar[..]).ok()?;
    let peer = PublicKey::from_sec1_bytes(peer).ok()?;
    let shared = (peer.to_projective() * *scalar)
        .to_affine()
        .to_sec1_point(false);
    Some(shared.as_bytes()[1..=HALF_LEN].to_vec())
}

fn new_scalar() -> Vec<u8> {
    loop {
        let mut bytes = [0; HALF_LEN];
        fill(&mut bytes);
        if NonZeroScalar::try_from(&bytes[..]).is_ok() {
            return bytes.to_vec();
        }
    }
}
