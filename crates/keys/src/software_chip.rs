// SPDX-License-Identifier: AGPL-3.0-only
//! The ML-KEM-1024 half of the software chip of the tests: one decapsulation by
//! libsignal over key bytes that the caller already holds. Compiled only for the
//! unit tests of this crate and with the `software-chip` feature, which no
//! product build enables.

use libsignal_protocol::kem;
use zeroize::Zeroizing;

use crate::error::{KeysError, internal};
use crate::kem::ML_KEM_1024_KEY_TYPE;

/// The shared secret that libsignal decapsulates from `ciphertext`, the 1568
/// bytes of FIPS 203, with the serialized ML-KEM-1024 `secret_key` (type byte
/// first). A changed ciphertext of that length gives the implicit-rejection
/// secret, not an error.
///
/// # Errors
///
/// [`KeysError::Internal`] for a key or a ciphertext libsignal does not read.
#[inline(never)]
pub fn decapsulated_secret(
    secret_key: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeysError> {
    let secret_key = kem::SecretKey::deserialize(secret_key).map_err(internal)?;
    let typed = [&[ML_KEM_1024_KEY_TYPE], ciphertext].concat();
    let shared = secret_key
        .decapsulate(&typed.into_boxed_slice())
        .map_err(internal)?;
    Ok(Zeroizing::new(shared.into_vec()))
}
