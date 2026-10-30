// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's prekey records, built from the key newtypes (PS-785). The
//! records keep the private key in a plain `Vec<u8>` that is not wiped on
//! drop, so they are built at accept only and nowhere else in the crate.

use libsignal_protocol::{
    GenericSignedPreKey as _, KeyPair, KyberPreKeyId, KyberPreKeyRecord, PreKeyId, PreKeyRecord,
    SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};

use super::{CurvePrivateKey, CurvePublicKey, KemPublicKey, KemSecretKey, SIGNATURE_LEN};
use crate::error::{CryptoError, internal};

/// The one-time prekey record for `id` and the pair `public`/`private`.
///
/// # Errors
///
/// [`CryptoError::Internal`] if libsignal refuses a key.
pub(crate) fn pre_key_record(
    id: PreKeyId,
    public: &CurvePublicKey,
    private: &CurvePrivateKey,
) -> Result<PreKeyRecord, CryptoError> {
    Ok(PreKeyRecord::new(id, &curve_pair(public, private)?))
}

/// The signed prekey record for `id`, created at `created`, with the identity
/// key's `signature` over `public`.
///
/// # Errors
///
/// [`CryptoError::Internal`] if libsignal refuses a key.
pub(crate) fn signed_pre_key_record(
    id: SignedPreKeyId,
    created: Timestamp,
    public: &CurvePublicKey,
    private: &CurvePrivateKey,
    signature: &[u8; SIGNATURE_LEN],
) -> Result<SignedPreKeyRecord, CryptoError> {
    Ok(SignedPreKeyRecord::new(
        id,
        created,
        &curve_pair(public, private)?,
        signature,
    ))
}

/// The Kyber prekey record for `id`, created at `created`, with the identity
/// key's `signature` over `public`.
///
/// # Errors
///
/// [`CryptoError::Internal`] if libsignal refuses a key.
pub(crate) fn kyber_pre_key_record(
    id: KyberPreKeyId,
    created: Timestamp,
    public: &KemPublicKey,
    secret: &KemSecretKey,
    signature: &[u8; SIGNATURE_LEN],
) -> Result<KyberPreKeyRecord, CryptoError> {
    let pair = kem::KeyPair::from_public_and_private(public.as_bytes(), secret.expose())
        .map_err(internal)?;
    Ok(KyberPreKeyRecord::new(id, created, &pair, signature))
}

/// libsignal's pair of two halves, which `from_public_and_private` pairs with
/// no check at all; the callers hold halves that already belong together.
fn curve_pair(public: &CurvePublicKey, private: &CurvePrivateKey) -> Result<KeyPair, CryptoError> {
    KeyPair::from_public_and_private(public.as_bytes(), private.expose()).map_err(internal)
}
