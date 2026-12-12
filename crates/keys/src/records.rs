// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's prekey records, built from the key newtypes. The
//! records keep the private key in a plain `Vec<u8>` that is not wiped on
//! drop, so they are built by the prekey stores of the adapter at accept only
//! and never leave the adapter.

use libsignal_protocol::{
    GenericSignedPreKey as _, KeyPair, KyberPreKeyRecord, PreKeyRecord, SignedPreKeyRecord, kem,
};

use crate::curve::{CurvePrivateKey, CurvePublicKey, SIGNATURE_LEN};
use crate::error::{KeysError, internal};
use crate::ids::{KyberPrekeyId, OneTimePrekeyId, PrekeyTimestamp, SignedPrekeyId};
use crate::kem::{KemPublicKey, KemSecretKey};

/// The one-time prekey record for `id` and the pair `public`/`private`.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal refuses a key.
pub(crate) fn pre_key_record(
    id: OneTimePrekeyId,
    public: &CurvePublicKey,
    private: &CurvePrivateKey,
) -> Result<PreKeyRecord, KeysError> {
    Ok(PreKeyRecord::new(
        id.to_libsignal(),
        &curve_pair(public, private)?,
    ))
}

/// The signed prekey record for `id`, created at `created`, with the identity
/// key's `signature` over `public`.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal refuses a key.
pub(crate) fn signed_pre_key_record(
    id: SignedPrekeyId,
    created: PrekeyTimestamp,
    public: &CurvePublicKey,
    private: &CurvePrivateKey,
    signature: &[u8; SIGNATURE_LEN],
) -> Result<SignedPreKeyRecord, KeysError> {
    Ok(SignedPreKeyRecord::new(
        id.to_libsignal(),
        created.to_libsignal(),
        &curve_pair(public, private)?,
        signature,
    ))
}

/// The Kyber prekey record for `id`, created at `created`, with the identity
/// key's `signature` over `public`.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal refuses a key.
pub(crate) fn kyber_pre_key_record(
    id: KyberPrekeyId,
    created: PrekeyTimestamp,
    public: &KemPublicKey,
    secret: &KemSecretKey,
    signature: &[u8; SIGNATURE_LEN],
) -> Result<KyberPreKeyRecord, KeysError> {
    let pair = kem::KeyPair::from_public_and_private(public.as_bytes(), secret.expose())
        .map_err(internal)?;
    Ok(KyberPreKeyRecord::new(
        id.to_libsignal(),
        created.to_libsignal(),
        &pair,
        signature,
    ))
}

/// libsignal's pair of two halves, which `from_public_and_private` pairs with
/// no check at all; the callers hold halves that already belong together.
fn curve_pair(public: &CurvePublicKey, private: &CurvePrivateKey) -> Result<KeyPair, KeysError> {
    KeyPair::from_public_and_private(public.as_bytes(), private.expose()).map_err(internal)
}
