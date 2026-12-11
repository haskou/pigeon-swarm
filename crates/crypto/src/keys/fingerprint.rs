// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's `Fingerprint`, the numeric safety number of two accounts (ADR 0001
//! section 2.11). Nothing outside this module calls `Fingerprint::new` or builds the
//! `IdentityKey` it takes.

use libsignal_protocol::{Fingerprint, IdentityKey};
use pigeon_crypto_base::account::ACCOUNT_ID_LEN;

use super::CurvePublicKey;
use crate::error::{CryptoError, internal};

/// One side of the number: a canonical identity key and the 32 raw bytes of its `AccountId`.
///
/// Both come from validated types (`IdentityPublicKey`, `AccountId`) and the identifier is a
/// fixed-size array, so the hash input of libsignal, which has no length prefix, is
/// unambiguous: 33 bytes of key and 32 bytes of identifier (ADR 0001 section 2.11).
pub(crate) struct Participant<'a> {
    /// The canonical identity key.
    pub(crate) key: &'a CurvePublicKey,
    /// The account identifier of the key.
    pub(crate) account_id: &'a [u8; ACCOUNT_ID_LEN],
}

/// The display string of libsignal's `Fingerprint` of `local` and `remote`: 60 digits, the
/// smaller half first, so both sides get the same string.
///
/// # Errors
///
/// [`CryptoError::Internal`] if libsignal refuses a value; the cause is dropped on purpose.
pub(crate) fn display_string(
    version: u32,
    iterations: u32,
    local: &Participant<'_>,
    remote: &Participant<'_>,
) -> Result<String, CryptoError> {
    let local_key = IdentityKey::new(local.key.to_libsignal_key().map_err(internal)?);
    let remote_key = IdentityKey::new(remote.key.to_libsignal_key().map_err(internal)?);
    Fingerprint::new(
        version,
        iterations,
        local.account_id,
        &local_key,
        remote.account_id,
        &remote_key,
    )
    .and_then(|fingerprint| fingerprint.display_string())
    .map_err(internal)
}
