// SPDX-License-Identifier: AGPL-3.0-only
//! The wrap keys of ADR 0002 section 2.6 and ADR 0008 section 2.9:
//! `pigeon.unlock.v1` (IKM `pw_key ‖ factor`), `pigeon.unlock.nopw.v1` (IKM
//! factor, salt per wrap) and `pigeon.unlock.pwonly.v1` (IKM `pw_key`), each
//! `HKDF-SHA256` to 32 bytes.
//!
//! Each mode has its own label and IKM length, so no two modes share a wrap
//! key; password-only is never `pigeon.unlock.v1` over a zero factor (ADR 0008
//! section 2.3 rule 6). The HKDF output goes from the locked block straight
//! into the purpose type of the key adapter, so no byte of a wrap key leaves
//! this module: the caller holds a [`WrapKey`] that only encrypts and
//! decrypts.

use core::fmt;

use pigeon_crypto_base::secret::Secret;
use pigeon_keys::aead::WrapKey;
use sha2::Sha256;

use crate::factor::{FACTOR_LEN, Factor};
use crate::password::{PW_KEY_LEN, PwKey, SALT_LEN};

/// `info` of the password-and-factor wrap key (ADR 0002 section 2.6).
const LABEL_UNLOCK: &[u8] = b"pigeon.unlock.v1";
/// `info` of the factor-only wrap key, desktop only (ADR 0002 section 2.6).
const LABEL_UNLOCK_NO_PASSWORD: &[u8] = b"pigeon.unlock.nopw.v1";
/// `info` of the password-only (tier T2) wrap key (ADR 0008 section 2.9).
const LABEL_UNLOCK_PASSWORD_ONLY: &[u8] = b"pigeon.unlock.pwonly.v1";

const WRAP_KEY_LEN: usize = 32;

/// HKDF refused the output length (unreachable for 32 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockError;

impl fmt::Display for UnlockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the wrap key derive refused its output length")
    }
}

impl std::error::Error for UnlockError {}

/// The wrap key of the password-and-factor mode.
///
/// # Errors
///
/// [`UnlockError`] never in practice (32 bytes is a valid HKDF length); typed
/// so that nothing panics.
pub fn password_and_factor(pw_key: &PwKey, factor: &Factor) -> Result<WrapKey, UnlockError> {
    password_and_factor_block(pw_key, factor).map(WrapKey::new)
}

/// The wrap key of the factor-only mode (desktop, tier T0).
///
/// # Errors
///
/// As [`password_and_factor`].
pub fn factor_only(factor: &Factor, salt: &[u8; SALT_LEN]) -> Result<WrapKey, UnlockError> {
    factor_only_block(factor, salt).map(WrapKey::new)
}

/// The wrap key of the password-only mode (tier T2).
///
/// # Errors
///
/// As [`password_and_factor`].
pub fn password_only(pw_key: &PwKey) -> Result<WrapKey, UnlockError> {
    password_only_block(pw_key).map(WrapKey::new)
}

/// The block of [`password_and_factor`]; the tests of this crate read it
/// before the handoff.
fn password_and_factor_block(
    pw_key: &PwKey,
    factor: &Factor,
) -> Result<Secret<[u8; WRAP_KEY_LEN]>, UnlockError> {
    let mut ikm = Secret::<[u8; PW_KEY_LEN + FACTOR_LEN]>::zeroed();
    let block = ikm.fill_in_place();
    block[..PW_KEY_LEN].copy_from_slice(pw_key.read());
    block[PW_KEY_LEN..].copy_from_slice(factor.read());
    expand(None, ikm.expose(), LABEL_UNLOCK)
}

/// The block of [`factor_only`].
fn factor_only_block(
    factor: &Factor,
    salt: &[u8; SALT_LEN],
) -> Result<Secret<[u8; WRAP_KEY_LEN]>, UnlockError> {
    expand(Some(salt), factor.read(), LABEL_UNLOCK_NO_PASSWORD)
}

/// The block of [`password_only`].
fn password_only_block(pw_key: &PwKey) -> Result<Secret<[u8; WRAP_KEY_LEN]>, UnlockError> {
    expand(None, pw_key.read(), LABEL_UNLOCK_PASSWORD_ONLY)
}

fn expand(
    salt: Option<&[u8]>,
    ikm: &[u8],
    label: &[u8],
) -> Result<Secret<[u8; WRAP_KEY_LEN]>, UnlockError> {
    let mut wrap_key = Secret::<[u8; WRAP_KEY_LEN]>::zeroed();
    hkdf::Hkdf::<Sha256>::new(salt, ikm)
        .expand(label, wrap_key.fill_in_place())
        .map_err(|_| UnlockError)?;
    Ok(wrap_key)
}

#[cfg(test)]
mod tests;
