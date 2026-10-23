// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock labels and wrap keys (ADR 0002 section 2.6, ADR 0008 section 2.9).
//!
//! ```text
//! pigeon.unlock.v1        IKM = pw_key ‖ factor (64 B)  salt = none
//! pigeon.unlock.nopw.v1   IKM = factor (32 B)           salt = the 16-byte per-wrap salt
//! pigeon.unlock.pwonly.v1 IKM = pw_key (32 B)           salt = none
//! wrap_key = HKDF-Expand(HKDF-Extract(salt, IKM), label, 32), SHA-256
//! ```
//!
//! Each mode has its own label and IKM length, so no two modes can share a
//! wrap key; in particular password-only is never `pigeon.unlock.v1` over a
//! zero factor (ADR 0008 section 2.3 rule 6). The mode/kind check of ADR 0008
//! section 2.9 runs before any of these (`local_protection`), so a web reader
//! never reaches the factor-only key. `hkdf` state wiping is as read in
//! `crate::derive` (ADR 0001 rule 10): the HMAC states are wiped on drop, one
//! stack copy of the PRK and of the last block stays.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::derivation::PW_KEY_LEN;
use super::header::SALT_LEN;
use crate::error::KdfError;

/// `info` of the password-and-factor wrap key (ADR 0002 section 2.6).
pub(crate) const LABEL_UNLOCK: &[u8] = b"pigeon.unlock.v1";
/// `info` of the factor-only wrap key, desktop only (ADR 0002 section 2.6).
pub(crate) const LABEL_UNLOCK_NO_PASSWORD: &[u8] = b"pigeon.unlock.nopw.v1";
/// `info` of the password-only (tier T2) wrap key (ADR 0008 section 2.9).
pub(crate) const LABEL_UNLOCK_PASSWORD_ONLY: &[u8] = b"pigeon.unlock.pwonly.v1";

/// Length of a factor (ADR 0002 section 2.6, ADR 0008 section 2.1).
pub(crate) const FACTOR_LEN: usize = 32;
/// Length of a wrap key: an AES-256 key.
pub(crate) const WRAP_KEY_LEN: usize = 32;

/// The wrap key of the password-and-factor mode.
///
/// # Errors
///
/// [`KdfError::Internal`] never in practice (32 bytes is a valid HKDF
/// length); typed so that nothing panics.
pub(crate) fn password_and_factor(
    pw_key: &[u8; PW_KEY_LEN],
    factor: &[u8; FACTOR_LEN],
) -> Result<Zeroizing<[u8; WRAP_KEY_LEN]>, KdfError> {
    let mut ikm = Zeroizing::new([0_u8; PW_KEY_LEN + FACTOR_LEN]);
    ikm[..PW_KEY_LEN].copy_from_slice(pw_key);
    ikm[PW_KEY_LEN..].copy_from_slice(factor);
    expand(None, &ikm[..], LABEL_UNLOCK)
}

/// The wrap key of the factor-only mode (desktop, tier T0).
///
/// # Errors
///
/// As [`password_and_factor`].
pub(crate) fn factor_only(
    factor: &[u8; FACTOR_LEN],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; WRAP_KEY_LEN]>, KdfError> {
    expand(Some(salt), factor, LABEL_UNLOCK_NO_PASSWORD)
}

/// The wrap key of the password-only mode (tier T2).
///
/// # Errors
///
/// As [`password_and_factor`].
pub(crate) fn password_only(
    pw_key: &[u8; PW_KEY_LEN],
) -> Result<Zeroizing<[u8; WRAP_KEY_LEN]>, KdfError> {
    expand(None, pw_key, LABEL_UNLOCK_PASSWORD_ONLY)
}

fn expand(
    salt: Option<&[u8]>,
    ikm: &[u8],
    label: &[u8],
) -> Result<Zeroizing<[u8; WRAP_KEY_LEN]>, KdfError> {
    let mut wrap_key = Zeroizing::new([0_u8; WRAP_KEY_LEN]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(label, &mut wrap_key[..])
        .map_err(|_| KdfError::Internal)?;
    Ok(wrap_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_labels_are_the_registered_ascii_strings() {
        assert_eq!(LABEL_UNLOCK, b"pigeon.unlock.v1");
        assert_eq!(LABEL_UNLOCK.len(), 16);
        assert_eq!(LABEL_UNLOCK_NO_PASSWORD, b"pigeon.unlock.nopw.v1");
        assert_eq!(LABEL_UNLOCK_PASSWORD_ONLY, b"pigeon.unlock.pwonly.v1");
        assert_eq!(LABEL_UNLOCK_PASSWORD_ONLY.len(), 23);
    }

    /// ADR 0008 section 2.3 rule 6, test
    /// `password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor`.
    #[test]
    fn password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor() {
        let pw_key = [0x5a_u8; PW_KEY_LEN];
        let password_only = password_only(&pw_key).expect("hkdf");
        let zero_factor = password_and_factor(&pw_key, &[0_u8; FACTOR_LEN]).expect("hkdf");
        assert_ne!(*password_only, *zero_factor);
        let factor_only = factor_only(&pw_key, &[0_u8; SALT_LEN]).expect("hkdf");
        assert_ne!(*password_only, *factor_only);
    }
}
