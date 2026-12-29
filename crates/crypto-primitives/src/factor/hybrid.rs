// SPDX-License-Identifier: AGPL-3.0-only
//! The factor of a hybrid kind (ADR 0008 sections 2.7 and 2.8): one chip gives
//! two results, a P-256 one and an ML-KEM-1024 one, and the factor needs both.
//!
//! `factor = HKDF-SHA256(salt = none, IKM = P-256 x (32) ‖ ML-KEM secret (32),
//! info = pigeon.factor.<kind>.v1 ‖ 0x00 ‖ ciphertext (1568), L = 32)`.
//!
//! The locator is read whole before the chip is asked, with the check of its
//! body ([`locator_check`]), so a damaged key file never reaches the chip. That
//! check is no input of the factor. Before HKDF each half
//! must be exactly 32 bytes by its own count and not all zero, and the two
//! halves must differ: no comparison branches on the bytes. At creation the
//! ML-KEM half must also be the secret this program encapsulated.

#[cfg(test)]
mod tests;

use pigeon_keys::kem::KemSharedSecret;
use pigeon_platform::keystore::hybrid::{
    CHECK_LEN, HALF_LEN, HalvesWritten, HybridLocator, PEER_POINT_LEN,
};
use pigeon_platform::keystore::{FactorKind, FactorSource, KeyLocator, RawOutput};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use super::{Factor, FactorFailure, expand, is_all_zero};

/// The label of `macos-se-hybrid`, the start of its HKDF `info` (ADR 0008
/// section 2.8).
const LABEL_MACOS_SE_HYBRID: &[u8] = b"pigeon.factor.macos-se-hybrid.v1";
/// The prefix of the check of a locator body (ADR 0008 section 2.10).
const LOCATOR_CHECK_PREFIX: &[u8] = b"pigeon.factor-macos-se-hybrid-locator.v1";
/// The byte between a label and what follows it. No label holds it, so the
/// ciphertext or the body can never be read as a part of the label.
const SEPARATOR: &[u8] = &[0x00];

/// The label of a hybrid `kind`; `None` for every other kind.
const fn label_of(kind: FactorKind) -> Option<&'static [u8]> {
    match kind {
        FactorKind::MacosSeHybrid => Some(LABEL_MACOS_SE_HYBRID),
        _ => None,
    }
}

/// The check at the end of a locator payload: `SHA-256(prefix ‖ 0x00 ‖ body)`,
/// where the body is every byte before the check (ADR 0008 section 2.10).
///
/// It has no key: it finds damage and proves no origin.
#[must_use]
pub fn locator_check(body: &[u8]) -> [u8; CHECK_LEN] {
    Sha256::new()
        .chain_update(LOCATOR_CHECK_PREFIX)
        .chain_update(SEPARATOR)
        .chain_update(body)
        .finalize()
        .into()
}

/// The factor of `source`'s hybrid kind, from the keys that `locator` names,
/// with the `peer` point of that kind.
///
/// # Errors
///
/// [`FactorFailure::WrongAdapter`] for a source of any other kind (not asked);
/// [`FactorFailure::Source`] with key loss for a malformed or damaged locator (not asked)
/// and as the adapter reports it; [`FactorFailure::AdapterFault`] for a half of
/// another length or of all zero bytes and for two equal halves;
/// [`FactorFailure::Internal`] never in practice.
pub fn derive(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    peer: &[u8; PEER_POINT_LEN],
) -> Result<Factor, FactorFailure> {
    derive_checked(source, locator, peer, None)
}

/// [`derive()`] for a new wrap: the ML-KEM half must also be `encapsulated`, the
/// secret this program made with the ciphertext of `locator`.
///
/// # Errors
///
/// As [`derive()`], and [`FactorFailure::AdapterFault`] for another ML-KEM half.
pub fn derive_for_creation(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    peer: &[u8; PEER_POINT_LEN],
    encapsulated: &KemSharedSecret,
) -> Result<Factor, FactorFailure> {
    derive_checked(source, locator, peer, Some(encapsulated))
}

/// The one derive of both entry points; `encapsulated` is the secret the ML-KEM
/// half must be, when this program knows it.
fn derive_checked(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    peer: &[u8; PEER_POINT_LEN],
    encapsulated: Option<&KemSharedSecret>,
) -> Result<Factor, FactorFailure> {
    let label = label_of(source.kind()).ok_or(FactorFailure::WrongAdapter)?;
    let locator = HybridLocator::decode(locator, locator_check)?;
    let mut raw = RawOutput::with_length(2 * HALF_LEN).ok_or(FactorFailure::Internal)?;
    let written = source.hybrid_raw_output(&locator, peer, &mut raw)?;
    check_halves(&raw, written, encapsulated)?;
    expand(&raw, &[label, SEPARATOR, locator.ciphertext()].concat())
}

/// ADR 0008 section 2.8 rule 2 for each half alone. Two equal halves are one
/// result written twice, and so no hybrid.
fn check_halves(
    raw: &RawOutput,
    written: HalvesWritten,
    encapsulated: Option<&KemSharedSecret>,
) -> Result<(), FactorFailure> {
    let whole = HalvesWritten {
        ecdh: HALF_LEN,
        kem: HALF_LEN,
    };
    let (ecdh, kem) = raw.bytes().split_at(HALF_LEN);
    if written != whole
        || is_all_zero(ecdh)
        || is_all_zero(kem)
        || bool::from(ecdh.ct_eq(kem))
        || encapsulated.is_some_and(|secret| !secret.matches(kem))
    {
        return Err(FactorFailure::AdapterFault);
    }
    Ok(())
}
