// SPDX-License-Identifier: AGPL-3.0-only
//! The keystore factor (ADR 0008 sections 2.7 and 2.8): `crypto` computes the
//! kind's input and asks `pigeon_crypto_primitives::factor` to ask the
//! `pigeon-platform` adapter for the raw output, check it and make the 32-byte
//! [`Factor`] with HKDF (`pigeon.factor.<kind>.v1`). Rules of ADR 0008: the
//! input (peer point, HMAC message, RSA digest) is computed here at every call,
//! never stored, read or taken from `platform` (section 2.8 rule 3); the raw
//! output is read, its length and all-zero checked and hashed only in the
//! primitive layer (rule 2); an adapter of another kind is `WrongAdapter`, and
//! no other kind is tried (section 2.7 rule 4); at creation the two factors
//! must be equal in constant time (section 2.8 rule 2), and the ML-KEM half of a
//! hybrid kind must be the encapsulated secret. [`Factor`] holds the
//! primitive layer's locked block with no `Debug`, `Display`, `Clone`,
//! `Serialize` or public byte getter; only `kdf/combine.rs` reads it. This file
//! is held by its digest in `tests/capability_files.txt`. Inputs per kind: ADR
//! 0008 section 2.10.2, `factor.rs`.

#[cfg(test)]
pub(crate) use crate::factor_construction::{
    LINUX_TPM_INPUT, WINDOWS_TPM_PEER_DST, WINDOWS_TPM_RSA_INPUT, peer_point,
};
#[cfg(test)]
mod hybrid_tests;
#[cfg(test)]
pub(crate) mod test_chip;
#[cfg(test)]
pub(crate) mod test_source;
#[cfg(test)]
mod tests;

use pigeon_crypto_primitives::factor::{self as primitive, FactorFailure};
use pigeon_keys::kem::KemSharedSecret;
use pigeon_platform::keystore::{
    FactorKind, FactorSource, FactorSourceError, KeyLocator, KeyLossReason, T1Value,
    TemporaryReason,
};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

use crate::factor_construction::{Construction, hybrid_peer_dst, hybrid_peer_point};
use crate::kdf::combine::CombineUse;

/// The 32-byte keystore factor of ADR 0008 section 2.7, the input of the
/// unlock labels `pigeon.unlock.v1` and `pigeon.unlock.nopw.v1` (ADR 0002
/// section 2.6).
///
/// A secret type: zeroized on drop, no `Debug`, `Display`, `Clone`,
/// `Serialize` or byte getter; it is used only inside this crate.
pub struct Factor(primitive::Factor);

impl ZeroizeOnDrop for Factor {}

impl Factor {
    /// The primitive layer's factor, for the wrap key: only `kdf/combine.rs`
    /// can make the permission.
    pub(crate) fn read(&self, _permission: CombineUse) -> &primitive::Factor {
        &self.0
    }

    /// Constant-time equality (the creation check of ADR 0008 section 2.8
    /// rule 2).
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.0.same_as(&other.0)
    }

    /// The bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn test_bytes(&self) -> &[u8; 32] {
        self.0.test_bytes()
    }

    /// A factor of the given bytes, for the tests of the wrap engine.
    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: [u8; 32]) -> Self {
        Self(primitive::Factor::from_test_bytes(bytes))
    }
}

/// Why no keystore factor could be made (ADR 0008 sections 2.3 rule 1, 2.7
/// and 2.8 rule 2), in the two classes the UI tells apart.
///
/// Carries no byte of a raw output, a factor or a locator. An adapter fault
/// (a raw output or a half of the wrong length or of all zero bytes, two equal
/// halves, two different factors at creation) is a temporary failure with the reason
/// [`TemporaryReason::AdapterFault`], never key loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FactorError {
    /// The device key is gone: the user restores from the seed.
    #[error("the device key is unavailable; restore from your seed")]
    KeyLost(KeyLossReason),
    /// The key store is not available right now, or the adapter is faulty or
    /// of another kind: the user retries; nothing is changed or removed.
    #[error("the key store is not available right now")]
    Temporary(TemporaryReason),
    /// An internal step failed (unreachable in practice: `hash_to_curve` and a
    /// 32-byte HKDF output cannot fail on the fixed inputs).
    #[error("an internal cryptographic operation failed")]
    Internal,
}

impl FactorError {
    /// Whether the key is lost (restore from the seed) rather than
    /// temporarily unavailable (ADR 0008 section 2.3 rule 1).
    #[must_use]
    pub const fn is_key_loss(&self) -> bool {
        matches!(self, Self::KeyLost(_))
    }
}

impl From<FactorSourceError> for FactorError {
    fn from(error: FactorSourceError) -> Self {
        match error {
            FactorSourceError::KeyLost(reason) => Self::KeyLost(reason),
            FactorSourceError::Temporary(reason) => Self::Temporary(reason),
        }
    }
}

/// The error of the primitive layer in the two classes of the UI.
fn failure(error: FactorFailure) -> FactorError {
    match error {
        FactorFailure::Source(error) => error.into(),
        FactorFailure::WrongAdapter => WRONG_ADAPTER,
        FactorFailure::AdapterFault => ADAPTER_FAULT,
        FactorFailure::Internal => FactorError::Internal,
    }
}

/// The factor of `source`'s kind, from the key that `locator` names (ADR 0008
/// section 2.7).
///
/// # Errors
///
/// [`FactorError::KeyLost`] or [`FactorError::Temporary`] as the adapter
/// reports them; [`FactorError::Temporary`] with
/// [`TemporaryReason::WrongAdapter`] for a source of kind `none` or of a kind
/// this build does not know, and with [`TemporaryReason::AdapterFault`] for a
/// raw output that the primitive layer refuses (no HKDF runs then);
/// [`FactorError::Internal`] never in practice.
pub fn derive_factor(
    source: &dyn FactorSource,
    locator: &KeyLocator,
) -> Result<Factor, FactorError> {
    if let Some(peer) = hybrid_peer_point(source.kind())? {
        return primitive::hybrid::derive(source, locator, &peer)
            .map(Factor)
            .map_err(failure);
    }
    let construction = Construction::of(source.kind()).ok_or(WRONG_ADAPTER)?;
    let input = construction.prepare_input()?;
    primitive::derive(source, locator, input.as_hardware_input())
        .map(Factor)
        .map_err(failure)
}

/// [`derive_factor`] for a wrap whose header names `expected` (ADR 0008
/// section 2.7 rule 4): a source of another kind is refused before it is
/// asked for anything.
pub(crate) fn derive_factor_of_kind(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    expected: FactorKind,
) -> Result<Factor, FactorError> {
    require_kind(source, expected)?;
    derive_factor(source, locator)
}

/// Whether a key of `kind` is two keys of one chip, a P-256 one and an
/// ML-KEM-1024 one (ADR 0008 section 2.8).
pub(crate) const fn is_hybrid(kind: FactorKind) -> bool {
    hybrid_peer_dst(kind).is_some()
}

/// The factor for a new wrap under a key that was there before (a T1 item, a
/// key of a kind with one result).
pub(crate) fn derive_factor_for_creation(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    expected: FactorKind,
) -> Result<Factor, FactorError> {
    asked_twice(|| derive_factor_of_kind(source, locator, expected))
}

/// The factor for a new wrap under a hybrid key just made: each time the ML-KEM
/// half must be `encapsulated`, the secret this program made for that key. Two
/// equal answers alone do not prove the right key, because ML-KEM answers a
/// wrong key or ciphertext with another secret and no error.
pub(crate) fn derive_hybrid_factor_for_creation(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    expected: FactorKind,
    encapsulated: &KemSharedSecret,
) -> Result<Factor, FactorError> {
    require_kind(source, expected)?;
    let peer = hybrid_peer_point(expected)?.ok_or(WRONG_ADAPTER)?;
    asked_twice(|| {
        primitive::hybrid::derive_for_creation(source, locator, &peer, encapsulated)
            .map(Factor)
            .map_err(failure)
    })
}

/// Asks twice; the two factors must be equal in constant time (ADR 0008 section
/// 2.8 rule 2, determinism at creation).
fn asked_twice(ask: impl Fn() -> Result<Factor, FactorError>) -> Result<Factor, FactorError> {
    let first = ask()?;
    let second = ask()?;
    if first.same_as(&second) {
        Ok(first)
    } else {
        Err(ADAPTER_FAULT)
    }
}

/// The factor of a T1 value that `crypto` drew (ADR 0008 section 2.7 rule 3),
/// computed before the store adapter is given the value: the checks of a raw
/// output (exact length, all zero refused, section 2.8 rule 2: "the same check
/// runs on the T1 value at creation") and the HKDF of the `os-keychain`
/// label. The T1 set-up refuses an all-zero value with it before anything is
/// stored, and then requires the stored value to read back as this factor.
pub(crate) fn t1_factor(value: &T1Value) -> Result<Factor, FactorError> {
    primitive::of_t1_value(value).map(Factor).map_err(failure)
}

/// Refuses a source whose kind is not `expected` (ADR 0008 section 2.7 rule
/// 4): a wrong build or platform, a temporary failure.
pub(crate) fn require_kind(
    source: &dyn FactorSource,
    expected: FactorKind,
) -> Result<(), FactorError> {
    if source.kind() == expected {
        Ok(())
    } else {
        Err(WRONG_ADAPTER)
    }
}

const WRONG_ADAPTER: FactorError = FactorError::Temporary(TemporaryReason::WrongAdapter);
const ADAPTER_FAULT: FactorError = FactorError::Temporary(TemporaryReason::AdapterFault);
