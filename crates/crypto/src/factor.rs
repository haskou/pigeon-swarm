// SPDX-License-Identifier: AGPL-3.0-only
//! The keystore factor (ADR 0008 sections 2.7 and 2.8): `crypto` computes the
//! kind's input, asks the `pigeon-platform` adapter for the raw output, checks
//! it and makes the 32-byte [`Factor`] with HKDF (`pigeon.factor.<kind>.v1`).
//! Rules of ADR 0008: the input (peer point, HMAC message, RSA digest) is
//! computed here at every call, never stored, read or taken from `platform`
//! (section 2.8 rule 3); a raw output of another length, or all zero, is
//! refused before HKDF as `AdapterFault`, by an OR that does not branch on the
//! bytes (rule 2); an adapter of another kind is `WrongAdapter`, and no other
//! kind is tried (section 2.7 rule 4); at creation the two factors must be
//! equal in constant time (section 2.8 rule 2). [`Factor`] is a locked `Secret`
//! block with no `Debug`, `Display`, `Clone`, `Serialize` or public byte
//! getter; only `kdf/combine.rs` reads it. This file is held by its digest in
//! `tests/capability_files.txt`. Inputs per kind: ADR 0008 section 2.10.2,
//! `factor.rs`.

#[cfg(test)]
pub(crate) use crate::factor_construction::{
    LINUX_TPM_INPUT, MACOS_SE_PEER_DST, WINDOWS_TPM_PEER_DST, WINDOWS_TPM_RSA_INPUT, peer_point,
};
#[cfg(test)]
pub(crate) mod test_source;
#[cfg(test)]
mod tests;

use pigeon_platform::keystore::{
    FactorKind, FactorSource, FactorSourceError, KeyLocator, KeyLossReason, RawOutput, T1Value,
    TemporaryReason,
};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

use crate::factor_construction::Construction;
use crate::kdf::combine::{CombineUse, FACTOR_LEN};
use crate::secret::Secret;

/// The 32-byte keystore factor of ADR 0008 section 2.7, the input of the
/// unlock labels `pigeon.unlock.v1` and `pigeon.unlock.nopw.v1` (ADR 0002
/// section 2.6).
///
/// A secret type: zeroized on drop, no `Debug`, `Display`, `Clone`,
/// `Serialize` or byte getter; it is used only inside this crate.
pub struct Factor(Secret<[u8; FACTOR_LEN]>);

impl ZeroizeOnDrop for Factor {}

impl Factor {
    fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    /// The bytes, for the wrap key: only `kdf/combine.rs` can make the permission.
    pub(crate) fn read(&self, _permission: CombineUse) -> &[u8; FACTOR_LEN] {
        self.expose()
    }

    fn expose(&self) -> &[u8; FACTOR_LEN] {
        self.0.expose()
    }

    /// Constant-time equality (the creation check of ADR 0008 section 2.8
    /// rule 2).
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.expose().ct_eq(other.expose()).into()
    }

    /// The bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn test_bytes(&self) -> &[u8; FACTOR_LEN] {
        self.expose()
    }

    /// A factor of the given bytes, for the tests of the wrap engine.
    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: [u8; FACTOR_LEN]) -> Self {
        let mut factor = Self::zeroed();
        factor.0.fill_in_place().copy_from_slice(&bytes);
        factor
    }
}

/// Why no keystore factor could be made (ADR 0008 sections 2.3 rule 1, 2.7
/// and 2.8 rule 2), in the two classes the UI tells apart.
///
/// Carries no byte of a raw output, a factor or a locator. An adapter fault
/// (a raw output of the wrong length, all zero bytes, two different factors
/// at creation) is a temporary failure with the reason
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

/// The factor of `source`'s kind, from the key that `locator` names (ADR 0008
/// section 2.7).
///
/// # Errors
///
/// [`FactorError::KeyLost`] or [`FactorError::Temporary`] as the adapter
/// reports them; [`FactorError::Temporary`] with
/// [`TemporaryReason::WrongAdapter`] for a source of kind `none` or of a kind
/// this build does not know, and with [`TemporaryReason::AdapterFault`] for a
/// raw output of the wrong length or of all zero bytes (no HKDF runs then);
/// [`FactorError::Internal`] never in practice.
pub fn derive_factor(
    source: &dyn FactorSource,
    locator: &KeyLocator,
) -> Result<Factor, FactorError> {
    let construction = Construction::of(source.kind()).ok_or(WRONG_ADAPTER)?;
    let input = construction.prepare_input()?;
    let mut raw = RawOutput::with_length(construction.raw_length).ok_or(FactorError::Internal)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the raw output of a factor source is read here and nowhere else"
    )]
    let written = source.raw_output(locator, input.as_hardware_input(), &mut raw)?;
    check_raw_output(&raw, written, construction.raw_length)?;
    expand(&raw, construction.label)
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

/// The factor for a new wrap: asked twice, the two must be equal in constant
/// time (ADR 0008 section 2.8 rule 2, determinism at creation).
pub(crate) fn derive_factor_for_creation(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    expected: FactorKind,
) -> Result<Factor, FactorError> {
    let first = derive_factor_of_kind(source, locator, expected)?;
    let second = derive_factor_of_kind(source, locator, expected)?;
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
    let construction = Construction::of(FactorKind::OsKeychain).ok_or(FactorError::Internal)?;
    let mut raw = RawOutput::with_length(construction.raw_length).ok_or(FactorError::Internal)?;
    let buffer = raw.buffer_mut();
    if buffer.len() != T1Value::LEN {
        return Err(FactorError::Internal);
    }
    buffer.copy_from_slice(value.bytes());
    check_raw_output(&raw, T1Value::LEN, construction.raw_length)?;
    expand(&raw, construction.label)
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

/// ADR 0008 section 2.8 rule 2: the adapter wrote exactly the kind's length
/// and the bytes are not all zero. The OR over the bytes does not branch on
/// them; only its result is compared, in constant time.
fn check_raw_output(
    raw: &RawOutput,
    written: usize,
    expected_length: usize,
) -> Result<(), FactorError> {
    if written != expected_length || raw.len() != expected_length {
        return Err(ADAPTER_FAULT);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the raw output of a factor source is read here and nowhere else"
    )]
    let accumulated = raw
        .bytes()
        .iter()
        .fold(0_u8, |accumulated, byte| accumulated | byte);
    if bool::from(accumulated.ct_eq(&0)) {
        return Err(ADAPTER_FAULT);
    }
    Ok(())
}

/// `HKDF-SHA256(salt = none, IKM = raw, info = label, L = 32)` (ADR 0008
/// section 2.8 rule 1), written in place into the factor's locked block.
#[expect(
    clippy::disallowed_types,
    reason = "the factor is derived from the raw output here and nowhere else"
)]
fn expand(raw: &RawOutput, label: &[u8]) -> Result<Factor, FactorError> {
    let mut factor = Factor::zeroed();
    #[expect(
        clippy::disallowed_methods,
        reason = "ADR 0008 section 2.7 rule 5: the raw output of a factor source is read here and nowhere else"
    )]
    let raw_bytes = raw.bytes();
    hkdf::Hkdf::<Sha256>::new(None, raw_bytes)
        .expand(label, factor.0.fill_in_place())
        .map_err(|_| FactorError::Internal)?;
    Ok(factor)
}
