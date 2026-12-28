// SPDX-License-Identifier: AGPL-3.0-only
//! The keystore factor of ADR 0008 sections 2.7 and 2.8, from the adapter's
//! raw output to the 32-byte [`Factor`].
//!
//! `pigeon-crypto` computes the hardware input of the kind (peer point, HMAC
//! message, RSA digest) and hands it in; this module asks the adapter for the
//! raw output, checks it and makes the factor with
//! `HKDF-SHA256(salt = none, IKM = raw, info = pigeon.factor.<kind>.v1, L =
//! 32)`. The label and the raw length of each kind are rows of this module, so
//! no caller chooses them. Rules of ADR 0008: an input of another shape than
//! the kind's is refused before the adapter is asked (section 2.7 rule 4); a
//! raw output of another length, or all zero, is refused before HKDF as an
//! adapter fault, by an OR that does not branch on the bytes (section 2.8 rule
//! 2). [`Factor`] is a locked block with no `Debug`, `Display`, `Clone`,
//! `Serialize` or byte getter; only `unlock` reads it. A kind with two results
//! has its row and its derive in [`hybrid`]; here it has none.

pub mod hybrid;

use core::fmt;

use pigeon_crypto_base::secret::Secret;
use pigeon_platform::keystore::{
    FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator, RawOutput, T1Value,
};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::ZeroizeOnDrop;

pub(crate) const FACTOR_LEN: usize = 32;
/// The raw output of the ECDH kinds (the 32-byte x-coordinate), of `linux-tpm`
/// (HMAC-SHA256) and of `os-keychain` (the stored value).
const RAW_LENGTH_32: usize = 32;
/// The raw output of `windows-tpm-rsa`: an RSA-2048 signature.
const RAW_LENGTH_RSA_2048: usize = 256;

/// HKDF `info` of each kind (ADR 0008 section 2.8).
const LABEL_WINDOWS_TPM: &[u8] = b"pigeon.factor.windows-tpm.v1";
const LABEL_WINDOWS_TPM_RSA: &[u8] = b"pigeon.factor.windows-tpm-rsa.v1";
const LABEL_LINUX_TPM: &[u8] = b"pigeon.factor.linux-tpm.v1";
const LABEL_OS_KEYCHAIN: &[u8] = b"pigeon.factor.os-keychain.v1";

/// The shape of the hardware input a kind takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InputShape {
    EcdhPeer,
    HmacMessage,
    RsaDigest,
    Stored,
}

impl InputShape {
    fn of(input: &HardwareInput<'_>) -> Self {
        match input {
            HardwareInput::EcdhPeer(_) => Self::EcdhPeer,
            HardwareInput::HmacMessage(_) => Self::HmacMessage,
            HardwareInput::RsaDigest(_) => Self::RsaDigest,
            HardwareInput::Stored => Self::Stored,
        }
    }
}

/// The row of one kind: the input shape it takes, the exact raw length the
/// adapter must write and the HKDF `info` of the factor.
#[derive(Clone, Copy)]
struct Row {
    shape: InputShape,
    raw_length: usize,
    label: &'static [u8],
}

impl Row {
    /// The row of `kind`; `None` for `none` (no factor, no adapter), for a
    /// hybrid kind and for any kind this build does not know.
    const fn of(kind: FactorKind) -> Option<Self> {
        let (shape, raw_length, label) = match kind {
            FactorKind::WindowsTpm => (InputShape::EcdhPeer, RAW_LENGTH_32, LABEL_WINDOWS_TPM),
            FactorKind::WindowsTpmRsa => (
                InputShape::RsaDigest,
                RAW_LENGTH_RSA_2048,
                LABEL_WINDOWS_TPM_RSA,
            ),
            FactorKind::LinuxTpm => (InputShape::HmacMessage, RAW_LENGTH_32, LABEL_LINUX_TPM),
            FactorKind::OsKeychain => (InputShape::Stored, RAW_LENGTH_32, LABEL_OS_KEYCHAIN),
            _ => return None,
        };
        Some(Self {
            shape,
            raw_length,
            label,
        })
    }
}

/// The 32-byte keystore factor of ADR 0008 section 2.7, the input of the
/// unlock labels `pigeon.unlock.v1` and `pigeon.unlock.nopw.v1` (ADR 0002
/// section 2.6).
///
/// A secret type: zeroized on drop, no `Debug`, `Display`, `Clone`,
/// `Serialize` or byte getter.
pub struct Factor(Secret<[u8; FACTOR_LEN]>);

impl ZeroizeOnDrop for Factor {}

impl Factor {
    fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    /// The bytes, for the wrap key of `unlock`.
    pub(crate) fn read(&self) -> &[u8; FACTOR_LEN] {
        self.0.expose()
    }

    /// Constant-time equality (the creation check of ADR 0008 section 2.8
    /// rule 2).
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        self.read().ct_eq(other.read()).into()
    }

    /// A factor of the given bytes, for the tests of the wrap engine.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn from_test_bytes(bytes: [u8; FACTOR_LEN]) -> Self {
        let mut factor = Self::zeroed();
        factor.0.fill_in_place().copy_from_slice(&bytes);
        factor
    }

    /// The bytes, for the vectors of the tests.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn test_bytes(&self) -> &[u8; FACTOR_LEN] {
        self.read()
    }
}

/// Why no factor was made (ADR 0008 sections 2.7 and 2.8 rule 2). Carries no
/// byte of a raw output, a factor or a locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorFailure {
    /// The adapter reported a failure, in the two classes of ADR 0008 section
    /// 2.3 rule 1.
    Source(FactorSourceError),
    /// A source of kind `none` or of a kind this build does not know, an input
    /// of another shape than the kind takes, or a kind with one result where two
    /// are asked for (and the reverse).
    WrongAdapter,
    /// A raw output that cannot be a factor (no HKDF ran): the wrong length or
    /// all zero bytes, of a half too, or two equal halves.
    AdapterFault,
    /// An internal step failed (unreachable in practice).
    Internal,
}

impl fmt::Display for FactorFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Source(_) => "the key store reported a failure",
            Self::WrongAdapter => "the factor source is not of the kind of the wrap",
            Self::AdapterFault => "the factor source returned an output that cannot be a factor",
            Self::Internal => "an internal factor derivation step failed",
        })
    }
}

impl std::error::Error for FactorFailure {}

impl From<FactorSourceError> for FactorFailure {
    fn from(error: FactorSourceError) -> Self {
        Self::Source(error)
    }
}

/// The factor of `source`'s kind, from the key that `locator` names (ADR 0008
/// section 2.7), with the hardware `input` of that kind.
///
/// # Errors
///
/// [`FactorFailure::WrongAdapter`] for a source of kind `none` or of a kind
/// this build does not know, and for an input of another shape than the
/// kind's (the adapter is not asked then); [`FactorFailure::Source`] as the
/// adapter reports it; [`FactorFailure::AdapterFault`] for a raw output of
/// the wrong length or of all zero bytes; [`FactorFailure::Internal`] never
/// in practice.
pub fn derive(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    input: HardwareInput<'_>,
) -> Result<Factor, FactorFailure> {
    let row = Row::of(source.kind()).ok_or(FactorFailure::WrongAdapter)?;
    if InputShape::of(&input) != row.shape {
        return Err(FactorFailure::WrongAdapter);
    }
    let mut raw = RawOutput::with_length(row.raw_length).ok_or(FactorFailure::Internal)?;
    let written = source.raw_output(locator, input, &mut raw)?;
    check_raw_output(&raw, written, row.raw_length)?;
    expand(&raw, row.label)
}

/// The factor of a T1 value that the caller drew (ADR 0008 section 2.7 rule
/// 3), computed before the store adapter is given the value: the checks of a
/// raw output (exact length, all zero refused, section 2.8 rule 2: "the same
/// check runs on the T1 value at creation") and the HKDF of the `os-keychain`
/// label.
///
/// # Errors
///
/// [`FactorFailure::AdapterFault`] for an all-zero value;
/// [`FactorFailure::Internal`] never in practice.
pub fn of_t1_value(value: &T1Value) -> Result<Factor, FactorFailure> {
    let row = Row::of(FactorKind::OsKeychain).ok_or(FactorFailure::Internal)?;
    let mut raw = RawOutput::with_length(row.raw_length).ok_or(FactorFailure::Internal)?;
    let buffer = raw.buffer_mut();
    if buffer.len() != T1Value::LEN {
        return Err(FactorFailure::Internal);
    }
    buffer.copy_from_slice(value.bytes());
    check_raw_output(&raw, T1Value::LEN, row.raw_length)?;
    expand(&raw, row.label)
}

/// ADR 0008 section 2.8 rule 2: the adapter wrote exactly the kind's length
/// and the bytes are not all zero.
fn check_raw_output(
    raw: &RawOutput,
    written: usize,
    expected_length: usize,
) -> Result<(), FactorFailure> {
    if written != expected_length || raw.len() != expected_length || is_all_zero(raw.bytes()) {
        return Err(FactorFailure::AdapterFault);
    }
    Ok(())
}

/// Whether every byte is zero. The OR over the bytes does not branch on them;
/// only its result is compared, in constant time.
fn is_all_zero(bytes: &[u8]) -> bool {
    let accumulated = bytes
        .iter()
        .fold(0_u8, |accumulated, byte| accumulated | byte);
    accumulated.ct_eq(&0).into()
}

/// `HKDF-SHA256(salt = none, IKM = raw, info, L = 32)` (ADR 0008 section 2.8
/// rule 1), written in place into the factor's locked block. `info` starts with
/// the label of the kind.
fn expand(raw: &RawOutput, info: &[u8]) -> Result<Factor, FactorFailure> {
    let mut factor = Factor::zeroed();
    hkdf::Hkdf::<Sha256>::new(None, raw.bytes())
        .expand(info, factor.0.fill_in_place())
        .map_err(|_| FactorFailure::Internal)?;
    Ok(factor)
}

#[cfg(test)]
mod tests;
