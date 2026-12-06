// SPDX-License-Identifier: AGPL-3.0-only
//! Why a linking bundle was refused. No variant carries a key, a signature, an
//! account id or a byte of the bundle.

use thiserror::Error;

/// Why a linking bundle could not be made, was not read, or was refused.
///
/// The variants are in the order of the checks (ADR 0025 §2.6.1). A node
/// answers `INVALID` for [`Self::Length`], [`Self::Version`],
/// [`Self::KeyType`], [`Self::RegistrationId`] and [`Self::InvalidKey`], and
/// `DENIED` for [`Self::InvalidSignature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LinkingBundleError {
    /// The input is not exactly 1 881 bytes.
    #[error("a linking bundle is exactly 1881 bytes")]
    Length,
    /// The version byte is not `0x01`.
    #[error("unknown linking bundle version")]
    Version,
    /// A key does not start with its type byte: `0x05` for the three curve
    /// keys, `0x0A` (ML-KEM-1024) for the Kyber key.
    #[error("a key of the linking bundle has the wrong type byte")]
    KeyType,
    /// The registration id is outside `1..=0x3FFC`.
    #[error("the registration id is out of range")]
    RegistrationId,
    /// A curve key is not in canonical form (ADR 0001 section 2.9).
    #[error("a key of the linking bundle is not in canonical form")]
    InvalidKey,
    /// A signature does not verify under the temporary identity key, or its
    /// scalar is not canonical.
    #[error("a signature of the linking bundle does not verify")]
    InvalidSignature,
    /// The fingerprint of the bundle is not the one in the code.
    #[error("the bundle is not the one the code names")]
    FingerprintMismatch,
    /// The account derived from the bundle's identity key is not the account
    /// in the code.
    #[error("the bundle's account is not the one the code names")]
    AccountMismatch,
    /// The clock given to [`TemporaryIdentity::generate`](super::temporary::TemporaryIdentity::generate)
    /// is before 1970.
    #[error("the clock is before the Unix epoch")]
    ClockBeforeEpoch,
    /// A library step failed; the cause is dropped (it may name keys).
    #[error("internal error while handling a linking bundle")]
    Internal,
}

/// A library step failed; the cause is dropped.
pub(super) fn internal<E>(_cause: E) -> LinkingBundleError {
    LinkingBundleError::Internal
}
