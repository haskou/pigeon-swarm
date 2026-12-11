// SPDX-License-Identifier: AGPL-3.0-only
//! The errors of the adapter. No variant carries key bytes, plaintext or a
//! libsignal value (ADR 0001 section 2.7 rule 7); `pigeon-crypto` maps each
//! one into its own error, variant by variant.

use std::fmt;

/// Why an adapter call failed, coarse on purpose: libsignal's payload
/// (addresses, counters, strings) is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysError {
    /// A failure with no finer meaning: libsignal refused a value the adapter
    /// built, a store answered late, or a key did not derive.
    Internal,
    /// A bundle, prekey or signature that does not validate.
    InvalidBundle,
    /// libsignal does not trust the remote identity key.
    UntrustedIdentity,
    /// The session floor refused the record (ADR 0012 section 10.5).
    SessionBelowFloor,
    /// A replayed message.
    DuplicateMessage,
    /// A message that does not parse.
    MalformedMessage,
    /// A message that does not authenticate.
    DecryptionFailed,
    /// libsignal refused the device id.
    InvalidDeviceId,
}

impl fmt::Display for KeysError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Internal => "an internal adapter failure",
            Self::InvalidBundle => "the bundle or prekey does not validate",
            Self::UntrustedIdentity => "the remote identity key is not trusted",
            Self::SessionBelowFloor => "the session record is below the session floor",
            Self::DuplicateMessage => "the message was already received",
            Self::MalformedMessage => "the message does not parse",
            Self::DecryptionFailed => "the message does not authenticate",
            Self::InvalidDeviceId => "the device id is refused",
        })
    }
}

impl std::error::Error for KeysError {}

/// Why a curve public key was refused (ADR 0001 section 2.9). It carries no
/// key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyError {
    /// The input is not exactly 33 bytes (libsignal alone tolerates trailing bytes).
    BadLength,
    /// The first byte is not the `0x05` curve type byte.
    BadType,
    /// libsignal could not read the bytes as a curve public key.
    NotACurvePoint,
    /// The key has a second encoding, is on the twist or has small order.
    NotCanonical,
}

impl fmt::Display for PublicKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::BadLength => "a public key is exactly 33 bytes",
            Self::BadType => "the public key type byte must be 0x05",
            Self::NotACurvePoint => "the bytes are not a curve public key",
            Self::NotCanonical => "the public key is not in canonical form",
        })
    }
}

impl std::error::Error for PublicKeyError {}

/// Maps any lower-level failure that has no finer meaning to
/// [`KeysError::Internal`], for `map_err(internal)`. The cause is dropped on
/// purpose: it may name keys.
pub(crate) fn internal<E>(_cause: E) -> KeysError {
    KeysError::Internal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_has_its_own_text_and_names_no_value() {
        let keys = [
            KeysError::Internal,
            KeysError::InvalidBundle,
            KeysError::UntrustedIdentity,
            KeysError::SessionBelowFloor,
            KeysError::DuplicateMessage,
            KeysError::MalformedMessage,
            KeysError::DecryptionFailed,
            KeysError::InvalidDeviceId,
        ];
        let texts: std::collections::BTreeSet<String> =
            keys.iter().map(ToString::to_string).collect();
        assert_eq!(texts.len(), keys.len());
        assert_eq!(
            KeysError::SessionBelowFloor.to_string(),
            "the session record is below the session floor"
        );
        let public = [
            PublicKeyError::BadLength,
            PublicKeyError::BadType,
            PublicKeyError::NotACurvePoint,
            PublicKeyError::NotCanonical,
        ];
        let texts: std::collections::BTreeSet<String> =
            public.iter().map(ToString::to_string).collect();
        assert_eq!(texts.len(), public.len());
        assert_eq!(
            PublicKeyError::BadLength.to_string(),
            "a public key is exactly 33 bytes"
        );
    }

    #[test]
    fn internal_drops_its_cause() {
        assert_eq!(internal("a cause"), KeysError::Internal);
    }
}
