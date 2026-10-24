// SPDX-License-Identifier: AGPL-3.0-only
//! Typed errors of the crate.
//!
//! No variant carries key bytes, plaintext, an input character or a libsignal
//! value (ADR 0001 section 2.7 rule 7), and no libsignal type appears here
//! (rule 1). The mapping from libsignal's own error is the crate-private
//! `map_protocol_error`, so the public surface does not mention it.

use libsignal_protocol::SignalProtocolError;
use pigeon_proto::directory::DirectoryEncodingError;
use pigeon_proto::identity_records::RecordEncodingError;
use thiserror::Error;

/// Why a curve public key was refused (ADR 0001 section 2.9).
///
/// Shared by [`crate::identity::IdentityPublicKey`] and
/// [`crate::device_auth::DeviceAuthPublicKey`], which obey the same canonical
/// form rule. It carries no key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdentityKeyError {
    /// The input is not exactly 33 bytes (libsignal alone tolerates trailing bytes).
    #[error("a public key is exactly 33 bytes")]
    BadLength,
    /// The first byte is not the `0x05` curve type byte.
    #[error("the public key type byte must be 0x05")]
    BadType,
    /// libsignal could not read the bytes as a curve public key.
    #[error("the bytes are not a curve public key")]
    NotACurvePoint,
    /// The key has a second encoding, is on the twist or has small order.
    #[error("the public key is not in canonical form")]
    NotCanonical,
}

/// Why a seed was refused (ADR 0001 sections 2.1 and 2.2).
///
/// Never carries the offending character (section 2.2 point 4); `index` is
/// only a position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SeedError {
    /// A provisioned seed is not exactly 64 bytes.
    #[error("a seed is exactly 64 characters")]
    WrongLength,
    /// The character at `index` is not accepted: outside `[0-9a-z]` for a
    /// provisioned seed, outside the classes of section 2.2 for a typed one.
    #[error("the seed has a character that is not accepted at position {index}")]
    InvalidCharacter {
        /// 0-based position in the input: a byte index for a provisioned
        /// seed, a character (Unicode scalar) index for a typed one.
        index: usize,
    },
    /// A typed seed has fewer than 64 seed characters once the separators are skipped.
    #[error("the typed seed has fewer than 64 seed characters")]
    TooShort,
    /// A typed seed has a 65th seed character; nothing is truncated.
    #[error("the typed seed has more than 64 seed characters")]
    TooLong,
}

/// A [`crate::creation::PendingSeed`] was already shown once (ADR 0001 section
/// 2.5): the seed is displayed at most once, and the closure was not called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the seed was already displayed")]
pub struct AlreadyDisplayed;

/// Why a seed confirmation failed (ADR 0001 section 2.5, spec §3.5).
///
/// Every variant means the [`crate::creation::PendingSeed`] was consumed and
/// its seed wiped: the creation restarts with [`crate::creation::begin`] and a
/// new seed. No variant says which character was wrong or carries any
/// character of the answer or the seed (section 2.2 point 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConfirmError {
    /// `confirm` was called before the seed was displayed.
    #[error("the seed was not displayed before the confirmation")]
    NotDisplayed,
    /// The answer is not the asked group (wrong characters, wrong number of
    /// characters, or a character outside the typed-seed classes).
    #[error("the answer does not match the asked group; start again with a new seed")]
    Mismatch,
}

/// Everything the session, bundle and signature functions can fail with.
///
/// The variants are coarse on purpose: a caller learns what class of failure
/// happened, never a key, a plaintext or a libsignal internal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// A device id outside `1..=127`.
    #[error("device id must be in 1..=127")]
    InvalidDeviceId,
    /// A registration id outside `1..=0x3FFC` (spec §3.2).
    #[error("registration id must be in 1..=16380")]
    InvalidRegistrationId,
    /// A prekey bundle is malformed, has a bad signature or a non-canonical key.
    #[error("the prekey bundle is invalid")]
    InvalidBundle,
    /// The remote identity key differs from the one first seen for that peer,
    /// or is not in canonical form.
    #[error("the remote identity key is not trusted")]
    UntrustedIdentity,
    /// The ciphertext is truncated, has an unknown type tag or does not parse.
    #[error("the ciphertext is malformed")]
    MalformedMessage,
    /// The ciphertext parsed but did not authenticate or match any session state.
    #[error("the ciphertext could not be decrypted")]
    DecryptionFailed,
    /// The message was already received (replay) or is too old to accept.
    #[error("the message was already received")]
    DuplicateMessage,
    /// A plaintext or ciphertext past the size limit; nothing was processed.
    #[error("the message is larger than the allowed size")]
    MessageTooLarge,
    /// An `XEdDSA` or ML-DSA-65 signature failed verification or has the
    /// wrong length, or an ML-DSA-65 public key has the wrong length
    /// (`IdentityPqPublicKey::from_bytes`: a key that cannot have signed).
    #[error("the signature is not valid")]
    InvalidSignature,
    /// A signing domain (also the ML-DSA context) that is empty, longer than
    /// 255 bytes or not graphic ASCII, no space (ADR 0012 section 2.8).
    #[error("the signing domain is malformed")]
    InvalidDomain,
    /// The ML-DSA-65 identity key differs from the one pinned for this
    /// account; a pinned key is never replaced (ADR 0012 section 2.8).
    #[error("the post-quantum identity key changed for a pinned account")]
    PinnedKeyChanged,
    /// The injected clock reports a time before the Unix epoch.
    #[error("the clock is before the Unix epoch")]
    ClockBeforeEpoch,
    /// Any other failure inside libsignal or the system random source.
    #[error("an internal cryptographic operation failed")]
    Internal,
}

/// Why a typed password was refused (ADR 0002 section 2.2).
///
/// No variant carries a character, a position or a length of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PasswordError {
    /// The normalized password is empty.
    #[error("the password is empty")]
    Empty,
    /// The input or its normalized form is longer than the limit; nothing is
    /// truncated.
    #[error("the password is too long")]
    TooLong,
    /// Creating or changing a password: the text has a code point that is
    /// unassigned, a noncharacter or private-use in the pinned Unicode version.
    #[error("the password has a character that cannot be used in a new password")]
    UnassignedCodePoint,
}

/// Why a KDF header was refused before any work (ADR 0002 section 2.3).
///
/// Every variant is final: the header is outside what a v1 writer produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HeaderError {
    /// Not exactly 30 bytes.
    #[error("the KDF header has the wrong length")]
    Length,
    /// `alg` is not 1.
    #[error("unknown KDF algorithm id")]
    Alg,
    /// `version` is not 0x13.
    #[error("unknown Argon2 version")]
    Version,
    /// `m` is below 256 MiB.
    #[error("KDF memory below the floor")]
    MemoryBelowFloor,
    /// `m` is above 1 GiB.
    #[error("KDF memory above the cap")]
    MemoryAboveCap,
    /// `m` is not a multiple of 64 MiB.
    #[error("KDF memory is not a 64 MiB step")]
    MemoryNotStep,
    /// `t` is not 3.
    #[error("KDF passes are not 3")]
    TimeNotFixed,
    /// `p` is not 4.
    #[error("KDF lanes are not 4")]
    LanesNotFixed,
}

/// Why a password-key derivation did not run or failed (ADR 0002 section 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KdfError {
    /// The header is outside the reader window; final.
    #[error("invalid KDF header: {0}")]
    Header(#[from] HeaderError),
    /// Advisory and retryable: the memory probe reads less than the matrix plus
    /// the 256 MiB headroom. Nothing was allocated. The UI offers Retry and
    /// Try anyway (`RamPolicy::Proceed` for one call).
    #[error("not enough free memory for the password key ({available} of {needed} bytes)")]
    NotEnoughMemory {
        /// Bytes the check asked for (matrix plus headroom).
        needed: u64,
        /// Bytes the probe reported.
        available: u64,
    },
    /// Retryable: the matrix could not be allocated.
    #[error("the password key memory could not be allocated")]
    AllocFailed,
    /// Argon2 refused its parameters or inputs.
    #[error("the password key derivation failed")]
    Argon2,
    /// An unlock budget outside 250 to 3000 ms (ADR 0002 section 2.5).
    #[error("the unlock time budget is outside 250 to 3000 ms")]
    BudgetOutOfRange,
    /// An internal derivation step failed (unreachable in practice).
    #[error("an internal key derivation step failed")]
    Internal,
}

impl KdfError {
    /// Whether the UI offers Retry: only the memory errors are; header errors
    /// are final in every policy (ADR 0002 section 2.4).
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::NotEnoughMemory { .. } | Self::AllocFailed)
    }
}

/// Why creating, unlocking or re-wrapping the root key failed (spec §3.3, ADR
/// 0002 sections 2.3-2.7, ADR 0008 section 2.9).
///
/// No variant carries key material, a password character or a wrap byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LocalProtectionError {
    /// The wrapped root key, device key or private prekeys are malformed:
    /// wrong length, mode, kind or flag bits, or (for the private prekeys,
    /// after the tag verified) a plaintext that is not the one canonical
    /// encoding. Final; nothing was derived.
    #[error("the wrapped root key is malformed")]
    Malformed,
    /// The format version of a stored wrap is below the reader's floor (ADR
    /// 0012 AG3): this build no longer reads it. Raised for the wrapped root
    /// key (row V4) and for the wrapped database key. Final; nothing
    /// was derived or opened.
    #[error("the stored wrap has a format version this build no longer reads")]
    FormatVersionBelowFloor,
    /// The format version of a stored wrap is newer than this build knows (ADR
    /// 0012 AG4): the data was written by a newer release. Raised for the
    /// wrapped root key (row V4) and for the wrapped database key.
    /// Final; nothing was derived or opened.
    #[error("the stored wrap has a format version this build does not know")]
    FormatVersionUnknown,
    /// The (mode, kind) pair is not allowed here (ADR 0008 section 2.9 rule 1),
    /// for example a no-password wrap read or written where the password is
    /// mandatory (web, mobile), with `linux-tpm`, or for a key whose factor
    /// adapter does not report "presence enforced". Checked before any Argon2,
    /// factor, HKDF or AEAD work.
    #[error("this protection mode is not allowed on this platform")]
    ModeNotAllowed,
    /// The secrets given do not fit the wrap's mode (a password for a
    /// factor-only wrap, a missing factor, ...). Nothing was derived.
    #[error("the unlock inputs do not match the protection mode")]
    InputsDoNotMatchMode,
    /// The password key could not be derived; see [`KdfError::is_retryable`].
    #[error(transparent)]
    Kdf(#[from] KdfError),
    /// A new wrap (creation, password change) was asked for with a password
    /// built by `Password::for_unlock`: only `Password::for_set` applies the
    /// set-time checks of ADR 0002 section 2.2. Nothing was derived.
    #[error("a new password must be checked as a new password")]
    PasswordNotForSet,
    /// The AES-GCM tag did not verify: a wrong password, a wrong factor or an
    /// edited wrap. The three are not told apart on purpose.
    #[error("the password or the device key is wrong")]
    WrongPasswordOrFactor,
    /// The private prekeys to seal hold more one-time prekeys than the
    /// spec allows a device (spec section 4.5: at most 100 per device,
    /// `MAX_HELD_ONE_TIME_PREKEYS`). Nothing was sealed.
    #[error("the private prekeys hold more one-time prekeys than allowed")]
    TooManyOneTimePrekeys,
    /// Two of the one-time prekeys to seal have the same id, so the set has no
    /// canonical encoding. Nothing was sealed.
    #[error("two held one-time prekeys have the same id")]
    DuplicateOneTimePrekeyId,
    /// An internal step failed (unreachable in practice).
    #[error("an internal cryptographic operation failed")]
    Internal,
}

/// Why an identity record (`IdentityDoc`, `DeviceList`, `Profile`, spec
/// §3.1) was refused, or could not be built (card PS-020). Carries no key,
/// signature, name or image byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RecordError {
    /// Size, protobuf, canonical form or a structural rule (`pigeon-proto`).
    #[error("identity record refused: {0}")]
    Encoding(#[from] RecordEncodingError),
    /// A key in the record is not a canonical public key (ADR 0001 section 2.9).
    #[error("a key in the identity record is not canonical")]
    InvalidKey,
    /// The record's `account_id` is not the account it was checked for, or
    /// not the hash of the record's identity key.
    #[error("the identity record belongs to another account")]
    WrongAccount,
    /// The version is not higher than the one the verifier knows (spec §3.1).
    #[error("record version {received} is not newer than the known version {known}")]
    NotNewer {
        /// The record's version.
        received: u64,
        /// The highest version the verifier knows.
        known: u64,
    },
    /// One of the two signatures, or both, does not verify (ADR 0012 section 2.8).
    #[error("the identity record signature does not verify")]
    InvalidSignature,
    /// The record's ML-DSA identity key is not the one pinned for the account.
    #[error("the PQ identity key differs from the pinned one")]
    PinnedKeyChanged,
    /// The version cannot be raised any further.
    #[error("the record version cannot be raised further")]
    VersionExhausted,
    /// An active device key already holds this device id.
    #[error("device id {0} is held by an active device")]
    DeviceIdTaken(u8),
    /// The device key is already listed, active, standby or revoked (a key is
    /// listed once, and a revoked key never comes back).
    #[error("the device key is already in the device list")]
    DeviceKeyKnown,
    /// The device key is not in the list.
    #[error("the device key is not in the device list")]
    UnknownDevice,
    /// The device list already has its maximum number of entries
    /// (`MAX_DEVICE_ENTRIES`): no key can be added; revoking still works.
    #[error("the device list is full")]
    DeviceListFull,
    /// An image original is empty or too long for the 32-bit length field.
    #[error("the image original is empty or too large")]
    InvalidImage,
    /// Stored join state that is not in its one canonical form (wrong length
    /// or format byte, keys out of order, a key, id or state that is not
    /// valid, or another account's state).
    #[error("the stored device list join is not valid")]
    InvalidJoinState,
    /// A library refused to sign; nothing about the input.
    #[error("internal error while signing an identity record")]
    Internal,
}

/// Why a device bundle or a batch of one-time prekeys (ADR 0014 section 2.6)
/// was refused, or could not be built (card PS-310). Carries no key, id or
/// signature byte. A node answers [`DirectoryError::DeviceNotActive`] with
/// `DEVICE_NOT_ACTIVE` and every other variant with `INVALID` (ADR 0014
/// section 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DirectoryError {
    /// Size, protobuf, canonical form or a structural rule (`pigeon-proto`).
    #[error("directory message refused: {0}")]
    Encoding(#[from] DirectoryEncodingError),
    /// A key is not in its canonical form (ADR 0001 section 2.9), a Kyber
    /// key has the wrong length or type byte, or a one-time prekey id is
    /// outside `1..=0xFF_FFFF` (ADR 0014 section 2.6 rule 4).
    #[error("a key in the directory message is not valid")]
    InvalidKey,
    /// The message is for another account, or the bundle's identity key is
    /// not the account's.
    #[error("the directory message belongs to another account")]
    WrongAccount,
    /// The signing device key is not the active holder of the message's
    /// device id in the verifier's view of the `DeviceList` (ADR 0014 section 2.4).
    #[error("the device key is not the active holder of the device id")]
    DeviceNotActive,
    /// The device key's signature, or an identity signature on a prekey, does
    /// not verify.
    #[error("a signature in the directory message does not verify")]
    InvalidSignature,
    /// No unused one-time prekey id could be drawn (the caller marks almost
    /// the whole 24-bit range as used).
    #[error("no unused one-time prekey id is left")]
    PrekeyIdsExhausted,
    /// A library refused to sign or to build a bundle; nothing about the input.
    #[error("internal error while building a directory message")]
    Internal,
}

/// Maps any lower-level failure that has no finer meaning to [`CryptoError::Internal`],
/// for `map_err(internal)`. The cause is dropped on purpose: it may name keys.
pub(crate) fn internal<E>(_cause: E) -> CryptoError {
    CryptoError::Internal
}

/// Maps libsignal's error to the crate's coarse [`CryptoError`], dropping its
/// payload (addresses, counters, strings).
pub(crate) fn map_protocol_error(error: &SignalProtocolError) -> CryptoError {
    match error {
        SignalProtocolError::UntrustedIdentity(_) => CryptoError::UntrustedIdentity,
        SignalProtocolError::DuplicatedMessage(_, _) => CryptoError::DuplicateMessage,
        SignalProtocolError::SignatureValidationFailed
        | SignalProtocolError::BadKeyType(_)
        | SignalProtocolError::BadKeyLength(_, _)
        | SignalProtocolError::NoKeyTypeIdentifier
        | SignalProtocolError::BadKEMKeyType(_)
        | SignalProtocolError::BadKEMKeyLength(_, _)
        | SignalProtocolError::InvalidSignedPreKeyId
        | SignalProtocolError::InvalidKyberPreKeyId => CryptoError::InvalidBundle,
        SignalProtocolError::InvalidProtobufEncoding
        | SignalProtocolError::CiphertextMessageTooShort(_)
        | SignalProtocolError::LegacyCiphertextVersion(_)
        | SignalProtocolError::UnrecognizedCiphertextVersion(_)
        | SignalProtocolError::UnrecognizedMessageVersion(_)
        | SignalProtocolError::BadKEMCiphertextLength(_, _) => CryptoError::MalformedMessage,
        SignalProtocolError::InvalidMessage(_, _)
        | SignalProtocolError::InvalidMacKeyLength(_)
        | SignalProtocolError::InvalidKeyAgreement
        | SignalProtocolError::InvalidPreKeyId
        | SignalProtocolError::SessionNotFound(_) => CryptoError::DecryptionFailed,
        _ => CryptoError::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replayed_messages_map_to_duplicate_message() {
        let error = SignalProtocolError::DuplicatedMessage(3, 2);
        assert_eq!(map_protocol_error(&error), CryptoError::DuplicateMessage);
    }

    #[test]
    fn a_bad_signature_maps_to_invalid_bundle() {
        let error = SignalProtocolError::SignatureValidationFailed;
        assert_eq!(map_protocol_error(&error), CryptoError::InvalidBundle);
    }

    #[test]
    fn unlisted_libsignal_failures_map_to_internal() {
        let error = SignalProtocolError::SealedSenderSelfSend;
        assert_eq!(map_protocol_error(&error), CryptoError::Internal);
    }

    #[test]
    fn error_messages_carry_no_input_data() {
        let text = SeedError::InvalidCharacter { index: 5 }.to_string();
        assert!(text.contains('5'), "only the position is reported");
        assert_ne!(CryptoError::InvalidSignature.to_string(), "");
    }
}
