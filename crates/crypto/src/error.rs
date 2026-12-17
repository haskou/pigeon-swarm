// SPDX-License-Identifier: AGPL-3.0-only
//! Typed errors of the crate.
//!
//! No variant carries key bytes, plaintext, an input character or a libsignal
//! value (ADR 0001 section 2.7 rule 7), and no libsignal type appears here
//! (rule 1). The key adapter `pigeon-keys` maps libsignal's own error into its
//! coarse `KeysError`; `keys_error` and `public_key_error` map those here,
//! crate-private, so the public surface does not mention the adapter.
// Module-wide because clippy refuses lint attributes on a `use` item
// (`useless_attribute`); `tests/it/public_inventory.rs` fails on any `pub use`
// that `public_items.txt` does not list.
#![expect(
    clippy::pub_use,
    reason = "ADR 0004 section 13.3: `DeviceId::new` answers `BaseError`, so a crate above \
              this one names it here; `public_items.txt` lists the re-export"
)]

pub use pigeon_crypto_base::error::BaseError;
use pigeon_keys::error::{KeysError, PublicKeyError};
use pigeon_proto::directory::DirectoryEncodingError;
use pigeon_proto::identity_records::RecordEncodingError;
use thiserror::Error;

use crate::factor::FactorError;
use crate::kdf::KdfError;
use crate::seed::SeedGroups;

/// Maps any lower-level failure that has no finer meaning to [`CryptoError::Internal`],
/// for `map_err(internal)`. The cause is dropped on purpose: it may name keys.
pub(crate) fn internal<E>(_cause: E) -> CryptoError {
    CryptoError::Internal
}

/// Maps an error of the key adapter to the variant of the same meaning, for
/// `map_err(keys_error)`. Every variant is listed, so a new one is a compile
/// error here and never lands in [`CryptoError::Internal`] by default.
pub(crate) const fn keys_error(error: KeysError) -> CryptoError {
    match error {
        KeysError::Internal => CryptoError::Internal,
        KeysError::InvalidBundle => CryptoError::InvalidBundle,
        KeysError::UntrustedIdentity => CryptoError::UntrustedIdentity,
        KeysError::SessionBelowFloor => CryptoError::SessionBelowFloor,
        KeysError::DuplicateMessage => CryptoError::DuplicateMessage,
        KeysError::MalformedMessage => CryptoError::MalformedMessage,
        KeysError::DecryptionFailed => CryptoError::DecryptionFailed,
        KeysError::InvalidDeviceId => CryptoError::InvalidDeviceId,
    }
}

/// Maps a curve public key refusal of the key adapter to the variant of the
/// same meaning, for `map_err(public_key_error)`.
pub(crate) const fn public_key_error(error: PublicKeyError) -> IdentityKeyError {
    match error {
        PublicKeyError::BadLength => IdentityKeyError::BadLength,
        PublicKeyError::BadType => IdentityKeyError::BadType,
        PublicKeyError::NotACurvePoint => IdentityKeyError::NotACurvePoint,
        PublicKeyError::NotCanonical => IdentityKeyError::NotCanonical,
    }
}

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
    /// A typed seed has an 81st seed character; nothing is truncated.
    #[error("the typed seed has more than 80 seed characters")]
    TooLong,
    /// A typed seed has 65 to 79 seed characters: more than the plain form
    /// (64), fewer than the form with check letters (80); nothing is truncated.
    #[error("the typed seed has more than 64 and fewer than 80 seed characters")]
    BetweenForms,
    /// A typed seed of 80 characters whose check letter fails in `groups`
    /// (spec §3.13.1). Every group is checked; a wrong letter is not corrected.
    #[error("the check letter does not match in the seed groups {groups} (counted from 1)")]
    CheckMismatch {
        /// The failing groups, by index only: never a character or a letter.
        groups: SeedGroups,
    },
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
    /// The confirmed seed gave no identity key to bind the creation witness
    /// to; never for a canonical seed.
    #[error("the confirmed seed could not be bound to its account; start again with a new seed")]
    Internal,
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
    /// An `XEdDSA` or ML-DSA-87 signature failed verification or has the
    /// wrong length, or an ML-DSA-87 public key has the wrong length
    /// (`IdentityPqPublicKey::from_bytes`: a key that cannot have signed).
    #[error("the signature is not valid")]
    InvalidSignature,
    /// A signing domain (also the ML-DSA context) that is empty, longer than
    /// 255 bytes or not graphic ASCII, no space (ADR 0012 section 2.8).
    #[error("the signing domain is malformed")]
    InvalidDomain,
    /// The ML-DSA-87 identity key differs from the one pinned for this
    /// account; a pinned key is never replaced (ADR 0012 section 2.8).
    #[error("the post-quantum identity key changed for a pinned account")]
    PinnedKeyChanged,
    /// The ML-DSA-87 identity key was not derived from the seed of the
    /// identity key it was given with; nothing was signed (ADR 0012 section 2.8).
    #[error("the post-quantum identity key is not paired with the identity key")]
    UnpairedIdentityKeys,
    /// The injected clock reports a time before the Unix epoch.
    #[error("the clock is before the Unix epoch")]
    ClockBeforeEpoch,
    /// A device-bound session was asked to seal a session-starting message
    /// without the CB1 binding or open one without `bind` (ADR 0011 2.6, I1, V5).
    #[error("a session-starting message needs the session binding")]
    BindingRequired,
    /// A session record's current state is not established with PQXDH or has no
    /// SPQR state: the post-quantum floor (ADR 0012 section 10.5, Session floor). Nothing
    /// was decrypted or stored, and the stored record is unchanged.
    #[error("the session is below the post-quantum floor")]
    SessionBelowFloor,
    /// A secret was offered to a session that is not `0x02` send-ready, or
    /// `Session::encrypt` was called on a session that holds no record yet
    /// (the responder step ran and no first message was opened yet, so no state
    /// to seal with); nothing was encrypted (ADR 0011 section 2.6, R4; ADR 0021
    /// section 2.5).
    #[error("the session is not send-ready")]
    SessionNotSendReady,
    /// The session store could not be read. Never an empty answer: an empty
    /// answer would let a replayed first message replace a live session.
    #[error("the session store could not be read")]
    SessionStoreFailed,
    /// A one-time prekey batch would take the held private prekeys above
    /// `MAX_HELD_ONE_TIME_PREKEYS` (spec section 4.5); nothing was added.
    #[error("the held prekeys would exceed the one-time prekey cap")]
    TooManyOneTimePrekeys,
    /// A one-time prekey batch repeats an id that is held or that it holds
    /// twice; nothing was added.
    #[error("the one-time prekey batch repeats an id")]
    DuplicateOneTimePrekeyId,
    /// A rotation of the signed and Kyber prekeys was asked while the pair of
    /// the previous rotation is still held (one retired pair, ADR 0014 section
    /// 2.6.1); nothing changed.
    #[error("a retired prekey pair is still held")]
    RetiredPrekeysHeld,
    /// Any other failure inside libsignal or the system random source.
    #[error("an internal cryptographic operation failed")]
    Internal,
}

impl CryptoError {
    /// The variant of this crate for an error of `pigeon-crypto-base`: every
    /// variant is listed, so a new one is a compile error here and never lands
    /// in [`CryptoError::Internal`].
    pub(crate) const fn from_base(error: BaseError) -> Self {
        match error {
            BaseError::InvalidDeviceId => Self::InvalidDeviceId,
        }
    }
}

/// The errors of `pigeon-crypto-base` keep the variant they had in this crate
/// (`CryptoError::from_base`).
impl From<BaseError> for CryptoError {
    fn from(error: BaseError) -> Self {
        Self::from_base(error)
    }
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
    /// Creating or changing a password: the text has fewer Unicode scalar
    /// values after NFKC than a new password needs (ADR 0002 section 2.2.1).
    #[error("the password is too short for a new password")]
    TooShort,
}

/// Why creating, unlocking or re-wrapping the root key failed (spec §3.3, ADR
/// 0002 sections 2.3-2.7, ADR 0008 section 2.9).
///
/// No variant carries key material, a password character or a wrap byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LocalProtectionError {
    /// The wrapped root key, device key, private prekeys or seed are malformed:
    /// wrong length, mode, kind or flag bits, or (for the prekeys and the seed,
    /// after the tag verified) a plaintext that is not the one canonical
    /// encoding, or a seed of another account. Final; nothing was derived.
    #[error("the wrapped root key is malformed")]
    Malformed,
    /// The format version of a stored wrap is below the reader's floor (ADR
    /// 0012 AG3): this build does not read it. Raised for the wrapped root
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
    /// A re-wrap onto another kind was given a wrapped database key that the
    /// root key just opened does not open: the two come from different
    /// profiles, or the file was edited. Checked before the key store is asked
    /// anything; nothing was stored.
    #[error("the database key belongs to another root key")]
    DatabaseKeyOfAnotherRootKey,
    /// The private prekeys to seal hold more one-time prekeys than the
    /// spec allows a device (spec section 4.5: at most 100 per device,
    /// `MAX_HELD_ONE_TIME_PREKEYS`). Nothing was sealed.
    #[error("the private prekeys hold more one-time prekeys than allowed")]
    TooManyOneTimePrekeys,
    /// Two of the one-time prekeys to seal have the same id, so the set has no
    /// canonical encoding. Nothing was sealed.
    #[error("two held one-time prekeys have the same id")]
    DuplicateOneTimePrekeyId,
    /// A stored record of the client store does not match its record tag, or
    /// a stored tag or record-set sum does not have its exact length (ADR 0002
    /// section 2.12). Nothing of the record was returned.
    #[error("a stored record does not match its tag")]
    RecordTagMismatch,
    /// The keystore factor could not be made: key loss or a temporary
    /// failure (ADR 0008 section 2.3 rule 1). No wrap was written or opened.
    #[error(transparent)]
    Factor(#[from] FactorError),
    /// An internal step failed (unreachable in practice).
    #[error("an internal cryptographic operation failed")]
    Internal,
}

/// Why an identity record (`IdentityDoc`, `DeviceList`, `Profile`, spec
/// §3.1) was refused, or could not be built. Carries no key, signature, name
/// or image byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RecordError {
    /// Size, protobuf, canonical form or a structural rule (`pigeon-proto`).
    #[error("identity record refused")]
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
    /// The ML-DSA-87 identity key given to a signer was not derived from the
    /// seed of its identity key; no signer was made (ADR 0012 section 2.8).
    #[error("the PQ identity key is not paired with the identity key")]
    UnpairedIdentityKeys,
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
    /// A library refused to sign, a contact's reload state (a set holding a
    /// pin) was given to the signer, or an internal invariant of the pinned
    /// view broke; nothing about the input.
    #[error("internal error while signing an identity record")]
    Internal,
}

/// Why a device bundle or a batch of one-time prekeys (ADR 0014 section 2.6)
/// was refused, or could not be built. Carries no key, id or signature byte.
/// A node answers [`DirectoryError::DeviceNotActive`] with
/// `DEVICE_NOT_ACTIVE` and every other variant with `INVALID` (ADR 0014
/// section 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DirectoryError {
    /// Size, protobuf, canonical form or a structural rule (`pigeon-proto`).
    #[error("directory message refused")]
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

/// Why a mailbox registration record (ADR 0021 section 2.3) was refused or
/// could not be built. Carries no key, version or signature byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MailboxRegistrationError {
    /// The mailbox public key is not in canonical form (ADR 0001 section 2.9).
    #[error("the mailbox public key is not valid")]
    MailboxKey(#[source] IdentityKeyError),
    /// The write public key is not in canonical form (ADR 0001 section 2.9).
    #[error("the write public key is not valid")]
    WriteKey(#[source] IdentityKeyError),
    /// The signature is not exactly 64 bytes, has a scalar `s >= L`, or does
    /// not verify under the mailbox key.
    #[error("the registration signature is not valid")]
    InvalidSignature,
    /// The version is not above the floor the verifier holds for the mailbox
    /// id (ADR 0021 section 2.3).
    #[error("the registration version is not above the held version")]
    VersionNotAboveFloor,
    /// The version equals the held one but the record bytes differ; only a
    /// byte-identical record is idempotent (ADR 0021 section 2.3).
    #[error("a different record already holds this registration version")]
    SameVersionOtherBytes,
    /// The held record the caller passed as the floor belongs to another
    /// mailbox id; nothing was compared.
    #[error("the held record is for another mailbox")]
    FloorOfAnotherMailbox,
    /// Signing refused, public key not derivable, or the fresh signature did not
    /// verify.
    #[error("internal error while building a registration record")]
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T6: every variant of `SeedError` carries a position, a set of group
    /// indexes or nothing; a new field of another type fails this match.
    #[test]
    fn no_seed_error_carries_a_character() {
        fn fields(error: SeedError) -> (Option<usize>, Option<SeedGroups>) {
            match error {
                SeedError::InvalidCharacter { index } => (Some(index), None),
                SeedError::CheckMismatch { groups } => (None, Some(groups)),
                SeedError::WrongLength
                | SeedError::TooShort
                | SeedError::TooLong
                | SeedError::BetweenForms => (None, None),
            }
        }
        assert_eq!(fields(SeedError::TooLong), (None, None));
        assert_eq!(
            SeedError::BetweenForms.to_string(),
            "the typed seed has more than 64 and fewer than 80 seed characters"
        );
        let mut groups = SeedGroups::EMPTY;
        groups.insert(2);
        let error = SeedError::CheckMismatch { groups };
        assert_eq!(fields(error), (None, Some(groups)));
        assert_eq!(
            error.to_string(),
            "the check letter does not match in the seed groups 3 (counted from 1)"
        );
    }

    #[test]
    fn a_base_error_keeps_its_variant_and_its_text() {
        let error = CryptoError::from(BaseError::InvalidDeviceId);
        assert_eq!(error, CryptoError::InvalidDeviceId);
        assert_eq!(error.to_string(), BaseError::InvalidDeviceId.to_string());
    }

    #[test]
    fn error_messages_carry_no_input_data() {
        let text = SeedError::InvalidCharacter { index: 5 }.to_string();
        assert!(text.contains('5'), "only the position is reported");
        assert_ne!(CryptoError::InvalidSignature.to_string(), "");
    }
}
