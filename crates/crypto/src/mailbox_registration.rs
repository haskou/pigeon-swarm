// SPDX-License-Identifier: AGPL-3.0-only
//! The signed registration record of a mailbox (ADR 0021 section 2.3).
//!
//! The record binds a mailbox id to its current write key and is signed by the
//! mailbox key `MK` with `XEdDSA`:
//!
//! ```text
//! pigeon.mailbox-keys.v1 || mailbox_public_key (33) || u64 version (BE) || write_public_key (33)
//! ```
//!
//! 96 signed bytes, every field of fixed length, so one value has one encoding.
//! On the wire the record is the three fields and the 64-byte signature (138
//! bytes of content). It is self-certifying: any node verifies it with the key
//! inside it, so a stranger cannot register an id whose key it does not hold.
//!
//! This module is the cryptographic half of the node's accept rule: both keys
//! canonical (at parse), the version against the floor the verifier holds, then
//! the signature (canonical scalar, `s < L`). The size cap, the canonical
//! protobuf re-encoding and the admission policy belong to the wire layer
//! (`pigeon-proto`, PS-495) and the node.

use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::MAILBOX_KEYS_DOMAIN;

use crate::error::{CryptoError, MailboxRegistrationError};
use crate::keys::PUBLIC_KEY_LEN;
use crate::mailbox_key::{MAILBOX_SIGNATURE_LEN, MailboxKey, MailboxPublicKey, MailboxSignature};
use crate::mailbox_stand_in::StandInMailboxKey;
use crate::mailbox_write_key::MailboxWritePublicKey;

/// Signing domain of the registration record, signed by `MK`; defined in
/// `pigeon-proto` (ADR 0021 section 2.3, ADR 0001 \[A21\]).
const REGISTRATION_DOMAIN: &[u8] = MAILBOX_KEYS_DOMAIN;

/// Bytes of the signed message: the domain, `MK_public`, the version, `WK_public`.
pub const REGISTRATION_SIGNED_LEN: usize = 22 + PUBLIC_KEY_LEN + 8 + PUBLIC_KEY_LEN;

/// Bytes of the record content on the wire: `MK_public`, the version,
/// `WK_public` and the signature (ADR 0021 section 2.3).
pub const REGISTRATION_CONTENT_LEN: usize =
    PUBLIC_KEY_LEN + 8 + PUBLIC_KEY_LEN + MAILBOX_SIGNATURE_LEN;

/// The version of the stand-in record: the version of a first registration
/// (ADR 0021 section 2.3). The stand-in only has to decode like a stored
/// record, so any version would do; this one is the most common.
const STAND_IN_VERSION: u64 = 1;

const _: () = assert!(REGISTRATION_DOMAIN.len() == 22);
const _: () = assert!(REGISTRATION_SIGNED_LEN == 96);
const _: () = assert!(REGISTRATION_CONTENT_LEN == 138);

/// What the verifier already holds for the mailbox id of a record (ADR 0021
/// section 2.3, "The version floor outlives the registration").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionFloor<'a> {
    /// Nothing: no registration and no tombstone for this id.
    Unset,
    /// The registration was removed and only the highest version it ever had
    /// is kept. No bytes remain, so no record is idempotent against it.
    Tombstone {
        /// The highest version the mailbox had.
        highest_version: u64,
    },
    /// The record the verifier holds. It must be for the same mailbox.
    Held(&'a MailboxRegistration),
}

/// What an accepted record means for the verifier's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationOutcome {
    /// The version is above the floor: store the record and raise the floor.
    Newer,
    /// The record is byte-identical to the held one: nothing changes.
    Repeat,
}

/// A mailbox registration record: a signed binding of `MK_public` to
/// `WK_public` at a version. Public data; its `Debug` shows truncated keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxRegistration {
    mailbox_public_key: MailboxPublicKey,
    version: u64,
    write_public_key: MailboxWritePublicKey,
    signature: MailboxSignature,
}

impl MailboxRegistration {
    /// Signs the record of `mailbox_key` for `write_public_key` at `version`.
    ///
    /// The signature is checked before the record is returned (a write check),
    /// so a signing fault never leaves the device. `XEdDSA` signatures are
    /// randomized: two records for the same fields differ in their signature
    /// and are different bytes for the floor rule.
    ///
    /// # Errors
    ///
    /// [`MailboxRegistrationError::Internal`] if signing fails or the fresh
    /// signature does not verify.
    pub fn sign(
        mailbox_key: &MailboxKey,
        version: u64,
        write_public_key: &MailboxWritePublicKey,
    ) -> Result<Self, MailboxRegistrationError> {
        let mailbox_public_key = mailbox_key
            .public_key()
            .map_err(|_| MailboxRegistrationError::Internal)?;
        Self::signed_with(mailbox_public_key, version, write_public_key, |message| {
            mailbox_key.sign(message)
        })
    }

    /// A valid record that nobody holds the keys of, for the constant-work
    /// stand-in of the node's registry (ADR 0021 section 2.5, equal work): a
    /// miss decodes it so that it costs what a hit costs. Its mailbox key is a
    /// [`StandInMailboxKey`] and its write key the public half of another
    /// stand-in, both from the operating system generator alone (no profile is
    /// unlocked, ADR 0013 rows 26 and 27); both private halves are dropped,
    /// so wiped, before this returns.
    ///
    /// # Errors
    ///
    /// [`MailboxRegistrationError::Internal`] if a public half cannot be
    /// derived, signing fails or the fresh signature does not verify.
    pub fn stand_in() -> Result<Self, MailboxRegistrationError> {
        let mailbox_key = StandInMailboxKey::generate();
        let mailbox_public_key = mailbox_key
            .public_key()
            .map_err(|_| MailboxRegistrationError::Internal)?;
        let write_public_key =
            MailboxWritePublicKey::stand_in().map_err(|_| MailboxRegistrationError::Internal)?;
        Self::signed_with(
            mailbox_public_key,
            STAND_IN_VERSION,
            &write_public_key,
            |message| mailbox_key.sign(message),
        )
    }

    /// Signs the record of `mailbox_public_key` with `sign` and checks the
    /// signature before the record is returned (the write check of
    /// [`Self::sign`]).
    fn signed_with(
        mailbox_public_key: MailboxPublicKey,
        version: u64,
        write_public_key: &MailboxWritePublicKey,
        sign: impl FnOnce(&[u8]) -> Result<MailboxSignature, CryptoError>,
    ) -> Result<Self, MailboxRegistrationError> {
        let signed = signed_bytes_of(&mailbox_public_key, version, write_public_key);
        let signature = sign(&signed).map_err(|_| MailboxRegistrationError::Internal)?;
        let record = Self {
            mailbox_public_key,
            version,
            write_public_key: *write_public_key,
            signature,
        };
        record
            .check_signature()
            .map_err(|_| MailboxRegistrationError::Internal)?;
        Ok(record)
    }

    /// Reads a record received from outside, field by field.
    ///
    /// # Errors
    ///
    /// [`MailboxRegistrationError::MailboxKey`] or
    /// [`MailboxRegistrationError::WriteKey`] for a key that is not canonical
    /// (checked before anything is hashed or verified), and
    /// [`MailboxRegistrationError::InvalidSignature`] unless the signature is
    /// exactly 64 bytes. The signature itself is checked by [`Self::verify`] or
    /// [`Self::verify_signature`].
    pub fn from_parts(
        mailbox_public_key: &[u8],
        version: u64,
        write_public_key: &[u8],
        signature: &[u8],
    ) -> Result<Self, MailboxRegistrationError> {
        Ok(Self {
            mailbox_public_key: MailboxPublicKey::from_serialized(mailbox_public_key)
                .map_err(MailboxRegistrationError::MailboxKey)?,
            version,
            write_public_key: MailboxWritePublicKey::from_serialized(write_public_key)
                .map_err(MailboxRegistrationError::WriteKey)?,
            signature: MailboxSignature::from_bytes(signature)
                .map_err(|_| MailboxRegistrationError::InvalidSignature)?,
        })
    }

    /// The node's accept rule for the record, after the size cap and the
    /// canonical re-encoding: the version against `floor`, then the signature
    /// under the mailbox key (ADR 0021 section 2.3).
    ///
    /// # Errors
    ///
    /// [`MailboxRegistrationError::VersionNotAboveFloor`] when the version is
    /// not above the floor; [`MailboxRegistrationError::SameVersionOtherBytes`]
    /// when it equals the held version with other bytes;
    /// [`MailboxRegistrationError::FloorOfAnotherMailbox`] when the held record
    /// is for another mailbox; [`MailboxRegistrationError::InvalidSignature`]
    /// when the signature (scalar `s >= L` included) does not verify.
    pub fn verify(
        &self,
        floor: &VersionFloor<'_>,
    ) -> Result<RegistrationOutcome, MailboxRegistrationError> {
        let outcome = self.check_floor(floor)?;
        self.check_signature()?;
        Ok(outcome)
    }

    /// The signature half of the accept rule, alone: the one `XEdDSA` check
    /// under the mailbox key (canonical scalar, `s < L`), with no floor read,
    /// no hash and no mailbox id. A node runs it before it takes any store
    /// lock, then hands the result to
    /// [`VerifiedMailboxRegistration::check_floor`] under its own lock.
    ///
    /// The two-step path puts the signature first, so a record that fails both
    /// checks is refused as [`MailboxRegistrationError::InvalidSignature`] here
    /// where [`Self::verify`] reports the floor error. Both are a DENIED on the
    /// wire and the set of records that pass is the same, so this is not a
    /// second accept rule.
    ///
    /// # Errors
    ///
    /// [`MailboxRegistrationError::InvalidSignature`] when the signature
    /// (scalar `s >= L` included) does not verify; no other error.
    pub fn verify_signature(
        &self,
    ) -> Result<VerifiedMailboxRegistration, MailboxRegistrationError> {
        self.check_signature()?;
        Ok(VerifiedMailboxRegistration { record: *self })
    }

    /// The mailbox id of the record, derived from its mailbox public key.
    #[must_use]
    pub fn mailbox_id(&self) -> MailboxId {
        self.mailbox_public_key.mailbox_id()
    }

    /// `MK_public`.
    #[must_use]
    pub fn mailbox_public_key(&self) -> &MailboxPublicKey {
        &self.mailbox_public_key
    }

    /// The registration version.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// `WK_public`.
    #[must_use]
    pub fn write_public_key(&self) -> &MailboxWritePublicKey {
        &self.write_public_key
    }

    /// The signature by the mailbox key.
    #[must_use]
    pub fn signature(&self) -> &MailboxSignature {
        &self.signature
    }

    /// The 96 bytes that the mailbox key signs, rebuilt from the fields (a
    /// receiver never takes them from the sender).
    #[must_use]
    pub fn signed_bytes(&self) -> [u8; REGISTRATION_SIGNED_LEN] {
        signed_bytes_of(
            &self.mailbox_public_key,
            self.version,
            &self.write_public_key,
        )
    }

    /// The 138 bytes of record content: `MK_public`, version, `WK_public`,
    /// signature. Two records are the same bytes exactly when these are equal.
    #[must_use]
    pub fn content_bytes(&self) -> [u8; REGISTRATION_CONTENT_LEN] {
        let signed = self.signed_bytes();
        let mut bytes = [0_u8; REGISTRATION_CONTENT_LEN];
        let fields = &signed[REGISTRATION_DOMAIN.len()..];
        bytes[..fields.len()].copy_from_slice(fields);
        bytes[fields.len()..].copy_from_slice(self.signature.as_bytes());
        bytes
    }

    fn check_floor(
        &self,
        floor: &VersionFloor<'_>,
    ) -> Result<RegistrationOutcome, MailboxRegistrationError> {
        match floor {
            VersionFloor::Unset => Ok(RegistrationOutcome::Newer),
            VersionFloor::Tombstone { highest_version } => {
                if self.version > *highest_version {
                    Ok(RegistrationOutcome::Newer)
                } else {
                    Err(MailboxRegistrationError::VersionNotAboveFloor)
                }
            }
            VersionFloor::Held(held) => self.check_against_held(held),
        }
    }

    fn check_against_held(
        &self,
        held: &Self,
    ) -> Result<RegistrationOutcome, MailboxRegistrationError> {
        if held.mailbox_public_key != self.mailbox_public_key {
            return Err(MailboxRegistrationError::FloorOfAnotherMailbox);
        }
        if self.version > held.version {
            Ok(RegistrationOutcome::Newer)
        } else if self.version < held.version {
            Err(MailboxRegistrationError::VersionNotAboveFloor)
        } else if self.content_bytes() == held.content_bytes() {
            Ok(RegistrationOutcome::Repeat)
        } else {
            Err(MailboxRegistrationError::SameVersionOtherBytes)
        }
    }

    fn check_signature(&self) -> Result<(), MailboxRegistrationError> {
        self.mailbox_public_key
            .verify(&self.signed_bytes(), &self.signature)
            .map_err(|_| MailboxRegistrationError::InvalidSignature)
    }
}

/// A [`MailboxRegistration`] whose signature [`MailboxRegistration::verify_signature`]
/// has checked. Public data (keys, version, signature).
///
/// The only constructor is `verify_signature`: the field is private to this
/// module and the type has no `From`, `Default`, `Deref` or `Deserialize`, so
/// holding a value proves that the signature verified. The value carries no
/// floor; [`Self::check_floor`] takes the floor at call time, so a stale floor
/// cannot be baked in (ADR 0021 section 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedMailboxRegistration {
    record: MailboxRegistration,
}

impl VerifiedMailboxRegistration {
    /// The record whose signature verified.
    #[must_use]
    pub fn record(&self) -> &MailboxRegistration {
        &self.record
    }

    /// The version half of the accept rule, with no signature work: the record
    /// against `floor`, as the floor step of [`MailboxRegistration::verify`].
    ///
    /// # Errors
    ///
    /// [`MailboxRegistrationError::VersionNotAboveFloor`] when the version is
    /// not above the floor; [`MailboxRegistrationError::SameVersionOtherBytes`]
    /// when it equals the held version with other bytes;
    /// [`MailboxRegistrationError::FloorOfAnotherMailbox`] when the held record
    /// is for another mailbox.
    pub fn check_floor(
        &self,
        floor: &VersionFloor<'_>,
    ) -> Result<RegistrationOutcome, MailboxRegistrationError> {
        self.record.check_floor(floor)
    }
}

/// The signed message of ADR 0021 section 2.3: every field has a fixed length.
fn signed_bytes_of(
    mailbox_public_key: &MailboxPublicKey,
    version: u64,
    write_public_key: &MailboxWritePublicKey,
) -> [u8; REGISTRATION_SIGNED_LEN] {
    let mut bytes = [0_u8; REGISTRATION_SIGNED_LEN];
    let domain_end = REGISTRATION_DOMAIN.len();
    let key_end = domain_end + PUBLIC_KEY_LEN;
    let version_end = key_end + 8;
    bytes[..domain_end].copy_from_slice(REGISTRATION_DOMAIN);
    bytes[domain_end..key_end].copy_from_slice(&mailbox_public_key.serialize());
    bytes[key_end..version_end].copy_from_slice(&version.to_be_bytes());
    bytes[version_end..].copy_from_slice(&write_public_key.serialize());
    bytes
}

#[cfg(test)]
mod tests;
