// SPDX-License-Identifier: AGPL-3.0-only
//! The write grant: the private write key on its way to a grantee (ADR 0021
//! section 2.5).
//!
//! A grant is a payload record of seven fields in a fixed order:
//!
//! ```text
//! u8 version (1) || u8 len(network_id) || network_id || mailbox_id (32)
//!                || write_private_key (32) || u64 registration_version (BE)
//! ```
//!
//! at most 329 bytes (a network id is 1 to 255 bytes). It travels only inside
//! an end-to-end encrypted payload: `append_to` writes it into a
//! [`SecretPayload`], which only a session can encrypt. There is no function
//! that returns the record bytes or the private key bytes, in a product build;
//! tests read the private key bytes of the key a grant carries through
//! `canary_bytes`, which exists only in a test build (unit tests and the
//! feature `test-support`).
//!
//! **Two types, one record (card PS-864, user decision 2026-11-01 on
//! SL-HOLD863).** [`WriteGrant`] holds a key this device made
//! ([`MailboxWriteKey`]); it is written and never read. What a reader gets is a
//! [`ReceivedWriteGrant`], holding a [`ReceivedWriteKey`]: any 32 bytes of the
//! record, with no conversion into a [`MailboxWriteKey`], since a record proves
//! nothing about how its key was made. Both are secret types: zeroized on drop,
//! no `Debug`, `Display`, `Clone`, `Serialize` or bytes getter (compile-fail
//! tests in `tests/ui/fail/write_grant_*.rs` and
//! `tests/ui/fail/received_write_grant_*.rs`).
//!
//! The receiver reads the record straight out of the decrypted payload with
//! [`WriteGrant::parse_prefix`] or [`WriteGrant::parse`], which refuse every
//! second encoding of the fixed layout. That the sender was a bound,
//! send-ready session of an accepted correspondent, and that the network is
//! one the receiver is in, are the session layer's checks (ADR 0021 section
//! 2.5, "Rules for sending and accepting a grant"). The content of this file
//! is held by its reviewed digest in `tests/capability_files.txt`.

use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::{MAILBOX_ID_BYTES, MailboxId};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

use crate::mailbox_registration::MailboxRegistration;
use crate::mailbox_write_key::{MailboxWriteKey, PRIVATE_KEY_LEN};
use crate::received_write_key::ReceivedWriteKey;
use crate::secret_payload::{SecretPayload, SecretPayloadError};

/// The version byte of the grant record (ADR 0021 section 2.5: "a version
/// byte"; the first and only layout is 1).
pub const WRITE_GRANT_VERSION: u8 = 1;

/// Bytes of the registration version inside the record: a big-endian `u64`.
const REGISTRATION_VERSION_LEN: usize = size_of::<u64>();

/// Bytes of the record around the network id: the version, the length, the
/// mailbox id, the private key and the registration version.
const FIXED_LEN: usize = 1 + 1 + MAILBOX_ID_BYTES + PRIVATE_KEY_LEN + REGISTRATION_VERSION_LEN;

/// The longest record: a network id of 255 bytes (ADR 0021 section 2.5: 329).
pub const MAX_WRITE_GRANT_LEN: usize = FIXED_LEN + 255;

const _: () = assert!(MAX_WRITE_GRANT_LEN == 329);

/// Why a grant was refused or could not be written. It carries no key,
/// network or mailbox byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WriteGrantError {
    /// The record ends before its last field.
    #[error("the write grant is shorter than its fields")]
    Truncated,
    /// Bytes follow the last field of a record that was to be exact.
    #[error("the write grant has bytes after its last field")]
    TrailingBytes,
    /// The version byte is not [`WRITE_GRANT_VERSION`].
    #[error("the write grant has an unknown version")]
    UnsupportedVersion,
    /// The network id is empty.
    #[error("the write grant names no network")]
    EmptyNetworkId,
    /// The grant names another mailbox than the registration.
    #[error("the write grant is for another mailbox")]
    WrongMailbox,
    /// The grant names another registration version than the registration.
    #[error("the write grant is for another registration version")]
    WrongVersion,
    /// The private key in the grant is not the registration's write key.
    #[error("the write grant does not hold the registered write key")]
    WrongWriteKey,
    /// The public half of the key could not be derived.
    #[error("internal error while checking a write grant")]
    Internal,
}

/// A write grant of a key this device made: the right to write to one mailbox
/// at one registration version, on its way out.
pub struct WriteGrant {
    network_id: NetworkId,
    mailbox_id: MailboxId,
    write_key: MailboxWriteKey,
    registration_version: u64,
}

// The private key is the only secret field and wipes itself on drop (it is a
// `MailboxWriteKey`); the network id, mailbox id and version are public.
impl ZeroizeOnDrop for WriteGrant {}

impl WriteGrant {
    /// A grant of `write_key` for `mailbox_id` in `network_id` at
    /// `registration_version`. The grant holds its own copy of the key; the
    /// owner keeps `write_key`.
    #[must_use]
    pub fn new(
        network_id: NetworkId,
        mailbox_id: MailboxId,
        write_key: &MailboxWriteKey,
        registration_version: u64,
    ) -> Self {
        Self {
            network_id,
            mailbox_id,
            write_key: write_key.duplicate(),
            registration_version,
        }
    }

    /// The number of bytes [`Self::append_to`] writes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        encoded_len(&self.network_id)
    }

    /// Writes the record into `payload` (the export of the private write key:
    /// the payload can only be encrypted by a session).
    ///
    /// # Errors
    ///
    /// [`SecretPayloadError::Full`] when the record does not fit; nothing is
    /// written then.
    pub fn append_to(&self, payload: &mut SecretPayload) -> Result<(), SecretPayloadError> {
        append_record(
            payload,
            (
                &self.network_id,
                &self.mailbox_id,
                self.registration_version,
            ),
            |out| self.write_key.append_private_bytes_to(out),
        )
    }

    /// Reads one record from the start of `bytes` (a decrypted payload) and
    /// returns it with the number of bytes it took, so the caller can cut it
    /// out of the payload. What it yields is a [`ReceivedWriteGrant`], whatever
    /// the record holds.
    ///
    /// # Errors
    ///
    /// [`WriteGrantError::Truncated`], [`WriteGrantError::UnsupportedVersion`]
    /// or [`WriteGrantError::EmptyNetworkId`].
    pub fn parse_prefix(bytes: &[u8]) -> Result<(ReceivedWriteGrant, usize), WriteGrantError> {
        let mut rest = bytes;
        let [version] = *take_array(&mut rest)?;
        if version != WRITE_GRANT_VERSION {
            return Err(WriteGrantError::UnsupportedVersion);
        }
        let [network_id_len] = *take_array(&mut rest)?;
        let network_id = take(&mut rest, usize::from(network_id_len))?;
        // The length byte caps the id at 255 bytes, so the one way
        // `NetworkId::new` can refuse here is an empty id.
        let network_id =
            NetworkId::new(network_id.to_vec()).map_err(|_| WriteGrantError::EmptyNetworkId)?;
        let mailbox_id: &[u8; MAILBOX_ID_BYTES] = take_array(&mut rest)?;
        let private_key: &[u8; PRIVATE_KEY_LEN] = take_array(&mut rest)?;
        let registration_version: &[u8; REGISTRATION_VERSION_LEN] = take_array(&mut rest)?;
        let grant = ReceivedWriteGrant {
            network_id,
            mailbox_id: MailboxId::new(*mailbox_id),
            write_key: ReceivedWriteKey::from_grant_bytes(private_key),
            registration_version: u64::from_be_bytes(*registration_version),
        };
        Ok((grant, bytes.len() - rest.len()))
    }

    /// Reads a record that must be exactly `bytes`.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::parse_prefix`] and
    /// [`WriteGrantError::TrailingBytes`] when bytes follow the record.
    pub fn parse(bytes: &[u8]) -> Result<ReceivedWriteGrant, WriteGrantError> {
        let (grant, consumed) = Self::parse_prefix(bytes)?;
        if consumed == bytes.len() {
            Ok(grant)
        } else {
            Err(WriteGrantError::TrailingBytes)
        }
    }

    /// The network the mailbox is in.
    #[must_use]
    pub fn network_id(&self) -> &NetworkId {
        &self.network_id
    }

    /// The mailbox the grant writes to.
    #[must_use]
    pub fn mailbox_id(&self) -> &MailboxId {
        &self.mailbox_id
    }

    /// The registration version the write key belongs to.
    #[must_use]
    pub fn registration_version(&self) -> u64 {
        self.registration_version
    }
}

/// A write grant as this account holds it: read from a record, or built from
/// the typed parts of one it holds, to carry it on to another of its devices
/// (ADR 0021 section 2.5, "Received grants are account-wide"). It never holds a
/// [`MailboxWriteKey`], and it has no constructor from raw bytes but the reader
/// of the record.
pub struct ReceivedWriteGrant {
    network_id: NetworkId,
    mailbox_id: MailboxId,
    write_key: ReceivedWriteKey,
    registration_version: u64,
}

// The private key is the only secret field and wipes itself on drop (it is a
// `ReceivedWriteKey`); the network id, mailbox id and version are public.
impl ZeroizeOnDrop for ReceivedWriteGrant {}

impl ReceivedWriteGrant {
    /// A grant of a key this account received, for `mailbox_id` in `network_id`
    /// at `registration_version`. The grant takes `write_key` itself: the key
    /// block moves in, no second copy of the private key is made, and the
    /// caller no longer holds it.
    #[must_use]
    pub fn new(
        network_id: NetworkId,
        mailbox_id: MailboxId,
        write_key: ReceivedWriteKey,
        registration_version: u64,
    ) -> Self {
        Self {
            network_id,
            mailbox_id,
            write_key,
            registration_version,
        }
    }

    /// The number of bytes [`Self::append_to`] writes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        encoded_len(&self.network_id)
    }

    /// Writes the record into `payload`, to carry the grant on to another device
    /// of the account (the payload can only be encrypted by a session).
    ///
    /// # Errors
    ///
    /// [`SecretPayloadError::Full`] when the record does not fit; nothing is
    /// written then.
    pub fn append_to(&self, payload: &mut SecretPayload) -> Result<(), SecretPayloadError> {
        append_record(
            payload,
            (
                &self.network_id,
                &self.mailbox_id,
                self.registration_version,
            ),
            |out| self.write_key.append_private_bytes_to(out),
        )
    }

    /// Checks the grant against the registration record the grantee holds for
    /// the mailbox: the same id, the same version and a private key whose
    /// public half is the registered write key. A grantee should run this
    /// before it stores the grant, so a garbled or misdirected grant never
    /// replaces a working one.
    ///
    /// # Errors
    ///
    /// [`WriteGrantError::WrongMailbox`], [`WriteGrantError::WrongVersion`] or
    /// [`WriteGrantError::WrongWriteKey`], in this order;
    /// [`WriteGrantError::Internal`] if the public half cannot be derived.
    pub fn check_registration(
        &self,
        registration: &MailboxRegistration,
    ) -> Result<(), WriteGrantError> {
        if registration.mailbox_id() != self.mailbox_id {
            return Err(WriteGrantError::WrongMailbox);
        }
        if registration.version() != self.registration_version {
            return Err(WriteGrantError::WrongVersion);
        }
        let public_key = self
            .write_key
            .public_key()
            .map_err(|_| WriteGrantError::Internal)?;
        if &public_key == registration.write_public_key() {
            Ok(())
        } else {
            Err(WriteGrantError::WrongWriteKey)
        }
    }

    /// The network the mailbox is in.
    #[must_use]
    pub fn network_id(&self) -> &NetworkId {
        &self.network_id
    }

    /// The mailbox the grant writes to.
    #[must_use]
    pub fn mailbox_id(&self) -> &MailboxId {
        &self.mailbox_id
    }

    /// The registration version the write key belongs to.
    #[must_use]
    pub fn registration_version(&self) -> u64 {
        self.registration_version
    }

    /// The write key, to sign `Put` proofs with and to seal for the store.
    #[must_use]
    pub fn write_key(&self) -> &ReceivedWriteKey {
        &self.write_key
    }
}

/// The bytes of a record for `network_id`.
fn encoded_len(network_id: &NetworkId) -> usize {
    FIXED_LEN + network_id.as_bytes().len()
}

/// Writes a record of the public fields around the private key, all or nothing:
/// `(network, mailbox, registration version)`, and `append_key` for the 32 bytes.
fn append_record(
    payload: &mut SecretPayload,
    (network_id, mailbox_id, registration_version): (&NetworkId, &MailboxId, u64),
    append_key: impl FnOnce(&mut SecretPayload) -> Result<(), SecretPayloadError>,
) -> Result<(), SecretPayloadError> {
    let Ok(network_id_len) = u8::try_from(network_id.as_bytes().len()) else {
        // A `NetworkId` is at most 255 bytes; refuse rather than truncate.
        return Err(SecretPayloadError::Full);
    };
    // After this check no single write below can fail.
    if encoded_len(network_id) > payload.remaining() {
        return Err(SecretPayloadError::Full);
    }
    payload.push(WRITE_GRANT_VERSION)?;
    payload.push(network_id_len)?;
    payload.extend_from_slice(network_id.as_bytes())?;
    payload.extend_from_slice(mailbox_id.as_bytes())?;
    append_key(payload)?;
    payload.extend_from_slice(&registration_version.to_be_bytes())
}

/// Cuts `length` bytes off the front of `rest`.
fn take<'a>(rest: &mut &'a [u8], length: usize) -> Result<&'a [u8], WriteGrantError> {
    let (head, tail) = rest
        .split_at_checked(length)
        .ok_or(WriteGrantError::Truncated)?;
    *rest = tail;
    Ok(head)
}

/// Cuts `N` bytes off the front of `rest` as a reference into the input, so a
/// private key is never copied to an unwiped stack array.
fn take_array<'a, const N: usize>(rest: &mut &'a [u8]) -> Result<&'a [u8; N], WriteGrantError> {
    <&[u8; N]>::try_from(take(rest, N)?).map_err(|_| WriteGrantError::Truncated)
}

#[cfg(test)]
mod tests;
