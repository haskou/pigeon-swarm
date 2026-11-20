// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox key `MK` and the mailbox write key `WK`, sealed under the root
//! key for the `SQLCipher` store (ADR 0021 section 2.2: "inside `SQLCipher`";
//! spec §3.3: everything local is encrypted under the root key). Card PS-510.
//!
//! ```text
//! wrapped form    = version (1) ‖ nonce (12) ‖ sealed scalar (32) ‖ GCM tag (16)   61 bytes
//! AES-256-GCM key = the root key
//! AAD             = label ‖ version ‖ mailbox_id (32) ‖ public key (33)
//! label           = "pigeon.store.mailbox-key.v1"        for MK
//!                   "pigeon.store.mailbox-write-key.v1"  for WK
//!                   "pigeon.store.received-write-key.v1" for a received key
//! ```
//!
//! The only way the store gets the bytes of a [`MailboxKey`] or a
//! [`MailboxWriteKey`] is sealed: `wrap` for the store to write,
//! `MailboxKey::open_sealed` and `MailboxWriteKey::open_sealed` to read them
//! back. There is no accessor for the scalar in clear. The seal and the AAD are
//! in `seal::scalar` (card PS-863); the opening decrypts into the block inside
//! `mailbox_scalar.rs`, the file that owns it, so no writable block leaves it
//! (card PS-741). This file keeps the record and the hedged nonce. The layout
//! is the one of the sealed device key ([`super::device_key_wrap`]), with the
//! purpose string, the mailbox id and the public half of the key in the AAD.
//!
//! **Kind.** Each kind has its own label, so a sealed `MK` does not open as a
//! `WK` (or as a device key, database key or set of prekeys) even under the
//! same root key, mailbox id and public key. The two public types differ as
//! well, so the store cannot mix them up by accident. A write key read from a
//! grant is a third kind, in the child module [`received`] (card PS-864).
//!
//! **Mailbox and key are one unit.** The mailbox id and the public half are
//! stored next to the sealed record in clear, so nothing else would notice an
//! edit of one of them, or a record moved to another mailbox's row (or, for a
//! `WK`, to another registration version's row, whose public half differs).
//! Both are in the AAD, and `open_sealed` takes the pair the store holds: the
//! tag verifies only for the pair the key was sealed for. After the tag
//! verified, `open_sealed` derives the public half of the opened scalar and
//! requires it to be the one given, so the bytes the store holds are a key
//! that signs for it.
//!
//! **Canonical form.** The record is exactly 61 bytes with a version inside
//! the reader's window ([`WrappedMailboxKey::from_bytes`]); the public half
//! and the mailbox id are validated types (33 bytes, type byte `0x05`,
//! canonical `u` coordinate; 32 bytes). The scalar is any 32 bytes (libsignal
//! clamps it when it reads it) and has no second form to refuse: it is the
//! secret the key was made from, authenticated by the tag.
//!
//! **Nonce.** 12 bytes, hedged like the nonce of the wrapped database key (ADR
//! 0013 section 3.2 rule D3, row 28): `HKDF(salt = R, IKM = HK ‖ scalar, info =
//! domain ‖ 0x00 ‖ u16 BE len(AAD) ‖ AAD)`, with `HK` derived from the root key
//! and `R` from the aborting draw path (section 3.6). A generator that repeats
//! `R` (a cloned VM, a fork) still gives a different nonce to a different key
//! or AAD, so two seals under one root key do not share a nonce, which would
//! leak the XOR of two scalars and the GHASH key. The domain is one per kind
//! (`pigeon.random.mailbox-key-nonce.v1`,
//! `pigeon.random.mailbox-write-key-nonce.v1`, ADR 0001 \[A23\];
//! `pigeon.random.received-write-key-nonce.v1`, \[A30\]).
//!
//! Residual risk, as for every secret in this crate: the AES key schedule and
//! the GHASH state inside `signal_crypto` have no `Drop` (ADR 0002 section 2.10
//! R1). The opened scalar is decrypted straight into its zeroizing heap block.

use pigeon_proto::mailbox_id::MailboxId;

use super::RootKey;
use super::format::{NONCE_LEN, SEALED_LEN};
use super::hedge_key::HedgeKey;
use super::seal::scalar::{ScalarKind, scalar_aad, seal_mailbox_key, seal_mailbox_write_key};
use crate::error::LocalProtectionError;
use crate::keys::PUBLIC_KEY_LEN;
use crate::mailbox_key::MailboxKey;
use crate::mailbox_scalar::CurveScalar;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::random;

pub mod received;

/// One kind of record: its label and the domain of its hedged nonce (ADR 0013
/// row 28).
struct Kind {
    /// The start of the AAD.
    label: ScalarKind,
    /// The registered `pigeon.random.*` domain of the nonce.
    nonce_domain: &'static [u8],
}

/// The record of a sealed `MK`.
const MAILBOX_KEY: Kind = Kind {
    label: ScalarKind::Mailbox,
    nonce_domain: random::MAILBOX_KEY_NONCE_DOMAIN,
};
/// The record of a sealed `WK`.
const MAILBOX_WRITE_KEY: Kind = Kind {
    label: ScalarKind::MailboxWrite,
    nonce_domain: random::MAILBOX_WRITE_KEY_NONCE_DOMAIN,
};

/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0012 AG4).
pub(super) const FORMAT_VERSION: u8 = 1;
/// The floor of the reader (ADR 0012 AG3). The coexistence window of v1 is
/// `[1, 1]`.
const MIN_FORMAT_VERSION: u8 = 1;
const _: () = assert!(MIN_FORMAT_VERSION <= FORMAT_VERSION);

/// Length of the stored form: version, nonce, sealed scalar and tag.
const RECORD_LEN: usize = 1 + NONCE_LEN + SEALED_LEN;

/// A sealed mailbox key: the stored form, 61 bytes. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedMailboxKey(Record);

/// A sealed mailbox write key: the stored form, 61 bytes. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedMailboxWriteKey(Record);

impl WrappedMailboxKey {
    /// The exact length of the stored form.
    pub const LEN: usize = RECORD_LEN;

    /// Reads a stored sealed key: a version inside the reader's window first,
    /// then the exact length, so a record of another version gets the version
    /// error whatever its length and reaches no AEAD (ADR 0012 AG3 and AG4).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::FormatVersionBelowFloor`] or
    /// [`LocalProtectionError::FormatVersionUnknown`] (checked first), and
    /// [`LocalProtectionError::Malformed`] for an empty input or a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        Record::parse(bytes).map(Self)
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.0
    }

    /// The format version byte of the record, for the opener.
    pub(super) const fn version(&self) -> u8 {
        self.0.version()
    }

    /// The nonce, for the opener.
    pub(super) fn nonce(&self) -> [u8; NONCE_LEN] {
        self.0.nonce()
    }

    /// The sealed scalar and tag, for the opener.
    pub(super) fn sealed(&self) -> [u8; SEALED_LEN] {
        self.0.sealed()
    }

    /// A record of any version, past the reader's window, for the test that an
    /// opener takes the version from the record. Compiled for the tests only.
    #[cfg(test)]
    pub(super) const fn from_test_record(bytes: [u8; RECORD_LEN]) -> Self {
        Self(Record(bytes))
    }
}

impl WrappedMailboxWriteKey {
    /// The exact length of the stored form.
    pub const LEN: usize = RECORD_LEN;

    /// Reads a stored sealed key; the checks and errors are those of
    /// [`WrappedMailboxKey::from_bytes`].
    ///
    /// # Errors
    ///
    /// As [`WrappedMailboxKey::from_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        Record::parse(bytes).map(Self)
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.0
    }

    /// The format version byte of the record, for the opener.
    pub(super) const fn version(&self) -> u8 {
        self.0.version()
    }

    /// The nonce, for the opener.
    pub(super) fn nonce(&self) -> [u8; NONCE_LEN] {
        self.0.nonce()
    }

    /// The sealed scalar and tag, for the opener.
    pub(super) fn sealed(&self) -> [u8; SEALED_LEN] {
        self.0.sealed()
    }

    /// A record of any version, past the reader's window, for the test that an
    /// opener takes the version from the record. Compiled for the tests only.
    #[cfg(test)]
    pub(super) const fn from_test_record(bytes: [u8; RECORD_LEN]) -> Self {
        Self(Record(bytes))
    }
}

impl MailboxKey {
    /// Seals this key under `root_key` for the store, bound to its own mailbox
    /// id and public half, and checks that the result opens again to the same
    /// key (the write check of ADR 0002 section 2.5 step 5).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable in practice). A
    /// generator failure aborts the process instead (ADR 0013 section 3.6).
    pub fn wrap(&self, root_key: &RootKey) -> Result<WrappedMailboxKey, LocalProtectionError> {
        let public = self
            .public_key()
            .map_err(|_| LocalProtectionError::Internal)?;
        let nonce = hedged_nonce(
            root_key,
            &MAILBOX_KEY,
            &public.mailbox_id(),
            &public.serialize(),
            self.scalar(),
        )?;
        let sealed = seal_mailbox_key(root_key, self, &nonce)?;
        let wrapped = WrappedMailboxKey(Record::assemble(&nonce, &sealed));
        confirm_written(Self::open_sealed(root_key, &wrapped, &public))?;
        Ok(wrapped)
    }
}

impl MailboxWriteKey {
    /// Seals this key under `root_key` for the store, bound to `mailbox_id`
    /// (the mailbox it writes to) and its own public half, and checks that the
    /// result opens again to the same key (ADR 0002 section 2.5 step 5).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable in practice). A
    /// generator failure aborts the process instead (ADR 0013 section 3.6).
    pub fn wrap(
        &self,
        root_key: &RootKey,
        mailbox_id: &MailboxId,
    ) -> Result<WrappedMailboxWriteKey, LocalProtectionError> {
        let public = self
            .public_key()
            .map_err(|_| LocalProtectionError::Internal)?;
        let nonce = hedged_nonce(
            root_key,
            &MAILBOX_WRITE_KEY,
            mailbox_id,
            &public.serialize(),
            self.scalar(),
        )?;
        let sealed = seal_mailbox_write_key(root_key, self, mailbox_id, &nonce)?;
        let wrapped = WrappedMailboxWriteKey(Record::assemble(&nonce, &sealed));
        confirm_written(Self::open_sealed(root_key, &wrapped, mailbox_id, &public))?;
        Ok(wrapped)
    }
}

/// The 61 stored bytes, common to every kind; the kind is the type that holds
/// them, so the public types cannot disagree with their label.
#[derive(Clone, PartialEq, Eq)]
struct Record([u8; RECORD_LEN]);

impl Record {
    /// Version window first, then the exact length.
    fn parse(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        let Some(&version) = bytes.first() else {
            return Err(LocalProtectionError::Malformed);
        };
        check_version(version)?;
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| LocalProtectionError::Malformed)
    }

    /// The record of the writer's format version around a sealed scalar.
    fn assemble(nonce: &[u8; NONCE_LEN], sealed: &[u8; SEALED_LEN]) -> Self {
        let mut bytes = [0_u8; RECORD_LEN];
        bytes[0] = FORMAT_VERSION;
        bytes[1..=NONCE_LEN].copy_from_slice(nonce);
        bytes[1 + NONCE_LEN..].copy_from_slice(sealed);
        Self(bytes)
    }

    /// The format version byte of the record, the one its AAD was built with:
    /// the opener reads it, so a later v2 reader still opens a v1 record.
    const fn version(&self) -> u8 {
        self.0[0]
    }

    /// The nonce of the record.
    fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = [0_u8; NONCE_LEN];
        nonce.copy_from_slice(&self.0[1..=NONCE_LEN]);
        nonce
    }

    /// The sealed scalar and its tag.
    fn sealed(&self) -> [u8; SEALED_LEN] {
        let mut sealed = [0_u8; SEALED_LEN];
        sealed.copy_from_slice(&self.0[1 + NONCE_LEN..]);
        sealed
    }
}

/// The nonce of a record of `kind`, hedged and bound to the scalar and to the
/// whole AAD (ADR 0013 row 28).
fn hedged_nonce(
    root_key: &RootKey,
    kind: &Kind,
    mailbox_id: &MailboxId,
    public_key: &[u8; PUBLIC_KEY_LEN],
    scalar: &CurveScalar,
) -> Result<[u8; NONCE_LEN], LocalProtectionError> {
    let associated_data = scalar_aad(kind.label, FORMAT_VERSION, mailbox_id, public_key);
    let prefix =
        random::length_prefix(&associated_data).map_err(|_| LocalProtectionError::Internal)?;
    let hedge_key = HedgeKey::derive(root_key)?;
    let mut nonce = [0_u8; NONCE_LEN];
    random::hedged(
        kind.nonce_domain,
        hedge_key.expose(),
        scalar.expose(),
        &[&prefix, &associated_data],
        &mut nonce,
    );
    Ok(nonce)
}

/// The write check of ADR 0002 section 2.5 step 5: the record just sealed must
/// open again. Whatever the reopening says, a failure here is a fault of the
/// seal itself, never a wrong password or a malformed input of the caller, so
/// it is [`LocalProtectionError::Internal`] (as in the sealed device key).
fn confirm_written<Key>(
    reopened: Result<Key, LocalProtectionError>,
) -> Result<(), LocalProtectionError> {
    reopened
        .map(|_| ())
        .map_err(|_| LocalProtectionError::Internal)
}

/// The format version must lie in `[MIN_FORMAT_VERSION, FORMAT_VERSION]`
/// (ADR 0012 AG3 and AG4). Checked first, on the one cleartext byte.
const fn check_version(version: u8) -> Result<(), LocalProtectionError> {
    if version < MIN_FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionBelowFloor)
    } else if version > FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionUnknown)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
