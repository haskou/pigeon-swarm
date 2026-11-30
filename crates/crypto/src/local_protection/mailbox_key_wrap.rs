// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox key `MK` and the mailbox write key `WK`, sealed under the root
//! key for the `SQLCipher` store (ADR 0021 section 2.2; spec section 3.3): 61
//! bytes, version, nonce, sealed scalar and GCM tag, with label, version,
//! mailbox id and public key in the AAD.
//!
//! The store gets the bytes of a [`MailboxKey`] or a [`MailboxWriteKey`] only
//! sealed: `wrap`, and `open_sealed` of each type; no accessor gives the scalar
//! in clear. Each kind has its own label (a received key is a third kind,
//! [`received`]), so one kind never opens as another. The mailbox id and the
//! public half are in the AAD and, after the tag, the opened scalar must derive
//! the given public half. The record is exactly 61 bytes. The nonce is hedged
//! per kind (ADR 0013 section 3.2 rule D3, row 28; domains ADR 0001 \[A23\],
//! \[A30\]). Layout, reasons and the residual risk: ADR 0013 section 3.9,
//! `local_protection/mailbox_key_wrap.rs`.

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
