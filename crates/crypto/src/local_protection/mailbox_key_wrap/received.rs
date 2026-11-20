// SPDX-License-Identifier: AGPL-3.0-only
//! The received write key sealed under the root key for the `SQLCipher` store
//! (ADR 0013 row 30, ADR 0001 \[A30\], card PS-864). The layout, the seal and the
//! hedged nonce are the ones of the parent module; the kind has its own label
//! and its own nonce domain, so a record of a received key never opens as an
//! own write key, nor the other way round, under one root key, mailbox id and
//! public half. The two types differ as well
//! ([`WrappedReceivedWriteKey`], [`super::WrappedMailboxWriteKey`]).
//!
//! The scalar is any 32 bytes the granter chose. That does not weaken the
//! nonce: `HK` and `R` stay secret, and a repeated `R` with the same scalar and
//! AAD gives the same nonce only over the same plaintext (ADR 0013 row 30).

use pigeon_proto::mailbox_id::MailboxId;

use super::super::RootKey;
use super::super::format::{NONCE_LEN, SEALED_LEN};
use super::super::seal::scalar::{ScalarKind, seal_received_write_key};
use super::{Kind, RECORD_LEN, Record, confirm_written, hedged_nonce};
use crate::error::LocalProtectionError;
use crate::random;
use crate::received_write_key::ReceivedWriteKey;

/// The record of a sealed received write key.
pub(super) const RECEIVED_WRITE_KEY: Kind = Kind {
    label: ScalarKind::ReceivedWrite,
    nonce_domain: random::RECEIVED_WRITE_KEY_NONCE_DOMAIN,
};

/// A sealed received write key: the stored form, 61 bytes. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedReceivedWriteKey(Record);

impl WrappedReceivedWriteKey {
    /// The exact length of the stored form.
    pub const LEN: usize = RECORD_LEN;

    /// Reads a stored sealed key; the checks and errors are those of
    /// [`super::WrappedMailboxKey::from_bytes`].
    ///
    /// # Errors
    ///
    /// As [`super::WrappedMailboxKey::from_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        Record::parse(bytes).map(Self)
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.0
    }

    /// The format version byte of the record, for the opener.
    pub(in super::super) const fn version(&self) -> u8 {
        self.0.version()
    }

    /// The nonce, for the opener.
    pub(in super::super) fn nonce(&self) -> [u8; NONCE_LEN] {
        self.0.nonce()
    }

    /// The sealed scalar and tag, for the opener.
    pub(in super::super) fn sealed(&self) -> [u8; SEALED_LEN] {
        self.0.sealed()
    }

    /// A record of any version, past the reader's window, for the test that an
    /// opener takes the version from the record. Compiled for the tests only.
    #[cfg(test)]
    pub(in super::super) const fn from_test_record(bytes: [u8; RECORD_LEN]) -> Self {
        Self(Record(bytes))
    }
}

impl ReceivedWriteKey {
    /// Seals this key under `root_key` for the store, bound to `mailbox_id` (the
    /// mailbox it writes to) and its own public half, and checks that the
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
    ) -> Result<WrappedReceivedWriteKey, LocalProtectionError> {
        let public = self
            .public_key()
            .map_err(|_| LocalProtectionError::Internal)?;
        let nonce = hedged_nonce(
            root_key,
            &RECEIVED_WRITE_KEY,
            mailbox_id,
            &public.serialize(),
            self.scalar(),
        )?;
        let sealed = seal_received_write_key(root_key, self, mailbox_id, &nonce)?;
        let wrapped = WrappedReceivedWriteKey(Record::assemble(&nonce, &sealed));
        confirm_written(Self::open_sealed(root_key, &wrapped, mailbox_id, &public))?;
        Ok(wrapped)
    }
}
