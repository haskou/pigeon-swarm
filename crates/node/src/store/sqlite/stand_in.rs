// SPDX-License-Identifier: AGPL-3.0-only
//! The stand-in registration of the `sqlite` registry (PS-559, ADR 0021
//! section 2.5, equal work).
//!
//! A lookup that finds a row decodes it: two canonical public keys, the
//! signature length and the check that the id is the hash of the mailbox key.
//! That costs more than the index read itself (more than a signature check in a
//! debug build, a few microseconds in a release build). A lookup that finds
//! nothing would skip it, and the response time of a `Put` or a `Get` would then
//! tell a registered mailbox from an unknown one. So a miss decodes this
//! stand-in record, made at open from keys whose private halves were dropped
//! at once, and drops the result: the same work, no new answer.

use std::hint::black_box;

use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox::MailboxId;

use crate::store::StoreError;

/// A stored registration as the columns hold it: mailbox key, version, write
/// key and signature.
#[derive(Debug)]
pub(super) struct StoredColumns {
    pub(super) mailbox_key: Vec<u8>,
    pub(super) version: Vec<u8>,
    pub(super) write_key: Vec<u8>,
    pub(super) signature: Vec<u8>,
}

/// A valid record nobody holds the keys of, decoded by every miss.
#[derive(Debug)]
pub(super) struct StandInRecord {
    columns: StoredColumns,
    mailbox_id: MailboxId,
}

impl StandInRecord {
    /// Makes the stand-in from fresh keys, whose private halves are dropped
    /// (and zeroized) before this returns.
    pub(super) fn new() -> Result<Self, StoreError> {
        let fail = |what: &str| StoreError(format!("cannot make the stand-in {what}"));
        let clock = SystemClock;
        let mailbox_key = MailboxKey::generate(None, &clock).map_err(|_| fail("mailbox key"))?;
        let write_key = MailboxWriteKey::generate(None, &clock).map_err(|_| fail("write key"))?;
        let write_public_key = write_key.public_key().map_err(|_| fail("write key"))?;
        let record = MailboxRegistration::sign(&mailbox_key, 1, &write_public_key)
            .map_err(|_| fail("record"))?;
        Ok(Self {
            columns: StoredColumns {
                mailbox_key: record.mailbox_public_key().serialize().as_slice().to_vec(),
                version: record.version().to_be_bytes().to_vec(),
                write_key: record.write_public_key().serialize().as_slice().to_vec(),
                signature: record.signature().as_bytes().as_slice().to_vec(),
            },
            mailbox_id: record.mailbox_id(),
        })
    }

    /// Does the work of decoding a stored record and drops it.
    pub(super) fn decode_and_drop(&self) {
        let decoded = super::registry::decode(&self.columns, &self.mailbox_id);
        black_box(&decoded);
    }
}
