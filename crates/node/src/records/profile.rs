// SPDX-License-Identifier: AGPL-3.0-only
//! The `Profile` store (ADR 0014 sections 2.4, 2.5, 2.9 and 2.10, card PS-352):
//! which profiles a node takes and serves.
//!
//! **The signature is the authorization, not the submitter** (section 2.4): a
//! `Profile` is written like a `DeviceList`, by anyone who holds a record that
//! both signatures of the account's stored `IdentityDoc` verify, with that
//! document's keys and never a key from an unsigned field. The order of
//! checks, cheap before expensive (section 2.5; decided on the row as read,
//! outside the locks, and decided again if the `BEGIN IMMEDIATE` transaction
//! that stores it finds another row):
//!
//! 1. size, canonical decode and structure (`pigeon-proto`, 65 520 bytes before the
//!    protobuf is touched; the image bytes are not parsed, only the declared
//!    fields are checked);
//! 2. the account's keys from the stored `IdentityDoc`
//!    ([`AccountKeyLookup`](super::device_list::AccountKeyLookup); [`RecordPublishOutcome::UnknownAccount`] when
//!    absent), asked before the lock and compared with the stored document
//!    again inside the transaction;
//! 3. the format ratchet, a byte-identical retry (answered as applied) and the
//!    floor: a version at or below the stored one is `STALE`, with no
//!    signature verified;
//! 4. `VerifiedProfile::verify`: both signatures, `XEdDSA` first.
//!
//! Unlike a `DeviceList`, a `Profile` has no join and no revival rule: a stale
//! one teaches nothing.

mod sqlite;

#[cfg(test)]
mod store_tests;

use pigeon_crypto::error::RecordError;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, Profile, Signed};

use super::RecordStoreError;
use super::versioned::{Header, RecordPublishOutcome};

pub use sqlite::SqliteProfileStore;

/// Port: the `Profile` of each account.
pub trait ProfileStore: Send + Sync {
    /// Applies ADR 0014 sections 2.4, 2.5 and 2.9 to a received `Profile`
    /// (`PublishRecord` with `RECORD_KIND_PROFILE`).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database or the key lookup fails, or the
    /// account's stored profile is not valid (its writes are refused). Nothing
    /// was changed.
    fn publish(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError>;

    /// The stored bytes of the highest accepted profile, unchanged
    /// (`FetchRecord`).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails.
    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError>;
}

/// The cheap decode of a received profile (ADR 0014 section 2.5 steps 1, 2).
pub(super) fn peek(record: &[u8]) -> Result<Header, RecordError> {
    let signed = Signed::<Profile>::decode(record)?;
    Ok(Header {
        account_id: signed.fields.account_id,
        version: signed.fields.version,
    })
}
