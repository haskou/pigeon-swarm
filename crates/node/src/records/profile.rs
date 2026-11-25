// SPDX-License-Identifier: AGPL-3.0-only
//! The `Profile` store (ADR 0014 sections 2.4, 2.5, 2.9 and 2.10): which profiles a
//! node takes and serves.
//!
//! **The signature is the authorization, not the submitter** (section 2.4): a
//! `Profile` is written like a `DeviceList`, by anyone who holds a record whose two
//! signatures verify under the keys of the account's stored `IdentityDoc`. The
//! checks, cheap before expensive (section 2.5; decided on the row as read, outside
//! the locks, and again inside the `BEGIN IMMEDIATE` transaction): size, decode and
//! structure; the account's keys ([`AccountKeyLookup`](super::device_list::AccountKeyLookup),
//! [`RecordPublishOutcome::UnknownAccount`] when absent); the format ratchet, a
//! byte-identical retry and the floor (`STALE`, no signature); then
//! `VerifiedProfile::verify`. A `Profile` has no join and no revival rule.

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
