// SPDX-License-Identifier: AGPL-3.0-only
//! The `IdentityDoc` store (ADR 0014 sections 2.4, 2.5, 2.9, 2.10): documents, keys, removal.
//!
//! **The signature is the authorization, not the submitter** (section 2.4). The checks, cheap
//! before expensive (section 2.5), run on the row as read and again inside `BEGIN IMMEDIATE`:
//! canonical decode; format ratchet, retry, floor (`STALE` before any signature); account and
//! pinned ML-DSA key; only then `VerifiedIdentityDoc::verify`.
//!
//! The keys of an account never change once its first document is stored (both keys hash to the
//! `AccountId`, spec 3.13.7; the ML-DSA key is pinned), so the store keeps the keys it verified
//! in memory: a lookup must not cost an ML-DSA verification, or a replay of stale `DeviceList`s
//! (no signature work, section 2.4) would cost one each.
//!
//! **Admission of a first document** is [`IdentityDocStore::publish_from_client`]: the node's
//! [`IdentityAdmission`] and `max_identities` apply inside the write transaction, so two first
//! documents cannot both take the last place, and a closed node takes none of an account whose
//! place is gone. `publish` takes records admitted elsewhere.

pub(super) mod admission;
pub(super) mod admitted;
mod pinned;
mod sqlite;

#[cfg(test)]
mod admission_race_tests;
#[cfg(test)]
mod admission_tests;

#[cfg(test)]
mod existence_tests;
#[cfg(test)]
mod key_check_tests;
#[cfg(test)]
mod pinning_tests;
#[cfg(test)]
mod removal_tests;
#[cfg(test)]
mod store_tests;

use pigeon_crypto::error::RecordError;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, IdentityDoc, Signed};
use rusqlite::Connection;

use super::RecordStoreError;
use super::versioned::{self, Header, RecordPublishOutcome, RecordTable, StoredRecord};

pub use admission::{AdmissionRefusal, IdentityAdmission, NetworkAdmission};
pub(super) use admitted::create_table as create_admitted_table;
use pinned::refusal_before_a_signature;
pub(super) use pinned::{KeyCheck, check_keys};
pub use sqlite::SqliteIdentityDocStore;
pub(super) use sqlite::{Pending as PendingDocument, delete_records};

/// Port: the `IdentityDoc` of each account.
pub trait IdentityDocStore: Send + Sync {
    /// Applies ADR 0014 sections 2.4, 2.5 and 2.9 to a received `IdentityDoc`
    /// (`PublishRecord` with `RECORD_KIND_IDENTITY_DOC`).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails or the account's stored
    /// document is not valid (its writes are refused). Nothing was changed.
    fn publish(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError>;

    /// As [`publish`](Self::publish), for a document that **a client submitted
    /// to this node**: a first document is also subject to the node's
    /// [`NetworkAdmission`] (`REGISTRATION_CLOSED`, `QUOTA_EXCEEDED`, the
    /// network of the set; ADR 0014 section 2.4). An account that holds a place
    /// needs the listed network only.
    /// An update of a known account is taken whatever networks it lists, so that
    /// a leave is learned. The policy is the store's own, never an argument: no
    /// request can choose the intake that skips it.
    ///
    /// # Errors
    /// As [`publish`](Self::publish). A refusal is an outcome, not an error.
    fn publish_from_client(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError>;

    /// The stored bytes of the highest accepted document, unchanged
    /// (`FetchRecord`).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails.
    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError>;

    /// Whether an `IdentityDoc` of `account_id` is stored, whoever brought it
    /// in. An existence test only: no record is copied out, decoded or
    /// verified, so its cost does not depend on the size of the stored
    /// document (the stored-account check of the linking publish).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails. The caller must treat it
    /// as "unknown", never as "absent".
    fn has_document(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Result<bool, RecordStoreError>;

    /// Removes an account: its `IdentityDoc`, its `Profile`, its `DeviceList`
    /// row with the join and the floor, and its device bundles and one-time
    /// prekey pools, in one transaction, so a re-created account never
    /// inherits the old join, a floor, a bundle or a key (ADR 0014 section
    /// 2.10, "until the node's owner removes the account"). Returns whether
    /// the account had a stored `IdentityDoc`.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails; nothing was removed.
    fn remove_account(&self, account_id: &[u8; ACCOUNT_ID_BYTES])
    -> Result<bool, RecordStoreError>;
}

/// The stored document of `account_id`, read through `connection`.
///
/// # Errors
/// [`RecordStoreError::CorruptRecord`] for a row that does not decode or is of another
/// account.
pub(super) fn stored_document(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<Option<StoredRecord>, RecordStoreError> {
    versioned::read(connection, RecordTable::IdentityDoc, account_id, peek)
}

/// The cheap decode of a received document (ADR 0014 section 2.5 steps 1, 2):
/// the account and the version it claims; no key form and no signature yet.
pub(super) fn peek(record: &[u8]) -> Result<Header, RecordError> {
    let signed = Signed::<IdentityDoc>::decode(record)?;
    Ok(Header {
        account_id: signed.fields.account_id,
        version: signed.fields.version,
    })
}
