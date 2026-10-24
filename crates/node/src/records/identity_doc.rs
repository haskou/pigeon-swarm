// SPDX-License-Identifier: AGPL-3.0-only
//! The `IdentityDoc` store (ADR 0014 sections 2.4, 2.5, 2.9 and 2.10, card
//! PS-352): which documents a node takes, the keys it pins from them, and the
//! removal of an account.
//!
//! **The signature is the authorization, not the submitter** (section 2.4):
//! anyone who holds a valid document may publish it, because the identity made
//! it and clients, other devices and bridge nodes relay it. What the node
//! checks, cheap before expensive (section 2.5; decided on the row as read,
//! outside the locks, and decided again if the `BEGIN IMMEDIATE` transaction
//! that stores it finds another row):
//!
//! 1. size, canonical decode and structure (`pigeon-proto`, 64 KiB before the
//!    protobuf is touched);
//! 2. the format ratchet, a byte-identical retry (answered as applied) and the
//!    floor: a version at or below the stored one is `STALE` and no signature
//!    is verified;
//! 3. only then `VerifiedIdentityDoc::verify`: the identity key canonical and
//!    hashing to the account, both signatures under the document's own keys,
//!    the ML-DSA key equal to the one pinned by the stored document.
//!
//! The keys of an account never change once its first document is stored: the
//! identity key hashes to the `AccountId` and the ML-DSA key is pinned. So the
//! store is the [`AccountKeyLookup`](super::device_list::AccountKeyLookup) of the other record stores, and keeps
//! the keys it verified in memory: a lookup must not cost the ML-DSA
//! verification that an `IdentityDoc` write costs, or a replay of stale
//! `DeviceList`s (which cost no signature work, section 2.4) would cost one
//! each.
//!
//! Admission of a first document that a client submits (`REGISTRATION_CLOSED`,
//! `QUOTA_EXCEEDED`, the network this node serves) is a policy of the network
//! protocol card (PS-353); it can tell a first document with
//! [`AccountKeyLookup::account_keys`](super::device_list::AccountKeyLookup::account_keys).

mod pinned;
mod sqlite;

#[cfg(test)]
mod key_check_tests;
#[cfg(test)]
mod pinning_tests;
#[cfg(test)]
mod removal_tests;
#[cfg(test)]
mod store_tests;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, IdentityDoc, Signed};

use super::RecordStoreError;
use super::versioned::{Header, RecordPublishOutcome};

pub(super) use pinned::{KeyCheck, check_keys};
pub use sqlite::SqliteIdentityDocStore;

/// Port: the `IdentityDoc` of each account.
pub trait IdentityDocStore: Send + Sync {
    /// Applies ADR 0014 sections 2.4, 2.5 and 2.9 to a received `IdentityDoc`
    /// (`PublishRecord` with `RECORD_KIND_IDENTITY_DOC`).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails or the account's stored
    /// document is not valid (its writes are refused). Nothing was changed.
    fn publish(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError>;

    /// The stored bytes of the highest accepted document, unchanged
    /// (`FetchRecord`).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails.
    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError>;

    /// Removes an account: its `IdentityDoc`, its `Profile`, its `DeviceList`
    /// row with the join and the floor, and its device bundles and one-time
    /// prekey pools (PS-351), in one transaction, so a re-created account never
    /// inherits the old join, a floor, a bundle or a key (PS-309 review; ADR
    /// 0014 section 2.10, "until the node's owner removes the account").
    /// Returns whether the account had a stored `IdentityDoc`.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails; nothing was removed.
    fn remove_account(&self, account_id: &[u8; ACCOUNT_ID_BYTES])
    -> Result<bool, RecordStoreError>;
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

/// The account that the document's own identity key hashes to (ADR 0001
/// section 2.9). The verifier then requires the document's `account_id` to be
/// this account.
pub(super) fn account_of(record: &[u8]) -> Result<AccountId, RecordError> {
    let signed = Signed::<IdentityDoc>::decode(record)?;
    let identity = IdentityPublicKey::from_serialized(&signed.fields.identity_public_key)
        .map_err(|_| RecordError::InvalidKey)?;
    Ok(AccountId::of(&identity))
}
