// SPDX-License-Identifier: AGPL-3.0-only
//! The re-check of an account's keys inside a write transaction (PS-370; the
//! PS-352 review, "Race A").
//!
//! A store asks for the keys of an account **before** it takes its lock (see
//! [`AccountKeyLookup`](crate::records::device_list::AccountKeyLookup)), so an
//! account that is removed and created again with another ML-DSA key between
//! the lookup and the lock would have a record verified under the old keys
//! stored under the new document. The write transaction therefore reads the
//! stored document once more, through its own connection, and compares the keys
//! it declares with the keys the record was verified under.
//!
//! The comparison decodes the stored document and verifies no signature: the
//! node verified the document when it stored it, and a signature check here
//! would be done under the write lock.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_proto::identity_records::{IdentityDoc, Signed};
use rusqlite::Connection;

use crate::records::RecordStoreError;
use crate::records::versioned::{self, RecordTable};

/// How the keys a record was verified under compare with the stored document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::records) enum KeyCheck {
    /// The stored document declares these keys: the verification stands.
    Current,
    /// The account has no stored document any more (`UNKNOWN_ACCOUNT`).
    AccountRemoved,
    /// The account was created again with other keys: what was verified under
    /// the old keys proves nothing about the account as it is now.
    KeysReplaced,
}

/// Compares `keys` with the stored `IdentityDoc` of their account, through
/// `connection`, which must belong to the caller's open write transaction.
///
/// # Errors
/// [`RecordStoreError::Database`] when the read fails;
/// [`RecordStoreError::CorruptRecord`] when the stored document does not decode.
pub(in crate::records) fn check_keys(
    connection: &Connection,
    keys: &AccountKeys,
) -> Result<KeyCheck, RecordStoreError> {
    let account_id = keys.account_id().as_bytes();
    let Some(record) = versioned::fetch(connection, RecordTable::IdentityDoc, account_id)? else {
        return Ok(KeyCheck::AccountRemoved);
    };
    let stored = Signed::<IdentityDoc>::decode(&record)
        .map_err(|_| RecordStoreError::CorruptRecord)?
        .fields;
    let same = stored.account_id == *account_id
        && stored.identity_public_key.as_slice() == keys.identity_public_key().serialize()
        && stored.identity_pq_public_key.as_slice() == keys.identity_pq_public_key().as_bytes();
    Ok(if same {
        KeyCheck::Current
    } else {
        KeyCheck::KeysReplaced
    })
}

/// What a received `IdentityDoc` must pass before the node spends any signature
/// on it, **including the one that verifies the stored document** (PS-397, spec
/// 4.5): the account its own identity key hashes to, the form of its ML-DSA key,
/// and the ML-DSA key pinned by the stored document, compared as bytes. `None`
/// when it passes all three.
///
/// Without this, a request with a bad key form or another ML-DSA key would take
/// a verification permit and cost one ML-DSA check of the stored document before
/// its own refusal, and answers that need no signature check must never take a
/// permit. The stored document is decoded and compared, not verified, as in
/// [`check_keys`]; one that does not decode is left to the verification of the
/// stored row, which refuses the account as corrupt.
///
/// The `InvalidKey` branch is unreachable from the wire today: the decoded
/// field is an array of the exact length and `IdentityPqPublicKey::from_bytes`
/// checks the length only. It stays so that a stricter key check later cannot
/// reach the stored document's verification first.
pub(super) fn refusal_before_a_signature(
    received: &[u8],
    account: &AccountId,
    stored: Option<&[u8]>,
) -> Option<RecordError> {
    let fields = Signed::<IdentityDoc>::decode(received).ok()?.fields;
    if fields.account_id != *account.as_bytes() {
        return Some(RecordError::WrongAccount);
    }
    if IdentityPqPublicKey::from_bytes(fields.identity_pq_public_key.as_slice()).is_err() {
        return Some(RecordError::InvalidKey);
    }
    let pinned = Signed::<IdentityDoc>::decode(stored?).ok()?.fields;
    (pinned.identity_pq_public_key != fields.identity_pq_public_key)
        .then_some(RecordError::PinnedKeyChanged)
}
