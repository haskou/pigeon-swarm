// SPDX-License-Identifier: AGPL-3.0-only
//! The reads of the stored contacts that return no device key, or only the
//! revoked keys that hold a session: the listing of every account, the lookup
//! of one by the account bytes a contact card claims
//! ([`held_account_of_claim`]), the identity and the username of a contact, and
//! [`revoked_keys_held_in`]. They read the layout of a row (`codec.rs`) and take
//! its account from one body, [`account_of_rows`].
//!
//! An [`AccountId`] commits to both identity keys of an account (spec section
//! 3.13.7), so the account of a row is never parsed back from its name and
//! never taken from one key alone. It is the account the two keys of the
//! stored `IdentityDoc` name ([`account_of_doc`]), tied to the row by two byte
//! compares: the document's ML-DSA-87 key is the key the contact is pinned to,
//! and the row name is the one of that account. No signature is checked, so
//! the result is a lookup key and never trust: the caller verifies both
//! records again when it uses the contact.

use std::collections::BTreeSet;

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::identity_doc::account_of_doc;
use pigeon_proto::identity_records::{IdentityDoc, Signed};

use super::codec::Rows;
use super::tombstone::refuse_beside_tombstone;
use super::{RESERVED_PREFIX, SignedRecord, malformed, name_of_account_bytes, record_name};
use crate::database::{Database, RawRecords, Transaction};
#[cfg(doc)]
use crate::error::ContactError;
use crate::error::StoreError;

/// Who a stored contact is: its account, the ML-DSA-87 key it is pinned to and its `IdentityDoc`,
/// with none of its device keys. Read with no signature check, so never trust. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactIdentity {
    account_id: AccountId,
    identity_pq: IdentityPqPublicKey,
    identity_doc: SignedRecord,
}

impl ContactIdentity {
    /// The account of the contact.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The ML-DSA-87 key the contact is pinned to, the one its document carries.
    #[must_use]
    pub const fn identity_pq(&self) -> &IdentityPqPublicKey {
        &self.identity_pq
    }

    /// The `IdentityDoc` last accepted.
    #[must_use]
    pub const fn identity_doc(&self) -> &SignedRecord {
        &self.identity_doc
    }
}

/// The accounts this profile holds a contact of, one entry per stored contact in
/// row name order. It checks no signature (see the module documentation).
///
/// A stored contact this cannot read is its own `Err` entry, so one bad contact
/// does not hide the others; only a failure of the database stops the listing.
///
/// # Errors
///
/// [`StoreError::BackendFault`]. An entry is [`ContactError::ContactMalformed`].
pub fn stored_account_ids(
    database: &Database,
) -> Result<Vec<Result<AccountId, StoreError>>, StoreError> {
    let names = database.names_with_prefix(RESERVED_PREFIX)?;
    let mut accounts = Vec::with_capacity(names.len());
    for name in names {
        let Some(record) = database.get(&name)? else {
            continue;
        };
        accounts.push(account_of_record(&name, &record));
    }
    Ok(accounts)
}

/// What follows the prefix in the name of every stored contact record, the
/// account in hex for a name the store wrote: which contacts have a row, with
/// no row read.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub(crate) fn stored_account_hexes(database: &Database) -> Result<BTreeSet<String>, StoreError> {
    let names = database.names_with_prefix(RESERVED_PREFIX)?;
    Ok(names
        .iter()
        .filter_map(|name| name.strip_prefix(RESERVED_PREFIX))
        .map(str::to_owned)
        .collect())
}

/// The account of the stored contact whose record name ends in `account_hex`
/// (see [`super::account_hex`]), or `None` when no contact is stored under that name.
/// Another record that is kept per contact finds the account it belongs to
/// this way: an [`AccountId`] is never parsed back from its digits. The
/// account is the one [`account_of_record`] finds, so a row whose document
/// does not carry the pinned ML-DSA-87 key or whose name is not the account
/// of both keys belongs to no account.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a contact record this cannot read or
/// that is not the one of the account its name says; [`StoreError::BackendFault`].
pub(crate) fn account_of_contact_named(
    rows: &impl RawRecords,
    account_hex: &str,
) -> Result<Option<AccountId>, StoreError> {
    account_of_row(rows, &format!("{RESERVED_PREFIX}{account_hex}"))
}

/// The account of the contact stored under the name of `claim` (the account
/// bytes a contact card claims), or `None` when the profile holds no contact of
/// that name. One row is read, whatever the number of contacts.
///
/// The id is the one [`stored_account_ids`] lists for that row: derived by
/// `account_of_record` from the two identity keys of the **stored
/// `IdentityDoc`**, whose ML-DSA-87 key must be the pinned key, and checked
/// against the row name, so it equals `claim`. No signature is checked:
/// the caller loads the contact, which verifies both records again, before it
/// writes anything for this id.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a row of that name that does not give its own
/// account (never `None`, never another account);
/// [`StoreError::BackendFault`].
pub fn held_account_of_claim(
    database: &Database,
    claim: &[u8; ACCOUNT_ID_LEN],
) -> Result<Option<AccountId>, StoreError> {
    account_of_row(database, &name_of_account_bytes(claim))
}

/// The account of the row `name`, or `None` when no row has that name: the one
/// read of a single row that every lookup shares, inside a transaction or outside one.
pub(super) fn account_of_row(
    reader: &impl RawRecords,
    name: &str,
) -> Result<Option<AccountId>, StoreError> {
    reader
        .get(name)?
        .map(|record| account_of_record(name, &record))
        .transpose()
}

/// Who the contact stored under the name of `claim` is, or `None` when the profile holds no
/// contact of that name. Unlike an account lookup it refuses a contact that stands beside a
/// tombstone, as [`super::load`] does: what it returns is shown and used as the contact's.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] as for [`held_account_of_claim`];
/// [`ContactError::ContactTombstoneMalformed`] for a contact held beside a tombstone;
/// [`StoreError::BackendFault`].
pub fn identity_of_claim_in(
    transaction: &Transaction<'_>,
    claim: &[u8; ACCOUNT_ID_LEN],
) -> Result<Option<ContactIdentity>, StoreError> {
    let name = name_of_account_bytes(claim);
    let Some(record) = transaction.get(&name)? else {
        return Ok(None);
    };
    let rows = Rows::read(&record)?;
    let account_id = account_of_rows(&name, &rows)?;
    refuse_beside_tombstone(transaction, &account_id)?;
    let (identity_pq, identity_doc) = rows.into_identity();
    Ok(Some(ContactIdentity {
        account_id,
        identity_pq,
        identity_doc,
    }))
}

/// The username the contact `account_id` was added by, or `None` for a contact that has none and
/// for an account with no contact.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a record whose layout does not read back (a username
/// that is not canonical is one); [`ContactError::ContactTombstoneMalformed`] for a contact held
/// beside a tombstone; [`StoreError::BackendFault`].
pub fn username_of(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<HandleName>, StoreError> {
    database.transaction(|transaction| {
        let Some(record) = transaction.get(&record_name(account_id))? else {
            return Ok(None);
        };
        let rows = Rows::read(&record)?;
        refuse_beside_tombstone(transaction, account_id)?;
        Ok(rows.into_username())
    })
}

/// Whether the stored device list of the contact `account_id` shows that a device of it was
/// removed: it names a revoked key, or it has a floor above 0 (a list at its entry cap drops old
/// revoked keys and keeps only a higher floor, ADR 0011 section 2.6.4, point 7). `false` for an
/// account with no contact. Only the layout of the row is read and no device key is checked, so
/// the answer decides whom this device writes to and is never trust.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a record whose layout does not read back;
/// [`StoreError::BackendFault`].
pub fn shows_a_removed_device_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<bool, StoreError> {
    let Some(record) = transaction.get(&record_name(account_id))? else {
        return Ok(false);
    };
    Rows::read(&record).map(|rows| rows.shows_a_removed_device())
}

/// The account of the contact whose record name ends in `account_hex` and those of its revoked
/// device keys whose device address hash is in `held`, the hashes the session names of that
/// account hold; `None` when no contact is stored under that name or no revoked key is in `held`.
/// Each revoked key is hashed and compared, and only the ones found are checked for canonical
/// form, so a contact with no such key costs no key check, and a bad key beside a found one does
/// not hide it.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a record whose layout does not read back and, once a
/// key is found, for one that does not give the account its name says;
/// [`ContactError::ContactTombstoneMalformed`] for a contact with a found key that stands beside a
/// tombstone; [`StoreError::BackendFault`].
pub fn revoked_keys_held_in(
    database: &Database,
    account_hex: &str,
    held: &BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>,
) -> Result<Option<(AccountId, Vec<DeviceAuthPublicKey>)>, StoreError> {
    let name = format!("{RESERVED_PREFIX}{account_hex}");
    let Some(record) = database.get(&name)? else {
        return Ok(None);
    };
    let rows = Rows::read(&record)?;
    let keys = rows.revoked_in(held);
    if keys.is_empty() {
        return Ok(None);
    }
    let account_id = account_of_rows(&name, &rows)?;
    refuse_beside_tombstone(database, &account_id)?;
    Ok(Some((account_id, keys)))
}

/// The account of the stored contact `record` of the row `name` ([`account_of_rows`]).
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a record whose layout does not read back, and those of
/// [`account_of_rows`].
fn account_of_record(name: &str, record: &[u8]) -> Result<AccountId, StoreError> {
    account_of_rows(name, &Rows::read(record)?)
}

/// The account of the stored contact `rows` of the row `name`: the account
/// of the two keys of its stored `IdentityDoc`, when the document's ML-DSA-87
/// key is the contact's pin and the name is the one of that account. Two
/// contacts that share a classical key are two accounts and two rows.
///
/// The pin compare comes first, so the account is never derived from a
/// document field the contact is not pinned to; the name compare stops a
/// document from speaking for the row of another account.
///
/// No device key is checked for canonical form, so a row whose only fault is a
/// device key that is not canonical names its account; [`super::load`], which
/// returns the keys, refuses it.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a document that does not decode
/// canonically, an identity key that is not canonical, a document key that is
/// not the pin, or a name that is not the account's.
fn account_of_rows(name: &str, rows: &Rows) -> Result<AccountId, StoreError> {
    let document_bytes = rows.identity_doc().bytes();
    let document = Signed::<IdentityDoc>::decode(document_bytes).map_err(|_| malformed())?;
    if *document.fields.identity_pq_public_key != *rows.identity_pq().as_bytes() {
        return Err(malformed());
    }
    let account_id = account_of_doc(document_bytes).map_err(|_| malformed())?;
    if record_name(&account_id) != name {
        return Err(malformed());
    }
    Ok(account_id)
}
