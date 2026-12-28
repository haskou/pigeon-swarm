// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of a profile: per account, the key it is pinned to and the signed `IdentityDoc`
//! and `DeviceList` bytes the profile last accepted (spec section 3.1, ADR 0014 section 2.9).
//!
//! One record per account, `contact.v1.<account id>`, holds the pin, the records, the revoked
//! keys, the reload guard, the checkpoint and the username the contact was added by, if any:
//! written together or not at all. The username is a label (the contact stays pinned to its
//! account), stored as a canonical name and read back as one. The store keeps
//! the bytes and verifies no signature; the caller derives each version from verified bytes and
//! re-verifies what it reads back. A revoked set over [`MAX_REVOKED_KEYS`] is refused whole,
//! never trimmed. [`replace`] is a compare-and-swap on `expected`
//! ([`ContactError::ContactChanged`]); a deleted contact leaves its tombstone. Layout and rules:
//! ADR 0011 section 2.6.7, `contacts.rs`.

mod checkpoint;
mod codec;
mod listing;
mod reload_pairs;
mod revoked;
mod row;
mod tombstone;

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::hex;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;
use pigeon_proto::identity_records::MAX_RECORD_BYTES;
use pigeon_store_charter::StoreCharter;

pub use self::checkpoint::KeyAddedAt;
#[cfg(feature = "test-support")]
pub use self::codec::PlantedRow;
pub use self::listing::{
    ContactIdentity, held_account_of_claim, identity_of_claim_in, revoked_keys_held_in,
    shows_a_removed_device_in, stored_account_ids,
};
pub(crate) use self::listing::{account_of_contact_named, stored_account_hexes};
pub use self::reload_pairs::{MAX_ALLOWED_PAIRS, MAX_PINNED_PAIRS, ReloadPair};
pub use self::revoked::{MAX_REVOKED_KEYS, RevokedKey};
pub(crate) use self::row::row_of_contact_named;
pub use self::row::{ContactBytes, ContactRow, ContactRowNames, contact_row};
pub(crate) use self::tombstone::NAME_PREFIX as TOMBSTONE_PREFIX;
pub(crate) use self::tombstone::check_deletable_in;
pub use self::tombstone::{MAX_TOMBSTONE_BYTES, Tombstone, delete_in, load_tombstone};
use self::tombstone::{admit_first_write, read_tombstone, remove_tombstone};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

/// The prefix of a record name; the account id in hex follows. The prefix is a
/// reserved namespace of the store (`database::reserved`): the generic writers
/// and deleters of [`Database`] and [`Transaction`] refuse it, so only this
/// module writes a contact row (ADR 0011 section 2.6.7).
pub(crate) const RESERVED_PREFIX: &str = "contact.v1.";

/// Largest signed record the store holds: the record cap of spec section 3.10.3
/// by construction: it is `pigeon_proto::identity_records::MAX_RECORD_BYTES`,
/// never a second number.
pub const MAX_SIGNED_RECORD_BYTES: usize = MAX_RECORD_BYTES;

/// A signed record and the version the caller verified in it. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRecord {
    version: u64,
    bytes: Vec<u8>,
}

impl SignedRecord {
    /// The record `bytes`, whose verified version is `version`.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when `bytes` is empty or longer than
    /// [`MAX_SIGNED_RECORD_BYTES`].
    pub fn new(version: u64, bytes: Vec<u8>) -> Result<Self, StoreError> {
        if bytes.is_empty() || bytes.len() > MAX_SIGNED_RECORD_BYTES {
            return Err(malformed());
        }
        Ok(Self { version, bytes })
    }

    /// The version the caller verified in the bytes.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The signed bytes, as accepted.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether replacing `self` by `newer` goes forward: a higher version, or
    /// the very same record.
    pub(crate) fn is_followed_by(&self, newer: &Self) -> bool {
        newer.version > self.version || (newer.version == self.version && newer.bytes == self.bytes)
    }
}

/// What the profile keeps of one contact. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactRecord {
    identity_pq: IdentityPqPublicKey,
    identity_doc: SignedRecord,
    device_list: SignedRecord,
    /// The revoked keys, the reload guard and the checkpoint, with the account they belong to.
    state: StoredReloadState,
    /// The username the account showed when the contact was added by it; a label, never an
    /// identity (the contact stays pinned to its account).
    username: Option<HandleName>,
}

impl ContactRecord {
    /// A contact of `account_id` pinned to `identity_pq`, holding the two records last accepted
    /// and no revoked key, reload guard or checkpoint yet.
    #[must_use]
    pub const fn new(
        account_id: &AccountId,
        identity_pq: IdentityPqPublicKey,
        identity_doc: SignedRecord,
        device_list: SignedRecord,
    ) -> Self {
        Self {
            identity_pq,
            identity_doc,
            device_list,
            state: StoredReloadState::empty(account_id, &StoreCharter::mint()),
            username: None,
        }
    }

    /// This contact with `username` as the name its account showed when it was added by
    /// username (`None` removes it). The type holds a canonical name of at most
    /// `MAX_HANDLE_NAME_BYTES`, so the store writes nothing else; [`load`] checks the same again.
    #[must_use]
    pub fn with_username(mut self, username: Option<HandleName>) -> Self {
        self.username = username;
        self
    }

    /// This contact with `state` as its revoked keys, reload guard and checkpoint (see the module
    /// documentation). The state is the one `VerifiedDeviceList::reload_state` derives from the
    /// joined list and the newest list the contact was accepted with; it holds every rule of its
    /// parts, so the only refusal is the account.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when `state` belongs to another account than the
    /// contact.
    pub fn with_reload_state(mut self, state: StoredReloadState) -> Result<Self, StoreError> {
        if state.account_id() != self.state.account_id() {
            return Err(malformed());
        }
        self.state = state;
        Ok(self)
    }

    /// The ML-DSA-87 identity key the contact is pinned to.
    #[must_use]
    pub const fn identity_pq(&self) -> &IdentityPqPublicKey {
        &self.identity_pq
    }

    /// The `IdentityDoc` last accepted.
    #[must_use]
    pub const fn identity_doc(&self) -> &SignedRecord {
        &self.identity_doc
    }

    /// The `DeviceList` last accepted.
    #[must_use]
    pub const fn device_list(&self) -> &SignedRecord {
        &self.device_list
    }

    /// The username the contact was added by, or `None` for a contact added any other way.
    /// A label that the account showed once: it is never looked up again and never trusted.
    #[must_use]
    pub const fn username(&self) -> Option<&HandleName> {
        self.username.as_ref()
    }

    /// The revoked device keys, in ascending key order; empty for most
    /// contacts.
    #[must_use]
    pub fn revoked_keys(&self) -> &[RevokedKey] {
        self.state.revocations().entries()
    }

    /// The revoked keys, the reload guard and the checkpoint of the record: what a rebuild of the
    /// contact's list takes (`VerifiedDeviceList::restricted_to_allowed_pairs`).
    #[must_use]
    pub const fn reload_state(&self) -> &StoredReloadState {
        &self.state
    }

    /// Whether replacing `self` by `newer` keeps the pin, goes forward on both
    /// records and on the checkpoint, never forgets a revoked key and never
    /// gives up a held pin that the floor of `newer` does not revoke: `newer`
    /// holds the key of every revoked entry of `self` whatever its `DeviceList`
    /// version, unless its floor is above that key's `added_at`, because a
    /// revocation learned once must not be dropped by a newer list that omits
    /// it or by a writer that only re-wrote the contact (ADR 0011 section 2.6,
    /// merge list, point 4; spec section 3.10.4 point 7.7); the rule for the
    /// reload guard is `reload_pairs::guard_is_followed_by`.
    fn is_followed_by(&self, newer: &Self) -> Result<(), StoreError> {
        if self.identity_pq != newer.identity_pq {
            return Err(StoreError::Contact(ContactError::ContactPinChanged));
        }
        let (held, kept) = (self.state.checkpoint(), newer.state.checkpoint());
        let covered = |key: &DeviceAuthPublicKey| checkpoint::covers(held, kept, key);
        if self.identity_doc.is_followed_by(&newer.identity_doc)
            && self.device_list.is_followed_by(&newer.device_list)
            && checkpoint::is_followed_by_keeping(
                (self.revoked_keys(), held),
                (newer.revoked_keys(), kept),
            )
            && reload_pairs::guard_is_followed_by(
                self.state.guard(),
                newer.state.guard(),
                newer.revoked_keys(),
                self.device_list.version == newer.device_list.version,
                covered,
            )
        {
            Ok(())
        } else {
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        }
    }
}

/// The one error every unreadable or mismatched contact record gives.
const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::ContactMalformed)
}

/// `account_id` in lower case hex (64 digits): the end of the name of every
/// record the store keeps for one contact.
pub(crate) fn account_hex(account_id: &AccountId) -> String {
    hex::encode(account_id.as_bytes())
}

/// The name of the record of `account_id`.
fn record_name(account_id: &AccountId) -> String {
    name_of_account_bytes(account_id.as_bytes())
}

/// The record name of the account bytes `bytes`: the prefix, then lower-case
/// hex, so one account has one name.
fn name_of_account_bytes(bytes: &[u8; ACCOUNT_ID_LEN]) -> String {
    format!("{RESERVED_PREFIX}{}", hex::encode(bytes))
}

/// Stores `row` under the row name of `account_id` with no check at all (no compare-and-swap, no
/// tombstone rule, no canonical state), so a test can plant a row the writers of the store would
/// never produce and let the load path judge it.
///
/// For tests only: it exists under the `test-support` feature, which a dev-dependency turns on
/// (the `tools/guards` rule `store-test-support`), so a product build has no way to plant a row.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
#[cfg(feature = "test-support")]
pub fn plant_row_for_a_test(
    database: &Database,
    account_id: &AccountId,
    row: &PlantedRow,
) -> Result<(), StoreError> {
    RawRecords::put(database, &record_name(account_id), &row.write())
}

/// Stores `value` under `name`, a contact row name, with no check at all, the raw-bytes writer of
/// contact rows for tests (a row of bytes the writers of the store never produce, a row under a
/// name that is no account's, a row put back beside a tombstone). It exists under the
/// `test-support` feature, which a dev-dependency turns on (the `tools/guards` rule
/// `store-test-support`), so a product build has no way to plant a row.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] when `name` is not under the contact prefix (the generic
/// writers of [`Database`] take every other name); [`StoreError::BackendFault`].
#[cfg(feature = "test-support")]
pub fn plant_bytes_for_a_test(
    database: &Database,
    name: &str,
    value: &[u8],
) -> Result<(), StoreError> {
    if !name.starts_with(RESERVED_PREFIX) {
        return Err(malformed());
    }
    RawRecords::put(database, name, value)
}

/// Removes the row `name` under the contact prefix with no check, as [`plant_bytes_for_a_test`]
/// writes one; `true` when a row was there.
///
/// # Errors
///
/// As [`plant_bytes_for_a_test`].
#[cfg(feature = "test-support")]
pub fn remove_row_for_a_test(database: &Database, name: &str) -> Result<bool, StoreError> {
    if !name.starts_with(RESERVED_PREFIX) {
        return Err(malformed());
    }
    RawRecords::delete(database, name)
}

/// The contact stored for `account_id`, or `None` when the profile has none.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a record that is not exactly what
/// this module writes (nothing is rewritten over it);
/// [`ContactError::ContactTombstoneMalformed`] for a contact held beside a tombstone, which
/// is never served as a contact (nothing is repaired); [`StoreError::BackendFault`].
pub fn load(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<ContactRecord>, StoreError> {
    let Some(record) = database.get(&record_name(account_id))? else {
        return Ok(None);
    };
    let contact = ContactRecord::decode(&record, account_id)?;
    if read_tombstone(database, account_id)?.is_none() {
        return Ok(Some(contact));
    }
    // Both records were read apart: a delete or a re-add of another handle may have run between
    // the two reads, so the pair is judged on one snapshot.
    database.transaction(|transaction| {
        let held = transaction
            .get(&record_name(account_id))?
            .map(|record| ContactRecord::decode(&record, account_id))
            .transpose()?;
        match (held, read_tombstone(transaction, account_id)?) {
            (Some(_), Some(_)) => Err(StoreError::Contact(ContactError::ContactTombstoneMalformed)),
            (held, _) => Ok(held),
        }
    })
}

/// Writes `new` as the contact of `account_id`, if the stored contact is still
/// `expected` (`None`: still none), in one transaction. A first write of an
/// account that has a tombstone must go forward from it (`Tombstone::admits`)
/// and removes it.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] when `new` holds a key without an
/// `added_at` or breaks another rule of its checkpoint (nothing is written);
/// [`ContactError::ContactPinChanged`] when `new` is pinned to another key than
/// `expected`; [`ContactError::ContactNotNewer`] when a version of `new` is
/// below the one in `expected`, equal with other bytes, when its floor or count
/// is lower, or when `new` forgets the key of a revoked entry of `expected`
/// (whatever its `DeviceList` version) or gives up a pin of its reload guard
/// (the rule is `reload_pairs::guard_is_followed_by`) that its floor does not revoke,
/// or, with `expected` `None` and a tombstone held, when a version of `new` is
/// below the tombstone's, its floor or count is lower, or it forgets a revoked
/// key of the tombstone that its floor does not revoke (nothing is merged into
/// `new`); [`ContactError::ContactTombstoneMalformed`] for a tombstone that
/// does not read back or a contact held beside it;
/// [`ContactError::ContactChanged`] when the stored value is no longer
/// `expected` (read again and decide again; nothing was written);
/// [`StoreError::BackendFault`].
pub fn replace(
    database: &Database,
    account_id: &AccountId,
    expected: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Result<(), StoreError> {
    database
        .transaction(|transaction| replace_with(transaction, account_id, expected, new))
        .map(drop)
}

/// As [`replace`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all. A lost compare-and-swap is the same
/// [`ContactError::ContactChanged`], which the caller returns from its closure to
/// roll the transaction back. Returns whether this write removed the tombstone of a deleted
/// account (only a first write can): a message request keeps that flag in its head.
///
/// # Errors
///
/// As [`replace`].
pub fn replace_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    expected: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Result<bool, StoreError> {
    replace_with(transaction, account_id, expected, new)
}

fn replace_with(
    writer: &Transaction<'_>,
    account_id: &AccountId,
    expected: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Result<bool, StoreError> {
    if new.state.account_id() != account_id {
        return Err(malformed());
    }
    let name = record_name(account_id);
    let encoded = new.encode();
    let (written, tombstone_removed) = match expected {
        None => {
            let tombstone = admit_first_write(writer, account_id, new)?;
            let written = RawRecords::put_if_absent(writer, &name, &encoded)?;
            // The record cannot be present here (`admit_first_write` refused a contact beside a
            // tombstone), so the removal goes with the write.
            if tombstone {
                remove_tombstone(writer, account_id)?;
            }
            (written, tombstone)
        }
        Some(expected) => {
            expected.is_followed_by(new)?;
            (
                RawRecords::replace_if(writer, &name, &expected.encode(), &encoded)?,
                false,
            )
        }
    };
    if written {
        Ok(tombstone_removed)
    } else {
        Err(StoreError::Contact(ContactError::ContactChanged))
    }
}

/// The account of the stored contact whose record name is the one of `claim`, read in
/// `transaction`, or `None` when no contact is stored under that name; as
/// `held_account_of_claim` for a profile that is inside a transaction.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a record that is not the one of the account its name
/// says; [`StoreError::BackendFault`].
pub(crate) fn account_of_claim_in(
    transaction: &Transaction<'_>,
    claim: &[u8; ACCOUNT_ID_LEN],
) -> Result<Option<AccountId>, StoreError> {
    listing::account_of_row(transaction, &name_of_account_bytes(claim))
}

/// Removes the contact record of `account_id` without leaving a tombstone, inside `transaction`:
/// the account returns to the state of an account never seen. Only the eviction of a message
/// request whose contact write removed no tombstone calls it; a delete uses [`delete_in`].
///
/// # Errors
///
/// [`ContactError::ContactUnknown`] when the account has no contact record;
/// [`StoreError::BackendFault`]. Nothing is removed then.
pub(crate) fn delete_without_tombstone_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    if RawRecords::delete(transaction, &record_name(account_id))? {
        Ok(())
    } else {
        Err(StoreError::Contact(ContactError::ContactUnknown))
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::mothers;

    use super::*;

    #[test]
    fn a_record_name_is_the_account_id_in_lower_case_hex() {
        let account_id = *mothers::account_keys_a()
            .expect("account keys")
            .account_id();
        // Written out with a digit table, so it does not repeat the code under
        // test.
        let mut hex = String::new();
        for byte in account_id.as_bytes() {
            hex.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
            hex.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0F)]));
        }
        assert_eq!(hex.len(), 64);
        assert_eq!(record_name(&account_id), format!("contact.v1.{hex}"));
    }

    #[test]
    fn an_empty_or_oversized_signed_record_is_refused() {
        assert_eq!(
            SignedRecord::new(1, Vec::new()).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
        assert_eq!(
            SignedRecord::new(1, vec![0; MAX_SIGNED_RECORD_BYTES + 1]).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
        assert!(SignedRecord::new(1, vec![0; MAX_SIGNED_RECORD_BYTES]).is_ok());
    }
}
