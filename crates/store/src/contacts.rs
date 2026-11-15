// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of a profile: for each account, the key it is pinned to and the
//! signed `IdentityDoc` and `DeviceList` bytes the profile last accepted (spec
//! section 3.1, ADR 0014 section 2.9, PS-446).
//!
//! The store keeps the bytes and the two versions; it verifies no signature.
//! The caller derives each version from the **verified** bytes (never from the
//! wire or from a field the bytes do not cover) and re-verifies the bytes it
//! reads back, so an edited record is caught where the keys are known.
//!
//! One record per account, `contact.v1.<account id, 64 hex digits>`, so the
//! two records, the pin and the revoked keys are written together or not at
//! all. Layout, all integers big endian:
//!
//! ```text
//! format (1)                        = 1, 2 (legacy), 3 (revoked keys) or 4 (reload guard)
//! identity_doc_version (8)
//! device_list_version (8)
//! pinned ML-DSA-65 identity key (1952)
//! identity_doc_len (4)              1..=MAX_SIGNED_RECORD_BYTES
//! device_list_len (4)               1..=MAX_SIGNED_RECORD_BYTES
//! count (2)                         format 3: 1..=MAX_REVOKED_KEYS; format 4: 0..=MAX_REVOKED_KEYS
//! stale_count (1)                   format 2 only: 1..=8
//! identity_doc bytes, device_list bytes
//! per revoked key (formats 3 and 4): device id (1), key (33), ascending by key
//! allowed count (1)                 format 4 only: 0..=MAX_ALLOWED_PAIRS
//! per allowed pair (format 4):      device id (1), key (33), ascending by key, ids distinct
//! pinned count (2)                  format 4 only: 0..=MAX_PINNED_PAIRS
//! per pinned pair (format 4):       device id (1), key (33), ascending by key, ids may repeat
//! per stale list (format 2 only): len (4) 1..=MAX_SIGNED_RECORD_BYTES, bytes
//! ```
//!
//! **Revoked keys** (PS-464) are the `(device id, device key)` entries the
//! profile learned were revoked, from the newest `DeviceList` or from older or
//! forked ones (ADR 0011 section 2.6, merge list, points 4, 6 and 6.1). The newest list may
//! omit them, and the joined list exists only in memory, so the set is kept
//! beside it and **only grows**: a replacement must hold the key of every
//! entry the stored contact had, whatever the list version ([`replace`]), and
//! a set over [`MAX_REVOKED_KEYS`] is refused whole, never trimmed. The store
//! checks the shape (canonical keys, one entry per key, ascending order, the
//! cap, so one set has one encoding); signatures are the caller's business.
//! An encoder writes format 4 when the record has a reload guard, else format 1
//! when there are no keys and format 3 otherwise.
//!
//! **The reload guard** (format 4, ADR 0011 section 2.6, merge list, points 3 to
//! 5) holds the allowed and the pinned pairs with which the caller rebuilds the
//! list it joined in memory from the newest signed bytes after a restart, so a
//! restart never admits more than the joined list did. The revoked keys, the
//! allowed pairs and the pinned pairs hold pairwise different keys, at most
//! 1024 entries in all (every key canonical, no key in two sets, the three
//! sets within the entry cap, checked at every constructor and at decode,
//! every count before anything is read with it), so one record has one
//! encoding. The layout, the direction of each edit and the rule of a
//! replacement are in [`ReloadGuard`] and in `reload_pairs`; a replacement that
//! holds a guard never forgets a held pin (see [`replace`]).
//!
//! **Format 2** is what PS-449 wrote: older signed `DeviceList` bytes that
//! taught a revocation, to be learned again (with their signatures verified)
//! on each load. It is only **read**, as the contact's legacy lists, and
//! written back byte for byte, so the compare-and-swap of [`replace`] keeps
//! matching what is stored. The caller migrates such a contact on first load:
//! it verifies the lists, then replaces the record by one that holds the
//! revoked keys and no legacy list (format 3).
//!
//! **Replacing is a compare-and-swap.** [`replace`] takes the contact the
//! caller read (`expected`) and writes the new one only if the stored value is
//! still exactly that value, in one `UPDATE ... WHERE value = <expected>`
//! statement. Two handles that read version 5 and write 6 and 7 cannot both
//! win, and a writer holding an older read cannot overwrite a newer record:
//! the loser gets [`StoreError::ContactChanged`] and reads again. The store
//! also refuses on its own a new contact whose versions go down, whose bytes
//! differ at an equal version, or whose pin changed, so a buggy caller cannot
//! roll a contact back either.
//!
//! **Listing** ([`stored_account_ids`]) derives each account from the stored
//! `IdentityDoc` and checks no signature, because it runs at every open (PS-920).
//! [`held_account_of_claim`] reads the one row a card's claim names, the same way.
//!
//! The stored value is canonical: [`load`] refuses anything that
//! [`ContactRecord`]'s encoder would not have written (format byte, lengths,
//! trailing bytes), and the compare-and-swap compares the re-encoded
//! `expected` against the stored bytes.

mod codec;
mod held_claim;
mod reload_pairs;
mod revoked;

use std::fmt::Write as _;

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_proto::identity_records::{IdentityDoc, Signed};

pub use self::held_claim::held_account_of_claim;
pub use self::reload_pairs::{MAX_ALLOWED_PAIRS, MAX_PINNED_PAIRS, ReloadGuard, ReloadPair};
use self::revoked::RevokedKeys;
pub use self::revoked::{MAX_REVOKED_KEYS, RevokedKey};
use crate::database::{Database, RecordWriter, Transaction};
use crate::error::StoreError;

/// The prefix of a record name; the account id in hex follows.
const NAME_PREFIX: &str = "contact.v1.";

/// Largest signed record the store holds: the control-plane message cap of
/// spec section 4.3 (64 KiB), the same value as
/// `pigeon_proto::identity_records::MAX_RECORD_BYTES` (a test in `pigeon-sdk`
/// pins the two together).
pub const MAX_SIGNED_RECORD_BYTES: usize = 64 * 1024;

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
    /// [`StoreError::ContactMalformed`] when `bytes` is empty or longer than
    /// [`MAX_SIGNED_RECORD_BYTES`].
    pub fn new(version: u64, bytes: Vec<u8>) -> Result<Self, StoreError> {
        if bytes.is_empty() || bytes.len() > MAX_SIGNED_RECORD_BYTES {
            return Err(StoreError::ContactMalformed);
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
    fn is_followed_by(&self, newer: &Self) -> bool {
        newer.version > self.version || (newer.version == self.version && newer.bytes == self.bytes)
    }
}

/// What the profile keeps of one contact. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactRecord {
    identity_pq: IdentityPqPublicKey,
    identity_doc: SignedRecord,
    device_list: SignedRecord,
    revoked_keys: RevokedKeys,
    reload_guard: Option<ReloadGuard>,
    legacy_stale_device_lists: Vec<Vec<u8>>,
}

impl ContactRecord {
    /// A contact pinned to `identity_pq`, holding the two records last
    /// accepted.
    #[must_use]
    pub const fn new(
        identity_pq: IdentityPqPublicKey,
        identity_doc: SignedRecord,
        device_list: SignedRecord,
    ) -> Self {
        Self {
            identity_pq,
            identity_doc,
            device_list,
            revoked_keys: RevokedKeys::empty(),
            reload_guard: None,
            legacy_stale_device_lists: Vec::new(),
        }
    }

    /// This contact with `revoked` as its revoked keys (see the module
    /// documentation), in any order. It holds no legacy stale list: those are
    /// what a contact is migrated away from, and a record has one form.
    ///
    /// # Errors
    ///
    /// [`StoreError::ContactRevokedKeysFull`] for more than
    /// [`MAX_REVOKED_KEYS`] entries (nothing is trimmed);
    /// [`StoreError::ContactMalformed`] when two entries hold the same key, or
    /// a key is also in the reload guard the record holds, or the sets
    /// together pass the entry cap.
    pub fn with_revoked_keys(mut self, revoked: Vec<RevokedKey>) -> Result<Self, StoreError> {
        let revoked = RevokedKeys::new(revoked)?;
        if let Some(guard) = &self.reload_guard {
            guard.fits(&revoked)?;
        }
        self.revoked_keys = revoked;
        self.legacy_stale_device_lists = Vec::new();
        Ok(self)
    }

    /// This contact with the reload guard of `allowed` and `pinned` pairs (see
    /// the module documentation), each in any order; the record is then written
    /// as format 4. It holds no legacy stale list, as with
    /// [`ContactRecord::with_revoked_keys`].
    ///
    /// # Errors
    ///
    /// [`StoreError::ContactMalformed`] when a key repeats within or across the
    /// two sets or the revoked keys of the record, two allowed pairs share an
    /// id, or a count passes its cap (127 allowed, 1024 pinned, 1024 entries
    /// with the revoked keys).
    pub fn with_reload_guard(
        mut self,
        allowed: Vec<ReloadPair>,
        pinned: Vec<ReloadPair>,
    ) -> Result<Self, StoreError> {
        let guard = ReloadGuard::new(allowed, pinned)?;
        guard.fits(&self.revoked_keys)?;
        self.reload_guard = Some(guard);
        self.legacy_stale_device_lists = Vec::new();
        Ok(self)
    }

    /// The ML-DSA-65 identity key the contact is pinned to.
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

    /// The revoked device keys, in ascending key order; empty for most
    /// contacts.
    #[must_use]
    pub fn revoked_keys(&self) -> &[RevokedKey] {
        self.revoked_keys.as_slice()
    }

    /// The reload guard of a format 4 record; `None` for every other record.
    #[must_use]
    pub const fn reload_guard(&self) -> Option<&ReloadGuard> {
        self.reload_guard.as_ref()
    }

    /// The older `DeviceList` bytes a format 2 record holds (PS-449), in the
    /// order they were learned; empty for every other record. The caller
    /// verifies them and migrates the contact to revoked keys; they are never
    /// written by this build (see the module documentation).
    #[must_use]
    pub fn legacy_stale_device_lists(&self) -> &[Vec<u8>] {
        &self.legacy_stale_device_lists
    }

    /// Whether replacing `self` by `newer` keeps the pin, goes forward on both
    /// records, never forgets a revoked key and never gives up a held pin:
    /// `newer` holds the key of every entry of `self`, whatever its
    /// `DeviceList` version, because a revocation learned once must not be
    /// dropped by a newer list that omits it or by a writer that only
    /// re-wrote the contact (ADR 0011 section 2.6, merge list, point 4); the
    /// rule for the reload guard is `ReloadGuard::is_followed_by`.
    fn is_followed_by(&self, newer: &Self) -> Result<(), StoreError> {
        if self.identity_pq != newer.identity_pq {
            return Err(StoreError::ContactPinChanged);
        }
        if self.identity_doc.is_followed_by(&newer.identity_doc)
            && self.device_list.is_followed_by(&newer.device_list)
            && self.revoked_keys.is_kept_by(&newer.revoked_keys)
            && ReloadGuard::is_followed_by(
                self.reload_guard.as_ref(),
                newer.reload_guard.as_ref(),
                &newer.revoked_keys,
                self.device_list.version == newer.device_list.version,
            )
        {
            Ok(())
        } else {
            Err(StoreError::ContactNotNewer)
        }
    }
}

/// The name of the record of `account_id`.
fn record_name(account_id: &AccountId) -> String {
    name_of_account_bytes(account_id.as_bytes())
}

/// The record name of the account bytes `bytes`: the prefix, then lower-case
/// hex, so one account has one name.
fn name_of_account_bytes(bytes: &[u8; ACCOUNT_ID_LEN]) -> String {
    let mut name = String::with_capacity(NAME_PREFIX.len() + 2 * bytes.len());
    name.push_str(NAME_PREFIX);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(name, "{byte:02x}");
    }
    name
}

/// The contact stored for `account_id`, or `None` when the profile has none.
///
/// # Errors
///
/// [`StoreError::ContactMalformed`] for a record that is not exactly what
/// this module writes (nothing is rewritten over it), [`StoreError::Sqlite`].
pub fn load(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<ContactRecord>, StoreError> {
    database
        .get(&record_name(account_id))?
        .map(|record| ContactRecord::decode(&record))
        .transpose()
}

/// The accounts this profile holds a contact of, one entry per stored contact in
/// row name order, for a sweep at the open of a profile (PS-348, PS-920). It
/// checks no signature: see `account_of_record`.
///
/// A stored contact this cannot read is its own `Err` entry, so one bad contact
/// does not hide the others; only a failure of the database stops the listing.
///
/// # Errors
///
/// [`StoreError::Sqlite`]. An entry is [`StoreError::ContactMalformed`].
pub fn stored_account_ids(
    database: &Database,
) -> Result<Vec<Result<AccountId, StoreError>>, StoreError> {
    let names = database.names_with_prefix(NAME_PREFIX)?;
    let mut accounts = Vec::with_capacity(names.len());
    for name in names {
        if let Some(record) = database.get(&name)? {
            accounts.push(account_of_record(&name, &record));
        }
    }
    Ok(accounts)
}

/// The account of the stored contact `record` of the row `name`.
///
/// An [`AccountId`] exists only as the hash of a canonical identity key (ADR 0001
/// section 2.9), so the row name is not parsed back into one: the key comes from
/// the stored `IdentityDoc`, in canonical form, and the name must be the one of
/// its account, so a document cannot speak for the row of another account. No
/// signature is checked: that is the caller's when it uses the contact.
fn account_of_record(name: &str, record: &[u8]) -> Result<AccountId, StoreError> {
    let contact = ContactRecord::decode(record)?;
    let document = Signed::<IdentityDoc>::decode(contact.identity_doc.bytes())
        .map_err(|_| StoreError::ContactMalformed)?;
    let identity = IdentityPublicKey::from_serialized(&document.fields.identity_public_key)
        .map_err(|_| StoreError::ContactMalformed)?;
    let account_id = AccountId::of(&identity);
    if record_name(&account_id) == name {
        Ok(account_id)
    } else {
        Err(StoreError::ContactMalformed)
    }
}

/// Writes `new` as the contact of `account_id`, if the stored contact is still
/// `expected` (`None`: still none), in one statement.
///
/// # Errors
///
/// [`StoreError::ContactPinChanged`] when `new` is pinned to another key than
/// `expected`; [`StoreError::ContactNotNewer`] when a version of `new` is
/// below the one in `expected`, equal with other bytes, or when `new` forgets
/// the key of a revoked entry of `expected` (whatever its `DeviceList`
/// version) or gives up a pin of its reload guard (the rule is
/// `ReloadGuard::is_followed_by`);
/// [`StoreError::ContactChanged`] when the stored value is no longer
/// `expected` (read again and decide again; nothing was written);
/// [`StoreError::Sqlite`].
pub fn replace(
    database: &Database,
    account_id: &AccountId,
    expected: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Result<(), StoreError> {
    replace_with(database, account_id, expected, new)
}

/// As [`replace`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all. A lost compare-and-swap is the same
/// [`StoreError::ContactChanged`], which the caller returns from its closure to
/// roll the transaction back.
///
/// # Errors
///
/// As [`replace`].
pub fn replace_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    expected: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Result<(), StoreError> {
    replace_with(transaction, account_id, expected, new)
}

fn replace_with(
    writer: &impl RecordWriter,
    account_id: &AccountId,
    expected: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Result<(), StoreError> {
    let name = record_name(account_id);
    let written = match expected {
        None => writer.put_if_absent(&name, &new.encode())?,
        Some(expected) => {
            expected.is_followed_by(new)?;
            writer.replace_if(&name, &expected.encode(), &new.encode())?
        }
    };
    if written {
        Ok(())
    } else {
        Err(StoreError::ContactChanged)
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::seed::Seed;

    use super::*;

    #[test]
    fn a_record_name_is_the_account_id_in_lower_case_hex() {
        let identity = Seed::from_provisioning(
            b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
        )
        .expect("seed")
        .identity()
        .expect("identity")
        .public_key()
        .expect("public key");
        let account_id = AccountId::of(&identity);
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
            Some(StoreError::ContactMalformed)
        );
        assert_eq!(
            SignedRecord::new(1, vec![0; MAX_SIGNED_RECORD_BYTES + 1]).err(),
            Some(StoreError::ContactMalformed)
        );
        assert!(SignedRecord::new(1, vec![0; MAX_SIGNED_RECORD_BYTES]).is_ok());
    }
}
