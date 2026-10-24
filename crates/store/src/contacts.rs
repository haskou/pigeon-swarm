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
//! two records, the pin and the stale lists are written together or not at
//! all. Layout, all integers big endian:
//!
//! ```text
//! format (1)                        = 1, or 2 with stale device lists
//! identity_doc_version (8)
//! device_list_version (8)
//! pinned ML-DSA-65 identity key (1952)
//! identity_doc_len (4)              1..=MAX_SIGNED_RECORD_BYTES
//! device_list_len (4)               1..=MAX_SIGNED_RECORD_BYTES
//! stale_count (1)                   format 2 only: 1..=MAX_STALE_DEVICE_LISTS
//! identity_doc bytes, device_list bytes
//! per stale list (format 2 only): len (4) 1..=MAX_SIGNED_RECORD_BYTES, bytes
//! ```
//!
//! **Stale device lists** (PS-449) are older `DeviceList` records that taught
//! the profile a revocation (ADR 0011 section 2.6 points 4 and 6) the newest
//! list does not carry. The joined revocation exists only in memory, so the
//! signed bytes that taught it are kept and the caller learns them again, with
//! their signatures verified, each time it loads the contact. The store holds
//! the bytes in the order the caller learned them and checks only their
//! number and size; an encoder writes format 1 when there are none and
//! format 2 otherwise, so one contact has exactly one encoding and a format 2
//! record with no list is refused. While the newest `DeviceList` stays the
//! same, a replacement must keep every stale list it had (PS-460); only a
//! newer list may carry fewer, because its own bytes can carry the revocation.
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
//! The stored value is canonical: [`load`] refuses anything that
//! [`ContactRecord`]'s encoder would not have written (format byte, lengths,
//! trailing bytes), and the compare-and-swap compares the re-encoded
//! `expected` against the stored bytes.

mod codec;

use std::fmt::Write as _;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;

use crate::database::Database;
use crate::error::StoreError;

/// The prefix of a record name; the account id in hex follows.
const NAME_PREFIX: &str = "contact.v1.";

/// Largest signed record the store holds: the control-plane message cap of
/// spec section 4.3 (64 KiB), the same value as
/// `pigeon_proto::identity_records::MAX_RECORD_BYTES` (this crate does
/// not name `pigeon-proto`; a test in `pigeon-sdk` pins the two together).
pub const MAX_SIGNED_RECORD_BYTES: usize = 64 * 1024;

/// The most stale device lists one contact keeps. Every list kept teaches at
/// least one revocation the lists before it do not, so the number is the
/// number of times the account published a revocation that a newer list
/// published later did not carry (ADR 0011 section 2.6 points 4 and 6); a
/// handful in practice. Eight bounds a record to ten signed records (about
/// 640 KiB). The spec names no value: a studio default pending a decision
/// (PS-449).
pub const MAX_STALE_DEVICE_LISTS: usize = 8;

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
    stale_device_lists: Vec<Vec<u8>>,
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
            stale_device_lists: Vec::new(),
        }
    }

    /// This contact with the older `DeviceList` bytes that taught it a
    /// revocation (see the module documentation), in the order they must be
    /// learned again.
    ///
    /// # Errors
    ///
    /// [`StoreError::ContactStaleListsFull`] for more than
    /// [`MAX_STALE_DEVICE_LISTS`] lists; [`StoreError::ContactMalformed`] for
    /// a list that is empty or longer than [`MAX_SIGNED_RECORD_BYTES`].
    pub fn with_stale_device_lists(mut self, lists: Vec<Vec<u8>>) -> Result<Self, StoreError> {
        if lists.len() > MAX_STALE_DEVICE_LISTS {
            return Err(StoreError::ContactStaleListsFull);
        }
        if lists
            .iter()
            .any(|list| list.is_empty() || list.len() > MAX_SIGNED_RECORD_BYTES)
        {
            return Err(StoreError::ContactMalformed);
        }
        self.stale_device_lists = lists;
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

    /// The older `DeviceList` bytes that taught this contact a revocation,
    /// oldest learned first; empty for most contacts.
    #[must_use]
    pub fn stale_device_lists(&self) -> &[Vec<u8>] {
        &self.stale_device_lists
    }

    /// Whether replacing `self` by `newer` keeps the pin and goes forward on
    /// both records, and, while the newest `DeviceList` stays the same, never
    /// forgets a stale list: a revocation learned from one must not be
    /// dropped by a writer that only re-wrote the contact (PS-460). Only a
    /// newer list may carry fewer stale lists, because its own bytes can
    /// carry the revocation.
    fn is_followed_by(&self, newer: &Self) -> Result<(), StoreError> {
        if self.identity_pq != newer.identity_pq {
            return Err(StoreError::ContactPinChanged);
        }
        if self.identity_doc.is_followed_by(&newer.identity_doc)
            && self.device_list.is_followed_by(&newer.device_list)
            && self.keeps_stale_lists_in(newer)
        {
            Ok(())
        } else {
            Err(StoreError::ContactNotNewer)
        }
    }

    /// Whether `newer` holds every stale list of `self`, or has a higher
    /// `DeviceList` version (which replaces the set).
    fn keeps_stale_lists_in(&self, newer: &Self) -> bool {
        newer.device_list.version > self.device_list.version
            || self
                .stale_device_lists
                .iter()
                .all(|list| newer.stale_device_lists.contains(list))
    }
}

/// The name of the record of `account_id`.
fn record_name(account_id: &AccountId) -> String {
    let mut name = String::with_capacity(NAME_PREFIX.len() + 2 * account_id.as_bytes().len());
    name.push_str(NAME_PREFIX);
    for byte in account_id.as_bytes() {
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

/// Writes `new` as the contact of `account_id`, if the stored contact is still
/// `expected` (`None`: still none), in one statement.
///
/// # Errors
///
/// [`StoreError::ContactPinChanged`] when `new` is pinned to another key than
/// `expected`; [`StoreError::ContactNotNewer`] when a version of `new` is
/// below the one in `expected`, equal with other bytes, or when `new` keeps
/// the same `DeviceList` and forgets a stale list of `expected`;
/// [`StoreError::ContactChanged`] when the stored value is no longer
/// `expected` (read again and decide again; nothing was written);
/// [`StoreError::Sqlite`].
pub fn replace(
    database: &Database,
    account_id: &AccountId,
    expected: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Result<(), StoreError> {
    let name = record_name(account_id);
    let written = match expected {
        None => database.put_if_absent(&name, &new.encode())?,
        Some(expected) => {
            expected.is_followed_by(new)?;
            database.replace_if(&name, &expected.encode(), &new.encode())?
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
