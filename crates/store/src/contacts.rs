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
//! two records and the pin are written together or not at all. Layout, all
//! integers big endian:
//!
//! ```text
//! format (1)                        = 1
//! identity_doc_version (8)
//! device_list_version (8)
//! pinned ML-DSA-65 identity key (1952)
//! identity_doc_len (4)              1..=MAX_SIGNED_RECORD_BYTES
//! device_list_len (4)               1..=MAX_SIGNED_RECORD_BYTES
//! identity_doc bytes, device_list bytes
//! ```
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

use std::fmt::Write as _;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};

use crate::database::Database;
use crate::error::StoreError;

/// The format byte of the record this module writes.
const FORMAT: u8 = 1;
/// The prefix of a record name; the account id in hex follows.
const NAME_PREFIX: &str = "contact.v1.";
/// Width of a stored version.
const VERSION_LEN: usize = 8;
/// Width of a stored length.
const LENGTH_LEN: usize = 4;
/// Bytes before the two records: format, both versions, the pin, both lengths.
const HEADER_LEN: usize = 1 + 2 * VERSION_LEN + PQ_PUBLIC_KEY_LEN + 2 * LENGTH_LEN;

/// Largest signed record the store holds: the control-plane message cap of
/// spec section 4.3 (64 KiB), the same value as
/// `pigeon_proto::identity_records::MAX_RECORD_BYTES` (this crate does
/// not name `pigeon-proto`; a test in `pigeon-sdk` pins the two together).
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
        }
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

    fn encode(&self) -> Vec<u8> {
        let (doc, list) = (&self.identity_doc, &self.device_list);
        let mut out = Vec::with_capacity(HEADER_LEN + doc.bytes.len() + list.bytes.len());
        out.push(FORMAT);
        out.extend_from_slice(&doc.version.to_be_bytes());
        out.extend_from_slice(&list.version.to_be_bytes());
        out.extend_from_slice(self.identity_pq.as_bytes());
        // Both lengths are at most `MAX_SIGNED_RECORD_BYTES` (checked by
        // `SignedRecord::new`), which fits a `u32`.
        out.extend_from_slice(&u32_length(&doc.bytes).to_be_bytes());
        out.extend_from_slice(&u32_length(&list.bytes).to_be_bytes());
        out.extend_from_slice(&doc.bytes);
        out.extend_from_slice(&list.bytes);
        out
    }

    fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader(record);
        if reader.take(1)? != [FORMAT] {
            return Err(StoreError::ContactMalformed);
        }
        let doc_version = reader.take_u64()?;
        let list_version = reader.take_u64()?;
        let identity_pq = IdentityPqPublicKey::from_bytes(reader.take(PQ_PUBLIC_KEY_LEN)?)
            .map_err(|_| StoreError::ContactMalformed)?;
        let doc_len = reader.take_length()?;
        let list_len = reader.take_length()?;
        let doc = SignedRecord::new(doc_version, reader.take(doc_len)?.to_vec())?;
        let list = SignedRecord::new(list_version, reader.take(list_len)?.to_vec())?;
        reader.finish()?;
        Ok(Self::new(identity_pq, doc, list))
    }

    /// Whether replacing `self` by `newer` keeps the pin and goes forward on
    /// both records.
    fn is_followed_by(&self, newer: &Self) -> Result<(), StoreError> {
        if self.identity_pq != newer.identity_pq {
            return Err(StoreError::ContactPinChanged);
        }
        if self.identity_doc.is_followed_by(&newer.identity_doc)
            && self.device_list.is_followed_by(&newer.device_list)
        {
            Ok(())
        } else {
            Err(StoreError::ContactNotNewer)
        }
    }
}

/// A length that is at most [`MAX_SIGNED_RECORD_BYTES`].
fn u32_length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

/// Reads the fields of a record front to back; every shortfall is the same
/// error.
struct Reader<'record>(&'record [u8]);

impl<'record> Reader<'record> {
    fn take(&mut self, len: usize) -> Result<&'record [u8], StoreError> {
        let (taken, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(StoreError::ContactMalformed)?;
        self.0 = rest;
        Ok(taken)
    }

    fn take_u64(&mut self) -> Result<u64, StoreError> {
        let bytes = <[u8; VERSION_LEN]>::try_from(self.take(VERSION_LEN)?)
            .map_err(|_| StoreError::ContactMalformed)?;
        Ok(u64::from_be_bytes(bytes))
    }

    /// A stored length, checked against the cap before anything is read with
    /// it.
    fn take_length(&mut self) -> Result<usize, StoreError> {
        let bytes = <[u8; LENGTH_LEN]>::try_from(self.take(LENGTH_LEN)?)
            .map_err(|_| StoreError::ContactMalformed)?;
        let len =
            usize::try_from(u32::from_be_bytes(bytes)).map_err(|_| StoreError::ContactMalformed)?;
        if len > MAX_SIGNED_RECORD_BYTES {
            return Err(StoreError::ContactMalformed);
        }
        Ok(len)
    }

    /// Nothing may follow the last field.
    fn finish(self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(StoreError::ContactMalformed)
        }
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
/// below the one in `expected`, or equal with other bytes;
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

    fn pin(fill: u8) -> IdentityPqPublicKey {
        IdentityPqPublicKey::from_bytes(&[fill; PQ_PUBLIC_KEY_LEN]).expect("1952 bytes")
    }

    fn record(doc_version: u64, list_version: u64) -> ContactRecord {
        ContactRecord::new(
            pin(7),
            SignedRecord::new(doc_version, vec![1; 40]).expect("record"),
            SignedRecord::new(list_version, vec![2; 30]).expect("record"),
        )
    }

    #[test]
    fn a_record_decodes_to_what_was_encoded() {
        let original = record(3, 5);
        assert!(ContactRecord::decode(&original.encode()).expect("decodes") == original);
    }

    #[test]
    fn a_trailing_byte_makes_the_record_malformed() {
        let mut bytes = record(1, 1).encode();
        bytes.push(0);
        assert_eq!(
            ContactRecord::decode(&bytes).err(),
            Some(StoreError::ContactMalformed)
        );
    }

    #[test]
    fn a_length_above_the_cap_is_refused_before_it_is_read() {
        let mut bytes = record(1, 1).encode();
        let doc_len_at = 1 + 2 * VERSION_LEN + PQ_PUBLIC_KEY_LEN;
        let too_long = u32::try_from(MAX_SIGNED_RECORD_BYTES + 1).expect("fits");
        bytes[doc_len_at..doc_len_at + LENGTH_LEN].copy_from_slice(&too_long.to_be_bytes());
        assert_eq!(
            ContactRecord::decode(&bytes).err(),
            Some(StoreError::ContactMalformed)
        );
    }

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
