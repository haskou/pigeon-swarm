// SPDX-License-Identifier: AGPL-3.0-only
//! The wire form of a contact record: the layout of the module documentation of
//! [`super`], written by `encode` and read back strictly by `decode`.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};

use super::revoked::{KEY_LEN, RevokedKey, RevokedKeys};
use super::{ContactRecord, MAX_REVOKED_KEYS, MAX_SIGNED_RECORD_BYTES, SignedRecord};
use crate::error::StoreError;

/// The format byte of a record with no revoked key and no legacy list
/// (PS-446).
const FORMAT_PLAIN: u8 = 1;
/// The format byte of a record with legacy stale device lists (PS-449): only
/// read, and written back as it was read.
const FORMAT_LEGACY_STALE: u8 = 2;
/// The format byte of a record with revoked keys (PS-464).
const FORMAT_REVOKED_KEYS: u8 = 3;
/// The most legacy stale lists a format 2 record holds: the cap PS-449 wrote
/// with. Kept to read what that build wrote; nothing new is written.
const MAX_LEGACY_STALE_LISTS: usize = 8;
/// Width of the revoked key count.
const KEY_COUNT_LEN: usize = 2;
/// Width of a revoked entry: the device id and the key.
const REVOKED_ENTRY_LEN: usize = 1 + KEY_LEN;
/// Width of a stored version.
const VERSION_LEN: usize = 8;
/// Width of a stored length.
const LENGTH_LEN: usize = 4;
/// Bytes before the two records: format, both versions, the pin, both lengths.
const HEADER_LEN: usize = 1 + 2 * VERSION_LEN + PQ_PUBLIC_KEY_LEN + 2 * LENGTH_LEN;

impl ContactRecord {
    pub(super) fn encode(&self) -> Vec<u8> {
        let (doc, list) = (&self.identity_doc, &self.device_list);
        let revoked = self.revoked_keys.as_slice();
        let legacy = &self.legacy_stale_device_lists;
        let mut out = Vec::with_capacity(
            HEADER_LEN
                + KEY_COUNT_LEN
                + doc.bytes.len()
                + list.bytes.len()
                + revoked.len() * REVOKED_ENTRY_LEN
                + legacy
                    .iter()
                    .map(|bytes| LENGTH_LEN + bytes.len())
                    .sum::<usize>(),
        );
        let format = self.format();
        out.push(format);
        out.extend_from_slice(&doc.version.to_be_bytes());
        out.extend_from_slice(&list.version.to_be_bytes());
        out.extend_from_slice(self.identity_pq.as_bytes());
        // Both lengths are at most `MAX_SIGNED_RECORD_BYTES` (checked by
        // `SignedRecord::new`), which fits a `u32`.
        out.extend_from_slice(&u32_length(&doc.bytes).to_be_bytes());
        out.extend_from_slice(&u32_length(&list.bytes).to_be_bytes());
        match format {
            // At most `MAX_REVOKED_KEYS` (checked by `RevokedKeys`), which
            // fits a `u16`.
            FORMAT_REVOKED_KEYS => out.extend_from_slice(
                &u16::try_from(revoked.len())
                    .unwrap_or(u16::MAX)
                    .to_be_bytes(),
            ),
            // At most `MAX_LEGACY_STALE_LISTS` (checked by `decode`).
            FORMAT_LEGACY_STALE => out.push(u8::try_from(legacy.len()).unwrap_or(u8::MAX)),
            _ => {}
        }
        out.extend_from_slice(&doc.bytes);
        out.extend_from_slice(&list.bytes);
        for (device_id, key) in revoked {
            out.push(device_id.get());
            out.extend_from_slice(&key.serialize());
        }
        for bytes in legacy {
            out.extend_from_slice(&u32_length(bytes).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }

    /// The one format this record is written in: revoked keys win over legacy
    /// lists (a record holds only one of them), and a record with neither is
    /// format 1.
    fn format(&self) -> u8 {
        if !self.revoked_keys.as_slice().is_empty() {
            FORMAT_REVOKED_KEYS
        } else if !self.legacy_stale_device_lists.is_empty() {
            FORMAT_LEGACY_STALE
        } else {
            FORMAT_PLAIN
        }
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader(record);
        let format = reader.take_byte()?;
        if !matches!(
            format,
            FORMAT_PLAIN | FORMAT_LEGACY_STALE | FORMAT_REVOKED_KEYS
        ) {
            return Err(StoreError::ContactMalformed);
        }
        let doc_version = reader.take_u64()?;
        let list_version = reader.take_u64()?;
        let identity_pq = IdentityPqPublicKey::from_bytes(reader.take(PQ_PUBLIC_KEY_LEN)?)
            .map_err(|_| StoreError::ContactMalformed)?;
        let doc_len = reader.take_length()?;
        let list_len = reader.take_length()?;
        let revoked_count = if format == FORMAT_REVOKED_KEYS {
            reader.take_revoked_count()?
        } else {
            0
        };
        let legacy_count = if format == FORMAT_LEGACY_STALE {
            reader.take_legacy_count()?
        } else {
            0
        };
        let doc = SignedRecord::new(doc_version, reader.take(doc_len)?.to_vec())?;
        let list = SignedRecord::new(list_version, reader.take(list_len)?.to_vec())?;
        let mut revoked = Vec::with_capacity(revoked_count);
        for _ in 0..revoked_count {
            revoked.push(reader.take_revoked_key()?);
        }
        let mut legacy = Vec::with_capacity(legacy_count);
        for _ in 0..legacy_count {
            let stale_len = reader.take_length()?;
            if stale_len == 0 {
                return Err(StoreError::ContactMalformed);
            }
            legacy.push(reader.take(stale_len)?.to_vec());
        }
        reader.finish()?;
        let mut record = Self::new(identity_pq, doc, list);
        record.revoked_keys = RevokedKeys::from_ascending(revoked)?;
        record.legacy_stale_device_lists = legacy;
        Ok(record)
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

    fn take_byte(&mut self) -> Result<u8, StoreError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(StoreError::ContactMalformed)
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

    /// The number of legacy stale lists of a format 2 record: at least one (a
    /// record with none is written as format 1) and at most the cap, checked
    /// before anything is read with it.
    fn take_legacy_count(&mut self) -> Result<usize, StoreError> {
        let count = usize::from(self.take_byte()?);
        if (1..=MAX_LEGACY_STALE_LISTS).contains(&count) {
            Ok(count)
        } else {
            Err(StoreError::ContactMalformed)
        }
    }

    /// The number of revoked keys of a format 3 record: at least one (a record
    /// with none is written as format 1) and at most the cap, checked before
    /// anything is read with it.
    fn take_revoked_count(&mut self) -> Result<usize, StoreError> {
        let bytes = <[u8; KEY_COUNT_LEN]>::try_from(self.take(KEY_COUNT_LEN)?)
            .map_err(|_| StoreError::ContactMalformed)?;
        let count = usize::from(u16::from_be_bytes(bytes));
        if (1..=MAX_REVOKED_KEYS).contains(&count) {
            Ok(count)
        } else {
            Err(StoreError::ContactMalformed)
        }
    }

    /// One revoked entry: a valid device id and a canonical device key.
    fn take_revoked_key(&mut self) -> Result<RevokedKey, StoreError> {
        let device_id =
            DeviceId::new(self.take_byte()?).map_err(|_| StoreError::ContactMalformed)?;
        let key = DeviceAuthPublicKey::from_serialized(self.take(KEY_LEN)?)
            .map_err(|_| StoreError::ContactMalformed)?;
        Ok((device_id, key))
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

#[cfg(test)]
mod tests {
    use pigeon_crypto::device_auth::DeviceAuthKey;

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

    fn revoked_entry(id: u8) -> RevokedKey {
        (
            DeviceId::new(id).expect("valid id"),
            DeviceAuthKey::generate_for_tests()
                .expect("key")
                .public_key()
                .expect("public"),
        )
    }

    fn with_revoked(count: usize) -> ContactRecord {
        let entries = (0..count)
            .map(|index| revoked_entry(u8::try_from(index % 100 + 1).expect("fits")))
            .collect();
        record(1, 2)
            .with_revoked_keys(entries)
            .expect("within the cap")
    }

    /// A record as PS-449 wrote it: `count` legacy stale lists, format 2.
    fn with_legacy(count: usize) -> ContactRecord {
        let mut legacy = record(1, 2);
        legacy.legacy_stale_device_lists = (0..count).map(|index| vec![9; 20 + index]).collect();
        legacy
    }

    /// Where the count sits in a format 2 or format 3 record.
    const COUNT_AT: usize = HEADER_LEN;

    /// Where the first revoked entry sits in a format 3 record (the records
    /// above carry 40 and 30 bytes).
    const FIRST_ENTRY_AT: usize = HEADER_LEN + KEY_COUNT_LEN + 40 + 30;

    fn malformed(bytes: &[u8]) {
        assert_eq!(
            ContactRecord::decode(bytes).err(),
            Some(StoreError::ContactMalformed)
        );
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
        malformed(&bytes);
    }

    #[test]
    fn a_length_above_the_cap_is_refused_before_it_is_read() {
        let mut bytes = record(1, 1).encode();
        let doc_len_at = 1 + 2 * VERSION_LEN + PQ_PUBLIC_KEY_LEN;
        let too_long = u32::try_from(MAX_SIGNED_RECORD_BYTES + 1).expect("fits");
        bytes[doc_len_at..doc_len_at + LENGTH_LEN].copy_from_slice(&too_long.to_be_bytes());
        malformed(&bytes);
    }

    #[test]
    fn a_format_byte_other_than_one_two_or_three_is_refused() {
        for format in [0, 4] {
            let mut bytes = record(1, 1).encode();
            bytes[0] = format;
            malformed(&bytes);
        }
    }

    #[test]
    fn a_record_with_no_revoked_key_is_written_as_format_one() {
        assert_eq!(record(1, 2).encode()[0], FORMAT_PLAIN);
    }

    #[test]
    fn a_record_with_revoked_keys_is_written_as_format_three_and_decodes_back() {
        let original = with_revoked(3);
        let bytes = original.encode();
        assert_eq!(bytes[0], FORMAT_REVOKED_KEYS);
        let decoded = ContactRecord::decode(&bytes).expect("decodes");
        assert!(decoded == original);
        assert_eq!(decoded.revoked_keys().len(), 3);
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn a_record_with_the_most_revoked_keys_decodes_back() {
        let original = with_revoked(MAX_REVOKED_KEYS);
        let decoded = ContactRecord::decode(&original.encode()).expect("decodes");
        assert!(decoded == original);
        assert_eq!(decoded.revoked_keys().len(), MAX_REVOKED_KEYS);
    }

    #[test]
    fn the_same_revoked_keys_in_any_order_are_one_encoding() {
        let entries: Vec<RevokedKey> = (1..=5).map(revoked_entry).collect();
        let mut reversed = entries.clone();
        reversed.reverse();
        let forward = record(1, 2).with_revoked_keys(entries).expect("five keys");
        let backward = record(1, 2).with_revoked_keys(reversed).expect("five keys");
        assert_eq!(forward.encode(), backward.encode());
    }

    #[test]
    fn a_format_three_count_of_zero_or_above_the_cap_is_refused() {
        for count in [0, u16::try_from(MAX_REVOKED_KEYS + 1).expect("fits")] {
            let mut bytes = with_revoked(2).encode();
            bytes[COUNT_AT..COUNT_AT + KEY_COUNT_LEN].copy_from_slice(&count.to_be_bytes());
            malformed(&bytes);
        }
    }

    #[test]
    fn a_format_three_record_cut_short_or_followed_by_a_byte_is_refused() {
        let bytes = with_revoked(2).encode();
        let mut short = bytes.clone();
        short.pop();
        let mut long = bytes;
        long.push(0);
        malformed(&short);
        malformed(&long);
    }

    #[test]
    fn a_revoked_key_that_is_not_canonical_is_refused() {
        let mut bytes = with_revoked(2).encode();
        // The key type byte of the first entry.
        bytes[FIRST_ENTRY_AT + 1] = 0x00;
        malformed(&bytes);
    }

    #[test]
    fn a_revoked_entry_with_a_device_id_out_of_range_is_refused() {
        for device_id in [0, 128] {
            let mut bytes = with_revoked(2).encode();
            bytes[FIRST_ENTRY_AT] = device_id;
            malformed(&bytes);
        }
    }

    #[test]
    fn revoked_keys_out_of_order_or_repeated_are_refused() {
        let bytes = with_revoked(2).encode();
        let first = FIRST_ENTRY_AT..FIRST_ENTRY_AT + REVOKED_ENTRY_LEN;
        let second = first.end..first.end + REVOKED_ENTRY_LEN;
        let mut swapped = bytes.clone();
        swapped[first.clone()].copy_from_slice(&bytes[second.clone()]);
        swapped[second.clone()].copy_from_slice(&bytes[first.clone()]);
        let mut repeated = bytes.clone();
        repeated[second].copy_from_slice(&bytes[first]);
        malformed(&swapped);
        malformed(&repeated);
    }

    #[test]
    fn a_format_one_record_written_before_stale_lists_existed_still_decodes() {
        // The bytes PS-446 wrote: format 1, no count byte.
        let bytes = record(3, 5).encode();
        let decoded = ContactRecord::decode(&bytes).expect("decodes");
        assert_eq!(decoded.revoked_keys().len(), 0);
        assert_eq!(decoded.legacy_stale_device_lists().len(), 0);
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn a_format_two_record_of_legacy_stale_lists_decodes_and_is_written_back_unchanged() {
        let original = with_legacy(3);
        let bytes = original.encode();
        assert_eq!(bytes[0], FORMAT_LEGACY_STALE);
        let decoded = ContactRecord::decode(&bytes).expect("decodes");
        assert_eq!(decoded.legacy_stale_device_lists().len(), 3);
        assert_eq!(decoded.revoked_keys().len(), 0);
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn a_format_two_record_with_no_legacy_list_or_too_many_is_refused() {
        for count in [0, u8::try_from(MAX_LEGACY_STALE_LISTS + 1).expect("fits")] {
            let mut bytes = with_legacy(1).encode();
            bytes[COUNT_AT] = count;
            malformed(&bytes);
        }
    }

    #[test]
    fn a_format_two_record_cut_short_or_followed_by_a_byte_is_refused() {
        let bytes = with_legacy(2).encode();
        let mut short = bytes.clone();
        short.pop();
        let mut long = bytes;
        long.push(0);
        malformed(&short);
        malformed(&long);
    }

    #[test]
    fn a_legacy_list_length_above_the_cap_or_zero_is_refused() {
        let bytes = with_legacy(1).encode();
        let length_at = bytes.len() - 20 - LENGTH_LEN;
        for length in [0, u32::try_from(MAX_SIGNED_RECORD_BYTES + 1).expect("fits")] {
            let mut damaged = bytes.clone();
            damaged[length_at..length_at + LENGTH_LEN].copy_from_slice(&length.to_be_bytes());
            malformed(&damaged);
        }
    }

    #[test]
    fn a_zero_length_legacy_list_followed_by_a_valid_one_is_refused() {
        // Two lists: the first of 20 bytes is cut to length zero and its bytes
        // removed, so the second still parses and nothing trails. Only the
        // rule "a legacy list is not empty" refuses it.
        let bytes = with_legacy(2).encode();
        let first_length_at = bytes.len() - (LENGTH_LEN + 21) - (LENGTH_LEN + 20);
        let mut damaged = bytes[..first_length_at].to_vec();
        damaged.extend_from_slice(&0_u32.to_be_bytes());
        damaged.extend_from_slice(&bytes[first_length_at + LENGTH_LEN + 20..]);
        malformed(&damaged);
    }

    #[test]
    fn a_record_holding_revoked_keys_holds_no_legacy_list() {
        let migrated = with_legacy(2)
            .with_revoked_keys(vec![revoked_entry(1)])
            .expect("one key");
        assert_eq!(migrated.legacy_stale_device_lists().len(), 0);
        assert_eq!(migrated.encode()[0], FORMAT_REVOKED_KEYS);
    }
}
