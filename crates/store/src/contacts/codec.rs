// SPDX-License-Identifier: AGPL-3.0-only
//! The wire form of a contact record: the layout of the module documentation of
//! [`super`], written by `encode` and read back strictly by `decode`.

use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};

use super::{ContactRecord, MAX_SIGNED_RECORD_BYTES, MAX_STALE_DEVICE_LISTS, SignedRecord};
use crate::error::StoreError;

/// The format byte of a record with no stale device list (PS-446).
const FORMAT_PLAIN: u8 = 1;
/// The format byte of a record with stale device lists (PS-449).
const FORMAT_WITH_STALE: u8 = 2;
/// Width of the stale list count.
const COUNT_LEN: usize = 1;
/// Width of a stored version.
const VERSION_LEN: usize = 8;
/// Width of a stored length.
const LENGTH_LEN: usize = 4;
/// Bytes before the two records: format, both versions, the pin, both lengths.
const HEADER_LEN: usize = 1 + 2 * VERSION_LEN + PQ_PUBLIC_KEY_LEN + 2 * LENGTH_LEN;

impl ContactRecord {
    pub(super) fn encode(&self) -> Vec<u8> {
        let (doc, list) = (&self.identity_doc, &self.device_list);
        let stale = &self.stale_device_lists;
        let mut out = Vec::with_capacity(
            HEADER_LEN
                + COUNT_LEN
                + doc.bytes.len()
                + list.bytes.len()
                + stale
                    .iter()
                    .map(|bytes| LENGTH_LEN + bytes.len())
                    .sum::<usize>(),
        );
        out.push(if stale.is_empty() {
            FORMAT_PLAIN
        } else {
            FORMAT_WITH_STALE
        });
        out.extend_from_slice(&doc.version.to_be_bytes());
        out.extend_from_slice(&list.version.to_be_bytes());
        out.extend_from_slice(self.identity_pq.as_bytes());
        // Both lengths are at most `MAX_SIGNED_RECORD_BYTES` (checked by
        // `SignedRecord::new`), which fits a `u32`.
        out.extend_from_slice(&u32_length(&doc.bytes).to_be_bytes());
        out.extend_from_slice(&u32_length(&list.bytes).to_be_bytes());
        if !stale.is_empty() {
            // At most `MAX_STALE_DEVICE_LISTS` (checked by
            // `with_stale_device_lists`), which fits a byte.
            out.push(u8::try_from(stale.len()).unwrap_or(u8::MAX));
        }
        out.extend_from_slice(&doc.bytes);
        out.extend_from_slice(&list.bytes);
        for bytes in stale {
            out.extend_from_slice(&u32_length(bytes).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader(record);
        let format = reader.take_byte()?;
        if format != FORMAT_PLAIN && format != FORMAT_WITH_STALE {
            return Err(StoreError::ContactMalformed);
        }
        let doc_version = reader.take_u64()?;
        let list_version = reader.take_u64()?;
        let identity_pq = IdentityPqPublicKey::from_bytes(reader.take(PQ_PUBLIC_KEY_LEN)?)
            .map_err(|_| StoreError::ContactMalformed)?;
        let doc_len = reader.take_length()?;
        let list_len = reader.take_length()?;
        let stale_count = if format == FORMAT_WITH_STALE {
            reader.take_stale_count()?
        } else {
            0
        };
        let doc = SignedRecord::new(doc_version, reader.take(doc_len)?.to_vec())?;
        let list = SignedRecord::new(list_version, reader.take(list_len)?.to_vec())?;
        let mut stale = Vec::with_capacity(stale_count);
        for _ in 0..stale_count {
            let stale_len = reader.take_length()?;
            stale.push(reader.take(stale_len)?.to_vec());
        }
        reader.finish()?;
        Self::new(identity_pq, doc, list).with_stale_device_lists(stale)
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

    /// The number of stale lists of a format 2 record: at least one (a record
    /// with none is written as format 1) and at most the cap, checked before
    /// anything is read with it.
    fn take_stale_count(&mut self) -> Result<usize, StoreError> {
        let count = usize::from(self.take_byte()?);
        if (1..=MAX_STALE_DEVICE_LISTS).contains(&count) {
            Ok(count)
        } else {
            Err(StoreError::ContactMalformed)
        }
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

    fn stale_lists(count: usize) -> Vec<Vec<u8>> {
        (0..count).map(|index| vec![9; 20 + index]).collect()
    }

    fn with_stale(count: usize) -> ContactRecord {
        record(1, 2)
            .with_stale_device_lists(stale_lists(count))
            .expect("within the cap")
    }

    /// Where the stale count sits in a format 2 record.
    const COUNT_AT: usize = HEADER_LEN;

    #[test]
    fn a_record_with_no_stale_list_is_written_as_format_one() {
        assert_eq!(record(1, 2).encode()[0], FORMAT_PLAIN);
    }

    #[test]
    fn a_record_with_stale_lists_is_written_as_format_two_and_decodes_back() {
        let original = with_stale(3);
        let bytes = original.encode();
        assert_eq!(bytes[0], FORMAT_WITH_STALE);
        let decoded = ContactRecord::decode(&bytes).expect("decodes");
        assert!(decoded == original);
        assert_eq!(decoded.stale_device_lists(), stale_lists(3).as_slice());
    }

    #[test]
    fn a_format_one_record_written_before_stale_lists_existed_still_decodes() {
        // The bytes PS-446 wrote: format 1, no count byte.
        let bytes = record(3, 5).encode();
        let decoded = ContactRecord::decode(&bytes).expect("decodes");
        assert_eq!(decoded.stale_device_lists().len(), 0);
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn a_format_two_record_with_no_stale_list_is_refused() {
        // Cut the one list off and say so in the count: nothing trails, so only
        // the rule "format 2 has at least one list" refuses it.
        let mut bytes = with_stale(1).encode();
        bytes.truncate(bytes.len() - LENGTH_LEN - 20);
        bytes[COUNT_AT] = 0;
        assert_eq!(
            ContactRecord::decode(&bytes).err(),
            Some(StoreError::ContactMalformed)
        );
    }

    #[test]
    fn a_format_two_count_above_the_cap_is_refused_before_it_is_read() {
        let mut bytes = with_stale(1).encode();
        bytes[COUNT_AT] = u8::try_from(MAX_STALE_DEVICE_LISTS + 1).expect("fits");
        assert_eq!(
            ContactRecord::decode(&bytes).err(),
            Some(StoreError::ContactMalformed)
        );
    }

    #[test]
    fn a_format_two_record_cut_short_or_followed_by_a_byte_is_refused() {
        let bytes = with_stale(2).encode();
        let mut short = bytes.clone();
        short.pop();
        let mut long = bytes;
        long.push(0);
        for damaged in [short, long] {
            assert_eq!(
                ContactRecord::decode(&damaged).err(),
                Some(StoreError::ContactMalformed)
            );
        }
    }

    #[test]
    fn a_stale_list_length_above_the_cap_or_zero_is_refused() {
        let bytes = with_stale(1).encode();
        let stale_len_at = bytes.len() - 20 - LENGTH_LEN;
        for length in [0, u32::try_from(MAX_SIGNED_RECORD_BYTES + 1).expect("fits")] {
            let mut damaged = bytes.clone();
            damaged[stale_len_at..stale_len_at + LENGTH_LEN].copy_from_slice(&length.to_be_bytes());
            assert_eq!(
                ContactRecord::decode(&damaged).err(),
                Some(StoreError::ContactMalformed),
                "length {length}"
            );
        }
    }

    #[test]
    fn a_format_byte_other_than_one_or_two_is_refused() {
        let mut bytes = record(1, 1).encode();
        bytes[0] = 3;
        assert_eq!(
            ContactRecord::decode(&bytes).err(),
            Some(StoreError::ContactMalformed)
        );
    }

    #[test]
    fn more_stale_lists_than_the_cap_are_refused_when_building_the_record() {
        assert_eq!(
            record(1, 1)
                .with_stale_device_lists(stale_lists(MAX_STALE_DEVICE_LISTS + 1))
                .err(),
            Some(StoreError::ContactStaleListsFull)
        );
        assert!(
            record(1, 1)
                .with_stale_device_lists(stale_lists(MAX_STALE_DEVICE_LISTS))
                .is_ok()
        );
    }

    #[test]
    fn an_empty_or_oversized_stale_list_is_refused_when_building_the_record() {
        for list in [Vec::new(), vec![0; MAX_SIGNED_RECORD_BYTES + 1]] {
            assert_eq!(
                record(1, 1).with_stale_device_lists(vec![list]).err(),
                Some(StoreError::ContactMalformed)
            );
        }
    }
}
