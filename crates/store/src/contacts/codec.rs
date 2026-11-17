// SPDX-License-Identifier: AGPL-3.0-only
//! The wire form of a contact record: the layout of the module documentation of
//! [`super`], written by `encode` and read back strictly by `decode`.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};

use super::reload_pairs::{MAX_ALLOWED_PAIRS, MAX_PINNED_PAIRS, ReloadGuard, ReloadPair};
use super::revoked::{KEY_LEN, RevokedKeys};
use super::{ContactRecord, MAX_REVOKED_KEYS, MAX_SIGNED_RECORD_BYTES, SignedRecord};
use crate::error::{ContactError, StoreError};

/// The format byte of a record with no revoked key and no legacy list
/// (PS-446).
const FORMAT_PLAIN: u8 = 1;
/// The format byte of a record with legacy stale device lists (PS-449): only
/// read, and written back as it was read.
const FORMAT_LEGACY_STALE: u8 = 2;
/// The format byte of a record with revoked keys (PS-464).
const FORMAT_REVOKED_KEYS: u8 = 3;
/// The format byte of a record with a reload guard: the revoked keys of format
/// 3 (possibly none), then the allowed and the pinned pairs (ADR 0011 section
/// 2.6, merge list, point 5).
const FORMAT_RELOAD_GUARD: u8 = 4;
/// The most legacy stale lists a format 2 record holds: the cap PS-449 wrote
/// with. Kept to read what that build wrote; nothing new is written.
const MAX_LEGACY_STALE_LISTS: usize = 8;
/// Width of the revoked key count and of the pinned pair count.
const KEY_COUNT_LEN: usize = 2;
/// Width of the allowed pair count (at most 127, so one byte).
const ALLOWED_COUNT_LEN: usize = 1;
/// Width of a stored pair: the device id and the key.
const PAIR_LEN: usize = 1 + KEY_LEN;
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
                + ALLOWED_COUNT_LEN
                + KEY_COUNT_LEN
                + doc.bytes.len()
                + list.bytes.len()
                + revoked.len() * PAIR_LEN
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
            FORMAT_REVOKED_KEYS | FORMAT_RELOAD_GUARD => {
                out.extend_from_slice(&u16_count(revoked.len()).to_be_bytes());
            }
            // At most `MAX_LEGACY_STALE_LISTS` (checked by `decode`).
            FORMAT_LEGACY_STALE => out.push(u8::try_from(legacy.len()).unwrap_or(u8::MAX)),
            _ => {}
        }
        out.extend_from_slice(&doc.bytes);
        out.extend_from_slice(&list.bytes);
        push_pairs(&mut out, revoked);
        if let Some(guard) = &self.reload_guard {
            // At most `MAX_ALLOWED_PAIRS` (127), checked by `ReloadGuard`.
            out.push(u8::try_from(guard.allowed().len()).unwrap_or(u8::MAX));
            push_pairs(&mut out, guard.allowed());
            out.extend_from_slice(&u16_count(guard.pinned().len()).to_be_bytes());
            push_pairs(&mut out, guard.pinned());
        }
        for bytes in legacy {
            out.extend_from_slice(&u32_length(bytes).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }

    /// The one format this record is written in: a reload guard makes it format
    /// 4, revoked keys win over legacy lists (a record holds only one of them),
    /// and a record with none of them is format 1.
    fn format(&self) -> u8 {
        if self.reload_guard.is_some() {
            FORMAT_RELOAD_GUARD
        } else if !self.revoked_keys.as_slice().is_empty() {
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
            FORMAT_PLAIN | FORMAT_LEGACY_STALE | FORMAT_REVOKED_KEYS | FORMAT_RELOAD_GUARD
        ) {
            return Err(StoreError::Contact(ContactError::ContactMalformed));
        }
        let doc_version = reader.take_u64()?;
        let list_version = reader.take_u64()?;
        let identity_pq = IdentityPqPublicKey::from_bytes(reader.take(PQ_PUBLIC_KEY_LEN)?)
            .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
        let doc_len = reader.take_length()?;
        let list_len = reader.take_length()?;
        // A format 3 record has at least one revoked key (a record with none is
        // format 1); a format 4 record may have none.
        let revoked_count = match format {
            FORMAT_REVOKED_KEYS => reader.take_revoked_count(1)?,
            FORMAT_RELOAD_GUARD => reader.take_revoked_count(0)?,
            _ => 0,
        };
        let legacy_count = if format == FORMAT_LEGACY_STALE {
            reader.take_legacy_count()?
        } else {
            0
        };
        let doc = SignedRecord::new(doc_version, reader.take(doc_len)?.to_vec())?;
        let list = SignedRecord::new(list_version, reader.take(list_len)?.to_vec())?;
        let revoked = reader.take_pairs(revoked_count)?;
        let guard = if format == FORMAT_RELOAD_GUARD {
            Some(reader.take_reload_guard()?)
        } else {
            None
        };
        let mut legacy = Vec::with_capacity(legacy_count);
        for _ in 0..legacy_count {
            let stale_len = reader.take_length()?;
            if stale_len == 0 {
                return Err(StoreError::Contact(ContactError::ContactMalformed));
            }
            legacy.push(reader.take(stale_len)?.to_vec());
        }
        reader.finish()?;
        let mut record = Self::new(identity_pq, doc, list);
        record.revoked_keys = RevokedKeys::from_ascending(revoked)?;
        if let Some(guard) = guard {
            guard.fits(&record.revoked_keys)?;
            record.reload_guard = Some(guard);
        }
        record.legacy_stale_device_lists = legacy;
        Ok(record)
    }
}

/// A length that is at most [`MAX_SIGNED_RECORD_BYTES`].
fn u32_length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

/// A count of pairs that is at most 1024 (checked by the set that holds them),
/// which fits a `u16`.
fn u16_count(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX)
}

/// Writes each pair as the device id and the serialized key.
fn push_pairs(out: &mut Vec<u8>, pairs: &[ReloadPair]) {
    for (device_id, key) in pairs {
        out.push(device_id.get());
        out.extend_from_slice(&key.serialize());
    }
}

/// Reads the fields of a record front to back; every shortfall is the same
/// error.
struct Reader<'record>(&'record [u8]);

impl<'record> Reader<'record> {
    fn take(&mut self, len: usize) -> Result<&'record [u8], StoreError> {
        let (taken, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(StoreError::Contact(ContactError::ContactMalformed))?;
        self.0 = rest;
        Ok(taken)
    }

    fn take_byte(&mut self) -> Result<u8, StoreError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(StoreError::Contact(ContactError::ContactMalformed))
    }

    fn take_u64(&mut self) -> Result<u64, StoreError> {
        let bytes = <[u8; VERSION_LEN]>::try_from(self.take(VERSION_LEN)?)
            .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
        Ok(u64::from_be_bytes(bytes))
    }

    /// A stored length, checked against the cap before anything is read with
    /// it.
    fn take_length(&mut self) -> Result<usize, StoreError> {
        let bytes = <[u8; LENGTH_LEN]>::try_from(self.take(LENGTH_LEN)?)
            .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
        let len = usize::try_from(u32::from_be_bytes(bytes))
            .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
        if len > MAX_SIGNED_RECORD_BYTES {
            return Err(StoreError::Contact(ContactError::ContactMalformed));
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
            Err(StoreError::Contact(ContactError::ContactMalformed))
        }
    }

    /// A two-byte count of at most `cap`, checked before anything is read with
    /// it.
    fn take_count(&mut self, cap: usize) -> Result<usize, StoreError> {
        let bytes = <[u8; KEY_COUNT_LEN]>::try_from(self.take(KEY_COUNT_LEN)?)
            .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
        let count = usize::from(u16::from_be_bytes(bytes));
        if count <= cap {
            Ok(count)
        } else {
            Err(StoreError::Contact(ContactError::ContactMalformed))
        }
    }

    /// The number of revoked keys: at least `least` (one in a format 3 record,
    /// which with none is written as format 1) and at most the cap.
    fn take_revoked_count(&mut self, least: usize) -> Result<usize, StoreError> {
        let count = self.take_count(MAX_REVOKED_KEYS)?;
        if count >= least {
            Ok(count)
        } else {
            Err(StoreError::Contact(ContactError::ContactMalformed))
        }
    }

    /// `count` pairs, each a valid device id and a canonical device key. The
    /// bytes of all of them are taken first, so a count the record cannot hold
    /// is refused before anything is allocated.
    fn take_pairs(&mut self, count: usize) -> Result<Vec<ReloadPair>, StoreError> {
        let width = count
            .checked_mul(PAIR_LEN)
            .ok_or(StoreError::Contact(ContactError::ContactMalformed))?;
        let (chunks, _) = self.take(width)?.as_chunks::<PAIR_LEN>();
        chunks
            .iter()
            .map(|chunk| {
                let (device_id, key) = chunk
                    .split_first()
                    .ok_or(StoreError::Contact(ContactError::ContactMalformed))?;
                Ok((
                    DeviceId::new(*device_id)
                        .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?,
                    DeviceAuthPublicKey::from_serialized(key)
                        .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?,
                ))
            })
            .collect()
    }

    /// The allowed pairs and the pinned pairs of a format 4 record, each count
    /// checked against its cap before the pairs are read.
    fn take_reload_guard(&mut self) -> Result<ReloadGuard, StoreError> {
        let allowed_count = usize::from(self.take_byte()?);
        if allowed_count > MAX_ALLOWED_PAIRS {
            return Err(StoreError::Contact(ContactError::ContactMalformed));
        }
        let allowed = self.take_pairs(allowed_count)?;
        let pinned_count = self.take_count(MAX_PINNED_PAIRS)?;
        let pinned = self.take_pairs(pinned_count)?;
        ReloadGuard::from_ascending(allowed, pinned)
    }

    /// Nothing may follow the last field.
    fn finish(self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(StoreError::Contact(ContactError::ContactMalformed))
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::device_auth::DeviceAuthKey;

    use super::super::revoked::RevokedKey;
    use super::*;

    fn pin(fill: u8) -> IdentityPqPublicKey {
        IdentityPqPublicKey::from_bytes(&[fill; PQ_PUBLIC_KEY_LEN]).expect("2592 bytes")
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
            Some(StoreError::Contact(ContactError::ContactMalformed))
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
    fn a_format_byte_other_than_one_to_four_is_refused() {
        for format in [0, 5] {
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
        let first = FIRST_ENTRY_AT..FIRST_ENTRY_AT + PAIR_LEN;
        let second = first.end..first.end + PAIR_LEN;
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

    // Format 4: the reload guard.

    /// A format 4 record with `revoked` revoked keys, `allowed` allowed pairs
    /// (ids 1 and up) and `pinned` pinned pairs (all under id 50).
    fn guarded(revoked: usize, allowed: usize, pinned: usize) -> ContactRecord {
        let last_allowed = u8::try_from(allowed).expect("at most 127");
        with_revoked_or_plain(revoked)
            .with_reload_guard(
                (1..=last_allowed).map(revoked_entry).collect(),
                (0..pinned).map(|_| revoked_entry(50)).collect(),
            )
            .expect("fits")
    }

    fn with_revoked_or_plain(count: usize) -> ContactRecord {
        if count == 0 {
            record(1, 2)
        } else {
            with_revoked(count)
        }
    }

    /// Where the allowed count sits in a format 4 record of `revoked` revoked
    /// keys.
    const fn allowed_count_at(revoked: usize) -> usize {
        FIRST_ENTRY_AT + revoked * PAIR_LEN
    }

    /// Where the pinned count sits in a format 4 record.
    const fn pinned_count_at(revoked: usize, allowed: usize) -> usize {
        allowed_count_at(revoked) + ALLOWED_COUNT_LEN + allowed * PAIR_LEN
    }

    /// `record` with the guard set directly, past the checks of the
    /// constructors, to prove that `decode` refuses what they would.
    fn forced(
        mut record: ContactRecord,
        allowed: Vec<ReloadPair>,
        pinned: Vec<ReloadPair>,
    ) -> ContactRecord {
        record.reload_guard = Some(ReloadGuard { allowed, pinned });
        record
    }

    /// Swaps the two stored pairs that start at `first` and `second`.
    fn swap_pairs(bytes: &mut [u8], first: usize, second: usize) {
        let copy = bytes[first..first + PAIR_LEN].to_vec();
        bytes.copy_within(second..second + PAIR_LEN, first);
        bytes[second..second + PAIR_LEN].copy_from_slice(&copy);
    }

    #[test]
    fn a_record_with_a_reload_guard_is_written_as_format_four_and_decodes_back_byte_for_byte() {
        let original = guarded(2, 3, 4);
        let bytes = original.encode();
        assert_eq!(bytes[0], FORMAT_RELOAD_GUARD);
        let decoded = ContactRecord::decode(&bytes).expect("decodes");
        assert!(decoded == original);
        assert_eq!(decoded.revoked_keys().len(), 2);
        let guard = decoded.reload_guard().expect("a guard");
        assert_eq!((guard.allowed().len(), guard.pinned().len()), (3, 4));
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn a_format_four_record_may_hold_no_revoked_key_and_no_pair() {
        for original in [guarded(0, 1, 1), guarded(0, 0, 0)] {
            let bytes = original.encode();
            assert_eq!(bytes[0], FORMAT_RELOAD_GUARD);
            assert!(ContactRecord::decode(&bytes).expect("decodes") == original);
        }
    }

    #[test]
    fn a_guard_with_two_pins_under_one_id_round_trips() {
        let original = guarded(0, 1, 2);
        let bytes = original.encode();
        let decoded = ContactRecord::decode(&bytes).expect("decodes");
        let pinned = decoded.reload_guard().expect("a guard").pinned();
        assert_eq!(pinned.len(), 2);
        assert_eq!(pinned[0].0, pinned[1].0);
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn a_format_four_record_of_the_most_pairs_decodes_back() {
        let original = guarded(
            MAX_REVOKED_KEYS - 1 - MAX_ALLOWED_PAIRS,
            MAX_ALLOWED_PAIRS,
            1,
        );
        assert_eq!(
            original.revoked_keys().len() + MAX_ALLOWED_PAIRS + 1,
            MAX_REVOKED_KEYS
        );
        assert!(ContactRecord::decode(&original.encode()).expect("decodes") == original);
    }

    #[test]
    fn a_format_four_count_above_its_cap_is_refused() {
        let bytes = guarded(2, 2, 2).encode();
        let mut revoked = bytes.clone();
        let too_many = u16::try_from(MAX_REVOKED_KEYS + 1).expect("fits");
        revoked[COUNT_AT..COUNT_AT + KEY_COUNT_LEN].copy_from_slice(&too_many.to_be_bytes());
        let mut allowed = bytes.clone();
        allowed[allowed_count_at(2)] = u8::try_from(MAX_ALLOWED_PAIRS + 1).expect("fits");
        let mut pinned = bytes;
        let too_many = u16::try_from(MAX_PINNED_PAIRS + 1).expect("fits");
        pinned[pinned_count_at(2, 2)..pinned_count_at(2, 2) + KEY_COUNT_LEN]
            .copy_from_slice(&too_many.to_be_bytes());
        malformed(&revoked);
        malformed(&allowed);
        malformed(&pinned);
    }

    #[test]
    fn a_format_four_count_the_record_cannot_hold_is_refused() {
        let bytes = guarded(2, 2, 2).encode();
        let mut allowed = bytes.clone();
        allowed[allowed_count_at(2)] = 3;
        let mut pinned = bytes;
        let count = u16::try_from(MAX_PINNED_PAIRS).expect("fits");
        pinned[pinned_count_at(2, 2)..pinned_count_at(2, 2) + KEY_COUNT_LEN]
            .copy_from_slice(&count.to_be_bytes());
        malformed(&allowed);
        malformed(&pinned);
    }

    #[test]
    fn a_format_four_record_cut_short_or_followed_by_a_byte_is_refused() {
        let bytes = guarded(2, 2, 2).encode();
        let mut short = bytes.clone();
        short.pop();
        let mut long = bytes;
        long.push(0);
        malformed(&short);
        malformed(&long);
    }

    #[test]
    fn allowed_pairs_out_of_order_or_under_one_id_are_refused() {
        let bytes = guarded(0, 2, 0).encode();
        let first = allowed_count_at(0) + ALLOWED_COUNT_LEN;
        let second = first + PAIR_LEN;
        let mut swapped = bytes.clone();
        swap_pairs(&mut swapped, first, second);
        let mut one_id = bytes;
        one_id[second] = one_id[first];
        malformed(&swapped);
        malformed(&one_id);
    }

    #[test]
    fn pinned_pairs_out_of_order_or_repeated_are_refused() {
        let bytes = guarded(0, 1, 2).encode();
        let first = pinned_count_at(0, 1) + KEY_COUNT_LEN;
        let second = first + PAIR_LEN;
        let mut swapped = bytes.clone();
        swap_pairs(&mut swapped, first, second);
        let mut repeated = bytes;
        repeated.copy_within(first..first + PAIR_LEN, second);
        malformed(&swapped);
        malformed(&repeated);
    }

    #[test]
    fn a_pair_of_the_guard_with_a_key_that_is_not_canonical_or_an_id_out_of_range_is_refused() {
        let bytes = guarded(0, 1, 1).encode();
        let allowed_pair = allowed_count_at(0) + ALLOWED_COUNT_LEN;
        let pinned_pair = pinned_count_at(0, 1) + KEY_COUNT_LEN;
        for pair_at in [allowed_pair, pinned_pair] {
            let mut key = bytes.clone();
            key[pair_at + 1] = 0x00;
            malformed(&key);
            for device_id in [0, 128] {
                let mut id = bytes.clone();
                id[pair_at] = device_id;
                malformed(&id);
            }
        }
    }

    #[test]
    fn a_key_in_two_of_the_three_sets_is_refused() {
        let (shared, other) = (revoked_entry(3), revoked_entry(4));
        let revoked_and_allowed = forced(
            record(1, 2)
                .with_revoked_keys(vec![shared])
                .expect("one key"),
            vec![shared],
            vec![other],
        );
        let revoked_and_pinned = forced(
            record(1, 2)
                .with_revoked_keys(vec![shared])
                .expect("one key"),
            vec![other],
            vec![shared],
        );
        let allowed_and_pinned = forced(record(1, 2), vec![shared], vec![shared]);
        for clashing in [revoked_and_allowed, revoked_and_pinned, allowed_and_pinned] {
            malformed(&clashing.encode());
        }
    }

    #[test]
    fn the_three_sets_together_over_the_entry_cap_are_refused() {
        let at_the_cap = forced(
            with_revoked(MAX_REVOKED_KEYS - 2),
            vec![revoked_entry(1)],
            vec![revoked_entry(2)],
        );
        let over = forced(
            with_revoked(MAX_REVOKED_KEYS - 1),
            vec![revoked_entry(1)],
            vec![revoked_entry(2)],
        );
        assert!(ContactRecord::decode(&at_the_cap.encode()).is_ok());
        malformed(&over.encode());
    }

    #[test]
    fn a_guard_that_does_not_fit_the_revoked_keys_is_refused_in_either_order() {
        let shared = revoked_entry(3);
        let clash = record(1, 2)
            .with_revoked_keys(vec![shared])
            .expect("one key")
            .with_reload_guard(vec![shared], Vec::new());
        let reversed = record(1, 2)
            .with_reload_guard(Vec::new(), vec![shared])
            .expect("a guard")
            .with_revoked_keys(vec![shared]);
        assert_eq!(
            clash.err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
        assert_eq!(
            reversed.err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
        let over =
            with_revoked(MAX_REVOKED_KEYS).with_reload_guard(Vec::new(), vec![revoked_entry(1)]);
        assert_eq!(
            over.err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
    }

    #[test]
    fn a_record_with_a_reload_guard_holds_no_legacy_list() {
        let migrated = with_legacy(2)
            .with_reload_guard(vec![revoked_entry(1)], Vec::new())
            .expect("a guard");
        assert_eq!(migrated.legacy_stale_device_lists().len(), 0);
        assert_eq!(migrated.encode()[0], FORMAT_RELOAD_GUARD);
    }
}
