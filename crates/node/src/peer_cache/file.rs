// SPDX-License-Identifier: AGPL-3.0-only
//! The one canonical encoding of the cache file (networks design
//! section 4.3.1 item 1) and its refusals.
//!
//! Layout: `PGPC`, the version byte, the entry count (`u16`, big endian), then
//! the entries in strictly ascending order of the `PeerId` bytes. An entry is
//! the 38-byte `PeerId`, the address count (1 to 8), each address as its length
//! byte and canonical multiaddr bytes, `last_success_ms` (`u64`, big endian)
//! and `failed_dials`. The size is checked before any byte is decoded, and a
//! file that is not exactly this encoding of a valid list is refused whole.
//! The file has no signature: it is a dial hint, and every dial is pinned.

use std::collections::HashMap;

use libp2p::PeerId;
use pigeon_proto::invitation::{MAX_ENTRIES as MAX_ADDRESSES, MAX_ENTRY_BYTES};

use super::{
    PeerCacheCap,
    address::from_file_bytes,
    entry::{CacheEntry, group_of},
};
use crate::node_proof::peer_key::{PEER_ID_LEN, node_key_of};

/// The first bytes of the file.
const MAGIC: [u8; 4] = *b"PGPC";

/// The only version of the file.
const VERSION: u8 = 1;

/// Bytes of the header: the magic, the version and the entry count.
const HEADER_BYTES: usize = MAGIC.len() + 1 + 2;

/// Bytes of the largest entry: the `PeerId`, the address count, eight longest
/// addresses with their length bytes, `last_success_ms` and `failed_dials`.
const MAX_ENTRY_FILE_BYTES: usize = PEER_ID_LEN + 1 + MAX_ADDRESSES * (1 + MAX_ENTRY_BYTES) + 8 + 1;

/// Why a cache file is not loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PeerCacheFileError {
    /// The file is longer than [`max_file_bytes`] for the cap.
    #[error("the peer cache file is larger than its cap")]
    TooLarge,
    /// The bytes are not the canonical encoding of a valid list of entries.
    #[error("the peer cache file is not canonical")]
    NotCanonical,
}

/// The size of the largest file `cap` allows: the header and `cap` largest
/// entries. A longer file is refused before it is decoded.
#[must_use]
pub fn max_file_bytes(cap: PeerCacheCap) -> u64 {
    (HEADER_BYTES as u64) + u64::from(cap.entries()) * (MAX_ENTRY_FILE_BYTES as u64)
}

/// The bytes of `entries`, in the order given. The caller keeps them ascending
/// by `PeerId` and within the limits of the file; [`decode_entries`] refuses a
/// list that is not.
pub(crate) fn encode_entries(entries: &[CacheEntry]) -> Vec<u8> {
    let mut bytes = Vec::from(MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(
        &u16::try_from(entries.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    for entry in entries {
        bytes.extend_from_slice(&entry.peer_id.to_bytes());
        bytes.push(u8::try_from(entry.addresses.len()).unwrap_or(u8::MAX));
        for address in &entry.addresses {
            let raw = address.to_vec();
            bytes.push(u8::try_from(raw.len()).unwrap_or(u8::MAX));
            bytes.extend_from_slice(&raw);
        }
        bytes.extend_from_slice(&entry.last_success_ms.to_be_bytes());
        bytes.push(entry.failed_dials);
    }
    bytes
}

/// The entries of the file in `bytes`, in file order.
///
/// # Errors
/// [`PeerCacheFileError::TooLarge`] before anything is read, and
/// [`PeerCacheFileError::NotCanonical`] for a header, a count, an order, an
/// entry or a group that the encoding does not allow, a repeated `PeerId` or
/// address, a trailing byte or a truncation.
pub(super) fn decode_entries(
    bytes: &[u8],
    cap: PeerCacheCap,
) -> Result<Vec<CacheEntry>, PeerCacheFileError> {
    if bytes.len() as u64 > max_file_bytes(cap) {
        return Err(PeerCacheFileError::TooLarge);
    }
    let mut reader = Reader(bytes);
    let count = read_header(&mut reader).ok_or(PeerCacheFileError::NotCanonical)?;
    let mut entries: Vec<CacheEntry> = Vec::new();
    for _ in 0..count {
        let entry = read_entry(&mut reader).ok_or(PeerCacheFileError::NotCanonical)?;
        let ascending = entries
            .last()
            .is_none_or(|last| last.peer_id.to_bytes() < entry.peer_id.to_bytes());
        if !ascending {
            return Err(PeerCacheFileError::NotCanonical);
        }
        entries.push(entry);
    }
    if !reader.0.is_empty() || over_group_cap(&entries, cap) {
        return Err(PeerCacheFileError::NotCanonical);
    }
    Ok(entries)
}

/// Whether one group holds more entries than the per-group cap.
fn over_group_cap(entries: &[CacheEntry], cap: PeerCacheCap) -> bool {
    let mut counts = HashMap::new();
    entries.iter().any(|entry| {
        let count = counts.entry(group_of(entry)).or_insert(0_u32);
        *count += 1;
        *count > cap.per_group()
    })
}

/// A cursor over the bytes of the file.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u64_be(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
}

/// The entry count of the header.
fn read_header(reader: &mut Reader<'_>) -> Option<u16> {
    if reader.take(MAGIC.len())? != MAGIC || reader.byte()? != VERSION {
        return None;
    }
    Some(u16::from_be_bytes(reader.take(2)?.try_into().ok()?))
}

fn read_entry(reader: &mut Reader<'_>) -> Option<CacheEntry> {
    let peer_id = PeerId::from_bytes(reader.take(PEER_ID_LEN)?).ok()?;
    node_key_of(&peer_id).ok()?;
    let count = usize::from(reader.byte()?);
    if count == 0 || count > MAX_ADDRESSES {
        return None;
    }
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        let length = usize::from(reader.byte()?);
        let address = from_file_bytes(reader.take(length)?, peer_id)?;
        if addresses.contains(&address) {
            return None;
        }
        addresses.push(address);
    }
    Some(CacheEntry {
        peer_id,
        addresses,
        last_success_ms: reader.u64_be()?,
        failed_dials: reader.byte()?,
    })
}

#[cfg(test)]
mod tests;
