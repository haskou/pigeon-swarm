// SPDX-License-Identifier: AGPL-3.0-only
//! The rows the backend stores and hands back: a row `(seq, tag, value)` under
//! a name, the head row and the scan of the open check (ADR 0028 section 2.1).
//! The backend interprets none of them: the tags and the sum are computed and
//! checked above it, by `pigeon-store`.

use zeroize::Zeroizing;

/// The width of a stored tag and of the sum of the head, in bytes.
pub const TAG_LEN: usize = 32;

/// One stored row: what the backend keeps under a name. The value stays in a
/// zeroizing buffer (records may be secrets); no `Debug`, `Display` or
/// serialization, so a row is never printed.
pub struct RawRow {
    /// The sequence number of the write that stored the row.
    pub seq: u64,
    /// The record tag over the name, the sequence number and the value.
    pub tag: [u8; TAG_LEN],
    /// The value.
    pub value: Zeroizing<Vec<u8>>,
}

/// The head row: the write counter and the keyed sum of the tags of every
/// row, both opaque to the backend.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RawHead {
    /// The sequence number of the last row write.
    pub writes: u64,
    /// The keyed sum over the tags of every row.
    pub sum: [u8; TAG_LEN],
}

impl RawHead {
    /// The head of the empty record set: no write, the sum of no tag.
    pub const EMPTY: Self = Self {
        writes: 0,
        sum: [0; TAG_LEN],
    };
}

/// The open check's view of the store, read from one snapshot: the head and
/// the name and tag of every row in byte order of the name, never a value.
pub struct SetScan {
    /// The head row.
    pub head: RawHead,
    /// `(name, tag)` of every row, in the order the store keeps them.
    pub rows: Vec<(Vec<u8>, [u8; TAG_LEN])>,
}
