// SPDX-License-Identifier: AGPL-3.0-only
//! The head record of a message request and its strict decoding (10 bytes). One value has one
//! encoding; anything else is [`MessageRequestError::RequestMalformed`], never read as "no
//! request".
//!
//! Head: format `0x01`, the unix seconds the request was first seen (u64, big endian) and the
//! tombstone flag (`1` when the write of the contact removed a tombstone). The list of the base
//! keys of an account is not part of the request: `seen_base_keys/list.rs`.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};

use crate::error::{MessageRequestError, StoreError};

/// The format byte of the head.
const FORMAT: u8 = 0x01;

/// The exact length of a head: the format, the first-seen time and the flag.
pub const HEAD_LEN: usize = 1 + 8 + 1;

const fn malformed() -> StoreError {
    StoreError::MessageRequest(MessageRequestError::RequestMalformed)
}

/// Every layout refusal is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The head of a request: when it was first seen and whether its contact write removed a
/// tombstone. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestHead {
    first_seen: u64,
    tombstone_removed: bool,
}

impl RequestHead {
    /// The head of a request first seen at `first_seen` (unix seconds).
    #[must_use]
    pub const fn new(first_seen: u64, tombstone_removed: bool) -> Self {
        Self {
            first_seen,
            tombstone_removed,
        }
    }

    /// The unix seconds the request was first seen at.
    #[must_use]
    pub const fn first_seen(&self) -> u64 {
        self.first_seen
    }

    /// Whether the write of the contact of this request removed the tombstone of a deleted
    /// account: an eviction then writes the tombstone back (ADR 0011 section 2.6.7).
    #[must_use]
    pub const fn tombstone_removed(&self) -> bool {
        self.tombstone_removed
    }

    /// The stored form: exactly [`HEAD_LEN`] bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = RecordWriter::new(FORMAT);
        out.put_u64(self.first_seen);
        out.put_u8(u8::from(self.tombstone_removed));
        out.finish()
    }

    /// Reads a head back.
    ///
    /// # Errors
    ///
    /// [`MessageRequestError::RequestMalformed`] for another length or format, or a flag that is
    /// neither 0 nor 1.
    pub fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open_exact(record, FORMAT, HEAD_LEN).map_err(layout)?;
        let first_seen = reader.u64().map_err(layout)?;
        let tombstone_removed = match reader.u8().map_err(layout)? {
            0 => false,
            1 => true,
            _ => return Err(malformed()),
        };
        reader.finish().map_err(layout)?;
        Ok(Self::new(first_seen, tombstone_removed))
    }
}
