// SPDX-License-Identifier: AGPL-3.0-only
//! The pending text: a message that cannot be sealed yet, kept until its keys arrive (ADR 0021
//! section 2.6.2). It holds no text and no blob, only where the text is (the history row
//! `history_index` of the conversation) and what a later seal needs besides it.
//!
//! Format 1, exact, no trailing byte: the format byte, the message id (16), the sequence (`u64`
//! big-endian: the place of the text in the pending rows of its address, assigned only by
//! `keep_pending_in`), the enqueue time (`u64` big-endian, unix seconds: the time of the history
//! row, which the age limit counts from), the history index (`u64` big-endian) and, behind a
//! one-byte length (1 to 255), the network id the text was sent in. A value longer than
//! `MAX_PENDING_VALUE_BYTES` is refused before a field is read, and a name is accepted only when
//! it is the one recomputed from the address of its range and the value. The type names a
//! conversation row: it has no `Debug`, `Display`, `Clone` or serialization.

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_core::record::{RecordReader, RecordWriter, require_canonical};
use pigeon_proto::identity_records::MAX_NETWORK_ID_BYTES;

use crate::error::{OutboxError, StoreError};

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// The longest stored pending value: the fixed part (format byte, id, sequence, time, history
/// index and the length byte) and the longest network id. A value above it is refused before any
/// field is read.
pub(super) const MAX_PENDING_VALUE_BYTES: usize =
    1 + MESSAGE_ID_LEN + 8 + 8 + 8 + 1 + MAX_NETWORK_ID_BYTES;

/// A text kept until it can be sealed: its identity, the time it was written, the history row
/// that holds its text and the network it was sent in.
#[derive(PartialEq, Eq)]
pub struct PendingCopy {
    id: MessageId,
    sequence: u64,
    enqueued_at: u64,
    history_index: u64,
    network: Vec<u8>,
}

impl PendingCopy {
    /// The pending text `id`, written at `enqueued_at` (unix seconds) as history row
    /// `history_index`, sent in `network`.
    ///
    /// # Errors
    /// [`OutboxError::CopyInvalid`] for an empty network id or one above `MAX_NETWORK_ID_BYTES`.
    pub fn new(
        id: MessageId,
        enqueued_at: u64,
        history_index: u64,
        network: Vec<u8>,
    ) -> Result<Self, StoreError> {
        if !(1..=MAX_NETWORK_ID_BYTES).contains(&network.len()) {
            return Err(OutboxError::CopyInvalid.into());
        }
        Ok(Self {
            id,
            sequence: 0,
            enqueued_at,
            history_index,
            network,
        })
    }

    /// The identity of the text.
    #[must_use]
    pub const fn id(&self) -> &MessageId {
        &self.id
    }

    /// The place of the text among the pending texts of its address: the lowest goes first. Only
    /// `keep_pending_in` assigns it, so a text built by [`PendingCopy::new`] holds 0 until it is
    /// stored; the text a read returns holds its stored sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// When the text was written, in unix seconds: the time of its history row. The age limit
    /// counts from it, and the queued copy sealed from this text carries it.
    #[must_use]
    pub const fn enqueued_at(&self) -> u64 {
        self.enqueued_at
    }

    /// The index of the history row that holds the text.
    #[must_use]
    pub const fn history_index(&self) -> u64 {
        self.history_index
    }

    /// The id bytes of the network the text was sent in.
    #[must_use]
    pub fn network(&self) -> &[u8] {
        &self.network
    }

    /// The stored value of the text at `sequence`. A text built by [`PendingCopy::new`] always
    /// fits the layout, so this does not fail.
    pub(super) fn encode_at(&self, sequence: u64) -> Vec<u8> {
        let mut out = RecordWriter::new(FORMAT);
        out.put(self.id.as_bytes());
        out.put_u64(sequence);
        out.put_u64(self.enqueued_at);
        out.put_u64(self.history_index);
        // `new` bounds the network id to the one-byte length.
        out.put_u8(u8::try_from(self.network.len()).unwrap_or(u8::MAX));
        out.put(&self.network);
        out.finish()
    }

    /// The text a stored value holds, or `None` for a value that is not exactly the canonical
    /// encoding of one text.
    pub(super) fn decode(value: &[u8]) -> Option<Self> {
        if value.len() > MAX_PENDING_VALUE_BYTES {
            return None;
        }
        let mut reader = RecordReader::open(value, FORMAT).ok()?;
        let id = MessageId::from_bytes(reader.array::<MESSAGE_ID_LEN>().ok()?);
        let sequence = reader.u64().ok()?;
        let enqueued_at = reader.u64().ok()?;
        let history_index = reader.u64().ok()?;
        let network = reader.prefixed_u8().ok()?.to_vec();
        reader.finish().ok()?;
        let copy = Self {
            sequence,
            ..Self::new(id, enqueued_at, history_index, network).ok()?
        };
        require_canonical(value, &copy.encode_at(sequence)).ok()?;
        Some(copy)
    }
}

#[cfg(test)]
mod tests;
