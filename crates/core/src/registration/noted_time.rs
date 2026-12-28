// SPDX-License-Identifier: AGPL-3.0-only
//! The record of a time at which the device noted something of its own prekeys:
//! `u8 format (1) || u64 BE` Unix milliseconds, 9 bytes, public data. The note of
//! the late rule ([`late_wipe`](super::late_wipe)) and the mark of the clock rule
//! ([`clock_ahead`](super::clock_ahead)) are two such records.
//!
//! What a time later than now and a record that does not read count as is not
//! decided here: the two rules read them in opposite ways, and each step says how.

use crate::record::{RecordReader, RecordWriter};

/// The layout version byte.
const FORMAT: u8 = 1;

/// The length of the record: the format byte and the time.
const RECORD_BYTES: usize = 9;

/// What a profile holds of a noted time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotedTime {
    /// No record: nothing was noted.
    Absent,
    /// Noted at this time (Unix milliseconds).
    At(u64),
    /// A record that this module does not write.
    Unreadable,
}

impl NotedTime {
    /// Reads the stored record, `None` for a profile without one.
    #[must_use]
    pub fn read(record: Option<&[u8]>) -> Self {
        let Some(record) = record else {
            return Self::Absent;
        };
        RecordReader::open_exact(record, FORMAT, RECORD_BYTES)
            .and_then(|mut reader| reader.u64())
            .map_or(Self::Unreadable, Self::At)
    }

    /// The record of a time noted at `at` (Unix milliseconds).
    #[must_use]
    pub fn record_at(at: u64) -> Vec<u8> {
        let mut record = RecordWriter::new(FORMAT);
        record.put_u64(at);
        record.finish()
    }
}

#[cfg(test)]
mod tests;
