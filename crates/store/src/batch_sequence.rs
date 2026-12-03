// SPDX-License-Identifier: AGPL-3.0-only
//! The highest prekey batch sequence this device sent to each node (ADR 0014 section 2.6.1 rule 3).
//!
//! A batch of one-time prekeys is bound to one node and to a sequence strictly above that node's
//! floor. The device keeps the highest sequence it sent to each node peer id, so the next batch
//! takes a higher one even after a restart.
//! One record per node, `batch.sequence.v1.<node peer id, hex>`: format 1 and the sequence (8
//! bytes, big endian). The value only goes up: [`record_sent`] writes a sequence only if it is
//! above the stored one ([`BatchSequenceError::BatchSequenceNotHigher`]), by a compare-and-swap
//! against the value the caller read ([`raise_if`], [`BatchSequenceError::BatchSequenceChanged`]),
//! so a writer with an older read cannot lower what a newer one wrote. [`highest_sent`] refuses
//! anything the writer would not have produced: no read or raise rewrites it; only
//! [`replace_malformed`] does. A node peer id of zero bytes or above
//! [`MAX_NODE_PEER_ID_BYTES`](pigeon_proto::challenge::MAX_NODE_PEER_ID_BYTES)
//! is refused before a name is built. Notes: ADR 0014 section 2.6.2,
//! `batch_sequence.rs`.

use std::fmt::Write as _;

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_proto::challenge::node_peer_id_length_prefix;
use zeroize::Zeroizing;

use crate::database::Database;
use crate::error::{BatchSequenceError, StoreError};

/// The format byte of the record this module writes.
const FORMAT: u8 = 1;
/// The prefix of a record name; the node peer id in hex follows.
const NAME_PREFIX: &str = "batch.sequence.v1.";
/// Width of a stored sequence.
const SEQUENCE_LEN: usize = 8;
/// Width of a record: the format byte and the sequence.
const RECORD_LEN: usize = 1 + SEQUENCE_LEN;

/// The name of the record of `node_peer_id`.
fn record_name(node_peer_id: &[u8]) -> Result<String, StoreError> {
    if node_peer_id_length_prefix(node_peer_id).is_none() {
        return Err(StoreError::BatchSequence(
            BatchSequenceError::NodePeerIdInvalid,
        ));
    }
    let mut name = String::with_capacity(NAME_PREFIX.len() + 2 * node_peer_id.len());
    name.push_str(NAME_PREFIX);
    for byte in node_peer_id {
        // Writing to a `String` cannot fail.
        let _ = write!(name, "{byte:02x}");
    }
    Ok(name)
}

fn encode(sequence: u64) -> Vec<u8> {
    let mut record = RecordWriter::new(FORMAT);
    record.put_u64(sequence);
    record.finish()
}

fn decode(record: &[u8]) -> Result<u64, StoreError> {
    let mut reader = RecordReader::open_exact(record, FORMAT, RECORD_LEN).map_err(layout)?;
    let sequence = reader.u64().map_err(layout)?;
    reader.finish().map_err(layout)?;
    Ok(sequence)
}

const fn malformed() -> StoreError {
    StoreError::BatchSequence(BatchSequenceError::BatchSequenceMalformed)
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The highest batch sequence sent to `node_peer_id`, or `None` when none was
/// recorded.
///
/// # Errors
///
/// [`BatchSequenceError::NodePeerIdInvalid`], [`BatchSequenceError::BatchSequenceMalformed`]
/// for a record that is not exactly what this module writes (no read or raise
/// rewrites it; only [`replace_malformed`] does), [`StoreError::BackendFault`].
pub fn highest_sent(database: &Database, node_peer_id: &[u8]) -> Result<Option<u64>, StoreError> {
    database
        .get(&record_name(node_peer_id)?)?
        .map(|record| decode(&record))
        .transpose()
}

/// Records that a batch with `sequence` is being sent to `node_peer_id`, if
/// `sequence` is above the highest recorded one (any value when none is).
/// Record it before the batch leaves, so a crash cannot reuse it.
///
/// Reads the stored value and hands it to [`raise_if`].
///
/// # Errors
///
/// The errors of [`highest_sent`] and of [`raise_if`].
pub fn record_sent(
    database: &Database,
    node_peer_id: &[u8],
    sequence: u64,
) -> Result<(), StoreError> {
    let observed = highest_sent(database, node_peer_id)?;
    raise_if(database, node_peer_id, observed, sequence)
}

/// Writes `sequence` as the highest sent to `node_peer_id`, if the stored value
/// is still `expected` (`None`: still none), in one statement.
///
/// # Errors
///
/// [`BatchSequenceError::NodePeerIdInvalid`]; [`BatchSequenceError::BatchSequenceNotHigher`]
/// when `sequence` is at or below `expected` (nothing is written);
/// [`BatchSequenceError::BatchSequenceChanged`] when the stored value is no longer
/// `expected`, which includes a record that is not the canonical encoding of
/// it (read again and decide again; nothing was written);
/// [`StoreError::BackendFault`].
pub fn raise_if(
    database: &Database,
    node_peer_id: &[u8],
    expected: Option<u64>,
    sequence: u64,
) -> Result<(), StoreError> {
    let name = record_name(node_peer_id)?;
    let new = encode(sequence);
    let written = match expected {
        None => database.put_if_absent(&name, &new)?,
        Some(expected) => {
            if sequence <= expected {
                return Err(StoreError::BatchSequence(
                    BatchSequenceError::BatchSequenceNotHigher,
                ));
            }
            database.replace_if(&name, &encode(expected), &new)?
        }
    };
    swapped(written)
}

/// A record that was read and that this module never writes: the proof that
/// [`replace_malformed`] asks for. It keeps the name it was read under, so it
/// cannot be used for another node. Only [`malformed_record`] makes one.
pub struct MalformedRecord {
    name: String,
    bytes: Zeroizing<Vec<u8>>,
}

/// The record of `node_peer_id`, only when it is there and is not exactly what
/// this module writes; `None` for a valid record and for none. A record whose
/// tag fails is the store's error, never a malformed record.
///
/// # Errors
///
/// [`BatchSequenceError::NodePeerIdInvalid`], [`StoreError::BackendFault`].
pub fn malformed_record(
    database: &Database,
    node_peer_id: &[u8],
) -> Result<Option<MalformedRecord>, StoreError> {
    let name = record_name(node_peer_id)?;
    let Some(bytes) = database.get(&name)? else {
        return Ok(None);
    };
    Ok(decode(&bytes)
        .is_err()
        .then_some(MalformedRecord { name, bytes }))
}

/// Writes `sequence` over `malformed`, if the stored bytes are still exactly
/// those: they failed the strict read, so a valid record is never replaced.
/// The caller chooses a number above every one this device signed.
///
/// # Errors
///
/// [`BatchSequenceError::BatchSequenceChanged`] when the stored record is no
/// longer `malformed` (nothing was written), [`StoreError::BackendFault`].
pub fn replace_malformed(
    database: &Database,
    malformed: &MalformedRecord,
    sequence: u64,
) -> Result<(), StoreError> {
    swapped(database.replace_if(&malformed.name, &malformed.bytes, &encode(sequence))?)
}

/// The result of a compare-and-swap that `written` says happened or not.
const fn swapped(written: bool) -> Result<(), StoreError> {
    if written {
        Ok(())
    } else {
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceChanged,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_decodes_to_the_sequence_that_was_encoded() {
        for sequence in [0, 1, 0x0102_0304_0506_0708, u64::MAX] {
            assert_eq!(decode(&encode(sequence)), Ok(sequence));
        }
    }

    #[test]
    fn a_record_of_another_format_or_length_is_malformed() {
        let mut other_format = encode(1);
        other_format[0] = 2;
        let mut long = encode(1);
        long.push(0);
        for record in [
            other_format,
            long,
            encode(1)[..RECORD_LEN - 1].to_vec(),
            Vec::new(),
        ] {
            assert_eq!(
                decode(&record),
                Err(StoreError::BatchSequence(
                    BatchSequenceError::BatchSequenceMalformed
                ))
            );
        }
    }

    #[test]
    fn a_record_name_is_the_peer_id_in_lower_case_hex() {
        assert_eq!(
            record_name(&[0x00, 0xAB, 0x7F]).as_deref(),
            Ok("batch.sequence.v1.00ab7f")
        );
    }
}
