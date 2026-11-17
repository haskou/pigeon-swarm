// SPDX-License-Identifier: AGPL-3.0-only
//! The highest prekey batch sequence this device sent to each node (ADR 0014
//! section 2.6 rule 3, PS-450).
//!
//! A batch of one-time prekeys is bound to one node and to a sequence that must
//! be strictly above that node's floor. The device keeps the highest sequence
//! it sent to each node peer id, so the next batch takes a higher one even after
//! a restart; a profile is one device, so the node peer id is the only key.
//!
//! One record per node, `batch.sequence.v1.<node peer id, lower case hex>`.
//! Layout, big endian:
//!
//! ```text
//! format (1) = 1
//! highest sequence sent (8)
//! ```
//!
//! **The value only goes up.** [`record_sent`] writes a sequence only if it is
//! above the stored one; a lower or equal one is
//! [`BatchSequenceError::BatchSequenceNotHigher`], so two handles that both take
//! sequence 5 cannot both send it. The raise ([`raise_if`]) is a
//! compare-and-swap ([`Database::replace_if`]) against the value the caller
//! read, so a writer holding an older read cannot lower what a newer one
//! wrote: the loser gets [`BatchSequenceError::BatchSequenceChanged`] and reads again.
//!
//! **Strict reading.** [`highest_sent`] refuses anything the writer would not
//! have produced (format byte, exact length) and a node peer id of zero bytes
//! or above [`MAX_NODE_PEER_ID_BYTES`] is refused before a name is built.

use std::fmt::Write as _;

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

/// Longest node peer id the store keeps, in bytes: the same value as
/// `pigeon_proto::limits::MAX_NODE_PEER_ID_BYTES` and the 1 to 255 bytes
/// `pigeon-crypto` signs into a batch (this crate does not name `pigeon-proto`).
pub const MAX_NODE_PEER_ID_BYTES: usize = 255;

/// The name of the record of `node_peer_id`.
fn record_name(node_peer_id: &[u8]) -> Result<String, StoreError> {
    if node_peer_id.is_empty() || node_peer_id.len() > MAX_NODE_PEER_ID_BYTES {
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

fn encode(sequence: u64) -> [u8; RECORD_LEN] {
    let mut record = [0; RECORD_LEN];
    record[0] = FORMAT;
    record[1..].copy_from_slice(&sequence.to_be_bytes());
    record
}

fn decode(record: &[u8]) -> Result<u64, StoreError> {
    let (format, sequence) = record.split_first().ok_or(StoreError::BatchSequence(
        BatchSequenceError::BatchSequenceMalformed,
    ))?;
    if *format != FORMAT {
        return Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceMalformed,
        ));
    }
    let bytes = <[u8; SEQUENCE_LEN]>::try_from(sequence)
        .map_err(|_| StoreError::BatchSequence(BatchSequenceError::BatchSequenceMalformed))?;
    Ok(u64::from_be_bytes(bytes))
}

/// The highest batch sequence sent to `node_peer_id`, or `None` when none was
/// recorded.
///
/// # Errors
///
/// [`BatchSequenceError::NodePeerIdInvalid`], [`BatchSequenceError::BatchSequenceMalformed`]
/// for a record that is not exactly what this module writes (nothing is
/// rewritten over it), [`StoreError::Sqlite`].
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
/// [`StoreError::Sqlite`].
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
        let mut long = encode(1).to_vec();
        long.push(0);
        for record in [
            other_format.to_vec(),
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

    #[test]
    fn a_peer_id_of_no_bytes_or_above_the_cap_has_no_name() {
        assert_eq!(
            record_name(&[]),
            Err(StoreError::BatchSequence(
                BatchSequenceError::NodePeerIdInvalid
            ))
        );
        assert!(record_name(&[1; MAX_NODE_PEER_ID_BYTES]).is_ok());
        assert_eq!(
            record_name(&[1; MAX_NODE_PEER_ID_BYTES + 1]),
            Err(StoreError::BatchSequence(
                BatchSequenceError::NodePeerIdInvalid
            ))
        );
    }
}
