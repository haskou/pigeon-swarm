// SPDX-License-Identifier: AGPL-3.0-only
//! The networks of the account that have not shown the newest revocation of an own device (ADR 0025
//! section 10): the one record `own.revocation_unreached.v1`, replaced whole by compare-and-swap.
//!
//! Big endian: format 1, the count (1..=[`MAX_UNREACHED`]) and per network one length byte and the
//! id, strictly ascending, with no byte after the last. With no network left there is no record.
//! Anything else is corruption: it is refused and nothing is written over it. The record holds
//! network ids and no list, because what is sent is always the list the profile keeps at that
//! moment. Every value is public data.
//!
//! [`add_in`] runs in the transaction that commits the observed revocation, so a crash cannot leave
//! a revocation without its networks. When a network leaves the record is decided by the caller,
//! which calls [`end_in`] in the transaction that decided it.

use std::collections::BTreeSet;

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_proto::identity_records::{MAX_NETWORKS, NetworkId};
use thiserror::Error;

use crate::{
    database::{Database, Transaction},
    error::StoreError,
};

/// The name of the record in the database.
const RECORD_NAME: &str = "own.revocation_unreached.v1";

/// The only format byte this module writes and reads.
const FORMAT: u8 = 1;

/// The most networks of the record: those an identity document lists, and the public network when
/// the document does not list it.
pub const MAX_UNREACHED: usize = MAX_NETWORKS + 1;

/// Why the record could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum UnreachedError {
    /// The stored record is not exactly what this module writes. Nothing is written over it.
    #[error("the stored networks without the newest revocation are malformed")]
    Malformed,
    /// The record changed between the read and the write. Nothing was written; read again.
    #[error("the networks without the newest revocation changed since they were read")]
    Changed,
    /// The database failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The networks of the stored record; none when there is no record.
///
/// # Errors
///
/// [`UnreachedError::Malformed`]; [`UnreachedError::Store`].
pub fn load(database: &Database) -> Result<BTreeSet<NetworkId>, UnreachedError> {
    decode_or_none(database.get(RECORD_NAME)?.as_deref().map(Vec::as_slice))
}

/// As [`load`], as `transaction` sees the record.
///
/// # Errors
///
/// As [`load`].
pub fn load_in(transaction: &Transaction<'_>) -> Result<BTreeSet<NetworkId>, UnreachedError> {
    decode_or_none(transaction.get(RECORD_NAME)?.as_deref().map(Vec::as_slice))
}

/// Adds the networks of `account` to the record inside `transaction`: a revocation was observed
/// that none of them has shown. The networks already in the record stay. Past [`MAX_UNREACHED`]
/// the networks of `account` have the room before the earlier ones.
///
/// # Errors
///
/// [`UnreachedError::Malformed`] for a stored record that is not canonical, which stays as it is;
/// [`UnreachedError::Changed`]; [`UnreachedError::Store`]. The caller that returns the error from
/// its closure rolls the transaction back.
pub fn add_in(
    transaction: &Transaction<'_>,
    account: &BTreeSet<NetworkId>,
) -> Result<(), UnreachedError> {
    let stored = transaction.get(RECORD_NAME)?;
    let held = stored.as_ref().map(|record| record.as_slice());
    let earlier = decode_or_none(held)?;
    let mut networks = BTreeSet::new();
    for network in account.iter().chain(&earlier) {
        if networks.len() < MAX_UNREACHED {
            networks.insert(network.clone());
        }
    }
    write(transaction, held, &networks)
}

/// Removes `network` from the record inside `transaction`, and the record with its last network.
/// Returns whether the record held it.
///
/// # Errors
///
/// As [`add_in`].
pub fn end_in(transaction: &Transaction<'_>, network: &NetworkId) -> Result<bool, UnreachedError> {
    let stored = transaction.get(RECORD_NAME)?;
    let held = stored.as_ref().map(|record| record.as_slice());
    let mut networks = decode_or_none(held)?;
    if !networks.remove(network) {
        return Ok(false);
    }
    write(transaction, held, &networks)?;
    Ok(true)
}

/// Deletes the record inside `transaction`, whatever it holds: this device was removed, so it sends
/// nothing any more.
///
/// # Errors
///
/// [`StoreError::BackendFault`], [`StoreError::ContainerAuthentication`],
/// [`StoreError::RecordAuthentication`].
pub fn clear_in(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    transaction.delete(RECORD_NAME).map(drop)
}

/// Stores `networks` over `held`, the record as it was read, by compare-and-swap; with no network
/// the record goes.
fn write(
    transaction: &Transaction<'_>,
    held: Option<&[u8]>,
    networks: &BTreeSet<NetworkId>,
) -> Result<(), UnreachedError> {
    if networks.is_empty() {
        transaction.delete(RECORD_NAME)?;
        return Ok(());
    }
    let encoded = encode(networks);
    let written = match held {
        None => transaction.put_if_absent(RECORD_NAME, &encoded)?,
        Some(held) => transaction.replace_if(RECORD_NAME, held, &encoded)?,
    };
    if written {
        Ok(())
    } else {
        Err(UnreachedError::Changed)
    }
}

fn encode(networks: &BTreeSet<NetworkId>) -> Vec<u8> {
    let mut out = RecordWriter::new(FORMAT);
    // At most `MAX_UNREACHED` networks and `MAX_NETWORK_ID_BYTES` bytes each: both fit one byte.
    out.put_u8(u8::try_from(networks.len()).unwrap_or(u8::MAX));
    for network in networks {
        out.put_u8(u8::try_from(network.as_bytes().len()).unwrap_or(u8::MAX));
        out.put(network.as_bytes());
    }
    out.finish()
}

fn decode_or_none(record: Option<&[u8]>) -> Result<BTreeSet<NetworkId>, UnreachedError> {
    record.map_or_else(|| Ok(BTreeSet::new()), decode)
}

fn decode(record: &[u8]) -> Result<BTreeSet<NetworkId>, UnreachedError> {
    let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
    let count = usize::from(reader.u8().map_err(layout)?);
    if count == 0 || count > MAX_UNREACHED {
        return Err(UnreachedError::Malformed);
    }
    let mut networks = BTreeSet::new();
    for _ in 0..count {
        let network = reader.prefixed_u8().map_err(layout)?;
        let network = NetworkId::new(network.to_vec()).map_err(|_| UnreachedError::Malformed)?;
        if networks.last().is_some_and(|last| *last >= network) {
            return Err(UnreachedError::Malformed);
        }
        networks.insert(network);
    }
    reader.finish().map_err(layout)?;
    Ok(networks)
}

const fn layout(_error: LayoutError) -> UnreachedError {
    UnreachedError::Malformed
}

#[cfg(test)]
mod tests;
