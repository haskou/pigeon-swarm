// SPDX-License-Identifier: AGPL-3.0-only
//! The stored layout of the custody ledger, and its strict reader.
//!
//! `prekeys.custody.v1`: `u8 format (2) || u16 BE node count || nodes`. A node
//! is `u8 len || peer id || u8 len || network || u64 BE last answer || u8 list
//! count || [u64 BE list sequence || ids] || u16 BE batch count || batches`; a
//! batch is `u64 BE sequence || u8 id count || ids || u8 state || [u32 BE len
//! || signed batch]`, ids being `u32 BE`. State 0 is unconfirmed, 1 confirmed,
//! 2 kept and sent only by its signer, 3 kept and sent again; the signed batch
//! is in its canonical wire encoding.
//!
//! The reader refuses what the writer would not produce: another format, a node
//! or batch out of order or empty, an id outside `1..=MAX_PREKEY_ID` or
//! repeated, more than [`MAX_LEDGER_IDS`] ids, a state above 3, a signed batch
//! not canonical or of another sequence, a second signed batch in a node,
//! trailing bytes, and a record that does not re-encode to exactly its bytes.

use pigeon_crypto::prekeys::MAX_PREKEY_ID;
use pigeon_proto::directory::{PrekeyBatch, limits::MAX_NODE_PEER_ID_BYTES};

use super::{CustodyBatch, Ledger, LedgerError, ListedKeys, MAX_LEDGER_IDS, NodeCustody};
use crate::record::{LayoutError, RecordReader, RecordWriter, require_canonical};

/// The layout version byte.
const FORMAT: u8 = 2;
/// State: signed for a publication path, no answer yet, nothing kept.
const UNCONFIRMED: u8 = 0;
/// State: an answer confirmed the batch.
const CONFIRMED: u8 = 1;
/// State: the signed batch follows, and only its signer sent it.
const KEPT: u8 = 2;
/// State: the signed batch follows, and it was sent again.
const RESENT: u8 = 3;

/// The stored bytes of `ledger`, after its rules are checked.
pub(super) fn encode(ledger: &Ledger) -> Result<Vec<u8>, LedgerError> {
    check_rules(ledger)?;
    write(ledger)
}

/// The bytes of `ledger` with no check of its rules, for the tests that make
/// the records the reader must refuse.
#[cfg(test)]
pub(super) fn encode_unchecked(ledger: &Ledger) -> Result<Vec<u8>, LedgerError> {
    write(ledger)
}

fn write(ledger: &Ledger) -> Result<Vec<u8>, LedgerError> {
    let nodes = u16::try_from(ledger.nodes.len()).map_err(|_| LayoutError::WrongLength)?;
    let mut record = RecordWriter::new(FORMAT);
    record.put_u16(nodes);
    for node in &ledger.nodes {
        let batches = u16::try_from(node.batches.len()).map_err(|_| LayoutError::WrongLength)?;
        record.put_prefixed_u8(&node.peer_id)?;
        record.put_prefixed_u8(&node.network)?;
        record.put_u64(node.last_answer);
        write_list(&mut record, node.list.as_ref())?;
        record.put_u16(batches);
        for batch in &node.batches {
            write_batch(&mut record, batch)?;
        }
    }
    Ok(record.finish())
}

fn write_list(record: &mut RecordWriter, list: Option<&ListedKeys>) -> Result<(), LedgerError> {
    let Some(list) = list else {
        record.put_u8(0);
        return Ok(());
    };
    record.put_u8(u8::try_from(list.ids.len()).map_err(|_| LayoutError::WrongLength)?);
    record.put_u64(list.sequence);
    for id in &list.ids {
        record.put_u32(*id);
    }
    Ok(())
}

/// The state byte of `batch`, or [`LedgerError::NoState`] for a combination
/// that has none.
fn state_of(batch: &CustodyBatch) -> Result<u8, LedgerError> {
    match (batch.confirmed, batch.signed.is_some(), batch.resent) {
        (false, false, false) => Ok(UNCONFIRMED),
        (true, false, false) => Ok(CONFIRMED),
        (false, true, false) => Ok(KEPT),
        (false, true, true) => Ok(RESENT),
        _ => Err(LedgerError::NoState),
    }
}

fn write_batch(record: &mut RecordWriter, batch: &CustodyBatch) -> Result<(), LedgerError> {
    let ids = u8::try_from(batch.ids.len()).map_err(|_| LayoutError::WrongLength)?;
    record.put_u64(batch.sequence);
    record.put_u8(ids);
    for id in &batch.ids {
        record.put_u32(*id);
    }
    record.put_u8(state_of(batch)?);
    if let Some(signed) = &batch.signed {
        let bytes = signed
            .encode()
            .map_err(|_| LedgerError::SignedBatchEncoding)?;
        record.put_prefixed_u32(&bytes)?;
    }
    Ok(())
}

/// Reads a stored record: the structure, the rules of the module documentation,
/// then the canonical gate.
pub(super) fn decode(record: &[u8]) -> Result<Ledger, LedgerError> {
    let ledger = parse(record)?;
    check_rules(&ledger)?;
    require_canonical(record, &write(&ledger)?)?;
    Ok(ledger)
}

fn parse(record: &[u8]) -> Result<Ledger, LedgerError> {
    let mut reader = RecordReader::open(record, FORMAT)?;
    let node_count = usize::from(reader.u16()?);
    let mut nodes = Vec::new();
    for _ in 0..node_count {
        let peer_id = reader.prefixed_u8()?.to_vec();
        let network = reader.prefixed_u8()?.to_vec();
        let last_answer = reader.u64()?;
        let list = parse_list(&mut reader)?;
        let batch_count = usize::from(reader.u16()?);
        let mut batches = Vec::new();
        for _ in 0..batch_count {
            batches.push(parse_batch(&mut reader)?);
        }
        nodes.push(NodeCustody {
            peer_id,
            network,
            last_answer,
            list,
            batches,
        });
    }
    reader.finish()?;
    Ok(Ledger { nodes })
}

fn parse_list(reader: &mut RecordReader<'_>) -> Result<Option<ListedKeys>, LedgerError> {
    let count = usize::from(reader.u8()?);
    if count == 0 {
        return Ok(None);
    }
    let sequence = reader.u64()?;
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(reader.u32()?);
    }
    Ok(Some(ListedKeys { sequence, ids }))
}

fn parse_batch(reader: &mut RecordReader<'_>) -> Result<CustodyBatch, LedgerError> {
    let sequence = reader.u64()?;
    let id_count = usize::from(reader.u8()?);
    let mut ids = Vec::new();
    for _ in 0..id_count {
        ids.push(reader.u32()?);
    }
    let state = reader.u8()?;
    let signed = match state {
        UNCONFIRMED | CONFIRMED => None,
        KEPT | RESENT => Some(
            PrekeyBatch::decode(reader.prefixed_u32()?)
                .map_err(|_| LedgerError::SignedBatchEncoding)?,
        ),
        _ => return Err(LedgerError::NoState),
    };
    Ok(CustodyBatch {
        sequence,
        ids,
        confirmed: state == CONFIRMED,
        signed,
        resent: state == RESENT,
    })
}

/// The rules of the module documentation that the layout does not enforce.
fn check_rules(ledger: &Ledger) -> Result<(), LedgerError> {
    if ledger.nodes.is_empty() {
        return Err(LedgerError::NoNodes);
    }
    let mut seen: Vec<u32> = Vec::new();
    let mut previous_peer: Option<&[u8]> = None;
    for node in &ledger.nodes {
        if !(1..=MAX_NODE_PEER_ID_BYTES).contains(&node.peer_id.len()) {
            return Err(LedgerError::PeerIdLength);
        }
        if previous_peer.is_some_and(|previous| previous >= node.peer_id.as_slice()) {
            return Err(LedgerError::NodesNotIncreasing);
        }
        if node.batches.is_empty() && node.list.is_none() {
            return Err(LedgerError::EmptyNode);
        }
        previous_peer = Some(&node.peer_id);
        check_list(node.list.as_ref(), &mut seen)?;
        check_batches(node, &mut seen)?;
    }
    if seen.len() > MAX_LEDGER_IDS {
        return Err(LedgerError::TooManyIds);
    }
    Ok(())
}

fn check_list(list: Option<&ListedKeys>, seen: &mut Vec<u32>) -> Result<(), LedgerError> {
    let Some(list) = list else {
        return Ok(());
    };
    if list.ids.is_empty() || list.sequence == 0 || list.sequence == u64::MAX {
        return Err(LedgerError::ListInvalid);
    }
    take_ids(&list.ids, seen)
}

/// Adds `ids` to `seen`, refusing an id outside the range or one seen before.
fn take_ids(ids: &[u32], seen: &mut Vec<u32>) -> Result<(), LedgerError> {
    for id in ids {
        if !(1..=MAX_PREKEY_ID).contains(id) {
            return Err(LedgerError::IdOutOfRange);
        }
        if seen.contains(id) {
            return Err(LedgerError::IdRepeated);
        }
        seen.push(*id);
    }
    Ok(())
}

fn check_batches(node: &NodeCustody, seen: &mut Vec<u32>) -> Result<(), LedgerError> {
    let mut previous_sequence: Option<u64> = None;
    let mut signed_kept = 0;
    for batch in &node.batches {
        if previous_sequence.is_some_and(|previous| previous >= batch.sequence) {
            return Err(LedgerError::BatchNotLater);
        }
        let signed_matches = batch.signed.as_ref().is_none_or(|signed| {
            signed.sequence == batch.sequence && names_in_order(batch, signed)
        });
        if !signed_matches {
            return Err(LedgerError::SignedBatchMismatch);
        }
        if batch.ids.is_empty() {
            return Err(LedgerError::EmptyBatch);
        }
        state_of(batch)?;
        previous_sequence = Some(batch.sequence);
        signed_kept += usize::from(batch.signed.is_some());
        take_ids(&batch.ids, seen)?;
    }
    if signed_kept > 1 {
        return Err(LedgerError::SecondUnsentBatch);
    }
    Ok(())
}

/// Whether the ids of `batch` are some of the keys of `signed`, in its order.
fn names_in_order(batch: &CustodyBatch, signed: &PrekeyBatch) -> bool {
    let mut keys = signed.one_time_prekeys.iter().map(|key| key.id);
    batch.ids.iter().all(|id| keys.any(|key| key == *id))
}
