// SPDX-License-Identifier: AGPL-3.0-only
//! The stored layout of the custody ledger, and its strict reader.
//!
//! `prekeys.custody.v1` is `u8 format (1) || u16 BE node count || nodes`, a node
//! is `u8 len(peer id) || peer id || u8 len(network) || network || u64 BE last
//! answer || u16 BE batch count || batches` (a network of no bytes is a node no
//! step reached yet), a batch is `u64 BE sequence || u8 id count || id count x u32 BE id
//! || u8 flags || [u32 BE len || signed batch]`. The flags are 0 (unanswered
//! and nothing kept), 1 (confirmed) and 2 (unconfirmed, the canonical wire
//! encoding of the signed batch follows).
//!
//! The reader refuses what the writer would not produce: another format, no
//! node, a peer id of no bytes or above 255, nodes not in strictly increasing
//! order, no batch, sequences not strictly increasing, a batch of no id, an id
//! outside `1..=MAX_PREKEY_ID` or repeated anywhere, more than
//! [`MAX_LEDGER_IDS`] ids, a signed batch that is not canonical or is of another
//! sequence, a second signed batch in a
//! node, trailing bytes, and any record that does not re-encode to exactly its
//! bytes.

use pigeon_crypto::prekeys::MAX_PREKEY_ID;
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::batch_sequence::MAX_NODE_PEER_ID_BYTES;

use super::{CustodyBatch, Ledger, MAX_LEDGER_IDS, NodeCustody, damaged};
use crate::profile::ProfileError;

/// The layout version byte.
const FORMAT: u8 = 1;
/// Flag: an answer confirmed the batch.
const CONFIRMED: u8 = 1;
/// Flag: the signed batch follows.
const SIGNED_KEPT: u8 = 2;

/// The stored bytes of `ledger`.
///
/// # Errors
/// [`damaged`] for a ledger that the reader would refuse: nothing is encoded
/// that [`decode`] would not read back.
pub(super) fn encode(ledger: &Ledger) -> Result<Vec<u8>, ProfileError> {
    check_rules(ledger)?;
    write(ledger)
}

/// The bytes of `ledger` with no check of its rules, for the tests that make
/// the records the reader must refuse.
#[cfg(test)]
pub(super) fn encode_unchecked(ledger: &Ledger) -> Result<Vec<u8>, ProfileError> {
    write(ledger)
}

fn write(ledger: &Ledger) -> Result<Vec<u8>, ProfileError> {
    let nodes = u16::try_from(ledger.nodes.len()).map_err(|_| damaged())?;
    let mut record = vec![FORMAT];
    record.extend_from_slice(&nodes.to_be_bytes());
    for node in &ledger.nodes {
        let peer_len = u8::try_from(node.peer_id.len()).map_err(|_| damaged())?;
        let batches = u16::try_from(node.batches.len()).map_err(|_| damaged())?;
        record.push(peer_len);
        record.extend_from_slice(&node.peer_id);
        record.push(u8::try_from(node.network.len()).map_err(|_| damaged())?);
        record.extend_from_slice(&node.network);
        record.extend_from_slice(&node.last_answer.to_be_bytes());
        record.extend_from_slice(&batches.to_be_bytes());
        for batch in &node.batches {
            encode_batch(&mut record, batch)?;
        }
    }
    Ok(record)
}

fn encode_batch(record: &mut Vec<u8>, batch: &CustodyBatch) -> Result<(), ProfileError> {
    let ids = u8::try_from(batch.ids.len()).map_err(|_| damaged())?;
    record.extend_from_slice(&batch.sequence.to_be_bytes());
    record.push(ids);
    for id in &batch.ids {
        record.extend_from_slice(&id.to_be_bytes());
    }
    let mut flags = 0;
    if batch.confirmed {
        flags |= CONFIRMED;
    }
    if batch.signed.is_some() {
        flags |= SIGNED_KEPT;
    }
    record.push(flags);
    if let Some(signed) = &batch.signed {
        let bytes = signed.encode().map_err(|_| damaged())?;
        let len = u32::try_from(bytes.len()).map_err(|_| damaged())?;
        record.extend_from_slice(&len.to_be_bytes());
        record.extend_from_slice(&bytes);
    }
    Ok(())
}

/// Reads a stored record: the structure, the rules of the module documentation,
/// then the canonical gate.
///
/// # Errors
/// [`damaged`] for any record the writer would not produce.
pub(super) fn decode(record: &[u8]) -> Result<Ledger, ProfileError> {
    let ledger = parse(record)?;
    check_rules(&ledger)?;
    if write(&ledger)? == record {
        Ok(ledger)
    } else {
        Err(damaged())
    }
}

/// A cursor over the record that never reads past its end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], ProfileError> {
        let (head, rest) = self.0.split_at_checked(count).ok_or_else(damaged)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProfileError> {
        self.take(N)?.try_into().map_err(|_| damaged())
    }

    fn byte(&mut self) -> Result<u8, ProfileError> {
        Ok(self.array::<1>()?[0])
    }
}

fn parse(record: &[u8]) -> Result<Ledger, ProfileError> {
    let mut reader = Reader(record);
    if reader.byte()? != FORMAT {
        return Err(damaged());
    }
    let node_count = usize::from(u16::from_be_bytes(reader.array()?));
    let mut nodes = Vec::new();
    for _ in 0..node_count {
        let peer_len = usize::from(reader.byte()?);
        let peer_id = reader.take(peer_len)?.to_vec();
        let network_len = usize::from(reader.byte()?);
        let network = reader.take(network_len)?.to_vec();
        let last_answer = u64::from_be_bytes(reader.array()?);
        let batch_count = usize::from(u16::from_be_bytes(reader.array()?));
        let mut batches = Vec::new();
        for _ in 0..batch_count {
            batches.push(parse_batch(&mut reader)?);
        }
        nodes.push(NodeCustody {
            peer_id,
            network,
            last_answer,
            batches,
        });
    }
    if !reader.0.is_empty() {
        return Err(damaged());
    }
    Ok(Ledger { nodes })
}

fn parse_batch(reader: &mut Reader<'_>) -> Result<CustodyBatch, ProfileError> {
    let sequence = u64::from_be_bytes(reader.array()?);
    let id_count = usize::from(reader.byte()?);
    let mut ids = Vec::new();
    for _ in 0..id_count {
        ids.push(u32::from_be_bytes(reader.array()?));
    }
    let flags = reader.byte()?;
    // Neither flag, one of them, never both and never another bit.
    if !matches!(flags, 0 | CONFIRMED | SIGNED_KEPT) {
        return Err(damaged());
    }
    let signed = if flags & SIGNED_KEPT == 0 {
        None
    } else {
        let len = usize::try_from(u32::from_be_bytes(reader.array()?)).map_err(|_| damaged())?;
        Some(PrekeyBatch::decode(reader.take(len)?).map_err(|_| damaged())?)
    };
    Ok(CustodyBatch {
        sequence,
        ids,
        confirmed: flags & CONFIRMED != 0,
        signed,
    })
}

/// The rules of the module documentation that the layout does not enforce.
fn check_rules(ledger: &Ledger) -> Result<(), ProfileError> {
    if ledger.nodes.is_empty() {
        return Err(damaged());
    }
    let mut seen: Vec<u32> = Vec::new();
    let mut previous_peer: Option<&[u8]> = None;
    for node in &ledger.nodes {
        let peer_ok = (1..=MAX_NODE_PEER_ID_BYTES).contains(&node.peer_id.len())
            && previous_peer.is_none_or(|previous| previous < node.peer_id.as_slice());
        if !peer_ok || node.batches.is_empty() {
            return Err(damaged());
        }
        previous_peer = Some(&node.peer_id);
        check_batches(node, &mut seen)?;
    }
    if seen.len() > MAX_LEDGER_IDS {
        return Err(damaged());
    }
    Ok(())
}

fn check_batches(node: &NodeCustody, seen: &mut Vec<u32>) -> Result<(), ProfileError> {
    let mut previous_sequence: Option<u64> = None;
    let mut signed_kept = 0;
    for batch in &node.batches {
        let increasing = previous_sequence.is_none_or(|previous| previous < batch.sequence);
        let signed_matches = batch.signed.as_ref().is_none_or(|signed| {
            signed.sequence == batch.sequence && names_in_order(batch, signed)
        });
        if !increasing || !signed_matches || batch.ids.is_empty() {
            return Err(damaged());
        }
        previous_sequence = Some(batch.sequence);
        signed_kept += usize::from(batch.signed.is_some());
        for id in &batch.ids {
            if !(1..=MAX_PREKEY_ID).contains(id) || seen.contains(id) {
                return Err(damaged());
            }
            seen.push(*id);
        }
    }
    if signed_kept > 1 {
        return Err(damaged());
    }
    Ok(())
}

/// Whether the ids of `batch` are some of the keys of `signed`, in its order.
fn names_in_order(batch: &CustodyBatch, signed: &PrekeyBatch) -> bool {
    let mut keys = signed.one_time_prekeys.iter().map(|key| key.id);
    batch.ids.iter().all(|id| keys.any(|key| key == *id))
}
