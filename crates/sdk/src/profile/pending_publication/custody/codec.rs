// SPDX-License-Identifier: AGPL-3.0-only
//! The stored layout of the custody ledger, and its strict reader.
//!
//! `prekeys.custody.v1` is `u8 format (2) || u16 BE node count || nodes`, a node
//! is `u8 len(peer id) || peer id || u8 len(network) || network || u64 BE last
//! answer || u8 list count || [u64 BE list sequence || list count x u32 BE id]
//! || u16 BE batch count || batches` (a network of no bytes is a node no step
//! reached yet; the list sequence is there only when the count is above 0), a
//! batch is `u64 BE sequence || u8 id count || id count x u32 BE id || u8 state
//! || [u32 BE len || signed batch]`. The state is 0 (unconfirmed, nothing kept),
//! 1 (confirmed), 2 (kept, sent only by its signer) or 3 (kept, sent again); the
//! canonical wire encoding of the signed batch follows in 2 and 3.
//!
//! The reader refuses what the writer would not produce: another format (a
//! record of format 1 is damaged, there is no reader and no migration), no node,
//! a peer id of no bytes or above 255, nodes not in strictly increasing order, a
//! node with no batch and no list, sequences not strictly increasing, a batch of
//! no id, a list sequence of 0 or of the largest number, an id outside
//! `1..=MAX_PREKEY_ID` or repeated anywhere (lists and batches), more than
//! [`MAX_LEDGER_IDS`] ids, a state above 3, a signed batch that is not canonical
//! or is of another sequence, a second signed batch in a node, trailing bytes,
//! and any record that does not re-encode to exactly its bytes.

use pigeon_crypto::prekeys::MAX_PREKEY_ID;
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::batch_sequence::MAX_NODE_PEER_ID_BYTES;

use super::{CustodyBatch, Ledger, ListedKeys, MAX_LEDGER_IDS, NodeCustody, damaged};
use crate::profile::ProfileError;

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
        encode_list(&mut record, node.list.as_ref())?;
        record.extend_from_slice(&batches.to_be_bytes());
        for batch in &node.batches {
            encode_batch(&mut record, batch)?;
        }
    }
    Ok(record)
}

fn encode_list(record: &mut Vec<u8>, list: Option<&ListedKeys>) -> Result<(), ProfileError> {
    let Some(list) = list else {
        record.push(0);
        return Ok(());
    };
    record.push(u8::try_from(list.ids.len()).map_err(|_| damaged())?);
    record.extend_from_slice(&list.sequence.to_be_bytes());
    for id in &list.ids {
        record.extend_from_slice(&id.to_be_bytes());
    }
    Ok(())
}

/// The state byte of `batch`, or [`damaged`] for a combination that has none.
fn state_of(batch: &CustodyBatch) -> Result<u8, ProfileError> {
    match (batch.confirmed, batch.signed.is_some(), batch.resent) {
        (false, false, false) => Ok(UNCONFIRMED),
        (true, false, false) => Ok(CONFIRMED),
        (false, true, false) => Ok(KEPT),
        (false, true, true) => Ok(RESENT),
        _ => Err(damaged()),
    }
}

fn encode_batch(record: &mut Vec<u8>, batch: &CustodyBatch) -> Result<(), ProfileError> {
    let ids = u8::try_from(batch.ids.len()).map_err(|_| damaged())?;
    record.extend_from_slice(&batch.sequence.to_be_bytes());
    record.push(ids);
    for id in &batch.ids {
        record.extend_from_slice(&id.to_be_bytes());
    }
    record.push(state_of(batch)?);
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
        let list = parse_list(&mut reader)?;
        let batch_count = usize::from(u16::from_be_bytes(reader.array()?));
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
    if !reader.0.is_empty() {
        return Err(damaged());
    }
    Ok(Ledger { nodes })
}

fn parse_list(reader: &mut Reader<'_>) -> Result<Option<ListedKeys>, ProfileError> {
    let count = usize::from(reader.byte()?);
    if count == 0 {
        return Ok(None);
    }
    let sequence = u64::from_be_bytes(reader.array()?);
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(u32::from_be_bytes(reader.array()?));
    }
    Ok(Some(ListedKeys { sequence, ids }))
}

fn parse_batch(reader: &mut Reader<'_>) -> Result<CustodyBatch, ProfileError> {
    let sequence = u64::from_be_bytes(reader.array()?);
    let id_count = usize::from(reader.byte()?);
    let mut ids = Vec::new();
    for _ in 0..id_count {
        ids.push(u32::from_be_bytes(reader.array()?));
    }
    let state = reader.byte()?;
    let signed = match state {
        UNCONFIRMED | CONFIRMED => None,
        KEPT | RESENT => {
            let len =
                usize::try_from(u32::from_be_bytes(reader.array()?)).map_err(|_| damaged())?;
            Some(PrekeyBatch::decode(reader.take(len)?).map_err(|_| damaged())?)
        }
        _ => return Err(damaged()),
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
fn check_rules(ledger: &Ledger) -> Result<(), ProfileError> {
    if ledger.nodes.is_empty() {
        return Err(damaged());
    }
    let mut seen: Vec<u32> = Vec::new();
    let mut previous_peer: Option<&[u8]> = None;
    for node in &ledger.nodes {
        let peer_ok = (1..=MAX_NODE_PEER_ID_BYTES).contains(&node.peer_id.len())
            && previous_peer.is_none_or(|previous| previous < node.peer_id.as_slice());
        if !peer_ok || (node.batches.is_empty() && node.list.is_none()) {
            return Err(damaged());
        }
        previous_peer = Some(&node.peer_id);
        check_list(node.list.as_ref(), &mut seen)?;
        check_batches(node, &mut seen)?;
    }
    if seen.len() > MAX_LEDGER_IDS {
        return Err(damaged());
    }
    Ok(())
}

fn check_list(list: Option<&ListedKeys>, seen: &mut Vec<u32>) -> Result<(), ProfileError> {
    let Some(list) = list else {
        return Ok(());
    };
    if list.ids.is_empty() || list.sequence == 0 || list.sequence == u64::MAX {
        return Err(damaged());
    }
    take_ids(&list.ids, seen)
}

/// Adds `ids` to `seen`, refusing an id outside the range or one seen before.
fn take_ids(ids: &[u32], seen: &mut Vec<u32>) -> Result<(), ProfileError> {
    for id in ids {
        if !(1..=MAX_PREKEY_ID).contains(id) || seen.contains(id) {
            return Err(damaged());
        }
        seen.push(*id);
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
        state_of(batch)?;
        previous_sequence = Some(batch.sequence);
        signed_kept += usize::from(batch.signed.is_some());
        take_ids(&batch.ids, seen)?;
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
