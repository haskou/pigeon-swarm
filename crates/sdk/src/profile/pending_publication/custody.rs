// SPDX-License-Identifier: AGPL-3.0-only
//! The custody ledger of the one-time prekeys: for each node, the batches this
//! device signed for it, their ids, whether an answer confirmed them, and the
//! time of the last answer (ADR 0014 section 2.6.1; spec 4.9.9, "Retired
//! one-time keys").
//!
//! A node hands out its oldest key first, so an answer that reports `stored`
//! keys shows that the oldest confirmed ids beyond `stored` have left its pool:
//! [`Ledger::answered`] returns them, and they join the retired keys stamped
//! with the time of that answer, never earlier than they left (`retired`). A
//! node that gave no answer for 30 days has all its ids stamped
//! ([`Ledger::silent_ids`]), but only the nodes of the network of the step that
//! asks, and only after that step sent a batch (a node of a network that was
//! not opened again, or a step that sent nothing, stamps nothing).
//!
//! # Rules
//!
//! - **A subset of the held set.** Every read prunes the ledger to the held keys
//!   that are not retired, so a spent or wiped key leaves it and the ledger holds
//!   at most [`MAX_HELD_ONE_TIME_PREKEYS`] ids, each in one batch of one node.
//! - **Only confirmed batches count** in the accounting, so a lost or in-flight
//!   batch can only make a stamp late, never early.
//! - **The signed bytes** of a refill batch are kept while it is unconfirmed,
//!   so the next refill at that node sends the same bytes first.
//! - **Strict reading.** A record that is not exactly what the writer produces
//!   is [`damaged`], never read as "no record"; the layout is in `codec`.

use crate::directory::PrekeyReceipt;
use pigeon_crypto::prekeys::MAX_HELD_ONE_TIME_PREKEYS;
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::{
    database::{Database, Transaction},
    error::{PrekeyError, StoreError},
};
use zeroize::Zeroizing;

use super::retired::KEEP_SECONDS;
use crate::profile::ProfileError;

mod codec;
mod entry;

/// The name of the record in the database.
pub(super) const LEDGER_RECORD_NAME: &str = "prekeys.custody.v1";

/// The error of a damaged ledger: local corruption, never "no record".
pub(super) const fn damaged() -> ProfileError {
    ProfileError::CustodyLedgerMalformed
}

/// Whether `error` is the error of a damaged ledger.
#[cfg(test)]
pub(super) const fn is_damaged(error: &ProfileError) -> bool {
    matches!(error, ProfileError::CustodyLedgerMalformed)
}

/// One batch a device signed for a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CustodyBatch {
    /// The sequence the batch was signed at.
    pub(super) sequence: u64,
    /// The ids of its keys that the device still holds, in the order of the batch.
    pub(super) ids: Vec<u32>,
    /// Whether an answer of the node confirmed the batch.
    pub(super) confirmed: bool,
    /// The signed batch of an unconfirmed refill, kept to be sent again.
    pub(super) signed: Option<PrekeyBatch>,
}

/// What the device keeps for one node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct NodeCustody {
    /// The peer id of the node, as the connection proved it (1 to 255 bytes).
    pub(super) peer_id: Vec<u8>,
    /// The network of the step that last sent this node a batch (1 to 255
    /// bytes), or empty while no step did: the entries the creation, a
    /// publication or an exit wrote are unattributed until a step reaches the
    /// node.
    pub(super) network: Vec<u8>,
    /// The Unix second of the last answer, or of the first batch kept when
    /// none came; 0 when the clock gave no time (the node is never silent).
    pub(super) last_answer: u64,
    /// Its batches by strictly increasing sequence.
    pub(super) batches: Vec<CustodyBatch>,
}

/// The ledger: its nodes by strictly increasing peer id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Ledger {
    nodes: Vec<NodeCustody>,
}

/// What an answer of a node did to the ledger.
pub(super) struct Answer<'a> {
    /// The peer id of the node that answered.
    pub(super) peer_id: &'a [u8],
    /// The sequence of the batch the answer is for.
    pub(super) sequence: u64,
    /// The keys now in the pool of the node.
    pub(super) stored: u32,
    /// The ids of the batch the node did not add.
    pub(super) rejected: &'a [u32],
    /// The Unix second of the answer.
    pub(super) now: u64,
}

impl Ledger {
    /// The ledger of `nodes`, which must be in the canonical order.
    #[cfg(test)]
    pub(super) const fn of(nodes: Vec<NodeCustody>) -> Self {
        Self { nodes }
    }

    /// The nodes, by increasing peer id.
    #[cfg(test)]
    pub(super) fn nodes(&self) -> &[NodeCustody] {
        &self.nodes
    }

    /// Whether the ledger holds no id.
    pub(super) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The unconfirmed batch of `peer_id` whose signed bytes are kept.
    pub(super) fn unconfirmed(&self, peer_id: &[u8]) -> Option<&CustodyBatch> {
        self.nodes
            .iter()
            .find(|node| node.peer_id == peer_id)?
            .batches
            .iter()
            .find(|batch| batch.signed.is_some())
    }

    /// This ledger with only the ids of `keep`, and no empty batch or node.
    pub(super) fn pruned_to(mut self, keep: &[u32]) -> Self {
        for node in &mut self.nodes {
            for batch in &mut node.batches {
                batch.ids.retain(|id| keep.contains(id));
            }
            node.batches.retain(|batch| !batch.ids.is_empty());
        }
        self.nodes.retain(|node| !node.batches.is_empty());
        self
    }

    /// This ledger without `ids`.
    pub(super) fn without_ids(self, ids: &[u32]) -> Self {
        let keep: Vec<u32> = self
            .nodes
            .iter()
            .flat_map(|node| node.batches.iter().flat_map(|batch| batch.ids.clone()))
            .filter(|id| !ids.contains(id))
            .collect();
        self.pruned_to(&keep)
    }

    /// This ledger with `batch` added for `peer_id`, seen at `now`.
    ///
    /// # Errors
    /// [`damaged`] when `batch` does not come after the batches of the node,
    /// repeats an id the ledger holds, holds none, or when the node already
    /// keeps an unconfirmed signed batch and `batch` is one too: no caller
    /// signs such a batch.
    pub(super) fn with_batch(
        mut self,
        peer_id: &[u8],
        now: u64,
        batch: CustodyBatch,
    ) -> Result<Self, ProfileError> {
        let taken = |id: &u32| {
            self.nodes
                .iter()
                .any(|node| node.batches.iter().any(|held| held.ids.contains(id)))
        };
        if batch.ids.is_empty() || batch.ids.iter().any(taken) {
            return Err(damaged());
        }
        if let Some(node) = self.nodes.iter_mut().find(|node| node.peer_id == peer_id) {
            let later = node
                .batches
                .last()
                .is_none_or(|last| batch.sequence > last.sequence);
            let second_unsent =
                batch.signed.is_some() && node.batches.iter().any(|kept| kept.signed.is_some());
            if !later || second_unsent {
                return Err(damaged());
            }
            node.batches.push(batch);
        } else {
            self.nodes.push(NodeCustody {
                peer_id: peer_id.to_vec(),
                network: Vec::new(),
                last_answer: now,
                batches: vec![batch],
            });
            self.nodes
                .sort_by(|left, right| left.peer_id.cmp(&right.peer_id));
        }
        Ok(self)
    }

    /// Whether the entry of `peer_id` exists and is not attributed to `network`.
    pub(super) fn needs_network(&self, peer_id: &[u8], network: &[u8]) -> bool {
        self.nodes
            .iter()
            .any(|node| node.peer_id == peer_id && node.network != network)
    }

    /// This ledger with the entry of `peer_id`, if there is one, attributed to
    /// `network`: the step of that network sends the node a batch.
    pub(super) fn attributed(mut self, peer_id: &[u8], network: &[u8]) -> Self {
        if let Some(node) = self.nodes.iter_mut().find(|node| node.peer_id == peer_id) {
            node.network = network.to_vec();
        }
        self
    }

    /// This ledger after the answer of a node: the batch of the answer is
    /// confirmed (its signed bytes dropped, the rejected ids removed), and the
    /// ids that left the pool come back as the second value, removed from the
    /// ledger. The oldest `max(0, confirmed ids - stored)` of the node have
    /// left; an answer at time 0 shows no time to stamp them at, so none is
    /// reported.
    pub(super) fn answered(mut self, answer: &Answer<'_>) -> (Self, Vec<u32>) {
        let Some(node) = self
            .nodes
            .iter_mut()
            .find(|node| node.peer_id == answer.peer_id)
        else {
            return (self, Vec::new());
        };
        if let Some(batch) = node
            .batches
            .iter_mut()
            .find(|batch| batch.sequence == answer.sequence)
        {
            batch.confirmed = true;
            batch.signed = None;
            batch.ids.retain(|id| !answer.rejected.contains(id));
        }
        if answer.now == 0 {
            return (self.without_ids(&[]), Vec::new());
        }
        node.last_answer = answer.now;
        let confirmed: Vec<u32> = node
            .batches
            .iter()
            .filter(|batch| batch.confirmed)
            .flat_map(|batch| batch.ids.iter().copied())
            .collect();
        let stored = usize::try_from(answer.stored).unwrap_or(usize::MAX);
        let gone: Vec<u32> = confirmed[..confirmed.len().saturating_sub(stored)].to_vec();
        (self.without_ids(&gone), gone)
    }

    /// The ids of the nodes of `network` that gave no answer for 30 days at
    /// `now`: all of them are stamped. A node with no time (0) is never silent,
    /// and a node of another network, or of none, is never in the answer.
    pub(super) fn silent_ids(&self, now: u64, network: &[u8]) -> Vec<u32> {
        self.nodes
            .iter()
            .filter(|node| {
                !network.is_empty()
                    && node.network == network
                    && node.last_answer != 0
                    && now
                        .checked_sub(node.last_answer)
                        .is_some_and(|silent| silent >= KEEP_SECONDS)
            })
            .flat_map(|node| {
                node.batches
                    .iter()
                    .flat_map(|batch| batch.ids.iter().copied())
            })
            .collect()
    }
}

/// The ledger as it stands in the profile, with the exact bytes it was read
/// from, so that a write is a compare-and-swap of those bytes.
pub(super) struct StoredLedger {
    /// The stored bytes, or `None` when the profile holds no record.
    expected: Option<Zeroizing<Vec<u8>>>,
    /// The ledger pruned to `keep`.
    pub(super) ledger: Ledger,
}

impl StoredLedger {
    /// Reads the ledger of `database`, pruned to the ids of `keep` (the held
    /// keys that are not retired).
    ///
    /// # Errors
    /// [`damaged`] for a record that is not exactly what the SDK writes;
    /// [`ProfileError::Store`].
    pub(super) fn read(database: &Database, keep: &[u32]) -> Result<Self, ProfileError> {
        let expected = database.get(LEDGER_RECORD_NAME)?;
        let ledger = match &expected {
            Some(record) => codec::decode(record)?.pruned_to(keep),
            None => Ledger::default(),
        };
        Ok(Self { expected, ledger })
    }

    /// The bytes `new` is written as, or `None` for an empty ledger (no
    /// record). Encoded before the transaction.
    ///
    /// # Errors
    /// [`damaged`] for a ledger over the cap or one that cannot be encoded.
    pub(super) fn encoded(new: &Ledger) -> Result<Option<Vec<u8>>, ProfileError> {
        if new.is_empty() {
            Ok(None)
        } else {
            codec::encode(new).map(Some)
        }
    }

    /// Writes `new` (as [`Self::encoded`] gave it) inside `transaction`, only
    /// if the stored bytes are still those that were read; an empty ledger
    /// deletes the record.
    ///
    /// # Errors
    /// [`PrekeyError::PrivatePrekeysChanged`] when the stored bytes changed (the
    /// caller maps it to `ProfileError::PublicationChanged`); [`StoreError::Sqlite`].
    pub(super) fn write_in(
        &self,
        transaction: &Transaction<'_>,
        new: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let written = match (&self.expected, new) {
            (None, None) => transaction.get(LEDGER_RECORD_NAME)?.is_none(),
            (None, Some(new)) => transaction.put_if_absent(LEDGER_RECORD_NAME, new)?,
            (Some(old), Some(new)) => transaction.replace_if(LEDGER_RECORD_NAME, old, new)?,
            (Some(old), None) => {
                // The transaction holds the write lock, so the record read here
                // is the one the delete removes.
                transaction
                    .get(LEDGER_RECORD_NAME)?
                    .is_some_and(|stored| stored.as_slice() == old.as_slice())
                    && transaction.delete(LEDGER_RECORD_NAME)?
            }
        };
        if written {
            Ok(())
        } else {
            Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
        }
    }
}

/// The ids of a batch of `ids` that the node did not add (the last `rejected`
/// of them, since a node stores in order), if `receipt` can be true of it:
/// `rejected` at most the batch, `stored` at least the keys kept and at most
/// the cap of held keys. `None` for a report that cannot be true.
pub(super) fn rejected_ids(receipt: PrekeyReceipt, ids: &[u32]) -> Option<Vec<u32>> {
    let rejected = usize::try_from(receipt.rejected).ok()?;
    let stored = usize::try_from(receipt.stored).ok()?;
    let kept = ids.len().checked_sub(rejected)?;
    if stored < kept || stored > MAX_HELD_ONE_TIME_PREKEYS {
        return None;
    }
    Some(ids[kept..].to_vec())
}

/// The most ids a ledger holds: the cap of held private keys.
pub(super) const MAX_LEDGER_IDS: usize = MAX_HELD_ONE_TIME_PREKEYS;

#[cfg(test)]
mod tests;
