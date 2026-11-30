// SPDX-License-Identifier: AGPL-3.0-only
//! The custody ledger of one-time prekeys: per node, the batches this device
//! signed, their ids, whether an answer confirmed them, the keys held back and
//! the time of the last answer (ADR 0014 section 2.6.1; spec 4.9.9). Pure
//! rules: the store, the held set and the clock are the caller's.
//!
//! - **Answers.** An answer that reports `stored` keys shows which oldest
//!   confirmed ids left the pool: [`Ledger::answered`] returns them to be
//!   stamped retired. Only confirmed batches count.
//! - **Silence.** [`Ledger::silent_ids`] returns every id of a node with no
//!   answer for [`KEEP_SECONDS`], for the nodes of the asking network only.
//! - **Held set.** [`Ledger::pruned_to`] drops what the caller does not keep:
//!   at most [`MAX_LEDGER_IDS`] ids, each in one batch or list.
//! - **Bytes and list.** An unconfirmed refill batch keeps its signed bytes
//!   (a later send marks them `resent`); a node's list is offered once.
//! - **Strict reading.** A record the writer would not produce is an error.

use pigeon_crypto::prekeys::MAX_HELD_ONE_TIME_PREKEYS;
use pigeon_proto::directory::PrekeyBatch;

use super::{retired::KEEP_SECONDS, window::window_has_passed};

mod codec;
mod error;

pub use error::LedgerError;

/// The most ids a ledger holds: the cap of held private keys.
pub const MAX_LEDGER_IDS: usize = MAX_HELD_ONE_TIME_PREKEYS;

/// One batch a device signed for a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyBatch {
    /// The sequence the batch was signed at.
    pub sequence: u64,
    /// The ids of its keys that the device still holds, in the order of the
    /// batch.
    pub ids: Vec<u32>,
    /// Whether an answer of the node confirmed the batch.
    pub confirmed: bool,
    /// The signed batch of an unconfirmed refill, kept to be sent again.
    pub signed: Option<PrekeyBatch>,
    /// Whether the kept bytes were sent again after the signer's own send, so
    /// that a refusal of them proves nothing about the first request. Only with
    /// `signed`.
    pub resent: bool,
}

/// The keys of one node that stay held after an answer showed that nothing of
/// them was stored, to be offered once more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedKeys {
    /// The sequence of the batch whose answer listed the keys: the highest the
    /// device had signed then. Neither 0 nor the largest number.
    pub sequence: u64,
    /// The ids, in the order they are offered. Never empty.
    pub ids: Vec<u32>,
}

/// What the device keeps for one node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCustody {
    /// The peer id of the node, as the connection proved it (1 to 255 bytes).
    pub peer_id: Vec<u8>,
    /// The network of the step that last sent this node a batch (1 to 255
    /// bytes), or empty while no step did: the entries the creation, a
    /// publication or an exit wrote are unattributed until a step reaches the
    /// node.
    pub network: Vec<u8>,
    /// The Unix second of the last answer, or of the first batch kept when
    /// none came; 0 when the clock gave no time (the node is never silent).
    pub last_answer: u64,
    /// The keys held back to be offered again, if any.
    pub list: Option<ListedKeys>,
    /// Its batches by strictly increasing sequence; none only while the list
    /// holds keys.
    pub batches: Vec<CustodyBatch>,
}

/// The ledger: its nodes by strictly increasing peer id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    nodes: Vec<NodeCustody>,
}

/// What an answer of a node did to the ledger.
pub struct Answer<'a> {
    /// The peer id of the node that answered.
    pub peer_id: &'a [u8],
    /// The sequence of the batch the answer is for.
    pub sequence: u64,
    /// The keys now in the pool of the node.
    pub stored: u32,
    /// The ids of the batch the node did not add.
    pub rejected: &'a [u32],
    /// The Unix second of the answer.
    pub now: u64,
}

/// What a refused or `STALE` answer is for: the batch it answered and how it
/// was sent.
pub struct Refusal<'a> {
    /// The peer id of the node that answered.
    pub peer_id: &'a [u8],
    /// The sequence of the batch the answer is for.
    pub sequence: u64,
    /// The ids of the batch that were taken from the list in the call that
    /// signed it, or `None` when the answer is to bytes sent again.
    pub taken: Option<&'a [u32]>,
}

/// What a refusal did to the ledger.
pub struct Refused {
    /// The ids that are retired: they must never be offered again.
    pub retire: Vec<u32>,
    /// Whether the batch was the signer's first request, which proves that an
    /// honest node stored nothing of it.
    pub first_request: bool,
}

/// The list of a node as a new batch finds it.
pub struct Released {
    /// The ids to offer first, in their order.
    pub offer: Vec<u32>,
    /// The ids of a list that something was signed after: never offered.
    pub retire: Vec<u32>,
}

impl NodeCustody {
    /// Lists `ids` as of `sequence` and returns the ids that must be retired
    /// instead: the keys of the list that was already there when it is the
    /// later one, else `ids` themselves. Only a list of the highest sequence
    /// can still be offered, so the other keys go.
    fn listing(&mut self, sequence: u64, ids: Vec<u32>) -> Vec<u32> {
        match self.list.take() {
            Some(held) if held.sequence >= sequence => {
                self.list = Some(held);
                ids
            }
            displaced => {
                self.list = Some(ListedKeys { sequence, ids });
                displaced.map_or_else(Vec::new, |displaced| displaced.ids)
            }
        }
    }

    /// Every id of this node: its list first, then its batches.
    pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.list
            .iter()
            .flat_map(|list| list.ids.iter().copied())
            .chain(
                self.batches
                    .iter()
                    .flat_map(|batch| batch.ids.iter().copied()),
            )
    }
}

impl Ledger {
    /// The ledger of `nodes`, which must be in the canonical order: the record
    /// writer refuses a ledger whose rules are broken.
    #[must_use]
    pub const fn of(nodes: Vec<NodeCustody>) -> Self {
        Self { nodes }
    }

    /// The nodes, by increasing peer id.
    #[must_use]
    pub fn nodes(&self) -> &[NodeCustody] {
        &self.nodes
    }

    /// Whether the ledger holds no id.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Every id of the ledger, in the order of its nodes: the list of each node
    /// first, then its batches.
    #[must_use]
    pub fn all_ids(&self) -> Vec<u32> {
        self.nodes.iter().flat_map(NodeCustody::ids).collect()
    }

    /// The batch of `peer_id` whose signed bytes are kept, sent or not.
    #[must_use]
    pub fn unconfirmed(&self, peer_id: &[u8]) -> Option<&CustodyBatch> {
        self.nodes
            .iter()
            .find(|node| node.peer_id == peer_id)?
            .batches
            .iter()
            .find(|batch| batch.signed.is_some())
    }

    /// The keys held back for `peer_id`, if any.
    #[must_use]
    pub fn listed(&self, peer_id: &[u8]) -> Option<&ListedKeys> {
        self.nodes
            .iter()
            .find(|node| node.peer_id == peer_id)?
            .list
            .as_ref()
    }

    /// This ledger with only the ids of `keep`, and no empty batch, list or
    /// node.
    #[must_use]
    pub fn pruned_to(mut self, keep: &[u32]) -> Self {
        for node in &mut self.nodes {
            for batch in &mut node.batches {
                batch.ids.retain(|id| keep.contains(id));
            }
            node.batches.retain(|batch| !batch.ids.is_empty());
            if let Some(list) = &mut node.list {
                list.ids.retain(|id| keep.contains(id));
            }
            node.list.take_if(|list| list.ids.is_empty());
        }
        self.without_empty_nodes()
    }

    /// This ledger without the nodes that hold no batch and no list.
    #[must_use]
    pub fn without_empty_nodes(mut self) -> Self {
        self.nodes
            .retain(|node| !node.batches.is_empty() || node.list.is_some());
        self
    }

    /// This ledger without `ids`.
    #[must_use]
    pub fn without_ids(self, ids: &[u32]) -> Self {
        let keep: Vec<u32> = self
            .all_ids()
            .into_iter()
            .filter(|id| !ids.contains(id))
            .collect();
        self.pruned_to(&keep)
    }

    /// This ledger with `batch` added for `peer_id`, seen at `now`.
    ///
    /// # Errors
    /// [`LedgerError::EmptyBatch`] for a batch of no id;
    /// [`LedgerError::IdRepeated`] when it repeats an id the ledger holds (a
    /// list included); [`LedgerError::BatchNotLater`] when it does not come
    /// after the batches of the node; [`LedgerError::SecondUnsentBatch`] when
    /// the node already keeps a signed batch and `batch` is one too: no caller
    /// signs such a batch.
    pub fn with_batch(
        mut self,
        peer_id: &[u8],
        now: u64,
        batch: CustodyBatch,
    ) -> Result<Self, LedgerError> {
        if batch.ids.is_empty() {
            return Err(LedgerError::EmptyBatch);
        }
        let taken = |id: &u32| {
            self.nodes
                .iter()
                .any(|node| node.ids().any(|held| held == *id))
        };
        if batch.ids.iter().any(taken) {
            return Err(LedgerError::IdRepeated);
        }
        if let Some(node) = self.nodes.iter_mut().find(|node| node.peer_id == peer_id) {
            let later = node
                .batches
                .last()
                .is_none_or(|last| batch.sequence > last.sequence);
            if !later {
                return Err(LedgerError::BatchNotLater);
            }
            let second_unsent =
                batch.signed.is_some() && node.batches.iter().any(|kept| kept.signed.is_some());
            if second_unsent {
                return Err(LedgerError::SecondUnsentBatch);
            }
            node.batches.push(batch);
        } else {
            self.nodes.push(NodeCustody {
                peer_id: peer_id.to_vec(),
                network: Vec::new(),
                last_answer: now,
                list: None,
                batches: vec![batch],
            });
            self.nodes
                .sort_by(|left, right| left.peer_id.cmp(&right.peer_id));
        }
        Ok(self)
    }

    /// This ledger without the list of `peer_id`, for a batch signed when `own`
    /// was the highest sequence the device had signed: the list is offered only
    /// if its sequence is `own` (nothing was signed since), else it is retired.
    ///
    /// A node left with no batch and no list stays until the caller adds a
    /// batch or calls [`Self::without_empty_nodes`].
    #[must_use]
    pub fn released_list(mut self, peer_id: &[u8], own: u64) -> (Self, Released) {
        let list = self
            .nodes
            .iter_mut()
            .find(|node| node.peer_id == peer_id)
            .and_then(|node| node.list.take());
        let released = match list {
            Some(list) if list.sequence == own => Released {
                offer: list.ids,
                retire: Vec::new(),
            },
            Some(list) => Released {
                offer: Vec::new(),
                retire: list.ids,
            },
            None => Released {
                offer: Vec::new(),
                retire: Vec::new(),
            },
        };
        (self, released)
    }

    /// Whether the entry of `peer_id` exists and is not attributed to
    /// `network`.
    #[must_use]
    pub fn needs_network(&self, peer_id: &[u8], network: &[u8]) -> bool {
        self.nodes
            .iter()
            .any(|node| node.peer_id == peer_id && node.network != network)
    }

    /// This ledger with the entry of `peer_id`, if there is one, attributed to
    /// `network`: the step of that network sends the node a batch.
    #[must_use]
    pub fn attributed(mut self, peer_id: &[u8], network: &[u8]) -> Self {
        if let Some(node) = self.nodes.iter_mut().find(|node| node.peer_id == peer_id) {
            node.network = network.to_vec();
        }
        self
    }

    /// This ledger with the kept bytes of `peer_id` marked as sent again, and
    /// those bytes; `None` when the node keeps none (nothing is sent then).
    #[must_use]
    pub fn marked_resent(mut self, peer_id: &[u8]) -> (Self, Option<PrekeyBatch>) {
        let kept = self
            .nodes
            .iter_mut()
            .find(|node| node.peer_id == peer_id)
            .and_then(|node| node.batches.iter_mut().find(|batch| batch.signed.is_some()));
        let signed = kept.map(|batch| {
            batch.resent = true;
            batch.signed.clone()
        });
        (self, signed.flatten())
    }

    /// This ledger after the node refused or answered `STALE` to a kept batch.
    /// The batch leaves the ledger. Of a first request, the keys the call did
    /// not take from the list go on the list (an honest node stored nothing of
    /// them) and the keys it took are retired; of bytes sent again, or of a
    /// batch another handle sent, every key is retired, since the answer proves
    /// nothing about an earlier request. A batch the ledger no longer keeps
    /// changes nothing.
    #[must_use]
    pub fn refused(mut self, refusal: &Refusal<'_>) -> (Self, Refused) {
        let Some(node) = self
            .nodes
            .iter_mut()
            .find(|node| node.peer_id == refusal.peer_id)
        else {
            return (self, Refused::nothing());
        };
        let Some(position) = node
            .batches
            .iter()
            .position(|batch| batch.sequence == refusal.sequence && batch.signed.is_some())
        else {
            return (self, Refused::nothing());
        };
        let batch = node.batches.remove(position);
        let taken = refusal.taken.filter(|_| !batch.resent);
        let (held_back, mut retire): (Vec<u32>, Vec<u32>) = match taken {
            Some(taken) => batch.ids.iter().partition(|id| !taken.contains(id)),
            None => (Vec::new(), batch.ids),
        };
        if !held_back.is_empty() {
            retire.extend(node.listing(refusal.sequence, held_back));
        }
        let refused = Refused {
            retire,
            first_request: taken.is_some(),
        };
        (self.without_empty_nodes(), refused)
    }

    /// This ledger after the answer of a node: the batch of the answer is
    /// confirmed (its signed bytes dropped) and the ids it was not added are
    /// listed, as of its sequence. The ids that left the pool come back as the
    /// second value, removed from the ledger, together with every id that
    /// cannot be listed: the rejected ids of a batch the ledger no longer keeps
    /// and a list that something later displaces. The oldest `max(0, confirmed
    /// ids - stored)` of the node have left; an answer at time 0 shows no time
    /// to stamp them at, so none of those is reported.
    #[must_use]
    pub fn answered(mut self, answer: &Answer<'_>) -> (Self, Vec<u32>) {
        let Some(node) = self
            .nodes
            .iter_mut()
            .find(|node| node.peer_id == answer.peer_id)
        else {
            return (self, answer.rejected.to_vec());
        };
        let mut retire = Vec::new();
        match node
            .batches
            .iter_mut()
            .find(|batch| batch.sequence == answer.sequence)
        {
            Some(batch) => {
                batch.confirmed = true;
                batch.signed = None;
                batch.resent = false;
                let (rejected, kept): (Vec<u32>, Vec<u32>) = batch
                    .ids
                    .iter()
                    .partition(|id| answer.rejected.contains(id));
                batch.ids = kept;
                if !rejected.is_empty() {
                    retire.extend(node.listing(answer.sequence, rejected));
                }
            }
            None => retire.extend_from_slice(answer.rejected),
        }
        if answer.now == 0 {
            return (self.without_ids(&[]), retire);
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
        retire.extend_from_slice(&gone);
        (self.without_ids(&gone), retire)
    }

    /// The ids of the nodes of `network` that gave no answer for
    /// [`KEEP_SECONDS`] at `now`: all of them are stamped, the listed ones too.
    /// A node with no time (0) is never silent, and a node of another network,
    /// or of none, is never in the answer.
    #[must_use]
    pub fn silent_ids(&self, now: u64, network: &[u8]) -> Vec<u32> {
        self.nodes
            .iter()
            .filter(|node| {
                !network.is_empty()
                    && node.network == network
                    && node.last_answer != 0
                    && window_has_passed(node.last_answer, now, KEEP_SECONDS)
            })
            .flat_map(NodeCustody::ids)
            .collect()
    }

    /// The bytes of this ledger in the layout of the module `codec`.
    ///
    /// # Errors
    /// [`LedgerError`] for a ledger that the reader would refuse: nothing is
    /// encoded that [`Ledger::decode`] would not read back.
    pub fn encode(&self) -> Result<Vec<u8>, LedgerError> {
        codec::encode(self)
    }

    /// Reads a stored record: the structure, the rules of the module
    /// documentation, then the canonical gate.
    ///
    /// # Errors
    /// [`LedgerError`] for any record the writer would not produce.
    pub fn decode(record: &[u8]) -> Result<Self, LedgerError> {
        codec::decode(record)
    }
}

impl Refused {
    /// A refusal of a batch the ledger does not keep: nothing to retire.
    const fn nothing() -> Self {
        Self {
            retire: Vec::new(),
            first_request: false,
        }
    }
}

/// The ids of a batch of `ids` that the node did not add (the last `rejected`
/// of them, since a node stores in order), if a report of `stored` keys in its
/// pool and `rejected` keys not added can be true of it: `rejected` at most the
/// batch, `stored` at least the keys kept and at most the cap of held keys.
/// `None` for a report that cannot be true.
#[must_use]
pub fn rejected_ids(stored: u32, rejected: u32, ids: &[u32]) -> Option<Vec<u32>> {
    let rejected = usize::try_from(rejected).ok()?;
    let stored = usize::try_from(stored).ok()?;
    let kept = ids.len().checked_sub(rejected)?;
    if stored < kept || stored > MAX_LEDGER_IDS {
        return None;
    }
    Some(ids[kept..].to_vec())
}

#[cfg(test)]
mod tests;
