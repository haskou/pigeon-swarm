// SPDX-License-Identifier: AGPL-3.0-only
//! The live receivers of one owner thread, by id: at most one per network (rule A1 of ADR 0025
//! section 2.8.4) and at most `MAX_NETWORKS` in all (ADR 0028 section 2.9, "Values").

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

use pigeon_proto::identity_records::MAX_NETWORKS;

use super::error::HandleError;
use crate::{
    identifiers::NetworkId,
    messenger::Receiver,
    port::{DirectoryConnector, NodeConnector},
};

/// The owner threads started in this process: the first half of every [`ReceiverId`] and of every
/// `OfferId`, so an id of one handle never names a receiver or an offer of another.
static OWNERS_STARTED: AtomicU64 = AtomicU64::new(0);

/// Names one live receiver of a handle. It carries no secret and is never reused: a closed
/// receiver's id stays unknown for the life of the handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceiverId {
    owner: u64,
    number: u64,
}

/// Mints the ids of one owner thread: a counter that is checked and never wraps.
pub(super) struct ReceiverIds {
    owner: u64,
    next: u64,
}

impl ReceiverIds {
    /// The ids of a new owner thread.
    pub(super) fn of_a_new_owner() -> Self {
        Self {
            owner: OWNERS_STARTED.fetch_add(1, Ordering::Relaxed),
            next: 0,
        }
    }

    /// The number of this owner thread: the first half of every id it mints, of receivers and of
    /// offers.
    pub(super) const fn owner(&self) -> u64 {
        self.owner
    }

    /// The next id, `None` once the counter is spent.
    fn mint(&mut self) -> Option<ReceiverId> {
        let number = self.next;
        self.next = number.checked_add(1)?;
        Some(ReceiverId {
            owner: self.owner,
            number,
        })
    }
}

/// The rule of [`Receivers::admit`] over its two facts: whether the network has a live receiver,
/// and how many live receivers there are.
fn ensure_room(network_has_one: bool, live: usize) -> Result<(), HandleError> {
    if network_has_one {
        return Err(HandleError::ReceiverExists);
    }
    if live >= MAX_NETWORKS {
        return Err(HandleError::ReceiverLimit);
    }
    Ok(())
}

/// A receiver and the network it reads.
struct Live<'profile, C: NodeConnector + DirectoryConnector> {
    network: NetworkId,
    receiver: Receiver<'profile, C::Own, C::Outbound>,
}

/// The live receivers of the owner thread and the networks they read.
pub(super) struct Receivers<'profile, C: NodeConnector + DirectoryConnector> {
    ids: ReceiverIds,
    live: BTreeMap<ReceiverId, Live<'profile, C>>,
}

impl<'profile, C: NodeConnector + DirectoryConnector> Receivers<'profile, C> {
    /// No receiver yet.
    pub(super) fn new(ids: ReceiverIds) -> Self {
        Self {
            ids,
            live: BTreeMap::new(),
        }
    }

    /// Reserves the id of the receiver that `network` is about to get, before any node is asked:
    /// refuses a network that has one and a full table.
    ///
    /// # Errors
    /// [`HandleError::ReceiverExists`] for a network with a live receiver;
    /// [`HandleError::ReceiverLimit`] at `MAX_NETWORKS` live receivers or with no id left.
    pub(super) fn admit(&mut self, network: &NetworkId) -> Result<ReceiverId, HandleError> {
        ensure_room(self.reads(network), self.live.len())?;
        self.ids.mint().ok_or(HandleError::ReceiverLimit)
    }

    /// Whether a live receiver reads the mailbox of `network`.
    pub(super) fn reads(&self, network: &NetworkId) -> bool {
        self.live.values().any(|live| live.network == *network)
    }

    /// Keeps `receiver` of `network` under the id `admit` reserved.
    pub(super) fn insert(
        &mut self,
        id: ReceiverId,
        network: NetworkId,
        receiver: Receiver<'profile, C::Own, C::Outbound>,
    ) {
        self.live.insert(id, Live { network, receiver });
    }

    /// The receiver `id` names.
    ///
    /// # Errors
    /// [`HandleError::UnknownReceiver`] for an id that is closed or never minted here.
    pub(super) fn get(
        &self,
        id: ReceiverId,
    ) -> Result<&Receiver<'profile, C::Own, C::Outbound>, HandleError> {
        self.live
            .get(&id)
            .map(|live| &live.receiver)
            .ok_or(HandleError::UnknownReceiver)
    }

    /// The receiver `id` names, to read from it.
    ///
    /// # Errors
    /// As [`Receivers::get`].
    pub(super) fn get_mut(
        &mut self,
        id: ReceiverId,
    ) -> Result<&mut Receiver<'profile, C::Own, C::Outbound>, HandleError> {
        self.live
            .get_mut(&id)
            .map(|live| &mut live.receiver)
            .ok_or(HandleError::UnknownReceiver)
    }

    /// Ends the receiver `id` names: its mailbox key is wiped and its network is free again.
    ///
    /// # Errors
    /// As [`Receivers::get`].
    pub(super) fn close(&mut self, id: ReceiverId) -> Result<(), HandleError> {
        self.live
            .remove(&id)
            .map(drop)
            .ok_or(HandleError::UnknownReceiver)
    }

    /// Ends the receiver of `network`, if it has one: the use of the network is over.
    pub(super) fn close_in(&mut self, network: &NetworkId) {
        self.live.retain(|_, live| live.network != *network);
    }
}

#[cfg(test)]
mod tests;
