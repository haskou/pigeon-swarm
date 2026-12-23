// SPDX-License-Identifier: AGPL-3.0-only
//! When this open last read each own mailbox to empty (ADR 0021 section 2.6.2, "The inbox comes
//! first"). A drain in one network asks it about the mailboxes of the other networks, for the
//! record of a copy names no network and its acknowledgement may wait in any of them. In memory
//! only: a new open has no proof. The rule is `pigeon_core::outbox::inbox_read`.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_mailboxes;

use super::Profile;
use crate::error::SdkError;

/// When the last read of each own mailbox began (unix seconds), for the ones whose last answered
/// read was to empty.
#[derive(Default)]
pub(crate) struct EmptyReads(Mutex<BTreeMap<NetworkId, u64>>);

impl EmptyReads {
    fn locked(&self) -> MutexGuard<'_, BTreeMap<NetworkId, u64>> {
        // Every write is one whole entry, so a poisoned lock holds whole entries.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Profile {
    /// Records an answered read of the own mailbox of `network`: `Some` with the time it began
    /// (unix seconds) when it was to empty, else `None`, which takes the proof of an earlier read
    /// away.
    pub(crate) fn record_own_mailbox_read(&self, network: &NetworkId, empty_since: Option<u64>) {
        let mut reads = self.empty_reads.locked();
        match empty_since {
            Some(began) => {
                reads.insert(network.clone(), began);
            }
            None => {
                reads.remove(network);
            }
        }
    }

    /// For each own mailbox but the one of `network`, when its last read began if that read was to
    /// empty (unix seconds), else `None`.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the networks of the own mailboxes cannot be read.
    pub(crate) fn other_own_mailbox_reads(
        &self,
        network: &NetworkId,
    ) -> Result<Vec<Option<u64>>, SdkError> {
        let networks = own_mailboxes::networks(&self.database)?;
        let reads = self.empty_reads.locked();
        Ok(networks
            .iter()
            .filter(|other| *other != network)
            .map(|other| reads.get(other).copied())
            .collect())
    }
}
