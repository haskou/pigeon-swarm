// SPDX-License-Identifier: AGPL-3.0-only
//! What this open proved of its own queues, and when it last acted on it; in memory only, so a new
//! open has no proof.
//!
//! - When each own mailbox was last read to empty (ADR 0021 section 2.6.2, "The inbox comes
//!   first"). A drain in one network asks it about the mailboxes of the other networks: for the
//!   copies of those networks, which it may end, and for a message that had a copy by intro, whose
//!   acknowledgement may wait in any of them. The rule is `pigeon_core::outbox::inbox_read`.
//! - When each own network was last read to the end, its mailbox and its intro queue in one round
//!   (ADR 0014 section 2.6.1): the wipe of the retired prekeys counts from the oldest of them. A
//!   later round that is not to the end leaves the time.
//! - When the two wipes of the retired prekeys last looked, for all receivers together.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_core::{
    outbox::inbox_read::{MailboxRead, OwnMailboxes},
    registration::late_wipe::CHECK_PERIOD,
    schedule::period_elapsed,
    time::seconds_of,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{error::StoreError, own_mailboxes};

use super::{Profile, wall_clock::unix_millis};
use crate::error::SdkError;

/// The reads of this open (module documentation), boxed so that a profile held by a future stays
/// small.
#[derive(Default)]
pub(crate) struct EmptyReads(Box<Mutex<Reads>>);

#[derive(Default)]
struct Reads {
    /// When the last read of each own mailbox began (unix seconds), for the ones whose last
    /// answered read was to empty.
    mailboxes: BTreeMap<NetworkId, u64>,
    /// When the last round that read each own network to the end began (unix milliseconds).
    networks: BTreeMap<NetworkId, u64>,
    /// The time (unix seconds) the wipe after the reads last judged by.
    judged: Option<u64>,
    /// When a late key was last looked for (unix seconds).
    looked: Option<u64>,
}

impl EmptyReads {
    fn locked(&self) -> MutexGuard<'_, Reads> {
        // Every write is one whole entry, so a poisoned lock holds whole entries.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The use of `network` ended: what was proved of its queues says nothing of a later use.
    pub(in crate::profile) fn forget(&self, network: &NetworkId) {
        let mut reads = self.locked();
        reads.mailboxes.remove(network);
        reads.networks.remove(network);
    }
}

impl Profile {
    /// The time a read that begins now is recorded with (unix milliseconds on the wall clock);
    /// `None` for a clock before 1970, whose read proves nothing.
    pub(crate) fn read_begins_at(&self) -> Option<u64> {
        unix_millis(self.wall_clock.as_ref()).ok()
    }

    /// Records an answered read of the own mailbox of `network`: `Some` with the time it began
    /// (unix seconds) when it was to empty, else `None`, which takes the proof of an earlier read
    /// away.
    pub(crate) fn record_own_mailbox_read(&self, network: &NetworkId, empty_since: Option<u64>) {
        let mut reads = self.empty_reads.locked();
        match empty_since {
            Some(began) => {
                reads.mailboxes.insert(network.clone(), began);
            }
            None => {
                reads.mailboxes.remove(network);
            }
        }
    }

    /// What is known of the own mailboxes for the drain of `drained`: `looked` is what its mailbox
    /// showed for this drain, `None` when it was not read or gave no answer, and each own mailbox
    /// has the time its last read began if that read was to empty.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the networks of the own mailboxes cannot be read.
    pub(crate) fn own_mailboxes(
        &self,
        drained: &NetworkId,
        looked: Option<MailboxRead>,
    ) -> Result<OwnMailboxes, SdkError> {
        let networks = own_mailboxes::networks(&self.database)?;
        let reads = self.empty_reads.locked();
        let recorded = networks.iter().map(|network| {
            let began = reads.mailboxes.get(network).copied();
            (network.as_bytes().to_vec(), began)
        });
        Ok(OwnMailboxes {
            drained: drained.as_bytes().to_vec(),
            looked,
            recorded: recorded.collect(),
        })
    }

    /// Records that a round which began at `began` (unix milliseconds) read the mailbox and the
    /// intro queue of `network` to the end.
    pub(crate) fn record_read_to_end(&self, network: &NetworkId, began: u64) {
        self.empty_reads
            .locked()
            .networks
            .insert(network.clone(), began);
    }

    /// The oldest time (unix milliseconds) at which an own network was read to the end, when a
    /// full day passed since the last one given; `None` too while a network has no such time, and
    /// for a time later than `now`. The time given counts as judged.
    ///
    /// # Errors
    /// [`StoreError`] when the networks of the own mailboxes cannot be read.
    pub(in crate::profile) fn oldest_read_to_end(
        &self,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        let mut reads = self.empty_reads.locked();
        // No time of a network is later than the newest one, so most rounds end here with no read
        // of the store.
        let judged = reads.judged;
        let is_due = |read: u64| period_elapsed(judged, seconds_of(read), CHECK_PERIOD);
        if !reads.networks.values().copied().max().is_some_and(is_due) {
            return Ok(None);
        }
        let networks = own_mailboxes::networks(&self.database)?;
        let times: Option<Vec<u64>> = networks
            .iter()
            .map(|network| reads.networks.get(network).copied())
            .collect();
        let oldest = times
            .and_then(|times| times.into_iter().min())
            .filter(|&read| read <= now && is_due(read));
        if let Some(read) = oldest {
            reads.judged = Some(seconds_of(read));
        }
        Ok(oldest)
    }

    /// Whether the look for late keys is due at `now` (unix seconds): the first of this open, or
    /// a full day after the last one. A due look counts as made.
    pub(in crate::profile) fn late_look_starts(&self, now: u64) -> bool {
        let mut reads = self.empty_reads.locked();
        let is_due = period_elapsed(reads.looked, now, CHECK_PERIOD);
        if is_due {
            reads.looked = Some(now);
        }
        is_due
    }
}
