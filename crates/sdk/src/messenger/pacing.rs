// SPDX-License-Identifier: AGPL-3.0-only
//! What a messenger remembers between its sends and runs, in memory for one
//! open of the profile: nothing is stored, so a new messenger starts with every
//! address and every message due.
//!
//! - [`OutboxPacing`]: the wait of each address of the outbox after a failed
//!   send, and the hold on the first try of an acknowledgement (ADR 0013 row 36). It also
//!   remembers the grant of each contact device that is of no use (ADR 0021 section 2.6.2, rule
//!   11).
//! - [`RotationPacing`]: when a rotation that no node accepted yet is registered again, and when
//!   the contacts and the other devices that were not told of the own grant yet are told again (ADR
//!   0021 sections 2.3.1 and 2.15). Neither waits for the next open and no tick asks a node while
//!   it waits: 60 s after a failure, the wait doubling up to 16 min, with no cap. The registration
//!   waits for each mailbox, the messages for each network, so one never holds the other.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_crypto::{clock::Clock, write_grant::GrantNode};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::received_grants::{ReceivedGrant, SenderDeviceAddress};

use crate::{
    identifiers::NetworkId as SdkNetworkId,
    registration::{PendingRotation, RotationRegisterRetry, RotationRetryCause},
};

mod fan_out;

use self::fan_out::FanOutWait;
pub(in crate::messenger) use self::fan_out::{FanOutEnd, FanOutProgress, NodeAnswers, Told};

/// The wait before the next attempt of one address: how many attempts failed in a row and when
/// the next is due, in milliseconds on the wall clock.
#[derive(Clone, Copy)]
struct Backoff {
    failures: u32,
    due_ms: u64,
}

/// Who gave a grant: the contact device, and the network of the grant.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(in crate::messenger) struct GrantGiver {
    sender: SenderDeviceAddress,
    network: NetworkId,
}

impl GrantGiver {
    pub(in crate::messenger) fn of(grant: &ReceivedGrant) -> Self {
        Self {
            sender: grant.sender().clone(),
            network: grant.network().clone(),
        }
    }
}

/// What a grant names. A giver that names another mailbox, version or node gave another grant.
#[derive(Clone, PartialEq)]
pub(in crate::messenger) struct GrantedMailbox {
    mailbox: MailboxId,
    version: u64,
    node: GrantNode,
}

impl GrantedMailbox {
    pub(in crate::messenger) fn of(grant: &ReceivedGrant) -> Self {
        Self {
            mailbox: *grant.mailbox_id(),
            version: grant.registration_version(),
            node: grant.node().clone(),
        }
    }
}

/// What the messenger remembers of the addresses it sent to in this open of the profile: the
/// backoff and the refused grants, in memory. Nothing is stored, so at every open every address
/// with a copy is due and every held grant is tried.
pub(crate) struct OutboxPacing {
    waits: Mutex<HashMap<String, Backoff>>,
    /// The last refused grant: at most one entry for each contact device and network that gave a
    /// grant in this open; the entry of a removed device stays until the close and matches no
    /// other device. The key is who gave the grant and never the mailbox id it names: all the
    /// contacts of a device hold the same id, so one of them could give it with a wrong key and
    /// make the good grant of the device count as refused.
    refused_grants: Mutex<HashMap<GrantGiver, GrantedMailbox>>,
}

impl OutboxPacing {
    pub(in crate::messenger) fn new() -> Self {
        Self {
            waits: Mutex::new(HashMap::new()),
            refused_grants: Mutex::new(HashMap::new()),
        }
    }

    fn refused_grants(&self) -> MutexGuard<'_, HashMap<GrantGiver, GrantedMailbox>> {
        self.refused_grants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Remembers that the grant of `mailbox` that `giver` gave is of no use.
    pub(in crate::messenger) fn refuse_grant(&self, giver: GrantGiver, mailbox: GrantedMailbox) {
        self.refused_grants().insert(giver, mailbox);
    }

    /// Whether the grant of `mailbox` is the last one of `giver` that was refused. A refused grant
    /// of another contact device never counts, also when it names the same mailbox.
    pub(in crate::messenger) fn is_grant_refused(
        &self,
        giver: &GrantGiver,
        mailbox: &GrantedMailbox,
    ) -> bool {
        self.refused_grants().get(giver) == Some(mailbox)
    }

    fn waits(&self) -> MutexGuard<'_, HashMap<String, Backoff>> {
        self.waits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When `address` may be tried, in milliseconds on the wall clock: the end of its wait, or
    /// `now_ms` when it has none, it is over, or it ends further away than `longest_ms` (a clock
    /// that moved back), so no address waits for ever.
    pub(in crate::messenger) fn due_at(&self, address: &str, now_ms: u64, longest_ms: u64) -> u64 {
        match self.waits().get(address) {
            Some(wait) if wait.due_ms.saturating_sub(now_ms) <= longest_ms => {
                wait.due_ms.max(now_ms)
            }
            _ => now_ms,
        }
    }

    /// Whether `address` may be tried at `now_ms` ([`OutboxPacing::due_at`]).
    pub(in crate::messenger) fn is_due(&self, address: &str, now_ms: u64, longest_ms: u64) -> bool {
        self.due_at(address, now_ms, longest_ms) <= now_ms
    }

    /// The number of failures in a row of `address`.
    pub(in crate::messenger) fn failures(&self, address: &str) -> u32 {
        self.waits().get(address).map_or(0, |wait| wait.failures)
    }

    pub(in crate::messenger) fn failed(&self, address: &str, failures: u32, due_ms: u64) {
        self.waits()
            .insert(address.to_owned(), Backoff { failures, due_ms });
    }

    pub(in crate::messenger) fn cleared(&self, address: &str) {
        self.waits().remove(address);
    }

    /// Holds `address` back until `due_ms` at least, with its count of
    /// failures kept: the first try of a copy that must not go at once (an
    /// acknowledgement). A later due time already set stays.
    pub(in crate::messenger) fn hold_until(&self, address: &str, due_ms: u64) {
        let mut waits = self.waits();
        let wait = waits.entry(address.to_owned()).or_insert(Backoff {
            failures: 0,
            due_ms,
        });
        wait.due_ms = wait.due_ms.max(due_ms);
    }
}

/// The progress of every network, held by the fan-out in progress.
type FanOuts = tokio::sync::Mutex<BTreeMap<NetworkId, FanOutProgress>>;

/// The pacing of the rotations of one messenger: of the registration of a new write key, and of
/// the messages that tell of it.
pub(in crate::messenger) struct RotationPacing {
    retry: RotationRegisterRetry,
    /// The networks whose fan-out left somebody to tell.
    waits: Mutex<BTreeMap<NetworkId, FanOutWait>>,
    fan_out: FanOuts,
}

impl RotationPacing {
    /// A pacing with nothing waiting and nobody told: a new open.
    pub(in crate::messenger) const fn new() -> Self {
        Self {
            retry: RotationRegisterRetry::new(),
            waits: Mutex::new(BTreeMap::new()),
            fan_out: FanOuts::const_new(BTreeMap::new()),
        }
    }

    /// The retry of the `Register`s, one wait per mailbox.
    pub(in crate::messenger) const fn retry(&self) -> &RotationRegisterRetry {
        &self.retry
    }

    /// Ends every wait: the device was removed and tries nothing more.
    pub(in crate::messenger) fn end_every_wait(&self) {
        self.retry.end_every_wait();
        self.waits().clear();
    }

    /// The one fan-out of this messenger at a time, or `None` while another one runs: a run of
    /// the tick beside the one of the open would send every message twice.
    pub(in crate::messenger) fn start_fan_out(
        &self,
    ) -> Option<tokio::sync::MutexGuard<'_, BTreeMap<NetworkId, FanOutProgress>>> {
        self.fan_out.try_lock().ok()
    }

    /// Whether the fan-out of `network` that tells of `grant` waits for its next attempt at
    /// `clock`.
    pub(in crate::messenger) fn fan_out_waits(
        &self,
        network: &NetworkId,
        grant: &Told,
        clock: &dyn Clock,
    ) -> bool {
        self.waits()
            .get_mut(network)
            .is_some_and(|wait| wait.holds_back(grant, clock.now()))
    }

    /// Records that a fan-out of `network` that told of `grant` ended as `end`: with somebody left
    /// to tell it takes the next wait of its schedule, unless a silent node stopped it; with nobody
    /// left its wait ends.
    pub(in crate::messenger) fn fan_out_ended(
        &self,
        network: &NetworkId,
        grant: &Told,
        end: FanOutEnd,
        clock: &dyn Clock,
    ) {
        let now = clock.now();
        let mut waits = self.waits();
        let earlier = waits.remove(network);
        if let Some(wait) = FanOutWait::after(earlier, grant, end, now) {
            waits.insert(network.clone(), wait);
        }
    }

    /// Everything of the rotations that waits, ascending by network: of one network the
    /// registration of the mailbox first, then the contacts and devices that had no turn yet.
    pub(in crate::messenger) fn status(&self) -> Vec<PendingRotation> {
        let mut status = self.retry.status();
        status.extend(self.waits().iter().filter_map(|(network, wait)| {
            wait.shown_attempts().map(|attempts| {
                PendingRotation::new(
                    SdkNetworkId::from_proto(network.clone()),
                    RotationRetryCause::GrantMessages,
                    attempts,
                )
            })
        }));
        // Stable: the registration stays before the messages of its network.
        status.sort_by(|one, other| one.network().as_proto().cmp(other.network().as_proto()));
        status
    }

    /// The waits, also after a call that panicked: no update leaves them half done.
    fn waits(&self) -> MutexGuard<'_, BTreeMap<NetworkId, FanOutWait>> {
        self.waits.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests;
