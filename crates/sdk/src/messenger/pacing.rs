// SPDX-License-Identifier: AGPL-3.0-only
//! What a messenger remembers between its sends and runs, in memory for one
//! open of the profile: nothing is stored, so a new messenger starts with every
//! address due and no round parked.
//!
//! - [`OutboxPacing`]: the wait of each address of the outbox after a failed
//!   send, and the hold on the first try of an acknowledgement (ADR 0013 row 36).
//! - [`RotationPacing`]: when a pending rotation round is taken up again (spec
//!   section 3.2.1, rows W6 and W8; section 4.5.7; ADR 0021 section 2.3). A tick
//!   never takes a round up, because it would fetch every list and `Put` the
//!   delivered messages again each time: a `Register` that a node answered
//!   `QUOTA_EXCEEDED` or did not answer is sent again after 60 s, the wait
//!   doubling up to 16 min; a round that ended any other way waits for the next
//!   open, keyed by the round and not the network, so a node that fails one
//!   round never holds the registration of the next.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_core::rotation::rounds::DueRound;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::NetworkId;

use super::rotation_run::PendingStep;
use crate::registration::RotationRegisterRetry;

/// The wait before the next attempt of one address: how many attempts failed in a row and when
/// the next is due, in milliseconds on the wall clock.
#[derive(Clone, Copy)]
struct Backoff {
    failures: u32,
    due_ms: u64,
}

/// What the messenger remembers of the addresses it sent to in this open of the profile: only the
/// backoff, in memory. Nothing is stored, so at every open every address with a copy is due.
pub(crate) struct OutboxPacing {
    waits: Mutex<HashMap<String, Backoff>>,
}

impl OutboxPacing {
    pub(in crate::messenger) fn new() -> Self {
        Self {
            waits: Mutex::new(HashMap::new()),
        }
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

/// Which round: its network and the keys it covers, in ascending byte order.
/// A round keeps both from its first run on; the version it is linked to is
/// not part of the key, because the link is made during the first run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RoundKey {
    network: NetworkId,
    keys: Vec<[u8; 33]>,
}

impl RoundKey {
    fn of(round: &DueRound) -> Self {
        Self {
            network: round.network().clone(),
            keys: round.keys().map(DeviceAuthPublicKey::serialize).collect(),
        }
    }
}

/// The pacing of the rotation rounds of one messenger. A round parked until the next open (row
/// W8: no connection, a refusal, `REGISTRATION_CLOSED`, or grant-only messages not all sealed and
/// queued) is passed over with no request, and the run reports where it stopped; nothing is asked
/// of any node while the `Register` retry waits.
pub(in crate::messenger) struct RotationPacing {
    retry: RotationRegisterRetry,
    parked: Mutex<BTreeMap<RoundKey, PendingStep>>,
}

impl RotationPacing {
    /// A pacing with no round waiting and none parked: a new open.
    pub(in crate::messenger) const fn new() -> Self {
        Self {
            retry: RotationRegisterRetry::new(),
            parked: Mutex::new(BTreeMap::new()),
        }
    }

    /// The retry of the `Register`s, and with it the status of the rotations
    /// that wait.
    pub(in crate::messenger) const fn retry(&self) -> &RotationRegisterRetry {
        &self.retry
    }

    /// Where `round` stopped, when this open passes it over until the next one.
    pub(in crate::messenger) fn parked(&self, round: &DueRound) -> Option<PendingStep> {
        self.rounds().get(&RoundKey::of(round)).copied()
    }

    /// Passes `round` over until the next open: it stopped at `step`.
    pub(in crate::messenger) fn park(&self, round: &DueRound, step: PendingStep) {
        self.rounds().insert(RoundKey::of(round), step);
    }

    /// The parked rounds; they hold nothing that a panic could leave half done.
    fn rounds(&self) -> MutexGuard<'_, BTreeMap<RoundKey, PendingStep>> {
        self.parked.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests;
