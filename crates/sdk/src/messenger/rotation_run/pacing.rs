// SPDX-License-Identifier: AGPL-3.0-only
//! What the run of the rotation remembers between two runs of one messenger,
//! so that a round that is pending is not tried again on every tick of the
//! driver (spec section 3.2.1, rows W6 and W8; section 4.5.7; ADR 0021 section
//! 2.3). A messenger is one open of the profile: a new one starts with nothing
//! remembered, which is the retry "at the next open".
//!
//! A round that is pending is taken up again by one of two rules, never by the
//! tick:
//!
//! - **The schedule** (row W6): a `Register` that a node answered
//!   `QUOTA_EXCEEDED` or did not answer is sent again after 60 s, the wait
//!   doubling up to 16 min, by [`RotationRegisterRetry`]. Nothing is asked of
//!   any node while the wait runs.
//! - **The next open** (row W8): a round whose `Register` ended any other way
//!   (no connection, a refusal, `REGISTRATION_CLOSED`), or whose grant-only
//!   messages could not all be sealed and queued, is parked: the runs of this
//!   open pass **that round** over, with no request, and report where it
//!   stopped. The key is the round (its network and the keys it covers), not
//!   the network: a later round of the same mailbox still runs at the first
//!   open after its own deadline (spec section 4.5.7), so a node that fails
//!   the messages of one round never holds the registration of the next. Taking it up on every tick would fetch every list again and `Put`
//!   the messages delivered before the first silent node again, each time.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::rotation_mark::DueRound;

use super::PendingStep;
use crate::registration::RotationRegisterRetry;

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

/// The pacing of the rotation rounds of one messenger.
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
    pub(super) fn parked(&self, round: &DueRound) -> Option<PendingStep> {
        self.rounds().get(&RoundKey::of(round)).copied()
    }

    /// Passes `round` over until the next open: it stopped at `step`.
    pub(super) fn park(&self, round: &DueRound, step: PendingStep) {
        self.rounds().insert(RoundKey::of(round), step);
    }

    /// The parked rounds; they hold nothing that a panic could leave half done.
    fn rounds(&self) -> MutexGuard<'_, BTreeMap<RoundKey, PendingStep>> {
        self.parked.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
