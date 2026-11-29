// SPDX-License-Identifier: AGPL-3.0-only
//! The lifetimes of the temporary bundles: what ends an invitation, and the one step that
//! deletes it (ADR 0025 §2.6.3). An invitation ends at the end of the delivery grace, at a
//! `CloseLinking`, or at a restart. [`Lifetimes`] holds what those ends need in one place,
//! shared by the linking service and the periodic sweep: the registry of live bundles, the
//! publish buckets, the intro queues and the clock.
//!
//! **One locked step.** [`Lifetimes::expire`] and the close handler delete, under the registry
//! lock, the entry with its prefix count ([`Registry`]), then the binding, every blob and every
//! writer's share of the queue ([`Lifetimes::delete_queue`]), so a racing request sees the
//! invitation whole or gone. Lock order: registry, intro.
//!
//! **The sweep.** [`LinkingService::new`] registers the lifetimes with the intro service
//! ([`PeriodicExpiry`]), so a grace ends without a request.
//!
//! [`LinkingService::new`]: super::LinkingService::new

use std::{sync::Arc, sync::Mutex, time::UNIX_EPOCH};

use pigeon_crypto::{clock::Clock, identity_records::linking_bundle::verified::LINKING_DEVICE_ID};
use pigeon_platform::error_chain::chain_text;

use super::{rate::PublishRates, registry::AccountKey, registry::Registry};
use crate::{
    intro::{IntroService, ports::PeriodicExpiry},
    store::lock,
};

/// What ends an invitation. See the module documentation.
pub(super) struct Lifetimes {
    clock: Arc<dyn Clock>,
    intro: Arc<IntroService>,
    /// The publish buckets of step 6. Never held together with `state`.
    pub(super) rates: Mutex<PublishRates>,
    /// The live bundles and the per-prefix counts.
    pub(super) state: Mutex<Registry>,
}

impl Lifetimes {
    /// No live bundle; the node holds at most `global_cap` of them.
    pub(super) fn new(
        clock: Arc<dyn Clock>,
        intro: Arc<IntroService>,
        rates: PublishRates,
        global_cap: usize,
    ) -> Self {
        Self {
            clock,
            intro,
            rates: Mutex::new(rates),
            state: Mutex::new(Registry::new(global_cap)),
        }
    }

    /// The node's clock in milliseconds since the Unix epoch, `0` before 1970
    /// and never above `u64::MAX` (a clock far outside the representable range
    /// only makes every `created_at_ms` fall outside the window, which refuses
    /// the request).
    pub(super) fn now_ms(&self) -> u64 {
        let since_epoch = self
            .clock
            .now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
    }

    /// Deletes every invitation whose grace ended, with its prefix slot, its
    /// queue binding and the queue's blobs (ADR 0025 §2.6.3), in one step under
    /// the registry lock: a racing publish or close sees the invitation either
    /// whole or gone, never an entry without its binding. Lock order is always
    /// registry, then intro.
    pub(super) fn expire(&self, now_ms: u64) {
        lock(&self.rates).sweep(now_ms);
        let mut state = lock(&self.state);
        for account in state.take_expired(now_ms) {
            self.delete_queue(&account);
        }
    }

    /// Deletes the blobs of the temporary queue of `account` and gives every
    /// writer's share back (ADR 0021 §2.7). A store failure is logged without
    /// the account or the prefix; the binding is already gone, so the queue is
    /// unreadable until the restart deletes the rows (ADR 0025 §2.6.7).
    pub(super) fn delete_queue(&self, account: &AccountKey) {
        if let Err(error) = self.intro.close_linking_queue(account, LINKING_DEVICE_ID) {
            tracing::error!(error = %chain_text(&error), "cannot delete the blobs of a linking queue");
        }
    }
}

impl PeriodicExpiry for Lifetimes {
    /// The periodic sweep of the node: the same step a linking request takes
    /// first, run by the timer.
    fn expire_due(&self) {
        self.expire(self.now_ms());
    }
}
