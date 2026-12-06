// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the periodic re-check of the own `DeviceList` while a profile is unlocked (ADR
//! 0027 open point O1; spec section 4.7 step 5; residual R2).
//!
//! [`OwnListRecheck`] runs the [`RecheckSchedule`] and, for each network whose check is due, calls
//! [`check_own_device_list`]: one short-lived class N connection to a random node of that network
//! (ADR 0021 section 2.13). It holds no protocol logic: the schedule decides when, the check what,
//! and the observation step of the profile what a changed list means.
//!
//! [`OwnListRecheck::run`] is the unlocked time of one profile: it draws the first interval of
//! every network at its start and ends, locking the schedule, when its `stop` future completes, so
//! a lock never carries a timer over; any other fetch of the own list calls
//! [`OwnListRecheck::note_fetch`]. Due times are readings of the injected [`MonotonicClock`], which
//! counts the time the device is suspended (ADR 0025 section 2.8.4); a `tokio` sleep does not on
//! Linux and macOS, so the loop sleeps one [`RECHECK_TICK`] and reads the clock again.

use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_platform::error_chain::chain_text;

use super::{RecheckSchedule, RecheckSettings, UniformDraw, check_own_device_list_crypto};
use crate::{
    error::SdkError,
    identifiers::NetworkId,
    port::DirectoryConnector,
    profile::{Profile, own_recheck::RecheckDraw},
};

#[cfg(test)]
mod tests;

/// How often [`OwnListRecheck::run`] reads the monotonic clock. It is the most
/// a check is late (10 s against an interval of 15 to 45 minutes) and what
/// keeps a suspend from stretching an interval, see the module documentation.
/// Not a protocol value: it moves no bound of ADR 0027 O1.
pub const RECHECK_TICK: Duration = Duration::from_secs(10);

/// The nodes a check of one network may ask: the check picks one at random.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkNodes {
    network: NetworkId,
    addresses: Vec<String>,
}

impl NetworkNodes {
    /// The nodes at `addresses` of `network`. An empty list is allowed: the
    /// check of that network then fails with [`SdkError::NoNodeAddress`].
    #[must_use]
    pub const fn new(network: NetworkId, addresses: Vec<String>) -> Self {
        Self { network, addresses }
    }

    /// The network.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }
}

/// The two draws of a re-check: the interval between checks and the node a
/// check asks. They are two uses of the draw and never one value.
pub(crate) struct RecheckDraws<D> {
    /// The draw of the interval before a check.
    pub(crate) interval: D,
    /// The draw of the node a check asks.
    pub(crate) node: D,
}

/// The re-check of the own `DeviceList` of one profile, over the networks it
/// is in. Made by [`Messenger::own_list_recheck`](crate::Messenger::own_list_recheck),
/// whose draws are the only ones a product build uses ([`RecheckDraw`]).
pub struct OwnListRecheck<'borrow, C: DirectoryConnector, D: UniformDraw = RecheckDraw<'borrow>> {
    profile: &'borrow Profile,
    connector: &'borrow C,
    monotonic: Arc<dyn MonotonicClock>,
    networks: Vec<NetworkNodes>,
    /// Shared by [`OwnListRecheck::run`] and [`OwnListRecheck::note_fetch`].
    /// Never held across an await.
    schedule: Mutex<RecheckSchedule<D>>,
    /// The draws of the node a check asks (a different use from the interval).
    node_draw: D,
    tick: Duration,
}

impl<'borrow, C: DirectoryConnector> OwnListRecheck<'borrow, C> {
    /// A locked re-check of `networks` on the production draws: the interval and
    /// the node are drawn from the hedge key of `profile` ([`RecheckDraw`], one
    /// per use). `wall_clock` is read once per process for the start time of the
    /// hedge context (ADR 0013 section 3.2).
    pub(crate) fn of_profile(
        profile: &'borrow Profile,
        connector: &'borrow C,
        wall_clock: &Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
    ) -> Self {
        let draws = RecheckDraws {
            interval: RecheckDraw::interval(profile, Arc::clone(wall_clock)),
            node: RecheckDraw::node(profile, Arc::clone(wall_clock)),
        };
        Self::new(profile, connector, monotonic, networks, settings, draws)
    }
}

impl<'borrow, C: DirectoryConnector, D: UniformDraw> OwnListRecheck<'borrow, C, D> {
    /// A locked re-check of `networks`. `draws` are the draws of the interval
    /// and of the node: the product passes its two [`RecheckDraw`]s.
    pub(crate) fn new(
        profile: &'borrow Profile,
        connector: &'borrow C,
        monotonic: Arc<dyn MonotonicClock>,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
        draws: RecheckDraws<D>,
    ) -> Self {
        Self {
            profile,
            connector,
            monotonic,
            networks,
            schedule: Mutex::new(RecheckSchedule::new(settings, draws.interval)),
            node_draw: draws.node,
            tick: RECHECK_TICK,
        }
    }

    /// The same re-check reading the clock every `tick`, for the tests.
    #[cfg(test)]
    pub(crate) const fn with_tick(mut self, tick: Duration) -> Self {
        self.tick = tick;
        self
    }

    fn schedule(&self) -> MutexGuard<'_, RecheckSchedule<D>> {
        self.schedule.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The own list of `network` was fetched on another path (a connect, a
    /// reconcile, a linking): its timer starts again with a new draw. Nothing
    /// happens while locked or for a network this re-check does not run.
    pub fn note_fetch(&self, network: &NetworkId) {
        self.schedule().note_fetch(self.monotonic.now(), network);
    }

    /// The unlocked time of the profile: runs the checks until `stop`
    /// completes, then locks the schedule and returns. Every network gets its
    /// own first draw when this starts.
    ///
    /// A check that fails is logged without its content and does not end the
    /// run: the next one is drawn from the failure's time, so a node that
    /// refuses is not asked again in a burst.
    pub async fn run(&self, stop: impl Future<Output = ()>) {
        let networks: Vec<NetworkId> = self
            .networks
            .iter()
            .map(|nodes| nodes.network.clone())
            .collect();
        self.schedule().unlock(self.monotonic.now(), &networks);
        let mut stop = pin!(stop);
        loop {
            tokio::select! {
                () = &mut stop => break,
                () = async {
                    self.profile.timer().sleep(self.tick).await;
                    self.check_and_log().await;
                } => {}
            }
        }
        self.schedule().lock();
    }

    /// Checks what is due and logs each failure without its content. The sleep
    /// of the tick stays in [`OwnListRecheck::run`], so this function never
    /// returns before something was awaited that can end the run.
    async fn check_and_log(&self) {
        for (_network, outcome) in self.check_due().await {
            if let Err(error) = outcome {
                tracing::warn!(error = %chain_text(&error), "the re-check of the own device list failed");
            }
        }
    }

    /// Checks every network that is due now, one after the other, and returns
    /// each network with the result of its check. Empty while locked.
    pub(crate) async fn check_due(&self) -> Vec<(NetworkId, Result<(), SdkError>)> {
        let due = self.schedule().take_due(self.monotonic.now());
        let mut outcomes = Vec::with_capacity(due.len());
        for network in due {
            let outcome = self.check(&network).await;
            outcomes.push((network, outcome));
        }
        outcomes
    }

    /// One check of `network`: on a profile that published no records there is
    /// nothing to compare with (an unconfirmed recovery has no anchor either),
    /// so no connection is opened.
    async fn check(&self, network: &NetworkId) -> Result<(), SdkError> {
        let account_id = self.profile.account_id();
        let Some(records) = self.profile.published_records_crypto(account_id)? else {
            return Ok(());
        };
        check_own_device_list_crypto(
            self.profile,
            self.connector,
            &self.node_draw,
            self.nodes_of(network),
            account_id,
            records.identity_doc_crypto().keys(),
        )
        .await
    }

    /// The addresses of `network`; none for a network this re-check does not run.
    fn nodes_of(&self, network: &NetworkId) -> &[String] {
        self.networks
            .iter()
            .find(|nodes| nodes.network == *network)
            .map_or(&[], |nodes| nodes.addresses.as_slice())
    }
}
