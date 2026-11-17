// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the periodic re-check of the own `DeviceList` while a profile
//! is unlocked (ADR 0027 open point O1; spec section 4.7 step 5; residual R2).
//!
//! [`OwnListRecheck`] runs the [`RecheckSchedule`] and, for each network whose
//! check is due, calls [`check_own_device_list`]: one short-lived class N
//! connection to a node picked at random from the nodes of that network (ADR
//! 0021 section 2.13). It holds no protocol logic: the schedule decides when,
//! the check decides what, and the observation step of the profile decides what
//! a changed list means.
//!
//! **Unlocked and locked.** [`OwnListRecheck::run`] is the unlocked time of one
//! profile: it draws the first interval of every network when it starts, and it
//! ends, and locks the schedule, when its `stop` future completes (the profile
//! locks). Nothing is due before `run` or after it, and the next `run` draws
//! again, so a lock never carries a timer over. Any other fetch of the own list
//! calls [`OwnListRecheck::note_fetch`], which starts the timer of its network
//! again.
//!
//! **Time.** Every due time is a reading of the injected [`MonotonicClock`],
//! which counts the time the device is suspended (ADR 0025 section 2.8.4). A
//! `tokio` sleep does not count a suspend on Linux and macOS, so the loop never
//! sleeps until a due time: it sleeps one [`RECHECK_TICK`] and reads the clock
//! again, so a device that wakes from a suspend checks at its next tick.

use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_proto::identity_records::NetworkId;

use super::{RecheckSchedule, RecheckSettings, UniformDraw, check_own_device_list};
use crate::{
    error::SdkError,
    port::DirectoryConnector,
    profile::{Profile, own_observation::recheck_draw::RecheckDraw},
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
        (profile, connector): (&'borrow Profile, &'borrow C),
        wall_clock: &Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
        (networks, settings): (Vec<NetworkNodes>, RecheckSettings),
    ) -> Self {
        let draws = (
            RecheckDraw::interval(profile, Arc::clone(wall_clock)),
            RecheckDraw::node(profile, Arc::clone(wall_clock)),
        );
        Self::new((profile, connector), monotonic, networks, settings, draws)
    }
}

impl<'borrow, C: DirectoryConnector, D: UniformDraw> OwnListRecheck<'borrow, C, D> {
    /// A locked re-check of `networks`. `draws` are the draws of the interval
    /// and of the node: the product passes its two [`RecheckDraw`]s.
    pub(crate) fn new(
        (profile, connector): (&'borrow Profile, &'borrow C),
        monotonic: Arc<dyn MonotonicClock>,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
        (interval_draw, node_draw): (D, D),
    ) -> Self {
        Self {
            profile,
            connector,
            monotonic,
            networks,
            schedule: Mutex::new(RecheckSchedule::new(settings, interval_draw)),
            node_draw,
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
                    tokio::time::sleep(self.tick).await;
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
                tracing::warn!(%error, "the re-check of the own device list failed");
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
        let Some(records) = self.profile.published_records(account_id)? else {
            return Ok(());
        };
        check_own_device_list(
            self.profile,
            self.connector,
            &self.node_draw,
            self.nodes_of(network),
            (account_id, records.identity_doc().keys()),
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
