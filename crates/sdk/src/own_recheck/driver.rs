// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the periodic re-check of the own `DeviceList` while a profile is unlocked (ADR
//! 0027 open point O1; spec section 4.7 step 5; residual R2).
//!
//! [`OwnListRecheck`] runs the [`RecheckSchedule`] and, for each network whose check is due, calls
//! [`check_own_device_list`](super::check_own_device_list): one short-lived class N connection to a
//! random node of that network (ADR 0021 section 2.13). The checks that are due together run side
//! by side, so a silent node holds none of them; the schedule is read again when all of them ended,
//! so it does delay a check that falls due meanwhile ([`RECHECK_TICK`]). It holds no protocol
//! logic: the schedule decides when, the check what, and the observation step of the profile what a
//! changed list means.
//!
//! [`OwnListRecheck::run`] is the unlocked time of one profile: it checks what is due before its
//! first sleep, which at the first run of an open is every network (at most [`MAX_NETWORKS`] at
//! once), and ends, locking the schedule, when its `stop` future completes, so a lock never carries
//! a timer over; any other fetch of the own list calls [`OwnListRecheck::note_fetch`]. Due times
//! are readings of the injected [`MonotonicClock`], which counts the time the device is suspended
//! (ADR 0025 section 2.8.4); a `tokio` sleep does not on Linux and macOS, so the loop sleeps one
//! [`RECHECK_TICK`] and reads the clock again.

use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::Poll,
    time::Duration,
};

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_platform::error_chain::chain_text;
#[cfg(doc)]
use pigeon_proto::identity_records::MAX_NETWORKS;

use super::{
    OpenChecks, RecheckSchedule, RecheckSettings, UniformDraw, check_own_device_list_crypto,
    open_checks::FirstCheckRunning,
};
use crate::{
    error::SdkError,
    identifiers::NetworkId,
    mailbox_vault::MailboxVault as _,
    port::DirectoryConnector,
    profile::{Profile, own_recheck::RecheckDraw},
};

#[cfg(test)]
mod tests;

/// How long [`OwnListRecheck::run`] sleeps between the end of one round of
/// checks and the next reading of the monotonic clock. It is the most a check
/// is late while no other runs (10 s against an interval of 15 to 45 minutes);
/// a round with a silent node ends after its dial and its requests, 30 s each
/// and two of them in the public network, so a check that falls due meanwhile
/// starts up to 90 s later still. The tick keeps a suspend from stretching an
/// interval, see the module documentation. Not a protocol value: it moves no bound of ADR 0027 O1.
pub const RECHECK_TICK: Duration = Duration::from_secs(10);

/// The nodes a check of one network may ask: the check picks one at random.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkNodes {
    network: NetworkId,
    addresses: Vec<String>,
}

impl NetworkNodes {
    /// The nodes at `addresses` of `network`, in the order the caller gives
    /// them to [`NodeRoles::choose`](crate::NodeRoles::choose): the node that
    /// takes class U there keeps the own mailbox, and a check asks it only when
    /// no other is given. An empty list is allowed: the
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

    /// The addresses of its nodes, in the order they were given.
    pub(crate) fn addresses(&self) -> &[String] {
        &self.addresses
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
    /// What this open of the profile knows of the checks, shared with the
    /// schedule and with the sends of the messenger.
    open: Arc<OpenChecks>,
    /// How long a send waits for a first check, from its start.
    send_wait: Duration,
    /// The draws of the node a check asks (a different use from the interval).
    node_draw: D,
    tick: Duration,
}

impl<'borrow, C: DirectoryConnector> OwnListRecheck<'borrow, C> {
    /// A locked re-check of `networks` on the production draws: the interval and
    /// the node are drawn from the hedge key of `profile` ([`RecheckDraw`], one
    /// per use). `wall_clock` is read once per process for the start time of the
    /// hedge context (ADR 0013 section 3.2). `open` is what the open of the
    /// profile knows of earlier checks.
    pub(crate) fn of_profile(
        profile: &'borrow Profile,
        connector: &'borrow C,
        wall_clock: &Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
        open: Arc<OpenChecks>,
    ) -> Self {
        let draws = RecheckDraws {
            interval: RecheckDraw::interval(profile, Arc::clone(wall_clock)),
            node: RecheckDraw::node(profile, Arc::clone(wall_clock)),
        };
        Self::new(
            profile, connector, monotonic, networks, settings, draws, open,
        )
    }
}

impl<'borrow, C: DirectoryConnector, D: UniformDraw> OwnListRecheck<'borrow, C, D> {
    /// A locked re-check of `networks`, of which the first entry of each network
    /// counts. `draws` are the draws of the interval
    /// and of the node: the product passes its two [`RecheckDraw`]s.
    pub(crate) fn new(
        profile: &'borrow Profile,
        connector: &'borrow C,
        monotonic: Arc<dyn MonotonicClock>,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
        draws: RecheckDraws<D>,
        open: Arc<OpenChecks>,
    ) -> Self {
        Self {
            profile,
            connector,
            monotonic,
            networks: one_entry_each(networks),
            schedule: Mutex::new(RecheckSchedule::in_open(
                settings,
                draws.interval,
                Arc::clone(&open),
            )),
            open,
            send_wait: settings.send_wait(),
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
    /// completes, then locks the schedule and returns. A network that was not
    /// asked in this open of the profile is checked at once.
    ///
    /// A check that fails is logged without its content and does not end the
    /// run: the next one comes after the retry wait, or after an interval once
    /// a check of the network worked, so a node that refuses is not asked again
    /// in a burst.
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
                biased;
                // First, so a run that is already over opens no connection.
                () = &mut stop => break,
                () = async {
                    self.check_and_log().await;
                    self.profile.timer().sleep(self.tick).await;
                } => {}
            }
        }
        self.schedule().lock();
    }

    /// Checks what is due and logs each failure without its content. The sleep
    /// of the tick stays in [`OwnListRecheck::run`], so the loop always awaits
    /// something that lets the run end.
    async fn check_and_log(&self) {
        for (_network, outcome) in self.check_due().await {
            if let Err(error) = outcome {
                tracing::warn!(error = %chain_text(&error), "the re-check of the own device list failed");
            }
        }
    }

    /// Checks the networks that are due now, side by side and at most
    /// [`MAX_NETWORKS`] of them, and returns each with the result of its check.
    /// Empty while locked.
    pub(crate) async fn check_due(&self) -> Vec<(NetworkId, Result<(), SdkError>)> {
        let now = self.monotonic.now();
        let due = self.schedule().take_due(now);
        // Every first check starts before the first of them waits for a node.
        let checks: Vec<_> = due
            .into_iter()
            .map(|network| {
                let first = self.open.first_check_starts(
                    &network,
                    now,
                    self.send_wait,
                    Arc::clone(&self.monotonic),
                );
                self.check_and_note(network, first)
            })
            .collect();
        side_by_side(checks).await
    }

    /// One check of `network`. The sends that wait for it go when it ended:
    /// what it observed is committed then.
    async fn check_and_note(
        &self,
        network: NetworkId,
        first: Option<FirstCheckRunning>,
    ) -> (NetworkId, Result<(), SdkError>) {
        let outcome = self.check(&network).await;
        if outcome.is_ok() {
            self.note_fetch(&network);
        }
        drop(first);
        (network, outcome)
    }

    /// One check of `network`. On a profile that published no records there is
    /// nothing to compare with (an unconfirmed recovery has no anchor either),
    /// and a removed device has nothing left to learn: no connection is opened
    /// and the check counts as one that worked.
    async fn check(&self, network: &NetworkId) -> Result<(), SdkError> {
        match self.profile.refuse_when_removed() {
            Err(SdkError::OwnDeviceRemoved) => return Ok(()),
            permit => drop(permit?),
        }
        let account_id = self.profile.account_id();
        let Some(records) = self.profile.published_records_crypto(account_id)? else {
            return Ok(());
        };
        check_own_device_list_crypto(
            self.profile,
            self.connector,
            &self.node_draw,
            network,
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

/// The first entry of each network, in the order given: a network named twice
/// is one network, asked once.
fn one_entry_each(networks: Vec<NetworkNodes>) -> Vec<NetworkNodes> {
    let mut kept: Vec<NetworkNodes> = Vec::with_capacity(networks.len());
    for nodes in networks {
        if !kept.iter().any(|seen| seen.network == nodes.network) {
            kept.push(nodes);
        }
    }
    kept
}

/// Runs `futures` side by side and returns their outputs in the same order. They run in the task
/// of the caller, so they may borrow, and end with it.
pub(crate) async fn side_by_side<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut running: Vec<_> = futures
        .into_iter()
        .map(|future| (Box::pin(future), None))
        .collect();
    poll_fn(|context| {
        let mut all_ended = true;
        for (future, output) in &mut running {
            if output.is_none() {
                match future.as_mut().poll(context) {
                    Poll::Ready(ended) => *output = Some(ended),
                    Poll::Pending => all_ended = false,
                }
            }
        }
        if all_ended {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    running
        .into_iter()
        .filter_map(|(_, output)| output)
        .collect()
}
