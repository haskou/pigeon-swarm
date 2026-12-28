// SPDX-License-Identifier: AGPL-3.0-only
//! What one open of the profile remembers of the checks of the own `DeviceList` (ADR 0027 open
//! point O1), beside the pacing of the outbox and of the rotation in the messenger.
//!
//! It is kept in memory for one open and nothing of it is stored: a stopped and started re-check
//! finds it again and asks no node a second time at once, and a new open checks again. It answers
//! two questions, each with its own state:
//!
//! - when the schedule may ask a network again ([`Standing`]);
//! - whether a send still waits for the first check of its network
//!   ([`OpenChecks::first_check_over`]).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use pigeon_crypto::{clock::Timer, local_protection::MonotonicClock};
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use tokio::sync::watch;

use crate::identifiers::NetworkId;

/// What the checks of one network came to in this open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Standing {
    /// No check was started.
    NeverTried,
    /// At least one was started, the last at this time, and none worked.
    NoneWorked(Duration),
    /// One worked.
    Worked,
}

/// The first check of a network in this open, from its start on.
struct FirstCheck {
    started: Duration,
    /// How long after `started` a send stops waiting.
    send_wait: Duration,
    clock: Arc<dyn MonotonicClock>,
    /// Closed when the check ended, however it ended.
    ended: watch::Receiver<()>,
}

impl FirstCheck {
    /// The rest of the wait of a send, `None` when it is over.
    fn wait_left(&self) -> Option<Duration> {
        let running_for = self.clock.now().saturating_sub(self.started);
        self.send_wait
            .checked_sub(running_for)
            .filter(|left| !left.is_zero())
    }
}

struct NetworkChecks {
    standing: Standing,
    first: Option<FirstCheck>,
}

/// Held while the first check of a network runs: the sends that wait for it go when this is
/// dropped, so a check that is cut short holds no send.
pub(super) struct FirstCheckRunning {
    _ended: watch::Sender<()>,
}

/// The checks of the own list in one open of the profile, by network.
pub(crate) struct OpenChecks {
    networks: Mutex<BTreeMap<ProtoNetworkId, NetworkChecks>>,
}

impl OpenChecks {
    /// A new open: no network was asked.
    pub(crate) const fn new() -> Self {
        Self {
            networks: Mutex::new(BTreeMap::new()),
        }
    }

    /// Never held across an await.
    fn networks(&self) -> MutexGuard<'_, BTreeMap<ProtoNetworkId, NetworkChecks>> {
        self.networks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn standing(&self, network: &NetworkId) -> Standing {
        self.networks()
            .get(network.as_proto())
            .map_or(Standing::NeverTried, |checks| checks.standing)
    }

    /// A check of `network` is due and starts at `now`. It counts as one that did not work until
    /// [`OpenChecks::note_worked`].
    pub(super) fn note_try(&self, network: &NetworkId, now: Duration) {
        let mut networks = self.networks();
        let checks = networks
            .entry(network.as_proto().clone())
            .or_insert(NetworkChecks {
                standing: Standing::NeverTried,
                first: None,
            });
        if checks.standing != Standing::Worked {
            checks.standing = Standing::NoneWorked(now);
        }
    }

    /// The own list of `network` was fetched and observed, or there was nothing to check.
    pub(super) fn note_worked(&self, network: &NetworkId) {
        let mut networks = self.networks();
        networks
            .entry(network.as_proto().clone())
            .and_modify(|checks| checks.standing = Standing::Worked)
            .or_insert(NetworkChecks {
                standing: Standing::Worked,
                first: None,
            });
    }

    /// The first check of `network` in this open starts at `started`, read on `clock`: sends wait
    /// for it until the returned value is dropped and at the latest until `send_wait` after
    /// `started`. `None` for every later check, for which no send waits.
    pub(super) fn first_check_starts(
        &self,
        network: &NetworkId,
        started: Duration,
        send_wait: Duration,
        clock: Arc<dyn MonotonicClock>,
    ) -> Option<FirstCheckRunning> {
        let mut networks = self.networks();
        let checks = networks.get_mut(network.as_proto())?;
        if checks.first.is_some() {
            return None;
        }
        let (running, ended) = watch::channel(());
        checks.first = Some(FirstCheck {
            started,
            send_wait,
            clock,
            ended,
        });
        Some(FirstCheckRunning { _ended: running })
    }

    /// Completes when no send of `network` has to wait for the first check: it ended (it worked,
    /// failed, found nothing to check or was stopped), its wait is over, or none was started. The
    /// wait counts from the start of the check, so all sends of one open together wait once.
    ///
    /// `timer` does not count the time the device is suspended, so a suspend inside the wait can
    /// add at most the rest of it.
    pub(crate) async fn first_check_over(&self, network: &ProtoNetworkId, timer: &dyn Timer) {
        let waiting = self
            .networks()
            .get(network)
            .and_then(|checks| checks.first.as_ref())
            .and_then(|first| Some((first.wait_left()?, first.ended.clone())));
        let Some((left, mut ended)) = waiting else {
            return;
        };
        tokio::select! {
            // Nothing is ever sent: it completes when the sender is dropped.
            _ = ended.changed() => {}
            () = timer.sleep(left) => {}
        }
    }

    /// Completes when no first check that was started is waited for any more
    /// ([`OpenChecks::first_check_over`]): what a send for the account that belongs to no network
    /// waits for. The first checks of one open start together, so the waits run out together too.
    pub(crate) async fn every_first_check_over(&self, timer: &dyn Timer) {
        let asked: Vec<ProtoNetworkId> = self.networks().keys().cloned().collect();
        for network in &asked {
            self.first_check_over(network, timer).await;
        }
    }
}
