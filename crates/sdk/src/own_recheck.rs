// SPDX-License-Identifier: AGPL-3.0-only
//! The periodic re-check of the own `DeviceList` while the app is unlocked (ADR 0027 open point O1;
//! spec section 4.7 step 5; residual R2).
//!
//! A device that stays unlocked and connected would notice a change made by another holder of the
//! seed only at its next connect. So, while unlocked, it fetches the own list again at a uniform
//! random interval of 15 to 45 minutes, drawn separately for each network, on its own short-lived
//! class N connection to a randomly picked node (ADR 0021 section 2.13), never the node of the own
//! mailbox while another is given: no long-lived connection and no fixed node ties the checks
//! together. Any other fetch of the own list resets the timer of its network. The check is also
//! what sends the kept list to a network that lacks a revocation (ADR 0025 section 10),
//! and, in the public network, what learns the networks that another device joined
//! (`crate::own_doc`).
//!
//! The first check of a network is due when the re-check starts, once in one open of the profile
//! (`OpenChecks`). Until a check of the network worked in this open, the next one comes a fixed
//! wait after the last. A message, a username command that has something to sign or send, and a
//! publication of the own profile (for the check of each network) wait for the first check, for a
//! bounded time.
//!
//! The bounds are a validated setting ([`RecheckSettings`]) with a fixed protocol floor of 5
//! minutes ([`RECHECK_FLOOR`]): a setting below it is refused and a draw outside the bounds is
//! clamped, so no input makes the device poll faster. The two waits are settings with bounds of
//! their own ([`RecheckSettings::with_waits`]). Interval and node come through the
//! [`UniformDraw`] port (the hedged generator of ADR 0013); this module names no random source
//! (only `pigeon-crypto` may).

use std::{sync::Arc, time::Duration};

pub(crate) use self::open_checks::OpenChecks;
use self::open_checks::Standing;
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    identifiers::NetworkId,
    node_roles::check_nodes,
    own_list::send_kept_list,
    port::DirectoryConnector,
    profile::Profile,
};
use pigeon_crypto::{account::AccountId, identity_records::AccountKeys};
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::{directory::ErrorCode, identity_records::MAX_NETWORKS};

/// The shortest interval any setting may ask for: a fixed protocol floor
/// (ADR 0027 section 8, O1), not a setting.
pub const RECHECK_FLOOR: Duration = Duration::from_mins(5);

/// The default lower bound of the interval (ADR 0027 O1: 15 minutes).
pub const DEFAULT_RECHECK_MINIMUM: Duration = Duration::from_mins(15);

/// The default upper bound of the interval (ADR 0027 O1: 45 minutes).
pub const DEFAULT_RECHECK_MAXIMUM: Duration = Duration::from_mins(45);

/// The wait after a check that failed, while none of its network worked in this
/// open of the profile (ADR 0027 section 10): the floor, so a node that refuses
/// is asked no faster than any setting could ask it.
pub const DEFAULT_RECHECK_RETRY_WAIT: Duration = RECHECK_FLOOR;

/// The longest a send may wait for the first check of its network, counted from
/// the start of that check, and the default (ADR 0027 section 10): a dial and
/// two fetches fit in it, and a silent node does not make the app look dead.
pub const LONGEST_SEND_WAIT: Duration = Duration::from_secs(10);

/// Where the interval and the node pick come from: uniform whole numbers.
/// Production implements it over the hedged generator of ADR 0013.
pub trait UniformDraw {
    /// A uniform value in `0..bound`, `bound` at least 1.
    fn below(&self, bound: u64) -> u64;
}

/// Why a setting was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RecheckSettingsError {
    /// The lower bound is under the fixed floor of 5 minutes.
    #[error("the re-check interval is below the protocol floor of 5 minutes")]
    BelowFloor,
    /// The lower bound is above the upper one.
    #[error("the re-check minimum is above its maximum")]
    MinimumAboveMaximum,
    /// The wait after a failed check is under the fixed floor of 5 minutes.
    #[error("the wait after a failed re-check is below the protocol floor of 5 minutes")]
    RetryBelowFloor,
    /// The wait after a failed check is above the lower bound of the interval.
    #[error("the wait after a failed re-check is above the re-check minimum")]
    RetryAboveMinimum,
    /// The wait of a send is zero, so no send would wait.
    #[error("the wait of a send for the first re-check is zero")]
    SendWaitZero,
    /// The wait of a send is over 10 seconds.
    #[error("the wait of a send for the first re-check is above 10 seconds")]
    SendWaitTooLong,
}

/// The validated bounds of the interval, in whole seconds, and the two waits. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecheckSettings {
    minimum_seconds: u64,
    maximum_seconds: u64,
    retry_wait: Duration,
    send_wait: Duration,
}

impl RecheckSettings {
    /// The bounds `minimum` and `maximum`, sub-second parts dropped, with the
    /// default waits.
    ///
    /// # Errors
    /// [`RecheckSettingsError::BelowFloor`] when `minimum` is under
    /// [`RECHECK_FLOOR`]; [`RecheckSettingsError::MinimumAboveMaximum`].
    pub fn new(minimum: Duration, maximum: Duration) -> Result<Self, RecheckSettingsError> {
        if minimum < RECHECK_FLOOR {
            return Err(RecheckSettingsError::BelowFloor);
        }
        if minimum > maximum {
            return Err(RecheckSettingsError::MinimumAboveMaximum);
        }
        Ok(Self {
            minimum_seconds: minimum.as_secs(),
            maximum_seconds: maximum.as_secs(),
            ..Self::default()
        })
    }

    /// The same bounds with other waits: `retry_wait` after a check that failed
    /// while none worked, `send_wait` of a send for the first check of its
    /// network.
    ///
    /// # Errors
    /// [`RecheckSettingsError::RetryBelowFloor`] when `retry_wait` is under
    /// [`RECHECK_FLOOR`]; [`RecheckSettingsError::RetryAboveMinimum`];
    /// [`RecheckSettingsError::SendWaitZero`];
    /// [`RecheckSettingsError::SendWaitTooLong`] when `send_wait` is over
    /// [`LONGEST_SEND_WAIT`].
    pub fn with_waits(
        self,
        retry_wait: Duration,
        send_wait: Duration,
    ) -> Result<Self, RecheckSettingsError> {
        if retry_wait < RECHECK_FLOOR {
            return Err(RecheckSettingsError::RetryBelowFloor);
        }
        if retry_wait > self.minimum() {
            return Err(RecheckSettingsError::RetryAboveMinimum);
        }
        if send_wait.is_zero() {
            return Err(RecheckSettingsError::SendWaitZero);
        }
        if send_wait > LONGEST_SEND_WAIT {
            return Err(RecheckSettingsError::SendWaitTooLong);
        }
        Ok(Self {
            retry_wait,
            send_wait,
            ..self
        })
    }

    /// The lower bound.
    #[must_use]
    pub const fn minimum(&self) -> Duration {
        Duration::from_secs(self.minimum_seconds)
    }

    /// The upper bound.
    #[must_use]
    pub const fn maximum(&self) -> Duration {
        Duration::from_secs(self.maximum_seconds)
    }

    /// The wait after a check that failed, while none of its network worked.
    #[must_use]
    pub const fn retry_wait(&self) -> Duration {
        self.retry_wait
    }

    /// The longest a send waits, from the start of the first check of its network.
    #[must_use]
    pub const fn send_wait(&self) -> Duration {
        self.send_wait
    }
}

impl Default for RecheckSettings {
    fn default() -> Self {
        Self {
            minimum_seconds: DEFAULT_RECHECK_MINIMUM.as_secs(),
            maximum_seconds: DEFAULT_RECHECK_MAXIMUM.as_secs(),
            retry_wait: DEFAULT_RECHECK_RETRY_WAIT,
            send_wait: LONGEST_SEND_WAIT,
        }
    }
}

/// When each network's next check is due, while unlocked. `now` is a monotonic
/// offset the caller reads; the schedule never reads a clock.
pub struct RecheckSchedule<D: UniformDraw> {
    settings: RecheckSettings,
    draw: D,
    /// `None` while locked.
    due: Option<Vec<(NetworkId, Duration)>>,
    /// What this open of the profile knows of the checks, over every lock and
    /// unlock of the schedule.
    open: Arc<OpenChecks>,
}

impl<D: UniformDraw> RecheckSchedule<D> {
    /// A locked schedule: nothing is due until [`RecheckSchedule::unlock`].
    pub fn new(settings: RecheckSettings, draw: D) -> Self {
        Self::in_open(settings, draw, Arc::new(OpenChecks::new()))
    }

    /// A locked schedule that goes on from what `open` knows.
    pub(crate) const fn in_open(settings: RecheckSettings, draw: D, open: Arc<OpenChecks>) -> Self {
        Self {
            settings,
            draw,
            due: None,
            open,
        }
    }

    /// The interval for one network, drawn uniformly in the bounds. A draw
    /// outside them is clamped, so the floor holds whatever the source says.
    fn interval(&self) -> Duration {
        let span = self
            .settings
            .maximum_seconds
            .saturating_sub(self.settings.minimum_seconds)
            .saturating_add(1);
        let offset = self.draw.below(span).min(span - 1);
        Duration::from_secs(self.settings.minimum_seconds + offset)
    }

    /// When `network` is asked first by a schedule that starts at `now`: at once
    /// if no check was started in this open, the retry wait after the last one
    /// if none worked, else after an interval of its own.
    fn first_due(&self, now: Duration, network: &NetworkId) -> Duration {
        match self.open.standing(network) {
            Standing::NeverTried => now,
            Standing::NoneWorked(last_try) => now.max(last_try + self.settings.retry_wait()),
            Standing::Worked => now + self.interval(),
        }
    }

    /// The due time after a check of `network` that starts at `now`, as if it
    /// fails: a check that is cut short is tried again too.
    fn due_after_a_try(&self, now: Duration, network: &NetworkId) -> Duration {
        match self.open.standing(network) {
            Standing::Worked => now + self.interval(),
            Standing::NeverTried | Standing::NoneWorked(_) => now + self.settings.retry_wait(),
        }
    }

    /// The profile is unlocked at `now`: a network that was not asked in this
    /// open is due at once.
    pub fn unlock(&mut self, now: Duration, networks: &[NetworkId]) {
        let due = networks
            .iter()
            .map(|network| (network.clone(), self.first_due(now, network)))
            .collect();
        self.due = Some(due);
    }

    /// The profile is locked: no check is due until the next unlock.
    pub fn lock(&mut self) {
        self.due = None;
    }

    /// Whether the schedule runs (the profile is unlocked).
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.due.is_some()
    }

    /// The own list of `network` was fetched at `now`, by a check or on another
    /// path (a connect, a reconcile, a linking): its timer starts again with a
    /// new draw, and from now on also after a failure. Nothing happens while
    /// locked or for a network that is not tracked.
    pub fn note_fetch(&mut self, now: Duration, network: &NetworkId) {
        if self.due.is_none() {
            return;
        }
        let next = now + self.interval();
        if let Some(entry) = self
            .due
            .iter_mut()
            .flatten()
            .find(|(tracked, _)| tracked == network)
        {
            entry.1 = next;
            self.open.note_worked(network);
        }
    }

    /// The networks whose check is due at `now`. Each is scheduled again from
    /// `now`, after the retry wait until a check of it worked in this open and
    /// with a new draw from then on, so a missed check is not repeated in a
    /// burst. At most [`MAX_NETWORKS`] at once, because each is one connection
    /// more beside those the client holds (ADR 0021 section 2.14); the others
    /// stay due for the next call. Empty while locked.
    pub fn take_due(&mut self, now: Duration) -> Vec<NetworkId> {
        let Some(mut entries) = self.due.take() else {
            return Vec::new();
        };
        let mut taken = Vec::new();
        for (network, due) in &mut entries {
            if *due <= now && taken.len() < MAX_NETWORKS {
                *due = self.due_after_a_try(now, network);
                self.open.note_try(network, now);
                taken.push(network.clone());
            }
        }
        self.due = Some(entries);
        taken
    }

    /// The earliest due time, `None` while locked or with no network.
    #[must_use]
    pub fn next_due(&self) -> Option<Duration> {
        self.due.iter().flatten().map(|(_, due)| *due).min()
    }
}

/// One check: picks a node of `nodes` at random, never the one that keeps the
/// own mailbox while another is given ([`check_nodes`]), opens a short-lived
/// class N connection to it in `network`, fetches the account's `DeviceList` on it and
/// observes the list (ADR 0027 section 2.2). The connection is dropped when the
/// check ends.
///
/// # Errors
/// [`SdkError::NoNodeAddress`] when `nodes` is empty; [`SdkError::Transport`]
/// when the node cannot be reached or does not serve the list;
/// [`SdkError::OwnRecordInvalid`] for a stored observation record that does not
/// decode; [`SdkError::ObservationOfAnotherAccount`] when `account_id` or `keys`
/// are not the profile's own (ADR 0027 section 2.2).
pub(crate) async fn check_own_device_list_crypto<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    draw: &impl UniformDraw,
    network: &NetworkId,
    nodes: &[String],
    account_id: &AccountId,
    keys: &AccountKeys,
) -> Result<(), SdkError> {
    let nodes = check_nodes(nodes);
    let count = u64::try_from(nodes.len()).map_err(|_| SdkError::NoNodeAddress)?;
    if count == 0 {
        return Err(SdkError::NoNodeAddress);
    }
    let picked =
        usize::try_from(draw.below(count).min(count - 1)).map_err(|_| SdkError::NoNodeAddress)?;
    let address = nodes.get(picked).ok_or(SdkError::NoNodeAddress)?;
    check_at(profile, connector, network, address, account_id, keys).await
}

/// One check of `network` at the node at `address`. When the node serves a list without a
/// revocation of the kept one, the kept list goes out once over the same connection (ADR 0025
/// section 10); when it serves none, or one that does not verify, only while the network waits for
/// a revocation. This device signed that list before, so nothing is signed here.
///
/// In the public network the own `IdentityDoc` is read first, because another device may have
/// joined a network since. It comes before the list, whose errors end the check.
///
/// # Errors
/// As [`check_own_device_list_crypto`]. A document that is not served or not usable is
/// logged. A send that fails is logged: the check did its work, and
/// the network keeps waiting for the next one.
pub(crate) async fn check_at<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    network: &NetworkId,
    address: &str,
    account_id: &AccountId,
    keys: &AccountKeys,
) -> Result<(), SdkError> {
    let entry = profile.entry_to(network.as_proto())?;
    let mut directory = DirectoryClient::connect(connector, entry, address).await?;
    if network.is_public() {
        profile.learn_own_doc(&mut directory).await;
    }
    let fetched = directory.fetch_device_list(*account_id.as_bytes()).await;
    let (lacks_it, checked) = match fetched {
        // The recheck raises the notice of a change (ADR 0027 section 2.2) and is a
        // learning exit: the held own list adopts a newer superset (spec section
        // 3.10.4 point 4).
        Ok(served) => {
            let observed = served.observe_to_learn(profile, account_id, keys)?;
            (
                profile.note_list_checked(network.as_proto(), observed.bytes(), keys)?,
                Ok(()),
            )
        }
        Err(
            error @ TransportError::DirectoryRefused {
                code: ErrorCode::NotFound,
                ..
            },
        ) => (true, Err(error.into())),
        Err(error) => return Err(error.into()),
    };
    if !lacks_it || !profile.lacks_the_revocation(network.as_proto())? {
        return checked;
    }
    match send_kept_list(&mut directory, profile).await {
        Ok(true) => Ok(()),
        Ok(false) => checked,
        Err(error) => {
            tracing::warn!(error = %chain_text(&error), "a network did not take the kept device list");
            checked
        }
    }
}

/// One check, as [`OwnListRecheck`] makes it: picks a node of `nodes` at
/// random, never the one [`NodeRoles::choose`](crate::NodeRoles::choose) gives
/// the own mailbox from the same list while another is given, opens a
/// short-lived class N connection to it, fetches the account's `DeviceList` on
/// it and observes the list (ADR 0027 section 2.2). The connection is dropped
/// when the check ends.
///
/// # Errors
/// [`SdkError::NoNodeAddress`] when `nodes` is empty; [`SdkError::Transport`]
/// when the node cannot be reached or does not serve the list;
/// [`SdkError::OwnRecordInvalid`] for a stored observation record that does not
/// decode; [`SdkError::ObservationOfAnotherAccount`] when `account_id` or
/// `keys` are not the profile's own (ADR 0027 section 2.2).
pub async fn check_own_device_list<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    draw: &impl UniformDraw,
    network: &NetworkId,
    nodes: &[String],
    account_id: &crate::identifiers::AccountId,
    keys: &crate::identifiers::AccountKeys,
) -> Result<(), SdkError> {
    check_own_device_list_crypto(
        profile,
        connector,
        draw,
        network,
        nodes,
        account_id.as_crypto(),
        keys.as_crypto(),
    )
    .await
}

mod driver;
mod learn;
mod open_checks;
#[cfg(test)]
mod tests;

pub(crate) use self::driver::side_by_side;
pub use self::driver::{NetworkNodes, OwnListRecheck, RECHECK_TICK};
pub(crate) use self::learn::OwnListLearner;
