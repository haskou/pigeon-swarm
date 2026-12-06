// SPDX-License-Identifier: AGPL-3.0-only
//! The periodic re-check of the own `DeviceList` while the app is unlocked (ADR 0027 open point O1;
//! spec section 4.7 step 5; residual R2).
//!
//! A device that stays unlocked and connected would notice a change made by another holder of the
//! seed only at its next connect. So, while unlocked, it fetches the own list again at a uniform
//! random interval of 15 to 45 minutes, drawn separately for each network, on its own short-lived
//! class N connection to a randomly picked node (ADR 0021 section 2.13): no long-lived connection
//! and no fixed node ties the checks together. Any other fetch of the own list resets the timer of
//! its network.
//!
//! The bounds are a validated setting ([`RecheckSettings`]) with a fixed protocol floor of 5
//! minutes ([`RECHECK_FLOOR`]): a setting below it is refused and a draw outside the bounds is
//! clamped, so no input makes the device poll faster. Interval and node come through the
//! [`UniformDraw`] port (the hedged generator of ADR 0013); this module names no random source
//! (only `pigeon-crypto` may).

use std::time::Duration;

use crate::{
    directory::DirectoryClient, error::SdkError, identifiers::NetworkId, port::DirectoryConnector,
    profile::Profile,
};
use pigeon_crypto::{account::AccountId, identity_records::AccountKeys};

/// The shortest interval any setting may ask for: a fixed protocol floor
/// (ADR 0027 section 8, O1), not a setting.
pub const RECHECK_FLOOR: Duration = Duration::from_mins(5);

/// The default lower bound of the interval (ADR 0027 O1: 15 minutes).
pub const DEFAULT_RECHECK_MINIMUM: Duration = Duration::from_mins(15);

/// The default upper bound of the interval (ADR 0027 O1: 45 minutes).
pub const DEFAULT_RECHECK_MAXIMUM: Duration = Duration::from_mins(45);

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
}

/// The validated bounds of the interval, in whole seconds. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecheckSettings {
    minimum_seconds: u64,
    maximum_seconds: u64,
}

impl RecheckSettings {
    /// The bounds `minimum` and `maximum`, sub-second parts dropped.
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
}

impl Default for RecheckSettings {
    fn default() -> Self {
        Self {
            minimum_seconds: DEFAULT_RECHECK_MINIMUM.as_secs(),
            maximum_seconds: DEFAULT_RECHECK_MAXIMUM.as_secs(),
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
}

impl<D: UniformDraw> RecheckSchedule<D> {
    /// A locked schedule: nothing is due until [`RecheckSchedule::unlock`].
    pub const fn new(settings: RecheckSettings, draw: D) -> Self {
        Self {
            settings,
            draw,
            due: None,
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

    /// The profile is unlocked at `now`: every network gets its own draw.
    pub fn unlock(&mut self, now: Duration, networks: &[NetworkId]) {
        let due = networks
            .iter()
            .map(|network| (network.clone(), now + self.interval()))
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

    /// The own list of `network` was fetched at `now` on another path (a
    /// connect, a reconcile, a linking): its timer starts again with a new
    /// draw. Nothing happens while locked or for a network that is not
    /// tracked.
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
        }
    }

    /// The networks whose check is due at `now`. Each is scheduled again with
    /// a new draw from `now`, so a missed check is not repeated in a burst.
    /// Empty while locked.
    pub fn take_due(&mut self, now: Duration) -> Vec<NetworkId> {
        let mut taken = Vec::new();
        let mut redraws = 0_usize;
        if let Some(entries) = self.due.as_ref() {
            redraws = entries.iter().filter(|(_, due)| *due <= now).count();
        }
        let next: Vec<Duration> = (0..redraws).map(|_| now + self.interval()).collect();
        let mut next = next.into_iter();
        for (network, due) in self.due.iter_mut().flatten() {
            if *due <= now {
                taken.push(network.clone());
                if let Some(again) = next.next() {
                    *due = again;
                }
            }
        }
        taken
    }

    /// The earliest due time, `None` while locked or with no network.
    #[must_use]
    pub fn next_due(&self) -> Option<Duration> {
        self.due.iter().flatten().map(|(_, due)| *due).min()
    }
}

/// One check: picks a node of `nodes` at random, opens a short-lived class N
/// connection to it, fetches the account's `DeviceList` on it and observes the
/// list (ADR 0027 section 2.2). The connection is dropped when the check ends.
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
    nodes: &[String],
    account_id: &AccountId,
    keys: &AccountKeys,
) -> Result<(), SdkError> {
    let count = u64::try_from(nodes.len()).map_err(|_| SdkError::NoNodeAddress)?;
    if count == 0 {
        return Err(SdkError::NoNodeAddress);
    }
    let picked =
        usize::try_from(draw.below(count).min(count - 1)).map_err(|_| SdkError::NoNodeAddress)?;
    let address = nodes.get(picked).ok_or(SdkError::NoNodeAddress)?;
    let node = connector.connect_directory(address).await?;
    let mut directory = DirectoryClient::new(node);
    let served = directory.fetch_device_list(*account_id.as_bytes()).await?;
    // The recheck raises the notice of a change (ADR 0027 section 2.2) and is a
    // learning exit: the held own list adopts a newer superset (spec section
    // 3.10.4 point 4).
    let _observed = served.observe_to_learn(profile, account_id, keys)?;
    Ok(())
}

/// One check, as [`OwnListRecheck`] makes it: picks a node of `nodes` at
/// random, opens a short-lived class N connection to it, fetches the account's
/// `DeviceList` on it and observes the list (ADR 0027 section 2.2). The
/// connection is dropped when the check ends.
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
    nodes: &[String],
    account_id: &crate::identifiers::AccountId,
    keys: &crate::identifiers::AccountKeys,
) -> Result<(), SdkError> {
    check_own_device_list_crypto(
        profile,
        connector,
        draw,
        nodes,
        account_id.as_crypto(),
        keys.as_crypto(),
    )
    .await
}

mod driver;
mod learn;
#[cfg(test)]
mod tests;

pub use self::driver::{NetworkNodes, OwnListRecheck, RECHECK_TICK};
pub(crate) use self::learn::OwnListLearner;
