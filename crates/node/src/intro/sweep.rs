// SPDX-License-Identifier: AGPL-3.0-only
//! The periodic expiry of the intro queues (ADR 0021 section 2.7, "Expiry").
//!
//! An unread intro blob expires after at most 30 days. `PutIntro` and
//! `ReadIntro` delete the expired blobs they find, and `ReadIntro` never serves
//! one, **whether or not a sweep ran**; this task is what frees the budget when
//! nobody writes or reads. The interval is operator configuration
//! (`--intro-expiry-sweep-secs`), validated here.

use std::{ops::RangeInclusive, sync::Arc, time::Duration};

use pigeon_platform::error_chain::chain_text;

use super::{service::IntroService, store::IntroStoreError};

/// Valid `--intro-expiry-sweep-secs`: a minute to a day. A shorter interval
/// would only spend disk writes on a delete that finds nothing (blobs live for
/// days); a longer one would let expired blobs hold budget for more than a day
/// when the queue is idle.
pub const EXPIRY_SWEEP_SECS_RANGE: RangeInclusive<u64> = 60..=86_400;

/// The configured sweep interval is outside [`EXPIRY_SWEEP_SECS_RANGE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("--intro-expiry-sweep-secs must be between 60 and 86400")]
pub struct SweepIntervalError;

/// A validated time between two sweeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpirySweepInterval(Duration);

impl ExpirySweepInterval {
    /// Validates `seconds`.
    ///
    /// # Errors
    /// [`SweepIntervalError`] when it is outside [`EXPIRY_SWEEP_SECS_RANGE`].
    pub fn from_secs(seconds: u64) -> Result<Self, SweepIntervalError> {
        if EXPIRY_SWEEP_SECS_RANGE.contains(&seconds) {
            Ok(Self(Duration::from_secs(seconds)))
        } else {
            Err(SweepIntervalError)
        }
    }

    /// The time between two sweeps.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// Runs the expiry sweep of the public intro queues, forever: spawn it and abort
/// the task at shutdown.
pub async fn run_expiry_sweep(service: Arc<IntroService>, every: Duration) {
    run_watched_expiry_sweep(service, every, |_| {}).await;
}

/// Calls [`IntroService::expire`] every `every`, forever; the first call is one
/// interval after the start (the service deletes what it finds when it is
/// asked, so an immediate sweep adds nothing). Spawn it and abort the task at
/// shutdown.
///
/// [`IntroService::expire`] first runs every registered
/// [`PeriodicExpiry`](super::ports::PeriodicExpiry), so the same task ends the
/// grace of a temporary linking queue with no request (ADR 0025 section
/// 2.6.3).
///
/// The delete is a blocking `SQLite` call under the service's lock, so it runs
/// on the blocking pool, not on a runtime worker. A failure is logged without
/// detail beyond the error text of the store (which never holds blob bytes) and
/// the next interval tries again; `on_failure` gets the error too.
#[expect(
    clippy::cognitive_complexity,
    reason = "the score comes from the `tracing` macro expansions inside one four-arm match in the sweep loop (26/25)"
)]
pub(crate) async fn run_watched_expiry_sweep(
    service: Arc<IntroService>,
    every: Duration,
    on_failure: impl Fn(&IntroStoreError) + Send,
) {
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick of an interval is immediate.
    ticks.tick().await;
    loop {
        ticks.tick().await;
        let sweeping = Arc::clone(&service);
        match tokio::task::spawn_blocking(move || sweeping.expire()).await {
            Ok(Ok(0)) => {}
            Ok(Ok(removed)) => tracing::debug!(removed, "expired intro blobs deleted"),
            Ok(Err(error)) => {
                tracing::error!(error = %chain_text(&error), "the intro expiry sweep failed");
                on_failure(&error);
            }
            Err(error) => tracing::error!(%error, "the intro expiry sweep task failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_support::parse;

    #[test]
    fn the_sweep_runs_every_hour_unless_configured() {
        let config = parse(&[]);
        config.validate().unwrap();
        assert_eq!(
            config
                .intro_expiry_sweep_interval()
                .map(ExpirySweepInterval::get),
            Ok(Duration::from_secs(3600))
        );
    }

    #[test]
    fn the_sweep_interval_flag_sets_the_interval() {
        let config = parse(&["--intro-expiry-sweep-secs", "90"]);
        config.validate().unwrap();
        assert_eq!(
            config
                .intro_expiry_sweep_interval()
                .map(ExpirySweepInterval::get),
            Ok(Duration::from_secs(90))
        );
    }

    #[test]
    fn a_node_refuses_to_start_with_a_sweep_interval_out_of_range() {
        for refused in ["0", "59", "86401"] {
            let error = parse(&["--intro-expiry-sweep-secs", refused])
                .validate()
                .unwrap_err();
            assert!(error.contains("--intro-expiry-sweep-secs"), "{error}");
        }
    }

    #[test]
    fn the_interval_accepts_exactly_the_documented_range() {
        assert_eq!(
            ExpirySweepInterval::from_secs(60).map(ExpirySweepInterval::get),
            Ok(Duration::from_secs(60))
        );
        assert!(ExpirySweepInterval::from_secs(3600).is_ok());
        assert!(ExpirySweepInterval::from_secs(86_400).is_ok());
        for refused in [0, 1, 59, 86_401, u64::MAX] {
            assert_eq!(
                ExpirySweepInterval::from_secs(refused),
                Err(SweepIntervalError),
                "{refused}"
            );
        }
    }
}
