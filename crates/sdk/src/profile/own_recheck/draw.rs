// SPDX-License-Identifier: AGPL-3.0-only
//! The production source of the draws of the own-list re-check: the one
//! [`UniformDraw`] outside test code (ADR 0027 open point O1; ADR 0013 section
//! 3.3 rows 33 and 34).
//!
//! It is a thin adapter over `pigeon_crypto::random::uniform::uniform_below`,
//! the bounded draw of the hedged generator, hedged with the client hedge key
//! `HK` of the unlocked profile (ADR 0013 section 3.2). It draws nothing itself
//! and names no random source. The interval to the next check and the node a
//! check asks are two uses with two registered domains, so a profile makes two
//! adapters, one per use (`RecheckDraw::interval` and `RecheckDraw::node`):
//! the counters of the two never share a value space.
//!
//! A failed draw is a substituted value with a warning, never an error: the
//! trait has no error channel and the longest interval costs only time. The
//! delay draw of `devices/rotation_schedule.rs` returns the error (its doc).

use std::{num::NonZeroU64, sync::Arc};

use pigeon_crypto::{
    clock::Clock,
    error::CryptoError,
    random::uniform::{UniformUse, uniform_below},
};

use crate::own_recheck::UniformDraw;
use crate::profile::Profile;

/// The draws of one use of the re-check, over the hedge key of `profile`.
///
/// Made only by [`Messenger::own_list_recheck`](crate::Messenger::own_list_recheck),
/// so no other source of draws reaches a production re-check.
pub struct RecheckDraw<'profile> {
    profile: &'profile Profile,
    purpose: UniformUse,
    /// Read once per process, for the start time of the hedge context (ADR 0013
    /// section 3.2).
    clock: Arc<dyn Clock>,
}

impl<'profile> RecheckDraw<'profile> {
    /// The draws of the interval to the next check of a network (ADR 0013 row
    /// 33).
    pub(crate) fn interval(profile: &'profile Profile, clock: Arc<dyn Clock>) -> Self {
        Self {
            profile,
            purpose: UniformUse::RecheckInterval,
            clock,
        }
    }

    /// The draws of the node a check asks (ADR 0013 row 34).
    pub(crate) fn node(profile: &'profile Profile, clock: Arc<dyn Clock>) -> Self {
        Self {
            profile,
            purpose: UniformUse::RecheckNode,
            clock,
        }
    }
}

#[cfg(test)]
impl RecheckDraw<'_> {
    /// The use this adapter draws for, so a test can pin which registered
    /// domain (ADR 0013 rows 33 and 34) each of the two adapters has.
    pub(crate) const fn purpose(&self) -> UniformUse {
        self.purpose
    }
}

impl UniformDraw for RecheckDraw<'_> {
    fn below(&self, bound: u64) -> u64 {
        let Some(bound) = NonZeroU64::new(bound) else {
            return 0;
        };
        last_of_range_on_failure(
            uniform_below(
                self.purpose,
                bound,
                &self.profile.root_key,
                self.clock.as_ref(),
            ),
            bound,
        )
    }
}

/// `drawn`, or the last value of `0..bound` when the draw failed: the longest
/// interval, never a shorter one than the settings allow. Only a clock that
/// reads before 1970 on the first hedged value of the process can fail a draw;
/// it then consumed nothing and the next draw tries again.
fn last_of_range_on_failure(drawn: Result<u64, CryptoError>, bound: NonZeroU64) -> u64 {
    drawn.unwrap_or_else(|_| {
        tracing::warn!("a re-check draw failed; the last value of the range is used");
        bound.get() - 1
    })
}

#[cfg(test)]
mod tests;
