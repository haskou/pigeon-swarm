// SPDX-License-Identifier: AGPL-3.0-only
//! The due rule of every in-memory schedule of a profile: a periodic job (the prune of the local
//! history, the sweep of the seen message ids) runs in a new open, then once a full period after
//! its last run, and at once when the clock was set back. The clock is injected by the caller and
//! the last run is kept in memory only, so every open starts again from "no run yet".

use std::time::Duration;

/// Whether a periodic run is due at `now` (unix seconds) when the last one ran at `last` (`None`:
/// none yet in this open): a full `period` has passed, or the clock was set back.
#[must_use]
pub fn period_elapsed(last: Option<u64>, now: u64, period: Duration) -> bool {
    last.is_none_or(|last| now < last || now - last >= period.as_secs())
}

#[cfg(test)]
mod tests;
